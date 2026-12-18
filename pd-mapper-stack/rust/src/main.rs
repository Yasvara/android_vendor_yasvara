// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full-Rust Protection Domain Mapper (`pd-mapper`) for Yasvara OS.
//!
//! - Zero-dependency streaming `.jsn` firmware map parser
//! - Direct `AF_QIPCRTR` QMI `SERVREG_LOC` v01 server (`service 0x40, ver 1, inst 1`)
//! - Bounds-checked QMI TLV framing via shared `yasvara_qrtr`

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use yasvara_qrtr::qmi::{
    QmiHeader, QmiTlvIter, QmiWriter, QMI_CTL_REQ, QMI_CTL_RESP, QMI_ERR_INVALID_ARG,
    QMI_ERR_INVALID_INDEX, QMI_ERR_NOT_SUPPORTED,
};
use yasvara_qrtr::qrtr::{QrtrSocket, QRTR_PORT_CTRL};
use yasvara_qrtr::sys::{self, PollFd, EAGAIN, EINTR, POLLIN};
use yasvara_qrtr::{ylog_e, ylog_i, ylog_w};

const TAG: &str = "pd-mapper";

const SERVREG_LOC_SERVICE_ID: u32 = 0x40;
const SERVREG_LOC_VERSION: u32 = 1;
const SERVREG_LOC_INSTANCE: u32 = 1;
const SERVREG_LOC_QRTR_INSTANCE: u32 = (SERVREG_LOC_INSTANCE << 8) | SERVREG_LOC_VERSION;

const MSG_IND_REGISTER_REQ: u16 = 0x0020;
const MSG_GET_DOMAIN_LIST_REQ: u16 = 0x0021;
const MSG_PFR_REQ_LEGACY: u16 = 0x0023;
const MSG_PFR_REQ: u16 = 0x0024;

const TLV_SERVICE_NAME: u8 = 0x01;
const TLV_PFR_REASON: u8 = 0x02;
const TLV_DOMAIN_OFFSET: u8 = 0x10;
const TLV_TOTAL_DOMAINS: u8 = 0x10;
const TLV_DB_REV_COUNT: u8 = 0x11;
const TLV_DOMAIN_LIST: u8 = 0x12;

const MAX_NAME_LEN: usize = 64;
const MAX_REASON_LEN: usize = 256;
const MAX_DOMAINS_PER_RESP: usize = 32;

const FIRMWARE_SEARCH_DIRS: &[&str] = &[
    "/vendor/modem_firmware/image",
    "/vendor/firmware_mnt/image",
    "/vendor/firmware_mnt/image/sdx55m",
    "/vendor/firmware_mnt/image/sdx60m",
    "/vendor/firmware_mnt/image/sdx65m",
    "/vendor/firmware/image",
    "/vendor/firmware",
    "/odm/firmware",
];

#[derive(Clone, Debug, PartialEq, Eq)]
struct DomainEntry {
    domain_name: String,
    instance_id: u32,
    service_data_valid: u8,
    service_data: u32,
}

#[derive(Default)]
struct DomainRegistry {
    services: HashMap<String, Vec<DomainEntry>>,
    files_parsed: u32,
    db_rev_count: u16,
}

impl DomainRegistry {
    fn new() -> Self {
        Self {
            services: HashMap::with_capacity(128),
            files_parsed: 0,
            db_rev_count: 1,
        }
    }

    fn add_mapping(
        &mut self,
        service_name: &str,
        domain_name: &str,
        instance_id: u32,
        service_data_valid: u8,
        service_data: u32,
    ) {
        if service_name.is_empty()
            || service_name.len() > MAX_NAME_LEN
            || domain_name.is_empty()
            || domain_name.len() > MAX_NAME_LEN
        {
            return;
        }
        let list = self.services.entry(service_name.to_owned()).or_default();
        if list
            .iter()
            .any(|e| e.instance_id == instance_id && e.domain_name == domain_name)
        {
            return;
        }
        list.push(DomainEntry {
            domain_name: domain_name.to_owned(),
            instance_id,
            service_data_valid,
            service_data,
        });
    }

    fn total_domain_entries(&self) -> usize {
        self.services.values().map(Vec::len).sum()
    }
}

// ---------------------------------------------------------------------------
// Zero-Dependency Bounds-Checked JSON Parser for `.jsn` Firmware PD Maps
// ---------------------------------------------------------------------------

struct JsonCursor<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn consume(&mut self, ch: u8) -> bool {
        if self.peek() == Some(ch) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if !self.consume(b'"') {
            return None;
        }
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Some(out);
            }
            if b == b'\\' {
                let esc = *self.src.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = self.src.get(self.pos..self.pos + 4)?;
                        self.pos += 4;
                        let s = std::str::from_utf8(hex).ok()?;
                        let cp = u32::from_str_radix(s, 16).ok()?;
                        out.push(if cp <= 0x7F { cp as u8 as char } else { '?' });
                    }
                    _ => return None,
                }
            } else {
                out.push(b as char);
            }
        }
        None
    }

    fn parse_u32(&mut self) -> Option<u32> {
        self.skip_ws();
        if self.src[self.pos..].starts_with(b"true") {
            self.pos += 4;
            return Some(1);
        }
        if self.src[self.pos..].starts_with(b"false") {
            self.pos += 5;
            return Some(0);
        }
        let neg = if self.src.get(self.pos) == Some(&b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let start = self.pos;
        let mut val: u64 = 0;
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
            val = val.wrapping_mul(10).wrapping_add((self.src[self.pos] - b'0') as u64);
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        if self.src.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.src.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.src.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        Some(if neg { (-(val as i64)) as u32 } else { val as u32 })
    }

    fn skip_value(&mut self, depth: u8) -> bool {
        if depth > 16 {
            return false;
        }
        match self.peek() {
            Some(b'"') => self.parse_string().is_some(),
            Some(b'{') => {
                self.pos += 1;
                if self.consume(b'}') {
                    return true;
                }
                loop {
                    if self.parse_string().is_none()
                        || !self.consume(b':')
                        || !self.skip_value(depth + 1)
                    {
                        return false;
                    }
                    if self.consume(b',') {
                        continue;
                    }
                    return self.consume(b'}');
                }
            }
            Some(b'[') => {
                self.pos += 1;
                if self.consume(b']') {
                    return true;
                }
                loop {
                    if !self.skip_value(depth + 1) {
                        return false;
                    }
                    if self.consume(b',') {
                        continue;
                    }
                    return self.consume(b']');
                }
            }
            Some(b't') if self.src[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                true
            }
            Some(b'f') if self.src[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                true
            }
            Some(b'n') if self.src[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                true
            }
            Some(b'-' | b'0'..=b'9') => self.parse_u32().is_some(),
            _ => false,
        }
    }
}

fn parse_jsn_bytes(data: &[u8], registry: &mut DomainRegistry) -> bool {
    let mut c = JsonCursor::new(data);
    if !c.consume(b'{') {
        return false;
    }

    let mut soc = None;
    let mut domain = None;
    let mut subdomain = None;
    let mut qmi_instance_id = None;
    let mut services: Vec<(String, String, u8, u32)> = Vec::new();

    if !c.consume(b'}') {
        loop {
            let Some(key) = c.parse_string() else { return false };
            if !c.consume(b':') {
                return false;
            }
            match key.as_str() {
                "sr_domain" => {
                    if !c.consume(b'{') {
                        return false;
                    }
                    if !c.consume(b'}') {
                        loop {
                            let Some(dk) = c.parse_string() else { return false };
                            if !c.consume(b':') {
                                return false;
                            }
                            match dk.as_str() {
                                "soc" => soc = c.parse_string(),
                                "domain" => domain = c.parse_string(),
                                "subdomain" => subdomain = c.parse_string(),
                                "qmi_instance_id" => qmi_instance_id = c.parse_u32(),
                                _ => {
                                    if !c.skip_value(0) {
                                        return false;
                                    }
                                }
                            }
                            if c.consume(b',') {
                                continue;
                            }
                            if !c.consume(b'}') {
                                return false;
                            }
                            break;
                        }
                    }
                }
                "sr_service" => {
                    if !c.consume(b'[') {
                        return false;
                    }
                    if !c.consume(b']') {
                        loop {
                            if !c.consume(b'{') {
                                return false;
                            }
                            let mut provider = None;
                            let mut service = None;
                            let mut sdv = 0u8;
                            let mut sd = 0u32;
                            if !c.consume(b'}') {
                                loop {
                                    let Some(sk) = c.parse_string() else { return false };
                                    if !c.consume(b':') {
                                        return false;
                                    }
                                    match sk.as_str() {
                                        "provider" => provider = c.parse_string(),
                                        "service" => service = c.parse_string(),
                                        "service_data_valid" => {
                                            sdv = u8::from(c.parse_u32().unwrap_or(0) != 0);
                                        }
                                        "service_data" => {
                                            sd = c.parse_u32().unwrap_or(0);
                                        }
                                        _ => {
                                            if !c.skip_value(0) {
                                                return false;
                                            }
                                        }
                                    }
                                    if c.consume(b',') {
                                        continue;
                                    }
                                    if !c.consume(b'}') {
                                        return false;
                                    }
                                    break;
                                }
                            }
                            if let (Some(p), Some(s)) = (provider, service) {
                                services.push((p, s, sdv, sd));
                            }
                            if c.consume(b',') {
                                continue;
                            }
                            if !c.consume(b']') {
                                return false;
                            }
                            break;
                        }
                    }
                }
                _ => {
                    if !c.skip_value(0) {
                        return false;
                    }
                }
            }
            if c.consume(b',') {
                continue;
            }
            if !c.consume(b'}') {
                return false;
            }
            break;
        }
    }

    let (Some(soc), Some(dom), Some(sub), Some(inst)) = (soc, domain, subdomain, qmi_instance_id)
    else {
        return false;
    };
    let domain_path = format!("{soc}/{dom}/{sub}");
    for (prov, svc, sdv, sd) in services {
        let svc_path = format!("{prov}/{svc}");
        registry.add_mapping(&svc_path, &domain_path, inst, sdv, sd);
    }
    registry.files_parsed += 1;
    true
}

fn scan_firmware_dirs(registry: &mut DomainRegistry) {
    for dir in FIRMWARE_SEARCH_DIRS {
        let Ok(entries) = fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("jsn") {
                if let Ok(bytes) = fs::read(&path) {
                    if !parse_jsn_bytes(&bytes, registry) {
                        ylog_w!(TAG, "Skipping invalid PD map {}", path.display());
                    }
                }
            }
        }
    }
    ylog_i!(
        TAG,
        "Parsed {} .jsn maps ({} services, {} domain entries)",
        registry.files_parsed,
        registry.services.len(),
        registry.total_domain_entries()
    );
}

fn trim_nul_str(bytes: &[u8]) -> &str {
    let end = bytes
        .iter()
        .rposition(|&b| b != 0)
        .map_or(0, |i| i + 1);
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

fn handle_get_domain_list(
    registry: &DomainRegistry,
    txn_id: u16,
    payload: &[u8],
    tx_buf: &mut [u8],
) -> usize {
    let mut service_name: Option<&str> = None;
    let mut offset: Option<u32> = None;

    for (tag, val) in QmiTlvIter::new(payload) {
        if tag == TLV_SERVICE_NAME {
            service_name = Some(trim_nul_str(val));
        } else if tag == TLV_DOMAIN_OFFSET && val.len() == 4 {
            offset = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
        }
    }

    let Some(mut w) = QmiWriter::new(tx_buf, QMI_CTL_RESP, txn_id, MSG_GET_DOMAIN_LIST_REQ) else {
        return 0;
    };

    let Some(svc) = service_name.filter(|s| !s.is_empty() && s.len() <= MAX_NAME_LEN) else {
        w.put_err(QMI_ERR_INVALID_ARG);
        return w.finish();
    };

    let domains = registry.services.get(svc).map(Vec::as_slice).unwrap_or(&[]);
    let total = domains.len() as u16;

    if let Some(off) = offset {
        if total > 0 && off as usize >= domains.len() {
            ylog_w!(TAG, "Invalid domain offset {off} for {svc} (total {total})");
            w.put_err(QMI_ERR_INVALID_INDEX);
            return w.finish();
        }
    }

    w.put_ok();
    w.put_u16(TLV_TOTAL_DOMAINS, total);
    w.put_u16(TLV_DB_REV_COUNT, registry.db_rev_count);

    if !domains.is_empty() {
        let start = offset.unwrap_or(0) as usize;
        let slice = &domains[start..domains.len().min(start + MAX_DOMAINS_PER_RESP)];
        let mut tlv_body = Vec::with_capacity(slice.len() * 48);
        tlv_body.push(slice.len() as u8);
        for d in slice {
            let nb = d.domain_name.as_bytes();
            tlv_body.push(nb.len() as u8);
            tlv_body.extend_from_slice(nb);
            tlv_body.extend_from_slice(&d.instance_id.to_le_bytes());
            tlv_body.push(d.service_data_valid);
            tlv_body.extend_from_slice(&d.service_data.to_le_bytes());
        }
        w.put_tlv(TLV_DOMAIN_LIST, &tlv_body);
    }

    w.finish()
}

fn handle_pfr(txn_id: u16, msg_id: u16, payload: &[u8], tx_buf: &mut [u8]) -> usize {
    let mut service = "";
    let mut reason = "";
    for (tag, val) in QmiTlvIter::new(payload) {
        if tag == TLV_SERVICE_NAME {
            let s = trim_nul_str(val);
            service = &s[..s.len().min(MAX_NAME_LEN)];
        } else if tag == TLV_PFR_REASON {
            let s = trim_nul_str(val);
            reason = &s[..s.len().min(MAX_REASON_LEN)];
        }
    }
    ylog_e!(TAG, "PD failure reason [{service}]: {reason}");
    if Path::new("/dev/kmsg").exists() {
        if let Ok(mut f) = fs::OpenOptions::new().write(true).open("/dev/kmsg") {
            let _ = writeln!(f, "<3>PD_ERR: {service} : {reason}");
        }
    }
    let Some(mut w) = QmiWriter::new(tx_buf, QMI_CTL_RESP, txn_id, msg_id) else {
        return 0;
    };
    w.put_ok();
    w.finish()
}

fn dispatch_qmi(registry: &DomainRegistry, rx: &[u8], tx_buf: &mut [u8]) -> usize {
    let Some((hdr, payload)) = QmiHeader::decode(rx) else {
        return 0;
    };
    if hdr.ctl_flag != QMI_CTL_REQ {
        return 0;
    }
    match hdr.msg_id {
        MSG_IND_REGISTER_REQ => {
            let Some(mut w) = QmiWriter::new(tx_buf, QMI_CTL_RESP, hdr.txn_id, hdr.msg_id) else {
                return 0;
            };
            w.put_ok();
            w.finish()
        }
        MSG_GET_DOMAIN_LIST_REQ => handle_get_domain_list(registry, hdr.txn_id, payload, tx_buf),
        MSG_PFR_REQ_LEGACY | MSG_PFR_REQ => handle_pfr(hdr.txn_id, hdr.msg_id, payload, tx_buf),
        other => {
            ylog_w!(TAG, "Unsupported SERVREG_LOC msg_id 0x{other:04x}");
            let Some(mut w) = QmiWriter::new(tx_buf, QMI_CTL_RESP, hdr.txn_id, other) else {
                return 0;
            };
            w.put_err(QMI_ERR_NOT_SUPPORTED);
            w.finish()
        }
    }
}

fn main() -> ExitCode {
    let mut registry = DomainRegistry::new();
    scan_firmware_dirs(&mut registry);

    let sock = match QrtrSocket::open(false) {
        Ok(s) => s,
        Err(e) => {
            ylog_e!(TAG, "Failed to open AF_QIPCRTR socket: errno={e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = sock.publish_service(SERVREG_LOC_SERVICE_ID, SERVREG_LOC_QRTR_INSTANCE) {
        ylog_e!(TAG, "QRTR publish SERVREG_LOC failed: errno={e}");
        return ExitCode::FAILURE;
    }
    let local = sock.local_addr();
    ylog_i!(
        TAG,
        "SERVREG_LOC ready (service=0x{SERVREG_LOC_SERVICE_ID:x} ver={SERVREG_LOC_VERSION} inst={SERVREG_LOC_INSTANCE} node={} port={})",
        local.sq_node,
        local.sq_port
    );

    let sig_fd = sys::create_shutdown_signalfd();
    let mut rx_buf = [0u8; 4096];
    let mut tx_buf = [0u8; 4096];

    loop {
        let mut pfds = [
            PollFd { fd: sock.as_raw_fd(), events: POLLIN, revents: 0 },
            PollFd { fd: sig_fd.unwrap_or(-1), events: POLLIN, revents: 0 },
        ];
        let nfds = if sig_fd.is_some() { 2 } else { 1 };
        let rc = unsafe { sys::poll(pfds.as_mut_ptr(), nfds, -1) };
        if rc < 0 {
            if sys::last_errno() == EINTR {
                continue;
            }
            break;
        }
        if sig_fd.is_some() && (pfds[1].revents & POLLIN) != 0 {
            break;
        }
        if (pfds[0].revents & POLLIN) != 0 {
            match sock.recv_from(&mut rx_buf, false) {
                Ok((n, peer)) => {
                    if peer.sq_port == QRTR_PORT_CTRL {
                        continue;
                    }
                    let resp_len = dispatch_qmi(&registry, &rx_buf[..n], &mut tx_buf);
                    if resp_len > 0 {
                        let _ = sock.send_to(peer.sq_node, peer.sq_port, &tx_buf[..resp_len], false);
                    }
                }
                Err(EINTR | EAGAIN) => continue,
                Err(_) => break,
            }
        }
    }

    let _ = sock.del_service(SERVREG_LOC_SERVICE_ID, SERVREG_LOC_QRTR_INSTANCE);
    if let Some(sfd) = sig_fd {
        unsafe { sys::close(sfd) };
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use yasvara_qrtr::qmi::{find_tlv, read_result_tlv, QMI_ERR_NONE, QMI_RESULT_SUCCESS};

    #[test]
    fn test_jsn_parse_and_servreg_domain_query() {
        let jsn = br#"{
            "sr_version": {"major": 1, "minor": 1},
            "sr_domain": {
                "soc": "msm",
                "domain": "modem",
                "subdomain": "root_pd",
                "qmi_instance_id": 180
            },
            "sr_service": [
                {"provider": "tms", "service": "servreg", "service_data_valid": 0, "service_data": 0},
                {"provider": "gps", "service": "gnss", "service_data_valid": 1, "service_data": 7}
            ]
        }"#;

        let mut reg = DomainRegistry::new();
        assert!(parse_jsn_bytes(jsn, &mut reg));
        assert_eq!(reg.files_parsed, 1);
        assert_eq!(reg.services.len(), 2);

        // Build QMI GET_DOMAIN_LIST_REQ for "gps/gnss"
        let mut req_buf = [0u8; 64];
        let mut w = QmiWriter::new(&mut req_buf, QMI_CTL_REQ, 9, MSG_GET_DOMAIN_LIST_REQ).unwrap();
        assert!(w.put_tlv(TLV_SERVICE_NAME, b"gps/gnss\0"));
        let req_len = w.finish();

        let mut resp_buf = [0u8; 512];
        let resp_len = dispatch_qmi(&reg, &req_buf[..req_len], &mut resp_buf);
        let (hdr, payload) = QmiHeader::decode(&resp_buf[..resp_len]).unwrap();
        assert_eq!(hdr.txn_id, 9);
        assert_eq!(read_result_tlv(payload), Some((QMI_RESULT_SUCCESS, QMI_ERR_NONE)));
        assert_eq!(find_tlv(payload, TLV_TOTAL_DOMAINS), Some(&1u16.to_le_bytes()[..]));
        let list = find_tlv(payload, TLV_DOMAIN_LIST).unwrap();
        assert_eq!(list[0], 1); // 1 entry
        let name_len = list[1] as usize;
        assert_eq!(&list[2..2 + name_len], b"msm/modem/root_pd");
    }
}
