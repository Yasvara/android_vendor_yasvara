// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CString};
use std::fs;
use std::mem;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::ptr;

use yasvara_qrtr::log::Logger;
use yasvara_qrtr::sys::{
    self, OwnedFd, PollFd, TimeVal, EINTR, MSG_NOSIGNAL, POLLIN, POLLOUT, SOCK_CLOEXEC,
    SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM, SOL_SOCKET, SO_RCVTIMEO, SO_SNDTIMEO,
};

#[cfg(target_os = "android")]
use crate::hal_ipc::NETWORK_UNSPECIFIED;
use crate::qmi_loc::MAX_XTRA_PAYLOAD_BYTES;
use crate::state::Config;

static LOG: Logger = Logger::new("yasvara-xtra");

const DEFAULT_CA_CONSCRYPT: &str = "/apex/com.android.conscrypt/cacerts";
const DEFAULT_CA_SYSTEM: &str = "/system/etc/security/cacerts";
const VENDOR_XTRA_CERT: &str = "/vendor/etc/xtra_root_cert.pem";

const MIN_XTRA_PAYLOAD_BYTES: usize = 64;
const NTP_EPOCH_OFFSET_SEC: u64 = 2_208_988_800;
const SNTP_TIMEOUT_MS: c_int = 3000;
const HTTP_CONNECT_TIMEOUT_MS: c_int = 8000;
const HTTP_IO_TIMEOUT_MS: u64 = 10_000;
const MAX_HTTP_REDIRECTS: usize = 2;

const AF_UNSPEC: c_int = 0;
const EINPROGRESS: c_int = 115;
const SO_ERROR: c_int = 4;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const O_NONBLOCK: c_int = 0o0004000;

const TLS1_2_VERSION: u16 = 0x0303;
const SSL_VERIFY_PEER: c_int = 0x01;
const X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS: c_uint = 0x04;

#[repr(C)]
struct AddrInfo {
    ai_flags: c_int,
    ai_family: c_int,
    ai_socktype: c_int,
    ai_protocol: c_int,
    ai_addrlen: u32,
    #[cfg(target_os = "android")]
    ai_canonname: *mut c_char,
    ai_addr: *mut c_void,
    #[cfg(not(target_os = "android"))]
    ai_canonname: *mut c_char,
    ai_next: *mut AddrInfo,
}

enum SslMethod {}
enum SslCtx {}
enum Ssl {}
enum X509VerifyParam {}

extern "C" {
    fn getaddrinfo(
        node: *const c_char,
        service: *const c_char,
        hints: *const AddrInfo,
        res: *mut *mut AddrInfo,
    ) -> c_int;
    fn freeaddrinfo(res: *mut AddrInfo);
    fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;

    #[cfg(target_os = "android")]
    fn android_setsocknetwork(network: u64, fd: c_int) -> c_int;

    fn TLS_client_method() -> *const SslMethod;
    fn SSL_CTX_new(method: *const SslMethod) -> *mut SslCtx;
    fn SSL_CTX_free(ctx: *mut SslCtx);
    fn SSL_CTX_set_min_proto_version(ctx: *mut SslCtx, version: u16) -> c_int;
    fn SSL_CTX_set_verify(ctx: *mut SslCtx, mode: c_int, cb: *const c_void);
    fn SSL_CTX_load_verify_locations(
        ctx: *mut SslCtx,
        ca_file: *const c_char,
        ca_path: *const c_char,
    ) -> c_int;
    fn SSL_new(ctx: *mut SslCtx) -> *mut Ssl;
    fn SSL_free(ssl: *mut Ssl);
    fn SSL_shutdown(ssl: *mut Ssl) -> c_int;
    fn SSL_set_fd(ssl: *mut Ssl, fd: c_int) -> c_int;
    fn SSL_set_tlsext_host_name(ssl: *mut Ssl, name: *const c_char) -> c_int;
    fn SSL_get0_param(ssl: *mut Ssl) -> *mut X509VerifyParam;
    fn X509_VERIFY_PARAM_set_hostflags(param: *mut X509VerifyParam, flags: c_uint);
    fn X509_VERIFY_PARAM_set1_host(
        param: *mut X509VerifyParam,
        name: *const c_char,
        namelen: usize,
    ) -> c_int;
    fn SSL_connect(ssl: *mut Ssl) -> c_int;
    fn SSL_write(ssl: *mut Ssl, buf: *const c_void, num: c_int) -> c_int;
    fn SSL_read(ssl: *mut Ssl, buf: *mut c_void, num: c_int) -> c_int;
    fn ERR_get_error() -> c_ulong;
}

pub struct SntpResult {
    pub ok: bool,
    pub utc_ms: u64,
    pub uncertainty_ms: u32,
}

impl Default for SntpResult {
    fn default() -> Self {
        Self {
            ok: false,
            utc_ms: 0,
            uncertainty_ms: 0,
        }
    }
}

pub struct XtraFetchResult {
    pub ok: bool,
    pub payload: Vec<u8>,
    pub download_interval_sec: u32,
    pub server_url: String,
}

impl Default for XtraFetchResult {
    fn default() -> Self {
        Self {
            ok: false,
            payload: Vec::new(),
            download_interval_sec: 0,
            server_url: String::new(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub use_tls: bool,
    pub host: String,
    pub port: String,
    pub path: String,
}

pub fn parse_url(url: &str) -> Option<ParsedUrl> {
    let (use_tls, default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, "443", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, "80", r)
    } else {
        return None;
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() {
        return None;
    }

    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let rb = stripped.find(']')?;
        let h = &stripped[..rb];
        let rem = &stripped[rb + 1..];
        let p = if let Some(p_str) = rem.strip_prefix(':') {
            p_str
        } else {
            default_port
        };
        (h.to_owned(), p.to_owned())
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_owned(), p.to_owned())
    } else {
        (authority.to_owned(), default_port.to_owned())
    };

    if host.is_empty() || port.is_empty() {
        return None;
    }
    Some(ParsedUrl {
        use_tls,
        host,
        port,
        path,
    })
}

pub fn ntp_timestamp_to_utc_ms(ts: &[u8]) -> i64 {
    if ts.len() < 8 {
        return 0;
    }
    let sec = u32::from_be_bytes([ts[0], ts[1], ts[2], ts[3]]) as u64;
    let frac = u32::from_be_bytes([ts[4], ts[5], ts[6], ts[7]]) as u64;
    if sec < NTP_EPOCH_OFFSET_SEC {
        return 0;
    }
    let unix_sec = sec - NTP_EPOCH_OFFSET_SEC;
    let ms = (frac * 1000) >> 32;
    (unix_sec * 1000 + ms) as i64
}

pub fn utc_ms_to_ntp_timestamp(utc_ms: i64, out: &mut [u8]) {
    let unix_sec = if utc_ms > 0 { (utc_ms / 1000) as u64 } else { 0 };
    let rem_ms = if utc_ms > 0 { (utc_ms % 1000) as u64 } else { 0 };
    let ntp_sec = (unix_sec + NTP_EPOCH_OFFSET_SEC) as u32;
    let ntp_frac = ((rem_ms << 32) / 1000) as u32;
    out[0..4].copy_from_slice(&ntp_sec.to_be_bytes());
    out[4..8].copy_from_slice(&ntp_frac.to_be_bytes());
}

pub fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let crlf_rel = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&raw[pos..pos + crlf_rel]).ok()?;
        let hex_part = line.split(';').next()?.trim();
        let chunk_sz = usize::from_str_radix(hex_part, 16).ok()?;
        pos += crlf_rel + 2;
        if chunk_sz == 0 {
            return Some(out);
        }
        let end = pos.checked_add(chunk_sz)?;
        if end.checked_add(2)? > raw.len() || out.len().checked_add(chunk_sz)? > MAX_XTRA_PAYLOAD_BYTES {
            return None;
        }
        out.extend_from_slice(&raw[pos..end]);
        if &raw[end..end + 2] != b"\r\n" {
            return None;
        }
        pos = end + 2;
    }
    None
}

fn bind_socket_network(fd: RawFd, net_handle: u64) {
    #[cfg(target_os = "android")]
    {
        if net_handle != NETWORK_UNSPECIFIED {
            unsafe {
                let _ = android_setsocknetwork(net_handle, fd);
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (fd, net_handle);
    }
}

fn dir_has_entries(path: &str) -> bool {
    let Ok(rd) = fs::read_dir(path) else {
        return false;
    };
    rd.flatten()
        .any(|e| !e.file_name().to_string_lossy().starts_with('.'))
}

fn resolve_ca_dir(configured: &str) -> Option<&str> {
    if !configured.is_empty() && dir_has_entries(configured) {
        return Some(configured);
    }
    if dir_has_entries(DEFAULT_CA_CONSCRYPT) {
        return Some(DEFAULT_CA_CONSCRYPT);
    }
    if dir_has_entries(DEFAULT_CA_SYSTEM) {
        return Some(DEFAULT_CA_SYSTEM);
    }
    None
}

fn connect_tcp_timeout(host: &str, port: &str, net_handle: u64) -> Option<OwnedFd> {
    let c_host = CString::new(host).ok()?;
    let c_port = CString::new(port).ok()?;
    let mut hints: AddrInfo = unsafe { mem::zeroed() };
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    let mut res: *mut AddrInfo = ptr::null_mut();
    if unsafe { getaddrinfo(c_host.as_ptr(), c_port.as_ptr(), &hints, &mut res) } != 0
        || res.is_null()
    {
        return None;
    }

    let mut connected: Option<OwnedFd> = None;
    let mut cur = res;
    while !cur.is_null() {
        let ai = unsafe { &*cur };
        let raw = unsafe {
            sys::socket(
                ai.ai_family,
                ai.ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                ai.ai_protocol,
            )
        };
        if let Some(fd) = OwnedFd::from_raw(raw) {
            bind_socket_network(fd.as_raw(), net_handle);
            let rc = unsafe { sys::connect(fd.as_raw(), ai.ai_addr, ai.ai_addrlen) };
            if rc == 0 {
                connected = Some(fd);
                break;
            }
            if sys::last_errno() == EINPROGRESS {
                let mut pfd = PollFd {
                    fd: fd.as_raw(),
                    events: POLLOUT,
                    revents: 0,
                };
                let prc = unsafe { sys::poll(&mut pfd, 1, HTTP_CONNECT_TIMEOUT_MS) };
                if prc > 0 && (pfd.revents & POLLOUT) != 0 {
                    let mut so_err: c_int = 0;
                    let mut slen = mem::size_of::<c_int>() as u32;
                    let ok = unsafe {
                        getsockopt(
                            fd.as_raw(),
                            SOL_SOCKET,
                            SO_ERROR,
                            (&mut so_err as *mut c_int).cast(),
                            &mut slen,
                        ) == 0
                            && so_err == 0
                    };
                    if ok {
                        connected = Some(fd);
                        break;
                    }
                }
            }
        }
        cur = ai.ai_next;
    }
    unsafe { freeaddrinfo(res) };

    if let Some(ref fd) = connected {
        unsafe {
            let flags = fcntl(fd.as_raw(), F_GETFL, 0);
            if flags >= 0 {
                let _ = fcntl(fd.as_raw(), F_SETFL, flags & !O_NONBLOCK);
            }
            let tv = TimeVal {
                tv_sec: (HTTP_IO_TIMEOUT_MS / 1000) as _,
                tv_usec: ((HTTP_IO_TIMEOUT_MS % 1000) * 1000) as _,
            };
            let _ = sys::setsockopt(
                fd.as_raw(),
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&tv as *const TimeVal).cast(),
                mem::size_of::<TimeVal>() as u32,
            );
            let _ = sys::setsockopt(
                fd.as_raw(),
                SOL_SOCKET,
                SO_SNDTIMEO,
                (&tv as *const TimeVal).cast(),
                mem::size_of::<TimeVal>() as u32,
            );
        }
    }
    connected
}

struct Transport {
    fd: OwnedFd,
    ctx: *mut SslCtx,
    ssl: *mut Ssl,
}

impl Transport {
    fn write_all(&self, data: &[u8]) -> bool {
        let mut sent = 0usize;
        while sent < data.len() {
            let rc = if !self.ssl.is_null() {
                unsafe {
                    SSL_write(
                        self.ssl,
                        data[sent..].as_ptr().cast(),
                        (data.len() - sent) as c_int,
                    ) as isize
                }
            } else {
                unsafe {
                    sys::send(
                        self.fd.as_raw(),
                        data[sent..].as_ptr().cast(),
                        data.len() - sent,
                        MSG_NOSIGNAL,
                    )
                }
            };
            if rc <= 0 {
                if self.ssl.is_null() && sys::last_errno() == EINTR {
                    continue;
                }
                return false;
            }
            sent += rc as usize;
        }
        true
    }

    fn read_some(&self, buf: &mut [u8]) -> isize {
        loop {
            if !self.ssl.is_null() {
                return unsafe { SSL_read(self.ssl, buf.as_mut_ptr().cast(), buf.len() as c_int) }
                    as isize;
            }
            let rc = unsafe { sys::recv(self.fd.as_raw(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if rc < 0 && sys::last_errno() == EINTR {
                continue;
            }
            return rc;
        }
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        unsafe {
            if !self.ssl.is_null() {
                SSL_shutdown(self.ssl);
                SSL_free(self.ssl);
            }
            if !self.ctx.is_null() {
                SSL_CTX_free(self.ctx);
            }
        }
    }
}

fn fetch_single_url(initial_url: &str, cfg: &Config, net_handle: u64) -> XtraFetchResult {
    let mut current_url = initial_url.to_owned();

    for hop in 0..=MAX_HTTP_REDIRECTS {
        let Some(parsed) = parse_url(&current_url) else {
            return XtraFetchResult::default();
        };
        let Some(fd) = connect_tcp_timeout(&parsed.host, &parsed.port, net_handle) else {
            return XtraFetchResult::default();
        };

        let mut tr = Transport {
            fd,
            ctx: ptr::null_mut(),
            ssl: ptr::null_mut(),
        };

        if parsed.use_tls {
            unsafe {
                tr.ctx = SSL_CTX_new(TLS_client_method());
                if tr.ctx.is_null() {
                    return XtraFetchResult::default();
                }
                SSL_CTX_set_min_proto_version(tr.ctx, TLS1_2_VERSION);
                SSL_CTX_set_verify(tr.ctx, SSL_VERIFY_PEER, ptr::null());

                let ca_dir = resolve_ca_dir(&cfg.ca_path).and_then(|s| CString::new(s).ok());
                let ca_file = if Path::new(VENDOR_XTRA_CERT).is_file() {
                    CString::new(VENDOR_XTRA_CERT).ok()
                } else {
                    None
                };
                if ca_dir.is_none() && ca_file.is_none() {
                    LOG.error("NetFetch: no CA store available");
                    return XtraFetchResult::default();
                }
                if SSL_CTX_load_verify_locations(
                    tr.ctx,
                    ca_file.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                    ca_dir.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                ) != 1
                {
                    return XtraFetchResult::default();
                }

                tr.ssl = SSL_new(tr.ctx);
                if tr.ssl.is_null() {
                    return XtraFetchResult::default();
                }
                SSL_set_fd(tr.ssl, tr.fd.as_raw());
                let Ok(c_host) = CString::new(parsed.host.as_str()) else {
                    return XtraFetchResult::default();
                };
                SSL_set_tlsext_host_name(tr.ssl, c_host.as_ptr());
                let param = SSL_get0_param(tr.ssl);
                X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
                if X509_VERIFY_PARAM_set1_host(param, c_host.as_ptr(), parsed.host.len()) != 1 {
                    return XtraFetchResult::default();
                }
                if SSL_connect(tr.ssl) != 1 {
                    LOG.warn(&format!(
                        "NetFetch: TLS handshake failed for {} (err=0x{:x})",
                        parsed.host,
                        ERR_get_error()
                    ));
                    return XtraFetchResult::default();
                }
            }
        }

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: YasvaraXTRA/1.0\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n",
            parsed.path, parsed.host
        );
        if !tr.write_all(req.as_bytes()) {
            return XtraFetchResult::default();
        }

        let mut raw = Vec::with_capacity(65536);
        let mut chunk = [0u8; 4096];
        let max_raw = MAX_XTRA_PAYLOAD_BYTES + 16384;
        loop {
            let n = tr.read_some(&mut chunk);
            if n > 0 {
                if raw.len() + (n as usize) > max_raw {
                    return XtraFetchResult::default();
                }
                raw.extend_from_slice(&chunk[..n as usize]);
            } else if n == 0 {
                break;
            } else {
                return XtraFetchResult::default();
            }
        }

        let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return XtraFetchResult::default();
        };
        let Ok(hdr_block) = std::str::from_utf8(&raw[..hdr_end]) else {
            return XtraFetchResult::default();
        };
        let mut lines = hdr_block.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let http_status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        let mut chunked = false;
        let mut content_length: Option<usize> = None;
        let mut xtra_di_sec = 0u32;
        let mut location: Option<String> = None;

        for line in lines {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().ok();
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                if val.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            } else if key.eq_ignore_ascii_case("x-amz-meta-xtra-di") {
                if let Ok(hours) = val.parse::<u32>() {
                    if (1..=168).contains(&hours) {
                        xtra_di_sec = hours * 3600;
                    }
                }
            } else if key.eq_ignore_ascii_case("location") {
                location = Some(val.to_owned());
            }
        }

        if matches!(http_status, 301 | 302 | 307 | 308) && hop < MAX_HTTP_REDIRECTS {
            if let Some(loc) = location {
                current_url = loc;
                continue;
            }
        }
        if http_status != 200 {
            return XtraFetchResult::default();
        }

        let mut body = raw[hdr_end + 4..].to_vec();
        if chunked {
            let Some(decoded) = decode_chunked_body(&body) else {
                return XtraFetchResult::default();
            };
            body = decoded;
        } else if let Some(cl) = content_length {
            if cl < body.len() {
                body.truncate(cl);
            }
        }

        if body.len() < MIN_XTRA_PAYLOAD_BYTES || body.len() > MAX_XTRA_PAYLOAD_BYTES {
            return XtraFetchResult::default();
        }

        LOG.info(&format!(
            "NetFetch: downloaded {} bytes from {} (xtra_di={}s)",
            body.len(),
            current_url,
            xtra_di_sec
        ));
        return XtraFetchResult {
            ok: true,
            payload: body,
            download_interval_sec: xtra_di_sec,
            server_url: current_url,
        };
    }

    XtraFetchResult::default()
}

pub fn fetch_sntp_time(cfg: &Config, net_handle: u64) -> SntpResult {
    for server in &cfg.ntp_servers {
        let Ok(c_srv) = CString::new(server.as_str()) else {
            continue;
        };
        let Ok(c_port) = CString::new("123") else {
            continue;
        };
        let mut hints: AddrInfo = unsafe { mem::zeroed() };
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;

        let mut res: *mut AddrInfo = ptr::null_mut();
        if unsafe { getaddrinfo(c_srv.as_ptr(), c_port.as_ptr(), &hints, &mut res) } != 0
            || res.is_null()
        {
            continue;
        }

        let mut out = SntpResult::default();
        let mut cur = res;
        while !cur.is_null() && !out.ok {
            let ai = unsafe { &*cur };
            let raw = unsafe { sys::socket(ai.ai_family, ai.ai_socktype | SOCK_CLOEXEC, ai.ai_protocol) };
            if let Some(fd) = OwnedFd::from_raw(raw) {
                bind_socket_network(fd.as_raw(), net_handle);
                let mut req = [0u8; 48];
                req[0] = 0x23; // LI=0, VN=4, Mode=3
                let t1_utc = sys::realtime_ms();
                let t1_mono = sys::monotonic_ms() as i64;
                utc_ms_to_ntp_timestamp(t1_utc, &mut req[40..48]);

                let sent = unsafe {
                    sys::sendto(
                        fd.as_raw(),
                        req.as_ptr().cast(),
                        req.len(),
                        0,
                        ai.ai_addr,
                        ai.ai_addrlen,
                    )
                };
                if sent == req.len() as isize {
                    let mut pfd = PollFd {
                        fd: fd.as_raw(),
                        events: POLLIN,
                        revents: 0,
                    };
                    if unsafe { sys::poll(&mut pfd, 1, SNTP_TIMEOUT_MS) } > 0
                        && (pfd.revents & POLLIN) != 0
                    {
                        let mut resp = [0u8; 48];
                        let recvd = unsafe {
                            sys::recv(fd.as_raw(), resp.as_mut_ptr().cast(), resp.len(), 0)
                        };
                        let t4_mono = sys::monotonic_ms() as i64;
                        if recvd >= 48 {
                            let li = (resp[0] >> 6) & 0x03;
                            let mode = resp[0] & 0x07;
                            let stratum = resp[1];
                            if li != 3 && (mode == 4 || mode == 5) && (1..=15).contains(&stratum) {
                                let t2 = ntp_timestamp_to_utc_ms(&resp[32..40]);
                                let t3 = ntp_timestamp_to_utc_ms(&resp[40..48]);
                                if t2 > 0 && t3 > 0 {
                                    let rtt = (t4_mono - t1_mono).max(0);
                                    let t4_utc = t1_utc + rtt;
                                    let srv_proc = (t3 - t2).max(0);
                                    let delay = (rtt - srv_proc).max(0);
                                    let offset = ((t2 - t1_utc) + (t3 - t4_utc)) / 2;
                                    let corrected = (t4_utc + offset).max(0) as u64;
                                    let rd_raw =
                                        u32::from_be_bytes([resp[8], resp[9], resp[10], resp[11]])
                                            as u64;
                                    let rd_ms = ((rd_raw * 1000) >> 16) as u32;
                                    let unc = ((delay / 2) as u32).saturating_add(rd_ms).max(10);
                                    LOG.info(&format!(
                                        "SNTP: synced from {} (utc={} ms unc={} ms rtt={} ms)",
                                        server, corrected, unc, rtt
                                    ));
                                    out = SntpResult {
                                        ok: true,
                                        utc_ms: corrected,
                                        uncertainty_ms: unc,
                                    };
                                }
                            }
                        }
                    }
                }
            }
            cur = ai.ai_next;
        }
        unsafe { freeaddrinfo(res) };
        if out.ok {
            return out;
        }
    }
    SntpResult::default()
}

pub fn fetch_xtra3_payload(cfg: &Config, net_handle: u64) -> XtraFetchResult {
    for url in &cfg.xtra_servers {
        let res = fetch_single_url(url, cfg, net_handle);
        if res.ok {
            return res;
        }
    }
    XtraFetchResult::default()
}
