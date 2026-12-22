// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::io::RawFd;

use yasvara_qrtr::log::Logger;
use yasvara_qrtr::qmi::{
    find_tlv, read_result_tlv, QmiHeader, QmiWriter, QMI_CTL_IND, QMI_CTL_REQ, QMI_CTL_RESP,
};
use yasvara_qrtr::qrtr::{
    QrtrCtrlPkt, QrtrSocket, SockAddrQrtr, QRTR_PORT_CTRL, QRTR_TYPE_BYE, QRTR_TYPE_DEL_SERVER,
    QRTR_TYPE_NEW_SERVER,
};
use yasvara_qrtr::sys::{self, EAGAIN, EINTR, EWOULDBLOCK};

static LOG: Logger = Logger::new("yasvara-xtra");

const QMI_LOC_SERVICE_ID: u32 = 0x10;
const QMI_LOC_REG_EVENTS_REQ_V02: u16 = 0x0021;
const QMI_LOC_EVENT_INJECT_TIME_REQ_IND_V02: u16 = 0x0028;
const QMI_LOC_EVENT_INJECT_PREDICTED_ORBITS_REQ_IND_V02: u16 = 0x0029;
// SM8735+ modems reject legacy QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_REQ_V02 (0x0035)
// with QMI_ERR_NOT_SUPPORTED_V01 (0x005E); use QMI_LOC_INJECT_XTRA_DATA_REQ/IND_V02 (0x00A7).
const QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_V02: u16 = 0x00A7;
const QMI_LOC_INJECT_UTC_TIME_V02: u16 = 0x0038;

const EVENT_MASK_INJECT_TIME_REQ: u64 = 1u64 << 4;
const EVENT_MASK_INJECT_PREDICTED_ORBITS_REQ: u64 = 1u64 << 5;

const ORBITS_CHUNK_BYTES: usize = 1024;
const ORBITS_FORMAT_XTRA: u32 = 0;
const CHUNK_TIMEOUT_MS: u64 = 15_000;
pub const MAX_XTRA_PAYLOAD_BYTES: usize = 512 * 1024;

#[derive(Default)]
pub struct QmiLocEvents {
    pub service_online: bool,
    pub ssr_offline: bool,
    pub inject_time_requested: bool,
    pub inject_orbits_requested: bool,
    pub orbits_inject_done: bool,
    pub orbits_inject_ok: bool,
}

#[derive(Default)]
struct OrbitTxState {
    active: bool,
    payload: Vec<u8>,
    total_parts: u16,
    current_part: u16,
    last_chunk_mono_ms: u64,
}

impl OrbitTxState {
    fn reset(&mut self) {
        self.active = false;
        self.payload.clear();
        self.total_parts = 0;
        self.current_part = 0;
        self.last_chunk_mono_ms = 0;
    }
}

pub struct QmiLocClient {
    sock: QrtrSocket,
    service: Option<SockAddrQrtr>,
    events_registered: bool,
    next_txn_id: u16,
    orbit_tx: OrbitTxState,
    rx_buf: Vec<u8>,
}

impl QmiLocClient {
    pub fn init() -> Option<Self> {
        let sock = QrtrSocket::open(true).ok()?;
        let client = Self {
            sock,
            service: None,
            events_registered: false,
            next_txn_id: 1,
            orbit_tx: OrbitTxState::default(),
            rx_buf: vec![0u8; 4096],
        };
        let _ = client.send_service_lookup();
        LOG.info(&format!(
            "QmiLoc QRTR bound (node={} port={}); looking up service 0x10",
            client.sock.local_addr().sq_node,
            client.sock.local_addr().sq_port
        ));
        Some(client)
    }

    pub fn fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    pub fn is_connected(&self) -> bool {
        self.service.is_some()
    }

    pub fn is_injecting_orbits(&self) -> bool {
        self.orbit_tx.active
    }

    pub fn send_service_lookup(&self) -> bool {
        self.sock.new_lookup(QMI_LOC_SERVICE_ID, 0).is_ok()
    }

    fn next_txn(&mut self) -> u16 {
        let id = self.next_txn_id;
        self.next_txn_id = if self.next_txn_id == u16::MAX {
            1
        } else {
            self.next_txn_id + 1
        };
        id
    }

    fn send_qmi_buf(&self, pkt: &[u8]) -> bool {
        let Some(srv) = self.service else { return false };
        self.sock
            .send_to(srv.sq_node, srv.sq_port, pkt, true)
            .is_ok()
    }

    fn send_reg_events(&mut self) -> bool {
        let txn = self.next_txn();
        let mut buf = [0u8; 32];
        let Some(mut w) =
            QmiWriter::new(&mut buf, QMI_CTL_REQ, txn, QMI_LOC_REG_EVENTS_REQ_V02)
        else {
            return false;
        };
        w.put_u64(
            0x01,
            EVENT_MASK_INJECT_TIME_REQ | EVENT_MASK_INJECT_PREDICTED_ORBITS_REQ,
        );
        let n = w.finish();
        self.send_qmi_buf(&buf[..n])
    }

    pub fn inject_utc_time(&mut self, utc_ms: u64, unc_ms: u32) -> bool {
        if self.service.is_none() {
            return false;
        }
        let txn = self.next_txn();
        let mut buf = [0u8; 48];
        let Some(mut w) = QmiWriter::new(&mut buf, QMI_CTL_REQ, txn, QMI_LOC_INJECT_UTC_TIME_V02)
        else {
            return false;
        };
        w.put_u64(0x01, utc_ms);
        w.put_u32(0x02, unc_ms);
        let n = w.finish();
        LOG.info(&format!(
            "QmiLoc: injecting UTC time={} ms unc={} ms",
            utc_ms, unc_ms
        ));
        self.send_qmi_buf(&buf[..n])
    }

    pub fn start_orbits_injection(&mut self, payload: Vec<u8>) -> bool {
        if self.service.is_none()
            || payload.is_empty()
            || payload.len() > MAX_XTRA_PAYLOAD_BYTES
            || self.orbit_tx.active
        {
            return false;
        }
        let parts = (payload.len() + ORBITS_CHUNK_BYTES - 1) / ORBITS_CHUNK_BYTES;
        if parts == 0 || parts > u16::MAX as usize {
            return false;
        }
        self.orbit_tx = OrbitTxState {
            active: true,
            payload,
            total_parts: parts as u16,
            current_part: 1,
            last_chunk_mono_ms: sys::monotonic_ms(),
        };
        LOG.info(&format!(
            "QmiLoc: starting chunked XTRA3 injection ({} bytes, {} parts)",
            self.orbit_tx.payload.len(),
            self.orbit_tx.total_parts
        ));
        if !self.send_next_orbit_chunk() {
            self.orbit_tx.reset();
            return false;
        }
        true
    }

    fn send_next_orbit_chunk(&mut self) -> bool {
        if !self.orbit_tx.active || self.service.is_none() {
            return false;
        }
        let offset = (self.orbit_tx.current_part as usize - 1) * ORBITS_CHUNK_BYTES;
        if offset >= self.orbit_tx.payload.len() {
            return false;
        }
        let chunk_len = (self.orbit_tx.payload.len() - offset).min(ORBITS_CHUNK_BYTES) as u16;
        let mut part_blob = Vec::with_capacity(2 + chunk_len as usize);
        part_blob.extend_from_slice(&chunk_len.to_le_bytes());
        part_blob.extend_from_slice(&self.orbit_tx.payload[offset..offset + chunk_len as usize]);

        let total_size = self.orbit_tx.payload.len() as u32;
        let total_parts = self.orbit_tx.total_parts;
        let current_part = self.orbit_tx.current_part;
        let txn = self.next_txn();

        let mut buf = vec![0u8; 64 + part_blob.len()];
        let Some(mut w) = QmiWriter::new(
            &mut buf,
            QMI_CTL_REQ,
            txn,
            QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_V02,
        ) else {
            return false;
        };
        w.put_u32(0x01, total_size);
        w.put_u16(0x02, total_parts);
        w.put_u16(0x03, current_part);
        w.put_tlv(0x04, &part_blob);
        w.put_u32(0x10, ORBITS_FORMAT_XTRA);
        let n = w.finish();

        self.orbit_tx.last_chunk_mono_ms = sys::monotonic_ms();
        self.send_qmi_buf(&buf[..n])
    }

    pub fn check_injection_timeout(&mut self, now_mono_ms: u64) -> bool {
        if !self.orbit_tx.active {
            return false;
        }
        if now_mono_ms.saturating_sub(self.orbit_tx.last_chunk_mono_ms) >= CHUNK_TIMEOUT_MS {
            LOG.warn(&format!(
                "QmiLoc: orbit injection timed out at part {}/{}",
                self.orbit_tx.current_part, self.orbit_tx.total_parts
            ));
            self.orbit_tx.reset();
            return true;
        }
        false
    }

    fn handle_disconnect(&mut self, events: &mut QmiLocEvents) {
        let was_injecting = self.orbit_tx.active;
        self.service = None;
        self.events_registered = false;
        self.orbit_tx.reset();
        events.ssr_offline = true;
        if was_injecting {
            events.orbits_inject_done = true;
            events.orbits_inject_ok = false;
        }
    }

    fn handle_ctrl_pkt(&mut self, pkt: &[u8], events: &mut QmiLocEvents) {
        let Some(ctrl) = QrtrCtrlPkt::from_le_bytes(pkt) else {
            return;
        };
        if ctrl.cmd == QRTR_TYPE_NEW_SERVER && ctrl.arg0 == QMI_LOC_SERVICE_ID && ctrl.arg3 != 0 {
            self.service = Some(SockAddrQrtr::new(ctrl.arg2, ctrl.arg3));
            self.events_registered = false;
            self.orbit_tx.reset();
            LOG.info(&format!(
                "QmiLoc: QRTR NEW_SERVER node={} port={}",
                ctrl.arg2, ctrl.arg3
            ));
            self.send_reg_events();
            events.service_online = true;
        } else if ctrl.cmd == QRTR_TYPE_DEL_SERVER && ctrl.arg0 == QMI_LOC_SERVICE_ID {
            if let Some(srv) = self.service {
                if srv.sq_node == ctrl.arg2 && srv.sq_port == ctrl.arg3 {
                    LOG.warn("QmiLoc: QRTR DEL_SERVER (Modem SSR offline)");
                    self.handle_disconnect(events);
                }
            }
        } else if ctrl.cmd == QRTR_TYPE_BYE {
            if let Some(srv) = self.service {
                if srv.sq_node == ctrl.arg0 {
                    LOG.warn("QmiLoc: QRTR BYE (Modem SSR)");
                    self.handle_disconnect(events);
                }
            }
        }
    }

    fn handle_qmi_pkt(&mut self, pkt: &[u8], events: &mut QmiLocEvents) {
        let Some((hdr, payload)) = QmiHeader::decode(pkt) else {
            return;
        };
        if hdr.ctl_flag == QMI_CTL_RESP {
            let res = read_result_tlv(payload);
            if hdr.msg_id == QMI_LOC_REG_EVENTS_REQ_V02 {
                if matches!(res, Some((0, _))) {
                    self.events_registered = true;
                    LOG.info("QmiLoc: event registration succeeded");
                }
            } else if hdr.msg_id == QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_V02 {
                if let Some((r, err)) = res {
                    if r != 0 && self.orbit_tx.active {
                        LOG.warn(&format!(
                            "QmiLoc: orbit chunk {}/{} RESP failed (result={} err=0x{:04x})",
                            self.orbit_tx.current_part, self.orbit_tx.total_parts, r, err
                        ));
                        self.orbit_tx.reset();
                        events.orbits_inject_done = true;
                        events.orbits_inject_ok = false;
                    }
                }
            }
        } else if hdr.ctl_flag == QMI_CTL_IND {
            match hdr.msg_id {
                QMI_LOC_EVENT_INJECT_TIME_REQ_IND_V02 => {
                    events.inject_time_requested = true;
                }
                QMI_LOC_EVENT_INJECT_PREDICTED_ORBITS_REQ_IND_V02 => {
                    events.inject_orbits_requested = true;
                }
                QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_V02 => {
                    if !self.orbit_tx.active {
                        return;
                    }
                    let status = find_tlv(payload, 0x01)
                        .filter(|v| v.len() >= 4)
                        .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
                        .unwrap_or(1);
                    if status != 0 {
                        LOG.warn(&format!(
                            "QmiLoc: orbit chunk {}/{} IND failed (status={})",
                            self.orbit_tx.current_part, self.orbit_tx.total_parts, status
                        ));
                        self.orbit_tx.reset();
                        events.orbits_inject_done = true;
                        events.orbits_inject_ok = false;
                        return;
                    }
                    if self.orbit_tx.current_part >= self.orbit_tx.total_parts {
                        LOG.info(&format!(
                            "QmiLoc: XTRA3 injection complete ({} parts, {} bytes)",
                            self.orbit_tx.total_parts,
                            self.orbit_tx.payload.len()
                        ));
                        self.orbit_tx.reset();
                        events.orbits_inject_done = true;
                        events.orbits_inject_ok = true;
                        return;
                    }
                    self.orbit_tx.current_part += 1;
                    if !self.send_next_orbit_chunk() {
                        self.orbit_tx.reset();
                        events.orbits_inject_done = true;
                        events.orbits_inject_ok = false;
                    }
                }
                _ => {}
            }
        }
    }

    pub fn handle_readable(&mut self) -> QmiLocEvents {
        let mut events = QmiLocEvents::default();
        loop {
            match self.sock.recv_from(&mut self.rx_buf, true) {
                Ok((n, src)) if n > 0 => {
                    let pkt = self.rx_buf[..n].to_vec();
                    if src.sq_port == QRTR_PORT_CTRL {
                        self.handle_ctrl_pkt(&pkt, &mut events);
                    } else if let Some(srv) = self.service {
                        if src.sq_node == srv.sq_node && src.sq_port == srv.sq_port {
                            self.handle_qmi_pkt(&pkt, &mut events);
                        }
                    }
                }
                Ok(_) => break,
                Err(e) if e == EAGAIN || e == EWOULDBLOCK => break,
                Err(e) if e == EINTR => continue,
                Err(_) => break,
            }
        }
        events
    }
}
