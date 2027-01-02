// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust QMI `SNS_CLIENT_SVC` (`0x0190`, v1, inst 0) transport over Linux `AF_QIPCRTR` (`42`).
//!
//! Implements exact Qualcomm `QMI_IDL_FLAGS_SZ_IS_16` framing:
//! - `0x0020` `SNS_CLIENT_REQ_V01` TLV `0x01` has a mandatory 2-byte LE inner length prefix.
//! - `0x0020` `SNS_CLIENT_REQ_V01` TLV `0x10` sets `use_jumbo_report = 1` when requested.
//! - `0x0021` `SNS_CLIENT_REPORT_IND_V01` & `0x0022` `SNS_CLIENT_JUMBO_REPORT_IND_V01`
//!   TLV `0x02` carry the same 2-byte LE inner length prefix before `sns_client_event_msg`.
//! - Uses zero-poll event-driven `QRTR_TYPE_NEW_LOOKUP` / `NEW_SERVER` / `DEL_SERVER`
//!   for instant ADSP discovery (~1 ms) and instantaneous SSR detection.

use crate::pb::{self, PbError, SensorUid};
use crate::sys::{self, EventFd, OwnedFd, PollFd};
use std::ffi::c_void;
use std::mem;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU16, Ordering};

// QRTR constants
pub const QRTR_NODE_BCAST: u32 = 0xFFFF_FFFF;
pub const QRTR_PORT_CTRL: u32 = 0xFFFF_FFFE;

pub const QRTR_TYPE_DATA: u32 = 1;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_SERVER: u32 = 5;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;
pub const QRTR_TYPE_DEL_LOOKUP: u32 = 11;
pub const QRTR_CTRL_PKT_SIZE: usize = 20;

// QMI `SNS_CLIENT_SVC` constants
pub const SNS_CLIENT_SVC_ID: u32 = 0x0190; // 400
pub const SNS_CLIENT_SVC_VER: u32 = 1;
pub const SNS_CLIENT_SVC_INST: u32 = 0;

pub const QMI_CTL_REQ: u8 = 0x00;
pub const QMI_CTL_RESP: u8 = 0x02;
pub const QMI_CTL_IND: u8 = 0x04;
pub const QMI_HDR_LEN: usize = 7;
pub const QMI_TLV_HDR_LEN: usize = 3;

pub const QMI_SNS_CLIENT_GET_SUPPORTED_MSGS: u16 = 0x001E;
pub const QMI_SNS_CLIENT_REQ: u16 = 0x0020;
pub const QMI_SNS_CLIENT_REPORT_IND: u16 = 0x0021;
pub const QMI_SNS_CLIENT_JUMBO_REPORT_IND: u16 = 0x0022;

pub const TLV_REQ_PAYLOAD: u8 = 0x01;
pub const TLV_REQ_USE_JUMBO: u8 = 0x10;

pub const TLV_RESP_RESULT: u8 = 0x02;
pub const TLV_RESP_CLIENT_ID: u8 = 0x10;
pub const TLV_RESP_SNS_ERROR: u8 = 0x11;

pub const TLV_IND_CLIENT_ID: u8 = 0x01;
pub const TLV_IND_PAYLOAD: u8 = 0x02;

pub const SNS_CLIENT_REQ_MAX_PAYLOAD: usize = 1000;
pub const SNS_CLIENT_IND_MAX_PAYLOAD: usize = 1000;
pub const SNS_CLIENT_JUMBO_IND_MAX_PAYLOAD: usize = 10_240;

/// Receive buffer size comfortably holding max `SNS_CLIENT_JUMBO_REPORT_IND_V01` (10,263 B).
pub const QRTR_RECV_BUF_SIZE: usize = 12_288;
/// Socket `SO_RCVBUF` size (256 KiB) to absorb bursty IMU/jumbo indications without drops.
pub const QRTR_SO_RCVBUF_BYTES: i32 = 262_144;

/// Exact Linux `struct sockaddr_qrtr` layout (12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockAddrQrtr {
    pub sq_family: u16,
    pub sq_node: u32,
    pub sq_port: u32,
}

impl SockAddrQrtr {
    #[inline]
    pub const fn new(node: u32, port: u32) -> Self {
        Self {
            sq_family: sys::AF_QIPCRTR as u16,
            sq_node: node,
            sq_port: port,
        }
    }
}

/// Discovered ADSP `SNS_CLIENT_SVC` QRTR endpoint `(node, port)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QrtrEndpoint {
    pub node: u32,
    pub port: u32,
}

/// Decoded 20-byte `struct qrtr_ctrl_pkt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QrtrCtrlPkt {
    pub cmd: u32,
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

impl QrtrCtrlPkt {
    #[inline]
    pub const fn lookup(cmd: u32, service: u32, instance: u32) -> Self {
        Self {
            cmd,
            service,
            instance,
            node: 0,
            port: 0,
        }
    }

    #[inline]
    pub fn to_le_bytes(self) -> [u8; QRTR_CTRL_PKT_SIZE] {
        let mut b = [0u8; QRTR_CTRL_PKT_SIZE];
        b[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        b[4..8].copy_from_slice(&self.service.to_le_bytes());
        b[8..12].copy_from_slice(&self.instance.to_le_bytes());
        b[12..16].copy_from_slice(&self.node.to_le_bytes());
        b[16..20].copy_from_slice(&self.port.to_le_bytes());
        b
    }

    #[inline]
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < QRTR_CTRL_PKT_SIZE {
            return None;
        }
        Some(Self {
            cmd: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            service: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            instance: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            node: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            port: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
        })
    }
}

/// Safe RAII `AF_QIPCRTR` datagram socket.
pub struct QrtrSocket {
    fd: OwnedFd,
    local: SockAddrQrtr,
    txn_counter: AtomicU16,
}

impl QrtrSocket {
    pub fn open(nonblock: bool) -> Result<Self, i32> {
        let mut flags = sys::SOCK_DGRAM | sys::SOCK_CLOEXEC;
        if nonblock {
            flags |= sys::SOCK_NONBLOCK;
        }
        // SAFETY: creating an AF_QIPCRTR datagram socket.
        let raw = unsafe { sys::socket(sys::AF_QIPCRTR, flags, 0) };
        let Some(fd) = OwnedFd::from_raw(raw) else {
            return Err(sys::last_errno());
        };
        let local = Self::query_local(fd.as_raw()).unwrap_or_default();
        let sock = Self {
            fd,
            local,
            txn_counter: AtomicU16::new(1),
        };
        sock.set_rcvbuf(QRTR_SO_RCVBUF_BYTES);
        Ok(sock)
    }

    fn query_local(fd: RawFd) -> Option<SockAddrQrtr> {
        let mut addr = SockAddrQrtr::default();
        let mut len = mem::size_of::<SockAddrQrtr>() as u32;
        // SAFETY: `addr` is valid `SockAddrQrtr` and `len` is its exact byte length.
        let rc = unsafe {
            sys::getsockname(
                fd,
                (&mut addr as *mut SockAddrQrtr).cast::<c_void>(),
                &mut len,
            )
        };
        if rc == 0 {
            Some(addr)
        } else {
            None
        }
    }

    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw()
    }

    #[inline]
    pub fn local_addr(&self) -> SockAddrQrtr {
        self.local
    }

    /// Allocates the next non-zero QMI transaction ID for this socket.
    #[inline]
    pub fn next_txn_id(&self) -> u16 {
        loop {
            let cur = self.txn_counter.fetch_add(1, Ordering::Relaxed);
            if cur != 0 {
                return cur;
            }
        }
    }

    /// Raises `SO_RCVBUF` (never `SO_RCVBUFFORCE` to avoid `CAP_NET_ADMIN` SELinux denials).
    pub fn set_rcvbuf(&self, bytes: i32) {
        // SAFETY: valid `SO_RCVBUF` integer option.
        unsafe {
            let _ = sys::setsockopt(
                self.fd.as_raw(),
                sys::SOL_SOCKET,
                sys::SO_RCVBUF,
                (&bytes as *const i32).cast(),
                mem::size_of::<i32>() as u32,
            );
        }
    }

    pub fn send_to(
        &self,
        node: u32,
        port: u32,
        payload: &[u8],
        dontwait: bool,
    ) -> Result<usize, i32> {
        let dst = SockAddrQrtr::new(node, port);
        let flags = if dontwait { sys::MSG_DONTWAIT } else { 0 };
        let mut retries = 0u32;
        loop {
            // SAFETY: `payload` and `dst` are valid buffers for `sendto`.
            let rc = unsafe {
                sys::sendto(
                    self.fd.as_raw(),
                    payload.as_ptr().cast(),
                    payload.len(),
                    flags,
                    (&dst as *const SockAddrQrtr).cast(),
                    mem::size_of::<SockAddrQrtr>() as u32,
                )
            };
            if rc >= 0 {
                return Ok(rc as usize);
            }
            let err = sys::last_errno();
            if !dontwait && err == sys::EINTR {
                continue;
            }
            // Linux QRTR enforces `QRTR_TX_FLOW_HIGH = 10` per peer port; on `SOCK_NONBLOCK`
            // sockets the 11th burst `sendto()` returns `EAGAIN` until `QRTR_TYPE_RESUME_TX`
            // arrives. Wait for `POLLOUT` and retry instead of silently dropping requests.
            if !dontwait && err == sys::EAGAIN && retries < 200 {
                retries += 1;
                let mut pfd = PollFd {
                    fd: self.fd.as_raw(),
                    events: sys::POLLOUT,
                    revents: 0,
                };
                // SAFETY: `pfd` is a valid single-element PollFd.
                let prc = unsafe { sys::poll(&mut pfd, 1, 10) };
                if prc < 0 && sys::last_errno() != sys::EINTR {
                    return Err(sys::last_errno());
                }
                continue;
            }
            return Err(err);
        }
    }

    pub fn recv_from(&self, buf: &mut [u8], dontwait: bool) -> Result<(usize, SockAddrQrtr), i32> {
        let mut from = SockAddrQrtr::default();
        let mut sl = mem::size_of::<SockAddrQrtr>() as u32;
        let flags = if dontwait { sys::MSG_DONTWAIT } else { 0 };
        // SAFETY: `buf` and `from` are writable buffers with matching sizes.
        let rc = unsafe {
            sys::recvfrom(
                self.fd.as_raw(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                flags,
                (&mut from as *mut SockAddrQrtr).cast(),
                &mut sl,
            )
        };
        if rc < 0 {
            Err(sys::last_errno())
        } else {
            Ok((rc as usize, from))
        }
    }

    /// Registers a persistent `QRTR_TYPE_NEW_LOOKUP` subscription with `qrtr-ns`.
    pub fn new_lookup(&self, service: u32, instance: u32) -> Result<(), i32> {
        let pkt = QrtrCtrlPkt::lookup(QRTR_TYPE_NEW_LOOKUP, service, instance);
        self.send_to(self.local.sq_node, QRTR_PORT_CTRL, &pkt.to_le_bytes(), false)?;
        Ok(())
    }

    /// Cancels a `QRTR_TYPE_NEW_LOOKUP` subscription with `qrtr-ns`.
    pub fn del_lookup(&self, service: u32, instance: u32) -> Result<(), i32> {
        let pkt = QrtrCtrlPkt::lookup(QRTR_TYPE_DEL_LOOKUP, service, instance);
        self.send_to(self.local.sq_node, QRTR_PORT_CTRL, &pkt.to_le_bytes(), false)?;
        Ok(())
    }

    /// Encodes and sends a QMI `0x0020` `SNS_CLIENT_REQ_V01` over QRTR.
    pub fn send_sns_req(
        &self,
        ep: QrtrEndpoint,
        pb_payload: &[u8],
        use_jumbo: bool,
    ) -> Result<u16, i32> {
        let txn_id = self.next_txn_id();
        let mut qmi_buf = [0u8; 1088];
        let Some(n) = encode_sns_client_req(&mut qmi_buf, txn_id, pb_payload, use_jumbo) else {
            return Err(sys::EINVAL);
        };
        self.send_to(ep.node, ep.port, &qmi_buf[..n], false)?;
        Ok(txn_id)
    }

    /// Encodes and sends `SNS_CLIENT_DISABLE_REQ` (`msg_id = 10`) for `suid`.
    pub fn send_disable_req(&self, ep: QrtrEndpoint, suid: SensorUid) -> Result<u16, i32> {
        let mut pb_buf = [0u8; 128];
        let n = pb::encode_disable_request_msg(suid, &mut pb_buf).map_err(|_| sys::EINVAL)?;
        self.send_sns_req(ep, &pb_buf[..n], false)
    }
}

/// Performs event-driven discovery of `SNS_CLIENT_SVC` (`0x0190`) via `NEW_LOOKUP` + `poll()`.
/// Zero blind `sleep()`; returns immediately on `NEW_SERVER` or fails cleanly on timeout/wakeup.
pub fn discover_sns_server_blocking(
    sock: &QrtrSocket,
    wake_fd: Option<&EventFd>,
    timeout_ms: i32,
) -> Result<QrtrEndpoint, i32> {
    sock.new_lookup(SNS_CLIENT_SVC_ID, 0)?;

    let start_ms = sys::clock_boottime_ns() / 1_000_000;
    let mut buf = [0u8; 64];

    loop {
        let remaining = if timeout_ms < 0 {
            -1
        } else {
            let elapsed = (sys::clock_boottime_ns() / 1_000_000) - start_ms;
            let rem = (timeout_ms as i64) - elapsed;
            if rem <= 0 {
                return Err(sys::ETIMEDOUT);
            }
            rem.min(i32::MAX as i64) as i32
        };

        let mut pfds = [
            PollFd {
                fd: sock.as_raw_fd(),
                events: sys::POLLIN,
                revents: 0,
            },
            PollFd {
                fd: wake_fd.map(|w| w.as_raw_fd()).unwrap_or(-1),
                events: sys::POLLIN,
                revents: 0,
            },
        ];
        let nfds = if wake_fd.is_some() { 2 } else { 1 };
        // SAFETY: `pfds` has `nfds` valid entries.
        let rc = unsafe { sys::poll(pfds.as_mut_ptr(), nfds, remaining) };
        if rc < 0 {
            let err = sys::last_errno();
            if err == sys::EINTR {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(sys::ETIMEDOUT);
        }
        if nfds == 2 && (pfds[1].revents & sys::POLLIN) != 0 {
            return Err(sys::EINTR);
        }
        if (pfds[0].revents & sys::POLLIN) != 0 {
            match sock.recv_from(&mut buf, true) {
                Ok((len, from)) if from.sq_port == QRTR_PORT_CTRL => {
                    if let Some(ctrl) = QrtrCtrlPkt::from_le_bytes(&buf[..len]) {
                        if ctrl.cmd == QRTR_TYPE_NEW_SERVER
                            && ctrl.service == SNS_CLIENT_SVC_ID
                            && ctrl.port != 0
                        {
                            return Ok(QrtrEndpoint {
                                node: ctrl.node,
                                port: ctrl.port,
                            });
                        }
                    }
                }
                Ok(_) => {}
                Err(e) if e == sys::EAGAIN || e == sys::EINTR => {}
                Err(e) => return Err(e),
            }
        }
    }
}

// ============================================================================
// QMI 7-byte Header & `SNS_CLIENT_SVC` Codec (Exact `QMI_IDL_FLAGS_SZ_IS_16`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmiHeader {
    pub ctl_flag: u8,
    pub txn_id: u16,
    pub msg_id: u16,
    pub msg_len: u16,
}

impl QmiHeader {
    #[inline]
    pub fn decode(pkt: &[u8]) -> Option<(Self, &[u8])> {
        if pkt.len() < QMI_HDR_LEN {
            return None;
        }
        let ctl_flag = pkt[0];
        let txn_id = u16::from_le_bytes([pkt[1], pkt[2]]);
        let msg_id = u16::from_le_bytes([pkt[3], pkt[4]]);
        let msg_len = u16::from_le_bytes([pkt[5], pkt[6]]);
        let end = QMI_HDR_LEN.checked_add(msg_len as usize)?;
        if end > pkt.len() {
            return None;
        }
        Some((
            Self {
                ctl_flag,
                txn_id,
                msg_id,
                msg_len,
            },
            &pkt[QMI_HDR_LEN..end],
        ))
    }
}

/// Zero-copy QMI TLV iterator (`[type: u8][len: u16 LE][val: [u8; len]]`).
pub struct QmiTlvIter<'a> {
    rem: &'a [u8],
}

impl<'a> QmiTlvIter<'a> {
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { rem: payload }
    }
}

impl<'a> Iterator for QmiTlvIter<'a> {
    type Item = (u8, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem.len() < QMI_TLV_HDR_LEN {
            self.rem = &[];
            return None;
        }
        let ty = self.rem[0];
        let len = u16::from_le_bytes([self.rem[1], self.rem[2]]) as usize;
        let end = QMI_TLV_HDR_LEN.checked_add(len)?;
        if end > self.rem.len() {
            self.rem = &[];
            return None;
        }
        let val = &self.rem[QMI_TLV_HDR_LEN..end];
        self.rem = &self.rem[end..];
        Some((ty, val))
    }
}

/// Encodes QMI `0x0020` `SNS_CLIENT_REQ_V01` with mandatory 2-byte `SZ_IS_16` inner length prefix.
///
/// Wire layout:
/// - 7B QMI header: `ctl=0x00`, `txn_id`, `msg_id=0x0020`, `msg_len`
/// - TLV `0x01`: `[0x01][tlv_len = pb.len()+2 LE][inner_len = pb.len() LE][pb bytes]`
/// - TLV `0x10` (if `use_jumbo`): `[0x10][0x01, 0x00][0x01]`
pub fn encode_sns_client_req(
    buf: &mut [u8],
    txn_id: u16,
    pb_payload: &[u8],
    use_jumbo: bool,
) -> Option<usize> {
    if pb_payload.len() > SNS_CLIENT_REQ_MAX_PAYLOAD {
        return None;
    }
    let tlv01_val_len = pb_payload.len() + 2; // 2-byte LE inner length prefix (`SZ_IS_16`)
    let jumbo_tlv_len = if use_jumbo { QMI_TLV_HDR_LEN + 1 } else { 0 };
    let msg_len = QMI_TLV_HDR_LEN + tlv01_val_len + jumbo_tlv_len;
    let total_len = QMI_HDR_LEN + msg_len;
    if total_len > buf.len() {
        return None;
    }

    // 7-byte QMI header
    buf[0] = QMI_CTL_REQ;
    buf[1..3].copy_from_slice(&txn_id.to_le_bytes());
    buf[3..5].copy_from_slice(&QMI_SNS_CLIENT_REQ.to_le_bytes());
    buf[5..7].copy_from_slice(&(msg_len as u16).to_le_bytes());

    // TLV 0x01 (`payload` with 2-byte `SZ_IS_16` inner count)
    let mut pos = QMI_HDR_LEN;
    buf[pos] = TLV_REQ_PAYLOAD;
    buf[pos + 1..pos + 3].copy_from_slice(&(tlv01_val_len as u16).to_le_bytes());
    buf[pos + 3..pos + 5].copy_from_slice(&(pb_payload.len() as u16).to_le_bytes());
    pos += 5;
    buf[pos..pos + pb_payload.len()].copy_from_slice(pb_payload);
    pos += pb_payload.len();

    // Optional TLV 0x10 (`use_jumbo_report`)
    if use_jumbo {
        buf[pos] = TLV_REQ_USE_JUMBO;
        buf[pos + 1..pos + 3].copy_from_slice(&1u16.to_le_bytes());
        buf[pos + 3] = 0x01;
        pos += 4;
    }

    debug_assert_eq!(pos, total_len);
    Some(pos)
}

/// Decoded `0x0020` `SNS_CLIENT_RESP_V01`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnsClientResp {
    pub txn_id: u16,
    pub qmi_result: u16,
    pub qmi_error: u16,
    pub client_id: Option<u64>,
    pub sns_error: Option<u32>,
}

impl SnsClientResp {
    /// Combined status code returned to `qsh_resp_cb` (`0` = OK).
    #[inline]
    pub fn effective_status(&self) -> u32 {
        if self.qmi_result != 0 {
            if self.qmi_error != 0 {
                self.qmi_error as u32
            } else {
                1
            }
        } else {
            self.sns_error.unwrap_or(0)
        }
    }
}

/// Decodes a QMI `0x0020` `SNS_CLIENT_RESP_V01` packet.
pub fn decode_sns_client_resp(pkt: &[u8]) -> Option<SnsClientResp> {
    let (hdr, tlvs) = QmiHeader::decode(pkt)?;
    if hdr.ctl_flag != QMI_CTL_RESP || hdr.msg_id != QMI_SNS_CLIENT_REQ {
        return None;
    }
    let mut got_result = false;
    let mut qmi_result = 0u16;
    let mut qmi_error = 0u16;
    let mut client_id = None;
    let mut sns_error = None;

    for (ty, val) in QmiTlvIter::new(tlvs) {
        match ty {
            TLV_RESP_RESULT if val.len() >= 4 => {
                qmi_result = u16::from_le_bytes([val[0], val[1]]);
                qmi_error = u16::from_le_bytes([val[2], val[3]]);
                got_result = true;
            }
            TLV_RESP_CLIENT_ID if val.len() >= 8 => {
                client_id = Some(u64::from_le_bytes([
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ]));
            }
            TLV_RESP_SNS_ERROR if val.len() >= 4 => {
                sns_error = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }
    }

    if !got_result {
        return None;
    }
    Some(SnsClientResp {
        txn_id: hdr.txn_id,
        qmi_result,
        qmi_error,
        client_id,
        sns_error,
    })
}

/// Decoded `0x0021` (`SNS_CLIENT_REPORT_IND_V01`) or `0x0022` (`SNS_CLIENT_JUMBO_REPORT_IND_V01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnsClientInd<'a> {
    pub is_jumbo: bool,
    pub client_id: u64,
    pub pb_payload: &'a [u8],
}

/// Decodes `0x0021` or `0x0022` indication, stripping the mandatory 2-byte `SZ_IS_16` inner length.
pub fn decode_sns_client_ind(pkt: &[u8]) -> Option<SnsClientInd<'_>> {
    let (hdr, tlvs) = QmiHeader::decode(pkt)?;
    if hdr.ctl_flag != QMI_CTL_IND {
        return None;
    }
    let is_jumbo = match hdr.msg_id {
        QMI_SNS_CLIENT_REPORT_IND => false,
        QMI_SNS_CLIENT_JUMBO_REPORT_IND => true,
        _ => return None,
    };

    let mut client_id: Option<u64> = None;
    let mut pb_payload: Option<&[u8]> = None;

    for (ty, val) in QmiTlvIter::new(tlvs) {
        match ty {
            TLV_IND_CLIENT_ID if val.len() >= 8 => {
                client_id = Some(u64::from_le_bytes([
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ]));
            }
            TLV_IND_PAYLOAD if val.len() >= 2 => {
                let inner_len = u16::from_le_bytes([val[0], val[1]]) as usize;
                let max_allowed = if is_jumbo {
                    SNS_CLIENT_JUMBO_IND_MAX_PAYLOAD
                } else {
                    SNS_CLIENT_IND_MAX_PAYLOAD
                };
                if inner_len > max_allowed {
                    return None;
                }
                let end = 2usize.checked_add(inner_len)?;
                if end > val.len() {
                    return None;
                }
                pb_payload = Some(&val[2..end]);
            }
            _ => {}
        }
    }

    Some(SnsClientInd {
        is_jumbo,
        client_id: client_id?,
        pb_payload: pb_payload?,
    })
}

/// Encodes a test/synthetic QMI `0x0021` or `0x0022` indication (with 2-byte `SZ_IS_16` prefix).
pub fn encode_sns_client_ind(
    buf: &mut [u8],
    is_jumbo: bool,
    client_id: u64,
    pb_payload: &[u8],
) -> Option<usize> {
    let max_allowed = if is_jumbo {
        SNS_CLIENT_JUMBO_IND_MAX_PAYLOAD
    } else {
        SNS_CLIENT_IND_MAX_PAYLOAD
    };
    if pb_payload.len() > max_allowed {
        return None;
    }
    let tlv01_len = QMI_TLV_HDR_LEN + 8;
    let tlv02_val_len = pb_payload.len() + 2;
    let tlv02_len = QMI_TLV_HDR_LEN + tlv02_val_len;
    let msg_len = tlv01_len + tlv02_len;
    let total_len = QMI_HDR_LEN + msg_len;
    if total_len > buf.len() {
        return None;
    }

    let msg_id = if is_jumbo {
        QMI_SNS_CLIENT_JUMBO_REPORT_IND
    } else {
        QMI_SNS_CLIENT_REPORT_IND
    };
    buf[0] = QMI_CTL_IND;
    buf[1..3].copy_from_slice(&0u16.to_le_bytes());
    buf[3..5].copy_from_slice(&msg_id.to_le_bytes());
    buf[5..7].copy_from_slice(&(msg_len as u16).to_le_bytes());

    let mut pos = QMI_HDR_LEN;
    buf[pos] = TLV_IND_CLIENT_ID;
    buf[pos + 1..pos + 3].copy_from_slice(&8u16.to_le_bytes());
    buf[pos + 3..pos + 11].copy_from_slice(&client_id.to_le_bytes());
    pos += 11;

    buf[pos] = TLV_IND_PAYLOAD;
    buf[pos + 1..pos + 3].copy_from_slice(&(tlv02_val_len as u16).to_le_bytes());
    buf[pos + 3..pos + 5].copy_from_slice(&(pb_payload.len() as u16).to_le_bytes());
    pos += 5;
    buf[pos..pos + pb_payload.len()].copy_from_slice(pb_payload);
    pos += pb_payload.len();

    Some(pos)
}

/// Convenience helper: wraps a `sns_client_request_msg` protobuf error into errno.
pub fn pb_err_to_errno(_e: PbError) -> i32 {
    sys::EINVAL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qmi_sns_req_sz_is_16_wire_format() {
        let pb = [0xAAu8, 0xBB, 0xCC, 0xDD, 0xEE];
        let mut buf = [0u8; 64];

        // Normal request (use_jumbo = false): 7 hdr + 3 tlv hdr + 2 inner len + 5 pb = 17 bytes
        let n = encode_sns_client_req(&mut buf, 0x0042, &pb, false).unwrap();
        assert_eq!(n, 17);
        assert_eq!(&buf[0..7], &[0x00, 0x42, 0x00, 0x20, 0x00, 0x0A, 0x00]);
        // TLV 0x01: tlv_len = 7 (0x0007), inner_len = 5 (0x0005), payload = pb
        assert_eq!(&buf[7..12], &[0x01, 0x07, 0x00, 0x05, 0x00]);
        assert_eq!(&buf[12..17], &pb);

        // Jumbo request (use_jumbo = true): adds TLV 0x10 [0x10, 0x01, 0x00, 0x01] -> 21 bytes
        let nj = encode_sns_client_req(&mut buf, 0x0043, &pb, true).unwrap();
        assert_eq!(nj, 21);
        assert_eq!(&buf[5..7], &14u16.to_le_bytes()); // msg_len = 14
        assert_eq!(&buf[17..21], &[0x10, 0x01, 0x00, 0x01]);

        // Oversized payload (> 1000 bytes) rejected cleanly
        let huge = [0u8; 1001];
        let mut big_buf = [0u8; 1200];
        assert!(encode_sns_client_req(&mut big_buf, 1, &huge, false).is_none());
    }

    #[test]
    fn test_qmi_sns_resp_decode() {
        // 7B hdr + TLV 0x02 (4B) + TLV 0x10 (8B client_id) + TLV 0x11 (4B sns_err) = 32B
        let mut pkt = [0u8; 32];
        pkt[0] = QMI_CTL_RESP;
        pkt[1..3].copy_from_slice(&7u16.to_le_bytes());
        pkt[3..5].copy_from_slice(&QMI_SNS_CLIENT_REQ.to_le_bytes());
        pkt[5..7].copy_from_slice(&25u16.to_le_bytes());
        // TLV 0x02 result OK
        pkt[7..14].copy_from_slice(&[0x02, 4, 0, 0, 0, 0, 0]);
        // TLV 0x10 client_id = 0x1122334455667788
        pkt[14..17].copy_from_slice(&[0x10, 8, 0]);
        pkt[17..25].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        // TLV 0x11 sns_error = 5 (INVALID_VALUE)
        pkt[25..28].copy_from_slice(&[0x11, 4, 0]);
        pkt[28..32].copy_from_slice(&5u32.to_le_bytes());

        let resp = decode_sns_client_resp(&pkt).unwrap();
        assert_eq!(resp.txn_id, 7);
        assert_eq!(resp.qmi_result, 0);
        assert_eq!(resp.qmi_error, 0);
        assert_eq!(resp.client_id, Some(0x1122_3344_5566_7788));
        assert_eq!(resp.sns_error, Some(5));
        assert_eq!(resp.effective_status(), 5);
    }

    #[test]
    fn test_qmi_sns_ind_and_jumbo_ind_sz_is_16() {
        let mut buf = vec![0u8; QRTR_RECV_BUF_SIZE];
        let payload = vec![0x5Au8; 2500];

        // Normal 0x0021 rejects > 1000 bytes
        assert!(encode_sns_client_ind(&mut buf, false, 99, &payload).is_none());

        // Jumbo 0x0022 encodes & decodes 2500-byte payload cleanly with 2-byte inner length
        let n = encode_sns_client_ind(&mut buf, true, 0xCAFE_BABE, &payload).unwrap();
        let ind = decode_sns_client_ind(&buf[..n]).unwrap();
        assert!(ind.is_jumbo);
        assert_eq!(ind.client_id, 0xCAFE_BABE);
        assert_eq!(ind.pb_payload, payload.as_slice());

        // Corrupt inner_len > tlv_len must fail cleanly without panic
        let mut bad = buf[..n].to_vec();
        // TLV 0x02 starts at 7 + 11 = 18; inner_len at bytes 21..23
        bad[21..23].copy_from_slice(&9999u16.to_le_bytes());
        assert!(decode_sns_client_ind(&bad).is_none());
    }

    #[test]
    fn test_qrtr_ctrl_pkt_roundtrip() {
        let pkt = QrtrCtrlPkt {
            cmd: QRTR_TYPE_NEW_SERVER,
            service: SNS_CLIENT_SVC_ID,
            instance: 1,
            node: 5,
            port: 19,
        };
        let raw = pkt.to_le_bytes();
        assert_eq!(QrtrCtrlPkt::from_le_bytes(&raw), Some(pkt));
        assert_eq!(QrtrCtrlPkt::from_le_bytes(&raw[..10]), None);
    }
}
