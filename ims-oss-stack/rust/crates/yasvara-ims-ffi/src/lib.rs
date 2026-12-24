// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

//! C-ABI staticlib bridge combining direct SM8735 QRTR/QMI modem control
//! (`QMI_IMSA`, `QMI_IMSS`, `QMI_WMS`) with `yasvara-sip` and `yasvara-rtp`
//! for `imsdaemon_yasvara`'s `yasvara_ims_ipc` AF_UNIX server.
//!
//! Wire framing matches `NativeImsBridge.java` (`PROTOCOL_MAGIC = 0x59494D53`,
//! version `1`, big-endian 24-byte header: `magic | version | slotId | opcode |
//! token | length`, followed by `length` payload bytes).

#![deny(unsafe_op_in_unsafe_fn)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::c_void;
use core::mem::size_of;
use core::slice;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use yasvara_rtp::{
    AdaptiveJitterBuffer, ByePacket, ComfortNoisePlc, DtmfGenerator, JitterConfig, RtcpPacket,
    RtpPacketizer,
};
use yasvara_sip::{
    CallDialog, CallState, ImsRegConfig, ImsRegistration, OutgoingCallParams, PAccessNetworkInfo,
    RegState, SdpSession, SipMessage, Transport, DEFAULT_IMS_EXPIRES,
};

// ============================================================================
// Wire Protocol Constants (1:1 match with NativeImsBridge.java)
// ============================================================================

/// Wire protocol magic header ("YIMS").
pub const PROTOCOL_MAGIC: u32 = 0x5949_4D53;
/// Wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;
/// Fixed header size in bytes (6 x big-endian u32).
pub const HEADER_SIZE: usize = 24;
/// Maximum payload size in bytes (256 KiB).
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;

// Outbound command opcodes (Java YasvaraImsService -> native imsdaemon_yasvara)
pub const CMD_ENABLE_IMS: u32 = 0x0001;
pub const CMD_DISABLE_IMS: u32 = 0x0002;
pub const CMD_RESET_IMS: u32 = 0x0003;
pub const CMD_UPDATE_CAPABILITIES: u32 = 0x0004;
pub const CMD_TRIGGER_FULL_REG: u32 = 0x0005;
pub const CMD_TRIGGER_DEREG: u32 = 0x0006;
pub const CMD_UPDATE_SIP_DELEGATE_REG: u32 = 0x0007;
pub const CMD_DEREG_SIP_DELEGATE: u32 = 0x0008;
pub const CMD_UPDATE_IMS_PDN: u32 = 0x0009;

pub const CMD_CALL_START: u32 = 0x0101;
pub const CMD_CALL_START_CONF: u32 = 0x0102;
pub const CMD_CALL_ACCEPT: u32 = 0x0103;
pub const CMD_CALL_REJECT: u32 = 0x0104;
pub const CMD_CALL_TERMINATE: u32 = 0x0105;
pub const CMD_CALL_HOLD: u32 = 0x0106;
pub const CMD_CALL_RESUME: u32 = 0x0107;
pub const CMD_CALL_MERGE: u32 = 0x0108;
pub const CMD_CALL_UPDATE: u32 = 0x0109;
pub const CMD_CALL_DEFLECT: u32 = 0x010A;
pub const CMD_CALL_TRANSFER: u32 = 0x010B;
pub const CMD_CALL_MUTE: u32 = 0x010C;
pub const CMD_CALL_DTMF: u32 = 0x010D;
pub const CMD_CALL_USSD: u32 = 0x010E;
pub const CMD_CALL_RTT: u32 = 0x010F;
pub const CMD_CALL_RTP_EXT: u32 = 0x0110;
pub const CMD_CALL_ANBR: u32 = 0x0111;
pub const CMD_CALL_CONF_PARTICIPANTS: u32 = 0x0112;

pub const CMD_VIDEO_CONTROL: u32 = 0x0201;
pub const CMD_SMS_SEND: u32 = 0x0301;
pub const CMD_SMS_ACK: u32 = 0x0302;
pub const CMD_SMS_ACK_REPORT: u32 = 0x0303;
pub const CMD_SMS_MEMORY_AVAILABLE: u32 = 0x0304;
pub const CMD_UT_REQUEST: u32 = 0x0401;
pub const CMD_SRVCC_EVENT: u32 = 0x0501;
pub const CMD_SIP_DELEGATE_CREATE: u32 = 0x0601;
pub const CMD_SIP_DELEGATE_DESTROY: u32 = 0x0602;
pub const CMD_SIP_DELEGATE_SEND: u32 = 0x0603;
pub const CMD_TTY_MODE: u32 = 0x0701;
pub const CMD_TB_CALL_WAITING: u32 = 0x0702;

// Engineering / Self-Test debug opcodes (TelephonyEngineeringActivity -> imsdaemon_yasvara)
pub const CMD_DEBUG_INJECT_VOICE_IND: u32 = 0x0F01;
pub const CMD_DEBUG_INJECT_SMS: u32 = 0x0F02;
pub const CMD_DEBUG_DIAG_SNAPSHOT: u32 = 0x0F03;

// Inbound event opcodes (native imsdaemon_yasvara -> Java YasvaraImsService)
pub const EVT_REG_STATE_CHANGED: u32 = 0x8001;
pub const EVT_REG_URI_CHANGED: u32 = 0x8002;
pub const EVT_CAPABILITY_STATUS: u32 = 0x8003;
pub const EVT_INCOMING_CALL: u32 = 0x8101;
pub const EVT_CALL_STATE_CHANGED: u32 = 0x8102;
pub const EVT_SMS_SEND_RESULT: u32 = 0x8301;
pub const EVT_SMS_RECEIVED: u32 = 0x8302;
pub const EVT_SMS_STATUS_REPORT: u32 = 0x8303;
pub const EVT_UT_RESPONSE: u32 = 0x8401;
pub const EVT_SIP_DELEGATE_MESSAGE: u32 = 0x8601;
pub const EVT_DEBUG_DIAG_SNAPSHOT: u32 = 0x8F03;

// FFI status codes
pub const YIMS_OK: i32 = 0;
pub const YIMS_ERR_INVALID_ARG: i32 = -1;
pub const YIMS_ERR_INVALID_FRAME: i32 = -2;
pub const YIMS_ERR_UNKNOWN_OPCODE: i32 = -3;
pub const YIMS_ERR_INTERNAL: i32 = -4;

// Android ImsSmsImplBase send status constants
pub const IMS_SMS_SEND_STATUS_OK: u32 = 1;
pub const IMS_SMS_SEND_STATUS_ERROR: u32 = 2;
pub const IMS_SMS_SEND_STATUS_ERROR_RETRY: u32 = 3;
pub const IMS_SMS_SEND_STATUS_ERROR_FALLBACK: u32 = 4;

// Android MmTelCapabilities bitmask flags
pub const MMTEL_CAP_VOICE: u32 = 1 << 0;
pub const MMTEL_CAP_VIDEO: u32 = 1 << 1;
pub const MMTEL_CAP_UT: u32 = 1 << 2;
pub const MMTEL_CAP_SMS: u32 = 1 << 3;

// ============================================================================
// QRTR / QMI Constants & Wire Codecs (SM8735 Modem Node 0)
// ============================================================================

pub const AF_QIPCRTR: i32 = 42;
const SOCK_DGRAM: i32 = 2;
const SOCK_CLOEXEC: i32 = 0o200_0000;

pub const QRTR_NODE_MODEM: u32 = 0;
pub const QRTR_NODE_BCAST: u32 = 0xffff_ffff;
pub const QRTR_PORT_CTRL: u32 = 0xffff_fffe;

const QRTR_TYPE_BYE: u32 = 3;
const QRTR_TYPE_NEW_SERVER: u32 = 4;
const QRTR_TYPE_DEL_SERVER: u32 = 5;
const QRTR_TYPE_NEW_LOOKUP: u32 = 10;

const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;
const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;
const EINTR: i32 = 4;
const EIO: i32 = 5;
const EBADF: i32 = 9;
const EAGAIN: i32 = 11;
const ENODEV: i32 = 19;
const EMSGSIZE: i32 = 90;
const ETIMEDOUT: i32 = 110;

// QMI Service IDs (Node 0 / AP CSI)
pub const QMI_SVC_WMS: u32 = 0x0005;
pub const QMI_SVC_VOICE: u32 = 0x0009;
pub const QMI_SVC_IMSS: u32 = 0x0012;
pub const QMI_SVC_IMSA: u32 = 0x0021;
/// QMI IMS Data Connection Manager (`QMI_IMS_DCM`, 770, IDL v1.22, AP CSI server).
pub const QMI_SVC_IMS_DCM: u32 = 0x0302;

// QMI_VOICE (0x0009) Message IDs (verified from SM8735 libqcrilNrVoiceModule.so)
pub const QMI_VOICE_IND_REGISTER: u16 = 0x0003;
pub const QMI_VOICE_DIAL_CALL: u16 = 0x0020;
pub const QMI_VOICE_END_CALL: u16 = 0x0021;
pub const QMI_VOICE_ANSWER_CALL: u16 = 0x0022;
pub const QMI_VOICE_START_CONT_DTMF: u16 = 0x0029;
pub const QMI_VOICE_STOP_CONT_DTMF: u16 = 0x002A;
pub const QMI_VOICE_ALL_CALL_STATUS_IND: u16 = 0x002E;
pub const QMI_VOICE_GET_ALL_CALL_INFO: u16 = 0x002F;
pub const QMI_VOICE_MANAGE_CALLS: u16 = 0x0031;
pub const QMI_VOICE_BIND_SUBSCRIPTION: u16 = 0x0044;

// Qualcomm `call_type_enum_v02` IMS/IP values (verified from libqcrilNrVoiceModule.so
// `convert_call_info_to_qmi` @ 0xad950 and `qcril_qmi_voice_set_domain_elab_from_call_type` @ 0xb0950)
pub const VOICE_CALL_TYPE_VOICE_IP: u8 = 0x02;
pub const VOICE_CALL_TYPE_VT: u8 = 0x03;
pub const VOICE_CALL_TYPE_EMERGENCY_IP: u8 = 0x0B;
pub const VOICE_CALL_TYPE_EMERGENCY_VT: u8 = 0x0D;
pub const VOICE_ANSWER_REJECT_FLAG: u8 = 0x01;
pub const VOICE_SUPS_HOLD_ACTIVE_ACCEPT_HELD_OR_WAITING: u8 = 0x03;

// QMI SDU Header constants
pub const QMI_HDR_LEN: usize = 7;
pub const QMI_CTRL_REQ: u8 = 0x00;
pub const QMI_CTRL_RESP: u8 = 0x02;
pub const QMI_CTRL_IND: u8 = 0x04;
pub const QMI_TLV_RESULT: u8 = 0x02;
pub const QMI_RESULT_SUCCESS: u16 = 0x0000;
pub const QMI_ERR_MALFORMED_MSG: u16 = 0x0001;

// QMI_IMSA (0x0021) Message IDs
pub const QMI_IMSA_GET_REGISTRATION_STATUS: u16 = 0x0020;
pub const QMI_IMSA_GET_SERVICE_STATUS: u16 = 0x0021;
pub const QMI_IMSA_IND_REGISTER: u16 = 0x0022;
pub const QMI_IMSA_REGISTRATION_STATUS_IND: u16 = 0x0023;
pub const QMI_IMSA_SERVICE_STATUS_IND: u16 = 0x0024;
pub const QMI_IMSA_BIND_SUBSCRIPTION: u16 = 0x0033;

// QMI_IMSS (0x0012) Message IDs (SM8735 IDL v1.110 verified against lib-imscommon.so / libqcrilNrImsModule.so)
pub const QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG: u16 = 0x008F;
pub const QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG: u16 = 0x0090;
pub const QMI_IMSS_BIND_SUBSCRIPTION: u16 = 0x0098;

// QMI_IMS_DCM (0x0302) Message IDs (SM8735 IDL v1.22 verified against lib-imscommon.so)
pub const QMI_IMS_DCM_PDP_ACTIVATE: u16 = 0x0020;
pub const QMI_IMS_DCM_PDP_DEACTIVATE: u16 = 0x0021;
pub const QMI_IMS_DCM_GET_IP_ADDRESS: u16 = 0x0022;
pub const QMI_IMS_DCM_LINK_ADDR: u16 = 0x0023;

// QMI_WMS (0x0005) Message IDs
pub const QMI_WMS_SET_EVENT_REPORT: u16 = 0x0001;
pub const QMI_WMS_EVENT_REPORT_IND: u16 = 0x0001;
pub const QMI_WMS_RAW_SEND: u16 = 0x0020;
pub const QMI_WMS_SEND_ACK: u16 = 0x0037;
pub const QMI_WMS_IND_REGISTER: u16 = 0x0047;
pub const QMI_WMS_BIND_SUBSCRIPTION_IMS: u16 = 0x004C;

pub const WMS_FORMAT_GW_PP: u8 = 0x06;
pub const WMS_DOMAIN_GW: u8 = 0x01;

const QRTR_LOOKUP_TIMEOUT_MS: i32 = 500;
const QMI_RPC_TIMEOUT_MS: i32 = 3_000;
const QMI_WMS_SEND_TIMEOUT_MS: i32 = 15_000;
const QMI_IND_POLL_TIMEOUT_MS: i32 = 200;
const QMI_RX_BUF_SIZE: usize = 2048;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SockAddrQrtr {
    pub sq_family: u16,
    pub sq_node: u32,
    pub sq_port: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QrtrEndpoint {
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    #[cfg(target_os = "android")]
    fn bind(sockfd: i32, addr: *const c_void, addrlen: u32) -> i32;
    fn getsockname(sockfd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
    fn sendto(
        sockfd: i32,
        buf: *const u8,
        len: usize,
        flags: i32,
        dest_addr: *const SockAddrQrtr,
        addrlen: u32,
    ) -> isize;
    fn recvfrom(
        sockfd: i32,
        buf: *mut u8,
        len: usize,
        flags: i32,
        src_addr: *mut SockAddrQrtr,
        addrlen: *mut u32,
    ) -> isize;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    fn close(fd: i32) -> i32;
}

#[cfg(target_os = "android")]
extern "C" {
    fn __android_log_write(prio: i32, tag: *const u8, text: *const u8) -> i32;
}

fn ims_log(msg: &str) {
    #[cfg(target_os = "android")]
    {
        let mut buf = Vec::with_capacity(msg.len() + 1);
        buf.extend_from_slice(msg.as_bytes());
        buf.push(0);
        unsafe {
            __android_log_write(4, b"yasvara_ims\0".as_ptr(), buf.as_ptr());
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = msg;
    }
}

#[cfg(target_os = "android")]
extern "C" {
    fn __errno() -> *mut i32;
}

#[cfg(not(target_os = "android"))]
extern "C" {
    fn __errno_location() -> *mut i32;
}

#[inline]
fn last_errno() -> i32 {
    #[cfg(target_os = "android")]
    unsafe {
        *__errno()
    }
    #[cfg(not(target_os = "android"))]
    unsafe {
        *__errno_location()
    }
}

fn poll_fd(fd: i32, events: i16, timeout_ms: i32) -> Result<bool, i32> {
    if fd < 0 {
        return Err(EBADF);
    }
    loop {
        let mut pfd = PollFd {
            fd,
            events,
            revents: 0,
        };
        let ready = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if ready < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
        if ready == 0 {
            return Ok(false);
        }
        if (pfd.revents & POLLNVAL) != 0 {
            return Err(EBADF);
        }
        if (pfd.revents & (POLLERR | POLLHUP)) != 0 && (pfd.revents & events) == 0 {
            return Err(EIO);
        }
        return Ok((pfd.revents & events) != 0);
    }
}

fn build_qrtr_lookup_pkt(service: u32, instance: u32) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&QRTR_TYPE_NEW_LOOKUP.to_le_bytes());
    out[4..8].copy_from_slice(&service.to_le_bytes());
    out[8..12].copy_from_slice(&instance.to_le_bytes());
    out
}

fn parse_qrtr_ctrl_pkt(buf: &[u8]) -> Option<(u32, QrtrEndpoint)> {
    if buf.len() < 20 {
        return None;
    }
    let cmd = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let service = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let instance = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let node = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let port = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    Some((
        cmd,
        QrtrEndpoint {
            service,
            instance,
            node,
            port,
        },
    ))
}

/// Live `AF_QIPCRTR` datagram socket bound to a discovered QMI service endpoint.
pub struct QrtrServiceClient {
    fd: i32,
    local_node: u32,
    endpoint: QrtrEndpoint,
    next_txn_id: u16,
}

impl Drop for QrtrServiceClient {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

impl QrtrServiceClient {
    /// Open an `AF_QIPCRTR` socket and discover `service` (preferring Node 0 modem).
    pub fn open_and_discover(service: u32) -> Result<Self, i32> {
        let fd = unsafe { socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(last_errno());
        }

        let mut bound = SockAddrQrtr::default();
        let mut bound_len = size_of::<SockAddrQrtr>() as u32;
        let local_node = if unsafe {
            getsockname(
                fd,
                (&mut bound as *mut SockAddrQrtr).cast::<c_void>(),
                &mut bound_len,
            )
        } == 0
            && bound.sq_node != 0
        {
            bound.sq_node
        } else {
            QRTR_NODE_BCAST
        };

        let mut client = Self {
            fd,
            local_node,
            endpoint: QrtrEndpoint::default(),
            next_txn_id: 1,
        };

        let lookup = build_qrtr_lookup_pkt(service, 0);
        let ctrl_dest = SockAddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: client.local_node,
            sq_port: QRTR_PORT_CTRL,
        };
        client.send_raw(&ctrl_dest, &lookup)?;

        let mut buf = [0u8; 512];
        let mut best: Option<QrtrEndpoint> = None;
        for _ in 0..32 {
            match client.recv_with_timeout(&mut buf, QRTR_LOOKUP_TIMEOUT_MS) {
                Ok((len, src)) => {
                    if src.sq_port == QRTR_PORT_CTRL {
                        if let Some((QRTR_TYPE_NEW_SERVER, ep)) = parse_qrtr_ctrl_pkt(&buf[..len]) {
                            if ep.service == 0 && ep.instance == 0 && ep.node == 0 && ep.port == 0 {
                                break;
                            }
                            if ep.service == service {
                                if ep.node == QRTR_NODE_MODEM {
                                    best = Some(ep);
                                } else if best.is_none() {
                                    best = Some(ep);
                                }
                            }
                        }
                    }
                }
                Err(ETIMEDOUT) => break,
                Err(e) => return Err(e),
            }
        }

        let ep = best.ok_or(ENODEV)?;
        client.endpoint = ep;
        Ok(client)
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn alloc_txn_id(&mut self) -> u16 {
        let txn = self.next_txn_id;
        self.next_txn_id = self.next_txn_id.wrapping_add(1);
        if self.next_txn_id == 0 {
            self.next_txn_id = 1;
        }
        txn
    }

    fn send_raw(&self, dest: &SockAddrQrtr, payload: &[u8]) -> Result<(), i32> {
        if self.fd < 0 {
            return Err(EBADF);
        }
        let mut retries = 0usize;
        loop {
            let sent = unsafe {
                sendto(
                    self.fd,
                    payload.as_ptr(),
                    payload.len(),
                    MSG_DONTWAIT,
                    dest,
                    size_of::<SockAddrQrtr>() as u32,
                )
            };
            if sent >= 0 {
                return Ok(());
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN && retries < 4 {
                retries += 1;
                let _ = poll_fd(self.fd, POLLOUT, 50)?;
                continue;
            }
            return Err(err);
        }
    }

    pub fn send_qmi(&self, frame: &[u8]) -> Result<(), i32> {
        let dest = SockAddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: self.endpoint.node,
            sq_port: self.endpoint.port,
        };
        self.send_raw(&dest, frame)
    }

    pub fn recv_nonblocking(&self, buf: &mut [u8]) -> Result<(usize, SockAddrQrtr), i32> {
        if self.fd < 0 {
            return Err(EBADF);
        }
        loop {
            let mut src = SockAddrQrtr::default();
            let mut addrlen = size_of::<SockAddrQrtr>() as u32;
            let recvd = unsafe {
                recvfrom(
                    self.fd,
                    buf.as_mut_ptr(),
                    buf.len(),
                    MSG_DONTWAIT | MSG_TRUNC,
                    &mut src,
                    &mut addrlen,
                )
            };
            if recvd < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN {
                    return Err(ETIMEDOUT);
                }
                return Err(err);
            }
            let len = recvd as usize;
            if len > buf.len() {
                return Err(EMSGSIZE);
            }
            return Ok((len, src));
        }
    }

    pub fn recv_with_timeout(
        &self,
        buf: &mut [u8],
        timeout_ms: i32,
    ) -> Result<(usize, SockAddrQrtr), i32> {
        if !poll_fd(self.fd, POLLIN, timeout_ms)? {
            return Err(ETIMEDOUT);
        }
        self.recv_nonblocking(buf)
    }

    /// Send a QMI request and wait for the matching `(QMI_CTRL_RESP, expected_msg_id, expected_txn)`.
    /// Any unsolicited indications arriving during the wait are collected in `indications`.
    pub fn rpc(
        &self,
        frame: &[u8],
        expected_msg_id: u16,
        expected_txn: u16,
        timeout_ms: i32,
        indications: &mut Vec<(QmiHeader, Vec<u8>)>,
    ) -> Result<Vec<u8>, i32> {
        self.send_qmi(frame)?;
        let mut buf = [0u8; QMI_RX_BUF_SIZE];
        let mut remaining_polls = 32usize;
        while remaining_polls > 0 {
            remaining_polls -= 1;
            let (len, src) = self.recv_with_timeout(&mut buf, timeout_ms)?;
            if src.sq_port == QRTR_PORT_CTRL {
                if let Some((cmd, _)) = parse_qrtr_ctrl_pkt(&buf[..len]) {
                    if cmd == QRTR_TYPE_DEL_SERVER || cmd == QRTR_TYPE_BYE {
                        return Err(ENODEV);
                    }
                }
                continue;
            }
            let Some((hdr, payload)) = decode_qmi_frame(&buf[..len]) else {
                continue;
            };
            if hdr.ctrl_flags == QMI_CTRL_IND {
                indications.push((hdr, payload.to_vec()));
                continue;
            }
            if hdr.ctrl_flags == QMI_CTRL_RESP
                && hdr.msg_id == expected_msg_id
                && hdr.txn_id == expected_txn
            {
                return Ok(payload.to_vec());
            }
        }
        Err(ETIMEDOUT)
    }
}

// ============================================================================
// QMI Header & TLV Codecs
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiHeader {
    pub ctrl_flags: u8,
    pub txn_id: u16,
    pub msg_id: u16,
    pub tlv_len: u16,
}

impl QmiHeader {
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < QMI_HDR_LEN {
            return None;
        }
        Some(Self {
            ctrl_flags: buf[0],
            txn_id: u16::from_le_bytes([buf[1], buf[2]]),
            msg_id: u16::from_le_bytes([buf[3], buf[4]]),
            tlv_len: u16::from_le_bytes([buf[5], buf[6]]),
        })
    }
}

pub fn decode_qmi_frame(frame: &[u8]) -> Option<(QmiHeader, &[u8])> {
    let hdr = QmiHeader::decode(frame)?;
    let end = QMI_HDR_LEN.checked_add(hdr.tlv_len as usize)?;
    if frame.len() < end {
        return None;
    }
    Some((hdr, &frame[QMI_HDR_LEN..end]))
}

pub struct TlvBuilder {
    buf: Vec<u8>,
}

impl TlvBuilder {
    pub fn new(ctrl_flags: u8, txn_id: u16, msg_id: u16, cap: usize) -> Self {
        let mut buf = Vec::with_capacity(QMI_HDR_LEN + cap);
        buf.push(ctrl_flags);
        buf.extend_from_slice(&txn_id.to_le_bytes());
        buf.extend_from_slice(&msg_id.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        Self { buf }
    }

    pub fn new_request(txn_id: u16, msg_id: u16, cap: usize) -> Self {
        Self::new(QMI_CTRL_REQ, txn_id, msg_id, cap)
    }

    pub fn push_raw(&mut self, tag: u8, val: &[u8]) {
        self.buf.push(tag);
        self.buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
        self.buf.extend_from_slice(val);
    }

    pub fn push_u8(&mut self, tag: u8, val: u8) {
        self.push_raw(tag, &[val]);
    }

    pub fn push_u16(&mut self, tag: u8, val: u16) {
        self.push_raw(tag, &val.to_le_bytes());
    }

    pub fn push_u32(&mut self, tag: u8, val: u32) {
        self.push_raw(tag, &val.to_le_bytes());
    }

    pub fn finish(mut self) -> Vec<u8> {
        let tlv_len = (self.buf.len() - QMI_HDR_LEN) as u16;
        let len_bytes = tlv_len.to_le_bytes();
        self.buf[5] = len_bytes[0];
        self.buf[6] = len_bytes[1];
        self.buf
    }
}

pub struct TlvIter<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> TlvIter<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset + 3 > self.data.len() {
            return None;
        }
        let tag = self.data[self.offset];
        let len = u16::from_le_bytes([self.data[self.offset + 1], self.data[self.offset + 2]])
            as usize;
        let start = self.offset + 3;
        let end = start.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        self.offset = end;
        Some((tag, &self.data[start..end]))
    }
}

pub fn find_tlv<'a>(payload: &'a [u8], target_tag: u8) -> Option<&'a [u8]> {
    TlvIter::new(payload).find_map(|(tag, val)| (tag == target_tag).then_some(val))
}

pub fn parse_qmi_result(payload: &[u8]) -> Option<(u16, u16)> {
    let v = find_tlv(payload, QMI_TLV_RESULT)?;
    if v.len() < 4 {
        return None;
    }
    Some((
        u16::from_le_bytes([v[0], v[1]]),
        u16::from_le_bytes([v[2], v[3]]),
    ))
}

fn read_u8(buf: &[u8], off: usize) -> Option<u8> {
    buf.get(off).copied()
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn decode_utf8_trimmed(bytes: &[u8]) -> String {
    let trimmed = match bytes.iter().position(|&b| b == 0) {
        Some(pos) => &bytes[..pos],
        None => bytes,
    };
    String::from_utf8_lossy(trimmed).into_owned()
}

fn result_ok_or_absent(payload: &[u8]) -> bool {
    match parse_qmi_result(payload) {
        Some((res, _)) => res == QMI_RESULT_SUCCESS,
        None => true,
    }
}

// ============================================================================
// QMI_IMSA (0x0021) / QMI_IMSS (0x0012) / QMI_WMS (0x0005) Codecs
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsaRegStatus {
    #[default]
    NotRegistered = 0,
    Registering = 1,
    Registered = 2,
    LimitedRegistered = 3,
}

impl ImsaRegStatus {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Registering,
            2 => Self::Registered,
            3 => Self::LimitedRegistered,
            _ => Self::NotRegistered,
        }
    }

    pub const fn to_sip_reg_state(self) -> RegState {
        match self {
            Self::NotRegistered => RegState::Unregistered,
            Self::Registering => RegState::RegisteringInitial,
            Self::Registered | Self::LimitedRegistered => RegState::Registered,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRegistered => "UNREGISTERED",
            Self::Registering => "REGISTERING",
            Self::Registered | Self::LimitedRegistered => "REGISTERED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsaServiceState {
    #[default]
    NoService = 0,
    LimitedService = 1,
    FullService = 2,
}

impl ImsaServiceState {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::LimitedService,
            2 => Self::FullService,
            _ => Self::NoService,
        }
    }

    pub const fn is_available(self) -> bool {
        matches!(self, Self::LimitedService | Self::FullService)
    }
}

/// Qualcomm `imsa_service_rat_enum_v01` (verified live on SM8735 MPSS):
/// - `0 = IMSA_WLAN_V01`
/// - `1 = IMSA_WWAN_V01` (LTE / NR cellular)
/// - `2 = IMSA_IWLAN_V01`
/// - `3 = IMSA_C_IWLAN_V01` (Cross-SIM)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ImsaRatType {
    Wlan = 0,
    Wwan = 1,
    Iwlan = 2,
    CrossSim = 3,
    #[default]
    Unknown = 0xFF,
}

impl ImsaRatType {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Wlan,
            1 => Self::Wwan,
            2 => Self::Iwlan,
            3 => Self::CrossSim,
            _ => Self::Unknown,
        }
    }

    /// Maps to Android `ImsRegistrationImplBase.ImsRegistrationTech`:
    /// `0 = LTE`, `1 = IWLAN`, `2 = CROSS_SIM`, `-1 = NONE`.
    pub const fn to_android_reg_tech(self) -> i32 {
        match self {
            Self::Wwan => 0,
            Self::Wlan | Self::Iwlan => 1,
            Self::CrossSim => 2,
            Self::Unknown => -1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImsaRegistrationInfo {
    pub status: ImsaRegStatus,
    pub error_code: Option<u16>,
    pub error_string: Option<String>,
    pub network: ImsaRatType,
    pub p_associated_uris: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImsaServiceInfo {
    pub sms_status: Option<ImsaServiceState>,
    pub voip_status: Option<ImsaServiceState>,
    pub vt_status: Option<ImsaServiceState>,
    pub ut_status: Option<ImsaServiceState>,
    pub sms_rat: Option<ImsaRatType>,
    pub voip_rat: Option<ImsaRatType>,
    pub vt_rat: Option<ImsaRatType>,
    pub ut_rat: Option<ImsaRatType>,
}

impl ImsaServiceInfo {
    /// Merge non-None fields from a partial `QMI_IMSA_SERVICE_STATUS_IND (0x0024)`
    /// or `GET_SERVICE_STATUS (0x0021)` update so omitted TLVs do not wipe active
    /// capabilities (e.g. UT).
    pub fn merge_from(&mut self, other: &Self) {
        if other.sms_status.is_some() {
            self.sms_status = other.sms_status;
        }
        if other.voip_status.is_some() {
            self.voip_status = other.voip_status;
        }
        if other.vt_status.is_some() {
            self.vt_status = other.vt_status;
        }
        if other.ut_status.is_some() {
            self.ut_status = other.ut_status;
        }
        if other.sms_rat.is_some() {
            self.sms_rat = other.sms_rat;
        }
        if other.voip_rat.is_some() {
            self.voip_rat = other.voip_rat;
        }
        if other.vt_rat.is_some() {
            self.vt_rat = other.vt_rat;
        }
        if other.ut_rat.is_some() {
            self.ut_rat = other.ut_rat;
        }
    }

    /// Converts modem-reported service states to Android `MmTelCapabilities` bitmask.
    pub fn to_mmtel_caps_mask(&self) -> u32 {
        let mut mask = 0u32;
        if self.voip_status.is_some_and(ImsaServiceState::is_available) {
            mask |= MMTEL_CAP_VOICE;
        }
        if self.vt_status.is_some_and(ImsaServiceState::is_available) {
            mask |= MMTEL_CAP_VIDEO;
        }
        if self.ut_status.is_some_and(ImsaServiceState::is_available) {
            mask |= MMTEL_CAP_UT;
        }
        if self.sms_status.is_some_and(ImsaServiceState::is_available) {
            mask |= MMTEL_CAP_SMS;
        }
        mask
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImssServiceEnableConfig {
    pub ims_service_enable: Option<bool>,
    pub volte_enabled: Option<bool>,
    pub vilte_enabled: Option<bool>,
    pub mobile_data_enabled: Option<bool>,
    pub wifi_calling_enabled: Option<bool>,
    pub ut_enabled: Option<bool>,
    pub smsoip_enabled: Option<bool>,
    pub vonr_enabled: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WmsRawSendResp {
    pub qmi_result: u16,
    pub qmi_error: u16,
    pub message_id: Option<u16>,
    pub rp_cause: Option<u16>,
    pub tp_cause: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmsMtSms {
    pub ack_needed: bool,
    pub sms_on_ims: bool,
    pub transaction_id: u32,
    pub format: u8,
    pub raw_pdu: Vec<u8>,
}

/// `QMI_IMSA_BIND_SUBSCRIPTION (0x0033)`: `TLV 0x10 u32 LE = slot`.
pub fn encode_imsa_bind_subscription(txn: u16, slot: u32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMSA_BIND_SUBSCRIPTION, 8);
    b.push_u32(0x10, slot);
    b.finish()
}

/// `QMI_IMSA_IND_REGISTER (0x0022)`: subscribe to reg, service, handover, PDP indications.
pub fn encode_imsa_ind_register(txn: u16) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMSA_IND_REGISTER, 16);
    b.push_u8(0x10, 1); // reg_status_config
    b.push_u8(0x11, 1); // service_status_config
    b.push_u8(0x12, 1); // rat_handover_config
    b.push_u8(0x13, 1); // pdp_status_config
    b.finish()
}

/// `QMI_IMSA_GET_REGISTRATION_STATUS (0x0020)`.
pub fn encode_imsa_get_registration_status(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_IMSA_GET_REGISTRATION_STATUS, 0).finish()
}

/// `QMI_IMSA_GET_SERVICE_STATUS (0x0021)`.
pub fn encode_imsa_get_service_status(txn: u16) -> Vec<u8> {
    TlvBuilder::new_request(txn, QMI_IMSA_GET_SERVICE_STATUS, 0).finish()
}

/// Decode `QMI_IMSA` `p_associated_uri` TLV (`u8 count`, then `count` entries
/// of `u8 uri_len` + ASCII/UTF-8 SIP/tel URI bytes).
fn decode_imsa_p_associated_uris(val: &[u8]) -> Vec<String> {
    if val.is_empty() {
        return Vec::new();
    }
    let count = val[0] as usize;
    let mut off = 1usize;
    let mut out = Vec::with_capacity(count.min(8));
    for _ in 0..count {
        if off >= val.len() {
            break;
        }
        let len = val[off] as usize;
        off += 1;
        if off + len > val.len() {
            break;
        }
        let uri = decode_utf8_trimmed(&val[off..off + len]);
        if !uri.is_empty() {
            out.push(uri);
        }
        off += len;
    }
    out
}

/// Decode `QMI_IMSA_GET_REGISTRATION_STATUS (0x0020)` response payload.
pub fn decode_imsa_get_registration_status_resp(payload: &[u8]) -> Option<ImsaRegistrationInfo> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut legacy_reg: Option<bool> = None;
    let mut explicit_status: Option<ImsaRegStatus> = None;
    let mut error_code: Option<u16> = None;
    let mut error_string: Option<String> = None;
    let mut network = ImsaRatType::Unknown;
    let mut p_associated_uris = Vec::new();

    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => legacy_reg = read_u8(val, 0).map(|b| b != 0),
            0x11 => error_code = read_u16_le(val, 0),
            0x12 => explicit_status = read_u32_le(val, 0).map(ImsaRegStatus::from_u32),
            0x13 => {
                let s = decode_utf8_trimmed(val);
                if !s.is_empty() {
                    error_string = Some(s);
                }
            }
            0x14 => {
                if let Some(rat) = read_u32_le(val, 0) {
                    network = ImsaRatType::from_u32(rat);
                }
            }
            0x15 => {
                p_associated_uris = decode_imsa_p_associated_uris(val);
            }
            _ => {}
        }
    }

    let status = match explicit_status {
        Some(s) => s,
        None => match legacy_reg? {
            true => ImsaRegStatus::Registered,
            false => ImsaRegStatus::NotRegistered,
        },
    };

    Some(ImsaRegistrationInfo {
        status,
        error_code,
        error_string,
        network,
        p_associated_uris,
    })
}

/// Decode `QMI_IMSA_REGISTRATION_STATUS_IND (0x0023)` indication payload.
pub fn decode_imsa_registration_status_ind(payload: &[u8]) -> Option<ImsaRegistrationInfo> {
    let mut legacy_reg: Option<bool> = None;
    let mut explicit_status: Option<ImsaRegStatus> = None;
    let mut error_code: Option<u16> = None;
    let mut error_string: Option<String> = None;
    let mut network = ImsaRatType::Unknown;
    let mut p_associated_uris = Vec::new();

    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x01 => legacy_reg = read_u8(val, 0).map(|b| b != 0),
            0x10 => error_code = read_u16_le(val, 0),
            0x11 => explicit_status = read_u32_le(val, 0).map(ImsaRegStatus::from_u32),
            0x12 => {
                let s = decode_utf8_trimmed(val);
                if !s.is_empty() {
                    error_string = Some(s);
                }
            }
            0x13 => {
                if let Some(rat) = read_u32_le(val, 0) {
                    network = ImsaRatType::from_u32(rat);
                }
            }
            0x14 => {
                p_associated_uris = decode_imsa_p_associated_uris(val);
            }
            _ => {}
        }
    }

    let status = match explicit_status {
        Some(s) => s,
        None => match legacy_reg? {
            true => ImsaRegStatus::Registered,
            false => ImsaRegStatus::NotRegistered,
        },
    };

    Some(ImsaRegistrationInfo {
        status,
        error_code,
        error_string,
        network,
        p_associated_uris,
    })
}

/// Decode `QMI_IMSA_GET_SERVICE_STATUS (0x0021)` response or
/// `QMI_IMSA_SERVICE_STATUS_IND (0x0024)` indication payload.
pub fn decode_imsa_service_status(payload: &[u8]) -> Option<ImsaServiceInfo> {
    if !result_ok_or_absent(payload) {
        return None;
    }
    let mut out = ImsaServiceInfo::default();
    let mut saw_any = false;
    for (tag, val) in TlvIter::new(payload) {
        match tag {
            0x10 => {
                out.sms_status = read_u32_le(val, 0).map(ImsaServiceState::from_u32);
                saw_any = true;
            }
            0x11 => {
                out.voip_status = read_u32_le(val, 0).map(ImsaServiceState::from_u32);
                saw_any = true;
            }
            0x12 => {
                out.vt_status = read_u32_le(val, 0).map(ImsaServiceState::from_u32);
                saw_any = true;
            }
            0x13 => {
                out.sms_rat = read_u32_le(val, 0).map(ImsaRatType::from_u32);
                saw_any = true;
            }
            0x14 => {
                out.voip_rat = read_u32_le(val, 0).map(ImsaRatType::from_u32);
                saw_any = true;
            }
            0x15 => {
                out.vt_rat = read_u32_le(val, 0).map(ImsaRatType::from_u32);
                saw_any = true;
            }
            0x16 => {
                out.ut_status = read_u32_le(val, 0).map(ImsaServiceState::from_u32);
                saw_any = true;
            }
            0x17 => {
                out.ut_rat = read_u32_le(val, 0).map(ImsaRatType::from_u32);
                saw_any = true;
            }
            _ => {}
        }
    }
    if saw_any || parse_qmi_result(payload).is_some() {
        Some(out)
    } else {
        None
    }
}

/// `QMI_IMSS_BIND_SUBSCRIPTION (0x0098)`: `TLV 0x01 u32 LE = slot`.
pub fn encode_imss_bind_subscription(txn: u16, slot: u32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMSS_BIND_SUBSCRIPTION, 8);
    b.push_u32(0x01, slot);
    b.finish()
}

/// `QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG (0x008F)` (SM8735 IDL v1.110).
///
/// Verified against `imss_qmi_idl_service_object_v01` in `lib-imscommon.so`:
/// - `0x10` u8: `voip_service_enabled` (VoLTE)
/// - `0x11` u8: `vt_service_enabled` (ViLTE)
/// - `0x12` u8: `mobile_data_enabled`
/// - `0x14` u8: `wifi_calling_enabled`
/// - `0x18` u8: `ims_service_enabled`
/// - `0x19` u8: `ut_enabled`
/// - `0x1A` u8: `sms_service_enabled` (SMSoIP)
pub fn encode_imss_set_service_enable_config(txn: u16, cfg: &ImssServiceEnableConfig) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG, 32);
    if let Some(v) = cfg.volte_enabled {
        b.push_u8(0x10, u8::from(v));
    }
    if let Some(v) = cfg.vilte_enabled {
        b.push_u8(0x11, u8::from(v));
    }
    if let Some(v) = cfg.mobile_data_enabled {
        b.push_u8(0x12, u8::from(v));
    }
    if let Some(v) = cfg.wifi_calling_enabled {
        b.push_u8(0x14, u8::from(v));
    }
    if let Some(v) = cfg.ims_service_enable {
        b.push_u8(0x18, u8::from(v));
    }
    if let Some(v) = cfg.ut_enabled {
        b.push_u8(0x19, u8::from(v));
    }
    if let Some(v) = cfg.smsoip_enabled {
        b.push_u8(0x1A, u8::from(v));
    }
    b.finish()
}

/// Format a 32-hex-char Linux `/proc/net/if_inet6` address into canonical compressed IPv6 text.
fn format_proc_ipv6_hex(hex: &str) -> Option<String> {
    if hex.len() != 32 {
        return None;
    }
    let mut segs = [0u16; 8];
    for (i, seg) in segs.iter_mut().enumerate() {
        *seg = u16::from_str_radix(&hex[i * 4..(i + 1) * 4], 16).ok()?;
    }
    let mut best_start = 8usize;
    let mut best_len = 0usize;
    let mut cur_start = 8usize;
    let mut cur_len = 0usize;
    for (i, &s) in segs.iter().enumerate() {
        if s == 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
            if cur_len > best_len && cur_len >= 2 {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }
    let mut out = String::with_capacity(40);
    let mut i = 0usize;
    while i < 8 {
        if i == best_start && best_len >= 2 {
            out.push_str("::");
            i += best_len;
            continue;
        }
        if i > 0 && !(i == best_start + best_len && best_len >= 2) {
            out.push(':');
        }
        use core::fmt::Write;
        let _ = write!(&mut out, "{:x}", segs[i]);
        i += 1;
    }
    Some(out)
}

/// Parse `/proc/net/if_inet6` contents and return all active global `rmnet_data*` IPv6 addresses
/// ordered from best to fallback (clean permanent > clean non-deprecated > permanent > non-deprecated > any;
/// highest `rmnet_dataN` first within each tier). Deduplicates identical addresses.
pub fn parse_proc_if_inet6_ims_ips(content: &str) -> Vec<String> {
    let mut deprecated_ifaces: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut entries: Vec<(u32, u32, String)> = Vec::new();

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(addr_hex), Some(_ifidx), Some(_plen), Some(scope_hex), Some(flags_hex), Some(iface)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        let Some(suffix) = iface.strip_prefix("rmnet_data") else {
            continue;
        };
        let Ok(iface_num) = suffix.parse::<u32>() else {
            continue;
        };
        if scope_hex != "00" {
            continue;
        }
        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        if (flags & 0x20) != 0 {
            deprecated_ifaces.insert(iface_num);
        }
        if let Some(formatted) = format_proc_ipv6_hex(addr_hex) {
            entries.push((iface_num, flags, formatted));
        }
    }

    let mut ranked: Vec<(u8, u32, String)> = entries
        .into_iter()
        .map(|(iface_num, flags, formatted)| {
            let is_clean = !deprecated_ifaces.contains(&iface_num);
            let is_non_dep = (flags & 0x20) == 0;
            let is_perm = (flags & 0x80) != 0;
            let tier = match (is_non_dep, is_clean, is_perm) {
                (true, true, true) => 0,
                (true, true, false) => 1,
                (true, false, true) => 2,
                (true, false, false) => 3,
                (false, _, _) => 4,
            };
            (tier, iface_num, formatted)
        })
        .collect();

    // Sort by best tier ascending, then highest rmnet_dataN descending.
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (_, _, ip) in ranked {
        if seen.insert(ip.clone()) {
            out.push(ip);
        }
    }
    out
}

/// Parse `/proc/net/if_inet6` contents and return ONLY clean non-deprecated global `rmnet_data*`
/// IPv6 addresses (interfaces with zero `0x20` deprecated addresses), ordered highest `rmnet_dataN` first.
pub fn parse_proc_if_inet6_ims_ips_clean(content: &str) -> Vec<String> {
    let mut deprecated_ifaces: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut entries: Vec<(u32, u32, String)> = Vec::new();

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(addr_hex), Some(_ifidx), Some(_plen), Some(scope_hex), Some(flags_hex), Some(iface)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        let Some(suffix) = iface.strip_prefix("rmnet_data") else {
            continue;
        };
        let Ok(iface_num) = suffix.parse::<u32>() else {
            continue;
        };
        if scope_hex != "00" {
            continue;
        }
        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        if (flags & 0x20) != 0 {
            deprecated_ifaces.insert(iface_num);
        }
        if let Some(formatted) = format_proc_ipv6_hex(addr_hex) {
            entries.push((iface_num, flags, formatted));
        }
    }

    let mut ranked: Vec<(u8, u32, String)> = entries
        .into_iter()
        .filter(|(iface_num, flags, _)| (flags & 0x20) == 0 && !deprecated_ifaces.contains(iface_num))
        .map(|(iface_num, flags, formatted)| {
            let tier = if (flags & 0x80) != 0 { 0 } else { 1 };
            (tier, iface_num, formatted)
        })
        .collect();

    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (_, _, ip) in ranked {
        if seen.insert(ip.clone()) {
            out.push(ip);
        }
    }
    out
}

/// Parse `/proc/net/if_inet6` contents and select the single best active global `rmnet_data*` IPv6 address.
pub fn parse_proc_if_inet6_ims_ip(content: &str) -> Option<String> {
    parse_proc_if_inet6_ims_ips(content).into_iter().next()
}

#[cfg(target_os = "android")]
fn discover_active_ims_ipv6_list() -> Vec<String> {
    match std::fs::read_to_string("/proc/net/if_inet6") {
        Ok(content) => parse_proc_if_inet6_ims_ips(&content),
        Err(_) => Vec::new(),
    }
}

#[cfg(target_os = "android")]
fn discover_clean_ims_ipv6_list() -> Vec<String> {
    match std::fs::read_to_string("/proc/net/if_inet6") {
        Ok(content) => parse_proc_if_inet6_ims_ips_clean(&content),
        Err(_) => Vec::new(),
    }
}

/// Per-slot IMS PDN addresses reported by Android `ConnectivityManager` (`NET_CAPABILITY_IMS`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SlotPdnAddresses {
    pub iface: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
}

/// Maps SM8735 `QMI_IMS_DCM` `eInstID` (`TLV 0x13`) to 0-based Android SIM slot index.
/// Live SM8735 MPSS sends `1` for Slot 0 and `2` for Slot 1; `0` / omitted maps to Slot 0.
pub fn dcm_inst_to_slot(inst_id: u32) -> i32 {
    if inst_id == 0 {
        0
    } else {
        (inst_id - 1) as i32
    }
}

/// Tracks active `QMI_IMS_DCM` PDPs across Dual-SIM (simultaneous Slot 0 + Slot 1 IMS PDNs).
#[derive(Debug, Default, Clone)]
pub struct DcmPdpTable {
    entries: std::collections::HashMap<u8, DcmPdpEntry>,
    last_deactivated_by_inst: std::collections::HashMap<u32, String>,
}

#[derive(Debug, Clone)]
struct DcmPdpEntry {
    inst_id: u32,
    apn_name: String,
    profile_num: u16,
    ipv6: Option<String>,
    ipv4: Option<String>,
}

impl DcmPdpTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocate or reuse a `pdp_id` (`1..=16`) for `(inst_id, apn_name, profile_num)` and bind
    /// a distinct IPv6 address from `candidates` when multiple IMS PDNs are active (Dual-SIM).
    pub fn activate(
        &mut self,
        inst_id: u32,
        apn_name: &str,
        profile_num: u16,
        candidates: &[String],
    ) -> (u8, Option<String>) {
        let (pdp_id, ipv6, _) =
            self.activate_with_ipv4(inst_id, apn_name, profile_num, candidates, None);
        (pdp_id, ipv6)
    }

    /// Allocate or reuse a `pdp_id` (`1..=16`) and store both IPv6 and IPv4 addresses for this PDP.
    pub fn activate_with_ipv4(
        &mut self,
        inst_id: u32,
        apn_name: &str,
        profile_num: u16,
        candidates: &[String],
        active_ipv4: Option<&str>,
    ) -> (u8, Option<String>, Option<String>) {
        // Reuse existing pdp_id if same modem instance + APN + profile re-activates.
        let existing_id = self
            .entries
            .iter()
            .find(|(_, e)| {
                e.inst_id == inst_id && e.apn_name == apn_name && e.profile_num == profile_num
            })
            .map(|(&id, _)| id);

        let pdp_id = existing_id.unwrap_or_else(|| {
            (1u8..=16u8)
                .find(|id| !self.entries.contains_key(id))
                .unwrap_or(1)
        });

        let other_ips: std::collections::HashSet<&str> = self
            .entries
            .iter()
            .filter(|(&id, _)| id != pdp_id)
            .filter_map(|(_, e)| e.ipv6.as_deref())
            .collect();
        let stale_ip = self.last_deactivated_by_inst.get(&inst_id).map(String::as_str);

        // Prefer an IPv6 not bound to another SIM's active PDP and not equal to our own stale IP.
        let picked = candidates
            .iter()
            .find(|ip| !other_ips.contains(ip.as_str()) && stale_ip != Some(ip.as_str()))
            .or_else(|| candidates.iter().find(|ip| !other_ips.contains(ip.as_str())))
            .or_else(|| candidates.first())
            .cloned();
        let picked_v4 = active_ipv4
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        self.entries.insert(
            pdp_id,
            DcmPdpEntry {
                inst_id,
                apn_name: apn_name.to_string(),
                profile_num,
                ipv6: picked.clone(),
                ipv4: picked_v4.clone(),
            },
        );
        (pdp_id, picked, picked_v4)
    }

    pub fn deactivate(&mut self, pdp_id: u8, fallback_inst: u32) {
        if let Some(removed) = self.entries.remove(&pdp_id) {
            if let Some(ip) = removed.ipv6 {
                self.last_deactivated_by_inst.insert(removed.inst_id, ip);
            }
        } else {
            self.last_deactivated_by_inst.remove(&fallback_inst);
        }
    }

    pub fn ip_for_pdp(&self, pdp_id: u8) -> Option<&str> {
        self.entries.get(&pdp_id).and_then(|e| e.ipv6.as_deref())
    }

    pub fn ipv4_for_pdp(&self, pdp_id: u8) -> Option<&str> {
        self.entries.get(&pdp_id).and_then(|e| e.ipv4.as_deref())
    }

    pub fn last_deactivated_for_inst(&self, inst_id: u32) -> Option<&str> {
        self.last_deactivated_by_inst.get(&inst_id).map(String::as_str)
    }

    pub fn is_ip_bound_to_other_inst(&self, inst_id: u32, ip: &str) -> bool {
        self.entries
            .values()
            .any(|e| e.inst_id != inst_id && e.ipv6.as_deref() == Some(ip))
    }
}

/// Encode `ims_dcm_ip_address_type_v01` (`TYPE[0]` in `lib-imscommon.so`):
/// `family_type: u32 LE` (`0 = IPv4`, `1 = IPv6`) + `ipaddr_len: u8` + ASCII bytes (max 40).
fn encode_dcm_ip_type0(family: u32, ip_ascii: &str) -> Vec<u8> {
    let bytes = ip_ascii.as_bytes();
    let len = bytes.len().min(40);
    let mut out = Vec::with_capacity(5 + len);
    out.extend_from_slice(&family.to_le_bytes());
    out.push(len as u8);
    out.extend_from_slice(&bytes[..len]);
    out
}

/// Handle a single incoming MPSS `QMI_IMS_DCM (0x0302)` request frame using a persistent
/// Dual-SIM `DcmPdpTable` and return the QMI response (and indication, when applicable) frames.
pub fn handle_ims_dcm_request_with_table(
    frame: &[u8],
    table: &mut DcmPdpTable,
    active_ipv6_candidates: &[String],
    active_ipv4: Option<&str>,
) -> Vec<Vec<u8>> {
    let Some((hdr, payload)) = decode_qmi_frame(frame) else {
        return Vec::new();
    };
    if hdr.ctrl_flags != QMI_CTRL_REQ {
        return Vec::new();
    }

    match hdr.msg_id {
        QMI_IMS_DCM_PDP_ACTIVATE => {
            let mut apn_name = String::new();
            let mut apn_type = 0u32;
            let mut rat_type = 2u32;
            let mut requested_family = 1u32;
            let mut profile_num = 0u16;
            if let Some(t01) = find_tlv(payload, 0x01) {
                // SM8735 QMI_IMS_DCM TYPE[2] wire layout (verified from live MPSS capture & lib-imscommon.so):
                //   u8 apn_len, [u8; apn_len] apn_name,
                //   u32 LE apn_type, u32 LE rat_type, u32 LE family_type, u16 LE profile_num
                if let Some(&slen) = t01.first() {
                    let slen = slen as usize;
                    if 1 + slen <= t01.len() {
                        apn_name = String::from_utf8_lossy(&t01[1..1 + slen]).into_owned();
                        let off = 1 + slen;
                        if off + 4 <= t01.len() {
                            apn_type = u32::from_le_bytes([
                                t01[off],
                                t01[off + 1],
                                t01[off + 2],
                                t01[off + 3],
                            ]);
                        }
                        if off + 8 <= t01.len() {
                            rat_type = u32::from_le_bytes([
                                t01[off + 4],
                                t01[off + 5],
                                t01[off + 6],
                                t01[off + 7],
                            ]);
                        }
                        if off + 12 <= t01.len() {
                            requested_family = u32::from_le_bytes([
                                t01[off + 8],
                                t01[off + 9],
                                t01[off + 10],
                                t01[off + 11],
                            ]);
                        }
                        if off + 14 <= t01.len() {
                            profile_num = u16::from_le_bytes([t01[off + 12], t01[off + 13]]);
                        }
                    }
                }
            }
            let cookie = find_tlv(payload, 0x10).and_then(|v| {
                if v.len() >= 4 {
                    Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
                } else {
                    None
                }
            });
            let inst_id = find_tlv(payload, 0x13).and_then(|v| {
                if v.len() >= 4 {
                    Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
                } else {
                    None
                }
            });
            let (pdp_id, active_ipv6, active_ipv4_stored) = table.activate_with_ipv4(
                inst_id.unwrap_or(0),
                &apn_name,
                profile_num,
                active_ipv6_candidates,
                active_ipv4,
            );
            ims_log(&format!(
                "QMI_IMS_DCM PDP_ACTIVATE txn={} pdp_id={} apn='{}' apn_type={} rat={} fam={} prof={} cookie={:?} inst={:?} ipv6={:?} ipv4={:?}",
                hdr.txn_id, pdp_id, apn_name, apn_type, rat_type, requested_family, profile_num, cookie, inst_id, active_ipv6, active_ipv4_stored
            ));

            // Wire-exact RESP 0x0020 (verified against lib-imscommon.so imsQmiDcmPdpActivateHandler):
            //   TLV 0x02: qmi_response_type_v01
            //   TLV 0x10: pdp_id (u8)
            //   TLV 0x11: cookie (u32, echoed from REQ TLV 0x10)
            //   TLV 0x12: eInstID (u32, echoed from REQ TLV 0x13)
            let mut rsp = TlvBuilder::new(QMI_CTRL_RESP, hdr.txn_id, QMI_IMS_DCM_PDP_ACTIVATE, 28);
            rsp.push_raw(QMI_TLV_RESULT, &[0, 0, 0, 0]);
            rsp.push_u8(0x10, pdp_id);
            if let Some(c) = cookie {
                rsp.push_u32(0x11, c);
            }
            if let Some(inst) = inst_id {
                rsp.push_u32(0x12, inst);
            }

            let active_v6_ref = active_ipv6.as_deref();
            let active_v4_ref = active_ipv4_stored.as_deref();
            let (fam, ip_opt) = if requested_family == 0 {
                if let Some(v4) = active_v4_ref {
                    (0u32, Some(v4))
                } else {
                    (1u32, active_v6_ref)
                }
            } else if let Some(v6) = active_v6_ref {
                (1u32, Some(v6))
            } else {
                (0u32, active_v4_ref)
            };

            // Wire-exact IND 0x0020 (verified against lib-imscommon.so onServiceStatusChange):
            //   TLV 0x02: qmi_response_type_v01
            //   TLV 0x01: pdp_id (u8)
            //   TLV 0x10: cookie (u32, echoed from REQ TLV 0x10)
            //   TLV 0x11: addr_info (TYPE[0]: u32 family + u8 len + ascii IP)
            //   TLV 0x12: eInstID (u32, echoed from REQ TLV 0x13)
            let mut ind = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_IMS_DCM_PDP_ACTIVATE, 80);
            if let Some(ip) = ip_opt {
                ind.push_raw(QMI_TLV_RESULT, &[0, 0, 0, 0]);
                ind.push_u8(0x01, pdp_id);
                if let Some(c) = cookie {
                    ind.push_u32(0x10, c);
                }
                let t0 = encode_dcm_ip_type0(fam, ip);
                ind.push_raw(0x11, &t0);
                if let Some(inst) = inst_id {
                    ind.push_u32(0x12, inst);
                }
            } else {
                ind.push_raw(QMI_TLV_RESULT, &[1, 0, 0x44, 0]);
                ind.push_u8(0x01, pdp_id);
                if let Some(c) = cookie {
                    ind.push_u32(0x10, c);
                }
                if let Some(inst) = inst_id {
                    ind.push_u32(0x12, inst);
                }
            }

            vec![rsp.finish(), ind.finish()]
        }
        QMI_IMS_DCM_PDP_DEACTIVATE => {
            let pdp_id = find_tlv(payload, 0x01)
                .and_then(|v| v.first().copied())
                .unwrap_or(1);
            let inst_id = find_tlv(payload, 0x10).and_then(|v| {
                if v.len() >= 4 {
                    Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
                } else {
                    None
                }
            });
            table.deactivate(pdp_id, inst_id.unwrap_or(0));
            ims_log(&format!(
                "QMI_IMS_DCM PDP_DEACTIVATE txn={} pdp_id={} inst={:?}",
                hdr.txn_id, pdp_id, inst_id
            ));
            let mut rsp =
                TlvBuilder::new(QMI_CTRL_RESP, hdr.txn_id, QMI_IMS_DCM_PDP_DEACTIVATE, 20);
            rsp.push_raw(QMI_TLV_RESULT, &[0, 0, 0, 0]);
            rsp.push_u8(0x10, pdp_id);
            if let Some(inst) = inst_id {
                rsp.push_u32(0x11, inst);
            }
            vec![rsp.finish()]
        }
        QMI_IMS_DCM_GET_IP_ADDRESS => {
            let pdp_id = find_tlv(payload, 0x01)
                .and_then(|v| v.first().copied())
                .unwrap_or(1);
            let inst_id = find_tlv(payload, 0x10).and_then(|v| {
                if v.len() >= 4 {
                    Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
                } else {
                    None
                }
            });
            let pdp_v6 = table.ip_for_pdp(pdp_id);
            let pdp_v4 = table.ipv4_for_pdp(pdp_id);
            let resolved_v6 = pdp_v6.or_else(|| {
                if pdp_v4.is_none() {
                    active_ipv6_candidates.first().map(String::as_str)
                } else {
                    None
                }
            });
            let resolved_v4 = pdp_v4.or(active_ipv4);
            ims_log(&format!(
                "QMI_IMS_DCM GET_IP_ADDRESS txn={} pdp_id={} inst={:?} ipv6={:?} ipv4={:?}",
                hdr.txn_id, pdp_id, inst_id, resolved_v6, resolved_v4
            ));
            let mut rsp =
                TlvBuilder::new(QMI_CTRL_RESP, hdr.txn_id, QMI_IMS_DCM_GET_IP_ADDRESS, 20);
            rsp.push_raw(QMI_TLV_RESULT, &[0, 0, 0, 0]);
            rsp.push_u8(0x10, pdp_id);
            if let Some(inst) = inst_id {
                rsp.push_u32(0x11, inst);
            }

            let mut out = vec![rsp.finish()];
            if let Some(ip) = resolved_v6.or(resolved_v4) {
                let fam = if resolved_v6.is_some() { 1u32 } else { 0u32 };
                let mut ind =
                    TlvBuilder::new(QMI_CTRL_IND, 0, QMI_IMS_DCM_GET_IP_ADDRESS, 72);
                ind.push_u8(0x01, pdp_id);
                let t0 = encode_dcm_ip_type0(fam, ip);
                ind.push_raw(0x10, &t0);
                if let Some(inst) = inst_id {
                    ind.push_u32(0x11, inst);
                }
                out.push(ind.finish());
            }
            out
        }
        other => {
            let mut hex = String::with_capacity(payload.len().min(64) * 2);
            for &b in payload.iter().take(64) {
                use core::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            ims_log(&format!(
                "QMI_IMS_DCM REQ msg=0x{:04X} txn={} len={} hex={}",
                other,
                hdr.txn_id,
                payload.len(),
                hex
            ));
            let mut rsp = TlvBuilder::new(QMI_CTRL_RESP, hdr.txn_id, other, 12);
            rsp.push_raw(QMI_TLV_RESULT, &[0, 0, 0, 0]);
            vec![rsp.finish()]
        }
    }
}

/// Stateless single-request wrapper around `handle_ims_dcm_request_with_table`.
pub fn handle_ims_dcm_request(
    frame: &[u8],
    active_ipv6: Option<&str>,
    active_ipv4: Option<&str>,
) -> Vec<Vec<u8>> {
    let mut table = DcmPdpTable::new();
    let candidates: Vec<String> = active_ipv6.map(|s| vec![s.to_string()]).unwrap_or_default();
    handle_ims_dcm_request_with_table(frame, &mut table, &candidates, active_ipv4)
}

/// Register and run the `QMI_IMS_DCM (0x0302)` AP CSI server over `AF_QIPCRTR` so MPSS
/// can activate the IMS PDN and receive the live `rmnet_data*` IPv6 address.
#[cfg(target_os = "android")]
fn ims_dcm_server_loop(
    shutdown: Arc<AtomicBool>,
    slot_pdns: Arc<Mutex<BTreeMap<i32, SlotPdnAddresses>>>,
) {
    let fd = unsafe { socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        ims_log(&format!("QMI_IMS_DCM socket(AF_QIPCRTR) failed errno={}", last_errno()));
        return;
    }

    let mut local = SockAddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: 0,
        sq_port: 0,
    };
    let _ = unsafe {
        bind(
            fd,
            (&local as *const SockAddrQrtr).cast::<c_void>(),
            core::mem::size_of::<SockAddrQrtr>() as u32,
        )
    };
    let mut len = core::mem::size_of::<SockAddrQrtr>() as u32;
    if unsafe { getsockname(fd, (&mut local as *mut SockAddrQrtr).cast::<c_void>(), &mut len) } < 0
    {
        ims_log(&format!("QMI_IMS_DCM getsockname failed errno={}", last_errno()));
        unsafe { close(fd) };
        return;
    }

    let mut pkt = [0u8; 20];
    pkt[0..4].copy_from_slice(&QRTR_TYPE_NEW_SERVER.to_le_bytes());
    pkt[4..8].copy_from_slice(&QMI_SVC_IMS_DCM.to_le_bytes());
    // QRTR instance field encodes (version & 0xff) | (instance << 8): version=1, instance=0 -> 1.
    pkt[8..12].copy_from_slice(&1u32.to_le_bytes());
    pkt[12..16].copy_from_slice(&local.sq_node.to_le_bytes());
    pkt[16..20].copy_from_slice(&local.sq_port.to_le_bytes());

    let ctrl_dst = SockAddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: local.sq_node,
        sq_port: QRTR_PORT_CTRL,
    };
    let sent = unsafe {
        sendto(
            fd,
            pkt.as_ptr(),
            pkt.len(),
            0,
            &ctrl_dst,
            core::mem::size_of::<SockAddrQrtr>() as u32,
        )
    };
    if sent < 0 {
        ims_log(&format!(
            "QMI_IMS_DCM NEW_SERVER sendto failed errno={}",
            last_errno()
        ));
        unsafe { close(fd) };
        return;
    }
    ims_log(&format!(
        "QMI_IMS_DCM (0x0302) AP CSI server registered on node={} port={}",
        local.sq_node, local.sq_port
    ));

    let mut rx_buf = [0u8; QMI_RX_BUF_SIZE];
    let mut pdp_table = DcmPdpTable::new();
    while !shutdown.load(Ordering::Acquire) {
        match poll_fd(fd, POLLIN, QMI_IND_POLL_TIMEOUT_MS) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(_) => break,
        }
        let mut src = SockAddrQrtr::default();
        let mut src_len = core::mem::size_of::<SockAddrQrtr>() as u32;
        let n = unsafe {
            recvfrom(
                fd,
                rx_buf.as_mut_ptr(),
                rx_buf.len(),
                MSG_DONTWAIT,
                &mut src,
                &mut src_len,
            )
        };
        if n <= 0 {
            continue;
        }
        if src.sq_port == QRTR_PORT_CTRL {
            continue;
        }
        let frame = &rx_buf[..n as usize];
        let parsed = decode_qmi_frame(frame);
        let msg_id = parsed.map(|(h, _)| h.msg_id).unwrap_or(0);
        let req_inst_id = parsed
            .and_then(|(_, payload)| find_tlv(payload, 0x13))
            .and_then(|v| {
                if v.len() >= 4 {
                    Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
                } else {
                    None
                }
            })
            .unwrap_or(0);

        let slot_id = dcm_inst_to_slot(req_inst_id);
        let lookup_slot_pdn = || -> Option<SlotPdnAddresses> {
            slot_pdns.lock().ok().and_then(|m| m.get(&slot_id).cloned())
        };

        let (candidates, active_ipv4) = if msg_id == QMI_IMS_DCM_PDP_ACTIVATE {
            // MPSS often sends PDP_ACTIVATE 20-300ms before ConnectivityService/netd finishes
            // assigning the new rmnet_data* IP address after Airplane Mode / PDN bounce.
            // Prefer exact slot-scoped IMS LinkProperties from ConnectivityManager (prevents
            // picking internet PDNs like jionet or the other SIM's IP on Dual-SIM, and supports
            // IPv4-only IMS carriers), falling back to /proc/net/if_inet6 only if absent.
            let stale_ip = pdp_table
                .last_deactivated_for_inst(req_inst_id)
                .map(str::to_string);
            let mut picked_v6 = Vec::new();
            let mut picked_v4: Option<String> = None;
            let mut from_slot_map = false;
            for _ in 0..50 {
                if let Some(pdn) = lookup_slot_pdn() {
                    let v6_fresh = pdn
                        .ipv6
                        .as_deref()
                        .filter(|ip| stale_ip.as_deref() != Some(*ip));
                    let v4_fresh = pdn.ipv4.as_deref().filter(|ip| !ip.is_empty());
                    if v6_fresh.is_some() || v4_fresh.is_some() {
                        if let Some(v6) = v6_fresh {
                            picked_v6.push(v6.to_string());
                        }
                        picked_v4 = v4_fresh.map(str::to_string);
                        from_slot_map = true;
                        break;
                    }
                }
                let list = discover_clean_ims_ipv6_list();
                let has_fresh = list.iter().any(|ip| {
                    stale_ip.as_deref() != Some(ip.as_str())
                        && !pdp_table.is_ip_bound_to_other_inst(req_inst_id, ip)
                });
                if has_fresh {
                    picked_v6 = list;
                    break;
                }
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            if !from_slot_map && picked_v6.is_empty() && picked_v4.is_none() {
                if let Some(pdn) = lookup_slot_pdn() {
                    if let Some(v6) = pdn.ipv6 {
                        picked_v6.push(v6);
                    }
                    picked_v4 = pdn.ipv4;
                } else {
                    picked_v6 = discover_active_ims_ipv6_list();
                }
            }
            (picked_v6, picked_v4)
        } else if let Some(pdn) = lookup_slot_pdn() {
            let v6 = pdn.ipv6.into_iter().collect::<Vec<_>>();
            (v6, pdn.ipv4)
        } else {
            (discover_active_ims_ipv6_list(), None)
        };
        let replies = handle_ims_dcm_request_with_table(
            frame,
            &mut pdp_table,
            &candidates,
            active_ipv4.as_deref(),
        );
        for reply in replies {
            let _ = unsafe {
                sendto(
                    fd,
                    reply.as_ptr(),
                    reply.len(),
                    0,
                    &src,
                    core::mem::size_of::<SockAddrQrtr>() as u32,
                )
            };
        }
    }

    unsafe { close(fd) };
}

/// `QMI_WMS` bind subscription for SMSoIP (`0x004C`): `TLV 0x01 u8 = slot`.
pub fn encode_wms_bind_subscription_ims(txn: u16, slot: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_WMS_BIND_SUBSCRIPTION_IMS, 4);
    b.push_u8(0x01, slot);
    b.finish()
}

/// `QMI_WMS_SET_EVENT_REPORT (0x0001)` (`TLV 0x10 = report_mt_message`).
pub fn encode_wms_set_event_report(txn: u16, enable: bool) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_WMS_SET_EVENT_REPORT, 4);
    b.push_u8(0x10, u8::from(enable));
    b.finish()
}

/// `QMI_WMS_IND_REGISTER (0x0047)` (`TLV 0x10 = reg_transport_layer_info`, `TLV 0x11 = reg_nw_reg_info`).
pub fn encode_wms_ind_register(txn: u16, enable: bool) -> Vec<u8> {
    let v = u8::from(enable);
    let mut b = TlvBuilder::new_request(txn, QMI_WMS_IND_REGISTER, 8);
    b.push_u8(0x10, v);
    b.push_u8(0x11, v);
    b.finish()
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let s = hex.trim();
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

/// `QMI_WMS_RAW_SEND (0x0020)` for SMSoIP:
/// - `TLV 0x01`: `format (0x06 = GW_PP) || len (u16 LE) || SMSC || TPDU`
/// - `TLV 0x13`: `sms_on_ims = 1`
pub fn encode_wms_raw_send_ims(txn: u16, smsc_hex: &str, tpdu: &[u8]) -> Option<Vec<u8>> {
    if tpdu.is_empty() {
        return None;
    }
    let mut raw = Vec::with_capacity(1 + smsc_hex.len() / 2 + tpdu.len());
    if let Some(smsc_bytes) = decode_hex_bytes(smsc_hex) {
        raw.extend_from_slice(&smsc_bytes);
    } else {
        // Empty SMSC address byte (0x00) instructs the modem to use the SIM default SMSC.
        raw.push(0x00);
    }
    raw.extend_from_slice(tpdu);

    let pdu_len = raw.len().min((u16::MAX as usize) - 3);
    let mut tlv01 = Vec::with_capacity(3 + pdu_len);
    tlv01.push(WMS_FORMAT_GW_PP);
    tlv01.extend_from_slice(&(pdu_len as u16).to_le_bytes());
    tlv01.extend_from_slice(&raw[..pdu_len]);

    let mut b = TlvBuilder::new_request(txn, QMI_WMS_RAW_SEND, 3 + tlv01.len() + 4);
    b.push_raw(0x01, &tlv01);
    b.push_u8(0x13, 1); // sms_on_ims = true
    Some(b.finish())
}

/// Decode `QMI_WMS_RAW_SEND (0x0020)` response payload:
/// - `TLV 0x02`: `(qmi_result, qmi_error)`
/// - `TLV 0x01`: `message_id: u16 LE`
/// - `TLV 0x12`: `gw_cause_info` (`rp_cause: u16 LE` + `tp_cause: u8`)
pub fn decode_wms_raw_send_resp(payload: &[u8]) -> WmsRawSendResp {
    let (qmi_result, qmi_error) = parse_qmi_result(payload).unwrap_or((1, QMI_ERR_MALFORMED_MSG));
    let message_id = find_tlv(payload, 0x01).and_then(|v| read_u16_le(v, 0));
    let (rp_cause, tp_cause) = match find_tlv(payload, 0x12) {
        Some(v) if v.len() >= 3 => (read_u16_le(v, 0), read_u8(v, 2)),
        Some(v) if v.len() >= 2 => (read_u16_le(v, 0), None),
        _ => (None, None),
    };
    WmsRawSendResp {
        qmi_result,
        qmi_error,
        message_id,
        rp_cause,
        tp_cause,
    }
}

/// `QMI_WMS_SEND_ACK (0x0037)` for SMSoIP (SM8735 wire-exact):
/// - `TLV 0x01` (6 bytes): `transaction_id (u32 LE) || message_protocol (0x01 = 3GPP GW) || is_success (u8)`
/// - `TLV 0x11` (2 bytes, on failure only): `rp_cause (u8) || tp_cause (u8)`
/// - `TLV 0x12`: `sms_on_ims = 1`
pub fn encode_wms_send_ack_ims(
    txn: u16,
    transaction_id: u32,
    success: bool,
    rp_cause: Option<u16>,
    tp_cause: Option<u8>,
) -> Vec<u8> {
    let mut ack = [0u8; 6];
    ack[0..4].copy_from_slice(&transaction_id.to_le_bytes());
    ack[4] = WMS_DOMAIN_GW;
    ack[5] = u8::from(success);

    let mut b = TlvBuilder::new_request(txn, QMI_WMS_SEND_ACK, 20);
    b.push_raw(0x01, &ack);
    if !success {
        let rp = rp_cause.unwrap_or(0x006F) as u8;
        let tp = tp_cause.unwrap_or(0xFF);
        b.push_raw(0x11, &[rp, tp]);
    }
    b.push_u8(0x12, 1); // sms_on_ims = true
    b.finish()
}

/// Decode `QMI_WMS_EVENT_REPORT_IND (0x0001)` transfer-route MT SMS (`TLV 0x11` or `0x10`),
/// prepending the mandatory 3GPP SMSC prefix (`TLV 0x15` if structurally valid, else `[0x00]`)
/// for `format == 0x06` (`GW_PP`) and extracting `TLV 0x16` (`sms_on_ims`).
pub fn decode_wms_event_report_ind(payload: &[u8]) -> Option<WmsMtSms> {
    let smsc_tlv = find_tlv(payload, 0x15);
    let sms_on_ims = find_tlv(payload, 0x16)
        .and_then(|v| v.first().copied())
        .unwrap_or(0)
        != 0;
    let parse_tlv = |tlv: &[u8]| -> Option<WmsMtSms> {
        if tlv.len() < 8 {
            return None;
        }
        let ack_needed = tlv[0] == 0x00;
        let transaction_id = u32::from_le_bytes([tlv[1], tlv[2], tlv[3], tlv[4]]);
        let format = tlv[5];
        let data_len = u16::from_le_bytes([tlv[6], tlv[7]]) as usize;
        let end = 8usize.checked_add(data_len)?;
        if tlv.len() < end {
            return None;
        }
        let tpdu = &tlv[8..end];
        let raw_pdu = if format == 0x06 {
            let mut out = Vec::with_capacity(tpdu.len() + 16);
            if let Some(sc) = smsc_tlv {
                if sc.len() >= 2 && (sc[0] as usize) + 1 == sc.len() && (sc[1] & 0x80) != 0 {
                    out.extend_from_slice(sc);
                } else {
                    out.push(0x00);
                }
            } else {
                out.push(0x00);
            }
            out.extend_from_slice(tpdu);
            out
        } else {
            tpdu.to_vec()
        };
        Some(WmsMtSms {
            ack_needed,
            sms_on_ims,
            transaction_id,
            format,
            raw_pdu,
        })
    };

    if let Some(tlv) = find_tlv(payload, 0x11) {
        if let Some(mt) = parse_tlv(tlv) {
            return Some(mt);
        }
    }
    if let Some(tlv) = find_tlv(payload, 0x10) {
        if let Some(mt) = parse_tlv(tlv) {
            return Some(mt);
        }
    }
    None
}

// ============================================================================
// Wire Framing Codec
// ============================================================================

/// Decoded 24-byte `YIMS` frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub slot_id: i32,
    pub opcode: u32,
    pub token: u32,
    pub payload_len: u32,
}

/// Decodes and validates a 24-byte big-endian `YIMS` header.
pub fn decode_header(hdr: &[u8]) -> Option<FrameHeader> {
    if hdr.len() < HEADER_SIZE {
        return None;
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let version = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let slot_id = i32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let opcode = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let token = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let payload_len = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);

    if magic != PROTOCOL_MAGIC
        || version != PROTOCOL_VERSION
        || (payload_len as usize) > MAX_PAYLOAD_BYTES
    {
        return None;
    }

    Some(FrameHeader {
        slot_id,
        opcode,
        token,
        payload_len,
    })
}

/// Encodes a complete big-endian `YIMS` frame into `out`.
pub fn encode_frame(slot_id: i32, opcode: u32, token: u32, payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(HEADER_SIZE + payload.len());
    out.extend_from_slice(&PROTOCOL_MAGIC.to_be_bytes());
    out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&slot_id.to_be_bytes());
    out.extend_from_slice(&opcode.to_be_bytes());
    out.extend_from_slice(&token.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

// ============================================================================
// Native Event Callback & Stateful IMS Engine
// ============================================================================

/// C-ABI callback invoked by the engine when emitting `EVT_*` notifications.
pub type YasvaraImsEventCallback = Option<
    unsafe extern "C" fn(
        user_ctx: *mut c_void,
        slot_id: i32,
        event_opcode: u32,
        token: u32,
        payload: *const u8,
        payload_len: usize,
    ),
>;

#[derive(Clone, Copy)]
struct CallbackBinding {
    cb: YasvaraImsEventCallback,
    user_ctx: *mut c_void,
}

// SAFETY: The C++ IPC server guarantees `user_ctx` points to a process-lifetime
// synchronized state struct and `cb` is thread-safe.
unsafe impl Send for CallbackBinding {}

#[derive(Debug, Clone)]
struct OutboundEvent {
    slot_id: i32,
    opcode: u32,
    token: u32,
    payload: Vec<u8>,
}

#[inline]
pub fn is_ims_voice_call_type(call_type: u8) -> bool {
    matches!(
        call_type,
        VOICE_CALL_TYPE_VOICE_IP
            | VOICE_CALL_TYPE_VT
            | VOICE_CALL_TYPE_EMERGENCY_IP
            | VOICE_CALL_TYPE_EMERGENCY_VT
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmiImsCallStatus {
    pub call_id: u8,
    pub raw_state: u8,
    pub call_type: u8,
    pub is_mt: bool,
    pub is_video: bool,
    pub number: String,
    pub end_reason: u16,
}

fn build_qmi_req(txn_id: u16, msg_id: u16, tlvs: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(QMI_HDR_LEN + tlvs.len());
    out.push(QMI_CTRL_REQ);
    out.extend_from_slice(&txn_id.to_le_bytes());
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
    out.extend_from_slice(tlvs);
    out
}

fn push_tlv(buf: &mut Vec<u8>, tag: u8, val: &[u8]) {
    buf.push(tag);
    buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
    buf.extend_from_slice(val);
}

/// Encode `QMI_VOICE_BIND_SUBSCRIPTION` (`0x0044`): `TLV 0x01` = `u8` slot (`0=PRIMARY, 1=SECONDARY`).
pub fn encode_voice_bind_subscription(txn_id: u16, slot: u8) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(4);
    push_tlv(&mut tlvs, 0x01, &[slot]);
    build_qmi_req(txn_id, QMI_VOICE_BIND_SUBSCRIPTION, &tlvs)
}

/// Encode `QMI_VOICE_IND_REGISTER` (`0x0003`) for DTMF (`0x10`), SUPS (`0x12`),
/// call events / `ALL_CALL_STATUS_IND` (`0x13`), and speech codec (`0x15`).
pub fn encode_voice_ind_register(txn_id: u16) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(16);
    push_tlv(&mut tlvs, 0x10, &[1]);
    push_tlv(&mut tlvs, 0x12, &[1]);
    push_tlv(&mut tlvs, 0x13, &[1]);
    push_tlv(&mut tlvs, 0x15, &[1]);
    build_qmi_req(txn_id, QMI_VOICE_IND_REGISTER, &tlvs)
}

/// Strip `tel:` / `sip:` URI wrappers so `QMI_VOICE_DIAL_CALL` receives a clean dial string.
pub fn normalize_dial_number(raw: &str) -> String {
    let s = raw.trim();
    let stripped = s
        .strip_prefix("tel:")
        .or_else(|| s.strip_prefix("sip:"))
        .unwrap_or(s);
    let no_params = stripped.split(';').next().unwrap_or(stripped);
    let user_part = no_params.split('@').next().unwrap_or(no_params);
    user_part.trim().to_string()
}

/// Encode `QMI_VOICE_DIAL_CALL` (`0x0020`) for VoLTE (`0x02`) / ViLTE (`0x03`) / Emergency IP (`0x0B`).
pub fn encode_voice_dial_call_ims(txn_id: u16, number: &str, call_type: u8) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(16 + number.len());
    push_tlv(&mut tlvs, 0x01, number.as_bytes());
    push_tlv(&mut tlvs, 0x10, &[call_type]);
    build_qmi_req(txn_id, QMI_VOICE_DIAL_CALL, &tlvs)
}

/// Encode `QMI_VOICE_END_CALL` (`0x0021`).
pub fn encode_voice_end_call(txn_id: u16, call_id: u8) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(4);
    push_tlv(&mut tlvs, 0x01, &[call_id]);
    build_qmi_req(txn_id, QMI_VOICE_END_CALL, &tlvs)
}

/// Encode `QMI_VOICE_ANSWER_CALL` (`0x0022`).
pub fn encode_voice_answer_call_ims(
    txn_id: u16,
    call_id: u8,
    call_type: u8,
    reject: bool,
) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(12);
    push_tlv(&mut tlvs, 0x01, &[call_id]);
    push_tlv(&mut tlvs, 0x10, &[call_type]);
    if reject {
        push_tlv(&mut tlvs, 0x15, &[VOICE_ANSWER_REJECT_FLAG]);
    }
    build_qmi_req(txn_id, QMI_VOICE_ANSWER_CALL, &tlvs)
}

/// Encode `QMI_VOICE_MANAGE_CALLS` (`0x0031`).
pub fn encode_voice_manage_calls(txn_id: u16, sups_type: u8, call_id: Option<u8>) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(8);
    push_tlv(&mut tlvs, 0x01, &[sups_type]);
    if let Some(id) = call_id {
        if id != 0 {
            push_tlv(&mut tlvs, 0x10, &[id]);
        }
    }
    build_qmi_req(txn_id, QMI_VOICE_MANAGE_CALLS, &tlvs)
}

/// Encode `QMI_VOICE_START_CONT_DTMF` (`0x0029`).
pub fn encode_voice_start_cont_dtmf(txn_id: u16, call_id: u8, digit: u8) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(5);
    push_tlv(&mut tlvs, 0x01, &[call_id, digit]);
    build_qmi_req(txn_id, QMI_VOICE_START_CONT_DTMF, &tlvs)
}

/// Encode `QMI_VOICE_STOP_CONT_DTMF` (`0x002A`).
pub fn encode_voice_stop_cont_dtmf(txn_id: u16, call_id: u8) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(4);
    push_tlv(&mut tlvs, 0x01, &[call_id]);
    build_qmi_req(txn_id, QMI_VOICE_STOP_CONT_DTMF, &tlvs)
}

/// Decode `call_id` from `QMI_VOICE_DIAL_CALL` / `END_CALL` / `ANSWER_CALL` response.
pub fn decode_voice_call_id_resp(payload: &[u8]) -> Result<u8, u16> {
    let (res, err) = parse_qmi_result(payload).ok_or(QMI_ERR_MALFORMED_MSG)?;
    if res != QMI_RESULT_SUCCESS {
        return Err(err);
    }
    if let Some(tlv) = find_tlv(payload, 0x10).or_else(|| find_tlv(payload, 0x01)) {
        if let Some(&call_id) = tlv.first() {
            return Ok(call_id);
        }
    }
    Err(QMI_ERR_MALFORMED_MSG)
}

/// Decode `QMI_VOICE_ALL_CALL_STATUS_IND` (`0x002E`) filtering strictly for IMS/IP calls
/// (`call_type` in `{0x02, 0x03, 0x0B, 0x0D}`).
pub fn decode_voice_all_call_status_ims(payload: &[u8]) -> Option<Vec<QmiImsCallStatus>> {
    let call_tlv = find_tlv(payload, 0x01)?;
    if call_tlv.is_empty() {
        return None;
    }
    let count = call_tlv[0] as usize;
    let mut out = Vec::with_capacity(count);
    let mut off = 1usize;

    for _ in 0..count {
        if off + 7 > call_tlv.len() {
            return None;
        }
        let call_id = call_tlv[off];
        let raw_state = call_tlv[off + 1];
        let call_type = call_tlv[off + 2];
        let direction = call_tlv[off + 3];
        off += 7;

        if !is_ims_voice_call_type(call_type) {
            continue;
        }
        out.push(QmiImsCallStatus {
            call_id,
            raw_state,
            call_type,
            is_mt: direction == 0x02,
            is_video: matches!(call_type, VOICE_CALL_TYPE_VT | VOICE_CALL_TYPE_EMERGENCY_VT),
            number: String::new(),
            end_reason: 0,
        });
    }

    // Parse optional remote_party_number array (`TLV 0x10`).
    if let Some(num_tlv) = find_tlv(payload, 0x10) {
        if !num_tlv.is_empty() {
            let num_count = num_tlv[0] as usize;
            let mut noff = 1usize;
            for _ in 0..num_count {
                if noff + 3 > num_tlv.len() {
                    break;
                }
                let cid = num_tlv[noff];
                let _pi = num_tlv[noff + 1];
                let nlen = num_tlv[noff + 2] as usize;
                noff += 3;
                if noff + nlen > num_tlv.len() {
                    break;
                }
                if let Ok(num_str) = core::str::from_utf8(&num_tlv[noff..noff + nlen]) {
                    if let Some(entry) = out.iter_mut().find(|c| c.call_id == cid) {
                        entry.number = num_str.to_string();
                    }
                }
                noff += nlen;
            }
        }
    }

    // Parse optional call_end_reason array (`TLV 0x20`: `[call_id, reason_lo, reason_hi]`).
    if let Some(cer_tlv) = find_tlv(payload, 0x20) {
        if !cer_tlv.is_empty() {
            let cer_count = cer_tlv[0] as usize;
            let mut coff = 1usize;
            for _ in 0..cer_count {
                if coff + 3 > cer_tlv.len() {
                    break;
                }
                let cid = cer_tlv[coff];
                let reason = u16::from_le_bytes([cer_tlv[coff + 1], cer_tlv[coff + 2]]);
                if let Some(entry) = out.iter_mut().find(|c| c.call_id == cid) {
                    entry.end_reason = reason;
                }
                coff += 3;
            }
        }
    }

    Some(out)
}

struct ActiveCall {
    dialog: CallDialog,
    audio_rtp: RtpPacketizer,
    _jitter_buf: AdaptiveJitterBuffer<ComfortNoisePlc>,
    dtmf_gen: DtmfGenerator,
    muted: bool,
    held: bool,
    is_video: bool,
    modem_call_id: Option<u8>,
    rtp_packets_sent: u32,
}

/// Per-slot live QRTR/QMI clients (`QMI_IMSA`, `QMI_IMSS`, `QMI_WMS`, `QMI_VOICE`).
struct QmiSlotClients {
    imsa: Option<QrtrServiceClient>,
    imss: Option<QrtrServiceClient>,
    wms: Option<QrtrServiceClient>,
    voice: Option<QrtrServiceClient>,
}

impl QmiSlotClients {
    fn new() -> Self {
        Self {
            imsa: None,
            imss: None,
            wms: None,
            voice: None,
        }
    }

    fn ensure_imsa(
        &mut self,
        slot_id: i32,
        indications: &mut Vec<(QmiHeader, Vec<u8>)>,
    ) -> Option<&mut QrtrServiceClient> {
        if self.imsa.is_none() {
            if let Ok(mut client) = QrtrServiceClient::open_and_discover(QMI_SVC_IMSA) {
                let slot = slot_id.max(0) as u32;
                let txn_bind = client.alloc_txn_id();
                let req_bind = encode_imsa_bind_subscription(txn_bind, slot);
                let _ = client.rpc(
                    &req_bind,
                    QMI_IMSA_BIND_SUBSCRIPTION,
                    txn_bind,
                    QMI_RPC_TIMEOUT_MS,
                    indications,
                );

                let txn_ind = client.alloc_txn_id();
                let req_ind = encode_imsa_ind_register(txn_ind);
                let _ = client.rpc(
                    &req_ind,
                    QMI_IMSA_IND_REGISTER,
                    txn_ind,
                    QMI_RPC_TIMEOUT_MS,
                    indications,
                );
                self.imsa = Some(client);
            }
        }
        self.imsa.as_mut()
    }

    fn ensure_imss(&mut self, slot_id: i32) -> Option<&mut QrtrServiceClient> {
        if self.imss.is_none() {
            if let Ok(mut client) = QrtrServiceClient::open_and_discover(QMI_SVC_IMSS) {
                let slot = slot_id.max(0) as u32;
                let txn_bind = client.alloc_txn_id();
                let req_bind = encode_imss_bind_subscription(txn_bind, slot);
                let mut ignored_inds = Vec::new();
                let _ = client.rpc(
                    &req_bind,
                    QMI_IMSS_BIND_SUBSCRIPTION,
                    txn_bind,
                    QMI_RPC_TIMEOUT_MS,
                    &mut ignored_inds,
                );
                self.imss = Some(client);
            }
        }
        self.imss.as_mut()
    }

    fn ensure_wms(&mut self, slot_id: i32) -> Option<&mut QrtrServiceClient> {
        if self.wms.is_none() {
            if let Ok(mut client) = QrtrServiceClient::open_and_discover(QMI_SVC_WMS) {
                let slot = slot_id.max(0) as u8;
                let mut ignored_inds = Vec::new();

                let txn_bind = client.alloc_txn_id();
                let req_bind = encode_wms_bind_subscription_ims(txn_bind, slot);
                let _ = client.rpc(
                    &req_bind,
                    QMI_WMS_BIND_SUBSCRIPTION_IMS,
                    txn_bind,
                    QMI_RPC_TIMEOUT_MS,
                    &mut ignored_inds,
                );

                let txn_evt = client.alloc_txn_id();
                let req_evt = encode_wms_set_event_report(txn_evt, true);
                let _ = client.rpc(
                    &req_evt,
                    QMI_WMS_SET_EVENT_REPORT,
                    txn_evt,
                    QMI_RPC_TIMEOUT_MS,
                    &mut ignored_inds,
                );

                let txn_ind = client.alloc_txn_id();
                let req_ind = encode_wms_ind_register(txn_ind, true);
                let _ = client.rpc(
                    &req_ind,
                    QMI_WMS_IND_REGISTER,
                    txn_ind,
                    QMI_RPC_TIMEOUT_MS,
                    &mut ignored_inds,
                );

                self.wms = Some(client);
            }
        }
        self.wms.as_mut()
    }

    fn ensure_voice(&mut self, slot_id: i32) -> Option<&mut QrtrServiceClient> {
        if self.voice.is_none() {
            if let Ok(mut client) = QrtrServiceClient::open_and_discover(QMI_SVC_VOICE) {
                let slot = slot_id.max(0) as u8;
                let mut ignored_inds = Vec::new();

                let txn_bind = client.alloc_txn_id();
                let req_bind = encode_voice_bind_subscription(txn_bind, slot);
                let bind_res = client
                    .rpc(
                        &req_bind,
                        QMI_VOICE_BIND_SUBSCRIPTION,
                        txn_bind,
                        QMI_RPC_TIMEOUT_MS,
                        &mut ignored_inds,
                    )
                    .ok()
                    .and_then(|p| parse_qmi_result(&p));

                let txn_ind = client.alloc_txn_id();
                let req_ind = encode_voice_ind_register(txn_ind);
                let ind_res = client
                    .rpc(
                        &req_ind,
                        QMI_VOICE_IND_REGISTER,
                        txn_ind,
                        QMI_RPC_TIMEOUT_MS,
                        &mut ignored_inds,
                    )
                    .ok()
                    .and_then(|p| parse_qmi_result(&p));

                ims_log(&format!(
                    "QMI_VOICE init slot={} bind={:?} ind_reg={:?}",
                    slot_id, bind_res, ind_res
                ));
                self.voice = Some(client);
            }
        }
        self.voice.as_mut()
    }
}

struct SlotState {
    sub_id: i32,
    registration: ImsRegistration,
    modem_reg_status: ImsaRegStatus,
    modem_reg_network: ImsaRatType,
    modem_service_info: ImsaServiceInfo,
    capabilities_mask: u32,
    tty_mode: i32,
    tb_call_waiting: bool,
    sip_delegate_active: bool,
    next_session_id: u64,
    next_audio_port: u16,
    next_video_port: u16,
    calls: BTreeMap<String, ActiveCall>,
    total_rtp_packets: u32,
    last_mt_sms_txn_id: Option<u32>,
    qmi: QmiSlotClients,
}

impl SlotState {
    fn new(slot_id: i32) -> Self {
        let home_domain = format!("ims.slot{slot_id}.yasvara.local");
        let impi = format!("slot{slot_id}@{home_domain}");
        let impu = format!("sip:slot{slot_id}@{home_domain}");
        let config = ImsRegConfig {
            impi,
            impu,
            home_domain,
            local_ip: "fe80::1".to_string(),
            local_port: 5060 + (slot_id.max(0) as u16) * 2,
            transport: Transport::Udp,
            access_network_info: PAccessNetworkInfo::e_utran_fdd("510010000000001"),
            security_client: Vec::new(),
            expires: DEFAULT_IMS_EXPIRES,
            instance_id: None,
            enable_vilte: true,
            enable_smsoip: true,
        };
        let call_id = format!("reg-slot{slot_id}@yasvara");
        let from_tag = format!("tag-slot{slot_id}");
        Self {
            sub_id: -1,
            registration: ImsRegistration::new(config, call_id, from_tag),
            modem_reg_status: ImsaRegStatus::NotRegistered,
            modem_reg_network: ImsaRatType::Unknown,
            modem_service_info: ImsaServiceInfo::default(),
            capabilities_mask: 0,
            tty_mode: 0,
            tb_call_waiting: false,
            sip_delegate_active: false,
            next_session_id: 1,
            next_audio_port: 49152 + (slot_id.max(0) as u16) * 100,
            next_video_port: 49200 + (slot_id.max(0) as u16) * 100,
            calls: BTreeMap::new(),
            total_rtp_packets: 0,
            last_mt_sms_txn_id: None,
            qmi: QmiSlotClients::new(),
        }
    }

    fn alloc_audio_port(&mut self) -> u16 {
        let p = self.next_audio_port;
        self.next_audio_port = self.next_audio_port.wrapping_add(2);
        p
    }

    fn alloc_video_port(&mut self) -> u16 {
        let p = self.next_video_port;
        self.next_video_port = self.next_video_port.wrapping_add(2);
        p
    }

    /// Apply a real modem `ImsaRegistrationInfo` (from `GET_REGISTRATION_STATUS` or
    /// `REGISTRATION_STATUS_IND`) and produce an authentic `EVT_REG_STATE_CHANGED`
    /// (plus `EVT_REG_URI_CHANGED` when `p_associated_uri` is present).
    fn apply_modem_reg_status(
        &mut self,
        slot_id: i32,
        token: u32,
        info: &ImsaRegistrationInfo,
        events: &mut Vec<OutboundEvent>,
    ) {
        self.modem_reg_status = info.status;
        self.modem_reg_network = info.network;
        self.registration.state = info.status.to_sip_reg_state();
        if info.status == ImsaRegStatus::NotRegistered {
            self.modem_service_info = ImsaServiceInfo::default();
            self.capabilities_mask = 0;
        }

        let mut body = format!(
            "state={};rat={};subId={}",
            info.status.as_str(),
            info.network.to_android_reg_tech(),
            self.sub_id
        );
        if info.status == ImsaRegStatus::LimitedRegistered {
            body.push_str(";limited=true");
        }
        if let Some(code) = info.error_code {
            body.push_str(&format!(";errCode={code}"));
        }
        if let Some(ref msg) = info.error_string {
            body.push_str(&format!(";errMsg={msg}"));
        }
        events.push(OutboundEvent {
            slot_id,
            opcode: EVT_REG_STATE_CHANGED,
            token,
            payload: body.into_bytes(),
        });
        if !info.p_associated_uris.is_empty() {
            let uri_body = format!("uri={}", info.p_associated_uris.join(","));
            events.push(OutboundEvent {
                slot_id,
                opcode: EVT_REG_URI_CHANGED,
                token,
                payload: uri_body.into_bytes(),
            });
        }
    }

    /// Apply a real modem `ImsaServiceInfo` (from `GET_SERVICE_STATUS` or
    /// `SERVICE_STATUS_IND`), merging partial updates, and produce an authentic
    /// `EVT_CAPABILITY_STATUS`.
    fn apply_modem_service_status(
        &mut self,
        slot_id: i32,
        token: u32,
        info: &ImsaServiceInfo,
    ) -> OutboundEvent {
        self.modem_service_info.merge_from(info);
        let mask = self.modem_service_info.to_mmtel_caps_mask();
        self.capabilities_mask = mask;
        let voice = u8::from((mask & MMTEL_CAP_VOICE) != 0);
        let video = u8::from((mask & MMTEL_CAP_VIDEO) != 0);
        let ut = u8::from((mask & MMTEL_CAP_UT) != 0);
        let sms = u8::from((mask & MMTEL_CAP_SMS) != 0);
        let body = format!("caps={mask};voice={voice};video={video};ut={ut};sms={sms}");
        OutboundEvent {
            slot_id,
            opcode: EVT_CAPABILITY_STATUS,
            token,
            payload: body.into_bytes(),
        }
    }

    /// Dispatch a single decoded `QMI_IMSA` indication (`0x0023` or `0x0024`).
    fn handle_imsa_indication(
        &mut self,
        slot_id: i32,
        msg_id: u16,
        payload: &[u8],
        events: &mut Vec<OutboundEvent>,
    ) {
        match msg_id {
            QMI_IMSA_REGISTRATION_STATUS_IND => {
                if let Some(info) = decode_imsa_registration_status_ind(payload) {
                    self.apply_modem_reg_status(slot_id, 0, &info, events);
                }
            }
            QMI_IMSA_SERVICE_STATUS_IND => {
                if let Some(info) = decode_imsa_service_status(payload) {
                    events.push(self.apply_modem_service_status(slot_id, 0, &info));
                }
            }
            _ => {}
        }
    }

    /// Dispatch a single decoded `QMI_WMS` indication (`0x0001` MT SMSoIP).
    fn handle_wms_indication(
        &mut self,
        slot_id: i32,
        msg_id: u16,
        payload: &[u8],
        events: &mut Vec<OutboundEvent>,
    ) {
        if msg_id == QMI_WMS_EVENT_REPORT_IND {
            if let Some(mt) = decode_wms_event_report_ind(payload) {
                if mt.format == 0x06 && !mt.sms_on_ims {
                    // CS MT SMS belongs to yasvara_rild (IRadioMessaging); do not hijack in IMS.
                    return;
                }
                self.last_mt_sms_txn_id = Some(mt.transaction_id);
                let hdr = format!(
                    "txnId={};fmt=3gpp;ackNeeded={};pduLen={}",
                    mt.transaction_id,
                    mt.ack_needed,
                    mt.raw_pdu.len()
                );
                let mut out = hdr.into_bytes();
                out.push(0);
                out.extend_from_slice(&mt.raw_pdu);
                events.push(OutboundEvent {
                    slot_id,
                    opcode: EVT_SMS_RECEIVED,
                    token: mt.transaction_id,
                    payload: out,
                });
            }
        }
    }

    /// Dispatch a single decoded `QMI_VOICE` indication (`0x002E` `ALL_CALL_STATUS_IND`)
    /// for IMS/VoLTE/ViLTE calls (`call_type` in `{0x02, 0x03, 0x0B, 0x0D}`).
    fn handle_voice_indication(
        &mut self,
        slot_id: i32,
        msg_id: u16,
        payload: &[u8],
        events: &mut Vec<OutboundEvent>,
    ) {
        if msg_id != QMI_VOICE_ALL_CALL_STATUS_IND {
            return;
        }
        let Some(entries) = decode_voice_all_call_status_ims(payload) else {
            return;
        };

        for entry in entries {
            let mut matched_key = self
                .calls
                .iter()
                .find(|(_, c)| c.modem_call_id == Some(entry.call_id))
                .map(|(k, _)| k.clone());

            if matched_key.is_none() && !entry.is_mt {
                if let Some((k, c)) = self
                    .calls
                    .iter_mut()
                    .find(|(_, c)| c.modem_call_id.is_none())
                {
                    c.modem_call_id = Some(entry.call_id);
                    matched_key = Some(k.clone());
                }
            }

            // New incoming MT VoLTE/ViLTE call (0x02 INCOMING, 0x07 WAITING, 0x0A SETUP).
            if matched_key.is_none() && entry.is_mt && matches!(entry.raw_state, 0x02 | 0x07 | 0x0A)
            {
                let call_id = format!("mt-{}-{}", slot_id, entry.call_id);
                let session_id = self.next_session_id;
                self.next_session_id = self.next_session_id.wrapping_add(1);
                let audio_port = self.alloc_audio_port();
                let local_ip = self.registration.config.local_ip.clone();
                let sdp_offer = if entry.is_video {
                    let video_port = self.alloc_video_port();
                    SdpSession::build_vilte_offer(&local_ip, audio_port, video_port, session_id)
                } else {
                    SdpSession::build_volte_offer(&local_ip, audio_port, session_id)
                };
                let remote_uri = if entry.number.is_empty() {
                    "tel:unknown".to_string()
                } else {
                    format!("tel:{}", entry.number)
                };
                let params = OutgoingCallParams {
                    call_id: call_id.clone(),
                    local_tag: format!("tag-{session_id}"),
                    local_uri: self.registration.preferred_identity().to_string(),
                    remote_uri,
                    local_contact: self.registration.config.local_contact_uri(),
                    local_via_host: self.registration.config.local_via_host(),
                    transport: self.registration.config.transport,
                    route_set: self.registration.service_route_uris(),
                    access_network_info: Some(self.registration.config.access_network_info.clone()),
                    sdp_offer,
                    is_video: entry.is_video,
                };
                let (mut dialog, _) = CallDialog::start_outgoing(params);
                dialog.state = CallState::Incoming;
                let ssrc = 0x5956_0000u32 ^ (session_id as u32);
                self.calls.insert(
                    call_id.clone(),
                    ActiveCall {
                        dialog,
                        audio_rtp: RtpPacketizer::new(ssrc, 107, 1, 0),
                        _jitter_buf: AdaptiveJitterBuffer::with_default_plc(
                            JitterConfig::default(),
                        ),
                        dtmf_gen: DtmfGenerator::new(16_000, 20),
                        muted: false,
                        held: false,
                        is_video: entry.is_video,
                        modem_call_id: Some(entry.call_id),
                        rtp_packets_sent: 0,
                    },
                );
                ims_log(&format!(
                    "QMI_VOICE MT VoLTE slot={} modem_cid={} callId={} caller={} video={}",
                    slot_id, entry.call_id, call_id, entry.number, entry.is_video
                ));
                let body = format!(
                    "callId={};caller={};video={};modemCallId={}",
                    call_id, entry.number, entry.is_video, entry.call_id
                );
                events.push(OutboundEvent {
                    slot_id,
                    opcode: EVT_INCOMING_CALL,
                    token: entry.call_id as u32,
                    payload: body.into_bytes(),
                });
                continue;
            }

            let Some(call_id) = matched_key else {
                continue;
            };

            let (state_str, next_dialog_state, is_held, is_ended) = match entry.raw_state {
                0x01 | 0x04 => ("CALLING", CallState::Calling, false, false),
                0x02 | 0x07 | 0x0A => ("INCOMING", CallState::Incoming, false, false),
                0x05 => ("ALERTING", CallState::Ringing, false, false),
                0x03 => ("ESTABLISHED", CallState::Established, false, false),
                0x06 => ("HOLDING", CallState::Established, true, false),
                0x08 | 0x09 => ("TERMINATED", CallState::Terminated, false, true),
                _ => continue,
            };

            let mut changed = true;
            if is_ended {
                self.calls.remove(&call_id);
            } else if let Some(call) = self.calls.get_mut(&call_id) {
                changed = call.dialog.state != next_dialog_state || call.held != is_held;
                call.dialog.state = next_dialog_state;
                call.held = is_held;
            }

            if changed {
                ims_log(&format!(
                    "QMI_VOICE IND slot={} modem_cid={} callId={} raw_state=0x{:02X} -> {} held={} reason={}",
                    slot_id, entry.call_id, call_id, entry.raw_state, state_str, is_held, entry.end_reason
                ));
                let body = format!(
                    "callId={};state={};video={};held={};modemCallId={};reason={}",
                    call_id, state_str, entry.is_video, is_held, entry.call_id, entry.end_reason
                );
                events.push(OutboundEvent {
                    slot_id,
                    opcode: EVT_CALL_STATE_CHANGED,
                    token: entry.call_id as u32,
                    payload: body.into_bytes(),
                });
            }
        }
    }
}

struct EngineInner {
    callback: CallbackBinding,
    slots: BTreeMap<i32, SlotState>,
    slot_pdns: Arc<Mutex<BTreeMap<i32, SlotPdnAddresses>>>,
}

/// Opaque C-ABI handle for the Yasvara OSS IMS engine.
pub struct YasvaraImsEngine {
    inner: Arc<Mutex<EngineInner>>,
    shutdown: Arc<AtomicBool>,
    ind_thread: Mutex<Option<JoinHandle<()>>>,
    dcm_thread: Mutex<Option<JoinHandle<()>>>,
}

fn reg_state_code(state: RegState) -> u32 {
    match state {
        RegState::Unregistered => 0,
        RegState::RegisteringInitial => 1,
        RegState::Challenged401 => 2,
        RegState::RegisteringAuth => 3,
        RegState::Registered => 4,
        RegState::ReRegistering => 5,
        RegState::Deregistering => 6,
        RegState::Failed => 7,
    }
}

fn call_state_name(state: CallState) -> &'static str {
    match state {
        CallState::Idle => "IDLE",
        CallState::Calling => "CALLING",
        CallState::Incoming => "INCOMING",
        CallState::EarlyMedia => "EARLY_MEDIA",
        CallState::Ringing => "RINGING",
        CallState::Established => "ESTABLISHED",
        CallState::ReNegotiating => "RENEGOTIATING",
        CallState::Terminating => "TERMINATING",
        CallState::Terminated => "TERMINATED",
    }
}

fn parse_kv(payload: &[u8]) -> BTreeMap<&str, &str> {
    let mut map = BTreeMap::new();
    let Ok(text) = core::str::from_utf8(payload) else {
        return map;
    };
    for part in text.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim(), v.trim());
        }
    }
    map
}

fn dispatch_events(binding: CallbackBinding, events: &[OutboundEvent]) {
    if let Some(cb) = binding.cb {
        for ev in events {
            // SAFETY: Callback registered by caller; payload slice lives for this call.
            unsafe {
                cb(
                    binding.user_ctx,
                    ev.slot_id,
                    ev.opcode,
                    ev.token,
                    ev.payload.as_ptr(),
                    ev.payload.len(),
                );
            }
        }
    }
}

impl YasvaraImsEngine {
    /// Lazily spawns the background QRTR indication listener thread once any live
    /// `QMI_IMSA`, `QMI_WMS`, or `QMI_VOICE` socket is open.
    fn ensure_indication_thread(&self) {
        let has_live_fd = self
            .inner
            .lock()
            .ok()
            .map(|inner| {
                inner.slots.values().any(|s| {
                    s.qmi.imsa.is_some() || s.qmi.wms.is_some() || s.qmi.voice.is_some()
                })
            })
            .unwrap_or(false);
        if !has_live_fd {
            return;
        }

        let Ok(mut guard) = self.ind_thread.lock() else {
            return;
        };
        if guard.is_some() {
            return;
        }

        let inner = Arc::clone(&self.inner);
        let shutdown = Arc::clone(&self.shutdown);
        let handle = thread::Builder::new()
            .name("yasvara-ims-qmi-ind".to_string())
            .spawn(move || qmi_indication_loop(inner, shutdown));
        if let Ok(h) = handle {
            *guard = Some(h);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QmiWatchKind {
    Imsa,
    Wms,
    Voice,
}

fn qmi_indication_loop(inner: Arc<Mutex<EngineInner>>, shutdown: Arc<AtomicBool>) {
    let mut rx_buf = [0u8; QMI_RX_BUF_SIZE];
    while !shutdown.load(Ordering::Acquire) {
        // Snapshot (slot_id, kind, fd) without holding the mutex across poll().
        let mut watch: Vec<(i32, QmiWatchKind, i32)> = Vec::new();
        if let Ok(guard) = inner.lock() {
            for (&slot_id, slot) in &guard.slots {
                if let Some(ref imsa) = slot.qmi.imsa {
                    if imsa.fd() >= 0 {
                        watch.push((slot_id, QmiWatchKind::Imsa, imsa.fd()));
                    }
                }
                if let Some(ref wms) = slot.qmi.wms {
                    if wms.fd() >= 0 {
                        watch.push((slot_id, QmiWatchKind::Wms, wms.fd()));
                    }
                }
                if let Some(ref voice) = slot.qmi.voice {
                    if voice.fd() >= 0 {
                        watch.push((slot_id, QmiWatchKind::Voice, voice.fd()));
                    }
                }
            }
        }

        if watch.is_empty() {
            thread::sleep(std::time::Duration::from_millis(QMI_IND_POLL_TIMEOUT_MS as u64));
            continue;
        }

        let mut pfds: Vec<PollFd> = watch
            .iter()
            .map(|&(_, _, fd)| PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            })
            .collect();

        let ready = unsafe { poll(pfds.as_mut_ptr(), pfds.len(), QMI_IND_POLL_TIMEOUT_MS) };
        if ready <= 0 {
            continue;
        }

        let mut events = Vec::new();
        let mut binding = CallbackBinding {
            cb: None,
            user_ctx: core::ptr::null_mut(),
        };

        if let Ok(mut guard) = inner.lock() {
            binding = guard.callback;
            for (i, &(slot_id, kind, expected_fd)) in watch.iter().enumerate() {
                if (pfds[i].revents & (POLLIN | POLLERR | POLLHUP)) == 0 {
                    continue;
                }
                let Some(slot) = guard.slots.get_mut(&slot_id) else {
                    continue;
                };
                match kind {
                    QmiWatchKind::Imsa => {
                        let mut dropped = false;
                        if let Some(ref imsa) = slot.qmi.imsa {
                            if imsa.fd() == expected_fd {
                                match imsa.recv_nonblocking(&mut rx_buf) {
                                    Ok((len, src)) => {
                                        if src.sq_port == QRTR_PORT_CTRL {
                                            if let Some((cmd, _)) =
                                                parse_qrtr_ctrl_pkt(&rx_buf[..len])
                                            {
                                                if cmd == QRTR_TYPE_DEL_SERVER
                                                    || cmd == QRTR_TYPE_BYE
                                                {
                                                    dropped = true;
                                                }
                                            }
                                        } else if let Some((hdr, payload)) =
                                            decode_qmi_frame(&rx_buf[..len])
                                        {
                                            if hdr.ctrl_flags == QMI_CTRL_IND {
                                                slot.handle_imsa_indication(
                                                    slot_id,
                                                    hdr.msg_id,
                                                    payload,
                                                    &mut events,
                                                );
                                            }
                                        }
                                    }
                                    Err(ETIMEDOUT) => {}
                                    Err(_) => dropped = true,
                                }
                            }
                        }
                        if dropped {
                            slot.qmi.imsa = None;
                            let info = ImsaRegistrationInfo {
                                status: ImsaRegStatus::NotRegistered,
                                error_code: None,
                                error_string: Some("modem_ssr".to_string()),
                                network: ImsaRatType::Unknown,
                                p_associated_uris: Vec::new(),
                            };
                            slot.apply_modem_reg_status(slot_id, 0, &info, &mut events);
                        }
                    }
                    QmiWatchKind::Wms => {
                        let mut dropped = false;
                        if let Some(ref wms) = slot.qmi.wms {
                            if wms.fd() == expected_fd {
                                match wms.recv_nonblocking(&mut rx_buf) {
                                    Ok((len, src)) => {
                                        if src.sq_port == QRTR_PORT_CTRL {
                                            if let Some((cmd, _)) =
                                                parse_qrtr_ctrl_pkt(&rx_buf[..len])
                                            {
                                                if cmd == QRTR_TYPE_DEL_SERVER
                                                    || cmd == QRTR_TYPE_BYE
                                                {
                                                    dropped = true;
                                                }
                                            }
                                        } else if let Some((hdr, payload)) =
                                            decode_qmi_frame(&rx_buf[..len])
                                        {
                                            if hdr.ctrl_flags == QMI_CTRL_IND {
                                                slot.handle_wms_indication(
                                                    slot_id,
                                                    hdr.msg_id,
                                                    payload,
                                                    &mut events,
                                                );
                                            }
                                        }
                                    }
                                    Err(ETIMEDOUT) => {}
                                    Err(_) => dropped = true,
                                }
                            }
                        }
                        if dropped {
                            slot.qmi.wms = None;
                        }
                    }
                    QmiWatchKind::Voice => {
                        let mut dropped = false;
                        if let Some(ref voice) = slot.qmi.voice {
                            if voice.fd() == expected_fd {
                                match voice.recv_nonblocking(&mut rx_buf) {
                                    Ok((len, src)) => {
                                        if src.sq_port == QRTR_PORT_CTRL {
                                            if let Some((cmd, _)) =
                                                parse_qrtr_ctrl_pkt(&rx_buf[..len])
                                            {
                                                if cmd == QRTR_TYPE_DEL_SERVER
                                                    || cmd == QRTR_TYPE_BYE
                                                {
                                                    dropped = true;
                                                }
                                            }
                                        } else if let Some((hdr, payload)) =
                                            decode_qmi_frame(&rx_buf[..len])
                                        {
                                            if hdr.ctrl_flags == QMI_CTRL_IND {
                                                slot.handle_voice_indication(
                                                    slot_id,
                                                    hdr.msg_id,
                                                    payload,
                                                    &mut events,
                                                );
                                            }
                                        }
                                    }
                                    Err(ETIMEDOUT) => {}
                                    Err(_) => dropped = true,
                                }
                            }
                        }
                        if dropped {
                            slot.qmi.voice = None;
                        }
                    }
                }
            }
        }

        if !events.is_empty() {
            dispatch_events(binding, &events);
        }
    }
}

impl EngineInner {
    fn slot_mut(&mut self, slot_id: i32) -> &mut SlotState {
        self.slots
            .entry(slot_id)
            .or_insert_with(|| SlotState::new(slot_id))
    }

    fn query_imsa_status(slot: &mut SlotState, slot_id: i32, token: u32) -> Vec<OutboundEvent> {
        let mut events = Vec::new();
        let mut pending_inds = Vec::new();

        let (reg_resp, svc_resp) = {
            let Some(imsa) = slot.qmi.ensure_imsa(slot_id, &mut pending_inds) else {
                return events;
            };
            let txn_reg = imsa.alloc_txn_id();
            let req_reg = encode_imsa_get_registration_status(txn_reg);
            let reg_resp = imsa
                .rpc(
                    &req_reg,
                    QMI_IMSA_GET_REGISTRATION_STATUS,
                    txn_reg,
                    QMI_RPC_TIMEOUT_MS,
                    &mut pending_inds,
                )
                .ok();

            let txn_svc = imsa.alloc_txn_id();
            let req_svc = encode_imsa_get_service_status(txn_svc);
            let svc_resp = imsa
                .rpc(
                    &req_svc,
                    QMI_IMSA_GET_SERVICE_STATUS,
                    txn_svc,
                    QMI_RPC_TIMEOUT_MS,
                    &mut pending_inds,
                )
                .ok();
            (reg_resp, svc_resp)
        };

        if let Some(payload) = reg_resp {
            if let Some(info) = decode_imsa_get_registration_status_resp(&payload) {
                slot.apply_modem_reg_status(slot_id, token, &info, &mut events);
            }
        }
        if let Some(payload) = svc_resp {
            if let Some(info) = decode_imsa_service_status(&payload) {
                events.push(slot.apply_modem_service_status(slot_id, token, &info));
            }
        }
        for (hdr, payload) in pending_inds {
            slot.handle_imsa_indication(slot_id, hdr.msg_id, &payload, &mut events);
        }
        events
    }

    fn handle_command(
        &mut self,
        slot_id: i32,
        opcode: u32,
        token: u32,
        payload: &[u8],
    ) -> (i32, Vec<OutboundEvent>) {
        let mut events = Vec::new();
        let slot = self.slot_mut(slot_id);

        match opcode {
            CMD_ENABLE_IMS => {
                let kv = parse_kv(payload);
                if let Some(sub) = kv.get("subId").and_then(|s| s.parse::<i32>().ok()) {
                    slot.sub_id = sub;
                }
                // Bind QMI_IMSS and enable IMS + VoLTE/ViLTE/UT/SMSoIP on modem (0x008F).
                if let Some(imss) = slot.qmi.ensure_imss(slot_id) {
                    let txn = imss.alloc_txn_id();
                    let cfg = ImssServiceEnableConfig {
                        ims_service_enable: Some(true),
                        volte_enabled: Some(true),
                        vilte_enabled: Some(true),
                        mobile_data_enabled: Some(true),
                        ut_enabled: Some(true),
                        smsoip_enabled: Some(true),
                        ..ImssServiceEnableConfig::default()
                    };
                    let req = encode_imss_set_service_enable_config(txn, &cfg);
                    let mut ignored = Vec::new();
                    match imss.rpc(
                        &req,
                        QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG,
                        txn,
                        QMI_RPC_TIMEOUT_MS,
                        &mut ignored,
                    ) {
                        Ok(resp) => {
                            let res = parse_qmi_result(&resp);
                            ims_log(&format!(
                                "QMI_IMSS SET_SERVICE_ENABLE (0x008F) slot={} res={:?}",
                                slot_id, res
                            ));
                        }
                        Err(e) => {
                            ims_log(&format!(
                                "QMI_IMSS SET_SERVICE_ENABLE (0x008F) slot={} rpc err={}",
                                slot_id, e
                            ));
                        }
                    }
                }
                // Pre-bind QMI_WMS (SMSoIP) and QMI_VOICE (VoLTE/ViLTE) if available.
                let _ = slot.qmi.ensure_wms(slot_id);
                let _ = slot.qmi.ensure_voice(slot_id);
                // Bind QMI_IMSA, register indications, and query real modem reg & service status.
                // Never emit fake/synthetic REGISTERED or SMS capabilities!
                events.extend(Self::query_imsa_status(slot, slot_id, token));
            }
            CMD_DISABLE_IMS => {
                if let Some(imss) = slot.qmi.ensure_imss(slot_id) {
                    let txn = imss.alloc_txn_id();
                    let cfg = ImssServiceEnableConfig {
                        ims_service_enable: Some(false),
                        ..ImssServiceEnableConfig::default()
                    };
                    let req = encode_imss_set_service_enable_config(txn, &cfg);
                    let mut ignored = Vec::new();
                    let _ = imss.rpc(
                        &req,
                        QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG,
                        txn,
                        QMI_RPC_TIMEOUT_MS,
                        &mut ignored,
                    );
                }
                slot.calls.clear();
                let info = ImsaRegistrationInfo {
                    status: ImsaRegStatus::NotRegistered,
                    error_code: None,
                    error_string: None,
                    network: ImsaRatType::Unknown,
                    p_associated_uris: Vec::new(),
                };
                slot.apply_modem_reg_status(slot_id, token, &info, &mut events);
            }
            CMD_RESET_IMS => {
                *slot = SlotState::new(slot_id);
                events.push(OutboundEvent {
                    slot_id,
                    opcode: EVT_REG_STATE_CHANGED,
                    token,
                    payload: b"state=UNREGISTERED;rat=-1;reset=true".to_vec(),
                });
            }
            CMD_TRIGGER_FULL_REG => {
                if let Some(imss) = slot.qmi.ensure_imss(slot_id) {
                    let txn = imss.alloc_txn_id();
                    let cfg = ImssServiceEnableConfig {
                        ims_service_enable: Some(true),
                        volte_enabled: Some(true),
                        vilte_enabled: Some(true),
                        mobile_data_enabled: Some(true),
                        ut_enabled: Some(true),
                        smsoip_enabled: Some(true),
                        ..ImssServiceEnableConfig::default()
                    };
                    let req = encode_imss_set_service_enable_config(txn, &cfg);
                    let mut ignored = Vec::new();
                    let _ = imss.rpc(
                        &req,
                        QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG,
                        txn,
                        QMI_RPC_TIMEOUT_MS,
                        &mut ignored,
                    );
                }
                events.extend(Self::query_imsa_status(slot, slot_id, token));
            }
            CMD_TRIGGER_DEREG => {
                if let Some(imss) = slot.qmi.ensure_imss(slot_id) {
                    let txn = imss.alloc_txn_id();
                    let cfg = ImssServiceEnableConfig {
                        ims_service_enable: Some(false),
                        ..ImssServiceEnableConfig::default()
                    };
                    let req = encode_imss_set_service_enable_config(txn, &cfg);
                    let mut ignored = Vec::new();
                    let _ = imss.rpc(
                        &req,
                        QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG,
                        txn,
                        QMI_RPC_TIMEOUT_MS,
                        &mut ignored,
                    );
                }
                events.extend(Self::query_imsa_status(slot, slot_id, token));
            }
            CMD_UPDATE_CAPABILITIES => {
                let kv = parse_kv(payload);
                let cap = kv
                    .get("cap")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let rat = kv
                    .get("rat")
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(0);
                let enabled = kv.get("enabled").copied() == Some("true");

                let mut cfg = ImssServiceEnableConfig::default();
                if (cap & MMTEL_CAP_VOICE) != 0 {
                    match rat {
                        0 => cfg.volte_enabled = Some(enabled),
                        1 => cfg.wifi_calling_enabled = Some(enabled),
                        3 => cfg.vonr_enabled = Some(enabled),
                        _ => {} // Do not let CROSS_SIM (rat == 2) clobber volte_enabled
                    }
                }
                if (cap & MMTEL_CAP_VIDEO) != 0 && (rat == 0 || rat == 3) {
                    cfg.vilte_enabled = Some(enabled);
                }
                if (cap & MMTEL_CAP_UT) != 0 {
                    cfg.ut_enabled = Some(enabled);
                }
                if (cap & MMTEL_CAP_SMS) != 0 {
                    cfg.smsoip_enabled = Some(enabled);
                }

                // Drive modem via QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG (0x0069).
                // Do NOT synthetically emit EVT_CAPABILITY_STATUS — wait for real
                // QMI_IMSA_SERVICE_STATUS_IND (0x0024) from the modem!
                if let Some(imss) = slot.qmi.ensure_imss(slot_id) {
                    let txn = imss.alloc_txn_id();
                    let req = encode_imss_set_service_enable_config(txn, &cfg);
                    let mut ignored = Vec::new();
                    let _ = imss.rpc(
                        &req,
                        QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG,
                        txn,
                        QMI_RPC_TIMEOUT_MS,
                        &mut ignored,
                    );
                }
            }
            CMD_UPDATE_SIP_DELEGATE_REG | CMD_DEREG_SIP_DELEGATE => {
                slot.sip_delegate_active = opcode == CMD_UPDATE_SIP_DELEGATE_REG;
            }
            CMD_CALL_START | CMD_CALL_START_CONF => {
                let kv = parse_kv(payload);
                let call_id = kv
                    .get("callId")
                    .copied()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("call-0")
                    .to_string();
                let callee = kv.get("callee").copied().unwrap_or("sip:conference@ims");
                let call_type = kv
                    .get("callType")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(2);
                // Android ImsCallProfile.CALL_TYPE_VT = 4 (and >= 4 for video variants)
                let is_video = call_type >= 4;

                let audio_port = slot.alloc_audio_port();
                let session_id = slot.next_session_id;
                slot.next_session_id = slot.next_session_id.wrapping_add(1);
                let local_ip = slot.registration.config.local_ip.clone();
                let sdp_offer = if is_video {
                    let video_port = slot.alloc_video_port();
                    SdpSession::build_vilte_offer(&local_ip, audio_port, video_port, session_id)
                } else {
                    SdpSession::build_volte_offer(&local_ip, audio_port, session_id)
                };

                let remote_uri = if callee.starts_with("sip:") || callee.starts_with("tel:") {
                    callee.to_string()
                } else {
                    format!("tel:{callee}")
                };

                let params = OutgoingCallParams {
                    call_id: call_id.clone(),
                    local_tag: format!("tag-{session_id}"),
                    local_uri: slot.registration.preferred_identity().to_string(),
                    remote_uri,
                    local_contact: slot.registration.config.local_contact_uri(),
                    local_via_host: slot.registration.config.local_via_host(),
                    transport: slot.registration.config.transport,
                    route_set: slot.registration.service_route_uris(),
                    access_network_info: Some(slot.registration.config.access_network_info.clone()),
                    sdp_offer,
                    is_video,
                };

                let (dialog, invite_req) = CallDialog::start_outgoing(params);
                let sip_len = invite_req.to_bytes().len();
                let state_str = call_state_name(dialog.state);

                let ssrc = 0x5956_0000u32 ^ (session_id as u32);
                let dial_num = normalize_dial_number(callee);
                let qmi_call_type = if is_video {
                    VOICE_CALL_TYPE_VT
                } else {
                    VOICE_CALL_TYPE_VOICE_IP
                };

                let mut pending_voice_inds = Vec::new();
                let mut modem_call_id: Option<u8> = None;
                let mut dial_err: Option<u16> = None;

                if !dial_num.is_empty() {
                    if let Some(voice) = slot.qmi.ensure_voice(slot_id) {
                        let txn = voice.alloc_txn_id();
                        let req = encode_voice_dial_call_ims(txn, &dial_num, qmi_call_type);
                        match voice.rpc(
                            &req,
                            QMI_VOICE_DIAL_CALL,
                            txn,
                            QMI_RPC_TIMEOUT_MS,
                            &mut pending_voice_inds,
                        ) {
                            Ok(resp) => match decode_voice_call_id_resp(&resp) {
                                Ok(cid) => {
                                    modem_call_id = Some(cid);
                                    ims_log(&format!(
                                        "QMI_VOICE_DIAL_CALL slot={} num={} type=0x{:02X} -> modem_cid={}",
                                        slot_id, dial_num, qmi_call_type, cid
                                    ));
                                }
                                Err(err) => {
                                    dial_err = Some(err);
                                    ims_log(&format!(
                                        "QMI_VOICE_DIAL_CALL slot={} num={} type=0x{:02X} qmi_err=0x{:04X}",
                                        slot_id, dial_num, qmi_call_type, err
                                    ));
                                }
                            },
                            Err(e) => {
                                dial_err = Some(0xFFFF);
                                ims_log(&format!(
                                    "QMI_VOICE_DIAL_CALL slot={} num={} rpc_err={}",
                                    slot_id, dial_num, e
                                ));
                            }
                        }
                    }
                }

                if let Some(err_code) = dial_err {
                    let body = format!(
                        "callId={call_id};state=TERMINATED;video={is_video};reason={err_code}"
                    );
                    events.push(OutboundEvent {
                        slot_id,
                        opcode: EVT_CALL_STATE_CHANGED,
                        token,
                        payload: body.into_bytes(),
                    });
                } else {
                    let active_call = ActiveCall {
                        dialog,
                        audio_rtp: RtpPacketizer::new(ssrc, 107, 1, 0),
                        _jitter_buf: AdaptiveJitterBuffer::with_default_plc(
                            JitterConfig::default(),
                        ),
                        dtmf_gen: DtmfGenerator::new(16_000, 20),
                        muted: false,
                        held: false,
                        is_video,
                        modem_call_id,
                        rtp_packets_sent: 0,
                    };
                    slot.calls.insert(call_id.clone(), active_call);

                    let body = format!(
                        "callId={call_id};state={state_str};video={is_video};sipLen={sip_len}"
                    );
                    events.push(OutboundEvent {
                        slot_id,
                        opcode: EVT_CALL_STATE_CHANGED,
                        token,
                        payload: body.into_bytes(),
                    });

                    for (hdr, ind_payload) in pending_voice_inds {
                        slot.handle_voice_indication(slot_id, hdr.msg_id, &ind_payload, &mut events);
                    }
                }
            }
            CMD_CALL_ACCEPT => {
                let kv = parse_kv(payload);
                if let Some(call_id) = kv.get("callId").copied() {
                    let (modem_cid, is_video) = slot
                        .calls
                        .get(call_id)
                        .map(|c| (c.modem_call_id, c.is_video))
                        .unwrap_or((None, false));
                    let mut pending_inds = Vec::new();
                    if let Some(cid) = modem_cid {
                        if let Some(voice) = slot.qmi.ensure_voice(slot_id) {
                            let txn = voice.alloc_txn_id();
                            let ct = if is_video {
                                VOICE_CALL_TYPE_VT
                            } else {
                                VOICE_CALL_TYPE_VOICE_IP
                            };
                            let req = encode_voice_answer_call_ims(txn, cid, ct, false);
                            let _ = voice.rpc(
                                &req,
                                QMI_VOICE_ANSWER_CALL,
                                txn,
                                QMI_RPC_TIMEOUT_MS,
                                &mut pending_inds,
                            );
                        }
                    }
                    if let Some(call) = slot.calls.get_mut(call_id) {
                        call.dialog.state = CallState::Established;
                        let body = format!(
                            "callId={call_id};state={}",
                            call_state_name(call.dialog.state)
                        );
                        events.push(OutboundEvent {
                            slot_id,
                            opcode: EVT_CALL_STATE_CHANGED,
                            token,
                            payload: body.into_bytes(),
                        });
                    }
                    for (hdr, ind_payload) in pending_inds {
                        slot.handle_voice_indication(slot_id, hdr.msg_id, &ind_payload, &mut events);
                    }
                }
            }
            CMD_CALL_REJECT | CMD_CALL_TERMINATE => {
                let kv = parse_kv(payload);
                if let Some(call_id) = kv.get("callId").copied() {
                    let mut sip_len = 0usize;
                    let mut rtcp_len = 0usize;
                    let mut modem_cid = None;
                    let mut is_video = false;
                    if let Some(mut call) = slot.calls.remove(call_id) {
                        modem_cid = call.modem_call_id;
                        is_video = call.is_video;
                        let req = if call.dialog.state == CallState::Established {
                            call.dialog.create_bye()
                        } else {
                            call.dialog.create_cancel()
                        };
                        sip_len = req.to_bytes().len();
                        let bye = RtcpPacket::Goodbye(ByePacket {
                            ssrcs: vec![call.audio_rtp.ssrc()],
                            reason: Some("call terminated".to_string()),
                        });
                        if let Ok(bytes) = RtcpPacket::serialize_compound(&[bye]) {
                            rtcp_len = bytes.len();
                        }
                    }
                    if let Some(cid) = modem_cid {
                        let mut ignored = Vec::new();
                        if let Some(voice) = slot.qmi.ensure_voice(slot_id) {
                            let txn = voice.alloc_txn_id();
                            if opcode == CMD_CALL_REJECT {
                                let ct = if is_video {
                                    VOICE_CALL_TYPE_VT
                                } else {
                                    VOICE_CALL_TYPE_VOICE_IP
                                };
                                let req = encode_voice_answer_call_ims(txn, cid, ct, true);
                                let _ = voice.rpc(
                                    &req,
                                    QMI_VOICE_ANSWER_CALL,
                                    txn,
                                    QMI_RPC_TIMEOUT_MS,
                                    &mut ignored,
                                );
                            } else {
                                let req = encode_voice_end_call(txn, cid);
                                let _ = voice.rpc(
                                    &req,
                                    QMI_VOICE_END_CALL,
                                    txn,
                                    QMI_RPC_TIMEOUT_MS,
                                    &mut ignored,
                                );
                            }
                        }
                    }
                    let body = format!(
                        "callId={call_id};state=TERMINATED;sipLen={sip_len};rtcpLen={rtcp_len}"
                    );
                    events.push(OutboundEvent {
                        slot_id,
                        opcode: EVT_CALL_STATE_CHANGED,
                        token,
                        payload: body.into_bytes(),
                    });
                }
            }
            CMD_CALL_HOLD | CMD_CALL_RESUME => {
                let kv = parse_kv(payload);
                if let Some(call_id) = kv.get("callId").copied() {
                    let modem_cid = slot.calls.get(call_id).and_then(|c| c.modem_call_id);
                    if let Some(cid) = modem_cid {
                        let mut ignored = Vec::new();
                        if let Some(voice) = slot.qmi.ensure_voice(slot_id) {
                            let txn = voice.alloc_txn_id();
                            let req = encode_voice_manage_calls(
                                txn,
                                VOICE_SUPS_HOLD_ACTIVE_ACCEPT_HELD_OR_WAITING,
                                Some(cid),
                            );
                            let _ = voice.rpc(
                                &req,
                                QMI_VOICE_MANAGE_CALLS,
                                txn,
                                QMI_RPC_TIMEOUT_MS,
                                &mut ignored,
                            );
                        }
                    }
                    if let Some(call) = slot.calls.get_mut(call_id) {
                        call.held = opcode == CMD_CALL_HOLD;
                        let body = format!(
                            "callId={call_id};state={};held={}",
                            call_state_name(call.dialog.state),
                            call.held
                        );
                        events.push(OutboundEvent {
                            slot_id,
                            opcode: EVT_CALL_STATE_CHANGED,
                            token,
                            payload: body.into_bytes(),
                        });
                    }
                }
            }
            CMD_CALL_MUTE => {
                let kv = parse_kv(payload);
                if let Some(call_id) = kv.get("callId").copied() {
                    if let Some(call) = slot.calls.get_mut(call_id) {
                        call.muted = kv.get("muted").copied() == Some("true");
                    }
                }
            }
            CMD_CALL_DTMF => {
                let kv = parse_kv(payload);
                let action = kv
                    .get("mode")
                    .or_else(|| kv.get("action"))
                    .copied()
                    .unwrap_or("burst");
                let digit = kv
                    .get("digit")
                    .and_then(|s| s.chars().next())
                    .unwrap_or('0');
                if let Some(call_id) = kv.get("callId").copied() {
                    let modem_cid = slot.calls.get(call_id).and_then(|c| c.modem_call_id);
                    if let Some(cid) = modem_cid {
                        let mut ignored = Vec::new();
                        if let Some(voice) = slot.qmi.ensure_voice(slot_id) {
                            if action == "stop" {
                                let txn = voice.alloc_txn_id();
                                let req = encode_voice_stop_cont_dtmf(txn, cid);
                                let res = voice
                                    .rpc(
                                        &req,
                                        QMI_VOICE_STOP_CONT_DTMF,
                                        txn,
                                        QMI_RPC_TIMEOUT_MS,
                                        &mut ignored,
                                    )
                                    .ok()
                                    .and_then(|p| parse_qmi_result(&p));
                                ims_log(&format!(
                                    "QMI_VOICE DTMF STOP slot={} cid={} res={:?}",
                                    slot_id, cid, res
                                ));
                            } else {
                                let txn = voice.alloc_txn_id();
                                let req = encode_voice_start_cont_dtmf(txn, cid, digit as u8);
                                let res = voice
                                    .rpc(
                                        &req,
                                        QMI_VOICE_START_CONT_DTMF,
                                        txn,
                                        QMI_RPC_TIMEOUT_MS,
                                        &mut ignored,
                                    )
                                    .ok()
                                    .and_then(|p| parse_qmi_result(&p));
                                ims_log(&format!(
                                    "QMI_VOICE DTMF START slot={} cid={} mode={} digit='{}' res={:?}",
                                    slot_id, cid, action, digit, res
                                ));
                                if action != "start" {
                                    let txn2 = voice.alloc_txn_id();
                                    let req2 = encode_voice_stop_cont_dtmf(txn2, cid);
                                    let _ = voice.rpc(
                                        &req2,
                                        QMI_VOICE_STOP_CONT_DTMF,
                                        txn2,
                                        QMI_RPC_TIMEOUT_MS,
                                        &mut ignored,
                                    );
                                }
                            }
                        }
                    }
                    if let Some(call) = slot.calls.get_mut(call_id) {
                        if let Ok(events_seq) = call.dtmf_gen.generate_digit(digit, 10, 100) {
                            let mut sent = 0u32;
                            for (marker, ev) in events_seq {
                                if let Ok(ev_bytes) = ev.to_bytes() {
                                    let pkt = call.audio_rtp.packetize(
                                        ev_bytes.to_vec(),
                                        marker,
                                        320,
                                    );
                                    if pkt.to_bytes().is_ok() {
                                        sent = sent.saturating_add(1);
                                    }
                                }
                            }
                            call.rtp_packets_sent = call.rtp_packets_sent.saturating_add(sent);
                            slot.total_rtp_packets = slot.total_rtp_packets.saturating_add(sent);
                        }
                    }
                }
            }
            CMD_SMS_SEND => {
                // NativeImsBridge.sendSms packs: UTF-8 header + '\0' + raw TPDU bytes
                let (hdr_bytes, pdu_bytes) = match payload.iter().position(|&b| b == 0) {
                    Some(nul) => (&payload[..nul], &payload[nul + 1..]),
                    None => (payload, &[][..]),
                };
                let kv = parse_kv(hdr_bytes);
                let msg_ref = kv
                    .get("ref")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let smsc = kv.get("smsc").copied().unwrap_or("");

                let mut pending_inds = Vec::new();
                let body = match slot.qmi.ensure_wms(slot_id) {
                    Some(wms) => {
                        let txn = wms.alloc_txn_id();
                        match encode_wms_raw_send_ims(txn, smsc, pdu_bytes) {
                            Some(req) => match wms.rpc(
                                &req,
                                QMI_WMS_RAW_SEND,
                                txn,
                                QMI_WMS_SEND_TIMEOUT_MS,
                                &mut pending_inds,
                            ) {
                                Ok(resp_payload) => {
                                    let resp = decode_wms_raw_send_resp(&resp_payload);
                                    let out_ref = resp
                                        .message_id
                                        .map(u32::from)
                                        .unwrap_or(msg_ref);
                                    if resp.qmi_result == QMI_RESULT_SUCCESS {
                                        format!(
                                            "status={IMS_SMS_SEND_STATUS_OK};ref={out_ref};reason=0;networkError=-1;pduLen={}",
                                            pdu_bytes.len()
                                        )
                                    } else {
                                        let rp = resp.rp_cause.map(|c| c as i32).unwrap_or(-1);
                                        let tp = resp.tp_cause.map(|c| c as i32).unwrap_or(-1);
                                        format!(
                                            "status={IMS_SMS_SEND_STATUS_ERROR_FALLBACK};ref={out_ref};reason=4;qmiErr={};rpCause={rp};tpCause={tp};networkError={rp};pduLen={}",
                                            resp.qmi_error,
                                            pdu_bytes.len()
                                        )
                                    }
                                }
                                Err(errno) => format!(
                                    "status={IMS_SMS_SEND_STATUS_ERROR_FALLBACK};ref={msg_ref};reason=4;errno={errno};networkError=-1;pduLen={}",
                                    pdu_bytes.len()
                                ),
                            },
                            None => format!(
                                "status={IMS_SMS_SEND_STATUS_ERROR_FALLBACK};ref={msg_ref};reason=1;networkError=-1;pduLen={}",
                                pdu_bytes.len()
                            ),
                        }
                    }
                    None => format!(
                        "status={IMS_SMS_SEND_STATUS_ERROR_FALLBACK};ref={msg_ref};reason=4;networkError=-1;pduLen={}",
                        pdu_bytes.len()
                    ),
                };

                for (hdr, ind_payload) in pending_inds {
                    slot.handle_wms_indication(slot_id, hdr.msg_id, &ind_payload, &mut events);
                }

                events.push(OutboundEvent {
                    slot_id,
                    opcode: EVT_SMS_SEND_RESULT,
                    token,
                    payload: body.into_bytes(),
                });
            }
            CMD_SMS_ACK => {
                // NativeImsBridge.acknowledgeSms packs: ref=<msgRef>;result=<result>;pduLen=<len>
                let kv = parse_kv(payload);
                let msg_ref = kv
                    .get("ref")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let result = kv
                    .get("result")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(1);
                let success = result == 1; // ImsSmsImplBase.DELIVER_STATUS_OK = 1
                let mt_txn_id = slot.last_mt_sms_txn_id.take().unwrap_or(msg_ref);
                let (rp_cause, tp_cause) = if success {
                    (None, None)
                } else if result == 3 {
                    // DELIVER_STATUS_ERROR_NO_MEMORY -> RP-Cause 0x16, TP-Cause 0xD3
                    (Some(0x0016), Some(0xD3))
                } else {
                    (Some(0x006F), Some(0xFF))
                };

                if let Some(wms) = slot.qmi.ensure_wms(slot_id) {
                    let txn = wms.alloc_txn_id();
                    let req =
                        encode_wms_send_ack_ims(txn, mt_txn_id, success, rp_cause, tp_cause);
                    let mut ignored = Vec::new();
                    let _ = wms.rpc(
                        &req,
                        QMI_WMS_SEND_ACK,
                        txn,
                        QMI_RPC_TIMEOUT_MS,
                        &mut ignored,
                    );
                }
            }
            CMD_CALL_MERGE
            | CMD_CALL_UPDATE
            | CMD_CALL_DEFLECT
            | CMD_CALL_TRANSFER
            | CMD_CALL_USSD
            | CMD_CALL_RTT
            | CMD_CALL_RTP_EXT
            | CMD_CALL_ANBR
            | CMD_CALL_CONF_PARTICIPANTS
            | CMD_VIDEO_CONTROL
            | CMD_SMS_ACK_REPORT
            | CMD_SMS_MEMORY_AVAILABLE
            | CMD_SRVCC_EVENT => {}
            CMD_UT_REQUEST => {
                let kv = parse_kv(payload);
                let op = kv.get("op").copied().unwrap_or("unknown");
                let body = format!("op={op};status=QUEUED");
                events.push(OutboundEvent {
                    slot_id,
                    opcode: EVT_UT_RESPONSE,
                    token,
                    payload: body.into_bytes(),
                });
            }
            CMD_DEBUG_INJECT_VOICE_IND => {
                // Engineering self-test: synthesize a real SM8735 QMI_VOICE_ALL_CALL_STATUS_IND
                // (0x002E) wire payload and feed it through the exact production voice handler.
                let kv = parse_kv(payload);
                let cid = kv
                    .get("modemCallId")
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(99);
                let state_str = kv.get("state").copied().unwrap_or("INCOMING");
                let raw_state: u8 = match state_str {
                    "CALLING" | "ORIGINATION" => 0x01,
                    "INCOMING" => 0x02,
                    "ESTABLISHED" | "ACTIVE" => 0x03,
                    "ALERTING" => 0x05,
                    "HOLDING" | "HOLD" => 0x06,
                    "TERMINATED" | "END" => 0x09,
                    _ => 0x02,
                };
                let is_video = kv.get("video").copied() == Some("true");
                let is_mt = kv.get("mt").copied().unwrap_or("true") != "false";
                let caller = kv.get("caller").copied().unwrap_or("+6281200000185");
                let reason = kv
                    .get("reason")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
                let call_type = if is_video {
                    VOICE_CALL_TYPE_VT
                } else {
                    VOICE_CALL_TYPE_VOICE_IP
                };
                let direction = if is_mt { 0x02 } else { 0x01 };

                let mut ind_payload = Vec::with_capacity(64);
                let call_info = [1u8, cid, raw_state, call_type, direction, 0x01, 0x00, 0x00];
                push_tlv(&mut ind_payload, 0x01, &call_info);
                if !caller.is_empty() && caller.len() <= 64 {
                    let mut num_tlv = Vec::with_capacity(4 + caller.len());
                    num_tlv.push(1u8);
                    num_tlv.push(cid);
                    num_tlv.push(0x00); // PI allowed
                    num_tlv.push(caller.len() as u8);
                    num_tlv.extend_from_slice(caller.as_bytes());
                    push_tlv(&mut ind_payload, 0x10, &num_tlv);
                }
                if reason != 0 {
                    let r = reason.to_le_bytes();
                    push_tlv(&mut ind_payload, 0x20, &[1u8, cid, r[0], r[1]]);
                }
                ims_log(&format!(
                    "ENG_TEST inject QMI_VOICE_ALL_CALL_STATUS_IND slot={} cid={} state={} video={} mt={} caller={}",
                    slot_id, cid, state_str, is_video, is_mt, caller
                ));
                slot.handle_voice_indication(
                    slot_id,
                    QMI_VOICE_ALL_CALL_STATUS_IND,
                    &ind_payload,
                    &mut events,
                );
            }
            CMD_DEBUG_INJECT_SMS => {
                // Engineering self-test: inject a valid 3GPP TS 23.040 SMS-DELIVER PDU
                // (Alphanumeric sender "Yasvara", body "VoLTE/SMSoIP OK") via EVT_SMS_RECEIVED.
                let pdu: [u8; 34] = [
                    0x06, 0x91, 0x26, 0x18, 0x16, 0x42, 0xF0, // SMSC +62816124
                    0x04, // SMS-DELIVER
                    0x0B, 0xD0, 0xD9, 0x70, 0x7C, 0x3E, 0x4F, 0x87, // OA alphanumeric
                    0x00, // PID
                    0x00, // DCS 7-bit GSM
                    0x62, 0x21, 0x22, 0x91, 0x00, 0x00, 0x82, // SCTS
                    0x0A, // UDL = 10 chars ("OTP:123456")
                    0xCF, 0x2A, 0x94, 0xE6, 0x8A, 0xD1, 0x6A, 0x35,
                ];
                let txn_id = token.max(9001);
                slot.last_mt_sms_txn_id = Some(txn_id);
                let hdr = format!("txnId={};fmt=3gpp;ackNeeded=false;pduLen={}", txn_id, pdu.len());
                let mut out = hdr.into_bytes();
                out.push(0);
                out.extend_from_slice(&pdu);
                ims_log(&format!("ENG_TEST inject MT SMSoIP slot={} txn={}", slot_id, txn_id));
                events.push(OutboundEvent {
                    slot_id,
                    opcode: EVT_SMS_RECEIVED,
                    token: txn_id,
                    payload: out,
                });
            }
            CMD_DEBUG_DIAG_SNAPSHOT => {
                let body = format!(
                    "slot={};reg={:?};rat={:?};caps=0x{:X};imsa={};imss={};wms={};voice={};calls={};rtp={}",
                    slot_id,
                    slot.modem_reg_status,
                    slot.modem_reg_network,
                    slot.capabilities_mask,
                    slot.qmi.imsa.is_some(),
                    slot.qmi.imss.is_some(),
                    slot.qmi.wms.is_some(),
                    slot.qmi.voice.is_some(),
                    slot.calls.len(),
                    slot.total_rtp_packets
                );
                events.push(OutboundEvent {
                    slot_id,
                    opcode: EVT_DEBUG_DIAG_SNAPSHOT,
                    token,
                    payload: body.into_bytes(),
                });
            }
            CMD_SIP_DELEGATE_CREATE => {
                slot.sip_delegate_active = true;
            }
            CMD_SIP_DELEGATE_DESTROY => {
                slot.sip_delegate_active = false;
            }
            CMD_SIP_DELEGATE_SEND => {
                let parsed_ok = SipMessage::parse(payload).is_ok();
                let body = format!("parsed={parsed_ok};len={}", payload.len());
                events.push(OutboundEvent {
                    slot_id,
                    opcode: EVT_SIP_DELEGATE_MESSAGE,
                    token,
                    payload: body.into_bytes(),
                });
            }
            CMD_TTY_MODE => {
                let kv = parse_kv(payload);
                if let Some(m) = kv.get("mode").and_then(|s| s.parse::<i32>().ok()) {
                    slot.tty_mode = m;
                }
            }
            CMD_TB_CALL_WAITING => {
                let kv = parse_kv(payload);
                slot.tb_call_waiting = kv.get("enabled").copied() == Some("true");
            }
            CMD_UPDATE_IMS_PDN => {
                let kv = parse_kv(payload);
                let iface = kv.get("iface").copied().unwrap_or("").trim().to_string();
                let ipv4 = kv
                    .get("ipv4")
                    .copied()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let ipv6 = kv
                    .get("ipv6")
                    .copied()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                if let Ok(mut pdns) = self.slot_pdns.lock() {
                    if iface.is_empty() && ipv4.is_none() && ipv6.is_none() {
                        pdns.remove(&slot_id);
                        ims_log(&format!("IMS PDN cleared slot={slot_id}"));
                    } else {
                        ims_log(&format!(
                            "IMS PDN updated slot={slot_id} iface='{iface}' ipv4={ipv4:?} ipv6={ipv6:?}"
                        ));
                        pdns.insert(
                            slot_id,
                            SlotPdnAddresses { iface, ipv4, ipv6 },
                        );
                    }
                }
            }
            _ => {
                return (YIMS_ERR_UNKNOWN_OPCODE, events);
            }
        }

        (YIMS_OK, events)
    }
}

// ============================================================================
// C-ABI FFI Entrypoints
// ============================================================================

#[no_mangle]
pub extern "C" fn yasvara_ims_engine_create() -> *mut YasvaraImsEngine {
    let slot_pdns = Arc::new(Mutex::new(BTreeMap::new()));
    let engine = Box::new(YasvaraImsEngine {
        inner: Arc::new(Mutex::new(EngineInner {
            callback: CallbackBinding {
                cb: None,
                user_ctx: core::ptr::null_mut(),
            },
            slots: BTreeMap::new(),
            slot_pdns: Arc::clone(&slot_pdns),
        })),
        shutdown: Arc::new(AtomicBool::new(false)),
        ind_thread: Mutex::new(None),
        dcm_thread: Mutex::new(None),
    });
    #[cfg(target_os = "android")]
    {
        let shutdown = Arc::clone(&engine.shutdown);
        if let Ok(handle) = thread::Builder::new()
            .name("yasvara-ims-dcm".to_string())
            .spawn(move || ims_dcm_server_loop(shutdown, slot_pdns))
        {
            if let Ok(mut g) = engine.dcm_thread.lock() {
                *g = Some(handle);
            }
        }
    }
    Box::into_raw(engine)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ims_engine_destroy(engine: *mut YasvaraImsEngine) {
    if !engine.is_null() {
        // SAFETY: `engine` was allocated via `Box::into_raw` in `yasvara_ims_engine_create`.
        let boxed = unsafe { Box::from_raw(engine) };
        boxed.shutdown.store(true, Ordering::Release);
        if let Ok(mut guard) = boxed.ind_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut guard) = boxed.dcm_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        drop(boxed);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ims_engine_set_event_callback(
    engine: *mut YasvaraImsEngine,
    cb: YasvaraImsEventCallback,
    user_ctx: *mut c_void,
) {
    if engine.is_null() {
        return;
    }
    // SAFETY: Caller passes a valid `YasvaraImsEngine` pointer from `create`.
    let eng = unsafe { &*engine };
    if let Ok(mut inner) = eng.inner.lock() {
        inner.callback = CallbackBinding { cb, user_ctx };
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ims_engine_handle_command(
    engine: *mut YasvaraImsEngine,
    slot_id: i32,
    opcode: u32,
    token: u32,
    payload: *const u8,
    payload_len: usize,
) -> i32 {
    if engine.is_null() || payload_len > MAX_PAYLOAD_BYTES || (payload_len > 0 && payload.is_null())
    {
        return YIMS_ERR_INVALID_ARG;
    }

    let payload_slice: &[u8] = if payload_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `payload` is valid for `payload_len` bytes.
        unsafe { slice::from_raw_parts(payload, payload_len) }
    };

    // SAFETY: Caller guarantees `engine` is a live `YasvaraImsEngine`.
    let eng = unsafe { &*engine };
    let (rc, events, binding) = match eng.inner.lock() {
        Ok(mut inner) => {
            let (rc, events) = inner.handle_command(slot_id, opcode, token, payload_slice);
            (rc, events, inner.callback)
        }
        Err(_) => return YIMS_ERR_INTERNAL,
    };

    eng.ensure_indication_thread();
    dispatch_events(binding, &events);
    rc
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ims_engine_handle_frame(
    engine: *mut YasvaraImsEngine,
    frame: *const u8,
    frame_len: usize,
) -> i32 {
    if engine.is_null() || frame.is_null() || frame_len < HEADER_SIZE {
        return YIMS_ERR_INVALID_FRAME;
    }
    // SAFETY: Caller guarantees `frame` is readable for `frame_len` bytes.
    let bytes = unsafe { slice::from_raw_parts(frame, frame_len) };
    let Some(hdr) = decode_header(bytes) else {
        return YIMS_ERR_INVALID_FRAME;
    };
    let expected_len = HEADER_SIZE + (hdr.payload_len as usize);
    if frame_len < expected_len {
        return YIMS_ERR_INVALID_FRAME;
    }
    let payload = &bytes[HEADER_SIZE..expected_len];
    // SAFETY: `payload` is a valid slice within `frame`.
    unsafe {
        yasvara_ims_engine_handle_command(
            engine,
            hdr.slot_id,
            hdr.opcode,
            hdr.token,
            payload.as_ptr(),
            payload.len(),
        )
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ims_encode_frame(
    slot_id: i32,
    opcode: u32,
    token: u32,
    payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if out_buf.is_null()
        || payload_len > MAX_PAYLOAD_BYTES
        || (payload_len > 0 && payload.is_null())
        || out_cap < HEADER_SIZE + payload_len
    {
        return 0;
    }
    let payload_slice: &[u8] = if payload_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `payload` is readable for `payload_len` bytes.
        unsafe { slice::from_raw_parts(payload, payload_len) }
    };
    let Some(encoded) = encode_frame(slot_id, opcode, token, payload_slice) else {
        return 0;
    };
    // SAFETY: Caller guarantees `out_buf` is writable for `out_cap >= encoded.len()` bytes.
    let out_slice = unsafe { slice::from_raw_parts_mut(out_buf, encoded.len()) };
    out_slice.copy_from_slice(&encoded);
    encoded.len()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ims_decode_header(
    hdr: *const u8,
    hdr_len: usize,
    out_slot_id: *mut i32,
    out_opcode: *mut u32,
    out_token: *mut u32,
    out_payload_len: *mut u32,
) -> i32 {
    if hdr.is_null()
        || hdr_len < HEADER_SIZE
        || out_slot_id.is_null()
        || out_opcode.is_null()
        || out_token.is_null()
        || out_payload_len.is_null()
    {
        return YIMS_ERR_INVALID_ARG;
    }
    // SAFETY: Caller guarantees `hdr` is readable for `hdr_len` bytes.
    let bytes = unsafe { slice::from_raw_parts(hdr, hdr_len) };
    let Some(parsed) = decode_header(bytes) else {
        return YIMS_ERR_INVALID_FRAME;
    };
    // SAFETY: Output pointers were checked non-null above.
    unsafe {
        *out_slot_id = parsed.slot_id;
        *out_opcode = parsed.opcode;
        *out_token = parsed.token;
        *out_payload_len = parsed.payload_len;
    }
    YIMS_OK
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ims_engine_slot_reg_state(
    engine: *const YasvaraImsEngine,
    slot_id: i32,
) -> u32 {
    if engine.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `engine` is valid.
    let eng = unsafe { &*engine };
    eng.inner
        .lock()
        .ok()
        .and_then(|inner| {
            inner
                .slots
                .get(&slot_id)
                .map(|s| reg_state_code(s.registration.state))
        })
        .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ims_engine_active_call_count(
    engine: *const YasvaraImsEngine,
    slot_id: i32,
) -> u32 {
    if engine.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `engine` is valid.
    let eng = unsafe { &*engine };
    eng.inner
        .lock()
        .ok()
        .and_then(|inner| inner.slots.get(&slot_id).map(|s| s.calls.len() as u32))
        .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ims_engine_rtp_packet_count(
    engine: *const YasvaraImsEngine,
    slot_id: i32,
) -> u32 {
    if engine.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `engine` is valid.
    let eng = unsafe { &*engine };
    eng.inner
        .lock()
        .ok()
        .and_then(|inner| inner.slots.get(&slot_id).map(|s| s.total_rtp_packets))
        .unwrap_or(0)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct CapturedEvent {
        slot_id: i32,
        opcode: u32,
        token: u32,
        payload: String,
    }

    unsafe extern "C" fn test_callback(
        user_ctx: *mut c_void,
        slot_id: i32,
        event_opcode: u32,
        token: u32,
        payload: *const u8,
        payload_len: usize,
    ) {
        let log = unsafe { &mut *(user_ctx as *mut Vec<CapturedEvent>) };
        let bytes = if payload_len == 0 || payload.is_null() {
            &[]
        } else {
            unsafe { slice::from_raw_parts(payload, payload_len) }
        };
        log.push(CapturedEvent {
            slot_id,
            opcode: event_opcode,
            token,
            payload: String::from_utf8_lossy(bytes).into_owned(),
        });
    }

    #[test]
    fn frame_codec_roundtrip_and_validation() {
        let payload = b"subId=42";
        let frame = encode_frame(0, CMD_ENABLE_IMS, 7, payload).expect("encode");
        assert_eq!(frame.len(), HEADER_SIZE + payload.len());
        assert_eq!(&frame[0..4], b"YIMS");

        let hdr = decode_header(&frame).expect("decode");
        assert_eq!(hdr.slot_id, 0);
        assert_eq!(hdr.opcode, CMD_ENABLE_IMS);
        assert_eq!(hdr.token, 7);
        assert_eq!(hdr.payload_len as usize, payload.len());

        let mut bad_magic = frame.clone();
        bad_magic[0] = b'X';
        assert!(decode_header(&bad_magic).is_none());

        let mut bad_ver = frame.clone();
        bad_ver[7] = 2;
        assert!(decode_header(&bad_ver).is_none());

        let mut huge = frame.clone();
        huge[20..24].copy_from_slice(&((MAX_PAYLOAD_BYTES as u32) + 1).to_be_bytes());
        assert!(decode_header(&huge).is_none());

        assert!(decode_header(&frame[..12]).is_none());
    }

    #[test]
    fn no_synthetic_reg_or_caps_when_modem_unregistered() {
        let engine = yasvara_ims_engine_create();
        let mut events: Vec<CapturedEvent> = Vec::new();
        unsafe {
            yasvara_ims_engine_set_event_callback(
                engine,
                Some(test_callback),
                (&mut events as *mut Vec<CapturedEvent>).cast::<c_void>(),
            );

            // Offline (no QRTR modem): CMD_ENABLE_IMS must NOT emit fake REGISTERED
            let enable = encode_frame(0, CMD_ENABLE_IMS, 1, b"subId=101").unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, enable.as_ptr(), enable.len()),
                YIMS_OK
            );
            assert_eq!(yasvara_ims_engine_slot_reg_state(engine, 0), 0); // Unregistered
            assert!(
                !events
                    .iter()
                    .any(|e| e.opcode == EVT_REG_STATE_CHANGED && e.payload.contains("REGISTERED")),
                "must not synthesize REGISTERED when modem is offline"
            );

            // CMD_UPDATE_CAPABILITIES must NOT emit synthetic EVT_CAPABILITY_STATUS(SMS)
            let cap = encode_frame(0, CMD_UPDATE_CAPABILITIES, 2, b"cap=8;rat=0;enabled=true")
                .unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, cap.as_ptr(), cap.len()),
                YIMS_OK
            );
            assert!(
                !events.iter().any(|e| e.opcode == EVT_CAPABILITY_STATUS),
                "must not synthesize EVT_CAPABILITY_STATUS without QMI_IMSA_SERVICE_STATUS_IND"
            );

            // CMD_DISABLE_IMS reports honest UNREGISTERED
            let dereg = encode_frame(0, CMD_DISABLE_IMS, 3, b"subId=101").unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, dereg.as_ptr(), dereg.len()),
                YIMS_OK
            );
            assert_eq!(yasvara_ims_engine_slot_reg_state(engine, 0), 0);
            let last = events.last().unwrap();
            assert_eq!(last.slot_id, 0);
            assert_eq!(last.token, 3);
            assert_eq!(last.opcode, EVT_REG_STATE_CHANGED);
            assert!(last.payload.contains("state=UNREGISTERED"));

            yasvara_ims_engine_destroy(engine);
        }
    }

    #[test]
    fn qmi_imsa_indications_drive_real_reg_and_capability_events() {
        let mut slot = SlotState::new(0);
        let mut events = Vec::new();

        // Build real QMI_IMSA_REGISTRATION_STATUS_IND (0x0023): Registered over LTE (IMSA_WWAN = 1)
        // with p_associated_uri TLV 0x14 (exact Qualcomm QMI_IMSA wire layout).
        let mut reg_ind = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_IMSA_REGISTRATION_STATUS_IND, 96);
        reg_ind.push_u8(0x01, 1);
        reg_ind.push_u32(0x11, 2); // Registered
        reg_ind.push_u32(0x13, 1); // IMSA_WWAN_V01 (LTE)
        let uri1 = b"sip:+6285717611301@ims.mnc001.mcc510.3gppnetwork.org";
        let uri2 = b"sip:+6285717611301@ims.indosat.com;user=phone";
        let mut uri_tlv = Vec::new();
        uri_tlv.push(2u8);
        uri_tlv.push(uri1.len() as u8);
        uri_tlv.extend_from_slice(uri1);
        uri_tlv.push(uri2.len() as u8);
        uri_tlv.extend_from_slice(uri2);
        reg_ind.push_raw(0x14, &uri_tlv);
        let reg_frame = reg_ind.finish();
        let (hdr, payload) = decode_qmi_frame(&reg_frame).unwrap();
        assert_eq!(hdr.msg_id, QMI_IMSA_REGISTRATION_STATUS_IND);
        slot.handle_imsa_indication(0, hdr.msg_id, payload, &mut events);

        assert_eq!(events.len(), 2);
        assert_eq!(events[0].opcode, EVT_REG_STATE_CHANGED);
        let reg_text = String::from_utf8(events[0].payload.clone()).unwrap();
        assert!(reg_text.contains("state=REGISTERED"));
        assert!(reg_text.contains("rat=0")); // REGISTRATION_TECH_LTE
        assert_eq!(slot.registration.state, RegState::Registered);

        assert_eq!(events[1].opcode, EVT_REG_URI_CHANGED);
        let uri_text = String::from_utf8(events[1].payload.clone()).unwrap();
        assert!(uri_text.contains("sip:+6285717611301@ims.mnc001.mcc510.3gppnetwork.org"));
        assert!(uri_text.contains("sip:+6285717611301@ims.indosat.com;user=phone"));

        // Verify RAT enum mapping: WLAN(0)/IWLAN(2) -> 1, WWAN(1) -> 0, CROSS_SIM(3) -> 2
        assert_eq!(ImsaRatType::from_u32(0).to_android_reg_tech(), 1);
        assert_eq!(ImsaRatType::from_u32(1).to_android_reg_tech(), 0);
        assert_eq!(ImsaRatType::from_u32(2).to_android_reg_tech(), 1);
        assert_eq!(ImsaRatType::from_u32(3).to_android_reg_tech(), 2);

        // Build real QMI_IMSA_SERVICE_STATUS_IND (0x0024): VoIP Full, SMS Full, VT Full, UT Full
        let mut svc_ind = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_IMSA_SERVICE_STATUS_IND, 32);
        svc_ind.push_u32(0x10, 2); // SMS FullService
        svc_ind.push_u32(0x11, 2); // VoIP FullService
        svc_ind.push_u32(0x12, 2); // VT FullService
        svc_ind.push_u32(0x16, 2); // UT FullService
        let svc_frame = svc_ind.finish();
        let (shdr, spayload) = decode_qmi_frame(&svc_frame).unwrap();
        slot.handle_imsa_indication(0, shdr.msg_id, spayload, &mut events);

        assert_eq!(events.len(), 3);
        assert_eq!(events[2].opcode, EVT_CAPABILITY_STATUS);
        let cap_text = String::from_utf8(events[2].payload.clone()).unwrap();
        assert!(cap_text.contains("caps=15")); // VOICE(1)|VIDEO(2)|UT(4)|SMS(8)
        assert!(cap_text.contains("voice=1"));
        assert!(cap_text.contains("video=1"));
        assert!(cap_text.contains("ut=1"));
        assert!(cap_text.contains("sms=1"));
        assert_eq!(
            slot.capabilities_mask,
            MMTEL_CAP_VOICE | MMTEL_CAP_VIDEO | MMTEL_CAP_UT | MMTEL_CAP_SMS
        );

        // Subsequent partial SERVICE_STATUS_IND omitting UT (0x16) must preserve UT capability.
        let mut partial_ind = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_IMSA_SERVICE_STATUS_IND, 24);
        partial_ind.push_u32(0x10, 2); // SMS FullService
        partial_ind.push_u32(0x11, 2); // VoIP FullService
        let partial_frame = partial_ind.finish();
        let (phdr, ppayload) = decode_qmi_frame(&partial_frame).unwrap();
        slot.handle_imsa_indication(0, phdr.msg_id, ppayload, &mut events);
        assert_eq!(
            slot.capabilities_mask,
            MMTEL_CAP_VOICE | MMTEL_CAP_VIDEO | MMTEL_CAP_UT | MMTEL_CAP_SMS
        );
    }

    #[test]
    fn qmi_imsa_imss_wms_wire_encodings() {
        // QMI_IMSA_BIND_SUBSCRIPTION (0x0033): TLV 0x10 u32 LE = slot
        let imsa_bind = encode_imsa_bind_subscription(1, 1);
        let (h, p) = decode_qmi_frame(&imsa_bind).unwrap();
        assert_eq!(h.msg_id, QMI_IMSA_BIND_SUBSCRIPTION);
        assert_eq!(find_tlv(p, 0x10), Some(&1u32.to_le_bytes()[..]));

        // QMI_IMSA_IND_REGISTER (0x0022)
        let imsa_ind = encode_imsa_ind_register(2);
        let (h, p) = decode_qmi_frame(&imsa_ind).unwrap();
        assert_eq!(h.msg_id, QMI_IMSA_IND_REGISTER);
        assert_eq!(find_tlv(p, 0x10), Some(&[1u8][..]));
        assert_eq!(find_tlv(p, 0x11), Some(&[1u8][..]));

        // QMI_IMSS_BIND_SUBSCRIPTION (0x0098): TLV 0x01 u32 LE = slot
        let imss_bind = encode_imss_bind_subscription(3, 1);
        let (h, p) = decode_qmi_frame(&imss_bind).unwrap();
        assert_eq!(h.msg_id, QMI_IMSS_BIND_SUBSCRIPTION);
        assert_eq!(find_tlv(p, 0x01), Some(&1u32.to_le_bytes()[..]));

        // QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG (0x008F, SM8735 IDL v1.110)
        let imss_cfg = encode_imss_set_service_enable_config(
            4,
            &ImssServiceEnableConfig {
                ims_service_enable: Some(true),
                volte_enabled: Some(true),
                vilte_enabled: Some(true),
                mobile_data_enabled: Some(true),
                ut_enabled: Some(true),
                smsoip_enabled: Some(true),
                ..ImssServiceEnableConfig::default()
            },
        );
        let (h, p) = decode_qmi_frame(&imss_cfg).unwrap();
        assert_eq!(h.msg_id, QMI_IMSS_SET_IMS_SERVICE_ENABLE_CONFIG);
        assert_eq!(h.msg_id, 0x008F);
        assert_eq!(find_tlv(p, 0x10), Some(&[1u8][..])); // volte_enabled
        assert_eq!(find_tlv(p, 0x11), Some(&[1u8][..])); // vilte_enabled

        assert_eq!(find_tlv(p, 0x12), Some(&[1u8][..])); // mobile_data_enabled
        assert_eq!(find_tlv(p, 0x18), Some(&[1u8][..])); // ims_service_enable
        assert_eq!(find_tlv(p, 0x19), Some(&[1u8][..])); // ut_enabled
        assert_eq!(find_tlv(p, 0x1A), Some(&[1u8][..])); // smsoip_enabled

        // QMI_WMS bind via 0x004C (TLV 0x01 u8 = slot)
        let wms_bind = encode_wms_bind_subscription_ims(5, 1);
        let (h, p) = decode_qmi_frame(&wms_bind).unwrap();
        assert_eq!(h.msg_id, QMI_WMS_BIND_SUBSCRIPTION_IMS);
        assert_eq!(find_tlv(p, 0x01), Some(&[1u8][..]));

        // QMI_WMS_RAW_SEND (0x0020): TLV 0x01 (format=0x06, len, SMSC||TPDU) + TLV 0x13 = 1
        let raw_send = encode_wms_raw_send_ims(6, "", &[0x11, 0x00, 0x0A, 0x81]).unwrap();
        let (h, p) = decode_qmi_frame(&raw_send).unwrap();
        assert_eq!(h.msg_id, QMI_WMS_RAW_SEND);
        let tlv01 = find_tlv(p, 0x01).unwrap();
        assert_eq!(tlv01[0], WMS_FORMAT_GW_PP);
        assert_eq!(u16::from_le_bytes([tlv01[1], tlv01[2]]), 5); // 0x00 + 4 bytes TPDU
        assert_eq!(&tlv01[3..], &[0x00, 0x11, 0x00, 0x0A, 0x81]);
        assert_eq!(find_tlv(p, 0x13), Some(&[1u8][..]));

        // QMI_WMS_RAW_SEND response decoding (TLV 0x01 msg_id + TLV 0x12 rp_cause + tp_cause)
        let mut resp_b = TlvBuilder::new(QMI_CTRL_RESP, 6, QMI_WMS_RAW_SEND, 24);
        resp_b.push_raw(0x02, &[1, 0, 0x32, 0]); // failure, qmi_err=0x0032
        resp_b.push_u16(0x01, 42);
        resp_b.push_raw(0x12, &[0x29, 0x00, 0xD3]); // rp_cause=41, tp_cause=0xD3
        let resp_frame = resp_b.finish();
        let (_, rp) = decode_qmi_frame(&resp_frame).unwrap();
        let parsed = decode_wms_raw_send_resp(rp);
        assert_eq!(parsed.qmi_result, 1);
        assert_eq!(parsed.qmi_error, 0x0032);
        assert_eq!(parsed.message_id, Some(42));
        assert_eq!(parsed.rp_cause, Some(41));
        assert_eq!(parsed.tp_cause, Some(0xD3));

        // QMI_WMS_SEND_ACK (0x0037): success (no TLV 0x11, TLV 0x12 = 1)
        let ack_ok = encode_wms_send_ack_ims(7, 0x1234_5678, true, None, None);
        let (h, p) = decode_qmi_frame(&ack_ok).unwrap();
        assert_eq!(h.msg_id, QMI_WMS_SEND_ACK);
        assert_eq!(
            find_tlv(p, 0x01),
            Some(&[0x78, 0x56, 0x34, 0x12, WMS_DOMAIN_GW, 1][..])
        );
        assert_eq!(find_tlv(p, 0x11), None);
        assert_eq!(find_tlv(p, 0x12), Some(&[1u8][..]));

        // QMI_WMS_SEND_ACK (0x0037): failure (TLV 0x11 present + TLV 0x12 = 1)
        let ack_fail = encode_wms_send_ack_ims(8, 0x1234_5678, false, Some(0x0016), Some(0xD3));
        let (h, p) = decode_qmi_frame(&ack_fail).unwrap();
        assert_eq!(h.msg_id, QMI_WMS_SEND_ACK);
        assert_eq!(find_tlv(p, 0x11), Some(&[0x16, 0xD3][..]));
        assert_eq!(find_tlv(p, 0x12), Some(&[1u8][..]));
    }

    #[test]
    fn sm8735_qmi_ims_dcm_server_and_proc_if_inet6_replica() {
        // 1. Live SM8735 /proc/net/if_inet6 sample (deprecated + WDS permanent 0x82 + SLAAC 0x00)
        let proc_sample = "\
fe8000000000000010d544fffe404986 1e 40 20 80 rmnet_data3
240700003d859880b4bd15fffe5582ef 1f 40 00 20 rmnet_data4
240700003ee6d52729267565b19d45d2 21 40 00 82 rmnet_data6
240700003ee6d527983fe7fffee71a97 21 40 00 00 rmnet_data6
240700003cd21b17687469fffed8f77b 1d 40 00 20 rmnet_data2
";
        let ip = parse_proc_if_inet6_ims_ip(proc_sample).unwrap();
        assert_eq!(ip, "2407:0:3ee6:d527:2926:7565:b19d:45d2");

        // 2. MPSS -> AP QMI_IMS_DCM_PDP_ACTIVATE_REQ_V01 (0x0020) — exact live SM8735 wire replica
        let mut req = TlvBuilder::new_request(0x0007, QMI_IMS_DCM_PDP_ACTIVATE, 64);
        let mut t01 = Vec::new();
        t01.push(3u8);
        t01.extend_from_slice(b"ims");
        t01.extend_from_slice(&0u32.to_le_bytes()); // apn_type = IMS (0)
        t01.extend_from_slice(&2u32.to_le_bytes()); // rat_type = LTE (2)
        t01.extend_from_slice(&1u32.to_le_bytes()); // family_type = IPv6 (1)
        t01.extend_from_slice(&2u16.to_le_bytes()); // profile_num = 2
        t01.extend_from_slice(&0xFFFFu16.to_le_bytes());
        req.push_raw(0x01, &t01);
        req.push_u32(0x10, 100); // cookie = 100 (0x64)
        req.push_u32(0x13, 1); // eInstID = 1
        let req_frame = req.finish();

        let replies = handle_ims_dcm_request(&req_frame, Some(&ip), None);
        assert_eq!(replies.len(), 2);

        // Verify PDP_ACTIVATE_RSP (0x0020) echoes pdp_id=1 (0x10), cookie=100 (0x11), eInstID=1 (0x12)
        let (rh, rp) = decode_qmi_frame(&replies[0]).unwrap();
        assert_eq!(rh.ctrl_flags, QMI_CTRL_RESP);
        assert_eq!(rh.txn_id, 0x0007);
        assert_eq!(rh.msg_id, QMI_IMS_DCM_PDP_ACTIVATE);
        assert_eq!(parse_qmi_result(rp), Some((0, 0)));
        assert_eq!(find_tlv(rp, 0x10), Some(&[1u8][..]));
        assert_eq!(find_tlv(rp, 0x11), Some(&100u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(rp, 0x12), Some(&1u32.to_le_bytes()[..]));

        // Verify PDP_ACTIVATE_IND (0x0020) carries pdp_id=1 (0x01), cookie=100 (0x10), TYPE[0] (0x11), eInstID=1 (0x12)
        let (ih, ipay) = decode_qmi_frame(&replies[1]).unwrap();
        assert_eq!(ih.ctrl_flags, QMI_CTRL_IND);
        assert_eq!(ih.msg_id, QMI_IMS_DCM_PDP_ACTIVATE);
        assert_eq!(parse_qmi_result(ipay), Some((0, 0)));
        assert_eq!(find_tlv(ipay, 0x01), Some(&[1u8][..]));
        assert_eq!(find_tlv(ipay, 0x10), Some(&100u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(ipay, 0x12), Some(&1u32.to_le_bytes()[..]));
        let t11 = find_tlv(ipay, 0x11).unwrap();
        assert_eq!(u32::from_le_bytes([t11[0], t11[1], t11[2], t11[3]]), 1);
        let ip_len = t11[4] as usize;
        assert_eq!(&t11[5..5 + ip_len], ip.as_bytes());

        // 3. MPSS -> AP QMI_IMS_DCM_GET_IP_ADDRESS_REQ_V01 (0x0022)
        let mut gip = TlvBuilder::new_request(0x0012, QMI_IMS_DCM_GET_IP_ADDRESS, 8);
        gip.push_u8(0x01, 1);
        let gip_replies = handle_ims_dcm_request(&gip.finish(), Some(&ip), None);
        assert_eq!(gip_replies.len(), 2);
        let (gh, gp) = decode_qmi_frame(&gip_replies[1]).unwrap();
        assert_eq!(gh.ctrl_flags, QMI_CTRL_IND);
        assert_eq!(gh.msg_id, QMI_IMS_DCM_GET_IP_ADDRESS);
        assert_eq!(find_tlv(gp, 0x01), Some(&[1u8][..]));
        assert!(find_tlv(gp, 0x10).is_some());

        // 4. MPSS -> AP QMI_IMS_DCM_PDP_DEACTIVATE_REQ_V01 (0x0021)
        let mut deact = TlvBuilder::new_request(0x0013, QMI_IMS_DCM_PDP_DEACTIVATE, 8);
        deact.push_u8(0x01, 1);
        let d_replies = handle_ims_dcm_request(&deact.finish(), Some(&ip), None);
        assert_eq!(d_replies.len(), 1);
        let (dh, dp) = decode_qmi_frame(&d_replies[0]).unwrap();
        assert_eq!(dh.ctrl_flags, QMI_CTRL_RESP);
        assert_eq!(dh.msg_id, QMI_IMS_DCM_PDP_DEACTIVATE);
        assert_eq!(parse_qmi_result(dp), Some((0, 0)));
    }

    #[test]
    fn qmi_ims_dcm_dual_sim_simultaneous_pdps_and_isolation() {
        // Two active global rmnet_data* IMS IPv6 interfaces (Slot 0 + Slot 1)
        let proc_dual = concat!(
            "24048000100000010000000000000001 1a 40 00 80 rmnet_data3\n",
            "24048000200000020000000000000002 1b 40 00 80 rmnet_data5\n",
            "fe800000000000000000000000000001 1a 40 20 80 rmnet_data3\n",
        );
        let candidates = parse_proc_if_inet6_ims_ips(proc_dual);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0], "2404:8000:2000:2::2");
        assert_eq!(candidates[1], "2404:8000:1000:1::1");

        let mut table = DcmPdpTable::new();

        // Slot 0 (eInstID=1) activates IMS PDP -> gets pdp_id=1 and IP #0
        let mut req0 = TlvBuilder::new_request(1, QMI_IMS_DCM_PDP_ACTIVATE, 48);
        let mut t01 = Vec::new();
        t01.push(3u8);
        t01.extend_from_slice(b"ims");
        t01.extend_from_slice(&0u32.to_le_bytes());
        t01.extend_from_slice(&2u32.to_le_bytes());
        t01.extend_from_slice(&1u32.to_le_bytes());
        t01.extend_from_slice(&2u16.to_le_bytes());
        req0.push_raw(0x01, &t01);
        req0.push_u32(0x10, 100);
        req0.push_u32(0x13, 1);
        let r0 = handle_ims_dcm_request_with_table(&req0.finish(), &mut table, &candidates, None);
        assert_eq!(r0.len(), 2);
        let (_, rp0) = decode_qmi_frame(&r0[0]).unwrap();
        let (_, ip0) = decode_qmi_frame(&r0[1]).unwrap();
        assert_eq!(find_tlv(rp0, 0x10), Some(&[1u8][..]));
        let addr0 = find_tlv(ip0, 0x11).unwrap();
        let ip0_str = std::str::from_utf8(&addr0[5..5 + addr0[4] as usize]).unwrap();

        // Slot 1 (eInstID=2) activates IMS PDP simultaneously -> gets pdp_id=2 and DISTINCT IP #1
        let mut req1 = TlvBuilder::new_request(2, QMI_IMS_DCM_PDP_ACTIVATE, 48);
        req1.push_raw(0x01, &t01);
        req1.push_u32(0x10, 200);
        req1.push_u32(0x13, 2);
        let r1 = handle_ims_dcm_request_with_table(&req1.finish(), &mut table, &candidates, None);
        assert_eq!(r1.len(), 2);
        let (_, rp1) = decode_qmi_frame(&r1[0]).unwrap();
        let (_, ip1) = decode_qmi_frame(&r1[1]).unwrap();
        assert_eq!(find_tlv(rp1, 0x10), Some(&[2u8][..]));
        let addr1 = find_tlv(ip1, 0x11).unwrap();
        let ip1_str = std::str::from_utf8(&addr1[5..5 + addr1[4] as usize]).unwrap();
        assert_ne!(ip0_str, ip1_str);

        // GET_IP_ADDRESS for pdp_id=2 returns Slot 1's exact IP
        let mut gip1 = TlvBuilder::new_request(3, QMI_IMS_DCM_GET_IP_ADDRESS, 8);
        gip1.push_u8(0x01, 2);
        gip1.push_u32(0x10, 2);
        let gr1 = handle_ims_dcm_request_with_table(&gip1.finish(), &mut table, &candidates, None);
        let (_, gp1) = decode_qmi_frame(&gr1[1]).unwrap();
        let gaddr1 = find_tlv(gp1, 0x10).unwrap();
        assert_eq!(
            std::str::from_utf8(&gaddr1[5..5 + gaddr1[4] as usize]).unwrap(),
            ip1_str
        );

        // Deactivating Slot 0 (pdp_id=1) does NOT clobber Slot 1 (pdp_id=2)
        let mut deact0 = TlvBuilder::new_request(4, QMI_IMS_DCM_PDP_DEACTIVATE, 8);
        deact0.push_u8(0x01, 1);
        deact0.push_u32(0x10, 1);
        let _ = handle_ims_dcm_request_with_table(&deact0.finish(), &mut table, &candidates, None);
        assert_eq!(table.ip_for_pdp(1), None);
        assert_eq!(table.ip_for_pdp(2), Some(ip1_str));
    }

    #[test]
    fn qmi_ims_dcm_ipv4_only_carrier_activate_and_get_ip() {
        let mut table = DcmPdpTable::new();
        let mut req = TlvBuilder::new_request(11, QMI_IMS_DCM_PDP_ACTIVATE, 48);
        let mut t01 = Vec::new();
        t01.push(3u8);
        t01.extend_from_slice(b"ims");
        t01.extend_from_slice(&0u32.to_le_bytes()); // apn_type = IMS
        t01.extend_from_slice(&2u32.to_le_bytes()); // rat_type = LTE
        t01.extend_from_slice(&0u32.to_le_bytes()); // family_type = IPv4 (0)
        t01.extend_from_slice(&2u16.to_le_bytes()); // profile_num = 2
        req.push_raw(0x01, &t01);
        req.push_u32(0x10, 42);
        req.push_u32(0x13, 2); // Slot 1 (eInstID = 2)

        let replies =
            handle_ims_dcm_request_with_table(&req.finish(), &mut table, &[], Some("10.42.8.19"));
        assert_eq!(replies.len(), 2);
        let (_, ind_pay) = decode_qmi_frame(&replies[1]).unwrap();
        assert_eq!(parse_qmi_result(ind_pay), Some((0, 0)));
        let addr_tlv = find_tlv(ind_pay, 0x11).unwrap();
        assert_eq!(u32::from_le_bytes(addr_tlv[0..4].try_into().unwrap()), 0);
        assert_eq!(&addr_tlv[5..5 + addr_tlv[4] as usize], b"10.42.8.19");

        // GET_IP_ADDRESS must also return stored IPv4 even if fallback candidates are empty.
        let mut gip = TlvBuilder::new_request(12, QMI_IMS_DCM_GET_IP_ADDRESS, 8);
        gip.push_u8(0x01, 1);
        gip.push_u32(0x10, 2);
        let gip_replies = handle_ims_dcm_request_with_table(&gip.finish(), &mut table, &[], None);
        assert_eq!(gip_replies.len(), 2);
        let (_, gip_ind) = decode_qmi_frame(&gip_replies[1]).unwrap();
        let gaddr = find_tlv(gip_ind, 0x10).unwrap();
        assert_eq!(u32::from_le_bytes(gaddr[0..4].try_into().unwrap()), 0);
        assert_eq!(&gaddr[5..5 + gaddr[4] as usize], b"10.42.8.19");
    }

    #[test]
    fn cmd_update_ims_pdn_tracks_per_slot_dual_sim_addresses_and_clears_on_lost() {
        assert_eq!(dcm_inst_to_slot(0), 0);
        assert_eq!(dcm_inst_to_slot(1), 0);
        assert_eq!(dcm_inst_to_slot(2), 1);

        let engine = yasvara_ims_engine_create();
        unsafe {
            let p0 = b"iface=rmnet_data2;ipv4=;ipv6=2409:4134:32:a592::1";
            assert_eq!(
                yasvara_ims_engine_handle_command(
                    engine,
                    0,
                    CMD_UPDATE_IMS_PDN,
                    1,
                    p0.as_ptr(),
                    p0.len()
                ),
                YIMS_OK
            );
            let p1 = b"iface=rmnet_data0;ipv4=10.64.2.5;ipv6=2401:4900:10::2";
            assert_eq!(
                yasvara_ims_engine_handle_command(
                    engine,
                    1,
                    CMD_UPDATE_IMS_PDN,
                    2,
                    p1.as_ptr(),
                    p1.len()
                ),
                YIMS_OK
            );
            {
                let inner = (*engine).inner.lock().unwrap();
                let pdns = inner.slot_pdns.lock().unwrap();
                assert_eq!(pdns.get(&0).unwrap().iface, "rmnet_data2");
                assert_eq!(pdns.get(&0).unwrap().ipv4, None);
                assert_eq!(
                    pdns.get(&0).unwrap().ipv6.as_deref(),
                    Some("2409:4134:32:a592::1")
                );
                assert_eq!(pdns.get(&1).unwrap().iface, "rmnet_data0");
                assert_eq!(pdns.get(&1).unwrap().ipv4.as_deref(), Some("10.64.2.5"));
                assert_eq!(
                    pdns.get(&1).unwrap().ipv6.as_deref(),
                    Some("2401:4900:10::2")
                );
            }
            // Simulate onLost on Slot 1 -> clears Slot 1 without touching Slot 0
            let clear = b"iface=;ipv4=;ipv6=";
            assert_eq!(
                yasvara_ims_engine_handle_command(
                    engine,
                    1,
                    CMD_UPDATE_IMS_PDN,
                    3,
                    clear.as_ptr(),
                    clear.len()
                ),
                YIMS_OK
            );
            {
                let inner = (*engine).inner.lock().unwrap();
                let pdns = inner.slot_pdns.lock().unwrap();
                assert!(pdns.contains_key(&0));
                assert!(!pdns.contains_key(&1));
            }
            yasvara_ims_engine_destroy(engine);
        }
    }

    #[test]
    fn ffi_volte_call_dtmf_and_terminate() {
        let engine = yasvara_ims_engine_create();
        let mut events: Vec<CapturedEvent> = Vec::new();
        unsafe {
            yasvara_ims_engine_set_event_callback(
                engine,
                Some(test_callback),
                (&mut events as *mut Vec<CapturedEvent>).cast::<c_void>(),
            );

            let start = encode_frame(
                0,
                CMD_CALL_START,
                10,
                b"callId=c1;callee=+628123456789;serviceType=1;callType=2",
            )
            .unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, start.as_ptr(), start.len()),
                YIMS_OK
            );
            assert_eq!(yasvara_ims_engine_active_call_count(engine, 0), 1);
            assert!(events.last().unwrap().payload.contains("state=CALLING"));

            let accept = encode_frame(0, CMD_CALL_ACCEPT, 11, b"callId=c1;callType=2").unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, accept.as_ptr(), accept.len()),
                YIMS_OK
            );
            assert!(events.last().unwrap().payload.contains("state=ESTABLISHED"));

            let dtmf = encode_frame(0, CMD_CALL_DTMF, 12, b"callId=c1;mode=START;digit=5").unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, dtmf.as_ptr(), dtmf.len()),
                YIMS_OK
            );
            assert!(yasvara_ims_engine_rtp_packet_count(engine, 0) >= 3);

            let term = encode_frame(0, CMD_CALL_TERMINATE, 13, b"callId=c1;reason=501").unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, term.as_ptr(), term.len()),
                YIMS_OK
            );
            assert_eq!(yasvara_ims_engine_active_call_count(engine, 0), 0);
            assert!(events.last().unwrap().payload.contains("state=TERMINATED"));

            yasvara_ims_engine_destroy(engine);
        }
    }

    #[test]
    fn ffi_sms_fallback_on_qmi_unavailable_and_sip_delegate_send() {
        let engine = yasvara_ims_engine_create();
        let mut events: Vec<CapturedEvent> = Vec::new();
        unsafe {
            yasvara_ims_engine_set_event_callback(
                engine,
                Some(test_callback),
                (&mut events as *mut Vec<CapturedEvent>).cast::<c_void>(),
            );

            let mut sms_payload = b"ref=7;fmt=3gpp;smsc=;retry=false;pduLen=4".to_vec();
            sms_payload.push(0);
            sms_payload.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
            let sms_frame = encode_frame(1, CMD_SMS_SEND, 20, &sms_payload).unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, sms_frame.as_ptr(), sms_frame.len()),
                YIMS_OK
            );
            assert_eq!(events.last().unwrap().opcode, EVT_SMS_SEND_RESULT);
            // Offline QMI must return SEND_STATUS_ERROR_FALLBACK (4) so Android falls back to CS SMS.
            assert!(events.last().unwrap().payload.contains("status=4"));
            assert!(events.last().unwrap().payload.contains("pduLen=4"));

            let raw_sip = concat!(
                "OPTIONS sip:ims.example.com SIP/2.0\r\n",
                "Via: SIP/2.0/UDP [fe80::1]:5060;branch=z9hG4bKtest1\r\n",
                "From: <sip:ue@ims.example.com>;tag=t1\r\n",
                "To: <sip:ims.example.com>\r\n",
                "Call-ID: opt-1@yasvara\r\n",
                "CSeq: 1 OPTIONS\r\n",
                "Content-Length: 0\r\n\r\n"
            );
            let del_frame =
                encode_frame(1, CMD_SIP_DELEGATE_SEND, 21, raw_sip.as_bytes()).unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, del_frame.as_ptr(), del_frame.len()),
                YIMS_OK
            );
            assert_eq!(events.last().unwrap().opcode, EVT_SIP_DELEGATE_MESSAGE);
            assert!(events.last().unwrap().payload.contains("parsed=true"));

            yasvara_ims_engine_destroy(engine);
        }
    }

    #[test]
    fn ffi_c_encode_decode_helpers() {
        let payload = b"cap=1;rat=1;enabled=true";
        let mut buf = [0u8; 128];
        let written = unsafe {
            yasvara_ims_encode_frame(
                0,
                CMD_UPDATE_CAPABILITIES,
                99,
                payload.as_ptr(),
                payload.len(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!(written, HEADER_SIZE + payload.len());

        let mut slot_id = -1;
        let mut opcode = 0;
        let mut token = 0;
        let mut plen = 0;
        let rc = unsafe {
            yasvara_ims_decode_header(
                buf.as_ptr(),
                HEADER_SIZE,
                &mut slot_id,
                &mut opcode,
                &mut token,
                &mut plen,
            )
        };
        assert_eq!(rc, YIMS_OK);
        assert_eq!(slot_id, 0);
        assert_eq!(opcode, CMD_UPDATE_CAPABILITIES);
        assert_eq!(token, 99);
        assert_eq!(plen as usize, payload.len());
    }

    #[test]
    fn qmi_voice_volte_dial_and_all_call_status_ind_filtering() {
        assert_eq!(normalize_dial_number("tel:185"), "185");
        assert_eq!(normalize_dial_number("sip:+62816124@ims.indosat.com;user=phone"), "+62816124");
        assert!(is_ims_voice_call_type(VOICE_CALL_TYPE_VOICE_IP));
        assert!(is_ims_voice_call_type(VOICE_CALL_TYPE_VT));
        assert!(is_ims_voice_call_type(VOICE_CALL_TYPE_EMERGENCY_IP));
        assert!(is_ims_voice_call_type(VOICE_CALL_TYPE_EMERGENCY_VT));
        assert!(!is_ims_voice_call_type(0x00)); // CS voice

        let dial = encode_voice_dial_call_ims(7, "185", VOICE_CALL_TYPE_VOICE_IP);
        let (hdr, body) = decode_qmi_frame(&dial).expect("valid QMI dial frame");
        assert_eq!(hdr.msg_id, QMI_VOICE_DIAL_CALL);
        assert_eq!(find_tlv(body, 0x01), Some(&b"185"[..]));
        assert_eq!(find_tlv(body, 0x10), Some(&[VOICE_CALL_TYPE_VOICE_IP][..]));

        // Build ALL_CALL_STATUS_IND with 1 CS call (0x00, must be ignored) + 1 VoLTE call (0x02, ALERTING)
        let mut ind_payload = Vec::new();
        let call_info = [
            2u8, // count = 2
            1, 0x03, 0x00, 0x01, 0x01, 0x00, 0x00, // CS call id=1 (ignored)
            2, 0x05, 0x02, 0x01, 0x01, 0x00, 0x00, // VoLTE call id=2 ALERTING MO
        ];
        push_tlv(&mut ind_payload, 0x01, &call_info);
        let mut num_info = vec![1u8, 2, 0x00, 3];
        num_info.extend_from_slice(b"185");
        push_tlv(&mut ind_payload, 0x10, &num_info);

        let parsed = decode_voice_all_call_status_ims(&ind_payload).expect("decoded IMS status");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].call_id, 2);
        assert_eq!(parsed[0].raw_state, 0x05);
        assert_eq!(parsed[0].number, "185");
        assert!(!parsed[0].is_mt);
        assert!(!parsed[0].is_video);
    }

    #[test]
    fn debug_engineering_opcodes_voice_sms_and_diag_snapshot() {
        let mut events: Vec<CapturedEvent> = Vec::new();
        let engine = yasvara_ims_engine_create();
        unsafe {
            yasvara_ims_engine_set_event_callback(
                engine,
                Some(test_callback),
                &mut events as *mut Vec<CapturedEvent> as *mut c_void,
            );

            // 1. Diag snapshot query
            let diag_frame = encode_frame(0, CMD_DEBUG_DIAG_SNAPSHOT, 100, b"query=diag").unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, diag_frame.as_ptr(), diag_frame.len()),
                YIMS_OK
            );
            assert!(
                events
                    .iter()
                    .any(|e| e.opcode == EVT_DEBUG_DIAG_SNAPSHOT && e.payload.contains("slot=0")),
                "expected EVT_DEBUG_DIAG_SNAPSHOT, got: {events:?}"
            );

            // 2. Wire-level MT VoLTE injection: INCOMING -> ESTABLISHED -> TERMINATED
            let inc = encode_frame(
                0,
                CMD_DEBUG_INJECT_VOICE_IND,
                101,
                b"modemCallId=7;state=INCOMING;caller=+628111222333;video=false;mt=true;reason=0",
            )
            .unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, inc.as_ptr(), inc.len()),
                YIMS_OK
            );
            assert!(
                events.iter().any(|e| e.opcode == EVT_INCOMING_CALL
                    && e.payload.contains("callId=mt-0-7")
                    && e.payload.contains("caller=+628111222333")),
                "expected EVT_INCOMING_CALL for mt-0-7, got: {events:?}"
            );

            let est = encode_frame(
                0,
                CMD_DEBUG_INJECT_VOICE_IND,
                102,
                b"modemCallId=7;state=ESTABLISHED;caller=+628111222333;video=false;mt=true;reason=0",
            )
            .unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, est.as_ptr(), est.len()),
                YIMS_OK
            );
            assert!(
                events.iter().any(|e| e.opcode == EVT_CALL_STATE_CHANGED
                    && e.payload.contains("callId=mt-0-7")
                    && e.payload.contains("state=ESTABLISHED")),
                "expected ESTABLISHED event, got: {events:?}"
            );

            let term = encode_frame(
                0,
                CMD_DEBUG_INJECT_VOICE_IND,
                103,
                b"modemCallId=7;state=TERMINATED;caller=+628111222333;video=false;mt=true;reason=16",
            )
            .unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, term.as_ptr(), term.len()),
                YIMS_OK
            );
            assert!(
                events.iter().any(|e| e.opcode == EVT_CALL_STATE_CHANGED
                    && e.payload.contains("callId=mt-0-7")
                    && e.payload.contains("state=TERMINATED")),
                "expected TERMINATED event, got: {events:?}"
            );

            // 3. MT SMSoIP injection
            let sms = encode_frame(0, CMD_DEBUG_INJECT_SMS, 104, b"test=smsoip").unwrap();
            assert_eq!(
                yasvara_ims_engine_handle_frame(engine, sms.as_ptr(), sms.len()),
                YIMS_OK
            );
            assert!(
                events.iter().any(|e| e.opcode == EVT_SMS_RECEIVED),
                "expected EVT_SMS_RECEIVED, got: {events:?}"
            );

            yasvara_ims_engine_destroy(engine);
        }
    }
}
