// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Linux `AF_QIPCRTR` (QRTR) socket & control packet codec.

use crate::sys::{self, OwnedFd};
use std::ffi::c_void;
use std::mem;
use std::os::unix::io::RawFd;

pub const QRTR_NODE_BCAST: u32 = 0xFFFF_FFFF;
pub const QRTR_PORT_CTRL: u32 = 0xFFFF_FFFE;

pub const QRTR_TYPE_DATA: u32 = 1;
pub const QRTR_TYPE_HELLO: u32 = 2;
pub const QRTR_TYPE_BYE: u32 = 3;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_SERVER: u32 = 5;
pub const QRTR_TYPE_DEL_CLIENT: u32 = 6;
pub const QRTR_TYPE_RESUME_TX: u32 = 7;
pub const QRTR_TYPE_EXIT: u32 = 8;
pub const QRTR_TYPE_PING: u32 = 9;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;
pub const QRTR_TYPE_DEL_LOOKUP: u32 = 11;

pub const QRTR_CTRL_PKT_SIZE: usize = 20;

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

/// Decoded 20-byte `struct qrtr_ctrl_pkt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QrtrCtrlPkt {
    pub cmd: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub arg2: u32,
    pub arg3: u32,
}

impl QrtrCtrlPkt {
    #[inline]
    pub const fn ctrl(cmd: u32) -> Self {
        Self {
            cmd,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        }
    }

    #[inline]
    pub const fn server(cmd: u32, service: u32, instance: u32, node: u32, port: u32) -> Self {
        Self {
            cmd,
            arg0: service,
            arg1: instance,
            arg2: node,
            arg3: port,
        }
    }

    #[inline]
    pub const fn client(cmd: u32, node: u32, port: u32) -> Self {
        Self {
            cmd,
            arg0: node,
            arg1: port,
            arg2: 0,
            arg3: 0,
        }
    }

    #[inline]
    pub fn to_le_bytes(self) -> [u8; QRTR_CTRL_PKT_SIZE] {
        let mut b = [0u8; QRTR_CTRL_PKT_SIZE];
        b[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        b[4..8].copy_from_slice(&self.arg0.to_le_bytes());
        b[8..12].copy_from_slice(&self.arg1.to_le_bytes());
        b[12..16].copy_from_slice(&self.arg2.to_le_bytes());
        b[16..20].copy_from_slice(&self.arg3.to_le_bytes());
        b
    }

    #[inline]
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 4 {
            return None;
        }
        let read_u32 = |off: usize| -> u32 {
            if off + 4 <= buf.len() {
                u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
            } else {
                0
            }
        };
        Some(Self {
            cmd: read_u32(0),
            arg0: read_u32(4),
            arg1: read_u32(8),
            arg2: read_u32(12),
            arg3: read_u32(16),
        })
    }
}

/// Safe RAII `AF_QIPCRTR` datagram socket.
pub struct QrtrSocket {
    fd: OwnedFd,
    local: SockAddrQrtr,
}

impl QrtrSocket {
    pub fn open(nonblock: bool) -> Result<Self, i32> {
        let mut flags = sys::SOCK_DGRAM | sys::SOCK_CLOEXEC;
        if nonblock {
            flags |= sys::SOCK_NONBLOCK;
        }
        let raw = unsafe { sys::socket(sys::AF_QIPCRTR, flags, 0) };
        let Some(fd) = OwnedFd::from_raw(raw) else {
            return Err(sys::last_errno());
        };
        let local = Self::query_local(fd.as_raw()).unwrap_or_default();
        Ok(Self { fd, local })
    }

    pub fn bind(&mut self, node: u32, port: u32) -> Result<(), i32> {
        let addr = SockAddrQrtr::new(node, port);
        let rc = unsafe {
            sys::bind(
                self.fd.as_raw(),
                (&addr as *const SockAddrQrtr).cast::<c_void>(),
                mem::size_of::<SockAddrQrtr>() as u32,
            )
        };
        if rc < 0 {
            return Err(sys::last_errno());
        }
        self.local = Self::query_local(self.fd.as_raw()).unwrap_or(addr);
        Ok(())
    }

    fn query_local(fd: RawFd) -> Option<SockAddrQrtr> {
        let mut addr = SockAddrQrtr::default();
        let mut len = mem::size_of::<SockAddrQrtr>() as u32;
        let rc = unsafe {
            sys::getsockname(
                fd,
                (&mut addr as *mut SockAddrQrtr).cast::<c_void>(),
                &mut len,
            )
        };
        if rc == 0 { Some(addr) } else { None }
    }

    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw()
    }

    #[inline]
    pub fn local_addr(&self) -> SockAddrQrtr {
        self.local
    }

    pub fn set_rcvbuf(&self, bytes: i32) {
        // Use SO_RCVBUF directly (never SO_RCVBUFFORCE) so unprivileged vendor
        // SELinux domains such as vendor_rfs_access never trigger CAP_NET_ADMIN AVC denials.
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

    pub fn set_rcvtimeo_ms(&self, ms: u64) {
        let tv = sys::TimeVal {
            tv_sec: (ms / 1000) as _,
            tv_usec: ((ms % 1000) * 1000) as _,
        };
        unsafe {
            let _ = sys::setsockopt(
                self.fd.as_raw(),
                sys::SOL_SOCKET,
                sys::SO_RCVTIMEO,
                (&tv as *const sys::TimeVal).cast(),
                mem::size_of::<sys::TimeVal>() as u32,
            );
        }
    }

    pub fn send_to(&self, node: u32, port: u32, payload: &[u8], dontwait: bool) -> Result<usize, i32> {
        let dst = SockAddrQrtr::new(node, port);
        let flags = if dontwait { sys::MSG_DONTWAIT } else { 0 };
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
        if rc < 0 { Err(sys::last_errno()) } else { Ok(rc as usize) }
    }

    pub fn recv_from(&self, buf: &mut [u8], dontwait: bool) -> Result<(usize, SockAddrQrtr), i32> {
        let mut from = SockAddrQrtr::default();
        let mut sl = mem::size_of::<SockAddrQrtr>() as u32;
        let flags = if dontwait { sys::MSG_DONTWAIT } else { 0 };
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

    pub fn publish_service(&self, service: u32, instance: u32) -> Result<(), i32> {
        let pkt = QrtrCtrlPkt::server(
            QRTR_TYPE_NEW_SERVER,
            service,
            instance,
            self.local.sq_node,
            self.local.sq_port,
        );
        self.send_to(self.local.sq_node, QRTR_PORT_CTRL, &pkt.to_le_bytes(), false)?;
        Ok(())
    }

    pub fn del_service(&self, service: u32, instance: u32) -> Result<(), i32> {
        let pkt = QrtrCtrlPkt::server(
            QRTR_TYPE_DEL_SERVER,
            service,
            instance,
            self.local.sq_node,
            self.local.sq_port,
        );
        self.send_to(self.local.sq_node, QRTR_PORT_CTRL, &pkt.to_le_bytes(), false)?;
        Ok(())
    }

    pub fn new_lookup(&self, service: u32, instance: u32) -> Result<(), i32> {
        let pkt = QrtrCtrlPkt::server(QRTR_TYPE_NEW_LOOKUP, service, instance, 0, 0);
        self.send_to(self.local.sq_node, QRTR_PORT_CTRL, &pkt.to_le_bytes(), false)?;
        Ok(())
    }

    pub fn del_lookup(&self, service: u32, instance: u32) -> Result<(), i32> {
        let pkt = QrtrCtrlPkt::server(QRTR_TYPE_DEL_LOOKUP, service, instance, 0, 0);
        self.send_to(self.local.sq_node, QRTR_PORT_CTRL, &pkt.to_le_bytes(), false)?;
        Ok(())
    }
}

/// Configures the local QRTR node ID via RTNETLINK `RTM_NEWADDR` (`net/qrtr/qrtr.c`).
pub fn configure_node_id(node_id: u32) -> Result<(), i32> {
    #[repr(C)]
    struct NlMsgHdr {
        nlmsg_len: u32,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
    }
    #[repr(C)]
    struct IfAddrMsg {
        ifa_family: u8,
        ifa_prefixlen: u8,
        ifa_flags: u8,
        ifa_scope: u8,
        ifa_index: u32,
    }
    #[repr(C)]
    struct Req {
        nh: NlMsgHdr,
        ifa: IfAddrMsg,
    }
    #[repr(C)]
    struct SockAddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    const RTM_NEWADDR: u16 = 20;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_ACK: u16 = 0x04;
    const NLMSG_ERROR: u16 = 2;

    let raw = unsafe {
        sys::socket(
            sys::AF_NETLINK,
            sys::SOCK_RAW | sys::SOCK_CLOEXEC,
            sys::NETLINK_ROUTE,
        )
    };
    let Some(nl_fd) = OwnedFd::from_raw(raw) else {
        return Err(sys::last_errno());
    };

    let req = Req {
        nh: NlMsgHdr {
            nlmsg_len: mem::size_of::<Req>() as u32,
            nlmsg_type: RTM_NEWADDR,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        },
        ifa: IfAddrMsg {
            ifa_family: sys::AF_QIPCRTR as u8,
            ifa_prefixlen: 0,
            ifa_flags: 0,
            ifa_scope: 0,
            ifa_index: node_id,
        },
    };
    let dst = SockAddrNl {
        nl_family: sys::AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };

    let sent = unsafe {
        sys::sendto(
            nl_fd.as_raw(),
            (&req as *const Req).cast(),
            mem::size_of::<Req>(),
            0,
            (&dst as *const SockAddrNl).cast(),
            mem::size_of::<SockAddrNl>() as u32,
        )
    };
    if sent != mem::size_of::<Req>() as isize {
        return Err(sys::last_errno());
    }

    let mut resp = [0u8; 4096];
    let len = unsafe {
        sys::recvfrom(
            nl_fd.as_raw(),
            resp.as_mut_ptr().cast(),
            resp.len(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if len < 20 {
        return Err(if len < 0 { sys::last_errno() } else { sys::EPROTO });
    }
    let nlmsg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if nlmsg_type == NLMSG_ERROR {
        let err = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
        if err == 0 {
            return Ok(());
        }
        return Err(-err);
    }
    Err(sys::EPROTO)
}
