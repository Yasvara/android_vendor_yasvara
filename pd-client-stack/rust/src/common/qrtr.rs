// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Direct `AF_QIPCRTR` (42) socket & QRTR control packet engine (`#![no_std]`).
//!
//! Includes a test-only `AF_UNIX` `SOCK_DGRAM` packet-envelope backend so host
//! tests exercise the exact same kernel `poll`/`epoll_wait`/`eventfd` codepaths
//! without requiring `CONFIG_QRTR` in the host build kernel.

use core::ffi::c_void;
use core::mem;
use core::ptr;

use crate::common::sys::{
    self, OwnedFd, PollFd, AF_QIPCRTR, EAGAIN, EHOSTUNREACH, EINTR, ENODEV, F_GETFL, F_SETFL,
    MSG_DONTWAIT, O_NONBLOCK, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, SOCK_CLOEXEC,
    SOCK_DGRAM, SOL_SOCKET, SO_RCVBUF,
};

pub const QRTR_PORT_CTRL: u32 = 0xFFFF_FFFE;
pub const QRTR_NODE_BCAST: u32 = 0xFFFF_FFFF;

pub const QRTR_TYPE_BYE: u32 = 3;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_SERVER: u32 = 5;
pub const QRTR_TYPE_DEL_CLIENT: u32 = 6;
pub const QRTR_TYPE_RESUME_TX: u32 = 7;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;
pub const QRTR_TYPE_DEL_LOOKUP: u32 = 11;

pub const QMI_CLIENT_INSTANCE_ANY: u32 = 0xFFFF;

const QRTR_SO_RCVBUF_BYTES: i32 = 256 * 1024;
const SEND_MAX_RETRIES: u32 = 8;
const SEND_POLL_TIMEOUT_MS: i32 = 40;
const SEND_BACKOFF_MS: i32 = 15;

/// Kernel `struct sockaddr_qrtr` (EXACT 12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockaddrQrtr {
    pub sq_family: u16,
    pub sq_node: u32,
    pub sq_port: u32,
}

const _: () = assert!(mem::size_of::<SockaddrQrtr>() == 12);

/// Resolved QRTR remote endpoint `(node, port)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QrtrPeer {
    pub node: u32,
    pub port: u32,
}

/// 20-byte QRTR nameserver control packet (`struct qrtr_ctrl_pkt`, LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QrtrCtrlPkt {
    pub cmd: u32,
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

const _: () = assert!(mem::size_of::<QrtrCtrlPkt>() == 20);

impl QrtrCtrlPkt {
    pub const SIZE: usize = 20;

    #[inline]
    pub const fn new(cmd: u32, service: u32, instance: u32, node: u32, port: u32) -> Self {
        Self {
            cmd,
            service,
            instance,
            node,
            port,
        }
    }

    #[inline]
    pub const fn new_lookup(service: u32, instance: u32) -> Self {
        Self::new(QRTR_TYPE_NEW_LOOKUP, service, instance, 0, 0)
    }

    #[inline]
    pub const fn del_lookup(service: u32, instance: u32) -> Self {
        Self::new(QRTR_TYPE_DEL_LOOKUP, service, instance, 0, 0)
    }

    #[inline]
    pub const fn new_server(service: u32, instance: u32, node: u32, port: u32) -> Self {
        Self::new(QRTR_TYPE_NEW_SERVER, service, instance, node, port)
    }

    #[inline]
    pub const fn del_server(service: u32, instance: u32, node: u32, port: u32) -> Self {
        Self::new(QRTR_TYPE_DEL_SERVER, service, instance, node, port)
    }

    #[inline]
    pub const fn bye(node: u32) -> Self {
        Self::new(QRTR_TYPE_BYE, node, 0, 0, 0)
    }

    #[inline]
    pub const fn is_lookup_terminator(&self) -> bool {
        self.service == 0 && self.instance == 0 && self.node == 0 && self.port == 0
    }

    /// Matches QRTR server advertisement against `(service_id, idl_version, target_instance)`.
    /// QRTR packs `(qmi_instance_id << 8) | (idl_version & 0xFF)`.
    #[inline]
    pub const fn matches_service(
        &self,
        service_id: u32,
        idl_version: u32,
        target_instance: Option<u32>,
    ) -> bool {
        if self.service != service_id {
            return false;
        }
        if idl_version != 0 && (self.instance & 0xFF) != (idl_version & 0xFF) {
            return false;
        }
        match target_instance {
            None => true,
            Some(QMI_CLIENT_INSTANCE_ANY) => true,
            Some(inst) => (self.instance >> 8) == inst,
        }
    }

    #[inline]
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        out[4..8].copy_from_slice(&self.service.to_le_bytes());
        out[8..12].copy_from_slice(&self.instance.to_le_bytes());
        out[12..16].copy_from_slice(&self.node.to_le_bytes());
        out[16..20].copy_from_slice(&self.port.to_le_bytes());
        out
    }

    #[inline]
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 4 {
            return None;
        }
        let rd = |off: usize| -> u32 {
            if off + 4 <= buf.len() {
                u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
            } else {
                0
            }
        };
        Some(Self {
            cmd: rd(0),
            service: rd(4),
            instance: rd(8),
            node: rd(12),
            port: rd(16),
        })
    }
}

/// Transport error for QRTR send/recv operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrtrErr {
    WouldBlock,
    PeerUnreachable,
    Io(i32),
    Timeout,
}

/// Non-blocking `AF_QIPCRTR` socket (or `AF_UNIX` `SOCK_DGRAM` envelope socket in host tests).
pub struct QrtrSocket {
    fd: OwnedFd,
    local: SockaddrQrtr,
    #[cfg(test)]
    unix_envelope: bool,
}

impl QrtrSocket {
    /// Opens a non-blocking `AF_QIPCRTR` datagram socket (`SOCK_CLOEXEC`).
    pub fn open_nonblock() -> Result<Self, i32> {
        let raw = unsafe { sys::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        let Some(fd) = OwnedFd::from_raw(raw) else {
            return Err(sys::last_errno());
        };

        let rcvbuf = QRTR_SO_RCVBUF_BYTES;
        let _ = unsafe {
            sys::setsockopt(
                fd.raw(),
                SOL_SOCKET,
                SO_RCVBUF,
                (&rcvbuf as *const i32).cast::<c_void>(),
                mem::size_of::<i32>() as u32,
            )
        };

        let flags = unsafe { sys::fcntl(fd.raw(), F_GETFL, 0) };
        if flags < 0 || unsafe { sys::fcntl(fd.raw(), F_SETFL, flags | O_NONBLOCK) } != 0 {
            return Err(sys::last_errno());
        }

        let mut local = SockaddrQrtr::default();
        let mut len = mem::size_of::<SockaddrQrtr>() as u32;
        if unsafe {
            sys::getsockname(
                fd.raw(),
                (&mut local as *mut SockaddrQrtr).cast::<c_void>(),
                &mut len,
            )
        } < 0
        {
            return Err(sys::last_errno());
        }

        Ok(Self {
            fd,
            local,
            #[cfg(test)]
            unix_envelope: false,
        })
    }

    /// Test-only constructor wrapping a non-blocking `AF_UNIX` `SOCK_DGRAM` fd
    /// that carries an 8-byte `(node: u32 LE, port: u32 LE)` envelope prefix per datagram.
    #[cfg(test)]
    pub fn from_unix_test_fd(raw_fd: i32, local_node: u32, local_port: u32) -> Option<Self> {
        let fd = OwnedFd::from_raw(raw_fd)?;
        let flags = unsafe { sys::fcntl(fd.raw(), F_GETFL, 0) };
        if flags < 0 || unsafe { sys::fcntl(fd.raw(), F_SETFL, flags | O_NONBLOCK) } != 0 {
            return None;
        }
        Some(Self {
            fd,
            local: SockaddrQrtr {
                sq_family: AF_QIPCRTR as u16,
                sq_node: local_node,
                sq_port: local_port,
            },
            unix_envelope: true,
        })
    }

    #[inline]
    pub fn raw_fd(&self) -> i32 {
        self.fd.raw()
    }

    #[inline]
    pub fn local_addr(&self) -> SockaddrQrtr {
        self.local
    }

    /// Sends a QRTR control packet to the local QRTR nameserver (`QRTR_PORT_CTRL`).
    #[inline]
    pub fn send_ctrl(&self, pkt: QrtrCtrlPkt) -> Result<(), QrtrErr> {
        let bytes = pkt.to_le_bytes();
        self.send_to(self.local.sq_node, QRTR_PORT_CTRL, &bytes, false)
    }

    /// Sends a datagram to `(dest_node, dest_port)`.
    /// When `nonblocking_only == true` (e.g., async `SET_ACK` on epoll RX thread),
    /// sends with `MSG_DONTWAIT` and never sleeps or retries on `EAGAIN`.
    pub fn send_to(
        &self,
        dest_node: u32,
        dest_port: u32,
        data: &[u8],
        nonblocking_only: bool,
    ) -> Result<(), QrtrErr> {
        #[cfg(test)]
        if self.unix_envelope {
            let mut framed = alloc::vec::Vec::with_capacity(8 + data.len());
            framed.extend_from_slice(&dest_node.to_le_bytes());
            framed.extend_from_slice(&dest_port.to_le_bytes());
            framed.extend_from_slice(data);
            loop {
                let rc = unsafe {
                    sys::send(
                        self.fd.raw(),
                        framed.as_ptr().cast::<c_void>(),
                        framed.len(),
                        MSG_DONTWAIT,
                    )
                };
                if rc >= 0 {
                    return Ok(());
                }
                let err = sys::last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN {
                    return Err(QrtrErr::WouldBlock);
                }
                return Err(QrtrErr::Io(err));
            }
        }

        let dest = SockaddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: dest_node,
            sq_port: dest_port,
        };
        let mut retries = 0u32;
        loop {
            let rc = unsafe {
                sys::sendto(
                    self.fd.raw(),
                    data.as_ptr().cast::<c_void>(),
                    data.len(),
                    MSG_DONTWAIT,
                    (&dest as *const SockaddrQrtr).cast::<c_void>(),
                    mem::size_of::<SockaddrQrtr>() as u32,
                )
            };
            if rc >= 0 {
                return Ok(());
            }
            match sys::last_errno() {
                EINTR => continue,
                EHOSTUNREACH | ENODEV => return Err(QrtrErr::PeerUnreachable),
                EAGAIN => {
                    if nonblocking_only || retries >= SEND_MAX_RETRIES {
                        return Err(QrtrErr::WouldBlock);
                    }
                    retries += 1;
                    let mut pfd = PollFd {
                        fd: self.fd.raw(),
                        events: POLLOUT,
                        revents: 0,
                    };
                    let prc = loop {
                        let r = unsafe { sys::poll(&mut pfd, 1, SEND_POLL_TIMEOUT_MS) };
                        if r < 0 && sys::last_errno() == EINTR {
                            continue;
                        }
                        break r;
                    };
                    if prc < 0 || (prc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                        return Err(QrtrErr::Io(sys::last_errno()));
                    }
                    if prc > 0 && retries > 1 {
                        let _ = unsafe { sys::poll(ptr::null_mut(), 0, SEND_BACKOFF_MS) };
                    }
                }
                e => return Err(QrtrErr::Io(e)),
            }
        }
    }

    /// Non-blocking receive returning `(payload_len, src_peer)`.
    pub fn recv_from_nonblock(&self, buf: &mut [u8]) -> Result<(usize, QrtrPeer), QrtrErr> {
        #[cfg(test)]
        if self.unix_envelope {
            let mut framed = alloc::vec![0u8; buf.len() + 8];
            loop {
                let n = unsafe {
                    sys::recv(
                        self.fd.raw(),
                        framed.as_mut_ptr().cast::<c_void>(),
                        framed.len(),
                        MSG_DONTWAIT,
                    )
                };
                if n < 0 {
                    let err = sys::last_errno();
                    if err == EINTR {
                        continue;
                    }
                    if err == EAGAIN {
                        return Err(QrtrErr::WouldBlock);
                    }
                    return Err(QrtrErr::Io(err));
                }
                let n = n as usize;
                if n < 8 {
                    return Err(QrtrErr::Io(0));
                }
                let node = u32::from_le_bytes([framed[0], framed[1], framed[2], framed[3]]);
                let port = u32::from_le_bytes([framed[4], framed[5], framed[6], framed[7]]);
                let payload_len = (n - 8).min(buf.len());
                buf[..payload_len].copy_from_slice(&framed[8..8 + payload_len]);
                return Ok((payload_len, QrtrPeer { node, port }));
            }
        }

        loop {
            let mut src = SockaddrQrtr::default();
            let mut src_len = mem::size_of::<SockaddrQrtr>() as u32;
            let n = unsafe {
                sys::recvfrom(
                    self.fd.raw(),
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len(),
                    MSG_DONTWAIT,
                    (&mut src as *mut SockaddrQrtr).cast::<c_void>(),
                    &mut src_len,
                )
            };
            if n < 0 {
                let err = sys::last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN {
                    return Err(QrtrErr::WouldBlock);
                }
                return Err(QrtrErr::Io(err));
            }
            return Ok((
                n as usize,
                QrtrPeer {
                    node: src.sq_node,
                    port: src.sq_port,
                },
            ));
        }
    }

    /// Subscribes via `QRTR_TYPE_NEW_LOOKUP` and waits until a matching `NEW_SERVER`
    /// arrives (indefinitely if `timeout_ms == None`, or bounded by `Some(ms)`).
    pub fn wait_for_service(
        &self,
        service_id: u32,
        idl_version: u32,
        target_instance: Option<u32>,
        timeout_ms: Option<u32>,
    ) -> Result<QrtrPeer, QrtrErr> {
        self.send_ctrl(QrtrCtrlPkt::new_lookup(service_id, 0))?;

        let deadline = timeout_ms.map(|ms| sys::monotonic_now_ms().saturating_add(ms as u64));
        let mut rx_buf = [0u8; 256];

        loop {
            let poll_ms: i32 = match deadline {
                None => -1,
                Some(dl) => {
                    let now = sys::monotonic_now_ms();
                    if now >= dl {
                        return Err(QrtrErr::Timeout);
                    }
                    let rem = dl - now;
                    if rem > i32::MAX as u64 { i32::MAX } else { rem as i32 }
                }
            };

            let mut pfd = PollFd {
                fd: self.fd.raw(),
                events: POLLIN,
                revents: 0,
            };
            let prc = unsafe { sys::poll(&mut pfd, 1, poll_ms) };
            if prc < 0 {
                if sys::last_errno() == EINTR {
                    continue;
                }
                return Err(QrtrErr::Io(sys::last_errno()));
            }
            if prc == 0 {
                return Err(QrtrErr::Timeout);
            }
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
                return Err(QrtrErr::Io(sys::last_errno()));
            }

            loop {
                match self.recv_from_nonblock(&mut rx_buf) {
                    Ok((n, src)) => {
                        if src.port != QRTR_PORT_CTRL {
                            continue;
                        }
                        let Some(pkt) = QrtrCtrlPkt::from_le_bytes(&rx_buf[..n]) else {
                            continue;
                        };
                        if pkt.cmd == QRTR_TYPE_NEW_SERVER
                            && !pkt.is_lookup_terminator()
                            && pkt.matches_service(service_id, idl_version, target_instance)
                        {
                            return Ok(QrtrPeer {
                                node: pkt.node,
                                port: pkt.port,
                            });
                        }
                    }
                    Err(QrtrErr::WouldBlock) => break,
                    Err(e) => return Err(e),
                }
            }
        }
    }

    /// Sends a synchronous QMI request frame and waits up to `timeout_ms` for the
    /// matching response (`QMI_CTL_RESP`, matching `txn_id` & `msg_id`) from `peer`.
    pub fn rpc_sync(
        &self,
        peer: QrtrPeer,
        req_frame: &[u8],
        expected_txn_id: u16,
        expected_msg_id: u16,
        resp_buf: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, QrtrErr> {
        use crate::common::qmi::{QmiHeader, QMI_CTL_RESP};

        self.send_to(peer.node, peer.port, req_frame, false)?;
        let deadline = sys::monotonic_now_ms().saturating_add(timeout_ms as u64);

        loop {
            let now = sys::monotonic_now_ms();
            if now >= deadline {
                return Err(QrtrErr::Timeout);
            }
            let rem = deadline - now;
            let poll_ms = if rem > i32::MAX as u64 { i32::MAX } else { rem as i32 };

            let mut pfd = PollFd {
                fd: self.fd.raw(),
                events: POLLIN,
                revents: 0,
            };
            let prc = unsafe { sys::poll(&mut pfd, 1, poll_ms) };
            if prc < 0 {
                if sys::last_errno() == EINTR {
                    continue;
                }
                return Err(QrtrErr::Io(sys::last_errno()));
            }
            if prc == 0 {
                return Err(QrtrErr::Timeout);
            }
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
                return Err(QrtrErr::Io(sys::last_errno()));
            }

            loop {
                match self.recv_from_nonblock(resp_buf) {
                    Ok((n, src)) => {
                        if src.port == QRTR_PORT_CTRL {
                            if let Some(pkt) = QrtrCtrlPkt::from_le_bytes(&resp_buf[..n]) {
                                let peer_died = (pkt.cmd == QRTR_TYPE_DEL_SERVER
                                    && pkt.node == peer.node
                                    && pkt.port == peer.port)
                                    || (pkt.cmd == QRTR_TYPE_BYE && pkt.service == peer.node);
                                if peer_died {
                                    return Err(QrtrErr::PeerUnreachable);
                                }
                            }
                            continue;
                        }
                        if src != peer {
                            continue;
                        }
                        if let Some((hdr, _payload)) = QmiHeader::decode(&resp_buf[..n]) {
                            if hdr.ctl_flag == QMI_CTL_RESP
                                && hdr.txn_id == expected_txn_id
                                && hdr.msg_id == expected_msg_id
                            {
                                return Ok(n);
                            }
                        }
                    }
                    Err(QrtrErr::WouldBlock) => break,
                    Err(e) => return Err(e),
                }
            }
        }
    }
}
