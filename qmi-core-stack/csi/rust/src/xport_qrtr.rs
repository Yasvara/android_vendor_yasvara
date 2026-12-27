// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `AF_QIPCRTR` (42) QRTR transport (`qcsi_qrtr_ops`) and shared rate-limited TX queue.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem;
use core::ptr;

use crate::abi::{
    QmiCsiError, QmiCsiOsParams, QmiCsiXport, QmiCsiXportOptions, QMI_CSI_CONN_BUSY,
    QMI_CSI_INTERNAL_ERR, QMI_CSI_NO_ERR,
};
use crate::core_state;
use crate::neon;
use crate::sync::{get_errno, RecursiveMutex};

pub const AF_QIPCRTR: i32 = 42;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_CLOEXEC: i32 = 0x80000;
pub const MSG_DONTWAIT: i32 = 0x40;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const O_NONBLOCK: i32 = 0x800;

pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EAFNOSUPPORT: i32 = 97;
pub const ENETRESET: i32 = 102;

pub const QRTR_PORT_CTRL: u32 = 0xFFFF_FFFE;
pub const QRTR_TYPE_BYE: u32 = 3;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_CLIENT: u32 = 6;
pub const QRTR_ADDR_LEN: u32 = 8;

/// Kernel `struct sockaddr_qrtr` (12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockaddrQrtr {
    pub sq_family: u16,
    pub sq_node: u32,
    pub sq_port: u32,
}

const _: () = assert!(mem::size_of::<SockaddrQrtr>() == 12);

/// QRTR control packet (20 bytes, little-endian).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QrtrCtrlPkt {
    pub cmd: u32,
    pub arg1: u32,
    pub arg2: u32,
    pub arg3: u32,
    pub arg4: u32,
}

const _: () = assert!(mem::size_of::<QrtrCtrlPkt>() == 20);

impl QrtrCtrlPkt {
    pub const SIZE: usize = 20;

    #[inline]
    pub const fn new_server(service: u32, instance: u32, node: u32, port: u32) -> Self {
        Self {
            cmd: QRTR_TYPE_NEW_SERVER,
            arg1: service,
            arg2: instance,
            arg3: node,
            arg4: port,
        }
    }

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        out[4..8].copy_from_slice(&self.arg1.to_le_bytes());
        out[8..12].copy_from_slice(&self.arg2.to_le_bytes());
        out[12..16].copy_from_slice(&self.arg3.to_le_bytes());
        out[16..20].copy_from_slice(&self.arg4.to_le_bytes());
        out
    }

    #[inline]
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 12 {
            return None;
        }
        let arg3 = if buf.len() >= 16 {
            u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]])
        } else {
            0
        };
        let arg4 = if buf.len() >= 20 {
            u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]])
        } else {
            0
        };
        Some(Self {
            cmd: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            arg1: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            arg2: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            arg3,
            arg4,
        })
    }
}

/// 8-byte client address `{ u32 node, u32 port }`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QrtrClientAddr {
    pub node: u32,
    pub port: u32,
}

const _: () = assert!(mem::size_of::<QrtrClientAddr>() == 8);

impl QrtrClientAddr {
    #[inline]
    pub const fn as_u64(self) -> u64 {
        (self.node as u64) | ((self.port as u64) << 32)
    }

    #[inline]
    pub unsafe fn from_raw(addr: *const c_void) -> Self {
        let p = addr.cast::<u8>();
        let node = u32::from_le_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]);
        let port = u32::from_le_bytes([*p.add(4), *p.add(5), *p.add(6), *p.add(7)]);
        Self { node, port }
    }
}

// ============================================================================
// Shared Per-Client Rate-Limited FIFO TX Queue (QRTR & IPC-Router)
// ============================================================================

pub enum DrainOutcome {
    Sent,
    WouldBlock,
    FatalError,
}

struct TxDestQueue {
    addr: QrtrClientAddr,
    packets: VecDeque<Vec<u8>>,
    busy: bool,
}

pub struct TxQueueManager {
    queues: Vec<TxDestQueue>,
}

impl TxQueueManager {
    pub const fn new() -> Self {
        Self { queues: Vec::new() }
    }

    #[inline]
    fn find_idx(&self, addr: QrtrClientAddr) -> Option<usize> {
        let key = addr.as_u64();
        self.queues.iter().position(|q| q.addr.as_u64() == key)
    }

    #[inline]
    pub fn has_pending(&self, addr: QrtrClientAddr) -> bool {
        match self.find_idx(addr) {
            Some(i) => !self.queues[i].packets.is_empty(),
            None => false,
        }
    }

    /// Queues a copy of `payload` for `addr`, enforcing `limit` when `limit != 0`.
    /// Returns `QMI_CSI_NO_ERR (0)` or `QMI_CSI_CONN_BUSY (2)`.
    pub fn enqueue(&mut self, addr: QrtrClientAddr, payload: &[u8], limit: u32) -> QmiCsiError {
        let idx = match self.find_idx(addr) {
            Some(i) => i,
            None => {
                self.queues.push(TxDestQueue {
                    addr,
                    packets: VecDeque::new(),
                    busy: false,
                });
                self.queues.len() - 1
            }
        };
        let q = &mut self.queues[idx];
        if limit != 0 && (q.packets.len() as u32) >= limit {
            q.busy = true;
            return QMI_CSI_CONN_BUSY;
        }
        let mut copy = vec![0u8; payload.len()];
        unsafe {
            neon::copy_payload(copy.as_mut_ptr(), payload.as_ptr(), payload.len());
        }
        q.packets.push_back(copy);
        QMI_CSI_NO_ERR
    }

    /// Drains queued packets for `addr` in FIFO order via `try_send`.
    /// Returns `true` if `qmi_csi_xport_resume_client` should be invoked after unlocking.
    pub fn drain_with<F>(&mut self, addr: QrtrClientAddr, limit: u32, mut try_send: F) -> bool
    where
        F: FnMut(QrtrClientAddr, &[u8]) -> DrainOutcome,
    {
        let Some(idx) = self.find_idx(addr) else {
            return false;
        };

        let should_resume = {
            let q = &mut self.queues[idx];
            while let Some(front) = q.packets.front() {
                match try_send(q.addr, front) {
                    DrainOutcome::WouldBlock => break,
                    DrainOutcome::Sent | DrainOutcome::FatalError => {
                        let _ = q.packets.pop_front();
                    }
                }
            }
            if (q.packets.len() as u32) < limit && q.busy {
                q.busy = false;
                true
            } else {
                false
            }
        };

        if self.queues[idx].packets.is_empty() {
            self.queues.swap_remove(idx);
        }
        should_resume
    }

    pub fn purge_addr(&mut self, addr: QrtrClientAddr) {
        if let Some(idx) = self.find_idx(addr) {
            self.queues.swap_remove(idx);
        }
    }

    pub fn purge_all(&mut self) {
        self.queues.clear();
    }

    #[cfg(test)]
    pub fn pending_count(&self, addr: QrtrClientAddr) -> usize {
        self.find_idx(addr)
            .map(|i| self.queues[i].packets.len())
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub fn is_busy(&self, addr: QrtrClientAddr) -> bool {
        self.find_idx(addr).map(|i| self.queues[i].busy).unwrap_or(false)
    }
}

// ============================================================================
// POSIX Socket Syscalls
// ============================================================================

mod sys {
    use core::ffi::c_void;

    extern "C" {
        pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        pub fn getsockname(sockfd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
        pub fn sendto(
            sockfd: i32,
            buf: *const c_void,
            len: usize,
            flags: i32,
            dest_addr: *const c_void,
            addrlen: u32,
        ) -> isize;
        pub fn recvfrom(
            sockfd: i32,
            buf: *mut c_void,
            len: usize,
            flags: i32,
            src_addr: *mut c_void,
            addrlen: *mut u32,
        ) -> isize;
        pub fn close(fd: i32) -> i32;
    }
}

/// Ghidra-verified `qmi_csi_xport_qrtr_supported` (`0x8600`).
pub fn qrtr_supported() -> i32 {
    let fd = unsafe { sys::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        if get_errno() == EAFNOSUPPORT {
            return 0;
        }
        return 1;
    }
    unsafe {
        let _ = sys::close(fd);
    }
    1
}

// ============================================================================
// QRTR Transport Handle & Vtable Methods
// ============================================================================

pub struct QrtrXportHandle {
    xport: *mut QmiCsiXport,
    service_id: u32,
    version: u32,
    fd: i32,
    max_rx_len: u32,
    tx_q_lock: RecursiveMutex,
    tx_queues: TxQueueManager,
    conn_clients: Vec<QrtrClientAddr>,
    xport_options: *const QmiCsiXportOptions,
}

impl QrtrXportHandle {
    #[inline]
    unsafe fn rate_limit(&self) -> u32 {
        if self.xport_options.is_null() {
            0
        } else {
            (*self.xport_options).rate_limited_queue_size
        }
    }

    fn add_conn_cli(&mut self, addr: QrtrClientAddr) {
        let key = addr.as_u64();
        if !self.conn_clients.iter().any(|c| c.as_u64() == key) {
            self.conn_clients.push(addr);
        }
    }
}

#[inline]
fn align4_rx_buf_len(max_rx_len: u32) -> Option<u32> {
    let clamped = max_rx_len.max(QrtrCtrlPkt::SIZE as u32);
    let with_hdr = clamped.checked_add(7)?;
    let pad = with_hdr.wrapping_neg() & 3;
    with_hdr.checked_add(pad)
}

pub unsafe fn qrtr_open(
    _xport_data: *mut c_void,
    xport: *mut QmiCsiXport,
    max_rx_len: u32,
    os_params: *mut QmiCsiOsParams,
    options: *mut QmiCsiXportOptions,
) -> *mut c_void {
    let Some(rx_buf_sz) = align4_rx_buf_len(max_rx_len) else {
        return ptr::null_mut();
    };

    let fd = sys::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return ptr::null_mut();
    }

    let fl = sys::fcntl(fd, F_GETFL, 0);
    if fl >= 0 {
        let _ = sys::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }

    if !os_params.is_null() {
        (*os_params).fd_set(fd);
    }

    let xp = Box::new(QrtrXportHandle {
        xport,
        service_id: u32::MAX,
        version: u32::MAX,
        fd,
        max_rx_len: rx_buf_sz,
        tx_q_lock: RecursiveMutex::new(),
        tx_queues: TxQueueManager::new(),
        conn_clients: Vec::new(),
        xport_options: options,
    });
    xp.tx_q_lock.ensure_init();
    Box::into_raw(xp).cast::<c_void>()
}

pub unsafe fn qrtr_reg(handle: *mut c_void, service_id: u32, version: u32) -> QmiCsiError {
    if handle.is_null() || service_id == u32::MAX || version == u32::MAX {
        return QMI_CSI_INTERNAL_ERR;
    }
    let xp = &mut *handle.cast::<QrtrXportHandle>();
    let mut sq = SockaddrQrtr::default();
    let mut sq_len = mem::size_of::<SockaddrQrtr>() as u32;
    if sys::getsockname(xp.fd, (&mut sq as *mut SockaddrQrtr).cast::<c_void>(), &mut sq_len) != 0 {
        return QMI_CSI_INTERNAL_ERR;
    }
    if sq.sq_family != (AF_QIPCRTR as u16) || sq_len != (mem::size_of::<SockaddrQrtr>() as u32) {
        return QMI_CSI_INTERNAL_ERR;
    }

    let pkt = QrtrCtrlPkt::new_server(service_id, version, sq.sq_node, sq.sq_port).to_le_bytes();
    let dest = SockaddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: sq.sq_node,
        sq_port: QRTR_PORT_CTRL,
    };
    let rc = sys::sendto(
        xp.fd,
        pkt.as_ptr().cast::<c_void>(),
        pkt.len(),
        0,
        (&dest as *const SockaddrQrtr).cast::<c_void>(),
        mem::size_of::<SockaddrQrtr>() as u32,
    );
    if rc < 0 {
        return QMI_CSI_INTERNAL_ERR;
    }

    xp.service_id = service_id;
    xp.version = version;
    QMI_CSI_NO_ERR
}

pub unsafe fn qrtr_unreg(_handle: *mut c_void, _service_id: u32, _version: u32) -> QmiCsiError {
    QMI_CSI_NO_ERR
}

pub unsafe fn qrtr_send(
    handle: *mut c_void,
    addr: *mut c_void,
    msg: *mut u8,
    msg_len: u32,
    flags: u32,
    _client_data: *mut *mut c_void,
) -> QmiCsiError {
    if handle.is_null() || addr.is_null() || (msg.is_null() && msg_len != 0) {
        return QMI_CSI_INTERNAL_ERR;
    }
    let xp = &mut *handle.cast::<QrtrXportHandle>();
    let cli_addr = QrtrClientAddr::from_raw(addr);
    let limit = if (flags & 1) != 0 {
        xp.rate_limit()
    } else {
        0
    };
    let slice = if msg_len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(msg, msg_len as usize)
    };

    let _guard = xp.tx_q_lock.lock();
    if !xp.tx_queues.has_pending(cli_addr) {
        let dest = SockaddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: cli_addr.node,
            sq_port: cli_addr.port,
        };
        let rc = sys::sendto(
            xp.fd,
            slice.as_ptr().cast::<c_void>(),
            slice.len(),
            MSG_DONTWAIT,
            (&dest as *const SockaddrQrtr).cast::<c_void>(),
            mem::size_of::<SockaddrQrtr>() as u32,
        );
        if rc >= 0 {
            return QMI_CSI_NO_ERR;
        }
        if get_errno() == EAGAIN {
            return xp.tx_queues.enqueue(cli_addr, slice, limit);
        }
        return QMI_CSI_INTERNAL_ERR;
    }

    xp.tx_queues.enqueue(cli_addr, slice, limit)
}

unsafe fn qrtr_handle_resume_tx(xp: &mut QrtrXportHandle, cli_addr: QrtrClientAddr) {
    let limit = xp.rate_limit();
    let fd = xp.fd;
    let should_resume = {
        let _guard = xp.tx_q_lock.lock();
        xp.tx_queues.drain_with(cli_addr, limit, |addr, pkt| {
            let dest = SockaddrQrtr {
                sq_family: AF_QIPCRTR as u16,
                sq_node: addr.node,
                sq_port: addr.port,
            };
            let rc = sys::sendto(
                fd,
                pkt.as_ptr().cast::<c_void>(),
                pkt.len(),
                MSG_DONTWAIT,
                (&dest as *const SockaddrQrtr).cast::<c_void>(),
                mem::size_of::<SockaddrQrtr>() as u32,
            );
            if rc >= 0 {
                DrainOutcome::Sent
            } else if get_errno() == EAGAIN {
                DrainOutcome::WouldBlock
            } else {
                DrainOutcome::FatalError
            }
        })
    };

    if should_resume {
        let mut raw_addr = cli_addr;
        core_state::xport_resume_client(xp.xport, (&mut raw_addr as *mut QrtrClientAddr).cast());
    }
}

unsafe fn qrtr_handle_net_reset(xp: &mut QrtrXportHandle) {
    {
        let _guard = xp.tx_q_lock.lock();
        xp.tx_queues.purge_all();
    }
    xp.conn_clients.clear();
    let _ = qrtr_reg((xp as *mut QrtrXportHandle).cast::<c_void>(), xp.service_id, xp.version);
}

pub unsafe fn qrtr_handle_event(handle: *mut c_void, os_params: *mut QmiCsiOsParams) {
    if handle.is_null() || os_params.is_null() {
        return;
    }
    let xp = &mut *handle.cast::<QrtrXportHandle>();
    if !(*os_params).fd_isset(xp.fd) {
        return;
    }

    let mut rx_buf = vec![0u8; xp.max_rx_len as usize];
    loop {
        let mut src = SockaddrQrtr::default();
        let mut src_len = mem::size_of::<SockaddrQrtr>() as u32;
        let n = sys::recvfrom(
            xp.fd,
            rx_buf.as_mut_ptr().cast::<c_void>(),
            rx_buf.len(),
            MSG_DONTWAIT,
            (&mut src as *mut SockaddrQrtr).cast::<c_void>(),
            &mut src_len,
        );
        if n < 0 {
            let err = get_errno();
            if err == EINTR {
                continue;
            }
            if err == ENETRESET {
                qrtr_handle_net_reset(xp);
            }
            break;
        }

        if src.sq_port == QRTR_PORT_CTRL {
            if let Some(pkt) = QrtrCtrlPkt::from_le_bytes(&rx_buf[..n as usize]) {
                if pkt.cmd == QRTR_TYPE_BYE {
                    let target_node = pkt.arg1;
                    let matching: Vec<QrtrClientAddr> = xp
                        .conn_clients
                        .iter()
                        .copied()
                        .filter(|c| c.node == target_node)
                        .collect();
                    xp.conn_clients.retain(|c| c.node != target_node);
                    for mut cli in matching {
                        {
                            let _guard = xp.tx_q_lock.lock();
                            xp.tx_queues.purge_addr(cli);
                        }
                        let _ = core_state::xport_disconnect(
                            xp.xport,
                            (&mut cli as *mut QrtrClientAddr).cast(),
                        );
                    }
                } else if pkt.cmd == QRTR_TYPE_DEL_CLIENT {
                    let mut cli = QrtrClientAddr {
                        node: pkt.arg1,
                        port: pkt.arg2,
                    };
                    {
                        let _guard = xp.tx_q_lock.lock();
                        xp.tx_queues.purge_addr(cli);
                    }
                    let _ = core_state::xport_disconnect(
                        xp.xport,
                        (&mut cli as *mut QrtrClientAddr).cast(),
                    );
                    let key = cli.as_u64();
                    xp.conn_clients.retain(|c| c.as_u64() != key);
                }
            }
        } else if n == 0 && src_len == (mem::size_of::<SockaddrQrtr>() as u32) {
            let cli = QrtrClientAddr {
                node: src.sq_node,
                port: src.sq_port,
            };
            qrtr_handle_resume_tx(xp, cli);
        } else if n > 0 {
            let mut cli = QrtrClientAddr {
                node: src.sq_node,
                port: src.sq_port,
            };
            let _ = core_state::xport_recv(
                xp.xport,
                (&mut cli as *mut QrtrClientAddr).cast(),
                rx_buf.as_mut_ptr(),
                n as u32,
            );
            xp.add_conn_cli(cli);
        } else {
            break;
        }
    }
}

pub unsafe fn qrtr_close(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    let mut xp = Box::from_raw(handle.cast::<QrtrXportHandle>());
    {
        let _guard = xp.tx_q_lock.lock();
        xp.tx_queues.purge_all();
    }
    xp.conn_clients.clear();
    if xp.fd >= 0 {
        let _ = sys::close(xp.fd);
        xp.fd = -1;
    }
    let xport = xp.xport;
    xp.tx_q_lock.destroy();
    drop(xp);
    core_state::xport_closed(xport);
}

#[inline]
pub const fn qrtr_addr_len() -> u32 {
    QRTR_ADDR_LEN
}
