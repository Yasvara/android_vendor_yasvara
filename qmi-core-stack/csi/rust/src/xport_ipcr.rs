// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Legacy `AF_MSM_IPC` (27) IPC-Router fallback transport (`qcsi_ipc_router_ops`).

use alloc::boxed::Box;
use alloc::vec;
use core::ffi::c_void;
use core::mem;
use core::ptr;

use crate::abi::{
    QmiCsiError, QmiCsiOsParams, QmiCsiXport, QmiCsiXportOptions, QMI_CSI_INTERNAL_ERR,
    QMI_CSI_NO_ERR,
};
use crate::core_state;
use crate::sync::{get_errno, RecursiveMutex};
use crate::xport_qrtr::{
    DrainOutcome, QrtrClientAddr, TxQueueManager, EAGAIN, EINTR, F_GETFL, F_SETFL, MSG_DONTWAIT,
    O_NONBLOCK, SOCK_CLOEXEC, SOCK_DGRAM,
};

pub const AF_MSM_IPC: i32 = 27;
pub const IPC_ROUTER_IOCTL_BIND_CONTROL_PORT: usize = 0x8004_C304;
pub const IPC_ROUTER_ADDRTYPE_NAME: u8 = 1;
pub const IPC_ROUTER_ADDRTYPE_PORT: u8 = 2;
pub const IPC_ROUTER_CMD_REMOVE_CLIENT: u32 = 6;
pub const IPCR_ADDR_LEN: u32 = 8;

/// 20-byte `struct sockaddr_msm_ipc` (verified from `dec_libqmi_csi.c`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockaddrMsmIpc {
    family: u16,
    _pad0: u16,
    addrtype: u8,
    _pad1: [u8; 3],
    field1: u32, // service_id (NAME) or node_id (PORT)
    field2: u32, // version (NAME) or port_id (PORT)
    _reserved: u32,
}

const _: () = assert!(mem::size_of::<SockaddrMsmIpc>() == 20);

/// 20-byte IPC router control event message.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IpcrCtlMsg {
    cmd: u32,
    node_id: u32,
    port_id: u32,
    _r0: u32,
    _r1: u32,
}

const _: () = assert!(mem::size_of::<IpcrCtlMsg>() == 20);

mod sys {
    use core::ffi::c_void;

    extern "C" {
        pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        pub fn bind(sockfd: i32, addr: *const c_void, addrlen: u32) -> i32;
        pub fn ioctl(fd: i32, request: usize, ...) -> i32;
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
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

pub struct IpcrXportHandle {
    xport: *mut QmiCsiXport,
    fd: i32,
    ctl_fd: i32,
    max_rx_len: u32,
    tx_q_lock: RecursiveMutex,
    tx_queues: TxQueueManager,
    xport_options: *const QmiCsiXportOptions,
}

impl IpcrXportHandle {
    #[inline]
    unsafe fn rate_limit(&self) -> u32 {
        if self.xport_options.is_null() {
            0
        } else {
            (*self.xport_options).rate_limited_queue_size
        }
    }
}

pub unsafe fn ipcr_open(
    _xport_data: *mut c_void,
    xport: *mut QmiCsiXport,
    max_rx_len: u32,
    os_params: *mut QmiCsiOsParams,
    options: *mut QmiCsiXportOptions,
) -> *mut c_void {
    let Some(with_hdr) = max_rx_len.checked_add(7) else {
        return ptr::null_mut();
    };
    let pad = with_hdr.wrapping_neg() & 3;
    let Some(rx_buf_sz) = with_hdr.checked_add(pad) else {
        return ptr::null_mut();
    };

    let fd = sys::socket(AF_MSM_IPC, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return ptr::null_mut();
    }
    let ctl_fd = sys::socket(AF_MSM_IPC, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if ctl_fd < 0 {
        let _ = sys::close(fd);
        return ptr::null_mut();
    }
    if sys::ioctl(ctl_fd, IPC_ROUTER_IOCTL_BIND_CONTROL_PORT, 0usize) < 0 {
        let _ = sys::close(ctl_fd);
        let _ = sys::close(fd);
        return ptr::null_mut();
    }

    let fl = sys::fcntl(fd, F_GETFL, 0);
    if fl >= 0 {
        let _ = sys::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    let cfl = sys::fcntl(ctl_fd, F_GETFL, 0);
    if cfl >= 0 {
        let _ = sys::fcntl(ctl_fd, F_SETFL, cfl | O_NONBLOCK);
    }

    if !os_params.is_null() {
        (*os_params).fd_set(fd);
        (*os_params).fd_set(ctl_fd);
    }

    let xp = Box::new(IpcrXportHandle {
        xport,
        fd,
        ctl_fd,
        max_rx_len: rx_buf_sz,
        tx_q_lock: RecursiveMutex::new(),
        tx_queues: TxQueueManager::new(),
        xport_options: options,
    });
    xp.tx_q_lock.ensure_init();
    Box::into_raw(xp).cast::<c_void>()
}

pub unsafe fn ipcr_reg(handle: *mut c_void, service_id: u32, version: u32) -> QmiCsiError {
    if handle.is_null() {
        return QMI_CSI_INTERNAL_ERR;
    }
    let xp = &*handle.cast::<IpcrXportHandle>();
    let addr = SockaddrMsmIpc {
        family: AF_MSM_IPC as u16,
        _pad0: 0,
        addrtype: IPC_ROUTER_ADDRTYPE_NAME,
        _pad1: [0; 3],
        field1: service_id,
        field2: version,
        _reserved: 0,
    };
    if sys::bind(
        xp.fd,
        (&addr as *const SockaddrMsmIpc).cast::<c_void>(),
        mem::size_of::<SockaddrMsmIpc>() as u32,
    ) < 0
    {
        QMI_CSI_INTERNAL_ERR
    } else {
        QMI_CSI_NO_ERR
    }
}

pub unsafe fn ipcr_unreg(_handle: *mut c_void, _service_id: u32, _version: u32) -> QmiCsiError {
    QMI_CSI_NO_ERR
}

pub unsafe fn ipcr_send(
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
    let xp = &mut *handle.cast::<IpcrXportHandle>();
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
        let dest = SockaddrMsmIpc {
            family: AF_MSM_IPC as u16,
            _pad0: 0,
            addrtype: IPC_ROUTER_ADDRTYPE_PORT,
            _pad1: [0; 3],
            field1: cli_addr.node,
            field2: cli_addr.port,
            _reserved: 0,
        };
        let rc = sys::sendto(
            xp.fd,
            slice.as_ptr().cast::<c_void>(),
            slice.len(),
            MSG_DONTWAIT,
            (&dest as *const SockaddrMsmIpc).cast::<c_void>(),
            mem::size_of::<SockaddrMsmIpc>() as u32,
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

unsafe fn ipcr_handle_resume_tx(xp: &mut IpcrXportHandle, cli_addr: QrtrClientAddr) {
    let limit = xp.rate_limit();
    let fd = xp.fd;
    let should_resume = {
        let _guard = xp.tx_q_lock.lock();
        xp.tx_queues.drain_with(cli_addr, limit, |addr, pkt| {
            let dest = SockaddrMsmIpc {
                family: AF_MSM_IPC as u16,
                _pad0: 0,
                addrtype: IPC_ROUTER_ADDRTYPE_PORT,
                _pad1: [0; 3],
                field1: addr.node,
                field2: addr.port,
                _reserved: 0,
            };
            let rc = sys::sendto(
                fd,
                pkt.as_ptr().cast::<c_void>(),
                pkt.len(),
                MSG_DONTWAIT,
                (&dest as *const SockaddrMsmIpc).cast::<c_void>(),
                mem::size_of::<SockaddrMsmIpc>() as u32,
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

pub unsafe fn ipcr_handle_event(handle: *mut c_void, os_params: *mut QmiCsiOsParams) {
    if handle.is_null() || os_params.is_null() {
        return;
    }
    let xp = &mut *handle.cast::<IpcrXportHandle>();

    if (*os_params).fd_isset(xp.fd) {
        let mut rx_buf = vec![0u8; xp.max_rx_len as usize];
        loop {
            let mut src = SockaddrMsmIpc::default();
            let mut src_len = mem::size_of::<SockaddrMsmIpc>() as u32;
            let n = sys::recvfrom(
                xp.fd,
                rx_buf.as_mut_ptr().cast::<c_void>(),
                rx_buf.len(),
                MSG_DONTWAIT,
                (&mut src as *mut SockaddrMsmIpc).cast::<c_void>(),
                &mut src_len,
            );
            if n < 0 {
                if get_errno() == EINTR {
                    continue;
                }
                break;
            }
            let mut cli = QrtrClientAddr {
                node: src.field1,
                port: src.field2,
            };
            if n == 0 && src_len == (mem::size_of::<SockaddrMsmIpc>() as u32) {
                ipcr_handle_resume_tx(xp, cli);
            } else if n > 0 {
                let _ = core_state::xport_recv(
                    xp.xport,
                    (&mut cli as *mut QrtrClientAddr).cast(),
                    rx_buf.as_mut_ptr(),
                    n as u32,
                );
            } else {
                break;
            }
        }
    }

    if (*os_params).fd_isset(xp.ctl_fd) {
        loop {
            let mut ctl = IpcrCtlMsg::default();
            let n = sys::recvfrom(
                xp.ctl_fd,
                (&mut ctl as *mut IpcrCtlMsg).cast::<c_void>(),
                mem::size_of::<IpcrCtlMsg>(),
                MSG_DONTWAIT,
                ptr::null_mut(),
                ptr::null_mut(),
            );
            if n <= 0 {
                break;
            }
            if ctl.cmd == IPC_ROUTER_CMD_REMOVE_CLIENT {
                let mut cli = QrtrClientAddr {
                    node: ctl.node_id,
                    port: ctl.port_id,
                };
                {
                    let _guard = xp.tx_q_lock.lock();
                    xp.tx_queues.purge_addr(cli);
                }
                let _ = core_state::xport_disconnect(
                    xp.xport,
                    (&mut cli as *mut QrtrClientAddr).cast(),
                );
            }
        }
    }
}

pub unsafe fn ipcr_close(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    let mut xp = Box::from_raw(handle.cast::<IpcrXportHandle>());
    {
        let _guard = xp.tx_q_lock.lock();
        xp.tx_queues.purge_all();
    }
    if xp.ctl_fd >= 0 {
        let _ = sys::close(xp.ctl_fd);
        xp.ctl_fd = -1;
    }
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
pub const fn ipcr_addr_len() -> u32 {
    IPCR_ADDR_LEN
}
