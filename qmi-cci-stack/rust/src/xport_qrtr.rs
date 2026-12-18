//! QRTR (`AF_QIPCRTR`) transport implementation for `qmi-cci-stack`.
//!
//! Seccomp-safe per `qcrilnr@2.0.policy`: strictly uses `socket`, `setsockopt`,
//! `getsockname`, `fcntl`, `pipe2`, `poll`, `sendto`, `recvfrom`, `read`, `write`,
//! `close`, `pthread_create`, `pthread_join`, `pthread_detach`, `pthread_self`.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::abi::{
    QmiServiceInfo, QMI_CLIENT_TRANSPORT_ERR, QMI_NO_ERR, QMI_SERVICE_ERR, QMI_XPORT_BUSY_ERR,
};

pub const AF_QIPCRTR: i32 = 42;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_CLOEXEC: i32 = 0x80000;
pub const SOL_SOCKET: i32 = 1;
pub const SO_RCVBUF: i32 = 8;
pub const MSG_DONTWAIT: i32 = 0x40;
pub const O_NONBLOCK: i32 = 0x800;
pub const O_CLOEXEC: i32 = 0x80000;

pub const QRTR_PORT_CTRL: u32 = 0xffff_fffe;
pub const QRTR_NODE_BCAST: u32 = 0xffff_ffff;

pub const QRTR_TYPE_BYE: u32 = 3;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_SERVER: u32 = 5;
pub const QRTR_TYPE_DEL_CLIENT: u32 = 6;
pub const QRTR_TYPE_RESUME_TX: u32 = 7;
pub const QRTR_TYPE_EXIT: u32 = 8;
pub const QRTR_TYPE_PING: u32 = 9;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;
pub const QRTR_TYPE_DEL_LOOKUP: u32 = 11;

const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const ENODEV: i32 = 19;
const EAFNOSUPPORT: i32 = 97;
const EHOSTUNREACH: i32 = 113;

const QRTR_SO_RCVBUF_MAX: i32 = 0x7fff_ffff;
const QRTR_MAX_PKT_SIZE: usize = 65536;
const QRTR_LOOKUP_POLL_TIMEOUT_MS: i32 = 5000;
const QRTR_SEND_POLL_TIMEOUT_MS: i32 = 40;
const QRTR_SEND_BACKOFF_MS: i32 = 15;
const QRTR_SEND_MAX_RETRIES: u32 = 8;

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
    pub const fn resume_tx(node: u32, port: u32) -> Self {
        Self::new(QRTR_TYPE_RESUME_TX, node, port, 0, 0)
    }

    #[inline]
    pub const fn is_lookup_terminator(&self) -> bool {
        self.service == 0 && self.instance == 0 && self.node == 0 && self.port == 0
    }

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        buf[4..8].copy_from_slice(&self.service.to_le_bytes());
        buf[8..12].copy_from_slice(&self.instance.to_le_bytes());
        buf[12..16].copy_from_slice(&self.node.to_le_bytes());
        buf[16..20].copy_from_slice(&self.port.to_le_bytes());
        buf
    }

    #[inline]
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::SIZE {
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

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const _: () = assert!(mem::size_of::<PollFd>() == 8);

pub type PthreadT = usize;

mod sys {
    use super::{PollFd, PthreadT};
    use core::ffi::c_void;

    extern "C" {
        pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        pub fn setsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *const c_void,
            optlen: u32,
        ) -> i32;
        pub fn getsockname(sockfd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        pub fn pipe2(fds: *mut i32, flags: i32) -> i32;
        pub fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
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
        pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        pub fn close(fd: i32) -> i32;
        pub fn pthread_create(
            thread: *mut PthreadT,
            attr: *const c_void,
            start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
            arg: *mut c_void,
        ) -> i32;
        pub fn pthread_join(thread: PthreadT, retval: *mut *mut c_void) -> i32;
        pub fn pthread_detach(thread: PthreadT) -> i32;
        pub fn pthread_self() -> PthreadT;
        pub fn pthread_equal(t1: PthreadT, t2: PthreadT) -> i32;

        #[cfg(target_os = "android")]
        pub fn __errno() -> *mut i32;

        #[cfg(not(target_os = "android"))]
        pub fn __errno_location() -> *mut i32;
    }
}

#[inline]
fn get_errno() -> i32 {
    #[cfg(target_os = "android")]
    unsafe {
        let ptr = sys::__errno();
        if ptr.is_null() {
            0
        } else {
            *ptr
        }
    }

    #[cfg(not(target_os = "android"))]
    unsafe {
        let ptr = sys::__errno_location();
        if ptr.is_null() {
            0
        } else {
            *ptr
        }
    }
}

struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for SpinLock<T> {}
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    fn lock(&self) -> SpinLockGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        SpinLockGuard { lock: self }
    }
}

struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

struct OwnedFd(i32);

impl OwnedFd {
    #[inline]
    fn raw(&self) -> i32 {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                sys::close(self.0);
            }
            self.0 = -1;
        }
    }
}

struct WakePipe {
    rd: i32,
    wr: i32,
}

impl WakePipe {
    fn new() -> Option<Self> {
        let mut fds = [-1i32; 2];
        let rc = unsafe { sys::pipe2(fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) };
        if rc < 0 {
            return None;
        }
        Some(Self {
            rd: fds[0],
            wr: fds[1],
        })
    }

    fn wake(&self) {
        if self.wr < 0 {
            return;
        }
        let byte: u8 = 1;
        loop {
            let rc = unsafe { sys::write(self.wr, (&byte as *const u8) as *const c_void, 1) };
            if rc < 0 && get_errno() == EINTR {
                continue;
            }
            break;
        }
    }

    fn drain_fd(rd: i32) {
        if rd < 0 {
            return;
        }
        let mut sink = [0u8; 32];
        loop {
            let rc = unsafe { sys::read(rd, sink.as_mut_ptr() as *mut c_void, sink.len()) };
            if rc > 0 {
                continue;
            }
            if rc < 0 && get_errno() == EINTR {
                continue;
            }
            break;
        }
    }
}

impl Drop for WakePipe {
    fn drop(&mut self) {
        if self.rd >= 0 {
            unsafe {
                sys::close(self.rd);
            }
            self.rd = -1;
        }
        if self.wr >= 0 {
            unsafe {
                sys::close(self.wr);
            }
            self.wr = -1;
        }
    }
}

fn set_nonblock(fd: i32) -> bool {
    let flags = unsafe { sys::fcntl(fd, F_GETFL, 0) };
    if flags < 0 {
        return false;
    }
    unsafe { sys::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 }
}

fn getsockname_qrtr(fd: i32) -> Option<SockaddrQrtr> {
    let mut addr = SockaddrQrtr::default();
    let mut len = mem::size_of::<SockaddrQrtr>() as u32;
    let rc = unsafe {
        sys::getsockname(
            fd,
            (&mut addr as *mut SockaddrQrtr) as *mut c_void,
            &mut len,
        )
    };
    if rc < 0 || (len as usize) < mem::size_of::<SockaddrQrtr>() {
        return None;
    }
    Some(addr)
}

fn open_qrtr_socket_nonblock() -> Option<(i32, SockaddrQrtr)> {
    let fd = unsafe { sys::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }

    let rcvbuf = QRTR_SO_RCVBUF_MAX;
    let _ = unsafe {
        sys::setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVBUF,
            (&rcvbuf as *const i32) as *const c_void,
            mem::size_of::<i32>() as u32,
        )
    };

    if !set_nonblock(fd) {
        unsafe {
            sys::close(fd);
        }
        return None;
    }

    match getsockname_qrtr(fd) {
        Some(local) => Some((fd, local)),
        None => {
            unsafe {
                sys::close(fd);
            }
            None
        }
    }
}

fn send_ctrl_pkt(fd: i32, dest_node: u32, pkt: &QrtrCtrlPkt) -> i32 {
    let bytes = pkt.to_le_bytes();
    qrtr_send(fd, dest_node, QRTR_PORT_CTRL, &bytes)
}

#[inline]
fn matches_idl_version(pkt_instance: u32, idl_version: u32) -> bool {
    idl_version == 0 || (pkt_instance & 0xff) == (idl_version & 0xff)
}

/// Ghidra-verified `qmi_cci_xprt_qrtr_supported()`.
pub fn qrtr_supported() -> i32 {
    let fd = unsafe { sys::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        if get_errno() == EAFNOSUPPORT {
            return 0;
        }
        return 1;
    }
    unsafe {
        sys::close(fd);
    }
    1
}

/// Ghidra-verified `xport_send.60.cfi` with bounded `POLLOUT` retry on `EAGAIN`.
pub fn qrtr_send(fd: i32, dest_node: u32, dest_port: u32, data: &[u8]) -> i32 {
    if fd < 0 {
        return QMI_CLIENT_TRANSPORT_ERR;
    }

    let dest = SockaddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: dest_node,
        sq_port: dest_port,
    };

    let mut eagain_retries: u32 = 0;

    loop {
        let rc = unsafe {
            sys::sendto(
                fd,
                data.as_ptr() as *const c_void,
                data.len(),
                MSG_DONTWAIT,
                (&dest as *const SockaddrQrtr) as *const c_void,
                mem::size_of::<SockaddrQrtr>() as u32,
            )
        };
        if rc >= 0 {
            return QMI_NO_ERR;
        }
        match get_errno() {
            EINTR => continue,
            EHOSTUNREACH | ENODEV => return QMI_SERVICE_ERR,
            EAGAIN => {
                if eagain_retries >= QRTR_SEND_MAX_RETRIES {
                    return QMI_XPORT_BUSY_ERR;
                }
                eagain_retries += 1;

                let mut pfd = PollFd {
                    fd,
                    events: POLLOUT,
                    revents: 0,
                };
                let prc = loop {
                    let r = unsafe { sys::poll(&mut pfd, 1, QRTR_SEND_POLL_TIMEOUT_MS) };
                    if r < 0 && get_errno() == EINTR {
                        continue;
                    }
                    break r;
                };
                if prc < 0 || (prc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    return QMI_CLIENT_TRANSPORT_ERR;
                }
                // `af_qrtr` `datagram_poll` may report `POLLOUT` immediately while
                // per-port TX flow control is still waiting for `RESUME_TX`.
                // Yield briefly on repeated `EAGAIN` so the remote node can drain.
                if prc > 0 && eagain_retries > 1 {
                    let _ = unsafe { sys::poll(ptr::null_mut(), 0, QRTR_SEND_BACKOFF_MS) };
                }
            }
            _ => return QMI_CLIENT_TRANSPORT_ERR,
        }
    }
}

/// Ghidra-verified `xport_lookup.62.cfi`.
pub fn qrtr_lookup(
    service_id: u32,
    idl_version: u32,
    max_out: usize,
    out: &mut [QmiServiceInfo],
) -> (u32, u32) {
    let raw_fd = unsafe { sys::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return (0, 0);
    }
    let fd = OwnedFd(raw_fd);

    let local = match getsockname_qrtr(fd.raw()) {
        Some(addr) => addr,
        None => return (0, 0),
    };

    let req = QrtrCtrlPkt::new_lookup(service_id, 0);
    if send_ctrl_pkt(fd.raw(), local.sq_node, &req) != QMI_NO_ERR {
        return (0, 0);
    }

    let limit = core::cmp::min(max_out, out.len());
    let mut written: u32 = 0;
    let mut total: u32 = 0;
    let mut buf = [0u8; 64];

    loop {
        let mut pfd = PollFd {
            fd: fd.raw(),
            events: POLLIN,
            revents: 0,
        };
        let prc = unsafe { sys::poll(&mut pfd, 1, QRTR_LOOKUP_POLL_TIMEOUT_MS) };
        if prc < 0 {
            if get_errno() == EINTR {
                continue;
            }
            break;
        }
        if prc == 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
            break;
        }

        let mut src = SockaddrQrtr::default();
        let mut src_len = mem::size_of::<SockaddrQrtr>() as u32;
        let n = unsafe {
            sys::recvfrom(
                fd.raw(),
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                0,
                (&mut src as *mut SockaddrQrtr) as *mut c_void,
                &mut src_len,
            )
        };
        if n < 0 {
            if get_errno() == EINTR {
                continue;
            }
            break;
        }
        if (n as usize) < QrtrCtrlPkt::SIZE {
            continue;
        }

        let pkt = match QrtrCtrlPkt::from_le_bytes(&buf[..n as usize]) {
            Some(p) => p,
            None => continue,
        };

        if pkt.cmd != QRTR_TYPE_NEW_SERVER {
            continue;
        }
        if pkt.is_lookup_terminator() {
            break;
        }
        if service_id != 0 && pkt.service != service_id {
            continue;
        }
        if !matches_idl_version(pkt.instance, idl_version) {
            continue;
        }

        total = total.saturating_add(1);
        if (written as usize) < limit {
            out[written as usize] =
                QmiServiceInfo::from_qrtr(0, pkt.service, pkt.instance, pkt.node, pkt.port);
            written = written.saturating_add(1);
        }
    }

    (written, total)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrtrDataCtrlEvent {
    ResumeTx {
        node: u32,
        port: u32,
    },
    DelServer {
        service: u32,
        instance: u32,
        node: u32,
        port: u32,
    },
    Bye {
        node: u32,
    },
}

pub trait QrtrDataHandler: Send + Sync + 'static {
    fn on_rx(&self, data: &[u8], src_node: u32, src_port: u32);
    fn on_ctrl(&self, _event: QrtrDataCtrlEvent) {}
}

struct DataPortShared {
    data_fd: i32,
    wake_rd: i32,
    shutdown: AtomicBool,
    handler: Arc<dyn QrtrDataHandler>,
}

pub struct QrtrDataPort {
    data_fd: i32,
    local_addr: SockaddrQrtr,
    wake_pipe: WakePipe,
    shared: Arc<DataPortShared>,
    thread: SpinLock<Option<PthreadT>>,
}

impl QrtrDataPort {
    pub fn new(handler: Arc<dyn QrtrDataHandler>) -> Option<Self> {
        let (data_fd, local_addr) = open_qrtr_socket_nonblock()?;
        let wake_pipe = match WakePipe::new() {
            Some(p) => p,
            None => {
                unsafe {
                    sys::close(data_fd);
                }
                return None;
            }
        };

        let shared = Arc::new(DataPortShared {
            data_fd,
            wake_rd: wake_pipe.rd,
            shutdown: AtomicBool::new(false),
            handler,
        });

        let thread_arg = Arc::into_raw(Arc::clone(&shared)) as *mut c_void;
        let mut tid: PthreadT = 0;
        let rc = unsafe {
            sys::pthread_create(&mut tid, ptr::null(), data_port_reader_thread, thread_arg)
        };
        if rc != 0 {
            unsafe {
                drop(Arc::from_raw(thread_arg as *const DataPortShared));
                sys::close(data_fd);
            }
            return None;
        }

        Some(Self {
            data_fd,
            local_addr,
            wake_pipe,
            shared,
            thread: SpinLock::new(Some(tid)),
        })
    }

    #[inline]
    pub fn fd(&self) -> i32 {
        self.data_fd
    }

    #[inline]
    pub fn local_addr(&self) -> SockaddrQrtr {
        self.local_addr
    }

    #[inline]
    pub fn send(&self, dest_node: u32, dest_port: u32, data: &[u8]) -> i32 {
        qrtr_send(self.data_fd, dest_node, dest_port, data)
    }

    /// Cleanly stops the reader thread; detaches instead of joining on self-release.
    pub fn shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.wake_pipe.wake();

        let tid = self.thread.lock().take();
        if let Some(tid) = tid {
            unsafe {
                if sys::pthread_equal(sys::pthread_self(), tid) != 0 {
                    let _ = sys::pthread_detach(tid);
                } else {
                    let _ = sys::pthread_join(tid, ptr::null_mut());
                }
            }
        }
    }
}

impl Drop for QrtrDataPort {
    fn drop(&mut self) {
        self.shutdown();
        if self.data_fd >= 0 {
            unsafe {
                sys::close(self.data_fd);
            }
            self.data_fd = -1;
        }
    }
}

extern "C" fn data_port_reader_thread(arg: *mut c_void) -> *mut c_void {
    let shared = unsafe { Arc::from_raw(arg as *const DataPortShared) };
    let mut rx_buf = vec![0u8; QRTR_MAX_PKT_SIZE];

    while !shared.shutdown.load(Ordering::Acquire) {
        let mut pfds = [
            PollFd {
                fd: shared.wake_rd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: shared.data_fd,
                events: POLLIN,
                revents: 0,
            },
        ];

        let prc = unsafe { sys::poll(pfds.as_mut_ptr(), pfds.len(), -1) };
        if prc < 0 {
            if get_errno() == EINTR {
                continue;
            }
            break;
        }

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
            WakePipe::drain_fd(shared.wake_rd);
            if shared.shutdown.load(Ordering::Acquire) {
                break;
            }
        }

        if (pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
            break;
        }

        if (pfds[1].revents & POLLIN) != 0 {
            loop {
                let mut src = SockaddrQrtr::default();
                let mut src_len = mem::size_of::<SockaddrQrtr>() as u32;
                let n = unsafe {
                    sys::recvfrom(
                        shared.data_fd,
                        rx_buf.as_mut_ptr() as *mut c_void,
                        rx_buf.len(),
                        MSG_DONTWAIT,
                        (&mut src as *mut SockaddrQrtr) as *mut c_void,
                        &mut src_len,
                    )
                };
                if n < 0 {
                    let err = get_errno();
                    if err == EINTR {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }

                let payload = &rx_buf[..n as usize];
                if src.sq_port == QRTR_PORT_CTRL {
                    if let Some(pkt) = QrtrCtrlPkt::from_le_bytes(payload) {
                        match pkt.cmd {
                            QRTR_TYPE_RESUME_TX => {
                                shared.handler.on_ctrl(QrtrDataCtrlEvent::ResumeTx {
                                    node: pkt.service,
                                    port: pkt.instance,
                                });
                            }
                            QRTR_TYPE_DEL_SERVER => {
                                if !pkt.is_lookup_terminator() {
                                    shared.handler.on_ctrl(QrtrDataCtrlEvent::DelServer {
                                        service: pkt.service,
                                        instance: pkt.instance,
                                        node: pkt.node,
                                        port: pkt.port,
                                    });
                                }
                            }
                            QRTR_TYPE_BYE => {
                                let node = if pkt.service != 0 {
                                    pkt.service
                                } else {
                                    src.sq_node
                                };
                                shared.handler.on_ctrl(QrtrDataCtrlEvent::Bye { node });
                            }
                            _ => {}
                        }
                    }
                } else {
                    shared.handler.on_rx(payload, src.sq_node, src.sq_port);
                }
            }
        }
    }

    ptr::null_mut()
}

/// Control plane events dispatched by `QrtrCtrlPort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrtrCtrlEvent {
    NewServer {
        service: u32,
        instance: u32,
        node: u32,
        port: u32,
    },
    DelServer {
        service: u32,
        instance: u32,
        node: u32,
        port: u32,
    },
    Bye {
        node: u32,
    },
}

pub type QrtrCtrlCallback = fn(event: QrtrCtrlEvent, ctx: usize);

#[derive(Clone, Copy)]
struct CtrlListener {
    token: u64,
    service_id: u32,
    idl_version: u32,
    cb: QrtrCtrlCallback,
    ctx: usize,
}

struct CtrlPortShared {
    ctrl_fd: i32,
    local_node: u32,
    wake_rd: i32,
    shutdown: AtomicBool,
    listeners: SpinLock<Vec<CtrlListener>>,
}

pub struct QrtrCtrlPort {
    ctrl_fd: i32,
    wake_pipe: WakePipe,
    shared: Arc<CtrlPortShared>,
    thread: SpinLock<Option<PthreadT>>,
    next_token: AtomicU64,
}

static GLOBAL_CTRL_PORT: SpinLock<Option<Arc<QrtrCtrlPort>>> = SpinLock::new(None);
static CTRL_INIT_COUNT: AtomicUsize = AtomicUsize::new(0);

impl QrtrCtrlPort {
    fn start_new() -> Option<Arc<Self>> {
        let (ctrl_fd, local) = open_qrtr_socket_nonblock()?;
        let wake_pipe = match WakePipe::new() {
            Some(p) => p,
            None => {
                unsafe {
                    sys::close(ctrl_fd);
                }
                return None;
            }
        };

        let shared = Arc::new(CtrlPortShared {
            ctrl_fd,
            local_node: local.sq_node,
            wake_rd: wake_pipe.rd,
            shutdown: AtomicBool::new(false),
            listeners: SpinLock::new(Vec::new()),
        });

        let arg = Arc::into_raw(Arc::clone(&shared)) as *mut c_void;
        let mut tid: PthreadT = 0;
        let rc = unsafe { sys::pthread_create(&mut tid, ptr::null(), ctrl_port_reader_thread, arg) };
        if rc != 0 {
            unsafe {
                drop(Arc::from_raw(arg as *const CtrlPortShared));
                sys::close(ctrl_fd);
            }
            return None;
        }

        Some(Arc::new(Self {
            ctrl_fd,
            wake_pipe,
            shared,
            thread: SpinLock::new(Some(tid)),
            next_token: AtomicU64::new(1),
        }))
    }

    pub fn global() -> Option<Arc<Self>> {
        let mut guard = GLOBAL_CTRL_PORT.lock();
        if let Some(port) = guard.as_ref() {
            return Some(Arc::clone(port));
        }
        let port = Self::start_new()?;
        *guard = Some(Arc::clone(&port));
        CTRL_INIT_COUNT.fetch_add(1, Ordering::Relaxed);
        Some(port)
    }

    pub fn deinit_global() {
        let port = GLOBAL_CTRL_PORT.lock().take();
        if let Some(p) = port {
            p.shutdown();
        }
    }

    pub fn register_listener(
        &self,
        service_id: u32,
        idl_version: u32,
        cb: QrtrCtrlCallback,
        ctx: usize,
    ) -> u64 {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let need_lookup = {
            let mut list = self.shared.listeners.lock();
            let already = list.iter().any(|l| l.service_id == service_id);
            list.push(CtrlListener {
                token,
                service_id,
                idl_version,
                cb,
                ctx,
            });
            !already
        };

        if need_lookup {
            let pkt = QrtrCtrlPkt::new_lookup(service_id, 0);
            let _ = send_ctrl_pkt(self.ctrl_fd, self.shared.local_node, &pkt);
        }
        token
    }

    pub fn unregister_listener(&self, token: u64) {
        let removed_service = {
            let mut list = self.shared.listeners.lock();
            let mut svc = None;
            if let Some(pos) = list.iter().position(|l| l.token == token) {
                let s = list[pos].service_id;
                list.remove(pos);
                if !list.iter().any(|l| l.service_id == s) {
                    svc = Some(s);
                }
            }
            svc
        };

        if let Some(service_id) = removed_service {
            let pkt = QrtrCtrlPkt::del_lookup(service_id, 0);
            let _ = send_ctrl_pkt(self.ctrl_fd, self.shared.local_node, &pkt);
        }
    }

    pub fn shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.wake_pipe.wake();

        let tid = self.thread.lock().take();
        if let Some(tid) = tid {
            unsafe {
                if sys::pthread_equal(sys::pthread_self(), tid) != 0 {
                    let _ = sys::pthread_detach(tid);
                } else {
                    let _ = sys::pthread_join(tid, ptr::null_mut());
                }
            }
        }
    }
}

impl Drop for QrtrCtrlPort {
    fn drop(&mut self) {
        self.shutdown();
        if self.ctrl_fd >= 0 {
            unsafe {
                sys::close(self.ctrl_fd);
            }
            self.ctrl_fd = -1;
        }
    }
}

extern "C" fn ctrl_port_reader_thread(arg: *mut c_void) -> *mut c_void {
    let shared = unsafe { Arc::from_raw(arg as *const CtrlPortShared) };
    let mut buf = [0u8; 64];

    while !shared.shutdown.load(Ordering::Acquire) {
        let mut pfds = [
            PollFd {
                fd: shared.wake_rd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: shared.ctrl_fd,
                events: POLLIN,
                revents: 0,
            },
        ];

        let prc = unsafe { sys::poll(pfds.as_mut_ptr(), pfds.len(), -1) };
        if prc < 0 {
            if get_errno() == EINTR {
                continue;
            }
            break;
        }

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
            WakePipe::drain_fd(shared.wake_rd);
            if shared.shutdown.load(Ordering::Acquire) {
                break;
            }
        }

        if (pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
            break;
        }

        if (pfds[1].revents & POLLIN) != 0 {
            loop {
                let mut src = SockaddrQrtr::default();
                let mut src_len = mem::size_of::<SockaddrQrtr>() as u32;
                let n = unsafe {
                    sys::recvfrom(
                        shared.ctrl_fd,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        MSG_DONTWAIT,
                        (&mut src as *mut SockaddrQrtr) as *mut c_void,
                        &mut src_len,
                    )
                };
                if n < 0 {
                    let err = get_errno();
                    if err == EINTR {
                        continue;
                    }
                    break;
                }
                if (n as usize) < QrtrCtrlPkt::SIZE {
                    continue;
                }

                let Some(pkt) = QrtrCtrlPkt::from_le_bytes(&buf[..n as usize]) else {
                    continue;
                };

                let event = match pkt.cmd {
                    QRTR_TYPE_NEW_SERVER if !pkt.is_lookup_terminator() => {
                        Some(QrtrCtrlEvent::NewServer {
                            service: pkt.service,
                            instance: pkt.instance,
                            node: pkt.node,
                            port: pkt.port,
                        })
                    }
                    QRTR_TYPE_DEL_SERVER if !pkt.is_lookup_terminator() => {
                        Some(QrtrCtrlEvent::DelServer {
                            service: pkt.service,
                            instance: pkt.instance,
                            node: pkt.node,
                            port: pkt.port,
                        })
                    }
                    QRTR_TYPE_BYE => Some(QrtrCtrlEvent::Bye {
                        node: if pkt.service != 0 {
                            pkt.service
                        } else {
                            src.sq_node
                        },
                    }),
                    _ => None,
                };

                if let Some(ev) = event {
                    let targets: Vec<(QrtrCtrlCallback, usize)> = {
                        let list = shared.listeners.lock();
                        list.iter()
                            .filter(|l| match ev {
                                QrtrCtrlEvent::NewServer {
                                    service, instance, ..
                                }
                                | QrtrCtrlEvent::DelServer {
                                    service, instance, ..
                                } => {
                                    (l.service_id == 0 || l.service_id == service)
                                        && matches_idl_version(instance, l.idl_version)
                                }
                                QrtrCtrlEvent::Bye { .. } => true,
                            })
                            .map(|l| (l.cb, l.ctx))
                            .collect()
                    };

                    for (cb, ctx) in targets {
                        cb(ev, ctx);
                    }
                }
            }
        }
    }

    ptr::null_mut()
}
