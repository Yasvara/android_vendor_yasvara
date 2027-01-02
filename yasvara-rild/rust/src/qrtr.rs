//! Linux `AF_QIPCRTR` (Qualcomm IPC Router) socket transport and service discovery.
//!
//! Implements the kernel UAPI (`include/uapi/linux/qrtr.h`) structures, control
//! packet encoding/decoding, endpoint registry, multi-client WDS IPv4/IPv6
//! socket management, and raw `extern "C"` libc socket transport suitable for
//! `#![no_std]` + `alloc` builds.

use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicI32, Ordering};

/// Linux `EFD_NONBLOCK` (`O_NONBLOCK` = `0o4000` on x86_64 and aarch64).
const EFD_NONBLOCK: i32 = 0o000_4000;
/// Linux `EFD_CLOEXEC` (`O_CLOEXEC` = `0o2000000` on x86_64 and aarch64).
const EFD_CLOEXEC: i32 = 0o200_0000;

static POLL_WAKE_EFD: AtomicI32 = AtomicI32::new(-1);

/// Linux address family for Qualcomm IPC Router (`AF_QIPCRTR`).
pub const AF_QIPCRTR: i32 = 42;
/// Datagram socket type (`SOCK_DGRAM`).
pub const SOCK_DGRAM: i32 = 2;
/// Close-on-exec socket flag (`SOCK_CLOEXEC` on Linux).
pub const SOCK_CLOEXEC: i32 = 0o200_0000;

/// Broadcast node ID for QRTR control messages.
pub const QRTR_NODE_BCAST: u32 = 0xffff_ffff;
/// Well-known control port for QRTR name service / control messages.
pub const QRTR_PORT_CTRL: u32 = 0xffff_fffe;

// Linux `include/uapi/linux/qrtr.h` control packet types (`enum qrtr_pkt_type`).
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

// Standard Qualcomm QMI service IDs.
pub const QMI_SVC_WDS: u32 = 0x01;
pub const QMI_SVC_DMS: u32 = 0x02;
pub const QMI_SVC_NAS: u32 = 0x03;
pub const QMI_SVC_WMS: u32 = 0x05;
pub const QMI_SVC_VOICE: u32 = 0x09;
pub const QMI_SVC_CAT: u32 = 0x0a;
pub const QMI_SVC_UIM: u32 = 0x0b;
pub const QMI_SVC_PBM: u32 = 0x0c;
pub const QMI_SVC_IMSS: u32 = 0x12;
pub const QMI_SVC_WDA: u32 = 0x1a;
pub const QMI_SVC_IMSP: u32 = 0x1f;
pub const QMI_SVC_IMSA: u32 = 0x21;
pub const QMI_SVC_PDC: u32 = 0x24;
pub const QMI_SVC_DSD: u32 = 0x2a;
pub const QMI_SVC_OTT: u32 = 0x45;

/// Core modem QMI services whose `QRTR_TYPE_DEL_SERVER` indicates a modem SSR.
pub const CORE_MODEM_SERVICES: [u32; 5] = [
    QMI_SVC_DMS,
    QMI_SVC_NAS,
    QMI_SVC_UIM,
    QMI_SVC_WDS,
    QMI_SVC_DSD,
];

/// Returns `true` if `service` is one of the core modem QMI services
/// (`DMS=2`, `NAS=3`, `UIM=11`, `WDS=1`, `DSD=42`) whose departure triggers SSR recovery.
#[inline]
pub const fn is_core_modem_service(service: u32) -> bool {
    matches!(
        service,
        QMI_SVC_DMS | QMI_SVC_NAS | QMI_SVC_UIM | QMI_SVC_WDS | QMI_SVC_DSD
    )
}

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
const EMSGSIZE: i32 = 90;
const ETIMEDOUT: i32 = 110;

/// Maximum bounded `POLLOUT` retries when a non-blocking `sendto` returns `EAGAIN`.
const MAX_SEND_POLLOUT_RETRIES: usize = 4;
/// Per-retry `POLLOUT` timeout in milliseconds.
const SEND_POLLOUT_TIMEOUT_MS: i32 = 50;

/// Maximum number of QRTR endpoints retained in `QrtrRegistry`.
pub const MAX_ENDPOINTS: usize = 256;
/// Maximum DSDS SIM slots supported by `QrtrClientPool`.
pub const MAX_SIM_SLOTS: usize = 2;

/// Linux `struct sockaddr_qrtr` (`include/uapi/linux/qrtr.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SockAddrQrtr {
    pub sq_family: u16,
    pub sq_node: u32,
    pub sq_port: u32,
}

/// Server descriptor inside `QrtrCtrlPkt`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QrtrCtrlPktServer {
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

/// Client descriptor variant for `DEL_CLIENT` / `RESUME_TX`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QrtrCtrlPktClient {
    pub node: u32,
    pub port: u32,
}

/// Linux `struct qrtr_ctrl_pkt` (20 bytes, exact `include/uapi/linux/qrtr.h` layout:
/// `__le32 cmd` + 16-byte `server` descriptor).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QrtrCtrlPkt {
    pub cmd: u32,
    pub server: QrtrCtrlPktServer,
}

impl QrtrCtrlPkt {
    /// Construct a `QRTR_TYPE_NEW_LOOKUP` control packet in host field order.
    pub fn new_lookup(service: u32, instance: u32) -> Self {
        Self {
            cmd: QRTR_TYPE_NEW_LOOKUP,
            server: QrtrCtrlPktServer {
                service,
                instance,
                node: 0,
                port: 0,
            },
        }
    }

    /// Serialize this control packet to its exact 20-byte little-endian wire representation.
    pub fn to_bytes(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        out[4..8].copy_from_slice(&self.server.service.to_le_bytes());
        out[8..12].copy_from_slice(&self.server.instance.to_le_bytes());
        out[12..16].copy_from_slice(&self.server.node.to_le_bytes());
        out[16..20].copy_from_slice(&self.server.port.to_le_bytes());
        out
    }
}

/// Discovered QRTR service endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QrtrEndpoint {
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

/// Registry of discovered QRTR service endpoints.
#[derive(Debug, Clone, Default)]
pub struct QrtrRegistry {
    endpoints: Vec<QrtrEndpoint>,
}

impl QrtrRegistry {
    /// Create an empty endpoint registry.
    pub fn new() -> Self {
        Self {
            endpoints: Vec::new(),
        }
    }

    /// Record a newly announced QRTR server endpoint.
    ///
    /// Ignores the Linux `qrtr-ns` end-of-lookup sentinel `(0, 0, 0, 0)`,
    /// replaces any stale entry for the same `(service, instance)` when its
    /// `(node, port)` changes (e.g., after modem SSR), and bounds capacity to
    /// `MAX_ENDPOINTS`.
    pub fn on_new_server(&mut self, endpoint: QrtrEndpoint) {
        if endpoint.service == 0
            && endpoint.instance == 0
            && endpoint.node == 0
            && endpoint.port == 0
        {
            return;
        }
        if let Some(existing) = self
            .endpoints
            .iter_mut()
            .find(|e| e.service == endpoint.service && e.instance == endpoint.instance)
        {
            *existing = endpoint;
            return;
        }
        if self.endpoints.len() < MAX_ENDPOINTS {
            self.endpoints.push(endpoint);
        }
    }

    /// Remove a departing QRTR server endpoint.
    pub fn on_del_server(&mut self, endpoint: QrtrEndpoint) {
        self.endpoints.retain(|e| {
            !(e.service == endpoint.service
                && e.instance == endpoint.instance
                && e.node == endpoint.node
                && e.port == endpoint.port)
        });
    }

    /// Remove all endpoints hosted on a departing QRTR node (e.g., modem SSR `QRTR_TYPE_BYE`).
    pub fn on_bye(&mut self, node: u32) {
        self.endpoints.retain(|e| e.node != node);
    }

    /// Look up the first registered endpoint matching `service`.
    pub fn lookup(&self, service: u32) -> Option<QrtrEndpoint> {
        self.endpoints.iter().copied().find(|e| e.service == service)
    }

    /// Look up a registered endpoint matching both `service` and `instance`.
    pub fn lookup_instance(&self, service: u32, instance: u32) -> Option<QrtrEndpoint> {
        self.endpoints
            .iter()
            .copied()
            .find(|e| e.service == service && e.instance == instance)
    }

    /// Return all registered endpoints matching `service`.
    pub fn lookup_all(&self, service: u32) -> Vec<QrtrEndpoint> {
        self.endpoints
            .iter()
            .copied()
            .filter(|e| e.service == service)
            .collect()
    }

    /// Clear all registered endpoints.
    pub fn clear(&mut self) {
        self.endpoints.clear();
    }

    /// Number of currently registered endpoints.
    pub fn count(&self) -> usize {
        self.endpoints.len()
    }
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
    fn getsockname(sockfd: i32, addr: *mut core::ffi::c_void, addrlen: *mut u32) -> i32;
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
    fn eventfd(initval: u32, flags: i32) -> i32;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
}

/// Lazily initializes and returns the process-wide `eventfd` used to wake
/// [`yasvara_rild_poll_once`] immediately on indication enqueue, FD changes, or shutdown.
pub fn poll_wake_fd() -> i32 {
    let cur = POLL_WAKE_EFD.load(Ordering::Acquire);
    if cur >= 0 {
        return cur;
    }
    let fd = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
    if fd < 0 {
        return -1;
    }
    match POLL_WAKE_EFD.compare_exchange(-1, fd, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => fd,
        Err(existing) => {
            unsafe {
                close(fd);
            }
            existing
        }
    }
}

/// Non-blocking wakeup signal for [`poll_wake_fd`]. Safe to call from any thread
/// (including while holding `RUNTIME.lock()`).
#[inline]
pub fn signal_poll_wake() {
    let fd = POLL_WAKE_EFD.load(Ordering::Acquire);
    if fd >= 0 {
        let val = 1u64.to_ne_bytes();
        let _ = unsafe { write(fd, val.as_ptr().cast::<core::ffi::c_void>(), val.len()) };
    }
}

/// Drains the accumulated counter from [`poll_wake_fd`] after `poll(2)` reports it readable.
#[inline]
pub fn drain_poll_wake() {
    let fd = POLL_WAKE_EFD.load(Ordering::Acquire);
    if fd >= 0 {
        let mut buf = [0u8; 8];
        let _ = unsafe { read(fd, buf.as_mut_ptr().cast::<core::ffi::c_void>(), buf.len()) };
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

/// Polls a QRTR file descriptor for readability without holding any runtime lock.
///
/// Returns `Ok(true)` if readable, `Ok(false)` on timeout, or `Err(errno)` on error.
pub fn poll_fd(fd: i32, timeout_ms: i32) -> Result<bool, i32> {
    if fd < 0 {
        return Err(EBADF);
    }
    loop {
        let mut pfd = PollFd {
            fd,
            events: POLLIN,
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
        if (pfd.revents & (POLLERR | POLLHUP)) != 0 && (pfd.revents & POLLIN) == 0 {
            return Err(EIO);
        }
        return Ok(true);
    }
}

/// Polls up to 32 file descriptors for readability without holding any runtime lock.
///
/// Entries with `fd < 0` are ignored by `poll(2)`. Returns a bitmask of indices in
/// `fds` that are readable (`POLLIN`), `0` on timeout or if no valid FDs were passed,
/// or `Err(errno)` on error.
pub fn poll_fds(fds: &[i32], timeout_ms: i32) -> Result<u32, i32> {
    let count = fds.len().min(32);
    if count == 0 || fds[..count].iter().all(|&fd| fd < 0) {
        return Ok(0);
    }
    let mut pfds = [PollFd {
        fd: -1,
        events: POLLIN,
        revents: 0,
    }; 32];
    for (dst, &fd) in pfds.iter_mut().zip(fds.iter().take(count)) {
        dst.fd = fd;
        dst.events = if fd >= 0 { POLLIN } else { 0 };
        dst.revents = 0;
    }
    loop {
        let ready = unsafe { poll(pfds.as_mut_ptr(), count, timeout_ms) };
        if ready < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
        if ready == 0 {
            return Ok(0);
        }
        let mut mask = 0u32;
        for (i, pfd) in pfds.iter().take(count).enumerate() {
            if pfd.fd >= 0 && (pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                mask |= 1u32 << i;
            }
        }
        return Ok(mask);
    }
}

/// Polls up to 64 file descriptors for readability without holding any runtime lock.
///
/// Entries with `fd < 0` are ignored by `poll(2)`. Returns a 64-bit bitmask of
/// indices in `fds` that are readable (`POLLIN | POLLERR | POLLHUP`), `0` on
/// timeout or if no valid FDs were passed, or `Err(errno)` on error.
pub fn poll_fds_u64(fds: &[i32], timeout_ms: i32) -> Result<u64, i32> {
    let count = fds.len().min(64);
    if count == 0 || fds[..count].iter().all(|&fd| fd < 0) {
        return Ok(0);
    }
    let mut pfds = [PollFd {
        fd: -1,
        events: POLLIN,
        revents: 0,
    }; 64];
    for (dst, &fd) in pfds.iter_mut().zip(fds.iter().take(count)) {
        dst.fd = fd;
        dst.events = if fd >= 0 { POLLIN } else { 0 };
        dst.revents = 0;
    }
    loop {
        let ready = unsafe { poll(pfds.as_mut_ptr(), count, timeout_ms) };
        if ready < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
        if ready == 0 {
            return Ok(0);
        }
        let mut mask = 0u64;
        for (i, pfd) in pfds.iter().take(count).enumerate() {
            if pfd.fd >= 0 && (pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                mask |= 1u64 << i;
            }
        }
        return Ok(mask);
    }
}

/// Sends a raw QMI payload on `fd` using a single non-blocking `MSG_DONTWAIT` `sendto`
/// (retrying only `EINTR`, never sleeping in `poll_writable`). Safe to call under brief
/// lock while the owning socket is verified alive — eliminates raw-FD-after-unlock ABA
/// without ever stalling `RUNTIME.lock()`.
pub fn send_qmi_nonblocking_fd(fd: i32, endpoint: QrtrEndpoint, payload: &[u8]) -> Result<(), i32> {
    if fd < 0 {
        return Err(EBADF);
    }
    let dest = SockAddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: endpoint.node,
        sq_port: endpoint.port,
    };
    loop {
        let sent = unsafe {
            sendto(
                fd,
                payload.as_ptr(),
                payload.len(),
                MSG_DONTWAIT,
                &dest,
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
        return Err(err);
    }
}

/// Sends a raw QMI payload on a cloned QRTR `fd` to `endpoint` without holding any runtime lock.
///
/// Retries on `EINTR` and performs bounded `POLLOUT` backoff on `EAGAIN`.
pub fn send_qmi_fd(fd: i32, endpoint: QrtrEndpoint, payload: &[u8]) -> Result<(), i32> {
    if fd < 0 {
        return Err(EBADF);
    }
    let dest = SockAddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: endpoint.node,
        sq_port: endpoint.port,
    };
    let mut pollout_retries = 0usize;
    loop {
        let sent = unsafe {
            sendto(
                fd,
                payload.as_ptr(),
                payload.len(),
                MSG_DONTWAIT,
                &dest,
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
        if err == EAGAIN && pollout_retries < MAX_SEND_POLLOUT_RETRIES {
            pollout_retries += 1;
            let _ = poll_writable(fd, SEND_POLLOUT_TIMEOUT_MS)?;
            continue;
        }
        return Err(err);
    }
}

/// Non-blocking receive on a raw QRTR `fd` (`MSG_DONTWAIT | MSG_TRUNC`) without holding any runtime lock.
pub fn recv_fd_nonblocking(fd: i32, buf: &mut [u8]) -> Result<(usize, SockAddrQrtr), i32> {
    if fd < 0 {
        return Err(EBADF);
    }
    loop {
        let mut src = SockAddrQrtr::default();
        let mut addrlen = size_of::<SockAddrQrtr>() as u32;
        let recvd = unsafe {
            recvfrom(
                fd,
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

/// Polls and receives a single datagram on a raw QRTR `fd` with `timeout_ms` without holding any runtime lock.
pub fn recv_fd_with_timeout(
    fd: i32,
    buf: &mut [u8],
    timeout_ms: i32,
) -> Result<(usize, SockAddrQrtr), i32> {
    if !poll_fd(fd, timeout_ms)? {
        return Err(ETIMEDOUT);
    }
    recv_fd_nonblocking(fd, buf)
}

/// Polls a QRTR file descriptor for writability (`POLLOUT`) with `EINTR` handling.
///
/// Returns `Ok(true)` if writable, `Ok(false)` on timeout, or `Err(errno)` on error.
pub fn poll_writable(fd: i32, timeout_ms: i32) -> Result<bool, i32> {
    if fd < 0 {
        return Err(EBADF);
    }
    loop {
        let mut pfd = PollFd {
            fd,
            events: POLLOUT,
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
        if (pfd.revents & (POLLERR | POLLHUP)) != 0 && (pfd.revents & POLLOUT) == 0 {
            return Err(EIO);
        }
        return Ok((pfd.revents & POLLOUT) != 0);
    }
}

/// Live or offline `AF_QIPCRTR` transport socket with service discovery registry.
pub struct QrtrSocket {
    fd: i32,
    local_node: u32,
    next_txn_id: u16,
    pub registry: QrtrRegistry,
}

impl QrtrSocket {
    /// Open and bind an `AF_QIPCRTR` datagram socket (`SOCK_DGRAM | SOCK_CLOEXEC`).
    ///
    /// Returns `Err(errno)` if QRTR is unavailable or socket setup fails.
    pub fn open() -> Result<Self, i32> {
        let fd = unsafe { socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(last_errno());
        }

        // Linux net/qrtr/af_qrtr.c auto-assigns an ephemeral local port on socket(AF_QIPCRTR, ...);
        // calling bind(sq_node=0, sq_port=0) returns -EINVAL on modern Linux kernels.
        let mut bound = SockAddrQrtr::default();
        let mut bound_len = size_of::<SockAddrQrtr>() as u32;
        let local_node = if unsafe {
            getsockname(
                fd,
                (&mut bound as *mut SockAddrQrtr).cast::<core::ffi::c_void>(),
                &mut bound_len,
            )
        } == 0
            && bound.sq_node != 0
        {
            bound.sq_node
        } else {
            QRTR_NODE_BCAST
        };

        Ok(Self {
            fd,
            local_node,
            next_txn_id: 1,
            registry: QrtrRegistry::new(),
        })
    }

    /// Create an offline socket (`fd = -1`) for unit tests and mock mode.
    pub fn new_offline() -> Self {
        Self {
            fd: -1,
            local_node: QRTR_NODE_BCAST,
            next_txn_id: 1,
            registry: QrtrRegistry::new(),
        }
    }

    /// Return the underlying file descriptor (`-1` when offline).
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Return the local QRTR node ID discovered at socket open time.
    pub fn local_node(&self) -> u32 {
        self.local_node
    }

    /// Explicitly `close()` the underlying QRTR socket and reset registry/txn state
    /// (used on modem SSR so stale FDs are never reused across modem restarts).
    pub fn close_and_reset(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
        self.registry.clear();
        self.next_txn_id = 1;
    }

    /// Closes any existing FD and opens a fresh `AF_QIPCRTR` socket (used after SSR
    /// when `QRTR_TYPE_NEW_SERVER` announces restarted modem services).
    pub fn reopen(&mut self) -> Result<(), i32> {
        self.close_and_reset();
        let fresh = Self::open()?;
        self.fd = fresh.fd;
        self.local_node = fresh.local_node;
        self.next_txn_id = 1;
        core::mem::forget(fresh);
        Ok(())
    }

    /// Allocate and return the next non-zero 16-bit QMI transaction ID.
    pub fn alloc_txn_id(&mut self) -> u16 {
        let txn_id = self.next_txn_id;
        self.next_txn_id = self.next_txn_id.wrapping_add(1);
        if self.next_txn_id == 0 {
            self.next_txn_id = 1;
        }
        txn_id
    }

    /// Non-blocking `sendto` with `EINTR` retry and bounded `POLLOUT` backoff on `EAGAIN`.
    fn send_with_retry(&self, dest: &SockAddrQrtr, payload: &[u8]) -> Result<(), i32> {
        if self.fd < 0 {
            return Err(EBADF);
        }

        let mut pollout_retries = 0usize;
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
            if err == EAGAIN && pollout_retries < MAX_SEND_POLLOUT_RETRIES {
                pollout_retries += 1;
                let _ = poll_writable(self.fd, SEND_POLLOUT_TIMEOUT_MS)?;
                continue;
            }
            return Err(err);
        }
    }

    /// Send a 20-byte `QRTR_TYPE_NEW_LOOKUP` control packet for `(service, instance)`.
    pub fn send_lookup(&self, service: u32, instance: u32) -> Result<(), i32> {
        let pkt = Self::build_lookup_packet(service, instance);
        let dest = SockAddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: self.local_node,
            sq_port: QRTR_PORT_CTRL,
        };
        self.send_with_retry(&dest, &pkt)
    }

    /// Broadcast `QRTR_TYPE_NEW_LOOKUP` for each service ID in `services`.
    pub fn discover_services(&self, services: &[u32]) -> Result<(), i32> {
        for &svc in services {
            self.send_lookup(svc, 0)?;
        }
        Ok(())
    }

    /// Send a QMI payload to `endpoint`, allocating and returning a transaction ID.
    pub fn send_qmi(&mut self, endpoint: QrtrEndpoint, payload: &[u8]) -> Result<u16, i32> {
        if self.fd < 0 {
            return Err(EBADF);
        }

        let txn_id = self.alloc_txn_id();
        let dest = SockAddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: endpoint.node,
            sq_port: endpoint.port,
        };
        self.send_with_retry(&dest, payload)?;
        Ok(txn_id)
    }

    /// Send a mutable QMI frame to `endpoint`, patching its 7-byte header `txn_id`
    /// (`[1..3]`) with a freshly allocated transaction ID before transmission.
    pub fn send_qmi_frame(
        &mut self,
        endpoint: QrtrEndpoint,
        frame: &mut [u8],
    ) -> Result<u16, i32> {
        if self.fd < 0 {
            return Err(EBADF);
        }
        let txn_id = self.alloc_txn_id();
        if frame.len() >= 3 {
            let bytes = txn_id.to_le_bytes();
            frame[1] = bytes[0];
            frame[2] = bytes[1];
        }
        let dest = SockAddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: endpoint.node,
            sq_port: endpoint.port,
        };
        self.send_with_retry(&dest, frame)?;
        Ok(txn_id)
    }

    /// Non-blocking receive (`MSG_DONTWAIT | MSG_TRUNC`) after `poll_fd()` signals readiness.
    ///
    /// Automatically updates `self.registry` on control-port `NEW_SERVER`,
    /// `DEL_SERVER`, and `BYE` notifications.
    pub fn recv_nonblocking(&mut self, buf: &mut [u8]) -> Result<(usize, SockAddrQrtr), i32> {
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

            if src.sq_port == QRTR_PORT_CTRL {
                if let Some((cmd, ep)) = Self::parse_ctrl_packet(&buf[..len]) {
                    match cmd {
                        QRTR_TYPE_NEW_SERVER => self.registry.on_new_server(ep),
                        QRTR_TYPE_DEL_SERVER => self.registry.on_del_server(ep),
                        QRTR_TYPE_BYE => self.registry.on_bye(src.sq_node),
                        _ => {}
                    }
                }
            }

            return Ok((len, src));
        }
    }

    /// Receive a packet with a poll timeout in milliseconds.
    ///
    /// Automatically updates `self.registry` when control-port `NEW_SERVER`,
    /// `DEL_SERVER`, or `BYE` notifications are received.
    pub fn recv_with_timeout(
        &mut self,
        buf: &mut [u8],
        timeout_ms: i32,
    ) -> Result<(usize, SockAddrQrtr), i32> {
        if !poll_fd(self.fd, timeout_ms)? {
            return Err(ETIMEDOUT);
        }
        self.recv_nonblocking(buf)
    }

    /// Send `NEW_LOOKUP` for `services` and drain available control packets up to
    /// `timeout_ms` per poll iteration, returning the number of endpoints currently
    /// registered.
    pub fn poll_and_discover(&mut self, services: &[u32], timeout_ms: i32) -> Result<usize, i32> {
        self.discover_services(services)?;
        let mut buf = [0u8; 512];
        let max_iters = 64usize;
        for _ in 0..max_iters {
            match self.recv_with_timeout(&mut buf, timeout_ms) {
                Ok((len, src)) => {
                    if src.sq_port == QRTR_PORT_CTRL {
                        if let Some((QRTR_TYPE_NEW_SERVER, ep)) =
                            Self::parse_ctrl_packet(&buf[..len])
                        {
                            // End-of-lookup sentinel (0, 0, 0, 0) from qrtr-ns.
                            if ep.service == 0
                                && ep.instance == 0
                                && ep.node == 0
                                && ep.port == 0
                            {
                                break;
                            }
                        }
                    }
                }
                Err(ETIMEDOUT) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(self.registry.count())
    }

    /// Pure byte builder for a 20-byte `QRTR_TYPE_NEW_LOOKUP` control packet.
    pub fn build_lookup_packet(service: u32, instance: u32) -> [u8; 20] {
        QrtrCtrlPkt::new_lookup(service, instance).to_bytes()
    }

    /// Parse a QRTR control packet carrying a server/lookup descriptor or `QRTR_TYPE_BYE`.
    pub fn parse_ctrl_packet(buf: &[u8]) -> Option<(u32, QrtrEndpoint)> {
        if buf.len() < 4 {
            return None;
        }
        let cmd = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if cmd == QRTR_TYPE_BYE {
            return Some((cmd, QrtrEndpoint::default()));
        }
        if buf.len() < 20 {
            return None;
        }
        match cmd {
            QRTR_TYPE_NEW_SERVER
            | QRTR_TYPE_DEL_SERVER
            | QRTR_TYPE_NEW_LOOKUP
            | QRTR_TYPE_DEL_LOOKUP => {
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
            QRTR_TYPE_DEL_CLIENT | QRTR_TYPE_RESUME_TX => {
                let node = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                let port = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
                Some((
                    cmd,
                    QrtrEndpoint {
                        service: 0,
                        instance: 0,
                        node,
                        port,
                    },
                ))
            }
            _ => None,
        }
    }
}

impl Drop for QrtrSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

// ---------------------------------------------------------------------------
// Multi-Client WDS IPv4/IPv6 Socket Management & Subscription Binding
// ---------------------------------------------------------------------------

/// IP family selector for dedicated per-session WDS QRTR client sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WdsIpFamily {
    Ipv4,
    Ipv6,
}

/// Dedicated WDS client sockets for a single SIM subscription (`subs_id`),
/// isolating IPv4 and IPv6 `QMI_SVC_WDS` sessions on separate QRTR ports.
pub struct WdsClientPair {
    pub subs_id: u32,
    pub mux_id: u8,
    pub v4: QrtrSocket,
    pub v6: QrtrSocket,
    pub v4_bound: bool,
    pub v6_bound: bool,
}

impl WdsClientPair {
    /// Open live `AF_QIPCRTR` sockets for both IPv4 and IPv6 WDS clients on `subs_id`.
    pub fn open(subs_id: u32, mux_id: u8) -> Result<Self, i32> {
        let v4 = QrtrSocket::open()?;
        let v6 = QrtrSocket::open()?;
        Ok(Self {
            subs_id,
            mux_id,
            v4,
            v6,
            v4_bound: false,
            v6_bound: false,
        })
    }

    /// Create an offline `WdsClientPair` for unit tests and mock mode.
    pub fn new_offline(subs_id: u32, mux_id: u8) -> Self {
        Self {
            subs_id,
            mux_id,
            v4: QrtrSocket::new_offline(),
            v6: QrtrSocket::new_offline(),
            v4_bound: false,
            v6_bound: false,
        }
    }

    /// Mutable access to the socket for `family`.
    #[inline]
    pub fn socket_mut(&mut self, family: WdsIpFamily) -> &mut QrtrSocket {
        match family {
            WdsIpFamily::Ipv4 => &mut self.v4,
            WdsIpFamily::Ipv6 => &mut self.v6,
        }
    }

    /// Immutable access to the socket for `family`.
    #[inline]
    pub fn socket(&self, family: WdsIpFamily) -> &QrtrSocket {
        match family {
            WdsIpFamily::Ipv4 => &self.v4,
            WdsIpFamily::Ipv6 => &self.v6,
        }
    }

    /// Mark subscription & MUX binding completion for `family`.
    #[inline]
    pub fn set_bound(&mut self, family: WdsIpFamily, bound: bool) {
        match family {
            WdsIpFamily::Ipv4 => self.v4_bound = bound,
            WdsIpFamily::Ipv6 => self.v6_bound = bound,
        }
    }

    /// Returns `true` if `family` has completed subscription & MUX binding.
    #[inline]
    pub fn is_bound(&self, family: WdsIpFamily) -> bool {
        match family {
            WdsIpFamily::Ipv4 => self.v4_bound,
            WdsIpFamily::Ipv6 => self.v6_bound,
        }
    }

    /// Propagate modem SSR (`QRTR_TYPE_BYE`) cleanup to both WDS client sockets.
    pub fn on_bye(&mut self, node: u32) {
        self.v4.registry.on_bye(node);
        self.v6.registry.on_bye(node);
        self.v4_bound = false;
        self.v6_bound = false;
    }
}

/// Multi-client QRTR socket pool managing the primary control/service socket
/// alongside per-slot dedicated IPv4/IPv6 WDS client sockets.
pub struct QrtrClientPool {
    pub primary: QrtrSocket,
    pub wds_slots: [Option<WdsClientPair>; MAX_SIM_SLOTS],
}

impl QrtrClientPool {
    /// Create a pool with an already-opened or offline `primary` socket.
    pub fn new(primary: QrtrSocket) -> Self {
        Self {
            primary,
            wds_slots: [None, None],
        }
    }

    /// Open a live primary socket and offline/lazy WDS slot pairs.
    pub fn open() -> Result<Self, i32> {
        Ok(Self::new(QrtrSocket::open()?))
    }

    /// Create an offline pool for unit tests and mock mode.
    pub fn new_offline() -> Self {
        Self::new(QrtrSocket::new_offline())
    }

    /// Open and register a dedicated `WdsClientPair` for `slot_idx` (`0..MAX_SIM_SLOTS`).
    pub fn open_wds_slot(
        &mut self,
        slot_idx: usize,
        subs_id: u32,
        mux_id: u8,
    ) -> Result<&mut WdsClientPair, i32> {
        if slot_idx >= MAX_SIM_SLOTS {
            return Err(EBADF);
        }
        let pair = WdsClientPair::open(subs_id, mux_id)?;
        self.wds_slots[slot_idx] = Some(pair);
        Ok(self.wds_slots[slot_idx].as_mut().unwrap())
    }

    /// Attach a pre-constructed `WdsClientPair` (e.g., offline pair for tests).
    pub fn set_wds_slot(&mut self, slot_idx: usize, pair: WdsClientPair) -> bool {
        if slot_idx >= MAX_SIM_SLOTS {
            return false;
        }
        self.wds_slots[slot_idx] = Some(pair);
        true
    }

    /// Get mutable access to a slot's WDS client socket for `family`.
    pub fn wds_socket_mut(
        &mut self,
        slot_idx: usize,
        family: WdsIpFamily,
    ) -> Option<&mut QrtrSocket> {
        self.wds_slots
            .get_mut(slot_idx)?
            .as_mut()
            .map(|p| p.socket_mut(family))
    }

    /// Propagate modem SSR (`QRTR_TYPE_BYE`) across primary and all WDS client sockets.
    pub fn on_bye(&mut self, node: u32) {
        self.primary.registry.on_bye(node);
        for slot in &mut self.wds_slots {
            if let Some(pair) = slot.as_mut() {
                pair.on_bye(node);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of};

    #[test]
    fn sockaddr_qrtr_layout_matches_linux_uapi() {
        assert_eq!(size_of::<SockAddrQrtr>(), 12);
        assert_eq!(align_of::<SockAddrQrtr>(), 4);
        assert_eq!(offset_of!(SockAddrQrtr, sq_family), 0);
        assert_eq!(offset_of!(SockAddrQrtr, sq_node), 4);
        assert_eq!(offset_of!(SockAddrQrtr, sq_port), 8);
    }

    #[test]
    fn qrtr_ctrl_pkt_layout_is_20_bytes() {
        assert_eq!(size_of::<QrtrCtrlPkt>(), 20);
        assert_eq!(align_of::<QrtrCtrlPkt>(), 4);
        assert_eq!(offset_of!(QrtrCtrlPkt, cmd), 0);
        assert_eq!(offset_of!(QrtrCtrlPkt, server), 4);

        let pkt = QrtrCtrlPkt::new_lookup(QMI_SVC_NAS, 0);
        let bytes = pkt.to_bytes();
        assert_eq!(bytes, QrtrSocket::build_lookup_packet(QMI_SVC_NAS, 0));
    }

    #[test]
    fn build_lookup_packet_encodes_little_endian() {
        let pkt = QrtrSocket::build_lookup_packet(QMI_SVC_NAS, 0x0001_0002);
        assert_eq!(&pkt[0..4], &QRTR_TYPE_NEW_LOOKUP.to_le_bytes());
        assert_eq!(&pkt[4..8], &QMI_SVC_NAS.to_le_bytes());
        assert_eq!(&pkt[8..12], &0x0001_0002u32.to_le_bytes());
        assert_eq!(&pkt[12..16], &0u32.to_le_bytes());
        assert_eq!(&pkt[16..20], &0u32.to_le_bytes());
    }

    #[test]
    fn parse_ctrl_packet_new_and_del_server() {
        let mut raw = [0u8; 52];
        raw[0..4].copy_from_slice(&QRTR_TYPE_NEW_SERVER.to_le_bytes());
        raw[4..8].copy_from_slice(&QMI_SVC_WDS.to_le_bytes());
        raw[8..12].copy_from_slice(&1u32.to_le_bytes());
        raw[12..16].copy_from_slice(&7u32.to_le_bytes());
        raw[16..20].copy_from_slice(&42u32.to_le_bytes());

        let (cmd, ep) = QrtrSocket::parse_ctrl_packet(&raw).expect("valid NEW_SERVER");
        assert_eq!(cmd, QRTR_TYPE_NEW_SERVER);
        assert_eq!(
            ep,
            QrtrEndpoint {
                service: QMI_SVC_WDS,
                instance: 1,
                node: 7,
                port: 42,
            }
        );

        raw[0..4].copy_from_slice(&QRTR_TYPE_DEL_SERVER.to_le_bytes());
        let (cmd2, ep2) = QrtrSocket::parse_ctrl_packet(&raw).expect("valid DEL_SERVER");
        assert_eq!(cmd2, QRTR_TYPE_DEL_SERVER);
        assert_eq!(ep2, ep);

        raw[0..4].copy_from_slice(&QRTR_TYPE_RESUME_TX.to_le_bytes());
        raw[4..8].copy_from_slice(&9u32.to_le_bytes());
        raw[8..12].copy_from_slice(&55u32.to_le_bytes());
        let (cmd3, ep3) = QrtrSocket::parse_ctrl_packet(&raw).expect("valid RESUME_TX");
        assert_eq!(cmd3, QRTR_TYPE_RESUME_TX);
        assert_eq!(ep3.node, 9);
        assert_eq!(ep3.port, 55);

        // Short buffer and non-server control packet should return None.
        assert_eq!(QrtrSocket::parse_ctrl_packet(&raw[..19]), None);
        raw[0..4].copy_from_slice(&QRTR_TYPE_PING.to_le_bytes());
        assert_eq!(QrtrSocket::parse_ctrl_packet(&raw), None);
    }

    #[test]
    fn registry_tracks_new_and_deleted_servers_and_sentinel() {
        let mut sock = QrtrSocket::new_offline();
        assert_eq!(sock.fd(), -1);
        assert_eq!(sock.registry.count(), 0);
        assert_eq!(sock.registry.lookup(QMI_SVC_DMS), None);

        // End-of-lookup sentinel must be ignored.
        sock.registry.on_new_server(QrtrEndpoint::default());
        assert_eq!(sock.registry.count(), 0);

        let dms = QrtrEndpoint {
            service: QMI_SVC_DMS,
            instance: 0,
            node: 3,
            port: 100,
        };
        let nas0 = QrtrEndpoint {
            service: QMI_SVC_NAS,
            instance: 0,
            node: 3,
            port: 101,
        };
        let nas1 = QrtrEndpoint {
            service: QMI_SVC_NAS,
            instance: 1,
            node: 3,
            port: 102,
        };

        sock.registry.on_new_server(dms);
        sock.registry.on_new_server(dms); // duplicate ignored
        sock.registry.on_new_server(nas0);
        sock.registry.on_new_server(nas1);
        assert_eq!(sock.registry.count(), 3);
        assert_eq!(sock.registry.lookup(QMI_SVC_DMS), Some(dms));
        assert_eq!(sock.registry.lookup_instance(QMI_SVC_NAS, 1), Some(nas1));
        assert_eq!(sock.registry.lookup_all(QMI_SVC_NAS).len(), 2);

        sock.registry.on_del_server(dms);
        assert_eq!(sock.registry.count(), 2);
        assert_eq!(sock.registry.lookup(QMI_SVC_DMS), None);

        sock.registry.on_bye(3);
        assert_eq!(sock.registry.count(), 0);
    }

    #[test]
    fn offline_socket_and_poll_writable_return_ebadf() {
        let mut sock = QrtrSocket::new_offline();
        assert_eq!(sock.send_lookup(QMI_SVC_UIM, 0), Err(EBADF));
        assert_eq!(sock.discover_services(&[QMI_SVC_DMS, QMI_SVC_NAS]), Err(EBADF));
        assert_eq!(poll_fd(-1, 10), Err(EBADF));
        assert_eq!(poll_writable(-1, 10), Err(EBADF));

        let ep = QrtrEndpoint {
            service: QMI_SVC_UIM,
            instance: 0,
            node: 1,
            port: 2,
        };
        assert_eq!(sock.send_qmi(ep, &[0x00, 0x01]), Err(EBADF));
        let mut frame = [0u8; 7];
        assert_eq!(sock.send_qmi_frame(ep, &mut frame), Err(EBADF));
        let mut buf = [0u8; 64];
        assert_eq!(sock.recv_with_timeout(&mut buf, 10), Err(EBADF));
    }

    #[test]
    fn multi_client_wds_pool_isolates_slots_and_families() {
        let mut pool = QrtrClientPool::new_offline();
        assert!(pool.set_wds_slot(0, WdsClientPair::new_offline(0, 1)));
        assert!(pool.set_wds_slot(1, WdsClientPair::new_offline(1, 2)));
        assert!(!pool.set_wds_slot(2, WdsClientPair::new_offline(2, 3)));

        let ep = QrtrEndpoint {
            service: QMI_SVC_WDS,
            instance: 0,
            node: 3,
            port: 200,
        };
        pool.primary.registry.on_new_server(ep);
        if let Some(pair) = pool.wds_slots[0].as_mut() {
            pair.v4.registry.on_new_server(ep);
            pair.v6.registry.on_new_server(ep);
            pair.set_bound(WdsIpFamily::Ipv4, true);
            assert!(pair.is_bound(WdsIpFamily::Ipv4));
            assert!(!pair.is_bound(WdsIpFamily::Ipv6));
            assert_eq!(pair.socket(WdsIpFamily::Ipv4).fd(), -1);
            assert_eq!(pair.socket(WdsIpFamily::Ipv6).fd(), -1);
        } else {
            panic!("slot 0 missing");
        }

        assert!(pool.wds_socket_mut(0, WdsIpFamily::Ipv6).is_some());

        // SSR BYE clears registries and resets bound flags across all clients.
        pool.on_bye(3);
        assert_eq!(pool.primary.registry.count(), 0);
        let pair0 = pool.wds_slots[0].as_ref().unwrap();
        assert_eq!(pair0.v4.registry.count(), 0);
        assert_eq!(pair0.v6.registry.count(), 0);
        assert!(!pair0.is_bound(WdsIpFamily::Ipv4));
    }

    #[test]
    fn standard_qmi_service_ids_match_spec() {
        assert_eq!(QMI_SVC_WDS, 0x01);
        assert_eq!(QMI_SVC_DMS, 0x02);
        assert_eq!(QMI_SVC_NAS, 0x03);
        assert_eq!(QMI_SVC_WMS, 0x05);
        assert_eq!(QMI_SVC_VOICE, 0x09);
        assert_eq!(QMI_SVC_UIM, 0x0b);
        assert_eq!(QMI_SVC_PBM, 0x0c);
        assert_eq!(QMI_SVC_WDA, 0x1a);
        assert_eq!(QMI_SVC_PDC, 0x24);
        assert_eq!(QMI_SVC_DSD, 0x2a);
        assert_eq!(QMI_SVC_OTT, 0x45);
        assert!(is_core_modem_service(QMI_SVC_DMS));
        assert!(is_core_modem_service(QMI_SVC_NAS));
        assert!(is_core_modem_service(QMI_SVC_UIM));
        assert!(is_core_modem_service(QMI_SVC_WDS));
        assert!(is_core_modem_service(QMI_SVC_DSD));
        assert!(!is_core_modem_service(QMI_SVC_OTT));
    }

    #[test]
    fn poll_fds_u64_and_raw_fd_helpers_handle_offline_fds() {
        let fds = [-1i32; 48];
        assert_eq!(poll_fds_u64(&fds, 1), Ok(0));
        let ep = QrtrEndpoint {
            service: QMI_SVC_NAS,
            instance: 0,
            node: 1,
            port: 2,
        };
        assert_eq!(send_qmi_fd(-1, ep, &[0u8; 7]), Err(EBADF));
        let mut buf = [0u8; 32];
        assert_eq!(recv_fd_nonblocking(-1, &mut buf), Err(EBADF));
        assert_eq!(recv_fd_with_timeout(-1, &mut buf, 1), Err(EBADF));

        let mut sock = QrtrSocket::new_offline();
        sock.registry.on_new_server(ep);
        assert_eq!(sock.registry.count(), 1);
        sock.close_and_reset();
        assert_eq!(sock.fd(), -1);
        assert_eq!(sock.registry.count(), 0);
    }
}
