// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Clean-room `QRTRClientService` registry, direct `AF_QIPCRTR` event loop,
//! predicated RPC condvar state machine, and clean `pthread_join` teardown.
//!
//! Fixes all 5 proprietary Qualcomm `libqrtrclient.so` defects:
//! 1. Proper `pthread_join` (never detach-then-join)
//! 2. Single RAII mutex discipline (zero double-unlock or unlocked `rsp_buf` read)
//! 3. Predicated `WaitState` (`Idle`/`Waiting`/`GotResponse`/`ServerExited`/`ShuttingDown`)
//!    with `-ENODEV` return when server exits mid-RPC
//! 4. Thread-safe global `ServiceRegistry` with 128-bit NEON `(id, ver, inst, 0)` keys
//! 5. Reusable 16-byte-aligned 4096 B `ResponseSlab` scrubbed & freed on drop (zero leak)

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::{c_int, c_void};
use core::mem;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::abi::{
    decode_ctrl_pkt, pack_ctrl_pkt, pack_u32_pair, QrtrCallbackOps, QrtrConfig, SockaddrQrtr,
    AF_QIPCRTR, EAGAIN, EINTR, EINVAL, ENODEV, POLLERR, POLLIN, QRTR_CTRL_PKT_SIZE,
    QRTR_MAX_RSP_SIZE, QRTR_PORT_CTRL, QRTR_TYPE_DEL_LOOKUP, QRTR_TYPE_DEL_SERVER,
    QRTR_TYPE_NEW_LOOKUP, QRTR_TYPE_NEW_SERVER, SOCK_DGRAM, SOL_SOCKET, SO_RCVTIMEO,
};
use crate::neon::{CallbackEntry, CallbackTable, ResponseSlab, ServiceKey};
use crate::sync::{
    get_errno, join_thread_cleanly, spawn_joinable_thread, EventFd, Mutex, PthreadT, RawCond,
    RawMutex, RawMutexGuard, StaticMutex,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[repr(C, align(16))]
struct AlignedRxBuf {
    bytes: [u8; QRTR_MAX_RSP_SIZE + 16],
}

mod sys {
    use super::PollFd;
    use core::ffi::{c_int, c_void};

    extern "C" {
        pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        pub fn setsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        pub fn getsockname(sockfd: c_int, addr: *mut c_void, addrlen: *mut u32) -> c_int;
        pub fn sendto(
            sockfd: c_int,
            buf: *const c_void,
            len: usize,
            flags: c_int,
            dest_addr: *const c_void,
            addrlen: u32,
        ) -> isize;
        pub fn recvfrom(
            sockfd: c_int,
            buf: *mut c_void,
            len: usize,
            flags: c_int,
            src_addr: *mut c_void,
            addrlen: *mut u32,
        ) -> isize;
        pub fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
        pub fn close(fd: c_int) -> c_int;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitState {
    Idle,
    Waiting,
    GotResponse,
    ServerExited,
    ShuttingDown,
}

struct ServiceState {
    server_ready: bool,
    server_node: u32,
    server_port: u32,
    wait_state: WaitState,
    rsp_slab: ResponseSlab,
}

impl ServiceState {
    const fn new() -> Self {
        Self {
            server_ready: false,
            server_node: u32::MAX,
            server_port: u32::MAX,
            wait_state: WaitState::Idle,
            rsp_slab: ResponseSlab::new(),
        }
    }
}

pub struct ServiceCore {
    key: ServiceKey,
    config: QrtrConfig,
    qrtr_fd: c_int,
    local_sq: SockaddrQrtr,
    exit_fd: EventFd,
    running: AtomicBool,
    sender_lock: Mutex<()>,
    state_lock: RawMutex,
    state_cond: RawCond,
    state: UnsafeCell<ServiceState>,
    callbacks: Mutex<CallbackTable>,
    thread: Mutex<Option<PthreadT>>,
    #[cfg(test)]
    mock_transport: bool,
}

// SAFETY: All interior state is synchronized via `sender_lock`, `state_lock`,
// `callbacks`, `thread`, and `running` atomic.
unsafe impl Send for ServiceCore {}
unsafe impl Sync for ServiceCore {}

impl ServiceCore {
    /// Opens a direct `AF_QIPCRTR` socket, registers `NEW_LOOKUP`, creates `eventfd`,
    /// and starts the joinable event loop thread.
    pub fn start_qrtr(config: QrtrConfig) -> Result<Arc<Self>, c_int> {
        let fd = unsafe { sys::socket(AF_QIPCRTR, SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(-EINVAL);
        }

        let tv = Timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        if unsafe {
            sys::setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&tv as *const Timeval).cast::<c_void>(),
                mem::size_of::<Timeval>() as u32,
            )
        } != 0
        {
            unsafe {
                let _ = sys::close(fd);
            }
            return Err(-EINVAL);
        }

        let mut local_sq = SockaddrQrtr::default();
        let mut sl = mem::size_of::<SockaddrQrtr>() as u32;
        if unsafe {
            sys::getsockname(
                fd,
                (&mut local_sq as *mut SockaddrQrtr).cast::<c_void>(),
                &mut sl,
            )
        } != 0
            || local_sq.sq_family != AF_QIPCRTR as u16
            || sl != mem::size_of::<SockaddrQrtr>() as u32
        {
            unsafe {
                let _ = sys::close(fd);
            }
            return Err(-EINVAL);
        }

        // Send QRTR_TYPE_NEW_LOOKUP (node = 0, port = 0) to local QRTR_PORT_CTRL.
        let lookup_pkt = pack_ctrl_pkt(
            QRTR_TYPE_NEW_LOOKUP,
            config.server_id as u32,
            config.server_version as u32,
            config.server_instance as u32,
            0,
            0,
        );
        let ctrl_addr = SockaddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: local_sq.sq_node,
            sq_port: QRTR_PORT_CTRL,
        };
        let sent = unsafe {
            sys::sendto(
                fd,
                lookup_pkt.as_ptr().cast::<c_void>(),
                QRTR_CTRL_PKT_SIZE,
                0,
                (&ctrl_addr as *const SockaddrQrtr).cast::<c_void>(),
                mem::size_of::<SockaddrQrtr>() as u32,
            )
        };
        if sent < 0 {
            unsafe {
                let _ = sys::close(fd);
            }
            return Err(-1);
        }

        let Some(exit_fd) = EventFd::new() else {
            unsafe {
                let _ = sys::close(fd);
            }
            return Err(-EINVAL);
        };

        let svc = Arc::new(Self {
            key: ServiceKey::from_config(&config),
            config,
            qrtr_fd: fd,
            local_sq,
            exit_fd,
            running: AtomicBool::new(true),
            sender_lock: Mutex::new(()),
            state_lock: RawMutex::new_static(),
            state_cond: RawCond::new(),
            state: UnsafeCell::new(ServiceState::new()),
            callbacks: Mutex::new(CallbackTable::new()),
            thread: Mutex::new(None),
            #[cfg(test)]
            mock_transport: false,
        });
        svc.state_lock.init();

        svc.spawn_event_thread()?;
        Ok(svc)
    }

    /// Host-test constructor backed by an `AF_UNIX` `SOCK_DGRAM` socket fd where each
    /// datagram carries a 12-byte `SockaddrQrtr` prefix followed by the payload.
    #[cfg(test)]
    pub fn start_mock_fd(config: QrtrConfig, sock_fd: c_int) -> Result<Arc<Self>, c_int> {
        let Some(exit_fd) = EventFd::new() else {
            return Err(-EINVAL);
        };
        let svc = Arc::new(Self {
            key: ServiceKey::from_config(&config),
            config,
            qrtr_fd: sock_fd,
            local_sq: SockaddrQrtr {
                sq_family: AF_QIPCRTR as u16,
                sq_node: 1,
                sq_port: 100,
            },
            exit_fd,
            running: AtomicBool::new(true),
            sender_lock: Mutex::new(()),
            state_lock: RawMutex::new_static(),
            state_cond: RawCond::new(),
            state: UnsafeCell::new(ServiceState::new()),
            callbacks: Mutex::new(CallbackTable::new()),
            thread: Mutex::new(None),
            mock_transport: true,
        });
        svc.state_lock.init();
        svc.spawn_event_thread()?;
        Ok(svc)
    }

    fn spawn_event_thread(self: &Arc<Self>) -> Result<(), c_int> {
        let raw_arg = Arc::into_raw(Arc::clone(self)) as *mut c_void;
        match unsafe { spawn_joinable_thread(event_thread_trampoline, raw_arg) } {
            Some(tid) => {
                *self.thread.lock() = Some(tid);
                Ok(())
            }
            None => {
                self.running.store(false, Ordering::Release);
                unsafe {
                    drop(Arc::from_raw(raw_arg as *const Self));
                }
                Err(-EINVAL)
            }
        }
    }

    #[inline]
    pub fn key(&self) -> ServiceKey {
        self.key
    }

    pub fn register_callback(&self, client_id: u32, entry: CallbackEntry) {
        self.callbacks.lock().register(client_id, entry);
    }

    /// Unregisters `client_id` and returns `true` when zero clients remain.
    pub fn unregister_callback(&self, client_id: u32) -> bool {
        let mut guard = self.callbacks.lock();
        guard.unregister(client_id);
        guard.is_empty()
    }

    /// Stops the event loop cleanly via `eventfd` + `pthread_join`, waking any waiter
    /// and issuing `DEL_LOOKUP` on real `AF_QIPCRTR` sockets.
    pub fn stop(&self) {
        let was_running = self.running.swap(false, Ordering::AcqRel);
        if was_running {
            self.exit_fd.signal();
        }

        // Wake any blocked SendCommand waiter immediately.
        {
            let _guard = RawMutexGuard::lock(&self.state_lock);
            let st = unsafe { &mut *self.state.get() };
            if st.wait_state == WaitState::Waiting {
                st.wait_state = WaitState::ShuttingDown;
                self.state_cond.broadcast();
            }
        }

        let tid = self.thread.lock().take();
        if let Some(tid) = tid {
            join_thread_cleanly(tid);
        }

        // Issue DEL_LOOKUP with own (sq_node, sq_port) before Drop closes qrtr_fd.
        #[cfg(test)]
        let send_del_lookup = !self.mock_transport && was_running && self.qrtr_fd >= 0;
        #[cfg(not(test))]
        let send_del_lookup = was_running && self.qrtr_fd >= 0;

        if send_del_lookup {
            let del_pkt = pack_ctrl_pkt(
                QRTR_TYPE_DEL_LOOKUP,
                self.config.server_id as u32,
                self.config.server_version as u32,
                self.config.server_instance as u32,
                self.local_sq.sq_node,
                self.local_sq.sq_port,
            );
            let ctrl_addr = SockaddrQrtr {
                sq_family: AF_QIPCRTR as u16,
                sq_node: self.local_sq.sq_node,
                sq_port: QRTR_PORT_CTRL,
            };
            unsafe {
                let _ = sys::sendto(
                    self.qrtr_fd,
                    del_pkt.as_ptr().cast::<c_void>(),
                    QRTR_CTRL_PKT_SIZE,
                    0,
                    (&ctrl_addr as *const SockaddrQrtr).cast::<c_void>(),
                    mem::size_of::<SockaddrQrtr>() as u32,
                );
            }
        }
    }

    /// Synchronous RPC matching `QRTRClientService::SendCommand` with all stock races fixed.
    pub fn send_command(&self, client_id: u32, cmd: *const u8, cmd_size: usize) -> c_int {
        if cmd.is_null() && cmd_size > 0 {
            return -EINVAL;
        }

        let _sender_guard = self.sender_lock.lock();

        // Phase 1: Verify server ready & arm WaitState::Waiting BEFORE sendto (no lost-wakeup!).
        let (target_node, target_port) = {
            let _guard = RawMutexGuard::lock(&self.state_lock);
            let st = unsafe { &mut *self.state.get() };
            if !st.server_ready || !self.running.load(Ordering::Acquire) {
                return -ENODEV;
            }
            st.wait_state = WaitState::Waiting;
            (st.server_node, st.server_port)
        };

        // Phase 2: Transmit payload over AF_QIPCRTR (or mock fd in host tests).
        let sent = self.send_raw(target_node, target_port, cmd, cmd_size);
        if sent < 0 {
            let _guard = RawMutexGuard::lock(&self.state_lock);
            let st = unsafe { &mut *self.state.get() };
            if st.wait_state == WaitState::Waiting {
                st.wait_state = WaitState::Idle;
            }
            return -1;
        }

        // Phase 3: Predicated condvar wait + NEON128 copy out under single RAII lock.
        let mut local_slab = ResponseSlab::new();
        let wait_result = {
            let mut guard = RawMutexGuard::lock(&self.state_lock);
            loop {
                let st = unsafe { &mut *self.state.get() };
                match st.wait_state {
                    WaitState::Waiting => {
                        guard.wait(&self.state_cond);
                    }
                    WaitState::GotResponse => {
                        local_slab.copy_from_bytes(st.rsp_slab.as_slice());
                        st.wait_state = WaitState::Idle;
                        break Ok(());
                    }
                    WaitState::ServerExited | WaitState::ShuttingDown | WaitState::Idle => {
                        st.wait_state = WaitState::Idle;
                        break Err(-ENODEV);
                    }
                }
            }
        };

        if let Err(err) = wait_result {
            return err;
        }

        // Phase 4: 4-wide NEON128 SoA callback lookup, then invoke OnResponse unlocked.
        let cb = self.callbacks.lock().lookup(client_id);
        match cb {
            Some(entry) => {
                (entry.ops.on_response)(
                    entry.ctx,
                    local_slab.as_mut_ptr().cast::<c_void>(),
                    local_slab.len(),
                )
            }
            None => -ENODEV,
        }
    }

    fn send_raw(&self, node: u32, port: u32, data: *const u8, len: usize) -> isize {
        #[cfg(test)]
        if self.mock_transport {
            let mut frame = Vec::with_capacity(mem::size_of::<SockaddrQrtr>() + len);
            let sq = SockaddrQrtr {
                sq_family: AF_QIPCRTR as u16,
                sq_node: node,
                sq_port: port,
            };
            let sq_bytes = unsafe {
                core::slice::from_raw_parts(
                    (&sq as *const SockaddrQrtr).cast::<u8>(),
                    mem::size_of::<SockaddrQrtr>(),
                )
            };
            frame.extend_from_slice(sq_bytes);
            if len > 0 {
                let payload = unsafe { core::slice::from_raw_parts(data, len) };
                frame.extend_from_slice(payload);
            }
            return unsafe {
                sys::sendto(
                    self.qrtr_fd,
                    frame.as_ptr().cast::<c_void>(),
                    frame.len(),
                    0,
                    core::ptr::null(),
                    0,
                )
            };
        }

        let sq = SockaddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: node,
            sq_port: port,
        };
        unsafe {
            sys::sendto(
                self.qrtr_fd,
                data.cast::<c_void>(),
                len,
                0,
                (&sq as *const SockaddrQrtr).cast::<c_void>(),
                mem::size_of::<SockaddrQrtr>() as u32,
            )
        }
    }

    fn event_loop(&self) {
        let mut rx = AlignedRxBuf {
            bytes: [0u8; QRTR_MAX_RSP_SIZE + 16],
        };
        let mut pfds = [
            PollFd {
                fd: self.qrtr_fd,
                events: POLLIN | POLLERR,
                revents: 0,
            },
            PollFd {
                fd: self.exit_fd.raw_fd(),
                events: POLLIN,
                revents: 0,
            },
        ];

        while self.running.load(Ordering::Acquire) {
            pfds[0].revents = 0;
            pfds[1].revents = 0;

            let prc = unsafe { sys::poll(pfds.as_mut_ptr(), pfds.len(), -1) };
            if prc < 0 {
                if get_errno() == EINTR {
                    continue;
                }
                break;
            }

            if pfds[1].revents != 0 {
                self.exit_fd.drain();
                if !self.running.load(Ordering::Acquire) {
                    break;
                }
            }

            if (pfds[0].revents & (POLLIN | POLLERR)) == 0 {
                continue;
            }

            #[cfg(test)]
            if self.mock_transport {
                let n = unsafe {
                    sys::recvfrom(
                        self.qrtr_fd,
                        rx.bytes.as_mut_ptr().cast::<c_void>(),
                        rx.bytes.len(),
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    let e = get_errno();
                    if e == EINTR || e == EAGAIN {
                        continue;
                    }
                    break;
                }
                let n = n as usize;
                let hdr_sz = mem::size_of::<SockaddrQrtr>();
                if n < hdr_sz {
                    continue;
                }
                let sq = unsafe { core::ptr::read_unaligned(rx.bytes.as_ptr() as *const SockaddrQrtr) };
                self.handle_packet(&rx.bytes[hdr_sz..n], &sq);
                continue;
            }

            let mut sq = SockaddrQrtr::default();
            let mut sl = mem::size_of::<SockaddrQrtr>() as u32;
            let n = unsafe {
                sys::recvfrom(
                    self.qrtr_fd,
                    rx.bytes.as_mut_ptr().cast::<c_void>(),
                    QRTR_MAX_RSP_SIZE,
                    0,
                    (&mut sq as *mut SockaddrQrtr).cast::<c_void>(),
                    &mut sl,
                )
            };
            if n < 0 {
                let e = get_errno();
                if e == EINTR || e == EAGAIN {
                    continue;
                }
                break;
            }
            self.handle_packet(&rx.bytes[..n as usize], &sq);
        }

        // Ensure no waiter stays blocked if the event thread exits unexpectedly.
        let _guard = RawMutexGuard::lock(&self.state_lock);
        let st = unsafe { &mut *self.state.get() };
        if st.wait_state == WaitState::Waiting {
            st.wait_state = WaitState::ShuttingDown;
            self.state_cond.broadcast();
        }
    }

    fn handle_packet(&self, data: &[u8], sq: &SockaddrQrtr) {
        if sq.sq_port != QRTR_PORT_CTRL {
            let incoming = pack_u32_pair(sq.sq_node, sq.sq_port);
            let _guard = RawMutexGuard::lock(&self.state_lock);
            let st = unsafe { &mut *self.state.get() };
            let expected = pack_u32_pair(st.server_node, st.server_port);
            if st.server_ready && incoming == expected {
                st.rsp_slab.copy_from_bytes(data);
                if st.wait_state == WaitState::Waiting {
                    st.wait_state = WaitState::GotResponse;
                    self.state_cond.broadcast();
                }
            }
            return;
        }

        let Some(ctrl) = decode_ctrl_pkt(data) else {
            return;
        };

        let want = pack_u32_pair(
            self.config.server_id as u32,
            self.config.server_version as u32,
        );
        let got = pack_u32_pair(ctrl.service, ctrl.version);

        match ctrl.cmd {
            QRTR_TYPE_NEW_SERVER => {
                // Lookup-complete terminator sentinel (node == 0, port == 0).
                if ctrl.node == 0 && ctrl.port == 0 {
                    return;
                }
                if got != want {
                    return;
                }
                {
                    let _guard = RawMutexGuard::lock(&self.state_lock);
                    let st = unsafe { &mut *self.state.get() };
                    st.server_ready = true;
                    st.server_node = ctrl.node;
                    st.server_port = ctrl.port;
                }
                let snapshot = self.callbacks.lock().snapshot();
                for entry in snapshot {
                    (entry.ops.on_server_ready)(entry.ctx);
                }
            }
            QRTR_TYPE_DEL_SERVER => {
                if got != want {
                    return;
                }
                {
                    let _guard = RawMutexGuard::lock(&self.state_lock);
                    let st = unsafe { &mut *self.state.get() };
                    st.server_ready = false;
                    st.server_node = u32::MAX;
                    st.server_port = u32::MAX;
                    if st.wait_state == WaitState::Waiting {
                        st.wait_state = WaitState::ServerExited;
                        self.state_cond.broadcast();
                    }
                }
                let snapshot = self.callbacks.lock().snapshot();
                for entry in snapshot {
                    (entry.ops.on_server_exit)(entry.ctx);
                }
            }
            _ => {}
        }
    }
}

impl Drop for ServiceCore {
    fn drop(&mut self) {
        self.stop();
        if self.qrtr_fd >= 0 {
            unsafe {
                let _ = sys::close(self.qrtr_fd);
            }
            self.qrtr_fd = -1;
        }
        self.state_lock.destroy();
    }
}

extern "C" fn event_thread_trampoline(arg: *mut c_void) -> *mut c_void {
    let svc = unsafe { Arc::from_raw(arg as *const ServiceCore) };
    svc.event_loop();
    core::ptr::null_mut()
}

// ============================================================================
// Thread-Safe Global Service Registry (128-bit NEON ServiceKey Lookup)
// ============================================================================

struct RegistryEntry {
    key: ServiceKey,
    service: Arc<ServiceCore>,
}

pub struct ServiceRegistry {
    entries: Vec<RegistryEntry>,
}

impl ServiceRegistry {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn find(&self, key: ServiceKey) -> Option<Arc<ServiceCore>> {
        for entry in &self.entries {
            if entry.key == key {
                return Some(Arc::clone(&entry.service));
            }
        }
        None
    }

    pub fn insert(&mut self, key: ServiceKey, service: Arc<ServiceCore>) {
        for entry in &mut self.entries {
            if entry.key == key {
                entry.service = service;
                return;
            }
        }
        self.entries.push(RegistryEntry { key, service });
    }

    pub fn remove_if_ptr_eq(&mut self, key: ServiceKey, target: &Arc<ServiceCore>) -> Option<Arc<ServiceCore>> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.key == key && Arc::ptr_eq(&e.service, target))?;
        Some(self.entries.swap_remove(pos).service)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

static REGISTRY: StaticMutex<ServiceRegistry> = StaticMutex::new(ServiceRegistry::new());
static NEXT_CLIENT_ID: AtomicU32 = AtomicU32::new(1);

pub struct ClientHandle {
    service: Arc<ServiceCore>,
    client_id: u32,
}

impl ClientHandle {
    #[inline]
    pub fn send_command(&self, cmd: *const u8, cmd_size: usize) -> c_int {
        self.service.send_command(self.client_id, cmd, cmd_size)
    }

    #[cfg(test)]
    pub fn from_service(service: Arc<ServiceCore>, cb_ctx: *mut c_void, cb_ops: QrtrCallbackOps) -> Self {
        let client_id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
        service.register_callback(client_id, CallbackEntry { ctx: cb_ctx, ops: cb_ops });
        Self { service, client_id }
    }

    #[cfg(test)]
    pub fn client_id(&self) -> u32 {
        self.client_id
    }
}

pub fn create_client(
    config: QrtrConfig,
    cb_ctx: *mut c_void,
    cb_ops: QrtrCallbackOps,
) -> Result<Box<ClientHandle>, c_int> {
    let key = ServiceKey::from_config(&config);
    let client_id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);

    let service = {
        let mut reg = REGISTRY.lock();
        let svc = match reg.find(key) {
            Some(existing) => existing,
            None => {
                let created = ServiceCore::start_qrtr(config)?;
                reg.insert(key, Arc::clone(&created));
                created
            }
        };
        svc.register_callback(
            client_id,
            CallbackEntry {
                ctx: cb_ctx,
                ops: cb_ops,
            },
        );
        svc
    };

    Ok(Box::new(ClientHandle { service, client_id }))
}

pub fn destroy_client(handle: Box<ClientHandle>) {
    let key = handle.service.key();
    let to_stop = {
        let mut reg = REGISTRY.lock();
        let is_empty = handle.service.unregister_callback(handle.client_id);
        if is_empty {
            reg.remove_if_ptr_eq(key, &handle.service)
        } else {
            None
        }
    };

    // Stop event thread & join outside REGISTRY lock to avoid any lock inversion.
    if let Some(svc) = to_stop {
        svc.stop();
    }
    drop(handle);
}
