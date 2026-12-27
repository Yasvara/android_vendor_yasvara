// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Event-driven `epoll` + `eventfd` + joinable `pthread` worker for `libpdnotifier`.
//!
//! Replaces Qualcomm's detached `sleep(1)` polling reconnect thread and unsynchronized
//! global `.bss` ACK buffer with:
//! - Zero-polling `epoll_wait` over `(qrtr_fd, wake_eventfd)`
//! - Immediate stack-buffered async `SET_ACK (0x0023)` on every `STATE_UPDATED_IND (0x0022)`
//! - Event-driven `DEL_SERVER`/`BYE` -> `EVENT_PD_DOWN` -> `NEW_SERVER` -> re-register -> `EVENT_PD_UP`
//! - Clean synchronous `pthread_join` on `pd_notifier_deregister` / `pd_notifier_free` (zero UAF)

use alloc::sync::Arc;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};

use crate::common::neon;
use crate::common::qmi::{QmiHeader, QMI_CTL_IND, QMI_CTL_RESP};
use crate::common::qrtr::{
    QrtrCtrlPkt, QrtrErr, QrtrPeer, QrtrSocket, QRTR_PORT_CTRL, QRTR_TYPE_BYE,
    QRTR_TYPE_DEL_SERVER, QRTR_TYPE_NEW_SERVER,
};
use crate::common::runtime::{self, ANDROID_LOG_ERROR, ANDROID_LOG_INFO};
use crate::common::sys::{
    self, EpollEvent, OwnedFd, PthreadT, EFD_CLOEXEC, EFD_NONBLOCK, EINTR, EPOLLERR, EPOLLHUP,
    EPOLLIN, EPOLL_CLOEXEC, EPOLL_CTL_ADD,
};
use crate::pdnotifier::abi::{
    PdNotifierCb, EVENT_PD_DOWN, EVENT_PD_UNINITIALIZED, EVENT_PD_UP, PD_RPC_TIMEOUT_MS,
    QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01, QMI_SERVREG_NOTIF_SET_ACK_REQ_V01,
    QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01, SERVREG_NOTIF_IDL_VERSION, SERVREG_NOTIF_SERVICE_ID,
};
use crate::pdnotifier::client;

const LOG_TAG: &[u8] = b"pd-notifier\0";

const TOKEN_QRTR: u64 = 1;
const TOKEN_WAKE: u64 = 2;

pub struct WorkerShared {
    pub sock: QrtrSocket,
    pub epoll_fd: OwnedFd,
    pub wake_efd: OwnedFd,
    pub shutdown: AtomicBool,
    pub force_crash: AtomicBool,
    pub service_name: [u8; 64],
    pub service_name_len: usize,
    pub instance: u32,
    pub debug_enabled: bool,
    pub cb: PdNotifierCb,
    pub user_data: usize,
    pub peer_node: AtomicU32,
    pub peer_port: AtomicU32,
    pub peer_alive: AtomicBool,
    pub curr_state: AtomicI32,
    pub retry_timeout_ms: u32,
}

impl WorkerShared {
    #[inline]
    pub fn peer(&self) -> QrtrPeer {
        QrtrPeer {
            node: self.peer_node.load(Ordering::Acquire),
            port: self.peer_port.load(Ordering::Acquire),
        }
    }

    #[inline]
    pub fn wake(&self) {
        let one: u64 = 1;
        loop {
            let rc = unsafe {
                sys::write(
                    self.wake_efd.raw(),
                    (&one as *const u64).cast::<c_void>(),
                    core::mem::size_of::<u64>(),
                )
            };
            if rc < 0 && sys::last_errno() == EINTR {
                continue;
            }
            break;
        }
    }

    #[inline]
    fn drain_wake(&self) {
        let mut sink: u64 = 0;
        loop {
            let rc = unsafe {
                sys::read(
                    self.wake_efd.raw(),
                    (&mut sink as *mut u64).cast::<c_void>(),
                    core::mem::size_of::<u64>(),
                )
            };
            if rc > 0 {
                continue;
            }
            if rc < 0 && sys::last_errno() == EINTR {
                continue;
            }
            break;
        }
    }
}

pub struct WorkerSession {
    pub shared: Arc<WorkerShared>,
    tid: AtomicUsize,
}

impl WorkerSession {
    /// Creates `eventfd` + `epoll_create1` monitoring `(sock, wake_efd)` and spawns
    /// the joinable `pthread` worker thread.
    pub fn spawn(
        sock: QrtrSocket,
        peer: QrtrPeer,
        service_name: &[u8; 64],
        instance: u32,
        debug_enabled: bool,
        cb: PdNotifierCb,
        user_data: *mut c_void,
        initial_state: i32,
        retry_timeout_ms: u32,
    ) -> Option<Self> {
        let wake_raw = unsafe { sys::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
        let wake_efd = OwnedFd::from_raw(wake_raw)?;

        let ep_raw = unsafe { sys::epoll_create1(EPOLL_CLOEXEC) };
        let epoll_fd = OwnedFd::from_raw(ep_raw)?;

        let mut ev_qrtr = EpollEvent {
            events: EPOLLIN,
            data: TOKEN_QRTR,
        };
        if unsafe { sys::epoll_ctl(epoll_fd.raw(), EPOLL_CTL_ADD, sock.raw_fd(), &mut ev_qrtr) }
            != 0
        {
            return None;
        }

        let mut ev_wake = EpollEvent {
            events: EPOLLIN,
            data: TOKEN_WAKE,
        };
        if unsafe {
            sys::epoll_ctl(
                epoll_fd.raw(),
                EPOLL_CTL_ADD,
                wake_efd.raw(),
                &mut ev_wake,
            )
        } != 0
        {
            return None;
        }

        let slen = neon::strnlen_slice(service_name);
        let shared = Arc::new(WorkerShared {
            sock,
            epoll_fd,
            wake_efd,
            shutdown: AtomicBool::new(false),
            force_crash: AtomicBool::new(false),
            service_name: *service_name,
            service_name_len: slen,
            instance,
            debug_enabled,
            cb,
            user_data: user_data as usize,
            peer_node: AtomicU32::new(peer.node),
            peer_port: AtomicU32::new(peer.port),
            peer_alive: AtomicBool::new(true),
            curr_state: AtomicI32::new(initial_state),
            retry_timeout_ms: if retry_timeout_ms == 0 {
                PD_RPC_TIMEOUT_MS
            } else {
                retry_timeout_ms
            },
        });

        let arg = Arc::into_raw(Arc::clone(&shared)) as *mut c_void;
        let mut tid: PthreadT = 0;
        let rc = unsafe { sys::pthread_create(&mut tid, ptr::null(), worker_thread_main, arg) };
        if rc != 0 {
            unsafe {
                drop(Arc::from_raw(arg as *const WorkerShared));
            }
            return None;
        }

        Some(Self {
            shared,
            tid: AtomicUsize::new(tid),
        })
    }

    /// Triggers crash recovery on the active worker via `eventfd` (used by `root_pd_crash_handler`).
    #[inline]
    pub fn trigger_crash_recovery(&self) {
        self.shared.force_crash.store(true, Ordering::Release);
        self.shared.wake();
    }

    /// Signals shutdown via `eventfd` and synchronously joins the worker thread
    /// (or detaches if invoked from inside the worker's own callback thread).
    /// Returns `true` if the worker was synchronously joined (caller has exclusive socket ownership).
    pub fn stop_and_join(&self) -> bool {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.wake();

        let tid = self.tid.swap(0, Ordering::AcqRel);
        if tid == 0 {
            return true;
        }
        unsafe {
            if sys::pthread_equal(sys::pthread_self(), tid) != 0 {
                let _ = sys::pthread_detach(tid);
                false
            } else {
                let _ = sys::pthread_join(tid, ptr::null_mut());
                true
            }
        }
    }
}

impl Drop for WorkerSession {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

enum LinkState {
    Connected {
        peer: QrtrPeer,
    },
    Reconnecting {
        pending_peer: Option<QrtrPeer>,
        awaiting_txn: Option<(u16, u64)>,
    },
}

fn enter_reconnecting(shared: &WorkerShared, state: &mut LinkState) {
    if matches!(*state, LinkState::Reconnecting { .. }) {
        return;
    }
    shared.peer_alive.store(false, Ordering::Release);
    shared.curr_state.store(EVENT_PD_DOWN, Ordering::Release);
    *state = LinkState::Reconnecting {
        pending_peer: None,
        awaiting_txn: None,
    };
    if !shared.shutdown.load(Ordering::Acquire) {
        unsafe {
            (shared.cb)(shared.user_data as *mut c_void, EVENT_PD_DOWN);
        }
    }
}

fn send_reconnect_register(shared: &WorkerShared, peer: QrtrPeer) -> (u16, u64) {
    let txn_id = client::next_txn_id();
    let mut req_buf = [0u8; 128];
    if let Some(len) = client::encode_register_listener_req(
        &mut req_buf,
        txn_id,
        1,
        &shared.service_name[..shared.service_name_len],
    ) {
        let _ = shared.sock.send_to(peer.node, peer.port, &req_buf[..len], true);
    }
    let deadline = sys::monotonic_now_ms().saturating_add(shared.retry_timeout_ms as u64);
    (txn_id, deadline)
}

extern "C" fn worker_thread_main(arg: *mut c_void) -> *mut c_void {
    let shared = unsafe { Arc::from_raw(arg as *const WorkerShared) };
    let mut state = LinkState::Connected {
        peer: shared.peer(),
    };
    let mut events = [EpollEvent::default(); 4];
    let mut rx_buf = [0u8; 512];

    while !shared.shutdown.load(Ordering::Acquire) {
        let timeout_ms: i32 = match state {
            LinkState::Connected { .. } => -1,
            LinkState::Reconnecting {
                awaiting_txn: None, ..
            } => -1,
            LinkState::Reconnecting {
                awaiting_txn: Some((_, deadline)),
                ..
            } => {
                let now = sys::monotonic_now_ms();
                if now >= deadline {
                    0
                } else {
                    let rem = deadline - now;
                    if rem > i32::MAX as u64 {
                        i32::MAX
                    } else {
                        rem as i32
                    }
                }
            }
        };

        let nfds = unsafe {
            sys::epoll_wait(
                shared.epoll_fd.raw(),
                events.as_mut_ptr(),
                events.len() as i32,
                timeout_ms,
            )
        };
        if nfds < 0 {
            if sys::last_errno() == EINTR {
                continue;
            }
            break;
        }

        let mut socket_fatal = false;

        for ev in events.iter().take(nfds as usize) {
            let ev_data = ev.data;
            let ev_mask = ev.events;

            if ev_data == TOKEN_WAKE {
                shared.drain_wake();
                if shared.shutdown.load(Ordering::Acquire) {
                    break;
                }
                if shared.force_crash.swap(false, Ordering::AcqRel) {
                    enter_reconnecting(&shared, &mut state);
                }
            } else if ev_data == TOKEN_QRTR {
                if (ev_mask & (EPOLLERR | EPOLLHUP)) != 0 && (ev_mask & EPOLLIN) == 0 {
                    socket_fatal = true;
                    break;
                }

                loop {
                    if shared.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    match shared.sock.recv_from_nonblock(&mut rx_buf) {
                        Ok((n, src)) => {
                            handle_packet(&shared, &mut state, src, &rx_buf[..n]);
                        }
                        Err(QrtrErr::WouldBlock) => break,
                        Err(_) => {
                            socket_fatal = true;
                            break;
                        }
                    }
                }
            }
        }

        if shared.shutdown.load(Ordering::Acquire) || socket_fatal {
            break;
        }

        // Handle reconnect registration retry timeout if remote root PD did not answer yet.
        if let LinkState::Reconnecting {
            pending_peer: Some(peer),
            awaiting_txn: Some((_, deadline)),
        } = state
        {
            if sys::monotonic_now_ms() >= deadline {
                if shared.debug_enabled {
                    runtime::log_write(
                        ANDROID_LOG_ERROR,
                        LOG_TAG,
                        b"root_pd_crash_cleanup: re-register timed out, retrying\0",
                    );
                }
                let next = send_reconnect_register(&shared, peer);
                state = LinkState::Reconnecting {
                    pending_peer: Some(peer),
                    awaiting_txn: Some(next),
                };
            }
        }
    }

    ptr::null_mut()
}

fn handle_packet(shared: &WorkerShared, state: &mut LinkState, src: QrtrPeer, pkt_bytes: &[u8]) {
    if src.port == QRTR_PORT_CTRL {
        let Some(ctrl) = QrtrCtrlPkt::from_le_bytes(pkt_bytes) else {
            return;
        };
        match ctrl.cmd {
            QRTR_TYPE_DEL_SERVER => {
                let matched = match *state {
                    LinkState::Connected { peer } => {
                        ctrl.node == peer.node
                            && ctrl.port == peer.port
                            && (ctrl.service == 0 || ctrl.service == SERVREG_NOTIF_SERVICE_ID)
                    }
                    LinkState::Reconnecting {
                        pending_peer: Some(peer),
                        ..
                    } => ctrl.node == peer.node && ctrl.port == peer.port,
                    _ => false,
                };
                if matched {
                    enter_reconnecting(shared, state);
                    if let LinkState::Reconnecting {
                        pending_peer,
                        awaiting_txn,
                    } = state
                    {
                        *pending_peer = None;
                        *awaiting_txn = None;
                    }
                }
            }
            QRTR_TYPE_BYE => {
                let matched = match *state {
                    LinkState::Connected { peer } => ctrl.service == peer.node,
                    LinkState::Reconnecting {
                        pending_peer: Some(peer),
                        ..
                    } => ctrl.service == peer.node,
                    _ => false,
                };
                if matched {
                    enter_reconnecting(shared, state);
                    if let LinkState::Reconnecting {
                        pending_peer,
                        awaiting_txn,
                    } = state
                    {
                        *pending_peer = None;
                        *awaiting_txn = None;
                    }
                }
            }
            QRTR_TYPE_NEW_SERVER => {
                if ctrl.is_lookup_terminator() {
                    return;
                }
                if !ctrl.matches_service(
                    SERVREG_NOTIF_SERVICE_ID,
                    SERVREG_NOTIF_IDL_VERSION,
                    Some(shared.instance),
                ) {
                    return;
                }
                if matches!(*state, LinkState::Reconnecting { .. }) {
                    let new_peer = QrtrPeer {
                        node: ctrl.node,
                        port: ctrl.port,
                    };
                    let txn_info = send_reconnect_register(shared, new_peer);
                    *state = LinkState::Reconnecting {
                        pending_peer: Some(new_peer),
                        awaiting_txn: Some(txn_info),
                    };
                }
            }
            _ => {}
        }
        return;
    }

    let Some((hdr, payload)) = QmiHeader::decode(pkt_bytes) else {
        return;
    };

    match (hdr.ctl_flag, hdr.msg_id) {
        (QMI_CTL_IND, QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01) => {
            let LinkState::Connected { peer } = *state else {
                return;
            };
            if src != peer || shared.shutdown.load(Ordering::Acquire) {
                return;
            }
            let Some(ind) = client::decode_state_updated_ind_payload(payload) else {
                if shared.debug_enabled {
                    runtime::log_write(
                        ANDROID_LOG_ERROR,
                        LOG_TAG,
                        b"Failed to decode state change indication\0",
                    );
                }
                return;
            };

            shared.curr_state.store(ind.curr_state, Ordering::Release);
            unsafe {
                (shared.cb)(shared.user_data as *mut c_void, ind.curr_state);
            }

            // Mandatory async (non-blocking) SET_ACK (0x0023) using stack buffer.
            if client::send_set_ack_async(
                &shared.sock,
                peer,
                &ind.service_name[..ind.service_name_len],
                ind.transaction_id,
            )
            .is_err()
                && shared.debug_enabled
            {
                runtime::log_write(ANDROID_LOG_ERROR, LOG_TAG, b"cb ack failed\0");
            }
        }
        (QMI_CTL_RESP, QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01) => {
            let LinkState::Reconnecting {
                pending_peer: Some(peer),
                awaiting_txn: Some((expected_txn, _)),
            } = *state
            else {
                return;
            };
            if src != peer || hdr.txn_id != expected_txn {
                return;
            }
            let Some(resp) = client::decode_state_resp_payload(payload) else {
                return;
            };
            let new_state = resp.curr_state.unwrap_or(EVENT_PD_UNINITIALIZED);
            shared.peer_node.store(peer.node, Ordering::Release);
            shared.peer_port.store(peer.port, Ordering::Release);
            shared.peer_alive.store(true, Ordering::Release);
            shared.curr_state.store(new_state, Ordering::Release);
            *state = LinkState::Connected { peer };

            if shared.debug_enabled {
                runtime::log_write(
                    ANDROID_LOG_INFO,
                    LOG_TAG,
                    b"root_pd_crash_cleanup: Successfully re-registered with root pd\0",
                );
            }
            if new_state == EVENT_PD_UP && !shared.shutdown.load(Ordering::Acquire) {
                unsafe {
                    (shared.cb)(shared.user_data as *mut c_void, EVENT_PD_UP);
                }
            }
        }
        (QMI_CTL_RESP, QMI_SERVREG_NOTIF_SET_ACK_REQ_V01) => {
            // Async SET_ACK response cleanly drained.
        }
        _ => {}
    }
}
