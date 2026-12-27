// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! C ABI FFI implementations for `libpdnotifier.so` (bound by `cpp/pdnotifier_shim.c`).

use alloc::boxed::Box;
use core::ffi::{c_char, c_int, c_uint, c_void};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use crate::common::neon;
use crate::common::qmi::{QmiHeader, QMI_CTL_IND};
use crate::common::qrtr::{QrtrPeer, QrtrSocket};
use crate::common::runtime::{self, ANDROID_LOG_ERROR};
use crate::common::sys::{self, PthreadMutex};
use crate::pdnotifier::abi::{
    PdNotifierCb, PdNotifierHandle, EVENT_PD_DOWN, EVENT_PD_UNINITIALIZED,
    PD_NOTIFIER_ERR_ARG_INVALID, PD_NOTIFIER_ERR_QMI_FAILURE, PD_NOTIFIER_SUCCESS,
    PD_RPC_TIMEOUT_MS, QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01, SERVREG_NOTIF_IDL_VERSION,
    SERVREG_NOTIF_SERVICE_ID,
};
use crate::pdnotifier::client;
use crate::pdnotifier::worker::WorkerSession;

const LOG_TAG: &[u8] = b"pd-notifier\0";

static G_DEBUG_ENABLED: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn debug_enabled() -> bool {
    G_DEBUG_ENABLED.load(Ordering::Relaxed)
}

struct MutexGuard<'a>(&'a PthreadMutex);

impl<'a> MutexGuard<'a> {
    #[inline]
    unsafe fn lock(m: &'a PthreadMutex) -> Self {
        let _ = m.lock();
        Self(m)
    }
}

impl Drop for MutexGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            let _ = self.0.unlock();
        }
    }
}

#[no_mangle]
pub extern "C" fn yasvara_pd_notifier_enabled() -> c_int {
    1
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_pd_notifier_alloc(
    service_name: *const c_char,
    client_name: *const c_char,
    instance: u32,
    cb: Option<PdNotifierCb>,
    user_data: *mut c_void,
) -> *mut PdNotifierHandle {
    let dbg = runtime::read_pd_debug_property();
    if dbg {
        G_DEBUG_ENABLED.store(true, Ordering::Relaxed);
    }

    if service_name.is_null() || client_name.is_null() {
        if dbg || debug_enabled() {
            runtime::log_write(
                ANDROID_LOG_ERROR,
                LOG_TAG,
                b"Invalid service/client name passed to alloc fn\0",
            );
        }
        return ptr::null_mut();
    }

    let Some(cb_fn) = cb else {
        if dbg || debug_enabled() {
            runtime::log_write(
                ANDROID_LOG_ERROR,
                LOG_TAG,
                b"Invalid callback function passed to alloc fn\0",
            );
        }
        return ptr::null_mut();
    };

    let raw = sys::malloc(size_of::<PdNotifierHandle>());
    if raw.is_null() {
        if dbg || debug_enabled() {
            runtime::log_write(
                ANDROID_LOG_ERROR,
                LOG_TAG,
                b"Failed to allocate handle in pd_notifier_alloc\0",
            );
        }
        return ptr::null_mut();
    }

    // Zero entire handle with ARM64 NEON128.
    let bytes = core::slice::from_raw_parts_mut(raw.cast::<u8>(), size_of::<PdNotifierHandle>());
    neon::zero_bytes(bytes);

    let handle = raw.cast::<PdNotifierHandle>();
    ptr::write(
        handle,
        PdNotifierHandle {
            valid: 1,
            qmi_initialized: 0,
            registered: 0,
            service_name: [0u8; 64],
            instance,
            cb: Some(cb_fn),
            user_data,
            debug_enabled: u32::from(dbg),
            client_name: [0u8; 32],
            _pad0: [0u8; 4],
            qmi_clnt_handle: ptr::null_mut(),
            curr_state: EVENT_PD_UNINITIALIZED,
            _pad1: [0u8; 4],
            crash_thread: 0,
            op_mutex: PthreadMutex::new_uninit(),
            worker: ptr::null_mut(),
            peer_node: AtomicU32::new(0),
            peer_port: AtomicU32::new(0),
            peer_alive: AtomicBool::new(false),
            curr_state_atomic: AtomicI32::new(EVENT_PD_UNINITIALIZED),
        },
    );

    if (*handle).op_mutex.init() != 0 {
        sys::free(raw);
        return ptr::null_mut();
    }

    // Bounded NEON128 strlcpy matching stock `__strlcpy_chk(..., 64)` and `(__strlcpy_chk(..., 32))`.
    let _ = neon::copy_bounded_cstr(&mut (*handle).service_name, service_name.cast::<u8>());
    let _ = neon::copy_bounded_cstr(&mut (*handle).client_name, client_name.cast::<u8>());

    handle
}

/// Core registration logic parameterized by an open `QrtrSocket` and timeout
/// (called both by production `pd_notifier_register` and host `socketpair` tests).
pub unsafe fn register_with_socket(
    handle: *mut PdNotifierHandle,
    sock: QrtrSocket,
    state_out: *mut i32,
    timeout_ms: u32,
) -> i32 {
    if handle.is_null() {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    }
    let h = &mut *handle;
    if h.valid == 0 {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    }
    let Some(cb_fn) = h.cb else {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    };

    let _guard = MutexGuard::lock(&h.op_mutex);
    if h.valid == 0 {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    }

    // If an old session was active, cleanly stop & join it before re-registering.
    if !h.worker.is_null() {
        let old = Box::from_raw(h.worker);
        h.worker = ptr::null_mut();
        let _ = old.stop_and_join();
        drop(old);
        h.qmi_initialized = 0;
        h.registered = 0;
        h.qmi_clnt_handle = ptr::null_mut();
    }

    let peer = match sock.wait_for_service(
        SERVREG_NOTIF_SERVICE_ID,
        SERVREG_NOTIF_IDL_VERSION,
        Some(h.instance),
        Some(timeout_ms),
    ) {
        Ok(p) => p,
        Err(_) => {
            if h.debug_enabled != 0 {
                runtime::log_write(ANDROID_LOG_ERROR, LOG_TAG, b"SERVREG_NOTIF service lookup failed\0");
            }
            return PD_NOTIFIER_ERR_QMI_FAILURE;
        }
    };

    let slen = neon::strnlen_slice(&h.service_name);
    let curr_state = match client::rpc_register_listener(
        &sock,
        peer,
        1,
        &h.service_name[..slen],
        timeout_ms,
    ) {
        Ok(st) => st,
        Err(_) => {
            if h.debug_enabled != 0 {
                runtime::log_write(ANDROID_LOG_ERROR, LOG_TAG, b"Send reg msg failed\0");
            }
            return PD_NOTIFIER_ERR_QMI_FAILURE;
        }
    };

    if h.debug_enabled != 0 {
        let _ = client::rpc_query_state_debug(&sock, peer, &h.service_name[..slen], timeout_ms);
    }

    let Some(session) = WorkerSession::spawn(
        sock,
        peer,
        &h.service_name,
        h.instance,
        h.debug_enabled != 0,
        cb_fn,
        h.user_data,
        curr_state,
        timeout_ms,
    ) else {
        return PD_NOTIFIER_ERR_QMI_FAILURE;
    };

    let session_ptr = Box::into_raw(Box::new(session));
    h.worker = session_ptr;
    h.qmi_clnt_handle = session_ptr.cast::<c_void>();
    h.qmi_initialized = 1;
    h.registered = 1;
    h.curr_state = curr_state;
    h.curr_state_atomic.store(curr_state, Ordering::Release);
    h.peer_node.store(peer.node, Ordering::Release);
    h.peer_port.store(peer.port, Ordering::Release);
    h.peer_alive.store(true, Ordering::Release);

    if !state_out.is_null() {
        *state_out = curr_state;
    }
    PD_NOTIFIER_SUCCESS
}

/// Internal deregister helper parameterized by timeout (stops & joins worker cleanly,
/// sends `REGISTER_LISTENER(enable=0)` if peer is alive, and closes socket).
pub unsafe fn deregister_internal(handle: *mut PdNotifierHandle, timeout_ms: u32) -> i32 {
    if handle.is_null() {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    }
    let h = &mut *handle;
    if h.valid == 0 {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    }

    let _guard = MutexGuard::lock(&h.op_mutex);
    if h.valid == 0 {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    }
    if h.registered == 0 && h.worker.is_null() {
        return PD_NOTIFIER_SUCCESS;
    }

    let mut rpc_rc = PD_NOTIFIER_SUCCESS;
    if !h.worker.is_null() {
        let session = Box::from_raw(h.worker);
        h.worker = ptr::null_mut();
        let joined = session.stop_and_join();

        if joined && session.shared.peer_alive.load(Ordering::Acquire) {
            let peer = session.shared.peer();
            let slen = neon::strnlen_slice(&h.service_name);
            if client::rpc_register_listener(
                &session.shared.sock,
                peer,
                0,
                &h.service_name[..slen],
                timeout_ms,
            )
            .is_err()
            {
                rpc_rc = PD_NOTIFIER_ERR_QMI_FAILURE;
            }
        }
        h.curr_state = session.shared.curr_state.load(Ordering::Acquire);
        h.curr_state_atomic.store(h.curr_state, Ordering::Release);
        drop(session);
    }

    h.qmi_clnt_handle = ptr::null_mut();
    h.qmi_initialized = 0;
    h.registered = 0;
    h.peer_alive.store(false, Ordering::Release);
    rpc_rc
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_pd_notifier_register(
    handle: *mut PdNotifierHandle,
    state: *mut i32,
) -> i32 {
    if handle.is_null() || (*handle).valid == 0 {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    }
    let Ok(sock) = QrtrSocket::open_nonblock() else {
        return PD_NOTIFIER_ERR_QMI_FAILURE;
    };
    register_with_socket(handle, sock, state, PD_RPC_TIMEOUT_MS)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_pd_notifier_deregister(handle: *mut PdNotifierHandle) -> i32 {
    deregister_internal(handle, PD_RPC_TIMEOUT_MS)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_pd_notifier_free(handle: *mut PdNotifierHandle) -> i32 {
    if handle.is_null() || (*handle).valid == 0 {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    }

    if (*handle).registered != 0 || !(*handle).worker.is_null() {
        if (*handle).debug_enabled != 0 {
            runtime::log_write(
                ANDROID_LOG_ERROR,
                LOG_TAG,
                b"Handle is still registered with QMI server\0",
            );
        }
        let _ = deregister_internal(handle, PD_RPC_TIMEOUT_MS);
    }

    (*handle).valid = 0;
    let _ = (*handle).op_mutex.destroy();
    sys::free(handle.cast::<c_void>());
    PD_NOTIFIER_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_pd_notifier_restart_pd(handle: *mut PdNotifierHandle) -> i32 {
    if handle.is_null() || (*handle).valid == 0 {
        return PD_NOTIFIER_ERR_ARG_INVALID;
    }
    let h = &*handle;
    let Ok(sock) = QrtrSocket::open_nonblock() else {
        return PD_NOTIFIER_ERR_QMI_FAILURE;
    };

    let peer_override = if h.peer_alive.load(Ordering::Acquire) {
        Some(QrtrPeer {
            node: h.peer_node.load(Ordering::Acquire),
            port: h.peer_port.load(Ordering::Acquire),
        })
    } else {
        None
    };

    let slen = neon::strnlen_slice(&h.service_name);
    client::rpc_restart_pd_over_socket(
        &sock,
        peer_override,
        h.instance,
        &h.service_name[..slen],
        PD_RPC_TIMEOUT_MS,
    )
}

/// Exported legacy indication callback entry point (full clean-room implementation).
/// Accepts either a raw `STATE_UPDATED_IND (0x0022)` TLV payload (QMI CCI convention)
/// or a full 7-byte QMI header + TLV payload.
#[no_mangle]
pub unsafe extern "C" fn yasvara_pd_notifier_clnt_ind_cb(
    _user_handle: *mut c_void,
    msg_id: c_uint,
    ind_buf: *mut c_void,
    ind_buf_len: c_uint,
    ind_cb_data: *mut c_void,
) {
    if ind_cb_data.is_null() || ind_buf.is_null() || ind_buf_len == 0 {
        return;
    }
    let handle = ind_cb_data.cast::<PdNotifierHandle>();
    let h = &mut *handle;
    if h.valid == 0 || h.qmi_initialized == 0 || h.registered == 0 {
        return;
    }
    if msg_id != 0 && msg_id != QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01 as c_uint {
        return;
    }

    let raw = core::slice::from_raw_parts(ind_buf.cast::<u8>(), ind_buf_len as usize);
    let payload = if let Some((hdr, pl)) = QmiHeader::decode(raw) {
        if hdr.ctl_flag == QMI_CTL_IND
            && hdr.msg_id == QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01
            && (7 + hdr.msg_len as usize) == raw.len()
        {
            pl
        } else {
            raw
        }
    } else {
        raw
    };

    let Some(ind) = client::decode_state_updated_ind_payload(payload) else {
        if h.debug_enabled != 0 {
            runtime::log_write(
                ANDROID_LOG_ERROR,
                LOG_TAG,
                b"Failed to decode state change message\0",
            );
        }
        return;
    };

    h.curr_state = ind.curr_state;
    h.curr_state_atomic.store(ind.curr_state, Ordering::Release);

    if let Some(cb_fn) = h.cb {
        cb_fn(h.user_data, ind.curr_state);
    }

    // If handle has a live worker socket, immediately send async SET_ACK (0x0023).
    if !h.worker.is_null() {
        let session = &*h.worker;
        if session.shared.peer_alive.load(Ordering::Acquire) {
            let _ = client::send_set_ack_async(
                &session.shared.sock,
                session.shared.peer(),
                &ind.service_name[..ind.service_name_len],
                ind.transaction_id,
            );
        }
    }
}

/// Exported crash handler entry point: wakes the active `epoll` worker via `eventfd`
/// to run crash recovery cleanly without spawning an unjoined detached thread.
#[no_mangle]
pub unsafe extern "C" fn yasvara_root_pd_crash_handler(
    _user_handle: *mut c_void,
    _error: i32,
    err_cb_data: *mut c_void,
) {
    if err_cb_data.is_null() {
        if debug_enabled() {
            runtime::log_write(
                ANDROID_LOG_ERROR,
                LOG_TAG,
                b"root_pd_crash_handler: Null handle passed\0",
            );
        }
        return;
    }
    let h = &*err_cb_data.cast::<PdNotifierHandle>();
    if h.valid == 0 {
        if debug_enabled() {
            runtime::log_write(
                ANDROID_LOG_ERROR,
                LOG_TAG,
                b"root_pd_crash_handler: Invalid handle passed\0",
            );
        }
        return;
    }
    if !h.worker.is_null() {
        (*h.worker).trigger_crash_recovery();
    }
}

/// Exported crash cleanup entry point (clean-room safe version: never sleeps forever
/// or dereferences freed handles).
#[no_mangle]
pub unsafe extern "C" fn yasvara_root_pd_crash_cleanup(arg: *mut c_void) -> *mut c_void {
    if arg.is_null() {
        return ptr::null_mut();
    }
    let h = &mut *arg.cast::<PdNotifierHandle>();
    if h.valid == 0 {
        return ptr::null_mut();
    }
    if !h.worker.is_null() {
        (*h.worker).trigger_crash_recovery();
    } else if h.registered != 0 {
        h.curr_state = EVENT_PD_DOWN;
        h.curr_state_atomic.store(EVENT_PD_DOWN, Ordering::Release);
        if let Some(cb_fn) = h.cb {
            cb_fn(h.user_data, EVENT_PD_DOWN);
        }
    }
    ptr::null_mut()
}
