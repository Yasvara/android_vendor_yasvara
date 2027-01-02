// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust QSH client engine backing the binary-compatible `libqsh.so` C++ ABI.
//!
//! Serves `yasvara-alsd`, `libsensorcal.so`, `qsap_sensors`, and any other consumer of
//! `qsh_interface` / `qsh_qmi` / `suid_lookup` directly over Rust QRTR (`0x0190`),
//! with ZERO `libsnsapi.so`, ZERO `libqmi_cci.so`, and ZERO `libprotobuf-cpp-lite`.

use crate::pb::{self, SensorUid};
use crate::qmi_sns::{
    self, QrtrCtrlPkt, QrtrEndpoint, QrtrSocket, QRTR_PORT_CTRL, QRTR_RECV_BUF_SIZE,
    QRTR_TYPE_DEL_SERVER, QRTR_TYPE_NEW_SERVER, SNS_CLIENT_SVC_ID,
};
use crate::sys::{self, EventFd, PollFd};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::Duration;

pub const QSH_ERROR_NONE: i32 = 0;
pub const QSH_ERROR_SSR: i32 = 1;
pub const QSH_ERROR_INVALID_STATE: i32 = 2;
pub const QSH_ERROR_TRANSPORT_FAILURE: i32 = 3;

pub type QshRespCallback = unsafe extern "C" fn(ctx: *mut c_void, resp_val: u32, cookie: u64);
pub type QshErrCallback = unsafe extern "C" fn(ctx: *mut c_void, err: i32);
pub type QshEvtCallback =
    unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize, cookie: u64);

#[derive(Clone, Copy)]
struct CallbackEntry {
    resp_cb: Option<QshRespCallback>,
    err_cb: Option<QshErrCallback>,
    evt_cb: Option<QshEvtCallback>,
    user_ctx: usize, // `*mut c_void` stored as `usize` for Send/Sync safety
}

struct SharedState {
    server: Option<QrtrEndpoint>,
    callbacks: HashMap<SensorUid, CallbackEntry>,
    last_sent_suid: Option<SensorUid>,
}

struct QshClientInner {
    sock: QrtrSocket,
    wake: EventFd,
    stop: AtomicBool,
    state: Mutex<SharedState>,
    server_cv: Condvar,
    reader_tid: Mutex<Option<ThreadId>>,
}

/// Rust runtime backing one `qsh_qmi` instance in `libqsh.so`.
pub struct QshClient {
    inner: Arc<QshClientInner>,
    reader: Mutex<Option<JoinHandle<()>>>,
}

impl QshClient {
    pub fn new() -> Result<Self, i32> {
        let sock = QrtrSocket::open(true)?;
        let wake = EventFd::new()?;
        // Register persistent QRTR lookup for SNS_CLIENT_SVC (0x0190) immediately.
        sock.new_lookup(SNS_CLIENT_SVC_ID, 0)?;

        let inner = Arc::new(QshClientInner {
            sock,
            wake,
            stop: AtomicBool::new(false),
            state: Mutex::new(SharedState {
                server: None,
                callbacks: HashMap::new(),
                last_sent_suid: None,
            }),
            server_cv: Condvar::new(),
            reader_tid: Mutex::new(None),
        });

        let thread_inner = Arc::clone(&inner);
        let handle = thread::Builder::new()
            .name("yasvara-qsh-cli".to_owned())
            .spawn(move || reader_loop(thread_inner))
            .map_err(|_| sys::EINVAL)?;

        Ok(Self {
            inner,
            reader: Mutex::new(Some(handle)),
        })
    }

    pub fn register_cb(
        &self,
        suid: SensorUid,
        resp_cb: Option<QshRespCallback>,
        err_cb: Option<QshErrCallback>,
        evt_cb: Option<QshEvtCallback>,
        user_ctx: *mut c_void,
    ) -> i32 {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.callbacks.insert(
            suid,
            CallbackEntry {
                resp_cb,
                err_cb,
                evt_cb,
                user_ctx: user_ctx as usize,
            },
        );
        0
    }

    /// Sends a serialized `sns_client_request_msg` protobuf over QMI `0x0020`.
    /// Waits event-driven (up to 5 s, typically < 1 ms) for ADSP `NEW_SERVER` if not yet discovered.
    pub fn send_request(&self, suid: SensorUid, use_jumbo: bool, pb_req: &[u8]) -> i32 {
        let ep = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.server.is_none() {
                let (guard, _) = self
                    .inner
                    .server_cv
                    .wait_timeout_while(st, Duration::from_secs(5), |s| {
                        s.server.is_none() && !self.inner.stop.load(Ordering::Acquire)
                    })
                    .unwrap_or_else(|e| e.into_inner());
                st = guard;
            }
            st.last_sent_suid = Some(suid);
            st.server
        };

        let Some(ep) = ep else {
            self.fire_error_for(suid, QSH_ERROR_SSR);
            return -sys::ETIMEDOUT;
        };

        match self.inner.sock.send_sns_req(ep, pb_req, use_jumbo) {
            Ok(_) => 0,
            Err(errno) => {
                crate::qlog_w!("qsh_client send_sns_req failed: errno={errno}");
                self.fire_error_for(suid, QSH_ERROR_SSR);
                -errno
            }
        }
    }

    fn fire_error_for(&self, suid: SensorUid, err: i32) {
        let cb = {
            let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.callbacks.get(&suid).copied()
        };
        if let Some(entry) = cb {
            if let Some(f) = entry.err_cb {
                // SAFETY: `f` and `user_ctx` are owned by the live C++ `qsh_qmi` object.
                unsafe { f(entry.user_ctx as *mut c_void, err) };
            }
        }
    }

    pub fn shutdown(&self) {
        self.inner.stop.store(true, Ordering::Release);
        self.inner.wake.signal();
        self.inner.server_cv.notify_all();

        let cur_tid = thread::current().id();
        let reader_tid = *self
            .inner
            .reader_tid
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(handle) = self
            .reader
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            if reader_tid != Some(cur_tid) {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for QshClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn reader_loop(inner: Arc<QshClientInner>) {
    {
        let mut tid = inner.reader_tid.lock().unwrap_or_else(|e| e.into_inner());
        *tid = Some(thread::current().id());
    }

    let mut recv_buf = vec![0u8; QRTR_RECV_BUF_SIZE];
    let mut pfds = [
        PollFd {
            fd: inner.sock.as_raw_fd(),
            events: sys::POLLIN,
            revents: 0,
        },
        PollFd {
            fd: inner.wake.as_raw_fd(),
            events: sys::POLLIN,
            revents: 0,
        },
    ];

    while !inner.stop.load(Ordering::Acquire) {
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        // SAFETY: `pfds` has 2 valid pollfd entries.
        let rc = unsafe { sys::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            if sys::last_errno() == sys::EINTR {
                continue;
            }
            break;
        }
        if (pfds[1].revents & sys::POLLIN) != 0 {
            inner.wake.drain();
            if inner.stop.load(Ordering::Acquire) {
                break;
            }
        }
        if (pfds[0].revents & (sys::POLLIN | sys::POLLERR | sys::POLLHUP)) == 0 {
            continue;
        }

        loop {
            if inner.stop.load(Ordering::Acquire) {
                break;
            }
            let (len, from) = match inner.sock.recv_from(&mut recv_buf, true) {
                Ok(v) => v,
                Err(e) if e == sys::EAGAIN || e == sys::EINTR => break,
                Err(_) => break,
            };

            if from.sq_port == QRTR_PORT_CTRL {
                handle_ctrl_pkt(&inner, &recv_buf[..len]);
                continue;
            }

            handle_qmi_pkt(&inner, &recv_buf[..len]);
        }
    }
}

fn handle_ctrl_pkt(inner: &QshClientInner, data: &[u8]) {
    let Some(ctrl) = QrtrCtrlPkt::from_le_bytes(data) else {
        return;
    };
    if ctrl.service != SNS_CLIENT_SVC_ID {
        return;
    }

    match ctrl.cmd {
        QRTR_TYPE_NEW_SERVER if ctrl.port != 0 => {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.server = Some(QrtrEndpoint {
                node: ctrl.node,
                port: ctrl.port,
            });
            inner.server_cv.notify_all();
        }
        QRTR_TYPE_DEL_SERVER => {
            let cbs: Vec<CallbackEntry> = {
                let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                st.server = None;
                st.callbacks.values().copied().collect()
            };
            for entry in cbs {
                if let Some(f) = entry.err_cb {
                    // SAFETY: callback registered by live `qsh_qmi` instance.
                    unsafe { f(entry.user_ctx as *mut c_void, QSH_ERROR_SSR) };
                }
            }
        }
        _ => {}
    }
}

fn handle_qmi_pkt(inner: &QshClientInner, pkt: &[u8]) {
    if let Some(resp) = qmi_sns::decode_sns_client_resp(pkt) {
        let entry = {
            let st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.last_sent_suid
                .and_then(|s| st.callbacks.get(&s).copied())
                .or_else(|| st.callbacks.values().next().copied())
        };
        if let Some(cb) = entry {
            if let Some(f) = cb.resp_cb {
                // Invoke with `(resp_val, 0)` per `qsh_spec.md` §1.2 for 100% AAPCS64
                // compatibility with BOTH `yasvara-alsd` (1-arg) and stock callers (2-arg).
                // SAFETY: callback registered by live `qsh_qmi` instance.
                unsafe { f(cb.user_ctx as *mut c_void, resp.effective_status(), 0) };
            }
        }
        return;
    }

    if let Some(ind) = qmi_sns::decode_sns_client_ind(pkt) {
        let target_suid = pb::peek_client_event_msg_suid(ind.pb_payload).unwrap_or_default();
        let entry = {
            let st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.callbacks
                .get(&target_suid)
                .copied()
                .or_else(|| {
                    if st.callbacks.len() == 1 {
                        st.callbacks.values().next().copied()
                    } else {
                        None
                    }
                })
        };
        if let Some(cb) = entry {
            if let Some(f) = cb.evt_cb {
                // SAFETY: `ind.pb_payload` is valid for the duration of the callback.
                unsafe {
                    f(
                        cb.user_ctx as *mut c_void,
                        ind.pb_payload.as_ptr(),
                        ind.pb_payload.len(),
                        ind.client_id,
                    )
                };
            }
        }
    }
}
