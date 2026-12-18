// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Micro-supervisor for `pulih-host`.
//!
//! Owns the display/input [`HostBackend`], the persistent zero-copy
//! [`ShmFramebuffer`] (`memfd`), the external control socket
//! ([`pulih_hot::HOT_CONTROL_SOCK`]), and the lifecycle of the hot-swappable
//! `pulih-worker` child process.
//!
//! # Worker Handshake Protocol (`PULIH_WORKER_SOCK`)
//! 1. Supervisor binds a per-spawn Unix domain socket at
//!    `/tmp/pulih-w-<host_pid>-<seq>.sock` and launches the worker binary with
//!    `PULIH_WORKER_SOCK` set to that path (and `PULIH_TOKENS_PATH` set to the
//!    active tokens file path).
//! 2. Worker connects to `PULIH_WORKER_SOCK` (`UnixStream::connect`).
//! 3. Supervisor accepts the connection, unlinks the temporary socket path, and
//!    immediately sends a framed [`HostToWorker::Hello`] packet alongside
//!    `SCM_RIGHTS` file descriptors via `pulih_sys::proc_exec::send_fds`:
//!    - `[shm_fd]` when `has_checkpoint == false`
//!    - `[shm_fd, checkpoint_fd]` when `has_checkpoint == true`
//! 4. Worker maps `shm_fd` (and optionally restores state from `checkpoint_fd`)
//!    and replies with [`WorkerToHost::Ready`] and/or its first
//!    [`WorkerToHost::FrameReady`].

use std::collections::VecDeque;
use std::ffi::{c_int, c_short};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pulih_hot::protocol::{
    ControlCommand, HostToWorker, WorkerToHost, FRAME_HEADER_LEN, FRAME_MAGIC, MAX_PAYLOAD_LEN,
    PROTOCOL_VERSION,
};
use pulih_hot::shm::ShmFramebuffer;
use pulih_hot::HOT_CONTROL_SOCK;
use pulih_sys::proc_exec::{recv_fds, send_fds};

use crate::panic_overlay;

/// Environment variable passing the per-spawn Unix domain socket path to `pulih-worker`.
pub const WORKER_SOCK_ENV: &str = "PULIH_WORKER_SOCK";

/// Environment variable passing the active design-tokens file path to `pulih-worker`.
pub const TOKENS_PATH_ENV: &str = "PULIH_TOKENS_PATH";

const CHECKPOINT_TIMEOUT: Duration = Duration::from_millis(500);
const WORKER_START_TIMEOUT: Duration = Duration::from_secs(3);
const SHUTDOWN_REAP_TIMEOUT: Duration = Duration::from_millis(300);
const STDERR_CAP_BYTES: usize = 16 * 1024;

static SPAWN_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Minimal zero-dependency `poll(2)` FFI for non-blocking socket checks
// ---------------------------------------------------------------------------

const POLLIN: c_short = 0x0001;
const POLLERR: c_short = 0x0008;
const POLLHUP: c_short = 0x0010;
const EINTR: i32 = 4;

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PollState {
    Timeout,
    Readable,
    Closed,
}

fn poll_fd_readable(fd: RawFd, timeout_ms: i32) -> Result<PollState, String> {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    loop {
        let rc = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(format!("poll(fd={fd}) failed: {err}"));
        }
        if rc == 0 {
            return Ok(PollState::Timeout);
        }
        if (pfd.revents & POLLIN) != 0 {
            return Ok(PollState::Readable);
        }
        if (pfd.revents & (POLLHUP | POLLERR)) != 0 {
            return Ok(PollState::Closed);
        }
        return Ok(PollState::Timeout);
    }
}

// ---------------------------------------------------------------------------
// HostBackend trait
// ---------------------------------------------------------------------------

/// Platform display and input backend owned by [`Supervisor`] (e.g. Linux
/// DRM/KMS + evdev on device, or desktop windowing simulator on host).
pub trait HostBackend {
    fn width(&self) -> u32;
    fn height(&self) -> u32;
    #[allow(dead_code)]
    fn stride_px(&self) -> u32;
    fn refresh_hz(&self) -> u32;
    fn present(&mut self, pixels: &[u32], dirty: (u32, u32, u32, u32));
    fn poll_inputs(&mut self, timeout_ms: i32) -> Vec<HostToWorker>;
    fn set_refresh_hz(&mut self, hz: u32);
    fn set_blank(&mut self, blank: bool);
}

// ---------------------------------------------------------------------------
// Active worker process & framed SCM_RIGHTS connection
// ---------------------------------------------------------------------------

struct ActiveWorker {
    child: Child,
    stream: UnixStream,
    read_buf: Vec<u8>,
    pending_fds: VecDeque<OwnedFd>,
    stderr_buf: Arc<Mutex<String>>,
    bin_path: PathBuf,
}

impl ActiveWorker {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn send_msg(&mut self, msg: &HostToWorker) -> Result<(), String> {
        msg.write_frame(&mut self.stream)
            .map_err(|e| format!("failed to send {msg:?} to worker: {e}"))
    }

    fn stderr_snapshot(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Reads at most one complete [`WorkerToHost`] frame (plus any associated
    /// `SCM_RIGHTS` FD for `CheckpointDone`), waiting up to `timeout_ms` if no
    /// full frame is already buffered.
    ///
    /// Returns:
    /// - `Ok(Some((msg, fd)))` when a complete message was decoded.
    /// - `Ok(None)` on timeout (no complete frame ready yet).
    /// - `Err(reason)` on EOF, disconnect, or protocol violation.
    fn recv_msg_timeout(
        &mut self,
        timeout_ms: i32,
    ) -> Result<Option<(WorkerToHost, Option<OwnedFd>)>, String> {
        if let Some(decoded) = self.try_decode_buffered()? {
            return Ok(Some(decoded));
        }

        let deadline = if timeout_ms > 0 {
            Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
        } else {
            None
        };

        loop {
            let rem_ms = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Ok(None);
                    }
                    (dl - now).as_millis().min(i32::MAX as u128) as i32
                }
                None => 0,
            };

            match poll_fd_readable(self.stream.as_raw_fd(), rem_ms)? {
                PollState::Timeout => return Ok(None),
                PollState::Closed => return Err("worker IPC socket closed".to_string()),
                PollState::Readable => {
                    let mut tmp = [0u8; 4096];
                    let (n, fds) = recv_fds(self.stream.as_raw_fd(), &mut tmp, 4)?;
                    for fd in fds {
                        self.pending_fds.push_back(fd);
                    }
                    if n == 0 {
                        if let Some(decoded) = self.try_decode_buffered()? {
                            return Ok(Some(decoded));
                        }
                        return Err("worker IPC socket EOF".to_string());
                    }
                    self.read_buf.extend_from_slice(&tmp[..n]);
                    if let Some(decoded) = self.try_decode_buffered()? {
                        return Ok(Some(decoded));
                    }
                    if deadline.is_none() {
                        return Ok(None);
                    }
                }
            }
        }
    }

    fn try_decode_buffered(&mut self) -> Result<Option<(WorkerToHost, Option<OwnedFd>)>, String> {
        if self.read_buf.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }
        if self.read_buf[0..4] != FRAME_MAGIC {
            return Err(format!(
                "invalid PLHP frame magic from worker: {:02X?}",
                &self.read_buf[0..4]
            ));
        }
        if self.read_buf[4] != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported PLHP protocol version from worker: {}",
                self.read_buf[4]
            ));
        }
        let payload_len = u32::from_le_bytes([
            self.read_buf[6],
            self.read_buf[7],
            self.read_buf[8],
            self.read_buf[9],
        ]);
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(format!(
                "worker PLHP payload length {payload_len} exceeds limit {MAX_PAYLOAD_LEN}"
            ));
        }
        let total_len = FRAME_HEADER_LEN + payload_len as usize;
        if self.read_buf.len() < total_len {
            return Ok(None);
        }

        let frame: Vec<u8> = self.read_buf.drain(..total_len).collect();
        let msg = WorkerToHost::decode(&frame)?;
        let attached_fd = if matches!(msg, WorkerToHost::CheckpointDone { .. }) {
            self.pending_fds.pop_front()
        } else {
            None
        };
        Ok(Some((msg, attached_fd)))
    }

    /// Gracefully requests shutdown and reaps the child process without leaving
    /// zombies behind.
    fn shutdown_and_reap(mut self) {
        let _ = self.send_msg(&HostToWorker::Shutdown);
        let _ = self.stream.shutdown(std::net::Shutdown::Both);

        let deadline = Instant::now() + SHUTDOWN_REAP_TIMEOUT;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                Err(_) => return,
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_stderr_collector<R: Read + Send + 'static>(mut reader: R, sink: Arc<Mutex<String>>) {
    let _ = thread::Builder::new()
        .name("pulih-worker-stderr".to_string())
        .spawn(move || {
            let mut chunk = [0u8; 2048];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let text = String::from_utf8_lossy(&chunk[..n]);
                        if let Ok(mut guard) = sink.lock() {
                            guard.push_str(&text);
                            if guard.len() > STDERR_CAP_BYTES {
                                let mut cut = guard.len() - STDERR_CAP_BYTES;
                                while cut < guard.len() && !guard.is_char_boundary(cut) {
                                    cut += 1;
                                }
                                guard.drain(..cut);
                            }
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
}

// ---------------------------------------------------------------------------
// Supervisor
// ---------------------------------------------------------------------------

/// Micro-supervisor that keeps display/input hardware alive across zero-flicker
/// worker hot-swaps and renders [`panic_overlay`] on worker crashes.
pub struct Supervisor<B: HostBackend> {
    backend: B,
    shm: ShmFramebuffer,
    worker: Option<ActiveWorker>,
    control_listener: UnixListener,
    control_sock_path: PathBuf,
    worker_path: PathBuf,
    swap_count: u64,
    tokens_path: PathBuf,
    in_panic_mode: bool,
}

impl<B: HostBackend> Supervisor<B> {
    /// Creates a new supervisor bound to [`pulih_hot::HOT_CONTROL_SOCK`].
    pub fn new(
        backend: B,
        initial_worker: PathBuf,
        tokens_path: PathBuf,
    ) -> Result<Self, String> {
        Self::new_with_control_sock(
            backend,
            initial_worker,
            tokens_path,
            PathBuf::from(HOT_CONTROL_SOCK),
        )
    }

    /// Creates a new supervisor bound to a custom control socket path (useful
    /// for isolated multi-instance runs and unit tests).
    pub fn new_with_control_sock(
        backend: B,
        initial_worker: PathBuf,
        tokens_path: PathBuf,
        control_sock_path: PathBuf,
    ) -> Result<Self, String> {
        let width = backend.width();
        let height = backend.height();
        let shm = ShmFramebuffer::create(width, height)?;

        if control_sock_path.exists() {
            let _ = fs::remove_file(&control_sock_path);
        }
        let control_listener = UnixListener::bind(&control_sock_path).map_err(|e| {
            format!(
                "failed to bind control socket {}: {e}",
                control_sock_path.display()
            )
        })?;
        control_listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set control socket non-blocking: {e}"))?;

        Ok(Self {
            backend,
            shm,
            worker: None,
            control_listener,
            control_sock_path,
            worker_path: initial_worker,
            swap_count: 0,
            tokens_path,
            in_panic_mode: false,
        })
    }

    /// Returns the number of completed hot-swaps.
    #[allow(dead_code)]
    pub fn swap_count(&self) -> u64 {
        self.swap_count
    }

    /// Borrows the underlying display/input backend.
    #[allow(dead_code)]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutably borrows the underlying display/input backend.
    #[allow(dead_code)]
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Spawns a worker binary, performs the `PULIH_WORKER_SOCK` handshake, and
    /// sends `shm.raw_fd()` (plus optional `checkpoint_fd`) with
    /// [`HostToWorker::Hello`]. Replaces any previously active worker.
    pub fn spawn_worker(
        &mut self,
        bin_path: &Path,
        checkpoint_fd: Option<OwnedFd>,
    ) -> Result<(), String> {
        let new_worker = self.spawn_worker_process(bin_path, checkpoint_fd)?;
        if let Some(old) = self.worker.replace(new_worker) {
            old.shutdown_and_reap();
        }
        self.worker_path = bin_path.to_path_buf();
        self.in_panic_mode = false;
        Ok(())
    }

    /// Internal spawn helper that does NOT disturb `self.worker` until the
    /// caller chooses to promote the new worker (enabling atomic rollback on
    /// failed hot-swaps).
    fn spawn_worker_process(
        &self,
        bin_path: &Path,
        checkpoint_fd: Option<OwnedFd>,
    ) -> Result<ActiveWorker, String> {
        let seq = SPAWN_SEQ.fetch_add(1, Ordering::Relaxed);
        let sock_path = PathBuf::from(format!("/tmp/pulih-w-{}-{}.sock", std::process::id(), seq));
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }

        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| format!("failed to bind worker socket {}: {e}", sock_path.display()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set worker listener non-blocking: {e}"))?;

        let mut cmd = Command::new(bin_path);
        cmd.env(WORKER_SOCK_ENV, &sock_path)
            .env(TOKENS_PATH_ENV, &self.tokens_path)
            .stdin(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = fs::remove_file(&sock_path);
                return Err(format!("failed to spawn worker {}: {e}", bin_path.display()));
            }
        };

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        if let Some(stderr_pipe) = child.stderr.take() {
            spawn_stderr_collector(stderr_pipe, Arc::clone(&stderr_buf));
        }

        // Wait for worker to connect on `PULIH_WORKER_SOCK`, failing fast if the
        // child exits before connecting.
        let deadline = Instant::now() + WORKER_START_TIMEOUT;
        let stream = loop {
            match listener.accept() {
                Ok((stream, _addr)) => break stream,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Ok(Some(status)) = child.try_wait() {
                        let _ = fs::remove_file(&sock_path);
                        thread::sleep(Duration::from_millis(30));
                        let stderr = stderr_buf
                            .lock()
                            .map(|g| g.clone())
                            .unwrap_or_default();
                        return Err(format!(
                            "worker {} exited ({status}) before connecting to {WORKER_SOCK_ENV}\n{stderr}",
                            bin_path.display()
                        ));
                    }
                    if Instant::now() >= deadline {
                        let _ = fs::remove_file(&sock_path);
                        let _ = child.kill();
                        let _ = child.wait();
                        let stderr = stderr_buf
                            .lock()
                            .map(|g| g.clone())
                            .unwrap_or_default();
                        return Err(format!(
                            "worker {} timed out connecting to {WORKER_SOCK_ENV}\n{stderr}",
                            bin_path.display()
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    let _ = fs::remove_file(&sock_path);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("accept on {} failed: {e}", sock_path.display()));
                }
            }
        };

        // Socket is now connected; remove the temporary filesystem node immediately.
        let _ = fs::remove_file(&sock_path);
        drop(listener);

        let _ = stream.set_nonblocking(false);
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

        // Send Hello frame together with SHM FD (and optional checkpoint FD) via SCM_RIGHTS.
        let hello = HostToWorker::Hello {
            width: self.shm.width(),
            height: self.shm.height(),
            stride_px: self.shm.stride_px(),
            refresh_hz: self.backend.refresh_hz(),
            has_checkpoint: checkpoint_fd.is_some(),
        };
        let hello_bytes = hello.encode();
        let fds: Vec<RawFd> = match &checkpoint_fd {
            Some(ckpt) => vec![self.shm.raw_fd(), ckpt.as_raw_fd()],
            None => vec![self.shm.raw_fd()],
        };

        match send_fds(stream.as_raw_fd(), &hello_bytes, &fds) {
            Ok(sent) if sent == hello_bytes.len() => {}
            Ok(sent) => {
                // Finish any trailing payload bytes if the kernel performed a short write.
                let mut s_ref = &stream;
                if let Err(e) = s_ref.write_all(&hello_bytes[sent..]) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("failed to finish Hello payload: {e}"));
                }
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to send Hello + FDs to worker: {e}"));
            }
        }

        Ok(ActiveWorker {
            child,
            stream,
            read_buf: Vec::with_capacity(4096),
            pending_fds: VecDeque::new(),
            stderr_buf,
            bin_path: bin_path.to_path_buf(),
        })
    }

    /// Performs a zero-flicker hot-swap to `new_bin_path`:
    /// 1. Requests a state checkpoint from the old worker (500ms timeout) and
    ///    receives `CheckpointDone` + checkpoint `memfd` via `recv_fds`.
    /// 2. Spawns the new worker with `shm` FD + optional checkpoint FD.
    /// 3. Waits up to 3s for `WorkerToHost::Ready` or the first `FrameReady`.
    ///    On failure, preserves the old worker if still alive, otherwise
    ///    renders [`panic_overlay`].
    /// 4. Shuts down and reaps the old worker.
    pub fn hot_swap(&mut self, new_bin_path: &Path) -> Result<String, String> {
        // 1. Request checkpoint from old worker (if running).
        let checkpoint_fd = self.request_old_checkpoint();

        // 2. Spawn new worker while keeping old worker alive for rollback.
        let mut candidate = match self.spawn_worker_process(new_bin_path, checkpoint_fd) {
            Ok(w) => w,
            Err(err) => {
                return Err(self.handle_failed_swap(new_bin_path, err));
            }
        };

        // 3. Wait up to 3s for Ready or first FrameReady from new worker.
        let deadline = Instant::now() + WORKER_START_TIMEOUT;
        let ready_result: Result<(), String> = loop {
            let now = Instant::now();
            if now >= deadline {
                let stderr = candidate.stderr_snapshot();
                break Err(format!(
                    "new worker {} timed out waiting for Ready/FrameReady\n{stderr}",
                    new_bin_path.display()
                ));
            }
            let wait_ms = (deadline - now).as_millis().min(50) as i32;
            match candidate.recv_msg_timeout(wait_ms) {
                Ok(Some((msg, _fd))) => match msg {
                    WorkerToHost::Ready => break Ok(()),
                    WorkerToHost::FrameReady {
                        dirty_x,
                        dirty_y,
                        dirty_w,
                        dirty_h,
                        ..
                    } => {
                        self.backend
                            .present(self.shm.pixels(), (dirty_x, dirty_y, dirty_w, dirty_h));
                        break Ok(());
                    }
                    WorkerToHost::SetRefreshHz(hz) => self.backend.set_refresh_hz(hz),
                    WorkerToHost::SetBlank(blank) => self.backend.set_blank(blank),
                    WorkerToHost::HapticClick(_)
                    | WorkerToHost::CheckpointDone { .. }
                    | WorkerToHost::ScreencapDone { .. }
                    | WorkerToHost::DumpUiResp { .. } => {}
                },
                Ok(None) => {
                    if let Ok(Some(status)) = candidate.child.try_wait() {
                        thread::sleep(Duration::from_millis(30));
                        let stderr = candidate.stderr_snapshot();
                        break Err(format!(
                            "new worker {} exited ({status}) before Ready\n{stderr}",
                            new_bin_path.display()
                        ));
                    }
                }
                Err(e) => {
                    thread::sleep(Duration::from_millis(30));
                    let stderr = candidate.stderr_snapshot();
                    break Err(format!(
                        "new worker {} IPC error during startup ({e})\n{stderr}",
                        new_bin_path.display()
                    ));
                }
            }
        };

        if let Err(err) = ready_result {
            candidate.shutdown_and_reap();
            return Err(self.handle_failed_swap(new_bin_path, err));
        }

        // 4. Promote new worker and cleanly retire old worker (zero DRM flicker).
        if let Some(old) = self.worker.replace(candidate) {
            old.shutdown_and_reap();
        }
        self.worker_path = new_bin_path.to_path_buf();
        self.swap_count += 1;
        self.in_panic_mode = false;

        Ok(format!(
            "OK swapped to {} (swap_count={})",
            new_bin_path.display(),
            self.swap_count
        ))
    }

    fn request_old_checkpoint(&mut self) -> Option<OwnedFd> {
        let old = self.worker.as_mut()?;
        if !old.is_alive() {
            return None;
        }
        if old.send_msg(&HostToWorker::PrepareCheckpoint).is_err() {
            return None;
        }

        let deadline = Instant::now() + CHECKPOINT_TIMEOUT;
        while Instant::now() < deadline {
            let rem_ms = (deadline - Instant::now()).as_millis().min(50) as i32;
            match old.recv_msg_timeout(rem_ms) {
                Ok(Some((WorkerToHost::CheckpointDone { .. }, fd))) => return fd,
                Ok(Some((
                    WorkerToHost::FrameReady {
                        dirty_x,
                        dirty_y,
                        dirty_w,
                        dirty_h,
                        ..
                    },
                    _,
                ))) => {
                    self.backend
                        .present(self.shm.pixels(), (dirty_x, dirty_y, dirty_w, dirty_h));
                }
                Ok(Some((WorkerToHost::SetRefreshHz(hz), _))) => self.backend.set_refresh_hz(hz),
                Ok(Some((WorkerToHost::SetBlank(blank), _))) => self.backend.set_blank(blank),
                Ok(Some(_)) => {}
                Ok(None) => {
                    if !old.is_alive() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        None
    }

    fn handle_failed_swap(&mut self, new_bin_path: &Path, err: String) -> String {
        let old_alive = self
            .worker
            .as_mut()
            .map(|w| w.is_alive())
            .unwrap_or(false);

        if old_alive {
            format!(
                "hot-swap to {} failed (kept previous worker alive): {err}",
                new_bin_path.display()
            )
        } else {
            if let Some(dead) = self.worker.take() {
                dead.shutdown_and_reap();
            }
            self.show_panic_overlay("HOT-SWAP FAILED", &err);
            format!(
                "hot-swap to {} failed (safe-mode overlay active): {err}",
                new_bin_path.display()
            )
        }
    }

    /// Renders the dark-crimson crash overlay directly into the shared
    /// framebuffer and presents it to the backend.
    pub fn show_panic_overlay(&mut self, title: &str, details: &str) {
        let w = self.shm.width();
        let h = self.shm.height();
        let stride = self.shm.stride_px();
        panic_overlay::render_panic_overlay(self.shm.pixels_mut(), w, h, stride, title, details);
        self.backend.present(self.shm.pixels(), (0, 0, w, h));
        self.in_panic_mode = true;
    }

    /// Main supervisor event loop:
    /// - Polls inputs from [`HostBackend`] and forwards them to the worker.
    /// - Processes [`WorkerToHost`] messages (`FrameReady`, refresh rate, blank).
    /// - Services [`ControlCommand`] requests on `HOT_CONTROL_SOCK`.
    /// - Catches worker crashes, displays [`panic_overlay`], and stays alive
    ///   waiting for the next `SWAP` command.
    pub fn run_loop(&mut self) -> Result<(), String> {
        if self.worker.is_none() && !self.worker_path.as_os_str().is_empty() {
            let initial = self.worker_path.clone();
            if let Err(err) = self.spawn_worker(&initial, None) {
                self.show_panic_overlay("INITIAL WORKER FAILED TO START", &err);
            }
        }

        loop {
            // 1. Poll backend inputs and forward to active worker.
            let inputs = self.backend.poll_inputs(8);
            if !inputs.is_empty() {
                let mut write_failed = None;
                if let Some(worker) = self.worker.as_mut() {
                    for ev in inputs {
                        if let Err(e) = worker.send_msg(&ev) {
                            write_failed = Some(e);
                            break;
                        }
                    }
                }
                if let Some(reason) = write_failed {
                    self.handle_worker_crash(&reason);
                }
            }

            // 2. Drain pending messages from active worker.
            let mut crash_reason: Option<String> = None;
            loop {
                let next_msg = match self.worker.as_mut() {
                    Some(worker) => worker.recv_msg_timeout(0),
                    None => break,
                };
                match next_msg {
                    Ok(Some((msg, _fd))) => match msg {
                        WorkerToHost::Ready => {
                            self.in_panic_mode = false;
                        }
                        WorkerToHost::FrameReady {
                            dirty_x,
                            dirty_y,
                            dirty_w,
                            dirty_h,
                            ..
                        } => {
                            self.backend
                                .present(self.shm.pixels(), (dirty_x, dirty_y, dirty_w, dirty_h));
                        }
                        WorkerToHost::SetRefreshHz(hz) => self.backend.set_refresh_hz(hz),
                        WorkerToHost::SetBlank(blank) => self.backend.set_blank(blank),
                        WorkerToHost::HapticClick(_)
                        | WorkerToHost::CheckpointDone { .. }
                        | WorkerToHost::ScreencapDone { .. }
                        | WorkerToHost::DumpUiResp { .. } => {}
                    },
                    Ok(None) => break,
                    Err(e) => {
                        crash_reason = Some(e);
                        break;
                    }
                }
            }

            // 3. Detect unexpected worker exit even if socket hasn't signaled yet.
            if crash_reason.is_none() {
                if let Some(worker) = self.worker.as_mut() {
                    match worker.child.try_wait() {
                        Ok(Some(status)) => {
                            crash_reason = Some(format!("worker exited unexpectedly: {status}"));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            crash_reason = Some(format!("failed to poll worker status: {e}"));
                        }
                    }
                }
            }

            if let Some(reason) = crash_reason {
                self.handle_worker_crash(&reason);
            }

            // 4. Service pending control socket commands (`Swap`, `ReloadTokens`, `Status`, `Shutdown`).
            if self.poll_control_socket()? {
                break;
            }
        }

        if let Some(worker) = self.worker.take() {
            worker.shutdown_and_reap();
        }
        Ok(())
    }

    fn handle_worker_crash(&mut self, reason: &str) {
        let Some(mut dead) = self.worker.take() else {
            return;
        };

        let exit_desc = match dead.child.try_wait() {
            Ok(Some(status)) => format!("{status}"),
            Ok(None) => {
                let _ = dead.child.kill();
                match dead.child.wait() {
                    Ok(status) => format!("{status}"),
                    Err(e) => format!("unknown ({e})"),
                }
            }
            Err(e) => format!("unknown ({e})"),
        };

        // Give the stderr collector thread a brief window to flush final panic lines.
        thread::sleep(Duration::from_millis(40));
        let stderr = dead.stderr_snapshot();

        let title = format!("WORKER CRASHED ({exit_desc})");
        let details = if stderr.trim().is_empty() {
            format!("Binary: {}\nReason: {reason}", dead.bin_path.display())
        } else {
            format!(
                "Binary: {}\nReason: {reason}\n\n{stderr}",
                dead.bin_path.display()
            )
        };
        self.show_panic_overlay(&title, &details);
    }

    /// Accepts and handles all pending clients on the control socket.
    /// Returns `Ok(true)` if a [`ControlCommand::Shutdown`] was received.
    fn poll_control_socket(&mut self) -> Result<bool, String> {
        loop {
            match self.control_listener.accept() {
                Ok((mut client, _addr)) => {
                    let _ = client.set_nonblocking(false);
                    let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
                    let _ = client.set_write_timeout(Some(Duration::from_millis(500)));

                    let mut line = String::new();
                    let read_res = {
                        let mut reader = BufReader::new(&client);
                        reader.read_line(&mut line)
                    };

                    let (reply, should_shutdown) = match read_res {
                        Ok(0) => ("ERR empty control request\n".to_string(), false),
                        Ok(_) => match ControlCommand::parse_line(&line) {
                            Ok(ControlCommand::Swap(path)) => match self.hot_swap(Path::new(&path)) {
                                Ok(msg) => (format!("{msg}\n"), false),
                                Err(err) => (format!("ERR {err}\n"), false),
                            },
                            Ok(ControlCommand::ReloadTokens(path)) => {
                                self.tokens_path = PathBuf::from(&path);
                                if let Some(worker) = self.worker.as_mut() {
                                    match worker.send_msg(&HostToWorker::ReloadTokens {
                                        path: path.clone(),
                                    }) {
                                        Ok(()) => (format!("OK reloaded tokens {path}\n"), false),
                                        Err(e) => (format!("ERR {e}\n"), false),
                                    }
                                } else {
                                    (
                                        format!("OK updated tokens path to {path} (no active worker)\n"),
                                        false,
                                    )
                                }
                            }
                            Ok(ControlCommand::Status) => {
                                let pid_str = self
                                    .worker
                                    .as_ref()
                                    .map(|w| w.pid().to_string())
                                    .unwrap_or_else(|| "none".to_string());
                                (
                                    format!(
                                        "OK worker={} pid={} swaps={} panic_mode={}\n",
                                        self.worker_path.display(),
                                        pid_str,
                                        self.swap_count,
                                        self.in_panic_mode
                                    ),
                                    false,
                                )
                            }
                            Ok(ControlCommand::Shutdown) => {
                                ("OK shutting down\n".to_string(), true)
                            }
                            Err(e) => (format!("ERR {e}\n"), false),
                        },
                        Err(e) => (format!("ERR read failed: {e}\n"), false),
                    };

                    let _ = client.write_all(reply.as_bytes());
                    let _ = client.flush();

                    if should_shutdown {
                        return Ok(true);
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(format!("control socket accept failed: {e}")),
            }
        }
    }
}

impl<B: HostBackend> Drop for Supervisor<B> {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.shutdown_and_reap();
        }
        let _ = fs::remove_file(&self.control_sock_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockBackend {
        width: u32,
        height: u32,
        refresh_hz: u32,
        blank: bool,
        present_calls: usize,
        last_nonzero_pixels: usize,
    }

    impl MockBackend {
        fn new(width: u32, height: u32) -> Self {
            Self {
                width,
                height,
                refresh_hz: 60,
                blank: false,
                present_calls: 0,
                last_nonzero_pixels: 0,
            }
        }
    }

    impl HostBackend for MockBackend {
        fn width(&self) -> u32 {
            self.width
        }
        fn height(&self) -> u32 {
            self.height
        }
        fn stride_px(&self) -> u32 {
            self.width
        }
        fn refresh_hz(&self) -> u32 {
            self.refresh_hz
        }
        fn present(&mut self, pixels: &[u32], _dirty: (u32, u32, u32, u32)) {
            self.present_calls += 1;
            self.last_nonzero_pixels = pixels.iter().filter(|&&p| p != 0).count();
        }
        fn poll_inputs(&mut self, timeout_ms: i32) -> Vec<HostToWorker> {
            if timeout_ms > 0 {
                thread::sleep(Duration::from_millis(timeout_ms.min(5) as u64));
            }
            Vec::new()
        }
        fn set_refresh_hz(&mut self, hz: u32) {
            self.refresh_hz = hz;
        }
        fn set_blank(&mut self, blank: bool) {
            self.blank = blank;
        }
    }

    #[test]
    fn control_socket_status_and_shutdown_and_panic_overlay() {
        let sock = PathBuf::from(format!(
            "/tmp/pulih-host-test-{}.sock",
            std::process::id()
        ));
        let backend = MockBackend::new(320, 240);
        let mut sup = Supervisor::new_with_control_sock(
            backend,
            PathBuf::from("/nonexistent/pulih-worker-test"),
            PathBuf::from("/tmp/pulih-test.tokens"),
            sock.clone(),
        )
        .expect("supervisor creation failed");

        let sock_client = sock.clone();
        let client_handle = thread::spawn(move || {
            // Wait briefly for run_loop to enter panic mode on nonexistent worker.
            thread::sleep(Duration::from_millis(80));

            let mut s1 = UnixStream::connect(&sock_client).expect("connect STATUS");
            s1.write_all(ControlCommand::Status.to_line().as_bytes())
                .expect("write STATUS");
            let mut resp1 = String::new();
            BufReader::new(s1).read_line(&mut resp1).expect("read STATUS");
            assert!(resp1.starts_with("OK "), "unexpected status: {resp1}");
            assert!(resp1.contains("panic_mode=true"), "expected panic_mode=true: {resp1}");

            let mut s2 = UnixStream::connect(&sock_client).expect("connect SHUTDOWN");
            s2.write_all(ControlCommand::Shutdown.to_line().as_bytes())
                .expect("write SHUTDOWN");
            let mut resp2 = String::new();
            BufReader::new(s2)
                .read_line(&mut resp2)
                .expect("read SHUTDOWN");
            assert!(resp2.starts_with("OK "), "unexpected shutdown: {resp2}");
        });

        sup.run_loop().expect("run_loop should exit cleanly on SHUTDOWN");
        client_handle.join().expect("client thread panicked");

        assert!(
            sup.backend().present_calls >= 1,
            "panic overlay should have been presented"
        );
        assert_eq!(
            sup.backend().last_nonzero_pixels,
            320 * 240,
            "panic overlay should paint the full framebuffer"
        );
    }
}
