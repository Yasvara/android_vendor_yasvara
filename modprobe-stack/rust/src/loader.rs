// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Parallel kernel module loader runtime:
//! - Direct Linux `finit_module(2)` syscall (`SYS_finit_module = 273` on aarch64)
//! - Direct Bionic `__system_property_get` / `__system_property_set` (`libc.so` only)
//! - Atomic single-write `/dev/kmsg` logging with stderr fallback
//! - Bounded concurrent worker pool (`min(num_cpus, 8)`) executing Priority Wave 0
//!   boot-critical modules before general DAG waves
//! - Exact parity runners for `vendor_modprobe.sh` and `system_dlkm_modprobe.sh`.

use std::ffi::{c_char, c_int, c_long, CString};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::graph::{
    ModuleGraph, NodeId, WavePriority, CRITICAL_BOOT_MODULES, DEFERRED_BOOT_MODULES,
};
use crate::parser::ModuleConfig;

/// Default candidate directories for `vendor_modprobe.sh` (exact priority order).
pub const VENDOR_MODULE_DIRS: &[&str] = &["/vendor_dlkm/lib/modules", "/vendor/lib/modules"];

/// Default base directory for `system_dlkm_modprobe.sh`.
pub const SYSTEM_DLKM_BASE_DIR: &str = "/system_dlkm/lib/modules";

/// Default `system_dlkm` blocklist path in `/vendor_dlkm`.
pub const SYSTEM_DLKM_BLOCKLIST_PATH: &str = "/vendor_dlkm/lib/modules/system_dlkm.modules.blocklist";

/// Android property read by `vendor_modprobe.sh` to choose AudioReach vs Legacy blocklist.
pub const PROP_BOOT_AUDIO: &str = "ro.boot.audio";

/// Android property read to detect offline charger mode (where deferred charging modules
/// must finish before `vendor.all.modules.ready=1`).
pub const PROP_BOOT_MODE: &str = "ro.boot.mode";

/// Android property set to `"1"` by `vendor_modprobe.sh` once all vendor modules finish loading.
pub const PROP_VENDOR_MODULES_READY: &str = "vendor.all.modules.ready";

/// Maximum bounded worker pool threads.
pub const MAX_WORKERS: usize = 8;

/// Fallback worker count if `available_parallelism` cannot be queried.
pub const DEFAULT_WORKERS_FALLBACK: usize = 6;

// Linux errno constants (`asm-generic/errno-base.h`).
pub const EINTR: i32 = 4;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;

/// Kernel log severity levels for `/dev/kmsg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KmsgLevel {
    Err = 3,
    Warn = 4,
    Info = 6,
}

/// Atomic single-write `/dev/kmsg` logger with graceful fallback to `stderr`.
pub struct KmsgLogger {
    tag: &'static str,
    fd: Mutex<Option<OwnedFd>>,
}

impl KmsgLogger {
    /// Opens `/dev/kmsg` for write-only logging; falls back to `stderr` if unavailable.
    pub fn new(tag: &'static str) -> Self {
        let fd = open_kmsg();
        Self {
            tag,
            fd: Mutex::new(fd),
        }
    }

    /// Creates a logger that always writes to stderr (useful for host tests).
    pub fn stderr_only(tag: &'static str) -> Self {
        Self {
            tag,
            fd: Mutex::new(None),
        }
    }

    /// Writes a single line to `/dev/kmsg` (or `stderr` fallback) in one syscall.
    pub fn log(&self, level: KmsgLevel, msg: &str) {
        // Keep each /dev/kmsg write <= 960 bytes so the kernel never truncates mid-line.
        let mut line = String::with_capacity(self.tag.len() + msg.len() + 16);
        line.push('<');
        line.push((b'0' + (level as u8)) as char);
        line.push('>');
        line.push_str(self.tag);
        line.push_str(": ");
        let max_msg = 920usize.saturating_sub(self.tag.len());
        if msg.len() > max_msg {
            let mut end = max_msg;
            while end > 0 && !msg.is_char_boundary(end) {
                end -= 1;
            }
            line.push_str(&msg[..end]);
        } else {
            line.push_str(msg);
        }
        line.push('\n');

        if let Ok(guard) = self.fd.lock() {
            if let Some(ref owned) = *guard {
                let bytes = line.as_bytes();
                // SAFETY: `owned.as_raw_fd()` is open for writing and `bytes` is valid.
                let rc = unsafe { write(owned.as_raw_fd(), bytes.as_ptr(), bytes.len()) };
                if rc >= 0 {
                    return;
                }
            }
        }

        // Fallback to stderr (in Android init with `stdio_to_kmsg`, stderr also goes to kmsg).
        let _ = std::io::stderr().write_all(line.as_bytes());
    }

    #[inline]
    pub fn info(&self, msg: &str) {
        self.log(KmsgLevel::Info, msg);
    }

    #[inline]
    pub fn warn(&self, msg: &str) {
        self.log(KmsgLevel::Warn, msg);
    }

    #[inline]
    pub fn err(&self, msg: &str) {
        self.log(KmsgLevel::Err, msg);
    }
}

/// Result of attempting to load one `.ko` module via `finit_module(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadOutcome {
    /// Module was freshly loaded by `finit_module`.
    Loaded,
    /// Module was already loaded in the kernel (`EEXIST`), treated as success.
    AlreadyLoaded,
    /// Failed with a Linux `errno` code (or `-1` for invalid path/args).
    Failed(i32),
}

impl LoadOutcome {
    #[inline]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Loaded | Self::AlreadyLoaded)
    }
}

/// Abstraction over kernel module insertion (`KernelBackend` on device, mocks in tests).
pub trait ModuleBackend: Sync {
    fn load_module(&self, name: &str, path: &str, options: &str) -> LoadOutcome;
}

/// Abstraction over Android system properties (`BionicProps` on Android, mocks in tests).
pub trait PropertyStore: Sync {
    fn get(&self, key: &str) -> Option<String>;
    fn set(&self, key: &str, value: &str) -> Result<(), i32>;
}

// ---------------------------------------------------------------------------
// Direct Linux/Bionic syscalls & property APIs (zero external crates)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "aarch64")]
const SYS_FINIT_MODULE: c_long = 273;
#[cfg(target_arch = "x86_64")]
const SYS_FINIT_MODULE: c_long = 313;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const SYS_FINIT_MODULE: c_long = 273;

const O_RDONLY: c_int = 0;
const O_WRONLY: c_int = 1;
const O_CLOEXEC: c_int = 0o2_000_000;

// CRITICAL ARCH DIFFERENCE:
// - `asm-arm64/asm/fcntl.h`: `O_NOFOLLOW = 0100000` (octal)
// - `asm-generic/fcntl.h` (x86_64): `O_NOFOLLOW = 0400000` (octal)
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: c_int = 0o100_000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: c_int = 0o400_000;

extern "C" {
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn write(fd: c_int, buf: *const u8, count: usize) -> isize;
    fn syscall(num: c_long, ...) -> c_long;
    fn setpriority(which: c_int, who: u32, prio: c_int) -> c_int;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    fn __errno_location() -> *mut c_int;

    #[cfg(target_os = "android")]
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
    #[cfg(target_os = "android")]
    fn __system_property_set(name: *const c_char, value: *const c_char) -> c_int;
}

#[inline]
fn last_errno() -> i32 {
    // SAFETY: Standard thread-local errno accessor on Linux/Bionic.
    unsafe {
        #[cfg(target_os = "android")]
        {
            *__errno()
        }
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        {
            *__errno_location()
        }
        #[cfg(not(any(target_os = "android", target_os = "linux")))]
        {
            0
        }
    }
}

/// Minimal RAII file descriptor wrapper (zero external crates).
struct OwnedFd(c_int);

impl OwnedFd {
    #[inline]
    fn as_raw_fd(&self) -> c_int {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an exclusively owned open fd.
            let _ = unsafe { close(self.0) };
        }
    }
}

fn open_kmsg() -> Option<OwnedFd> {
    let path = CString::new("/dev/kmsg").ok()?;
    loop {
        // SAFETY: `path` is a valid NUL-terminated C string.
        let fd = unsafe { open(path.as_ptr(), O_WRONLY | O_CLOEXEC) };
        if fd >= 0 {
            return Some(OwnedFd(fd));
        }
        if last_errno() != EINTR {
            return None;
        }
    }
}

/// Real Linux/Android `finit_module(2)` backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct KernelBackend;

impl KernelBackend {
    /// Bounded retry count for transient `EBUSY` (e.g. concurrent `ueventd` load of same module).
    const EBUSY_RETRIES: u32 = 3;
    const EBUSY_BACKOFF_MS: u64 = 5;
}

impl ModuleBackend for KernelBackend {
    fn load_module(&self, _name: &str, path: &str, options: &str) -> LoadOutcome {
        let Ok(c_path) = CString::new(path) else {
            return LoadOutcome::Failed(-1);
        };
        let Ok(c_opts) = CString::new(options) else {
            return LoadOutcome::Failed(-1);
        };

        let fd = loop {
            // SAFETY: `c_path` is a valid NUL-terminated C string.
            let raw = unsafe { open(c_path.as_ptr(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC) };
            if raw >= 0 {
                break OwnedFd(raw);
            }
            let err = last_errno();
            if err != EINTR {
                return LoadOutcome::Failed(err);
            }
        };

        for attempt in 0..=Self::EBUSY_RETRIES {
            // SAFETY: `fd` is open read-only, `c_opts` is NUL-terminated, flags = 0.
            let rc = unsafe {
                syscall(
                    SYS_FINIT_MODULE,
                    fd.as_raw_fd() as c_long,
                    c_opts.as_ptr(),
                    0 as c_long,
                )
            };
            if rc == 0 {
                return LoadOutcome::Loaded;
            }
            let err = last_errno();
            if err == EEXIST {
                return LoadOutcome::AlreadyLoaded;
            }
            if err == EBUSY && attempt < Self::EBUSY_RETRIES {
                thread::sleep(Duration::from_millis(Self::EBUSY_BACKOFF_MS));
                continue;
            }
            return LoadOutcome::Failed(err);
        }

        LoadOutcome::Failed(EBUSY)
    }
}

/// Real Android Bionic property backend (`__system_property_get` / `__system_property_set`
/// linked directly from bootstrap `libc.so`).
#[derive(Debug, Default, Clone, Copy)]
pub struct BionicProps;

impl PropertyStore for BionicProps {
    fn get(&self, key: &str) -> Option<String> {
        #[cfg(target_os = "android")]
        {
            const PROP_VALUE_MAX: usize = 92;
            let c_key = CString::new(key).ok()?;
            let mut buf = [0u8; PROP_VALUE_MAX];
            // SAFETY: `c_key` is NUL-terminated and `buf` has at least `PROP_VALUE_MAX` bytes.
            let len = unsafe {
                __system_property_get(c_key.as_ptr(), buf.as_mut_ptr().cast::<c_char>())
            };
            if len <= 0 {
                return None;
            }
            let slice = &buf[..(len as usize).min(PROP_VALUE_MAX - 1)];
            Some(String::from_utf8_lossy(slice).into_owned())
        }
        #[cfg(not(target_os = "android"))]
        {
            std::env::var(key.replace('.', "_")).ok()
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<(), i32> {
        #[cfg(target_os = "android")]
        {
            let c_key = CString::new(key).map_err(|_| -1)?;
            let c_val = CString::new(value).map_err(|_| -1)?;
            // SAFETY: Both C strings are valid and NUL-terminated.
            let rc = unsafe { __system_property_set(c_key.as_ptr(), c_val.as_ptr()) };
            if rc == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = (key, value);
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded parallel DAG loader
// ---------------------------------------------------------------------------

/// Configuration for the bounded concurrent worker pool.
#[derive(Debug, Clone)]
pub struct LoaderConfig {
    /// Bounded worker thread count (`1..=MAX_WORKERS`).
    pub num_workers: usize,
    /// Boot-critical modules scheduled in Priority Wave 0.
    pub critical_modules: &'static [&'static str],
    /// Heavy non-boot-critical modules scheduled in Wave 2 (after Wave 0 & 1).
    pub deferred_modules: &'static [&'static str],
}

impl Default for LoaderConfig {
    fn default() -> Self {
        Self {
            num_workers: detect_worker_count(),
            critical_modules: CRITICAL_BOOT_MODULES,
            deferred_modules: DEFERRED_BOOT_MODULES,
        }
    }
}

/// Computes bounded worker count `min(num_cpus, 8)` without touching `/sys/fs/cgroup`
/// (which `vendor_modprobe` SELinux policy denies), falling back to 6 if unavailable.
pub fn detect_worker_count() -> usize {
    #[cfg(target_os = "android")]
    {
        // Bionic `<bits/sysconf.h>`: `#define _SC_NPROCESSORS_ONLN 0x0061`.
        const BIONIC_SC_NPROCESSORS_ONLN: c_int = 0x0061;
        extern "C" {
            fn sysconf(name: c_int) -> isize;
        }
        // SAFETY: `sysconf(_SC_NPROCESSORS_ONLN)` is a pure read-only Bionic query.
        let n = unsafe { sysconf(BIONIC_SC_NPROCESSORS_ONLN) };
        if n > 0 {
            return (n as usize).clamp(1, MAX_WORKERS);
        }
        DEFAULT_WORKERS_FALLBACK.clamp(1, MAX_WORKERS)
    }
    #[cfg(not(target_os = "android"))]
    {
        thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(DEFAULT_WORKERS_FALLBACK)
            .clamp(1, MAX_WORKERS)
    }
}

/// Execution telemetry for one loaded module directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadStats {
    pub loaded: usize,
    pub already_loaded: usize,
    pub failed: usize,
    pub cascaded_failed: usize,
    pub blocklisted: usize,
    pub critical_loaded: usize,
    pub cycles_broken: usize,
    pub early_ready_us: u64,
    pub elapsed_us: u64,
}

/// Outcome of loading one module directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirLoadResult {
    /// Directory had no `modules.load`; skipped.
    NoModulesLoad,
    /// First-module compatibility probe failed; caller should try the next directory.
    FirstModuleFailed { module: String, errno: i32 },
    /// Directory processed (individual non-fatal failures logged, never aborting peers).
    Completed(LoadStats),
}

struct SharedScheduler {
    graph: ModuleGraph,
    stats: LoadStats,
    early_ready_signaled: bool,
    start: Instant,
}

/// Parses `dir`, builds the dependency DAG, runs the synchronous `first_module` probe check,
/// and concurrently loads all remaining modules with Boot-Critical Priority Wave 0 first.
pub fn load_directory(
    dir: &Path,
    extra_blocklists: &[PathBuf],
    cmdline_path: Option<&Path>,
    loader_cfg: &LoaderConfig,
    backend: &dyn ModuleBackend,
    logger: &KmsgLogger,
) -> DirLoadResult {
    load_directory_with_ready(dir, extra_blocklists, cmdline_path, loader_cfg, backend, None, logger)
}

/// Same as [`load_directory`], optionally signaling `early_ready` `(props, prop_key)` as soon
/// as all `Critical` + `Normal` modules finish (before Wave 2 `Deferred` modules complete),
/// and lowering process priority (`nice +10`) for the deferred background wave.
pub fn load_directory_with_ready(
    dir: &Path,
    extra_blocklists: &[PathBuf],
    cmdline_path: Option<&Path>,
    loader_cfg: &LoaderConfig,
    backend: &dyn ModuleBackend,
    early_ready: Option<(&dyn PropertyStore, &str)>,
    logger: &KmsgLogger,
) -> DirLoadResult {
    let start = Instant::now();
    if !dir.join("modules.load").exists() {
        return DirLoadResult::NoModulesLoad;
    }

    let mut config = match ModuleConfig::load_from_dir(dir, extra_blocklists, cmdline_path) {
        Ok(c) => c,
        Err(e) => {
            logger.warn(&format!("failed to read {}: {}", dir.display(), e));
            return DirLoadResult::NoModulesLoad;
        }
    };

    let mut graph = ModuleGraph::build_with_deferred(
        &mut config,
        loader_cfg.critical_modules,
        loader_cfg.deferred_modules,
    );

    for cycle in graph.cycles_broken() {
        logger.warn(&format!(
            "broke dependency cycle {} -> {} ({:?})",
            cycle.from, cycle.to, cycle.kind
        ));
    }
    for missing in graph.missing_from_dep() {
        logger.warn(&format!(
            "module '{}' in modules.load not found in modules.dep",
            missing
        ));
    }

    let mut stats = LoadStats {
        blocklisted: graph.blocklisted_count(),
        cycles_broken: graph.cycles_broken().len(),
        ..LoadStats::default()
    };

    // 1. Synchronous `first_module` compatibility probe check (exact script parity).
    let Some(first_id) = graph.first_module_id() else {
        stats.elapsed_us = start.elapsed().as_micros() as u64;
        return DirLoadResult::Completed(stats);
    };

    let first_chain = graph.prerequisite_chain(first_id);
    for id in first_chain {
        if !graph.start_node(id) {
            continue;
        }
        let (name, path, params, priority) = {
            let n = graph.node(id);
            (
                n.name.clone(),
                n.path.clone(),
                n.options.params.clone(),
                n.priority,
            )
        };

        let outcome = backend.load_module(&name, &path, &params);
        match outcome {
            LoadOutcome::Loaded => {
                stats.loaded += 1;
                if priority == WavePriority::Critical {
                    stats.critical_loaded += 1;
                }
                graph.mark_loaded(id);
            }
            LoadOutcome::AlreadyLoaded => {
                stats.already_loaded += 1;
                if priority == WavePriority::Critical {
                    stats.critical_loaded += 1;
                }
                graph.mark_loaded(id);
            }
            LoadOutcome::Failed(errno) => {
                if id == first_id {
                    logger.warn(&format!(
                        "first module probe '{}' ({}) failed: errno={}",
                        name, path, errno
                    ));
                    return DirLoadResult::FirstModuleFailed {
                        module: name,
                        errno,
                    };
                }
                logger.warn(&format!(
                    "probe prereq '{}' ({}) failed: errno={}",
                    name, path, errno
                ));
                stats.failed += 1;
                let cascaded = graph.mark_failed(id);
                stats.cascaded_failed += cascaded.len();
                if cascaded.contains(&first_id) {
                    logger.warn(&format!(
                        "first module probe '{}' skipped due to failed hard dep '{}'",
                        graph.node(first_id).name,
                        name
                    ));
                    return DirLoadResult::FirstModuleFailed {
                        module: graph.node(first_id).name.clone(),
                        errno,
                    };
                }
            }
        }
    }

    // 2. Seed priority ready queue and run bounded parallel worker pool.
    graph.seed_ready_queue();
    let remaining = graph.pending_count();
    if remaining == 0 {
        stats.elapsed_us = start.elapsed().as_micros() as u64;
        return DirLoadResult::Completed(stats);
    }

    let worker_count = loader_cfg.num_workers.clamp(1, MAX_WORKERS).min(remaining);
    let shared = Mutex::new(SharedScheduler {
        graph,
        stats,
        early_ready_signaled: false,
        start,
    });
    let cv = Condvar::new();
    let sequential_lock = Mutex::new(());

    thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                worker_loop(&shared, &cv, &sequential_lock, backend, early_ready, logger);
            });
        }
    });

    let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
    guard.stats.elapsed_us = start.elapsed().as_micros() as u64;
    DirLoadResult::Completed(guard.stats.clone())
}

fn worker_loop(
    shared: &Mutex<SharedScheduler>,
    cv: &Condvar,
    sequential_lock: &Mutex<()>,
    backend: &dyn ModuleBackend,
    early_ready: Option<(&dyn PropertyStore, &str)>,
    logger: &KmsgLogger,
) {
    loop {
        // Acquire next highest-priority ready module.
        let task: Option<(NodeId, String, String, String, bool, WavePriority)> = {
            let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(id) = state.graph.pop_next_ready() {
                    let n = state.graph.node(id);
                    break Some((
                        id,
                        n.name.clone(),
                        n.path.clone(),
                        n.options.params.clone(),
                        n.options.load_sequential,
                        n.priority,
                    ));
                }
                if state.graph.is_done() {
                    break None;
                }
                state = cv.wait(state).unwrap_or_else(|e| e.into_inner());
            }
        };

        let Some((id, name, path, params, load_sequential, priority)) = task else {
            // Wake any sibling workers so everyone exits promptly.
            cv.notify_all();
            return;
        };

        // Perform `finit_module(2)` outside the scheduler lock.
        let outcome = if load_sequential {
            let _seq_guard = sequential_lock.lock().unwrap_or_else(|e| e.into_inner());
            backend.load_module(&name, &path, &params)
        } else {
            backend.load_module(&name, &path, &params)
        };

        // Update DAG state and wake waiting workers.
        let trigger_early_ready = {
            let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
            match outcome {
                LoadOutcome::Loaded => {
                    state.stats.loaded += 1;
                    if priority == WavePriority::Critical {
                        state.stats.critical_loaded += 1;
                    }
                    state.graph.mark_loaded(id);
                }
                LoadOutcome::AlreadyLoaded => {
                    state.stats.already_loaded += 1;
                    if priority == WavePriority::Critical {
                        state.stats.critical_loaded += 1;
                    }
                    state.graph.mark_loaded(id);
                }
                LoadOutcome::Failed(errno) => {
                    logger.warn(&format!(
                        "failed to load '{}' ({}): errno={}",
                        name, path, errno
                    ));
                    state.stats.failed += 1;
                    let cascaded = state.graph.mark_failed(id);
                    if !cascaded.is_empty() {
                        state.stats.cascaded_failed += cascaded.len();
                        for dep_id in cascaded {
                            logger.warn(&format!(
                                "skipped '{}' due to failed hard dependency '{}'",
                                state.graph.node(dep_id).name,
                                name
                            ));
                        }
                    }
                }
            }
            let fire = if early_ready.is_some()
                && !state.early_ready_signaled
                && state.graph.is_non_deferred_done()
            {
                state.early_ready_signaled = true;
                let us = state.start.elapsed().as_micros() as u64;
                state.stats.early_ready_us = us;
                Some(us)
            } else {
                None
            };
            if state.graph.has_ready() || state.graph.is_done() {
                cv.notify_all();
            }
            fire
        };

        if let (Some(us), Some((props, prop_key))) = (trigger_early_ready, early_ready) {
            if let Err(err) = props.set(prop_key, "1") {
                logger.err(&format!("failed to set {}=1 early: errno={}", prop_key, err));
            } else {
                logger.info(&format!(
                    "vendor_modprobe early_ready {}=1 elapsed_ms={:.2}",
                    prop_key,
                    (us as f64) / 1000.0
                ));
            }
            // Lower priority for remaining Wave 2 deferred modules so they don't starve
            // init/apexd/vold/zygote during critical early boot.
            // SAFETY: `setpriority(PRIO_PROCESS=0, 0, 10)` only lowers our own process priority.
            unsafe {
                let _ = setpriority(0, 0, 10);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Script-parity runners (`vendor_modprobe.sh` & `system_dlkm_modprobe.sh`)
// ---------------------------------------------------------------------------

/// Runtime environment paths & backends (overridable in host integration tests).
pub struct RuntimeEnv<'a> {
    pub vendor_dirs: Vec<PathBuf>,
    pub system_dlkm_base_dir: PathBuf,
    pub system_dlkm_blocklist: PathBuf,
    pub cmdline_path: Option<PathBuf>,
    pub loader_cfg: LoaderConfig,
    pub backend: &'a dyn ModuleBackend,
    pub props: &'a dyn PropertyStore,
    pub logger: &'a KmsgLogger,
}

impl<'a> RuntimeEnv<'a> {
    /// Standard on-device Android runtime environment.
    pub fn android_default(
        backend: &'a dyn ModuleBackend,
        props: &'a dyn PropertyStore,
        logger: &'a KmsgLogger,
    ) -> Self {
        Self {
            vendor_dirs: VENDOR_MODULE_DIRS.iter().map(PathBuf::from).collect(),
            system_dlkm_base_dir: PathBuf::from(SYSTEM_DLKM_BASE_DIR),
            system_dlkm_blocklist: PathBuf::from(SYSTEM_DLKM_BLOCKLIST_PATH),
            cmdline_path: Some(PathBuf::from("/proc/cmdline")),
            loader_cfg: LoaderConfig::default(),
            backend,
            props,
            logger,
        }
    }
}

/// Exact parity replacement for `/vendor/bin/vendor_modprobe.sh`:
/// - Probes `/vendor_dlkm/lib/modules` then `/vendor/lib/modules`
/// - Selects `modules.audio.ar.blocklist` when `ro.boot.audio == "audioreach"`,
///   else `modules.audio.legacy.blocklist`
/// - Applies `modules.blocklist`, `modules.softdep`, `modules.options`, and `/proc/cmdline`
/// - Loads `first_module` probe, then runs Boot-Critical Priority Wave + bounded worker pool
/// - Sets `vendor.all.modules.ready=1` and returns `0` on first successful directory; `1` otherwise.
pub fn run_vendor_modprobe(env: &RuntimeEnv<'_>) -> i32 {
    let audio_arch = env.props.get(PROP_BOOT_AUDIO).unwrap_or_default();
    let audio_bl_name = if audio_arch == "audioreach" {
        "modules.audio.ar.blocklist"
    } else {
        "modules.audio.legacy.blocklist"
    };
    let is_charger = env.props.get(PROP_BOOT_MODE).as_deref() == Some("charger");
    let early_ready = if is_charger {
        None
    } else {
        Some((env.props, PROP_VENDOR_MODULES_READY))
    };

    for dir in &env.vendor_dirs {
        let extra_bl = vec![dir.join(audio_bl_name)];
        match load_directory_with_ready(
            dir,
            &extra_bl,
            env.cmdline_path.as_deref(),
            &env.loader_cfg,
            env.backend,
            early_ready,
            env.logger,
        ) {
            DirLoadResult::NoModulesLoad => continue,
            DirLoadResult::FirstModuleFailed { .. } => continue,
            DirLoadResult::Completed(stats) => {
                if stats.early_ready_us == 0 {
                    if let Err(err) = env.props.set(PROP_VENDOR_MODULES_READY, "1") {
                        env.logger.err(&format!(
                            "failed to set {}=1: errno={}",
                            PROP_VENDOR_MODULES_READY, err
                        ));
                    }
                }
                env.logger.info(&format!(
                    "vendor_modprobe done dir={} loaded={} eexist={} failed={} cascaded={} blocklisted={} critical={} workers={} early_ms={:.2} elapsed_ms={:.2}",
                    dir.display(),
                    stats.loaded,
                    stats.already_loaded,
                    stats.failed,
                    stats.cascaded_failed,
                    stats.blocklisted,
                    stats.critical_loaded,
                    env.loader_cfg.num_workers,
                    (stats.early_ready_us as f64) / 1000.0,
                    (stats.elapsed_us as f64) / 1000.0
                ));
                return 0;
            }
        }
    }

    env.logger
        .err("vendor_modprobe: no valid vendor module directory loaded");
    1
}

/// Exact parity replacement for `/vendor/bin/system_dlkm_modprobe.sh`:
/// - Scans `/system_dlkm/lib/modules` and all immediate subdirectories `/system_dlkm/lib/modules/*`
///   (in sorted lexicographical order)
/// - Applies `/vendor_dlkm/lib/modules/system_dlkm.modules.blocklist` + per-dir `modules.blocklist`
/// - Runs `first_module` probe check per directory (skipping incompatible subdirs)
/// - Loads remaining modules concurrently per directory and waits before advancing
/// - Exits `0` after scanning all candidate directories.
pub fn run_system_dlkm_modprobe(env: &RuntimeEnv<'_>) -> i32 {
    let mut candidate_dirs = Vec::new();
    candidate_dirs.push(env.system_dlkm_base_dir.clone());

    if let Ok(entries) = fs::read_dir(&env.system_dlkm_base_dir) {
        let mut subdirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        subdirs.sort();
        candidate_dirs.extend(subdirs);
    }

    let extra_bl = vec![env.system_dlkm_blocklist.clone()];
    for dir in &candidate_dirs {
        if !dir.join("modules.load").exists() {
            continue;
        }
        env.logger
            .info(&format!("Loading module dir {}", dir.display()));

        match load_directory(
            dir,
            &extra_bl,
            env.cmdline_path.as_deref(),
            &env.loader_cfg,
            env.backend,
            env.logger,
        ) {
            DirLoadResult::NoModulesLoad => continue,
            DirLoadResult::FirstModuleFailed { .. } => {
                env.logger.warn("modprobe first module failed! skip!");
                continue;
            }
            DirLoadResult::Completed(stats) => {
                env.logger.info(&format!(
                    "system_dlkm_modprobe done dir={} loaded={} eexist={} failed={} blocklisted={} workers={} elapsed_ms={:.2}",
                    dir.display(),
                    stats.loaded,
                    stats.already_loaded,
                    stats.failed,
                    stats.blocklisted,
                    env.loader_cfg.num_workers,
                    (stats.elapsed_us as f64) / 1000.0
                ));
            }
        }
    }

    0
}
