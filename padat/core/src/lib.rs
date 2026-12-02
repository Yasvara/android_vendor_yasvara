// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Padat core crate (`std`-only, zero external crates —).

pub mod engine;
pub mod ioctl;
pub mod policy;
pub mod probe;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use engine::{JobProgress, RootPaths, RunControl, WorkerPermitPool};
use policy::{CompAlgo, CompProfile, Policy, Scopes, DEFAULT_POLICY_PATH};

const MAX_CONCURRENT_JOBS: usize = 3;

struct JobSlot {
    pkg: String,
    cancel: AtomicBool,
    progress: JobProgress,
}

static PAUSED_FLAG: AtomicBool = AtomicBool::new(false);
static ACTIVE_JOB_COUNT: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_JOBS: OnceLock<Mutex<Vec<Arc<JobSlot>>>> = OnceLock::new();
static PERMIT_POOL: OnceLock<WorkerPermitPool> = OnceLock::new();

fn active_jobs() -> &'static Mutex<Vec<Arc<JobSlot>>> {
    ACTIVE_JOBS.get_or_init(|| Mutex::new(Vec::with_capacity(MAX_CONCURRENT_JOBS)))
}

fn permit_pool() -> &'static WorkerPermitPool {
    PERMIT_POOL.get_or_init(|| {
        let (max_workers, _) = ioctl::compute_worker_plan();
        WorkerPermitPool::new(max_workers)
    })
}

struct ActiveJobGuard {
    slot: Arc<JobSlot>,
}

impl ActiveJobGuard {
    fn acquire(pkg: &str, action: &str) -> Result<Self, &'static str> {
        let mut jobs = active_jobs().lock().unwrap_or_else(|e| e.into_inner());
        if jobs.iter().any(|j| j.pkg == pkg) {
            return Err("already_running");
        }
        if jobs.len() >= MAX_CONCURRENT_JOBS {
            return Err("busy");
        }
        let slot = Arc::new(JobSlot {
            pkg: pkg.to_string(),
            cancel: AtomicBool::new(false),
            progress: JobProgress::new(),
        });
        slot.progress.begin(pkg, action);
        jobs.push(Arc::clone(&slot));
        ACTIVE_JOB_COUNT.store(jobs.len(), Ordering::Release);
        Ok(Self { slot })
    }
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        self.slot.progress.end();
        let mut jobs = active_jobs().lock().unwrap_or_else(|e| e.into_inner());
        jobs.retain(|j| !Arc::ptr_eq(j, &self.slot));
        ACTIVE_JOB_COUNT.store(jobs.len(), Ordering::Release);
    }
}

fn to_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

unsafe fn from_c_str(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    CStr::from_ptr(p).to_string_lossy().into_owned()
}

/// Frees a C string previously returned by any `padat_*` FFI function.
#[no_mangle]
pub unsafe extern "C" fn padat_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

#[no_mangle]
pub extern "C" fn padat_status_json() -> *mut c_char {
    let snapshot: Vec<Arc<JobSlot>> = active_jobs()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let refs: Vec<&JobProgress> = snapshot.iter().map(|s| &s.progress).collect();
    to_c_string(engine::status_json_multi(
        PAUSED_FLAG.load(Ordering::Relaxed),
        &refs,
        MAX_CONCURRENT_JOBS,
    ))
}

#[no_mangle]
pub extern "C" fn padat_get_policy_json() -> *mut c_char {
    let pol = Policy::load(Path::new(DEFAULT_POLICY_PATH));
    to_c_string(pol.to_json())
}

#[no_mangle]
pub unsafe extern "C" fn padat_set_policy_json(json: *const c_char) -> i32 {
    let s = from_c_str(json);
    match Policy::from_json(&s) {
        Ok(pol) => match pol.save_atomic(Path::new(DEFAULT_POLICY_PATH)) {
            Ok(()) => 0,
            Err(_) => -5, // EIO
        },
        Err(_) => -22, // EINVAL
    }
}

#[no_mangle]
pub extern "C" fn padat_set_paused(paused: bool) {
    PAUSED_FLAG.store(paused, Ordering::SeqCst);
}

#[no_mangle]
pub extern "C" fn padat_cancel_job() {
    let jobs = active_jobs().lock().unwrap_or_else(|e| e.into_inner());
    for j in jobs.iter() {
        j.cancel.store(true, Ordering::SeqCst);
    }
}

#[no_mangle]
pub unsafe extern "C" fn padat_cancel_package(pkg: *const c_char) {
    let target = from_c_str(pkg);
    if target.is_empty() {
        return;
    }
    let jobs = active_jobs().lock().unwrap_or_else(|e| e.into_inner());
    for j in jobs.iter() {
        if j.pkg == target {
            j.cancel.store(true, Ordering::SeqCst);
        }
    }
}

fn scopes_from_mask(mask: u32) -> Scopes {
    Scopes {
        apk_lib: (mask & 0x01) != 0,
        art_oat: (mask & 0x02) != 0,
        external_data: (mask & 0x04) != 0,
        obb: (mask & 0x08) != 0,
        internal_files: (mask & 0x10) != 0,
    }
}

fn profile_from_ffi(algo: u8, level: u8, cluster_kb: u16) -> CompProfile {
    let a = match algo {
        1 => CompAlgo::Lz4Hc,
        2 => CompAlgo::Zstd,
        _ => CompAlgo::Lz4,
    };
    CompProfile {
        algo: a,
        level,
        cluster_kb,
    }
    .normalized()
}

#[no_mangle]
pub unsafe extern "C" fn padat_scan_package_json(
    pkg: *const c_char,
    algo: u8,
    level: u8,
    cluster_kb: u16,
    scope_mask: u32,
) -> *mut c_char {
    let pkg = from_c_str(pkg);
    let pol = Policy::load(Path::new(DEFAULT_POLICY_PATH));
    let prof = profile_from_ffi(algo, level, cluster_kb);
    let scopes = if scope_mask == 0 {
        Scopes::FULL_APP
    } else {
        scopes_from_mask(scope_mask)
    };
    let stats = engine::scan_package(&RootPaths::default(), &pkg, prof, scopes, &pol);
    to_c_string(stats.to_json())
}

#[no_mangle]
pub unsafe extern "C" fn padat_compress_package_json(
    pkg: *const c_char,
    algo: u8,
    level: u8,
    cluster_kb: u16,
    scope_mask: u32,
    allow_running: bool,
) -> *mut c_char {
    let pkg = from_c_str(pkg);
    let guard = match ActiveJobGuard::acquire(&pkg, "compress") {
        Ok(g) => g,
        Err(err) => return to_c_string(format!("{{\"error\":\"{err}\"}}")),
    };

    let pol = Policy::load(Path::new(DEFAULT_POLICY_PATH));
    let prof = profile_from_ffi(algo, level, cluster_kb);
    let scopes = if scope_mask == 0 {
        Scopes::TIER1_ONLY
    } else {
        scopes_from_mask(scope_mask)
    };
    let ctl = RunControl {
        cancel: &guard.slot.cancel,
        paused: &PAUSED_FLAG,
        allow_running,
        thermal_pause_mc: pol.thermal_pause_mc,
        progress: Some(&guard.slot.progress),
        permits: Some(permit_pool()),
        active_jobs: Some(&ACTIVE_JOB_COUNT),
    };
    let rep = engine::compress_package(&RootPaths::default(), &pkg, prof, scopes, &pol, &ctl);
    drop(guard);
    to_c_string(rep.to_json())
}

#[no_mangle]
pub unsafe extern "C" fn padat_sync_package_json(
    pkg: *const c_char,
    algo: u8,
    level: u8,
    cluster_kb: u16,
    scope_mask: u32,
) -> *mut c_char {
    let pkg = from_c_str(pkg);
    let guard = match ActiveJobGuard::acquire(&pkg, "sync") {
        Ok(g) => g,
        Err(err) => return to_c_string(format!("{{\"error\":\"{err}\"}}")),
    };

    let pol = Policy::load(Path::new(DEFAULT_POLICY_PATH));
    let prof = profile_from_ffi(algo, level, cluster_kb);
    let scopes = if scope_mask == 0 {
        Scopes::FULL_APP
    } else {
        scopes_from_mask(scope_mask)
    };
    let ctl = RunControl {
        cancel: &guard.slot.cancel,
        paused: &PAUSED_FLAG,
        allow_running: true,
        thermal_pause_mc: pol.thermal_pause_mc,
        progress: Some(&guard.slot.progress),
        permits: Some(permit_pool()),
        active_jobs: Some(&ACTIVE_JOB_COUNT),
    };
    let rep = engine::sync_package_incremental(&RootPaths::default(), &pkg, prof, scopes, &pol, &ctl);
    drop(guard);
    to_c_string(rep.to_json())
}

#[no_mangle]
pub unsafe extern "C" fn padat_decompress_package_json(
    pkg: *const c_char,
    scope_mask: u32,
    allow_running: bool,
) -> *mut c_char {
    let pkg = from_c_str(pkg);
    let guard = match ActiveJobGuard::acquire(&pkg, "decompress") {
        Ok(g) => g,
        Err(err) => return to_c_string(format!("{{\"error\":\"{err}\"}}")),
    };

    let pol = Policy::load(Path::new(DEFAULT_POLICY_PATH));
    let scopes = if scope_mask == 0 {
        Scopes::FULL_APP
    } else {
        scopes_from_mask(scope_mask)
    };
    let ctl = RunControl {
        cancel: &guard.slot.cancel,
        paused: &PAUSED_FLAG,
        allow_running,
        thermal_pause_mc: pol.thermal_pause_mc,
        progress: Some(&guard.slot.progress),
        permits: Some(permit_pool()),
        active_jobs: Some(&ACTIVE_JOB_COUNT),
    };
    let rep = engine::decompress_package(&RootPaths::default(), &pkg, scopes, &ctl);
    drop(guard);
    to_c_string(rep.to_json())
}

#[no_mangle]
pub unsafe extern "C" fn padat_release_path_json(path: *const c_char) -> *mut c_char {
    let p = from_c_str(path);
    let rep = engine::release_path(Path::new(&p));
    to_c_string(rep.to_json())
}

#[no_mangle]
pub extern "C" fn padat_cleanup_stale_temps() -> u64 {
    let r = RootPaths::default();
    let pol = Policy::load(Path::new(DEFAULT_POLICY_PATH));
    engine::cleanup_stale_temps_for_policy(&r, &pol)
}

#[no_mangle]
pub unsafe extern "C" fn padat_apply_dir_profile(
    path: *const c_char,
    algo: u8,
    level: u8,
    cluster_kb: u16,
) -> i32 {
    let p = from_c_str(path);
    let prof = profile_from_ffi(algo, level, cluster_kb);
    match engine::apply_dir_profile(Path::new(&p), prof) {
        Ok(()) => 0,
        Err(e) => -(e.raw_os_error().unwrap_or(5)),
    }
}

#[no_mangle]
pub extern "C" fn padat_all_stats_json() -> *mut c_char {
    let stats = engine::stat_all_packages_parallel(&RootPaths::default());
    let mut out = String::with_capacity(stats.len() * 384 + 2);
    out.push('[');
    for (idx, st) in stats.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&st.to_json());
    }
    out.push(']');
    to_c_string(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_job_registry_allows_3_parallel_and_per_pkg_cancel() {
        let g1 = ActiveJobGuard::acquire("com.test.a", "compress").expect("slot 1");
        let g2 = ActiveJobGuard::acquire("com.test.b", "compress").expect("slot 2");
        let g3 = ActiveJobGuard::acquire("com.test.c", "decompress").expect("slot 3");
        // Duplicate package rejected
        assert!(ActiveJobGuard::acquire("com.test.a", "compress").is_err());
        // 4th concurrent job rejected with busy
        assert_eq!(ActiveJobGuard::acquire("com.test.d", "compress").err(), Some("busy"));
        assert_eq!(ACTIVE_JOB_COUNT.load(Ordering::Acquire), 3);

        // Cancel only pkg B
        let c_b = CString::new("com.test.b").unwrap();
        unsafe { padat_cancel_package(c_b.as_ptr()) };
        assert!(!g1.slot.cancel.load(Ordering::SeqCst));
        assert!(g2.slot.cancel.load(Ordering::SeqCst));
        assert!(!g3.slot.cancel.load(Ordering::SeqCst));

        // Status JSON exposes all 3 active jobs
        let ptr = padat_status_json();
        let json = unsafe { from_c_str(ptr) };
        unsafe { padat_free_string(ptr) };
        assert!(json.contains("\"active_job_count\":3"));
        assert!(json.contains("\"com.test.a\""));
        assert!(json.contains("\"com.test.b\""));
        assert!(json.contains("\"com.test.c\""));

        drop(g2);
        assert_eq!(ACTIVE_JOB_COUNT.load(Ordering::Acquire), 2);
        let g4 = ActiveJobGuard::acquire("com.test.d", "compress").expect("slot freed");
        drop((g1, g3, g4));
        assert_eq!(ACTIVE_JOB_COUNT.load(Ordering::Acquire), 0);
    }
}
