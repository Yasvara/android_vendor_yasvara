// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Pure Rust vendor.qti.hardware.dsp.IDspService/default AIDL HAL daemon
// over /dev/fastrpc-cdsp with handwritten ARM64 NEON SIMD session lookup
// and zero C++ / proprietary dependencies (SPEC-0000).

use std::ffi::c_void;
use std::os::raw::{c_char, c_int};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

// ---------------------------------------------------------------------------
// libbinder_ndk + liblog C ABI bindings (zero C++ runtime needed)
// ---------------------------------------------------------------------------

#[repr(C)]
struct AIBinder {
    _private: [u8; 0],
}

#[repr(C)]
struct AIBinder_Class {
    _private: [u8; 0],
}

#[repr(C)]
struct AParcel {
    _private: [u8; 0],
}

type BinderStatus = i32;
type TransactionCode = u32;

const STATUS_OK: BinderStatus = 0;
const STATUS_UNKNOWN_TRANSACTION: BinderStatus = -2; // -ENOENT / UNKNOWN_TRANSACTION
const STATUS_BAD_VALUE: BinderStatus = -22;

const FIRST_CALL_TRANSACTION: TransactionCode = 1;
const INTERFACE_VERSION_TRANSACTION: TransactionCode = 0x00ff_ffff;
const INTERFACE_HASH_TRANSACTION: TransactionCode = 0x00ff_fffe;

const DSP_INTERFACE_VERSION: i32 = 1;
const DSP_INTERFACE_HASH: &[u8] = b"a39f16381aea2547ff29de3feb0918b2797d9af1\0";
const DSP_SERVICE_DESC: &[u8] = b"vendor.qti.hardware.dsp.IDspService\0";
const DSP_SERVICE_INSTANCE: &[u8] = b"vendor.qti.hardware.dsp.IDspService/default\0";
const DSP_MANAGER_DESC: &[u8] = b"vendor.qti.hardware.dsp.IDspManager\0";

const CDSP_DOMAIN_ID: i32 = 3;
const FASTRPC_CDSP_DEV: &[u8] = b"/dev/fastrpc-cdsp\0";

const DSP_SUCCESS: i32 = 0;
const DSP_ERROR_FAILED: i32 = -1;

type OnCreateFn = unsafe extern "C" fn(args: *mut c_void) -> *mut c_void;
type OnDestroyFn = unsafe extern "C" fn(user_data: *mut c_void);
type OnTransactFn = unsafe extern "C" fn(
    binder: *mut AIBinder,
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus;

extern "C" {
    fn AIBinder_Class_define(
        interface_descriptor: *const c_char,
        on_create: OnCreateFn,
        on_destroy: OnDestroyFn,
        on_transact: OnTransactFn,
    ) -> *mut AIBinder_Class;
    fn AIBinder_new(clazz: *const AIBinder_Class, args: *mut c_void) -> *mut AIBinder;
    fn AIBinder_getUserData(binder: *mut AIBinder) -> *mut c_void;
    fn AIBinder_markVintfStability(binder: *mut AIBinder);
    fn AIBinder_decStrong(binder: *mut AIBinder);

    fn AServiceManager_addService(binder: *mut AIBinder, instance: *const c_char) -> BinderStatus;
    fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32) -> bool;
    fn ABinderProcess_startThreadPool();
    fn ABinderProcess_joinThreadPool();

    fn AParcel_getDataPosition(parcel: *const AParcel) -> i32;
    fn AParcel_setDataPosition(parcel: *const AParcel, position: i32) -> BinderStatus;
    fn AParcel_readInt32(parcel: *const AParcel, value: *mut i32) -> BinderStatus;
    fn AParcel_writeInt32(parcel: *mut AParcel, value: i32) -> BinderStatus;
    fn AParcel_writeString(parcel: *mut AParcel, string: *const c_char, length: i32) -> BinderStatus;
    fn AParcel_writeStrongBinder(parcel: *mut AParcel, binder: *mut AIBinder) -> BinderStatus;
    fn AParcel_writeParcelFileDescriptor(parcel: *mut AParcel, fd: c_int) -> BinderStatus;

    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

const LOG_INFO: c_int = 4;
const LOG_WARN: c_int = 5;
const LOG_ERROR: c_int = 6;
const LOG_TAG: &[u8] = b"yasvara_dspservice\0";

#[inline]
fn log_msg(prio: c_int, msg: &str) {
    let mut buf = [0u8; 256];
    let n = msg.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&msg.as_bytes()[..n]);
    buf[n] = 0;
    unsafe {
        __android_log_write(prio, LOG_TAG.as_ptr().cast(), buf.as_ptr().cast());
    }
}

// ---------------------------------------------------------------------------
// Handwritten ARM64 NEON SIMD 16-slot domain table lookup (zero SVE/SVE2)
// ---------------------------------------------------------------------------

const MAX_DOMAIN_SLOTS: usize = 16;
const EMPTY_TAG: u8 = 0xFF;

/// Find `needle` in a 16-byte aligned tag array using a single 128-bit NEON
/// vector compare + horizontal max + nibble-packed bitmask (`vshrn_n_u16`).
#[inline]
fn neon_find_tag16(tags: &[u8; MAX_DOMAIN_SLOTS], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        let v = vld1q_u8(tags.as_ptr());
        let target = vdupq_n_u8(needle);
        let eq = vceqq_u8(v, target);
        if vmaxvq_u8(eq) == 0 {
            return None;
        }
        let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
        let mask: u64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
        if mask != 0 {
            return Some((mask.trailing_zeros() >> 2) as usize);
        }
        None
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        tags.iter().position(|&t| t == needle)
    }
}

// ---------------------------------------------------------------------------
// Per-session FastRPC fd table (cache-line aligned, zero heap churn)
// ---------------------------------------------------------------------------

#[repr(align(64))]
struct DspSessionInner {
    /// Domain tag per slot (`0xFF` = unused); scanned in 1 NEON op.
    domain_tags: [u8; MAX_DOMAIN_SLOTS],
    /// Open `/dev/fastrpc-*` file descriptor per slot (`-1` = closed).
    fds: [c_int; MAX_DOMAIN_SLOTS],
}

impl DspSessionInner {
    const fn new() -> Self {
        Self {
            domain_tags: [EMPTY_TAG; MAX_DOMAIN_SLOTS],
            fds: [-1; MAX_DOMAIN_SLOTS],
        }
    }

    fn open_domain(&mut self, domain: i32) -> (i32, c_int) {
        let eff = (domain & 0x3) as u8;
        if eff as i32 != CDSP_DOMAIN_ID {
            log_msg(LOG_WARN, "openSession: unsupported DSP domain (only CDSP=3 supported)");
            return (DSP_ERROR_FAILED, -1);
        }

        // Fast NEON check: already open in this session?
        if let Some(idx) = neon_find_tag16(&self.domain_tags, eff) {
            let fd = self.fds[idx];
            if fd >= 0 {
                return (DSP_SUCCESS, fd);
            }
        }

        // Find a free slot via NEON.
        let Some(slot) = neon_find_tag16(&self.domain_tags, EMPTY_TAG) else {
            log_msg(LOG_ERROR, "openSession: session domain table full");
            return (DSP_ERROR_FAILED, -1);
        };

        // Match Qualcomm DspManager::open_fastrpc_dev: O_RDONLY | O_NONBLOCK (0x800).
        let fd = unsafe {
            libc::open(
                FASTRPC_CDSP_DEV.as_ptr().cast(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            log_msg(LOG_ERROR, "openSession: failed to open /dev/fastrpc-cdsp");
            return (DSP_ERROR_FAILED, -1);
        }

        self.domain_tags[slot] = eff;
        self.fds[slot] = fd;
        (DSP_SUCCESS, fd)
    }

    fn close_domain(&mut self, domain: i32) -> i32 {
        let eff = (domain & 0x3) as u8;
        if let Some(idx) = neon_find_tag16(&self.domain_tags, eff) {
            let fd = self.fds[idx];
            if fd >= 0 {
                unsafe {
                    libc::close(fd);
                }
            }
            self.fds[idx] = -1;
            self.domain_tags[idx] = EMPTY_TAG;
            return DSP_SUCCESS;
        }
        DSP_ERROR_FAILED
    }

    fn close_all(&mut self) {
        for i in 0..MAX_DOMAIN_SLOTS {
            if self.fds[i] >= 0 {
                unsafe {
                    libc::close(self.fds[i]);
                }
                self.fds[i] = -1;
            }
            self.domain_tags[i] = EMPTY_TAG;
        }
    }
}

struct DspSession {
    _session_id: u64,
    inner: Mutex<DspSessionInner>,
}

impl Drop for DspSession {
    fn drop(&mut self) {
        if let Ok(mut g) = self.inner.lock() {
            g.close_all();
        }
    }
}

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static mut MANAGER_CLASS: *mut AIBinder_Class = ptr::null_mut();

// ---------------------------------------------------------------------------
// Parcelable helpers (exact bit-for-bit V1 NDK wire format)
// ---------------------------------------------------------------------------

unsafe fn read_dsp_domain(parcel: *const AParcel) -> Result<i32, BinderStatus> {
    let mut non_null: i32 = 0;
    let st = AParcel_readInt32(parcel, &mut non_null);
    if st != STATUS_OK {
        return Err(st);
    }
    if non_null == 0 {
        return Err(STATUS_BAD_VALUE);
    }
    let start = AParcel_getDataPosition(parcel);
    let mut size: i32 = 0;
    let st = AParcel_readInt32(parcel, &mut size);
    if st != STATUS_OK || size < 4 {
        return Err(STATUS_BAD_VALUE);
    }
    let mut domain: i32 = -1;
    let st = AParcel_readInt32(parcel, &mut domain);
    if st != STATUS_OK {
        return Err(st);
    }
    let _ = AParcel_setDataPosition(parcel, start.saturating_add(size));
    Ok(domain)
}

unsafe fn write_native_handle(parcel: *mut AParcel, fd: c_int) -> BinderStatus {
    let start = AParcel_getDataPosition(parcel);
    let st = AParcel_writeInt32(parcel, 0);
    if st != STATUS_OK {
        return st;
    }

    // ParcelFileDescriptor[] fds
    if fd >= 0 {
        let st = AParcel_writeInt32(parcel, 1);
        if st != STATUS_OK {
            return st;
        }
        let st = AParcel_writeParcelFileDescriptor(parcel, fd);
        if st != STATUS_OK {
            return st;
        }
    } else {
        let st = AParcel_writeInt32(parcel, 0);
        if st != STATUS_OK {
            return st;
        }
    }

    // int[] ints (empty)
    let st = AParcel_writeInt32(parcel, 0);
    if st != STATUS_OK {
        return st;
    }

    let end = AParcel_getDataPosition(parcel);
    let _ = AParcel_setDataPosition(parcel, start);
    let _ = AParcel_writeInt32(parcel, end - start);
    let _ = AParcel_setDataPosition(parcel, end);
    STATUS_OK
}

unsafe fn write_fastrpc_dev(parcel: *mut AParcel, err: i32, fd: c_int) -> BinderStatus {
    // Non-null FastrpcDev parcelable header
    let st = AParcel_writeInt32(parcel, 1);
    if st != STATUS_OK {
        return st;
    }

    let start = AParcel_getDataPosition(parcel);
    let st = AParcel_writeInt32(parcel, 0);
    if st != STATUS_OK {
        return st;
    }

    // DSPError err
    let st = AParcel_writeInt32(parcel, err);
    if st != STATUS_OK {
        return st;
    }

    // Non-null NativeHandle marker + NativeHandle
    let st = AParcel_writeInt32(parcel, 1);
    if st != STATUS_OK {
        return st;
    }
    let st = write_native_handle(parcel, fd);
    if st != STATUS_OK {
        return st;
    }

    let end = AParcel_getDataPosition(parcel);
    let _ = AParcel_setDataPosition(parcel, start);
    let _ = AParcel_writeInt32(parcel, end - start);
    let _ = AParcel_setDataPosition(parcel, end);
    STATUS_OK
}

unsafe fn write_ok_status(parcel: *mut AParcel) -> BinderStatus {
    // EX_NONE = 0
    AParcel_writeInt32(parcel, 0)
}

unsafe fn write_interface_version(out_parcel: *mut AParcel) -> BinderStatus {
    let st = write_ok_status(out_parcel);
    if st != STATUS_OK {
        return st;
    }
    AParcel_writeInt32(out_parcel, DSP_INTERFACE_VERSION)
}

unsafe fn write_interface_hash(out_parcel: *mut AParcel) -> BinderStatus {
    let st = write_ok_status(out_parcel);
    if st != STATUS_OK {
        return st;
    }
    AParcel_writeString(
        out_parcel,
        DSP_INTERFACE_HASH.as_ptr().cast(),
        (DSP_INTERFACE_HASH.len() - 1) as i32,
    )
}

// ---------------------------------------------------------------------------
// IDspManager binder callbacks
// ---------------------------------------------------------------------------

unsafe extern "C" fn manager_on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn manager_on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        drop(Box::from_raw(user_data as *mut DspSession));
    }
}

unsafe extern "C" fn manager_on_transact(
    binder: *mut AIBinder,
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus {
    match code {
        // closeSession(in DSPDomain domain) -> DSPError
        FIRST_CALL_TRANSACTION => {
            let domain = match read_dsp_domain(in_parcel) {
                Ok(d) => d,
                Err(st) => return st,
            };
            let ptr = AIBinder_getUserData(binder) as *mut DspSession;
            let err = if !ptr.is_null() {
                (*ptr)
                    .inner
                    .lock()
                    .map(|mut g| g.close_domain(domain))
                    .unwrap_or(DSP_ERROR_FAILED)
            } else {
                DSP_ERROR_FAILED
            };
            let st = write_ok_status(out_parcel);
            if st != STATUS_OK {
                return st;
            }
            AParcel_writeInt32(out_parcel, err)
        }
        // openSession(in DSPDomain domain) -> FastrpcDev
        x if x == FIRST_CALL_TRANSACTION + 1 => {
            let domain = match read_dsp_domain(in_parcel) {
                Ok(d) => d,
                Err(st) => return st,
            };
            let ptr = AIBinder_getUserData(binder) as *mut DspSession;
            let (err, fd) = if !ptr.is_null() {
                (*ptr)
                    .inner
                    .lock()
                    .map(|mut g| g.open_domain(domain))
                    .unwrap_or((DSP_ERROR_FAILED, -1))
            } else {
                (DSP_ERROR_FAILED, -1)
            };
            let st = write_ok_status(out_parcel);
            if st != STATUS_OK {
                return st;
            }
            write_fastrpc_dev(out_parcel, err, fd)
        }
        INTERFACE_VERSION_TRANSACTION => write_interface_version(out_parcel),
        INTERFACE_HASH_TRANSACTION => write_interface_hash(out_parcel),
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

// ---------------------------------------------------------------------------
// IDspService binder callbacks
// ---------------------------------------------------------------------------

unsafe extern "C" fn service_on_create(_args: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}

unsafe extern "C" fn service_on_destroy(_user_data: *mut c_void) {}

unsafe extern "C" fn service_on_transact(
    _binder: *mut AIBinder,
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus {
    match code {
        // getNewDSPSession(int32 domain) -> IDspManager
        FIRST_CALL_TRANSACTION => {
            let mut _domain: i32 = 0;
            let st = AParcel_readInt32(in_parcel, &mut _domain);
            if st != STATUS_OK {
                return st;
            }

            let session = Box::new(DspSession {
                _session_id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
                inner: Mutex::new(DspSessionInner::new()),
            });
            let raw = Box::into_raw(session) as *mut c_void;
            let mgr_binder = AIBinder_new(MANAGER_CLASS, raw);
            if mgr_binder.is_null() {
                drop(Box::from_raw(raw as *mut DspSession));
                return STATUS_BAD_VALUE;
            }
            AIBinder_markVintfStability(mgr_binder);

            let st = write_ok_status(out_parcel);
            if st != STATUS_OK {
                AIBinder_decStrong(mgr_binder);
                return st;
            }
            let st = AParcel_writeStrongBinder(out_parcel, mgr_binder);
            AIBinder_decStrong(mgr_binder);
            st
        }
        INTERFACE_VERSION_TRANSACTION => write_interface_version(out_parcel),
        INTERFACE_HASH_TRANSACTION => write_interface_hash(out_parcel),
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn main() {
    unsafe {
        ABinderProcess_setThreadPoolMaxThreadCount(4);

        MANAGER_CLASS = AIBinder_Class_define(
            DSP_MANAGER_DESC.as_ptr().cast(),
            manager_on_create,
            manager_on_destroy,
            manager_on_transact,
        );
        let svc_class = AIBinder_Class_define(
            DSP_SERVICE_DESC.as_ptr().cast(),
            service_on_create,
            service_on_destroy,
            service_on_transact,
        );
        if MANAGER_CLASS.is_null() || svc_class.is_null() {
            log_msg(LOG_ERROR, "Failed to define IDspService/IDspManager binder classes");
            std::process::exit(1);
        }

        let svc_binder = AIBinder_new(svc_class, ptr::null_mut());
        if svc_binder.is_null() {
            log_msg(LOG_ERROR, "Failed to allocate IDspService binder");
            std::process::exit(1);
        }
        AIBinder_markVintfStability(svc_binder);

        let st = AServiceManager_addService(svc_binder, DSP_SERVICE_INSTANCE.as_ptr().cast());
        AIBinder_decStrong(svc_binder);
        if st != STATUS_OK {
            log_msg(LOG_ERROR, "Failed to register vendor.qti.hardware.dsp.IDspService/default");
            std::process::exit(1);
        }

        log_msg(
            LOG_INFO,
            "Yasvara Rust dspservice registered vendor.qti.hardware.dsp.IDspService/default",
        );
        ABinderProcess_startThreadPool();
        ABinderProcess_joinThreadPool();
    }
}
