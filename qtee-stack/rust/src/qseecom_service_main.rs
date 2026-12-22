// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Pure-Rust + ARM64 NEON rewrite of vendor.qti.hardware.qseecom@1.0-service
// (replaces both vendor.qti.hardware.qseecom@1.0-service and vendor.qti.hardware.qseecom@1.0-impl.so).
//
// Implements AIDL vendor.qti.hardware.qseecom.IQSEECom/default (V1, hash 0a4f3d836ef0278f37061c1736d4de4734d68e46)
// directly over libbinder_ndk.so + libQSEEComAPI.so with Rust ownership & thread-safe handle tracking.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CString};
use std::ptr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

use yasvara_qtee_neon::{crc32c, neon_has_nul};

const LOG_TAG: &[u8] = b"qseecom_yasvara\0";
const ANDROID_LOG_INFO: i32 = 4;
const ANDROID_LOG_ERROR: i32 = 6;

const DESCRIPTOR: &[u8] = b"vendor.qti.hardware.qseecom.IQSEECom\0";
const INSTANCE: &[u8] = b"vendor.qti.hardware.qseecom.IQSEECom/default\0";
const INTERFACE_VERSION: i32 = 1;
const INTERFACE_HASH: &[u8] = b"0a4f3d836ef0278f37061c1736d4de4734d68e46\0";

// Verified exact transaction codes from vendor.qti.hardware.qseecom-V1-ndk.so
const TX_APP_LOAD_QUERY: u32 = 1;
const TX_GET_APP_INFO: u32 = 2;
const TX_RECEIVE_REQUEST: u32 = 3;
const TX_REGISTER_LISTENER: u32 = 4;
const TX_SCALE_BUS_BANDWIDTH: u32 = 5;
const TX_SEND_COMMAND: u32 = 6;
const TX_SEND_MODIFIED_COMMAND: u32 = 7;
const TX_SEND_MODIFIED_RESPONSE: u32 = 8;
const TX_SEND_RESPONSE: u32 = 9;
const TX_SET_BANDWIDTH: u32 = 10;
const TX_SHUTDOWN_APP: u32 = 11;
const TX_START_APP: u32 = 12;
const TX_START_APP_V2: u32 = 13;
const TX_UNREGISTER_LISTENER: u32 = 14;
const TX_GET_INTERFACE_VERSION: u32 = 16777215;
const TX_GET_INTERFACE_HASH: u32 = 16777214;

const STATUS_OK: i32 = 0;
const STATUS_UNKNOWN_TRANSACTION: i32 = -2;
const STATUS_BAD_VALUE: i32 = -22;
const EX_NONE: i32 = 0;
const EX_SERVICE_SPECIFIC: i32 = -8;

// Opaque Binder NDK types
#[repr(C)]
struct AIBinder {
    _private: [u8; 0],
}
#[repr(C)]
struct AIBinderClass {
    _private: [u8; 0],
}
#[repr(C)]
struct AParcel {
    _private: [u8; 0],
}
#[repr(C)]
struct AIBinderDeathRecipient {
    _private: [u8; 0],
}

// Verified QSEECom_handle layout (offset 0x00 = ion_sbuffer, offset 0x0c = ion_fd)
#[repr(C)]
struct QSEEComHandle {
    ion_sbuffer: *mut u8,
    _reserved: u32,
    ion_fd: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct QSEEComIonFdData {
    fd: i32,
    cmd_buf_offset: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct QSEEComIonFdInfo {
    data: [QSEEComIonFdData; 4],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct QSEEComAppInfo {
    is_app_loaded: u8,
    _pad: [u8; 3],
    app_id: i32,
    app_arch: [u8; 64],
}

impl Default for QSEEComAppInfo {
    fn default() -> Self {
        Self {
            is_app_loaded: 0,
            _pad: [0; 3],
            app_id: 0,
            app_arch: [0; 64],
        }
    }
}

type OnCreateFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type OnDestroyFn = unsafe extern "C" fn(*mut c_void);
type OnTransactFn = unsafe extern "C" fn(*mut AIBinder, u32, *const AParcel, *mut AParcel) -> i32;
type OnDeathFn = unsafe extern "C" fn(*mut c_void);

type StringAllocatorFn = unsafe extern "C" fn(*mut c_void, i32, *mut *mut c_char) -> bool;

extern "C" {
    fn __android_log_write(prio: i32, tag: *const c_char, text: *const c_char) -> i32;

    // libbinder_ndk
    fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32) -> bool;
    fn ABinderProcess_startThreadPool();
    fn ABinderProcess_joinThreadPool();
    fn AIBinder_Class_define(
        descriptor: *const c_char,
        on_create: OnCreateFn,
        on_destroy: OnDestroyFn,
        on_transact: OnTransactFn,
    ) -> *mut AIBinderClass;
    fn AIBinder_new(clazz: *const AIBinderClass, args: *mut c_void) -> *mut AIBinder;
    fn AIBinder_markVintfStability(binder: *mut AIBinder);
    fn AIBinder_decStrong(binder: *mut AIBinder);
    fn AIBinder_getCallingPid() -> i32;
    fn AIBinder_DeathRecipient_new(on_death: OnDeathFn) -> *mut AIBinderDeathRecipient;
    fn AIBinder_DeathRecipient_delete(recipient: *mut AIBinderDeathRecipient);
    fn AIBinder_linkToDeath(
        binder: *mut AIBinder,
        recipient: *mut AIBinderDeathRecipient,
        cookie: *mut c_void,
    ) -> i32;
    fn AIBinder_unlinkToDeath(
        binder: *mut AIBinder,
        recipient: *mut AIBinderDeathRecipient,
        cookie: *mut c_void,
    ) -> i32;
    fn AServiceManager_addService(binder: *mut AIBinder, instance: *const c_char) -> i32;

    fn AParcel_getDataPosition(parcel: *const AParcel) -> i32;
    fn AParcel_setDataPosition(parcel: *const AParcel, pos: i32) -> i32;
    fn AParcel_readInt32(parcel: *const AParcel, out: *mut i32) -> i32;
    fn AParcel_readInt64(parcel: *const AParcel, out: *mut i64) -> i32;
    fn AParcel_readBool(parcel: *const AParcel, out: *mut bool) -> i32;
    fn AParcel_readString(
        parcel: *const AParcel,
        data: *mut c_void,
        allocator: StringAllocatorFn,
    ) -> i32;
    fn AParcel_readStrongBinder(parcel: *const AParcel, out: *mut *mut AIBinder) -> i32;
    fn AParcel_readParcelFileDescriptor(parcel: *const AParcel, out_fd: *mut i32) -> i32;

    fn AParcel_writeInt32(parcel: *mut AParcel, val: i32) -> i32;
    fn AParcel_writeInt64(parcel: *mut AParcel, val: i64) -> i32;
    fn AParcel_writeBool(parcel: *mut AParcel, val: bool) -> i32;
    fn AParcel_writeString(parcel: *mut AParcel, s: *const c_char, len: i32) -> i32;
    fn AParcel_writeByteArray(parcel: *mut AParcel, data: *const i8, len: i32) -> i32;
    fn AParcel_writeParcelFileDescriptor(parcel: *mut AParcel, fd: i32) -> i32;

    // libQSEEComAPI
    fn QSEECom_start_app(
        handle: *mut *mut QSEEComHandle,
        path: *const c_char,
        fname: *const c_char,
        sb_size: u32,
    ) -> c_int;
    fn QSEECom_start_app_V2(
        handle: *mut *mut QSEEComHandle,
        fname: *const c_char,
        img_buf: *const u8,
        img_len: u32,
        sb_size: u32,
    ) -> c_int;
    fn QSEECom_shutdown_app(handle: *mut *mut QSEEComHandle) -> c_int;
    fn QSEECom_send_cmd(
        handle: *mut QSEEComHandle,
        send_buf: *mut c_void,
        sbuf_len: u32,
        rcv_buf: *mut c_void,
        rbuf_len: u32,
    ) -> c_int;
    fn QSEECom_send_modified_cmd(
        handle: *mut QSEEComHandle,
        send_buf: *mut c_void,
        sbuf_len: u32,
        resp_buf: *mut c_void,
        rbuf_len: u32,
        ifd_data: *mut QSEEComIonFdInfo,
    ) -> c_int;
    fn QSEECom_send_modified_cmd_64(
        handle: *mut QSEEComHandle,
        send_buf: *mut c_void,
        sbuf_len: u32,
        resp_buf: *mut c_void,
        rbuf_len: u32,
        ifd_data: *mut QSEEComIonFdInfo,
    ) -> c_int;
    fn QSEECom_register_listener(
        handle: *mut *mut QSEEComHandle,
        lstnr_id: u32,
        sb_length: u32,
        flags: u32,
    ) -> c_int;
    fn QSEECom_unregister_listener(handle: *mut QSEEComHandle) -> c_int;
    fn QSEECom_receive_req(
        handle: *mut QSEEComHandle,
        buf: *mut c_void,
        len: u32,
    ) -> c_int;
    fn QSEECom_send_resp(handle: *mut QSEEComHandle, send_buf: *mut c_void, len: u32) -> c_int;
    fn QSEECom_send_modified_resp(
        handle: *mut QSEEComHandle,
        send_buf: *mut c_void,
        len: u32,
        ifd_data: *mut QSEEComIonFdInfo,
    ) -> c_int;
    fn QSEECom_send_modified_resp_64(
        handle: *mut QSEEComHandle,
        send_buf: *mut c_void,
        len: u32,
        ifd_data: *mut QSEEComIonFdInfo,
    ) -> c_int;
    fn QSEECom_set_bandwidth(handle: *mut QSEEComHandle, high: bool) -> c_int;
    fn QSEECom_scale_bus_bandwidth(handle: *mut QSEEComHandle, mode: c_int) -> c_int;
    fn QSEECom_app_load_query(handle: *mut QSEEComHandle, app_name: *const c_char) -> c_int;
    fn QSEECom_get_app_info(handle: *mut QSEEComHandle, info: *mut QSEEComAppInfo) -> c_int;
}

#[inline]
fn log_msg(prio: i32, msg: &str) {
    let mut buf = [0u8; 256];
    let n = msg.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&msg.as_bytes()[..n]);
    buf[n] = 0;
    unsafe {
        __android_log_write(
            prio,
            LOG_TAG.as_ptr() as *const c_char,
            buf.as_ptr() as *const c_char,
        );
    }
}

struct HandleEntry {
    pid: i32,
    handle: *mut QSEEComHandle,
    sb_size: usize,
    is_listener: bool,
    cb_binder: *mut AIBinder,
    death_recipient: *mut AIBinderDeathRecipient,
    cookie_ptr: *mut i64,
}

unsafe impl Send for HandleEntry {}

struct ServiceState {
    handles: Mutex<HashMap<i64, HandleEntry>>,
    next_id: AtomicI64,
}

static STATE: OnceLock<ServiceState> = OnceLock::new();

fn state() -> &'static ServiceState {
    STATE.get_or_init(|| ServiceState {
        handles: Mutex::new(HashMap::new()),
        next_id: AtomicI64::new(1),
    })
}

unsafe extern "C" fn on_client_died(cookie: *mut c_void) {
    if cookie.is_null() {
        return;
    }
    let id = *(cookie as *const i64);
    let mut map = state().handles.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut entry) = map.remove(&id) {
        if !entry.handle.is_null() {
            if entry.is_listener {
                let _ = QSEECom_unregister_listener(entry.handle);
            } else {
                let _ = QSEECom_shutdown_app(&mut entry.handle);
            }
        }
        if !entry.cb_binder.is_null() {
            AIBinder_decStrong(entry.cb_binder);
        }
        if !entry.death_recipient.is_null() {
            AIBinder_DeathRecipient_delete(entry.death_recipient);
        }
        drop(Box::from_raw(entry.cookie_ptr));
    }
}

fn register_handle(
    pid: i32,
    handle: *mut QSEEComHandle,
    sb_size: usize,
    is_listener: bool,
    cb_binder: *mut AIBinder,
) -> i64 {
    let seq = state().next_id.fetch_add(1, Ordering::AcqRel);
    // Mix sequence with HW CRC32C of (pid, seq) so handle IDs are non-trivial & unique
    let mut tag_bytes = [0u8; 12];
    tag_bytes[0..4].copy_from_slice(&pid.to_le_bytes());
    tag_bytes[4..12].copy_from_slice(&seq.to_le_bytes());
    let tag = crc32c(0x5153_4545, &tag_bytes) as i64;
    let id = ((tag & 0x7FFF_FFFF) << 32) | (seq & 0xFFFF_FFFF);

    let (death_recipient, cookie_ptr) = if !cb_binder.is_null() {
        unsafe {
            let dr = AIBinder_DeathRecipient_new(on_client_died);
            let cookie = Box::into_raw(Box::new(id));
            if !dr.is_null() {
                let _ = AIBinder_linkToDeath(cb_binder, dr, cookie as *mut c_void);
            }
            (dr, cookie)
        }
    } else {
        (ptr::null_mut(), ptr::null_mut())
    };

    let mut map = state().handles.lock().unwrap_or_else(|e| e.into_inner());
    map.insert(
        id,
        HandleEntry {
            pid,
            handle,
            sb_size,
            is_listener,
            cb_binder,
            death_recipient,
            cookie_ptr,
        },
    );
    id
}

fn find_handle(pid: i32, id: i64) -> Option<(*mut QSEEComHandle, usize)> {
    let map = state().handles.lock().unwrap_or_else(|e| e.into_inner());
    map.get(&id).filter(|e| e.pid == pid).map(|e| (e.handle, e.sb_size))
}

#[inline]
unsafe fn checked_sbuffer_ptr(h: *mut QSEEComHandle, sb_size: usize, off: u32, len: u32) -> Option<*mut c_void> {
    if h.is_null() {
        return None;
    }
    let base = (*h).ion_sbuffer;
    if base.is_null() {
        return None;
    }
    let o = off as usize;
    let l = len as usize;
    if sb_size > 0 {
        let end = o.checked_add(l)?;
        if end > sb_size {
            return None;
        }
    }
    Some(base.add(o) as *mut c_void)
}

fn remove_handle(pid: i32, id: i64) -> Option<HandleEntry> {
    let mut map = state().handles.lock().unwrap_or_else(|e| e.into_inner());
    if map.get(&id).map_or(false, |e| e.pid == pid) {
        map.remove(&id)
    } else {
        None
    }
}

unsafe extern "C" fn rust_string_alloc(
    data: *mut c_void,
    len: i32,
    out_buf: *mut *mut c_char,
) -> bool {
    if len < 0 || data.is_null() || out_buf.is_null() {
        return false;
    }
    let v = &mut *(data as *mut Vec<u8>);
    v.resize(len as usize, 0);
    *out_buf = v.as_mut_ptr() as *mut c_char;
    true
}

unsafe fn read_aidl_string(p: *const AParcel) -> Result<String, i32> {
    let mut buf: Vec<u8> = Vec::new();
    let st = AParcel_readString(p, (&mut buf as *mut Vec<u8>) as *mut c_void, rust_string_alloc);
    if st != STATUS_OK {
        return Err(st);
    }
    if buf.last() == Some(&0) {
        buf.pop();
    }
    if neon_has_nul(&buf) {
        return Err(STATUS_BAD_VALUE);
    }
    String::from_utf8(buf).map_err(|_| STATUS_BAD_VALUE)
}

// AIDL parcelable helpers (exact 1:1 with vendor.qti.hardware.qseecom-V1-ndk.so)
unsafe fn read_parcelable_header(p: *const AParcel) -> Result<(i32, i32), i32> {
    let mut present: i32 = 0;
    let st = AParcel_readInt32(p, &mut present);
    if st != STATUS_OK || present == 0 {
        return Err(STATUS_BAD_VALUE);
    }
    let start = AParcel_getDataPosition(p);
    let mut size: i32 = 0;
    let st = AParcel_readInt32(p, &mut size);
    if st != STATUS_OK || size < 4 {
        return Err(STATUS_BAD_VALUE);
    }
    Ok((start, size))
}

unsafe fn finish_parcelable_read(p: *const AParcel, start: i32, size: i32) -> i32 {
    AParcel_setDataPosition(p, start.saturating_add(size))
}

unsafe fn read_app_handle(p: *const AParcel) -> Result<i64, i32> {
    let (start, size) = read_parcelable_header(p)?;
    let mut handle: i64 = 0;
    let st = AParcel_readInt64(p, &mut handle);
    let _ = finish_parcelable_read(p, start, size);
    if st != STATUS_OK {
        Err(st)
    } else {
        Ok(handle)
    }
}

unsafe fn write_app_handle(p: *mut AParcel, handle: i64) -> i32 {
    let _ = AParcel_writeInt32(p, 1);
    let start = AParcel_getDataPosition(p);
    let _ = AParcel_writeInt32(p, 0);
    let _ = AParcel_writeInt64(p, handle);
    let end = AParcel_getDataPosition(p);
    let _ = AParcel_setDataPosition(p, start);
    let _ = AParcel_writeInt32(p, end - start);
    AParcel_setDataPosition(p, end)
}

unsafe fn read_buffer(p: *const AParcel) -> Result<(u32, u32), i32> {
    let (start, size) = read_parcelable_header(p)?;
    let mut offset: i32 = 0;
    let mut len: i32 = 0;
    let st1 = AParcel_readInt32(p, &mut offset);
    let st2 = AParcel_readInt32(p, &mut len);
    let _ = finish_parcelable_read(p, start, size);
    if st1 != STATUS_OK || st2 != STATUS_OK || offset < 0 || len < 0 {
        Err(STATUS_BAD_VALUE)
    } else {
        Ok((offset as u32, len as u32))
    }
}

unsafe fn read_native_handle_fds(p: *const AParcel) -> Result<Vec<i32>, i32> {
    let (start, size) = read_parcelable_header(p)?;
    let mut num_fds: i32 = 0;
    if AParcel_readInt32(p, &mut num_fds) != STATUS_OK || num_fds < 0 || num_fds > 16 {
        let _ = finish_parcelable_read(p, start, size);
        return Err(STATUS_BAD_VALUE);
    }
    let mut fds = Vec::with_capacity(num_fds as usize);
    for _ in 0..num_fds {
        let mut fd: i32 = -1;
        if AParcel_readParcelFileDescriptor(p, &mut fd) != STATUS_OK {
            for old in &fds {
                libc::close(*old);
            }
            let _ = finish_parcelable_read(p, start, size);
            return Err(STATUS_BAD_VALUE);
        }
        fds.push(fd);
    }
    let _ = finish_parcelable_read(p, start, size);
    Ok(fds)
}

unsafe fn write_native_handle_one_fd(p: *mut AParcel, fd: i32) -> i32 {
    let _ = AParcel_writeInt32(p, 1); // non-null NativeHandle
    let start = AParcel_getDataPosition(p);
    let _ = AParcel_writeInt32(p, 0);
    if fd >= 0 {
        let _ = AParcel_writeInt32(p, 1); // fds.len = 1
        let _ = AParcel_writeParcelFileDescriptor(p, fd);
    } else {
        let _ = AParcel_writeInt32(p, 0); // fds.len = 0
    }
    let _ = AParcel_writeInt32(p, 0); // ints.len = 0
    let end = AParcel_getDataPosition(p);
    let _ = AParcel_setDataPosition(p, start);
    let _ = AParcel_writeInt32(p, end - start);
    AParcel_setDataPosition(p, end)
}

unsafe fn read_modified_buffer_info(p: *const AParcel) -> Result<(QSEEComIonFdInfo, Vec<i32>), i32> {
    let (start, size) = read_parcelable_header(p)?;
    let mut info = QSEEComIonFdInfo::default();
    let mut arr_len: i32 = 0;
    if AParcel_readInt32(p, &mut arr_len) != STATUS_OK || arr_len < 0 || arr_len > 4 {
        let _ = finish_parcelable_read(p, start, size);
        return Err(STATUS_BAD_VALUE);
    }
    let mut valid_flags = [false; 4];
    for idx in 0..(arr_len as usize) {
        let (ms, msz) = read_parcelable_header(p)?;
        let mut is_valid = false;
        let mut off: i32 = 0;
        let _ = AParcel_readBool(p, &mut is_valid);
        let _ = AParcel_readInt32(p, &mut off);
        let _ = finish_parcelable_read(p, ms, msz);
        valid_flags[idx] = is_valid;
        info.data[idx].cmd_buf_offset = off as u32;
        info.data[idx].fd = -1;
    }
    let fds = read_native_handle_fds(p)?;
    let mut fd_idx = 0usize;
    for idx in 0..4 {
        if valid_flags[idx] && fd_idx < fds.len() {
            info.data[idx].fd = fds[fd_idx];
            fd_idx += 1;
        }
    }
    let _ = finish_parcelable_read(p, start, size);
    Ok((info, fds))
}

unsafe fn write_status_ok(out: *mut AParcel) -> i32 {
    AParcel_writeInt32(out, EX_NONE)
}

unsafe fn write_status_service_error(out: *mut AParcel, err: i32) -> i32 {
    let _ = AParcel_writeInt32(out, EX_SERVICE_SPECIFIC);
    let _ = AParcel_writeString(out, b"\0".as_ptr() as *const c_char, 0);
    AParcel_writeInt32(out, err)
}

unsafe fn write_int32_vec_one(out: *mut AParcel, val: i32) -> i32 {
    let _ = AParcel_writeInt32(out, 1);
    AParcel_writeInt32(out, val)
}

unsafe extern "C" fn on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn on_destroy(_user_data: *mut c_void) {}

unsafe extern "C" fn on_transact(
    _binder: *mut AIBinder,
    code: u32,
    input: *const AParcel,
    output: *mut AParcel,
) -> i32 {
    let pid = AIBinder_getCallingPid();

    match code {
        TX_GET_INTERFACE_VERSION => {
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, INTERFACE_VERSION);
            STATUS_OK
        }
        TX_GET_INTERFACE_HASH => {
            let _ = write_status_ok(output);
            let _ = AParcel_writeString(
                output,
                INTERFACE_HASH.as_ptr() as *const c_char,
                (INTERFACE_HASH.len() - 1) as i32,
            );
            STATUS_OK
        }
        TX_APP_LOAD_QUERY => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok(name) = read_aidl_string(input) else {
                return STATUS_BAD_VALUE;
            };
            let Some((h, _sb_size)) = find_handle(pid, hid) else {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            };
            let c_name = CString::new(name).unwrap_or_default();
            let ret = QSEECom_app_load_query(h, c_name.as_ptr());
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        TX_GET_APP_INFO => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let mut _out_ret_len: i32 = 0;
            let _ = AParcel_readInt32(input, &mut _out_ret_len);
            let Some((h, _sb_size)) = find_handle(pid, hid) else {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            };
            let mut info = QSEEComAppInfo::default();
            let ret = QSEECom_get_app_info(h, &mut info);
            if ret != 0 {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            }
            let _ = write_status_ok(output);
            let _ = write_int32_vec_one(output, 0);
            let _ = AParcel_writeInt32(output, 1); // non-null AppInfo
            let start = AParcel_getDataPosition(output);
            let _ = AParcel_writeInt32(output, 0);
            let _ = AParcel_writeBool(output, info.is_app_loaded != 0);
            let _ = AParcel_writeInt32(output, info.app_id);
            let _ = AParcel_writeByteArray(
                output,
                info.app_arch.as_ptr() as *const i8,
                info.app_arch.len() as i32,
            );
            let end = AParcel_getDataPosition(output);
            let _ = AParcel_setDataPosition(output, start);
            let _ = AParcel_writeInt32(output, end - start);
            let _ = AParcel_setDataPosition(output, end);
            STATUS_OK
        }
        TX_SEND_COMMAND => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok((req_off, req_len)) = read_buffer(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok((rsp_off, rsp_len)) = read_buffer(input) else {
                return STATUS_BAD_VALUE;
            };
            let Some((h, sb_size)) = find_handle(pid, hid) else {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            };
            let (Some(req_ptr), Some(rsp_ptr)) = (
                checked_sbuffer_ptr(h, sb_size, req_off, req_len),
                checked_sbuffer_ptr(h, sb_size, rsp_off, rsp_len),
            ) else {
                return STATUS_BAD_VALUE;
            };
            let ret = QSEECom_send_cmd(h, req_ptr, req_len, rsp_ptr, rsp_len);
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        TX_SEND_MODIFIED_COMMAND => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok((req_off, req_len)) = read_buffer(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok((rsp_off, rsp_len)) = read_buffer(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok((mut fd_info, fds)) = read_modified_buffer_info(input) else {
                return STATUS_BAD_VALUE;
            };
            let mut is_64 = false;
            let _ = AParcel_readBool(input, &mut is_64);
            let ret = if let Some((h, sb_size)) = find_handle(pid, hid) {
                let (Some(req_ptr), Some(rsp_ptr)) = (
                    checked_sbuffer_ptr(h, sb_size, req_off, req_len),
                    checked_sbuffer_ptr(h, sb_size, rsp_off, rsp_len),
                ) else {
                    for fd in fds {
                        if fd >= 0 { libc::close(fd); }
                    }
                    return STATUS_BAD_VALUE;
                };
                if is_64 {
                    QSEECom_send_modified_cmd_64(h, req_ptr, req_len, rsp_ptr, rsp_len, &mut fd_info)
                } else {
                    QSEECom_send_modified_cmd(h, req_ptr, req_len, rsp_ptr, rsp_len, &mut fd_info)
                }
            } else {
                -1
            };
            for fd in fds {
                libc::close(fd);
            }
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        TX_RECEIVE_REQUEST => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok((off, len)) = read_buffer(input) else {
                return STATUS_BAD_VALUE;
            };
            let Some((h, sb_size)) = find_handle(pid, hid) else {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            };
            let Some(buf_ptr) = checked_sbuffer_ptr(h, sb_size, off, len) else {
                return STATUS_BAD_VALUE;
            };
            let ret = QSEECom_receive_req(h, buf_ptr, len);
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        TX_SEND_RESPONSE => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok((off, len)) = read_buffer(input) else {
                return STATUS_BAD_VALUE;
            };
            let Some((h, sb_size)) = find_handle(pid, hid) else {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            };
            let Some(buf_ptr) = checked_sbuffer_ptr(h, sb_size, off, len) else {
                return STATUS_BAD_VALUE;
            };
            let ret = QSEECom_send_resp(h, buf_ptr, len);
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        TX_SEND_MODIFIED_RESPONSE => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok((off, len)) = read_buffer(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok((mut fd_info, fds)) = read_modified_buffer_info(input) else {
                return STATUS_BAD_VALUE;
            };
            let mut is_64 = false;
            let _ = AParcel_readBool(input, &mut is_64);
            let ret = if let Some((h, sb_size)) = find_handle(pid, hid) {
                let Some(buf_ptr) = checked_sbuffer_ptr(h, sb_size, off, len) else {
                    for fd in fds {
                        if fd >= 0 { libc::close(fd); }
                    }
                    return STATUS_BAD_VALUE;
                };
                if is_64 {
                    QSEECom_send_modified_resp_64(h, buf_ptr, len, &mut fd_info)
                } else {
                    QSEECom_send_modified_resp(h, buf_ptr, len, &mut fd_info)
                }
            } else {
                -1
            };
            for fd in fds {
                libc::close(fd);
            }
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        TX_SET_BANDWIDTH => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let mut high = false;
            let _ = AParcel_readBool(input, &mut high);
            let Some((h, _sb_size)) = find_handle(pid, hid) else {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            };
            let ret = QSEECom_set_bandwidth(h, high);
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        TX_SCALE_BUS_BANDWIDTH => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let mut mode: i32 = 0;
            let _ = AParcel_readInt32(input, &mut mode);
            let Some((h, _sb_size)) = find_handle(pid, hid) else {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            };
            let ret = QSEECom_scale_bus_bandwidth(h, mode);
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        TX_START_APP => {
            let Ok(path) = read_aidl_string(input) else {
                return STATUS_BAD_VALUE;
            };
            let Ok(name) = read_aidl_string(input) else {
                return STATUS_BAD_VALUE;
            };
            let mut sb_size: i32 = 0;
            let _ = AParcel_readInt32(input, &mut sb_size);
            let mut cb_binder: *mut AIBinder = ptr::null_mut();
            let _ = AParcel_readStrongBinder(input, &mut cb_binder);
            let mut _out_vec_len: i32 = 0;
            let _ = AParcel_readInt32(input, &mut _out_vec_len);

            let c_path = CString::new(path).unwrap_or_default();
            let c_name = CString::new(name).unwrap_or_default();
            let mut raw_h: *mut QSEEComHandle = ptr::null_mut();
            let ret = QSEECom_start_app(&mut raw_h, c_path.as_ptr(), c_name.as_ptr(), sb_size as u32);
            if ret != 0 || raw_h.is_null() {
                if !cb_binder.is_null() {
                    AIBinder_decStrong(cb_binder);
                }
                let _ = write_status_ok(output);
                let _ = write_int32_vec_one(output, ret);
                let _ = write_app_handle(output, 0);
                let _ = write_native_handle_one_fd(output, -1);
                return STATUS_OK;
            }
            let dup_fd = libc::dup((*raw_h).ion_fd);
            let hid = register_handle(pid, raw_h, sb_size.max(0) as usize, false, cb_binder);
            let _ = write_status_ok(output);
            let _ = write_int32_vec_one(output, 0);
            let _ = write_app_handle(output, hid);
            let _ = write_native_handle_one_fd(output, dup_fd);
            if dup_fd >= 0 {
                libc::close(dup_fd);
            }
            STATUS_OK
        }
        TX_START_APP_V2 => {
            let Ok(name) = read_aidl_string(input) else {
                return STATUS_BAD_VALUE;
            };
            // Read Ashmem parcelable { ParcelFileDescriptor fd, int64 size }
            let Ok((as_start, as_size)) = read_parcelable_header(input) else {
                return STATUS_BAD_VALUE;
            };
            let mut ashmem_fd: i32 = -1;
            let mut img_size: i64 = 0;
            let _ = AParcel_readParcelFileDescriptor(input, &mut ashmem_fd);
            let _ = AParcel_readInt64(input, &mut img_size);
            let _ = finish_parcelable_read(input, as_start, as_size);

            let mut sb_size: i32 = 0;
            let _ = AParcel_readInt32(input, &mut sb_size);
            let mut cb_binder: *mut AIBinder = ptr::null_mut();
            let _ = AParcel_readStrongBinder(input, &mut cb_binder);
            let mut _out_vec_len: i32 = 0;
            let _ = AParcel_readInt32(input, &mut _out_vec_len);

            let mut raw_h: *mut QSEEComHandle = ptr::null_mut();
            let mut ret: c_int = -1;
            if ashmem_fd >= 0 && img_size > 0 && img_size <= 32 * 1024 * 1024 {
                let mapped = libc::mmap(
                    ptr::null_mut(),
                    img_size as usize,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    ashmem_fd,
                    0,
                );
                if mapped != libc::MAP_FAILED {
                    let c_name = CString::new(name).unwrap_or_default();
                    ret = QSEECom_start_app_V2(
                        &mut raw_h,
                        c_name.as_ptr(),
                        mapped as *const u8,
                        img_size as u32,
                        sb_size as u32,
                    );
                    libc::munmap(mapped, img_size as usize);
                }
            }
            if ashmem_fd >= 0 {
                libc::close(ashmem_fd);
            }
            if ret != 0 || raw_h.is_null() {
                if !cb_binder.is_null() {
                    AIBinder_decStrong(cb_binder);
                }
                let _ = write_status_ok(output);
                let _ = write_int32_vec_one(output, ret);
                let _ = write_app_handle(output, 0);
                let _ = write_native_handle_one_fd(output, -1);
                return STATUS_OK;
            }
            let dup_fd = libc::dup((*raw_h).ion_fd);
            let hid = register_handle(pid, raw_h, sb_size.max(0) as usize, false, cb_binder);
            let _ = write_status_ok(output);
            let _ = write_int32_vec_one(output, 0);
            let _ = write_app_handle(output, hid);
            let _ = write_native_handle_one_fd(output, dup_fd);
            if dup_fd >= 0 {
                libc::close(dup_fd);
            }
            STATUS_OK
        }
        TX_SHUTDOWN_APP => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let Some(mut entry) = remove_handle(pid, hid) else {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            };
            if !entry.cb_binder.is_null() && !entry.death_recipient.is_null() {
                let _ = AIBinder_unlinkToDeath(
                    entry.cb_binder,
                    entry.death_recipient,
                    entry.cookie_ptr as *mut c_void,
                );
                AIBinder_decStrong(entry.cb_binder);
                AIBinder_DeathRecipient_delete(entry.death_recipient);
                drop(Box::from_raw(entry.cookie_ptr));
            }
            let ret = QSEECom_shutdown_app(&mut entry.handle);
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        TX_REGISTER_LISTENER => {
            let mut lstnr_id: i32 = 0;
            let mut sb_len: i32 = 0;
            let mut flags: i32 = 0;
            let _ = AParcel_readInt32(input, &mut lstnr_id);
            let _ = AParcel_readInt32(input, &mut sb_len);
            let _ = AParcel_readInt32(input, &mut flags);
            let mut cb_binder: *mut AIBinder = ptr::null_mut();
            let _ = AParcel_readStrongBinder(input, &mut cb_binder);
            let mut _out_vec_len: i32 = 0;
            let _ = AParcel_readInt32(input, &mut _out_vec_len);

            let mut raw_h: *mut QSEEComHandle = ptr::null_mut();
            let ret = QSEECom_register_listener(
                &mut raw_h,
                lstnr_id as u32,
                sb_len as u32,
                flags as u32,
            );
            if ret != 0 || raw_h.is_null() {
                if !cb_binder.is_null() {
                    AIBinder_decStrong(cb_binder);
                }
                let _ = write_status_ok(output);
                let _ = write_int32_vec_one(output, ret);
                let _ = write_app_handle(output, 0);
                let _ = write_native_handle_one_fd(output, -1);
                return STATUS_OK;
            }
            let dup_fd = libc::dup((*raw_h).ion_fd);
            let hid = register_handle(pid, raw_h, sb_len.max(0) as usize, true, cb_binder);
            let _ = write_status_ok(output);
            let _ = write_int32_vec_one(output, 0);
            let _ = write_app_handle(output, hid);
            let _ = write_native_handle_one_fd(output, dup_fd);
            if dup_fd >= 0 {
                libc::close(dup_fd);
            }
            STATUS_OK
        }
        TX_UNREGISTER_LISTENER => {
            let Ok(hid) = read_app_handle(input) else {
                return STATUS_BAD_VALUE;
            };
            let Some(entry) = remove_handle(pid, hid) else {
                let _ = write_status_service_error(output, -1);
                return STATUS_OK;
            };
            if !entry.cb_binder.is_null() && !entry.death_recipient.is_null() {
                let _ = AIBinder_unlinkToDeath(
                    entry.cb_binder,
                    entry.death_recipient,
                    entry.cookie_ptr as *mut c_void,
                );
                AIBinder_decStrong(entry.cb_binder);
                AIBinder_DeathRecipient_delete(entry.death_recipient);
                drop(Box::from_raw(entry.cookie_ptr));
            }
            let ret = QSEECom_unregister_listener(entry.handle);
            let _ = write_status_ok(output);
            let _ = AParcel_writeInt32(output, ret);
            STATUS_OK
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn main() {
    log_msg(ANDROID_LOG_INFO, "Starting Yasvara Rust+NEON QSEECom AIDL HAL service");

    unsafe {
        ABinderProcess_setThreadPoolMaxThreadCount(4);
        ABinderProcess_startThreadPool();

        let clazz = AIBinder_Class_define(
            DESCRIPTOR.as_ptr() as *const c_char,
            on_create,
            on_destroy,
            on_transact,
        );
        if clazz.is_null() {
            log_msg(ANDROID_LOG_ERROR, "AIBinder_Class_define failed");
            std::process::exit(1);
        }

        let binder = AIBinder_new(clazz, ptr::null_mut());
        if binder.is_null() {
            log_msg(ANDROID_LOG_ERROR, "AIBinder_new failed");
            std::process::exit(1);
        }
        AIBinder_markVintfStability(binder);

        let st = AServiceManager_addService(binder, INSTANCE.as_ptr() as *const c_char);
        AIBinder_decStrong(binder);
        if st != STATUS_OK {
            log_msg(ANDROID_LOG_ERROR, "AServiceManager_addService(IQSEECom/default) failed");
            std::process::exit(1);
        }

        log_msg(
            ANDROID_LOG_INFO,
            "Registered vendor.qti.hardware.qseecom.IQSEECom/default",
        );
        ABinderProcess_joinThreadPool();
    }
}
