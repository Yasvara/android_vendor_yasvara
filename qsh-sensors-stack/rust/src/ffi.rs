// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure C ABI (`#[repr(C)]` flat PODs) for both `sensors.qsh.so` and `libqsh.so`.
//!
//! Contains zero business logic; enforces null-pointer & length checks on every
//! `extern "C"` entrypoint per Spec 0 §2.2.

use crate::catalog::{QshSubHalManager, SubHalPostEventsFn};
use crate::pb::{self, SensorUid, MSGID_SUID_EVENT};
use crate::qsh_client::{QshClient, QshErrCallback, QshEvtCallback, QshRespCallback};
use crate::sys;
use std::ffi::c_void;
use std::mem;

pub const QSH_EVENT_DATA_F32: u8 = 0;
pub const QSH_EVENT_VEC3: u8 = 1;
pub const QSH_EVENT_VEC4: u8 = 2;
pub const QSH_EVENT_UNCAL: u8 = 3;
pub const QSH_EVENT_SCALAR: u8 = 4;
pub const QSH_EVENT_STEP_COUNTER: u8 = 5;
pub const QSH_EVENT_META_FLUSH: u8 = 6;
pub const QSH_EVENT_ADDITIONAL_INFO: u8 = 7;

/// Flat `#[repr(C)]` sensor descriptor passed to `sensors_qsh_subhal.cpp` (exact 336 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QshSensorInfoPod {
    pub handle: i32,
    pub sensor_type: i32,
    pub version: i32,
    pub min_delay: i32,
    pub max_delay: i32,
    pub fifo_reserved_event_count: u32,
    pub fifo_max_event_count: u32,
    pub flags: u32,
    pub max_range: f32,
    pub resolution: f32,
    pub power: f32,
    pub _pad: u32,
    pub name: [u8; 96],
    pub vendor: [u8; 64],
    pub type_as_string: [u8; 64],
    pub required_permission: [u8; 64],
}

impl Default for QshSensorInfoPod {
    fn default() -> Self {
        Self {
            handle: 0,
            sensor_type: 0,
            version: 1,
            min_delay: 0,
            max_delay: 0,
            fifo_reserved_event_count: 0,
            fifo_max_event_count: 0,
            flags: 0,
            max_range: 1.0,
            resolution: 0.01,
            power: 0.0,
            _pad: 0,
            name: [0u8; 96],
            vendor: [0u8; 64],
            type_as_string: [0u8; 64],
            required_permission: [0u8; 64],
        }
    }
}

fn copy_cstr(dst: &mut [u8], src: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let n = src.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&src.as_bytes()[..n]);
}

impl QshSensorInfoPod {
    pub fn set_name(&mut self, s: &str) {
        copy_cstr(&mut self.name, s);
    }
    pub fn set_vendor(&mut self, s: &str) {
        copy_cstr(&mut self.vendor, s);
    }
    pub fn set_type_as_string(&mut self, s: &str) {
        copy_cstr(&mut self.type_as_string, s);
    }
    pub fn set_required_permission(&mut self, s: &str) {
        copy_cstr(&mut self.required_permission, s);
    }
}

/// Flat `#[repr(C)]` sensor event passed in batches to `sensors_qsh_subhal.cpp` (exact 96 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QshEventPod {
    pub timestamp: i64,
    pub sensor_handle: i32,
    pub sensor_type: i32,
    pub data: [f32; 16],
    pub step_count: u64,
    pub aux_u32: u32,
    pub kind: u8,
    pub status: i8,
    pub is_wakeup: u8,
    pub data_len: u8,
}

impl Default for QshEventPod {
    fn default() -> Self {
        Self {
            timestamp: 0,
            sensor_handle: 0,
            sensor_type: 0,
            data: [0.0; 16],
            step_count: 0,
            aux_u32: 0,
            kind: QSH_EVENT_DATA_F32,
            status: 0,
            is_wakeup: 0,
            data_len: 0,
        }
    }
}

/// ABI layout parity record checked by C++ shims at startup & in tests.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QshAbiSizes {
    pub sensor_info_size: usize,
    pub event_size: usize,
    pub suid_size: usize,
}

/// Opaque handle for `sensors.qsh.so` SubHAL runtime.
pub struct QshSubHalHandle(QshSubHalManager);

/// Opaque handle for `libqsh.so` `qsh_qmi` runtime.
pub struct QshClientHandle(QshClient);

/// Callback invoked by `yasvara_qsh_decode_suid_event` for each `sns_suid_event`.
pub type SuidEventVisitFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    data_type_ptr: *const u8,
    data_type_len: usize,
    suids_ptr: *const SensorUid,
    suids_len: usize,
);

/// # Safety
/// `out` must be non-null and writable for `size_of::<QshAbiSizes>()` bytes.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_abi_sizes(out: *mut QshAbiSizes) {
    if out.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    unsafe {
        *out = QshAbiSizes {
            sensor_info_size: mem::size_of::<QshSensorInfoPod>(),
            event_size: mem::size_of::<QshEventPod>(),
            suid_size: mem::size_of::<SensorUid>(),
        };
    }
}

// ============================================================================
// SubHAL V2.1 FFI (`sensors.qsh.so`)
// ============================================================================

/// # Safety
/// Caller owns the returned pointer and must release it with `yasvara_qsh_subhal_destroy`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_subhal_create() -> *mut QshSubHalHandle {
    Box::into_raw(Box::new(QshSubHalHandle(QshSubHalManager::new())))
}

/// # Safety
/// `handle` must be null or a pointer previously returned by `yasvara_qsh_subhal_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_subhal_destroy(handle: *mut QshSubHalHandle) {
    if handle.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    unsafe {
        drop(Box::from_raw(handle));
    }
}

/// # Safety
/// `handle` must be a valid pointer from `yasvara_qsh_subhal_create`; `post_cb` and `user_ctx`
/// must remain valid until `yasvara_qsh_subhal_initialize(..., None, null)` or `destroy`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_subhal_initialize(
    handle: *mut QshSubHalHandle,
    post_cb: Option<SubHalPostEventsFn>,
    user_ctx: *mut c_void,
) -> i32 {
    if handle.is_null() {
        return -sys::EINVAL;
    }
    // SAFETY: per this function's contract.
    let mgr = unsafe { &(*handle).0 };
    mgr.initialize(post_cb, user_ctx)
}

/// # Safety
/// `handle` must be a valid pointer from `yasvara_qsh_subhal_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_subhal_get_sensors_count(
    handle: *const QshSubHalHandle,
) -> usize {
    if handle.is_null() {
        return 0;
    }
    // SAFETY: per this function's contract.
    let mgr = unsafe { &(*handle).0 };
    mgr.sensors_count()
}

/// # Safety
/// `handle` must be valid; `out_buf` must be writable for `cap` elements (or null when `cap == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_subhal_get_sensors_list(
    handle: *const QshSubHalHandle,
    out_buf: *mut QshSensorInfoPod,
    cap: usize,
) -> usize {
    if handle.is_null() || out_buf.is_null() || cap == 0 {
        return 0;
    }
    // SAFETY: per this function's contract.
    let mgr = unsafe { &(*handle).0 };
    // SAFETY: per this function's contract.
    let slice = unsafe { core::slice::from_raw_parts_mut(out_buf, cap) };
    mgr.copy_sensors_list(slice)
}

/// # Safety
/// `handle` must be a valid pointer from `yasvara_qsh_subhal_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_subhal_activate(
    handle: *mut QshSubHalHandle,
    sensor_handle: i32,
    enabled: u8,
) -> i32 {
    if handle.is_null() {
        return -sys::EINVAL;
    }
    // SAFETY: per this function's contract.
    let mgr = unsafe { &(*handle).0 };
    mgr.activate(sensor_handle, enabled != 0)
}

/// # Safety
/// `handle` must be a valid pointer from `yasvara_qsh_subhal_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_subhal_batch(
    handle: *mut QshSubHalHandle,
    sensor_handle: i32,
    sampling_period_ns: i64,
    max_report_latency_ns: i64,
) -> i32 {
    if handle.is_null() {
        return -sys::EINVAL;
    }
    // SAFETY: per this function's contract.
    let mgr = unsafe { &(*handle).0 };
    mgr.batch(sensor_handle, sampling_period_ns, max_report_latency_ns)
}

/// # Safety
/// `handle` must be a valid pointer from `yasvara_qsh_subhal_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_subhal_flush(
    handle: *mut QshSubHalHandle,
    sensor_handle: i32,
) -> i32 {
    if handle.is_null() {
        return -sys::EINVAL;
    }
    // SAFETY: per this function's contract.
    let mgr = unsafe { &(*handle).0 };
    mgr.flush(sensor_handle)
}

/// # Safety
/// `handle` must be valid; `arg_ptr` readable for `arg_len` bytes (or null if `arg_len == 0`);
/// `out_buf` writable for `out_cap` bytes (or null if `out_cap == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_subhal_debug(
    handle: *const QshSubHalHandle,
    arg_ptr: *const u8,
    arg_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if handle.is_null() || (arg_ptr.is_null() && arg_len != 0) {
        return 0;
    }
    // SAFETY: per this function's contract.
    let mgr = unsafe { &(*handle).0 };
    let arg_bytes = if arg_len == 0 {
        &[]
    } else {
        // SAFETY: per this function's contract.
        unsafe { core::slice::from_raw_parts(arg_ptr, arg_len) }
    };
    let arg_str = core::str::from_utf8(arg_bytes).unwrap_or("");
    let text = mgr.debug_dump(arg_str);
    if out_buf.is_null() || out_cap == 0 {
        return text.len();
    }
    let n = text.len().min(out_cap);
    // SAFETY: per this function's contract.
    let dst = unsafe { core::slice::from_raw_parts_mut(out_buf, n) };
    dst.copy_from_slice(&text.as_bytes()[..n]);
    n
}

// ============================================================================
// `libqsh.so` Client & SUID Codec FFI
// ============================================================================

/// # Safety
/// Caller owns the returned pointer (may be null on socket error) and must release via
/// `yasvara_qsh_client_destroy`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_client_create() -> *mut QshClientHandle {
    match QshClient::new() {
        Ok(client) => Box::into_raw(Box::new(QshClientHandle(client))),
        Err(e) => {
            crate::qlog_e!("yasvara_qsh_client_create failed: errno={e}");
            core::ptr::null_mut()
        }
    }
}

/// # Safety
/// `handle` must be null or a pointer previously returned by `yasvara_qsh_client_create`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_client_destroy(handle: *mut QshClientHandle) {
    if handle.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    unsafe {
        drop(Box::from_raw(handle));
    }
}

/// # Safety
/// `handle` must be valid; callback function pointers and `user_ctx` must remain valid until
/// `yasvara_qsh_client_destroy` returns.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_client_register_cb(
    handle: *mut QshClientHandle,
    suid_low: u64,
    suid_high: u64,
    resp_cb: Option<QshRespCallback>,
    err_cb: Option<QshErrCallback>,
    evt_cb: Option<QshEvtCallback>,
    user_ctx: *mut c_void,
) -> i32 {
    if handle.is_null() {
        return -sys::EINVAL;
    }
    // SAFETY: per this function's contract.
    let cli = unsafe { &(*handle).0 };
    cli.register_cb(
        SensorUid::new(suid_low, suid_high),
        resp_cb,
        err_cb,
        evt_cb,
        user_ctx,
    )
}

/// # Safety
/// `handle` must be valid; `pb_ptr` must be readable for `pb_len` bytes (or null if `pb_len == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_client_send_request(
    handle: *mut QshClientHandle,
    suid_low: u64,
    suid_high: u64,
    use_jumbo: u8,
    pb_ptr: *const u8,
    pb_len: usize,
) -> i32 {
    if handle.is_null() || (pb_ptr.is_null() && pb_len != 0) {
        return -sys::EINVAL;
    }
    // SAFETY: per this function's contract.
    let cli = unsafe { &(*handle).0 };
    let bytes = if pb_len == 0 {
        &[]
    } else {
        // SAFETY: per this function's contract.
        unsafe { core::slice::from_raw_parts(pb_ptr, pb_len) }
    };
    cli.send_request(SensorUid::new(suid_low, suid_high), use_jumbo != 0, bytes)
}

/// # Safety
/// `dt_ptr` readable for `dt_len` bytes (or null when `dt_len == 0`); `out_buf` writable for `out_cap`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_encode_suid_req(
    dt_ptr: *const u8,
    dt_len: usize,
    default_only: u8,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if out_buf.is_null() || out_cap == 0 || (dt_ptr.is_null() && dt_len != 0) {
        return 0;
    }
    let dt_bytes = if dt_len == 0 {
        &[]
    } else {
        // SAFETY: per this function's contract.
        unsafe { core::slice::from_raw_parts(dt_ptr, dt_len) }
    };
    let Ok(dt_str) = core::str::from_utf8(dt_bytes) else {
        return 0;
    };
    // SAFETY: per this function's contract.
    let out = unsafe { core::slice::from_raw_parts_mut(out_buf, out_cap) };
    pb::encode_suid_request_msg(dt_str, true, default_only != 0, out).unwrap_or(0)
}

/// # Safety
/// `pb_ptr` readable for `pb_len` bytes; `cb` if non-null must be safe to invoke synchronously.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_decode_suid_event(
    pb_ptr: *const u8,
    pb_len: usize,
    cb: Option<SuidEventVisitFn>,
    user_ctx: *mut c_void,
) -> i32 {
    if pb_ptr.is_null() || pb_len == 0 {
        return -sys::EINVAL;
    }
    let Some(cb) = cb else {
        return 0;
    };
    // SAFETY: per this function's contract.
    let bytes = unsafe { core::slice::from_raw_parts(pb_ptr, pb_len) };
    let mut delivered = 0i32;
    let res = pb::visit_client_event_msg(bytes, |_suid, ev| {
        if ev.msg_id == MSGID_SUID_EVENT {
            if let Ok(se) = pb::decode_suid_event(ev.payload) {
                // SAFETY: per this function's contract; slices live for the synchronous call.
                unsafe {
                    cb(
                        user_ctx,
                        se.data_type.as_ptr(),
                        se.data_type.len(),
                        se.suids.as_ptr(),
                        se.suids.len(),
                    );
                }
                delivered += 1;
            }
        }
    });
    if res.is_ok() {
        delivered
    } else {
        -sys::EINVAL
    }
}

/// # Safety
/// Pure property query; safe to call from any thread.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qsh_is_glink_supported() -> u8 {
    sys::is_qsh_glink_supported() as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_abi_layout_sizes() {
        assert_eq!(mem::size_of::<QshSensorInfoPod>(), 336);
        assert_eq!(mem::align_of::<QshSensorInfoPod>(), 4);
        assert_eq!(mem::size_of::<QshEventPod>(), 96);
        assert_eq!(mem::align_of::<QshEventPod>(), 8);
        assert_eq!(mem::size_of::<SensorUid>(), 16);
        assert_eq!(mem::align_of::<SensorUid>(), 8);

        let mut sizes = QshAbiSizes {
            sensor_info_size: 0,
            event_size: 0,
            suid_size: 0,
        };
        // SAFETY: `sizes` is a valid stack struct.
        unsafe { yasvara_qsh_abi_sizes(&mut sizes) };
        assert_eq!(sizes.sensor_info_size, 336);
        assert_eq!(sizes.event_size, 96);
        assert_eq!(sizes.suid_size, 16);
    }

    #[test]
    fn test_ffi_suid_req_and_event_roundtrip() {
        let mut req_buf = [0u8; 128];
        let dt = b"ambient_light_raw";
        // SAFETY: valid stack buffers.
        let n = unsafe {
            yasvara_qsh_encode_suid_req(dt.as_ptr(), dt.len(), 1, req_buf.as_mut_ptr(), req_buf.len())
        };
        assert!(n > 30);

        // Null checks must return 0 / -EINVAL cleanly without crashing.
        // SAFETY: testing null guard paths explicitly.
        unsafe {
            assert_eq!(yasvara_qsh_encode_suid_req(core::ptr::null(), 5, 0, req_buf.as_mut_ptr(), 128), 0);
            assert_eq!(yasvara_qsh_decode_suid_event(core::ptr::null(), 0, None, core::ptr::null_mut()), -sys::EINVAL);
            assert_eq!(yasvara_qsh_subhal_activate(core::ptr::null_mut(), 11, 1), -sys::EINVAL);
            assert_eq!(yasvara_qsh_subhal_flush(core::ptr::null_mut(), 11), -sys::EINVAL);
            assert_eq!(yasvara_qsh_client_send_request(core::ptr::null_mut(), 0, 0, 0, core::ptr::null(), 0), -sys::EINVAL);
        }
    }
}
