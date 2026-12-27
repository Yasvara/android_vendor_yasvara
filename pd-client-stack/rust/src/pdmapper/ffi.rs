// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! C ABI FFI implementations for `libpdmapper.so` (bound by `cpp/pdmapper_shim.c`).

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::common::neon;
use crate::common::runtime::{self, ANDROID_LOG_DEBUG, ANDROID_LOG_ERROR};
use crate::common::sys;
use crate::pdmapper::abi::{
    SrDlHandle, QMI_SERVREG_LOC_LIST_LENGTH_V01, SR_NOTIFIER_STR_ALLOC_LEN,
    SR_RESULT_ERR_ALLOC_FAILED, SR_RESULT_ERR_INVALID_ARG, SR_RESULT_ERR_INVALID_INDEX,
    SR_RESULT_SUCCESS,
};
use crate::pdmapper::client;

const LOG_TAG: &[u8] = b"pd-mapper-lib\0";

static G_DEBUG_ENABLED: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn debug_enabled() -> bool {
    G_DEBUG_ENABLED.load(Ordering::Relaxed)
}

#[no_mangle]
pub extern "C" fn yasvara_servreg_is_enabled() -> c_int {
    1
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_servloc_clnt_cb(
    _user_handle: *mut c_void,
    _msg_id: c_uint,
    _ind_buf: *mut c_void,
    _ind_buf_len: c_uint,
    _ind_cb_data: *mut c_void,
) {
    if debug_enabled() {
        runtime::log_write(ANDROID_LOG_DEBUG, LOG_TAG, b"servloc_clnt_cb indication received\0");
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_servreg_alloc_DLHandle() -> *mut SrDlHandle {
    let dbg = runtime::read_pd_debug_property();
    let raw = sys::malloc(size_of::<SrDlHandle>());
    if raw.is_null() {
        return ptr::null_mut();
    }
    // Zero entire 2656-byte (0xa60) handle with ARM64 NEON128 64B stores.
    let bytes = core::slice::from_raw_parts_mut(raw.cast::<u8>(), size_of::<SrDlHandle>());
    neon::zero_bytes(bytes);

    if dbg {
        G_DEBUG_ENABLED.store(true, Ordering::Relaxed);
    }
    raw.cast::<SrDlHandle>()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_servreg_free_DLHandle(handle: *mut SrDlHandle) {
    if !handle.is_null() {
        sys::free(handle.cast::<c_void>());
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_servreg_get_domainlist(
    service: *const c_char,
    handle: *mut SrDlHandle,
) -> i32 {
    if service.is_null() || handle.is_null() {
        if !handle.is_null() {
            (*handle).valid = 0;
        }
        return SR_RESULT_ERR_INVALID_ARG;
    }

    let h = &mut *handle;
    h.valid = 0;

    // Match stock `__strlcpy_chk(handle->service_name, service, 64, 65)` (max 63 chars + NUL).
    neon::zero_bytes(&mut h.service_name);
    let svc_ptr = service.cast::<u8>();
    let copy_len = neon::strnlen_bounded(svc_ptr, 63);
    neon::copy_bytes_fast(h.service_name.as_mut_ptr(), svc_ptr, copy_len);
    h.service_name[copy_len] = 0;

    // Wire request carries up to 64 chars (matching stock `strlcpy(req.service_name, service, 65)`).
    let wire_len = neon::strnlen_bounded(svc_ptr, 64);
    let wire_slice = core::slice::from_raw_parts(svc_ptr, wire_len);

    let rc = client::fetch_domain_list_qrtr(wire_slice, &mut h.resp);
    if rc == SR_RESULT_SUCCESS {
        h.valid = 1;
        SR_RESULT_SUCCESS
    } else {
        h.valid = 0;
        if debug_enabled() {
            runtime::log_write(ANDROID_LOG_ERROR, LOG_TAG, b"servreg_get_domainlist QMI RPC failed\0");
        }
        rc
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_servreg_get_numentries(handle: *mut SrDlHandle) -> c_int {
    if handle.is_null() {
        return -1;
    }
    let h = &*handle;
    if h.valid == 0 {
        if debug_enabled() {
            runtime::log_write(
                ANDROID_LOG_ERROR,
                LOG_TAG,
                b"Uninitialized handle passed to servreg_get_numentries\0",
            );
        }
        return -1;
    }
    h.resp.domain_list_len as c_int
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_servreg_get_data_for_notifier(
    handle: *mut SrDlHandle,
    name: *mut *mut c_char,
    instance: *mut u32,
    entry_number: u32,
) -> i32 {
    if handle.is_null() || name.is_null() || instance.is_null() {
        return SR_RESULT_ERR_INVALID_ARG;
    }
    let h = &*handle;
    if h.valid == 0 {
        return SR_RESULT_ERR_INVALID_ARG;
    }

    // Clean bounds check (eliminates stock's `domain_list_len - 1U` UBSan trap when len == 0).
    let len = (h.resp.domain_list_len as usize).min(QMI_SERVREG_LOC_LIST_LENGTH_V01);
    if (entry_number as usize) >= len {
        if debug_enabled() {
            runtime::log_write(ANDROID_LOG_ERROR, LOG_TAG, b"Requested index is out of bounds\0");
        }
        return SR_RESULT_ERR_INVALID_INDEX;
    }

    // CRITICAL ABI OWNERSHIP: must allocate via libc `calloc(1, 130)` because
    // `liblbs_core.so` explicitly calls libc `free(*name)`.
    let buf = sys::calloc(1, SR_NOTIFIER_STR_ALLOC_LEN);
    *name = buf.cast::<c_char>();
    if buf.is_null() {
        if debug_enabled() {
            runtime::log_write(
                ANDROID_LOG_ERROR,
                LOG_TAG,
                b"Failed to allocate buffer for notifier string\0",
            );
        }
        return SR_RESULT_ERR_ALLOC_FAILED;
    }

    let entry = &h.resp.domain_list[entry_number as usize];
    let dst = &mut *(buf.cast::<[u8; SR_NOTIFIER_STR_ALLOC_LEN]>());
    let _ = neon::format_domain_service_slash(dst, &entry.name, &h.service_name);
    *instance = entry.instance_id;
    SR_RESULT_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_servreg_get_entry(
    handle: *mut SrDlHandle,
    name: *mut *mut c_char,
    instance: *mut u32,
    service_data_valid: *mut u32,
    service_data: *mut u32,
    entry_number: u32,
) -> i32 {
    if handle.is_null()
        || name.is_null()
        || instance.is_null()
        || service_data_valid.is_null()
        || service_data.is_null()
    {
        return SR_RESULT_ERR_INVALID_ARG;
    }
    let h = &mut *handle;
    if h.valid == 0 {
        return SR_RESULT_ERR_INVALID_ARG;
    }

    // Clean bounds check (eliminates stock's `domain_list_len - 1U` UBSan trap when len == 0).
    let len = (h.resp.domain_list_len as usize).min(QMI_SERVREG_LOC_LIST_LENGTH_V01);
    if (entry_number as usize) >= len {
        if debug_enabled() {
            runtime::log_write(ANDROID_LOG_ERROR, LOG_TAG, b"Requested index is out of bounds\0");
        }
        return SR_RESULT_ERR_INVALID_INDEX;
    }

    let entry = &mut h.resp.domain_list[entry_number as usize];
    // CRITICAL ABI OWNERSHIP: borrowed interior pointer into `SR_DL_Handle` (never freed by caller).
    *name = entry.name.as_mut_ptr().cast::<c_char>();
    *instance = entry.instance_id;
    // CRITICAL ABI GOTCHA #1: 4-byte `uint32_t` store zero-extended from 1-byte struct field.
    *service_data_valid = entry.service_data_valid as u32;
    *service_data = entry.service_data;
    SR_RESULT_SUCCESS
}
