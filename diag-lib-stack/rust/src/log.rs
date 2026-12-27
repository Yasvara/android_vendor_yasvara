// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Logging subsystem (`log_status`, `log_alloc`, `log_commit`, `log_free`, `log_shorten`,
//! `log_submit`, header accessors).
//!
//! Hidden 8-byte wire prefix before the pointer returned by `log_alloc`:
//! - `ptr - 8`: `u32 data_type` (`0x02` = LOG, `0x100` = DCI_LOG, `0x102` = BOTH)
//! - `ptr - 4`: `u8 cmd_code = 0x10` (`DIAG_LOG_F`)
//! - `ptr - 3`: `u8 more = 0`
//! - `ptr - 2`: `u16 outer_len` (duplicate of `log_hdr_type.len`)
//! - `ptr + 0`: `log_hdr_type` (packed 12 bytes: `u16 len`, `u16 code`, `u64 ts`)

use core::ffi::c_void;
use core::ptr;
use core::slice;

use crate::abi::{
    Boolean, LogHdrType, LogWirePrefix, DCI_LOG_TYPE, DIAG_LOG_F, FALSE, LOG_TYPE,
    MAX_LOG_ALLOC_LEN, MAX_LOG_PKT_SIZE, MIN_LOG_ALLOC_LEN, TRUE,
};
use crate::{comm, masks, neon, pool, time_ts};

/// `< 1 ns` fast-path when all log masks are zero; otherwise checks standard & DCI masks.
#[inline]
pub fn log_status(code: u16) -> Boolean {
    if !masks::any_log_active() {
        return FALSE;
    }
    if !comm::is_connected() || !masks::is_log_init() {
        return FALSE;
    }
    let (std_on, dci_on) = masks::check_log_code(code);
    if std_on || dci_on {
        TRUE
    } else {
        FALSE
    }
}

/// Allocates a log packet (`13 <= length <= 16383`) with hidden 8-byte wire prefix (`base + 8`).
pub fn log_alloc(code: u16, length: u32) -> *mut c_void {
    // 1-instruction fast-path when masks are empty: 0 allocs, 0 syscalls, 0 timestamps!
    if !masks::any_log_active() {
        return ptr::null_mut();
    }
    if !comm::is_connected() || !masks::is_log_init() {
        return ptr::null_mut();
    }
    if !(MIN_LOG_ALLOC_LEN..=MAX_LOG_ALLOC_LEN).contains(&length) {
        return ptr::null_mut();
    }

    let (std_on, dci_on) = masks::check_log_code(code);
    let data_type = (if std_on { LOG_TYPE } else { 0 }) | (if dci_on { DCI_LOG_TYPE } else { 0 });
    if data_type == 0 {
        return ptr::null_mut();
    }

    let total_len = (length as usize) + 8;
    let base = pool::alloc(total_len, pool::POOL_TYPE_GENERIC);
    if base.is_null() {
        return ptr::null_mut();
    }

    let prefix = LogWirePrefix {
        data_type,
        cmd_code: DIAG_LOG_F,
        more: 0,
        outer_len: length as u16,
    };
    let hdr = LogHdrType {
        len: length as u16,
        code,
        ts: time_ts::ts_now(),
    };

    unsafe {
        ptr::write_unaligned(base.cast::<LogWirePrefix>(), prefix);
        let user_ptr = base.add(8);
        ptr::write_unaligned(user_ptr.cast::<LogHdrType>(), hdr);
        user_ptr.cast::<c_void>()
    }
}

/// Sends a log packet allocated by `log_alloc` (`base = ptr - 8`) and releases it.
pub unsafe fn log_commit(ptr_arg: *mut c_void) {
    if ptr_arg.is_null() {
        return;
    }
    let user_ptr = ptr_arg as *mut u8;
    let base = user_ptr.sub(8);
    let hdr_len = ptr::read_unaligned(user_ptr as *const u16) as usize;
    // Keep prefix `outer_len` synced in case caller called `log_set_length`.
    ptr::write_unaligned(base.add(6) as *mut u16, hdr_len as u16);

    if comm::is_connected()
        && hdr_len >= MIN_LOG_ALLOC_LEN as usize
        && hdr_len <= MAX_LOG_ALLOC_LEN as usize
    {
        let wire = slice::from_raw_parts(base, hdr_len + 8);
        let _ = comm::write_nonblock(wire);
    }

    pool::free(base, pool::POOL_TYPE_GENERIC);
}

/// Releases a log packet allocated by `log_alloc` (`base = ptr - 8`) without sending.
pub unsafe fn log_free(ptr_arg: *mut c_void) {
    if ptr_arg.is_null() {
        return;
    }
    let base = (ptr_arg as *mut u8).sub(8);
    pool::free(base, pool::POOL_TYPE_GENERIC);
}

/// Shortens an allocated log packet if `length < outer_len`.
pub unsafe fn log_shorten(ptr_arg: *mut c_void, length: u32) {
    if ptr_arg.is_null() {
        return;
    }
    let user_ptr = ptr_arg as *mut u8;
    let outer_ptr = user_ptr.sub(2) as *mut u16;
    let cur = ptr::read_unaligned(outer_ptr) as u32;
    if length < cur {
        let new_len = length as u16;
        ptr::write_unaligned(outer_ptr, new_len);
        ptr::write_unaligned(user_ptr as *mut u16, new_len);
    }
}

/// Submits a caller-owned `log_hdr_type` buffer (copies via NEON128 + prepends 8B wire header).
pub unsafe fn log_submit(ptr_arg: *mut c_void) -> Boolean {
    if ptr_arg.is_null() || !masks::any_log_active() {
        return FALSE;
    }
    if !comm::is_connected() || !masks::is_log_init() {
        return FALSE;
    }
    let hdr = ptr::read_unaligned(ptr_arg as *const LogHdrType);
    let length = hdr.len as u32;
    if !(MIN_LOG_ALLOC_LEN..=MAX_LOG_ALLOC_LEN).contains(&length) {
        return FALSE;
    }
    let (std_on, dci_on) = masks::check_log_code(hdr.code);
    let data_type = (if std_on { LOG_TYPE } else { 0 }) | (if dci_on { DCI_LOG_TYPE } else { 0 });
    if data_type == 0 {
        return FALSE;
    }

    let total_len = (length as usize) + 8;
    let base = pool::alloc(total_len, pool::POOL_TYPE_GENERIC);
    if base.is_null() {
        return FALSE;
    }

    let prefix = LogWirePrefix {
        data_type,
        cmd_code: DIAG_LOG_F,
        more: 0,
        outer_len: hdr.len,
    };
    ptr::write_unaligned(base.cast::<LogWirePrefix>(), prefix);
    neon::bulk_copy(base.add(8), ptr_arg as *const u8, length as usize);

    let wire = slice::from_raw_parts(base, total_len);
    let rc = comm::write_nonblock(wire);
    pool::free(base, pool::POOL_TYPE_GENERIC);
    if rc == 0 {
        TRUE
    } else {
        FALSE
    }
}

#[inline]
pub unsafe fn log_set_code(ptr_arg: *mut c_void, code: u16) {
    if !ptr_arg.is_null() {
        ptr::write_unaligned((ptr_arg as *mut u8).add(2) as *mut u16, code);
    }
}

#[inline]
pub unsafe fn log_set_length(ptr_arg: *mut c_void, length: u32) {
    if !ptr_arg.is_null() {
        ptr::write_unaligned(ptr_arg as *mut u16, length as u16);
    }
}

#[inline]
pub unsafe fn log_set_timestamp(ptr_arg: *mut c_void) {
    if !ptr_arg.is_null() {
        ptr::write_unaligned((ptr_arg as *mut u8).add(4) as *mut u64, time_ts::ts_now());
    }
}

#[inline]
pub unsafe fn log_get_length(ptr_arg: *mut c_void) -> u32 {
    if ptr_arg.is_null() {
        0
    } else {
        ptr::read_unaligned(ptr_arg as *const u16) as u32
    }
}

#[inline]
pub unsafe fn log_get_code(ptr_arg: *mut c_void) -> u16 {
    if ptr_arg.is_null() {
        0
    } else {
        ptr::read_unaligned((ptr_arg as *const u8).add(2) as *const u16)
    }
}

#[inline]
pub const fn query_max_log_pkt_size() -> u32 {
    MAX_LOG_PKT_SIZE
}
