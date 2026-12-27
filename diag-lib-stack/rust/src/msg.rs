// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! F3 & QShrink v1 Message subsystem (`msg_status`, `msg_send*`, `msg_sprintf`, `qsr_msg_send*`).
//!
//! Fast-path optimization over stock `libdiag.so`:
//! - Checks single `AtomicU32 ACTIVE_MASKS` BEFORE touching `const_blk->fname`/`fmt` or varargs!
//! - Active path uses 2-cache-line NEON128 28-range SSID lookup and NEON128 reverse `'/'`+`'\\'`
//!   basename scan.

use core::ptr;
use core::slice;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::abi::{
    Boolean, MsgConstType, MsgQsrConstType, DIAG_EXT_MSG_F, DIAG_QSR_EXT_MSG_TERSE_F, FALSE,
    MSG_TYPE, TRUE,
};
use crate::{comm, masks, neon, pool, sys, time_ts};

/// Saturating message drop counter (stock ABI: `u8`, saturates at 255).
static MSG_DROP_CNT: AtomicU8 = AtomicU8::new(0);

#[inline]
fn record_drop() {
    let _ = MSG_DROP_CNT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
        Some(c.saturating_add(1))
    });
}

#[inline]
fn current_drop_cnt() -> u8 {
    MSG_DROP_CNT.load(Ordering::Relaxed)
}

#[inline]
pub fn msg_status(ss_id: u16, ss_mask: u32) -> Boolean {
    if masks::check_msg_mask(ss_id, ss_mask) {
        TRUE
    } else {
        FALSE
    }
}

/// Ultra-fast C-shim guard called by variadic `msg_sprintf` / `msg_send_var` BEFORE `va_start`.
#[inline]
pub unsafe fn msg_const_enabled(const_blk: *const MsgConstType) -> bool {
    if !masks::any_msg_active() || const_blk.is_null() || !comm::is_connected() {
        return false;
    }
    let blk = &*const_blk;
    masks::check_msg_mask(blk.ss_id, blk.ss_mask)
}

/// Ultra-fast C-shim guard called by variadic `qsr_msg_send_var` BEFORE `va_start`.
#[inline]
pub unsafe fn qsr_const_enabled(const_blk: *const MsgQsrConstType) -> bool {
    if !masks::any_msg_active() || const_blk.is_null() || !comm::is_connected() {
        return false;
    }
    let blk = &*const_blk;
    masks::check_msg_mask(blk.ss_id, blk.ss_mask)
}

/// Extracts basename slice from a C filename pointer using NEON128 reverse `'/'`+`'\\'` scan.
#[inline]
pub unsafe fn extract_basename<'a>(fname: *const core::ffi::c_char) -> &'a [u8] {
    if fname.is_null() {
        return b"";
    }
    let full_len = sys::c_strlen(fname);
    if full_len == 0 {
        return b"";
    }
    let full = slice::from_raw_parts(fname.cast::<u8>(), full_len);
    let off = neon::find_basename_offset(full);
    &full[off..]
}

/// Builds and transmits a `DIAG_EXT_MSG_F` (`0x79`) frame:
/// `[u32: 1][u8: 0x79][u8: 0][u8: num_args][u8: drop_cnt][u64: ts][u16: line][u16: ss_id][u32: ss_mask][u32 args...][text\0][basename\0]`.
unsafe fn send_ext_msg_common(
    blk: &MsgConstType,
    ts: u64,
    args: &[u32],
    text: &[u8],
) {
    let fname = extract_basename(blk.fname);
    let args_bytes = args.len() * 4;
    let total_len = 0x18 + args_bytes + text.len() + 1 + fname.len() + 1;

    let buf = pool::alloc(total_len, pool::POOL_TYPE_GENERIC);
    if buf.is_null() {
        record_drop();
        return;
    }

    ptr::write_unaligned(buf as *mut u32, MSG_TYPE);
    *buf.add(4) = DIAG_EXT_MSG_F;
    *buf.add(5) = 0; // ts_type
    *buf.add(6) = args.len().min(255) as u8;
    *buf.add(7) = current_drop_cnt();
    ptr::write_unaligned(buf.add(8) as *mut u64, ts);
    ptr::write_unaligned(buf.add(0x10) as *mut u16, blk.line);
    ptr::write_unaligned(buf.add(0x12) as *mut u16, blk.ss_id);
    ptr::write_unaligned(buf.add(0x14) as *mut u32, blk.ss_mask);

    let mut pos = 0x18usize;
    for &a in args {
        ptr::write_unaligned(buf.add(pos) as *mut u32, a);
        pos += 4;
    }
    if !text.is_empty() {
        neon::bulk_copy(buf.add(pos), text.as_ptr(), text.len());
        pos += text.len();
    }
    *buf.add(pos) = 0;
    pos += 1;
    if !fname.is_empty() {
        neon::bulk_copy(buf.add(pos), fname.as_ptr(), fname.len());
        pos += fname.len();
    }
    *buf.add(pos) = 0;
    pos += 1;

    let wire = slice::from_raw_parts(buf, pos);
    if comm::write_nonblock(wire) != 0 {
        record_drop();
    }
    pool::free(buf, pool::POOL_TYPE_GENERIC);
}

/// Sends `msg_send` / `msg_send_1..3` / `msg_send_var` with `args`.
pub unsafe fn msg_send_args(const_blk: *const MsgConstType, args: &[u32]) {
    if !msg_const_enabled(const_blk) {
        return;
    }
    let blk = &*const_blk;
    let fmt_len = sys::c_strlen(blk.fmt);
    let fmt_bytes = if fmt_len > 0 {
        slice::from_raw_parts(blk.fmt.cast::<u8>(), fmt_len)
    } else {
        b""
    };
    send_ext_msg_common(blk, time_ts::ts_now(), args, fmt_bytes);
}

/// Sends `msg_send_ts` with caller-supplied timestamp.
pub unsafe fn msg_send_ts(const_blk: *const MsgConstType, timestamp_ms: u64) {
    if !msg_const_enabled(const_blk) {
        return;
    }
    let blk = &*const_blk;
    let fmt_len = sys::c_strlen(blk.fmt);
    let fmt_bytes = if fmt_len > 0 {
        slice::from_raw_parts(blk.fmt.cast::<u8>(), fmt_len)
    } else {
        b""
    };
    send_ext_msg_common(blk, timestamp_ms, &[], fmt_bytes);
}

/// Sends pre-formatted text from `msg_sprintf` (with `num_args = 0` and NEON basename scan).
pub unsafe fn msg_sprintf_formatted(
    const_blk: *const MsgConstType,
    formatted: *const u8,
    formatted_len: usize,
) {
    if !msg_const_enabled(const_blk) {
        return;
    }
    let blk = &*const_blk;
    let text = if !formatted.is_null() && formatted_len > 0 {
        slice::from_raw_parts(formatted, formatted_len)
    } else {
        b""
    };
    send_ext_msg_common(blk, time_ts::ts_now(), &[], text);
}

/// Sends `qsr_msg_send*` (`DIAG_QSR_EXT_MSG_TERSE_F = 0x92`, total `0x1c + args.len() * 4` bytes).
pub unsafe fn qsr_msg_send_args(const_blk: *const MsgQsrConstType, args: &[u32]) {
    if !qsr_const_enabled(const_blk) {
        return;
    }
    let blk = &*const_blk;
    let total_len = 0x1c + args.len() * 4;
    let buf = pool::alloc(total_len, pool::POOL_TYPE_GENERIC);
    if buf.is_null() {
        record_drop();
        return;
    }

    ptr::write_unaligned(buf as *mut u32, MSG_TYPE);
    *buf.add(4) = DIAG_QSR_EXT_MSG_TERSE_F;
    *buf.add(5) = 0;
    *buf.add(6) = args.len().min(255) as u8;
    *buf.add(7) = current_drop_cnt();
    ptr::write_unaligned(buf.add(8) as *mut u64, time_ts::ts_now());
    ptr::write_unaligned(buf.add(0x10) as *mut u16, blk.line);
    ptr::write_unaligned(buf.add(0x12) as *mut u16, blk.ss_id);
    ptr::write_unaligned(buf.add(0x14) as *mut u32, blk.ss_mask);
    ptr::write_unaligned(buf.add(0x18) as *mut u32, blk.msg_hash);

    let mut pos = 0x1cusize;
    for &a in args {
        ptr::write_unaligned(buf.add(pos) as *mut u32, a);
        pos += 4;
    }

    let wire = slice::from_raw_parts(buf, pos);
    if comm::write_nonblock(wire) != 0 {
        record_drop();
    }
    pool::free(buf, pool::POOL_TYPE_GENERIC);
}
