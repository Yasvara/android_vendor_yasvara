// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Events subsystem (`event_report`, `event_report_payload`).
//!
//! Bit-exact wire format (`DIAG_EVENT_REPORT_F = 0x60`):
//! - `+0x00`: `u32 data_type` (`0` = standard EVENT_TYPE, `0x200` = DCI_EVENT_TYPE)
//! - `+0x04`: `u8 cmd_code = 0x60`
//! - `+0x05`: `u16 outer_len` (`length + 10` if `length <= 2`, else `length + 11`)
//! - `+0x07`: `u16 event_id_field`:
//!   - `bits[11:0]`: `event_id & 0x0fff`
//!   - `bits[14:13]`: `0` (len 0), `1` (len 1), `2` (len 2), `3` (len >= 3)
//!   - `bit[15]`: `0` (64-bit full timestamp)
//! - `+0x09`: `u64 timestamp`
//! - If `length <= 2`: payload starts at `+0x11` (total wire size `0x11 + length`).
//! - If `length >= 3`: `+0x11 = u8 length`, payload starts at `+0x12` (total wire size `0x12 + length`).

use core::ffi::c_void;
use core::ptr;
use core::slice;

use crate::abi::{DCI_EVENT_TYPE, DIAG_EVENT_REPORT_F, EVENT_TYPE, MAX_EVENT_ID};
use crate::{comm, masks, neon, pool, time_ts};

/// Encodes an event frame into `dst` (must be at least `0x12 + payload.len()` bytes).
/// Returns total wire frame length.
pub fn encode_event_frame(
    dst: &mut [u8],
    data_type: u32,
    event_id: u16,
    timestamp: u64,
    payload: &[u8],
) -> usize {
    let length = payload.len().min(255);
    let has_len_byte = length >= 3;
    let outer_len: u16 = if has_len_byte {
        (length + 11) as u16
    } else {
        (length + 10) as u16
    };
    let len_code: u16 = match length {
        0 => 0,
        1 => 1 << 13,
        2 => 2 << 13,
        _ => 3 << 13,
    };
    let event_id_field: u16 = (event_id & 0x0fff) | len_code;

    dst[0..4].copy_from_slice(&data_type.to_le_bytes());
    dst[4] = DIAG_EVENT_REPORT_F;
    dst[5..7].copy_from_slice(&outer_len.to_le_bytes());
    dst[7..9].copy_from_slice(&event_id_field.to_le_bytes());
    dst[9..17].copy_from_slice(&timestamp.to_le_bytes());

    let payload_off = if has_len_byte {
        dst[0x11] = length as u8;
        0x12
    } else {
        0x11
    };

    if length > 0 {
        unsafe {
            neon::bulk_copy(
                dst.as_mut_ptr().add(payload_off),
                payload.as_ptr(),
                length,
            );
        }
    }
    payload_off + length
}

/// Internal emit shared by `event_report` and `event_report_payload`.
fn emit_event(event_id: u16, payload: &[u8]) {
    // < 1 ns fast-path when all event masks are zero!
    if !masks::any_event_active() {
        return;
    }
    if event_id >= MAX_EVENT_ID || !comm::is_connected() || !masks::is_event_init() {
        return;
    }

    let (std_on, dci_on) = masks::check_event_id(event_id);
    if !std_on && !dci_on {
        return;
    }
    // Stock `event_alloc` behavior: sets `0x200` if DCI bit set, else `0`.
    let data_type = if dci_on { DCI_EVENT_TYPE } else { EVENT_TYPE };

    let max_size = 0x12 + payload.len().min(255);
    let buf = pool::alloc(max_size, pool::POOL_TYPE_GENERIC);
    if buf.is_null() {
        return;
    }

    unsafe {
        let out = slice::from_raw_parts_mut(buf, max_size);
        let wire_len = encode_event_frame(out, data_type, event_id, time_ts::ts_now(), payload);
        let _ = comm::write_nonblock(&out[..wire_len]);
    }
    pool::free(buf, pool::POOL_TYPE_GENERIC);
}

#[inline]
pub fn event_report(event_id: u16) {
    if !masks::any_event_active() {
        return;
    }
    emit_event(event_id, &[]);
}

#[inline]
pub unsafe fn event_report_payload(event_id: u16, length: u8, data: *const c_void) {
    if !masks::any_event_active() {
        return;
    }
    if length == 0 || data.is_null() {
        emit_event(event_id, &[]);
        return;
    }
    let payload = slice::from_raw_parts(data as *const u8, length as usize);
    emit_event(event_id, payload);
}

/// Validates event mask pointer helper (unused externally, kept clean).
#[allow(dead_code)]
fn _assert_ptr_nonnull(p: *const c_void) -> bool {
    !ptr::eq(p, ptr::null())
}
