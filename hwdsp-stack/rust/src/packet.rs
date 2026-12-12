// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation SPF/AR binary packet serializer for Qualcomm GEF (`libqtigefar.so`).
//!
//! Wire formats verified against `libhwdapaidl.so` + `libqtigefar.so`:
//! - Single AR param (`gef_set_ar_param`):
//!   `[0..4] = payload_len + 16`, `[4..8] = 0`, `[8..12] = tag_id`,
//!   `[12..16] = payload_len + 4`, `[16..20] = param_id`, `[20..] = payload`.
//!   Total `ar_param.size = header[0] + 4 = payload_len + 20`.
//! - Live batch commit (`gef_set_ar_param`):
//!   `[0..4] = entries_bytes + 16`, `[4..8] = 0`, `[8..12] = TAG_MODULE_DAP`,
//!   `[12..16] = entries_bytes + 4`, `[16..20] = 0`, `[20..] = entries`.
//!   Each entry: `{ module_id: u32, param_id: u32, size_bytes: u16, zero: u16, vals: [i32] }`.
//!   Total `ar_param.size = header[0] + 4 = entries_bytes + 20`.
//! - Cache batch commit (`gef_store_ar_cacheparam`):
//!   20-byte header with `[0..4] = param_len + 16`, `[4..8] = 0`,
//!   `[8..12] = TAG_MODULE_DAP`, `[12..16] = 0`, `[16..20] = param_len`,
//!   `[20..] = original [16..]` (where `param_len = entries_bytes + 4`).
//!   Total `ar_param.size = param_len + 20 = entries_bytes + 24`.

use crate::qdsp::{AR_BUF_CAP, MODULE_ID_DAP, TAG_MODULE_DAP};

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
    let b = v.to_le_bytes();
    buf[off..off + 4].copy_from_slice(&b);
}

#[inline]
fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
    let b = v.to_le_bytes();
    buf[off..off + 2].copy_from_slice(&b);
}

/// Serializes a single SPF/AR parameter packet into `out`.
/// Returns total byte length (`ar_param.size`) or 0 on overflow.
pub fn pack_single_ar_param(out: &mut [u8], tag_id: u32, param_id: u32, payload: &[u8]) -> usize {
    let total = 20usize.saturating_add(payload.len());
    if total > out.len() || total > AR_BUF_CAP {
        return 0;
    }
    let payload_len = payload.len() as u32;
    write_u32_le(out, 0, payload_len + 16);
    write_u32_le(out, 4, 0);
    write_u32_le(out, 8, tag_id);
    write_u32_le(out, 12, payload_len + 4);
    write_u32_le(out, 16, param_id);
    out[20..20 + payload.len()].copy_from_slice(payload);
    total
}

/// Zero-allocation builder for a live DAP batch commit packet.
pub struct BatchPacketBuilder<'a> {
    buf: &'a mut [u8],
    cursor: usize,
    entry_count: usize,
    overflowed: bool,
}

impl<'a> BatchPacketBuilder<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        let cap = buf.len().min(AR_BUF_CAP);
        if cap < 20 {
            return Self {
                buf,
                cursor: 0,
                entry_count: 0,
                overflowed: true,
            };
        }
        // Reserve 20-byte live batch header.
        buf[..20].fill(0);
        Self {
            buf,
            cursor: 20,
            entry_count: 0,
            overflowed: false,
        }
    }

    /// Appends one `{module_id, param_id, size_bytes, 0, vals[]}` entry.
    pub fn push_param(&mut self, qdsp_param_id: u32, vals: &[i32]) -> bool {
        if self.overflowed || vals.is_empty() {
            return false;
        }
        let val_bytes = vals.len().saturating_mul(4);
        if val_bytes > u16::MAX as usize {
            self.overflowed = true;
            return false;
        }
        let entry_bytes = 12usize.saturating_add(val_bytes);
        let limit = self.buf.len().min(AR_BUF_CAP);
        // Leave 4 bytes of headroom so `live_to_cache` can shift in-place safely.
        if self.cursor.saturating_add(entry_bytes).saturating_add(4) > limit {
            self.overflowed = true;
            return false;
        }
        let off = self.cursor;
        write_u32_le(self.buf, off, MODULE_ID_DAP);
        write_u32_le(self.buf, off + 4, qdsp_param_id);
        write_u16_le(self.buf, off + 8, val_bytes as u16);
        write_u16_le(self.buf, off + 10, 0);
        let mut p = off + 12;
        for &v in vals {
            write_u32_le(self.buf, p, v as u32);
            p += 4;
        }
        self.cursor = p;
        self.entry_count += 1;
        true
    }

    /// Appends a single scalar `i32` parameter.
    #[inline]
    pub fn push_scalar(&mut self, qdsp_param_id: u32, val: i32) -> bool {
        self.push_param(qdsp_param_id, &[val])
    }

    /// Appends a multi-slice parameter without intermediate heap allocation.
    pub fn push_param_slices(&mut self, qdsp_param_id: u32, slices: &[&[i32]]) -> bool {
        if self.overflowed {
            return false;
        }
        let mut total_vals = 0usize;
        for s in slices {
            total_vals = total_vals.saturating_add(s.len());
        }
        if total_vals == 0 {
            return false;
        }
        let val_bytes = total_vals.saturating_mul(4);
        if val_bytes > u16::MAX as usize {
            self.overflowed = true;
            return false;
        }
        let entry_bytes = 12usize.saturating_add(val_bytes);
        let limit = self.buf.len().min(AR_BUF_CAP);
        if self.cursor.saturating_add(entry_bytes).saturating_add(4) > limit {
            self.overflowed = true;
            return false;
        }
        let off = self.cursor;
        write_u32_le(self.buf, off, MODULE_ID_DAP);
        write_u32_le(self.buf, off + 4, qdsp_param_id);
        write_u16_le(self.buf, off + 8, val_bytes as u16);
        write_u16_le(self.buf, off + 10, 0);
        let mut p = off + 12;
        for s in slices {
            for &v in *s {
                write_u32_le(self.buf, p, v as u32);
                p += 4;
            }
        }
        self.cursor = p;
        self.entry_count += 1;
        true
    }

    /// Finalizes the 20-byte live SPF/AR header and returns total byte size (`ar_param.size`).
    pub fn finish(self) -> usize {
        if self.overflowed || self.entry_count == 0 || self.cursor < 20 {
            return 0;
        }
        let entries_bytes = (self.cursor - 20) as u32;
        let param_len = entries_bytes + 4;
        write_u32_le(self.buf, 0, param_len + 12);
        write_u32_le(self.buf, 4, 0);
        write_u32_le(self.buf, 8, TAG_MODULE_DAP);
        write_u32_le(self.buf, 12, param_len);
        write_u32_le(self.buf, 16, 0);
        self.cursor
    }
}

/// Converts a finalized live batch packet into a `gef_store_ar_cacheparam` packet in-place.
/// Returns the new total byte length (`param_len + 20`), or 0 on invalid input.
pub fn live_to_cache_in_place(buf: &mut [u8], live_len: usize) -> usize {
    if live_len < 24 || live_len + 4 > buf.len() || live_len + 4 > AR_BUF_CAP {
        return 0;
    }
    let param_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    if param_len + 16 != live_len {
        return 0;
    }
    // Shift [16..16+param_len] -> [20..20+param_len]
    buf.copy_within(16..16 + param_len, 20);
    write_u32_le(buf, 0, (param_len as u32) + 16);
    write_u32_le(buf, 4, 0);
    write_u32_le(buf, 8, TAG_MODULE_DAP);
    write_u32_le(buf, 12, 0);
    write_u32_le(buf, 16, param_len as u32);
    param_len + 20
}
