// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARM64 NEON128 hot paths for `libqmi_encdec` with parity-tested scalar fallbacks.
//!
//! Optimizations:
//! - 256-bit TLV presence bitmask (`[u64; 4]`, 32B vs 256B byte table)
//! - 16B/64B NEON128 struct zeroing (plus `dc zva` on aligned >= 256B spans on AArch64)
//! - 16B/64B NEON128 bulk TLV payload copy
//! - Bounded NEON128 `strnlen_u8` (16B/iter) & `strnlen_u16` (8x u16/iter)
//! - NEON128 1B/2B enum array widening (`vmovl_s8`/`vmovl_u8`/`vmovl_s16`/`vmovl_u16`)
//!   and narrowing (`vuzp1q_u8`/`vuzp1q_u16`)

use core::ptr;

/// 256-bit TLV presence bitmask (32 bytes = 2x 128-bit NEON registers).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlvBitmask {
    words: [u64; 4],
}

impl TlvBitmask {
    #[inline(always)]
    pub const fn new() -> Self {
        Self { words: [0u64; 4] }
    }

    /// Marks `tlv_type` as seen. Returns `true` if it was ALREADY present (duplicate).
    #[inline(always)]
    pub fn test_and_set(&mut self, tlv_type: u8) -> bool {
        let word_idx = (tlv_type >> 6) as usize;
        let bit = 1u64 << (tlv_type & 63);
        let prev = self.words[word_idx];
        self.words[word_idx] = prev | bit;
        (prev & bit) != 0
    }

    #[inline(always)]
    pub const fn is_set(&self, tlv_type: u8) -> bool {
        let word_idx = (tlv_type >> 6) as usize;
        let bit = 1u64 << (tlv_type & 63);
        (self.words[word_idx] & bit) != 0
    }
}

// ============================================================================
// Bulk Zeroing (64B/16B NEON128 + optional DC ZVA on AArch64)
// ============================================================================

#[inline]
pub unsafe fn zero_bytes_scalar(dst: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    ptr::write_bytes(dst, 0, len);
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn dc_zva_block_size() -> Option<usize> {
    let dczid: u64;
    unsafe {
        core::arch::asm!(
            "mrs {v}, dczid_el0",
            v = out(reg) dczid,
            options(nomem, nostack, preserves_flags)
        );
    }
    if (dczid & (1 << 4)) != 0 {
        return None;
    }
    let bs = (dczid & 0xF) as u32;
    if bs > 9 {
        return None;
    }
    Some(4usize << bs)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn zero_bytes_neon_aarch64(dst: *mut u8, len: usize) {
    if len >= 256 {
        if let Some(block_size) = dc_zva_block_size() {
            if len >= block_size * 2 && block_size.is_power_of_two() {
                let start = dst as usize;
                let end = start + len;
                let aligned_start = (start + block_size - 1) & !(block_size - 1);
                let aligned_end = end & !(block_size - 1);
                if aligned_start < aligned_end {
                    let prefix = aligned_start - start;
                    if prefix > 0 {
                        zero_bytes_neon_loop(dst, prefix);
                    }
                    let mut p = aligned_start;
                    while p < aligned_end {
                        core::arch::asm!(
                            "dc zva, {ptr}",
                            ptr = in(reg) p,
                            options(nostack, preserves_flags)
                        );
                        p += block_size;
                    }
                    let suffix = end - aligned_end;
                    if suffix > 0 {
                        zero_bytes_neon_loop(aligned_end as *mut u8, suffix);
                    }
                    return;
                }
            }
        }
    }

    zero_bytes_neon_loop(dst, len);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn zero_bytes_neon_loop(dst: *mut u8, len: usize) {
    use core::arch::aarch64::*;

    let z = vdupq_n_u8(0);
    let mut off = 0usize;

    while off + 64 <= len {
        vst1q_u8(dst.add(off), z);
        vst1q_u8(dst.add(off + 16), z);
        vst1q_u8(dst.add(off + 32), z);
        vst1q_u8(dst.add(off + 48), z);
        off += 64;
    }
    while off + 16 <= len {
        vst1q_u8(dst.add(off), z);
        off += 16;
    }
    if off < len {
        ptr::write_bytes(dst.add(off), 0, len - off);
    }
}

#[inline]
pub unsafe fn zero_bytes(dst: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        zero_bytes_neon_aarch64(dst, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        zero_bytes_scalar(dst, len);
    }
}

// ============================================================================
// Bulk Non-Overlapping Copy (64B/16B NEON128)
// ============================================================================

#[inline]
pub unsafe fn copy_bytes_scalar(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    ptr::copy_nonoverlapping(src, dst, len);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn copy_bytes_neon_aarch64(dst: *mut u8, src: *const u8, len: usize) {
    use core::arch::aarch64::*;

    let mut off = 0usize;
    while off + 64 <= len {
        let v0 = vld1q_u8(src.add(off));
        let v1 = vld1q_u8(src.add(off + 16));
        let v2 = vld1q_u8(src.add(off + 32));
        let v3 = vld1q_u8(src.add(off + 48));
        vst1q_u8(dst.add(off), v0);
        vst1q_u8(dst.add(off + 16), v1);
        vst1q_u8(dst.add(off + 32), v2);
        vst1q_u8(dst.add(off + 48), v3);
        off += 64;
    }
    while off + 16 <= len {
        let v = vld1q_u8(src.add(off));
        vst1q_u8(dst.add(off), v);
        off += 16;
    }
    if off < len {
        ptr::copy_nonoverlapping(src.add(off), dst.add(off), len - off);
    }
}

#[inline]
pub unsafe fn copy_bytes(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        copy_bytes_neon_aarch64(dst, src, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        copy_bytes_scalar(dst, src, len);
    }
}

// ============================================================================
// Bounded NUL-Terminated String Length (ASCII/UTF-8 & UTF-16)
// ============================================================================

#[inline]
pub unsafe fn strnlen_u8_scalar(src: *const u8, max_bytes: usize) -> usize {
    let mut i = 0usize;
    while i < max_bytes {
        if *src.add(i) == 0 {
            return i;
        }
        i += 1;
    }
    max_bytes
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn strnlen_u8_neon_aarch64(src: *const u8, max_bytes: usize) -> usize {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    while i + 16 <= max_bytes {
        let v = vld1q_u8(src.add(i));
        let eq = vceqzq_u8(v);
        if vmaxvq_u8(eq) != 0 {
            // Compress 16 x 8-bit 0x00/0xFF flags into 16 x 4-bit nibbles in u64.
            let nibbles = vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq));
            let mask: u64 = vget_lane_u64::<0>(vreinterpret_u64_u8(nibbles));
            return i + ((mask.trailing_zeros() >> 2) as usize);
        }
        i += 16;
    }
    while i < max_bytes {
        if *src.add(i) == 0 {
            return i;
        }
        i += 1;
    }
    max_bytes
}

/// Scans at most `max_bytes` bytes for `0x00`, never reading beyond `src + max_bytes`.
#[inline]
pub unsafe fn strnlen_u8(src: *const u8, max_bytes: usize) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        strnlen_u8_neon_aarch64(src, max_bytes)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        strnlen_u8_scalar(src, max_bytes)
    }
}

#[inline]
pub unsafe fn strnlen_u16_scalar(src: *const u8, max_units: usize) -> usize {
    let mut i = 0usize;
    while i < max_units {
        let p = src.add(i * 2);
        let unit = u16::from_le_bytes([*p, *p.add(1)]);
        if unit == 0 {
            return i;
        }
        i += 1;
    }
    max_units
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn strnlen_u16_neon_aarch64(src: *const u8, max_units: usize) -> usize {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    while i + 8 <= max_units {
        // Load 16 bytes unaligned and reinterpret as 8 x u16 (little-endian).
        let v = vreinterpretq_u16_u8(vld1q_u8(src.add(i * 2)));
        let eq = vceqzq_u16(v);
        if vmaxvq_u16(eq) != 0 {
            let bytes = vmovn_u16(eq);
            let mask: u64 = vget_lane_u64::<0>(vreinterpret_u64_u8(bytes));
            return i + ((mask.trailing_zeros() >> 3) as usize);
        }
        i += 8;
    }
    while i < max_units {
        let p = src.add(i * 2);
        let unit = u16::from_le_bytes([*p, *p.add(1)]);
        if unit == 0 {
            return i;
        }
        i += 1;
    }
    max_units
}

/// Scans at most `max_units` little-endian UTF-16 code units for `0x0000`,
/// never reading beyond `src + max_units * 2`.
#[inline]
pub unsafe fn strnlen_u16(src: *const u8, max_units: usize) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        strnlen_u16_neon_aarch64(src, max_units)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        strnlen_u16_scalar(src, max_units)
    }
}

// ============================================================================
// 1-Byte Enum Widening (Decode: 1B wire -> 4B C enum)
// ============================================================================

#[inline]
pub unsafe fn widen_enum_1b_signed_scalar(src: *const u8, dst: *mut u8, count: usize) {
    let mut i = 0usize;
    while i < count {
        let val = (*src.add(i) as i8) as i32;
        ptr::copy_nonoverlapping(val.to_le_bytes().as_ptr(), dst.add(i * 4), 4);
        i += 1;
    }
}

#[inline]
pub unsafe fn widen_enum_1b_unsigned_scalar(src: *const u8, dst: *mut u8, count: usize) {
    let mut i = 0usize;
    while i < count {
        let val = *src.add(i) as u32;
        ptr::copy_nonoverlapping(val.to_le_bytes().as_ptr(), dst.add(i * 4), 4);
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn widen_enum_1b_signed_neon_aarch64(src: *const u8, dst: *mut u8, count: usize) {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    while i + 16 <= count {
        let v = vreinterpretq_s8_u8(vld1q_u8(src.add(i)));
        let lo16 = vmovl_s8(vget_low_s8(v));
        let hi16 = vmovl_high_s8(v);

        let w0 = vmovl_s16(vget_low_s16(lo16));
        let w1 = vmovl_high_s16(lo16);
        let w2 = vmovl_s16(vget_low_s16(hi16));
        let w3 = vmovl_high_s16(hi16);

        let out = dst.add(i * 4);
        vst1q_u8(out, vreinterpretq_u8_s32(w0));
        vst1q_u8(out.add(16), vreinterpretq_u8_s32(w1));
        vst1q_u8(out.add(32), vreinterpretq_u8_s32(w2));
        vst1q_u8(out.add(48), vreinterpretq_u8_s32(w3));
        i += 16;
    }
    if i < count {
        widen_enum_1b_signed_scalar(src.add(i), dst.add(i * 4), count - i);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn widen_enum_1b_unsigned_neon_aarch64(src: *const u8, dst: *mut u8, count: usize) {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    while i + 16 <= count {
        let v = vld1q_u8(src.add(i));
        let lo16 = vmovl_u8(vget_low_u8(v));
        let hi16 = vmovl_high_u8(v);

        let w0 = vmovl_u16(vget_low_u16(lo16));
        let w1 = vmovl_high_u16(lo16);
        let w2 = vmovl_u16(vget_low_u16(hi16));
        let w3 = vmovl_high_u16(hi16);

        let out = dst.add(i * 4);
        vst1q_u8(out, vreinterpretq_u8_u32(w0));
        vst1q_u8(out.add(16), vreinterpretq_u8_u32(w1));
        vst1q_u8(out.add(32), vreinterpretq_u8_u32(w2));
        vst1q_u8(out.add(48), vreinterpretq_u8_u32(w3));
        i += 16;
    }
    if i < count {
        widen_enum_1b_unsigned_scalar(src.add(i), dst.add(i * 4), count - i);
    }
}

#[inline]
pub unsafe fn widen_enum_1b(src: *const u8, dst: *mut u8, count: usize, unsigned: bool) {
    if count == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if unsigned {
            widen_enum_1b_unsigned_neon_aarch64(src, dst, count);
        } else {
            widen_enum_1b_signed_neon_aarch64(src, dst, count);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if unsigned {
            widen_enum_1b_unsigned_scalar(src, dst, count);
        } else {
            widen_enum_1b_signed_scalar(src, dst, count);
        }
    }
}

// ============================================================================
// 2-Byte Enum Widening (Decode: 2B LE wire -> 4B C enum)
// ============================================================================

#[inline]
pub unsafe fn widen_enum_2b_signed_scalar(src: *const u8, dst: *mut u8, count: usize) {
    let mut i = 0usize;
    while i < count {
        let p = src.add(i * 2);
        let val = (i16::from_le_bytes([*p, *p.add(1)])) as i32;
        ptr::copy_nonoverlapping(val.to_le_bytes().as_ptr(), dst.add(i * 4), 4);
        i += 1;
    }
}

#[inline]
pub unsafe fn widen_enum_2b_unsigned_scalar(src: *const u8, dst: *mut u8, count: usize) {
    let mut i = 0usize;
    while i < count {
        let p = src.add(i * 2);
        let val = (u16::from_le_bytes([*p, *p.add(1)])) as u32;
        ptr::copy_nonoverlapping(val.to_le_bytes().as_ptr(), dst.add(i * 4), 4);
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn widen_enum_2b_signed_neon_aarch64(src: *const u8, dst: *mut u8, count: usize) {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    while i + 8 <= count {
        let v = vreinterpretq_s16_u8(vld1q_u8(src.add(i * 2)));
        let w0 = vmovl_s16(vget_low_s16(v));
        let w1 = vmovl_high_s16(v);

        let out = dst.add(i * 4);
        vst1q_u8(out, vreinterpretq_u8_s32(w0));
        vst1q_u8(out.add(16), vreinterpretq_u8_s32(w1));
        i += 8;
    }
    if i < count {
        widen_enum_2b_signed_scalar(src.add(i * 2), dst.add(i * 4), count - i);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn widen_enum_2b_unsigned_neon_aarch64(src: *const u8, dst: *mut u8, count: usize) {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    while i + 8 <= count {
        let v = vreinterpretq_u16_u8(vld1q_u8(src.add(i * 2)));
        let w0 = vmovl_u16(vget_low_u16(v));
        let w1 = vmovl_high_u16(v);

        let out = dst.add(i * 4);
        vst1q_u8(out, vreinterpretq_u8_u32(w0));
        vst1q_u8(out.add(16), vreinterpretq_u8_u32(w1));
        i += 8;
    }
    if i < count {
        widen_enum_2b_unsigned_scalar(src.add(i * 2), dst.add(i * 4), count - i);
    }
}

#[inline]
pub unsafe fn widen_enum_2b(src: *const u8, dst: *mut u8, count: usize, unsigned: bool) {
    if count == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if unsigned {
            widen_enum_2b_unsigned_neon_aarch64(src, dst, count);
        } else {
            widen_enum_2b_signed_neon_aarch64(src, dst, count);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if unsigned {
            widen_enum_2b_unsigned_scalar(src, dst, count);
        } else {
            widen_enum_2b_signed_scalar(src, dst, count);
        }
    }
}

// ============================================================================
// 1-Byte & 2-Byte Enum Narrowing (Encode: 4B C enum -> 1B / 2B LE wire)
// ============================================================================

#[inline]
pub unsafe fn narrow_enum_1b_scalar(src: *const u8, dst: *mut u8, count: usize) {
    let mut i = 0usize;
    while i < count {
        *dst.add(i) = *src.add(i * 4);
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn narrow_enum_1b_neon_aarch64(src: *const u8, dst: *mut u8, count: usize) {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    while i + 16 <= count {
        let base = src.add(i * 4);
        let v0 = vreinterpretq_u16_u8(vld1q_u8(base));
        let v1 = vreinterpretq_u16_u8(vld1q_u8(base.add(16)));
        let v2 = vreinterpretq_u16_u8(vld1q_u8(base.add(32)));
        let v3 = vreinterpretq_u16_u8(vld1q_u8(base.add(48)));

        let lo16 = vreinterpretq_u8_u16(vuzp1q_u16(v0, v1));
        let hi16 = vreinterpretq_u8_u16(vuzp1q_u16(v2, v3));
        let packed = vuzp1q_u8(lo16, hi16);

        vst1q_u8(dst.add(i), packed);
        i += 16;
    }
    if i < count {
        narrow_enum_1b_scalar(src.add(i * 4), dst.add(i), count - i);
    }
}

#[inline]
pub unsafe fn narrow_enum_1b(src: *const u8, dst: *mut u8, count: usize) {
    if count == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        narrow_enum_1b_neon_aarch64(src, dst, count);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        narrow_enum_1b_scalar(src, dst, count);
    }
}

#[inline]
pub unsafe fn narrow_enum_2b_scalar(src: *const u8, dst: *mut u8, count: usize) {
    let mut i = 0usize;
    while i < count {
        let s = src.add(i * 4);
        let d = dst.add(i * 2);
        *d = *s;
        *d.add(1) = *s.add(1);
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn narrow_enum_2b_neon_aarch64(src: *const u8, dst: *mut u8, count: usize) {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    while i + 8 <= count {
        let base = src.add(i * 4);
        let v0 = vreinterpretq_u16_u8(vld1q_u8(base));
        let v1 = vreinterpretq_u16_u8(vld1q_u8(base.add(16)));
        let packed = vuzp1q_u16(v0, v1);

        vst1q_u8(dst.add(i * 2), vreinterpretq_u8_u16(packed));
        i += 8;
    }
    if i < count {
        narrow_enum_2b_scalar(src.add(i * 4), dst.add(i * 2), count - i);
    }
}

#[inline]
pub unsafe fn narrow_enum_2b(src: *const u8, dst: *mut u8, count: usize) {
    if count == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        narrow_enum_2b_neon_aarch64(src, dst, count);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        narrow_enum_2b_scalar(src, dst, count);
    }
}
