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

/// Castagnoli CRC-32C reflected polynomial (`0x1EDC6F41` bit-reversed).
#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Compile-time 256-entry Castagnoli CRC-32C lookup table for scalar fallback and test verification.
#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Reference scalar Castagnoli CRC-32C (bit-exact with ARM64 `__crc32c*`).
#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "crc"))))]
#[inline]
fn crc32c_scalar(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    let mut i = 0;
    while i < bytes.len() {
        let idx = ((crc ^ (bytes[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
        i += 1;
    }
    !crc
}

/// ARM64 hardware-accelerated Castagnoli CRC-32C using 8-byte `__crc32cd` + 4/2/1 tail.
#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline]
fn crc32c_aarch64(bytes: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

    let mut crc = !0u32;
    let mut ptr = bytes.as_ptr();
    let mut rem = bytes.len();

    // SAFETY: `ptr` is valid for `rem` bytes; `read_unaligned` permits arbitrary alignment;
    // the `+crc` target feature is statically guaranteed by the `#[cfg]` gate.
    unsafe {
        while rem >= 8 {
            let chunk = core::ptr::read_unaligned(ptr as *const u64).to_le();
            crc = __crc32cd(crc, chunk);
            ptr = ptr.add(8);
            rem -= 8;
        }
        if rem >= 4 {
            let chunk = core::ptr::read_unaligned(ptr as *const u32).to_le();
            crc = __crc32cw(crc, chunk);
            ptr = ptr.add(4);
            rem -= 4;
        }
        if rem >= 2 {
            let chunk = core::ptr::read_unaligned(ptr as *const u16).to_le();
            crc = __crc32ch(crc, chunk);
            ptr = ptr.add(2);
            rem -= 2;
        }
        if rem == 1 {
            crc = __crc32cb(crc, *ptr);
        }
    }
    !crc
}

/// Computes a fast 64-bit packet fingerprint for SPF/AR batch deduplication
/// prior to crossing GEF IPC to the Hexagon ADSP.
///
/// The low 32 bits contain the standard Castagnoli CRC-32C (`0x82F63B78` reflected),
/// computed in O(N/8) cycles via ARM64 `__crc32cd` when `+crc` is available (with a
/// bit-exact scalar table fallback). The high 32 bits encode `bytes.len() as u32` to
/// prevent cross-length collisions and guarantee non-zero hashes for non-empty packets.
#[inline]
pub fn packet_hash_crc32c(bytes: &[u8]) -> u64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    let crc = crc32c_aarch64(bytes);
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    let crc = crc32c_scalar(bytes);

    ((bytes.len() as u64) << 32) | (crc as u64)
}

#[inline(always)]
unsafe fn write_u32_le_unchecked(dst: *mut u8, v: u32) {
    let b = v.to_le_bytes();
    core::ptr::copy_nonoverlapping(b.as_ptr(), dst, 4);
}

#[inline(always)]
unsafe fn write_u16_le_unchecked(dst: *mut u8, v: u16) {
    let b = v.to_le_bytes();
    core::ptr::copy_nonoverlapping(b.as_ptr(), dst, 2);
}

/// Bulk non-overlapping byte copy using ARM64 NEON 16-byte vector loads/stores
/// (`vld1q_u8`/`vst1q_u8`) with unrolled 64-byte main loop and unaligned scalar tail.
///
/// # Safety
/// - `src` must be valid for reads of `len` bytes.
/// - `dst` must be valid for writes of `len` bytes.
/// - `[src, src + len)` and `[dst, dst + len)` must not overlap.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn copy_bytes_neon(mut dst: *mut u8, mut src: *const u8, mut len: usize) {
    use core::arch::aarch64::{vld1q_u8, vst1q_u8};

    while len >= 64 {
        let v0 = vld1q_u8(src);
        let v1 = vld1q_u8(src.add(16));
        let v2 = vld1q_u8(src.add(32));
        let v3 = vld1q_u8(src.add(48));
        vst1q_u8(dst, v0);
        vst1q_u8(dst.add(16), v1);
        vst1q_u8(dst.add(32), v2);
        vst1q_u8(dst.add(48), v3);
        src = src.add(64);
        dst = dst.add(64);
        len -= 64;
    }
    while len >= 16 {
        let v = vld1q_u8(src);
        vst1q_u8(dst, v);
        src = src.add(16);
        dst = dst.add(16);
        len -= 16;
    }
    if len >= 8 {
        core::ptr::write_unaligned(dst as *mut u64, core::ptr::read_unaligned(src as *const u64));
        src = src.add(8);
        dst = dst.add(8);
        len -= 8;
    }
    if len >= 4 {
        core::ptr::write_unaligned(dst as *mut u32, core::ptr::read_unaligned(src as *const u32));
        src = src.add(4);
        dst = dst.add(4);
        len -= 4;
    }
    if len >= 2 {
        core::ptr::write_unaligned(dst as *mut u16, core::ptr::read_unaligned(src as *const u16));
        src = src.add(2);
        dst = dst.add(2);
        len -= 2;
    }
    if len == 1 {
        *dst = *src;
    }
}

/// Copies a `u8` parameter slice into `dst` without per-element bounds checks.
///
/// # Safety
/// `dst` must be valid for writes of `vals.len()` bytes and must not overlap `vals`.
#[inline]
unsafe fn pack_u8_slice(dst: *mut u8, vals: &[u8]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        copy_bytes_neon(dst, vals.as_ptr(), vals.len());
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        core::ptr::copy_nonoverlapping(vals.as_ptr(), dst, vals.len());
    }
}

/// Serializes an `i32` parameter slice into `dst` in little-endian wire layout.
///
/// # Safety
/// `dst` must be valid for writes of `vals.len() * 4` bytes and must not overlap `vals`.
#[inline]
unsafe fn pack_i32_le_slice(dst: *mut u8, vals: &[i32]) {
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        copy_bytes_neon(dst, vals.as_ptr() as *const u8, vals.len() * 4);
    }
    #[cfg(all(
        not(all(target_arch = "aarch64", target_feature = "neon")),
        target_endian = "little"
    ))]
    {
        core::ptr::copy_nonoverlapping(vals.as_ptr() as *const u8, dst, vals.len() * 4);
    }
    #[cfg(target_endian = "big")]
    {
        let mut p = dst;
        for &v in vals {
            write_u32_le_unchecked(p, v as u32);
            p = p.add(4);
        }
    }
}

/// Serializes an `i16` parameter slice into `dst` in little-endian wire layout.
///
/// # Safety
/// `dst` must be valid for writes of `vals.len() * 2` bytes and must not overlap `vals`.
#[inline]
unsafe fn pack_i16_le_slice(dst: *mut u8, vals: &[i16]) {
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        copy_bytes_neon(dst, vals.as_ptr() as *const u8, vals.len() * 2);
    }
    #[cfg(all(
        not(all(target_arch = "aarch64", target_feature = "neon")),
        target_endian = "little"
    ))]
    {
        core::ptr::copy_nonoverlapping(vals.as_ptr() as *const u8, dst, vals.len() * 2);
    }
    #[cfg(target_endian = "big")]
    {
        let mut p = dst;
        for &v in vals {
            write_u16_le_unchecked(p, v as u16);
            p = p.add(2);
        }
    }
}

#[inline(always)]
unsafe fn write_entry_header_unchecked(dst: *mut u8, qdsp_param_id: u32, val_bytes: u16) {
    write_u32_le_unchecked(dst, MODULE_ID_DAP);
    write_u32_le_unchecked(dst.add(4), qdsp_param_id);
    write_u16_le_unchecked(dst.add(8), val_bytes);
    write_u16_le_unchecked(dst.add(10), 0);
}

/// Serializes a single SPF/AR parameter packet into `out`.
/// Returns total byte length (`ar_param.size`) or 0 on overflow.
pub fn pack_single_ar_param(out: &mut [u8], tag_id: u32, param_id: u32, payload: &[u8]) -> usize {
    let total = 20usize.saturating_add(payload.len());
    if total > out.len() || total > AR_BUF_CAP {
        return 0;
    }
    let payload_len = payload.len() as u32;
    // SAFETY: `total == 20 + payload.len() <= out.len()`, and `out` is `&mut [u8]`
    // so it cannot alias `payload`.
    unsafe {
        let base = out.as_mut_ptr();
        write_u32_le_unchecked(base, payload_len + 16);
        write_u32_le_unchecked(base.add(4), 0);
        write_u32_le_unchecked(base.add(8), tag_id);
        write_u32_le_unchecked(base.add(12), payload_len + 4);
        write_u32_le_unchecked(base.add(16), param_id);
        pack_u8_slice(base.add(20), payload);
    }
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

    #[inline]
    fn reserve_entry(&mut self, val_bytes: usize) -> Option<usize> {
        if self.overflowed || val_bytes == 0 {
            return None;
        }
        if val_bytes > u16::MAX as usize {
            self.overflowed = true;
            return None;
        }
        let entry_bytes = 12usize.saturating_add(val_bytes);
        let limit = self.buf.len().min(AR_BUF_CAP);
        // Leave 4 bytes of headroom so `live_to_cache_in_place` can shift in-place safely.
        if self.cursor.saturating_add(entry_bytes).saturating_add(4) > limit {
            self.overflowed = true;
            return None;
        }
        Some(self.cursor)
    }

    /// Appends one `{module_id, param_id, size_bytes, 0, vals[]}` entry of `i32` values.
    pub fn push_param(&mut self, qdsp_param_id: u32, vals: &[i32]) -> bool {
        let val_bytes = vals.len().saturating_mul(4);
        let Some(off) = self.reserve_entry(val_bytes) else {
            return false;
        };
        // SAFETY: `reserve_entry` verified `off + 12 + val_bytes + 4 <= self.buf.len()`.
        unsafe {
            let dst = self.buf.as_mut_ptr().add(off);
            write_entry_header_unchecked(dst, qdsp_param_id, val_bytes as u16);
            pack_i32_le_slice(dst.add(12), vals);
        }
        self.cursor = off + 12 + val_bytes;
        self.entry_count += 1;
        true
    }

    /// Appends one `{module_id, param_id, size_bytes, 0, vals[]}` entry of `i16` values.
    pub fn push_param_i16(&mut self, qdsp_param_id: u32, vals: &[i16]) -> bool {
        let val_bytes = vals.len().saturating_mul(2);
        let Some(off) = self.reserve_entry(val_bytes) else {
            return false;
        };
        // SAFETY: `reserve_entry` verified `off + 12 + val_bytes + 4 <= self.buf.len()`.
        unsafe {
            let dst = self.buf.as_mut_ptr().add(off);
            write_entry_header_unchecked(dst, qdsp_param_id, val_bytes as u16);
            pack_i16_le_slice(dst.add(12), vals);
        }
        self.cursor = off + 12 + val_bytes;
        self.entry_count += 1;
        true
    }

    /// Appends one `{module_id, param_id, size_bytes, 0, vals[]}` entry of raw `u8` bytes.
    pub fn push_param_bytes(&mut self, qdsp_param_id: u32, vals: &[u8]) -> bool {
        let val_bytes = vals.len();
        let Some(off) = self.reserve_entry(val_bytes) else {
            return false;
        };
        // SAFETY: `reserve_entry` verified `off + 12 + val_bytes + 4 <= self.buf.len()`.
        unsafe {
            let dst = self.buf.as_mut_ptr().add(off);
            write_entry_header_unchecked(dst, qdsp_param_id, val_bytes as u16);
            pack_u8_slice(dst.add(12), vals);
        }
        self.cursor = off + 12 + val_bytes;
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
        let val_bytes = total_vals.saturating_mul(4);
        let Some(off) = self.reserve_entry(val_bytes) else {
            return false;
        };
        // SAFETY: `reserve_entry` verified `off + 12 + val_bytes + 4 <= self.buf.len()`,
        // and the sum of `s.len() * 4` across `slices` equals `val_bytes`.
        unsafe {
            let dst = self.buf.as_mut_ptr().add(off);
            write_entry_header_unchecked(dst, qdsp_param_id, val_bytes as u16);
            let mut p = dst.add(12);
            for s in slices {
                if !s.is_empty() {
                    pack_i32_le_slice(p, s);
                    p = p.add(s.len() * 4);
                }
            }
        }
        self.cursor = off + 12 + val_bytes;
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
        // SAFETY: `self.cursor >= 20` and `self.buf.len() >= 20` (enforced in `new`).
        unsafe {
            let base = self.buf.as_mut_ptr();
            write_u32_le_unchecked(base, param_len + 12);
            write_u32_le_unchecked(base.add(4), 0);
            write_u32_le_unchecked(base.add(8), TAG_MODULE_DAP);
            write_u32_le_unchecked(base.add(12), param_len);
            write_u32_le_unchecked(base.add(16), 0);
        }
        self.cursor
    }
}

/// Converts a finalized live batch packet into a `gef_store_ar_cacheparam` packet in-place.
/// Returns the new total byte length (`param_len + 20`), or 0 on invalid input.
pub fn live_to_cache_in_place(buf: &mut [u8], live_len: usize) -> usize {
    let Some(cache_len) = live_len.checked_add(4) else {
        return 0;
    };
    if live_len < 24 || cache_len > buf.len() || cache_len > AR_BUF_CAP {
        return 0;
    }
    let param_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    if param_len + 16 != live_len {
        return 0;
    }
    // Shift [16..16+param_len] -> [20..20+param_len]
    buf.copy_within(16..16 + param_len, 20);
    // SAFETY: `cache_len >= 28` and `cache_len <= buf.len()`, so `[0..20]` is in bounds.
    unsafe {
        let base = buf.as_mut_ptr();
        write_u32_le_unchecked(base, (param_len as u32) + 16);
        write_u32_le_unchecked(base.add(4), 0);
        write_u32_le_unchecked(base.add(8), TAG_MODULE_DAP);
        write_u32_le_unchecked(base.add(12), 0);
        write_u32_le_unchecked(base.add(16), param_len as u32);
    }
    param_len + 20
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_vector_and_empty() {
        assert_eq!(packet_hash_crc32c(b""), 0);
        let h = packet_hash_crc32c(b"123456789");
        // Standard RFC 3720 / Castagnoli check value in low 32 bits, length in high 32 bits.
        assert_eq!(h as u32, 0xE306_9283);
        assert_eq!((h >> 32) as u32, 9);
    }

    #[test]
    fn crc32c_matches_scalar_across_lengths_and_alignments() {
        let mut backing = [0u8; 200];
        for (i, b) in backing.iter_mut().enumerate() {
            *b = ((i as u32).wrapping_mul(37).wrapping_add(13)) as u8;
        }
        for align in 0..8 {
            for len in 0..=140 {
                let slice = &backing[align..align + len];
                let expected = ((len as u64) << 32) | (crc32c_scalar(slice) as u64);
                assert_eq!(
                    packet_hash_crc32c(slice),
                    expected,
                    "mismatch at align={align}, len={len}"
                );
            }
        }
        // Single-bit mutation must change fingerprint.
        let h1 = packet_hash_crc32c(&backing[..64]);
        backing[31] ^= 0x01;
        let h2 = packet_hash_crc32c(&backing[..64]);
        assert_ne!(h1, h2);
        // Different lengths of zero bytes must not collide.
        assert_ne!(packet_hash_crc32c(&[0u8; 16]), packet_hash_crc32c(&[0u8; 32]));
    }

    #[test]
    fn pack_single_ar_param_exact_layout_and_overflow() {
        let mut payload = [0u8; 73];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        let mut out = [0xAAu8; 128];
        let n = pack_single_ar_param(&mut out, 0x1122_3344, 0x5566_7788, &payload);
        assert_eq!(n, 93);
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), 89);
        assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(out[8..12].try_into().unwrap()),
            0x1122_3344
        );
        assert_eq!(u32::from_le_bytes(out[12..16].try_into().unwrap()), 77);
        assert_eq!(
            u32::from_le_bytes(out[16..20].try_into().unwrap()),
            0x5566_7788
        );
        assert_eq!(&out[20..93], &payload[..]);
        // Overflow must return 0.
        let mut small = [0u8; 32];
        assert_eq!(pack_single_ar_param(&mut small, 1, 2, &payload), 0);
    }

    #[test]
    fn batch_builder_i32_and_slices_bit_exact() {
        // Cover scalar tail, 16-byte NEON, and >64-byte unrolled NEON paths.
        let vals_long: [i32; 25] = core::array::from_fn(|i| {
            let signed = (i as i32) - 12;
            signed * 1024 + (i as i32)
        });
        let s1 = &vals_long[0..3];
        let s2 = &vals_long[3..11];
        let s3 = &vals_long[11..25];

        let mut buf_a = [0u8; 512];
        let mut b_a = BatchPacketBuilder::new(&mut buf_a);
        assert!(b_a.push_scalar(0x1001, -42));
        assert!(b_a.push_param(0x1002, &vals_long));
        let len_a = b_a.finish();

        let mut buf_b = [0u8; 512];
        let mut b_b = BatchPacketBuilder::new(&mut buf_b);
        assert!(b_b.push_scalar(0x1001, -42));
        assert!(b_b.push_param_slices(0x1002, &[s1, &[], s2, s3]));
        let len_b = b_b.finish();

        // Single-slice and multi-slice encodings must be bit-identical and hash-identical.
        assert_eq!(len_a, len_b);
        assert_eq!(&buf_a[..len_a], &buf_b[..len_b]);
        assert_eq!(
            packet_hash_crc32c(&buf_a[..len_a]),
            packet_hash_crc32c(&buf_b[..len_b])
        );

        // Verify exact wire layout against naive reference.
        let entries_bytes = (12 + 4) + (12 + 25 * 4);
        assert_eq!(len_a, 20 + entries_bytes);
        assert_eq!(
            u32::from_le_bytes(buf_a[0..4].try_into().unwrap()),
            (entries_bytes + 16) as u32
        );
        assert_eq!(u32::from_le_bytes(buf_a[4..8].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(buf_a[8..12].try_into().unwrap()),
            TAG_MODULE_DAP
        );
        assert_eq!(
            u32::from_le_bytes(buf_a[12..16].try_into().unwrap()),
            (entries_bytes + 4) as u32
        );
        assert_eq!(u32::from_le_bytes(buf_a[16..20].try_into().unwrap()), 0);

        // Entry 0: scalar -42 at offset 20.
        assert_eq!(
            u32::from_le_bytes(buf_a[20..24].try_into().unwrap()),
            MODULE_ID_DAP
        );
        assert_eq!(u32::from_le_bytes(buf_a[24..28].try_into().unwrap()), 0x1001);
        assert_eq!(u16::from_le_bytes(buf_a[28..30].try_into().unwrap()), 4);
        assert_eq!(u16::from_le_bytes(buf_a[30..32].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(buf_a[32..36].try_into().unwrap()), -42);

        // Entry 1: 25 i32s at offset 36.
        assert_eq!(
            u32::from_le_bytes(buf_a[36..40].try_into().unwrap()),
            MODULE_ID_DAP
        );
        assert_eq!(u32::from_le_bytes(buf_a[40..44].try_into().unwrap()), 0x1002);
        assert_eq!(u16::from_le_bytes(buf_a[44..46].try_into().unwrap()), 100);
        assert_eq!(u16::from_le_bytes(buf_a[46..48].try_into().unwrap()), 0);
        for (i, &expected) in vals_long.iter().enumerate() {
            let o = 48 + i * 4;
            assert_eq!(
                i32::from_le_bytes(buf_a[o..o + 4].try_into().unwrap()),
                expected
            );
        }
    }

    #[test]
    fn batch_builder_i16_and_bytes_bit_exact() {
        let vals_i16: [i16; 37] = core::array::from_fn(|i| ((i as i16) - 18) * 131);
        let vals_u8: [u8; 70] = core::array::from_fn(|i| (i as u8).wrapping_mul(11));

        let mut buf = [0u8; 512];
        let mut b = BatchPacketBuilder::new(&mut buf);
        assert!(b.push_param_i16(0x2001, &vals_i16));
        assert!(b.push_param_bytes(0x2002, &vals_u8));
        let len = b.finish();

        let e0_len = 12 + vals_i16.len() * 2;
        let e1_len = 12 + vals_u8.len();
        assert_eq!(len, 20 + e0_len + e1_len);

        assert_eq!(u16::from_le_bytes(buf[28..30].try_into().unwrap()), 74);
        for (i, &expected) in vals_i16.iter().enumerate() {
            let o = 32 + i * 2;
            assert_eq!(
                i16::from_le_bytes(buf[o..o + 2].try_into().unwrap()),
                expected
            );
        }

        let e1_off = 20 + e0_len;
        assert_eq!(
            u32::from_le_bytes(buf[e1_off + 4..e1_off + 8].try_into().unwrap()),
            0x2002
        );
        assert_eq!(
            u16::from_le_bytes(buf[e1_off + 8..e1_off + 10].try_into().unwrap()),
            70
        );
        assert_eq!(&buf[e1_off + 12..e1_off + 12 + 70], &vals_u8[..]);
    }

    #[test]
    fn live_to_cache_in_place_exact_layout_and_bounds() {
        let mut buf = [0u8; 128];
        let mut b = BatchPacketBuilder::new(&mut buf);
        assert!(b.push_param(0x3001, &[1, -2, 3, -4, 5]));
        let live_len = b.finish();
        assert_eq!(live_len, 20 + 12 + 20);

        let mut expected_tail = [0u8; 128];
        let param_len = live_len - 16;
        expected_tail[..param_len].copy_from_slice(&buf[16..16 + param_len]);

        let cache_len = live_to_cache_in_place(&mut buf, live_len);
        assert_eq!(cache_len, live_len + 4);
        assert_eq!(
            u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            (param_len + 16) as u32
        );
        assert_eq!(u32::from_le_bytes(buf[4..8].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            TAG_MODULE_DAP
        );
        assert_eq!(u32::from_le_bytes(buf[12..16].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            param_len as u32
        );
        assert_eq!(&buf[20..20 + param_len], &expected_tail[..param_len]);

        // Overflow / invalid live_len must return 0.
        assert_eq!(live_to_cache_in_place(&mut buf, usize::MAX), 0);
        assert_eq!(live_to_cache_in_place(&mut buf, 20), 0);
    }
}
