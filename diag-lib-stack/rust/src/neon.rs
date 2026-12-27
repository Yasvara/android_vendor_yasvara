// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARM64 NEON128 hot-path engines with bit-exact scalar fallbacks:
//! 1. 64B/iter `vorrq_u8` + `vmaxvq_u32` mask non-zero reduction (updates `ACTIVE_MASKS`).
//! 2. 2-cache-line (128B) packed 28-range SSID lookup via 4x `vcgeq_u16`/`vcleq_u16`.
//! 3. Reverse `'/'` + `'\\'` basename scan via `vceqq_u8` + `vmaxvq_u8`.
//! 4. 64B/iter NEON128 bulk copy & zeroize.
//! 5. NEON128-accelerated HDLC (`0x7E`/`0x7D`) encode/decode + CRC-16-CCITT (`0x8408`).

use core::ptr;

pub const HDLC_FLAG: u8 = 0x7E;
pub const HDLC_ESC: u8 = 0x7D;
pub const HDLC_ESC_XOR: u8 = 0x20;

// ============================================================================
// 1. Mask Non-Zero Reduction
// ============================================================================

#[inline]
pub fn any_nonzero_scalar(bytes: &[u8]) -> bool {
    let mut i = 0;
    let len = bytes.len();
    let mut acc: u64 = 0;
    while i + 8 <= len {
        // SAFETY: i + 8 <= len.
        let w = unsafe { ptr::read_unaligned(bytes.as_ptr().add(i) as *const u64) };
        acc |= w;
        i += 8;
    }
    if acc != 0 {
        return true;
    }
    while i < len {
        if bytes[i] != 0 {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn any_nonzero_neon(bytes: &[u8]) -> bool {
    use core::arch::aarch64::{vdupq_n_u8, vld1q_u8, vmaxvq_u32, vorrq_u8, vreinterpretq_u32_u8};

    let len = bytes.len();
    let p = bytes.as_ptr();
    let mut i = 0usize;

    let mut acc0 = vdupq_n_u8(0);
    let mut acc1 = vdupq_n_u8(0);
    let mut acc2 = vdupq_n_u8(0);
    let mut acc3 = vdupq_n_u8(0);

    while i + 64 <= len {
        acc0 = vorrq_u8(acc0, vld1q_u8(p.add(i)));
        acc1 = vorrq_u8(acc1, vld1q_u8(p.add(i + 16)));
        acc2 = vorrq_u8(acc2, vld1q_u8(p.add(i + 32)));
        acc3 = vorrq_u8(acc3, vld1q_u8(p.add(i + 48)));
        i += 64;
    }

    let mut acc = vorrq_u8(vorrq_u8(acc0, acc1), vorrq_u8(acc2, acc3));
    while i + 16 <= len {
        acc = vorrq_u8(acc, vld1q_u8(p.add(i)));
        i += 16;
    }

    if vmaxvq_u32(vreinterpretq_u32_u8(acc)) != 0 {
        return true;
    }

    while i < len {
        if *p.add(i) != 0 {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
pub fn any_nonzero(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: ARMv8-A baseline mandates NEON.
        unsafe { any_nonzero_neon(bytes) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        any_nonzero_scalar(bytes)
    }
}

// ============================================================================
// 2. 2-Cache-Line (128B) Packed 28-Range SSID Lookup
// ============================================================================

/// Packed 2-cache-line (128-byte) SSID range table (28 active entries + 4 sentinel slots).
/// Unused slots are padded with `first = 0xFFFF`, `last = 0x0000` so they can never match.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct PackedSsidRanges {
    pub first: [u16; 32],
    pub last: [u16; 32],
}

const _: () = assert!(core::mem::size_of::<PackedSsidRanges>() == 128);

impl PackedSsidRanges {
    pub const fn new_default() -> Self {
        let mut first = [0xFFFFu16; 32];
        let mut last = [0x0000u16; 32];

        // Exact 28 Qualcomm SM8735 SSID ranges from `msg_mask_tbl` (re_libdiag.md §4.4).
        const DEFAULTS: [(u16, u16); 28] = [
            (0, 142),
            (500, 506),
            (1000, 1007),
            (2000, 2008),
            (3000, 3014),
            (4000, 4010),
            (4500, 4584),
            (4600, 4616),
            (5000, 5036),
            (5500, 5517),
            (6000, 6088),
            (6500, 6521),
            (7000, 7003),
            (7100, 7111),
            (7200, 7201),
            (8000, 8000),
            (8500, 8532),
            (9000, 9008),
            (9500, 9521),
            (10200, 10210),
            (10251, 10255),
            (10300, 10300),
            (10350, 10377),
            (10400, 10416),
            (10500, 10505),
            (10600, 10620),
            (10801, 10837),
            (11057, 11081),
        ];

        let mut i = 0;
        while i < 28 {
            first[i] = DEFAULTS[i].0;
            last[i] = DEFAULTS[i].1;
            i += 1;
        }
        Self { first, last }
    }

    pub const fn empty() -> Self {
        Self {
            first: [0xFFFFu16; 32],
            last: [0x0000u16; 32],
        }
    }

    #[inline]
    pub fn find_scalar(&self, ss_id: u16) -> Option<usize> {
        let mut i = 0;
        while i < 28 {
            if ss_id >= self.first[i] && ss_id <= self.last[i] {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    pub unsafe fn find_neon(&self, ss_id: u16) -> Option<usize> {
        use core::arch::aarch64::{
            vandq_u16, vcgeq_u16, vcleq_u16, vdupq_n_u16, vgetq_lane_u64, vld1q_u16, vmaxvq_u16,
            vreinterpretq_u64_u16,
        };

        let v_id = vdupq_n_u16(ss_id);
        let mut base = 0usize;
        while base < 32 {
            let v_lo = vld1q_u16(self.first.as_ptr().add(base));
            let v_hi = vld1q_u16(self.last.as_ptr().add(base));
            let hit = vandq_u16(vcgeq_u16(v_id, v_lo), vcleq_u16(v_id, v_hi));
            if vmaxvq_u16(hit) != 0 {
                let bits = vreinterpretq_u64_u16(hit);
                let lo64 = vgetq_lane_u64(bits, 0);
                if lo64 != 0 {
                    let idx = base + ((lo64.trailing_zeros() as usize) >> 4);
                    return if idx < 28 { Some(idx) } else { None };
                }
                let hi64 = vgetq_lane_u64(bits, 1);
                let idx = base + 4 + ((hi64.trailing_zeros() as usize) >> 4);
                return if idx < 28 { Some(idx) } else { None };
            }
            base += 8;
        }
        None
    }

    #[inline]
    pub fn find(&self, ss_id: u16) -> Option<usize> {
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: ARMv8-A baseline mandates NEON.
            unsafe { self.find_neon(ss_id) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            self.find_scalar(ss_id)
        }
    }
}

// ============================================================================
// 3. Reverse '/' and '\' Basename Scan (for `msg_sprintf` / `msg_send*`)
// ============================================================================

/// Returns the byte offset immediately after the last `'/'` or `'\\'`, or `0` if none exist.
#[inline]
pub fn find_basename_offset_scalar(bytes: &[u8]) -> usize {
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        let b = bytes[i];
        if b == b'/' || b == b'\\' {
            return i + 1;
        }
    }
    0
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn find_basename_offset_neon(bytes: &[u8]) -> usize {
    use core::arch::aarch64::{
        vceqq_u8, vdupq_n_u8, vgetq_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8, vreinterpretq_u64_u8,
    };

    let p = bytes.as_ptr();
    let mut pos = bytes.len();
    let v_slash = vdupq_n_u8(b'/');
    let v_bslash = vdupq_n_u8(b'\\');

    while pos >= 16 {
        pos -= 16;
        let v = vld1q_u8(p.add(pos));
        let eq = vorrq_u8(vceqq_u8(v, v_slash), vceqq_u8(v, v_bslash));
        if vmaxvq_u8(eq) != 0 {
            let bits = vreinterpretq_u64_u8(eq);
            let hi64 = vgetq_lane_u64(bits, 1);
            if hi64 != 0 {
                let lane_from_msb = (hi64.leading_zeros() as usize) >> 3;
                return pos + 16 - lane_from_msb;
            }
            let lo64 = vgetq_lane_u64(bits, 0);
            let lane_from_msb = (lo64.leading_zeros() as usize) >> 3;
            return pos + 8 - lane_from_msb;
        }
    }

    while pos > 0 {
        pos -= 1;
        let b = *p.add(pos);
        if b == b'/' || b == b'\\' {
            return pos + 1;
        }
    }
    0
}

#[inline]
pub fn find_basename_offset(bytes: &[u8]) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { find_basename_offset_neon(bytes) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        find_basename_offset_scalar(bytes)
    }
}

// ============================================================================
// 4. Bulk Copy & Zeroize (NEON128 64B/iter + Scalar Fallback)
// ============================================================================

#[inline]
pub unsafe fn bulk_copy_scalar(dst: *mut u8, src: *const u8, len: usize) {
    ptr::copy_nonoverlapping(src, dst, len);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn bulk_copy_neon(dst: *mut u8, src: *const u8, len: usize) {
    use core::arch::aarch64::{vld1q_u8, vst1q_u8};

    let mut i = 0usize;
    while i + 64 <= len {
        let v0 = vld1q_u8(src.add(i));
        let v1 = vld1q_u8(src.add(i + 16));
        let v2 = vld1q_u8(src.add(i + 32));
        let v3 = vld1q_u8(src.add(i + 48));
        vst1q_u8(dst.add(i), v0);
        vst1q_u8(dst.add(i + 16), v1);
        vst1q_u8(dst.add(i + 32), v2);
        vst1q_u8(dst.add(i + 48), v3);
        i += 64;
    }
    while i + 16 <= len {
        let v = vld1q_u8(src.add(i));
        vst1q_u8(dst.add(i), v);
        i += 16;
    }
    if i < len {
        ptr::copy_nonoverlapping(src.add(i), dst.add(i), len - i);
    }
}

#[inline]
pub unsafe fn bulk_copy(dst: *mut u8, src: *const u8, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        bulk_copy_neon(dst, src, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        bulk_copy_scalar(dst, src, len);
    }
}

#[inline]
pub unsafe fn bulk_zero_scalar(dst: *mut u8, len: usize) {
    ptr::write_bytes(dst, 0, len);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn bulk_zero_neon(dst: *mut u8, len: usize) {
    use core::arch::aarch64::{vdupq_n_u8, vst1q_u8};

    let zero = vdupq_n_u8(0);
    let mut i = 0usize;
    while i + 64 <= len {
        vst1q_u8(dst.add(i), zero);
        vst1q_u8(dst.add(i + 16), zero);
        vst1q_u8(dst.add(i + 32), zero);
        vst1q_u8(dst.add(i + 48), zero);
        i += 64;
    }
    while i + 16 <= len {
        vst1q_u8(dst.add(i), zero);
        i += 16;
    }
    if i < len {
        ptr::write_bytes(dst.add(i), 0, len - i);
    }
}

#[inline]
pub unsafe fn bulk_zero(dst: *mut u8, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        bulk_zero_neon(dst, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        bulk_zero_scalar(dst, len);
    }
}

// ============================================================================
// 5. CRC-16-CCITT (Reflected 0x8408, RFC 1662 / Qualcomm Diag HDLC) & HDLC
// ============================================================================

const CRC16_CCITT_LUT: [u16; 256] = {
    let mut tbl = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u16;
        let mut b = 0;
        while b < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
            b += 1;
        }
        tbl[i] = crc;
        i += 1;
    }
    tbl
};

/// Computes Qualcomm Diag HDLC CRC-16-CCITT (init `0xFFFF`, reflected poly `0x8408`, final `^ 0xFFFF`).
#[inline]
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc = (crc >> 8) ^ CRC16_CCITT_LUT[((crc ^ (b as u16)) & 0xFF) as usize];
    }
    !crc
}

#[inline]
fn push_hdlc_byte(out: &mut [u8], pos: &mut usize, b: u8) -> bool {
    if b == HDLC_FLAG || b == HDLC_ESC {
        if *pos + 2 > out.len() {
            return false;
        }
        out[*pos] = HDLC_ESC;
        out[*pos + 1] = b ^ HDLC_ESC_XOR;
        *pos += 2;
    } else {
        if *pos + 1 > out.len() {
            return false;
        }
        out[*pos] = b;
        *pos += 1;
    }
    true
}

/// Scalar HDLC encoder (appends 16-bit LE CRC-16-CCITT + trailing `0x7E` flag).
pub fn hdlc_encode_scalar(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let crc = crc16_ccitt(src);
    let mut out_pos = 0usize;
    for &b in src {
        if !push_hdlc_byte(dst, &mut out_pos, b) {
            return None;
        }
    }
    let crc_bytes = crc.to_le_bytes();
    if !push_hdlc_byte(dst, &mut out_pos, crc_bytes[0])
        || !push_hdlc_byte(dst, &mut out_pos, crc_bytes[1])
    {
        return None;
    }
    if out_pos + 1 > dst.len() {
        return None;
    }
    dst[out_pos] = HDLC_FLAG;
    Some(out_pos + 1)
}

/// NEON128 HDLC encoder: fast-skips 16-byte chunks free of `0x7E`/`0x7D`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn hdlc_encode_neon(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    use core::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8, vst1q_u8};

    let crc = crc16_ccitt(src);
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let v_flag = vdupq_n_u8(HDLC_FLAG);
    let v_esc = vdupq_n_u8(HDLC_ESC);

    while in_pos + 16 <= src.len() {
        let v = vld1q_u8(src.as_ptr().add(in_pos));
        let special = vorrq_u8(vceqq_u8(v, v_flag), vceqq_u8(v, v_esc));
        if vmaxvq_u8(special) == 0 {
            if out_pos + 16 > dst.len() {
                return None;
            }
            vst1q_u8(dst.as_mut_ptr().add(out_pos), v);
            in_pos += 16;
            out_pos += 16;
        } else {
            for &b in &src[in_pos..in_pos + 16] {
                if !push_hdlc_byte(dst, &mut out_pos, b) {
                    return None;
                }
            }
            in_pos += 16;
        }
    }

    while in_pos < src.len() {
        if !push_hdlc_byte(dst, &mut out_pos, src[in_pos]) {
            return None;
        }
        in_pos += 1;
    }

    let crc_bytes = crc.to_le_bytes();
    if !push_hdlc_byte(dst, &mut out_pos, crc_bytes[0])
        || !push_hdlc_byte(dst, &mut out_pos, crc_bytes[1])
    {
        return None;
    }
    if out_pos + 1 > dst.len() {
        return None;
    }
    dst[out_pos] = HDLC_FLAG;
    Some(out_pos + 1)
}

#[inline]
pub fn hdlc_encode(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { hdlc_encode_neon(src, dst) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        hdlc_encode_scalar(src, dst)
    }
}

/// Scalar HDLC decoder (strips escapes, verifies CRC-16-CCITT, returns payload length without CRC).
pub fn hdlc_decode_scalar(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let mut out_pos = 0usize;
    let mut i = 0usize;
    let mut seen_flag = false;

    while i < src.len() {
        let b = src[i];
        i += 1;
        if b == HDLC_FLAG {
            if out_pos == 0 {
                // Skip optional leading 0x7E flag.
                continue;
            }
            seen_flag = true;
            break;
        }
        let decoded = if b == HDLC_ESC {
            if i >= src.len() {
                return None;
            }
            let next = src[i];
            i += 1;
            next ^ HDLC_ESC_XOR
        } else {
            b
        };
        if out_pos >= dst.len() {
            return None;
        }
        dst[out_pos] = decoded;
        out_pos += 1;
    }

    if !seen_flag || out_pos < 2 {
        return None;
    }
    let payload_len = out_pos - 2;
    let expected = u16::from_le_bytes([dst[payload_len], dst[payload_len + 1]]);
    if crc16_ccitt(&dst[..payload_len]) != expected {
        return None;
    }
    Some(payload_len)
}

/// NEON128 HDLC decoder: fast-skips 16-byte chunks free of `0x7E`/`0x7D`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn hdlc_decode_neon(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    use core::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8, vst1q_u8};

    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut seen_flag = false;
    let v_flag = vdupq_n_u8(HDLC_FLAG);
    let v_esc = vdupq_n_u8(HDLC_ESC);

    while in_pos < src.len() && src[in_pos] == HDLC_FLAG {
        in_pos += 1;
    }

    while in_pos + 16 <= src.len() {
        let v = vld1q_u8(src.as_ptr().add(in_pos));
        let special = vorrq_u8(vceqq_u8(v, v_flag), vceqq_u8(v, v_esc));
        if vmaxvq_u8(special) == 0 {
            if out_pos + 16 > dst.len() {
                return None;
            }
            vst1q_u8(dst.as_mut_ptr().add(out_pos), v);
            in_pos += 16;
            out_pos += 16;
        } else {
            let chunk_end = in_pos + 16;
            while in_pos < chunk_end {
                let b = src[in_pos];
                in_pos += 1;
                if b == HDLC_FLAG {
                    seen_flag = true;
                    break;
                }
                let decoded = if b == HDLC_ESC {
                    if in_pos >= src.len() {
                        return None;
                    }
                    let next = src[in_pos];
                    in_pos += 1;
                    next ^ HDLC_ESC_XOR
                } else {
                    b
                };
                if out_pos >= dst.len() {
                    return None;
                }
                dst[out_pos] = decoded;
                out_pos += 1;
            }
            if seen_flag {
                break;
            }
        }
    }

    if !seen_flag {
        while in_pos < src.len() {
            let b = src[in_pos];
            in_pos += 1;
            if b == HDLC_FLAG {
                seen_flag = true;
                break;
            }
            let decoded = if b == HDLC_ESC {
                if in_pos >= src.len() {
                    return None;
                }
                let next = src[in_pos];
                in_pos += 1;
                next ^ HDLC_ESC_XOR
            } else {
                b
            };
            if out_pos >= dst.len() {
                return None;
            }
            dst[out_pos] = decoded;
            out_pos += 1;
        }
    }

    if !seen_flag || out_pos < 2 {
        return None;
    }
    let payload_len = out_pos - 2;
    let expected = u16::from_le_bytes([dst[payload_len], dst[payload_len + 1]]);
    if crc16_ccitt(&dst[..payload_len]) != expected {
        return None;
    }
    Some(payload_len)
}

#[inline]
pub fn hdlc_decode(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { hdlc_decode_neon(src, dst) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        hdlc_decode_scalar(src, dst)
    }
}
