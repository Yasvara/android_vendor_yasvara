// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Handwritten ARM64 NEON (`core::arch::aarch64`) + Hardware CRC32C primitives
//! for zero-allocation uevent scanning, peripheral/client name matching, and
//! O(1) subsystem classification on SM8735 (ARMv9.2-A, strictly zero SVE/SVE2).

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;

/// Copy `src` into `dst`, converting ASCII `'A'..'Z'` to lowercase using
/// handwritten 16-byte NEON SIMD (`vld1q_u8` / `vcgeq_u8` / `vcleq_u8` /
/// `vandq_u8` / `vaddq_u8` / `vst1q_u8`). Returns bytes written.
#[inline]
pub fn neon_ascii_lower_copy(dst: &mut [u8], src: &[u8]) -> usize {
    let n = core::cmp::min(dst.len(), src.len());
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    unsafe {
        let v_a = vdupq_n_u8(b'A');
        let v_z = vdupq_n_u8(b'Z');
        let v_diff = vdupq_n_u8(b'a' - b'A');

        while i + 16 <= n {
            let chunk = vld1q_u8(src.as_ptr().add(i));
            let ge_a = vcgeq_u8(chunk, v_a);
            let le_z = vcleq_u8(chunk, v_z);
            let is_upper = vandq_u8(ge_a, le_z);
            let add_mask = vandq_u8(is_upper, v_diff);
            let lowered = vaddq_u8(chunk, add_mask);
            vst1q_u8(dst.as_mut_ptr().add(i), lowered);
            i += 16;
        }
    }

    while i < n {
        let b = src[i];
        dst[i] = if b.is_ascii_uppercase() { b + 32 } else { b };
        i += 1;
    }
    n
}

/// Handwritten 16-byte NEON case-insensitive ASCII equality check.
#[inline]
pub fn neon_eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    unsafe {
        let v_a = vdupq_n_u8(b'A');
        let v_z = vdupq_n_u8(b'Z');
        let v_diff = vdupq_n_u8(b'a' - b'A');

        while i + 16 <= n {
            let va = vld1q_u8(a.as_ptr().add(i));
            let vb = vld1q_u8(b.as_ptr().add(i));
            let la = vaddq_u8(va, vandq_u8(vandq_u8(vcgeq_u8(va, v_a), vcleq_u8(va, v_z)), v_diff));
            let lb = vaddq_u8(vb, vandq_u8(vandq_u8(vcgeq_u8(vb, v_a), vcleq_u8(vb, v_z)), v_diff));
            let eq = vceqq_u8(la, lb);
            if vminvq_u8(eq) != 0xFF {
                return false;
            }
            i += 16;
        }
    }

    while i < n {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

/// Handwritten 16-byte NEON `memchr` (`vceqq_u8` + `vmaxvq_u8` + `vshrn_n_u16`
/// 4-bit-per-lane bitmask extraction) for scanning NUL-delimited kernel
/// `NETLINK_KOBJECT_UEVENT` frames with zero heap allocations.
#[inline]
pub fn neon_find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    let n = haystack.len();
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    unsafe {
        let v_needle = vdupq_n_u8(needle);
        while i + 16 <= n {
            let chunk = vld1q_u8(haystack.as_ptr().add(i));
            let eq = vceqq_u8(chunk, v_needle);
            if vmaxvq_u8(eq) != 0 {
                // Narrow 16x8-bit 0xFF/0x00 mask into 64-bit nibble mask (4 bits per byte).
                let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
                let mask: u64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
                let lane = (mask.trailing_zeros() >> 2) as usize;
                return Some(i + lane);
            }
            i += 16;
        }
    }

    while i < n {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Handwritten NEON substring search for short ASCII tags inside sysfs/uevent lines.
#[inline]
pub fn neon_contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let mut lower_buf = [0u8; 128];
    let n = neon_ascii_lower_copy(&mut lower_buf, haystack);
    let hay = &lower_buf[..n];
    let first = needle_lower[0];
    let mut pos = 0usize;
    while pos + needle_lower.len() <= hay.len() {
        let Some(rel) = neon_find_byte(&hay[pos..], first) else {
            return false;
        };
        let idx = pos + rel;
        if idx + needle_lower.len() <= hay.len()
            && &hay[idx..idx + needle_lower.len()] == needle_lower
        {
            return true;
        }
        pos = idx + 1;
    }
    false
}

/// Compile-time Castagnoli CRC32C (0x82F63B78) over ASCII-lowercased bytes.
pub const fn crc32c_const_lower(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0usize;
    while i < bytes.len() {
        let mut b = bytes[i];
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        crc ^= b as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0x82F6_3B78u32 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Runtime NEON-lowercased + ARM64 Hardware CRC32C (`__crc32cd` / `__crc32cb`).
#[inline]
pub fn crc32c_lower_hw(bytes: &[u8]) -> u32 {
    let mut lower = [0u8; 128];
    let n = neon_ascii_lower_copy(&mut lower, bytes);
    let slice = &lower[..n];

    #[cfg(target_arch = "aarch64")]
    unsafe {
        let mut crc = 0xFFFF_FFFFu32;
        let mut i = 0usize;
        while i + 8 <= n {
            let mut word = [0u8; 8];
            word.copy_from_slice(&slice[i..i + 8]);
            crc = __crc32cd(crc, u64::from_le_bytes(word));
            i += 8;
        }
        while i < n {
            crc = __crc32cb(crc, slice[i]);
            i += 1;
        }
        return !crc;
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        crc32c_const_lower(slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_neon_ascii_lower_and_eq() {
        let src = b"4080000.REMOTEPROC-MSS_TEST_LONG_STRING";
        let mut dst = [0u8; 64];
        let n = neon_ascii_lower_copy(&mut dst, src);
        assert_eq!(&dst[..n], b"4080000.remoteproc-mss_test_long_string");
        assert!(neon_eq_ignore_ascii_case(src, &dst[..n]));
        assert!(!neon_eq_ignore_ascii_case(src, b"4080000.remoteproc-adsp_test_long_string"));
    }

    #[test]
    fn test_neon_find_byte_and_contains() {
        let frame = b"ACTION=change\0DEVPATH=/devices/platform/soc/4080000.remoteproc-mss\0SUBSYSTEM=remoteproc\0";
        assert_eq!(neon_find_byte(frame, 0), Some(13));
        assert_eq!(neon_find_byte(&frame[14..], 0), Some(52));
        assert!(neon_contains_ascii_ci(b"4080000.REMOTEPROC-MSS", b"mss"));
        assert!(!neon_contains_ascii_ci(b"3000000.remoteproc-adsp", b"mss"));
    }

    #[test]
    fn test_crc32c_matches_const() {
        assert_eq!(crc32c_lower_hw(b"MODEM"), crc32c_const_lower(b"modem"));
        assert_eq!(crc32c_lower_hw(b"remoteproc-MSS"), crc32c_const_lower(b"remoteproc-mss"));
        assert_eq!(crc32c_lower_hw(b"123456789"), 0xE306_9283);
    }
}
