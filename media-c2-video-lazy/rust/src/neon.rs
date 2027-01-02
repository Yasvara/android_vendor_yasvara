// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Hand-written AArch64 NEON 128-bit + ARMv8 HW CRC32C primitives for codec name
//! matching, ASCII normalization/validation, and policy path scanning.
//!
//! Every routine emits strictly 0 SVE/SVE2 instructions on SM8735 (`cortex-a720`)
//! and includes a bit-exact scalar fallback verified by host unit tests.

/// Castagnoli CRC-32C reversed polynomial.
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Compile-time Castagnoli CRC-32C (bit-exact with ARMv8 `__crc32c*` hardware instructions).
#[inline]
pub const fn crc32c_const(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0usize;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Scalar Castagnoli CRC-32C (used on non-aarch64 hosts and for parity tests).
#[inline]
pub fn crc32c_scalar(data: &[u8], init: u32) -> u32 {
    let mut crc = !init;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY & mask);
        }
    }
    !crc
}

/// Hardware ARMv8 CRC-32C (`__crc32cd/w/h/b`), with exact Castagnoli fallback on host.
#[inline]
pub fn crc32c_hw(data: &[u8], init: u32) -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        let mut crc = !init;
        // SAFETY: `+crc` is guaranteed by `yasvara_hw_rust_defaults` on SM8735 (ARMv9-A);
        // all unaligned loads stay strictly within `data.len()`.
        unsafe {
            use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};
            let mut ptr = data.as_ptr();
            let mut rem = data.len();
            while rem >= 8 {
                let val = core::ptr::read_unaligned(ptr.cast::<u64>());
                crc = __crc32cd(crc, val);
                ptr = ptr.add(8);
                rem -= 8;
            }
            if rem >= 4 {
                let val = core::ptr::read_unaligned(ptr.cast::<u32>());
                crc = __crc32cw(crc, val);
                ptr = ptr.add(4);
                rem -= 4;
            }
            if rem >= 2 {
                let val = core::ptr::read_unaligned(ptr.cast::<u16>());
                crc = __crc32ch(crc, val);
                ptr = ptr.add(2);
                rem -= 2;
            }
            if rem == 1 {
                crc = __crc32cb(crc, *ptr);
            }
        }
        !crc
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        crc32c_scalar(data, init)
    }
}

/// Exact byte-slice equality using 16-byte AArch64 NEON (`vceqq_u8` + `vminvq_u8`).
#[inline]
pub fn bytes_eq_neon(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: Both slices have equal length `len`; NEON is mandatory on aarch64
        // and every 16-byte load stays strictly in-bounds.
        unsafe {
            use core::arch::aarch64::{vceqq_u8, vld1q_u8, vminvq_u8};
            let len = a.len();
            let pa = a.as_ptr();
            let pb = b.as_ptr();
            let mut i = 0usize;
            while i + 16 <= len {
                let va = vld1q_u8(pa.add(i));
                let vb = vld1q_u8(pb.add(i));
                if vminvq_u8(vceqq_u8(va, vb)) != 0xFF {
                    return false;
                }
                i += 16;
            }
            while i < len {
                if *pa.add(i) != *pb.add(i) {
                    return false;
                }
                i += 1;
            }
        }
        true
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        a == b
    }
}

/// NEON-accelerated prefix match.
#[inline]
pub fn starts_with_neon(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && bytes_eq_neon(&haystack[..prefix.len()], prefix)
}

/// NEON-accelerated suffix match.
#[inline]
pub fn ends_with_neon(haystack: &[u8], suffix: &[u8]) -> bool {
    haystack.len() >= suffix.len()
        && bytes_eq_neon(&haystack[haystack.len() - suffix.len()..], suffix)
}

/// Scalar single-pass ASCII printable validator and lowercaser.
///
/// Copies `src` into `dst` converting `'A'..='Z'` to `'a'..='z'`.
/// Returns `None` if `src` is empty, larger than `dst`, or contains any byte outside
/// printable non-space ASCII `0x21..=0x7E` (rejects NUL, control chars, whitespace, non-ASCII).
#[inline]
pub fn normalize_codec_ascii_scalar(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let len = src.len();
    if len == 0 || len > dst.len() {
        return None;
    }
    let mut i = 0usize;
    while i < len {
        let b = src[i];
        if !(0x21..=0x7E).contains(&b) {
            return None;
        }
        dst[i] = if b.is_ascii_uppercase() { b | 0x20 } else { b };
        i += 1;
    }
    Some(len)
}

/// 16-byte AArch64 NEON single-pass ASCII printable validator and lowercaser.
///
/// Validates all bytes are in `0x21..=0x7E` and converts `A..=Z` to `a..=z` in one pass
/// using 128-bit NEON vector comparisons (0 SVE/SVE2).
#[inline]
pub fn normalize_codec_ascii_neon(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let len = src.len();
    if len == 0 || len > dst.len() {
        return None;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `len <= dst.len()` and `len == src.len()`; all vector loads/stores
        // stay strictly within `[0, len)`.
        unsafe {
            use core::arch::aarch64::{
                vandq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8, vorrq_u8, vst1q_u8,
            };
            let v_min = vdupq_n_u8(0x21);
            let v_max = vdupq_n_u8(0x7E);
            let v_upper_a = vdupq_n_u8(b'A');
            let v_upper_z = vdupq_n_u8(b'Z');
            let v_case_bit = vdupq_n_u8(0x20);

            let sp = src.as_ptr();
            let dp = dst.as_mut_ptr();
            let mut i = 0usize;

            while i + 16 <= len {
                let chunk = vld1q_u8(sp.add(i));
                let in_range = vandq_u8(vcgeq_u8(chunk, v_min), vcleq_u8(chunk, v_max));
                if vminvq_u8(in_range) != 0xFF {
                    return None;
                }
                let is_upper = vandq_u8(vcgeq_u8(chunk, v_upper_a), vcleq_u8(chunk, v_upper_z));
                let lowered = vorrq_u8(chunk, vandq_u8(is_upper, v_case_bit));
                vst1q_u8(dp.add(i), lowered);
                i += 16;
            }
            while i < len {
                let b = *sp.add(i);
                if !(0x21..=0x7E).contains(&b) {
                    return None;
                }
                *dp.add(i) = if b.is_ascii_uppercase() { b | 0x20 } else { b };
                i += 1;
            }
        }
        Some(len)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        normalize_codec_ascii_scalar(src, dst)
    }
}

/// Checks whether a policy path contains any forbidden byte (NUL, control char, whitespace,
/// non-ASCII, backslash) or `".."` parent-directory traversal sequence.
///
/// Uses a 16-byte AArch64 NEON range check for printable non-space ASCII `0x21..=0x7E`
/// combined with a single linear scan for `..` and `\\`.
#[inline]
pub fn has_forbidden_path_bytes_neon(path: &[u8]) -> bool {
    let len = path.len();
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: All 16-byte NEON loads stay strictly within `path.len()`.
        unsafe {
            use core::arch::aarch64::{
                vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vminvq_u8,
            };
            let v_min = vdupq_n_u8(0x21);
            let v_max = vdupq_n_u8(0x7E);
            let v_backslash = vdupq_n_u8(b'\\');
            let ptr = path.as_ptr();
            let mut i = 0usize;
            while i + 16 <= len {
                let chunk = vld1q_u8(ptr.add(i));
                let ok = vandq_u8(vcgeq_u8(chunk, v_min), vcleq_u8(chunk, v_max));
                if vminvq_u8(ok) != 0xFF || vmaxvq_u8(vceqq_u8(chunk, v_backslash)) != 0 {
                    return true;
                }
                i += 16;
            }
            while i < len {
                let b = *ptr.add(i);
                if !(0x21..=0x7E).contains(&b) || b == b'\\' {
                    return true;
                }
                i += 1;
            }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for &b in path {
            if !(0x21..=0x7E).contains(&b) || b == b'\\' {
                return true;
            }
        }
    }
    let mut i = 0usize;
    while i + 1 < len {
        if path[i] == b'.' && path[i + 1] == b'.' {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32c_standard_vector_and_const_parity() {
        assert_eq!(crc32c_const(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_hw(b"123456789", 0), 0xE306_9283);
        assert_eq!(crc32c_scalar(b"123456789", 0), 0xE306_9283);
        assert_eq!(crc32c_const(b""), 0);
        assert_eq!(crc32c_hw(b"", 0), 0);

        let sample = b"c2.qti.hevc.decoder.low_latency";
        assert_eq!(crc32c_const(sample), crc32c_hw(sample, 0));
    }

    #[test]
    fn test_bytes_eq_and_prefix_suffix_across_lengths() {
        let mut buf_a = [0u8; 73];
        let mut buf_b = [0u8; 73];
        for i in 0..buf_a.len() {
            buf_a[i] = b'a' + (i as u8 % 26);
            buf_b[i] = buf_a[i];
        }
        for len in 0..=buf_a.len() {
            assert!(bytes_eq_neon(&buf_a[..len], &buf_b[..len]));
            if len > 0 {
                buf_b[len - 1] ^= 1;
                assert!(!bytes_eq_neon(&buf_a[..len], &buf_b[..len]));
                buf_b[len - 1] ^= 1;
            }
        }
        assert!(starts_with_neon(
            b"/vendor/etc/seccomp_policy/codec2.vendor.base-arm64.policy",
            b"/vendor/etc/seccomp_policy/"
        ));
        assert!(ends_with_neon(
            b"/vendor/etc/seccomp_policy/codec2.vendor.base-arm64.policy",
            b".policy"
        ));
        assert!(!starts_with_neon(b"short", b"longer_prefix"));
        assert!(!ends_with_neon(b"short", b"longer_suffix"));
    }

    #[test]
    fn test_normalize_codec_ascii_parity_and_rejection() {
        let cases: &[&[u8]] = &[
            b"c2.qti.avc.decoder",
            b"OMX.qcom.video.decoder.avc",
            b"OMX.QCOM.VIDEO.DECODER.HEVC.LOW_LATENCY",
            b"c2.qti.heic.encoder",
            b"A",
            b"0123456789ABCDEF0123456789abcdef",
        ];
        for &input in cases {
            let mut out_neon = [0u8; 64];
            let mut out_scalar = [0u8; 64];
            let n1 = normalize_codec_ascii_neon(input, &mut out_neon);
            let n2 = normalize_codec_ascii_scalar(input, &mut out_scalar);
            assert_eq!(n1, n2);
            let n = n1.unwrap();
            assert_eq!(&out_neon[..n], &out_scalar[..n]);
        }

        let mut dst = [0u8; 32];
        assert_eq!(normalize_codec_ascii_neon(b"", &mut dst), None);
        assert_eq!(normalize_codec_ascii_neon(b"c2.qti.avc\0dec", &mut dst), None);
        assert_eq!(normalize_codec_ascii_neon(b"c2.qti avc", &mut dst), None);
        assert_eq!(normalize_codec_ascii_neon(b"c2.qti.\x7fdec", &mut dst), None);
        assert_eq!(normalize_codec_ascii_neon(b"c2.qti.\x80dec", &mut dst), None);
        assert_eq!(
            normalize_codec_ascii_neon(&[b'a'; 33], &mut dst),
            None,
            "oversized input must fail cleanly"
        );
    }

    #[test]
    fn test_forbidden_path_bytes() {
        assert!(!has_forbidden_path_bytes_neon(
            b"/vendor/etc/seccomp_policy/codec2.vendor.base-arm64.policy"
        ));
        assert!(has_forbidden_path_bytes_neon(
            b"/vendor/etc/seccomp_policy/../codec2.policy"
        ));
        assert!(has_forbidden_path_bytes_neon(
            b"/vendor/etc/seccomp_policy/foo\0.policy"
        ));
        assert!(has_forbidden_path_bytes_neon(
            b"/vendor/etc/seccomp_policy/foo\\bar.policy"
        ));
        assert!(has_forbidden_path_bytes_neon(
            b"/vendor/etc/seccomp_policy/foo bar.policy"
        ));
    }
}
