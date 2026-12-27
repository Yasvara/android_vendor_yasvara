// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARM64 NEON128 accelerated primitives with bit-exact scalar fallbacks:
//! - Bounded 64B `strnlen` (16B-aligned page-safe NEON scan)
//! - 16B / 64B NEON handle zeroize (`SR_DL_Handle`, `PD_Notifier_Handle`)
//! - Fast NEON TLV / string copy (overlapping 16B tail, zero byte loop)
//! - Branchless `"%s/%s"` formatter for `servreg_get_data_for_notifier`
//! - Fast NEON bounded domain/service equality matching

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use core::ptr;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use core::arch::aarch64::{
    vceqq_u8, vdupq_n_u8, veorq_u8, vgetq_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
    vreinterpretq_u64_u8, vst1q_u8,
};

/// Scalar reference implementations (always compiled for fallback & parity testing).
pub mod scalar {
    use core::ptr;

    #[inline]
    pub unsafe fn strnlen_bounded(ptr: *const u8, max_len: usize) -> usize {
        if ptr.is_null() || max_len == 0 {
            return 0;
        }
        let mut i = 0usize;
        while i < max_len {
            if *ptr.add(i) == 0 {
                return i;
            }
            i += 1;
        }
        max_len
    }

    #[inline]
    pub fn strnlen_slice(buf: &[u8]) -> usize {
        let mut i = 0usize;
        while i < buf.len() {
            if buf[i] == 0 {
                return i;
            }
            i += 1;
        }
        buf.len()
    }

    #[inline]
    pub fn zero_bytes(dst: &mut [u8]) {
        dst.fill(0);
    }

    #[inline]
    pub unsafe fn copy_bytes_fast(dst: *mut u8, src: *const u8, len: usize) {
        if len > 0 {
            ptr::copy_nonoverlapping(src, dst, len);
        }
    }

    #[inline]
    pub unsafe fn copy_bounded_cstr(dst: &mut [u8], src: *const u8) -> usize {
        if dst.is_empty() {
            return 0;
        }
        zero_bytes(dst);
        if src.is_null() {
            return 0;
        }
        let max_copy = dst.len() - 1;
        let len = strnlen_bounded(src, max_copy);
        copy_bytes_fast(dst.as_mut_ptr(), src, len);
        dst[len] = 0;
        len
    }

    #[inline]
    pub fn format_domain_service_slash(dst: &mut [u8; 130], domain: &[u8], service: &[u8]) -> usize {
        let dlen = strnlen_slice(domain).min(64);
        let slen = strnlen_slice(service).min(64);
        dst[..dlen].copy_from_slice(&domain[..dlen]);
        dst[dlen] = b'/';
        dst[dlen + 1..dlen + 1 + slen].copy_from_slice(&service[..slen]);
        dst[dlen + 1 + slen] = 0;
        dlen + 1 + slen
    }

    #[inline]
    pub fn bytes_eq_bounded(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0usize;
        while i < a.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Page-safe bounded `strnlen(ptr, max_len)` using 16B-aligned ARM64 NEON128 loads.
///
/// Aligning down to 16 bytes is guaranteed never to cross a 4KB page boundary or
/// ARM64 MTE/HWASan 16-byte granule boundary.
#[inline]
pub unsafe fn strnlen_bounded(ptr: *const u8, max_len: usize) -> usize {
    if ptr.is_null() || max_len == 0 {
        return 0;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        let zero = vdupq_n_u8(0);
        let start_addr = ptr as usize;
        let misalign = start_addr & 15;
        let mut aligned_ptr = (start_addr - misalign) as *const u8;

        let v = vld1q_u8(aligned_ptr);
        let eq = vceqq_u8(v, zero);
        let eq64 = vreinterpretq_u64_u8(eq);
        let lo = vgetq_lane_u64::<0>(eq64);
        let hi = vgetq_lane_u64::<1>(eq64);

        let (lo_m, hi_m) = if misalign < 8 {
            (lo & (!0u64 << (misalign * 8)), hi)
        } else {
            (0u64, hi & (!0u64 << ((misalign - 8) * 8)))
        };

        if lo_m != 0 {
            let lane = (lo_m.trailing_zeros() / 8) as usize;
            return (lane - misalign).min(max_len);
        }
        if hi_m != 0 {
            let lane = 8 + (hi_m.trailing_zeros() / 8) as usize;
            return (lane - misalign).min(max_len);
        }

        let mut checked = 16 - misalign;
        while checked < max_len {
            aligned_ptr = aligned_ptr.add(16);
            let v = vld1q_u8(aligned_ptr);
            let eq = vceqq_u8(v, zero);
            if vmaxvq_u8(eq) != 0 {
                let eq64 = vreinterpretq_u64_u8(eq);
                let lo = vgetq_lane_u64::<0>(eq64);
                let lane = if lo != 0 {
                    (lo.trailing_zeros() / 8) as usize
                } else {
                    let hi = vgetq_lane_u64::<1>(eq64);
                    8 + (hi.trailing_zeros() / 8) as usize
                };
                return (checked + lane).min(max_len);
            }
            checked += 16;
        }
        max_len
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        scalar::strnlen_bounded(ptr, max_len)
    }
}

/// Bounded `strnlen` over a known valid byte slice using unaligned NEON128 16B scans.
#[inline]
pub fn strnlen_slice(buf: &[u8]) -> usize {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        let len = buf.len();
        let base = buf.as_ptr();
        let zero = vdupq_n_u8(0);
        let mut off = 0usize;
        while off + 16 <= len {
            let v = vld1q_u8(base.add(off));
            let eq = vceqq_u8(v, zero);
            if vmaxvq_u8(eq) != 0 {
                let eq64 = vreinterpretq_u64_u8(eq);
                let lo = vgetq_lane_u64::<0>(eq64);
                let lane = if lo != 0 {
                    (lo.trailing_zeros() / 8) as usize
                } else {
                    let hi = vgetq_lane_u64::<1>(eq64);
                    8 + (hi.trailing_zeros() / 8) as usize
                };
                return off + lane;
            }
            off += 16;
        }
        while off < len {
            if *base.add(off) == 0 {
                return off;
            }
            off += 1;
        }
        len
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        scalar::strnlen_slice(buf)
    }
}

/// High-throughput 64B/16B NEON128 zeroize for PD handles (`SR_DL_Handle`, `PD_Notifier_Handle`).
#[inline]
pub fn zero_bytes(dst: &mut [u8]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        let len = dst.len();
        let ptr = dst.as_mut_ptr();
        if len >= 16 {
            let z = vdupq_n_u8(0);
            let mut off = 0usize;
            while off + 64 <= len {
                vst1q_u8(ptr.add(off), z);
                vst1q_u8(ptr.add(off + 16), z);
                vst1q_u8(ptr.add(off + 32), z);
                vst1q_u8(ptr.add(off + 48), z);
                off += 64;
            }
            while off + 16 <= len {
                vst1q_u8(ptr.add(off), z);
                off += 16;
            }
            if off < len {
                vst1q_u8(ptr.add(len - 16), z);
            }
            return;
        }
        let mut i = 0usize;
        while i < len {
            *ptr.add(i) = 0;
            i += 1;
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        scalar::zero_bytes(dst);
    }
}

/// Fast non-overlapping NEON128 byte copy optimized for QMI TLVs and <=64B domain/service names.
#[inline]
pub unsafe fn copy_bytes_fast(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        if len >= 64 {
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
                vst1q_u8(dst.add(off), vld1q_u8(src.add(off)));
                off += 16;
            }
            if off < len {
                let tail = vld1q_u8(src.add(len - 16));
                vst1q_u8(dst.add(len - 16), tail);
            }
            return;
        }
        if len >= 16 {
            let mut off = 0usize;
            while off + 16 <= len {
                vst1q_u8(dst.add(off), vld1q_u8(src.add(off)));
                off += 16;
            }
            if off < len {
                let tail = vld1q_u8(src.add(len - 16));
                vst1q_u8(dst.add(len - 16), tail);
            }
            return;
        }
        if len >= 8 {
            let head = ptr::read_unaligned(src as *const u64);
            let tail = ptr::read_unaligned(src.add(len - 8) as *const u64);
            ptr::write_unaligned(dst as *mut u64, head);
            ptr::write_unaligned(dst.add(len - 8) as *mut u64, tail);
            return;
        }
        if len >= 4 {
            let head = ptr::read_unaligned(src as *const u32);
            let tail = ptr::read_unaligned(src.add(len - 4) as *const u32);
            ptr::write_unaligned(dst as *mut u32, head);
            ptr::write_unaligned(dst.add(len - 4) as *mut u32, tail);
            return;
        }
        if len >= 2 {
            let head = ptr::read_unaligned(src as *const u16);
            let tail = ptr::read_unaligned(src.add(len - 2) as *const u16);
            ptr::write_unaligned(dst as *mut u16, head);
            ptr::write_unaligned(dst.add(len - 2) as *mut u16, tail);
            return;
        }
        *dst = *src;
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        scalar::copy_bytes_fast(dst, src, len);
    }
}

/// Zeroes `dst`, computes NEON bounded `strnlen(src, dst.len() - 1)`, copies and NUL-terminates.
/// Exact `strlcpy` truncation semantics for fixed C char buffers.
#[inline]
pub unsafe fn copy_bounded_cstr(dst: &mut [u8], src: *const u8) -> usize {
    if dst.is_empty() {
        return 0;
    }
    zero_bytes(dst);
    if src.is_null() {
        return 0;
    }
    let max_copy = dst.len() - 1;
    let len = strnlen_bounded(src, max_copy);
    copy_bytes_fast(dst.as_mut_ptr(), src, len);
    dst[len] = 0;
    len
}

/// Branchless NEON128 `"%s/%s"` formatter for `servreg_get_data_for_notifier`
/// into a 130-byte `calloc(1, 130)` heap buffer (zero `snprintf` / `vsnprintf_chk`).
#[inline]
pub fn format_domain_service_slash(dst: &mut [u8; 130], domain: &[u8], service: &[u8]) -> usize {
    let dlen = strnlen_slice(domain).min(64);
    let slen = strnlen_slice(service).min(64);
    // SAFETY: `dlen <= 64`, `slen <= 64`, so `dlen + 1 + slen <= 129 < 130`.
    unsafe {
        copy_bytes_fast(dst.as_mut_ptr(), domain.as_ptr(), dlen);
        *dst.get_unchecked_mut(dlen) = b'/';
        copy_bytes_fast(dst.as_mut_ptr().add(dlen + 1), service.as_ptr(), slen);
        *dst.get_unchecked_mut(dlen + 1 + slen) = 0;
    }
    dlen + 1 + slen
}

/// Fast NEON128 equality check for domain/service byte slices.
#[inline]
pub fn bytes_eq_bounded(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let len = a.len();
    if len == 0 {
        return true;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        if len >= 16 {
            let mut acc = vdupq_n_u8(0);
            let mut off = 0usize;
            while off + 16 <= len {
                let va = vld1q_u8(pa.add(off));
                let vb = vld1q_u8(pb.add(off));
                acc = vorrq_u8(acc, veorq_u8(va, vb));
                off += 16;
            }
            if off < len {
                let va = vld1q_u8(pa.add(len - 16));
                let vb = vld1q_u8(pb.add(len - 16));
                acc = vorrq_u8(acc, veorq_u8(va, vb));
            }
            return vmaxvq_u8(acc) == 0;
        }
        if len >= 8 {
            let a0 = ptr::read_unaligned(pa as *const u64);
            let b0 = ptr::read_unaligned(pb as *const u64);
            let a1 = ptr::read_unaligned(pa.add(len - 8) as *const u64);
            let b1 = ptr::read_unaligned(pb.add(len - 8) as *const u64);
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        if len >= 4 {
            let a0 = ptr::read_unaligned(pa as *const u32);
            let b0 = ptr::read_unaligned(pb as *const u32);
            let a1 = ptr::read_unaligned(pa.add(len - 4) as *const u32);
            let b1 = ptr::read_unaligned(pb.add(len - 4) as *const u32);
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        let mut diff = 0u8;
        let mut i = 0usize;
        while i < len {
            diff |= *pa.add(i) ^ *pb.add(i);
            i += 1;
        }
        diff == 0
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        scalar::bytes_eq_bounded(a, b)
    }
}

/// Exact 5-byte property check matching Qualcomm's `*(uint32_t*)buf == 0x65757274 && buf[4] == '\0'`.
#[inline]
pub fn cstr_eq_true(buf: &[u8]) -> bool {
    if buf.len() < 5 {
        return false;
    }
    let word = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    word == 0x6575_7274 && buf[4] == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_neon_vs_scalar_strnlen_all_lengths_and_alignments() {
        let mut backing = [0xAAu8; 160];
        for misalign in 0..16 {
            for len in 0..=72 {
                backing.fill(b'X');
                backing[misalign + len] = 0;
                let ptr = unsafe { backing.as_ptr().add(misalign) };
                for max_len in [0, 1, 15, 16, 31, 32, 63, 64, 65, 80] {
                    let got = unsafe { strnlen_bounded(ptr, max_len) };
                    let expected = unsafe { scalar::strnlen_bounded(ptr, max_len) };
                    assert_eq!(got, expected, "misalign={misalign} len={len} max={max_len}");
                }
                let slice = &backing[misalign..misalign + 80];
                assert_eq!(strnlen_slice(slice), scalar::strnlen_slice(slice));
            }
        }
        assert_eq!(unsafe { strnlen_bounded(core::ptr::null(), 64) }, 0);
    }

    #[test]
    fn test_neon_vs_scalar_zero_and_copy_all_sizes() {
        for sz in [0, 1, 2, 3, 4, 7, 8, 15, 16, 17, 31, 32, 48, 63, 64, 65, 80, 130, 2584, 2656] {
            let mut a = alloc::vec![0x5Au8; sz];
            let mut b = alloc::vec![0x5Au8; sz];
            zero_bytes(&mut a);
            scalar::zero_bytes(&mut b);
            assert_eq!(a, b, "zero_bytes mismatch for sz={sz}");

            let src: alloc::vec::Vec<u8> = (0..sz).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
            unsafe {
                copy_bytes_fast(a.as_mut_ptr(), src.as_ptr(), sz);
                scalar::copy_bytes_fast(b.as_mut_ptr(), src.as_ptr(), sz);
            }
            assert_eq!(a, b, "copy_bytes_fast mismatch for sz={sz}");
            assert!(bytes_eq_bounded(&a, &b));
            assert_eq!(bytes_eq_bounded(&a, &b), scalar::bytes_eq_bounded(&a, &b));
            if sz > 0 {
                let mut mutated = b.clone();
                mutated[sz - 1] ^= 1;
                assert!(!bytes_eq_bounded(&a, &mutated));
            }
        }
    }

    #[test]
    fn test_format_domain_service_slash_and_cstr_eq_true() {
        let mut out_fast = [0xCCu8; 130];
        let mut out_scalar = [0xCCu8; 130];
        let dom = b"msm/modem/root_pd\0extra";
        let svc = b"gps/gps_service\0ignored";
        let n1 = format_domain_service_slash(&mut out_fast, dom, svc);
        let n2 = scalar::format_domain_service_slash(&mut out_scalar, dom, svc);
        assert_eq!(n1, n2);
        assert_eq!(&out_fast[..=n1], b"msm/modem/root_pd/gps/gps_service\0");
        assert_eq!(&out_fast[..=n1], &out_scalar[..=n2]);

        // Max 64 + '/' + 64 + '\0' = 130 bytes exact fit.
        let dom64 = [b'a'; 65];
        let svc64 = [b'b'; 65];
        let n_max = format_domain_service_slash(&mut out_fast, &dom64, &svc64);
        assert_eq!(n_max, 129);
        assert_eq!(out_fast[64], b'/');
        assert_eq!(out_fast[129], 0);

        assert!(cstr_eq_true(b"true\0"));
        assert!(cstr_eq_true(b"true\0garbage"));
        assert!(!cstr_eq_true(b"true1\0"));
        assert!(!cstr_eq_true(b"false\0"));
        assert!(!cstr_eq_true(b"TRUE\0"));
        assert!(!cstr_eq_true(b"tru"));
    }
}
