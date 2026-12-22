// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Hand-written AArch64 NEON + ARMv8 Hardware CRC32C camera hot-path kernels.
//!
//! Every kernel provides an exact portable scalar fallback for `rust_test_host` (x86_64)
//! and strictly emits 0 SVE/SVE2 instructions on SM8735 (ARMv9.2-A, Cortex-A720/X4).

use core::slice;

/// 64-byte unrolled NEON zero-fill for aligned or unaligned `u32` buffers (e.g., 240-slot FPS ring).
#[inline(always)]
pub fn zero_u32_slice(dst: &mut [u32]) {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `ptr` is valid for `len` `u32` writes; NEON is mandatory on aarch64.
    unsafe {
        use core::arch::aarch64::{vdupq_n_u32, vst1q_u32};
        let z = vdupq_n_u32(0);
        let len = dst.len();
        let ptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= len {
            vst1q_u32(ptr.add(i), z);
            vst1q_u32(ptr.add(i + 4), z);
            vst1q_u32(ptr.add(i + 8), z);
            vst1q_u32(ptr.add(i + 12), z);
            i += 16;
        }
        while i + 4 <= len {
            vst1q_u32(ptr.add(i), z);
            i += 4;
        }
        while i < len {
            *ptr.add(i) = 0;
            i += 1;
        }
        return;
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for v in dst.iter_mut() {
            *v = 0;
        }
    }
}

/// 4-wide AArch64 NEON `u32` camera metadata tag scanner.
/// Returns the first matching index, or `-1` if not found.
#[inline]
pub fn find_u32_tag(tags: &[u32], needle: u32) -> i32 {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: All loads stay strictly within `tags.len()`.
    unsafe {
        use core::arch::aarch64::{vceqq_u32, vdupq_n_u32, vld1q_u32, vmaxvq_u32};
        let vneedle = vdupq_n_u32(needle);
        let len = tags.len();
        let ptr = tags.as_ptr();
        let mut i = 0usize;
        while i + 4 <= len {
            let chunk = vld1q_u32(ptr.add(i));
            let cmp = vceqq_u32(chunk, vneedle);
            if vmaxvq_u32(cmp) != 0 {
                for lane in 0..4 {
                    if *ptr.add(i + lane) == needle {
                        return (i + lane) as i32;
                    }
                }
            }
            i += 4;
        }
        while i < len {
            if *ptr.add(i) == needle {
                return i as i32;
            }
            i += 1;
        }
        return -1;
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for (i, &t) in tags.iter().enumerate() {
            if t == needle {
                return i as i32;
            }
        }
        -1
    }
}

/// 2-wide AArch64 NEON `i64` buffer-ID lookup for flat `BufferHandleCache` tables.
/// Returns the first matching index, or `-1` if not found.
#[inline]
pub fn find_i64_buffer_id(ids: &[i64], needle: i64) -> i32 {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: All loads stay strictly within `ids.len()`.
    unsafe {
        use core::arch::aarch64::{
            vceqq_s64, vdupq_n_s64, vld1q_s64, vmaxvq_u32, vreinterpretq_u32_u64,
        };
        let vneedle = vdupq_n_s64(needle);
        let len = ids.len();
        let ptr = ids.as_ptr();
        let mut i = 0usize;
        while i + 2 <= len {
            let chunk = vld1q_s64(ptr.add(i));
            let cmp = vreinterpretq_u32_u64(vceqq_s64(chunk, vneedle));
            if vmaxvq_u32(cmp) != 0 {
                if *ptr.add(i) == needle {
                    return i as i32;
                }
                return (i + 1) as i32;
            }
            i += 2;
        }
        if i < len && *ptr.add(i) == needle {
            return i as i32;
        }
        return -1;
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for (i, &id) in ids.iter().enumerate() {
            if id == needle {
                return i as i32;
            }
        }
        -1
    }
}

/// 64-byte unrolled AArch64 NEON byte copy for FMQ / `CameraMetadata` payloads.
#[inline]
pub fn memcpy_neon(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dst` and `src` are non-overlapping Rust slices with length >= `len`.
    unsafe {
        use core::arch::aarch64::{vld1q_u8, vst1q_u8};
        let d = dst.as_mut_ptr();
        let s = src.as_ptr();
        let mut i = 0usize;
        while i + 64 <= len {
            let v0 = vld1q_u8(s.add(i));
            let v1 = vld1q_u8(s.add(i + 16));
            let v2 = vld1q_u8(s.add(i + 32));
            let v3 = vld1q_u8(s.add(i + 48));
            vst1q_u8(d.add(i), v0);
            vst1q_u8(d.add(i + 16), v1);
            vst1q_u8(d.add(i + 32), v2);
            vst1q_u8(d.add(i + 48), v3);
            i += 64;
        }
        while i + 16 <= len {
            vst1q_u8(d.add(i), vld1q_u8(s.add(i)));
            i += 16;
        }
        while i < len {
            *d.add(i) = *s.add(i);
            i += 1;
        }
        return;
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        dst[..len].copy_from_slice(&src[..len]);
    }
}

/// Exact byte-slice equality using 16-byte AArch64 NEON `vceqq_u8` + `vminvq_u8`.
#[inline]
pub fn bytes_eq_neon(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Both slices have equal length `len`; all loads are in-bounds.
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
        return true;
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        a == b
    }
}

/// Hardware ARMv8 CRC32C checksum (`__crc32cd/w/h/b`), with bit-exact Castagnoli fallback on host.
#[inline]
pub fn crc32c_hw(data: &[u8], init: u32) -> u32 {
    let mut crc = !init;
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `+crc` is guaranteed by `yasvara_hw_rust_defaults` on SM8735 (ARMv9.2-A).
    unsafe {
        use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};
        let mut ptr = data.as_ptr();
        let mut rem = data.len();
        while rem >= 8 {
            let val = core::ptr::read_unaligned(ptr as *const u64);
            crc = __crc32cd(crc, val);
            ptr = ptr.add(8);
            rem -= 8;
        }
        if rem >= 4 {
            let val = core::ptr::read_unaligned(ptr as *const u32);
            crc = __crc32cw(crc, val);
            ptr = ptr.add(4);
            rem -= 4;
        }
        if rem >= 2 {
            let val = core::ptr::read_unaligned(ptr as *const u16);
            crc = __crc32ch(crc, val);
            ptr = ptr.add(2);
            rem -= 2;
        }
        if rem == 1 {
            crc = __crc32cb(crc, *ptr);
        }
        return !crc;
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        const POLY: u32 = 0x82F6_3B78;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (POLY & mask);
            }
        }
        !crc
    }
}

// --- C ABI Exports ---

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_find_meta_tag_neon(
    tags: *const u32,
    len: usize,
    needle: u32,
) -> i32 {
    if tags.is_null() || len == 0 {
        return -1;
    }
    // SAFETY: Caller guarantees `tags` points to `len` valid `u32` elements.
    let s = unsafe { slice::from_raw_parts(tags, len) };
    find_u32_tag(s, needle)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_bufcache_find_neon(
    ids: *const i64,
    len: usize,
    needle: i64,
) -> i32 {
    if ids.is_null() || len == 0 {
        return -1;
    }
    // SAFETY: Caller guarantees `ids` points to `len` valid `i64` elements.
    let s = unsafe { slice::from_raw_parts(ids, len) };
    find_i64_buffer_id(s, needle)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_memcpy_neon(dst: *mut u8, src: *const u8, len: usize) {
    if dst.is_null() || src.is_null() || len == 0 {
        return;
    }
    // SAFETY: Caller guarantees non-overlapping valid buffers of length `len`.
    let d = unsafe { slice::from_raw_parts_mut(dst, len) };
    let s = unsafe { slice::from_raw_parts(src, len) };
    memcpy_neon(d, s);
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_crc32c(data: *const u8, len: usize, init: u32) -> u32 {
    if data.is_null() || len == 0 {
        return init;
    }
    // SAFETY: Caller guarantees `data` points to `len` readable bytes.
    let s = unsafe { slice::from_raw_parts(data, len) };
    crc32c_hw(s, init)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_u32_tag_various_positions() {
        let tags = [0x10001u32, 0x10002, 0x1000d, 0xe0001, 0x8001_0000, 0x9000_0001];
        assert_eq!(find_u32_tag(&tags, 0x10001), 0);
        assert_eq!(find_u32_tag(&tags, 0x1000d), 2);
        assert_eq!(find_u32_tag(&tags, 0x9000_0001), 5);
        assert_eq!(find_u32_tag(&tags, 0xdead_beef), -1);
    }

    #[test]
    fn test_find_i64_buffer_id() {
        let ids = [10i64, 20, 30, 40, 50];
        assert_eq!(find_i64_buffer_id(&ids, 10), 0);
        assert_eq!(find_i64_buffer_id(&ids, 40), 3);
        assert_eq!(find_i64_buffer_id(&ids, 50), 4);
        assert_eq!(find_i64_buffer_id(&ids, 99), -1);
    }

    #[test]
    fn test_memcpy_and_bytes_eq_and_crc32c() {
        let mut src = [0u8; 137];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        let mut dst = [0u8; 137];
        memcpy_neon(&mut dst, &src);
        assert!(bytes_eq_neon(&dst, &src));
        dst[136] ^= 1;
        assert!(!bytes_eq_neon(&dst, &src));

        // Standard Castagnoli CRC32C test vector: "123456789" -> 0xE3069283
        assert_eq!(crc32c_hw(b"123456789", 0), 0xE306_9283);
    }
}
