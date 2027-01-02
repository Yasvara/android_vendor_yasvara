// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARMv9-a / SD 8s Gen 4 (Cortex-A720) 128-bit NEON & hardware CRC32/CRC32C kernels.
//!
//! Strictly 128-bit NEON + ARMv8 CRC instructions (`+neon,+crc`, **NO SVE / SVE2**),
//! with bit-exact scalar fallbacks for host `x86_64` verification.

/// Reflected Castagnoli CRC32C polynomial (`0x82F63B78`).
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;
/// Reflected IEEE 802.3 CRC32 polynomial (`0xEDB88320`).
const CRC32_IEEE_POLY_REFLECTED: u32 = 0xEDB8_8320;
/// FastRPC MSB-first CRC32 polynomial (`0x04C11DB7`, matching `fastrpc_apps_user.c`).
const CRC32_FASTRPC_POLY_MSB: u32 = 0x04C1_1DB7;

/// Scalar reference CRC32C (Castagnoli, reflected).
#[inline]
pub fn crc32c_scalar(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &b in data {
        crc ^= b as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY_REFLECTED & mask);
            bit += 1;
        }
    }
    !crc
}

/// Hardware-accelerated CRC32C using Cortex-A720 `__crc32cd`/`__crc32cw`/`__crc32ch`/`__crc32cb`.
#[inline]
pub fn crc32c(init: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};
        let mut crc = !init;
        let mut p = data.as_ptr();
        let mut rem = data.len();

        // SAFETY: `p` stays strictly within `data[0..data.len()]`; `read_unaligned`
        // handles arbitrary alignment safely on ARMv9-a.
        unsafe {
            while rem >= 8 {
                let v = (p as *const u64).read_unaligned();
                crc = __crc32cd(crc, v);
                p = p.add(8);
                rem -= 8;
            }
            if rem >= 4 {
                let v = (p as *const u32).read_unaligned();
                crc = __crc32cw(crc, v);
                p = p.add(4);
                rem -= 4;
            }
            if rem >= 2 {
                let v = (p as *const u16).read_unaligned();
                crc = __crc32ch(crc, v);
                p = p.add(2);
                rem -= 2;
            }
            if rem == 1 {
                crc = __crc32cb(crc, *p);
            }
        }
        !crc
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_scalar(init, data)
    }
}

/// Scalar reference IEEE CRC32 (reflected).
#[inline]
pub fn crc32_ieee_scalar(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &b in data {
        crc ^= b as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32_IEEE_POLY_REFLECTED & mask);
            bit += 1;
        }
    }
    !crc
}

/// Hardware-accelerated IEEE CRC32 using Cortex-A720 `__crc32d`/`__crc32w`/`__crc32h`/`__crc32b`.
#[inline]
pub fn crc32_ieee(init: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        use core::arch::aarch64::{__crc32b, __crc32d, __crc32h, __crc32w};
        let mut crc = !init;
        let mut p = data.as_ptr();
        let mut rem = data.len();

        // SAFETY: `p` stays strictly within `data[0..data.len()]`.
        unsafe {
            while rem >= 8 {
                let v = (p as *const u64).read_unaligned();
                crc = __crc32d(crc, v);
                p = p.add(8);
                rem -= 8;
            }
            if rem >= 4 {
                let v = (p as *const u32).read_unaligned();
                crc = __crc32w(crc, v);
                p = p.add(4);
                rem -= 4;
            }
            if rem >= 2 {
                let v = (p as *const u16).read_unaligned();
                crc = __crc32h(crc, v);
                p = p.add(2);
                rem -= 2;
            }
            if rem == 1 {
                crc = __crc32b(crc, *p);
            }
        }
        !crc
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32_ieee_scalar(init, data)
    }
}

/// Const-generated 256-entry MSB-first CRC32 LUT matching Qualcomm FastRPC `FASTRPC_MODE_CRC`.
const FASTRPC_CRC32_LUT: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u32) << 24;
        let mut j = 0;
        while j < 8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ CRC32_FASTRPC_POLY_MSB;
            } else {
                crc <<= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// FastRPC MSB-first CRC32 (`0x04C11DB7`, init 0, no final XOR) matching `fastrpc_apps_user.c`.
#[inline]
pub fn crc32_fastrpc_msb(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        let idx = ((crc >> 24) ^ (b as u32)) as usize;
        crc = (crc << 8) ^ FASTRPC_CRC32_LUT[idx];
    }
    crc
}

/// Scalar reference dual-delimiter scanner.
#[inline]
pub fn find_delim_scalar(haystack: &[u8], d1: u8, d2: u8) -> Option<usize> {
    let mut i = 0usize;
    while i < haystack.len() {
        let b = haystack[i];
        if b == d1 || b == d2 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// 128-bit NEON vectorized delimiter scanner (`:` / `;` for `ADSP_LIBRARY_PATH` splitting).
///
/// Processes 16 bytes per iteration using `vld1q_u8`, `vceqq_u8`, `vorrq_u8`,
/// `vmaxvq_u8`, and `vshrn_n_u16` nibble-packed bitmask extraction.
#[inline]
pub fn find_delim_neon(haystack: &[u8], d1: u8, d2: u8) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{
            vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8,
            vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
        };
        let len = haystack.len();
        let ptr = haystack.as_ptr();
        let mut i = 0usize;
        // SAFETY: `i + 16 <= len` guarantees 16 readable bytes inside `haystack`.
        unsafe {
            let vd1 = vdupq_n_u8(d1);
            let vd2 = vdupq_n_u8(d2);
            while i + 16 <= len {
                let v = vld1q_u8(ptr.add(i));
                let m1 = vceqq_u8(v, vd1);
                let m2 = vceqq_u8(v, vd2);
                let hit = vorrq_u8(m1, m2);
                if vmaxvq_u8(hit) != 0 {
                    let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(hit), 4);
                    let mask = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
                    return Some(i + ((mask.trailing_zeros() >> 2) as usize));
                }
                i += 16;
            }
        }
        find_delim_scalar(&haystack[i..], d1, d2).map(|off| i + off)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        find_delim_scalar(haystack, d1, d2)
    }
}

/// Iterator over non-empty path segments split by `:` and/or `;` using NEON scanning.
pub struct EnvPathSplitter<'a> {
    rest: &'a [u8],
    d1: u8,
    d2: u8,
}

impl<'a> EnvPathSplitter<'a> {
    #[inline]
    pub const fn new(raw: &'a [u8], d1: u8, d2: u8) -> Self {
        Self { rest: raw, d1, d2 }
    }
}

impl<'a> Iterator for EnvPathSplitter<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            match find_delim_neon(self.rest, self.d1, self.d2) {
                Some(idx) => {
                    let seg = &self.rest[..idx];
                    self.rest = &self.rest[idx + 1..];
                    if !seg.is_empty() {
                        return Some(seg);
                    }
                }
                None => {
                    let seg = self.rest;
                    self.rest = &[];
                    if !seg.is_empty() {
                        return Some(seg);
                    }
                    return None;
                }
            }
        }
    }
}

/// Single-vector 128-bit NEON 16-slot tag lookup (`0xFF` = empty).
#[inline]
pub fn find_tag16_neon(tags: &[u8; 16], needle: u8) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{
            vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8,
            vreinterpretq_u16_u8, vshrn_n_u16,
        };
        // SAFETY: `tags` has exact length 16.
        unsafe {
            let v = vld1q_u8(tags.as_ptr());
            let eq = vceqq_u8(v, vdupq_n_u8(needle));
            if vmaxvq_u8(eq) == 0 {
                return None;
            }
            let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
            let mask = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
            if mask != 0 {
                Some((mask.trailing_zeros() >> 2) as usize)
            } else {
                None
            }
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        find_tag16_scalar(tags, needle)
    }
}

#[inline]
pub fn find_tag16_scalar(tags: &[u8; 16], needle: u8) -> Option<usize> {
    let mut i = 0usize;
    while i < 16 {
        if tags[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// NEON 128-bit 64-byte unrolled non-overlapping copy (`dst.len() == src.len()`).
#[inline]
pub fn fast_copy(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vld1q_u8, vst1q_u8};
        let mut d = dst.as_mut_ptr();
        let mut s = src.as_ptr();
        let mut rem = len;
        // SAFETY: non-overlapping slices guaranteed by Rust `&mut` / `&`, bounds checked by `rem`.
        unsafe {
            while rem >= 64 {
                let v0 = vld1q_u8(s);
                let v1 = vld1q_u8(s.add(16));
                let v2 = vld1q_u8(s.add(32));
                let v3 = vld1q_u8(s.add(48));
                vst1q_u8(d, v0);
                vst1q_u8(d.add(16), v1);
                vst1q_u8(d.add(32), v2);
                vst1q_u8(d.add(48), v3);
                s = s.add(64);
                d = d.add(64);
                rem -= 64;
            }
            while rem >= 16 {
                let v = vld1q_u8(s);
                vst1q_u8(d, v);
                s = s.add(16);
                d = d.add(16);
                rem -= 16;
            }
            if rem > 0 {
                core::ptr::copy_nonoverlapping(s, d, rem);
            }
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        dst[..len].copy_from_slice(&src[..len]);
    }
}

/// NEON 128-bit 64-byte unrolled zeroing.
#[inline]
pub fn fast_zero(dst: &mut [u8]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vdupq_n_u8, vst1q_u8};
        let mut d = dst.as_mut_ptr();
        let mut rem = dst.len();
        // SAFETY: `d` remains strictly within `dst[0..dst.len()]`.
        unsafe {
            let z = vdupq_n_u8(0);
            while rem >= 64 {
                vst1q_u8(d, z);
                vst1q_u8(d.add(16), z);
                vst1q_u8(d.add(32), z);
                vst1q_u8(d.add(48), z);
                d = d.add(64);
                rem -= 64;
            }
            while rem >= 16 {
                vst1q_u8(d, z);
                d = d.add(16);
                rem -= 16;
            }
            if rem > 0 {
                core::ptr::write_bytes(d, 0, rem);
            }
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        dst.fill(0);
    }
}
