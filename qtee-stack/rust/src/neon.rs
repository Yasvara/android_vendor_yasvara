// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Handwritten ARM64 NEON + ARMv9.2 HW CRC32C primitives for Yasvara QTEE stack.
// Zero SVE/SVE2 instructions — optimized for SM8735 (Snapdragon 8s Gen 4).

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::{
    __crc32cb, __crc32cd, __crc32cw, vceqq_u8, vdupq_n_u8, veorq_u8, vget_lane_u64, vld1q_u8,
    vmaxvq_u8, vorrq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
};
use core::sync::atomic::{compiler_fence, Ordering};

/// Handwritten ARM64 NEON 16-byte volatile zeroization for secrets (passwords, auth tokens, keys).
/// Uses inline assembly `st1` stores with a memory clobber so LLVM cannot apply dead-store
/// elimination under opt-level=3 + ThinLTO, followed by a SeqCst compiler fence.
#[inline(never)]
pub fn neon_zeroize(buf: &mut [u8]) {
    let mut i = 0usize;
    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        if len >= 16 {
            let p = ptr;
            let rem = len / 16;
            core::arch::asm!(
                "movi v0.16b, #0",
                "2:",
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {rem}, {rem}, #1",
                "b.ne 2b",
                p = inout(reg) p => _,
                rem = inout(reg) rem => _,
                out("v0") _,
                options(nostack),
            );
            i = (len / 16) * 16;
        }
    }
    while i < len {
        unsafe {
            core::ptr::write_volatile(ptr.add(i), 0);
        }
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

/// Handwritten ARM64 NEON constant-time equality comparison (no early exit on mismatch).
#[inline(never)]
pub fn neon_ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let len = a.len();
    let mut i = 0usize;
    let mut diff_scalar: u8 = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let mut acc = vdupq_n_u8(0);
        while i + 16 <= len {
            let va = vld1q_u8(pa.add(i));
            let vb = vld1q_u8(pb.add(i));
            acc = vorrq_u8(acc, veorq_u8(va, vb));
            i += 16;
        }
        diff_scalar |= vmaxvq_u8(acc);
    }
    while i < len {
        diff_scalar |= a[i] ^ b[i];
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
    diff_scalar == 0
}

/// ARMv9.2 hardware CRC32C (Castagnoli) over arbitrary byte slice.
#[inline]
pub fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let mut i = 0usize;
        let len = data.len();
        let ptr = data.as_ptr();
        while i + 8 <= len {
            let v = core::ptr::read_unaligned(ptr.add(i) as *const u64);
            crc = __crc32cd(crc, v);
            i += 8;
        }
        if i + 4 <= len {
            let v = core::ptr::read_unaligned(ptr.add(i) as *const u32);
            crc = __crc32cw(crc, v);
            i += 4;
        }
        while i < len {
            crc = __crc32cb(crc, *ptr.add(i));
            i += 1;
        }
        return crc;
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            }
        }
        crc
    }
}

/// Handwritten NEON 16-byte vector finder for a target byte `needle` starting at `offset`.
#[inline]
pub fn neon_find_byte(buf: &[u8], offset: usize, needle: u8) -> Option<usize> {
    let mut i = offset;
    let len = buf.len();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr = buf.as_ptr();
        let v_needle = vdupq_n_u8(needle);
        while len.saturating_sub(i) >= 16 {
            let chunk = vld1q_u8(ptr.add(i));
            let eq = vceqq_u8(chunk, v_needle);
            if vmaxvq_u8(eq) != 0 {
                let narrowed = vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq));
                let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrowed));
                let bit = mask.trailing_zeros() as usize;
                return Some(i + (bit >> 2));
            }
            i += 16;
        }
    }
    while i < len {
        if buf[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Handwritten NEON 16-byte scanner for either byte `a` or byte `b`.
#[inline]
pub fn neon_find_either(buf: &[u8], offset: usize, a: u8, b: u8) -> Option<usize> {
    let mut i = offset;
    let len = buf.len();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr = buf.as_ptr();
        let va = vdupq_n_u8(a);
        let vb = vdupq_n_u8(b);
        while len.saturating_sub(i) >= 16 {
            let chunk = vld1q_u8(ptr.add(i));
            let hit = vorrq_u8(vceqq_u8(chunk, va), vceqq_u8(chunk, vb));
            if vmaxvq_u8(hit) != 0 {
                let narrowed = vshrn_n_u16::<4>(vreinterpretq_u16_u8(hit));
                let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrowed));
                let bit = mask.trailing_zeros() as usize;
                return Some(i + (bit >> 2));
            }
            i += 16;
        }
    }
    while i < len {
        if buf[i] == a || buf[i] == b {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Handwritten NEON 16-byte NUL-byte scanner (returns true if a NUL byte is present).
#[inline]
pub fn neon_has_nul(buf: &[u8]) -> bool {
    neon_find_byte(buf, 0, 0).is_some()
}

/// Strip C-style `/* ... */` and `// ...` comments from JSONC using NEON scanning,
/// then extract all integer values of `"classId": "<dec>"` into `out`.
pub fn parse_tz_whitelist_class_ids(raw: &[u8], out: &mut Vec<u32>) {
    // 1. Strip /* ... */ and // ... comments with NEON-accelerated byte search
    let mut clean = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    let len = raw.len();
    while i < len {
        let next = neon_find_either(raw, i, b'/', b'"');
        let Some(pos) = next else {
            clean.extend_from_slice(&raw[i..]);
            break;
        };
        clean.extend_from_slice(&raw[i..pos]);
        if raw[pos] == b'"' {
            // Copy quoted string verbatim
            clean.push(b'"');
            let mut j = pos + 1;
            while j < len {
                let ch = raw[j];
                clean.push(ch);
                j += 1;
                if ch == b'\\' && j < len {
                    clean.push(raw[j]);
                    j += 1;
                } else if ch == b'"' {
                    break;
                }
            }
            i = j;
        } else if pos + 1 < len && raw[pos + 1] == b'*' {
            // Block comment /* ... */
            let mut j = pos + 2;
            while j + 1 < len {
                if let Some(star) = neon_find_byte(raw, j, b'*') {
                    if star + 1 < len && raw[star + 1] == b'/' {
                        j = star + 2;
                        break;
                    }
                    j = star + 1;
                } else {
                    j = len;
                    break;
                }
            }
            i = j;
        } else if pos + 1 < len && raw[pos + 1] == b'/' {
            // Line comment // ... \n
            i = neon_find_byte(raw, pos + 2, b'\n').map_or(len, |nl| nl + 1);
        } else {
            clean.push(b'/');
            i = pos + 1;
        }
    }

    // 2. Scan cleaned JSON for `"classId"` entries using NEON quote finder
    const KEY: &[u8] = b"\"classId\"";
    let mut pos = 0usize;
    while pos + KEY.len() < clean.len() {
        let Some(q) = neon_find_byte(&clean, pos, b'"') else {
            break;
        };
        if q + KEY.len() <= clean.len() && &clean[q..q + KEY.len()] == KEY {
            let mut k = q + KEY.len();
            // Skip whitespace and ':'
            while k < clean.len() && matches!(clean[k], b' ' | b'\t' | b'\r' | b'\n' | b':') {
                k += 1;
            }
            // Value may be quoted string "119" or bare number 119
            if k < clean.len() && clean[k] == b'"' {
                k += 1;
            }
            let start = k;
            let mut val: u64 = 0;
            let mut digits = 0usize;
            while k < clean.len() && clean[k].is_ascii_digit() {
                val = val.saturating_mul(10).saturating_add((clean[k] - b'0') as u64);
                digits += 1;
                k += 1;
            }
            if digits > 0 && val <= u32::MAX as u64 && k > start {
                let id = val as u32;
                if !out.contains(&id) {
                    out.push(id);
                }
            }
            pos = k;
        } else {
            pos = q + 1;
        }
    }
}
