// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! SM8735 (ARMv9.2-A, Cortex-A720/X4) NEON SIMD & Hardware CRC32C primitives.
//!
//! Strictly 0 SVE/SVE2, 0 runtime `getauxval`, 0 heap allocations.
//! Every accelerated path has an exact bit-identical scalar fallback for
//! x86_64 host unit testing (`rust_test_host`).

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;

/// Result of batch work-duration ring-buffer analysis.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingStats {
    pub sum_us: i64,
    pub max_us: i32,
    pub missed_cycles: u32,
    pub count: u32,
}

/// Hardware-accelerated CRC32C (Castagnoli, polynomial 0x82F63B78) for O(1)
/// mode/boost/hint key hashing. Uses ARMv8 `crc32c*` instructions on AArch64.
#[inline]
pub fn crc32c(bytes: &[u8]) -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `yasvara_hw_rust_defaults` enables `+crc` statically on SM8735.
        unsafe { crc32c_aarch64(bytes) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        crc32c_scalar(bytes)
    }
}

/// Const-evaluable CRC32C for compile-time hint/mode hash tables.
/// Matches hardware `crc32c` bit-for-bit.
pub const fn crc32c_const(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
pub fn crc32c_scalar(bytes: &[u8]) -> u32 {
    crc32c_const(bytes)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc32c_aarch64(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut ptr = bytes.as_ptr();
    let mut rem = bytes.len();

    while rem >= 8 {
        let v = core::ptr::read_unaligned(ptr as *const u64);
        crc = __crc32cd(crc, v);
        ptr = ptr.add(8);
        rem -= 8;
    }
    if rem >= 4 {
        let v = core::ptr::read_unaligned(ptr as *const u32);
        crc = __crc32cw(crc, v);
        ptr = ptr.add(4);
        rem -= 4;
    }
    if rem >= 2 {
        let v = core::ptr::read_unaligned(ptr as *const u16);
        crc = __crc32ch(crc, v);
        ptr = ptr.add(2);
        rem -= 2;
    }
    if rem == 1 {
        crc = __crc32cb(crc, *ptr);
    }
    !crc
}

/// Computes sum, maximum, and count of entries strictly exceeding `jank_threshold_us`
/// over a slice of work durations (in microseconds).
///
/// Uses 128-bit ARM64 NEON (`vld1q_s32`, `vmaxq_s32`, `vcgtq_s32`, `vaddl_s32`)
/// processing 4 frames per loop iteration on AArch64.
#[inline]
pub fn ring_stats_i32(durations_us: &[i32], jank_threshold_us: i32) -> RingStats {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64 and enabled in `yasvara_hw_rust_defaults`.
        unsafe { ring_stats_neon(durations_us, jank_threshold_us) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        ring_stats_scalar(durations_us, jank_threshold_us)
    }
}

#[inline]
pub fn ring_stats_scalar(durations_us: &[i32], jank_threshold_us: i32) -> RingStats {
    let mut sum: i64 = 0;
    let mut max_v: i32 = 0;
    let mut missed: u32 = 0;
    for &d in durations_us {
        sum += d as i64;
        if d > max_v {
            max_v = d;
        }
        if d > jank_threshold_us {
            missed += 1;
        }
    }
    RingStats {
        sum_us: sum,
        max_us: max_v,
        missed_cycles: missed,
        count: durations_us.len() as u32,
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn ring_stats_neon(durations_us: &[i32], jank_threshold_us: i32) -> RingStats {
    let len = durations_us.len();
    let mut i = 0usize;
    let mut v_sum_lo = vdupq_n_s64(0);
    let mut v_sum_hi = vdupq_n_s64(0);
    let mut v_max = vdupq_n_s32(0);
    let mut v_missed = vdupq_n_u32(0);
    let v_thresh = vdupq_n_s32(jank_threshold_us);
    let v_ones = vdupq_n_u32(1);

    while i + 4 <= len {
        let v = vld1q_s32(durations_us.as_ptr().add(i));
        v_max = vmaxq_s32(v_max, v);
        // Widening 32->64-bit accumulate prevents overflow even on large frame spikes.
        v_sum_lo = vaddq_s64(v_sum_lo, vmovl_s32(vget_low_s32(v)));
        v_sum_hi = vaddq_s64(v_sum_hi, vmovl_high_s32(v));
        let gt_mask = vcgtq_s32(v, v_thresh);
        v_missed = vaddq_u32(v_missed, vandq_u32(gt_mask, v_ones));
        i += 4;
    }

    let mut sum = vaddvq_s64(vaddq_s64(v_sum_lo, v_sum_hi));
    let mut max_v = vmaxvq_s32(v_max);
    let mut missed = vaddvq_u32(v_missed);

    while i < len {
        let d = *durations_us.get_unchecked(i);
        sum += d as i64;
        if d > max_v {
            max_v = d;
        }
        if d > jank_threshold_us {
            missed += 1;
        }
        i += 1;
    }

    RingStats {
        sum_us: sum,
        max_us: max_v,
        missed_cycles: missed,
        count: len as u32,
    }
}

/// Aggregates `(max(uclamp_min), min(uclamp_max))` across a slice of active
/// session votes (8 sessions per NEON instruction on AArch64).
///
/// Inactive slots should have `mins[i] = 0` and `maxs[i] = 1024`.
#[inline]
pub fn aggregate_uclamp_u16(mins: &[u16], maxs: &[u16]) -> (u16, u16) {
    let len = if mins.len() < maxs.len() {
        mins.len()
    } else {
        maxs.len()
    };
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64 and enabled in `yasvara_hw_rust_defaults`.
        unsafe { aggregate_uclamp_neon(&mins[..len], &maxs[..len]) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        aggregate_uclamp_scalar(&mins[..len], &maxs[..len])
    }
}

#[inline]
pub fn aggregate_uclamp_scalar(mins: &[u16], maxs: &[u16]) -> (u16, u16) {
    let mut agg_min: u16 = 0;
    let mut agg_max: u16 = 1024;
    let mut i = 0;
    while i < mins.len() {
        if mins[i] > agg_min {
            agg_min = mins[i];
        }
        if maxs[i] < agg_max {
            agg_max = maxs[i];
        }
        i += 1;
    }
    if agg_min > agg_max {
        agg_min = agg_max;
    }
    (agg_min, agg_max)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn aggregate_uclamp_neon(mins: &[u16], maxs: &[u16]) -> (u16, u16) {
    let len = mins.len();
    let mut i = 0usize;
    let mut v_min = vdupq_n_u16(0);
    let mut v_max = vdupq_n_u16(1024);

    while i + 8 <= len {
        let vm = vld1q_u16(mins.as_ptr().add(i));
        let vx = vld1q_u16(maxs.as_ptr().add(i));
        v_min = vmaxq_u16(v_min, vm);
        v_max = vminq_u16(v_max, vx);
        i += 8;
    }

    let mut agg_min = vmaxvq_u16(v_min);
    let mut agg_max = vminvq_u16(v_max);

    while i < len {
        let m = *mins.get_unchecked(i);
        let x = *maxs.get_unchecked(i);
        if m > agg_min {
            agg_min = m;
        }
        if x < agg_max {
            agg_max = x;
        }
        i += 1;
    }
    if agg_min > agg_max {
        agg_min = agg_max;
    }
    (agg_min, agg_max)
}
