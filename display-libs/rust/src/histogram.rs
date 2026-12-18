// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` 256-bin uint64 histogram accumulation for `libhistogram`.
//! Replaces CAF's 512x `ALOGI` logcat-spam loop with a clean saturating NEON-vectorizable loop.

pub const HIST_BINS: usize = 256;

#[no_mangle]
pub unsafe extern "C" fn yas_hist_accum_saturating(
    bins: *mut u64,
    data: *const u32,
    delta_ms: u64,
) {
    if bins.is_null() || data.is_null() || delta_ms == 0 {
        return;
    }
    let dst = core::slice::from_raw_parts_mut(bins, HIST_BINS);
    let src = core::slice::from_raw_parts(data, HIST_BINS);

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if delta_ms <= u32::MAX as u64 {
        use core::arch::aarch64::{
            vdup_n_u32, vget_high_u32, vget_low_u32, vld1q_u32, vld1q_u64, vmull_u32, vqaddq_u64,
            vst1q_u64,
        };
        let vdelta = vdup_n_u32(delta_ms as u32);
        let mut i = 0usize;
        // 4 bins per iteration: u32 * u32 -> exact u64 (never overflows u64), then hardware vqaddq_u64.
        while i < HIST_BINS {
            let s = vld1q_u32(src.as_ptr().add(i));
            let lo_inc = vmull_u32(vget_low_u32(s), vdelta);
            let hi_inc = vmull_u32(vget_high_u32(s), vdelta);
            let d0 = vld1q_u64(dst.as_ptr().add(i));
            let d1 = vld1q_u64(dst.as_ptr().add(i + 2));
            vst1q_u64(dst.as_mut_ptr().add(i), vqaddq_u64(d0, lo_inc));
            vst1q_u64(dst.as_mut_ptr().add(i + 2), vqaddq_u64(d1, hi_inc));
            i += 4;
        }
        return;
    }

    for i in 0..HIST_BINS {
        let inc = (src[i] as u64).saturating_mul(delta_ms);
        dst[i] = dst[i].saturating_add(inc);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_hist_accum_wrapping(
    bins: *mut u64,
    data: *const u32,
    delta_ms: u64,
) {
    if bins.is_null() || data.is_null() || delta_ms == 0 {
        return;
    }
    let dst = core::slice::from_raw_parts_mut(bins, HIST_BINS);
    let src = core::slice::from_raw_parts(data, HIST_BINS);

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if delta_ms <= u32::MAX as u64 {
        use core::arch::aarch64::{
            vaddq_u64, vdup_n_u32, vget_high_u32, vget_low_u32, vld1q_u32, vld1q_u64, vmull_u32,
            vst1q_u64,
        };
        let vdelta = vdup_n_u32(delta_ms as u32);
        let mut i = 0usize;
        while i < HIST_BINS {
            let s = vld1q_u32(src.as_ptr().add(i));
            let lo_inc = vmull_u32(vget_low_u32(s), vdelta);
            let hi_inc = vmull_u32(vget_high_u32(s), vdelta);
            let d0 = vld1q_u64(dst.as_ptr().add(i));
            let d1 = vld1q_u64(dst.as_ptr().add(i + 2));
            vst1q_u64(dst.as_mut_ptr().add(i), vaddq_u64(d0, lo_inc));
            vst1q_u64(dst.as_mut_ptr().add(i + 2), vaddq_u64(d1, hi_inc));
            i += 4;
        }
        return;
    }

    for i in 0..HIST_BINS {
        dst[i] = dst[i].wrapping_add((src[i] as u64).wrapping_mul(delta_ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hist_accum_saturating() {
        let mut bins = [0u64; HIST_BINS];
        let mut data = [0u32; HIST_BINS];
        data[0] = 10;
        data[255] = u32::MAX;
        bins[255] = u64::MAX - 5;
        unsafe { yas_hist_accum_saturating(bins.as_mut_ptr(), data.as_ptr(), 16) };
        assert_eq!(bins[0], 160);
        assert_eq!(bins[255], u64::MAX);
    }
}
