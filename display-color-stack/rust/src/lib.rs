// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Zero-allocation `#![no_std]` ARMv9.2-A (Cortex-A720 + X4, strictly NO SVE/SVE2)
// hot-path kernels for display-color-stack (`libdisp-aba`, `libdemura_oem_plugin`,
// `libqdcm-algo`, and `qdcmss`).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(not(test))]
#[panic_handler]
fn yas_dc_panic_handler(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// ABI Constants (mirroring rust/include/yasvara_display_color_rs.h)
// ---------------------------------------------------------------------------
pub const YAS_DC_SOC_SM8735: u32 = 0x8735;
pub const YAS_DC_MAX_DISPLAYS: u32 = 4;
pub const YAS_DC_ABA_MAX_HIST_BINS: usize = 4096;
pub const YAS_DC_ABA_MAX_BATCH: usize = 4096;
pub const YAS_DC_DEMURA_MAX_ELEMS: usize = 1 << 22; // 4M elements
pub const YAS_DC_QDCM_MAX_LUT1D_ELEMS: usize = 4096;
pub const YAS_DC_QDCM_MAX_LUT3D_ENTRIES: usize = 4913; // 17^3 RGB triplets
pub const YAS_DC_PKT_HEADER_MAGIC: u32 = 0x534D_4451; // 'QDMS' little-endian
pub const YAS_DC_PKT_MAX_PAYLOAD_BYTES: u32 = 1_048_576; // 1 MiB
pub const YAS_DC_PKT_ALIGN_BYTES: usize = 64;

pub const YAS_DC_OK: i32 = 0;
pub const YAS_DC_ERR_NULL: i32 = -1;
pub const YAS_DC_ERR_BAD_SIZE: i32 = -2;
pub const YAS_DC_ERR_BAD_VALUE: i32 = -3;
pub const YAS_DC_ERR_BAD_RANGE: i32 = -4;
pub const YAS_DC_ERR_BAD_ID: i32 = -5;
pub const YAS_DC_ERR_BAD_MAGIC: i32 = -6;
pub const YAS_DC_ERR_BAD_VERSION: i32 = -7;
pub const YAS_DC_ERR_OVERFLOW: i32 = -8;
pub const YAS_DC_ERR_UNSUPPORTED: i32 = -9;
pub const YAS_DC_ERR_BAD_CHECKSUM: i32 = -10;
pub const YAS_DC_ERR_BAD_ALIGN: i32 = -11;
pub const YAS_DC_ERR_OVERLAP: i32 = -12;
pub const YAS_DC_ERR_NON_FINITE: i32 = -13;

// ---------------------------------------------------------------------------
// C-ABI POD Structs
// ---------------------------------------------------------------------------
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasDcMat3x3F64 {
    pub m: [f64; 9],
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasDcPktHeader {
    pub magic: u32,
    pub version: u32,
    pub cmd_id: u32,
    pub display_id: u32,
    pub payload_len: u32,
    pub flags: u32,
    pub checksum_fnv1a: u32,
    pub reserved: u32,
}

// ---------------------------------------------------------------------------
// Scalar Utility Helpers (no_std, zero libm dependency)
// ---------------------------------------------------------------------------
#[inline(always)]
fn clamp_f32(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if !v.is_finite() {
        return fallback;
    }
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

#[inline(always)]
fn clamp_f64(v: f64, lo: f64, hi: f64, fallback: f64) -> f64 {
    if !v.is_finite() {
        return fallback;
    }
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

#[inline(always)]
fn smooth_bl_step_scalar(
    current_bl: i32,
    target_bl: i32,
    max_step: i32,
    min_bl: i32,
    max_bl: i32,
) -> i32 {
    let step = if max_step < 0 { 0 } else { max_step };
    let cur = current_bl.clamp(min_bl, max_bl);
    let tgt = target_bl.clamp(min_bl, max_bl);
    let diff = tgt.saturating_sub(cur);
    let delta = diff.clamp(step.saturating_neg(), step);
    cur.saturating_add(delta).clamp(min_bl, max_bl)
}

#[inline(always)]
fn ranges_overlap(a: *const u8, b: *const u8, len: usize) -> bool {
    let a_start = a as usize;
    let b_start = b as usize;
    let a_end = a_start.saturating_add(len);
    let b_end = b_start.saturating_add(len);
    a_start < b_end && b_start < a_end
}

const CRC32_NIBBLE_LUT: [u32; 16] = [
    0x0000_0000, 0x1DB7_1064, 0x3B6E_20C8, 0x26D9_30AC,
    0x76DC_4190, 0x6B6B_51F4, 0x4DB2_6158, 0x5005_713C,
    0xEDB8_8320, 0xF00F_9344, 0xD6D6_A3E8, 0xCB61_B38C,
    0x9B64_C2B0, 0x86D3_D2D4, 0xA00A_E278, 0xBDB8_F21C,
];

// ---------------------------------------------------------------------------
// Handwritten AArch64 NEON Helpers (strictly NO SVE/SVE2)
// ---------------------------------------------------------------------------
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_clamp_f32x4(
    v: core::arch::aarch64::float32x4_t,
    lo: core::arch::aarch64::float32x4_t,
    hi: core::arch::aarch64::float32x4_t,
    fallback: core::arch::aarch64::float32x4_t,
) -> core::arch::aarch64::float32x4_t {
    use core::arch::aarch64::{
        vabsq_f32, vandq_u32, vbslq_f32, vceqq_f32, vcltq_f32, vdupq_n_f32, vmaxnmq_f32,
        vminnmq_f32,
    };
    unsafe {
        let not_nan = vceqq_f32(v, v);
        let not_inf = vcltq_f32(vabsq_f32(v), vdupq_n_f32(f32::INFINITY));
        let is_finite = vandq_u32(not_nan, not_inf);
        let clamped = vminnmq_f32(vmaxnmq_f32(v, lo), hi);
        vbslq_f32(is_finite, clamped, fallback)
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_clamp_f64x2(
    v: core::arch::aarch64::float64x2_t,
    lo: core::arch::aarch64::float64x2_t,
    hi: core::arch::aarch64::float64x2_t,
    fallback: core::arch::aarch64::float64x2_t,
) -> (core::arch::aarch64::float64x2_t, bool) {
    use core::arch::aarch64::{
        vabsq_f64, vandq_u64, vbslq_f64, vceqq_f64, vcltq_f64, vdupq_n_f64, vgetq_lane_u64,
        vmaxnmq_f64, vminnmq_f64,
    };
    unsafe {
        let not_nan = vceqq_f64(v, v);
        let not_inf = vcltq_f64(vabsq_f64(v), vdupq_n_f64(f64::INFINITY));
        let is_finite = vandq_u64(not_nan, not_inf);
        let clamped = vminnmq_f64(vmaxnmq_f64(v, lo), hi);
        let all_finite = (vgetq_lane_u64::<0>(is_finite) & vgetq_lane_u64::<1>(is_finite)) != 0;
        (vbslq_f64(is_finite, clamped, fallback), all_finite)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_hist_sum_u32(bins: *const u32, count: usize) -> u64 {
    use core::arch::aarch64::{vaddq_u64, vdupq_n_u64, vgetq_lane_u64, vld1q_u32, vpaddlq_u32};
    let mut i = 0usize;
    let mut acc = vdupq_n_u64(0);
    while i + 4 <= count {
        unsafe {
            let v = vld1q_u32(bins.add(i));
            acc = vaddq_u64(acc, vpaddlq_u32(v));
        }
        i += 4;
    }
    let mut total = vgetq_lane_u64::<0>(acc).wrapping_add(vgetq_lane_u64::<1>(acc));
    while i < count {
        total = total.wrapping_add(unsafe { *bins.add(i) as u64 });
        i += 1;
    }
    total
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_hist_cdf_u64(bins: *const u32, count: usize, out_cdf: *mut u64) {
    use core::arch::aarch64::{
        vaddq_u64, vdupq_n_u64, vextq_u64, vget_high_u32, vget_low_u32, vgetq_lane_u64, vld1q_u32,
        vmovl_u32, vst1q_u64,
    };
    let mut i = 0usize;
    let mut running = 0u64;
    let zero = vdupq_n_u64(0);

    while i + 4 <= count {
        unsafe {
            let v = vld1q_u32(bins.add(i));
            let lo = vmovl_u32(vget_low_u32(v));
            let hi = vmovl_u32(vget_high_u32(v));

            let lo_ps = vaddq_u64(lo, vextq_u64::<1>(zero, lo));
            let lo_out = vaddq_u64(lo_ps, vdupq_n_u64(running));
            let mid = vgetq_lane_u64::<1>(lo_out);

            let hi_ps = vaddq_u64(hi, vextq_u64::<1>(zero, hi));
            let hi_out = vaddq_u64(hi_ps, vdupq_n_u64(mid));

            vst1q_u64(out_cdf.add(i), lo_out);
            vst1q_u64(out_cdf.add(i + 2), hi_out);
            running = vgetq_lane_u64::<1>(hi_out);
        }
        i += 4;
    }

    while i < count {
        unsafe {
            running = running.wrapping_add(*bins.add(i) as u64);
            *out_cdf.add(i) = running;
        }
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_smooth_bl_batch_i32(
    current_bl: *const i32,
    target_bl: *const i32,
    count: usize,
    max_step: i32,
    min_bl: i32,
    max_bl: i32,
    out_bl: *mut i32,
) {
    use core::arch::aarch64::{
        vdupq_n_s32, vld1q_s32, vmaxq_s32, vminq_s32, vqaddq_s32, vqsubq_s32, vst1q_s32,
    };
    let mut i = 0usize;
    let step_pos = if max_step < 0 { 0 } else { max_step };
    let step_neg = step_pos.saturating_neg();

    unsafe {
        let min_v = vdupq_n_s32(min_bl);
        let max_v = vdupq_n_s32(max_bl);
        let pos_step_v = vdupq_n_s32(step_pos);
        let neg_step_v = vdupq_n_s32(step_neg);

        while i + 4 <= count {
            let cur = vminq_s32(vmaxq_s32(vld1q_s32(current_bl.add(i)), min_v), max_v);
            let tgt = vminq_s32(vmaxq_s32(vld1q_s32(target_bl.add(i)), min_v), max_v);
            let diff = vqsubq_s32(tgt, cur);
            let delta = vminq_s32(vmaxq_s32(diff, neg_step_v), pos_step_v);
            let next = vminq_s32(vmaxq_s32(vqaddq_s32(cur, delta), min_v), max_v);
            vst1q_s32(out_bl.add(i), next);
            i += 4;
        }
    }

    while i < count {
        unsafe {
            *out_bl.add(i) =
                smooth_bl_step_scalar(*current_bl.add(i), *target_bl.add(i), step_pos, min_bl, max_bl);
        }
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_demura_clamp_u16(
    src: *const u16,
    dst: *mut u16,
    count: usize,
    min_val: u16,
    max_val: u16,
) {
    use core::arch::aarch64::{vdupq_n_u16, vld1q_u16, vmaxq_u16, vminq_u16, vst1q_u16};
    let mut i = 0usize;
    unsafe {
        let lo = vdupq_n_u16(min_val);
        let hi = vdupq_n_u16(max_val);
        while i + 8 <= count {
            let v = vld1q_u16(src.add(i));
            let c = vminq_u16(vmaxq_u16(v, lo), hi);
            vst1q_u16(dst.add(i), c);
            i += 8;
        }
    }
    while i < count {
        unsafe {
            let v = *src.add(i);
            *dst.add(i) = v.clamp(min_val, max_val);
        }
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_demura_unpack_u8_to_u16(
    src: *const u8,
    dst: *mut u16,
    count: usize,
    shift_left: u8,
) {
    use core::arch::aarch64::{
        vdupq_n_s16, vget_high_u8, vget_low_u8, vld1q_u8, vmovl_u8, vshlq_u16, vst1q_u16,
    };
    let mut i = 0usize;
    let shift_v = vdupq_n_s16(shift_left as i16);
    while i + 16 <= count {
        unsafe {
            let b = vld1q_u8(src.add(i));
            let lo = vshlq_u16(vmovl_u8(vget_low_u8(b)), shift_v);
            let hi = vshlq_u16(vmovl_u8(vget_high_u8(b)), shift_v);
            vst1q_u16(dst.add(i), lo);
            vst1q_u16(dst.add(i + 8), hi);
        }
        i += 16;
    }
    while i < count {
        unsafe {
            *dst.add(i) = (*src.add(i) as u16) << shift_left;
        }
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_demura_apply_gain_f32(
    plane: *const f32,
    gain: *const f32,
    headroom_ratio: f32,
    min_val: f32,
    max_val: f32,
    count: usize,
    out_plane: *mut f32,
) {
    use core::arch::aarch64::{vdupq_n_f32, vld1q_f32, vmulq_f32, vst1q_f32};
    let mut i = 0usize;
    unsafe {
        let hr = vdupq_n_f32(headroom_ratio);
        let lo = vdupq_n_f32(min_val);
        let hi = vdupq_n_f32(max_val);
        let fb = vdupq_n_f32(min_val);
        while i + 4 <= count {
            let p = vld1q_f32(plane.add(i));
            let g = vld1q_f32(gain.add(i));
            let scaled = vmulq_f32(vmulq_f32(p, g), hr);
            vst1q_f32(out_plane.add(i), neon_clamp_f32x4(scaled, lo, hi, fb));
            i += 4;
        }
    }
    while i < count {
        unsafe {
            let v = (*plane.add(i)) * (*gain.add(i)) * headroom_ratio;
            *out_plane.add(i) = clamp_f32(v, min_val, max_val, min_val);
        }
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_clamp_slice_f32(
    src: *const f32,
    dst: *mut f32,
    count: usize,
    min_val: f32,
    max_val: f32,
    fallback_val: f32,
) {
    use core::arch::aarch64::{vdupq_n_f32, vld1q_f32, vst1q_f32};
    let mut i = 0usize;
    unsafe {
        let lo = vdupq_n_f32(min_val);
        let hi = vdupq_n_f32(max_val);
        let fb = vdupq_n_f32(fallback_val);
        while i + 4 <= count {
            let v = vld1q_f32(src.add(i));
            vst1q_f32(dst.add(i), neon_clamp_f32x4(v, lo, hi, fb));
            i += 4;
        }
    }
    while i < count {
        unsafe {
            *dst.add(i) = clamp_f32(*src.add(i), min_val, max_val, fallback_val);
        }
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_interp_slice_f32(
    lut_a: *const f32,
    lut_b: *const f32,
    t: f32,
    min_val: f32,
    max_val: f32,
    count: usize,
    out_lut: *mut f32,
) {
    use core::arch::aarch64::{vdupq_n_f32, vfmaq_f32, vld1q_f32, vst1q_f32, vsubq_f32};
    let mut i = 0usize;
    unsafe {
        let t_v = vdupq_n_f32(t);
        let lo = vdupq_n_f32(min_val);
        let hi = vdupq_n_f32(max_val);
        let fb = vdupq_n_f32(min_val);
        while i + 4 <= count {
            let a = vld1q_f32(lut_a.add(i));
            let b = vld1q_f32(lut_b.add(i));
            let lerp = vfmaq_f32(a, t_v, vsubq_f32(b, a));
            vst1q_f32(out_lut.add(i), neon_clamp_f32x4(lerp, lo, hi, fb));
            i += 4;
        }
    }
    while i < count {
        unsafe {
            let a = *lut_a.add(i);
            let b = *lut_b.add(i);
            *out_lut.add(i) = clamp_f32(a + t * (b - a), min_val, max_val, min_val);
        }
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_pcc_mul3x3_f64(
    a: &[f64; 9],
    b: &[f64; 9],
    out: &mut [f64; 9],
    min_val: f64,
    max_val: f64,
) -> bool {
    use core::arch::aarch64::{vdupq_n_f64, vfmaq_f64, vld1q_f64, vmulq_f64, vst1q_f64};
    let mut all_finite = true;
    unsafe {
        let lo = vdupq_n_f64(min_val);
        let hi = vdupq_n_f64(max_val);
        let zero = vdupq_n_f64(0.0);

        let b0_01 = vld1q_f64(b.as_ptr());
        let b1_01 = vld1q_f64(b.as_ptr().add(3));
        let b2_01 = vld1q_f64(b.as_ptr().add(6));

        for r in 0..3 {
            let a0 = a[r * 3];
            let a1 = a[r * 3 + 1];
            let a2 = a[r * 3 + 2];
            if !a0.is_finite() || !a1.is_finite() || !a2.is_finite() {
                all_finite = false;
            }
            let acc01 = vfmaq_f64(
                vfmaq_f64(vmulq_f64(vdupq_n_f64(a0), b0_01), vdupq_n_f64(a1), b1_01),
                vdupq_n_f64(a2),
                b2_01,
            );
            let (clamped01, fin01) = neon_clamp_f64x2(acc01, lo, hi, zero);
            all_finite &= fin01;
            vst1q_f64(out.as_mut_ptr().add(r * 3), clamped01);

            let acc2 = a0 * b[2] + a1 * b[5] + a2 * b[8];
            if !acc2.is_finite() {
                all_finite = false;
            }
            out[r * 3 + 2] = clamp_f64(acc2, min_val, max_val, 0.0);
        }
    }
    all_finite
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_zero_64_aligned(dst: *mut u8, len: usize) {
    use core::arch::aarch64::{vdupq_n_u8, vst1q_u8};
    let mut offset = 0usize;
    unsafe {
        let zero = vdupq_n_u8(0);
        while offset < len {
            vst1q_u8(dst.add(offset), zero);
            vst1q_u8(dst.add(offset + 16), zero);
            vst1q_u8(dst.add(offset + 32), zero);
            vst1q_u8(dst.add(offset + 48), zero);
            offset += 64;
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_copy_64_aligned(dst: *mut u8, src: *const u8, len: usize) {
    use core::arch::aarch64::{vld1q_u8, vst1q_u8};
    let mut offset = 0usize;
    while offset < len {
        unsafe {
            let c0 = vld1q_u8(src.add(offset));
            let c1 = vld1q_u8(src.add(offset + 16));
            let c2 = vld1q_u8(src.add(offset + 32));
            let c3 = vld1q_u8(src.add(offset + 48));
            vst1q_u8(dst.add(offset), c0);
            vst1q_u8(dst.add(offset + 16), c1);
            vst1q_u8(dst.add(offset + 32), c2);
            vst1q_u8(dst.add(offset + 48), c3);
        }
        offset += 64;
    }
}

// ---------------------------------------------------------------------------
// 1. ABA Histogram Sum, CDF, Percentile & Smooth Backlight Step (`libdisp-aba`)
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_aba_hist_sum_u32(
    bins: *const u32,
    count: usize,
    out_sum: *mut u64,
) -> i32 {
    if bins.is_null() || out_sum.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if count == 0 || count > YAS_DC_ABA_MAX_HIST_BINS {
        return YAS_DC_ERR_BAD_SIZE;
    }

    #[cfg(target_arch = "aarch64")]
    let total = unsafe { neon_hist_sum_u32(bins, count) };

    #[cfg(not(target_arch = "aarch64"))]
    let total = {
        let slice = unsafe { core::slice::from_raw_parts(bins, count) };
        let mut acc = 0u64;
        for &v in slice {
            acc = acc.wrapping_add(v as u64);
        }
        acc
    };

    unsafe { *out_sum = total };
    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_aba_hist_cdf_u64(
    bins: *const u32,
    count: usize,
    out_cdf: *mut u64,
) -> i32 {
    if bins.is_null() || out_cdf.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if count == 0 || count > YAS_DC_ABA_MAX_HIST_BINS {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if ranges_overlap(
        bins as *const u8,
        out_cdf as *const u8,
        count.saturating_mul(core::mem::size_of::<u64>()),
    ) {
        return YAS_DC_ERR_OVERLAP;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_hist_cdf_u64(bins, count, out_cdf);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let src = unsafe { core::slice::from_raw_parts(bins, count) };
        let dst = unsafe { core::slice::from_raw_parts_mut(out_cdf, count) };
        let mut running = 0u64;
        for (i, &v) in src.iter().enumerate() {
            running = running.wrapping_add(v as u64);
            dst[i] = running;
        }
    }

    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_aba_hist_percentile_u32(
    bins: *const u32,
    count: usize,
    permille: u32,
    out_bin: *mut u32,
) -> i32 {
    if bins.is_null() || out_bin.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if count == 0 || count > YAS_DC_ABA_MAX_HIST_BINS {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if permille > 1000 {
        return YAS_DC_ERR_BAD_RANGE;
    }

    let mut total = 0u64;
    let rc = yas_dc_aba_hist_sum_u32(bins, count, &mut total);
    if rc != YAS_DC_OK {
        return rc;
    }
    if total == 0 {
        unsafe { *out_bin = 0 };
        return YAS_DC_OK;
    }

    let target = if permille == 0 {
        1u64
    } else {
        (((total as u128) * (permille as u128) + 999u128) / 1000u128) as u64
    };

    let slice = unsafe { core::slice::from_raw_parts(bins, count) };
    let mut running = 0u64;
    let mut found = (count - 1) as u32;
    for (idx, &v) in slice.iter().enumerate() {
        running = running.wrapping_add(v as u64);
        if running >= target {
            found = idx as u32;
            break;
        }
    }

    unsafe { *out_bin = found };
    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_aba_smooth_bl_step_i32(
    current_bl: i32,
    target_bl: i32,
    max_step: i32,
    min_bl: i32,
    max_bl: i32,
) -> i32 {
    if min_bl > max_bl {
        return current_bl;
    }
    smooth_bl_step_scalar(current_bl, target_bl, max_step, min_bl, max_bl)
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_aba_smooth_bl_step_batch_i32(
    current_bl: *const i32,
    target_bl: *const i32,
    count: usize,
    max_step: i32,
    min_bl: i32,
    max_bl: i32,
    out_bl: *mut i32,
) -> i32 {
    if current_bl.is_null() || target_bl.is_null() || out_bl.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if count == 0 || count > YAS_DC_ABA_MAX_BATCH {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if min_bl > max_bl || max_step < 0 {
        return YAS_DC_ERR_BAD_RANGE;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_smooth_bl_batch_i32(current_bl, target_bl, count, max_step, min_bl, max_bl, out_bl);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..count {
            unsafe {
                *out_bl.add(i) = smooth_bl_step_scalar(
                    *current_bl.add(i),
                    *target_bl.add(i),
                    max_step,
                    min_bl,
                    max_bl,
                );
            }
        }
    }

    YAS_DC_OK
}

// ---------------------------------------------------------------------------
// 2. Demura Plane Clamp, Unpack & FNV1a/CRC32 (`libdemura_oem_plugin`)
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_demura_clamp_u16(
    src: *const u16,
    dst: *mut u16,
    count: usize,
    min_val: u16,
    max_val: u16,
) -> i32 {
    if src.is_null() || dst.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if count == 0 || count > YAS_DC_DEMURA_MAX_ELEMS {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if min_val > max_val {
        return YAS_DC_ERR_BAD_RANGE;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_demura_clamp_u16(src, dst, count, min_val, max_val);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..count {
            unsafe {
                *dst.add(i) = (*src.add(i)).clamp(min_val, max_val);
            }
        }
    }

    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_demura_unpack_u8_to_u16(
    src: *const u8,
    dst: *mut u16,
    count: usize,
    shift_left: u8,
) -> i32 {
    if src.is_null() || dst.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if count == 0 || count > YAS_DC_DEMURA_MAX_ELEMS {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if shift_left > 8 {
        return YAS_DC_ERR_BAD_RANGE;
    }
    if ranges_overlap(src, dst as *const u8, count.saturating_mul(2)) {
        return YAS_DC_ERR_OVERLAP;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_demura_unpack_u8_to_u16(src, dst, count, shift_left);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..count {
            unsafe {
                *dst.add(i) = (*src.add(i) as u16) << shift_left;
            }
        }
    }

    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_demura_apply_gain_f32(
    plane: *const f32,
    gain: *const f32,
    headroom_ratio: f32,
    min_val: f32,
    max_val: f32,
    count: usize,
    out_plane: *mut f32,
) -> i32 {
    if plane.is_null() || gain.is_null() || out_plane.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if count == 0 || count > YAS_DC_DEMURA_MAX_ELEMS {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if !headroom_ratio.is_finite()
        || !min_val.is_finite()
        || !max_val.is_finite()
        || min_val > max_val
    {
        return YAS_DC_ERR_BAD_RANGE;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_demura_apply_gain_f32(plane, gain, headroom_ratio, min_val, max_val, count, out_plane);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..count {
            unsafe {
                let v = (*plane.add(i)) * (*gain.add(i)) * headroom_ratio;
                *out_plane.add(i) = clamp_f32(v, min_val, max_val, min_val);
            }
        }
    }

    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_demura_fnv1a_u32(data: *const u8, len: usize) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    if data.is_null() || len == 0 {
        return hash;
    }
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    for &b in bytes {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_demura_crc32(data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return 0;
    }
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc = CRC32_NIBBLE_LUT[((crc ^ (b as u32)) & 0x0F) as usize] ^ (crc >> 4);
        crc = CRC32_NIBBLE_LUT[((crc ^ ((b as u32) >> 4)) & 0x0F) as usize] ^ (crc >> 4);
    }
    !crc
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_demura_verify_integrity(
    data: *const u8,
    len: usize,
    expected_fnv1a: u32,
    expected_crc32: u32,
) -> i32 {
    if len > 0 && data.is_null() {
        return YAS_DC_ERR_NULL;
    }
    let fnv = yas_dc_demura_fnv1a_u32(data, len);
    if fnv != expected_fnv1a {
        return YAS_DC_ERR_BAD_CHECKSUM;
    }
    let crc = yas_dc_demura_crc32(data, len);
    if crc != expected_crc32 {
        return YAS_DC_ERR_BAD_CHECKSUM;
    }
    YAS_DC_OK
}

// ---------------------------------------------------------------------------
// 3. QDCM 1D/3D LUT Clamp/Interp & f64x2 PCC 3x3 (`libqdcm-algo`)
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_qdcm_lut1d_clamp_f32(
    src: *const f32,
    dst: *mut f32,
    count: usize,
    min_val: f32,
    max_val: f32,
    fallback_val: f32,
) -> i32 {
    if src.is_null() || dst.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if count == 0 || count > YAS_DC_QDCM_MAX_LUT1D_ELEMS {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if !min_val.is_finite() || !max_val.is_finite() || min_val > max_val {
        return YAS_DC_ERR_BAD_RANGE;
    }
    let fb = clamp_f32(fallback_val, min_val, max_val, min_val);

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_clamp_slice_f32(src, dst, count, min_val, max_val, fb);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..count {
            unsafe {
                *dst.add(i) = clamp_f32(*src.add(i), min_val, max_val, fb);
            }
        }
    }

    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_qdcm_lut1d_interp_f32(
    lut_a: *const f32,
    lut_b: *const f32,
    t: f32,
    min_val: f32,
    max_val: f32,
    count: usize,
    out_lut: *mut f32,
) -> i32 {
    if lut_a.is_null() || lut_b.is_null() || out_lut.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if count == 0 || count > YAS_DC_QDCM_MAX_LUT1D_ELEMS {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if !t.is_finite() || !min_val.is_finite() || !max_val.is_finite() || min_val > max_val {
        return YAS_DC_ERR_BAD_RANGE;
    }
    let tc = clamp_f32(t, 0.0, 1.0, 0.0);

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_interp_slice_f32(lut_a, lut_b, tc, min_val, max_val, count, out_lut);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..count {
            unsafe {
                let a = *lut_a.add(i);
                let b = *lut_b.add(i);
                *out_lut.add(i) = clamp_f32(a + tc * (b - a), min_val, max_val, min_val);
            }
        }
    }

    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_qdcm_lut3d_interp_rgb_f32(
    lut_a: *const f32,
    lut_b: *const f32,
    t: f32,
    min_val: f32,
    max_val: f32,
    num_entries: usize,
    out_lut: *mut f32,
) -> i32 {
    if lut_a.is_null() || lut_b.is_null() || out_lut.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if num_entries == 0 || num_entries > YAS_DC_QDCM_MAX_LUT3D_ENTRIES {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if !t.is_finite() || !min_val.is_finite() || !max_val.is_finite() || min_val > max_val {
        return YAS_DC_ERR_BAD_RANGE;
    }
    let count = num_entries * 3;
    let tc = clamp_f32(t, 0.0, 1.0, 0.0);

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_interp_slice_f32(lut_a, lut_b, tc, min_val, max_val, count, out_lut);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..count {
            unsafe {
                let a = *lut_a.add(i);
                let b = *lut_b.add(i);
                *out_lut.add(i) = clamp_f32(a + tc * (b - a), min_val, max_val, min_val);
            }
        }
    }

    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_qdcm_pcc_mul3x3_f64(
    lhs: *const YasDcMat3x3F64,
    rhs: *const YasDcMat3x3F64,
    min_val: f64,
    max_val: f64,
    out: *mut YasDcMat3x3F64,
) -> i32 {
    if lhs.is_null() || rhs.is_null() || out.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if !min_val.is_finite() || !max_val.is_finite() || min_val > max_val {
        return YAS_DC_ERR_BAD_RANGE;
    }

    let a = unsafe { (*lhs).m };
    let b = unsafe { (*rhs).m };
    let mut res = [0.0f64; 9];

    #[cfg(target_arch = "aarch64")]
    let all_finite = unsafe { neon_pcc_mul3x3_f64(&a, &b, &mut res, min_val, max_val) };

    #[cfg(not(target_arch = "aarch64"))]
    let all_finite = {
        let mut fin = true;
        for r in 0..3 {
            for c in 0..3 {
                let v = a[r * 3] * b[c] + a[r * 3 + 1] * b[3 + c] + a[r * 3 + 2] * b[6 + c];
                if !v.is_finite() {
                    fin = false;
                }
                res[r * 3 + c] = clamp_f64(v, min_val, max_val, 0.0);
            }
        }
        fin
    };

    unsafe {
        (*out).m = res;
    }
    if all_finite {
        YAS_DC_OK
    } else {
        YAS_DC_ERR_NON_FINITE
    }
}

// ---------------------------------------------------------------------------
// 4. `qdcmss` Packet Header Validation & 64B Aligned Copy/Zero
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_pkt_validate_header(
    hdr: *const YasDcPktHeader,
    payload: *const u8,
) -> i32 {
    if hdr.is_null() {
        return YAS_DC_ERR_NULL;
    }
    let h = unsafe { *hdr };
    if h.magic != YAS_DC_PKT_HEADER_MAGIC {
        return YAS_DC_ERR_BAD_MAGIC;
    }
    if h.version == 0 || h.version > 2 {
        return YAS_DC_ERR_BAD_VERSION;
    }
    if h.display_id >= YAS_DC_MAX_DISPLAYS {
        return YAS_DC_ERR_BAD_ID;
    }
    if h.payload_len > YAS_DC_PKT_MAX_PAYLOAD_BYTES {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if h.payload_len > 0 {
        if payload.is_null() {
            return YAS_DC_ERR_NULL;
        }
        let actual = yas_dc_demura_fnv1a_u32(payload, h.payload_len as usize);
        if actual != h.checksum_fnv1a {
            return YAS_DC_ERR_BAD_CHECKSUM;
        }
    }
    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_pkt_zero_64_aligned(dst: *mut u8, len: usize) -> i32 {
    if dst.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if len == 0 || (len % YAS_DC_PKT_ALIGN_BYTES) != 0 {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if ((dst as usize) % YAS_DC_PKT_ALIGN_BYTES) != 0 {
        return YAS_DC_ERR_BAD_ALIGN;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_zero_64_aligned(dst, len);
    }

    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::write_bytes(dst, 0u8, len);
    }

    YAS_DC_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dc_pkt_copy_64_aligned(
    dst: *mut u8,
    src: *const u8,
    len: usize,
) -> i32 {
    if dst.is_null() || src.is_null() {
        return YAS_DC_ERR_NULL;
    }
    if len == 0 || (len % YAS_DC_PKT_ALIGN_BYTES) != 0 {
        return YAS_DC_ERR_BAD_SIZE;
    }
    if ((dst as usize) % YAS_DC_PKT_ALIGN_BYTES) != 0
        || ((src as usize) % YAS_DC_PKT_ALIGN_BYTES) != 0
    {
        return YAS_DC_ERR_BAD_ALIGN;
    }
    if ranges_overlap(dst as *const u8, src, len) {
        return YAS_DC_ERR_OVERLAP;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon_copy_64_aligned(dst, src, len);
    }

    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, len);
    }

    YAS_DC_OK
}
