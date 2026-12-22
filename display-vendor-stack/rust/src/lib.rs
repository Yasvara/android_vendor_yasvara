// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Zero-allocation `#![no_std]` ARMv9.2-A (Cortex-A720 + X4, strictly NO SVE/SVE2)
// hot-path validation, math, counter, and log ring crate for display-vendor-stack.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::{
    float32x4x2_t, vandq_u32, vbicq_u32, vceqq_f32, vceqq_u32, vcgeq_f32, vdupq_n_f32,
    vdupq_n_u32, vdupq_n_u8, vextq_f32, vgetq_lane_f32, vld1q_u8, vld2q_f32, vminvq_u32,
    vreinterpretq_u32_f32, vst1q_u8,
};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// ABI Constants (mirroring rust/include/yasvara_display_vendor_rs.h)
// ---------------------------------------------------------------------------
pub const YAS_DV_SOC_SM8735: u32 = 0x8735;
pub const YAS_DV_MAX_DISPLAYS: u32 = 4;
pub const YAS_DV_MAX_LUT_POINTS: usize = 256;
pub const YAS_DV_MAX_QOS_BW_MBPS: u32 = 102_400;
pub const YAS_DV_MAX_QOS_PERF_LEVEL: u32 = 15;
pub const YAS_DV_CCT_MIN_K: f32 = 1000.0;
pub const YAS_DV_CCT_MAX_K: f32 = 15000.0;
pub const YAS_DV_CCT_DEFAULT_K: f32 = 6500.0;
pub const YAS_DV_QDCM_HEADER_MAGIC: u32 = 0x4D43_4451;
pub const YAS_DV_QDCM_MAX_PAYLOAD_BYTES: u32 = 262_144;
pub const YAS_DV_VNDAPI_HEADER_MAGIC: u32 = 0x5644_5359;
pub const YAS_DV_COUNTER_SLOTS: usize = 32;
pub const YAS_DV_LOG_ENTRY_BYTES: usize = 64;
pub const YAS_DV_LOG_RING_CAP: usize = 32;
const YAS_DV_LOG_RING_MASK: u32 = (YAS_DV_LOG_RING_CAP as u32) - 1;

pub const YAS_DV_OK: i32 = 0;
pub const YAS_DV_ERR_NULL: i32 = -1;
pub const YAS_DV_ERR_BAD_SIZE: i32 = -2;
pub const YAS_DV_ERR_BAD_VALUE: i32 = -3;
pub const YAS_DV_ERR_BAD_RANGE: i32 = -4;
pub const YAS_DV_ERR_BAD_ID: i32 = -5;
pub const YAS_DV_ERR_BAD_MAGIC: i32 = -6;
pub const YAS_DV_ERR_BAD_VERSION: i32 = -7;
pub const YAS_DV_ERR_OVERFLOW: i32 = -8;
pub const YAS_DV_ERR_UNSUPPORTED: i32 = -9;
pub const YAS_DV_ERR_NON_MONOTONIC: i32 = -10;
pub const YAS_DV_ERR_RING_FULL: i32 = -11;
pub const YAS_DV_ERR_RING_EMPTY: i32 = -12;
pub const YAS_DV_ERR_NON_FINITE: i32 = -13;

pub const YAS_DV_FEAT_VALID_MASK: u32 = (1u32 << 12) - 1;

pub const YAS_DV_QOS_FLAG_NONE: u32 = 0;
pub const YAS_DV_QOS_FLAG_CLAMPED_MIN: u32 = 1 << 0;
pub const YAS_DV_QOS_FLAG_CLAMPED_MAX: u32 = 1 << 1;
pub const YAS_DV_QOS_FLAG_SATURATED: u32 = 1 << 2;

// ---------------------------------------------------------------------------
// C-ABI POD Structs
// ---------------------------------------------------------------------------
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasDvQosInput {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bpp_x100: u32,
    pub overhead_pct: u32,
    pub active_layers: u32,
    pub min_bw_mbps: u32,
    pub max_bw_mbps: u32,
    pub max_perf_level: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasDvQosResult {
    pub est_bw_mbps: u64,
    pub clamped_bw_mbps: u32,
    pub perf_level: u32,
    pub tier: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasDvSkuInfo {
    pub soc_id: u32,
    pub sku_id: u32,
    pub panel_id: u32,
    pub max_refresh_hz: u32,
    pub min_refresh_hz: u32,
    pub raw_feature_mask: u32,
    pub decoded_features: u32,
    pub valid: u8,
    pub reserved: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasDvVndApiHeader {
    pub magic: u32,
    pub version: u32,
    pub display_id: u32,
    pub opcode: u32,
    pub payload_len: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasDvLutPoint {
    pub x: f32,
    pub y: f32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasDvColorRgb {
    pub r: f32,
    pub g: f32,
    pub b: f32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasDvMat3x3 {
    pub m: [f32; 9],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasDvColorState {
    pub cct_k: f32,
    pub strength: f32,
    pub gamut_id: u32,
    pub mode_id: u32,
    pub enabled: u8,
    pub reserved: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasDvQdcmHeader {
    pub magic: u32,
    pub version: u32,
    pub display_id: u32,
    pub mode_id: u32,
    pub payload_len: u32,
    pub flags: u32,
    pub checksum: u32,
}

#[repr(C)]
pub struct YasDvCounterBank {
    pub slots: [AtomicU64; YAS_DV_COUNTER_SLOTS],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct YasDvLogEntry {
    pub timestamp_ns: u64,
    pub tag_id: u32,
    pub level: u16,
    pub len: u16,
    pub data: [u8; YAS_DV_LOG_ENTRY_BYTES],
}

#[repr(C)]
pub struct YasDvLogRing {
    pub write_idx: AtomicU32,
    pub read_idx: AtomicU32,
    pub dropped: AtomicU32,
    pub reserved: u32,
    pub entries: [YasDvLogEntry; YAS_DV_LOG_RING_CAP],
}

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
fn approx_ln(x: f32) -> f32 {
    // Fast IEEE-754 bit-level natural logarithm approximation (no_std, zero libm dependency).
    if !(x.is_finite() && x > 0.0) {
        return 0.0;
    }
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xFF) as i32 - 127;
    let mant = f32::from_bits((bits & 0x007F_FFFF) | 0x3F80_0000);
    let y = (mant - 1.0) / (mant + 1.0);
    let y2 = y * y;
    let ln_m = 2.0 * y * (1.0 + y2 * (0.33333334 + y2 * (0.2 + y2 * 0.14285715)));
    ln_m + (exp as f32) * core::f32::consts::LN_2
}

#[inline(always)]
fn approx_exp(x: f32) -> f32 {
    let xc = clamp_f32(x, -20.0, 20.0, 0.0);
    let k_f = xc * core::f32::consts::LOG2_E;
    let k = if k_f >= 0.0 {
        (k_f + 0.5) as i32
    } else {
        (k_f - 0.5) as i32
    };
    let r = xc - (k as f32) * core::f32::consts::LN_2;
    let poly = 1.0 + r * (1.0 + r * (0.5 + r * (0.16666667 + r * 0.041666668)));
    let scale = f32::from_bits(((k + 127).clamp(1, 254) as u32) << 23);
    poly * scale
}

#[inline(always)]
fn approx_pow(base: f32, exp: f32) -> f32 {
    if !(base.is_finite() && base > 0.0 && exp.is_finite()) {
        return 0.0;
    }
    approx_exp(exp * approx_ln(base))
}

// ---------------------------------------------------------------------------
// Handwritten AArch64 NEON Helpers (strictly NO SVE/SVE2)
// ---------------------------------------------------------------------------
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_lut_validate_monotonic(points: *const YasDvLutPoint, count: usize) -> i32 {
    let mut i = 0usize;
    let mut prev_x = f32::NEG_INFINITY;
    let exp_mask = vdupq_n_u32(0x7F80_0000);

    while i + 4 <= count {
        // SAFETY: `i + 4 <= count`, so 4 points (8 `f32`s = 32 bytes) are in bounds.
        let pair: float32x4x2_t = unsafe { vld2q_f32(points.add(i) as *const f32) };
        let xs = pair.0;
        let ys = pair.1;

        // Finiteness check: reject NaN (vceqq_f32) and +-Inf (exponent == 0xFF).
        let x_not_nan = vceqq_f32(xs, xs);
        let y_not_nan = vceqq_f32(ys, ys);
        let x_non_finite = vceqq_u32(vandq_u32(vreinterpretq_u32_f32(xs), exp_mask), exp_mask);
        let y_non_finite = vceqq_u32(vandq_u32(vreinterpretq_u32_f32(ys), exp_mask), exp_mask);
        let x_finite = vbicq_u32(x_not_nan, x_non_finite);
        let y_finite = vbicq_u32(y_not_nan, y_non_finite);
        let finite_ok = vandq_u32(x_finite, y_finite);

        let prev_vec = vextq_f32::<3>(vdupq_n_f32(prev_x), xs);
        let mono_ok = vcgeq_f32(xs, prev_vec);

        let finite_min = vminvq_u32(finite_ok);
        let mono_min = vminvq_u32(mono_ok);
        let last_x = vgetq_lane_f32::<3>(xs);

        if finite_min == 0 {
            return YAS_DV_ERR_NON_FINITE;
        }
        if mono_min == 0 {
            return YAS_DV_ERR_NON_MONOTONIC;
        }

        prev_x = last_x;
        i += 4;
    }

    // Scalar tail for remaining 0..3 points.
    while i < count {
        // SAFETY: `i < count`.
        let p = unsafe { &*points.add(i) };
        if !p.x.is_finite() || !p.y.is_finite() {
            return YAS_DV_ERR_NON_FINITE;
        }
        if p.x < prev_x {
            return YAS_DV_ERR_NON_MONOTONIC;
        }
        prev_x = p.x;
        i += 1;
    }

    YAS_DV_OK
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_zero_64(dst: *mut u8) {
    // SAFETY: Caller guarantees `dst` is valid for writes of 64 bytes.
    unsafe {
        let zero = vdupq_n_u8(0);
        vst1q_u8(dst, zero);
        vst1q_u8(dst.add(16), zero);
        vst1q_u8(dst.add(32), zero);
        vst1q_u8(dst.add(48), zero);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_copy_bytes(dst: *mut u8, src: *const u8, len: usize) {
    let mut offset = 0usize;
    while offset + 16 <= len {
        // SAFETY: Caller guarantees `src` is valid for reads of `len` bytes,
        // `dst` is valid for writes of `len` bytes, and regions do not overlap.
        unsafe {
            let chunk = vld1q_u8(src.add(offset));
            vst1q_u8(dst.add(offset), chunk);
        }
        offset += 16;
    }
    while offset < len {
        // SAFETY: `offset < len`.
        unsafe {
            *dst.add(offset) = *src.add(offset);
        }
        offset += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_zero_counter_slots_aligned(dst: *mut u8) {
    const TOTAL_BYTES: usize = YAS_DV_COUNTER_SLOTS * core::mem::size_of::<AtomicU64>();
    // SAFETY: Caller guarantees `dst` is 16-byte aligned and valid for exclusive
    // writes of `TOTAL_BYTES` (256 bytes = 32 x u64). On AArch64, 16-byte aligned
    // NEON zero stores preserve per-8-byte single-copy atomicity for `u64` slots.
    unsafe {
        let zero = vdupq_n_u8(0);
        let mut offset = 0usize;
        while offset < TOTAL_BYTES {
            vst1q_u8(dst.add(offset), zero);
            vst1q_u8(dst.add(offset + 16), zero);
            vst1q_u8(dst.add(offset + 32), zero);
            vst1q_u8(dst.add(offset + 48), zero);
            offset += 64;
        }
    }
    core::sync::atomic::compiler_fence(Ordering::Release);
}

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
    // SAFETY: Caller ensures AArch64 NEON is available (baseline on aarch64).
    unsafe {
        let not_nan = vceqq_f32(v, v);
        let not_inf = vcltq_f32(vabsq_f32(v), vdupq_n_f32(f32::INFINITY));
        let is_finite = vandq_u32(not_nan, not_inf);
        let clamped = vminnmq_f32(vmaxnmq_f32(v, lo), hi);
        vbslq_f32(is_finite, clamped, fallback)
    }
}

// ---------------------------------------------------------------------------
// 1. QoS Bandwidth & Perf Level (`libdisplayqos`)
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_qos_clamp_perf_level(
    bw_mbps: u32,
    min_bw_mbps: u32,
    max_bw_mbps: u32,
    max_perf_level: u32,
) -> u32 {
    let cap_level = max_perf_level.min(YAS_DV_MAX_QOS_PERF_LEVEL);
    if cap_level == 0 || max_bw_mbps <= min_bw_mbps {
        return 0;
    }
    if bw_mbps <= min_bw_mbps {
        return 0;
    }
    if bw_mbps >= max_bw_mbps {
        return cap_level;
    }
    let span = (max_bw_mbps - min_bw_mbps) as u64;
    let rel = (bw_mbps - min_bw_mbps) as u64;
    let scaled = (rel.saturating_mul(cap_level as u64) + (span / 2)) / span;
    (scaled as u32).min(cap_level)
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_qos_compute_and_clamp(
    input: *const YasDvQosInput,
    out_result: *mut YasDvQosResult,
) -> i32 {
    if input.is_null() || out_result.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // SAFETY: Caller guarantees non-null valid pointers for the duration of this FFI call.
    let inp = unsafe { &*input };
    if inp.width == 0 || inp.height == 0 || inp.fps == 0 || inp.bpp_x100 == 0 || inp.active_layers == 0
    {
        return YAS_DV_ERR_BAD_VALUE;
    }
    if inp.min_bw_mbps > inp.max_bw_mbps {
        return YAS_DV_ERR_BAD_RANGE;
    }

    let pixels = (inp.width as u128)
        .saturating_mul(inp.height as u128)
        .saturating_mul(inp.fps as u128)
        .saturating_mul(inp.active_layers as u128);
    let bytes_per_sec = pixels.saturating_mul(inp.bpp_x100 as u128) / 800u128;
    let overhead_num = 100u128.saturating_add(inp.overhead_pct.min(400) as u128);
    let est_mbps_u128 = (bytes_per_sec.saturating_mul(overhead_num) / 100u128) / 1_000_000u128;

    let mut flags = YAS_DV_QOS_FLAG_NONE;
    let est_bw_mbps = if est_mbps_u128 > (YAS_DV_MAX_QOS_BW_MBPS as u128) {
        flags |= YAS_DV_QOS_FLAG_SATURATED;
        YAS_DV_MAX_QOS_BW_MBPS as u64
    } else {
        est_mbps_u128 as u64
    };

    let hi = inp.max_bw_mbps.min(YAS_DV_MAX_QOS_BW_MBPS);
    let lo = inp.min_bw_mbps.min(hi);
    let mut clamped = est_bw_mbps.min(YAS_DV_MAX_QOS_BW_MBPS as u64) as u32;
    if clamped < lo {
        clamped = lo;
        flags |= YAS_DV_QOS_FLAG_CLAMPED_MIN;
    } else if clamped > hi {
        clamped = hi;
        flags |= YAS_DV_QOS_FLAG_CLAMPED_MAX;
    }

    let perf_level = yas_dv_qos_clamp_perf_level(clamped, lo, hi, inp.max_perf_level);
    let tier = match clamped {
        0..=1500 => 0,
        1501..=4000 => 1,
        4001..=8500 => 2,
        _ => 3,
    };

    // SAFETY: out_result verified non-null above.
    unsafe {
        *out_result = YasDvQosResult {
            est_bw_mbps,
            clamped_bw_mbps: clamped,
            perf_level,
            tier,
            flags,
        };
    }
    YAS_DV_OK
}

// ---------------------------------------------------------------------------
// 2. Display SKU Decoding (`libdisplayskuutils`)
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_sku_decode_features(
    soc_id: u32,
    sku_id: u32,
    panel_id: u32,
    raw_feature_mask: u32,
    max_refresh_hz: u32,
    min_refresh_hz: u32,
    out_info: *mut YasDvSkuInfo,
) -> i32 {
    if out_info.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if max_refresh_hz == 0 || min_refresh_hz == 0 || min_refresh_hz > max_refresh_hz {
        return YAS_DV_ERR_BAD_RANGE;
    }
    let decoded = raw_feature_mask & YAS_DV_FEAT_VALID_MASK;
    // SAFETY: out_info verified non-null.
    unsafe {
        *out_info = YasDvSkuInfo {
            soc_id,
            sku_id,
            panel_id,
            max_refresh_hz,
            min_refresh_hz,
            raw_feature_mask,
            decoded_features: decoded,
            valid: 1,
            reserved: [0; 3],
        };
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_sku_is_feature_enabled(
    info: *const YasDvSkuInfo,
    feature_bit: u32,
) -> bool {
    if info.is_null() || feature_bit == 0 {
        return false;
    }
    // SAFETY: info verified non-null.
    let s = unsafe { &*info };
    s.valid != 0 && (s.decoded_features & feature_bit) == feature_bit
}

// ---------------------------------------------------------------------------
// 3. Vendor API Header Validation (`libsdm-disp-vndapis`)
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_vndapi_validate_header(
    hdr: *const YasDvVndApiHeader,
    expected_version: u32,
    max_opcode: u32,
    max_payload_len: u32,
) -> i32 {
    if hdr.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // SAFETY: hdr verified non-null.
    let h = unsafe { &*hdr };
    if h.magic != YAS_DV_VNDAPI_HEADER_MAGIC {
        return YAS_DV_ERR_BAD_MAGIC;
    }
    if h.version != expected_version {
        return YAS_DV_ERR_BAD_VERSION;
    }
    if h.display_id >= YAS_DV_MAX_DISPLAYS {
        return YAS_DV_ERR_BAD_ID;
    }
    if h.opcode > max_opcode {
        return YAS_DV_ERR_UNSUPPORTED;
    }
    if h.payload_len > max_payload_len {
        return YAS_DV_ERR_BAD_SIZE;
    }
    YAS_DV_OK
}

// ---------------------------------------------------------------------------
// 4. Brightness-Aware LUT Validation & Interpolation
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_lut_validate_monotonic(
    points: *const YasDvLutPoint,
    count: usize,
) -> i32 {
    if points.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if count == 0 || count > YAS_DV_MAX_LUT_POINTS {
        return YAS_DV_ERR_BAD_SIZE;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: points verified non-null and count bounded.
        unsafe { neon_lut_validate_monotonic(points, count) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // SAFETY: points verified non-null and count bounded.
        let slice = unsafe { core::slice::from_raw_parts(points, count) };
        let mut prev_x = f32::NEG_INFINITY;
        for p in slice {
            if !p.x.is_finite() || !p.y.is_finite() {
                return YAS_DV_ERR_NON_FINITE;
            }
            if p.x < prev_x {
                return YAS_DV_ERR_NON_MONOTONIC;
            }
            prev_x = p.x;
        }
        YAS_DV_OK
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_lut_interp_f32(
    points: *const YasDvLutPoint,
    count: usize,
    x: f32,
    fallback_y: f32,
    out_y: *mut f32,
) -> i32 {
    if points.is_null() || out_y.is_null() {
        return YAS_DV_ERR_NULL;
    }
    let fb = if fallback_y.is_finite() { fallback_y } else { 0.0 };
    if !x.is_finite() {
        // SAFETY: out_y verified non-null.
        unsafe { *out_y = fb };
        return YAS_DV_ERR_NON_FINITE;
    }
    let vrc = yas_dv_lut_validate_monotonic(points, count);
    if vrc != YAS_DV_OK {
        // SAFETY: out_y verified non-null.
        unsafe { *out_y = fb };
        return vrc;
    }
    // SAFETY: points verified valid above.
    let slice = unsafe { core::slice::from_raw_parts(points, count) };
    let result = if x <= slice[0].x {
        slice[0].y
    } else if x >= slice[count - 1].x {
        slice[count - 1].y
    } else {
        let mut lo = 0usize;
        let mut hi = count - 1;
        while lo + 1 < hi {
            let mid = lo + ((hi - lo) >> 1);
            if slice[mid].x <= x {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let dx = slice[hi].x - slice[lo].x;
        if dx <= 0.0 || !dx.is_finite() {
            slice[lo].y
        } else {
            let t = clamp_f32((x - slice[lo].x) / dx, 0.0, 1.0, 0.0);
            slice[lo].y + t * (slice[hi].y - slice[lo].y)
        }
    };
    // SAFETY: out_y verified non-null.
    unsafe { *out_y = if result.is_finite() { result } else { fb } };
    YAS_DV_OK
}

// ---------------------------------------------------------------------------
// 5. Color Temp & 3x3 Color Matrix (`libcolortempmode`, `libsdm-colormgr-algo`)
//    Handwritten AArch64 NEON (strictly NO SVE/SVE2) + scalar fallback
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_cct_clamp_f32(cct_k: f32, min_k: f32, max_k: f32) -> f32 {
    let lo = clamp_f32(min_k, YAS_DV_CCT_MIN_K, YAS_DV_CCT_MAX_K, YAS_DV_CCT_MIN_K);
    let hi = clamp_f32(max_k, lo, YAS_DV_CCT_MAX_K, YAS_DV_CCT_MAX_K);
    clamp_f32(cct_k, lo, hi, YAS_DV_CCT_DEFAULT_K)
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_cct_to_rgb_gains(
    cct_k: f32,
    strength: f32,
    out_gains: *mut YasDvColorRgb,
) -> i32 {
    if out_gains.is_null() {
        return YAS_DV_ERR_NULL;
    }
    let k = yas_dv_cct_clamp_f32(cct_k, YAS_DV_CCT_MIN_K, YAS_DV_CCT_MAX_K);
    let s = clamp_f32(strength, 0.0, 1.0, 0.0);
    let temp = k / 100.0;

    let raw_r = if temp <= 66.0 {
        1.0
    } else {
        clamp_f32((329.69873 * approx_pow(temp - 60.0, -0.13320476)) / 255.0, 0.0, 1.0, 1.0)
    };
    let raw_g = if temp <= 66.0 {
        clamp_f32((99.4708 * approx_ln(temp) - 161.11957) / 255.0, 0.0, 1.0, 1.0)
    } else {
        clamp_f32((288.12216 * approx_pow(temp - 60.0, -0.075514846)) / 255.0, 0.0, 1.0, 1.0)
    };
    let raw_b = if temp >= 66.0 {
        1.0
    } else if temp <= 19.0 {
        0.0
    } else {
        clamp_f32((138.51773 * approx_ln(temp - 10.0) - 305.0448) / 255.0, 0.0, 1.0, 1.0)
    };

    #[cfg(target_arch = "aarch64")]
    let gains = {
        use core::arch::aarch64::{
            vdupq_n_f32, vfmaq_f32, vgetq_lane_f32, vld1q_f32, vsubq_f32,
        };
        let raw_arr = [raw_r, raw_g, raw_b, 1.0];
        // SAFETY: raw_arr has 4 valid f32 elements; NEON is baseline on aarch64.
        unsafe {
            let one_v = vdupq_n_f32(1.0);
            let zero_v = vdupq_n_f32(0.0);
            let s_v = vdupq_n_f32(s);
            let raw_v = vld1q_f32(raw_arr.as_ptr());
            let blended = vfmaq_f32(one_v, s_v, vsubq_f32(raw_v, one_v));
            let clamped = neon_clamp_f32x4(blended, zero_v, one_v, one_v);
            YasDvColorRgb {
                r: vgetq_lane_f32::<0>(clamped),
                g: vgetq_lane_f32::<1>(clamped),
                b: vgetq_lane_f32::<2>(clamped),
            }
        }
    };

    #[cfg(not(target_arch = "aarch64"))]
    let gains = YasDvColorRgb {
        r: clamp_f32(1.0 + s * (raw_r - 1.0), 0.0, 1.0, 1.0),
        g: clamp_f32(1.0 + s * (raw_g - 1.0), 0.0, 1.0, 1.0),
        b: clamp_f32(1.0 + s * (raw_b - 1.0), 0.0, 1.0, 1.0),
    };

    // SAFETY: out_gains verified non-null.
    unsafe { *out_gains = gains };
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_mat3_identity(out_mat: *mut YasDvMat3x3) {
    if out_mat.is_null() {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{vdupq_n_f32, vsetq_lane_f32, vst1q_f32};
        // SAFETY: out_mat verified non-null and holds 9 contiguous f32 elements.
        unsafe {
            let ptr = (*out_mat).m.as_mut_ptr();
            let id_chunk = vsetq_lane_f32::<0>(1.0, vdupq_n_f32(0.0));
            vst1q_f32(ptr, id_chunk);
            vst1q_f32(ptr.add(4), id_chunk);
            ptr.add(8).write(1.0);
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        // SAFETY: out_mat verified non-null.
        unsafe {
            *out_mat = YasDvMat3x3 {
                m: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
            };
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_mat3_sanitize_and_clamp(
    in_mat: *const YasDvMat3x3,
    min_coeff: f32,
    max_coeff: f32,
    out_mat: *mut YasDvMat3x3,
) -> i32 {
    if in_mat.is_null() || out_mat.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if !min_coeff.is_finite() || !max_coeff.is_finite() || min_coeff > max_coeff {
        return YAS_DV_ERR_BAD_RANGE;
    }

    #[cfg(target_arch = "aarch64")]
    let had_non_finite = {
        use core::arch::aarch64::{
            vabsq_f32, vandq_u32, vbslq_f32, vceqq_f32, vcltq_f32, vdupq_n_f32, vld1q_f32,
            vmaxnmq_f32, vminnmq_f32, vminvq_u32, vsetq_lane_f32, vst1q_f32,
        };
        let diag_fb = clamp_f32(1.0, min_coeff, max_coeff, 0.0);
        // SAFETY: in_mat and out_mat verified non-null, each holding 9 contiguous f32 elements.
        // All 9 inputs are loaded into registers before any store, so aliasing is safe.
        unsafe {
            let src_ptr = (*in_mat).m.as_ptr();
            let dst_ptr = (*out_mat).m.as_mut_ptr();

            let v0 = vld1q_f32(src_ptr);
            let v1 = vld1q_f32(src_ptr.add(4));
            let v8 = src_ptr.add(8).read();

            let lo_v = vdupq_n_f32(min_coeff);
            let hi_v = vdupq_n_f32(max_coeff);
            let inf_v = vdupq_n_f32(f32::INFINITY);
            let fb_chunk = vsetq_lane_f32::<0>(diag_fb, vdupq_n_f32(0.0));

            let f0 = vandq_u32(vceqq_f32(v0, v0), vcltq_f32(vabsq_f32(v0), inf_v));
            let f1 = vandq_u32(vceqq_f32(v1, v1), vcltq_f32(vabsq_f32(v1), inf_v));

            let c0 = vminnmq_f32(vmaxnmq_f32(v0, lo_v), hi_v);
            let c1 = vminnmq_f32(vmaxnmq_f32(v1, lo_v), hi_v);

            let r0 = vbslq_f32(f0, c0, fb_chunk);
            let r1 = vbslq_f32(f1, c1, fb_chunk);

            let v8_finite = v8.is_finite();
            let r8 = if v8_finite {
                clamp_f32(v8, min_coeff, max_coeff, diag_fb)
            } else {
                diag_fb
            };

            vst1q_f32(dst_ptr, r0);
            vst1q_f32(dst_ptr.add(4), r1);
            dst_ptr.add(8).write(r8);

            vminvq_u32(vandq_u32(f0, f1)) == 0 || !v8_finite
        }
    };

    #[cfg(not(target_arch = "aarch64"))]
    let had_non_finite = {
        // SAFETY: pointers verified non-null.
        let src = unsafe { &*in_mat };
        let mut dst = YasDvMat3x3::default();
        let mut non_finite = false;
        for i in 0..9 {
            let v = src.m[i];
            if !v.is_finite() {
                non_finite = true;
                dst.m[i] = if i % 4 == 0 {
                    clamp_f32(1.0, min_coeff, max_coeff, 0.0)
                } else {
                    0.0
                };
            } else {
                dst.m[i] = clamp_f32(v, min_coeff, max_coeff, 0.0);
            }
        }
        // SAFETY: out_mat verified non-null.
        unsafe { *out_mat = dst };
        non_finite
    };

    if had_non_finite {
        YAS_DV_ERR_NON_FINITE
    } else {
        YAS_DV_OK
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_mat3_mul(
    lhs: *const YasDvMat3x3,
    rhs: *const YasDvMat3x3,
    min_coeff: f32,
    max_coeff: f32,
    out_mat: *mut YasDvMat3x3,
) -> i32 {
    if lhs.is_null() || rhs.is_null() || out_mat.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if !min_coeff.is_finite() || !max_coeff.is_finite() || min_coeff > max_coeff {
        return YAS_DV_ERR_BAD_RANGE;
    }

    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{
            vcombine_f32, vdup_n_f32, vdupq_n_f32, vfmaq_f32, vget_low_f32, vgetq_lane_f32,
            vld1_f32, vld1q_f32, vmulq_f32, vset_lane_f32, vsetq_lane_f32, vst1_f32,
        };
        // SAFETY: lhs, rhs, out_mat verified non-null, each holding 9 contiguous f32 elements.
        // All loads and computations complete before storing, so aliasing out_mat is safe.
        unsafe {
            let a = &(*lhs).m;
            let b_ptr = (*rhs).m.as_ptr();
            let out_ptr = (*out_mat).m.as_mut_ptr();

            let lo_v = vdupq_n_f32(min_coeff);
            let hi_v = vdupq_n_f32(max_coeff);
            let zero_v = vdupq_n_f32(0.0);

            let b0 = vsetq_lane_f32::<3>(0.0, vld1q_f32(b_ptr));
            let b1 = vsetq_lane_f32::<3>(0.0, vld1q_f32(b_ptr.add(3)));
            let b2 = vcombine_f32(
                vld1_f32(b_ptr.add(6)),
                vset_lane_f32::<0>(b_ptr.add(8).read(), vdup_n_f32(0.0)),
            );

            let mut acc0 = vmulq_f32(vdupq_n_f32(a[0]), b0);
            acc0 = vfmaq_f32(acc0, vdupq_n_f32(a[1]), b1);
            acc0 = vfmaq_f32(acc0, vdupq_n_f32(a[2]), b2);
            let r0 = neon_clamp_f32x4(acc0, lo_v, hi_v, zero_v);

            let mut acc1 = vmulq_f32(vdupq_n_f32(a[3]), b0);
            acc1 = vfmaq_f32(acc1, vdupq_n_f32(a[4]), b1);
            acc1 = vfmaq_f32(acc1, vdupq_n_f32(a[5]), b2);
            let r1 = neon_clamp_f32x4(acc1, lo_v, hi_v, zero_v);

            let mut acc2 = vmulq_f32(vdupq_n_f32(a[6]), b0);
            acc2 = vfmaq_f32(acc2, vdupq_n_f32(a[7]), b1);
            acc2 = vfmaq_f32(acc2, vdupq_n_f32(a[8]), b2);
            let r2 = neon_clamp_f32x4(acc2, lo_v, hi_v, zero_v);

            vst1_f32(out_ptr, vget_low_f32(r0));
            out_ptr.add(2).write(vgetq_lane_f32::<2>(r0));

            vst1_f32(out_ptr.add(3), vget_low_f32(r1));
            out_ptr.add(5).write(vgetq_lane_f32::<2>(r1));

            vst1_f32(out_ptr.add(6), vget_low_f32(r2));
            out_ptr.add(8).write(vgetq_lane_f32::<2>(r2));
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        // SAFETY: pointers verified non-null.
        let a = unsafe { &(*lhs).m };
        let b = unsafe { &(*rhs).m };
        let mut out = [0.0f32; 9];
        for r in 0..3 {
            for c in 0..3 {
                let sum = a[r * 3] * b[c] + a[r * 3 + 1] * b[3 + c] + a[r * 3 + 2] * b[6 + c];
                out[r * 3 + c] = clamp_f32(sum, min_coeff, max_coeff, 0.0);
            }
        }
        // SAFETY: out_mat verified non-null.
        unsafe { *out_mat = YasDvMat3x3 { m: out } };
    }

    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_mat3_apply_rgb(
    mat: *const YasDvMat3x3,
    in_rgb: *const YasDvColorRgb,
    min_val: f32,
    max_val: f32,
    out_rgb: *mut YasDvColorRgb,
) -> i32 {
    if mat.is_null() || in_rgb.is_null() || out_rgb.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if !min_val.is_finite() || !max_val.is_finite() || min_val > max_val {
        return YAS_DV_ERR_BAD_RANGE;
    }

    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{
            vdupq_n_f32, vfmaq_f32, vgetq_lane_f32, vld1q_f32, vmulq_f32,
        };
        // SAFETY: pointers verified non-null; mat has 9 contiguous f32 elements.
        let out = unsafe {
            let m = &(*mat).m;
            let c = &*in_rgb;

            let col0_arr = [m[0], m[3], m[6], 0.0];
            let col1_arr = [m[1], m[4], m[7], 0.0];
            let col2_arr = [m[2], m[5], m[8], 0.0];

            let col0 = vld1q_f32(col0_arr.as_ptr());
            let col1 = vld1q_f32(col1_arr.as_ptr());
            let col2 = vld1q_f32(col2_arr.as_ptr());

            let mut acc = vmulq_f32(col0, vdupq_n_f32(c.r));
            acc = vfmaq_f32(acc, col1, vdupq_n_f32(c.g));
            acc = vfmaq_f32(acc, col2, vdupq_n_f32(c.b));

            let clamped = neon_clamp_f32x4(
                acc,
                vdupq_n_f32(min_val),
                vdupq_n_f32(max_val),
                vdupq_n_f32(0.0),
            );
            YasDvColorRgb {
                r: vgetq_lane_f32::<0>(clamped),
                g: vgetq_lane_f32::<1>(clamped),
                b: vgetq_lane_f32::<2>(clamped),
            }
        };
        // SAFETY: out_rgb verified non-null.
        unsafe { *out_rgb = out };
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        // SAFETY: pointers verified non-null.
        let m = unsafe { &(*mat).m };
        let c = unsafe { &*in_rgb };
        let r = clamp_f32(m[0] * c.r + m[1] * c.g + m[2] * c.b, min_val, max_val, 0.0);
        let g = clamp_f32(m[3] * c.r + m[4] * c.g + m[5] * c.b, min_val, max_val, 0.0);
        let b = clamp_f32(m[6] * c.r + m[7] * c.g + m[8] * c.b, min_val, max_val, 0.0);
        // SAFETY: out_rgb verified non-null.
        unsafe { *out_rgb = YasDvColorRgb { r, g, b } };
    }

    YAS_DV_OK
}

// ---------------------------------------------------------------------------
// 6. QDCM & ColorManager Helpers
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_qdcm_fnv1a_u32(data: *const u8, len: usize) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    if data.is_null() || len == 0 {
        return hash;
    }
    // SAFETY: caller provides valid slice of length len.
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    for &b in bytes {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_qdcm_validate_mode_id(
    display_id: u32,
    mode_id: u32,
    max_mode_id: u32,
) -> i32 {
    if display_id >= YAS_DV_MAX_DISPLAYS {
        return YAS_DV_ERR_BAD_ID;
    }
    if mode_id > max_mode_id {
        return YAS_DV_ERR_BAD_RANGE;
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_qdcm_validate_header(
    hdr: *const YasDvQdcmHeader,
    expected_version: u32,
    max_mode_id: u32,
    payload: *const u8,
    payload_len: usize,
    verify_checksum: bool,
) -> i32 {
    if hdr.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // SAFETY: hdr verified non-null.
    let h = unsafe { &*hdr };
    if h.magic != YAS_DV_QDCM_HEADER_MAGIC {
        return YAS_DV_ERR_BAD_MAGIC;
    }
    if h.version != expected_version {
        return YAS_DV_ERR_BAD_VERSION;
    }
    let mrc = yas_dv_qdcm_validate_mode_id(h.display_id, h.mode_id, max_mode_id);
    if mrc != YAS_DV_OK {
        return mrc;
    }
    if h.payload_len > YAS_DV_QDCM_MAX_PAYLOAD_BYTES || (h.payload_len as usize) != payload_len {
        return YAS_DV_ERR_BAD_SIZE;
    }
    if verify_checksum {
        if payload_len > 0 && payload.is_null() {
            return YAS_DV_ERR_NULL;
        }
        let calc = yas_dv_qdcm_fnv1a_u32(payload, payload_len);
        if calc != h.checksum {
            return YAS_DV_ERR_BAD_VALUE;
        }
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_colormgr_clamp_strength(strength: f32) -> f32 {
    clamp_f32(strength, 0.0, 1.0, 0.0)
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_colormgr_validate_state(
    in_state: *const YasDvColorState,
    max_gamut_id: u32,
    max_mode_id: u32,
    out_sanitized: *mut YasDvColorState,
) -> i32 {
    if in_state.is_null() || out_sanitized.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // SAFETY: pointers verified non-null.
    let st = unsafe { &*in_state };
    if st.gamut_id > max_gamut_id || st.mode_id > max_mode_id {
        return YAS_DV_ERR_BAD_RANGE;
    }
    let clean = YasDvColorState {
        cct_k: yas_dv_cct_clamp_f32(st.cct_k, YAS_DV_CCT_MIN_K, YAS_DV_CCT_MAX_K),
        strength: yas_dv_colormgr_clamp_strength(st.strength),
        gamut_id: st.gamut_id,
        mode_id: st.mode_id,
        enabled: if st.enabled != 0 { 1 } else { 0 },
        reserved: [0; 3],
    };
    // SAFETY: out_sanitized verified non-null.
    unsafe { *out_sanitized = clean };
    YAS_DV_OK
}

// ---------------------------------------------------------------------------
// 7. Lock-Free Atomic Counter Bank (`libdisplaycount`)
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_counter_init(bank: *mut YasDvCounterBank) -> i32 {
    if bank.is_null() {
        return YAS_DV_ERR_NULL;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: bank verified non-null. Use raw pointer to avoid creating `&YasDvCounterBank`
        // before aligned NEON zeroing of `slots`.
        let base = unsafe { core::ptr::addr_of_mut!((*bank).slots) as *mut u8 };
        if (base as usize) & 0xF == 0 {
            // SAFETY: `base` is 16-byte aligned and points to 32 x `AtomicU64` (256 bytes).
            unsafe { neon_zero_counter_slots_aligned(base) };
            return YAS_DV_OK;
        }
    }
    // SAFETY: bank verified non-null. Scalar atomic fallback for non-aarch64 or unaligned base.
    let b = unsafe { &*bank };
    for slot in &b.slots {
        slot.store(0, Ordering::Relaxed);
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_counter_add(
    bank: *mut YasDvCounterBank,
    slot: usize,
    delta: u64,
    out_prev: *mut u64,
) -> i32 {
    if bank.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if slot >= YAS_DV_COUNTER_SLOTS {
        return YAS_DV_ERR_BAD_ID;
    }
    // SAFETY: bank verified non-null and slot in bounds.
    let prev = unsafe { &*bank }.slots[slot].fetch_add(delta, Ordering::Relaxed);
    if !out_prev.is_null() {
        // SAFETY: out_prev checked non-null.
        unsafe { *out_prev = prev };
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_counter_inc(
    bank: *mut YasDvCounterBank,
    slot: usize,
    out_prev: *mut u64,
) -> i32 {
    yas_dv_counter_add(bank, slot, 1, out_prev)
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_counter_load(
    bank: *const YasDvCounterBank,
    slot: usize,
    out_val: *mut u64,
) -> i32 {
    if bank.is_null() || out_val.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if slot >= YAS_DV_COUNTER_SLOTS {
        return YAS_DV_ERR_BAD_ID;
    }
    // SAFETY: pointers verified non-null and slot in bounds.
    let val = unsafe { &*bank }.slots[slot].load(Ordering::Relaxed);
    unsafe { *out_val = val };
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_counter_swap_zero(
    bank: *mut YasDvCounterBank,
    slot: usize,
    out_prev: *mut u64,
) -> i32 {
    if bank.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if slot >= YAS_DV_COUNTER_SLOTS {
        return YAS_DV_ERR_BAD_ID;
    }
    // SAFETY: bank verified non-null and slot in bounds.
    let prev = unsafe { &*bank }.slots[slot].swap(0, Ordering::AcqRel);
    if !out_prev.is_null() {
        // SAFETY: out_prev checked non-null.
        unsafe { *out_prev = prev };
    }
    YAS_DV_OK
}

// ---------------------------------------------------------------------------
// 8. Lock-Free SPSC Log Ring Buffer (`libdisplaylog`)
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_log_ring_init(ring: *mut YasDvLogRing) -> i32 {
    if ring.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // SAFETY: ring verified non-null.
    let r = unsafe { &mut *ring };
    r.write_idx.store(0, Ordering::Relaxed);
    r.read_idx.store(0, Ordering::Relaxed);
    r.dropped.store(0, Ordering::Relaxed);
    r.reserved = 0;
    for e in &mut r.entries {
        e.timestamp_ns = 0;
        e.tag_id = 0;
        e.level = 0;
        e.len = 0;
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: `e.data` is 64 contiguous bytes.
            unsafe { neon_zero_64(e.data.as_mut_ptr()) };
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            e.data = [0; YAS_DV_LOG_ENTRY_BYTES];
        }
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_log_ring_push(
    ring: *mut YasDvLogRing,
    timestamp_ns: u64,
    tag_id: u32,
    level: u16,
    data: *const u8,
    data_len: usize,
) -> i32 {
    if ring.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if data_len > 0 && data.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // SAFETY: ring verified non-null.
    let r = unsafe { &mut *ring };
    let w = r.write_idx.load(Ordering::Relaxed);
    let rd = r.read_idx.load(Ordering::Acquire);
    if w.wrapping_sub(rd) >= (YAS_DV_LOG_RING_CAP as u32) {
        r.dropped.fetch_add(1, Ordering::Relaxed);
        return YAS_DV_ERR_RING_FULL;
    }
    let idx = (w & YAS_DV_LOG_RING_MASK) as usize;
    let copy_len = data_len.min(YAS_DV_LOG_ENTRY_BYTES);
    let entry = &mut r.entries[idx];
    entry.timestamp_ns = timestamp_ns;
    entry.tag_id = tag_id;
    entry.level = level;
    entry.len = copy_len as u16;
    if copy_len > 0 {
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: `data` verified non-null for `data_len` bytes, `copy_len <= 64`,
            // and `entry.data` does not overlap caller's `data`.
            unsafe { neon_copy_bytes(entry.data.as_mut_ptr(), data, copy_len) };
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            // SAFETY: data verified non-null when data_len > 0.
            let src = unsafe { core::slice::from_raw_parts(data, copy_len) };
            entry.data[..copy_len].copy_from_slice(src);
        }
    }
    r.write_idx.store(w.wrapping_add(1), Ordering::Release);
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_log_ring_pop(
    ring: *mut YasDvLogRing,
    out_entry: *mut YasDvLogEntry,
) -> i32 {
    if ring.is_null() || out_entry.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // SAFETY: pointers verified non-null.
    let r = unsafe { &*ring };
    let rd = r.read_idx.load(Ordering::Relaxed);
    let w = r.write_idx.load(Ordering::Acquire);
    if rd == w {
        return YAS_DV_ERR_RING_EMPTY;
    }
    let idx = (rd & YAS_DV_LOG_RING_MASK) as usize;
    // SAFETY: out_entry verified non-null.
    unsafe { *out_entry = r.entries[idx] };
    r.read_idx.store(rd.wrapping_add(1), Ordering::Release);
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_log_ring_dropped(ring: *const YasDvLogRing) -> u32 {
    if ring.is_null() {
        return 0;
    }
    // SAFETY: ring verified non-null.
    unsafe { &*ring }.dropped.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_log_ring_len(ring: *const YasDvLogRing) -> u32 {
    if ring.is_null() {
        return 0;
    }
    // SAFETY: ring verified non-null.
    let r = unsafe { &*ring };
    let w = r.write_idx.load(Ordering::Acquire);
    let rd = r.read_idx.load(Ordering::Acquire);
    w.wrapping_sub(rd).min(YAS_DV_LOG_RING_CAP as u32)
}

// ---------------------------------------------------------------------------
// Hardware CRC32C (ARMv9.2-A +crc) with portable scalar fallback
// ---------------------------------------------------------------------------
#[allow(dead_code)]
#[inline]
fn crc32c_scalar(data: &[u8], seed: u32) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78u32 & mask);
        }
    }
    !crc
}

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[target_feature(enable = "crc")]
#[inline]
unsafe fn crc32c_hw(data: &[u8], seed: u32) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32cw};
    let mut crc = !seed;
    let mut i = 0usize;
    let len = data.len();
    while i + 8 <= len {
        // SAFETY: i + 8 <= len; read_unaligned handles any alignment.
        let v = unsafe { core::ptr::read_unaligned(data.as_ptr().add(i) as *const u64) };
        crc = __crc32cd(crc, v);
        i += 8;
    }
    if i + 4 <= len {
        // SAFETY: i + 4 <= len.
        let v = unsafe { core::ptr::read_unaligned(data.as_ptr().add(i) as *const u32) };
        crc = __crc32cw(crc, v);
        i += 4;
    }
    while i < len {
        crc = __crc32cb(crc, data[i]);
        i += 1;
    }
    !crc
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_crc32c(data: *const u8, len: usize, seed: u32) -> u32 {
    if data.is_null() || len == 0 {
        return seed;
    }
    // SAFETY: data verified non-null for len bytes.
    let slice = unsafe { core::slice::from_raw_parts(data, len) };
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: target_feature = "crc" verified by cfg.
        unsafe { crc32c_hw(slice, seed) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_scalar(slice, seed)
    }
}

// ---------------------------------------------------------------------------
// QDCM 3x3 double-precision PCC NEON128 kernels (float64x2_t, 0 SVE/SVE2)
// ---------------------------------------------------------------------------
#[inline(always)]
fn clamp_f64_finite(v: f64, lo: f64, hi: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn clamp_f64x2_neon(
    v: core::arch::aarch64::float64x2_t,
    lo: core::arch::aarch64::float64x2_t,
    hi: core::arch::aarch64::float64x2_t,
) -> core::arch::aarch64::float64x2_t {
    use core::arch::aarch64::{
        vabsq_f64, vbslq_f64, vcltq_u64, vdupq_n_f64, vdupq_n_u64, vmaxnmq_f64, vminnmq_f64,
        vreinterpretq_u64_f64,
    };
    let exp_inf = vdupq_n_u64(0x7FF0_0000_0000_0000u64);
    let abs_bits = vreinterpretq_u64_f64(vabsq_f64(v));
    let finite_mask = vcltq_u64(abs_bits, exp_inf);
    let clamped = vmaxnmq_f64(lo, vminnmq_f64(hi, v));
    vbslq_f64(finite_mask, clamped, vdupq_n_f64(0.0))
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_qdcm_load_color_transform_f32_to_f64(
    in_4x4: *const f32,
    out_coeffs_34: *mut f64,
) -> i32 {
    if in_4x4.is_null() || out_coeffs_34.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // SAFETY: Caller guarantees in_4x4 has at least 12 floats and out_coeffs_34 has 34 doubles.
    let out = unsafe { core::slice::from_raw_parts_mut(out_coeffs_34, 34) };
    for v in out.iter_mut() {
        *v = 0.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn load_neon(src: *const f32, dst: *mut f64) {
            use core::arch::aarch64::{
                vcvt_f64_f32, vcvt_high_f64_f32, vdupq_n_f64, vget_low_f32, vgetq_lane_f64,
                vld1q_f32, vst1q_f64,
            };
            let lo = vdupq_n_f64(-4.0);
            let hi = vdupq_n_f64(4.0);
            for row in 0..3usize {
                // SAFETY: src has >= 12 floats; dst has 34 doubles.
                // Exact StcPccCoeffData layout: ops at [0], then 3 channels of 11 doubles:
                //   r: c=[1],  r=[2],  g=[3],  b=[4]  .. [11]
                //   g: c=[12], r=[13], g=[14], b=[15] .. [22]
                //   b: c=[23], r=[24], g=[25], b=[26] .. [33]
                let base = 2 + row * 11;
                let r = unsafe { vld1q_f32(src.add(row * 4)) };
                let r_lo = unsafe { clamp_f64x2_neon(vcvt_f64_f32(vget_low_f32(r)), lo, hi) };
                let r_hi = unsafe { clamp_f64x2_neon(vcvt_high_f64_f32(r), lo, hi) };
                unsafe {
                    vst1q_f64(dst.add(base), r_lo);
                    *dst.add(base + 2) = vgetq_lane_f64::<0>(r_hi);
                }
            }
        }
        // SAFETY: Verified non-null with valid lengths above.
        unsafe { load_neon(in_4x4, out_coeffs_34) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // SAFETY: Caller guarantees at least 12 floats.
        let src = unsafe { core::slice::from_raw_parts(in_4x4, 12) };
        for row in 0..3usize {
            let base = 2 + row * 11;
            out[base] = clamp_f64_finite(src[row * 4] as f64, -4.0, 4.0);
            out[base + 1] = clamp_f64_finite(src[row * 4 + 1] as f64, -4.0, 4.0);
            out[base + 2] = clamp_f64_finite(src[row * 4 + 2] as f64, -4.0, 4.0);
        }
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_qdcm_pcc3x3_mul_f64(
    a_9: *const f64,
    b_9: *const f64,
    out_9: *mut f64,
) -> i32 {
    if a_9.is_null() || b_9.is_null() || out_9.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // Copy inputs to stack first so aliasing (out_9 == a_9 or b_9) is 100% safe.
    let mut a = [0.0f64; 9];
    let mut b = [0.0f64; 9];
    // SAFETY: a_9 and b_9 verified non-null for 9 doubles.
    unsafe {
        core::ptr::copy_nonoverlapping(a_9, a.as_mut_ptr(), 9);
        core::ptr::copy_nonoverlapping(b_9, b.as_mut_ptr(), 9);
    }
    let mut res = [0.0f64; 9];

    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn mul_neon(a: &[f64; 9], b: &[f64; 9], res: &mut [f64; 9]) {
            use core::arch::aarch64::{vdupq_n_f64, vfmaq_f64, vld1q_f64, vmulq_f64, vst1q_f64};
            let lo = vdupq_n_f64(-4.0);
            let hi = vdupq_n_f64(4.0);
            // SAFETY: b has 9 elements; offsets 0, 3, 6 allow 2-element loads.
            let b0_01 = unsafe { vld1q_f64(b.as_ptr()) };
            let b1_01 = unsafe { vld1q_f64(b.as_ptr().add(3)) };
            let b2_01 = unsafe { vld1q_f64(b.as_ptr().add(6)) };
            let (b0_2, b1_2, b2_2) = (b[2], b[5], b[8]);
            for r in 0..3usize {
                let a0 = a[r * 3];
                let a1 = a[r * 3 + 1];
                let a2 = a[r * 3 + 2];
                let mut acc = vmulq_f64(vdupq_n_f64(a0), b0_01);
                acc = vfmaq_f64(acc, vdupq_n_f64(a1), b1_01);
                acc = vfmaq_f64(acc, vdupq_n_f64(a2), b2_01);
                let c01 = unsafe { clamp_f64x2_neon(acc, lo, hi) };
                // SAFETY: r * 3 + 2 < 9.
                unsafe { vst1q_f64(res.as_mut_ptr().add(r * 3), c01) };
                let s2 = a0 * b0_2 + a1 * b1_2 + a2 * b2_2;
                res[r * 3 + 2] = clamp_f64_finite(s2, -4.0, 4.0);
            }
        }
        // SAFETY: Stack arrays have exact length 9.
        unsafe { mul_neon(&a, &b, &mut res) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for r in 0..3usize {
            for c in 0..3usize {
                let sum = a[r * 3] * b[c] + a[r * 3 + 1] * b[3 + c] + a[r * 3 + 2] * b[6 + c];
                res[r * 3 + c] = clamp_f64_finite(sum, -4.0, 4.0);
            }
        }
    }

    // SAFETY: out_9 verified non-null for 9 doubles.
    unsafe { core::ptr::copy_nonoverlapping(res.as_ptr(), out_9, 9) };
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_qdcm_pcc3x3_scale_f64(coeffs_9: *mut f64, factor: f64) -> i32 {
    if coeffs_9.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if !factor.is_finite() {
        return YAS_DV_ERR_NON_FINITE;
    }
    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn scale_neon(c: *mut f64, factor: f64) {
            use core::arch::aarch64::{vdupq_n_f64, vld1q_f64, vmulq_f64, vst1q_f64};
            let fv = vdupq_n_f64(factor);
            let lo = vdupq_n_f64(-4.0);
            let hi = vdupq_n_f64(4.0);
            let mut i = 0usize;
            while i < 8 {
                // SAFETY: i + 2 <= 8 < 9.
                let v = unsafe { vld1q_f64(c.add(i)) };
                let scaled = unsafe { clamp_f64x2_neon(vmulq_f64(v, fv), lo, hi) };
                unsafe { vst1q_f64(c.add(i), scaled) };
                i += 2;
            }
            // SAFETY: index 8 < 9.
            unsafe {
                *c.add(8) = clamp_f64_finite(*c.add(8) * factor, -4.0, 4.0);
            }
        }
        // SAFETY: coeffs_9 verified non-null for 9 doubles.
        unsafe { scale_neon(coeffs_9, factor) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // SAFETY: coeffs_9 verified non-null for 9 doubles.
        let s = unsafe { core::slice::from_raw_parts_mut(coeffs_9, 9) };
        for v in s.iter_mut() {
            *v = clamp_f64_finite(*v * factor, -4.0, 4.0);
        }
    }
    YAS_DV_OK
}

// ---------------------------------------------------------------------------
// BrightnessAware NEON128 Kernels (17x17x17 Grid, LUT Clamp, 64B Copy, CSV)
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_ba_fill_sampling_grid(
    grid_17: *const u32,
    out_entries_u32: *mut u32,
) -> i32 {
    if grid_17.is_null() || out_entries_u32.is_null() {
        return YAS_DV_ERR_NULL;
    }
    // SAFETY: Caller guarantees grid_17 has 17 u32s and out_entries_u32 has 17*17*17*6 u32s.
    let grid = unsafe { core::slice::from_raw_parts(grid_17, 17) };
    let out = unsafe { core::slice::from_raw_parts_mut(out_entries_u32, 17 * 17 * 17 * 6) };

    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn fill_neon(grid: &[u32], out: &mut [u32]) {
            use core::arch::aarch64::{vgetq_lane_u32, vld1q_u32, vst1q_u32};
            let mut pos = 0usize;
            for &in_b in grid.iter() {
                for &in_g in grid.iter() {
                    let mut k = 0usize;
                    while k + 4 <= 17 {
                        // SAFETY: k + 4 <= 17.
                        let vr = unsafe { vld1q_u32(grid.as_ptr().add(k)) };
                        let r0 = vgetq_lane_u32::<0>(vr);
                        let r1 = vgetq_lane_u32::<1>(vr);
                        let r2 = vgetq_lane_u32::<2>(vr);
                        let r3 = vgetq_lane_u32::<3>(vr);
                        let buf: [u32; 24] = [
                            r0, in_g, in_b, 0, 0, 0,
                            r1, in_g, in_b, 0, 0, 0,
                            r2, in_g, in_b, 0, 0, 0,
                            r3, in_g, in_b, 0, 0, 0,
                        ];
                        // SAFETY: pos + 24 <= out.len().
                        unsafe {
                            let dst = out.as_mut_ptr().add(pos);
                            let src = buf.as_ptr();
                            vst1q_u32(dst, vld1q_u32(src));
                            vst1q_u32(dst.add(4), vld1q_u32(src.add(4)));
                            vst1q_u32(dst.add(8), vld1q_u32(src.add(8)));
                            vst1q_u32(dst.add(12), vld1q_u32(src.add(12)));
                            vst1q_u32(dst.add(16), vld1q_u32(src.add(16)));
                            vst1q_u32(dst.add(20), vld1q_u32(src.add(20)));
                        }
                        pos += 24;
                        k += 4;
                    }
                    // Final 17th element (k = 16)
                    out[pos] = grid[16];
                    out[pos + 1] = in_g;
                    out[pos + 2] = in_b;
                    out[pos + 3] = 0;
                    out[pos + 4] = 0;
                    out[pos + 5] = 0;
                    pos += 6;
                }
            }
        }
        // SAFETY: Slices have exact required sizes.
        unsafe { fill_neon(grid, out) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut pos = 0usize;
        for &in_b in grid.iter() {
            for &in_g in grid.iter() {
                for &in_r in grid.iter() {
                    out[pos] = in_r;
                    out[pos + 1] = in_g;
                    out[pos + 2] = in_b;
                    out[pos + 3] = 0;
                    out[pos + 4] = 0;
                    out[pos + 5] = 0;
                    pos += 6;
                }
            }
        }
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_ba_clamp_validate_lut_u32(
    words: *mut u32,
    word_count: usize,
    max_val: u32,
) -> i32 {
    if words.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if word_count == 0 || max_val == u32::MAX {
        return 0;
    }
    // SAFETY: words verified non-null for word_count u32s.
    let slice = unsafe { core::slice::from_raw_parts_mut(words, word_count) };
    #[allow(unused_assignments)]
    let mut clamped_any = false;
    #[allow(unused_assignments)]
    let mut idx = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn clamp_neon(slice: &mut [u32], max_val: u32) -> (usize, bool) {
            use core::arch::aarch64::{
                vcgtq_u32, vdupq_n_u32, vld1q_u32, vmaxvq_u32, vminq_u32, vorrq_u32, vst1q_u32,
            };
            let vmax = vdupq_n_u32(max_val);
            let mut vany = vdupq_n_u32(0);
            let mut i = 0usize;
            let len = slice.len();
            while i + 4 <= len {
                // SAFETY: i + 4 <= len.
                let v = unsafe { vld1q_u32(slice.as_ptr().add(i)) };
                let oob = vcgtq_u32(v, vmax);
                let cl = vminq_u32(v, vmax);
                vany = vorrq_u32(vany, oob);
                unsafe { vst1q_u32(slice.as_mut_ptr().add(i), cl) };
                i += 4;
            }
            (i, vmaxvq_u32(vany) != 0)
        }
        // SAFETY: Valid slice.
        let (done, any) = unsafe { clamp_neon(slice, max_val) };
        idx = done;
        clamped_any = any;
    }

    while idx < word_count {
        if slice[idx] > max_val {
            slice[idx] = max_val;
            clamped_any = true;
        }
        idx += 1;
    }
    if clamped_any { 1 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_ba_copy_lut_bytes(dst: *mut u8, src: *const u8, len: usize) {
    if dst.is_null() || src.is_null() || len == 0 || core::ptr::eq(dst, src) {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn copy_neon(mut d: *mut u8, mut s: *const u8, mut rem: usize) {
            use core::arch::aarch64::{vld1q_u8, vst1q_u8};
            while rem >= 64 {
                // SAFETY: rem >= 64 guarantees 64 readable/writable bytes.
                unsafe {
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
                }
                rem -= 64;
            }
            while rem >= 16 {
                // SAFETY: rem >= 16.
                unsafe {
                    vst1q_u8(d, vld1q_u8(s));
                    s = s.add(16);
                    d = d.add(16);
                }
                rem -= 16;
            }
            if rem > 0 {
                // SAFETY: remaining non-overlapping bytes.
                unsafe { core::ptr::copy_nonoverlapping(s, d, rem) };
            }
        }
        // SAFETY: Caller guarantees non-overlapping valid buffers of length len.
        unsafe { copy_neon(dst, src, len) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // SAFETY: Caller guarantees non-overlapping valid buffers of length len.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, len) };
    }
}

#[inline]
fn find_comma_or_end(buf: &[u8], start: usize) -> usize {
    let len = buf.len();
    let mut i = start;
    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn find_comma_neon(buf: &[u8], mut i: usize) -> usize {
            use core::arch::aarch64::{
                vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8,
                vreinterpretq_u16_u8, vshrn_n_u16,
            };
            let len = buf.len();
            let vcomma = vdupq_n_u8(b',');
            while i + 16 <= len {
                // SAFETY: i + 16 <= len.
                let chunk = unsafe { vld1q_u8(buf.as_ptr().add(i)) };
                let eq = vceqq_u8(chunk, vcomma);
                if vmaxvq_u8(eq) != 0 {
                    let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq));
                    let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
                    return i + (mask.trailing_zeros() >> 2) as usize;
                }
                i += 16;
            }
            i
        }
        // SAFETY: Valid slice.
        i = unsafe { find_comma_neon(buf, i) };
        if i < len && buf[i] == b',' {
            return i;
        }
    }
    while i < len {
        if buf[i] == b',' {
            return i;
        }
        i += 1;
    }
    len
}

#[inline]
fn parse_u32_ascii_trimmed(mut tok: &[u8]) -> Option<u32> {
    while let Some(&b) = tok.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            tok = &tok[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = tok.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            tok = &tok[..tok.len() - 1];
        } else {
            break;
        }
    }
    if tok.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in tok {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_ba_parse_csv_u32(
    buf: *const u8,
    len: usize,
    out_vals: *mut u32,
    max_vals: usize,
) -> usize {
    if buf.is_null() || out_vals.is_null() || len == 0 || max_vals == 0 {
        return 0;
    }
    // SAFETY: buf and out_vals verified non-null with given lengths.
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    let out = unsafe { core::slice::from_raw_parts_mut(out_vals, max_vals) };
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < len && count < max_vals {
        let end = find_comma_or_end(slice, pos);
        if let Some(v) = parse_u32_ascii_trimmed(&slice[pos..end]) {
            out[count] = v;
            count += 1;
        }
        pos = if end < len { end + 1 } else { len };
    }
    count
}

// ---------------------------------------------------------------------------
// Digital Dimming & BrightnessAlgo NEON128 Kernels
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_dimming_scale_round_f32_to_u32(
    in_vals: *const f32,
    out_vals: *mut u32,
    n: usize,
    gain: f32,
    max_val: u32,
) -> i32 {
    if in_vals.is_null() || out_vals.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if !gain.is_finite() || gain < 0.0 || max_val == 0 {
        return YAS_DV_ERR_BAD_RANGE;
    }
    if n == 0 {
        return YAS_DV_OK;
    }
    // SAFETY: Verified non-null for n elements.
    let src = unsafe { core::slice::from_raw_parts(in_vals, n) };
    let dst = unsafe { core::slice::from_raw_parts_mut(out_vals, n) };
    let max_f = max_val as f32;
    #[allow(unused_assignments)]
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn scale_round_neon(src: &[f32], dst: &mut [u32], gain: f32, max_val: u32) -> usize {
            use core::arch::aarch64::{
                vaddq_f32, vcvtq_u32_f32, vdupq_n_f32, vdupq_n_u32, vld1q_f32, vminq_u32,
                vmulq_f32, vst1q_u32,
            };
            let v_gain = vdupq_n_f32(gain);
            let v_zero = vdupq_n_f32(0.0);
            let v_max_f = vdupq_n_f32(max_val as f32);
            let v_max_u = vdupq_n_u32(max_val);
            let v_half = vdupq_n_f32(0.5);
            let mut idx = 0usize;
            let len = src.len();
            while idx + 4 <= len {
                // SAFETY: idx + 4 <= len.
                let v = unsafe { vld1q_f32(src.as_ptr().add(idx)) };
                let scaled = vmulq_f32(v, v_gain);
                let clamped = unsafe { neon_clamp_f32x4(scaled, v_zero, v_max_f, v_zero) };
                let rounded = vminq_u32(vcvtq_u32_f32(vaddq_f32(clamped, v_half)), v_max_u);
                unsafe { vst1q_u32(dst.as_mut_ptr().add(idx), rounded) };
                idx += 4;
            }
            idx
        }
        // SAFETY: Valid slices.
        i = unsafe { scale_round_neon(src, dst, gain, max_val) };
    }

    while i < n {
        let clamped = clamp_f32(src[i] * gain, 0.0, max_f, 0.0);
        dst[i] = ((clamped + 0.5) as u32).min(max_val);
        i += 1;
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_dimming_scale_u16_q15(
    in_pwm: *const u16,
    out_pwm: *mut u16,
    n: usize,
    gain_q15: u16,
    max_pwm: u16,
) -> i32 {
    if in_pwm.is_null() || out_pwm.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if n == 0 {
        return YAS_DV_OK;
    }
    // SAFETY: Verified non-null for n elements.
    let src = unsafe { core::slice::from_raw_parts(in_pwm, n) };
    let dst = unsafe { core::slice::from_raw_parts_mut(out_pwm, n) };
    #[allow(unused_assignments)]
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn scale_q15_neon(
            src: &[u16],
            dst: &mut [u16],
            gain_q15: u16,
            max_pwm: u16,
        ) -> usize {
            use core::arch::aarch64::{
                vcombine_u16, vdup_n_u16, vdupq_n_u16, vget_high_u16, vget_low_u16, vld1q_u16,
                vminq_u16, vmovn_u32, vmull_u16, vrshrq_n_u32, vst1q_u16,
            };
            let v_gain = vdup_n_u16(gain_q15);
            let v_max = vdupq_n_u16(max_pwm);
            let mut idx = 0usize;
            let len = src.len();
            while idx + 8 <= len {
                // SAFETY: idx + 8 <= len.
                let v = unsafe { vld1q_u16(src.as_ptr().add(idx)) };
                let lo = vrshrq_n_u32::<15>(vmull_u16(vget_low_u16(v), v_gain));
                let hi = vrshrq_n_u32::<15>(vmull_u16(vget_high_u16(v), v_gain));
                let narrowed = vcombine_u16(vmovn_u32(lo), vmovn_u32(hi));
                let clamped = vminq_u16(narrowed, v_max);
                unsafe { vst1q_u16(dst.as_mut_ptr().add(idx), clamped) };
                idx += 8;
            }
            idx
        }
        // SAFETY: Valid slices.
        i = unsafe { scale_q15_neon(src, dst, gain_q15, max_pwm) };
    }

    while i < n {
        let scaled = (((src[i] as u32) * (gain_q15 as u32) + (1u32 << 14)) >> 15) as u16;
        dst[i] = scaled.min(max_pwm);
        i += 1;
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_lut_interp_batch_f32(
    points: *const YasDvLutPoint,
    point_count: usize,
    in_x: *const f32,
    out_y: *mut f32,
    n: usize,
    fallback_y: f32,
) -> i32 {
    if points.is_null() || in_x.is_null() || out_y.is_null() {
        return YAS_DV_ERR_NULL;
    }
    if point_count < 2 || point_count > YAS_DV_MAX_LUT_POINTS {
        return YAS_DV_ERR_BAD_SIZE;
    }
    if !fallback_y.is_finite() {
        return YAS_DV_ERR_NON_FINITE;
    }
    if n == 0 {
        return YAS_DV_OK;
    }
    // SAFETY: Verified non-null and valid counts.
    let pts = unsafe { core::slice::from_raw_parts(points, point_count) };
    let xs = unsafe { core::slice::from_raw_parts(in_x, n) };
    let ys = unsafe { core::slice::from_raw_parts_mut(out_y, n) };

    let last = point_count - 1;
    let (x_min, y_min) = (pts[0].x, pts[0].y);
    let (x_max, y_max) = (pts[last].x, pts[last].y);
    #[allow(unused_assignments)]
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        #[target_feature(enable = "neon")]
        unsafe fn interp_neon(
            pts: &[YasDvLutPoint],
            xs: &[f32],
            ys: &mut [f32],
            fallback_y: f32,
        ) -> usize {
            use core::arch::aarch64::{
                vabsq_f32, vandq_u32, vbslq_f32, vceqq_f32, vceqq_u32, vcgeq_f32, vcleq_f32,
                vcltq_f32, vdupq_n_f32, vdupq_n_u32, vfmaq_f32, vld1q_f32, vmaxvq_u32, vsubq_f32,
                vst1q_f32,
            };
            let last = pts.len() - 1;
            let (x_min, y_min) = (pts[0].x, pts[0].y);
            let (x_max, y_max) = (pts[last].x, pts[last].y);
            let v_xmin = vdupq_n_f32(x_min);
            let v_ymin = vdupq_n_f32(y_min);
            let v_xmax = vdupq_n_f32(x_max);
            let v_ymax = vdupq_n_f32(y_max);
            let v_inf = vdupq_n_f32(f32::INFINITY);
            let v_fb = vdupq_n_f32(fallback_y);
            let v_zero_u = vdupq_n_u32(0);

            let mut idx = 0usize;
            let n = xs.len();
            while idx + 4 <= n {
                // SAFETY: idx + 4 <= n.
                let vx = unsafe { vld1q_f32(xs.as_ptr().add(idx)) };
                let is_finite = vandq_u32(vceqq_f32(vx, vx), vcltq_f32(vabsq_f32(vx), v_inf));
                let le_min = vcleq_f32(vx, v_xmin);
                let ge_max = vcgeq_f32(vx, v_xmax);
                let need = vandq_u32(
                    is_finite,
                    vandq_u32(vceqq_u32(le_min, v_zero_u), vceqq_u32(ge_max, v_zero_u)),
                );

                let mut x0_a = [0.0f32; 4];
                let mut y0_a = [0.0f32; 4];
                let mut slope_a = [0.0f32; 4];
                let mut slo_a = [0.0f32; 4];
                let mut shi_a = [0.0f32; 4];

                if vmaxvq_u32(need) != 0 {
                    for lane in 0..4usize {
                        let x = xs[idx + lane];
                        if x.is_finite() && x > x_min && x < x_max {
                            let mut lo = 0usize;
                            let mut hi = last;
                            while lo + 1 < hi {
                                let mid = lo + ((hi - lo) >> 1);
                                if pts[mid].x <= x {
                                    lo = mid;
                                } else {
                                    hi = mid;
                                }
                            }
                            let p0 = pts[lo];
                            let p1 = pts[lo + 1];
                            let dx = p1.x - p0.x;
                            x0_a[lane] = p0.x;
                            y0_a[lane] = p0.y;
                            slope_a[lane] = if dx > 0.0 { (p1.y - p0.y) / dx } else { 0.0 };
                            slo_a[lane] = p0.y.min(p1.y);
                            shi_a[lane] = p0.y.max(p1.y);
                        }
                    }
                }

                // SAFETY: Stack arrays have length 4.
                let (vx0, vy0, vslope, vlo, vhi) = unsafe {
                    (
                        vld1q_f32(x0_a.as_ptr()),
                        vld1q_f32(y0_a.as_ptr()),
                        vld1q_f32(slope_a.as_ptr()),
                        vld1q_f32(slo_a.as_ptr()),
                        vld1q_f32(shi_a.as_ptr()),
                    )
                };
                let interp = vfmaq_f32(vy0, vsubq_f32(vx, vx0), vslope);
                let y_clamped = unsafe { neon_clamp_f32x4(interp, vlo, vhi, v_fb) };
                let mut res = vbslq_f32(le_min, v_ymin, y_clamped);
                res = vbslq_f32(ge_max, v_ymax, res);
                res = vbslq_f32(is_finite, res, v_fb);
                unsafe { vst1q_f32(ys.as_mut_ptr().add(idx), res) };
                idx += 4;
            }
            idx
        }
        // SAFETY: Valid slices.
        i = unsafe { interp_neon(pts, xs, ys, fallback_y) };
    }

    while i < n {
        let x = xs[i];
        ys[i] = if !x.is_finite() {
            fallback_y
        } else if x <= x_min {
            y_min
        } else if x >= x_max {
            y_max
        } else {
            let mut lo = 0usize;
            let mut hi = last;
            while lo + 1 < hi {
                let mid = lo + ((hi - lo) >> 1);
                if pts[mid].x <= x {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let p0 = pts[lo];
            let p1 = pts[lo + 1];
            let dx = p1.x - p0.x;
            let t = if dx > 0.0 { (x - p0.x) / dx } else { 0.0 };
            let y = p0.y + t * (p1.y - p0.y);
            clamp_f32(y, p0.y.min(p1.y), p0.y.max(p1.y), fallback_y)
        };
        i += 1;
    }
    YAS_DV_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn yas_dv_bl_remap_linear_f32(
    x_table: *const f32,
    y_table: *const i32,
    count: usize,
    target_x: f32,
    max_out: i32,
) -> i32 {
    if x_table.is_null() || y_table.is_null() || count == 0 || !target_x.is_finite() {
        return 0;
    }
    // SAFETY: Verified non-null for count elements.
    let xs = unsafe { core::slice::from_raw_parts(x_table, count) };
    let ys = unsafe { core::slice::from_raw_parts(y_table, count) };

    // lower_bound: first index with xs[idx] >= target_x
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if xs[mid] < target_x {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    let val_f: f64 = if lo >= count {
        ys[count - 1] as f64
    } else if xs[lo] == target_x || lo == 0 {
        ys[lo] as f64
    } else {
        let x0 = xs[lo - 1];
        let x1 = xs[lo];
        let y0 = ys[lo - 1] as f32;
        let y1 = ys[lo] as f32;
        let dx = x1 - x0;
        let interp = if dx > 0.0 {
            y0 + ((target_x - x0) / dx) * (y1 - y0)
        } else {
            y0
        };
        interp as f64
    };
    let rounded = (val_f + 0.5) as i32;
    if max_out > 0 && rounded > max_out {
        max_out
    } else {
        rounded
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32c_known_vector() {
        let msg = b"123456789";
        let got = yas_dv_crc32c(msg.as_ptr(), msg.len(), 0);
        assert_eq!(got, 0xE306_9283);
    }

    #[test]
    fn test_qdcm_pcc3x3_load_mul_scale_and_aliasing() {
        let in_4x4: [f32; 16] = [
            1.0, 0.25, 0.0, 0.0,
            0.0, 0.5, 0.1, 0.0,
            0.0, 0.0, 2.0, 0.0,
            0.0, 0.0, 0.0, 1.0,
        ];
        let mut coeffs = [0.0f64; 34];
        assert_eq!(
            yas_dv_qdcm_load_color_transform_f32_to_f64(in_4x4.as_ptr(), coeffs.as_mut_ptr()),
            YAS_DV_OK
        );
        assert!((coeffs[2] - 1.0).abs() < 1e-6);
        assert!((coeffs[3] - 0.25).abs() < 1e-6);
        assert!((coeffs[14] - 0.5).abs() < 1e-6);
        assert!((coeffs[15] - 0.1).abs() < 1e-6);
        assert!((coeffs[26] - 2.0).abs() < 1e-6);

        let mat3x3 = [
            coeffs[2], coeffs[3], coeffs[4],
            coeffs[13], coeffs[14], coeffs[15],
            coeffs[24], coeffs[25], coeffs[26],
        ];
        let id = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0];
        let mut out = [0.0f64; 9];
        assert_eq!(
            yas_dv_qdcm_pcc3x3_mul_f64(mat3x3.as_ptr(), id.as_ptr(), out.as_mut_ptr()),
            YAS_DV_OK
        );
        for i in 0..9 {
            assert!((out[i] - mat3x3[i]).abs() < 1e-12);
        }
        let mut alias = out;
        assert_eq!(
            yas_dv_qdcm_pcc3x3_mul_f64(alias.as_ptr(), alias.as_ptr(), alias.as_mut_ptr()),
            YAS_DV_OK
        );
        assert!((alias[0] - 1.0).abs() < 1e-12);
        assert!((alias[8] - 4.0).abs() < 1e-12);

        assert_eq!(yas_dv_qdcm_pcc3x3_scale_f64(alias.as_mut_ptr(), 0.5), YAS_DV_OK);
        assert!((alias[8] - 2.0).abs() < 1e-12);
    }

    #[test]
    fn test_ba_grid_clamp_copy_csv() {
        let grid: [u32; 17] = core::array::from_fn(|i| (i as u32) * 256);
        let mut entries = vec![0u32; 17 * 17 * 17 * 6];
        assert_eq!(
            yas_dv_ba_fill_sampling_grid(grid.as_ptr(), entries.as_mut_ptr()),
            YAS_DV_OK
        );
        let last_off = (17 * 17 * 17 - 1) * 6;
        assert_eq!(entries[last_off], 16 * 256);
        assert_eq!(entries[last_off + 1], 16 * 256);
        assert_eq!(entries[last_off + 2], 16 * 256);

        let mut words = [10u32, 5000, 4095, 4096, 100, 9999, 0];
        assert_eq!(
            yas_dv_ba_clamp_validate_lut_u32(words.as_mut_ptr(), words.len(), 4095),
            1
        );
        assert_eq!(words, [10, 4095, 4095, 4095, 100, 4095, 0]);
        assert_eq!(
            yas_dv_ba_clamp_validate_lut_u32(words.as_mut_ptr(), words.len(), 4095),
            0
        );

        let src: Vec<u8> = (0..137).map(|i| (i * 7) as u8).collect();
        let mut dst = vec![0u8; 137];
        yas_dv_ba_copy_lut_bytes(dst.as_mut_ptr(), src.as_ptr(), src.len());
        assert_eq!(dst, src);

        let csv = b" 10 , 20,300, 4095,  65535 , 0, 123456 ";
        let mut parsed = [0u32; 10];
        let n = yas_dv_ba_parse_csv_u32(csv.as_ptr(), csv.len(), parsed.as_mut_ptr(), parsed.len());
        assert_eq!(n, 7);
        assert_eq!(&parsed[..7], &[10, 20, 300, 4095, 65535, 0, 123456]);
    }

    #[test]
    fn test_dimming_and_lut_batch_and_remap() {
        let in_f = [-1.0f32, 0.0, 100.0, 4095.0, f32::NAN, 2000.4];
        let mut out_u = [0u32; 6];
        assert_eq!(
            yas_dv_dimming_scale_round_f32_to_u32(in_f.as_ptr(), out_u.as_mut_ptr(), 6, 0.5, 4095),
            YAS_DV_OK
        );
        assert_eq!(out_u, [0, 0, 50, 2048, 0, 1000]);

        let in_pwm: [u16; 11] = [0, 100, 500, 1000, 2000, 3000, 4000, 4095, 8191, 16383, 65535];
        let mut out_pwm = [0u16; 11];
        assert_eq!(
            yas_dv_dimming_scale_u16_q15(in_pwm.as_ptr(), out_pwm.as_mut_ptr(), 11, 16384, 4095),
            YAS_DV_OK
        );
        assert_eq!(out_pwm[0], 0);
        assert_eq!(out_pwm[1], 50);
        assert_eq!(out_pwm[7], 2048);
        assert_eq!(out_pwm[10], 4095);

        let pts = [
            YasDvLutPoint { x: 0.0, y: 0.0 },
            YasDvLutPoint { x: 0.5, y: 0.25 },
            YasDvLutPoint { x: 1.0, y: 1.0 },
        ];
        let xs = [-0.5f32, 0.0, 0.25, 0.75, 1.5, f32::NAN];
        let mut ys = [0.0f32; 6];
        assert_eq!(
            yas_dv_lut_interp_batch_f32(pts.as_ptr(), pts.len(), xs.as_ptr(), ys.as_mut_ptr(), 6, 0.5),
            YAS_DV_OK
        );
        assert!((ys[0] - 0.0).abs() < 1e-6);
        assert!((ys[2] - 0.125).abs() < 1e-6);
        assert!((ys[3] - 0.625).abs() < 1e-6);
        assert!((ys[4] - 1.0).abs() < 1e-6);
        assert!((ys[5] - 0.5).abs() < 1e-6);

        let rx = [0.0f32, 100.0, 500.0];
        let ry = [0i32, 1000, 4095];
        assert_eq!(yas_dv_bl_remap_linear_f32(rx.as_ptr(), ry.as_ptr(), 3, 50.0, 4095), 500);
        assert_eq!(yas_dv_bl_remap_linear_f32(rx.as_ptr(), ry.as_ptr(), 3, 999.0, 4095), 4095);
    }
}
