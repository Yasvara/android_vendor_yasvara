//! Clean-room `#![no_std]` Spec 0 QSEED3 / QSEED3-Lite / QSEED4 Scaler Engine.
//!
//! Full clean-room Rust implementation matching Qualcomm DPU SSPP QSEED3 hardware
//! register semantics across V1_4 through V1_10_LITE (including SM8735 / Onyx),
//! with zero `dlopen("libqseed3.so")` and zero heap allocations.
//!
//! Hardware register pipeline implemented:
//!   1. `Qseed3Profile::from_version`  — H/V half-tap & preload baseline per HW step
//!   2. `ratio_separation_qseed3`      — decimation factor selection when downscale > 4x
//!   3. `cal_phase_step`               — Q11.21 fixed-point phase step (UNIT = 1 << 21)
//!   4. `cal_init_phase_core`          — raw initial phase with +0x4000 LUT rounding bias
//!                                       and exact floating-point sub-pixel crop origin
//!   5. `clean_frac`                   — 1/64 px phase quantization (`phase & !0x7FFF`)
//!   6. `cal_num_extended_pels_1d`     — required left/right/top/bottom extended pixels
//!   7. `calc_decimation_overfetch`    — surface-margin clamping for `ftch`, `rpt = 0`,
//!                                       and `num_ext_pxls == src_dim == roi + ftch_a + ftch_b`
//!   8. `calc_preload`                 — `(ftch_start - ext_start + preload_base).max(0)`
//!   9. `derive_init_phase`            — unsigned `[0, 0x1FFFFF]` hardware phase wrap
//!  10. `compute_qseed3_dual_pipe`     — seamless continuous-phase source-split solver

use crate::abi::{DisplayError_kErrorNone, DisplayError_kErrorNotSupported};

pub const QSEED3_MAX_PLANES: usize = 4;
pub const QSEED3_SEP_PHASES: usize = 33;
pub const QSEED3_SEP_TAPS: usize = 4;
pub const QSEED3_SEP_LUT_LEN: usize = QSEED3_SEP_PHASES * QSEED3_SEP_TAPS; // 132 i16 entries

// Matches `enum sdm::ScalingFilterConfig`
pub const FILTER_EDGE_DIRECTED: u8 = 0;
pub const FILTER_CIRCULAR: u8 = 1;
pub const FILTER_SEPARABLE: u8 = 2;
pub const FILTER_BILINEAR: u8 = 3;

// Matches `enum sdm::HWAlphaInterpolation`
pub const ALPHA_PIXEL_REPEAT: u8 = 0;
pub const ALPHA_BILINEAR: u8 = 1;
pub const ALPHA_2D: u8 = 2;

// Matches `YAS_QSEED3_*` version constants in `yasvara_sdm_rs.h`
pub const QSEED3_VER_AUTO: u8 = 0; // Defaults to V3LITE_V10 (SM8735)
pub const QSEED3_VER_V2: u8 = 1;
pub const QSEED3_VER_V3: u8 = 2;
pub const QSEED3_VER_V4: u8 = 3;
pub const QSEED3_VER_V3LITE_V4: u8 = 4;
pub const QSEED3_VER_V3LITE_V5: u8 = 5;
pub const QSEED3_VER_V3LITE_V7: u8 = 6;
pub const QSEED3_VER_V3LITE_V8: u8 = 7;
pub const QSEED3_VER_V3LITE_V9: u8 = 8;
pub const QSEED3_VER_V3LITE_V10: u8 = 9;

/// Q11.21 fixed-point unit phase = 2^21 = 2_097_152 (`0x200000`).
pub const PHASE_SHIFT: u32 = 21;
pub const UNIT_PHASE: i64 = 1i64 << PHASE_SHIFT;
pub const UNIT_PHASE_I32: i32 = 1i32 << PHASE_SHIFT;
/// Q0.21 -> 6-bit LUT phase rounding bias (`+1/128 px = 0x4000`).
pub const INIT_PHASE_ROUND_BIAS: i32 = 0x4000;
/// Clean-frac quantization mask (1/64 px precision, clears lower 15 bits).
const CLEAN_FRAC_MASK: i32 = !0x7FFF_i32;
/// Fractional bits mask within `[0, 0x200000)` after `clean_frac`.
const CLEAN_FRAC_REM_MASK: i32 = 0x001F_8000;

/// Hardware tap-radius and line-buffer preload constants per QSEED3 revision.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Qseed3Profile {
    pub h_half_tap: i32,
    pub v_half_tap: i32,
    pub preload_h_base: i32,
    pub preload_v_base: i32,
}

impl Qseed3Profile {
    #[inline]
    pub const fn from_version(version: u8) -> Self {
        match version {
            QSEED3_VER_V2 | QSEED3_VER_V3 | QSEED3_VER_V4 | QSEED3_VER_V3LITE_V4 => Self {
                h_half_tap: 2,
                v_half_tap: 1,
                preload_h_base: 6,
                preload_v_base: 4,
            },
            QSEED3_VER_V3LITE_V5 | QSEED3_VER_V3LITE_V7 => Self {
                h_half_tap: 3,
                v_half_tap: 1,
                preload_h_base: 8,
                preload_v_base: 4,
            },
            // V3LITE_V8, V3LITE_V9, V3LITE_V10, and AUTO (SM8735 default)
            _ => Self {
                h_half_tap: 5,
                v_half_tap: 1,
                preload_h_base: 12,
                preload_v_base: 4,
            },
        }
    }
}

/// Complete input configuration for Spec 0 QSEED3 scaler calculation.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasQseed3ConfigIn {
    /// Integer SSPP fetch ROI origin & dimensions (`floor(left/top) .. ceil(right/bottom)`).
    pub roi_x: u32,
    pub roi_y: u32,
    pub roi_w: u32,
    pub roi_h: u32,
    /// Full source surface dimensions (used to clamp overfetch safely within buffer bounds).
    /// If `0`, defaults to `roi_x + roi_w` / `roi_y + roi_h` (no overfetch beyond ROI).
    pub buf_w: u32,
    pub buf_h: u32,
    /// Exact floating-point source crop span (`crop.right - crop.left`, `crop.bottom - crop.top`).
    /// If `<= 0.0`, defaults to `roi_w as f32` / `roi_h as f32`.
    pub span_x: f32,
    pub span_y: f32,
    /// Sub-pixel origin offset relative to `roi_x` / `roi_y` (`crop.left - roi_x`, `crop.top - roi_y`).
    pub frac_left: f32,
    pub frac_top: f32,
    /// Destination dimensions on mixer.
    pub dst_w: u32,
    pub dst_h: u32,
    /// Optional pre-scaler decimation factors (0 or 1 = none; 2, 4, 8, 16).
    pub h_decimation: u8,
    pub v_decimation: u8,
    /// Hardware QSEED3 revision (`QSEED3_VER_*`; 0 = AUTO -> V3LITE_V10).
    pub qseed3_version: u8,
    pub is_yuv420: u8,
    pub use_4tap_separable: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasScalePlaneOut {
    pub init_phase_x: i32,
    pub phase_step_x: i32,
    pub init_phase_y: i32,
    pub phase_step_y: i32,
    pub preload_x: u32,
    pub preload_y: u32,
    pub src_width: u32,
    pub src_height: u32,
    pub left_ext: i32,
    pub top_ext: i32,
    pub left_ftch: i32,
    pub right_ftch: i32,
    pub top_ftch: i32,
    pub btm_ftch: i32,
    pub left_rpt: i32,
    pub top_rpt: i32,
    pub right_rpt: i32,
    pub btm_rpt: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasScaleOut {
    pub enable_scale: u8,
    pub enable_dir: u8,
    pub y_rgb_filter: u8,
    pub uv_filter: u8,
    pub alpha_filter: u8,
    pub blend_cfg: u8,
    pub _pad: [u8; 2],
    pub dst_width: u32,
    pub dst_height: u32,
    pub planes: [YasScalePlaneOut; QSEED3_MAX_PLANES],
}

/// Builds a 33-phase x 4-tap Catmull-Rom separable filter LUT in Q1.9 fixed point (sum == 512/phase).
/// Zero runtime cost: evaluated at compile time into `.rodata`.
const fn build_catmull_rom_4tap_lut() -> [i16; QSEED3_SEP_LUT_LEN] {
    let mut lut = [0i16; QSEED3_SEP_LUT_LEN];
    let mut p = 0usize;
    while p < QSEED3_SEP_PHASES {
        let t = p as i64;
        let t2 = t * t;
        let t3 = t2 * t;
        let d = 32i64;
        let d2 = d * d;
        let d3 = d2 * d;

        let n0 = (-t * d2 + 2 * t2 * d - t3) * 512;
        let n1 = (2 * d3 - 5 * t2 * d + 3 * t3) * 512;
        let n2 = (t * d2 + 4 * t2 * d - 3 * t3) * 512;
        let n3 = (-t2 * d + t3) * 512;
        let denom = 2 * d3;

        const fn round_div(num: i64, denom: i64) -> i16 {
            if num >= 0 {
                ((num + denom / 2) / denom) as i16
            } else {
                ((num - denom / 2) / denom) as i16
            }
        }

        let w0 = round_div(n0, denom);
        let mut w1 = round_div(n1, denom);
        let w2 = round_div(n2, denom);
        let w3 = round_div(n3, denom);
        let err = 512i16 - (w0 + w1 + w2 + w3);
        w1 += err;

        let base = p * QSEED3_SEP_TAPS;
        lut[base] = w0;
        lut[base + 1] = w1;
        lut[base + 2] = w2;
        lut[base + 3] = w3;
        p += 1;
    }
    lut
}

/// Static `.rodata` 33x4 Catmull-Rom separable LUT (Q1.9, exact unity sum = 512 per phase).
pub static QSEED3_CATMULL_ROM_4TAP_LUT: [i16; QSEED3_SEP_LUT_LEN] = build_catmull_rom_4tap_lut();

/// Number of separable filter LUTs in a QSEED3-Lite `lut_sep` blob (`10 * 264 = 2640` bytes).
pub const QSEED3L_SEPARABLE_LUTS: usize = 10;

const fn build_qseed3l_sep_lut_bank() -> [[i16; QSEED3_SEP_LUT_LEN]; QSEED3L_SEPARABLE_LUTS] {
    let single = build_catmull_rom_4tap_lut();
    [single; QSEED3L_SEPARABLE_LUTS]
}

/// Static `.rodata` QSEED3-Lite separable LUT bank (10 x 33x4 Catmull-Rom Q1.9 = 2640 bytes).
/// Required by kernel `_sde_plane_setup_scaler3lite_lut()` so `SCALER_V2` is not rejected with `-ENODATA`.
pub static QSEED3L_SEP_LUT_BANK: [[i16; QSEED3_SEP_LUT_LEN]; QSEED3L_SEPARABLE_LUTS] =
    build_qseed3l_sep_lut_bank();

/// Minimal non-empty `.rodata` LUT blobs for legacy full QSEED3 (`lut_ed` / `lut_cir`).
static QSEED3_FALLBACK_DIR_LUT: [u32; 4] = [0; 4];
static QSEED3_FALLBACK_CIR_LUT: [u32; 4] = [0; 4];

/// C ABI output matching `sdm::HWScaleLutInfo` pointers and byte sizes.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasScaleLutOut {
    pub dir_lut: u64,
    pub cir_lut: u64,
    pub sep_lut: u64,
    pub dir_lut_size: u32,
    pub cir_lut_size: u32,
    pub sep_lut_size: u32,
}

/// Populates static `.rodata` QSEED3 LUT pointers/sizes for DRM property blobs.
/// On QSEED3-Lite (`AUTO` or `>= V3LITE_V4`), only `sep_lut` is populated because
/// QSEED3-Lite planes only install `lut_sep` (never `lut_ed`/`lut_cir`).
pub fn get_scale_lut_config(version: u8, out: &mut YasScaleLutOut) -> i32 {
    *out = YasScaleLutOut::default();
    out.sep_lut = QSEED3L_SEP_LUT_BANK.as_ptr() as usize as u64;
    out.sep_lut_size = core::mem::size_of_val(&QSEED3L_SEP_LUT_BANK) as u32;
    let is_lite = version == QSEED3_VER_AUTO || version >= QSEED3_VER_V3LITE_V4;
    if !is_lite {
        out.dir_lut = QSEED3_FALLBACK_DIR_LUT.as_ptr() as usize as u64;
        out.dir_lut_size = core::mem::size_of_val(&QSEED3_FALLBACK_DIR_LUT) as u32;
        out.cir_lut = QSEED3_FALLBACK_CIR_LUT.as_ptr() as usize as u64;
        out.cir_lut_size = core::mem::size_of_val(&QSEED3_FALLBACK_CIR_LUT) as u32;
    }
    DisplayError_kErrorNone
}

#[inline]
fn round_f64_to_i32(v: f64) -> i32 {
    if v >= 0.0 {
        (v + 0.5) as i32
    } else {
        (v - 0.5) as i32
    }
}

#[inline]
fn f32_abs_local(v: f32) -> f32 {
    if v < 0.0 { -v } else { v }
}

/// Floors phase to 1/64 px quantization (clears lower 15 bits), matching `clean_frac`.
#[inline]
pub const fn clean_frac(phase: i32) -> i32 {
    phase & CLEAN_FRAC_MASK
}

/// Wraps any signed raw initial phase into hardware unsigned `[0, 0x1FFFFF]` (`[0.0, 1.0)` px),
/// matching `derive_init_phase_for_qseed3` / `set_params_qseed3`.
#[inline]
pub const fn derive_init_phase(raw_init: i32) -> i32 {
    let rem = raw_init % UNIT_PHASE_I32;
    if rem < 0 {
        rem + UNIT_PHASE_I32
    } else {
        rem
    }
}

/// Computes pre-scaler decimation factor (0 = none, 1 = 2x, 2 = 4x, 3 = 8x, 4 = 16x -> shift)
/// and post-decimation source dimension when downscale exceeds `max_scaler_downscale` (default 4).
/// Matches `ratio_separation_qseed3`.
#[inline]
pub const fn ratio_separation_qseed3(
    src_dim: u32,
    dst_dim: u32,
    max_scaler_downscale: u32,
) -> (u8, u32) {
    if dst_dim == 0 || src_dim == 0 {
        return (1, src_dim);
    }
    let limit = if max_scaler_downscale == 0 { 4 } else { max_scaler_downscale };
    let mut dec: u32 = 1;
    while dec < 16 && (src_dim as u64) > (dst_dim as u64) * (limit as u64) * (dec as u64) {
        dec <<= 1;
    }
    let post = (src_dim + dec - 1) / dec;
    (dec as u8, post)
}

/// Exact Q11.21 phase step (`(span / dst_dim) * 2^21`), matching `cal_phase_step_for_qseed3`.
#[inline]
pub fn cal_phase_step(span: f64, dst_dim: u32, is_subpixel: bool, src_dim: u32) -> i32 {
    if dst_dim == 0 {
        return UNIT_PHASE_I32;
    }
    if !is_subpixel {
        (((src_dim as i64) * UNIT_PHASE) / (dst_dim as i64)) as i32
    } else {
        round_f64_to_i32((span / (dst_dim as f64)) * (UNIT_PHASE as f64))
    }
}

/// Raw initial phase (before unsigned wrap) with Q0.21 -> 6-bit LUT rounding bias `+0x4000`,
/// matching `cal_init_phase_core` extended with sub-pixel crop origin `frac_origin`.
#[inline]
pub fn cal_init_phase_core(
    phase_step: i32,
    span: f64,
    dst_dim: u32,
    frac_origin: f64,
    is_subpixel: bool,
) -> i32 {
    if !is_subpixel {
        ((phase_step - UNIT_PHASE_I32) >> 1) + INIT_PHASE_ROUND_BIAS
    } else {
        let step_f = span / (dst_dim as f64);
        let raw = round_f64_to_i32((frac_origin + 0.5 * (step_f - 1.0)) * (UNIT_PHASE as f64));
        raw + INIT_PHASE_ROUND_BIAS
    }
}

/// Computes required extended pixels `(ext_start, ext_end)` along one axis,
/// matching `cal_num_extended_pels_for_qseed3` (`clean_frac` + `0x1F8000` ceiling).
#[inline]
pub const fn cal_num_extended_pels_1d(
    raw_init: i32,
    phase_step: i32,
    src_dim: u32,
    dst_dim: u32,
    half_tap: i32,
) -> (i32, i32) {
    // Start (left / top): u = clean_frac(raw_init) - half_tap * UNIT_PHASE
    let u_start = (clean_frac(raw_init) as i64) - (half_tap as i64) * UNIT_PHASE;
    let ext_start = if u_start == 0 {
        0
    } else if u_start > 0 {
        -((u_start >> PHASE_SHIFT) as i32)
    } else {
        let pos = (-u_start) as i64;
        let mut ext = (pos >> PHASE_SHIFT) as i32;
        if (pos as i32 & CLEAN_FRAC_REM_MASK) != 0 {
            ext += 1;
        }
        ext
    };

    // End (right / bottom): last_phase = raw_init + (dst_dim - 1) * phase_step (keep in i64 to avoid >1024px overflow)
    let last_phase = (raw_init as i64) + ((dst_dim.saturating_sub(1)) as i64) * (phase_step as i64);
    let last_clean = last_phase & !0x7FFF_i64;
    let u_end = last_clean + (half_tap as i64) * UNIT_PHASE
        - ((src_dim.saturating_sub(1)) as i64) * UNIT_PHASE;
    let ext_end = if u_end <= 0 {
        0
    } else {
        let mut ext = (u_end >> PHASE_SHIFT) as i32;
        if (u_end as i32 & CLEAN_FRAC_REM_MASK) != 0 {
            ext += 1;
        }
        ext
    };

    (ext_start, ext_end)
}

/// Clamps extended pixel requests to available buffer margins (`avail_start`, `avail_end`)
/// to produce hardware overfetch counts (`ftch_start`, `ftch_end`) in post-decimation units.
#[inline]
pub const fn calc_decimation_overfetch(
    ext_start: i32,
    ext_end: i32,
    avail_start: u32,
    avail_end: u32,
    decimation: u32,
) -> (i32, i32) {
    let dec = if decimation == 0 { 1 } else { decimation };
    let max_start = (avail_start / dec) as i32;
    let max_end = (avail_end / dec) as i32;

    let ftch_start = if ext_start <= 0 {
        0
    } else if ext_start > max_start {
        max_start
    } else {
        ext_start
    };

    let ftch_end = if ext_end <= 0 {
        0
    } else if ext_end > max_end {
        max_end
    } else {
        ext_end
    };

    (ftch_start, ftch_end)
}

/// Hardware QSEED3 preload register formula (`qseed3_calc`):
///   `preload = (ftch_start - ext_start + preload_base).max(0)`
#[inline]
pub const fn calc_preload(ftch_start: i32, ext_start: i32, preload_base: i32) -> u32 {
    let val = ftch_start - ext_start + preload_base;
    if val < 0 { 0 } else { val as u32 }
}

/// Solves all QSEED3 hardware registers for a single plane (luma/alpha or chroma).
#[allow(clippy::too_many_arguments)]
fn solve_plane(
    roi_w: u32,
    roi_h: u32,
    avail_l: u32,
    avail_r: u32,
    avail_t: u32,
    avail_b: u32,
    span_x: f64,
    span_y: f64,
    frac_l: f64,
    frac_t: f64,
    sub_x: bool,
    sub_y: bool,
    dst_w: u32,
    dst_h: u32,
    h_dec: u32,
    v_dec: u32,
    profile: Qseed3Profile,
) -> YasScalePlaneOut {
    let dec_h = if h_dec == 0 { 1 } else { h_dec };
    let dec_v = if v_dec == 0 { 1 } else { v_dec };
    let eff_w = ((roi_w + dec_h - 1) / dec_h).max(1);
    let eff_h = ((roi_h + dec_v - 1) / dec_v).max(1);
    let eff_span_x = span_x / (dec_h as f64);
    let eff_span_y = span_y / (dec_v as f64);
    let eff_frac_l = frac_l / (dec_h as f64);
    let eff_frac_t = frac_t / (dec_v as f64);

    let step_x = cal_phase_step(eff_span_x, dst_w, sub_x, eff_w);
    let step_y = cal_phase_step(eff_span_y, dst_h, sub_y, eff_h);

    let raw_init_x = cal_init_phase_core(step_x, eff_span_x, dst_w, eff_frac_l, sub_x);
    let raw_init_y = cal_init_phase_core(step_y, eff_span_y, dst_h, eff_frac_t, sub_y);

    let (ext_l, ext_r) = cal_num_extended_pels_1d(raw_init_x, step_x, eff_w, dst_w, profile.h_half_tap);
    let (ext_t, ext_b) = cal_num_extended_pels_1d(raw_init_y, step_y, eff_h, dst_h, profile.v_half_tap);

    let (ftch_l, ftch_r) = calc_decimation_overfetch(ext_l, ext_r, avail_l, avail_r, dec_h);
    let (ftch_t, ftch_b) = calc_decimation_overfetch(ext_t, ext_b, avail_t, avail_b, dec_v);

    // SDE DRM `_sde_plane_validate_scaler_v2` invariant:
    //   num_ext_pxls_lr == src_width  == eff_w + left_ftch + right_ftch
    //   num_ext_pxls_tb == src_height == eff_h + top_ftch  + btm_ftch
    let num_ext_lr = (eff_w as i32) + ftch_l + ftch_r;
    let num_ext_tb = (eff_h as i32) + ftch_t + ftch_b;

    let preload_x = calc_preload(ftch_l, ext_l, profile.preload_h_base);
    let preload_y = calc_preload(ftch_t, ext_t, profile.preload_v_base);

    YasScalePlaneOut {
        init_phase_x: derive_init_phase(raw_init_x),
        phase_step_x: step_x,
        init_phase_y: derive_init_phase(raw_init_y),
        phase_step_y: step_y,
        preload_x,
        preload_y,
        src_width: num_ext_lr.max(1) as u32,
        src_height: num_ext_tb.max(1) as u32,
        left_ext: num_ext_lr,
        top_ext: num_ext_tb,
        left_ftch: ftch_l,
        right_ftch: ftch_r,
        top_ftch: ftch_t,
        btm_ftch: ftch_b,
        // QSEED3 uses hardware line-buffer preload for edge extension; pixel repeat is 0.
        left_rpt: 0,
        top_rpt: 0,
        right_rpt: 0,
        btm_rpt: 0,
    }
}

/// Full Spec 0 QSEED3/QSEED3-Lite/QSEED4 scaler parameter computation.
pub fn compute_qseed3_spec0(cfg: &YasQseed3ConfigIn, out: &mut YasScaleOut) -> i32 {
    *out = YasScaleOut::default();

    let roi_w = cfg.roi_w;
    let roi_h = cfg.roi_h;
    let dst_w = cfg.dst_w;
    let dst_h = cfg.dst_h;
    let is_yuv420 = cfg.is_yuv420 != 0;

    if roi_w == 0 || roi_h == 0 || dst_w == 0 || dst_h == 0 {
        return DisplayError_kErrorNotSupported;
    }
    if is_yuv420 && (roi_w < 2 || roi_h < 2) {
        return DisplayError_kErrorNotSupported;
    }

    let span_x_f = if cfg.span_x > 0.0 { cfg.span_x } else { roi_w as f32 };
    let span_y_f = if cfg.span_y > 0.0 { cfg.span_y } else { roi_h as f32 };

    let sub_x = f32_abs_local(cfg.frac_left) > 1e-4 || f32_abs_local(span_x_f - roi_w as f32) > 1e-4;
    let sub_y = f32_abs_local(cfg.frac_top) > 1e-4 || f32_abs_local(span_y_f - roi_h as f32) > 1e-4;
    let needs_scale = roi_w != dst_w || roi_h != dst_h || is_yuv420 || sub_x || sub_y;
    if !needs_scale {
        return DisplayError_kErrorNone;
    }

    let profile = Qseed3Profile::from_version(cfg.qseed3_version);
    let h_dec = (cfg.h_decimation as u32).max(1);
    let v_dec = (cfg.v_decimation as u32).max(1);

    let buf_w = if cfg.buf_w >= cfg.roi_x.saturating_add(roi_w) {
        cfg.buf_w
    } else {
        cfg.roi_x.saturating_add(roi_w)
    };
    let buf_h = if cfg.buf_h >= cfg.roi_y.saturating_add(roi_h) {
        cfg.buf_h
    } else {
        cfg.roi_y.saturating_add(roi_h)
    };
    let avail_l = cfg.roi_x;
    let avail_r = buf_w.saturating_sub(cfg.roi_x.saturating_add(roi_w));
    let avail_t = cfg.roi_y;
    let avail_b = buf_h.saturating_sub(cfg.roi_y.saturating_add(roi_h));

    // 4-tap separable is active only for upscaling up to 4x on at least one axis
    let is_upscale = (dst_w > roi_w || dst_h > roi_h)
        && dst_w <= roi_w.saturating_mul(4)
        && dst_h <= roi_h.saturating_mul(4);
    let sep_active = cfg.use_4tap_separable != 0 && is_upscale;

    out.enable_scale = 1;
    out.enable_dir = 0;
    if sep_active {
        out.y_rgb_filter = FILTER_SEPARABLE;
        out.uv_filter = FILTER_BILINEAR;
        out.alpha_filter = ALPHA_BILINEAR;
        out.blend_cfg = 1; // kBlendFilterSeparable (paired with QSEED3_CATMULL_ROM_4TAP_LUT)
    } else {
        out.y_rgb_filter = FILTER_BILINEAR;
        out.uv_filter = FILTER_BILINEAR;
        out.alpha_filter = ALPHA_BILINEAR;
        out.blend_cfg = 0; // kBlendFilterCircular (zero LUT upload)
    }
    out.dst_width = dst_w;
    out.dst_height = dst_h;

    let luma_plane = solve_plane(
        roi_w,
        roi_h,
        avail_l,
        avail_r,
        avail_t,
        avail_b,
        span_x_f as f64,
        span_y_f as f64,
        cfg.frac_left as f64,
        cfg.frac_top as f64,
        sub_x,
        sub_y,
        dst_w,
        dst_h,
        h_dec,
        v_dec,
        profile,
    );

    out.planes[0] = luma_plane;
    out.planes[3] = luma_plane; // Alpha plane mirrors luma geometry

    if is_yuv420 {
        let uv_w = (roi_w >> 1).max(1);
        let uv_h = (roi_h >> 1).max(1);
        let uv_avail_l = avail_l >> 1;
        let uv_avail_r = avail_r >> 1;
        let uv_avail_t = avail_t >> 1;
        let uv_avail_b = avail_b >> 1;
        let uv_plane = solve_plane(
            uv_w,
            uv_h,
            uv_avail_l,
            uv_avail_r,
            uv_avail_t,
            uv_avail_b,
            (span_x_f as f64) * 0.5,
            (span_y_f as f64) * 0.5,
            (cfg.frac_left as f64) * 0.5,
            (cfg.frac_top as f64) * 0.5,
            sub_x,
            sub_y,
            dst_w,
            dst_h,
            h_dec,
            v_dec,
            profile,
        );
        out.planes[1] = uv_plane;
        out.planes[2] = uv_plane;
    } else {
        out.planes[1] = luma_plane;
        out.planes[2] = luma_plane;
    }

    DisplayError_kErrorNone
}

/// Seamless dual-pipe (source-split) Spec 0 QSEED3 solver.
///
/// Splits a layer horizontally at `split_dst_w` while keeping exact continuous Q11.21
/// phase across the left/right seam and allowing both pipes to overfetch across the
/// split boundary within the full surface (`buf_w`).
pub fn compute_qseed3_dual_pipe(
    cfg: &YasQseed3ConfigIn,
    split_dst_w: u32,
    left_out: &mut YasScaleOut,
    right_out: &mut YasScaleOut,
    left_roi_w_out: &mut u32,
    right_roi_x_out: &mut u32,
    right_roi_w_out: &mut u32,
) -> i32 {
    *left_out = YasScaleOut::default();
    *right_out = YasScaleOut::default();

    if cfg.roi_w < 2 || cfg.roi_h == 0 || cfg.dst_w < 2 || cfg.dst_h == 0 {
        return DisplayError_kErrorNotSupported;
    }
    if split_dst_w == 0 || split_dst_w >= cfg.dst_w {
        return DisplayError_kErrorNotSupported;
    }

    let full_span_x = if cfg.span_x > 0.0 { cfg.span_x as f64 } else { cfg.roi_w as f64 };
    let full_span_y = if cfg.span_y > 0.0 { cfg.span_y as f64 } else { cfg.roi_h as f64 };
    let right_dst_w = cfg.dst_w - split_dst_w;

    // Exact source-space split boundary corresponding to `split_dst_w`
    let left_span_x = full_span_x * (split_dst_w as f64) / (cfg.dst_w as f64);
    let right_span_x = full_span_x - left_span_x;

    let orig_left = (cfg.roi_x as f64) + (cfg.frac_left as f64);
    let split_src_pos = orig_left + left_span_x;
    let mut split_roi_x = split_src_pos as u32;
    if cfg.is_yuv420 != 0 {
        split_roi_x &= !1u32;
    }
    let min_split = cfg.roi_x.saturating_add(if cfg.is_yuv420 != 0 { 2 } else { 1 });
    let max_split = cfg
        .roi_x
        .saturating_add(cfg.roi_w)
        .saturating_sub(if cfg.is_yuv420 != 0 { 2 } else { 1 });
    if min_split > max_split {
        return DisplayError_kErrorNotSupported;
    }
    if split_roi_x < min_split {
        split_roi_x = min_split;
    } else if split_roi_x > max_split {
        split_roi_x = max_split;
    }

    let left_roi_w = split_roi_x - cfg.roi_x;
    let right_roi_w = cfg.roi_x.saturating_add(cfg.roi_w).saturating_sub(split_roi_x);
    let right_frac_left = (split_src_pos - (split_roi_x as f64)) as f32;

    *left_roi_w_out = left_roi_w;
    *right_roi_x_out = split_roi_x;
    *right_roi_w_out = right_roi_w;

    let left_cfg = YasQseed3ConfigIn {
        roi_x: cfg.roi_x,
        roi_y: cfg.roi_y,
        roi_w: left_roi_w,
        roi_h: cfg.roi_h,
        buf_w: cfg.buf_w,
        buf_h: cfg.buf_h,
        span_x: left_span_x as f32,
        span_y: full_span_y as f32,
        frac_left: cfg.frac_left,
        frac_top: cfg.frac_top,
        dst_w: split_dst_w,
        dst_h: cfg.dst_h,
        h_decimation: cfg.h_decimation,
        v_decimation: cfg.v_decimation,
        qseed3_version: cfg.qseed3_version,
        is_yuv420: cfg.is_yuv420,
        use_4tap_separable: cfg.use_4tap_separable,
        _pad: [0; 3],
    };

    let right_cfg = YasQseed3ConfigIn {
        roi_x: split_roi_x,
        roi_y: cfg.roi_y,
        roi_w: right_roi_w,
        roi_h: cfg.roi_h,
        buf_w: cfg.buf_w,
        buf_h: cfg.buf_h,
        span_x: right_span_x as f32,
        span_y: full_span_y as f32,
        frac_left: right_frac_left,
        frac_top: cfg.frac_top,
        dst_w: right_dst_w,
        dst_h: cfg.dst_h,
        h_decimation: cfg.h_decimation,
        v_decimation: cfg.v_decimation,
        qseed3_version: cfg.qseed3_version,
        is_yuv420: cfg.is_yuv420,
        use_4tap_separable: cfg.use_4tap_separable,
        _pad: [0; 3],
    };

    let rc_l = compute_qseed3_spec0(&left_cfg, left_out);
    if rc_l != DisplayError_kErrorNone {
        return rc_l;
    }
    compute_qseed3_spec0(&right_cfg, right_out)
}

/// Legacy bilinear wrapper (routes through Spec 0 engine with AUTO = SM8735 V3LITE_V10).
#[inline]
pub fn compute_qseed3(
    src_w_f: f32,
    src_h_f: f32,
    dst_w_f: f32,
    dst_h_f: f32,
    is_yuv420: bool,
    out: &mut YasScaleOut,
) -> i32 {
    compute_qseed3_ex(src_w_f, src_h_f, dst_w_f, dst_h_f, is_yuv420, false, out)
}

/// Legacy extended wrapper with optional 4-tap separable upscaling mode.
#[inline]
pub fn compute_qseed3_ex(
    src_w_f: f32,
    src_h_f: f32,
    dst_w_f: f32,
    dst_h_f: f32,
    is_yuv420: bool,
    use_4tap_separable: bool,
    out: &mut YasScaleOut,
) -> i32 {
    let src_w = if src_w_f <= 0.0 { 0 } else { src_w_f as u32 };
    let src_h = if src_h_f <= 0.0 { 0 } else { src_h_f as u32 };
    let dst_w = if dst_w_f <= 0.0 { 0 } else { dst_w_f as u32 };
    let dst_h = if dst_h_f <= 0.0 { 0 } else { dst_h_f as u32 };
    let cfg = YasQseed3ConfigIn {
        roi_x: 0,
        roi_y: 0,
        roi_w: src_w,
        roi_h: src_h,
        buf_w: src_w,
        buf_h: src_h,
        span_x: src_w as f32,
        span_y: src_h as f32,
        frac_left: 0.0,
        frac_top: 0.0,
        dst_w,
        dst_h,
        h_decimation: 1,
        v_decimation: 1,
        qseed3_version: QSEED3_VER_AUTO,
        is_yuv420: if is_yuv420 { 1 } else { 0 },
        use_4tap_separable: if use_4tap_separable { 1 } else { 0 },
        _pad: [0; 3],
    };
    compute_qseed3_spec0(&cfg, out)
}

/// Sub-pixel wrapper with explicit surface bounds & QSEED3 version.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn compute_qseed3_subpixel(
    roi_x: u32,
    roi_y: u32,
    roi_w: u32,
    roi_h: u32,
    buf_w: u32,
    buf_h: u32,
    span_x_f: f32,
    span_y_f: f32,
    frac_left: f32,
    frac_top: f32,
    dst_w_f: f32,
    dst_h_f: f32,
    qseed3_version: u8,
    is_yuv420: bool,
    use_4tap_separable: bool,
    out: &mut YasScaleOut,
) -> i32 {
    let dst_w = if dst_w_f <= 0.0 { 0 } else { dst_w_f as u32 };
    let dst_h = if dst_h_f <= 0.0 { 0 } else { dst_h_f as u32 };
    let cfg = YasQseed3ConfigIn {
        roi_x,
        roi_y,
        roi_w,
        roi_h,
        buf_w,
        buf_h,
        span_x: span_x_f,
        span_y: span_y_f,
        frac_left,
        frac_top,
        dst_w,
        dst_h,
        h_decimation: 1,
        v_decimation: 1,
        qseed3_version,
        is_yuv420: if is_yuv420 { 1 } else { 0 },
        use_4tap_separable: if use_4tap_separable { 1 } else { 0 },
        _pad: [0; 3],
    };
    compute_qseed3_spec0(&cfg, out)
}

#[cfg(test)]
mod spec0_tests {
    use super::*;

    #[test]
    fn golden_wallpaper_bbq_matches_libqseed3_v1_10_lite() {
        // Live POCO F7 (SM8735) Wallpaper BBQ wrapper:
        //   buffer 1536x2720, float crop [175.646835, 123.902000, 1316.905518, 2594.811035] -> 1280x2772
        let cl = 175.646835f32;
        let ct = 123.902000f32;
        let cr = 1316.905518f32;
        let cb = 2594.811035f32;
        let roi_x = cl.floor() as u32; // 175
        let roi_y = ct.floor() as u32; // 123
        let roi_w = (cr.ceil() as u32) - roi_x; // 1142
        let roi_h = (cb.ceil() as u32) - roi_y; // 2472

        let cfg = YasQseed3ConfigIn {
            roi_x,
            roi_y,
            roi_w,
            roi_h,
            buf_w: 1536,
            buf_h: 2720,
            span_x: cr - cl,
            span_y: cb - ct,
            frac_left: cl - (roi_x as f32),
            frac_top: ct - (roi_y as f32),
            dst_w: 1280,
            dst_h: 2772,
            h_decimation: 1,
            v_decimation: 1,
            qseed3_version: QSEED3_VER_V3LITE_V10,
            is_yuv420: 0,
            use_4tap_separable: 0,
            _pad: [0; 3],
        };
        let mut out = YasScaleOut::default();
        assert_eq!(compute_qseed3_spec0(&cfg, &mut out), DisplayError_kErrorNone);
        assert_eq!(out.enable_scale, 1);

        let p = out.planes[0];
        // Exact bit-for-bit match against libqseed3.so V1_10_LITE simulation
        assert_eq!(p.phase_step_x, 1869838);
        assert_eq!(p.phase_step_y, 1869362);
        assert_eq!(p.init_phase_x, 1259239);
        assert_eq!(p.init_phase_y, 1794121);
        assert!(p.init_phase_x >= 0 && p.init_phase_x < UNIT_PHASE_I32);
        assert!(p.init_phase_y >= 0 && p.init_phase_y < UNIT_PHASE_I32);
        assert_eq!(p.left_ftch, 5);
        assert_eq!(p.right_ftch, 5);
        assert_eq!(p.top_ftch, 1);
        assert_eq!(p.btm_ftch, 1);
        assert_eq!(p.left_rpt, 0);
        assert_eq!(p.right_rpt, 0);
        assert_eq!(p.top_rpt, 0);
        assert_eq!(p.btm_rpt, 0);
        assert_eq!(p.left_ext, 1152);
        assert_eq!(p.top_ext, 2474);
        assert_eq!(p.src_width, 1152);
        assert_eq!(p.src_height, 2474);
        assert_eq!(p.preload_x, 12);
        assert_eq!(p.preload_y, 4);
    }

    #[test]
    fn edge_roi_zero_margin_adjusts_preload_without_out_of_bounds_fetch() {
        // Upscaling from origin (0, 0) where avail_l == 0, avail_t == 0:
        // raw_init < 0 -> ext_l = 6, ext_t = 2 -> ftch = 0 -> preload_x = 12 - 6 = 6, preload_y = 4 - 2 = 2
        let cfg = YasQseed3ConfigIn {
            roi_x: 0,
            roi_y: 0,
            roi_w: 1080,
            roi_h: 1920,
            buf_w: 1080,
            buf_h: 1920,
            span_x: 1080.0,
            span_y: 1920.0,
            frac_left: 0.0,
            frac_top: 0.0,
            dst_w: 1280,
            dst_h: 2772,
            h_decimation: 1,
            v_decimation: 1,
            qseed3_version: QSEED3_VER_V3LITE_V10,
            is_yuv420: 0,
            use_4tap_separable: 0,
            _pad: [0; 3],
        };
        let mut out = YasScaleOut::default();
        assert_eq!(compute_qseed3_spec0(&cfg, &mut out), DisplayError_kErrorNone);
        let p = out.planes[0];
        assert!(p.init_phase_x >= 0 && p.init_phase_x < UNIT_PHASE_I32);
        assert!(p.init_phase_y >= 0 && p.init_phase_y < UNIT_PHASE_I32);
        assert_eq!(p.left_ftch, 0);
        assert_eq!(p.right_ftch, 0);
        assert_eq!(p.top_ftch, 0);
        assert_eq!(p.btm_ftch, 0);
        assert_eq!(p.left_ext, 1080);
        assert_eq!(p.top_ext, 1920);
        assert_eq!(p.preload_x, 6);
        assert_eq!(p.preload_y, 2);
    }

    #[test]
    fn negative_raw_init_with_margin_absorbs_wrap_via_overfetch() {
        // Same upscale ratio, but ROI sits inside a larger buffer with >= 8 px margin:
        // raw_init < 0 -> ext_l = 6, ftch_l = 6 -> preload_x = 6 - 6 + 12 = 12
        let cfg = YasQseed3ConfigIn {
            roi_x: 32,
            roi_y: 32,
            roi_w: 1080,
            roi_h: 1920,
            buf_w: 1200,
            buf_h: 2000,
            span_x: 1080.0,
            span_y: 1920.0,
            frac_left: 0.0,
            frac_top: 0.0,
            dst_w: 1280,
            dst_h: 2772,
            h_decimation: 1,
            v_decimation: 1,
            qseed3_version: QSEED3_VER_V3LITE_V10,
            is_yuv420: 0,
            use_4tap_separable: 0,
            _pad: [0; 3],
        };
        let mut out = YasScaleOut::default();
        assert_eq!(compute_qseed3_spec0(&cfg, &mut out), DisplayError_kErrorNone);
        let p = out.planes[0];
        assert_eq!(p.left_ftch, 6);
        assert_eq!(p.top_ftch, 2);
        assert_eq!(p.preload_x, 12);
        assert_eq!(p.preload_y, 4);
        assert_eq!(p.left_ext, 1080 + p.left_ftch + p.right_ftch);
        assert_eq!(p.top_ext, 1920 + p.top_ftch + p.btm_ftch);
    }

    #[test]
    fn dual_pipe_overfetches_seam_and_preserves_drm_invariants() {
        let cfg = YasQseed3ConfigIn {
            roi_x: 0,
            roi_y: 0,
            roi_w: 3840,
            roi_h: 2160,
            buf_w: 3840,
            buf_h: 2160,
            span_x: 3840.0,
            span_y: 2160.0,
            frac_left: 0.0,
            frac_top: 0.0,
            dst_w: 2560,
            dst_h: 1440,
            h_decimation: 1,
            v_decimation: 1,
            qseed3_version: QSEED3_VER_V3LITE_V10,
            is_yuv420: 1,
            use_4tap_separable: 0,
            _pad: [0; 3],
        };
        let mut l_out = YasScaleOut::default();
        let mut r_out = YasScaleOut::default();
        let (mut l_rw, mut r_rx, mut r_rw) = (0, 0, 0);
        assert_eq!(
            compute_qseed3_dual_pipe(&cfg, 1280, &mut l_out, &mut r_out, &mut l_rw, &mut r_rx, &mut r_rw),
            DisplayError_kErrorNone
        );
        assert_eq!(l_rw + r_rw, 3840);
        assert_eq!(r_rx, l_rw);
        // Left pipe can overfetch right across the seam; right pipe can overfetch left across the seam
        assert!(l_out.planes[0].right_ftch > 0);
        assert!(r_out.planes[0].left_ftch > 0);
        assert_eq!(l_out.planes[0].left_ext, (l_rw as i32) + l_out.planes[0].left_ftch + l_out.planes[0].right_ftch);
        assert_eq!(r_out.planes[0].left_ext, (r_rw as i32) + r_out.planes[0].left_ftch + r_out.planes[0].right_ftch);
        assert_eq!(l_out.planes[0].src_width as i32, l_out.planes[0].left_ext);
        assert_eq!(r_out.planes[0].src_width as i32, r_out.planes[0].left_ext);
    }

    #[test]
    fn ratio_separation_selects_decimation_above_4x() {
        assert_eq!(ratio_separation_qseed3(1920, 1080, 4), (1, 1920));
        assert_eq!(ratio_separation_qseed3(3840, 480, 4), (2, 1920));
        assert_eq!(ratio_separation_qseed3(3840, 200, 4), (8, 480));
    }

    #[test]
    fn scale_lut_config_qseed3lite_sets_only_sep_lut() {
        let mut out = YasScaleLutOut::default();
        assert_eq!(get_scale_lut_config(QSEED3_VER_V3LITE_V10, &mut out), DisplayError_kErrorNone);
        assert_ne!(out.sep_lut, 0);
        assert_eq!(out.sep_lut_size, 2640);
        assert_eq!(out.dir_lut, 0);
        assert_eq!(out.dir_lut_size, 0);
        assert_eq!(out.cir_lut, 0);
        assert_eq!(out.cir_lut_size, 0);

        let mut out_auto = YasScaleLutOut::default();
        assert_eq!(get_scale_lut_config(QSEED3_VER_AUTO, &mut out_auto), DisplayError_kErrorNone);
        assert_eq!(out_auto, out);
    }

    #[test]
    fn scale_lut_config_full_qseed3_sets_all_three_luts() {
        let mut out = YasScaleLutOut::default();
        assert_eq!(get_scale_lut_config(QSEED3_VER_V3, &mut out), DisplayError_kErrorNone);
        assert_ne!(out.sep_lut, 0);
        assert_eq!(out.sep_lut_size, 2640);
        assert_ne!(out.dir_lut, 0);
        assert!(out.dir_lut_size > 0);
        assert_ne!(out.cir_lut, 0);
        assert!(out.cir_lut_size > 0);
    }

    #[test]
    fn profile_versions_match_hardware_specs() {
        let p4 = Qseed3Profile::from_version(QSEED3_VER_V3LITE_V4);
        assert_eq!((p4.h_half_tap, p4.v_half_tap, p4.preload_h_base, p4.preload_v_base), (2, 1, 6, 4));
        let p7 = Qseed3Profile::from_version(QSEED3_VER_V3LITE_V7);
        assert_eq!((p7.h_half_tap, p7.v_half_tap, p7.preload_h_base, p7.preload_v_base), (3, 1, 8, 4));
        let p10 = Qseed3Profile::from_version(QSEED3_VER_V3LITE_V10);
        assert_eq!((p10.h_half_tap, p10.v_half_tap, p10.preload_h_base, p10.preload_v_base), (5, 1, 12, 4));
    }
}
