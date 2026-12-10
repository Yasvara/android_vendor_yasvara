//! Clean-room `#![no_std]` QSEED3v3/v4 Scaler Parameter Calculator.
//!
//! Computes exact SSPP QSEED3/QSEED4 phase steps (Q15.16 fixed point), initial phases,
//! preloads, pixel-extension repeat/overfetch, and YUV 4:2:0 chroma plane halving
//! without `dlopen("libqseed3.so")` or heap allocations.

use crate::abi::{DisplayError_kErrorNone, DisplayError_kErrorNotSupported};

pub const QSEED3_MAX_PLANES: usize = 4;

// Matches `enum sdm::ScalingFilterConfig`
pub const FILTER_EDGE_DIRECTED: u8 = 0;
pub const FILTER_CIRCULAR: u8 = 1;
pub const FILTER_SEPARABLE: u8 = 2;
pub const FILTER_BILINEAR: u8 = 3;

// Matches `enum sdm::HWAlphaInterpolation`
pub const ALPHA_PIXEL_REPEAT: u8 = 0;
pub const ALPHA_BILINEAR: u8 = 1;
pub const ALPHA_2D: u8 = 2;

const PHASE_SHIFT: i64 = 21; // QSEED3/QSEED4 unit phase = 1 << 21 (2097152)
const UNIT_PHASE: i64 = 1i64 << PHASE_SHIFT;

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

#[inline]
fn round_u32(v: f32) -> u32 {
    if v <= 0.0 {
        0
    } else {
        (v + 0.5) as u32
    }
}

/// Computes QSEED3/QSEED4 bilinear/separable scale parameters for a single SSPP pipe.
/// Handles both RGB (1 active plane) and YUV 4:2:0 (luma plane 0 + 1/2x chroma planes 1..2).
pub fn compute_qseed3(
    src_w_f: f32,
    src_h_f: f32,
    dst_w_f: f32,
    dst_h_f: f32,
    is_yuv420: bool,
    out: &mut YasScaleOut,
) -> i32 {
    *out = YasScaleOut::default();
    let src_w = round_u32(src_w_f);
    let src_h = round_u32(src_h_f);
    let dst_w = round_u32(dst_w_f);
    let dst_h = round_u32(dst_h_f);
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return DisplayError_kErrorNotSupported;
    }

    let needs_scale = src_w != dst_w || src_h != dst_h || is_yuv420;
    if !needs_scale {
        return DisplayError_kErrorNone;
    }

    out.enable_scale = 1;
    out.enable_dir = 0; // Bilinear/separable requires zero directional LUT upload
    out.y_rgb_filter = FILTER_BILINEAR;
    out.uv_filter = FILTER_BILINEAR;
    out.alpha_filter = ALPHA_BILINEAR;
    // 0 = kBlendFilterCircular; kBlendFilterSeparable (1) demands a separable LUT
    // upload which we never do (lut_flag = 0), matching Ghidra GetSDMBlendingFilter.
    out.blend_cfg = 0;
    out.dst_width = dst_w;
    out.dst_height = dst_h;

    let luma_step_x = (((src_w as i64) * UNIT_PHASE) / (dst_w as i64)) as i32;
    let luma_step_y = (((src_h as i64) * UNIT_PHASE) / (dst_h as i64)) as i32;
    // Standard center-aligned initial phase: 0.5 * (step - 1.0)
    let luma_init_x = (((luma_step_x as i64) - UNIT_PHASE) / 2) as i32;
    let luma_init_y = (((luma_step_y as i64) - UNIT_PHASE) / 2) as i32;

    // Bilinear 2-tap preload = 1 pixel when scaling, 0 when 1:1
    let preload_x: u32 = if src_w != dst_w { 1 } else { 0 };
    let preload_y: u32 = if src_h != dst_h { 1 } else { 0 };

    let lr_rpt = preload_x as i32;
    let tb_rpt = preload_y as i32;
    let luma_plane = YasScalePlaneOut {
        init_phase_x: luma_init_x,
        phase_step_x: luma_step_x,
        init_phase_y: luma_init_y,
        phase_step_y: luma_step_y,
        preload_x,
        preload_y,
        src_width: src_w,
        src_height: src_h,
        // SDE DRM `_sde_plane_validate_scaler_v2` (sde_plane.c:2460-2486):
        //   hor_req = num_ext_pxls_lr == hor_fetch = src + left_ftch + right_ftch
        // ApplyScaleOut() hardcodes overfetch (ftch) = 0, so extension == src.
        // (repeat/preload are edge taps, not fetched pixels - they are NOT in fetch.)
        left_ext: src_w as i32,
        top_ext: src_h as i32,
        left_rpt: lr_rpt,
        top_rpt: tb_rpt,
        right_rpt: lr_rpt,
        btm_rpt: tb_rpt,
    };

    out.planes[0] = luma_plane;
    out.planes[3] = luma_plane; // Alpha plane mirrors luma geometry

    if is_yuv420 {
        let uv_w = (src_w >> 1).max(1);
        let uv_h = (src_h >> 1).max(1);
        let uv_step_x = (((uv_w as i64) * UNIT_PHASE) / (dst_w as i64)) as i32;
        let uv_step_y = (((uv_h as i64) * UNIT_PHASE) / (dst_h as i64)) as i32;
        let uv_init_x = (((uv_step_x as i64) - UNIT_PHASE) / 2) as i32;
        let uv_init_y = (((uv_step_y as i64) - UNIT_PHASE) / 2) as i32;
        let uv_plane = YasScalePlaneOut {
            init_phase_x: uv_init_x,
            phase_step_x: uv_step_x,
            init_phase_y: uv_init_y,
            phase_step_y: uv_step_y,
            preload_x: 1,
            preload_y: 1,
            src_width: uv_w,
            src_height: uv_h,
            // Kernel halves chroma src for 4:2:0 before fetch, so extension == halved src.
            left_ext: uv_w as i32,
            top_ext: uv_h as i32,
            left_rpt: 1,
            top_rpt: 1,
            right_rpt: 1,
            btm_rpt: 1,
        };
        out.planes[1] = uv_plane;
        out.planes[2] = uv_plane;
    } else {
        out.planes[1] = luma_plane;
        out.planes[2] = luma_plane;
    }

    DisplayError_kErrorNone
}
