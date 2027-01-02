//! Clean-room `#![no_std]` zero-alloc SDM Resource Allocator, QoS Engine, QSEED3 Scaler,
//! Source-Split Dual-Pipe & Inline-Rotator Planner (Phases 2, 4, 5).
//!
//! Replaces `sdm::ResourceAlloc::DoPrepare` + `PipeAllocSdma2::AcquirePipes` +
//! `ScalarConfigQseed3` + `QOSClient` + `InlineRotator`.
//!
//! Guarantees:
//!   - Zero heap allocations, zero mutex locks, zero syscalls on hot path.
//!   - Single FFI call per validate frame (`yas_sdm_resource_prepare`).
//!   - Strict QoS floor `>= default_qos` so DPU clocks/bandwidth never underrun.
//!   - Deterministic DMA-first / VIG-for-YUV-and-scaling pipe allocation matching SM8735/SM8750.

use crate::abi::{
    DisplayError_kErrorNone, DisplayError_kErrorNotSupported, DisplayError_kErrorResources,
};
use crate::precheck::YasHwCoreCaps;
use crate::qseed3::{compute_qseed3_dual_pipe, compute_qseed3_spec0, YasQseed3ConfigIn, YasScaleOut};
use crate::rect::YasRect;
use crate::strategy::{
    LFLAG_COLOR_TRANSFORM, LFLAG_HDR, LFLAG_IS_NOISE, LFLAG_SECURE, LFLAG_SOLID_FILL, LFLAG_YUV,
};

pub const MAX_HW_PIPES: usize = 16;
pub const MAX_HW_LAYERS: usize = 16;

// Matches `enum sdm::PipeType`
pub const PIPE_TYPE_UNUSED: u8 = 0;
pub const PIPE_TYPE_VIG: u8 = 1;
pub const PIPE_TYPE_RGB: u8 = 2;
pub const PIPE_TYPE_DMA: u8 = 3;
pub const PIPE_TYPE_CURSOR: u8 = 4;

// Matches `enum sdm::HWSubBlockType`
pub const SUBBLOCK_VIG: u8 = 0;
pub const SUBBLOCK_RGB: u8 = 1;
pub const SUBBLOCK_DMA: u8 = 2;
pub const SUBBLOCK_CURSOR: u8 = 3;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasHwPipeCap {
    pub pipe_id: u32,
    pub pipe_idx: i32,
    pub pipe_type: u8,
    pub sub_block_type: u8,
    pub is_virtual: u8,
    pub block_sec_ui: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasPipeTable {
    pub count: u32,
    pub _pad: u32,
    pub pipes: [YasHwPipeCap; MAX_HW_PIPES],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasQosData {
    pub valid: u8,
    pub _pad: [u8; 3],
    pub clock_hz: u32,
    pub rot_clock_hz: u32,
    pub ubwc_clock_hz: u32,
    pub core_ab_bps: u64,
    pub core_ib_bps: u64,
    pub llcc_ab_bps: u64,
    pub llcc_ib_bps: u64,
    pub dram_ab_bps: u64,
    pub dram_ib_bps: u64,
    pub rot_prefill_bw_bps: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasResLayerIn {
    pub src_rect: YasRect,
    pub dst_rect: YasRect,
    pub format: u32,
    pub solid_fill_color: u32,
    pub flags: u32,
    pub blending: i32,
    pub plane_alpha: u16,
    pub transform_bits: u16,
    pub bpp_x2: u8,
    pub is_ubwc: u8,
    pub is_fbt: u8,
    pub _pad: u8,
    pub buf_w: u32,
    pub buf_h: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasResPrepareIn {
    pub hw_layer_count: u32,
    pub mixer_w: u32,
    pub mixer_h: u32,
    pub fps: u32,
    pub v_total: u32,
    pub h_total: u32,
    pub max_sde_clk: u32,
    pub ib_fudge_x100: u32,
    pub default_qos: YasQosData,
    pub layers: [YasResLayerIn; MAX_HW_LAYERS],
}

impl Default for YasResPrepareIn {
    fn default() -> Self {
        Self {
            hw_layer_count: 0,
            mixer_w: 1280,
            mixer_h: 2772,
            fps: 120,
            v_total: 2848,
            h_total: 1370,
            max_sde_clk: 0,
            ib_fudge_x100: 125,
            default_qos: YasQosData::default(),
            layers: [YasResLayerIn::default(); MAX_HW_LAYERS],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasResPipeOut {
    pub pipe_id: u32,
    pub pipe_idx: i32,
    pub sub_block_type: u8,
    pub use_solidfill: u8,
    pub valid: u8,
    pub use_inline_rot: u8,
    pub z_order: u32,
    pub flags: u32,
    pub src_roi: YasRect,
    pub dst_roi: YasRect,
    pub solid_fill_color: u32,
    pub has_right_pipe: u8,
    pub right_sub_block_type: u8,
    pub scale_valid: u8,
    pub right_scale_valid: u8,
    pub right_pipe_id: u32,
    pub right_pipe_idx: i32,
    pub right_src_roi: YasRect,
    pub right_dst_roi: YasRect,
    pub scale: YasScaleOut,
    pub right_scale: YasScaleOut,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasResPrepareOut {
    pub error: i32,
    pub count: u8,
    pub _pad: [u8; 3],
    pub pipes: [YasResPipeOut; MAX_HW_LAYERS],
    pub qos: YasQosData,
}

impl Default for YasResPrepareOut {
    fn default() -> Self {
        Self {
            error: DisplayError_kErrorNotSupported,
            count: 0,
            _pad: [0; 3],
            pipes: [YasResPipeOut::default(); MAX_HW_LAYERS],
            qos: YasQosData::default(),
        }
    }
}

#[inline]
fn f32_abs(x: f32) -> f32 {
    if x < 0.0 { -x } else { x }
}

#[inline]
fn floor_nonneg_f32(v: f32) -> f32 {
    if v <= 0.0 { 0.0 } else { (v as u32) as f32 }
}

#[inline]
fn ceil_nonneg_f32(v: f32) -> f32 {
    if v <= 0.0 {
        0.0
    } else {
        let i = v as u32;
        if (i as f32) < v { (i + 1) as f32 } else { i as f32 }
    }
}

#[inline]
fn align_even_f32(v: f32) -> f32 {
    if v <= 0.0 {
        0.0
    } else {
        ((v as u32) & !1u32) as f32
    }
}

/// Computes standalone SM8735/SM8750 default display QoS floor (replaces `QOSClient::GetDisplayDefaultQosData`).
pub fn compute_default_qos(
    panel_w: u32,
    panel_h: u32,
    fps_in: u32,
    v_total_in: u32,
    h_total_in: u32,
    max_sde_clk: u32,
    ib_fudge_x100_in: u32,
    out: &mut YasQosData,
) -> i32 {
    *out = YasQosData::default();
    if panel_w == 0 || panel_h == 0 {
        return DisplayError_kErrorNotSupported;
    }
    let fps = if fps_in > 0 { fps_in as u64 } else { 120u64 };
    let v_tot = if v_total_in > 0 {
        v_total_in as u64
    } else {
        (panel_h as u64) + 76
    };
    let h_tot = if h_total_in > 0 {
        h_total_in as u64
    } else {
        (panel_w as u64) + 90
    };
    let fudge_x100 = if ib_fudge_x100_in >= 100 {
        ib_fudge_x100_in as u64
    } else {
        125u64
    };

    // Pixel clock + 5% safety margin (matches QOSClient::GetDisplayDefaultQosData)
    let raw_pclk = v_tot.saturating_mul(h_tot).saturating_mul(fps);
    let mut clk_hz = raw_pclk.saturating_mul(105) / 100;
    if max_sde_clk > 0 && clk_hz > max_sde_clk as u64 {
        clk_hz = max_sde_clk as u64;
    }

    // Default BW models 2 full-screen RGBA8888 UBWC layers (1.20x overhead) so DPU never underruns
    let single_layer_bps = (panel_w as u64)
        .saturating_mul(panel_h as u64)
        .saturating_mul(fps)
        .saturating_mul(4);
    let core_ab = (single_layer_bps.saturating_mul(2).saturating_mul(120)) / 100;
    let core_ib = (core_ab.saturating_mul(fudge_x100)) / 100;

    *out = YasQosData {
        valid: 1,
        _pad: [0; 3],
        clock_hz: clk_hz as u32,
        rot_clock_hz: 0,
        ubwc_clock_hz: clk_hz as u32,
        core_ab_bps: core_ab,
        core_ib_bps: core_ib,
        llcc_ab_bps: core_ab,
        llcc_ib_bps: core_ib,
        dram_ab_bps: core_ab,
        dram_ib_bps: core_ib,
        rot_prefill_bw_bps: 0,
    };
    DisplayError_kErrorNone
}

/// Checks whether a buffer format is supported by inline or offline rotator HW.
#[inline]
pub fn is_rotator_format(hw: &YasHwCoreCaps, fmt: u32) -> bool {
    (hw.has_inline_rot != 0 && hw.inrot_fmts.contains(fmt))
        || (hw.has_rotator != 0 && hw.rot_fmts.contains(fmt))
}

/// Picks highest-`pipe_id` unused real pipe of `wanted_type` (matching SM8735 DMA/VIG descending order).
fn pick_real_pipe(
    table: &YasPipeTable,
    used: &mut [bool; MAX_HW_PIPES],
    wanted_type: u8,
) -> Option<YasHwPipeCap> {
    let n = (table.count as usize).min(MAX_HW_PIPES);
    let mut best_k: Option<usize> = None;
    let mut best_id: u32 = 0;
    let mut k = 0usize;
    while k < n {
        let p = table.pipes[k];
        if !used[k] && p.is_virtual == 0 && p.pipe_type == wanted_type && p.pipe_id > best_id {
            best_id = p.pipe_id;
            best_k = Some(k);
        }
        k += 1;
    }
    if let Some(idx) = best_k {
        used[idx] = true;
        Some(table.pipes[idx])
    } else {
        None
    }
}

fn alloc_pipe_for_layer(
    hw: &YasHwCoreCaps,
    table: &YasPipeTable,
    used: &mut [bool; MAX_HW_PIPES],
    fmt: u32,
    needs_vig: bool,
) -> Result<YasHwPipeCap, i32> {
    let dma_supported = hw.dma_fmts.is_empty() || hw.dma_fmts.contains(fmt);
    let vig_supported = hw.vig_fmts.is_empty() || hw.vig_fmts.contains(fmt);

    if needs_vig || !dma_supported {
        if !vig_supported {
            return Err(DisplayError_kErrorNotSupported);
        }
        pick_real_pipe(table, used, PIPE_TYPE_VIG).ok_or(DisplayError_kErrorResources)
    } else {
        // Unscaled RGB: allocate DMA first (preserving VIG for YUV/scaling), then RGB, then VIG
        pick_real_pipe(table, used, PIPE_TYPE_DMA)
            .or_else(|| pick_real_pipe(table, used, PIPE_TYPE_RGB))
            .or_else(|| {
                if vig_supported {
                    pick_real_pipe(table, used, PIPE_TYPE_VIG)
                } else {
                    None
                }
            })
            .ok_or(DisplayError_kErrorResources)
    }
}

/// Allocates SSPP pipes (single or source-split dual pipe), computes QSEED3 scaling,
/// handles inline rotation, and calculates QoS clock/BW votes for single-DPU frames.
pub fn resource_prepare(
    hw: &YasHwCoreCaps,
    pipe_table: &YasPipeTable,
    input: &YasResPrepareIn,
    out: &mut YasResPrepareOut,
) -> i32 {
    *out = YasResPrepareOut::default();
    let n = input.hw_layer_count as usize;
    if n == 0 || n > MAX_HW_LAYERS || input.mixer_w == 0 || input.mixer_h == 0 {
        out.error = DisplayError_kErrorNotSupported;
        return out.error;
    }

    let mixer = YasRect::new(0.0, 0.0, input.mixer_w as f32, input.mixer_h as f32);
    let single_pipe_max_w = if hw.max_pipe_width_dma > 0 {
        hw.max_pipe_width_dma
    } else if hw.max_pipe_width > 0 {
        hw.max_pipe_width
    } else {
        2560
    } as f32;
    let scaler_max_w = if hw.max_scaler_pipe_width > 0 {
        hw.max_scaler_pipe_width as f32
    } else {
        single_pipe_max_w
    };

    // Fast eligibility pass
    let mut solid_fill_count: u32 = 0;
    let mut i = 0usize;
    while i < n {
        let l = &input.layers[i];
        let is_secure = (l.flags & LFLAG_SECURE) != 0;
        if (!is_secure && (l.flags & LFLAG_HDR) != 0)
            || (l.flags & (LFLAG_IS_NOISE | LFLAG_COLOR_TRANSFORM)) != 0
        {
            out.error = DisplayError_kErrorNotSupported;
            return out.error;
        }
        if (l.flags & LFLAG_SOLID_FILL) != 0 {
            solid_fill_count += 1;
            if solid_fill_count > 2 {
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
        } else {
            if !l.src_rect.is_valid() || !l.dst_rect.is_valid() {
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
            let rot90 = (l.transform_bits & 4) != 0;
            if rot90 {
                let inrot_height_ok = hw.max_rotation_pipe_width == 0
                    || l.src_rect.height() <= hw.max_rotation_pipe_width as f32;
                if hw.has_inline_rot == 0
                    || (!hw.inrot_fmts.is_empty() && !hw.inrot_fmts.contains(l.format))
                    || !inrot_height_ok
                {
                    out.error = DisplayError_kErrorNotSupported;
                    return out.error;
                }
            }
            let sw = l.src_rect.width();
            let sh = l.src_rect.height();
            let dw = l.dst_rect.width();
            let dh = l.dst_rect.height();
            if validate_scaling(hw, sw, sh, dw, dh, rot90, l.is_ubwc != 0, false)
                != DisplayError_kErrorNone
            {
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
            let is_scaled = f32_abs((if rot90 { sh } else { sw }) - dw) > 0.001
                || f32_abs((if rot90 { sw } else { sh }) - dh) > 0.001;
            let max_single = if is_scaled { scaler_max_w } else { single_pipe_max_w };
            if (sw > max_single || dw > max_single) && hw.is_src_split == 0 {
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
            if sw > max_single * 2.0 || dw > max_single * 2.0 {
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
        }
        i += 1;
    }

    let mut used = [false; MAX_HW_PIPES];
    let fps = if input.fps > 0 { input.fps as u64 } else { 120u64 };
    let fudge_x100 = if input.ib_fudge_x100 >= 100 {
        input.ib_fudge_x100 as u64
    } else {
        125u64
    };

    let mut total_ab_bps: u64 = 0;
    let mut max_pipe_ib_bps: u64 = 0;
    let mut rot_prefill_bw_bps: u64 = 0;
    let v_tot = if input.v_total > 0 {
        input.v_total as u64
    } else {
        (input.mixer_h as u64) + 76
    };
    let h_tot = if input.h_total > 0 {
        input.h_total as u64
    } else {
        (input.mixer_w as u64) + 90
    };
    let raw_pclk = v_tot.saturating_mul(h_tot).saturating_mul(fps);
    let mut max_pipe_clk_hz: u64 = 0;

    i = 0;
    while i < n {
        let l = &input.layers[i];
        let clipped_dst = l.dst_rect.intersect(mixer);
        if !clipped_dst.is_valid() {
            out.error = DisplayError_kErrorNotSupported;
            return out.error;
        }

        if (l.flags & LFLAG_SOLID_FILL) != 0 {
            out.pipes[i] = YasResPipeOut {
                pipe_id: 0,
                pipe_idx: -1,
                sub_block_type: SUBBLOCK_DMA,
                use_solidfill: 1,
                valid: 1,
                use_inline_rot: 0,
                z_order: i as u32,
                flags: 0,
                src_roi: YasRect::ZERO,
                dst_roi: clipped_dst,
                solid_fill_color: l.solid_fill_color,
                has_right_pipe: 0,
                right_sub_block_type: 0,
                scale_valid: 0,
                right_scale_valid: 0,
                right_pipe_id: 0,
                right_pipe_idx: -1,
                right_src_roi: YasRect::ZERO,
                right_dst_roi: YasRect::ZERO,
                scale: YasScaleOut::default(),
                right_scale: YasScaleOut::default(),
            };
            i += 1;
            continue;
        }

        let flip_h = (l.transform_bits & 1) != 0;
        let flip_v = (l.transform_bits & 2) != 0;
        let rot90 = (l.transform_bits & 4) != 0;
        let orig_dw = l.dst_rect.width().max(1.0);
        let orig_dh = l.dst_rect.height().max(1.0);
        let eff_sw = if rot90 { l.src_rect.height() } else { l.src_rect.width() };
        let eff_sh = if rot90 { l.src_rect.width() } else { l.src_rect.height() };

        // Proportionally clip src_roi BEFORE flooring clipped_dst (and clamp deltas >= 0)
        // so fractional dst_rect coordinates never produce negative dl/dt that expand
        // clipped_src past fb_w/fb_h and trigger drm_atomic_plane_check -ENOSPC (28).
        let rx = eff_sw / orig_dw;
        let ry = eff_sh / orig_dh;
        let mut dl = ((clipped_dst.left - l.dst_rect.left) * rx).max(0.0);
        let mut dt = ((clipped_dst.top - l.dst_rect.top) * ry).max(0.0);
        let mut dr = ((l.dst_rect.right - clipped_dst.right) * rx).max(0.0);
        let mut db = ((l.dst_rect.bottom - clipped_dst.bottom) * ry).max(0.0);
        // Snap clipped_dst to integer pixels matching HWDeviceDRM::SetRect (UINT32 truncation)
        let clipped_dst = YasRect::new(
            floor_nonneg_f32(clipped_dst.left),
            floor_nonneg_f32(clipped_dst.top),
            floor_nonneg_f32(clipped_dst.right),
            floor_nonneg_f32(clipped_dst.bottom),
        );
        if !clipped_dst.is_valid() {
            out.error = DisplayError_kErrorNotSupported;
            return out.error;
        }
        if rot90 {
            let tmp = dl;
            dl = dt;
            dt = dr;
            dr = db;
            db = tmp;
        }
        if flip_h {
            let tmp = dl;
            dl = dr;
            dr = tmp;
        }
        if flip_v {
            let tmp = dt;
            dt = db;
            db = tmp;
        }
        let mut clipped_src = YasRect::new(
            (l.src_rect.left + dl).max(0.0),
            (l.src_rect.top + dt).max(0.0),
            l.src_rect.right - dr,
            l.src_rect.bottom - db,
        );
        let fb_max_w = if l.buf_w > 0 { l.buf_w as f32 } else { f32::MAX };
        let fb_max_h = if l.buf_h > 0 { l.buf_h as f32 } else { f32::MAX };
        clipped_src.right = clipped_src.right.min(fb_max_w);
        clipped_src.bottom = clipped_src.bottom.min(fb_max_h);
        let is_yuv = (l.flags & LFLAG_YUV) != 0 || l.format >= 0x100;
        let mut sub_span_x = 0.0f32;
        let mut sub_span_y = 0.0f32;
        let mut sub_frac_l = 0.0f32;
        let mut sub_frac_t = 0.0f32;
        let mut has_subpixel = false;
        if is_yuv {
            // SDE SSPP hardware requires 2-pixel aligned (even) source origin & dimensions for YUV 4:2:0.
            // UBWC YUV slivers narrower than 4px fall back to GPU to prevent SSPP tile-fetch underflow.
            clipped_src.left = align_even_f32(clipped_src.left).max(0.0);
            clipped_src.top = align_even_f32(clipped_src.top).max(0.0);
            clipped_src.right = align_even_f32(clipped_src.right).min(fb_max_w);
            clipped_src.bottom = align_even_f32(clipped_src.bottom).min(fb_max_h);
            let min_yuv = if l.is_ubwc != 0 { 4.0 } else { 2.0 };
            if clipped_src.width() < min_yuv
                || clipped_src.height() < min_yuv
                || clipped_dst.width() < min_yuv
                || clipped_dst.height() < min_yuv
            {
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
        } else if !rot90 && !flip_h && !flip_v {
            // Preserve exact sub-pixel origin & span for unrotated RGB layers via Spec 0 QSEED3.
            // Clamp ceil(right/bottom) to fb_max_w/fb_max_h so drm_atomic_plane_check never
            // rejects with -ENOSPC (28).
            let exact_w = clipped_src.width();
            let exact_h = clipped_src.height();
            let fl = floor_nonneg_f32(clipped_src.left);
            let ft = floor_nonneg_f32(clipped_src.top);
            let cr = ceil_nonneg_f32(clipped_src.right).min(fb_max_w);
            let cb = ceil_nonneg_f32(clipped_src.bottom).min(fb_max_h);
            let frac_l = clipped_src.left - fl;
            let frac_t = clipped_src.top - ft;
            clipped_src = YasRect::new(fl, ft, cr, cb);
            if exact_w > 0.0 && exact_h > 0.0 {
                sub_span_x = exact_w.min(clipped_src.width());
                sub_span_y = exact_h.min(clipped_src.height());
                sub_frac_l = frac_l;
                sub_frac_t = frac_t;
                has_subpixel = f32_abs(frac_l) > 1e-4
                    || f32_abs(frac_t) > 1e-4
                    || f32_abs(sub_span_x - clipped_src.width()) > 1e-4
                    || f32_abs(sub_span_y - clipped_src.height()) > 1e-4;
            }
        } else {
            // Snap transformed RGB src_roi to integer pixels without trimming the right/bottom edge
            clipped_src.left = floor_nonneg_f32(clipped_src.left);
            clipped_src.top = floor_nonneg_f32(clipped_src.top);
            clipped_src.right = ceil_nonneg_f32(clipped_src.right).min(fb_max_w);
            clipped_src.bottom = ceil_nonneg_f32(clipped_src.bottom).min(fb_max_h);
        }
        if !clipped_src.is_valid() {
            out.error = DisplayError_kErrorNotSupported;
            return out.error;
        }
        if rot90
            && hw.max_rotation_pipe_width > 0
            && clipped_src.height() > hw.max_rotation_pipe_width as f32
        {
            out.error = DisplayError_kErrorNotSupported;
            return out.error;
        }
        let cur_sw = if rot90 { clipped_src.height() } else { clipped_src.width() };
        let cur_sh = if rot90 { clipped_src.width() } else { clipped_src.height() };
        let cur_dw = clipped_dst.width();
        let cur_dh = clipped_dst.height();
        if validate_scaling(hw, clipped_src.width(), clipped_src.height(), cur_dw, cur_dh, rot90, l.is_ubwc != 0, false)
            != DisplayError_kErrorNone
        {
            out.error = DisplayError_kErrorNotSupported;
            return out.error;
        }
        let is_scaled = f32_abs(cur_sw - cur_dw) > 0.001 || f32_abs(cur_sh - cur_dh) > 0.001 || has_subpixel;
        let max_single = if is_scaled { scaler_max_w } else { single_pipe_max_w };
        let needs_split = !rot90 && (cur_sw > max_single || cur_dw > max_single) && hw.is_src_split != 0;
        let needs_vig = is_yuv || is_scaled || rot90;

        let left_pipe = match alloc_pipe_for_layer(hw, pipe_table, &mut used, l.format, needs_vig) {
            Ok(p) => p,
            Err(e) => {
                out.error = e;
                return e;
            }
        };

        let mut pipe_out = YasResPipeOut {
            pipe_id: left_pipe.pipe_id,
            pipe_idx: left_pipe.pipe_idx,
            sub_block_type: left_pipe.sub_block_type,
            use_solidfill: 0,
            valid: 1,
            use_inline_rot: if rot90 { 1 } else { 0 },
            z_order: i as u32,
            flags: 0,
            src_roi: clipped_src,
            dst_roi: clipped_dst,
            solid_fill_color: 0,
            has_right_pipe: 0,
            right_sub_block_type: 0,
            scale_valid: 0,
            right_scale_valid: 0,
            right_pipe_id: 0,
            right_pipe_idx: -1,
            right_src_roi: YasRect::ZERO,
            right_dst_roi: YasRect::ZERO,
            scale: YasScaleOut::default(),
            right_scale: YasScaleOut::default(),
        };

        if needs_split {
            let right_pipe = match alloc_pipe_for_layer(hw, pipe_table, &mut used, l.format, needs_vig) {
                Ok(p) => p,
                Err(e) => {
                    out.error = e;
                    return e;
                }
            };
            let split_src_w = align_even_f32(clipped_src.width() * 0.5).max(2.0);
            let split_dst_w = align_even_f32(clipped_dst.width() * 0.5).max(2.0);
            let (left_src, right_src) = if flip_h {
                (
                    YasRect::new(
                        clipped_src.right - split_src_w,
                        clipped_src.top,
                        clipped_src.right,
                        clipped_src.bottom,
                    ),
                    YasRect::new(
                        clipped_src.left,
                        clipped_src.top,
                        clipped_src.right - split_src_w,
                        clipped_src.bottom,
                    ),
                )
            } else {
                (
                    YasRect::new(
                        clipped_src.left,
                        clipped_src.top,
                        clipped_src.left + split_src_w,
                        clipped_src.bottom,
                    ),
                    YasRect::new(
                        clipped_src.left + split_src_w,
                        clipped_src.top,
                        clipped_src.right,
                        clipped_src.bottom,
                    ),
                )
            };
            let left_dst = YasRect::new(
                clipped_dst.left,
                clipped_dst.top,
                clipped_dst.left + split_dst_w,
                clipped_dst.bottom,
            );
            let right_dst = YasRect::new(
                clipped_dst.left + split_dst_w,
                clipped_dst.top,
                clipped_dst.right,
                clipped_dst.bottom,
            );

            pipe_out.src_roi = left_src;
            pipe_out.dst_roi = left_dst;
            pipe_out.has_right_pipe = 1;
            pipe_out.right_pipe_id = right_pipe.pipe_id;
            pipe_out.right_pipe_idx = right_pipe.pipe_idx;
            pipe_out.right_sub_block_type = right_pipe.sub_block_type;
            pipe_out.right_src_roi = right_src;
            pipe_out.right_dst_roi = right_dst;

            if is_scaled || is_yuv {
                let full_cfg = YasQseed3ConfigIn {
                    roi_x: clipped_src.left as u32,
                    roi_y: clipped_src.top as u32,
                    roi_w: clipped_src.width() as u32,
                    roi_h: clipped_src.height() as u32,
                    buf_w: l.buf_w,
                    buf_h: l.buf_h,
                    span_x: if has_subpixel { sub_span_x } else { clipped_src.width() },
                    span_y: if has_subpixel { sub_span_y } else { clipped_src.height() },
                    frac_left: if has_subpixel { sub_frac_l } else { 0.0 },
                    frac_top: if has_subpixel { sub_frac_t } else { 0.0 },
                    dst_w: clipped_dst.width() as u32,
                    dst_h: clipped_dst.height() as u32,
                    h_decimation: 1,
                    v_decimation: 1,
                    qseed3_version: hw.qseed3_version,
                    is_yuv420: if is_yuv { 1 } else { 0 },
                    use_4tap_separable: 0,
                    _pad: [0; 3],
                };
                let (mut l_rw, mut r_rx, mut r_rw) = (0u32, 0u32, 0u32);
                if compute_qseed3_dual_pipe(
                    &full_cfg,
                    split_dst_w as u32,
                    &mut pipe_out.scale,
                    &mut pipe_out.right_scale,
                    &mut l_rw,
                    &mut r_rx,
                    &mut r_rw,
                ) == DisplayError_kErrorNone
                {
                    pipe_out.src_roi = YasRect::new(
                        clipped_src.left,
                        clipped_src.top,
                        clipped_src.left + (l_rw as f32),
                        clipped_src.bottom,
                    );
                    pipe_out.right_src_roi = YasRect::new(
                        r_rx as f32,
                        clipped_src.top,
                        (r_rx + r_rw) as f32,
                        clipped_src.bottom,
                    );
                    pipe_out.scale_valid = pipe_out.scale.enable_scale;
                    pipe_out.right_scale_valid = pipe_out.right_scale.enable_scale;
                }
            }
        } else if is_scaled || is_yuv {
            let (roi_x, roi_y, buf_w, buf_h) = if rot90 {
                // Inline rotation outputs an exact cur_sw x cur_sh buffer to SSPP
                (0u32, 0u32, cur_sw as u32, cur_sh as u32)
            } else {
                (clipped_src.left as u32, clipped_src.top as u32, l.buf_w, l.buf_h)
            };
            let cfg = YasQseed3ConfigIn {
                roi_x,
                roi_y,
                roi_w: cur_sw as u32,
                roi_h: cur_sh as u32,
                buf_w,
                buf_h,
                span_x: if has_subpixel && !rot90 { sub_span_x } else { cur_sw },
                span_y: if has_subpixel && !rot90 { sub_span_y } else { cur_sh },
                frac_left: if has_subpixel && !rot90 { sub_frac_l } else { 0.0 },
                frac_top: if has_subpixel && !rot90 { sub_frac_t } else { 0.0 },
                dst_w: cur_dw as u32,
                dst_h: cur_dh as u32,
                h_decimation: 1,
                v_decimation: 1,
                qseed3_version: hw.qseed3_version,
                is_yuv420: if is_yuv { 1 } else { 0 },
                use_4tap_separable: 0,
                _pad: [0; 3],
            };
            if compute_qseed3_spec0(&cfg, &mut pipe_out.scale) == DisplayError_kErrorNone {
                pipe_out.scale_valid = pipe_out.scale.enable_scale;
            }
        }

        // Bandwidth calculation in bytes/sec (integer arithmetic, zero float division)
        let w_u64 = (cur_sw as u64).max(1);
        let h_u64 = (cur_sh as u64).max(1);
        let bpp_x2 = if l.bpp_x2 > 0 { l.bpp_x2 as u64 } else { 8u64 };
        let raw_bps = (w_u64 * h_u64 * fps * bpp_x2) / 2;
        let overhead_x100 = if rot90 {
            135u64 // Inline rotation adds tile-fetch overhead
        } else if l.is_ubwc != 0 {
            120u64
        } else {
            125u64
        };
        let pipe_ab = (raw_bps * overhead_x100) / 100;
        let mut pipe_ib = (pipe_ab * fudge_x100) / 100;
        if cur_sh > cur_dh && cur_dh > 0.0 {
            let v_num = cur_sh as u64;
            let v_den = (cur_dh as u64).max(1);
            let pipe_clk = (raw_pclk.saturating_mul(v_num) / v_den).saturating_mul(105) / 100;
            if pipe_clk > max_pipe_clk_hz {
                max_pipe_clk_hz = pipe_clk;
            }
            pipe_ib = pipe_ib.saturating_mul(v_num) / v_den;
        }
        if cur_sw > cur_dw && cur_dw > 0.0 {
            let h_num = cur_sw as u64;
            let h_den = (cur_dw as u64).max(1);
            let pipe_clk = (raw_pclk.saturating_mul(h_num) / h_den).saturating_mul(105) / 100;
            if pipe_clk > max_pipe_clk_hz {
                max_pipe_clk_hz = pipe_clk;
            }
        }

        total_ab_bps = total_ab_bps.saturating_add(pipe_ab);
        if pipe_ib > max_pipe_ib_bps {
            max_pipe_ib_bps = pipe_ib;
        }
        if rot90 {
            rot_prefill_bw_bps = rot_prefill_bw_bps.saturating_add(pipe_ab / 4);
        }

        out.pipes[i] = pipe_out;
        i += 1;
    }

    // Compute display QoS clock & AB/IB bandwidth votes with strict default_qos floor
    let mut fallback_default = YasQosData::default();
    let def_qos = if input.default_qos.valid != 0 {
        &input.default_qos
    } else {
        let _ = compute_default_qos(
            input.mixer_w,
            input.mixer_h,
            input.fps,
            input.v_total,
            input.h_total,
            input.max_sde_clk,
            input.ib_fudge_x100,
            &mut fallback_default,
        );
        &fallback_default
    };

    let pclk_with_margin = raw_pclk.saturating_mul(105) / 100;
    // If a downscaled SSPP pipe requires a core clock exceeding the hardware CESTA cap,
    // reject cleanly so strategy falls back to GPU composition instead of dropping the commit
    // in kernel sde_cesta_clk_bw_check (-E2BIG / -7).
    if input.max_sde_clk > 0 && max_pipe_clk_hz > input.max_sde_clk as u64 {
        out.error = DisplayError_kErrorNotSupported;
        return out.error;
    }
    let mut clk_hz = pclk_with_margin
        .max(max_pipe_clk_hz)
        .max(def_qos.clock_hz as u64);
    if input.max_sde_clk > 0 && clk_hz > input.max_sde_clk as u64 {
        clk_hz = input.max_sde_clk as u64;
    }

    let core_ab = total_ab_bps.max(def_qos.core_ab_bps);
    let core_ib = ((core_ab.saturating_mul(fudge_x100)) / 100)
        .max(max_pipe_ib_bps)
        .max(def_qos.core_ib_bps);
    let llcc_ab = core_ab.max(def_qos.llcc_ab_bps);
    let llcc_ib = core_ib.max(def_qos.llcc_ib_bps);
    let dram_ab = core_ab.max(def_qos.dram_ab_bps);
    let dram_ib = core_ib.max(def_qos.dram_ib_bps);
    let ubwc_clk = (clk_hz as u32).max(def_qos.ubwc_clock_hz);

    out.count = n as u8;
    out.qos = YasQosData {
        valid: 1,
        _pad: [0; 3],
        clock_hz: clk_hz as u32,
        rot_clock_hz: if rot_prefill_bw_bps > 0 { clk_hz as u32 } else { 0 },
        ubwc_clock_hz: ubwc_clk,
        core_ab_bps: core_ab,
        core_ib_bps: core_ib,
        llcc_ab_bps: llcc_ab,
        llcc_ib_bps: llcc_ib,
        dram_ab_bps: dram_ab,
        dram_ib_bps: dram_ib,
        rot_prefill_bw_bps,
    };
    out.error = DisplayError_kErrorNone;
    DisplayError_kErrorNone
}

/// Clean-room `#![no_std]` equivalent of `ResourceImpl::ValidateScaling` /
/// `ScalarConfigQseed3::ValidateScaling` for SM8750/SM8735 DPU SSPP pipes.
pub fn validate_scaling(
    hw: &YasHwCoreCaps,
    src_w_in: f32,
    src_h_in: f32,
    dst_w: f32,
    dst_h: f32,
    rotate90: bool,
    is_ubwc: bool,
    use_rotator_downscale: bool,
) -> i32 {
    if src_w_in <= 0.0 || src_h_in <= 0.0 || dst_w <= 0.0 || dst_h <= 0.0 {
        return DisplayError_kErrorNotSupported;
    }
    let (src_w, src_h) = if rotate90 {
        (src_h_in, src_w_in)
    } else {
        (src_w_in, src_h_in)
    };
    let scale_x = src_w / dst_w;
    let scale_y = src_h / dst_h;
    let eps = 0.001f32;

    let max_up = if hw.max_scale_up > 0 {
        hw.max_scale_up as f32
    } else {
        20.0
    };
    if (1.0 / scale_x) > max_up + eps || (1.0 / scale_y) > max_up + eps {
        return DisplayError_kErrorNotSupported;
    }

    let base_down = if hw.max_scale_down > 0 {
        hw.max_scale_down as f32
    } else {
        4.0
    };
    let max_down = if rotate90 && !use_rotator_downscale && hw.has_inline_rot != 0 && hw.inrot_max_downscale > 0.0 {
        hw.inrot_max_downscale
    } else if use_rotator_downscale && hw.has_rotator != 0 {
        base_down * 4.0
    } else if hw.has_decimation != 0 && !is_ubwc {
        base_down * 16.0
    } else {
        base_down
    };

    if scale_x > max_down + eps || scale_y > max_down + eps {
        return DisplayError_kErrorNotSupported;
    }
    DisplayError_kErrorNone
}

/// Exact clean-room match of `ResourceAlloc::GetDefaultCompressionRatio` for UBWC bandwidth modeling.
pub fn compression_ratio(
    fmt: u32,
    is_solid_ubwc: bool,
    is_rotator_dst: bool,
    is_ubwc_v4: bool,
) -> f32 {
    if is_solid_ubwc {
        return if is_ubwc_v4 { 7.5 } else { 4.0 };
    }
    match fmt {
        0x00c | 0x00d => {
            if is_rotator_dst { 1.26 } else { 1.46 }
        }
        0x017 | 0x018 => 1.22,
        0x207 => {
            if is_rotator_dst { 1.23 } else { 1.26 }
        }
        0x20a => {
            if is_ubwc_v4 {
                if is_rotator_dst { 1.23 } else { 1.26 }
            } else {
                1.22
            }
        }
        0x20b => 1.22,
        _ => 1.0,
    }
}

#[cfg(test)]
mod yuv_align_tests {
    use super::*;

    #[test]
    fn resource_prepare_aligns_odd_yuv_src_crop_even() {
        let mut hw = YasHwCoreCaps::default();
        hw.num_vig_pipe = 2;
        hw.num_dma_pipe = 4;
        hw.max_pipe_width = 2560;
        hw.max_pipe_width_dma = 2560;
        hw.max_mixer_width = 2560;
        hw.max_scale_up = 20;
        hw.max_scale_down = 4;

        let mut pt = YasPipeTable::default();
        pt.count = 1;
        pt.pipes[0] = YasHwPipeCap {
            pipe_id: 121,
            pipe_idx: 1,
            sub_block_type: SUBBLOCK_VIG,
            pipe_type: PIPE_TYPE_VIG,
            ..Default::default()
        };

        let mut pin = YasResPrepareIn::default();
        pin.hw_layer_count = 1;
        pin.mixer_w = 1280;
        pin.mixer_h = 2772;
        pin.fps = 120;
        pin.max_sde_clk = 660_000_000;
        pin.layers[0] = YasResLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 1080.0, 1920.0),
            dst_rect: YasRect::new(-44.0, 248.0, 1236.0, 2523.0),
            format: 0x101,
            flags: LFLAG_YUV,
            bpp_x2: 3,
            ..Default::default()
        };
        let mut pout = YasResPrepareOut::default();
        assert_eq!(resource_prepare(&hw, &pt, &pin, &mut pout), DisplayError_kErrorNone);
        let sr = pout.pipes[0].src_roi;
        assert_eq!((sr.left as u32) & 1, 0);
        assert_eq!((sr.top as u32) & 1, 0);
        assert_eq!((sr.width() as u32) & 1, 0);
        assert_eq!((sr.height() as u32) & 1, 0);
        let p0 = pout.pipes[0].scale.planes[0];
        assert_eq!(p0.src_width as i32, (sr.width() as i32) + p0.left_ftch + p0.right_ftch);
        assert_eq!(p0.left_ext, p0.src_width as i32);
        assert_eq!(pout.pipes[0].scale.dst_width, pout.pipes[0].dst_roi.width() as u32);
        assert_eq!(pout.pipes[0].scale.dst_height, pout.pipes[0].dst_roi.height() as u32);
    }

    #[test]
    fn resource_prepare_rejects_tiny_ubwc_yuv_sliver_on_swipe() {
        let mut hw = YasHwCoreCaps::default();
        hw.num_vig_pipe = 2;
        hw.num_dma_pipe = 4;
        hw.max_pipe_width = 2560;
        hw.max_pipe_width_dma = 2560;
        hw.max_mixer_width = 2560;
        hw.max_scale_up = 20;
        hw.max_scale_down = 4;

        let mut pt = YasPipeTable::default();
        pt.count = 1;
        pt.pipes[0] = YasHwPipeCap {
            pipe_id: 121,
            pipe_idx: 1,
            sub_block_type: SUBBLOCK_VIG,
            pipe_type: PIPE_TYPE_VIG,
            ..Default::default()
        };

        let mut pin = YasResPrepareIn::default();
        pin.hw_layer_count = 1;
        pin.mixer_w = 1280;
        pin.mixer_h = 2772;
        pin.fps = 120;
        pin.max_sde_clk = 660_000_000;
        pin.layers[0] = YasResLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 1080.0, 1920.0),
            dst_rect: YasRect::new(-1277.0, 248.0, 3.0, 2523.0),
            format: 0x207,
            flags: LFLAG_YUV,
            is_ubwc: 1,
            bpp_x2: 3,
            ..Default::default()
        };
        let mut pout = YasResPrepareOut::default();
        assert_eq!(resource_prepare(&hw, &pt, &pin, &mut pout), DisplayError_kErrorNotSupported);
    }

    #[test]
    fn resource_prepare_wallpaper_bbq_spec0_qseed3_alignment() {
        let mut hw = YasHwCoreCaps::default();
        hw.num_vig_pipe = 2;
        hw.num_dma_pipe = 4;
        hw.max_pipe_width = 2560;
        hw.max_pipe_width_dma = 2560;
        hw.max_mixer_width = 2560;
        hw.max_scale_up = 20;
        hw.max_scale_down = 4;
        hw.has_qseed3 = 1;
        hw.qseed3_version = crate::qseed3::QSEED3_VER_V3LITE_V10;

        let mut pt = YasPipeTable::default();
        pt.count = 1;
        pt.pipes[0] = YasHwPipeCap {
            pipe_id: 121,
            pipe_idx: 1,
            sub_block_type: SUBBLOCK_VIG,
            pipe_type: PIPE_TYPE_VIG,
            ..Default::default()
        };

        let mut pin = YasResPrepareIn::default();
        pin.hw_layer_count = 1;
        pin.mixer_w = 1280;
        pin.mixer_h = 2772;
        pin.fps = 120;
        pin.max_sde_clk = 660_000_000;
        pin.layers[0] = YasResLayerIn {
            src_rect: YasRect::new(175.646835, 123.902000, 1316.905518, 2594.811035),
            dst_rect: YasRect::new(0.0, 0.0, 1280.0, 2772.0),
            format: 0x02,
            bpp_x2: 8,
            is_ubwc: 1,
            buf_w: 1536,
            buf_h: 2720,
            ..Default::default()
        };
        let mut pout = YasResPrepareOut::default();
        assert_eq!(resource_prepare(&hw, &pt, &pin, &mut pout), DisplayError_kErrorNone);
        let pipe = pout.pipes[0];
        assert_eq!(pipe.src_roi, YasRect::new(175.0, 123.0, 1317.0, 2595.0));
        let p0 = pipe.scale.planes[0];
        assert_eq!(p0.init_phase_x, 1259239);
        assert_eq!(p0.init_phase_y, 1794121);
        assert_eq!(p0.left_ftch, 5);
        assert_eq!(p0.right_ftch, 5);
        assert_eq!(p0.top_ftch, 1);
        assert_eq!(p0.btm_ftch, 1);
        assert_eq!(p0.left_ext, 1152);
        assert_eq!(p0.top_ext, 2474);
        assert_eq!(p0.preload_x, 12);
        assert_eq!(p0.preload_y, 4);
    }

    #[test]
    fn inline_rot_rejects_src_height_above_max_rotation_pipe_width() {
        use crate::precheck::{
            precheck_run, YasDispCaps, YasPrecheckIn, YasPrecheckLayerIn, YasPrecheckOut,
        };

        let mut hw = YasHwCoreCaps::default();
        hw.num_vig_pipe = 2;
        hw.num_dma_pipe = 4;
        hw.num_blending_stages = 11;
        hw.max_pipe_width = 5120;
        hw.max_pipe_width_dma = 5120;
        hw.max_scaler_pipe_width = 2560;
        hw.max_mixer_width = 2560;
        hw.max_rotation_pipe_width = 1088; // SM8735 DPU in_rot_maxheight
        hw.max_scale_up = 20;
        hw.max_scale_down = 4;
        hw.inrot_max_downscale = 2.2;
        hw.is_src_split = 1;
        hw.has_qseed3 = 1;
        hw.has_inline_rot = 1;
        hw.vig_fmts.banks[0] = 1u64 << 12;   // kFormatRGBA8888Ubwc
        hw.inrot_fmts.banks[0] = 1u64 << 12; // kFormatRGBA8888Ubwc

        let disp = YasDispCaps {
            mixer_w: 1280,
            mixer_h: 2772,
            fb_w: 1280,
            fb_h: 2772,
            max_mixer_stages: 11,
            is_video_mode: 0,
            is_primary: 1,
            _pad: [0; 2],
        };

        // Case 1: Full-screen landscape game (2772x1280 ROT_90 -> 1280x2772).
        // src_rect.height = 1280 > 1088 -> MUST fall back to GPU/CLIENT.
        let mut pc_in = YasPrecheckIn::default();
        pc_in.app_layer_count = 1;
        pc_in.layers[0] = YasPrecheckLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 2772.0, 1280.0),
            dst_rect: YasRect::new(0.0, 0.0, 1280.0, 2772.0),
            format: 12,
            buf_w: 2816,
            buf_h: 1280,
            transform_bits: 4, // ROT_90
            ..Default::default()
        };
        let mut pc_out = YasPrecheckOut::default();
        precheck_run(&hw, &disp, &pc_in, &mut pc_out);
        assert_eq!(pc_out.unsupported_mask & 1, 1);

        let mut pt = YasPipeTable::default();
        pt.count = 1;
        pt.pipes[0] = YasHwPipeCap {
            pipe_id: 121,
            pipe_idx: 1,
            sub_block_type: SUBBLOCK_VIG,
            pipe_type: PIPE_TYPE_VIG,
            ..Default::default()
        };
        let mut pin = YasResPrepareIn::default();
        pin.hw_layer_count = 1;
        pin.mixer_w = 1280;
        pin.mixer_h = 2772;
        pin.fps = 120;
        pin.max_sde_clk = 660_000_000;
        pin.layers[0] = YasResLayerIn {
            src_rect: YasRect::new(0.0, 0.0, 2772.0, 1280.0),
            dst_rect: YasRect::new(0.0, 0.0, 1280.0, 2772.0),
            format: 12,
            transform_bits: 4, // ROT_90
            bpp_x2: 8,
            is_ubwc: 1,
            buf_w: 2816,
            buf_h: 1280,
            ..Default::default()
        };
        let mut pout = YasResPrepareOut::default();
        assert_eq!(
            resource_prepare(&hw, &pt, &pin, &mut pout),
            DisplayError_kErrorNotSupported
        );

        // Case 2: 1920x1080 ROT_90 (src_rect.height = 1080 <= 1088) -> MUST succeed.
        pc_in.layers[0].src_rect = YasRect::new(0.0, 0.0, 1920.0, 1080.0);
        pc_in.layers[0].dst_rect = YasRect::new(0.0, 0.0, 1080.0, 1920.0);
        pc_in.layers[0].buf_w = 1920;
        pc_in.layers[0].buf_h = 1080;
        pc_out = YasPrecheckOut::default();
        precheck_run(&hw, &disp, &pc_in, &mut pc_out);
        assert_eq!(pc_out.unsupported_mask & 1, 0);

        pin.layers[0].src_rect = YasRect::new(0.0, 0.0, 1920.0, 1080.0);
        pin.layers[0].dst_rect = YasRect::new(0.0, 0.0, 1080.0, 1920.0);
        pin.layers[0].buf_w = 1920;
        pin.layers[0].buf_h = 1080;
        pout = YasResPrepareOut::default();
        assert_eq!(
            resource_prepare(&hw, &pt, &pin, &mut pout),
            DisplayError_kErrorNone
        );
        assert_eq!(pout.pipes[0].use_inline_rot, 1);
    }
}
