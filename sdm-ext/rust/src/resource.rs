//! Clean-room `#![no_std]` zero-alloc SDM Single-DPU Resource Allocator & QoS Engine.
//!
//! Replaces `sdm::ResourceAlloc::DoPrepare` + `PipeAllocSdma2::AcquirePipes` +
//! `DestScalarConfig` + `ScalarConfigQseed3::ApplyDestScaleConfig` + `QOSClient`
//! for standard single-DPU, single-LM, unscaled UI/scroll/game/shade/blur frames.
//!
//! Guarantees:
//!   - Zero heap allocations, zero mutex locks, zero syscalls on hot path.
//!   - Single FFI call per validate frame (`yas_sdm_resource_prepare`).
//!   - Strict QoS floor `>= default_qos` so DPU clocks/bandwidth never underrun.
//!   - Deterministic DMA-first / VIG-for-YUV pipe allocation matching SM8735/SM8750 SSPP order.

use crate::abi::{
    DisplayError_kErrorNone, DisplayError_kErrorNotSupported, DisplayError_kErrorResources,
};
use crate::precheck::YasHwCoreCaps;
use crate::rect::YasRect;
use crate::strategy::{
    LFLAG_COLOR_TRANSFORM, LFLAG_HDR, LFLAG_IS_NOISE, LFLAG_SOLID_FILL, LFLAG_YUV,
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
    pub _pad: u8,
    pub z_order: u32,
    pub flags: u32,
    pub src_roi: YasRect,
    pub dst_roi: YasRect,
    pub solid_fill_color: u32,
    pub _pad2: u32,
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

/// Allocates SSPP pipes, computes clipped ROIs, and calculates QoS clock/BW for single-DPU frames.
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

    // Fast eligibility pass: delegate scaling, 90/270 rot, wide split, HDR, or noise to orig
    let mut solid_fill_count: u32 = 0;
    let mut i = 0usize;
    while i < n {
        let l = &input.layers[i];
        if (l.flags & (LFLAG_HDR | LFLAG_IS_NOISE | LFLAG_COLOR_TRANSFORM)) != 0 {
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
            if (l.transform_bits & 4) != 0 {
                // 90/270 deg rotation -> delegate to orig rotator / inline-rot path
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
            if !l.src_rect.is_valid() || !l.dst_rect.is_valid() {
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
            let sw = l.src_rect.width();
            let sh = l.src_rect.height();
            let dw = l.dst_rect.width();
            let dh = l.dst_rect.height();
            // Require exact unscaled (1:1) integral crop so QSEED3 LUT/phase config is bypassed cleanly
            if f32_abs(sw - dw) > 0.001 || f32_abs(sh - dh) > 0.001 {
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
            if sw > single_pipe_max_w || dw > single_pipe_max_w {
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
                _pad: 0,
                z_order: i as u32,
                flags: 0,
                src_roi: YasRect::ZERO,
                dst_roi: clipped_dst,
                solid_fill_color: l.solid_fill_color,
                _pad2: 0,
            };
            i += 1;
            continue;
        }

        // Clip src_roi by exact pixel offset if dst_rect extended outside mixer bounds
        let dl = clipped_dst.left - l.dst_rect.left;
        let dt = clipped_dst.top - l.dst_rect.top;
        let dr = l.dst_rect.right - clipped_dst.right;
        let db = l.dst_rect.bottom - clipped_dst.bottom;
        let clipped_src = YasRect::new(
            l.src_rect.left + dl,
            l.src_rect.top + dt,
            l.src_rect.right - dr,
            l.src_rect.bottom - db,
        );
        if !clipped_src.is_valid() {
            out.error = DisplayError_kErrorNotSupported;
            return out.error;
        }

        let is_yuv = (l.flags & LFLAG_YUV) != 0 || l.format >= 0x100;
        let dma_supported = hw.dma_fmts.is_empty() || hw.dma_fmts.contains(l.format);
        let vig_supported = hw.vig_fmts.is_empty() || hw.vig_fmts.contains(l.format);

        let chosen = if is_yuv || !dma_supported {
            if !vig_supported {
                out.error = DisplayError_kErrorNotSupported;
                return out.error;
            }
            pick_real_pipe(pipe_table, &mut used, PIPE_TYPE_VIG)
        } else {
            // Unscaled RGB: allocate DMA first (preserving VIG for YUV/scaling), then RGB, then VIG
            pick_real_pipe(pipe_table, &mut used, PIPE_TYPE_DMA)
                .or_else(|| pick_real_pipe(pipe_table, &mut used, PIPE_TYPE_RGB))
                .or_else(|| {
                    if vig_supported {
                        pick_real_pipe(pipe_table, &mut used, PIPE_TYPE_VIG)
                    } else {
                        None
                    }
                })
        };

        let pipe = match chosen {
            Some(p) => p,
            None => {
                out.error = DisplayError_kErrorResources;
                return out.error;
            }
        };

        // Bandwidth calculation in bytes/sec (integer arithmetic, zero float division)
        let w_u64 = (clipped_src.width() as u64).max(1);
        let h_u64 = (clipped_src.height() as u64).max(1);
        let bpp_x2 = if l.bpp_x2 > 0 { l.bpp_x2 as u64 } else { 8u64 }; // default RGBA8888 (4B * 2)
        let raw_bps = (w_u64 * h_u64 * fps * bpp_x2) / 2;
        // Match Qualcomm QOSClient AB margin (~1.20x UBWC / ~1.25x linear) so DPU never under-votes BW
        let overhead_x100 = if l.is_ubwc != 0 { 120u64 } else { 125u64 };
        let pipe_ab = (raw_bps * overhead_x100) / 100;
        let pipe_ib = (pipe_ab * fudge_x100) / 100;

        total_ab_bps = total_ab_bps.saturating_add(pipe_ab);
        if pipe_ib > max_pipe_ib_bps {
            max_pipe_ib_bps = pipe_ib;
        }

        // Note: `HWPipeFlags::kIGC = 0x1` is set on full-screen / opaque layers in stock SDM;
        // keep flags = 0 (HWDeviceDRM handles IGC via FP16/UCSC/CSC independently; verified via shadow-diff)
        out.pipes[i] = YasResPipeOut {
            pipe_id: pipe.pipe_id,
            pipe_idx: pipe.pipe_idx,
            sub_block_type: pipe.sub_block_type,
            use_solidfill: 0,
            valid: 1,
            _pad: 0,
            z_order: i as u32,
            flags: 0,
            src_roi: clipped_src,
            dst_roi: clipped_dst,
            solid_fill_color: 0,
            _pad2: 0,
        };
        i += 1;
    }

    // Compute display QoS clock & AB/IB bandwidth votes with strict default_qos floor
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
    let pclk_with_margin = raw_pclk.saturating_mul(105) / 100;
    let mut clk_hz = pclk_with_margin.max(input.default_qos.clock_hz as u64);
    if input.max_sde_clk > 0 && clk_hz > input.max_sde_clk as u64 {
        clk_hz = input.max_sde_clk as u64;
    }

    let core_ab = total_ab_bps.max(input.default_qos.core_ab_bps);
    let core_ib = ((core_ab.saturating_mul(fudge_x100)) / 100)
        .max(max_pipe_ib_bps)
        .max(input.default_qos.core_ib_bps);
    let llcc_ab = core_ab.max(input.default_qos.llcc_ab_bps);
    let llcc_ib = core_ib.max(input.default_qos.llcc_ib_bps);
    let dram_ab = core_ab.max(input.default_qos.dram_ab_bps);
    let dram_ib = core_ib.max(input.default_qos.dram_ib_bps);
    let ubwc_clk = (clk_hz as u32).max(input.default_qos.ubwc_clock_hz);

    out.count = n as u8;
    out.qos = YasQosData {
        valid: 1,
        _pad: [0; 3],
        clock_hz: clk_hz as u32,
        rot_clock_hz: 0,
        ubwc_clock_hz: ubwc_clk,
        core_ab_bps: core_ab,
        core_ib_bps: core_ib,
        llcc_ab_bps: llcc_ab,
        llcc_ib_bps: llcc_ib,
        dram_ab_bps: dram_ab,
        dram_ib_bps: dram_ib,
        rot_prefill_bw_bps: 0,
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
    let scale_x = src_w / dst_w; // > 1 => downscale, < 1 => upscale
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
            // kFormatRGBA8888Ubwc / kFormatRGBX8888Ubwc
            if is_rotator_dst { 1.26 } else { 1.46 }
        }
        0x017 | 0x018 => {
            // kFormatRGBA1010102Ubwc / kFormatRGBX1010102Ubwc
            1.22
        }
        0x207 => {
            // kFormatYCbCr420SPVenusUbwc
            if is_rotator_dst { 1.23 } else { 1.26 }
        }
        0x20a => {
            // kFormatYCbCr420TP10Ubwc
            if is_ubwc_v4 {
                if is_rotator_dst { 1.23 } else { 1.26 }
            } else {
                1.22
            }
        }
        0x20b => {
            // kFormatYCbCr420P010Ubwc
            1.22
        }
        _ => 1.0,
    }
}
