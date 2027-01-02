//! Clean-room `#![no_std]` zero-alloc SDM Precheck & Resource Contention Engine.
//!
//! Replaces `sdm::ResourceImpl::Precheck` + `SplitLayerStack` + `PrecheckImpl::LayerPrecheck`
//! + `LayerValidator::Validate` + `ResourceContention` (which previously burned **57.06%** of
//! `libsdmextension_orig.so` CPU via per-frame 6.2 KB `Layer` map deep-copies and
//! `std::unordered_map` heap churn).
//!
//! Pure stateless function `(YasHwCoreCaps, YasDispCaps, YasPrecheckIn) -> YasPrecheckOut`:
//!   - O(1) 256-bit format bitmask lookup across all SDM format banks (`0x000..0x33F`)
//!   - Scaling, decimation, inline-rotation, pipe-width & split validation
//!   - 4-bucket DPU resource contention check (Blend Stage, HW Fetch, Scaling Rect, Non-Scaling Rect)
//!   - Zero heap allocations, zero locks, zero syscalls.

use crate::rect::YasRect;
use crate::strategy::{
    LFLAG_COLOR_TRANSFORM, LFLAG_CURSOR, LFLAG_FOD_PRESSED, LFLAG_HDR, LFLAG_IS_GAME,
    LFLAG_IS_NOISE, LFLAG_MASK_LAYER, LFLAG_RC_HANDLED, LFLAG_SDE_PREFERRED, LFLAG_SECURE,
    LFLAG_SKIP, LFLAG_SOLID_FILL, LFLAG_UPDATING, LFLAG_YUV, MAX_STRATEGY_LAYERS,
};

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasFmtMask {
    /// 4 x 64-bit banks indexed by `(format >> 8)`:
    ///   bank 0 = RGB (`0x000..0x03F`),
    ///   bank 1 = YUV planar (`0x100..0x13F`),
    ///   bank 2 = YUV semi-planar (`0x200..0x23F`),
    ///   bank 3 = YUV packed (`0x300..0x33F`).
    pub banks: [u64; 4],
}

impl YasFmtMask {
    #[inline]
    pub const fn contains(&self, fmt: u32) -> bool {
        let bank = (fmt >> 8) as usize;
        let bit = fmt & 0xff;
        if bank >= 4 || bit >= 64 {
            return false;
        }
        (self.banks[bank] & (1u64 << bit)) != 0
    }

    #[inline]
    pub fn insert(&mut self, fmt: u32) {
        let bank = (fmt >> 8) as usize;
        let bit = fmt & 0xff;
        if bank < 4 && bit < 64 {
            self.banks[bank] |= 1u64 << bit;
        }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        (self.banks[0] | self.banks[1] | self.banks[2] | self.banks[3]) == 0
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasHwCoreCaps {
    pub core_id: u32,
    pub num_vig_pipe: u32,
    pub num_dma_pipe: u32,
    pub num_rgb_pipe: u32,
    pub num_blending_stages: u32,
    pub max_scale_up: u32,
    pub max_scale_down: u32,
    pub max_pipe_width: u32,
    pub max_pipe_width_dma: u32,
    pub max_scaler_pipe_width: u32,
    pub max_mixer_width: u32,
    pub max_rotation_pipe_width: u32,
    pub inrot_max_downscale: f32,
    pub is_src_split: u8,
    pub has_qseed3: u8,
    pub has_decimation: u8,
    pub has_inline_rot: u8,
    pub has_rotator: u8,
    pub has_multirect: u8,
    pub has_hdr: u8,
    pub qseed3_version: u8,
    pub vig_fmts: YasFmtMask,
    pub dma_fmts: YasFmtMask,
    pub rgb_fmts: YasFmtMask,
    pub inrot_fmts: YasFmtMask,
    pub rot_fmts: YasFmtMask,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasDispCaps {
    pub mixer_w: u32,
    pub mixer_h: u32,
    pub fb_w: u32,
    pub fb_h: u32,
    pub max_mixer_stages: u32,
    pub is_video_mode: u8,
    pub is_primary: u8,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasPrecheckLayerIn {
    pub src_rect: YasRect,
    pub dst_rect: YasRect,
    pub format: u32,
    pub flags: u32,
    pub solid_fill_color: u32,
    pub buf_w: u32,
    pub buf_h: u32,
    pub transform_bits: u16,
    pub plane_alpha: u16,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasPrecheckIn {
    pub app_layer_count: u32,
    pub _pad: u32,
    pub layers: [YasPrecheckLayerIn; MAX_STRATEGY_LAYERS],
}

impl Default for YasPrecheckIn {
    fn default() -> Self {
        Self {
            app_layer_count: 0,
            _pad: 0,
            layers: [YasPrecheckLayerIn::default(); MAX_STRATEGY_LAYERS],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasPrecheckOut {
    /// Bit `i` set => app layer `i` is unsupported on DPU SSPP pipes (must use GPU).
    pub unsupported_mask: u32,
    pub contention_count: u8,
    pub contention_len: u8,
    pub _pad: [u8; 2],
    pub contention_list: [u8; MAX_STRATEGY_LAYERS],
}

impl Default for YasPrecheckOut {
    fn default() -> Self {
        Self {
            unsupported_mask: 0,
            contention_count: 0,
            contention_len: 0,
            _pad: [0; 2],
            contention_list: [0; MAX_STRATEGY_LAYERS],
        }
    }
}

#[derive(Copy, Clone, Debug, Default)]
struct LayerReq {
    supported: bool,
    uses_fetch: bool,
    uses_blend: bool,
    needs_scaling_pipe: bool,
    rects_needed: u8,
    cost_score: u32,
    protected_priority: bool,
}

#[inline]
fn f32_abs(x: f32) -> f32 {
    if x < 0.0 { -x } else { x }
}

/// Validates a single layer against SM8750/SM8735 DPU SSPP hardware capabilities.
fn validate_layer(
    hw: &YasHwCoreCaps,
    disp: &YasDispCaps,
    l: &YasPrecheckLayerIn,
) -> LayerReq {
    let mut req = LayerReq::default();

    // 1. Noise layer / RC-handled rounded-corner mask: handled outside SSPP fetch pipes
    if (l.flags & LFLAG_IS_NOISE) != 0 {
        req.supported = true;
        return req;
    }
    if (l.flags & LFLAG_MASK_LAYER) != 0 && (l.flags & LFLAG_RC_HANDLED) != 0 {
        req.supported = true;
        return req;
    }

    // 2. Solid fill layer: rendered by LM blend stage without SSPP fetch pipe
    if (l.flags & LFLAG_SOLID_FILL) != 0 {
        if !l.dst_rect.is_valid() {
            return req;
        }
        req.supported = true;
        req.uses_blend = (l.solid_fill_color >> 24) != 0 || l.plane_alpha != 0;
        req.cost_score = 10;
        return req;
    }

    // 3. Hard unsupported layer flags
    if (l.flags & (LFLAG_SKIP | LFLAG_COLOR_TRANSFORM)) != 0 {
        return req;
    }
    if !l.src_rect.is_valid() || !l.dst_rect.is_valid() {
        return req;
    }

    // 4. O(1) format check against HW pipe format tables
    let vig_ok = hw.vig_fmts.contains(l.format);
    let dma_ok = hw.dma_fmts.contains(l.format);
    let rgb_ok = hw.rgb_fmts.contains(l.format);
    let has_any_table = !hw.vig_fmts.is_empty() || !hw.dma_fmts.is_empty() || !hw.rgb_fmts.is_empty();
    if has_any_table && !(vig_ok || dma_ok || rgb_ok) {
        return req;
    }

    // 5. Map dst_rect into mixer coordinates if fb != mixer
    let mut dst = l.dst_rect;
    if disp.fb_w > 0 && disp.fb_h > 0 && disp.mixer_w > 0 && disp.mixer_h > 0
        && (disp.fb_w != disp.mixer_w || disp.fb_h != disp.mixer_h)
    {
        dst = YasRect::map_rect(
            YasRect::new(0.0, 0.0, disp.fb_w as f32, disp.fb_h as f32),
            YasRect::new(0.0, 0.0, disp.mixer_w as f32, disp.mixer_h as f32),
            dst,
        );
        if !dst.is_valid() {
            return req;
        }
    }

    let rot90 = (l.transform_bits & 4) != 0;
    let src_w = if rot90 { l.src_rect.height() } else { l.src_rect.width() };
    let src_h = if rot90 { l.src_rect.width() } else { l.src_rect.height() };
    let dst_w = dst.width();
    let dst_h = dst.height();
    if src_w <= 0.0 || src_h <= 0.0 || dst_w <= 0.0 || dst_h <= 0.0 {
        return req;
    }

    // 6. Rotation capability check (90/270 deg)
    let mut using_inrot = false;
    if rot90 {
        let inrot_height_ok = hw.max_rotation_pipe_width == 0
            || l.src_rect.height() <= hw.max_rotation_pipe_width as f32;
        if hw.has_inline_rot != 0 && hw.inrot_fmts.contains(l.format) && inrot_height_ok {
            using_inrot = true;
        } else if hw.has_rotator != 0 && (hw.rot_fmts.is_empty() || hw.rot_fmts.contains(l.format)) {
            // Offline rotator path
        } else {
            return req;
        }
    }

    // 7. Scaling limits check (QSEED3/4 + decimation / inline rotation RT downscale)
    let scale_x = src_w / dst_w; // >1 => downscale, <1 => upscale
    let scale_y = src_h / dst_h;
    let eps = 0.001f32;
    let needs_scale = f32_abs(scale_x - 1.0) > eps || f32_abs(scale_y - 1.0) > eps;

    let max_up = if hw.max_scale_up > 0 { hw.max_scale_up as f32 } else { 20.0 };
    let base_down = if hw.max_scale_down > 0 { hw.max_scale_down as f32 } else { 4.0 };
    let max_down = if using_inrot && hw.inrot_max_downscale > 0.0 {
        hw.inrot_max_downscale
    } else if hw.has_decimation != 0 {
        base_down * 16.0
    } else {
        base_down
    };

    if scale_x > max_down + eps || scale_y > max_down + eps {
        return req;
    }
    if (1.0 / scale_x) > max_up + eps || (1.0 / scale_y) > max_up + eps {
        return req;
    }

    // 8. Pipe class & width / split check
    let is_yuv = (l.flags & LFLAG_YUV) != 0 || (l.format >= 0x100);
    let is_hdr = (l.flags & LFLAG_HDR) != 0;
    let needs_scaling_pipe = needs_scale || is_yuv || is_hdr || using_inrot || (!dma_ok && !rgb_ok);

    if needs_scaling_pipe && has_any_table && !vig_ok {
        return req;
    }

    let single_pipe_max_w = if needs_scaling_pipe {
        if hw.max_scaler_pipe_width > 0 {
            hw.max_scaler_pipe_width
        } else if hw.max_pipe_width > 0 {
            hw.max_pipe_width
        } else {
            2560
        }
    } else if hw.max_pipe_width_dma > 0 {
        hw.max_pipe_width_dma
    } else if hw.max_pipe_width > 0 {
        hw.max_pipe_width
    } else {
        2560
    } as f32;

    let max_total_w = if hw.is_src_split != 0 {
        single_pipe_max_w * 2.0
    } else {
        single_pipe_max_w
    };
    if src_w > max_total_w + eps || dst_w > max_total_w + eps {
        return req;
    }

    let rects_needed: u8 = if src_w > single_pipe_max_w + eps || dst_w > single_pipe_max_w + eps {
        2
    } else {
        1
    };

    // Contention cost score (higher => better candidate to offload to GPU if contending)
    let area_k = ((dst_w * dst_h) * (1.0 / 65536.0)) as u32;
    let mut cost = (rects_needed as u32) * 200 + area_k.min(200);
    if needs_scaling_pipe {
        cost += 120;
    }
    // Lower cost for high-priority layers so they stay on SDE longer
    if (l.flags & (LFLAG_UPDATING | LFLAG_IS_GAME)) != 0 {
        cost = cost.saturating_sub(60);
    }
    if (l.flags & (LFLAG_FOD_PRESSED | LFLAG_SDE_PREFERRED | LFLAG_CURSOR)) != 0 {
        cost = cost.saturating_sub(150);
    }

    req.supported = true;
    req.uses_fetch = true;
    req.uses_blend = true;
    req.needs_scaling_pipe = needs_scaling_pipe;
    req.rects_needed = rects_needed;
    req.cost_score = cost;
    req.protected_priority = (l.flags & LFLAG_SECURE) != 0;
    req
}

/// Runs full stateless zero-alloc Precheck across all app layers for a single-DPU core.
pub fn precheck_run(
    hw: &YasHwCoreCaps,
    disp: &YasDispCaps,
    input: &YasPrecheckIn,
    out: &mut YasPrecheckOut,
) {
    *out = YasPrecheckOut::default();
    let n = (input.app_layer_count as usize).min(MAX_STRATEGY_LAYERS);
    if n == 0 {
        return;
    }

    let mut reqs = [LayerReq::default(); MAX_STRATEGY_LAYERS];
    let mut scaling_rects = 0u32;
    let mut total_rects = 0u32;
    let mut blend_stages = 0u32;
    let mut has_unsupported = false;

    let mut i = 0usize;
    while i < n {
        let r = validate_layer(hw, disp, &input.layers[i]);
        reqs[i] = r;
        if !r.supported {
            out.unsupported_mask |= 1u32 << i;
            has_unsupported = true;
        } else {
            if r.uses_blend {
                blend_stages += 1;
            }
            if r.uses_fetch {
                total_rects += r.rects_needed as u32;
                if r.needs_scaling_pipe {
                    scaling_rects += r.rects_needed as u32;
                }
            }
        }
        i += 1;
    }

    // Reserve 1 blend stage & 1 non-scaling rect for GPU_TARGET if any layer is unsupported
    let fbt_reserve = if has_unsupported { 1u32 } else { 0u32 };

    // Compute DPU supply budgets
    let max_blend = {
        let hw_b = if hw.num_blending_stages > 0 { hw.num_blending_stages } else { 11 };
        let disp_b = if disp.max_mixer_stages > 0 { disp.max_mixer_stages } else { hw_b };
        if hw_b < disp_b { hw_b } else { disp_b }
    };
    let vig_supply = if hw.num_vig_pipe > 0 {
        if hw.has_multirect != 0 {
            (hw.num_vig_pipe / 2).max(1)
        } else {
            hw.num_vig_pipe
        }
    } else {
        2
    };
    let total_rect_supply = if hw.has_multirect != 0 {
        ((hw.num_vig_pipe + hw.num_dma_pipe) / 2) + hw.num_rgb_pipe
    } else {
        hw.num_vig_pipe + hw.num_dma_pipe + hw.num_rgb_pipe
    };
    let effective_rect_supply = if total_rect_supply > 0 { total_rect_supply } else { 7 };

    // Fast path: 99%+ of frames have zero resource contention!
    let blend_excess = (blend_stages + fbt_reserve).saturating_sub(max_blend);
    let scale_excess = scaling_rects.saturating_sub(vig_supply);
    let rect_excess = (total_rects + fbt_reserve).saturating_sub(effective_rect_supply);

    let max_excess = blend_excess.max(scale_excess).max(rect_excess);
    if max_excess == 0 {
        return;
    }

    // Contention detected: collect eligible contending layers and sort by descending cost
    let mut cand_idx = [0u8; MAX_STRATEGY_LAYERS];
    let mut cand_cost = [0u32; MAX_STRATEGY_LAYERS];
    let mut count = 0usize;

    let prioritize_scaling = scale_excess >= blend_excess && scale_excess >= rect_excess && scale_excess > 0;
    i = 0;
    while i < n {
        let r = &reqs[i];
        if r.supported && !r.protected_priority && (r.uses_fetch || r.uses_blend) {
            let mut score = r.cost_score;
            if prioritize_scaling && r.needs_scaling_pipe {
                score += 1000;
            }
            // Insertion sort into descending score order (n <= 32, branch-friendly, zero alloc)
            let mut pos = count;
            while pos > 0 && cand_cost[pos - 1] < score {
                cand_idx[pos] = cand_idx[pos - 1];
                cand_cost[pos] = cand_cost[pos - 1];
                pos -= 1;
            }
            cand_idx[pos] = i as u8;
            cand_cost[pos] = score;
            count += 1;
        }
        i += 1;
    }

    let mut k = 0usize;
    while k < count {
        out.contention_list[k] = cand_idx[k];
        k += 1;
    }
    out.contention_len = count as u8;
    out.contention_count = (max_excess as usize).min(count) as u8;
}
