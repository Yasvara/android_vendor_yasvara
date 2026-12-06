//! Stage 2 `re-vk` Pure `#![no_std]` Dual-Kawase Vulkan 1.3 Pass Planner (`SPEC-0059`).
//!
//! Computes the complete zero-allocation sequence of fullscreen-triangle Vulkan render passes
//! (push-constant UV affine transforms, sub-texel clamp bounds, filter tap scales, blend modes,
//! and exact viewport dimensions) for both:
//!   1. Stock AOSP `KawaseBlurDualFilterV2` (quarter-res 4-tap -> half-res 5-tap -> 8-tap heptagon)
//!   2. Yasvara Kaca R8 zero-drift ceil-halved Dual-Kawase pyramid (half-res 5-tap -> 8-tap tent
//!      with C1 Hermite inter-octave hardware `kSrcOver` blending).
//!
//! Zero heap allocations, zero libm calls (`sqrtf` implemented via exact IEEE-754 Newton-Raphson).

pub const YAS_VK_BLUR_MAX_PASSES: usize = 10;
pub const YAS_VK_BLUR_MAX_SLOTS: usize = 4;
pub const YAS_VK_BLUR_SRC_INPUT: u8 = 255;

pub const YAS_VK_BLUR_SHADER_QUARTER_DOWN: u8 = 0;
pub const YAS_VK_BLUR_SHADER_HALF_DOWN: u8 = 1; // Shared by Stock HalfDown & Kaca Down
pub const YAS_VK_BLUR_SHADER_STOCK_UP: u8 = 2;
pub const YAS_VK_BLUR_SHADER_KACA_UP: u8 = 3;

const STOCK_INPUT_SCALE: f32 = 0.25;
const STOCK_INV_INPUT_SCALE: f32 = 4.0;
const STOCK_SCALES: [f32; YAS_VK_BLUR_MAX_SLOTS] = [4.0, 8.0, 16.0, 32.0];
const INSET_FACTOR: f32 = 0.5001;
const SQRT2_F32: f32 = 1.41421356;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasVkBlurStockQuery {
    pub blur_radius: u32,
    pub target_w: i32,
    pub target_h: i32,
    pub target_left: i32,
    pub target_top: i32,
    pub blur_rect_left: f32,
    pub blur_rect_top: f32,
    pub clamp_edges: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasVkBlurKacaQuery {
    pub src_w: u32,
    pub src_h: u32,
    pub blur_rect_left: f32,
    pub blur_rect_top: f32,
    pub level_low: u32,  // 1..=4
    pub level_high: u32, // 1..=4
    pub offset_low: f32,
    pub offset_high: f32,
    pub octave_blend_weight: f32,
    pub level_width: [u32; YAS_VK_BLUR_MAX_SLOTS],
    pub level_height: [u32; YAS_VK_BLUR_MAX_SLOTS],
    pub level_clamp_max_x: [f32; YAS_VK_BLUR_MAX_SLOTS],
    pub level_clamp_max_y: [f32; YAS_VK_BLUR_MAX_SLOTS],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasVkBlurPass {
    pub src_slot: u8,       // YAS_VK_BLUR_SRC_INPUT (255) or 0..3
    pub dst_slot: u8,       // 0..3
    pub shader: u8,         // YAS_VK_BLUR_SHADER_*
    pub blend_src_over: u8, // 0 = kSrc (LOAD_OP_DONT_CARE), 1 = kSrcOver (LOAD_OP_LOAD)
    pub dst_w: u32,
    pub dst_h: u32,
    pub uv_scale_x: f32,
    pub uv_scale_y: f32,
    pub uv_bias_x: f32,
    pub uv_bias_y: f32,
    pub clamp_min_x: f32,
    pub clamp_min_y: f32,
    pub clamp_max_x: f32,
    pub clamp_max_y: f32,
    pub step_scale_x: f32,
    pub step_scale_y: f32,
    pub cross_fade: f32,
    pub weighted_cross_fade: f32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasVkBlurPlan {
    pub pass_count: u8,
    pub max_slot: u8, // highest preallocated slot index used (0..3)
    pub valid: u8,
    pub _pad: u8,
    pub output_inv_scale: f32,
    pub passes: [YasVkBlurPass; YAS_VK_BLUR_MAX_PASSES],
}

impl Default for YasVkBlurPlan {
    fn default() -> Self {
        Self {
            pass_count: 0,
            max_slot: 0,
            valid: 0,
            _pad: 0,
            output_inv_scale: STOCK_INV_INPUT_SCALE,
            passes: [YasVkBlurPass::default(); YAS_VK_BLUR_MAX_PASSES],
        }
    }
}

/// `#![no_std]` fast `ceilf` for small non-negative floats.
#[inline]
fn ceil_nonneg(x: f32) -> i32 {
    if x <= 0.0 {
        return 0;
    }
    let i = x as i32;
    if (i as f32) < x { i + 1 } else { i }
}

/// `#![no_std]` IEEE-754 single-precision square root (accurate to < 1 ULP).
#[inline]
fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    // Fast initial approximation via bit-hack, followed by 3 Newton-Raphson iterations.
    let mut y = f32::from_bits((x.to_bits() >> 1) + 0x1fc0_0000);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y
}

#[inline]
fn inset_bounds(l: f32, t: f32, r: f32, b: f32, inset: f32) -> (f32, f32, f32, f32) {
    let mut nl = l + inset;
    let mut nr = r - inset;
    if nr < nl {
        let mid = 0.5 * (l + r);
        nl = mid;
        nr = mid;
    }
    let mut nt = t + inset;
    let mut nb = b - inset;
    if nb < nt {
        let mid = 0.5 * (t + b);
        nt = mid;
        nb = mid;
    }
    (nl, nt, nr, nb)
}

/// Plans all Vulkan render passes for Stock AOSP `KawaseBlurDualFilterV2`.
pub fn plan_stock(q: &YasVkBlurStockQuery, out: &mut YasVkBlurPlan) {
    *out = YasVkBlurPlan::default();
    if q.target_w <= 0 || q.target_h <= 0 {
        return;
    }

    let radius = (q.blur_radius as f32) * 0.57735;
    let max_depth = (YAS_VK_BLUR_MAX_SLOTS as f32) - 1.0; // 3.0
    let mut filter_depth = radius * STOCK_INPUT_SCALE / 2.5;
    if filter_depth > max_depth {
        filter_depth = max_depth;
    }
    if filter_depth < 0.0 {
        filter_depth = 0.0;
    }
    let filter_passes = ceil_nonneg(filter_depth).min((YAS_VK_BLUR_MAX_SLOTS - 1) as i32) as usize;

    let mut w = [1u32; YAS_VK_BLUR_MAX_SLOTS];
    let mut h = [1u32; YAS_VK_BLUR_MAX_SLOTS];
    let mut i = 0usize;
    while i <= filter_passes {
        let sw = ((q.target_w as f32) / STOCK_SCALES[i]) as i32;
        let sh = ((q.target_h as f32) / STOCK_SCALES[i]) as i32;
        w[i] = if sw > 1 { sw as u32 } else { 1 };
        h[i] = if sh > 1 { sh as u32 } else { 1 };
        i += 1;
    }

    let mut sum_sq_r = 0.0f32;
    let mut sum_sq_step = 0.0f32;
    let mut pow2i = 1.0f32;
    i = 0;
    while i < filter_passes {
        let d = filter_depth - (i as f32);
        let alpha = if d > 1.0 { 1.0 } else if d < 0.0 { 0.0 } else { d };
        let r_term = (0.5 * pow2i) * alpha * SQRT2_F32;
        let s_term = pow2i * alpha;
        sum_sq_r += r_term * r_term;
        sum_sq_step += s_term * s_term;
        pow2i *= 2.0;
        i += 1;
    }
    let scaled_r = radius * STOCK_INPUT_SCALE;
    let diff = scaled_r * scaled_r - sum_sq_r;
    let denom = if sum_sq_step == 0.0 { 1.0 } else { sum_sq_step };
    let step = if diff > 0.0 { sqrt_f32(diff / denom) } else { 0.0 };

    let mut p = 0usize;
    let clamp = q.clamp_edges != 0;

    // Pass 0: Quarter-res downsample from input -> slot 0
    {
        let (cl, ct, cr, cb) = if clamp {
            inset_bounds(
                q.target_left as f32,
                q.target_top as f32,
                (q.target_left + q.target_w) as f32,
                (q.target_top + q.target_h) as f32,
                INSET_FACTOR,
            )
        } else {
            (-1e9, -1e9, 1e9, 1e9)
        };
        out.passes[p] = YasVkBlurPass {
            src_slot: YAS_VK_BLUR_SRC_INPUT,
            dst_slot: 0,
            shader: YAS_VK_BLUR_SHADER_QUARTER_DOWN,
            blend_src_over: 0,
            dst_w: w[0],
            dst_h: h[0],
            uv_scale_x: STOCK_INV_INPUT_SCALE,
            uv_scale_y: STOCK_INV_INPUT_SCALE,
            uv_bias_x: q.blur_rect_left,
            uv_bias_y: q.blur_rect_top,
            clamp_min_x: cl,
            clamp_min_y: ct,
            clamp_max_x: cr,
            clamp_max_y: cb,
            step_scale_x: STOCK_INV_INPUT_SCALE,
            step_scale_y: STOCK_INV_INPUT_SCALE,
            cross_fade: 1.0,
            weighted_cross_fade: 0.25,
        };
        p += 1;
    }

    // Half-res downsample passes: slot i -> slot i + 1
    i = 0;
    while i < filter_passes {
        let inv_scale = (w[i] as f32) / (w[i + 1] as f32);
        let (cl, ct, cr, cb) = if clamp {
            inset_bounds(0.0, 0.0, w[i] as f32, h[i] as f32, INSET_FACTOR)
        } else {
            (-1e9, -1e9, 1e9, 1e9)
        };
        // Stock HalfDown uses +-0.5 in dst space => +-0.5 * inv_scale in src texels
        let half_step = 0.5 * inv_scale;
        out.passes[p] = YasVkBlurPass {
            src_slot: i as u8,
            dst_slot: (i + 1) as u8,
            shader: YAS_VK_BLUR_SHADER_HALF_DOWN,
            blend_src_over: 0,
            dst_w: w[i + 1],
            dst_h: h[i + 1],
            uv_scale_x: inv_scale,
            uv_scale_y: inv_scale,
            uv_bias_x: 0.0,
            uv_bias_y: 0.0,
            clamp_min_x: cl,
            clamp_min_y: ct,
            clamp_max_x: cr,
            clamp_max_y: cb,
            step_scale_x: half_step,
            step_scale_y: half_step,
            cross_fade: 1.0,
            weighted_cross_fade: 0.125,
        };
        p += 1;
        i += 1;
    }

    // Upsample passes: slot i + 1 -> slot i (descending)
    let mut ui = filter_passes;
    while ui > 0 {
        ui -= 1;
        let inv_scale = (w[ui + 1] as f32) / (w[ui] as f32);
        let d = filter_depth - (ui as f32);
        let alpha = if d > 1.0 { 1.0 } else if d < 0.0 { 0.0 } else { d };
        let (cl, ct, cr, cb) = if clamp {
            inset_bounds(0.0, 0.0, w[ui + 1] as f32, h[ui + 1] as f32, INSET_FACTOR)
        } else {
            (-1e9, -1e9, 1e9, 1e9)
        };
        let eff_step = step * inv_scale;
        out.passes[p] = YasVkBlurPass {
            src_slot: (ui + 1) as u8,
            dst_slot: ui as u8,
            shader: YAS_VK_BLUR_SHADER_STOCK_UP,
            blend_src_over: if alpha < 1.0 { 1 } else { 0 },
            dst_w: w[ui],
            dst_h: h[ui],
            uv_scale_x: inv_scale,
            uv_scale_y: inv_scale,
            uv_bias_x: 0.0,
            uv_bias_y: 0.0,
            clamp_min_x: cl,
            clamp_min_y: ct,
            clamp_max_x: cr,
            clamp_max_y: cb,
            step_scale_x: eff_step,
            step_scale_y: eff_step,
            cross_fade: alpha,
            weighted_cross_fade: alpha * 0.125,
        };
        p += 1;
    }

    out.pass_count = p as u8;
    out.max_slot = filter_passes as u8;
    out.output_inv_scale = STOCK_INV_INPUT_SCALE;
    out.valid = 1;
}

/// Plans all Vulkan render passes for Yasvara Kaca R8 zero-drift Dual-Kawase pyramid.
pub fn plan_kaca(q: &YasVkBlurKacaQuery, out: &mut YasVkBlurPlan) {
    *out = YasVkBlurPlan::default();
    if q.src_w == 0 || q.src_h == 0 || q.level_low == 0 || q.level_low > YAS_VK_BLUR_MAX_SLOTS as u32 {
        return;
    }
    let level_low = q.level_low as usize;
    let level_high = (q.level_high as usize).clamp(level_low, YAS_VK_BLUR_MAX_SLOTS);

    let skip_low = q.octave_blend_weight >= 0.995 && level_high > level_low;
    let skip_high = q.octave_blend_weight <= 0.005 || level_high <= level_low;
    let do_blend = !skip_low && !skip_high;
    let max_needed_level = if skip_high { level_low } else { level_high }; // 1..=4

    let down_offset = if skip_high {
        q.offset_low
    } else if skip_low {
        q.offset_high
    } else {
        q.offset_low + (q.offset_high - q.offset_low) * q.octave_blend_weight
    };

    let mut p = 0usize;

    // 1. Shared zero-drift downsample chain: input -> L1 (slot 0) -> ... -> max_needed_level - 1
    {
        let src_clamp_x = (q.src_w as f32) - 0.5;
        let src_clamp_y = (q.src_h as f32) - 0.5;
        out.passes[p] = YasVkBlurPass {
            src_slot: YAS_VK_BLUR_SRC_INPUT,
            dst_slot: 0,
            shader: YAS_VK_BLUR_SHADER_HALF_DOWN,
            blend_src_over: 0,
            dst_w: q.level_width[0].max(1),
            dst_h: q.level_height[0].max(1),
            uv_scale_x: 2.0,
            uv_scale_y: 2.0,
            uv_bias_x: q.blur_rect_left,
            uv_bias_y: q.blur_rect_top,
            clamp_min_x: q.blur_rect_left + 0.5,
            clamp_min_y: q.blur_rect_top + 0.5,
            clamp_max_x: q.blur_rect_left + src_clamp_x,
            clamp_max_y: q.blur_rect_top + src_clamp_y,
            step_scale_x: down_offset,
            step_scale_y: down_offset,
            cross_fade: 1.0,
            weighted_cross_fade: 0.125,
        };
        p += 1;
    }

    let mut i = 1usize;
    while i < max_needed_level {
        out.passes[p] = YasVkBlurPass {
            src_slot: (i - 1) as u8,
            dst_slot: i as u8,
            shader: YAS_VK_BLUR_SHADER_HALF_DOWN,
            blend_src_over: 0,
            dst_w: q.level_width[i].max(1),
            dst_h: q.level_height[i].max(1),
            uv_scale_x: 2.0,
            uv_scale_y: 2.0,
            uv_bias_x: 0.0,
            uv_bias_y: 0.0,
            clamp_min_x: 0.5,
            clamp_min_y: 0.5,
            clamp_max_x: q.level_clamp_max_x[i - 1],
            clamp_max_y: q.level_clamp_max_y[i - 1],
            step_scale_x: down_offset,
            step_scale_y: down_offset,
            cross_fade: 1.0,
            weighted_cross_fade: 0.125,
        };
        p += 1;
        i += 1;
    }

    // Helper: append upsample chain from start_level down to L1 (slot 0)
    let mut emit_upsample = |start_level: usize, offset: f32, final_alpha: f32| -> bool {
        let mut lvl = start_level - 1;
        while lvl >= 1 {
            if p >= YAS_VK_BLUR_MAX_PASSES {
                return false;
            }
            let is_final = lvl == 1;
            let alpha = if is_final { final_alpha } else { 1.0 };
            let d = 0.5 * offset;
            out.passes[p] = YasVkBlurPass {
                src_slot: lvl as u8,
                dst_slot: (lvl - 1) as u8,
                shader: YAS_VK_BLUR_SHADER_KACA_UP,
                blend_src_over: if alpha < 1.0 { 1 } else { 0 },
                dst_w: q.level_width[lvl - 1].max(1),
                dst_h: q.level_height[lvl - 1].max(1),
                uv_scale_x: 0.5,
                uv_scale_y: 0.5,
                uv_bias_x: 0.0,
                uv_bias_y: 0.0,
                clamp_min_x: 0.5,
                clamp_min_y: 0.5,
                clamp_max_x: q.level_clamp_max_x[lvl],
                clamp_max_y: q.level_clamp_max_y[lvl],
                step_scale_x: d,
                step_scale_y: d,
                cross_fade: alpha,
                weighted_cross_fade: alpha * (1.0 / 12.0),
            };
            p += 1;
            lvl -= 1;
        }
        true
    };

    // 2. Reconstruct L_low into slot 0 unless L_high is 100%
    if !skip_low && level_low >= 2 && !emit_upsample(level_low, q.offset_low, 1.0) {
        return;
    }

    // 3. Reconstruct L_high into slot 0 (kSrc when skip_low, or kSrcOver Hermite blend)
    if skip_low && level_high >= 2 {
        if !emit_upsample(level_high, q.offset_high, 1.0) {
            return;
        }
    } else if do_blend && !emit_upsample(level_high, q.offset_high, q.octave_blend_weight) {
        return;
    }

    out.pass_count = p as u8;
    out.max_slot = (max_needed_level - 1) as u8;
    out.output_inv_scale = 2.0;
    out.valid = 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_shade_blur_radius_68_matches_skia_v2_passes() {
        let q = YasVkBlurStockQuery {
            blur_radius: 68,
            target_w: 1280,
            target_h: 2772,
            target_left: 0,
            target_top: 0,
            blur_rect_left: 0.0,
            blur_rect_top: 0.0,
            clamp_edges: 1,
            _pad: [0; 3],
        };
        let mut plan = YasVkBlurPlan::default();
        plan_stock(&q, &mut plan);

        assert_eq!(plan.valid, 1);
        // radius = 68 * 0.57735 = 39.2598, depth = 39.2598 * 0.1 = 3.926 -> clamped 3.0 -> 3 filterPasses
        // Total passes = 1 (quarter down) + 3 (half down) + 3 (up) = 7 passes!
        assert_eq!(plan.max_slot, 3);
        assert_eq!(plan.pass_count, 7);
        assert_eq!(plan.passes[0].src_slot, YAS_VK_BLUR_SRC_INPUT);
        assert_eq!(plan.passes[0].dst_slot, 0);
        assert_eq!(plan.passes[0].shader, YAS_VK_BLUR_SHADER_QUARTER_DOWN);
        assert_eq!(plan.passes[0].dst_w, 320);
        assert_eq!(plan.passes[0].dst_h, 693);
        assert_eq!(plan.passes[3].dst_slot, 3);
        assert_eq!(plan.passes[3].dst_w, 40);
        assert_eq!(plan.passes[6].src_slot, 1);
        assert_eq!(plan.passes[6].dst_slot, 0);
        assert_eq!(plan.passes[6].shader, YAS_VK_BLUR_SHADER_STOCK_UP);
        assert_eq!(plan.passes[6].blend_src_over, 0); // alpha == 1.0 at max depth
        assert!(plan.passes[6].step_scale_x > 0.0);
    }

    #[test]
    fn stock_partial_depth_enables_src_over_blend_on_deepest_upsample() {
        let q = YasVkBlurStockQuery {
            blur_radius: 25, // radius = 14.43, depth = 1.443 -> filterPasses = 2
            target_w: 1280,
            target_h: 2772,
            target_left: 0,
            target_top: 0,
            blur_rect_left: 0.0,
            blur_rect_top: 0.0,
            clamp_edges: 1,
            _pad: [0; 3],
        };
        let mut plan = YasVkBlurPlan::default();
        plan_stock(&q, &mut plan);
        assert_eq!(plan.valid, 1);
        assert_eq!(plan.max_slot, 2);
        assert_eq!(plan.pass_count, 5); // 1 quarter + 2 half + 2 up
        // Pass 3 is upsample slot 2 -> slot 1 with alpha = 1.443 - 1 = 0.443 -> blend_src_over = 1!
        assert_eq!(plan.passes[3].src_slot, 2);
        assert_eq!(plan.passes[3].dst_slot, 1);
        assert_eq!(plan.passes[3].blend_src_over, 1);
        assert!((plan.passes[3].cross_fade - 0.443375).abs() < 1e-3);
        // Pass 4 is upsample slot 1 -> slot 0 with alpha = 1.0 -> blend_src_over = 0!
        assert_eq!(plan.passes[4].blend_src_over, 0);
    }

    #[test]
    fn kaca_blend_between_octave_2_and_3_emits_hermite_src_over() {
        let q = YasVkBlurKacaQuery {
            src_w: 1280,
            src_h: 2772,
            blur_rect_left: 0.0,
            blur_rect_top: 0.0,
            level_low: 2,
            level_high: 3,
            offset_low: 1.5,
            offset_high: 1.1,
            octave_blend_weight: 0.4,
            level_width: [640, 320, 160, 80],
            level_height: [1386, 693, 347, 174],
            level_clamp_max_x: [639.5, 319.5, 159.5, 79.5],
            level_clamp_max_y: [1385.5, 692.5, 346.5, 173.5],
        };
        let mut plan = YasVkBlurPlan::default();
        plan_kaca(&q, &mut plan);

        assert_eq!(plan.valid, 1);
        assert_eq!(plan.max_slot, 2); // L=3 -> slot 2
        // 3 down (in->0, 0->1, 1->2) + 1 low up (1->0, kSrc) + 2 high up (2->1 kSrc, 1->0 kSrcOver 0.4) = 6 passes
        assert_eq!(plan.pass_count, 6);
        assert_eq!(plan.passes[3].src_slot, 1);
        assert_eq!(plan.passes[3].dst_slot, 0);
        assert_eq!(plan.passes[3].blend_src_over, 0);
        assert_eq!(plan.passes[5].src_slot, 1);
        assert_eq!(plan.passes[5].dst_slot, 0);
        assert_eq!(plan.passes[5].blend_src_over, 1);
        assert!((plan.passes[5].cross_fade - 0.4).abs() < 1e-5);
        assert!((plan.passes[5].weighted_cross_fade - (0.4 / 12.0)).abs() < 1e-5);
    }
}
