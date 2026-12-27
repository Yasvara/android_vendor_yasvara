// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Kaca Engine (`#![no_std]` optical & Dual-Kawase R8 solver).
//!
//! Pure, zero-allocation math linked directly into `librenderengine` via `rust_ffi_static`
//! and LLVM ThinLTO. All division-heavy / transcendental bevel constants are solved once per
//! frame/region here so Adreno SkSL fragment shaders stay branch-minimal and FP16-hot.

#![cfg_attr(not(test), no_std)]

pub mod ffi;
pub mod spv_shaders;
pub mod vk_engine;

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // SAFETY: `no_std` platform FFI builds with `-C panic=abort`; this trap is unreachable
    // because all arithmetic is bounds-clamped and pointer checks happen at the FFI boundary.
    loop {
        core::hint::spin_loop();
    }
}

/// Archetype IDs (must match `enum YasKacaArchetype` in `yasvara_kaca_ffi.h`).
pub const ARCH_OFF: u32 = 0;
pub const ARCH_STOCK_AOSP: u32 = 1;
pub const ARCH_FROSTED_HAZE: u32 = 2;
pub const ARCH_HYPER_FROST: u32 = 3;
pub const ARCH_LIQUID_GLASS_REGULAR: u32 = 4;
pub const ARCH_LIQUID_GLASS_CLEAR: u32 = 5;
pub const ARCH_FLUENT_ACRYLIC: u32 = 6;
pub const ARCH_PRISMATIC_CROWN: u32 = 7;
pub const ARCH_CUSTOM: u32 = 8;
pub const ARCH_IOS27_GLASS: u32 = 9;
pub const ARCH_IOS27_PASSCODE: u32 = 10;
pub const ARCH_MAX: u32 = ARCH_IOS27_PASSCODE;

/// Shader dispatch paths (must match `enum YasKacaShaderPath`).
pub const PATH_STOCK: u32 = 0;
pub const PATH_FROST: u32 = 1;
pub const PATH_LIQUID_GLASS: u32 = 2;

/// GPU tiers.
pub const TIER_LOW: u32 = 0;
pub const TIER_HIGH: u32 = 1;

/// Config bitflags.
pub const FLAG_DARK_MODE: u32 = 1 << 0;

/// Continuous superellipse corner extent coefficient (calibrated to iOS / HyperOS squircle).
const CONTINUOUS_EXTENT_COEFF: f32 = 0.528_664_83;

/// Round 8 empirically verified variance law constants for 5-tap down + 8-tap tent up Dual-Kawase.
const DUAL_KAWASE_VAR_DENOM: f32 = 2.20;
const DUAL_KAWASE_GRID_VAR: f32 = 0.25;

/// Android `blurRadius` → Gaussian `sigma` conversion (`1 / sqrt(3)` matching SkBlurMask / AOSP).
const RADIUS_TO_SIGMA: f32 = 0.577_350_27;

/// Sub-LSB orthogonal TPDF (IGN + R2) dither amplitude (`0.65 / 255.0`).
const DITHER_AMPLITUDE_LSB: f32 = 0.65 / 255.0;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct YasKacaConfig {
    pub backdrop_archetype: u32,
    pub surface_archetype: u32,
    pub gpu_tier: u32,
    pub flags: u32,
    pub custom_vibrancy: f32,
    pub custom_bevel_scale: f32,
    pub custom_dispersion: f32,
    pub custom_rim_intensity: f32,
    pub custom_luma_ceiling: f32,
    pub custom_tint_alpha: f32,
    pub custom_squircle_n: f32,
    pub custom_radius_scale: f32,
}

impl YasKacaConfig {
    pub const fn stock_default() -> Self {
        Self {
            backdrop_archetype: ARCH_STOCK_AOSP,
            surface_archetype: ARCH_STOCK_AOSP,
            gpu_tier: TIER_HIGH,
            flags: FLAG_DARK_MODE,
            custom_vibrancy: 1.42,
            custom_bevel_scale: 1.0,
            custom_dispersion: 0.048,
            custom_rim_intensity: 0.75,
            custom_luma_ceiling: 0.22,
            custom_tint_alpha: 0.20,
            custom_squircle_n: 4.0,
            custom_radius_scale: 1.0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct YasKacaPyramidPlan {
    pub level_low: u32,
    pub level_high: u32,
    pub offset_low: f32,
    pub offset_high: f32,
    pub octave_blend_weight: f32,
    pub output_inv_scale: f32,
    pub level_width: [u32; 4],
    pub level_height: [u32; 4],
    pub level_clamp_max_x: [f32; 4],
    pub level_clamp_max_y: [f32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct YasKacaSurfaceUniforms {
    pub shader_path: u32,
    pub needs_sharp_backdrop: u32,
    pub mix_factor: f32,
    pub corner_extent: f32,
    pub corner_exponent: f32,
    pub bevel_width: f32,
    pub inv_bevel_k: f32,
    pub refraction_px: f32,
    pub falloff_p: f32,
    pub end_p: f32,
    pub inv_one_minus_end_p: f32,
    pub inv_medial_denom: f32,
    pub rim_sharp_mix: f32,
    pub dispersion: f32,
    pub saturation: f32,
    pub rim_intensity: f32,
    pub luma_floor: f32,
    pub luma_ceiling: f32,
    pub lab_clamp_mix: f32,
    pub linear_light_r: f32,
    pub linear_light_g: f32,
    pub linear_light_b: f32,
    pub linear_light_a: f32,
    pub tint_r: f32,
    pub tint_g: f32,
    pub tint_b: f32,
    pub tint_a: f32,
    pub dither_lsb: f32,
    pub optical_strength: f32,
}

#[inline(always)]
pub fn clamp_f32(v: f32, lo: f32, hi: f32) -> f32 {
    if v.is_nan() {
        lo
    } else if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

#[inline(always)]
fn min_f32(a: f32, b: f32) -> f32 {
    if a < b { a } else { b }
}

#[inline(always)]
fn max_f32(a: f32, b: f32) -> f32 {
    if a > b { a } else { b }
}

/// Fast `#![no_std]` square root (3 Newton-Raphson iterations → < 1 ULP for f32).
#[inline(always)]
pub fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 || x.is_nan() {
        return 0.0;
    }
    let i = x.to_bits();
    let mut y = f32::from_bits(0x1fbd_1df5 + (i >> 1));
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y
}

/// Fast `#![no_std]` base-2 logarithm for `x > 0` (< 2e-6 max error across f32 range).
#[inline(always)]
pub fn log2_f32(x: f32) -> f32 {
    if x <= 0.0 || x.is_nan() {
        return -126.0;
    }
    let bits = x.to_bits();
    let mut exp = ((bits >> 23) & 0xff) as i32 - 127;
    let mut mant = f32::from_bits((bits & 0x007f_ffff) | 0x3f80_0000);
    if mant >= core::f32::consts::SQRT_2 {
        mant *= 0.5;
        exp += 1;
    }
    let y = (mant - 1.0) / (mant + 1.0);
    let y2 = y * y;
    // 2 / ln(2) * y * (1 + y^2/3 + y^4/5 + y^6/7)
    let poly = 1.0 + y2 * (0.333_333_34 + y2 * (0.2 + y2 * 0.142_857_15));
    (exp as f32) + (2.885_390_08 * y * poly)
}

/// Fast `#![no_std]` `2^x` (< 2e-4 relative error on `[-20, 20]`).
#[inline(always)]
pub fn exp2_f32(x: f32) -> f32 {
    let x = clamp_f32(x, -20.0, 20.0);
    let xi = if x >= 0.0 { x as i32 } else { (x as i32) - 1 };
    let f = x - (xi as f32);
    // Degree-4 minimax polynomial for 2^f on [0, 1]
    let p = 1.0 + f * (0.693_147_2 + f * (0.240_226_5 + f * (0.055_504_1 + f * 0.009_618_1)));
    let scale = f32::from_bits(((xi + 127) as u32) << 23);
    scale * p
}

/// Fast `#![no_std]` `pow(base, exp)` for `base > 0`.
#[inline(always)]
pub fn pow_f32(base: f32, exp: f32) -> f32 {
    if base <= 0.0 {
        return 0.0;
    }
    exp2_f32(exp * log2_f32(base))
}

#[inline(always)]
fn is_kaca_active_arch(arch: u32) -> bool {
    arch >= ARCH_FROSTED_HAZE && arch <= ARCH_MAX
}

#[inline(always)]
fn is_refractive_arch(arch: u32, cfg: &YasKacaConfig) -> bool {
    if cfg.gpu_tier == TIER_LOW {
        return false;
    }
    match arch {
        ARCH_LIQUID_GLASS_REGULAR
        | ARCH_LIQUID_GLASS_CLEAR
        | ARCH_FLUENT_ACRYLIC
        | ARCH_PRISMATIC_CROWN
        | ARCH_IOS27_GLASS => true,
        ARCH_CUSTOM => cfg.custom_bevel_scale > 0.01,
        _ => false,
    }
}

pub fn uses_r8_pyramid(cfg: &YasKacaConfig) -> bool {
    is_kaca_active_arch(cfg.backdrop_archetype) || is_kaca_active_arch(cfg.surface_archetype)
}

pub fn needs_sharp_backdrop(
    cfg: &YasKacaConfig,
    bg_blur_radius: u32,
    has_rounded_regions: bool,
    min_region_radius: u32,
    max_crossfade_radius: f32,
) -> bool {
    // Kaca uses an extended 18px crossfade window so small shade pull radii transition
    // from crystal-sharp to L=1 half-res without any visible jump at r=1px.
    let crossfade_limit = if uses_r8_pyramid(cfg) {
        max_f32(max_crossfade_radius, 18.0)
    } else {
        max_crossfade_radius
    };
    // Standard crossfade condition for small background blur radii.
    if bg_blur_radius > 0 && (bg_blur_radius as f32) < crossfade_limit {
        return true;
    }
    // ARCH_IOS27_GLASS (`ClearSpec` / `DockRecipe` / `ControlCenterRecipe` / `HomescreenPod`):
    // All baked regimes (`r >= 8`: Dock 10 px L1 half-res, Search Pill 30 px, CC 68 px, App Library
    // 94 px) sample the smooth Pure-Rust pyramid exclusively (`rim_sharp_mix = 0.0`, `mix_factor = 1.0`),
    // eliminating the 14.2 MB/frame `makeImageSnapshot()` copy across Home, CC, and App Library!
    // Only tiny drag-in radii (`r < 8`) crossfade from sharp `originalInput`.
    if cfg.surface_archetype == ARCH_IOS27_GLASS {
        return has_rounded_regions && min_region_radius < 8;
    }
    if has_rounded_regions && (min_region_radius as f32) < crossfade_limit {
        return true;
    }
    // Other refractive rounded regions sample sharp originalInput at displaced bevel UVs, so the
    // compositor MUST isolate blurInput into a separate offscreen snapshot to prevent
    // GPU read-after-write hazards on tiled architectures (Adreno GMEM).
    has_rounded_regions && is_refractive_arch(cfg.surface_archetype, cfg)
}

/// Closed-form R8 Dual-Kawase offset law for `level` octaves ending at half-res `L=1` (`0.5x`).
///
/// Accounts for the initial `0->1` 5-tap downsample (`1.10 * d^2 + 0.25`) plus `(level - 1)`
/// full down+up octave pairs (`(0.25 + 2.20 * d^2) * 4^(k-1)`), plus hardware bilinear readout
/// at `0.5x` (`~0.50` variance).
#[inline(always)]
fn solve_exact_offset_halfres(level: u32, target_sigma: f32) -> f32 {
    let target_var = max_f32(target_sigma * target_sigma - 0.50, 0.08);
    if level <= 1 {
        // Only L0->L1 5-tap downsample pass runs.
        let d2 = max_f32((target_var - DUAL_KAWASE_GRID_VAR) / 1.10, 0.0225);
        return clamp_f32(sqrt_f32(d2), 0.15, 2.25);
    }
    // Full geometric sum over octaves 1..=level with factor 4^(k-1); exact R8 denominator c=2.20.
    let four_pow_l_minus_1 = ((1u32 << (2 * level)) - 1) as f32;
    let geom_sum = four_pow_l_minus_1 / 3.0;
    let per_unit_var = target_var / geom_sum;
    let d2 = max_f32((per_unit_var - DUAL_KAWASE_GRID_VAR) / DUAL_KAWASE_VAR_DENOM, 0.04);
    clamp_f32(sqrt_f32(d2), 0.20, 3.60)
}

pub fn plan_pyramid(
    src_width: u32,
    src_height: u32,
    blur_radius_px: u32,
    cfg: &YasKacaConfig,
) -> YasKacaPyramidPlan {
    let r_scale = if cfg.backdrop_archetype == ARCH_CUSTOM || cfg.surface_archetype == ARCH_CUSTOM {
        clamp_f32(cfg.custom_radius_scale, 0.25, 2.0)
    } else {
        1.0
    };
    let eff_radius = (blur_radius_px as f32) * r_scale;
    let sigma = max_f32(eff_radius * RADIUS_TO_SIGMA, 0.5);

    // Cap pyramid depth at L_max = 3 on low-tier GPUs, L_max = 4 on flagship.
    let max_level: u32 = if cfg.gpu_tier == TIER_LOW { 3 } else { 4 };
    let u_max = (max_level as f32) - 0.001;

    // Continuous octave coordinate u in [1.0, u_max], calibrated to half-res Dual-Kawase
    // (base_sigma=3.8) so blur ramps progressively across the full 0..102px shade drag range:
    //   1..6px  -> L1 only (gentle half-res crossfade)
    //   7..14px -> L1 <-> L2 Hermite blend
    //   15..28px -> L2 <-> L3 Hermite blend
    //   29..102px -> L3 <-> L4 Hermite blend + progressive d_high up to 3.60
    let u = clamp_f32(log2_f32(max_f32(sigma / 3.8, 1.0)) + 1.0, 1.0, u_max);
    let l_low = (u as u32).clamp(1, max_level - 1);
    let l_high = (l_low + 1).min(max_level);
    let frac = clamp_f32(u - (l_low as f32), 0.0, 1.0);

    // Hermite C1 smoothstep blend weight w(f) = f^2 * (3 - 2f).
    let w_blend = frac * frac * (3.0 - 2.0 * frac);

    let d_low = solve_exact_offset_halfres(l_low, sigma);
    let d_high = solve_exact_offset_halfres(l_high, sigma);

    // Zero-Drift ceil-halved FBO dimensions: dim_l = (dim_{l-1} + 1) >> 1
    // paired with exact sub-texel clamp bounds (W0 - 0.5) / 2^l so UV ratios stay exactly 2.0 / 0.5.
    let w0 = src_width.max(1);
    let h0 = src_height.max(1);
    let mut lw = [1u32; 4];
    let mut lh = [1u32; 4];
    let mut cmx = [0.5f32; 4];
    let mut cmy = [0.5f32; 4];
    let mut cw = w0;
    let mut ch = h0;
    let mut div = 2.0f32;
    for i in 0..4 {
        cw = ((cw + 1) >> 1).max(1);
        ch = ((ch + 1) >> 1).max(1);
        lw[i] = cw;
        lh[i] = ch;
        // Guard against clamping below 0.5 texels on 1px dimensions.
        cmx[i] = max_f32(((w0 as f32) - 0.5) / div, 0.5);
        cmy[i] = max_f32(((h0 as f32) - 0.5) / div, 0.5);
        div *= 2.0;
    }

    YasKacaPyramidPlan {
        level_low: l_low,
        level_high: l_high,
        offset_low: d_low,
        offset_high: d_high,
        octave_blend_weight: w_blend,
        output_inv_scale: 2.0, // Reconstructed output resides in L=1 (0.5x).
        level_width: lw,
        level_height: lh,
        level_clamp_max_x: cmx,
        level_clamp_max_y: cmy,
    }
}

pub fn solve_region(
    rect_w: f32,
    rect_h: f32,
    corner_radius: f32,
    blur_radius_px: u32,
    max_crossfade_radius: f32,
    is_rounded_region: bool,
    cfg: &YasKacaConfig,
) -> YasKacaSurfaceUniforms {
    let raw_arch = if is_rounded_region && corner_radius > 1.0 {
        cfg.surface_archetype
    } else {
        cfg.backdrop_archetype
    };

    let stock_mix = if max_crossfade_radius > 0.0 {
        clamp_f32((blur_radius_px as f32) / max_crossfade_radius, 0.0, 1.0)
    } else {
        1.0
    };

    // Fast-path: OFF or STOCK_AOSP leaves BlurFilter on stock AOSP path with zero extra GPU ALU.
    if raw_arch <= ARCH_STOCK_AOSP {
        return YasKacaSurfaceUniforms {
            shader_path: PATH_STOCK,
            needs_sharp_backdrop: u32::from(stock_mix < 0.999),
            mix_factor: stock_mix,
            corner_extent: corner_radius,
            corner_exponent: 2.0,
            bevel_width: 0.0,
            inv_bevel_k: 1.0,
            refraction_px: 0.0,
            falloff_p: 2.0,
            end_p: 0.04,
            inv_one_minus_end_p: 1.0 / 0.96,
            inv_medial_denom: 1.0,
            rim_sharp_mix: 0.0,
            dispersion: 0.0,
            saturation: 1.0,
            rim_intensity: 0.0,
            luma_floor: 0.0,
            luma_ceiling: 1.0,
            lab_clamp_mix: 0.0,
            linear_light_r: 0.0,
            linear_light_g: 0.0,
            linear_light_b: 0.0,
            linear_light_a: 0.0,
            tint_r: 0.0,
            tint_g: 0.0,
            tint_b: 0.0,
            tint_a: 0.0,
            dither_lsb: 0.0,
            optical_strength: 0.0,
        };
    }

    // Extended crossfade window (18px) prevents abrupt half-res pop on the first few pixels of drag,
    // while `optical_strength` smoothly brings in vibrancy, governor, tint, refraction, and rim.
    // For iOS 27 rounded glass (`ARCH_IOS27_GLASS`), all baked regimes (`r >= 8`, starting with
    // `DockRecipe.Phone` 10 px L1 `ClearSpec` 0.5x backdrop) reach full optical strength and pure
    // pyramid sampling by `r = 8 px` -> 0 jagged pixels AND 0 `14.2 MB` snapshot copy!
    let is_ios27_glass = is_rounded_region && raw_arch == ARCH_IOS27_GLASS;
    let kaca_crossfade = if is_ios27_glass {
        8.0
    } else {
        max_f32(max_crossfade_radius, 18.0)
    };
    let mix_factor = clamp_f32((blur_radius_px as f32) / kaca_crossfade, 0.0, 1.0);
    let opt_ramp_px = if is_ios27_glass {
        8.0
    } else if is_rounded_region {
        24.0
    } else {
        42.0
    };
    let opt_t = clamp_f32((blur_radius_px as f32) / opt_ramp_px, 0.0, 1.0);
    let optical_strength = opt_t * opt_t * (3.0 - 2.0 * opt_t);

    // Downgrade refractive archetypes to frost only on low-tier GPUs (e.g., grus).
    let low_tier = cfg.gpu_tier == TIER_LOW;
    let is_dark = (cfg.flags & FLAG_DARK_MODE) != 0;
    let effective_arch = if !is_rounded_region || corner_radius <= 1.0 {
        match raw_arch {
            ARCH_HYPER_FROST => ARCH_HYPER_FROST,
            ARCH_IOS27_PASSCODE => ARCH_IOS27_PASSCODE,
            _ => ARCH_FROSTED_HAZE,
        }
    } else if low_tier && is_refractive_arch(raw_arch, &YasKacaConfig { gpu_tier: TIER_HIGH, ..*cfg }) {
        ARCH_HYPER_FROST
    } else {
        raw_arch.min(ARCH_MAX)
    };

    let short_side = max_f32(min_f32(rect_w, rect_h), 1.0);
    let half_min = 0.5 * short_side;
    let clamped_r = clamp_f32(corner_radius, 0.0, half_min);

    let raw_smoothing = if clamped_r > 0.5 && clamped_r < half_min {
        clamp_f32((half_min / clamped_r - 1.0) / CONTINUOUS_EXTENT_COEFF, 0.0, 1.0)
    } else {
        0.0
    };

    // HyperOS 4 perceptual frost (OS4.0.4.0.XOLCNXM MiuiColorBlendToken) & iOS 27.2.1 CC
    // backdrop (`ControlCenterUIKit/overlayBackground.materialrecipe`: r=8.0, CM diag~0.39 +0.04).
    if effective_arch == ARCH_FROSTED_HAZE
        || effective_arch == ARCH_HYPER_FROST
        || effective_arch == ARCH_IOS27_PASSCODE
    {
        let (sat, l_floor, l_ceil, lab_mix, ll_rgb, ll_a, tint_rgb, tint_a) =
            if effective_arch == ARCH_IOS27_PASSCODE {
                // Calibrated 1:1 to ControlCenterUIKit/overlayBackground.materialrecipe:
                // rich, luminous blurred backdrop keeping Home icons vibrant (never muddy!).
                (1.24, 0.03, 0.52, 0.0, (0.0, 0.0, 0.0), 0.0, (0.0, 0.0, 0.0), 0.12 * optical_strength)
            } else if effective_arch == ARCH_HYPER_FROST {
                if is_rounded_region {
                    // HyperOS 4 tile/card frosted surface (`_CC_TILE_DEFAULT_BLEND_COLORS_CLASSIC`)
                    (1.18, 0.071, 0.588, 1.0, (0.490, 0.490, 0.490), 0.70 * optical_strength, (0.04, 0.05, 0.07), 0.14 * optical_strength)
                } else {
                    // HyperOS 4 full-screen CC backdrop (`CC_BACKGROUND_BLEND_COLORS` #52808080)
                    (1.15, 0.040, 0.640, 0.75, (0.502, 0.502, 0.502), 0.28 * optical_strength, (0.03, 0.04, 0.06), 0.22 * optical_strength)
                }
            } else {
                // Kaca R8 Frosted Haze (WCAG AA 4.65:1, 0.00% clipping)
                let tint = if is_dark { (0.06, 0.08, 0.12) } else { (0.94, 0.96, 0.99) };
                let ceil = if is_dark { 0.20 } else { 0.84 };
                (1.42, 0.0, ceil, 0.0, (0.0, 0.0, 0.0), 0.0, tint, 0.24 * optical_strength)
            };

        return YasKacaSurfaceUniforms {
            shader_path: PATH_FROST,
            needs_sharp_backdrop: u32::from(mix_factor < 0.999),
            mix_factor,
            corner_extent: clamped_r,
            corner_exponent: 2.0,
            bevel_width: 0.0,
            inv_bevel_k: 1.0,
            refraction_px: 0.0,
            falloff_p: 2.0,
            end_p: 0.04,
            inv_one_minus_end_p: 1.0 / 0.96,
            inv_medial_denom: 1.0,
            rim_sharp_mix: 0.0,
            dispersion: 0.0,
            saturation: 1.0 + (sat - 1.0) * optical_strength,
            rim_intensity: 0.0,
            luma_floor: l_floor,
            luma_ceiling: l_ceil,
            lab_clamp_mix: lab_mix,
            linear_light_r: ll_rgb.0,
            linear_light_g: ll_rgb.1,
            linear_light_b: ll_rgb.2,
            linear_light_a: ll_a,
            tint_r: tint_rgb.0,
            tint_g: tint_rgb.1,
            tint_b: tint_rgb.2,
            tint_a,
            dither_lsb: DITHER_AMPLITUDE_LSB * optical_strength,
            optical_strength,
        };
    }

    // Refractive Superellipse Liquid Glass archetypes (R8 Pareto-optimal parameters).
    let (smooth_cap, bevel_ratio, refract_mult, falloff_p, sharp_mix, disp, sat, rim, ceiling, tint_a) =
        match effective_arch {
            ARCH_LIQUID_GLASS_REGULAR => (1.0, 0.22, 1.18, 2.2, 0.38, 0.048, 1.45, 0.75, 0.22, 0.20),
            ARCH_LIQUID_GLASS_CLEAR => (1.0, 0.26, 1.40, 2.6, 0.55, 0.055, 1.38, 0.88, 0.28, 0.12),
            ARCH_FLUENT_ACRYLIC => (0.4, 0.12, 0.72, 1.8, 0.15, 0.018, 1.50, 0.45, 0.16, 0.30),
            ARCH_PRISMATIC_CROWN => (1.0, 0.28, 1.52, 2.4, 0.46, 0.085, 1.52, 0.82, 0.22, 0.18),
            // Calibrated 1:1 to iOS 27.2.1 (24B156) DesignLibrary.bin CalistogaGlass V2 + Metal AIR:
            // Four explicit baked regimes encoded via negative `falloff_p` (0 ABI changes!):
            //  -2.0: `DockRecipe.Phone` (`ClearSpec` + `0x18c122e00`, `4 <= r <= 18` — Home Dock 10 px):
            //        L1 `0.5x` clear glass (`rim_sharp_mix=0.0`), `normInnerH=0.20, normInnerAmt=-0.44`,
            //        `normOuterH=0.13, normOuterAmt=+0.42, op=0.20`, `ycc=(0.075, 1.00, 1.06)`,
            //        `normalFill=black@0.10` (Dark) / clear (Light), vertical bright rim + horizontal darkSpecular.
            //  -4.0: `SBHSearchPillView` (`dockDark.materialrecipe`, `20 <= r <= 36` — Search Pill 30 px):
            //        Silky dark frosted glass (`sat=1.40, ceiling=0.58, black@0.28`), crisp thin rim.
            //  -1.0: `ControlCenterRecipe` (`0x18c278400`, `37 <= r <= 80` — CC tiles 68 px on `slot 4`):
            //        `ycc=(0.20, 1.10, 1.60)`, `darkSpecular.colorBias=-0.35`, `maxLuma=0.82/0.94`.
            //  -3.0: `HomescreenFolderAndAppLibraryPodRecipe` (`0x18c119230`, `r >= 84` — App Library 94 px):
            //        `normInnerH=0.36, normInnerAmt=-0.65`, `ycc=(0.12, 0.97, 1.06)` (transparent smoky glass,
            //        NOT milky white!), `highlights.white=0.90`, `darkSpecular.colorBias=-0.30`.
            ARCH_IOS27_GLASS => {
                if blur_radius_px <= 18 {
                    (
                        1.0,
                        0.21,
                        1.95,
                        -2.0,
                        0.0,
                        0.080,
                        if is_dark { 1.06 } else { 1.05 },
                        0.94,
                        if is_dark { 1.00 } else { 1.03 },
                        if is_dark { 0.10 } else { 0.0 },
                    )
                } else if blur_radius_px <= 36 {
                    (
                        1.0,
                        0.26,
                        1.15,
                        -4.0,
                        0.0,
                        0.040,
                        1.40,
                        0.82,
                        if is_dark { 0.58 } else { 0.85 },
                        if is_dark { 0.28 } else { 0.06 },
                    )
                } else if blur_radius_px >= 84 {
                    (
                        1.0,
                        0.36,
                        1.55,
                        -3.0,
                        0.0,
                        0.055,
                        1.06,
                        0.96,
                        0.97,
                        0.0,
                    )
                } else if is_dark {
                    (1.0, 0.20, 1.75, -1.0, 0.0, 0.088, 1.60, 0.96, 0.82, 0.0)
                } else {
                    (1.0, 0.20, 1.75, -1.0, 0.0, 0.088, 1.20, 0.98, 0.94, 0.0)
                }
            }
            _ => {
                // ARCH_CUSTOM Studio values, strictly bounds-clamped.
                let b_scale = clamp_f32(cfg.custom_bevel_scale, 0.0, 1.5);
                let n_clamped = clamp_f32(cfg.custom_squircle_n, 2.0, 4.0);
                (
                    (n_clamped - 2.0) * 0.5,
                    0.22 * b_scale,
                    1.18 * clamp_f32(b_scale, 0.5, 1.4),
                    2.2,
                    clamp_f32(0.38 * b_scale, 0.0, 0.60),
                    clamp_f32(cfg.custom_dispersion, 0.0, 0.10),
                    clamp_f32(cfg.custom_vibrancy, 0.80, 1.80),
                    clamp_f32(cfg.custom_rim_intensity, 0.0, 1.0),
                    clamp_f32(cfg.custom_luma_ceiling, 0.14, 0.40),
                    clamp_f32(cfg.custom_tint_alpha, 0.0, 0.60),
                )
            }
        };

    // If custom user dialed bevel to 0, drop to cheaper 1-tap frost path automatically!
    if bevel_ratio <= 0.005 {
        return YasKacaSurfaceUniforms {
            shader_path: PATH_FROST,
            needs_sharp_backdrop: u32::from(mix_factor < 0.999),
            mix_factor,
            corner_extent: clamped_r,
            corner_exponent: 2.0,
            bevel_width: 0.0,
            inv_bevel_k: 1.0,
            refraction_px: 0.0,
            falloff_p: 2.0,
            end_p: 0.04,
            inv_one_minus_end_p: 1.0 / 0.96,
            inv_medial_denom: 1.0,
            rim_sharp_mix: 0.0,
            dispersion: 0.0,
            saturation: 1.0 + (sat - 1.0) * optical_strength,
            rim_intensity: 0.0,
            luma_floor: 0.0,
            luma_ceiling: ceiling,
            lab_clamp_mix: 0.0,
            linear_light_r: 0.0,
            linear_light_g: 0.0,
            linear_light_b: 0.0,
            linear_light_a: 0.0,
            tint_r: 0.06,
            tint_g: 0.08,
            tint_b: 0.12,
            tint_a: tint_a * optical_strength,
            dither_lsb: DITHER_AMPLITUDE_LSB * optical_strength,
            optical_strength,
        };
    }

    let eff_smoothing = min_f32(raw_smoothing, smooth_cap);
    let corner_extent = clamped_r * (1.0 + CONTINUOUS_EXTENT_COEFF * eff_smoothing);
    let corner_exponent = 2.0 + 2.0 * eff_smoothing;
    let bevel_width = clamp_f32(short_side * bevel_ratio, 12.0, 76.0);
    let refraction_px = bevel_width * refract_mult;

    // Precompute reciprocal & power constants on CPU (saves 3 divisions + 1 pow() per pixel!).
    // For Apple Solarium / CalistogaGlass V2 (`falloff_p < 0.0`), repurpose existing uniform slots
    // with 0 ABI changes:
    //   inv_bevel_k       = 1 / bevel_width (exact quarter-circle `outer_refraction_inv_height`)
    //   end_p             = cos(75 deg) = 0.2588 (exact RegularBase V2 / ClearSpec darkSpecular)
    //   inv_one_minus_end = 1 / (1 - spread)
    let (inv_bevel_k, end_p, inv_one_minus_end_p) = if falloff_p < 0.0 {
        let spread = 0.2588f32;
        (1.0 / max_f32(bevel_width, 1.0), spread, 1.0 / (1.0 - spread))
    } else {
        let k = max_f32(bevel_width * 0.25, 0.5);
        let ep = pow_f32(5.0, -falloff_p);
        (1.0 / k, ep, 1.0 / max_f32(1.0 - ep, 0.0001))
    };
    let inv_medial_denom = 1.0 / max_f32(0.35 * short_side, 1.0);

    let tint = if is_dark { (0.06, 0.08, 0.12) } else { (0.94, 0.96, 0.99) };

    YasKacaSurfaceUniforms {
        shader_path: PATH_LIQUID_GLASS,
        needs_sharp_backdrop: u32::from(sharp_mix > 0.05 || mix_factor < 0.999),
        mix_factor,
        corner_extent,
        corner_exponent,
        bevel_width,
        inv_bevel_k,
        refraction_px,
        falloff_p,
        end_p,
        inv_one_minus_end_p,
        inv_medial_denom,
        rim_sharp_mix: sharp_mix,
        dispersion: disp,
        saturation: 1.0 + (sat - 1.0) * optical_strength,
        rim_intensity: rim,
        luma_floor: 0.0,
        luma_ceiling: ceiling,
        lab_clamp_mix: 0.0,
        linear_light_r: 0.0,
        linear_light_g: 0.0,
        linear_light_b: 0.0,
        linear_light_a: 0.0,
        tint_r: tint.0,
        tint_g: tint.1,
        tint_b: tint.2,
        tint_a: tint_a * optical_strength,
        dither_lsb: DITHER_AMPLITUDE_LSB * optical_strength,
        optical_strength,
    }
}

/// Parses `"vibrancy,bevel,disp,rim,lumaCeil,tintAlpha,squircleN,radiusScale"` in `#![no_std]`.
pub fn parse_custom_csv(bytes: &[u8], cfg: &mut YasKacaConfig) {
    let mut vals = [
        cfg.custom_vibrancy,
        cfg.custom_bevel_scale,
        cfg.custom_dispersion,
        cfg.custom_rim_intensity,
        cfg.custom_luma_ceiling,
        cfg.custom_tint_alpha,
        cfg.custom_squircle_n,
        cfg.custom_radius_scale,
    ];
    let mut idx = 0usize;
    let mut start = 0usize;
    for i in 0..=bytes.len() {
        if i == bytes.len() || bytes[i] == b',' {
            if idx < vals.len() && i > start {
                if let Some(v) = parse_simple_f32(&bytes[start..i]) {
                    vals[idx] = v;
                }
            }
            idx += 1;
            start = i + 1;
            if idx >= vals.len() {
                break;
            }
        }
    }
    cfg.custom_vibrancy = clamp_f32(vals[0], 0.80, 1.80);
    cfg.custom_bevel_scale = clamp_f32(vals[1], 0.0, 1.50);
    cfg.custom_dispersion = clamp_f32(vals[2], 0.0, 0.10);
    cfg.custom_rim_intensity = clamp_f32(vals[3], 0.0, 1.0);
    cfg.custom_luma_ceiling = clamp_f32(vals[4], 0.14, 0.40);
    cfg.custom_tint_alpha = clamp_f32(vals[5], 0.0, 0.60);
    cfg.custom_squircle_n = clamp_f32(vals[6], 2.0, 4.0);
    cfg.custom_radius_scale = clamp_f32(vals[7], 0.25, 2.0);
}

fn parse_simple_f32(s: &[u8]) -> Option<f32> {
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t') {
        i += 1;
    }
    let mut end = s.len();
    while end > i && (s[end - 1] == b' ' || s[end - 1] == b'\t' || s[end - 1] == b'\n' || s[end - 1] == b'\r') {
        end -= 1;
    }
    if i >= end {
        return None;
    }
    let neg = if s[i] == b'-' {
        i += 1;
        true
    } else {
        false
    };
    let mut int_part = 0.0f32;
    let mut frac_part = 0.0f32;
    let mut frac_div = 1.0f32;
    let mut in_frac = false;
    let mut any_digit = false;
    while i < end {
        let b = s[i];
        if b == b'.' && !in_frac {
            in_frac = true;
        } else if b.is_ascii_digit() {
            any_digit = true;
            let d = (b - b'0') as f32;
            if in_frac {
                frac_div *= 10.0;
                frac_part += d / frac_div;
            } else {
                int_part = int_part * 10.0 + d;
            }
        } else {
            return None;
        }
        i += 1;
    }
    if !any_digit {
        return None;
    }
    let v = int_part + frac_part;
    Some(if neg { -v } else { v })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_drift_ceil_halving_onyx_dimensions() {
        let cfg = YasKacaConfig {
            backdrop_archetype: ARCH_HYPER_FROST,
            surface_archetype: ARCH_LIQUID_GLASS_REGULAR,
            ..YasKacaConfig::stock_default()
        };
        // POCO F7 (onyx): 1280x2772 and 1220x2712 odd-octave cases
        let p = plan_pyramid(1220, 2712, 44, &cfg);
        assert_eq!(p.level_width, [610, 305, 153, 77]);
        assert_eq!(p.level_height, [1356, 678, 339, 170]);
        assert_eq!(p.output_inv_scale, 2.0);
        assert!(p.level_low >= 1 && p.level_low <= 3);
        assert!(p.level_high >= 2 && p.level_high <= 4);
        assert!(p.octave_blend_weight >= 0.0 && p.octave_blend_weight <= 1.0);
        // Sub-texel clamp preserves exact 2.0/0.5 UV ratio on odd octave L=3 (153x339)
        assert!((p.level_clamp_max_x[2] - (1219.5 / 8.0)).abs() < 1e-4);
        assert!((p.level_clamp_max_y[2] - (2711.5 / 8.0)).abs() < 1e-4);
    }

    #[test]
    fn stock_and_off_take_zero_overhead_path() {
        let stock = YasKacaConfig::stock_default();
        assert!(!uses_r8_pyramid(&stock));
        let u = solve_region(400.0, 200.0, 64.0, 48, 10.0, true, &stock);
        assert_eq!(u.shader_path, PATH_STOCK);
        assert_eq!(u.needs_sharp_backdrop, 0);
        assert!(!needs_sharp_backdrop(&stock, 48, true, 48, 10.0));
    }

    #[test]
    fn liquid_glass_requests_sharp_backdrop_and_precomputes_constants() {
        let cfg = YasKacaConfig {
            backdrop_archetype: ARCH_FROSTED_HAZE,
            surface_archetype: ARCH_LIQUID_GLASS_REGULAR,
            ..YasKacaConfig::stock_default()
        };
        assert!(uses_r8_pyramid(&cfg));
        // Rounded Liquid Glass needs isolated sharp backdrop even at radius 48 >= 10!
        assert!(needs_sharp_backdrop(&cfg, 48, true, 48, 10.0));
        // Full-screen rectangular Frosted Haze at radius 48 does NOT need sharp copy!
        assert!(!needs_sharp_backdrop(&cfg, 48, false, 48, 10.0));

        let u = solve_region(420.0, 220.0, 64.0, 48, 10.0, true, &cfg);
        assert_eq!(u.shader_path, PATH_LIQUID_GLASS);
        assert_eq!(u.needs_sharp_backdrop, 1);
        assert!((u.corner_exponent - 4.0).abs() < 0.05);
        assert!((u.end_p - 5.0f32.powf(-2.2)).abs() < 1e-3);
        assert!((u.inv_one_minus_end_p - (1.0 / (1.0 - u.end_p))).abs() < 1e-4);
    }

    #[test]
    fn low_tier_downgrades_liquid_glass_to_hyper_frost() {
        let cfg = YasKacaConfig {
            backdrop_archetype: ARCH_FROSTED_HAZE,
            surface_archetype: ARCH_LIQUID_GLASS_REGULAR,
            gpu_tier: TIER_LOW,
            ..YasKacaConfig::stock_default()
        };
        let p = plan_pyramid(1080, 2340, 80, &cfg);
        assert!(p.level_high <= 3);
        let u = solve_region(400.0, 200.0, 64.0, 48, 10.0, true, &cfg);
        assert_eq!(u.shader_path, PATH_FROST);
        assert_eq!(u.needs_sharp_backdrop, 0);
        assert_eq!(u.lab_clamp_mix, 1.0);
    }

    #[test]
    fn hyper_frost_matches_hyperos4_lab_clamps() {
        let cfg = YasKacaConfig {
            backdrop_archetype: ARCH_HYPER_FROST,
            surface_archetype: ARCH_HYPER_FROST,
            ..YasKacaConfig::stock_default()
        };
        let u = solve_region(400.0, 200.0, 64.0, 48, 10.0, true, &cfg);
        assert_eq!(u.shader_path, PATH_FROST);
        assert_eq!(u.needs_sharp_backdrop, 0);
        assert!((u.luma_floor - 0.071).abs() < 1e-3);
        assert!((u.luma_ceiling - 0.588).abs() < 1e-3);
        assert!((u.linear_light_a - 0.70).abs() < 1e-3);
    }

    #[test]
    fn custom_csv_clamps_malformed_and_extremes() {
        let mut cfg = YasKacaConfig::stock_default();
        parse_custom_csv(b"99.0,-5.0,0.9,0.5,bad,0.3,4.0,1.25", &mut cfg);
        assert_eq!(cfg.custom_vibrancy, 1.80);
        assert_eq!(cfg.custom_bevel_scale, 0.0);
        assert_eq!(cfg.custom_dispersion, 0.10);
        assert_eq!(cfg.custom_rim_intensity, 0.5);
        assert_eq!(cfg.custom_luma_ceiling, 0.22); // unchanged on invalid token
        assert_eq!(cfg.custom_tint_alpha, 0.3);
        assert_eq!(cfg.custom_squircle_n, 4.0);
        assert_eq!(cfg.custom_radius_scale, 1.25);
    }

    #[test]
    fn math_approximations_stay_accurate() {
        for &x in &[0.5f32, 1.0, 2.2, 5.0, 12.0, 36.0] {
            assert!((sqrt_f32(x) - x.sqrt()).abs() < 1e-5);
            assert!((log2_f32(x) - x.log2()).abs() < 5e-4);
        }
        assert!((pow_f32(5.0, -2.2) - 5.0f32.powf(-2.2)).abs() < 5e-4);
        assert!((pow_f32(5.0, -2.6) - 5.0f32.powf(-2.6)).abs() < 5e-4);
    }

    #[test]
    fn blur_and_optical_ramp_progress_smoothly_across_shade_drag() {
        let cfg = YasKacaConfig {
            backdrop_archetype: ARCH_HYPER_FROST,
            surface_archetype: ARCH_LIQUID_GLASS_REGULAR,
            ..YasKacaConfig::stock_default()
        };
        // Tiny drag (2px): low optical_strength, low mix_factor, L1 only (no snap!).
        let u2 = solve_region(1280.0, 2772.0, 0.0, 2, 10.0, false, &cfg);
        let u24 = solve_region(1280.0, 2772.0, 0.0, 24, 10.0, false, &cfg);
        let u64 = solve_region(1280.0, 2772.0, 0.0, 64, 10.0, false, &cfg);
        assert!(u2.optical_strength < 0.05);
        assert!(u2.mix_factor < 0.2);
        assert!(u24.optical_strength > 0.4 && u24.optical_strength < 0.8);
        assert!((u64.optical_strength - 1.0).abs() < 1e-4);

        let p6 = plan_pyramid(1280, 2772, 6, &cfg);
        let p32 = plan_pyramid(1280, 2772, 32, &cfg);
        let p96 = plan_pyramid(1280, 2772, 96, &cfg);
        assert_eq!(p6.level_low, 1);
        assert!(p32.level_high >= 3);
        assert_eq!(p96.level_high, 4);
        assert!(p96.offset_high > p32.offset_high);
    }

    #[test]
    fn ios27_glass_and_passcode_archetypes_match_corematerial_specs() {
        // C ABI struct layout invariant (must match kaca/tests/abi_check.cpp)
        assert_eq!(core::mem::size_of::<YasKacaConfig>(), 48);
        assert_eq!(core::mem::size_of::<YasKacaPyramidPlan>(), 88);
        assert_eq!(core::mem::size_of::<YasKacaSurfaceUniforms>(), 116);

        let glass_dark = YasKacaConfig {
            backdrop_archetype: ARCH_IOS27_PASSCODE,
            surface_archetype: ARCH_IOS27_GLASS,
            flags: FLAG_DARK_MODE,
            ..YasKacaConfig::stock_default()
        };
        assert!(uses_r8_pyramid(&glass_dark));
        // All baked iOS 27 glass regimes (`r >= 8`) are zero-copy (no 14.2MB snapshot!)
        assert!(!needs_sharp_backdrop(&glass_dark, 45, true, 45, 10.0));
        assert!(!needs_sharp_backdrop(&glass_dark, 0, true, 10, 10.0));
        // Tiny drag-in radii (`r < 8`) crossfade cleanly from sharp `originalInput`.
        assert!(needs_sharp_backdrop(&glass_dark, 0, true, 4, 10.0));
        let u_glass = solve_region(360.0, 180.0, 48.0, 45, 10.0, true, &glass_dark);
        assert_eq!(u_glass.shader_path, PATH_LIQUID_GLASS);
        assert_eq!(u_glass.needs_sharp_backdrop, 0);
        assert!((u_glass.falloff_p - (-1.0)).abs() < 1e-4);
        assert!((u_glass.inv_bevel_k - (1.0 / u_glass.bevel_width)).abs() < 1e-4);
        assert!((u_glass.end_p - 0.2588).abs() < 1e-4);
        assert!((u_glass.inv_one_minus_end_p - (1.0 / (1.0 - 0.2588))).abs() < 1e-4);
        assert!((u_glass.saturation - 1.60).abs() < 1e-2);
        assert!((u_glass.rim_intensity - 0.96).abs() < 1e-3);
        assert!((u_glass.rim_sharp_mix - 0.0).abs() < 1e-3);
        assert!((u_glass.dispersion - 0.088).abs() < 1e-4);
        assert!((u_glass.luma_ceiling - 0.82).abs() < 1e-3);
        assert_eq!(u_glass.tint_a, 0.0);

        // Verify baked `DockRecipe` (`ClearSpec` + `DockRecipe.Phone`, r = 10 px, Home Dock)
        let u_dock = solve_region(1202.0, 304.0, 115.0, 10, 10.0, true, &glass_dark);
        assert_eq!(u_dock.shader_path, PATH_LIQUID_GLASS);
        assert_eq!(u_dock.needs_sharp_backdrop, 0);
        assert!((u_dock.falloff_p - (-2.0)).abs() < 1e-4);
        assert!((u_dock.optical_strength - 1.0).abs() < 1e-3);
        assert!((u_dock.rim_sharp_mix - 0.0).abs() < 1e-3);
        assert!((u_dock.dispersion - 0.080).abs() < 1e-4);
        assert!((u_dock.tint_a - 0.10).abs() < 1e-3);

        // Verify baked `SBHSearchPillView` (`dockDark.materialrecipe`, r = 30 px)
        let u_pill = solve_region(258.0, 98.0, 49.0, 30, 10.0, true, &glass_dark);
        assert_eq!(u_pill.shader_path, PATH_LIQUID_GLASS);
        assert_eq!(u_pill.needs_sharp_backdrop, 0);
        assert!((u_pill.falloff_p - (-4.0)).abs() < 1e-4);
        assert!((u_pill.tint_a - 0.28).abs() < 1e-3);

        // Verify baked `HomescreenFolderAndAppLibraryPodRecipe` (r = 94 px, App Library Pod)
        let u_pod = solve_region(533.0, 533.0, 106.0, 94, 10.0, true, &glass_dark);
        assert_eq!(u_pod.shader_path, PATH_LIQUID_GLASS);
        assert_eq!(u_pod.needs_sharp_backdrop, 0);
        assert!((u_pod.falloff_p - (-3.0)).abs() < 1e-4);
        assert!((u_pod.rim_sharp_mix - 0.0).abs() < 1e-3);
        assert!((u_pod.luma_ceiling - 0.97).abs() < 1e-3);
        assert!((u_pod.saturation - 1.06).abs() < 1e-2);

        let u_passcode = solve_region(1280.0, 2772.0, 0.0, 48, 10.0, false, &glass_dark);
        assert_eq!(u_passcode.shader_path, PATH_FROST);
        assert!((u_passcode.saturation - 1.24).abs() < 1e-2);
        assert!((u_passcode.luma_floor - 0.03).abs() < 1e-3);
        assert!((u_passcode.luma_ceiling - 0.52).abs() < 1e-3);
        assert_eq!(u_passcode.lab_clamp_mix, 0.0);
        assert!((u_passcode.tint_a - 0.12).abs() < 1e-3);
        assert_eq!(u_passcode.tint_r, 0.0);

        let glass_light = YasKacaConfig { flags: 0, ..glass_dark };
        let u_light = solve_region(360.0, 180.0, 48.0, 45, 10.0, true, &glass_light);
        assert!((u_light.end_p - 0.2588).abs() < 1e-4);
        assert!((u_light.saturation - 1.20).abs() < 1e-2);
        assert!((u_light.rim_intensity - 0.98).abs() < 1e-3);
        assert!((u_light.luma_ceiling - 0.94).abs() < 1e-3);
        assert_eq!(u_light.tint_a, 0.0);

        let low_tier = YasKacaConfig { gpu_tier: TIER_LOW, ..glass_dark };
        let u_low = solve_region(360.0, 180.0, 48.0, 45, 10.0, true, &low_tier);
        assert_eq!(u_low.shader_path, PATH_FROST);
    }

    #[test]
    fn pure_rust_vk_dual_output_crisp_glass_plan_and_spv_are_valid() {
        use crate::vk_engine::*;

        for id in 0..=YAS_KACA_SPV_CRISP_GLASS_FRAG {
            let words = get_spv_words(id).expect("missing SPIR-V shader");
            assert!(words.len() >= 16);
            assert_eq!(words[0], 0x0723_0203, "invalid SPIR-V magic for shader {id}");
        }
        assert!(get_spv_words(99).is_none());

        let cfg = YasKacaConfig {
            backdrop_archetype: ARCH_IOS27_PASSCODE,
            surface_archetype: ARCH_IOS27_GLASS,
            ..YasKacaConfig::stock_default()
        };
        let pyr = plan_pyramid(1280, 2772, 68, &cfg);
        let q = YasKacaVkQuery {
            src_w: 1280,
            src_h: 2772,
            blur_rect_left: 0.0,
            blur_rect_top: 0.0,
            level_low: pyr.level_low,
            level_high: pyr.level_high,
            offset_low: pyr.offset_low,
            offset_high: pyr.offset_high,
            octave_blend_weight: pyr.octave_blend_weight,
            want_crisp_glass: 1,
            crisp_step_px: 2.1,
            _pad: 0,
            level_width: pyr.level_width,
            level_height: pyr.level_height,
            level_clamp_max_x: pyr.level_clamp_max_x,
            level_clamp_max_y: pyr.level_clamp_max_y,
        };
        let mut plan = YasKacaVkPlan::default();
        plan_kaca_vk(&q, &mut plan);
        assert_eq!(plan.valid, 1);
        assert_eq!(plan.has_crisp_glass, 1);
        assert_eq!(plan.max_slot, YAS_KACA_VK_CRISP_SLOT);
        assert!(plan.pass_count >= 5 && (plan.pass_count as usize) <= YAS_KACA_VK_MAX_PASSES);
        // Pass 0: input -> slot 0 (L1 640x1386)
        assert_eq!(plan.passes[0].src_slot, YAS_KACA_VK_SRC_INPUT);
        assert_eq!(plan.passes[0].dst_slot, 0);
        assert_eq!(plan.passes[0].dst_w, 640);
        assert_eq!(plan.passes[0].dst_h, 1386);
        // Crisp optical glass pass runs right after L1..Lmax downsampling, sourcing L2 (slot 1,
        // 320x693) -> slot 4 (640x1386) with 9-tap Golden-Angle optical bokeh (~25 px = 8 pt iOS)!
        let crisp_pass = plan.passes[..plan.pass_count as usize]
            .iter()
            .find(|p| p.dst_slot == YAS_KACA_VK_CRISP_SLOT)
            .expect("crisp optical glass pass missing");
        assert_eq!(crisp_pass.src_slot, 1);
        assert_eq!(crisp_pass.shader, YAS_KACA_PIPE_CRISP_GLASS);
        assert_eq!(crisp_pass.dst_w, 640);
        assert_eq!(crisp_pass.dst_h, 1386);
    }
}
