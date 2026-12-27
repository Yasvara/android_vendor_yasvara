// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! iOS 27.2.1 (`24B156`) Liquid Glass optical & adaptive Lock Screen solvers.
//!
//! All constants come directly from decoded `CoreMaterial.framework`, `CoverSheet.framework`,
//! and `PosterKit.framework` recipes. Heavy pixel/matte scans use AArch64 NEON128 SIMD
//! (`vld4q_u8`, `vld1q_u8`, `vcgtq_u8`, `vmaxvq_u8`, `vfmaq_f32`) with bit-exact scalar
//! fallbacks for host testing (`rust_test_host`).

use crate::qs_layout::ComposeSpring;

/// Exact `PosterKit.framework/Compact Time Toggle.ca/main.caml` CASpringAnimation constants.
pub const IOS27_POSTER_SPRING_STIFFNESS: f32 = 300.0;
pub const IOS27_POSTER_SPRING_DAMPING: f32 = 24.0;
pub const IOS27_POSTER_SPRING_MASS: f32 = 1.0;

/// Exact `SpringBoardUIServices/lock@3x-d73.ca` & `SpringBoard/Flashlight-Dynamic.ca` universal
/// iOS 27 state transition spring (`stiffness=300, damping=50, mass=2`).
pub const IOS27_STATE_SPRING_STIFFNESS: f32 = 300.0;
pub const IOS27_STATE_SPRING_DAMPING: f32 = 50.0;
pub const IOS27_STATE_SPRING_MASS: f32 = 2.0;

/// Exact `MediaControls/Volume.ca` & `SpringBoard/BrightnessHUD-Display.ca` HUD morph spring
/// (`stiffness=300, damping=36, mass=2`).
pub const IOS27_HUD_SPRING_STIFFNESS: f32 = 300.0;
pub const IOS27_HUD_SPRING_DAMPING: f32 = 36.0;
pub const IOS27_HUD_SPRING_MASS: f32 = 2.0;

/// Exact `MediaControls/Volume.ca` glyph position spring (`stiffness=300, damping=40, mass=2`).
pub const IOS27_HUD_POS_SPRING_STIFFNESS: f32 = 300.0;
pub const IOS27_HUD_POS_SPRING_DAMPING: f32 = 40.0;
pub const IOS27_HUD_POS_SPRING_MASS: f32 = 2.0;

/// Exact `SpringBoardUIServices/lock@3x-896h.ca` error shake spring (`stiffness=2200, damping=40, mass=3`).
pub const IOS27_LOCK_SHAKE_SPRING_STIFFNESS: f32 = 2200.0;
pub const IOS27_LOCK_SHAKE_SPRING_DAMPING: f32 = 40.0;
pub const IOS27_LOCK_SHAKE_SPRING_MASS: f32 = 3.0;

/// Exact `MediaControls/PlayPauseStop.ca` critically damped snap spring (`stiffness=845.74, damping=58.1632, mass=1`).
pub const IOS27_MEDIA_SNAP_SPRING_STIFFNESS: f32 = 845.74;
pub const IOS27_MEDIA_SNAP_SPRING_DAMPING: f32 = 58.1632;
pub const IOS27_MEDIA_SNAP_SPRING_MASS: f32 = 1.0;

/// Exact `MediaControls/PlayPauseStop.ca` expressive morph spring (`stiffness=300, damping=30, mass=2`).
pub const IOS27_MEDIA_MORPH_SPRING_STIFFNESS: f32 = 300.0;
pub const IOS27_MEDIA_MORPH_SPRING_DAMPING: f32 = 30.0;
pub const IOS27_MEDIA_MORPH_SPRING_MASS: f32 = 2.0;

/// Exact `MediaControls/Skip.ca` underdamped kick spring (`stiffness=209.146, damping=13.7851, mass=1`).
pub const IOS27_SKIP_KICK_SPRING_STIFFNESS: f32 = 209.146;
pub const IOS27_SKIP_KICK_SPRING_DAMPING: f32 = 13.7851;
pub const IOS27_SKIP_KICK_SPRING_MASS: f32 = 1.0;

/// Exact Apple `UIScrollView` rubber-band overdrag coefficient (`c = 0.55`).
pub const IOS27_RUBBER_BAND_COEFF: f32 = 0.55;

/// Exact `DesignLibrary.bin` V2 (`CalistogaGlass == 1`) `AdaptiveGlassHysteresisDarkRangeArray`
/// (`0x18c0d8944`): dark-glass to light-glass transition range `[0.70, 0.90]`.
pub const IOS27_ADAPTIVE_DARK_RANGE: [f32; 2] = [0.70, 0.90];
/// Exact `DesignLibrary.bin` V2 (`CalistogaGlass == 1`) `AdaptiveGlassHysteresisLightRangeArray`
/// (`0x18c0d8a1c`): light-glass to dark-glass transition range `[0.10, 0.30]`.
pub const IOS27_ADAPTIVE_LIGHT_RANGE: [f32; 2] = [0.10, 0.30];
/// Stateless midpoint threshold of `AdaptiveGlassHysteresisDarkRangeArray = [0.70, 0.90]`.
pub const IOS27_ADAPTIVE_LIGHT_GLASS_THRESHOLD: f32 = 0.80;
/// Hysteresis dark-to-light transition threshold (`0.85`, inside `[0.80, 0.90]` of `[0.70, 0.90]`).
pub const IOS27_HYSTERESIS_DARK_TO_LIGHT: f32 = 0.85;
/// Hysteresis light-to-dark transition threshold (`0.25`, inside `[0.20, 0.30]` of `[0.10, 0.30]`).
pub const IOS27_HYSTERESIS_LIGHT_TO_DARK: f32 = 0.25;

/// Exact `CoreMaterial.framework/platformContentGlass.materialrecipe` 4x5 RGBA color matrix.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CoreMaterialColorMatrix {
    pub r: [f32; 5],
    pub g: [f32; 5],
    pub b: [f32; 5],
    pub a: [f32; 5],
}

pub const IOS27_PLATFORM_GLASS_MATRIX: CoreMaterialColorMatrix = CoreMaterialColorMatrix {
    r: [0.921, -0.265, -0.027, 0.0, 0.235],
    g: [-0.079, 0.735, -0.027, 0.0, 0.235],
    b: [-0.079, -0.265, 0.973, 0.0, 0.235],
    a: [0.0, 0.0, 0.0, 1.0, 0.0],
};

/// Exact `CoreMaterial.framework/modules.materialrecipe` 4x5 RGBA color matrix (Control Center).
pub const IOS27_MODULES_MATRIX: CoreMaterialColorMatrix = CoreMaterialColorMatrix {
    r: [0.924, -0.175, -0.018, 0.0, -0.061],
    g: [-0.052, 0.801, -0.018, 0.0, -0.061],
    b: [-0.052, -0.175, 0.958, 0.0, -0.061],
    a: [0.0, 0.0, 0.0, 1.0, 0.0],
};

/// Converts an Apple `CASpringAnimation(stiffness, damping, mass)` into Compose `SpringSpec`.
/// `dampingRatio = damping / (2 * sqrt(stiffness * mass))`.
pub fn ca_spring_to_compose(stiffness: f32, damping: f32, mass: f32) -> ComposeSpring {
    let k = stiffness.clamp(10.0, 10_000.0);
    let m = mass.clamp(0.1, 10.0);
    let c = damping.clamp(0.5, 500.0);
    let denom = 2.0 * (k * m).sqrt();
    ComposeSpring {
        damping_ratio: (c / denom).clamp(0.2, 2.0),
        stiffness: k / m,
    }
}

/// Authoritative PosterKit toggle / lock-chrome spring (`stiffness=300, damping=24, mass=1`).
pub fn ios27_poster_spring() -> ComposeSpring {
    ca_spring_to_compose(
        IOS27_POSTER_SPRING_STIFFNESS,
        IOS27_POSTER_SPRING_DAMPING,
        IOS27_POSTER_SPRING_MASS,
    )
}

/// Authoritative universal state-transition spring (`lock@3x-d73.ca` & `Flashlight-Dynamic.ca`:
/// `stiffness=300, damping=50, mass=2`).
pub fn ios27_state_spring() -> ComposeSpring {
    ca_spring_to_compose(
        IOS27_STATE_SPRING_STIFFNESS,
        IOS27_STATE_SPRING_DAMPING,
        IOS27_STATE_SPRING_MASS,
    )
}

/// Authoritative HUD capsule morph spring (`Volume.ca` & `BrightnessHUD-Display.ca`:
/// `stiffness=300, damping=36, mass=2`).
pub fn ios27_hud_spring() -> ComposeSpring {
    ca_spring_to_compose(
        IOS27_HUD_SPRING_STIFFNESS,
        IOS27_HUD_SPRING_DAMPING,
        IOS27_HUD_SPRING_MASS,
    )
}

/// Authoritative Volume HUD glyph position spring (`Volume.ca`: `stiffness=300, damping=40, mass=2`).
pub fn ios27_hud_pos_spring() -> ComposeSpring {
    ca_spring_to_compose(
        IOS27_HUD_POS_SPRING_STIFFNESS,
        IOS27_HUD_POS_SPRING_DAMPING,
        IOS27_HUD_POS_SPRING_MASS,
    )
}

/// Authoritative Lock Screen passcode/biometric error shake spring (`lock@3x-896h.ca`:
/// `stiffness=2200, damping=40, mass=3`).
pub fn ios27_lock_shake_spring() -> ComposeSpring {
    ca_spring_to_compose(
        IOS27_LOCK_SHAKE_SPRING_STIFFNESS,
        IOS27_LOCK_SHAKE_SPRING_DAMPING,
        IOS27_LOCK_SHAKE_SPRING_MASS,
    )
}

/// Authoritative media transport critically-damped snap spring (`PlayPauseStop.ca`:
/// `stiffness=845.74, damping=58.1632, mass=1`).
pub fn ios27_media_snap_spring() -> ComposeSpring {
    ca_spring_to_compose(
        IOS27_MEDIA_SNAP_SPRING_STIFFNESS,
        IOS27_MEDIA_SNAP_SPRING_DAMPING,
        IOS27_MEDIA_SNAP_SPRING_MASS,
    )
}

/// Authoritative media transport expressive morph spring (`PlayPauseStop.ca`:
/// `stiffness=300, damping=30, mass=2`).
pub fn ios27_media_morph_spring() -> ComposeSpring {
    ca_spring_to_compose(
        IOS27_MEDIA_MORPH_SPRING_STIFFNESS,
        IOS27_MEDIA_MORPH_SPRING_DAMPING,
        IOS27_MEDIA_MORPH_SPRING_MASS,
    )
}

/// Authoritative skip-track underdamped kick spring (`Skip.ca`:
/// `stiffness=209.146, damping=13.7851, mass=1`).
pub fn ios27_skip_kick_spring() -> ComposeSpring {
    ca_spring_to_compose(
        IOS27_SKIP_KICK_SPRING_STIFFNESS,
        IOS27_SKIP_KICK_SPRING_DAMPING,
        IOS27_SKIP_KICK_SPRING_MASS,
    )
}

/// Apple exact `UIScrollView` rubber-band overdrag formula:
/// `sign(offset) * (1.0 - 1.0 / ((|offset| * coeff / dimension) + 1.0)) * dimension`.
///
/// Typical Apple constant: `coeff = IOS27_RUBBER_BAND_COEFF` (`0.55`).
/// Returns `0.0` when `offset == 0.0`, `dimension <= 0.0`, or `coeff <= 0.0` (or non-finite inputs).
#[inline]
pub fn ios27_rubber_band(offset: f32, dimension: f32, coeff: f32) -> f32 {
    if !offset.is_finite()
        || !dimension.is_finite()
        || !coeff.is_finite()
        || offset == 0.0
        || dimension <= 0.0
        || coeff <= 0.0
    {
        return 0.0;
    }
    let abs_x = offset.abs();
    let mag = (1.0 - 1.0 / ((abs_x * coeff / dimension) + 1.0)) * dimension;
    if offset.is_sign_negative() {
        -mag
    } else {
        mag
    }
}

/// Applies a 4x5 `CoreMaterial` color matrix to an RGBA `[0..1]` pixel using NEON128 FMA on arm64.
pub fn apply_corematerial_matrix(rgba: [f32; 4], m: &CoreMaterialColorMatrix) -> [f32; 4] {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `target_feature = "neon"` is statically guaranteed by the `cfg` gate.
        return unsafe { apply_corematerial_matrix_neon(rgba, m) };
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        apply_corematerial_matrix_scalar(rgba, m)
    }
}

#[inline]
pub fn apply_corematerial_matrix_scalar(rgba: [f32; 4], m: &CoreMaterialColorMatrix) -> [f32; 4] {
    let [r, g, b, a] = rgba;
    let out_r = (m.r[0] * r + m.r[1] * g + m.r[2] * b + m.r[3] * a + m.r[4]).clamp(0.0, 1.0);
    let out_g = (m.g[0] * r + m.g[1] * g + m.g[2] * b + m.g[3] * a + m.g[4]).clamp(0.0, 1.0);
    let out_b = (m.b[0] * r + m.b[1] * g + m.b[2] * b + m.b[3] * a + m.b[4]).clamp(0.0, 1.0);
    let out_a = (m.a[0] * r + m.a[1] * g + m.a[2] * b + m.a[3] * a + m.a[4]).clamp(0.0, 1.0);
    [out_r, out_g, out_b, out_a]
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[target_feature(enable = "neon")]
unsafe fn apply_corematerial_matrix_neon(rgba: [f32; 4], m: &CoreMaterialColorMatrix) -> [f32; 4] {
    use core::arch::aarch64::{
        vdupq_n_f32, vfmaq_f32, vld1q_f32, vmaxq_f32, vminq_f32, vst1q_f32,
    };
    let c0 = [m.r[0], m.g[0], m.b[0], m.a[0]];
    let c1 = [m.r[1], m.g[1], m.b[1], m.a[1]];
    let c2 = [m.r[2], m.g[2], m.b[2], m.a[2]];
    let c3 = [m.r[3], m.g[3], m.b[3], m.a[3]];
    let c4 = [m.r[4], m.g[4], m.b[4], m.a[4]];

    let mut acc = vld1q_f32(c4.as_ptr());
    acc = vfmaq_f32(acc, vld1q_f32(c0.as_ptr()), vdupq_n_f32(rgba[0]));
    acc = vfmaq_f32(acc, vld1q_f32(c1.as_ptr()), vdupq_n_f32(rgba[1]));
    acc = vfmaq_f32(acc, vld1q_f32(c2.as_ptr()), vdupq_n_f32(rgba[2]));
    acc = vfmaq_f32(acc, vld1q_f32(c3.as_ptr()), vdupq_n_f32(rgba[3]));
    acc = vmaxq_f32(acc, vdupq_n_f32(0.0));
    acc = vminq_f32(acc, vdupq_n_f32(1.0));

    let mut out = [0.0f32; 4];
    vst1q_f32(out.as_mut_ptr(), acc);
    out
}

/// Adaptive glass contrast decision derived from regional wallpaper BT.709 luminance.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WallpaperLumaReport {
    /// Mean BT.709 luminance in `[0.0, 1.0]`.
    pub mean_luma: f32,
    /// `true` when wallpaper under the clock/chrome is bright enough to switch to light-glass tint.
    pub use_light_glass: bool,
    /// Recommended specular rim gain `[0.55, 1.0]`.
    pub specular_rim_gain: f32,
    /// Recommended legibility drop-shadow alpha `[0.08, 0.36]`.
    pub legibility_shadow_alpha: f32,
}

/// Computes integer BT.709 weighted luma sum over an RGBA8 row slice: `(54*R + 183*G + 19*B) >> 8`.
#[inline]
fn sum_rgba8_luma_row_scalar(row: &[u8]) -> u64 {
    let mut sum = 0u64;
    let mut i = 0usize;
    while i + 3 < row.len() {
        let r = row[i] as u32;
        let g = row[i + 1] as u32;
        let b = row[i + 2] as u32;
        sum += ((54 * r + 183 * g + 19 * b) >> 8) as u64;
        i += 4;
    }
    sum
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[target_feature(enable = "neon")]
unsafe fn sum_rgba8_luma_row_neon(row: &[u8]) -> u64 {
    use core::arch::aarch64::{
        vaddlvq_u16, vdup_n_u8, vget_high_u8, vget_low_u8, vld4q_u8, vmlal_u8, vmull_u8,
        vshrq_n_u16,
    };
    let w_r = vdup_n_u8(54);
    let w_g = vdup_n_u8(183);
    let w_b = vdup_n_u8(19);

    let mut sum = 0u64;
    let mut i = 0usize;
    // Process 16 RGBA pixels (64 bytes) per iteration with deinterleaved `vld4q_u8`.
    while i + 64 <= row.len() {
        let px = vld4q_u8(row.as_ptr().add(i));
        let lo = vmlal_u8(
            vmlal_u8(vmull_u8(vget_low_u8(px.0), w_r), vget_low_u8(px.1), w_g),
            vget_low_u8(px.2),
            w_b,
        );
        let hi = vmlal_u8(
            vmlal_u8(vmull_u8(vget_high_u8(px.0), w_r), vget_high_u8(px.1), w_g),
            vget_high_u8(px.2),
            w_b,
        );
        sum += vaddlvq_u16(vshrq_n_u16::<8>(lo)) as u64;
        sum += vaddlvq_u16(vshrq_n_u16::<8>(hi)) as u64;
        i += 64;
    }
    sum + sum_rgba8_luma_row_scalar(&row[i..])
}

/// Hysteresis-aware iOS 27.2.1 V2 (`CalistogaGlass`) adaptive glass polarity resolver.
///
/// Matches `DesignLibrary.bin` `AdaptiveGlassHysteresisDarkRangeArray = [0.70, 0.90]`
/// (`dark_to_light = 0.85` in `0.80..0.90`) and `AdaptiveGlassHysteresisLightRangeArray = [0.10, 0.30]`
/// (`light_to_dark = 0.25` in `0.20..0.30`) so wallpapers near the midpoint never flicker.
#[inline]
pub fn resolve_adaptive_glass_hysteresis(mean_luma: f32, prev_use_light_glass: bool) -> bool {
    if !mean_luma.is_finite() {
        return prev_use_light_glass;
    }
    let luma = mean_luma.clamp(0.0, 1.0);
    if prev_use_light_glass {
        luma > IOS27_HYSTERESIS_LIGHT_TO_DARK
    } else {
        luma >= IOS27_HYSTERESIS_DARK_TO_LIGHT
    }
}

/// Builds a calibrated `WallpaperLumaReport` for a given mean luminance and resolved polarity.
#[inline]
pub fn calibrate_wallpaper_luma_report(mean_luma: f32, use_light_glass: bool) -> WallpaperLumaReport {
    let luma = if mean_luma.is_finite() {
        mean_luma.clamp(0.0, 1.0)
    } else {
        0.25
    };
    let specular_rim_gain = if use_light_glass {
        // Light-glass range [0.80..1.0]: ease specular down smoothly to avoid white-on-white clipping.
        (0.78 - 0.80 * (luma - IOS27_ADAPTIVE_LIGHT_GLASS_THRESHOLD)).clamp(0.55, 1.0)
    } else {
        // Dark-glass range [0.0..0.80): strong luminous rim peaking across mid-tone wallpapers.
        let mid_dist = ((luma - 0.45) / 0.45).abs();
        (0.98 - 0.16 * mid_dist).clamp(0.55, 1.0)
    };
    let legibility_shadow_alpha = if use_light_glass {
        // Dark glyphs on bright wallpapers only need a subtle halo that tapers toward pure white.
        (0.16 - 0.30 * (luma - IOS27_ADAPTIVE_LIGHT_GLASS_THRESHOLD)).clamp(0.08, 0.36)
    } else {
        // White glyphs over dark-to-mid-bright wallpapers [0.0..0.80) ramp shadow smoothly to 0.36.
        (0.08 + 0.35 * luma).clamp(0.08, 0.36)
    };
    WallpaperLumaReport {
        mean_luma: luma,
        use_light_glass,
        specular_rim_gain,
        legibility_shadow_alpha,
    }
}

/// Computes regional BT.709 luminance over an RGBA8 wallpaper buffer and resolves iOS 27.2.1
/// V2 (`CalistogaGlass`) adaptive Liquid Glass contrast (`AdaptiveGlassHysteresisDarkRangeArray`
/// `[0.70, 0.90]`, stateless midpoint `0.80`).
pub fn compute_region_luma_rgba8(
    rgba: &[u8],
    width: u32,
    height: u32,
    rx: u32,
    ry: u32,
    rw: u32,
    rh: u32,
) -> WallpaperLumaReport {
    let mean_luma = measure_region_mean_luma_rgba8(rgba, width, height, rx, ry, rw, rh);
    let use_light_glass = mean_luma >= IOS27_ADAPTIVE_LIGHT_GLASS_THRESHOLD;
    calibrate_wallpaper_luma_report(mean_luma, use_light_glass)
}

/// Hysteresis-aware variant of [`compute_region_luma_rgba8`] using Apple V2
/// `AdaptiveGlassHysteresisDarkRangeArray = [0.70, 0.90]` and
/// `AdaptiveGlassHysteresisLightRangeArray = [0.10, 0.30]`.
pub fn compute_region_luma_rgba8_with_hysteresis(
    rgba: &[u8],
    width: u32,
    height: u32,
    rx: u32,
    ry: u32,
    rw: u32,
    rh: u32,
    prev_use_light_glass: bool,
) -> WallpaperLumaReport {
    let mean_luma = measure_region_mean_luma_rgba8(rgba, width, height, rx, ry, rw, rh);
    let use_light_glass = resolve_adaptive_glass_hysteresis(mean_luma, prev_use_light_glass);
    calibrate_wallpaper_luma_report(mean_luma, use_light_glass)
}

fn measure_region_mean_luma_rgba8(
    rgba: &[u8],
    width: u32,
    height: u32,
    rx: u32,
    ry: u32,
    rw: u32,
    rh: u32,
) -> f32 {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || rgba.len() < w.saturating_mul(h).saturating_mul(4) {
        return 0.25;
    }

    let x0 = (rx as usize).min(w.saturating_sub(1));
    let y0 = (ry as usize).min(h.saturating_sub(1));
    let x1 = x0.saturating_add(rw as usize).min(w);
    let y1 = y0.saturating_add(rh as usize).min(h);
    if x1 <= x0 || y1 <= y0 {
        return 0.25;
    }

    let stride = w * 4;
    let mut sum = 0u64;
    let mut count = 0u64;
    for y in y0..y1 {
        let row_start = y * stride + x0 * 4;
        let row_end = y * stride + x1 * 4;
        let slice = &rgba[row_start..row_end];
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            // SAFETY: `target_feature = "neon"` is statically guaranteed by the `cfg` gate.
            sum += unsafe { sum_rgba8_luma_row_neon(slice) };
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        {
            sum += sum_rgba8_luma_row_scalar(slice);
        }
        count += (x1 - x0) as u64;
    }

    if count > 0 {
        ((sum as f64) / ((count as f64) * 255.0)).clamp(0.0, 1.0) as f32
    } else {
        0.25
    }
}

/// Output of the NEON128 depth-matte gap solver for iOS 27 adaptive vertical clock stretch.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AdaptiveClockStretch {
    /// Normalized Y `[0.0, 1.0]` where the foreground depth subject starts (`1.0` if none).
    pub subject_top_frac: f32,
    /// Recommended continuous `SFUI.ttf` `wdth` axis in `[30.0, 100.0]`.
    pub sfui_wdth: f32,
    /// Recommended vertical stretch multiplier `[1.0, 2.35]`.
    pub scale_y: f32,
}

#[inline]
fn row_has_subject_scalar(row: &[u8], threshold: u8) -> bool {
    let mut hits = 0usize;
    let min_hits = (row.len() / 32).max(1);
    for &a in row {
        if a > threshold {
            hits += 1;
            if hits >= min_hits {
                return true;
            }
        }
    }
    false
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[target_feature(enable = "neon")]
unsafe fn row_has_subject_neon(row: &[u8], threshold: u8) -> bool {
    use core::arch::aarch64::{vcgtq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8};
    // Quick NEON128 rejection: skip completely empty sky/background rows 16 bytes at a time.
    let thr = vdupq_n_u8(threshold);
    let mut i = 0usize;
    let mut any_hit = false;
    while i + 16 <= row.len() {
        let v = vld1q_u8(row.as_ptr().add(i));
        let mask = vcgtq_u8(v, thr);
        if vmaxvq_u8(mask) != 0 {
            any_hit = true;
            break;
        }
        i += 16;
    }
    if !any_hit && i < row.len() {
        return row_has_subject_scalar(&row[i..], threshold);
    }
    if !any_hit {
        return false;
    }
    row_has_subject_scalar(row, threshold)
}

/// Scans an 8-bit single-channel depth alpha matte top-to-bottom across the central clock band
/// (`[15%..85%]` width) to find where the subject crown enters, then computes iOS 27 continuous
/// `SFUI.ttf` `wdth` (`30..100`) and vertical stretch (`1.0..2.35`) without obscuring the face.
pub fn solve_depth_clock_gap(
    alpha_matte: &[u8],
    width: u32,
    height: u32,
    clock_top_frac: f32,
    subject_threshold: u8,
) -> AdaptiveClockStretch {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || alpha_matte.len() < w.saturating_mul(h) {
        return AdaptiveClockStretch {
            subject_top_frac: 1.0,
            sfui_wdth: 100.0,
            scale_y: 1.0,
        };
    }

    let x0 = (w * 15) / 100;
    let x1 = ((w * 85) / 100).max(x0 + 1).min(w);
    let start_y = ((clock_top_frac.clamp(0.0, 0.5) * (h as f32)) as usize).min(h.saturating_sub(1));

    let mut subject_row = h;
    for y in start_y..h {
        let row = &alpha_matte[y * w + x0..y * w + x1];
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        let hit = {
            // SAFETY: `target_feature = "neon"` is statically guaranteed by the `cfg` gate.
            unsafe { row_has_subject_neon(row, subject_threshold) }
        };
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        let hit = row_has_subject_scalar(row, subject_threshold);
        if hit {
            subject_row = y;
            break;
        }
    }

    let subject_top_frac = (subject_row as f32) / (h as f32);
    // Available vertical breathing room between clock top and slightly below subject crown
    // (allowing natural ~7% depth overlap behind the subject's hair/head).
    let target_bottom = (subject_top_frac + 0.07).min(0.62);
    let avail = (target_bottom - clock_top_frac.clamp(0.08, 0.25)).clamp(0.14, 0.48);
    // Map [0.14..0.48] -> stretch [1.0..2.35], SFUI wdth [100.0..34.0].
    let t = ((avail - 0.14) / (0.48 - 0.14)).clamp(0.0, 1.0);
    let scale_y = 1.0 + 1.35 * t;
    let sfui_wdth = (100.0 - 66.0 * t).clamp(30.0, 100.0);

    AdaptiveClockStretch {
        subject_top_frac,
        sfui_wdth,
        scale_y,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poster_spring_matches_ios27_caml() {
        let sp = ios27_poster_spring();
        // dampingRatio = 24 / (2 * sqrt(300)) = 0.69282
        assert!((sp.stiffness - 300.0).abs() < 1e-3);
        assert!((sp.damping_ratio - 0.69282).abs() < 1e-3);
    }

    #[test]
    fn extracted_caml_spring_presets_match_ios27_math() {
        let state = ios27_state_spring();
        // k=300, c=50, m=2 -> stiffness=150, dampingRatio=50/(2*sqrt(600))=1.0206207
        assert!((state.stiffness - 150.0).abs() < 1e-3);
        assert!((state.damping_ratio - 1.0206207).abs() < 1e-4);

        let hud = ios27_hud_spring();
        // k=300, c=36, m=2 -> stiffness=150, dampingRatio=36/(2*sqrt(600))=0.7348469
        assert!((hud.stiffness - 150.0).abs() < 1e-3);
        assert!((hud.damping_ratio - 0.7348469).abs() < 1e-4);

        let hud_pos = ios27_hud_pos_spring();
        // k=300, c=40, m=2 -> stiffness=150, dampingRatio=40/(2*sqrt(600))=0.8164966
        assert!((hud_pos.stiffness - 150.0).abs() < 1e-3);
        assert!((hud_pos.damping_ratio - 0.8164966).abs() < 1e-4);

        let shake = ios27_lock_shake_spring();
        // k=2200, c=40, m=3 -> stiffness=733.3333, dampingRatio=40/(2*sqrt(6600))=0.2461830
        assert!((shake.stiffness - (2200.0 / 3.0)).abs() < 1e-3);
        assert!((shake.damping_ratio - 0.2461830).abs() < 1e-4);

        let media_snap = ios27_media_snap_spring();
        // k=845.74, c=58.1632, m=1 -> critically damped (dampingRatio=1.0000)
        assert!((media_snap.stiffness - 845.74).abs() < 1e-3);
        assert!((media_snap.damping_ratio - 1.0).abs() < 1e-4);

        let media_morph = ios27_media_morph_spring();
        // k=300, c=30, m=2 -> stiffness=150, dampingRatio=30/(2*sqrt(600))=0.6123724
        assert!((media_morph.stiffness - 150.0).abs() < 1e-3);
        assert!((media_morph.damping_ratio - 0.6123724).abs() < 1e-4);

        let skip_kick = ios27_skip_kick_spring();
        // k=209.146, c=13.7851, m=1 -> stiffness=209.146, dampingRatio=13.7851/(2*sqrt(209.146))=0.4766016
        assert!((skip_kick.stiffness - 209.146).abs() < 1e-3);
        assert!((skip_kick.damping_ratio - 0.4766016).abs() < 1e-4);
    }

    #[test]
    fn rubber_band_matches_apple_uiscrollview_formula() {
        let d = 184.0f32; // Exact ControlCenterUI portrait overscrollRubberbandDistance
        let c = IOS27_RUBBER_BAND_COEFF;
        assert_eq!(ios27_rubber_band(0.0, d, c), 0.0);
        assert_eq!(ios27_rubber_band(100.0, 0.0, c), 0.0);
        assert_eq!(ios27_rubber_band(100.0, -10.0, c), 0.0);
        assert_eq!(ios27_rubber_band(100.0, d, 0.0), 0.0);
        assert_eq!(ios27_rubber_band(f32::NAN, d, c), 0.0);

        // Exact analytical point: x = d / c -> (1 - 1/2) * d = d / 2
        let half = ios27_rubber_band(d / c, d, c);
        assert!((half - d * 0.5).abs() < 1e-4);

        // Odd symmetry: f(-x) == -f(x)
        let pos = ios27_rubber_band(92.0, d, c);
        let neg = ios27_rubber_band(-92.0, d, c);
        assert!((pos + neg).abs() < 1e-6);
        let expected = (1.0 - 1.0 / ((92.0 * c / d) + 1.0)) * d;
        assert!((pos - expected).abs() < 1e-5);

        // Monotonic and strictly bounded by dimension d
        let big = ios27_rubber_band(10_000.0, d, c);
        assert!(big > pos && big < d);
    }

    #[test]
    fn corematerial_glass_matrix_matches_scalar() {
        let sample = [0.25, 0.50, 0.75, 1.0];
        let out = apply_corematerial_matrix(sample, &IOS27_PLATFORM_GLASS_MATRIX);
        let ref_out = apply_corematerial_matrix_scalar(sample, &IOS27_PLATFORM_GLASS_MATRIX);
        for i in 0..4 {
            assert!((out[i] - ref_out[i]).abs() < 1e-6);
        }
        assert!(out[0] > 0.25 && out[0] < 0.40);
        assert!((out[3] - 1.0).abs() < 1e-6);
    }

    #[test]
    fn region_luma_detects_dark_vs_bright_wallpaper() {
        let w = 64u32;
        let h = 32u32;
        let dark = vec![20u8; (w * h * 4) as usize];
        let rep_dark = compute_region_luma_rgba8(&dark, w, h, 0, 0, w, h);
        assert!(!rep_dark.use_light_glass);
        assert!(rep_dark.mean_luma < 0.12);
        assert!(rep_dark.specular_rim_gain >= 0.55 && rep_dark.specular_rim_gain <= 1.0);
        assert!(rep_dark.legibility_shadow_alpha >= 0.08 && rep_dark.legibility_shadow_alpha <= 0.36);

        // V2 AdaptiveGlassHysteresisDarkRangeArray = [0.70, 0.90] (midpoint 0.80):
        // luma ~ 0.65 (166/255) MUST stay dark-glass (white glyphs), unlike legacy 0.62 threshold.
        let mid_bright = vec![166u8; (w * h * 4) as usize];
        let rep_mid = compute_region_luma_rgba8(&mid_bright, w, h, 0, 0, w, h);
        assert!((rep_mid.mean_luma - 0.65).abs() < 0.02);
        assert!(!rep_mid.use_light_glass);
        assert!(rep_mid.legibility_shadow_alpha > rep_dark.legibility_shadow_alpha);

        // luma ~ 0.86 (220/255) flips to light-glass (dark glyphs).
        let bright = vec![220u8; (w * h * 4) as usize];
        let rep_bright = compute_region_luma_rgba8(&bright, w, h, 0, 0, w, h);
        assert!((rep_bright.mean_luma - 0.86).abs() < 0.02);
        assert!(rep_bright.use_light_glass);
        assert!(rep_bright.specular_rim_gain < rep_mid.specular_rim_gain);
        assert!(rep_bright.legibility_shadow_alpha < rep_mid.legibility_shadow_alpha);
    }

    #[test]
    fn adaptive_glass_hysteresis_matches_v2_calistoga_ranges() {
        assert_eq!(IOS27_ADAPTIVE_DARK_RANGE, [0.70, 0.90]);
        assert_eq!(IOS27_ADAPTIVE_LIGHT_RANGE, [0.10, 0.30]);
        assert!((IOS27_ADAPTIVE_LIGHT_GLASS_THRESHOLD - 0.80).abs() < 1e-6);

        // Starting from dark glass: stays dark across [0.0..0.85), flips at >= 0.85.
        assert!(!resolve_adaptive_glass_hysteresis(0.65, false));
        assert!(!resolve_adaptive_glass_hysteresis(0.75, false));
        assert!(!resolve_adaptive_glass_hysteresis(0.82, false));
        assert!(resolve_adaptive_glass_hysteresis(0.86, false));
        assert!(resolve_adaptive_glass_hysteresis(0.92, false));

        // Starting from light glass: stays light across (0.25..1.0], flips back to dark at <= 0.25.
        assert!(resolve_adaptive_glass_hysteresis(0.70, true));
        assert!(resolve_adaptive_glass_hysteresis(0.50, true));
        assert!(resolve_adaptive_glass_hysteresis(0.30, true));
        assert!(!resolve_adaptive_glass_hysteresis(0.24, true));
        assert!(!resolve_adaptive_glass_hysteresis(0.10, true));

        // End-to-end RGBA8 hysteresis wrapper holds light mode at luma ~ 0.65 when previously light,
        // and holds dark mode at luma ~ 0.65 when previously dark.
        let w = 32u32;
        let h = 16u32;
        let mid_bright = vec![166u8; (w * h * 4) as usize];
        let from_dark = compute_region_luma_rgba8_with_hysteresis(&mid_bright, w, h, 0, 0, w, h, false);
        let from_light = compute_region_luma_rgba8_with_hysteresis(&mid_bright, w, h, 0, 0, w, h, true);
        assert!(!from_dark.use_light_glass);
        assert!(from_light.use_light_glass);
    }

    #[test]
    fn depth_clock_gap_stretches_when_subject_is_lower() {
        let w = 64u32;
        let h = 100u32;
        let mut high_subj = vec![0u8; (w * h) as usize];
        for y in 26..100 {
            for x in 16..48 {
                high_subj[y * (w as usize) + x] = 255;
            }
        }
        let mut low_subj = vec![0u8; (w * h) as usize];
        for y in 52..100 {
            for x in 16..48 {
                low_subj[y * (w as usize) + x] = 255;
            }
        }
        let r_high = solve_depth_clock_gap(&high_subj, w, h, 0.12, 128);
        let r_low = solve_depth_clock_gap(&low_subj, w, h, 0.12, 128);
        assert!((r_high.subject_top_frac - 0.26).abs() < 0.02);
        assert!((r_low.subject_top_frac - 0.52).abs() < 0.02);
        assert!(r_low.scale_y > r_high.scale_y + 0.5);
        assert!(r_low.sfui_wdth < r_high.sfui_wdth - 20.0);
        assert!(r_low.sfui_wdth >= 30.0 && r_low.sfui_wdth <= 100.0);
    }
}
