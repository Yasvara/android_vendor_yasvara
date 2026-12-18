// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Open-source `#![no_std]` ARM64 NEON DSPP & Kelir 17^3 3D LUT Baker (`libyasvara_df_dsp`)
//! for the SM8735 (Onyx / POCO F7) DisplayFeature stack.
//!
//! Exports a zero-allocation `extern "C"` ABI:
//! - `df_dsp_compute_pcc` — `SDE_DSPP_PCC_V6` 3x3 matrix + offset (hard LHBM identity invariant)
//! - `df_dsp_compute_pa_hsic` — `PA_HSIC_V1` Hue/Saturation/Value/Contrast solver
//! - `df_dsp_compute_sdr2hdr_igc` — 3-level (+ bypass) adaptive `4 x 385` IGC LUT
//! - `df_dsp_bake_kelir_lut17` — ARM64 NEON 17x17x17 (`4,913 x 3`) Kelir 3D LUT baker

#![cfg_attr(feature = "standalone", no_std)]
#![allow(clippy::missing_safety_doc)]

pub mod hsic;
pub mod igc;
pub mod kelir;
pub mod math;
pub mod pcc;
pub mod types;

use crate::types::{
    DfHsicParams, DfHsicResult, DfKelirParams, DfPccParams, DfPccResult, DfSdr2HdrParams,
    DF_DSP_ERR_NULL, DF_DSP_OK, DF_IGC_ENTRIES, DF_IGC_LEVELS, DF_KELIR_LUT_ENTRIES,
};

#[cfg(all(not(test), feature = "standalone"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `brk #1` is an intentional unrecoverable hardware trap to abort
    // immediately on panic instead of spinning forever.
    unsafe {
        core::arch::asm!("brk #1", options(noreturn, nomem, nostack));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        extern "C" {
            fn abort() -> !;
        }
        // SAFETY: `abort` is a standard C runtime function that never returns.
        unsafe {
            abort();
        }
    }
}

/// Computes `SDE_DSPP_PCC_V6` 3x3 matrix and RGB offset.
///
/// Hard invariant: if `lhbm_active == true`, ALWAYS writes exact identity
/// `diag(1.0, 1.0, 1.0)` with zero offset.
#[no_mangle]
pub unsafe extern "C" fn df_dsp_compute_pcc(
    params: *const DfPccParams,
    lhbm_active: bool,
    out: *mut DfPccResult,
) -> i32 {
    if out.is_null() {
        return DF_DSP_ERR_NULL;
    }
    if lhbm_active {
        *out = DfPccResult::identity();
        return DF_DSP_OK;
    }
    if params.is_null() {
        return DF_DSP_ERR_NULL;
    }
    *out = pcc::compute_pcc(&*params, false);
    DF_DSP_OK
}

/// Computes `PA_HSIC_V1` parameters for Expert HSV, GameContrast, and SRE sunlight boost.
#[no_mangle]
pub unsafe extern "C" fn df_dsp_compute_pa_hsic(
    params: *const DfHsicParams,
    out: *mut DfHsicResult,
) -> i32 {
    if params.is_null() || out.is_null() {
        return DF_DSP_ERR_NULL;
    }
    *out = hsic::compute_pa_hsic(&*params);
    DF_DSP_OK
}

/// Computes 3 adaptive SDR2HDR IGC LUT levels + 1 linear bypass level (`4 x 385 uint32`).
#[no_mangle]
pub unsafe extern "C" fn df_dsp_compute_sdr2hdr_igc(
    params: *const DfSdr2HdrParams,
    out_igc_lut: *mut [[u32; DF_IGC_ENTRIES]; DF_IGC_LEVELS],
) -> i32 {
    if params.is_null() || out_igc_lut.is_null() {
        return DF_DSP_ERR_NULL;
    }
    igc::compute_sdr2hdr_igc(&*params, &mut *out_igc_lut);
    DF_DSP_OK
}

/// Bakes a 17x17x17 (4,913-entry, R-fastest) `drm_msm_3d_gamut` LUT from Kelir colour-band steps.
#[no_mangle]
pub unsafe extern "C" fn df_dsp_bake_kelir_lut17(
    params: *const DfKelirParams,
    out_lut17: *mut [[u32; 3]; DF_KELIR_LUT_ENTRIES],
) -> i32 {
    if params.is_null() || out_lut17.is_null() {
        return DF_DSP_ERR_NULL;
    }
    kelir::bake_kelir_lut17(&*params, &mut *out_lut17);
    DF_DSP_OK
}

// ============================================================================
// Host Unit Tests & Timing Benchmark
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kelir::{evaluate_kelir_scalar, Rgb};
    use crate::types::{
        kelir_p as p, DfKelirStep, DF_HSIC_FLAG_CONT_EN, DF_HSIC_FLAG_HUE_EN, DF_HSIC_FLAG_SAT_EN,
        DF_HSIC_FLAG_VAL_EN, DF_KELIR_KIND_BLACK_WHITE, DF_KELIR_KIND_BRIGHTNESS_CONTRAST,
        DF_KELIR_KIND_COLOR, DF_KELIR_KIND_COLORBLIND, DF_KELIR_KIND_LEVELS,
        DF_KELIR_KIND_NIGHT_MODE, DF_KELIR_KIND_SEPIA, DF_KELIR_PRIMARIES_P3,
        DF_KELIR_PRIMARIES_SRGB, DF_PCC_Q15_ONE,
    };

    #[test]
    fn pcc_lhbm_hard_identity_invariant() {
        // Extreme non-identity configuration: warm CCT, full EyeCare, paper desat,
        // skewed white point, non-zero offset, non-identity base matrix.
        let params = DfPccParams {
            wp_ref_rgb: [4095.0, 3900.0, 3600.0],
            wp_target_rgb: [3500.0, 4095.0, 4095.0],
            expert_rgb_gain: [1.3, 0.85, 0.6],
            rgb_offset: [0.05, -0.03, 0.02],
            base_matrix: [0.9, 0.1, 0.0, 0.05, 0.9, 0.05, 0.0, 0.1, 0.9],
            color_temp_kelvin: 2800.0,
            color_temp_shift: 1.0,
            eyecare_strength: 1.0,
            paper_desat: 0.7,
            normalize_max_row: 1,
            _pad: [0; 3],
        };

        let mut out = DfPccResult::default();
        let rc = unsafe { df_dsp_compute_pcc(&params, true, &mut out) };
        assert_eq!(rc, DF_DSP_OK);
        assert_eq!(out.matrix, [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0]);
        assert_eq!(out.offset, [0.0, 0.0, 0.0]);
        assert_eq!(
            out.matrix_q15,
            [DF_PCC_Q15_ONE, 0, 0, 0, DF_PCC_Q15_ONE, 0, 0, 0, DF_PCC_Q15_ONE]
        );
        assert_eq!(out.offset_q15, [0, 0, 0]);
        assert_eq!(out.is_identity, 1);

        // Even with a NULL params pointer, LHBM active MUST still output exact identity.
        let mut out_null = DfPccResult {
            matrix: [0.0; 9],
            offset: [1.0; 3],
            matrix_q15: [0; 9],
            offset_q15: [1; 3],
            is_identity: 0,
            _pad: [0; 3],
        };
        let rc2 = unsafe { df_dsp_compute_pcc(core::ptr::null(), true, &mut out_null) };
        assert_eq!(rc2, DF_DSP_OK);
        assert_eq!(out_null.matrix, [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0]);
        assert_eq!(out_null.offset, [0.0, 0.0, 0.0]);
        assert_eq!(out_null.is_identity, 1);
    }

    #[test]
    fn pcc_eyecare_whitepoint_and_row_normalization() {
        // Default neutral params -> identity.
        let neutral = DfPccParams::default();
        let mut res = DfPccResult::default();
        assert_eq!(unsafe { df_dsp_compute_pcc(&neutral, false, &mut res) }, DF_DSP_OK);
        assert_eq!(res.is_identity, 1);

        // EyeCare warm shift -> blue significantly attenuated vs red.
        let mut warm = DfPccParams::default();
        warm.eyecare_strength = 0.8;
        assert_eq!(unsafe { df_dsp_compute_pcc(&warm, false, &mut res) }, DF_DSP_OK);
        assert_eq!(res.is_identity, 0);
        assert!(res.matrix[0] > res.matrix[8] + 0.25, "red={}, blue={}", res.matrix[0], res.matrix[8]);
        assert!(res.matrix[4] > res.matrix[8], "green={}, blue={}", res.matrix[4], res.matrix[8]);

        // Max row normalization prevents white clipping when expert gains > 1.0.
        let mut boosted = DfPccParams::default();
        boosted.expert_rgb_gain = [1.5, 1.2, 1.0];
        boosted.normalize_max_row = 1;
        assert_eq!(unsafe { df_dsp_compute_pcc(&boosted, false, &mut res) }, DF_DSP_OK);
        for row in 0..3 {
            let sum = res.matrix[row * 3] + res.matrix[row * 3 + 1] + res.matrix[row * 3 + 2];
            assert!(sum <= 1.0 + 1e-9, "row {row} sum {sum} exceeds 1.0");
        }
    }

    #[test]
    fn pa_hsic_expert_game_sre_and_bypass() {
        let params = DfHsicParams {
            expert_hue_deg: 15.0,
            expert_saturation: 0.1,
            expert_value: 0.05,
            expert_contrast: 0.1,
            game_contrast: 0.5,
            sre_strength: 1.0,
            ambient_lux: 35_000.0,
            bypass: 0,
            _pad: [0; 3],
        };
        let mut out = DfHsicResult::default();
        assert_eq!(unsafe { df_dsp_compute_pa_hsic(&params, &mut out) }, DF_DSP_OK);
        assert_eq!(
            out.flags,
            DF_HSIC_FLAG_HUE_EN | DF_HSIC_FLAG_SAT_EN | DF_HSIC_FLAG_VAL_EN | DF_HSIC_FLAG_CONT_EN
        );
        assert!(out.hw_hue > 0 && out.hw_hue <= 1536);
        assert!(out.hw_sat > 0 && out.hw_sat <= 255);
        assert!(out.hw_val > 0 && out.hw_val <= 127);
        assert!(out.hw_contrast > 0 && out.hw_contrast <= 127);

        // Extreme positive saturation/value/contrast -> hw_val/hw_contrast clamped to <= 127.
        let extreme_pos = DfHsicParams {
            expert_hue_deg: 180.0,
            expert_saturation: 1.0,
            expert_value: 1.0,
            expert_contrast: 1.0,
            game_contrast: 1.0,
            sre_strength: 1.0,
            ambient_lux: 80_000.0,
            bypass: 0,
            _pad: [0; 3],
        };
        assert_eq!(unsafe { df_dsp_compute_pa_hsic(&extreme_pos, &mut out) }, DF_DSP_OK);
        assert_eq!(out.hw_val, 127);
        assert_eq!(out.hw_contrast, 127);

        // Extreme negative value/contrast -> clamped within [-128, 127] (never wraps 8-bit).
        let extreme_neg = DfHsicParams {
            expert_hue_deg: -180.0,
            expert_saturation: -1.0,
            expert_value: -1.0,
            expert_contrast: -1.0,
            game_contrast: 0.0,
            sre_strength: 0.0,
            ambient_lux: 0.0,
            bypass: 0,
            _pad: [0; 3],
        };
        assert_eq!(unsafe { df_dsp_compute_pa_hsic(&extreme_neg, &mut out) }, DF_DSP_OK);
        assert!(out.hw_val >= -128 && out.hw_val <= 127);
        assert!(out.hw_contrast >= -128 && out.hw_contrast <= 127);

        // Bypass forces exact zeros.
        let mut bp = params;
        bp.bypass = 1;
        assert_eq!(unsafe { df_dsp_compute_pa_hsic(&bp, &mut out) }, DF_DSP_OK);
        assert_eq!(out, DfHsicResult::default());
    }

    #[test]
    fn sdr2hdr_igc_monotonicity_endpoints_and_smoothness() {
        // Test bit_depth = 0 (defaults to 16-bit IGC_V5: 0..=65535), explicit 16, 12, and 10.
        for &(req_bits, eff_bits) in &[(0u32, 16u32), (16, 16), (12, 12), (10, 10)] {
            let max_val = (1u32 << eff_bits) - 1;
            for &strength in &[0.0f32, 0.5, 1.0] {
                let params = DfSdr2HdrParams {
                    strength,
                    shadow_lift: 0.8,
                    highlight_boost: 0.9,
                    bit_depth: req_bits,
                };
                let mut lut = [[0u32; DF_IGC_ENTRIES]; DF_IGC_LEVELS];
                assert_eq!(
                    unsafe { df_dsp_compute_sdr2hdr_igc(&params, &mut lut) },
                    DF_DSP_OK
                );

                for (lvl, table) in lut.iter().enumerate() {
                    assert_eq!(table[0], 0, "lvl {lvl} start != 0");
                    assert_eq!(
                        table[DF_IGC_ENTRIES - 1],
                        max_val,
                        "lvl {lvl} end != {max_val}"
                    );
                    let mut max_step = 0u32;
                    for i in 0..(DF_IGC_ENTRIES - 1) {
                        assert!(
                            table[i] <= table[i + 1],
                            "non-monotone at lvl {lvl} idx {i}: {} > {}",
                            table[i],
                            table[i + 1]
                        );
                        max_step = max_step.max(table[i + 1] - table[i]);
                    }
                    // Linear step is ~170.66 (16-bit), ~10.66 (12-bit), ~2.66 (10-bit).
                    let step_limit = match eff_bits {
                        16 => 512,
                        12 => 32,
                        _ => 12,
                    };
                    assert!(
                        max_step <= step_limit,
                        "lvl {lvl} bit_depth {eff_bits} max_step {max_step} > {step_limit}"
                    );
                }

                // Level 3 must always be exact linear identity.
                for i in 0..DF_IGC_ENTRIES {
                    let expected =
                        ((i as f32 / (DF_IGC_ENTRIES - 1) as f32) * max_val as f32).round() as u32;
                    assert_eq!(lut[3][i], expected);
                }
            }
        }
    }

    #[test]
    fn kelir_lut17_identity_and_boundary_clamping() {
        // 1. Identity bake (12-bit).
        let id_params = DfKelirParams::default();
        let mut lut = [[0u32; 3]; DF_KELIR_LUT_ENTRIES];
        assert_eq!(unsafe { df_dsp_bake_kelir_lut17(&id_params, &mut lut) }, DF_DSP_OK);
        assert_eq!(lut[0], [0, 0, 0]);
        assert_eq!(lut[DF_KELIR_LUT_ENTRIES - 1], [4095, 4095, 4095]);
        // Spot-check midpoint (8, 8, 8) -> index (8*17 + 8)*17 + 8 = 2456.
        assert_eq!(lut[2456], [2048, 2048, 2048]);

        // 2. Extreme over-driven pipeline -> strictly clamped within [0, 4095] and [0, 1023].
        for &bits in &[12u8, 10u8] {
            let max_u = (1u32 << bits) - 1;
            let mut extreme = DfKelirParams {
                primaries: DF_KELIR_PRIMARIES_P3,
                bit_depth: bits,
                step_count: 3,
                bypass: 0,
                steps: [DfKelirStep::default(); 8],
            };
            extreme.steps[0] = DfKelirStep {
                kind: DF_KELIR_KIND_BRIGHTNESS_CONTRAST,
                _pad: [0; 3],
                intensity: 1.0,
                v: [2.0, 1.0, 1.0, -1.0, 0.5, 0.0, 0.0, 0.0],
            };
            extreme.steps[1] = DfKelirStep {
                kind: DF_KELIR_KIND_COLOR,
                _pad: [0; 3],
                intensity: 1.0,
                v: [1.0, -1.0, 120.0, 1.0, 1.0, 45.0, 0.5, 0.0],
            };
            extreme.steps[2] = DfKelirStep {
                kind: DF_KELIR_KIND_LEVELS,
                _pad: [0; 3],
                intensity: 1.0,
                v: [0.2, 0.7, 0.5, -0.5, 0.0, 0.0, 0.0, 0.0],
            };

            assert_eq!(unsafe { df_dsp_bake_kelir_lut17(&extreme, &mut lut) }, DF_DSP_OK);
            for (i, rgb) in lut.iter().enumerate() {
                for c in 0..3 {
                    assert!(
                        rgb[c] <= max_u,
                        "out of bounds at idx {i} ch {c}: {} > {max_u}",
                        rgb[c]
                    );
                }
            }
        }
    }

    // Reference implementation mirroring `frameworks/libs/framefx/kelir/rust/src/colour.rs`
    // using `std` f32 transcendentals for parity verification.
    fn ref_decode(e: f32) -> f32 {
        let a = e.abs();
        let lin = if a <= 0.04045 {
            a / 12.92
        } else {
            ((a + 0.055) / 1.055).powf(2.4)
        };
        lin.copysign(e)
    }

    fn ref_encode(l: f32) -> f32 {
        let a = l.abs();
        let enc = if a <= 0.0031308 {
            a * 12.92
        } else {
            1.055 * a.powf(1.0 / 2.4) - 0.055
        };
        enc.copysign(l)
    }

    fn ref_apply_step(s: &DfKelirStep, x_in: Rgb, primaries: u8) -> Rgb {
        let w = if primaries == DF_KELIR_PRIMARIES_P3 {
            [0.2289746f32, 0.6917385, 0.0792869]
        } else {
            [0.2126f32, 0.7152, 0.0722]
        };
        let dot = |a: Rgb| a.r * w[0] + a.g * w[1] + a.b * w[2];
        let spow = |v: f32, e: f32| v.abs().powf(e).copysign(v);
        let p3_to_srgb = [1.2249401f32, -0.2249404, 0.0, -0.0420569, 1.0420571, 0.0, -0.0196376, -0.0786361, 1.0982735];
        let srgb_to_p3 = [0.8224621f32, 0.177538, 0.0, 0.0331941, 0.9668058, 0.0, 0.0170827, 0.0723974, 0.9105199];
        let mul3 = |m: &[f32; 9], v: Rgb| Rgb {
            r: m[0] * v.r + m[1] * v.g + m[2] * v.b,
            g: m[3] * v.r + m[4] * v.g + m[5] * v.b,
            b: m[6] * v.r + m[7] * v.g + m[8] * v.b,
        };
        let dec = |v: Rgb| Rgb { r: ref_decode(v.r), g: ref_decode(v.g), b: ref_decode(v.b) };
        let enc = |v: Rgb| Rgb { r: ref_encode(v.r), g: ref_encode(v.g), b: ref_encode(v.b) };
        let to_srgb = |v: Rgb| if primaries == DF_KELIR_PRIMARIES_P3 { mul3(&p3_to_srgb, v) } else { v };
        let from_srgb = |v: Rgb| if primaries == DF_KELIR_PRIMARIES_P3 { mul3(&srgb_to_p3, v) } else { v };

        let y = match s.kind {
            DF_KELIR_KIND_BRIGHTNESS_CONTRAST => {
                let mut x = x_in;
                if s.v[p::EXPOSURE] != 0.0 {
                    let lin = dec(x);
                    let sc = s.v[p::EXPOSURE].exp2();
                    x = enc(Rgb { r: lin.r * sc, g: lin.g * sc, b: lin.b * sc });
                }
                if s.v[p::GAMMA] != 1.0 {
                    let ig = 1.0 / s.v[p::GAMMA];
                    x = Rgb { r: spow(x.r, ig), g: spow(x.g, ig), b: spow(x.b, ig) };
                }
                let cs = s.v[p::CONTRAST].exp2();
                x = Rgb {
                    r: 0.5 + (x.r - 0.5) * cs,
                    g: 0.5 + (x.g - 0.5) * cs,
                    b: 0.5 + (x.b - 0.5) * cs,
                };
                let l = dot(x);
                let sh = if l < 0.0 { l } else if l > 1.0 { 0.0 } else { l * (1.0 - l) * (1.0 - l) };
                let hi = if l < 0.0 { 0.0 } else if l > 1.0 { 1.0 - l } else { l * l * (1.0 - l) };
                let d = 0.8 * (s.v[p::SHADOWS] * sh + s.v[p::HIGHLIGHTS] * hi);
                Rgb { r: x.r + d, g: x.g + d, b: x.b + d }
            }
            DF_KELIR_KIND_COLOR => {
                let mut x = x_in;
                let t = s.v[p::TEMPERATURE];
                let tint = s.v[p::TINT];
                if t != 0.0 || tint != 0.0 {
                    let mut g = Rgb { r: (0.35 * t).exp2(), g: (-0.25 * tint).exp2(), b: (-0.35 * t).exp2() };
                    let inv = 1.0 / dot(g);
                    g = Rgb { r: g.r * inv, g: g.g * inv, b: g.b * inv };
                    let lin = dec(x);
                    x = enc(Rgb { r: lin.r * g.r, g: lin.g * g.g, b: lin.b * g.b });
                }
                let h = s.v[p::HUE];
                if h != 0.0 {
                    let a = h * core::f32::consts::PI / 180.0;
                    let c = a.cos();
                    let k = 1.0 / 3.0f32.sqrt();
                    let sn = a.sin() * k;
                    let along = (x.r + x.g + x.b) * k * k * (1.0 - c);
                    x = Rgb {
                        r: x.r * c + (x.b - x.g) * sn + along,
                        g: x.g * c + (x.r - x.b) * sn + along,
                        b: x.b * c + (x.g - x.r) * sn + along,
                    };
                }
                let vib = s.v[p::VIBRANCE];
                if vib != 0.0 {
                    let c = Rgb { r: x.r.clamp(0.0, 1.0), g: x.g.clamp(0.0, 1.0), b: x.b.clamp(0.0, 1.0) };
                    let mx = c.r.max(c.g).max(c.b);
                    let mn = c.r.min(c.g).min(c.b);
                    let sat = mx - mn;
                    let hh = if sat <= 0.0 {
                        0.0
                    } else {
                        let mut v = if mx == c.r { (c.g - c.b) / sat } else if mx == c.g { 2.0 + (c.b - c.r) / sat } else { 4.0 + (c.r - c.g) / sat };
                        v /= 6.0;
                        if v < 0.0 { v + 1.0 } else { v }
                    };
                    let d = (hh - 0.075).abs();
                    let skin = (-(d.min(1.0 - d) / 0.07).powf(2.0)).exp();
                    let k = 1.0 + vib * 4.0 * sat * (1.0 - sat) * (1.0 - 0.7 * skin);
                    let l = dot(x);
                    x = Rgb { r: l + (x.r - l) * k, g: l + (x.g - l) * k, b: l + (x.b - l) * k };
                }
                let sat = s.v[p::SATURATION];
                if sat != 0.0 {
                    let l = dot(x);
                    x = Rgb { r: l + (x.r - l) * (1.0 + sat), g: l + (x.g - l) * (1.0 + sat), b: l + (x.b - l) * (1.0 + sat) };
                }
                x
            }
            DF_KELIR_KIND_LEVELS => {
                let white = s.v[p::WHITE];
                let black = s.v[p::BLACK].min(white - 1.0 / 255.0);
                let range = 1.0 / (white - black);
                let e = 1.0 / s.v[p::MIDTONES];
                Rgb {
                    r: spow((x_in.r - black) * range, e) + s.v[p::BRIGHTNESS],
                    g: spow((x_in.g - black) * range, e) + s.v[p::BRIGHTNESS],
                    b: spow((x_in.b - black) * range, e) + s.v[p::BRIGHTNESS],
                }
            }
            DF_KELIR_KIND_BLACK_WHITE => {
                let y = ref_encode(dot(dec(x_in)));
                Rgb { r: y, g: y, b: y }
            }
            DF_KELIR_KIND_SEPIA => {
                let y = ref_encode(dot(dec(x_in)));
                let t = y.clamp(0.0, 1.0);
                Rgb {
                    r: (1.0 + (1.0 - 1.0) * t) * y,
                    g: (0.78 + (0.95 - 0.78) * t) * y,
                    b: (0.55 + (0.85 - 0.55) * t) * y,
                }
            }
            DF_KELIR_KIND_NIGHT_MODE => {
                let lin = to_srgb(dec(x_in));
                enc(from_srgb(Rgb { r: lin.r * 1.0, g: lin.g * 0.70, b: lin.b * 0.42 }))
            }
            DF_KELIR_KIND_COLORBLIND => {
                let sim = [
                    [0.152286f32, 1.052583, -0.204868, 0.114503, 0.786281, 0.099216, -0.003882, -0.048116, 1.051998],
                    [0.367322, 0.860646, -0.227968, 0.280085, 0.672501, 0.047413, -0.011820, 0.042940, 0.968881],
                    [1.255528, -0.076749, -0.178779, -0.078411, 0.930809, 0.147602, 0.004733, 0.691367, 0.303900],
                ];
                let kind = (s.v[p::TYPE] as i32).clamp(0, 2);
                let lin = to_srgb(dec(x_in));
                let s_lin = mul3(&sim[kind as usize], lin);
                let err = Rgb { r: lin.r - s_lin.r, g: lin.g - s_lin.g, b: lin.b - s_lin.b };
                let shift = if kind == 2 {
                    [1.0, 0.0, 0.7, 0.0, 1.0, 0.7, 0.0, 0.0, 0.0]
                } else {
                    [0.0, 0.0, 0.0, 0.7, 1.0, 0.0, 0.7, 0.0, 1.0]
                };
                let sh = mul3(&shift, err);
                enc(from_srgb(Rgb { r: lin.r + sh.r, g: lin.g + sh.g, b: lin.b + sh.b }))
            }
            _ => x_in,
        };
        Rgb {
            r: x_in.r + (y.r - x_in.r) * s.intensity,
            g: x_in.g + (y.g - x_in.g) * s.intensity,
            b: x_in.b + (y.b - x_in.b) * s.intensity,
        }
    }

    #[test]
    fn kelir_parity_against_colour_rs_all_steps() {
        let test_steps = [
            DfKelirStep {
                kind: DF_KELIR_KIND_BRIGHTNESS_CONTRAST,
                _pad: [0; 3],
                intensity: 0.85,
                v: [0.35, 0.25, -0.2, 0.3, 1.15, 0.0, 0.0, 0.0],
            },
            DfKelirStep {
                kind: DF_KELIR_KIND_COLOR,
                _pad: [0; 3],
                intensity: 0.9,
                v: [0.3, -0.15, 18.0, 0.2, 0.35, 0.0, 0.0, 0.0],
            },
            DfKelirStep {
                kind: DF_KELIR_KIND_LEVELS,
                _pad: [0; 3],
                intensity: 0.75,
                v: [0.04, 0.96, 1.1, 0.02, 0.0, 0.0, 0.0, 0.0],
            },
            DfKelirStep {
                kind: DF_KELIR_KIND_BLACK_WHITE,
                _pad: [0; 3],
                intensity: 0.6,
                v: [0.0; 8],
            },
            DfKelirStep {
                kind: DF_KELIR_KIND_SEPIA,
                _pad: [0; 3],
                intensity: 0.7,
                v: [0.0; 8],
            },
            DfKelirStep {
                kind: DF_KELIR_KIND_NIGHT_MODE,
                _pad: [0; 3],
                intensity: 0.8,
                v: [0.0; 8],
            },
            DfKelirStep {
                kind: DF_KELIR_KIND_COLORBLIND,
                _pad: [0; 3],
                intensity: 1.0,
                v: [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            },
        ];

        let swatches = [
            Rgb { r: 0.0, g: 0.0, b: 0.0 },
            Rgb { r: 0.25, g: 0.25, b: 0.25 },
            Rgb { r: 0.5, g: 0.5, b: 0.5 },
            Rgb { r: 0.84, g: 0.62, b: 0.50 },
            Rgb { r: 0.42, g: 0.62, b: 0.85 },
            Rgb { r: 0.33, g: 0.47, b: 0.22 },
            Rgb { r: 1.0, g: 1.0, b: 1.0 },
        ];

        let mut max_err = 0.0f32;
        for &primaries in &[DF_KELIR_PRIMARIES_SRGB, DF_KELIR_PRIMARIES_P3] {
            for step in &test_steps {
                let mut params = DfKelirParams {
                    primaries,
                    bit_depth: 12,
                    step_count: 1,
                    bypass: 0,
                    steps: [DfKelirStep::default(); 8],
                };
                params.steps[0] = *step;
                for &x in &swatches {
                    let got = evaluate_kelir_scalar(&params, x);
                    let exp = ref_apply_step(step, x, primaries);
                    let err = (got.r - exp.r)
                        .abs()
                        .max((got.g - exp.g).abs())
                        .max((got.b - exp.b).abs());
                    max_err = max_err.max(err);
                    assert!(
                        err < 2e-4,
                        "kelir parity mismatch kind={} primaries={} err={err} got={got:?} exp={exp:?}",
                        step.kind,
                        primaries
                    );
                }
            }
        }
        eprintln!("[kelir_parity] max_abs_err across all 7 kinds x sRGB/P3 = {max_err:.3e}");
    }

    #[test]
    fn bench_dsp_kernels_host() {
        use std::hint::black_box;
        use std::time::Instant;

        // Realistic 2-step Kelir colour-grading pipeline (Brightness/Contrast + Color).
        let mut kelir = DfKelirParams {
            primaries: DF_KELIR_PRIMARIES_P3,
            bit_depth: 12,
            step_count: 2,
            bypass: 0,
            steps: [DfKelirStep::default(); 8],
        };
        kelir.steps[0] = DfKelirStep {
            kind: DF_KELIR_KIND_BRIGHTNESS_CONTRAST,
            _pad: [0; 3],
            intensity: 1.0,
            v: [0.15, 0.12, -0.1, 0.15, 1.05, 0.0, 0.0, 0.0],
        };
        kelir.steps[1] = DfKelirStep {
            kind: DF_KELIR_KIND_COLOR,
            _pad: [0; 3],
            intensity: 1.0,
            v: [0.15, -0.05, 5.0, 0.12, 0.2, 0.0, 0.0, 0.0],
        };

        let mut lut17 = [[0u32; 3]; DF_KELIR_LUT_ENTRIES];
        let iters_lut = 200u32;
        let t0 = Instant::now();
        for _ in 0..iters_lut {
            unsafe {
                df_dsp_bake_kelir_lut17(black_box(&kelir), black_box(&mut lut17));
            }
        }
        let lut_us = t0.elapsed().as_secs_f64() * 1e6 / iters_lut as f64;

        let igc_params = DfSdr2HdrParams::default();
        let mut igc_lut = [[0u32; DF_IGC_ENTRIES]; DF_IGC_LEVELS];
        let iters_igc = 2000u32;
        let t1 = Instant::now();
        for _ in 0..iters_igc {
            unsafe {
                df_dsp_compute_sdr2hdr_igc(black_box(&igc_params), black_box(&mut igc_lut));
            }
        }
        let igc_us = t1.elapsed().as_secs_f64() * 1e6 / iters_igc as f64;

        let mut pcc_params = DfPccParams::default();
        pcc_params.eyecare_strength = 0.45;
        let mut pcc_out = DfPccResult::default();
        let iters_pcc = 50_000u32;
        let t2 = Instant::now();
        for _ in 0..iters_pcc {
            unsafe {
                df_dsp_compute_pcc(black_box(&pcc_params), false, black_box(&mut pcc_out));
            }
        }
        let pcc_ns = t2.elapsed().as_secs_f64() * 1e9 / iters_pcc as f64;

        eprintln!(
            "[bench_host] kelir_lut17 (2-step BC+Color): {lut_us:.1} us/bake | sdr2hdr_igc (4x385): {igc_us:.2} us | pcc_v6: {pcc_ns:.1} ns"
        );
        assert!(lut17[DF_KELIR_LUT_ENTRIES - 1][0] <= 4095);
    }
}
