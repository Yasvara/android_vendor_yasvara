// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `PA_HSIC_V1` (Hue, Saturation, Value/Intensity, Contrast) solver for
//! Expert HSV, GameContrast, and SRE sunlight readability boost.

use crate::math::{clamp01, round_i32};
use crate::types::{
    DfHsicParams, DfHsicResult, DF_HSIC_FLAG_CONT_EN, DF_HSIC_FLAG_HUE_EN, DF_HSIC_FLAG_SAT_EN,
    DF_HSIC_FLAG_VAL_EN,
};

/// SDE PA_HSIC_V1 hardware register limits.
/// SM8735 masks PA_VAL_MASK = 0xFF and PA_CONT_MASK = 0xFF (8-bit signed).
const HW_HUE_MAX: i32 = 1536;
const HW_SAT_MAX: i32 = 255;
const HW_VAL_CONT_MIN: i32 = -128;
const HW_VAL_CONT_MAX: i32 = 127;

/// SRE lux ramp thresholds (typical AMOLED outdoor HBM/SRE range).
const SRE_LUX_START: f32 = 5_000.0;
const SRE_LUX_FULL: f32 = 40_000.0;

#[inline]
fn sanitize(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

/// Computes combined `PA_HSIC_V1` parameters and hardware registers.
pub fn compute_pa_hsic(params: &DfHsicParams) -> DfHsicResult {
    if params.bypass != 0 {
        return DfHsicResult::default();
    }

    // 1. Expert HSV base adjustments.
    let mut hue_deg = sanitize(params.expert_hue_deg).clamp(-180.0, 180.0);
    let mut sat = sanitize(params.expert_saturation).clamp(-1.0, 1.0);
    let mut val = sanitize(params.expert_value).clamp(-1.0, 1.0);
    let mut cont = sanitize(params.expert_contrast).clamp(-1.0, 1.0);

    // 2. GameContrast boost: gentle punch to contrast and subtle vibrancy.
    let game_c = clamp01(sanitize(params.game_contrast));
    if game_c > 0.0 {
        cont += game_c * 0.28;
        sat += game_c * 0.12;
    }

    // 3. SRE sunlight readability boost: modulates value, contrast, and preserves chroma.
    let sre_base = clamp01(sanitize(params.sre_strength));
    let sre_eff = if params.ambient_lux.is_finite() && params.ambient_lux >= 0.0 {
        // Smoothstep ramp over [SRE_LUX_START, SRE_LUX_FULL] scaled by sre_strength.
        let t = clamp01((params.ambient_lux - SRE_LUX_START) / (SRE_LUX_FULL - SRE_LUX_START));
        let smooth = t * t * (3.0 - 2.0 * t);
        sre_base * smooth
    } else {
        sre_base
    };

    if sre_eff > 0.0 {
        // Lift mid-tones & local contrast for outdoor legibility without clipping highlights.
        val += sre_eff * 0.24;
        cont += sre_eff * 0.22;
        sat += sre_eff * 0.08;
    }

    // Clamp combined normalized outputs.
    hue_deg = hue_deg.clamp(-180.0, 180.0);
    sat = sat.clamp(-1.0, 1.0);
    val = val.clamp(-1.0, 1.0);
    cont = cont.clamp(-1.0, 1.0);

    // Quantize to SDE PA_HSIC_V1 registers.
    let hw_hue = round_i32((hue_deg / 180.0) * HW_HUE_MAX as f32).clamp(-HW_HUE_MAX, HW_HUE_MAX);
    let hw_sat = round_i32(sat * HW_SAT_MAX as f32).clamp(-HW_SAT_MAX, HW_SAT_MAX);
    let hw_val = round_i32(val * HW_VAL_CONT_MAX as f32).clamp(HW_VAL_CONT_MIN, HW_VAL_CONT_MAX);
    let hw_contrast =
        round_i32(cont * HW_VAL_CONT_MAX as f32).clamp(HW_VAL_CONT_MIN, HW_VAL_CONT_MAX);

    let mut flags = 0u32;
    if hw_hue != 0 {
        flags |= DF_HSIC_FLAG_HUE_EN;
    }
    if hw_sat != 0 {
        flags |= DF_HSIC_FLAG_SAT_EN;
    }
    if hw_val != 0 {
        flags |= DF_HSIC_FLAG_VAL_EN;
    }
    if hw_contrast != 0 {
        flags |= DF_HSIC_FLAG_CONT_EN;
    }

    DfHsicResult {
        hue_deg,
        saturation: sat,
        value: val,
        contrast: cont,
        hw_hue,
        hw_sat,
        hw_val,
        hw_contrast,
        flags,
    }
}
