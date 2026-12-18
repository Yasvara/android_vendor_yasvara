// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `SDE_DSPP_PCC_V6` 3x3 matrix + RGB offset solver.
//!
//! Combines panel white-point calibration (`wp_info`), Expert RGB gains,
//! correlated color temperature (CCT), warm/cool fine shift, and Paper/EyeCare
//! warm attenuation with an optional 3x3 base gamut matrix.
//!
//! Hard invariant: whenever `lhbm_active == true`, returns exact identity
//! `diag(1.0, 1.0, 1.0)` with zero offset.

use crate::math::{clamp01, ln_f32, powf_pos_f32, round_i32_f64};
use crate::types::{DfPccParams, DfPccResult, DF_PCC_Q15_ONE};

/// Neutral D65 correlated color temperature (Kelvin).
const CCT_D65: f32 = 6500.0;
/// Warm target CCT at full EyeCare strength (Kelvin).
const CCT_EYECARE_MIN: f32 = 2850.0;
/// Rec.709 / sRGB luminance weights for optional Paper-mode desaturation.
const LUMA_R: f64 = 0.2126;
const LUMA_G: f64 = 0.7152;
const LUMA_B: f64 = 0.0722;

/// Tanner Helland Planckian locus approximation, normalized so 6500 K == (1, 1, 1).
#[inline]
fn cct_to_rgb_raw(kelvin: f32) -> [f32; 3] {
    let t = kelvin.clamp(2000.0, 12000.0) * 0.01;
    let r = if t <= 66.0 {
        255.0
    } else {
        (329.698_73 * powf_pos_f32(t - 60.0, -0.133_204_76)).clamp(0.0, 255.0)
    };
    let g = if t <= 66.0 {
        (99.470_8 * ln_f32(t) - 161.119_57).clamp(0.0, 255.0)
    } else {
        (288.122_16 * powf_pos_f32(t - 60.0, -0.075_514_85)).clamp(0.0, 255.0)
    };
    let b = if t >= 66.0 {
        255.0
    } else if t <= 19.0 {
        0.0
    } else {
        (138.517_73 * ln_f32(t - 10.0) - 305.044_8).clamp(0.0, 255.0)
    };
    [r / 255.0, g / 255.0, b / 255.0]
}

#[inline]
fn cct_rgb_gain(kelvin: f32) -> [f64; 3] {
    let ref_d65 = cct_to_rgb_raw(CCT_D65);
    let cur = cct_to_rgb_raw(kelvin);
    let r = (cur[0] / ref_d65[0].max(1e-4)) as f64;
    let g = (cur[1] / ref_d65[1].max(1e-4)) as f64;
    let b = (cur[2] / ref_d65[2].max(1e-4)) as f64;
    let mx = r.max(g).max(b).max(1e-6);
    [r / mx, g / mx, b / mx]
}

#[inline]
fn sanitize_gain(v: f32, default: f32) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        default as f64
    } else {
        v.clamp(0.0, 2.0) as f64
    }
}

/// Computes `SDE_DSPP_PCC_V6` 3x3 matrix and offset.
pub fn compute_pcc(params: &DfPccParams, lhbm_active: bool) -> DfPccResult {
    // Hard invariant: LHBM active ALWAYS forces exact identity with zero offset.
    if lhbm_active {
        return DfPccResult::identity();
    }

    // 1. White-point calibration ratio (ref / target), matching TrueTone::getWhitePointPcc.
    let mut wp_gain = [1.0f64; 3];
    for c in 0..3 {
        let r_ref = params.wp_ref_rgb[c];
        let r_tgt = params.wp_target_rgb[c];
        if r_ref.is_finite() && r_tgt.is_finite() && r_ref > 0.0 && r_tgt > 0.0 {
            wp_gain[c] = (r_ref as f64 / r_tgt as f64).clamp(0.25, 4.0);
        }
    }

    // 2. Expert RGB gains (1.0 neutral).
    let expert_gain = [
        sanitize_gain(params.expert_rgb_gain[0], 1.0),
        sanitize_gain(params.expert_rgb_gain[1], 1.0),
        sanitize_gain(params.expert_rgb_gain[2], 1.0),
    ];

    // 3. Correlated color temperature + fine warm/cool shift + EyeCare warm shift.
    let base_cct = if params.color_temp_kelvin.is_finite() && params.color_temp_kelvin > 0.0 {
        params.color_temp_kelvin.clamp(2000.0, 12000.0)
    } else {
        CCT_D65
    };
    let shift = if params.color_temp_shift.is_finite() {
        params.color_temp_shift.clamp(-1.0, 1.0)
    } else {
        0.0
    };
    // Positive shift -> warmer (-1800 K), negative shift -> cooler (+2500 K).
    let shifted_cct = if shift >= 0.0 {
        base_cct - shift * 1800.0
    } else {
        base_cct - shift * 2500.0
    };
    let eyecare = if params.eyecare_strength.is_finite() {
        clamp01(params.eyecare_strength)
    } else {
        0.0
    };
    // Blend CCT smoothly toward warm 2850 K as EyeCare strength increases.
    let effective_cct = (shifted_cct * (1.0 - eyecare) + CCT_EYECARE_MIN * eyecare).clamp(2000.0, 12000.0);
    let cct_gain = if (effective_cct - CCT_D65).abs() < 1.0 {
        [1.0, 1.0, 1.0]
    } else {
        cct_rgb_gain(effective_cct)
    };

    // Total diagonal channel gains.
    let diag_gain = [
        wp_gain[0] * expert_gain[0] * cct_gain[0],
        wp_gain[1] * expert_gain[1] * cct_gain[1],
        wp_gain[2] * expert_gain[2] * cct_gain[2],
    ];

    // 4. Base 3x3 matrix (all-zero treated as identity).
    let mut base = [0.0f64; 9];
    let mut any_nonzero = false;
    for i in 0..9 {
        let v = params.base_matrix[i];
        if v.is_finite() && v != 0.0 {
            base[i] = v as f64;
            any_nonzero = true;
        }
    }
    if !any_nonzero {
        base = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0];
    }

    // 5. Optional Paper-mode subtle desaturation matrix: M_desat = (1 - d)*I + d*(1 * luma^T).
    let desat = if params.paper_desat.is_finite() {
        clamp01(params.paper_desat) as f64
    } else {
        0.0
    };
    let mut combined = [0.0f64; 9];
    if desat > 0.0 {
        let inv = 1.0 - desat;
        let m_desat = [
            inv + desat * LUMA_R,
            desat * LUMA_G,
            desat * LUMA_B,
            desat * LUMA_R,
            inv + desat * LUMA_G,
            desat * LUMA_B,
            desat * LUMA_R,
            desat * LUMA_G,
            inv + desat * LUMA_B,
        ];
        // combined = diag(diag_gain) * (m_desat * base)
        for r in 0..3 {
            for c in 0..3 {
                let prod = m_desat[r * 3] * base[c]
                    + m_desat[r * 3 + 1] * base[3 + c]
                    + m_desat[r * 3 + 2] * base[6 + c];
                combined[r * 3 + c] = diag_gain[r] * prod;
            }
        }
    } else {
        // combined = diag(diag_gain) * base
        for r in 0..3 {
            combined[r * 3] = diag_gain[r] * base[r * 3];
            combined[r * 3 + 1] = diag_gain[r] * base[r * 3 + 1];
            combined[r * 3 + 2] = diag_gain[r] * base[r * 3 + 2];
        }
    }

    // 6. Optional max-row-sum normalization (matches TrueTone::and_normalizePcc).
    if params.normalize_max_row != 0 {
        let r0 = combined[0] + combined[1] + combined[2];
        let r1 = combined[3] + combined[4] + combined[5];
        let r2 = combined[6] + combined[7] + combined[8];
        let max_row = r0.max(r1).max(r2);
        if max_row > 1.0 {
            let inv = 1.0 / max_row;
            for v in &mut combined {
                *v *= inv;
            }
        }
    }

    // 7. Clamp offset to safe SDE_DSPP_PCC_V6 normalized range [-0.25, 0.25].
    let mut offset = [0.0f64; 3];
    for c in 0..3 {
        let o = params.rgb_offset[c];
        if o.is_finite() {
            offset[c] = (o as f64).clamp(-0.25, 0.25);
        }
    }

    // 8. Quantize to SDE_DSPP_PCC_V6 S16.15 fixed point.
    let mut matrix_q15 = [0i32; 9];
    for i in 0..9 {
        matrix_q15[i] = round_i32_f64(combined[i] * DF_PCC_Q15_ONE as f64);
    }
    let mut offset_q15 = [0i32; 3];
    for c in 0..3 {
        offset_q15[c] = round_i32_f64(offset[c] * DF_PCC_Q15_ONE as f64);
    }

    let is_id = matrix_q15
        == [
            DF_PCC_Q15_ONE,
            0,
            0,
            0,
            DF_PCC_Q15_ONE,
            0,
            0,
            0,
            DF_PCC_Q15_ONE,
        ]
        && offset_q15 == [0, 0, 0];

    DfPccResult {
        matrix: combined,
        offset,
        matrix_q15,
        offset_q15,
        is_identity: u8::from(is_id),
        _pad: [0; 3],
    }
}
