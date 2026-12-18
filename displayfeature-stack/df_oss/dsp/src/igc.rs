// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Smooth 3-level adaptive SDR2HDR Inverse Gamma Correction (IGC) LUT generator
//! (`4 x 385 uint32`, replacing stock `libsdr2hdr.so`).
//!
//! - Level 0: Dark/low-APL scene curve (gentle shadow detail lift + smooth roll-off)
//! - Level 1: Balanced mid-APL scene curve (moderate S-curve contrast + highlight pop)
//! - Level 2: Bright/high-APL scene curve (stronger HDR-style dynamic range expansion)
//! - Level 3: Exact linear identity / bypass ramp
//!
//! Guarantees exact endpoints (`0` and `max_val`), strict monotonicity
//! (`lut[i] <= lut[i+1]`), and zero banding/clipping.

use crate::math::clamp01;
#[cfg(not(target_arch = "aarch64"))]
use crate::math::round_f32;
use crate::types::{DfSdr2HdrParams, DF_IGC_ENTRIES, DF_IGC_LEVELS};

/// Per-level shaping coefficients: `(shadow_scale, highlight_scale, s_curve_alpha)`.
const LEVEL_PROFILES: [(f32, f32, f32); 4] = [
    (0.55, 0.35, 0.14), // Level 0: Low / dark scene
    (0.35, 0.65, 0.24), // Level 1: Medium / balanced
    (0.20, 1.00, 0.34), // Level 2: High / bright specular boost
    (0.00, 0.00, 0.00), // Level 3: Linear identity / off
];

#[cfg(not(target_arch = "aarch64"))]
#[inline(always)]
fn eval_igc_scalar(x: f32, shadow_k: f32, hi_k: f32, s_alpha: f32) -> f32 {
    // Smooth C^2 basis functions vanishing at x = 0 and x = 1:
    //   shadow_basis(x)    = x * (1 - x)^2          (peaks at x = 1/3)
    //   highlight_basis(x) = x^2 * (1 - x)          (peaks at x = 2/3)
    //   s_curve_basis(x)   = x * (1 - x) * (2x - 1) (inflection at x = 1/2)
    // Bound coefficients so derivative dy/dx > 0 everywhere on [0, 1].
    let one_m_x = 1.0 - x;
    let sh = x * one_m_x * one_m_x;
    let hi = x * x * one_m_x;
    let sc = x * one_m_x * (2.0 * x - 1.0);
    clamp01(x + shadow_k * sh + hi_k * hi + s_alpha * sc)
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn fill_level_neon(
    out: &mut [u32; DF_IGC_ENTRIES],
    shadow_k: f32,
    hi_k: f32,
    s_alpha: f32,
    max_val: u32,
) {
    use core::arch::aarch64::*;
    let inv_n = 1.0f32 / (DF_IGC_ENTRIES - 1) as f32;
    let max_f = max_val as f32;

    unsafe {
        let v_inv_n = vdupq_n_f32(inv_n);
        let v_one = vdupq_n_f32(1.0);
        let v_two = vdupq_n_f32(2.0);
        let v_zero = vdupq_n_f32(0.0);
        let v_sh_k = vdupq_n_f32(shadow_k);
        let v_hi_k = vdupq_n_f32(hi_k);
        let v_sc_k = vdupq_n_f32(s_alpha);
        let v_max = vdupq_n_f32(max_f);
        let v_half = vdupq_n_f32(0.5);

        let mut i = 0usize;
        // 384 = 96 * 4, leaving index 384 as exact endpoint `max_val`.
        while i + 4 <= DF_IGC_ENTRIES - 1 {
            let idx = [i as f32, (i + 1) as f32, (i + 2) as f32, (i + 3) as f32];
            let x = vmulq_f32(vld1q_f32(idx.as_ptr()), v_inv_n);
            let one_m_x = vsubq_f32(v_one, x);
            let x_omx = vmulq_f32(x, one_m_x);
            let sh = vmulq_f32(x_omx, one_m_x);
            let hi = vmulq_f32(x_omx, x);
            let sc = vmulq_f32(x_omx, vsubq_f32(vmulq_f32(v_two, x), v_one));

            let mut y = vfmaq_f32(x, v_sh_k, sh);
            y = vfmaq_f32(y, v_hi_k, hi);
            y = vfmaq_f32(y, v_sc_k, sc);
            y = vminq_f32(vmaxq_f32(y, v_zero), v_one);

            let q = vcvtq_u32_f32(vfmaq_f32(v_half, y, v_max));
            vst1q_u32(out.as_mut_ptr().add(i), q);
            i += 4;
        }
    }
    out[0] = 0;
    out[DF_IGC_ENTRIES - 1] = max_val;
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn fill_level_scalar(
    out: &mut [u32; DF_IGC_ENTRIES],
    shadow_k: f32,
    hi_k: f32,
    s_alpha: f32,
    max_val: u32,
) {
    let inv_n = 1.0f32 / (DF_IGC_ENTRIES - 1) as f32;
    let max_f = max_val as f32;
    for (i, slot) in out.iter_mut().enumerate() {
        let x = i as f32 * inv_n;
        let y = eval_igc_scalar(x, shadow_k, hi_k, s_alpha);
        *slot = (round_f32(y * max_f) as u32).min(max_val);
    }
    out[0] = 0;
    out[DF_IGC_ENTRIES - 1] = max_val;
}

/// Computes the `4 x 385` adaptive SDR2HDR IGC LUT.
pub fn compute_sdr2hdr_igc(
    params: &DfSdr2HdrParams,
    out_lut: &mut [[u32; DF_IGC_ENTRIES]; DF_IGC_LEVELS],
) {
    let strength = if params.strength.is_finite() {
        clamp01(params.strength)
    } else {
        0.0
    };
    let shadow_lift = if params.shadow_lift.is_finite() {
        clamp01(params.shadow_lift)
    } else {
        0.25
    };
    let hi_boost = if params.highlight_boost.is_finite() {
        clamp01(params.highlight_boost)
    } else {
        0.35
    };

    let bit_depth = match params.bit_depth {
        0 => 16u32,
        b => b.clamp(8, 16),
    };
    let max_val = (1u32 << bit_depth) - 1;

    for (lvl, &(sh_p, hi_p, sc_p)) in LEVEL_PROFILES.iter().enumerate() {
        // Keep coefficients strictly within the monotone stability envelope
        // so dy/dx >= 0.15 across [0, 1] before integer quantization.
        let shadow_k = strength * shadow_lift * sh_p * 0.45;
        let hi_k = strength * hi_boost * hi_p * 0.45;
        let s_alpha = strength * sc_p * 0.60;

        #[cfg(target_arch = "aarch64")]
        fill_level_neon(&mut out_lut[lvl], shadow_k, hi_k, s_alpha, max_val);
        #[cfg(not(target_arch = "aarch64"))]
        fill_level_scalar(&mut out_lut[lvl], shadow_k, hi_k, s_alpha, max_val);

        // Enforce strict non-decreasing monotonicity and exact boundary clamping.
        out_lut[lvl][0] = 0;
        let mut prev = 0u32;
        for slot in out_lut[lvl].iter_mut() {
            let v = (*slot).clamp(prev, max_val);
            *slot = v;
            prev = v;
        }
        out_lut[lvl][DF_IGC_ENTRIES - 1] = max_val;
    }
}
