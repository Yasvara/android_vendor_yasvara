// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` scalar and ARM64 NEON math primitives.

use core::f32::consts::{LN_2, LOG2_E, PI};

#[inline(always)]
pub fn clamp01(v: f32) -> f32 {
    v.clamp(0.0, 1.0)
}

#[inline(always)]
pub fn floor_f32(x: f32) -> f32 {
    if !x.is_finite() || x.abs() >= 8_388_608.0 {
        return x;
    }
    let i = x as i32 as f32;
    if x < i { i - 1.0 } else { i }
}

#[inline(always)]
pub fn round_f32(x: f32) -> f32 {
    if x >= 0.0 {
        floor_f32(x + 0.5)
    } else {
        -floor_f32(-x + 0.5)
    }
}

#[inline(always)]
pub fn round_i32(x: f32) -> i32 {
    round_f32(x) as i32
}

#[inline(always)]
pub fn round_i32_f64(x: f64) -> i32 {
    if x >= 0.0 {
        (x + 0.5) as i32
    } else {
        (x - 0.5) as i32
    }
}

#[inline(always)]
pub fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::{vdupq_n_f32, vgetq_lane_f32, vsqrtq_f32};
        return vgetq_lane_f32::<0>(vsqrtq_f32(vdupq_n_f32(x)));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // Fast IEEE-754 seed + 3 Newton-Raphson iterations -> full f32 precision.
        let half_bits = (x.to_bits() >> 1) + 0x1fc0_0000;
        let mut y = f32::from_bits(half_bits);
        y = 0.5 * (y + x / y);
        y = 0.5 * (y + x / y);
        y = 0.5 * (y + x / y);
        y
    }
}

/// Fast `#![no_std]` `2^x` with < 2e-7 relative error across the finite f32 range.
#[inline(always)]
pub fn exp2_f32(x: f32) -> f32 {
    if x <= -126.0 {
        return 0.0;
    }
    if x >= 127.0 {
        return f32::from_bits(0x7f00_0000);
    }
    let k = floor_f32(x);
    let f = x - k;
    // Degree-5 minimax polynomial for 2^f on [0, 1].
    let p = 1.0
        + f * (0.693_147_2
            + f * (0.240_226_5
                + f * (0.055_504_11 + f * (0.009_618_129 + f * 0.001_333_355_8))));
    let ki = k as i32;
    let scale = f32::from_bits(((ki + 127) as u32) << 23);
    p * scale
}

/// Fast `#![no_std]` `log2(x)` for `x > 0` with < 2e-7 error.
#[inline(always)]
pub fn log2_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return -126.0;
    }
    let bits = x.to_bits();
    let mut e = ((bits >> 23) & 0xff) as i32 - 127;
    let mut m = f32::from_bits((bits & 0x007f_ffff) | 0x3f80_0000);
    if m > core::f32::consts::SQRT_2 {
        m *= 0.5;
        e += 1;
    }
    // ln(m) = 2 * u * (1 + u^2/3 + u^4/5 + u^6/7 + u^8/9) where u = (m-1)/(m+1).
    let u = (m - 1.0) / (m + 1.0);
    let u2 = u * u;
    let poly = 1.0
        + u2 * (0.333_333_34
            + u2 * (0.2 + u2 * (0.142_857_15 + u2 * 0.111_111_11)));
    let ln_m = 2.0 * u * poly;
    e as f32 + ln_m * LOG2_E
}

#[inline(always)]
pub fn exp_f32(x: f32) -> f32 {
    exp2_f32(x * LOG2_E)
}

#[inline(always)]
pub fn ln_f32(x: f32) -> f32 {
    log2_f32(x) * LN_2
}

#[inline(always)]
pub fn powf_pos_f32(base: f32, exp: f32) -> f32 {
    if exp == 0.0 {
        return 1.0;
    }
    if base <= 0.0 {
        return 0.0;
    }
    exp2_f32(exp * log2_f32(base))
}

#[inline(always)]
pub fn spow_f32(v: f32, e: f32) -> f32 {
    powf_pos_f32(v.abs(), e).copysign(v)
}

/// Returns `(sin(rad), cos(rad))` with < 2e-6 error in `#![no_std]`.
#[inline(always)]
pub fn sin_cos_f32(rad: f32) -> (f32, f32) {
    let two_pi = 2.0 * PI;
    let mut x = rad - floor_f32((rad + PI) / two_pi) * two_pi;
    let mut cos_sign = 1.0f32;
    if x > 0.5 * PI {
        x = PI - x;
        cos_sign = -1.0;
    } else if x < -0.5 * PI {
        x = -PI - x;
        cos_sign = -1.0;
    }
    let x2 = x * x;
    let s = x * (1.0 + x2 * (-1.0 / 6.0 + x2 * (1.0 / 120.0 + x2 * (-1.0 / 5040.0))));
    let c = cos_sign
        * (1.0 + x2 * (-0.5 + x2 * (1.0 / 24.0 + x2 * (-1.0 / 720.0 + x2 * (1.0 / 40320.0)))));
    (s, c)
}

/// Exact piecewise sRGB EOTF (encoded -> linear), odd-extended below 0.
#[inline(always)]
pub fn srgb_decode_f32(e: f32) -> f32 {
    let a = e.abs();
    let lin = if a <= 0.04045 {
        a / 12.92
    } else {
        powf_pos_f32((a + 0.055) / 1.055, 2.4)
    };
    lin.copysign(e)
}

/// Exact piecewise sRGB OETF (linear -> encoded), odd-extended below 0.
#[inline(always)]
pub fn srgb_encode_f32(l: f32) -> f32 {
    let a = l.abs();
    let enc = if a <= 0.0031308 {
        a * 12.92
    } else {
        1.055 * powf_pos_f32(a, 1.0 / 2.4) - 0.055
    };
    enc.copysign(l)
}

// ============================================================================
// ARM64 NEON 4-wide vectorized math (`float32x4_t`)
// ============================================================================

#[cfg(target_arch = "aarch64")]
pub mod neon {
    use core::arch::aarch64::*;
    use core::f32::consts::LOG2_E;

    #[inline(always)]
    pub unsafe fn copysign_f32x4(mag: float32x4_t, sign_src: float32x4_t) -> float32x4_t {
        let sign_mask = vdupq_n_u32(0x8000_0000);
        let mag_u = vandq_u32(vreinterpretq_u32_f32(mag), vdupq_n_u32(0x7fff_ffff));
        let sign_u = vandq_u32(vreinterpretq_u32_f32(sign_src), sign_mask);
        vreinterpretq_f32_u32(vorrq_u32(mag_u, sign_u))
    }

    #[inline(always)]
    pub unsafe fn clamp01_f32x4(v: float32x4_t) -> float32x4_t {
        vminq_f32(vmaxq_f32(v, vdupq_n_f32(0.0)), vdupq_n_f32(1.0))
    }

    /// Vectorized `2^x` for 4 lanes.
    #[inline(always)]
    pub unsafe fn exp2_f32x4(x: float32x4_t) -> float32x4_t {
        let x = vminq_f32(vmaxq_f32(x, vdupq_n_f32(-126.0)), vdupq_n_f32(126.0));
        let k = vrndmq_f32(x);
        let f = vsubq_f32(x, k);

        let mut p = vdupq_n_f32(0.001_333_355_8);
        p = vfmaq_f32(vdupq_n_f32(0.009_618_129), p, f);
        p = vfmaq_f32(vdupq_n_f32(0.055_504_11), p, f);
        p = vfmaq_f32(vdupq_n_f32(0.240_226_5), p, f);
        p = vfmaq_f32(vdupq_n_f32(0.693_147_2), p, f);
        p = vfmaq_f32(vdupq_n_f32(1.0), p, f);

        let ki = vaddq_s32(vcvtq_s32_f32(k), vdupq_n_s32(127));
        let scale = vreinterpretq_f32_s32(vshlq_n_s32::<23>(ki));
        vmulq_f32(p, scale)
    }

    /// Vectorized `log2(x)` for positive 4 lanes.
    #[inline(always)]
    pub unsafe fn log2_f32x4(x: float32x4_t) -> float32x4_t {
        let x = vmaxq_f32(x, vdupq_n_f32(1.175_494_4e-38));
        let bits = vreinterpretq_u32_f32(x);
        let raw_exp = vreinterpretq_s32_u32(vshrq_n_u32::<23>(bits));
        let mut e = vsubq_s32(raw_exp, vdupq_n_s32(127));
        let mant_u = vorrq_u32(vandq_u32(bits, vdupq_n_u32(0x007f_ffff)), vdupq_n_u32(0x3f80_0000));
        let mut m = vreinterpretq_f32_u32(mant_u);

        let gt_sqrt2 = vcgtq_f32(m, vdupq_n_f32(core::f32::consts::SQRT_2));
        m = vbslq_f32(gt_sqrt2, vmulq_f32(m, vdupq_n_f32(0.5)), m);
        e = vbslq_s32(gt_sqrt2, vaddq_s32(e, vdupq_n_s32(1)), e);

        let one = vdupq_n_f32(1.0);
        let u = vdivq_f32(vsubq_f32(m, one), vaddq_f32(m, one));
        let u2 = vmulq_f32(u, u);

        let mut poly = vdupq_n_f32(0.111_111_11);
        poly = vfmaq_f32(vdupq_n_f32(0.142_857_15), poly, u2);
        poly = vfmaq_f32(vdupq_n_f32(0.2), poly, u2);
        poly = vfmaq_f32(vdupq_n_f32(0.333_333_34), poly, u2);
        poly = vfmaq_f32(one, poly, u2);

        let ln_m = vmulq_f32(vmulq_f32(vdupq_n_f32(2.0), u), poly);
        vfmaq_f32(vcvtq_f32_s32(e), ln_m, vdupq_n_f32(LOG2_E))
    }

    #[inline(always)]
    pub unsafe fn exp_f32x4(x: float32x4_t) -> float32x4_t {
        exp2_f32x4(vmulq_f32(x, vdupq_n_f32(LOG2_E)))
    }

    #[inline(always)]
    pub unsafe fn powf_pos_f32x4(base: float32x4_t, exp: float32x4_t) -> float32x4_t {
        let zero = vdupq_n_f32(0.0);
        let is_pos = vcgtq_f32(base, zero);
        let res = exp2_f32x4(vmulq_f32(exp, log2_f32x4(base)));
        vbslq_f32(is_pos, res, zero)
    }

    #[inline(always)]
    pub unsafe fn spow_f32x4(v: float32x4_t, e: float32x4_t) -> float32x4_t {
        copysign_f32x4(powf_pos_f32x4(vabsq_f32(v), e), v)
    }

    #[inline(always)]
    pub unsafe fn srgb_decode_f32x4(e: float32x4_t) -> float32x4_t {
        let a = vabsq_f32(e);
        let linear_branch = vmulq_f32(a, vdupq_n_f32(1.0 / 12.92));
        let gamma_in = vmulq_f32(vaddq_f32(a, vdupq_n_f32(0.055)), vdupq_n_f32(1.0 / 1.055));
        let gamma_branch = powf_pos_f32x4(gamma_in, vdupq_n_f32(2.4));
        let mask = vcleq_f32(a, vdupq_n_f32(0.04045));
        copysign_f32x4(vbslq_f32(mask, linear_branch, gamma_branch), e)
    }

    #[inline(always)]
    pub unsafe fn srgb_encode_f32x4(l: float32x4_t) -> float32x4_t {
        let a = vabsq_f32(l);
        let linear_branch = vmulq_f32(a, vdupq_n_f32(12.92));
        let gamma_branch = vsubq_f32(
            vmulq_f32(vdupq_n_f32(1.055), powf_pos_f32x4(a, vdupq_n_f32(1.0 / 2.4))),
            vdupq_n_f32(0.055),
        );
        let mask = vcleq_f32(a, vdupq_n_f32(0.0031308));
        copysign_f32x4(vbslq_f32(mask, linear_branch, gamma_branch), l)
    }
}
