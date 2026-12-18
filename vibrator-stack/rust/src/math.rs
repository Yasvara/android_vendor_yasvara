// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` fast deterministic math primitives (zero `libm` dependency).
//!
//! Designed for 24 kHz s8 haptic DSP where 8-bit quantization noise is ~0.004
//! (1/254), while these approximations achieve < 2e-6 error for `sin` and
//! < 1e-5 relative error for `exp(-x)`.

pub const PI: f32 = core::f32::consts::PI;
pub const TAU: f32 = core::f32::consts::TAU;
pub const FRAC_PI_2: f32 = core::f32::consts::FRAC_PI_2;
pub const INV_TAU: f32 = 1.0 / TAU;

/// Wraps angle in radians into `[0, TAU)`.
#[inline(always)]
pub fn wrap_tau(x: f32) -> f32 {
    if !x.is_finite() {
        return 0.0;
    }
    let k = floor_f32(x * INV_TAU);
    let r = x - k * TAU;
    if r < 0.0 {
        r + TAU
    } else if r >= TAU {
        r - TAU
    } else {
        r
    }
}

/// Fast `#![no_std]` `floor(x)` for finite floats within `i64` range.
#[inline(always)]
pub fn floor_f32(x: f32) -> f32 {
    let i = x as i64;
    let f = i as f32;
    if x < f {
        f - 1.0
    } else {
        f
    }
}

/// Fast `#![no_std]` `round(x)` (half away from zero).
#[inline(always)]
pub fn round_f32(x: f32) -> f32 {
    if x >= 0.0 {
        floor_f32(x + 0.5)
    } else {
        -floor_f32(-x + 0.5)
    }
}

/// Fast `#![no_std]` `sin(x)` using range reduction to `[-pi/2, pi/2]` and a
/// degree-7 minimax odd polynomial (max abs error < 2.1e-6).
#[inline(always)]
pub fn sin_f32(x: f32) -> f32 {
    let mut r = wrap_tau(x);
    if r > PI {
        r -= TAU;
    }
    // Fold into [-pi/2, pi/2] using sin(pi - r) = sin(r)
    if r > FRAC_PI_2 {
        r = PI - r;
    } else if r < -FRAC_PI_2 {
        r = -PI - r;
    }
    let x2 = r * r;
    // Degree-9 minimax odd polynomial for sin(x) on [-pi/2, pi/2] (max abs error < 2e-6)
    let p = 2.752_556_2e-6_f32;
    let p = p * x2 - 0.000_198_408_74_f32;
    let p = p * x2 + 0.008_333_331_f32;
    let p = p * x2 - 0.166_666_67_f32;
    r + r * x2 * p
}

/// Fast `#![no_std]` `exp(x)` for `x <= 0.0` (decay envelopes and coil cooling).
/// Uses range reduction `exp(x) = 2^k * exp(r)` with `r in [-ln2/2, ln2/2]`
/// and a degree-5 Taylor polynomial. Returns `0.0` for `x < -87.0`.
#[inline(always)]
pub fn exp_neg_f32(x: f32) -> f32 {
    if !x.is_finite() || x <= -87.0 {
        return 0.0;
    }
    if x >= 0.0 {
        return 1.0;
    }
    const LN2: f32 = core::f32::consts::LN_2;
    const INV_LN2: f32 = core::f32::consts::LOG2_E;

    let k = round_f32(x * INV_LN2) as i32;
    let r = x - (k as f32) * LN2;

    // 1 + r + r^2/2 + r^3/6 + r^4/24 + r^5/120
    let poly = 1.0
        + r * (1.0
            + r * (0.5
                + r * (0.166_666_67_f32
                    + r * (0.041_666_668_f32 + r * 0.008_333_334_f32))));

    // Multiply by 2^k via IEEE-754 exponent bias
    let exp_bits = (k + 127).clamp(1, 254) as u32;
    let pow2 = f32::from_bits(exp_bits << 23);
    poly * pow2
}

/// Clamps `x` to `[lo, hi]`, treating NaN as `lo`.
#[inline(always)]
pub fn clamp_f32(x: f32, lo: f32, hi: f32) -> f32 {
    if !x.is_finite() || x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}
