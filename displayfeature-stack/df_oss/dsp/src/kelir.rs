// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Kelir colour-band pipeline and 17x17x17 (4,913-entry) 3D LUT baker for
//! Qualcomm `drm_msm_3d_gamut`.
//!
//! Faithful `#![no_std]` port of `frameworks/libs/framefx/kelir/rust/src/colour.rs`
//! with precomputed per-step invariants and ARM64 NEON 4-wide SIMD acceleration
//! (plus bit-compatible scalar fallback for x86_64 host tests).

use core::f32::consts::PI;

use crate::math::{
    clamp01, exp2_f32, exp_f32, round_f32, sin_cos_f32, spow_f32, sqrt_f32, srgb_decode_f32,
    srgb_encode_f32,
};
use crate::types::{
    kelir_p as p, DfKelirParams, DfKelirStep, DF_KELIR_KIND_BLACK_WHITE,
    DF_KELIR_KIND_BRIGHTNESS_CONTRAST, DF_KELIR_KIND_COLOR, DF_KELIR_KIND_COLORBLIND,
    DF_KELIR_KIND_LEVELS, DF_KELIR_KIND_NIGHT_MODE, DF_KELIR_KIND_SEPIA, DF_KELIR_LUT_EDGE,
    DF_KELIR_LUT_ENTRIES, DF_KELIR_MAX_STEPS, DF_KELIR_PRIMARIES_P3,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct Rgb {
    pub r: f32,
    pub g: f32,
    pub b: f32,
}

const LUMA_SRGB: [f32; 3] = [0.2126, 0.7152, 0.0722];
const LUMA_P3: [f32; 3] = [0.228_974_6, 0.691_738_5, 0.079_286_9];

// Linear Display P3 <-> linear sRGB (both D65).
const P3_TO_SRGB: [f32; 9] = [
    1.224_940_1,
    -0.224_940_4,
    0.0,
    -0.042_056_9,
    1.042_057_1,
    0.0,
    -0.019_637_6,
    -0.078_636_1,
    1.098_273_5,
];
const SRGB_TO_P3: [f32; 9] = [
    0.822_462_1,
    0.177_538,
    0.0,
    0.033_194_1,
    0.966_805_8,
    0.0,
    0.017_082_7,
    0.072_397_4,
    0.910_519_9,
];

// Machado, Oliveira and Fernandes 2009, severity 1.0, linear sRGB.
const SIMULATE: [[f32; 9]; 3] = [
    [
        0.152_286, 1.052_583, -0.204_868, 0.114_503, 0.786_281, 0.099_216, -0.003_882, -0.048_116,
        1.051_998,
    ],
    [
        0.367_322, 0.860_646, -0.227_968, 0.280_085, 0.672_501, 0.047_413, -0.011_820, 0.042_940,
        0.968_881,
    ],
    [
        1.255_528, -0.076_749, -0.178_779, -0.078_411, 0.930_809, 0.147_602, 0.004_733, 0.691_367,
        0.303_900,
    ],
];

// Daltonization shift matrices (Fidaner, Lin and Ozguven).
const SHIFT_RED_GREEN: [f32; 9] = [0.0, 0.0, 0.0, 0.7, 1.0, 0.0, 0.7, 0.0, 1.0];
const SHIFT_BLUE_YELLOW: [f32; 9] = [1.0, 0.0, 0.7, 0.0, 1.0, 0.7, 0.0, 0.0, 0.0];

// Warm white near 2850 K against D65, linear.
const NIGHT_WHITE: Rgb = Rgb {
    r: 1.0,
    g: 0.70,
    b: 0.42,
};

// Sepia duotone: brown in shadows, cream at white.
const SEPIA_SHADOW: Rgb = Rgb {
    r: 1.0,
    g: 0.78,
    b: 0.55,
};
const SEPIA_LIGHT: Rgb = Rgb {
    r: 1.0,
    g: 0.95,
    b: 0.85,
};

#[inline(always)]
pub fn luma_weights(primaries: u8) -> &'static [f32; 3] {
    if primaries == DF_KELIR_PRIMARIES_P3 {
        &LUMA_P3
    } else {
        &LUMA_SRGB
    }
}

#[inline(always)]
fn dot(a: Rgb, w: &[f32; 3]) -> f32 {
    a.r * w[0] + a.g * w[1] + a.b * w[2]
}

#[inline(always)]
fn mul_mat3(m: &[f32; 9], v: Rgb) -> Rgb {
    Rgb {
        r: m[0] * v.r + m[1] * v.g + m[2] * v.b,
        g: m[3] * v.r + m[4] * v.g + m[5] * v.b,
        b: m[6] * v.r + m[7] * v.g + m[8] * v.b,
    }
}

#[inline(always)]
fn mat3_mul(a: &[f32; 9], b: &[f32; 9]) -> [f32; 9] {
    let mut out = [0.0f32; 9];
    for r in 0..3 {
        for c in 0..3 {
            out[r * 3 + c] =
                a[r * 3] * b[c] + a[r * 3 + 1] * b[3 + c] + a[r * 3 + 2] * b[6 + c];
        }
    }
    out
}

#[inline(always)]
fn mix_rgb(a: Rgb, b: Rgb, t: f32) -> Rgb {
    Rgb {
        r: a.r + (b.r - a.r) * t,
        g: a.g + (b.g - a.g) * t,
        b: a.b + (b.b - a.b) * t,
    }
}

#[inline(always)]
fn decode_rgb(x: Rgb) -> Rgb {
    Rgb {
        r: srgb_decode_f32(x.r),
        g: srgb_decode_f32(x.g),
        b: srgb_decode_f32(x.b),
    }
}

#[inline(always)]
fn encode_rgb(x: Rgb) -> Rgb {
    Rgb {
        r: srgb_encode_f32(x.r),
        g: srgb_encode_f32(x.g),
        b: srgb_encode_f32(x.b),
    }
}

#[inline(always)]
fn from_hue(degrees: f32) -> Rgb {
    let h = degrees / 60.0;
    let channel = |n: f32| {
        let mut k = (n + h) % 6.0;
        if k < 0.0 {
            k += 6.0;
        }
        clamp01(1.0 - 0.0f32.max(k.min(4.0 - k).min(1.0)))
    };
    Rgb {
        r: channel(5.0),
        g: channel(3.0),
        b: channel(1.0),
    }
}

#[inline(always)]
fn hue_turns(c: Rgb) -> f32 {
    let mx = c.r.max(c.g).max(c.b);
    let mn = c.r.min(c.g).min(c.b);
    let d = mx - mn;
    if d <= 0.0 {
        return 0.0;
    }
    let mut h = if mx == c.r {
        (c.g - c.b) / d
    } else if mx == c.g {
        2.0 + (c.b - c.r) / d
    } else {
        4.0 + (c.r - c.g) / d
    };
    h /= 6.0;
    if h < 0.0 { h + 1.0 } else { h }
}

/// Precomputed per-step invariants so transcendental constants are evaluated once per bake.
#[derive(Clone, Copy)]
enum CompiledStep {
    BrightnessContrast {
        intensity: f32,
        has_exposure: bool,
        exposure_scale: f32,
        has_gamma: bool,
        inv_gamma: f32,
        contrast_scale: f32,
        shadows: f32,
        highlights: f32,
        has_tone: bool,
    },
    Color {
        intensity: f32,
        has_wb: bool,
        wb_gain: Rgb,
        has_hue: bool,
        hue_cos: f32,
        hue_sn: f32,
        hue_one_m_c_third: f32,
        vibrance: f32,
        saturation: f32,
        tint_intensity: f32,
        tint_chroma: Rgb,
    },
    Levels {
        intensity: f32,
        black: f32,
        range: f32,
        inv_midtones: f32,
        brightness: f32,
    },
    BlackWhite {
        intensity: f32,
    },
    Sepia {
        intensity: f32,
    },
    NightMode {
        intensity: f32,
        // Precomposed linear matrix: from_srgb * diag(NIGHT_WHITE) * to_srgb.
        lin_mat: [f32; 9],
        is_diag: bool,
    },
    Colorblind {
        intensity: f32,
        // Precomposed linear matrix: from_srgb * (I + SHIFT * (I - SIM)) * to_srgb.
        lin_mat: [f32; 9],
    },
}

fn compile_step(s: &DfKelirStep, primaries: u8) -> Option<CompiledStep> {
    if !s.intensity.is_finite() || s.intensity <= 0.0 {
        return None;
    }
    let intensity = s.intensity.clamp(0.0, 1.0);
    let w = luma_weights(primaries);

    match s.kind {
        DF_KELIR_KIND_BRIGHTNESS_CONTRAST => {
            let exposure = s.v[p::EXPOSURE];
            let contrast = s.v[p::CONTRAST];
            let highlights = s.v[p::HIGHLIGHTS];
            let shadows = s.v[p::SHADOWS];
            let gamma = if s.v[p::GAMMA] <= 0.0 || !s.v[p::GAMMA].is_finite() {
                1.0
            } else {
                s.v[p::GAMMA]
            };
            if exposure == 0.0
                && contrast == 0.0
                && highlights == 0.0
                && shadows == 0.0
                && gamma == 1.0
            {
                return None;
            }
            Some(CompiledStep::BrightnessContrast {
                intensity,
                has_exposure: exposure != 0.0,
                exposure_scale: exp2_f32(exposure),
                has_gamma: (gamma - 1.0).abs() > 1e-6,
                inv_gamma: 1.0 / gamma,
                contrast_scale: exp2_f32(contrast),
                shadows,
                highlights,
                has_tone: shadows != 0.0 || highlights != 0.0,
            })
        }
        DF_KELIR_KIND_COLOR => {
            let t = s.v[p::TEMPERATURE];
            let tint = s.v[p::TINT];
            let h = s.v[p::HUE];
            let saturation = s.v[p::SATURATION];
            let vibrance = s.v[p::VIBRANCE];
            let tint_colour = s.v[p::TINT_COLOUR];
            let tint_intensity = s.v[p::TINT_INTENSITY];
            if t == 0.0
                && tint == 0.0
                && h == 0.0
                && saturation == 0.0
                && vibrance == 0.0
                && tint_intensity == 0.0
            {
                return None;
            }
            let has_wb = t != 0.0 || tint != 0.0;
            let wb_gain = if has_wb {
                let g = Rgb {
                    r: exp2_f32(0.35 * t),
                    g: exp2_f32(-0.25 * tint),
                    b: exp2_f32(-0.35 * t),
                };
                let inv_l = 1.0 / dot(g, w).max(1e-6);
                Rgb {
                    r: g.r * inv_l,
                    g: g.g * inv_l,
                    b: g.b * inv_l,
                }
            } else {
                Rgb {
                    r: 1.0,
                    g: 1.0,
                    b: 1.0,
                }
            };
            let has_hue = h != 0.0;
            let (hue_cos, hue_sn, hue_one_m_c_third) = if has_hue {
                let a = h * PI / 180.0;
                let (sin_a, cos_a) = sin_cos_f32(a);
                let k = 1.0 / sqrt_f32(3.0);
                (cos_a, sin_a * k, (1.0 - cos_a) / 3.0)
            } else {
                (1.0, 0.0, 0.0)
            };
            let tint_chroma = if tint_intensity != 0.0 {
                let tone = from_hue(tint_colour);
                let l = dot(tone, w);
                Rgb {
                    r: tone.r - l,
                    g: tone.g - l,
                    b: tone.b - l,
                }
            } else {
                Rgb::default()
            };
            Some(CompiledStep::Color {
                intensity,
                has_wb,
                wb_gain,
                has_hue,
                hue_cos,
                hue_sn,
                hue_one_m_c_third,
                vibrance,
                saturation,
                tint_intensity,
                tint_chroma,
            })
        }
        DF_KELIR_KIND_LEVELS => {
            let white = if s.v[p::WHITE] == 0.0 && s.v[p::MIDTONES] == 0.0 {
                1.0
            } else {
                s.v[p::WHITE]
            };
            let black = s.v[p::BLACK].min(white - 1.0 / 255.0);
            let midtones = if s.v[p::MIDTONES] <= 0.0 || !s.v[p::MIDTONES].is_finite() {
                1.0
            } else {
                s.v[p::MIDTONES]
            };
            let brightness = s.v[p::BRIGHTNESS];
            if black == 0.0 && white == 1.0 && midtones == 1.0 && brightness == 0.0 {
                return None;
            }
            Some(CompiledStep::Levels {
                intensity,
                black,
                range: 1.0 / (white - black),
                inv_midtones: 1.0 / midtones,
                brightness,
            })
        }
        DF_KELIR_KIND_BLACK_WHITE => Some(CompiledStep::BlackWhite { intensity }),
        DF_KELIR_KIND_SEPIA => Some(CompiledStep::Sepia { intensity }),
        DF_KELIR_KIND_NIGHT_MODE => {
            let diag = [
                NIGHT_WHITE.r,
                0.0,
                0.0,
                0.0,
                NIGHT_WHITE.g,
                0.0,
                0.0,
                0.0,
                NIGHT_WHITE.b,
            ];
            let lin_mat = if primaries == DF_KELIR_PRIMARIES_P3 {
                mat3_mul(&SRGB_TO_P3, &mat3_mul(&diag, &P3_TO_SRGB))
            } else {
                diag
            };
            Some(CompiledStep::NightMode {
                intensity,
                lin_mat,
                is_diag: primaries != DF_KELIR_PRIMARIES_P3,
            })
        }
        DF_KELIR_KIND_COLORBLIND => {
            let kind = (s.v[p::TYPE] as i32).clamp(0, 2);
            let sim = &SIMULATE[kind as usize];
            let shift = if kind == p::TRITAN {
                &SHIFT_BLUE_YELLOW
            } else {
                &SHIFT_RED_GREEN
            };
            // M_srgb = I + shift * (I - sim)
            let mut err_mat = [0.0f32; 9];
            for i in 0..9 {
                let id = if i % 4 == 0 { 1.0 } else { 0.0 };
                err_mat[i] = id - sim[i];
            }
            let shifted = mat3_mul(shift, &err_mat);
            let mut m_srgb = [0.0f32; 9];
            for i in 0..9 {
                let id = if i % 4 == 0 { 1.0 } else { 0.0 };
                m_srgb[i] = id + shifted[i];
            }
            let lin_mat = if primaries == DF_KELIR_PRIMARIES_P3 {
                mat3_mul(&SRGB_TO_P3, &mat3_mul(&m_srgb, &P3_TO_SRGB))
            } else {
                m_srgb
            };
            Some(CompiledStep::Colorblind { intensity, lin_mat })
        }
        _ => None,
    }
}

/// Evaluates one compiled step on a single RGB triplet (exact scalar path).
#[inline]
fn eval_step_scalar(step: &CompiledStep, x_in: Rgb, w: &[f32; 3]) -> Rgb {
    let (y, intensity) = match *step {
        CompiledStep::BrightnessContrast {
            intensity,
            has_exposure,
            exposure_scale,
            has_gamma,
            inv_gamma,
            contrast_scale,
            shadows,
            highlights,
            has_tone,
        } => {
            let mut x = x_in;
            if has_exposure {
                let lin = decode_rgb(x);
                x = encode_rgb(Rgb {
                    r: lin.r * exposure_scale,
                    g: lin.g * exposure_scale,
                    b: lin.b * exposure_scale,
                });
            }
            if has_gamma {
                x = Rgb {
                    r: spow_f32(x.r, inv_gamma),
                    g: spow_f32(x.g, inv_gamma),
                    b: spow_f32(x.b, inv_gamma),
                };
            }
            x = Rgb {
                r: 0.5 + (x.r - 0.5) * contrast_scale,
                g: 0.5 + (x.g - 0.5) * contrast_scale,
                b: 0.5 + (x.b - 0.5) * contrast_scale,
            };
            if has_tone {
                let l = dot(x, w);
                let sh = if l < 0.0 {
                    l
                } else if l > 1.0 {
                    0.0
                } else {
                    l * (1.0 - l) * (1.0 - l)
                };
                let hi = if l < 0.0 {
                    0.0
                } else if l > 1.0 {
                    1.0 - l
                } else {
                    l * l * (1.0 - l)
                };
                let delta = 0.8 * (shadows * sh + highlights * hi);
                x = Rgb {
                    r: x.r + delta,
                    g: x.g + delta,
                    b: x.b + delta,
                };
            }
            (x, intensity)
        }
        CompiledStep::Color {
            intensity,
            has_wb,
            wb_gain,
            has_hue,
            hue_cos,
            hue_sn,
            hue_one_m_c_third,
            vibrance,
            saturation,
            tint_intensity,
            tint_chroma,
        } => {
            let mut x = x_in;
            if has_wb {
                let lin = decode_rgb(x);
                x = encode_rgb(Rgb {
                    r: lin.r * wb_gain.r,
                    g: lin.g * wb_gain.g,
                    b: lin.b * wb_gain.b,
                });
            }
            if has_hue {
                let along = (x.r + x.g + x.b) * hue_one_m_c_third;
                x = Rgb {
                    r: x.r * hue_cos + (x.b - x.g) * hue_sn + along,
                    g: x.g * hue_cos + (x.r - x.b) * hue_sn + along,
                    b: x.b * hue_cos + (x.g - x.r) * hue_sn + along,
                };
            }
            if vibrance != 0.0 {
                let c = Rgb {
                    r: clamp01(x.r),
                    g: clamp01(x.g),
                    b: clamp01(x.b),
                };
                let sat = c.r.max(c.g).max(c.b) - c.r.min(c.g).min(c.b);
                let d = (hue_turns(c) - 0.075).abs();
                let dm = d.min(1.0 - d) / 0.07;
                let skin = exp_f32(-(dm * dm));
                let k = 1.0 + vibrance * 4.0 * sat * (1.0 - sat) * (1.0 - 0.7 * skin);
                let l = dot(x, w);
                x = Rgb {
                    r: l + (x.r - l) * k,
                    g: l + (x.g - l) * k,
                    b: l + (x.b - l) * k,
                };
            }
            if saturation != 0.0 {
                let l = dot(x, w);
                let k = 1.0 + saturation;
                x = Rgb {
                    r: l + (x.r - l) * k,
                    g: l + (x.g - l) * k,
                    b: l + (x.b - l) * k,
                };
            }
            if tint_intensity != 0.0 {
                let l = dot(x, w);
                let s = 0.0f32.max(l.min(1.0 - l));
                let target = Rgb {
                    r: l + tint_chroma.r * s,
                    g: l + tint_chroma.g * s,
                    b: l + tint_chroma.b * s,
                };
                x = mix_rgb(x, target, tint_intensity);
            }
            (x, intensity)
        }
        CompiledStep::Levels {
            intensity,
            black,
            range,
            inv_midtones,
            brightness,
        } => {
            let y = Rgb {
                r: spow_f32((x_in.r - black) * range, inv_midtones) + brightness,
                g: spow_f32((x_in.g - black) * range, inv_midtones) + brightness,
                b: spow_f32((x_in.b - black) * range, inv_midtones) + brightness,
            };
            (y, intensity)
        }
        CompiledStep::BlackWhite { intensity } => {
            let y = srgb_encode_f32(dot(decode_rgb(x_in), w));
            (Rgb { r: y, g: y, b: y }, intensity)
        }
        CompiledStep::Sepia { intensity } => {
            let y = srgb_encode_f32(dot(decode_rgb(x_in), w));
            let tint = mix_rgb(SEPIA_SHADOW, SEPIA_LIGHT, clamp01(y));
            (
                Rgb {
                    r: tint.r * y,
                    g: tint.g * y,
                    b: tint.b * y,
                },
                intensity,
            )
        }
        CompiledStep::NightMode {
            intensity,
            lin_mat,
            is_diag,
        } => {
            let lin = decode_rgb(x_in);
            let out_lin = if is_diag {
                Rgb {
                    r: lin.r * NIGHT_WHITE.r,
                    g: lin.g * NIGHT_WHITE.g,
                    b: lin.b * NIGHT_WHITE.b,
                }
            } else {
                mul_mat3(&lin_mat, lin)
            };
            (encode_rgb(out_lin), intensity)
        }
        CompiledStep::Colorblind { intensity, lin_mat } => {
            let lin = decode_rgb(x_in);
            (encode_rgb(mul_mat3(&lin_mat, lin)), intensity)
        }
    };
    if intensity >= 1.0 {
        y
    } else {
        mix_rgb(x_in, y, intensity)
    }
}

/// Evaluates a full Kelir step list on one scalar RGB value (also used for parity tests).
pub fn evaluate_kelir_scalar(params: &DfKelirParams, x: Rgb) -> Rgb {
    if params.bypass != 0 || params.step_count == 0 {
        return x;
    }
    let count = (params.step_count as usize).min(DF_KELIR_MAX_STEPS);
    let w = luma_weights(params.primaries);
    let mut cur = x;
    for s in &params.steps[..count] {
        if let Some(cs) = compile_step(s, params.primaries) {
            cur = eval_step_scalar(&cs, cur, w);
        }
    }
    cur
}

// ============================================================================
// ARM64 NEON 4-wide Kelir Pipeline
// ============================================================================

#[cfg(target_arch = "aarch64")]
mod neon_kelir {
    use core::arch::aarch64::*;

    use super::{CompiledStep, NIGHT_WHITE, SEPIA_LIGHT, SEPIA_SHADOW};
    use crate::math::neon::{
        clamp01_f32x4, exp_f32x4, spow_f32x4, srgb_decode_f32x4, srgb_encode_f32x4,
    };

    #[derive(Clone, Copy)]
    pub struct Rgb4 {
        pub r: float32x4_t,
        pub g: float32x4_t,
        pub b: float32x4_t,
    }

    #[inline(always)]
    unsafe fn dot4(x: Rgb4, w: &[f32; 3]) -> float32x4_t {
        let acc = vmulq_f32(x.r, vdupq_n_f32(w[0]));
        let acc = vfmaq_f32(acc, x.g, vdupq_n_f32(w[1]));
        vfmaq_f32(acc, x.b, vdupq_n_f32(w[2]))
    }

    #[inline(always)]
    unsafe fn mul_mat3_4(m: &[f32; 9], v: Rgb4) -> Rgb4 {
        let r = vfmaq_f32(
            vfmaq_f32(vmulq_f32(v.r, vdupq_n_f32(m[0])), v.g, vdupq_n_f32(m[1])),
            v.b,
            vdupq_n_f32(m[2]),
        );
        let g = vfmaq_f32(
            vfmaq_f32(vmulq_f32(v.r, vdupq_n_f32(m[3])), v.g, vdupq_n_f32(m[4])),
            v.b,
            vdupq_n_f32(m[5]),
        );
        let b = vfmaq_f32(
            vfmaq_f32(vmulq_f32(v.r, vdupq_n_f32(m[6])), v.g, vdupq_n_f32(m[7])),
            v.b,
            vdupq_n_f32(m[8]),
        );
        Rgb4 { r, g, b }
    }

    #[inline(always)]
    unsafe fn mix4(a: Rgb4, b: Rgb4, t: float32x4_t) -> Rgb4 {
        Rgb4 {
            r: vfmaq_f32(a.r, vsubq_f32(b.r, a.r), t),
            g: vfmaq_f32(a.g, vsubq_f32(b.g, a.g), t),
            b: vfmaq_f32(a.b, vsubq_f32(b.b, a.b), t),
        }
    }

    #[inline(always)]
    unsafe fn decode4(x: Rgb4) -> Rgb4 {
        Rgb4 {
            r: srgb_decode_f32x4(x.r),
            g: srgb_decode_f32x4(x.g),
            b: srgb_decode_f32x4(x.b),
        }
    }

    #[inline(always)]
    unsafe fn encode4(x: Rgb4) -> Rgb4 {
        Rgb4 {
            r: srgb_encode_f32x4(x.r),
            g: srgb_encode_f32x4(x.g),
            b: srgb_encode_f32x4(x.b),
        }
    }

    #[inline(always)]
    unsafe fn hue_turns4(c: Rgb4) -> float32x4_t {
        let mx = vmaxq_f32(vmaxq_f32(c.r, c.g), c.b);
        let mn = vminq_f32(vminq_f32(c.r, c.g), c.b);
        let d = vsubq_f32(mx, mn);
        let zero = vdupq_n_f32(0.0);
        let one = vdupq_n_f32(1.0);
        let d_safe = vmaxq_f32(d, vdupq_n_f32(1e-7));
        let inv_d = vdivq_f32(one, d_safe);

        let hr = vmulq_f32(vsubq_f32(c.g, c.b), inv_d);
        let hg = vfmaq_f32(vdupq_n_f32(2.0), vsubq_f32(c.b, c.r), inv_d);
        let hb = vfmaq_f32(vdupq_n_f32(4.0), vsubq_f32(c.r, c.g), inv_d);

        let is_r = vceqq_f32(mx, c.r);
        let is_g = vceqq_f32(mx, c.g);
        let mut h = vbslq_f32(is_r, hr, vbslq_f32(is_g, hg, hb));
        h = vmulq_f32(h, vdupq_n_f32(1.0 / 6.0));
        let neg = vcltq_f32(h, zero);
        h = vbslq_f32(neg, vaddq_f32(h, one), h);
        let has_chroma = vcgtq_f32(d, zero);
        vbslq_f32(has_chroma, h, zero)
    }

    #[inline]
    pub unsafe fn eval_step_neon(step: &CompiledStep, x_in: Rgb4, w: &[f32; 3]) -> Rgb4 {
        let (y, intensity) = match *step {
            CompiledStep::BrightnessContrast {
                intensity,
                has_exposure,
                exposure_scale,
                has_gamma,
                inv_gamma,
                contrast_scale,
                shadows,
                highlights,
                has_tone,
            } => {
                let mut x = x_in;
                if has_exposure {
                    let lin = decode4(x);
                    let es = vdupq_n_f32(exposure_scale);
                    x = encode4(Rgb4 {
                        r: vmulq_f32(lin.r, es),
                        g: vmulq_f32(lin.g, es),
                        b: vmulq_f32(lin.b, es),
                    });
                }
                if has_gamma {
                    let ig = vdupq_n_f32(inv_gamma);
                    x = Rgb4 {
                        r: spow_f32x4(x.r, ig),
                        g: spow_f32x4(x.g, ig),
                        b: spow_f32x4(x.b, ig),
                    };
                }
                let half = vdupq_n_f32(0.5);
                let cs = vdupq_n_f32(contrast_scale);
                x = Rgb4 {
                    r: vfmaq_f32(half, vsubq_f32(x.r, half), cs),
                    g: vfmaq_f32(half, vsubq_f32(x.g, half), cs),
                    b: vfmaq_f32(half, vsubq_f32(x.b, half), cs),
                };
                if has_tone {
                    let l = dot4(x, w);
                    let zero = vdupq_n_f32(0.0);
                    let one = vdupq_n_f32(1.0);
                    let one_m_l = vsubq_f32(one, l);
                    let lt0 = vcltq_f32(l, zero);
                    let gt1 = vcgtq_f32(l, one);

                    let sh_mid = vmulq_f32(vmulq_f32(l, one_m_l), one_m_l);
                    let sh = vbslq_f32(lt0, l, vbslq_f32(gt1, zero, sh_mid));

                    let hi_mid = vmulq_f32(vmulq_f32(l, l), one_m_l);
                    let hi = vbslq_f32(lt0, zero, vbslq_f32(gt1, one_m_l, hi_mid));

                    let delta = vmulq_f32(
                        vdupq_n_f32(0.8),
                        vfmaq_f32(vmulq_f32(vdupq_n_f32(shadows), sh), vdupq_n_f32(highlights), hi),
                    );
                    x = Rgb4 {
                        r: vaddq_f32(x.r, delta),
                        g: vaddq_f32(x.g, delta),
                        b: vaddq_f32(x.b, delta),
                    };
                }
                (x, intensity)
            }
            CompiledStep::Color {
                intensity,
                has_wb,
                wb_gain,
                has_hue,
                hue_cos,
                hue_sn,
                hue_one_m_c_third,
                vibrance,
                saturation,
                tint_intensity,
                tint_chroma,
            } => {
                let mut x = x_in;
                if has_wb {
                    let lin = decode4(x);
                    x = encode4(Rgb4 {
                        r: vmulq_f32(lin.r, vdupq_n_f32(wb_gain.r)),
                        g: vmulq_f32(lin.g, vdupq_n_f32(wb_gain.g)),
                        b: vmulq_f32(lin.b, vdupq_n_f32(wb_gain.b)),
                    });
                }
                if has_hue {
                    let c = vdupq_n_f32(hue_cos);
                    let sn = vdupq_n_f32(hue_sn);
                    let along = vmulq_f32(
                        vaddq_f32(vaddq_f32(x.r, x.g), x.b),
                        vdupq_n_f32(hue_one_m_c_third),
                    );
                    x = Rgb4 {
                        r: vfmaq_f32(vfmaq_f32(along, x.r, c), vsubq_f32(x.b, x.g), sn),
                        g: vfmaq_f32(vfmaq_f32(along, x.g, c), vsubq_f32(x.r, x.b), sn),
                        b: vfmaq_f32(vfmaq_f32(along, x.b, c), vsubq_f32(x.g, x.r), sn),
                    };
                }
                if vibrance != 0.0 {
                    let c = Rgb4 {
                        r: clamp01_f32x4(x.r),
                        g: clamp01_f32x4(x.g),
                        b: clamp01_f32x4(x.b),
                    };
                    let mx = vmaxq_f32(vmaxq_f32(c.r, c.g), c.b);
                    let mn = vminq_f32(vminq_f32(c.r, c.g), c.b);
                    let sat = vsubq_f32(mx, mn);
                    let one = vdupq_n_f32(1.0);
                    let d = vabsq_f32(vsubq_f32(hue_turns4(c), vdupq_n_f32(0.075)));
                    let dm = vmulq_f32(vminq_f32(d, vsubq_f32(one, d)), vdupq_n_f32(1.0 / 0.07));
                    let skin = exp_f32x4(vnegq_f32(vmulq_f32(dm, dm)));
                    let s_term = vmulq_f32(sat, vsubq_f32(one, sat));
                    let skin_term = vsubq_f32(one, vmulq_f32(vdupq_n_f32(0.7), skin));
                    let k = vfmaq_f32(
                        one,
                        vmulq_f32(vdupq_n_f32(vibrance * 4.0), s_term),
                        skin_term,
                    );
                    let l = dot4(x, w);
                    x = Rgb4 {
                        r: vfmaq_f32(l, vsubq_f32(x.r, l), k),
                        g: vfmaq_f32(l, vsubq_f32(x.g, l), k),
                        b: vfmaq_f32(l, vsubq_f32(x.b, l), k),
                    };
                }
                if saturation != 0.0 {
                    let l = dot4(x, w);
                    let k = vdupq_n_f32(1.0 + saturation);
                    x = Rgb4 {
                        r: vfmaq_f32(l, vsubq_f32(x.r, l), k),
                        g: vfmaq_f32(l, vsubq_f32(x.g, l), k),
                        b: vfmaq_f32(l, vsubq_f32(x.b, l), k),
                    };
                }
                if tint_intensity != 0.0 {
                    let l = dot4(x, w);
                    let s = vmaxq_f32(vdupq_n_f32(0.0), vminq_f32(l, vsubq_f32(vdupq_n_f32(1.0), l)));
                    let target = Rgb4 {
                        r: vfmaq_f32(l, vdupq_n_f32(tint_chroma.r), s),
                        g: vfmaq_f32(l, vdupq_n_f32(tint_chroma.g), s),
                        b: vfmaq_f32(l, vdupq_n_f32(tint_chroma.b), s),
                    };
                    x = mix4(x, target, vdupq_n_f32(tint_intensity));
                }
                (x, intensity)
            }
            CompiledStep::Levels {
                intensity,
                black,
                range,
                inv_midtones,
                brightness,
            } => {
                let vb = vdupq_n_f32(black);
                let vr = vdupq_n_f32(range);
                let ve = vdupq_n_f32(inv_midtones);
                let vbr = vdupq_n_f32(brightness);
                let y = Rgb4 {
                    r: vaddq_f32(spow_f32x4(vmulq_f32(vsubq_f32(x_in.r, vb), vr), ve), vbr),
                    g: vaddq_f32(spow_f32x4(vmulq_f32(vsubq_f32(x_in.g, vb), vr), ve), vbr),
                    b: vaddq_f32(spow_f32x4(vmulq_f32(vsubq_f32(x_in.b, vb), vr), ve), vbr),
                };
                (y, intensity)
            }
            CompiledStep::BlackWhite { intensity } => {
                let y = srgb_encode_f32x4(dot4(decode4(x_in), w));
                (Rgb4 { r: y, g: y, b: y }, intensity)
            }
            CompiledStep::Sepia { intensity } => {
                let y = srgb_encode_f32x4(dot4(decode4(x_in), w));
                let yc = clamp01_f32x4(y);
                let sr = vfmaq_f32(
                    vdupq_n_f32(SEPIA_SHADOW.r),
                    vdupq_n_f32(SEPIA_LIGHT.r - SEPIA_SHADOW.r),
                    yc,
                );
                let sg = vfmaq_f32(
                    vdupq_n_f32(SEPIA_SHADOW.g),
                    vdupq_n_f32(SEPIA_LIGHT.g - SEPIA_SHADOW.g),
                    yc,
                );
                let sb = vfmaq_f32(
                    vdupq_n_f32(SEPIA_SHADOW.b),
                    vdupq_n_f32(SEPIA_LIGHT.b - SEPIA_SHADOW.b),
                    yc,
                );
                (
                    Rgb4 {
                        r: vmulq_f32(sr, y),
                        g: vmulq_f32(sg, y),
                        b: vmulq_f32(sb, y),
                    },
                    intensity,
                )
            }
            CompiledStep::NightMode {
                intensity,
                lin_mat,
                is_diag,
            } => {
                let lin = decode4(x_in);
                let out_lin = if is_diag {
                    Rgb4 {
                        r: vmulq_f32(lin.r, vdupq_n_f32(NIGHT_WHITE.r)),
                        g: vmulq_f32(lin.g, vdupq_n_f32(NIGHT_WHITE.g)),
                        b: vmulq_f32(lin.b, vdupq_n_f32(NIGHT_WHITE.b)),
                    }
                } else {
                    mul_mat3_4(&lin_mat, lin)
                };
                (encode4(out_lin), intensity)
            }
            CompiledStep::Colorblind { intensity, lin_mat } => {
                let lin = decode4(x_in);
                (encode4(mul_mat3_4(&lin_mat, lin)), intensity)
            }
        };

        if intensity >= 1.0 {
            y
        } else {
            mix4(x_in, y, vdupq_n_f32(intensity))
        }
    }
}

#[inline(always)]
fn quantize_channel(v: f32, max_f: f32, max_u: u32) -> u32 {
    if !v.is_finite() {
        return 0;
    }
    let clamped = clamp01(v);
    (round_f32(clamped * max_f) as u32).min(max_u)
}

/// Bakes a 17x17x17 (4,913-entry, R-fastest) `drm_msm_3d_gamut` 3D LUT.
pub fn bake_kelir_lut17(params: &DfKelirParams, out: &mut [[u32; 3]; DF_KELIR_LUT_ENTRIES]) {
    let bit_depth = match params.bit_depth {
        10 => 10u32,
        12 | 0 => 12u32,
        b => b.clamp(8, 14) as u32,
    };
    let max_u = (1u32 << bit_depth) - 1;
    let max_f = max_u as f32;

    // Precompute the 17 normalized axis coordinates.
    let mut grid = [0.0f32; DF_KELIR_LUT_EDGE];
    let mut grid_q = [0u32; DF_KELIR_LUT_EDGE];
    for i in 0..DF_KELIR_LUT_EDGE {
        let f = i as f32 / (DF_KELIR_LUT_EDGE - 1) as f32;
        grid[i] = f;
        grid_q[i] = (round_f32(f * max_f) as u32).min(max_u);
    }

    // Compile active steps once before the 4,913-entry loop.
    let mut compiled = [None; DF_KELIR_MAX_STEPS];
    let mut active_len = 0usize;
    if params.bypass == 0 {
        let count = (params.step_count as usize).min(DF_KELIR_MAX_STEPS);
        for s in &params.steps[..count] {
            if let Some(cs) = compile_step(s, params.primaries) {
                compiled[active_len] = Some(cs);
                active_len += 1;
            }
        }
    }

    // Fast path: identity cube when bypassed or no active non-identity steps.
    if active_len == 0 {
        let mut idx = 0usize;
        for b in 0..DF_KELIR_LUT_EDGE {
            let bq = grid_q[b];
            for g in 0..DF_KELIR_LUT_EDGE {
                let gq = grid_q[g];
                for r in 0..DF_KELIR_LUT_EDGE {
                    out[idx] = [grid_q[r], gq, bq];
                    idx += 1;
                }
            }
        }
        return;
    }

    let w = luma_weights(params.primaries);

    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::*;
        use neon_kelir::{eval_step_neon, Rgb4};

        unsafe {
            let v_zero = vdupq_n_f32(0.0);
            let v_one = vdupq_n_f32(1.0);
            let v_max = vdupq_n_f32(max_f);
            let v_half = vdupq_n_f32(0.5);
            let r_chunks = [
                vld1q_f32(grid.as_ptr()),
                vld1q_f32(grid.as_ptr().add(4)),
                vld1q_f32(grid.as_ptr().add(8)),
                vld1q_f32(grid.as_ptr().add(12)),
            ];

            let mut idx = 0usize;
            for b in 0..DF_KELIR_LUT_EDGE {
                let vb = vdupq_n_f32(grid[b]);
                for g in 0..DF_KELIR_LUT_EDGE {
                    let vg = vdupq_n_f32(grid[g]);

                    // Process r = 0..16 in four 4-wide NEON chunks.
                    for &vr in &r_chunks {
                        let mut c = Rgb4 {
                            r: vr,
                            g: vg,
                            b: vb,
                        };
                        for step_opt in &compiled[..active_len] {
                            if let Some(ref step) = step_opt {
                                c = eval_step_neon(step, c, w);
                            }
                        }
                        let cr = vminq_f32(vmaxq_f32(c.r, v_zero), v_one);
                        let cg = vminq_f32(vmaxq_f32(c.g, v_zero), v_one);
                        let cb = vminq_f32(vmaxq_f32(c.b, v_zero), v_one);

                        let qr = vcvtq_u32_f32(vfmaq_f32(v_half, cr, v_max));
                        let qg = vcvtq_u32_f32(vfmaq_f32(v_half, cg, v_max));
                        let qb = vcvtq_u32_f32(vfmaq_f32(v_half, cb, v_max));

                        let mut r_arr = [0u32; 4];
                        let mut g_arr = [0u32; 4];
                        let mut b_arr = [0u32; 4];
                        vst1q_u32(r_arr.as_mut_ptr(), qr);
                        vst1q_u32(g_arr.as_mut_ptr(), qg);
                        vst1q_u32(b_arr.as_mut_ptr(), qb);

                        for lane in 0..4 {
                            out[idx + lane] = [
                                r_arr[lane].min(max_u),
                                g_arr[lane].min(max_u),
                                b_arr[lane].min(max_u),
                            ];
                        }
                        idx += 4;
                    }

                    // 17th R-lane tail (r = 16).
                    let mut c = Rgb {
                        r: grid[16],
                        g: grid[g],
                        b: grid[b],
                    };
                    for step_opt in &compiled[..active_len] {
                        if let Some(ref step) = step_opt {
                            c = eval_step_scalar(step, c, w);
                        }
                    }
                    out[idx] = [
                        quantize_channel(c.r, max_f, max_u),
                        quantize_channel(c.g, max_f, max_u),
                        quantize_channel(c.b, max_f, max_u),
                    ];
                    idx += 1;
                }
            }
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut idx = 0usize;
        for b in 0..DF_KELIR_LUT_EDGE {
            let bf = grid[b];
            for g in 0..DF_KELIR_LUT_EDGE {
                let gf = grid[g];
                for r in 0..DF_KELIR_LUT_EDGE {
                    let mut c = Rgb {
                        r: grid[r],
                        g: gf,
                        b: bf,
                    };
                    for step_opt in &compiled[..active_len] {
                        if let Some(ref step) = step_opt {
                            c = eval_step_scalar(step, c, w);
                        }
                    }
                    out[idx] = [
                        quantize_channel(c.r, max_f, max_u),
                        quantize_channel(c.g, max_f, max_u),
                        quantize_channel(c.b, max_f, max_u),
                    ];
                    idx += 1;
                }
            }
        }
    }
}
