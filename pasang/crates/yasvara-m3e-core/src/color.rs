// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency pure-Rust color primitives, WCAG 2.1 contrast math, and
//! offline OKLCH-calibrated tonal palette generation for Material 3 Expressive.

/// 8-bit sRGB color with alpha channel.
///
/// Supports packing to ARGB (`0xAA_RR_GG_BB`) as well as little-endian
/// `DRM_FORMAT_XBGR8888` (`0xFF_BB_GG_RR`) used by QTI SDE DRM and host RGBA8888.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const TRANSPARENT: Self = Self { r: 0, g: 0, b: 0, a: 0 };
    pub const BLACK: Self = Self { r: 0, g: 0, b: 0, a: 255 };
    pub const WHITE: Self = Self { r: 255, g: 255, b: 255, a: 255 };

    /// Construct an opaque color from RGB channels (`a = 255`).
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Construct a color from RGBA channels.
    #[inline]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Unpack from 32-bit ARGB (`0xAA_RR_GG_BB`).
    #[inline]
    pub const fn from_argb(argb: u32) -> Self {
        Self {
            a: ((argb >> 24) & 0xff) as u8,
            r: ((argb >> 16) & 0xff) as u8,
            g: ((argb >> 8) & 0xff) as u8,
            b: (argb & 0xff) as u8,
        }
    }

    /// Pack into 32-bit ARGB (`0xAA_RR_GG_BB`).
    #[inline]
    pub const fn to_argb(self) -> u32 {
        ((self.a as u32) << 24)
            | ((self.r as u32) << 16)
            | ((self.g as u32) << 8)
            | (self.b as u32)
    }

    /// Pack into little-endian `DRM_FORMAT_XBGR8888` (`0xFF_BB_GG_RR`).
    #[inline]
    pub const fn to_xbgr8888(self) -> u32 {
        (0xffu32 << 24) | ((self.b as u32) << 16) | ((self.g as u32) << 8) | (self.r as u32)
    }

    /// Return a copy of this color with a replaced alpha channel.
    #[inline]
    pub const fn with_alpha(self, a: u8) -> Self {
        Self { a, ..self }
    }

    /// Alpha-composite `self` over opaque destination `dst` modulated by `coverage` (`0..=255`).
    #[inline]
    pub fn blend_over(self, dst: Color, coverage: u8) -> Color {
        let a = ((self.a as u32 * coverage as u32) + 127) / 255;
        if a == 0 {
            return dst;
        }
        if a >= 255 {
            return Color::rgb(self.r, self.g, self.b);
        }
        let inv = 255 - a;
        Color::rgb(
            ((self.r as u32 * a + dst.r as u32 * inv + 127) / 255) as u8,
            ((self.g as u32 * a + dst.g as u32 * inv + 127) / 255) as u8,
            ((self.b as u32 * a + dst.b as u32 * inv + 127) / 255) as u8,
        )
    }

    /// Linearly interpolate between `self` and `other` with `t` clamped to `[0.0, 1.0]`.
    #[inline]
    pub fn lerp(self, other: Color, t: f32) -> Color {
        let t = t.clamp(0.0, 1.0);
        let inv = 1.0 - t;
        Color {
            r: (self.r as f32 * inv + other.r as f32 * t).round().clamp(0.0, 255.0) as u8,
            g: (self.g as f32 * inv + other.g as f32 * t).round().clamp(0.0, 255.0) as u8,
            b: (self.b as f32 * inv + other.b as f32 * t).round().clamp(0.0, 255.0) as u8,
            a: (self.a as f32 * inv + other.a as f32 * t).round().clamp(0.0, 255.0) as u8,
        }
    }

    /// Compute WCAG 2.1 relative luminance in `[0.0, 1.0]`.
    #[inline]
    pub fn relative_luminance(self) -> f32 {
        let r = srgb_u8_to_linear(self.r);
        let g = srgb_u8_to_linear(self.g);
        let b = srgb_u8_to_linear(self.b);
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    /// Compute WCAG 2.1 contrast ratio between `self` and `other` in `[1.0, 21.0]`.
    #[inline]
    pub fn contrast_ratio(self, other: Color) -> f32 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (lighter + 0.05) / (darker + 0.05)
    }
}

/// Standard Material 3 / M3 Expressive tonal ladder (24 steps).
pub const STANDARD_TONES: [u8; 24] = [
    0, 4, 6, 10, 12, 17, 20, 22, 24, 30, 40, 50, 60, 70, 80, 87, 90, 92, 94, 95, 96, 98, 99, 100,
];

/// Offline OKLCH-calibrated tonal palette for dynamic Monet / M3 Expressive themes.
///
/// Precomputes all 24 standard Material 3 tone steps (`0, 4, 6, 10, 12, 17, 20, 22,
/// 24, 30, 40, 50, 60, 70, 80, 87, 90, 92, 94, 95, 96, 98, 99, 100`) and evaluates
/// any arbitrary tone `0..=100` on demand using CIE `L*` -> OKLab lightness mapping
/// with sRGB gamut-preserving chroma binary search.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TonalPalette {
    hue_deg: f32,
    chroma: f32,
    tones: [Color; 24],
}

impl TonalPalette {
    /// Generate a tonal palette from a 32-bit ARGB seed color.
    pub fn from_seed_argb(seed: u32) -> Self {
        let (_, c, h) = srgb_to_oklch(Color::from_argb(seed));
        // Ensure achromatic seeds don't produce NaN hue; keep natural chroma.
        let chroma = c.clamp(0.0, 0.32);
        Self::from_oklch(h, chroma)
    }

    /// Generate a tonal palette from an explicit OKLCH hue (degrees) and chroma.
    pub fn from_oklch(hue_deg: f32, chroma: f32) -> Self {
        let hue_deg = hue_deg.rem_euclid(360.0);
        let chroma = chroma.clamp(0.0, 0.35);
        let mut tones = [Color::BLACK; 24];
        let mut i = 0;
        while i < STANDARD_TONES.len() {
            tones[i] = tone_to_color(STANDARD_TONES[i], chroma, hue_deg);
            i += 1;
        }
        Self {
            hue_deg,
            chroma,
            tones,
        }
    }

    /// Derive a shifted tonal palette from a seed ARGB color (e.g. secondary, tertiary,
    /// neutral, or neutral-variant palettes).
    pub fn from_seed_shifted(
        seed: u32,
        hue_shift_deg: f32,
        chroma_scale: f32,
        min_chroma: f32,
        max_chroma: f32,
    ) -> Self {
        let (_, c, h) = srgb_to_oklch(Color::from_argb(seed));
        let shifted_h = (h + hue_shift_deg).rem_euclid(360.0);
        let scaled_c = (c * chroma_scale).clamp(min_chroma, max_chroma);
        Self::from_oklch(shifted_h, scaled_c)
    }

    /// Return the palette's OKLCH hue in degrees `[0.0, 360.0)`.
    #[inline]
    pub const fn hue_deg(&self) -> f32 {
        self.hue_deg
    }

    /// Return the palette's target OKLCH chroma.
    #[inline]
    pub const fn chroma(&self) -> f32 {
        self.chroma
    }

    /// Return the precomputed 24 standard Material 3 tone steps as `(tone, Color)` pairs.
    pub fn standard_tones(&self) -> [(u8, Color); 24] {
        let mut out = [(0u8, Color::BLACK); 24];
        let mut i = 0;
        while i < 24 {
            out[i] = (STANDARD_TONES[i], self.tones[i]);
            i += 1;
        }
        out
    }

    /// Retrieve the color at the given Material tone (`0..=100`).
    ///
    /// Uses O(1) lookup for all 24 standard tones and direct OKLCH evaluation for
    /// intermediate tones.
    #[inline]
    pub fn tone(&self, tone: u8) -> Color {
        if let Ok(idx) = STANDARD_TONES.binary_search(&tone) {
            return self.tones[idx];
        }
        tone_to_color(tone.min(100), self.chroma, self.hue_deg)
    }
}

/// Convert sRGB `Color` to OKLCH `(L in [0, 1], C >= 0, H in [0, 360))`.
pub fn srgb_to_oklch(color: Color) -> (f32, f32, f32) {
    let r = srgb_u8_to_linear(color.r);
    let g = srgb_u8_to_linear(color.g);
    let b = srgb_u8_to_linear(color.b);

    let l = (0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b).max(0.0);
    let m = (0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b).max(0.0);
    let s = (0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b).max(0.0);

    let l_ = l.cbrt();
    let m_ = m.cbrt();
    let s_ = s.cbrt();

    let ok_l = 0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_;
    let ok_a = 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_;
    let ok_b = 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_;

    let c = (ok_a * ok_a + ok_b * ok_b).sqrt();
    let h = if c < 1e-6 {
        0.0
    } else {
        ok_b.atan2(ok_a).to_degrees().rem_euclid(360.0)
    };
    (ok_l.clamp(0.0, 1.0), c, h)
}

/// Convert OKLCH `(L, C, H_deg)` into an in-gamut sRGB `Color` via chroma binary search.
pub fn oklch_to_srgb(ok_l: f32, chroma: f32, hue_deg: f32) -> Color {
    let ok_l = ok_l.clamp(0.0, 1.0);
    if ok_l <= 0.0 {
        return Color::BLACK;
    }
    if ok_l >= 1.0 {
        return Color::WHITE;
    }

    let h_rad = hue_deg.to_radians();
    let cos_h = h_rad.cos();
    let sin_h = h_rad.sin();

    let (r, g, b) = if let Some(rgb) = oklab_to_linear_srgb_in_gamut(ok_l, chroma * cos_h, chroma * sin_h) {
        rgb
    } else {
        // Binary search the maximum in-gamut chroma at this exact lightness and hue.
        let mut lo = 0.0f32;
        let mut hi = chroma.max(0.0);
        let mut best = oklab_to_linear_srgb(ok_l, 0.0, 0.0);
        for _ in 0..18 {
            let mid = 0.5 * (lo + hi);
            if let Some(rgb) = oklab_to_linear_srgb_in_gamut(ok_l, mid * cos_h, mid * sin_h) {
                best = rgb;
                lo = mid;
            } else {
                hi = mid;
            }
        }
        best
    };

    Color::rgb(
        linear_to_srgb_u8(r),
        linear_to_srgb_u8(g),
        linear_to_srgb_u8(b),
    )
}

/// Map a Material tone (`0..=100`, CIE `L*`) to an OKLCH color with exact perceptual
/// lightness parity (`Y = CIE_Lstar_to_Y(tone)`, `L_ok = Y^(1/3)`).
fn tone_to_color(tone: u8, chroma: f32, hue_deg: f32) -> Color {
    if tone == 0 {
        return Color::BLACK;
    }
    if tone >= 100 {
        return Color::WHITE;
    }
    let t = tone as f32;
    let y = if t > 8.0 {
        let f = (t + 16.0) / 116.0;
        f * f * f
    } else {
        t / 903.296_26
    };
    let ok_l = y.clamp(0.0, 1.0).cbrt();
    oklch_to_srgb(ok_l, chroma, hue_deg)
}

#[inline]
fn oklab_to_linear_srgb(ok_l: f32, ok_a: f32, ok_b: f32) -> (f32, f32, f32) {
    let l_ = ok_l + 0.3963377774 * ok_a + 0.2158037573 * ok_b;
    let m_ = ok_l - 0.1055613458 * ok_a - 0.0638541728 * ok_b;
    let s_ = ok_l - 0.0894841775 * ok_a - 1.2914855480 * ok_b;

    let l = l_ * l_ * l_;
    let m = m_ * m_ * m_;
    let s = s_ * s_ * s_;

    let r = 4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s;
    let g = -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s;
    let b = -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s;
    (r, g, b)
}

#[inline]
fn oklab_to_linear_srgb_in_gamut(ok_l: f32, ok_a: f32, ok_b: f32) -> Option<(f32, f32, f32)> {
    let (r, g, b) = oklab_to_linear_srgb(ok_l, ok_a, ok_b);
    const EPS: f32 = 1e-4;
    if r >= -EPS && r <= 1.0 + EPS && g >= -EPS && g <= 1.0 + EPS && b >= -EPS && b <= 1.0 + EPS {
        Some((r.clamp(0.0, 1.0), g.clamp(0.0, 1.0), b.clamp(0.0, 1.0)))
    } else {
        None
    }
}

#[inline]
fn srgb_u8_to_linear(v: u8) -> f32 {
    let c = v as f32 / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

#[inline]
fn linear_to_srgb_u8(v: f32) -> u8 {
    let c = v.clamp(0.0, 1.0);
    let s = if c <= 0.0031308 {
        12.92 * c
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    };
    (s * 255.0).round().clamp(0.0, 255.0) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_packing_and_unpacking() {
        let c = Color::from_argb(0x80_11_22_33);
        assert_eq!(c, Color::rgba(0x11, 0x22, 0x33, 0x80));
        assert_eq!(c.to_argb(), 0x80_11_22_33);
        assert_eq!(c.to_xbgr8888(), 0xFF_33_22_11);
        assert_eq!(c.with_alpha(0xFF).to_argb(), 0xFF_11_22_33);
    }

    #[test]
    fn color_blend_and_lerp() {
        let src = Color::rgba(255, 0, 0, 255);
        let dst = Color::rgb(0, 0, 255);
        assert_eq!(src.blend_over(dst, 0), dst);
        assert_eq!(src.blend_over(dst, 255), Color::rgb(255, 0, 0));
        let mid = src.lerp(dst, 0.5);
        assert_eq!(mid, Color::rgba(128, 0, 128, 255));
    }

    #[test]
    fn wcag_luminance_and_contrast() {
        assert!((Color::BLACK.relative_luminance() - 0.0).abs() < 1e-6);
        assert!((Color::WHITE.relative_luminance() - 1.0).abs() < 1e-6);
        let ratio = Color::WHITE.contrast_ratio(Color::BLACK);
        assert!((ratio - 21.0).abs() < 0.01);
        assert!((Color::BLACK.contrast_ratio(Color::WHITE) - ratio).abs() < 1e-6);
    }

    #[test]
    fn tonal_palette_monotonic_luminance_and_endpoints() {
        let pal = TonalPalette::from_seed_argb(0xFF67_50A4);
        assert_eq!(pal.tone(0), Color::BLACK);
        assert_eq!(pal.tone(100), Color::WHITE);

        let mut prev_lum = -1.0f32;
        for &t in &STANDARD_TONES {
            let lum = pal.tone(t).relative_luminance();
            assert!(
                lum >= prev_lum - 1e-3,
                "luminance regressed at tone {t}: {lum} < {prev_lum}"
            );
            prev_lum = lum;
        }

        // Standard Material contrast guarantees: tone 90 vs tone 10 >= 10:1
        assert!(pal.tone(90).contrast_ratio(pal.tone(10)) >= 10.0);
        // Tone 80 vs tone 20 >= 6:1
        assert!(pal.tone(80).contrast_ratio(pal.tone(20)) >= 6.0);
        // Tone 40 vs tone 100 >= 4.5:1
        assert!(pal.tone(40).contrast_ratio(pal.tone(100)) >= 4.5);
    }

    #[test]
    fn tonal_palette_handles_achromatic_seed() {
        let pal = TonalPalette::from_seed_argb(0xFF80_8080);
        assert_eq!(pal.tone(0), Color::BLACK);
        assert_eq!(pal.tone(100), Color::WHITE);
        assert!(pal.tone(90).contrast_ratio(pal.tone(10)) >= 10.0);
    }
}
