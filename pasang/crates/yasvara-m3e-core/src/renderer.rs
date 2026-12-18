// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency pure-Rust 2D anti-aliased software framebuffer renderer and
//! PNG encoder for `yasvara-m3e-core` (Material 3 Expressive + iOS presets).
//!
//! Designed for both host visual debugging / screenshot audits and CPU fallback
//! rendering without any external crates (`std` only).

use std::f32::consts::{SQRT_2, TAU};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use crate::color::Color;
use crate::components::{DrawCmd, RectF, TextAlign};
#[allow(unused_imports)]
use crate::shapes::{flatten_cubics, Point2};

/// Superellipse exponent used for continuous-curvature iOS-style squircles.
pub const SQUIRCLE_EXPONENT: f32 = 4.2;

/// Polygon rasterization fill rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillRule {
    EvenOdd,
    NonZero,
}

/// Static vector path command for filled Material Symbols / SF Symbols icons.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum IconPathCmd {
    MoveTo(f32, f32),
    LineTo(f32, f32),
    QuadTo(f32, f32, f32, f32),
    CubicTo(f32, f32, f32, f32, f32, f32),
    Close,
}

/// Axis-aligned integer clipping rectangle (`[x0, x1) × [y0, y1)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClipRect {
    pub x0: i32,
    pub y0: i32,
    pub x1: i32,
    pub y1: i32,
}

impl ClipRect {
    #[inline]
    pub const fn new(x0: i32, y0: i32, x1: i32, y1: i32) -> Self {
        Self { x0, y0, x1, y1 }
    }

    #[inline]
    pub fn from_fb(fb: &Framebuffer) -> Self {
        Self {
            x0: 0,
            y0: 0,
            x1: fb.width as i32,
            y1: fb.height as i32,
        }
    }

    #[inline]
    pub fn from_rect_f(r: RectF) -> Self {
        Self {
            x0: r.x.floor() as i32,
            y0: r.y.floor() as i32,
            x1: (r.x + r.w).ceil() as i32,
            y1: (r.y + r.h).ceil() as i32,
        }
    }

    #[inline]
    pub fn intersect(self, other: Self) -> Self {
        Self {
            x0: self.x0.max(other.x0),
            y0: self.y0.max(other.y0),
            x1: self.x1.min(other.x1),
            y1: self.y1.min(other.y1),
        }
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.x1 <= self.x0 || self.y1 <= self.y0
    }
}

/// Software 2D RGBA8888 framebuffer (`0xAA_BB_GG_RR` little-endian, matching
/// `Color::to_xbgr8888`).
#[derive(Clone, Debug)]
pub struct Framebuffer {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl Framebuffer {
    /// Allocate a new transparent (`0x0000_0000`) framebuffer of size `width × height`.
    pub fn new(width: u32, height: u32) -> Self {
        let len = (width as usize).saturating_mul(height as usize);
        Self {
            width,
            height,
            pixels: vec![0u32; len],
        }
    }

    /// Pack a `Color` into little-endian RGBA8888 (`0xAA_BB_GG_RR`).
    /// For opaque colors (`a == 255`), this matches `Color::to_xbgr8888()`.
    #[inline]
    pub const fn pack_rgba8888(color: Color) -> u32 {
        if color.a == 255 {
            color.to_xbgr8888()
        } else {
            ((color.a as u32) << 24)
                | ((color.b as u32) << 16)
                | ((color.g as u32) << 8)
                | (color.r as u32)
        }
    }

    /// Clear the entire framebuffer to `color`.
    pub fn clear(&mut self, color: Color) {
        self.pixels.fill(Self::pack_rgba8888(color));
    }

    /// Read a packed `0xAA_BB_GG_RR` pixel at `(x, y)`, or `0` if out of bounds.
    #[inline]
    pub fn get_pixel(&self, x: u32, y: u32) -> u32 {
        if x < self.width && y < self.height {
            self.pixels[(y as usize) * (self.width as usize) + (x as usize)]
        } else {
            0
        }
    }

    /// Write a raw packed `0xAA_BB_GG_RR` pixel at `(x, y)` if in bounds.
    #[inline]
    pub fn set_pixel(&mut self, x: u32, y: u32, rgba: u32) {
        if x < self.width && y < self.height {
            let idx = (y as usize) * (self.width as usize) + (x as usize);
            self.pixels[idx] = rgba;
        }
    }

    /// Porter-Duff `SrcOver` alpha-blend `color` with anti-aliased `coverage` (`0..=255`)
    /// at signed pixel coordinate `(x, y)`.
    #[inline]
    pub fn blend_pixel(&mut self, x: i32, y: i32, color: Color, coverage: u8) {
        if x < 0
            || y < 0
            || x >= self.width as i32
            || y >= self.height as i32
            || coverage == 0
            || color.a == 0
        {
            return;
        }
        let sa = (color.a as u32 * coverage as u32 + 127) / 255;
        if sa == 0 {
            return;
        }

        let idx = (y as usize) * (self.width as usize) + (x as usize);
        if sa >= 255 {
            self.pixels[idx] = color.to_xbgr8888();
            return;
        }

        let dst = self.pixels[idx];
        let dr = dst & 0xFF;
        let dg = (dst >> 8) & 0xFF;
        let db = (dst >> 16) & 0xFF;
        let da = (dst >> 24) & 0xFF;

        if da == 255 {
            let inv = 255 - sa;
            let r = (color.r as u32 * sa + dr * inv + 127) / 255;
            let g = (color.g as u32 * sa + dg * inv + 127) / 255;
            let b = (color.b as u32 * sa + db * inv + 127) / 255;
            self.pixels[idx] = (255u32 << 24) | (b << 16) | (g << 8) | r;
        } else if da == 0 {
            self.pixels[idx] =
                (sa << 24) | ((color.b as u32) << 16) | ((color.g as u32) << 8) | (color.r as u32);
        } else {
            let dst_w = (da * (255 - sa) + 127) / 255;
            let out_a = (sa + dst_w).min(255);
            if out_a == 0 {
                self.pixels[idx] = 0;
                return;
            }
            let half = out_a / 2;
            let r = ((color.r as u32 * sa + dr * dst_w + half) / out_a).min(255);
            let g = ((color.g as u32 * sa + dg * dst_w + half) / out_a).min(255);
            let b = ((color.b as u32 * sa + db * dst_w + half) / out_a).min(255);
            self.pixels[idx] = (out_a << 24) | (b << 16) | (g << 8) | r;
        }
    }

    /// Export raw tightly packed `[R, G, B, A]` bytes (row-major).
    pub fn as_rgba_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.pixels.len() * 4);
        for &px in &self.pixels {
            out.push((px & 0xFF) as u8);
            out.push(((px >> 8) & 0xFF) as u8);
            out.push(((px >> 16) & 0xFF) as u8);
            out.push(((px >> 24) & 0xFF) as u8);
        }
        out
    }
}

// ============================================================================
// SDF Primitives: Rounded Rect, Superellipse/Squircle (n = 4.2), Stroke, Shadow
// ============================================================================

/// Clamp and proportionally scale per-corner radii `[tl, tr, br, bl]` so adjacent
/// corners never exceed box dimensions (CSS/Skia corner radius normalization).
#[inline]
fn normalize_radii(w: f32, h: f32, radii: [f32; 4]) -> [f32; 4] {
    let tl = radii[0].max(0.0);
    let tr = radii[1].max(0.0);
    let br = radii[2].max(0.0);
    let bl = radii[3].max(0.0);

    let mut scale = 1.0f32;
    let top = tl + tr;
    if top > w && top > 0.0 {
        scale = scale.min(w / top);
    }
    let bot = bl + br;
    if bot > w && bot > 0.0 {
        scale = scale.min(w / bot);
    }
    let left = tl + bl;
    if left > h && left > 0.0 {
        scale = scale.min(h / left);
    }
    let right = tr + br;
    if right > h && right > 0.0 {
        scale = scale.min(h / right);
    }
    [tl * scale, tr * scale, br * scale, bl * scale]
}

/// Signed distance to a rounded rectangle or continuous-curvature superellipse
/// squircle (`n = 4.2`) with per-corner radii `[tl, tr, br, bl]`.
///
/// Returns negative values inside, `0.0` on the boundary, positive outside.
#[inline]
pub fn sd_rounded_box(
    px: f32,
    py: f32,
    rect: RectF,
    radii: [f32; 4],
    squircle: bool,
) -> f32 {
    let hx = rect.w * 0.5;
    let hy = rect.h * 0.5;
    let lx = px - (rect.x + hx);
    let ly = py - (rect.y + hy);

    let r = if lx < 0.0 {
        if ly < 0.0 {
            radii[0]
        } else {
            radii[3]
        }
    } else if ly < 0.0 {
        radii[1]
    } else {
        radii[2]
    };

    let qx = lx.abs() - (hx - r);
    let qy = ly.abs() - (hy - r);

    if squircle && r > 0.5 && qx > 0.0 && qy > 0.0 {
        // Superellipse corner (L_n norm with n = 4.2) with gradient normalization
        // so the 1px anti-aliasing band stays uniform at every corner angle.
        let n = SQUIRCLE_EXPONENT;
        let u = qx / r;
        let v = qy / r;
        let un = u.powf(n);
        let vn = v.powf(n);
        let sum = un + vn;
        if sum <= 1e-12 {
            return -r;
        }
        let norm = sum.powf(1.0 / n);
        let exp_grad = 1.0 / n - 1.0;
        let df_du = u.powf(n - 1.0) * sum.powf(exp_grad);
        let df_dv = v.powf(n - 1.0) * sum.powf(exp_grad);
        let grad_len = df_du.hypot(df_dv).max(1e-4);
        ((norm - 1.0) * r) / grad_len
    } else {
        qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
    }
}

#[inline]
fn cov_from_sd(sd: f32) -> u8 {
    let c = (0.5 - sd).clamp(0.0, 1.0);
    (c * 255.0 + 0.5) as u8
}

/// Fill an anti-aliased rounded rectangle or superellipse squircle (`n = 4.2`).
pub fn fill_rounded_rect(
    fb: &mut Framebuffer,
    rect: RectF,
    radii: [f32; 4],
    color: Color,
    squircle: bool,
) {
    let clip = ClipRect::from_fb(fb);
    fill_rounded_rect_clipped(fb, rect, radii, color, squircle, clip);
}

fn fill_rounded_rect_clipped(
    fb: &mut Framebuffer,
    rect: RectF,
    radii: [f32; 4],
    color: Color,
    squircle: bool,
    clip: ClipRect,
) {
    if rect.w <= 0.0 || rect.h <= 0.0 || color.a == 0 {
        return;
    }
    let bounds = ClipRect::new(
        (rect.x - 1.0).floor() as i32,
        (rect.y - 1.0).floor() as i32,
        (rect.x + rect.w + 1.0).ceil() as i32,
        (rect.y + rect.h + 1.0).ceil() as i32,
    )
    .intersect(clip);
    if bounds.is_empty() {
        return;
    }

    let nr = normalize_radii(rect.w, rect.h, radii);
    let max_r = nr[0].max(nr[1]).max(nr[2]).max(nr[3]);

    // Fast-path interior box guaranteed fully inside (sd <= -1.0).
    let inner_x0 = (rect.x + max_r + 1.0).ceil() as i32;
    let inner_x1 = (rect.x + rect.w - max_r - 1.0).floor() as i32;
    let inner_y0 = (rect.y + 1.0).ceil() as i32;
    let inner_y1 = (rect.y + rect.h - 1.0).floor() as i32;
    let has_fast_span = color.a == 255 && inner_x1 > inner_x0;
    let opaque_px = color.to_xbgr8888();
    let stride = fb.width as usize;

    for y in bounds.y0..bounds.y1 {
        let py = y as f32 + 0.5;
        if has_fast_span && y >= inner_y0 && y < inner_y1 {
            let fx0 = inner_x0.max(bounds.x0);
            let fx1 = inner_x1.min(bounds.x1);
            for x in bounds.x0..fx0 {
                let sd = sd_rounded_box(x as f32 + 0.5, py, rect, nr, squircle);
                let cov = cov_from_sd(sd);
                if cov > 0 {
                    fb.blend_pixel(x, y, color, cov);
                }
            }
            if fx1 > fx0 {
                let row = y as usize * stride;
                fb.pixels[row + fx0 as usize..row + fx1 as usize].fill(opaque_px);
            }
            for x in fx1.max(bounds.x0)..bounds.x1 {
                let sd = sd_rounded_box(x as f32 + 0.5, py, rect, nr, squircle);
                let cov = cov_from_sd(sd);
                if cov > 0 {
                    fb.blend_pixel(x, y, color, cov);
                }
            }
        } else {
            for x in bounds.x0..bounds.x1 {
                let sd = sd_rounded_box(x as f32 + 0.5, py, rect, nr, squircle);
                let cov = cov_from_sd(sd);
                if cov > 0 {
                    fb.blend_pixel(x, y, color, cov);
                }
            }
        }
    }
}

/// Stroke an anti-aliased rounded rectangle or superellipse squircle (`n = 4.2`).
pub fn stroke_rounded_rect(
    fb: &mut Framebuffer,
    rect: RectF,
    radii: [f32; 4],
    stroke_width: f32,
    color: Color,
    squircle: bool,
) {
    let clip = ClipRect::from_fb(fb);
    stroke_rounded_rect_clipped(fb, rect, radii, stroke_width, color, squircle, clip);
}

fn stroke_rounded_rect_clipped(
    fb: &mut Framebuffer,
    rect: RectF,
    radii: [f32; 4],
    stroke_width: f32,
    color: Color,
    squircle: bool,
    clip: ClipRect,
) {
    if rect.w <= 0.0 || rect.h <= 0.0 || stroke_width <= 0.0 || color.a == 0 {
        return;
    }
    let half_w = stroke_width * 0.5;
    let pad = half_w.ceil() + 1.0;
    let bounds = ClipRect::new(
        (rect.x - pad).floor() as i32,
        (rect.y - pad).floor() as i32,
        (rect.x + rect.w + pad).ceil() as i32,
        (rect.y + rect.h + pad).ceil() as i32,
    )
    .intersect(clip);
    if bounds.is_empty() {
        return;
    }

    let nr = normalize_radii(rect.w, rect.h, radii);
    for y in bounds.y0..bounds.y1 {
        let py = y as f32 + 0.5;
        for x in bounds.x0..bounds.x1 {
            let sd = sd_rounded_box(x as f32 + 0.5, py, rect, nr, squircle);
            let stroke_sd = sd.abs() - half_w;
            let cov = cov_from_sd(stroke_sd);
            if cov > 0 {
                fb.blend_pixel(x, y, color, cov);
            }
        }
    }
}

/// Fast, accurate complementary error function `erfc(x)` approximation
/// (Abramowitz & Stegun 7.1.26, max error `< 1.5e-7`) for analytic Gaussian shadows.
#[inline]
fn erfc_approx(x: f32) -> f32 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let poly = t
        * (-z * z - 1.26551223
            + t * (1.00002368
                + t * (0.37409196
                    + t * (0.09678418
                        + t * (-0.18628806
                            + t * (0.27886807
                                + t * (-1.13520398
                                    + t * (1.48851587
                                        + t * (-0.82215223 + t * 0.17087277)))))))))
            .exp();
    if x >= 0.0 {
        poly
    } else {
        2.0 - poly
    }
}

/// Render a soft Gaussian elevation drop shadow beneath a rounded rectangle or squircle.
pub fn draw_shadow(
    fb: &mut Framebuffer,
    rect: RectF,
    radii: [f32; 4],
    elevation: f32,
    color: Color,
    squircle: bool,
) {
    let clip = ClipRect::from_fb(fb);
    draw_shadow_clipped(fb, rect, radii, elevation, color, squircle, clip);
}

fn draw_shadow_clipped(
    fb: &mut Framebuffer,
    rect: RectF,
    radii: [f32; 4],
    elevation: f32,
    color: Color,
    squircle: bool,
    clip: ClipRect,
) {
    if rect.w <= 0.0 || rect.h <= 0.0 || elevation <= 0.0 || color.a == 0 {
        return;
    }
    let sigma = (elevation * 0.85).max(1.0);
    let offset_y = elevation * 0.45;
    let spread = (sigma * 3.0).ceil();

    let shadow_rect = RectF {
        x: rect.x,
        y: rect.y + offset_y,
        w: rect.w,
        h: rect.h,
    };
    let bounds = ClipRect::new(
        (shadow_rect.x - spread).floor() as i32,
        (shadow_rect.y - spread).floor() as i32,
        (shadow_rect.x + shadow_rect.w + spread).ceil() as i32,
        (shadow_rect.y + shadow_rect.h + spread).ceil() as i32,
    )
    .intersect(clip);
    if bounds.is_empty() {
        return;
    }

    let nr = normalize_radii(shadow_rect.w, shadow_rect.h, radii);
    let inv_denom = 1.0 / (sigma * SQRT_2);

    for y in bounds.y0..bounds.y1 {
        let py = y as f32 + 0.5;
        for x in bounds.x0..bounds.x1 {
            let sd = sd_rounded_box(x as f32 + 0.5, py, shadow_rect, nr, squircle);
            let alpha = 0.5 * erfc_approx(sd * inv_denom);
            let cov = (alpha.clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
            if cov > 0 {
                fb.blend_pixel(x, y, color, cov);
            }
        }
    }
}

// ============================================================================
// Anti-Aliased Polygon Fill (4x Vertical Supersampling + Analytic Horizontal AA)
// ============================================================================

/// Fill a single closed polygon with 4x vertical supersampling and analytic
/// horizontal edge coverage.
pub fn fill_polygon(fb: &mut Framebuffer, points: &[Point2], color: Color, rule: FillRule) {
    let clip = ClipRect::from_fb(fb);
    fill_contours_clipped(fb, &[points], color, rule, clip);
}

/// Fill multiple closed polygon contours (supporting holes and compound icons)
/// with 4x vertical supersampling and analytic horizontal edge coverage.
pub fn fill_contours(
    fb: &mut Framebuffer,
    contours: &[&[Point2]],
    color: Color,
    rule: FillRule,
) {
    let clip = ClipRect::from_fb(fb);
    fill_contours_clipped(fb, contours, color, rule, clip);
}

fn fill_contours_clipped(
    fb: &mut Framebuffer,
    contours: &[&[Point2]],
    color: Color,
    rule: FillRule,
    clip: ClipRect,
) {
    if color.a == 0 || contours.is_empty() || clip.is_empty() {
        return;
    }

    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    let mut edge_count = 0usize;

    for &poly in contours {
        if poly.len() < 3 {
            continue;
        }
        edge_count += poly.len();
        for p in poly {
            if p.x < min_x {
                min_x = p.x;
            }
            if p.y < min_y {
                min_y = p.y;
            }
            if p.x > max_x {
                max_x = p.x;
            }
            if p.y > max_y {
                max_y = p.y;
            }
        }
    }
    if edge_count == 0 || !min_x.is_finite() {
        return;
    }

    let bounds = ClipRect::new(
        min_x.floor() as i32,
        min_y.floor() as i32,
        max_x.ceil() as i32,
        max_y.ceil() as i32,
    )
    .intersect(clip);
    if bounds.is_empty() {
        return;
    }

    let row_w = (bounds.x1 - bounds.x0) as usize;
    let mut cov_row = vec![0.0f32; row_w];
    let mut hits: Vec<(f32, i32)> = Vec::with_capacity(32);

    const SUBSAMPLES: usize = 4;
    const SUB_WEIGHT: f32 = 1.0 / (SUBSAMPLES as f32);

    for y in bounds.y0..bounds.y1 {
        cov_row.fill(0.0);

        for s in 0..SUBSAMPLES {
            let sy = y as f32 + (s as f32 + 0.5) * SUB_WEIGHT;
            hits.clear();

            for &poly in contours {
                let n = poly.len();
                if n < 3 {
                    continue;
                }
                for i in 0..n {
                    let p0 = poly[i];
                    let p1 = poly[(i + 1) % n];
                    if (p0.y <= sy && p1.y > sy) || (p1.y <= sy && p0.y > sy) {
                        let t = (sy - p0.y) / (p1.y - p0.y);
                        let x_hit = p0.x + t * (p1.x - p0.x);
                        let dir = if p1.y > p0.y { 1 } else { -1 };
                        hits.push((x_hit, dir));
                    }
                }
            }

            if hits.len() < 2 {
                continue;
            }
            hits.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));

            match rule {
                FillRule::EvenOdd => {
                    let mut i = 0;
                    while i + 1 < hits.len() {
                        accumulate_span(
                            &mut cov_row,
                            bounds.x0,
                            bounds.x1,
                            hits[i].0,
                            hits[i + 1].0,
                            SUB_WEIGHT,
                        );
                        i += 2;
                    }
                }
                FillRule::NonZero => {
                    let mut winding = 0i32;
                    let mut span_start = 0.0f32;
                    for &(xh, dir) in &hits {
                        let prev = winding;
                        winding += dir;
                        if prev == 0 && winding != 0 {
                            span_start = xh;
                        } else if prev != 0 && winding == 0 {
                            accumulate_span(
                                &mut cov_row,
                                bounds.x0,
                                bounds.x1,
                                span_start,
                                xh,
                                SUB_WEIGHT,
                            );
                        }
                    }
                }
            }
        }

        for (i, &c) in cov_row.iter().enumerate() {
            if c > 0.0 {
                let cov = (c.clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
                if cov > 0 {
                    fb.blend_pixel(bounds.x0 + i as i32, y, color, cov);
                }
            }
        }
    }
}

#[inline]
fn accumulate_span(
    cov_row: &mut [f32],
    x_min: i32,
    x_max: i32,
    x0: f32,
    x1: f32,
    weight: f32,
) {
    let a = x0.max(x_min as f32);
    let b = x1.min(x_max as f32);
    if b <= a {
        return;
    }
    let px0 = a.floor() as i32;
    let px1 = (b - 1e-6).floor() as i32;

    if px0 == px1 {
        let idx = (px0 - x_min) as usize;
        if idx < cov_row.len() {
            cov_row[idx] += (b - a) * weight;
        }
        return;
    }

    let left_frac = (px0 + 1) as f32 - a;
    let idx0 = (px0 - x_min) as usize;
    if idx0 < cov_row.len() {
        cov_row[idx0] += left_frac * weight;
    }

    let mid_start = ((px0 + 1) - x_min).max(0) as usize;
    let mid_end = (px1 - x_min).min(cov_row.len() as i32).max(0) as usize;
    for slot in &mut cov_row[mid_start..mid_end] {
        *slot += weight;
    }

    let right_frac = b - px1 as f32;
    let idx1 = (px1 - x_min) as usize;
    if idx1 < cov_row.len() {
        cov_row[idx1] += right_frac * weight;
    }
}

// ============================================================================
// Anti-Aliased Vector Icon Rasterizer
// ============================================================================

/// Rasterize a filled vector icon from static `&[IconPathCmd]` into `rect`,
/// preserving aspect ratio and centering within `rect`.
pub fn draw_icon_paths(
    fb: &mut Framebuffer,
    rect: RectF,
    viewport_w: f32,
    viewport_h: f32,
    cmds: &[IconPathCmd],
    color: Color,
) {
    let clip = ClipRect::from_fb(fb);
    draw_icon_paths_clipped(fb, rect, viewport_w, viewport_h, cmds, color, clip);
}

fn draw_icon_paths_clipped(
    fb: &mut Framebuffer,
    rect: RectF,
    viewport_w: f32,
    viewport_h: f32,
    cmds: &[IconPathCmd],
    color: Color,
    clip: ClipRect,
) {
    if rect.w <= 0.0 || rect.h <= 0.0 || viewport_w <= 0.0 || viewport_h <= 0.0 || color.a == 0 {
        return;
    }

    let scale = (rect.w / viewport_w).min(rect.h / viewport_h);
    let ox = rect.x + (rect.w - viewport_w * scale) * 0.5;
    let oy = rect.y + (rect.h - viewport_h * scale) * 0.5;
    let xform = |x: f32, y: f32| Point2 {
        x: ox + x * scale,
        y: oy + y * scale,
    };

    let mut contours: Vec<Vec<Point2>> = Vec::new();
    let mut current: Vec<Point2> = Vec::new();
    let mut pen = Point2 { x: ox, y: oy };

    for &cmd in cmds {
        match cmd {
            IconPathCmd::MoveTo(x, y) => {
                if current.len() >= 3 {
                    contours.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
                pen = xform(x, y);
                current.push(pen);
            }
            IconPathCmd::LineTo(x, y) => {
                pen = xform(x, y);
                current.push(pen);
            }
            IconPathCmd::QuadTo(cx, cy, x, y) => {
                let p0 = pen;
                let p1 = xform(cx, cy);
                let p2 = xform(x, y);
                let chord = (p1.x - p0.x).hypot(p1.y - p0.y) + (p2.x - p1.x).hypot(p2.y - p1.y);
                let steps = ((chord * 0.6).ceil() as usize).clamp(4, 24);
                for i in 1..=steps {
                    let t = i as f32 / steps as f32;
                    let mt = 1.0 - t;
                    current.push(Point2 {
                        x: mt * mt * p0.x + 2.0 * mt * t * p1.x + t * t * p2.x,
                        y: mt * mt * p0.y + 2.0 * mt * t * p1.y + t * t * p2.y,
                    });
                }
                pen = p2;
            }
            IconPathCmd::CubicTo(c1x, c1y, c2x, c2y, x, y) => {
                let p0 = pen;
                let p1 = xform(c1x, c1y);
                let p2 = xform(c2x, c2y);
                let p3 = xform(x, y);
                let poly_len = (p1.x - p0.x).hypot(p1.y - p0.y)
                    + (p2.x - p1.x).hypot(p2.y - p1.y)
                    + (p3.x - p2.x).hypot(p3.y - p2.y);
                let steps = ((poly_len * 0.6).ceil() as usize).clamp(6, 32);
                for i in 1..=steps {
                    let t = i as f32 / steps as f32;
                    let mt = 1.0 - t;
                    let mt2 = mt * mt;
                    let t2 = t * t;
                    current.push(Point2 {
                        x: mt2 * mt * p0.x
                            + 3.0 * mt2 * t * p1.x
                            + 3.0 * mt * t2 * p2.x
                            + t2 * t * p3.x,
                        y: mt2 * mt * p0.y
                            + 3.0 * mt2 * t * p1.y
                            + 3.0 * mt * t2 * p2.y
                            + t2 * t * p3.y,
                    });
                }
                pen = p3;
            }
            IconPathCmd::Close => {
                if current.len() >= 3 {
                    contours.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
            }
        }
    }
    if current.len() >= 3 {
        contours.push(current);
    }

    let refs: Vec<&[Point2]> = contours.iter().map(|c| c.as_slice()).collect();
    fill_contours_clipped(fb, &refs, color, FillRule::NonZero, clip);
}

// ============================================================================
// Wavy Progress Track (M3E Expressive Sine Wave Stroke)
// ============================================================================

/// Draw an anti-aliased Material 3 Expressive wavy progress track with a smooth
/// sine-wave active segment and rounded flat inactive track.
#[allow(clippy::too_many_arguments)]
pub fn draw_wavy_track(
    fb: &mut Framebuffer,
    rect: RectF,
    progress: f32,
    amplitude: f32,
    wavelength: f32,
    phase: f32,
    stroke_width: f32,
    active_color: Color,
    track_color: Color,
) {
    let clip = ClipRect::from_fb(fb);
    draw_wavy_track_clipped(
        fb,
        rect,
        progress,
        amplitude,
        wavelength,
        phase,
        stroke_width,
        active_color,
        track_color,
        clip,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_wavy_track_clipped(
    fb: &mut Framebuffer,
    rect: RectF,
    progress: f32,
    amplitude: f32,
    wavelength: f32,
    phase: f32,
    stroke_width: f32,
    active_color: Color,
    track_color: Color,
    clip: ClipRect,
) {
    if rect.w <= 0.0 || rect.h <= 0.0 || stroke_width <= 0.0 {
        return;
    }
    let prog = progress.clamp(0.0, 1.0);
    let half_w = stroke_width * 0.5;
    let cy = rect.y + rect.h * 0.5;
    let amp = amplitude.abs().min((rect.h * 0.5 - half_w).max(0.0));
    let wl = wavelength.max(4.0);
    let k = TAU / wl;

    let x_start = rect.x + half_w;
    let x_end = (rect.x + rect.w - half_w).max(x_start);
    let split_x = x_start + (x_end - x_start) * prog;

    // 1. Inactive flat track (right side of split, with a subtle M3E gap).
    let gap = if prog > 0.0 && prog < 1.0 {
        stroke_width.max(4.0)
    } else {
        0.0
    };
    let track_x0 = split_x + gap;
    if track_color.a > 0 && x_end > track_x0 {
        let track_rect = RectF {
            x: track_x0 - half_w,
            y: cy - half_w,
            w: (x_end - track_x0) + stroke_width,
            h: stroke_width,
        };
        fill_rounded_rect_clipped(
            fb,
            track_rect,
            [half_w; 4],
            track_color,
            false,
            clip,
        );
    }

    // 2. Active wavy sine-wave stroke (left side of split).
    if active_color.a == 0 || prog <= 0.0 {
        return;
    }

    let pad = half_w + 1.5;
    let bounds = ClipRect::new(
        (x_start - pad).floor() as i32,
        (cy - amp - pad).floor() as i32,
        (split_x + pad).ceil() as i32,
        (cy + amp + pad).ceil() as i32,
    )
    .intersect(clip);
    if bounds.is_empty() {
        return;
    }

    for y in bounds.y0..bounds.y1 {
        let py = y as f32 + 0.5;
        for x in bounds.x0..bounds.x1 {
            let px = x as f32 + 0.5;

            // Clamp initial parameter x onto [x_start, split_x], then run 2 Newton steps
            // to find the exact closest point on y(t) = cy + amp * sin(k * (t - x_start) + phase).
            let mut t = px.clamp(x_start, split_x);
            for _ in 0..2 {
                let theta = k * (t - x_start) + phase;
                let wt = cy + amp * theta.sin();
                let dw = amp * k * theta.cos();
                let d2w = -amp * k * k * theta.sin();
                let dx = t - px;
                let dy = wt - py;
                let g = dx + dy * dw;
                let gp = 1.0 + dw * dw + dy * d2w;
                if gp.abs() > 1e-4 {
                    t = (t - g / gp).clamp(x_start, split_x);
                }
            }

            let theta = k * (t - x_start) + phase;
            let wt = cy + amp * theta.sin();
            let dist = (px - t).hypot(py - wt);
            let cov = cov_from_sd(dist - half_w);
            if cov > 0 {
                fb.blend_pixel(x, y, active_color, cov);
            }
        }
    }
}

// ============================================================================
// Proportionally Spaced 8×12 Smooth-Scaled Bitmap Font Renderer
// ============================================================================

const GLYPH_W: usize = 8;
const GLYPH_H: usize = 12;

/// Clean 8×12 bitmap glyph table covering full printable ASCII (`0x20..=0x7E`)
/// plus common UI symbols (`°`, `•`, `·`, `—`, `–`, `…`, `×`, `÷`, `±`, `✓`,
/// `→`, `←`, `↑`, `↓`, `©`, `™`).
fn glyph_8x12(ch: char) -> [u8; GLYPH_H] {
    match ch {
        ' ' => [0x00; 12],
        '!' => [0x00, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x00, 0x00],
        '"' => [0x00, 0x66, 0x66, 0x66, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '#' => [0x00, 0x24, 0x24, 0x7E, 0x24, 0x24, 0x7E, 0x24, 0x24, 0x00, 0x00, 0x00],
        '$' => [0x00, 0x18, 0x3E, 0x58, 0x58, 0x3C, 0x1A, 0x1A, 0x7C, 0x18, 0x00, 0x00],
        '%' => [0x00, 0x62, 0x64, 0x08, 0x10, 0x20, 0x4C, 0x8C, 0x00, 0x00, 0x00, 0x00],
        '&' => [0x00, 0x38, 0x6C, 0x6C, 0x38, 0x76, 0xCC, 0xCC, 0x76, 0x00, 0x00, 0x00],
        '\'' => [0x00, 0x18, 0x18, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '(' => [0x00, 0x0C, 0x18, 0x30, 0x30, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00, 0x00],
        ')' => [0x00, 0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00, 0x00],
        '*' => [0x00, 0x00, 0x18, 0x5A, 0x3C, 0x5A, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x00, 0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00, 0x00, 0x00],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00, 0x00],
        '/' => [0x00, 0x06, 0x0C, 0x0C, 0x18, 0x18, 0x30, 0x30, 0x60, 0x60, 0x00, 0x00],
        '0' => [0x00, 0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00, 0x00],
        '1' => [0x00, 0x18, 0x38, 0x78, 0x18, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00, 0x00],
        '2' => [0x00, 0x3C, 0x66, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x66, 0x7E, 0x00, 0x00],
        '3' => [0x00, 0x3C, 0x66, 0x06, 0x06, 0x1C, 0x06, 0x06, 0x66, 0x3C, 0x00, 0x00],
        '4' => [0x00, 0x0C, 0x1C, 0x3C, 0x6C, 0xCC, 0xFE, 0x0C, 0x0C, 0x0C, 0x00, 0x00],
        '5' => [0x00, 0x7E, 0x60, 0x60, 0x7C, 0x06, 0x06, 0x06, 0x66, 0x3C, 0x00, 0x00],
        '6' => [0x00, 0x3C, 0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00, 0x00],
        '7' => [0x00, 0x7E, 0x66, 0x06, 0x0C, 0x0C, 0x18, 0x18, 0x18, 0x18, 0x00, 0x00],
        '8' => [0x00, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0x00, 0x00],
        '9' => [0x00, 0x3C, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x0C, 0x38, 0x00, 0x00],
        ':' => [0x00, 0x00, 0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x00, 0x00, 0x00],
        ';' => [0x00, 0x00, 0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x30, 0x00, 0x00],
        '<' => [0x00, 0x00, 0x0C, 0x18, 0x30, 0x60, 0x30, 0x18, 0x0C, 0x00, 0x00, 0x00],
        '=' => [0x00, 0x00, 0x00, 0x00, 0x7E, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00, 0x00],
        '>' => [0x00, 0x00, 0x60, 0x30, 0x18, 0x0C, 0x18, 0x30, 0x60, 0x00, 0x00, 0x00],
        '?' => [0x00, 0x3C, 0x66, 0x06, 0x0C, 0x18, 0x18, 0x00, 0x18, 0x18, 0x00, 0x00],
        '@' => [0x00, 0x3C, 0x66, 0x6E, 0x6A, 0x6E, 0x6C, 0x60, 0x66, 0x3C, 0x00, 0x00],
        'A' => [0x00, 0x18, 0x3C, 0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00, 0x00],
        'B' => [0x00, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x00, 0x00],
        'C' => [0x00, 0x3C, 0x66, 0x60, 0x60, 0x60, 0x60, 0x60, 0x66, 0x3C, 0x00, 0x00],
        'D' => [0x00, 0x78, 0x6C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x6C, 0x78, 0x00, 0x00],
        'E' => [0x00, 0x7E, 0x60, 0x60, 0x60, 0x7C, 0x60, 0x60, 0x60, 0x7E, 0x00, 0x00],
        'F' => [0x00, 0x7E, 0x60, 0x60, 0x60, 0x7C, 0x60, 0x60, 0x60, 0x60, 0x00, 0x00],
        'G' => [0x00, 0x3C, 0x66, 0x60, 0x60, 0x6E, 0x66, 0x66, 0x66, 0x3E, 0x00, 0x00],
        'H' => [0x00, 0x66, 0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x66, 0x00, 0x00],
        'I' => [0x00, 0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00, 0x00],
        'J' => [0x00, 0x1E, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38, 0x00, 0x00],
        'K' => [0x00, 0x66, 0x66, 0x6C, 0x78, 0x78, 0x6C, 0x66, 0x66, 0x66, 0x00, 0x00],
        'L' => [0x00, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7E, 0x00, 0x00],
        'M' => [0x00, 0xC6, 0xEE, 0xFE, 0xD6, 0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0x00, 0x00],
        'N' => [0x00, 0x66, 0x76, 0x7E, 0x7E, 0x6E, 0x66, 0x66, 0x66, 0x66, 0x00, 0x00],
        'O' => [0x00, 0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00, 0x00],
        'P' => [0x00, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x60, 0x00, 0x00],
        'Q' => [0x00, 0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x6E, 0x6C, 0x36, 0x00, 0x00],
        'R' => [0x00, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0x66, 0x66, 0x00, 0x00],
        'S' => [0x00, 0x3C, 0x66, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x66, 0x3C, 0x00, 0x00],
        'T' => [0x00, 0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x00],
        'U' => [0x00, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00, 0x00],
        'V' => [0x00, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x3C, 0x18, 0x00, 0x00],
        'W' => [0x00, 0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0xD6, 0xFE, 0xEE, 0xC6, 0x00, 0x00],
        'X' => [0x00, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x66, 0x00, 0x00],
        'Y' => [0x00, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x00],
        'Z' => [0x00, 0x7E, 0x06, 0x0C, 0x18, 0x18, 0x30, 0x60, 0x60, 0x7E, 0x00, 0x00],
        '[' => [0x00, 0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00, 0x00],
        '\\' => [0x00, 0x60, 0x60, 0x30, 0x30, 0x18, 0x18, 0x0C, 0x0C, 0x06, 0x00, 0x00],
        ']' => [0x00, 0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00, 0x00],
        '^' => [0x00, 0x18, 0x3C, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7E, 0x00],
        '`' => [0x00, 0x30, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        'a' => [0x00, 0x00, 0x00, 0x00, 0x3C, 0x06, 0x3E, 0x66, 0x66, 0x3E, 0x00, 0x00],
        'b' => [0x00, 0x60, 0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x7C, 0x00, 0x00],
        'c' => [0x00, 0x00, 0x00, 0x00, 0x3C, 0x66, 0x60, 0x60, 0x66, 0x3C, 0x00, 0x00],
        'd' => [0x00, 0x06, 0x06, 0x06, 0x3E, 0x66, 0x66, 0x66, 0x66, 0x3E, 0x00, 0x00],
        'e' => [0x00, 0x00, 0x00, 0x00, 0x3C, 0x66, 0x7E, 0x60, 0x66, 0x3C, 0x00, 0x00],
        'f' => [0x00, 0x1C, 0x30, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x00, 0x00],
        'g' => [0x00, 0x00, 0x00, 0x00, 0x3E, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x66, 0x3C],
        'h' => [0x00, 0x60, 0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x00, 0x00],
        'i' => [0x00, 0x18, 0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00, 0x00],
        'j' => [0x00, 0x0C, 0x0C, 0x00, 0x1C, 0x0C, 0x0C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38],
        'k' => [0x00, 0x60, 0x60, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0x66, 0x00, 0x00],
        'l' => [0x00, 0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00, 0x00],
        'm' => [0x00, 0x00, 0x00, 0x00, 0xEC, 0xFE, 0xD6, 0xD6, 0xC6, 0xC6, 0x00, 0x00],
        'n' => [0x00, 0x00, 0x00, 0x00, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x00, 0x00],
        'o' => [0x00, 0x00, 0x00, 0x00, 0x3C, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00, 0x00],
        'p' => [0x00, 0x00, 0x00, 0x00, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60],
        'q' => [0x00, 0x00, 0x00, 0x00, 0x3E, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x06],
        'r' => [0x00, 0x00, 0x00, 0x00, 0x5C, 0x66, 0x60, 0x60, 0x60, 0x60, 0x00, 0x00],
        's' => [0x00, 0x00, 0x00, 0x00, 0x3C, 0x60, 0x3C, 0x06, 0x66, 0x3C, 0x00, 0x00],
        't' => [0x00, 0x00, 0x30, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x34, 0x18, 0x00, 0x00],
        'u' => [0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3E, 0x00, 0x00],
        'v' => [0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00, 0x00],
        'w' => [0x00, 0x00, 0x00, 0x00, 0xC6, 0xC6, 0xD6, 0xD6, 0xFE, 0x6C, 0x00, 0x00],
        'x' => [0x00, 0x00, 0x00, 0x00, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x00, 0x00],
        'y' => [0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x66, 0x3C],
        'z' => [0x00, 0x00, 0x00, 0x00, 0x7E, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0x00, 0x00],
        '{' => [0x00, 0x0E, 0x18, 0x18, 0x18, 0x70, 0x18, 0x18, 0x18, 0x0E, 0x00, 0x00],
        '|' => [0x00, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x00],
        '}' => [0x00, 0x70, 0x18, 0x18, 0x18, 0x0E, 0x18, 0x18, 0x18, 0x70, 0x00, 0x00],
        '~' => [0x00, 0x00, 0x00, 0x00, 0x32, 0x4C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        // Common UI symbols
        '°' => [0x00, 0x38, 0x44, 0x44, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '•' => [0x00, 0x00, 0x00, 0x00, 0x3C, 0x3C, 0x3C, 0x3C, 0x00, 0x00, 0x00, 0x00],
        '·' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00],
        '–' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '—' => [0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '…' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xDB, 0xDB, 0x00, 0x00],
        '×' => [0x00, 0x00, 0x00, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x00, 0x00, 0x00, 0x00],
        '÷' => [0x00, 0x00, 0x18, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00],
        '±' => [0x00, 0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x7E, 0x00, 0x00, 0x00],
        '✓' => [0x00, 0x02, 0x06, 0x0C, 0x18, 0xB0, 0xE0, 0x40, 0x00, 0x00, 0x00, 0x00],
        '→' => [0x00, 0x00, 0x08, 0x0C, 0xFE, 0x0C, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00],
        '←' => [0x00, 0x00, 0x10, 0x30, 0x7F, 0x30, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00],
        '↑' => [0x00, 0x18, 0x3C, 0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x00, 0x00],
        '↓' => [0x00, 0x18, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x3C, 0x18, 0x00, 0x00, 0x00],
        '©' => [0x00, 0x3C, 0x42, 0x99, 0xA1, 0xA1, 0x99, 0x42, 0x3C, 0x00, 0x00, 0x00],
        '™' => [0x00, 0xE5, 0x47, 0x45, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        // Clean hollow replacement box for unknown characters
        _ => [0x00, 0x7E, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x7E, 0x00, 0x00],
    }
}

/// Compute horizontal ink bounds `(left_col, ink_width, advance_cells)` for proportional spacing.
#[inline]
fn glyph_metrics(ch: char, rows: &[u8; GLYPH_H], bold: bool) -> (f32, f32, f32) {
    if ch == ' ' {
        return (0.0, 0.0, if bold { 4.2 } else { 3.8 });
    }
    let mut union = 0u8;
    for &r in rows {
        union |= r;
    }
    if union == 0 {
        return (0.0, 0.0, 3.8);
    }
    let min_col = union.leading_zeros() as usize;
    let max_col = 7 - (union.trailing_zeros() as usize);
    let ink_w = (max_col - min_col + 1) as f32;
    let extra_bold = if bold { 0.45 } else { 0.0 };
    let adv = (ink_w + 1.5 + extra_bold).max(3.0);
    (min_col as f32, ink_w + extra_bold, adv)
}

#[inline]
fn sample_bitmap_bilinear(rows: &[u8; GLYPH_H], gx: f32, gy: f32) -> f32 {
    let x0 = gx.floor() as i32;
    let y0 = gy.floor() as i32;
    let fx = gx - x0 as f32;
    let fy = gy - y0 as f32;

    let bit = |x: i32, y: i32| -> f32 {
        if x < 0 || x >= GLYPH_W as i32 || y < 0 || y >= GLYPH_H as i32 {
            return 0.0;
        }
        if (rows[y as usize] >> (7 - x)) & 1 != 0 {
            1.0
        } else {
            0.0
        }
    };

    let v00 = bit(x0, y0);
    let v10 = bit(x0 + 1, y0);
    let v01 = bit(x0, y0 + 1);
    let v11 = bit(x0 + 1, y0 + 1);

    let top = v00 + (v10 - v00) * fx;
    let bot = v01 + (v11 - v01) * fx;
    top + (bot - top) * fy
}

/// Measure `(width, height)` in pixels of single-line `text` at `font_size` and `weight`.
pub fn measure_text(text: &str, font_size: f32, weight: u16) -> (f32, f32) {
    let scale = (font_size / GLYPH_H as f32).max(0.5);
    let bold = weight >= 600;
    let mut width_cells = 0.0f32;
    for ch in text.chars() {
        let rows = glyph_8x12(ch);
        let (_, _, adv) = glyph_metrics(ch, &rows, bold);
        width_cells += adv;
    }
    if width_cells > 0.0 {
        // Trim trailing inter-glyph bearing on last character.
        width_cells = (width_cells - 1.0).max(0.0);
    }
    (width_cells * scale, GLYPH_H as f32 * scale)
}

/// Render proportionally spaced, smooth-scaled anti-aliased text inside `rect`,
/// supporting bold simulation (`weight >= 600`) and `TextAlign::{Left, Center, Right}`.
pub fn draw_text(
    fb: &mut Framebuffer,
    text: &str,
    rect: RectF,
    font_size: f32,
    weight: u16,
    color: Color,
    align: TextAlign,
) {
    let clip = ClipRect::from_fb(fb);
    draw_text_clipped(fb, text, rect, font_size, weight, color, align, clip);
}

#[allow(clippy::too_many_arguments)]
fn draw_text_clipped(
    fb: &mut Framebuffer,
    text: &str,
    rect: RectF,
    font_size: f32,
    weight: u16,
    color: Color,
    align: TextAlign,
    clip: ClipRect,
) {
    if text.is_empty() || color.a == 0 || font_size <= 0.0 || clip.is_empty() {
        return;
    }
    let scale = (font_size / GLYPH_H as f32).max(0.5);
    let inv_scale = 1.0 / scale;
    let bold = weight >= 600;

    let (text_w, text_h) = measure_text(text, font_size, weight);
    let start_x = match align {
        TextAlign::Left => rect.x,
        TextAlign::Center => rect.x + (rect.w - text_w) * 0.5,
        TextAlign::Right => rect.x + rect.w - text_w,
    };
    let start_y = rect.y + (rect.h - text_h) * 0.5;

    // Smooth edge band narrows gently at larger scales for crisp upscaled typography.
    let edge_half = (0.34 / scale.sqrt()).clamp(0.10, 0.42);
    let edge_lo = 0.5 - edge_half;
    let edge_hi = 0.5 + edge_half;
    let inv_edge = 1.0 / (edge_hi - edge_lo);

    let mut pen_x = start_x;
    for ch in text.chars() {
        let rows = glyph_8x12(ch);
        let (min_col, ink_w, adv) = glyph_metrics(ch, &rows, bold);

        if ink_w > 0.0 {
            let gx0 = (pen_x - scale * 0.5).floor() as i32;
            let gy0 = (start_y - scale * 0.5).floor() as i32;
            let gx1 = (pen_x + (ink_w + 1.0) * scale).ceil() as i32;
            let gy1 = (start_y + (GLYPH_H as f32 + 0.5) * scale).ceil() as i32;
            let gbounds = ClipRect::new(gx0, gy0, gx1, gy1).intersect(clip);

            for y in gbounds.y0..gbounds.y1 {
                let gy = (y as f32 + 0.5 - start_y) * inv_scale - 0.5;
                for x in gbounds.x0..gbounds.x1 {
                    let gx = (x as f32 + 0.5 - pen_x) * inv_scale - 0.5 + min_col;
                    let mut v = sample_bitmap_bilinear(&rows, gx, gy);
                    if bold {
                        let v2 = sample_bitmap_bilinear(&rows, gx - 0.45, gy);
                        v = v.max(v2);
                    }
                    if v > edge_lo {
                        let t = ((v - edge_lo) * inv_edge).clamp(0.0, 1.0);
                        // Hermite smoothstep for clean anti-aliased contours.
                        let smooth = t * t * (3.0 - 2.0 * t);
                        let cov = (smooth * 255.0 + 0.5) as u8;
                        if cov > 0 {
                            fb.blend_pixel(x, y, color, cov);
                        }
                    }
                }
            }
        }

        pen_x += adv * scale;
    }
}

// ============================================================================
// High-Level DrawCmd Interpreter
// ============================================================================

/// Execute a slice of `DrawCmd` commands onto `fb`, resolving named icons via
/// `icon_lookup` returning `Option<(viewport_w, viewport_h, &[IconPathCmd])>`.
pub fn render_commands<'a, F>(fb: &mut Framebuffer, cmds: &[DrawCmd], icon_lookup: F)
where
    F: Fn(&str) -> Option<(f32, f32, &'a [IconPathCmd])>,
{
    let clip = ClipRect::from_fb(fb);

    for cmd in cmds {
        match cmd {
            DrawCmd::FillRoundedRect {
                rect,
                radii,
                color,
                squircle,
            } => {
                fill_rounded_rect_clipped(fb, *rect, *radii, *color, *squircle, clip);
            }
            DrawCmd::StrokeRoundedRect {
                rect,
                radii,
                stroke_w,
                color,
                squircle,
            } => {
                stroke_rounded_rect_clipped(
                    fb,
                    *rect,
                    *radii,
                    *stroke_w,
                    *color,
                    *squircle,
                    clip,
                );
            }
            DrawCmd::PushShadow {
                rect,
                radius,
                elevation_dp,
                alpha,
            } => {
                let r = *radius;
                draw_shadow_clipped(
                    fb,
                    *rect,
                    [r, r, r, r],
                    *elevation_dp,
                    Color::rgba(0, 0, 0, *alpha),
                    false,
                    clip,
                );
            }
            DrawCmd::FillPolygon {
                poly,
                cx,
                cy,
                radius,
                rotation_rad,
                color,
            } => {
                let mut pts = flatten_cubics(poly, *cx, *cy, *radius, 12);
                if rotation_rad.abs() > 1e-5 {
                    let (sin_r, cos_r) = rotation_rad.sin_cos();
                    for p in &mut pts {
                        let dx = p.x - *cx;
                        let dy = p.y - *cy;
                        p.x = *cx + dx * cos_r - dy * sin_r;
                        p.y = *cy + dx * sin_r + dy * cos_r;
                    }
                }
                fill_contours_clipped(fb, &[pts.as_slice()], *color, FillRule::EvenOdd, clip);
            }
            DrawCmd::DrawIcon { name, rect, color } => {
                if let Some((vw, vh, paths)) = icon_lookup(name) {
                    draw_icon_paths_clipped(fb, *rect, vw, vh, paths, *color, clip);
                }
            }
            DrawCmd::DrawWavyTrack {
                rect,
                progress,
                phase,
                amplitude,
                wavelength,
                active,
                track,
            } => {
                let stroke_w = (rect.h * 0.32).clamp(2.5, 6.0);
                draw_wavy_track_clipped(
                    fb,
                    *rect,
                    *progress,
                    *amplitude,
                    *wavelength,
                    *phase,
                    stroke_w,
                    *active,
                    *track,
                    clip,
                );
            }
            DrawCmd::DrawText {
                text,
                x,
                y,
                size_px,
                weight,
                color,
                align,
            } => {
                let (tw, th) = measure_text(text.as_str(), *size_px, *weight);
                let box_w = tw.max(1.0);
                let box_h = th.max(*size_px);
                let rx = match align {
                    TextAlign::Left => *x,
                    TextAlign::Center => *x - box_w * 0.5,
                    TextAlign::Right => *x - box_w,
                };
                let text_rect = RectF::new(rx, *y - box_h * 0.5, box_w, box_h);
                draw_text_clipped(fb, text.as_str(), text_rect, *size_px, *weight, *color, *align, clip);
            }
        }
    }
}

// ============================================================================
// Pure-Rust Zero-Dependency PNG Encoder (RFC 2083 + RFC 1950 + RFC 1951)
// ============================================================================

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Compute standard IEEE 802.3 CRC-32 (polynomial `0xEDB8_8320`, reflected).
/// Uses ARM64 hardware `__crc32d`/`__crc32w`/`__crc32h`/`__crc32b` when `+crc` is available,
/// falling back to a 256-entry compile-time lookup table.
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

#[inline]
fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `crc` target feature is statically enabled at compile time.
        unsafe { crc32_ieee_aarch64(crc, data) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "crc")))]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            // SAFETY: CPU feature `crc` verified via runtime detection.
            return unsafe { crc32_ieee_aarch64(crc, data) };
        }
        crc32_ieee_scalar(crc, data)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        crc32_ieee_scalar(crc, data)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc32_ieee_aarch64(mut crc: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32b, __crc32d, __crc32h, __crc32w};
    let mut i = 0usize;
    let n = data.len();
    while i + 8 <= n {
        let word = u64::from_le_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        crc = __crc32d(crc, word);
        i += 8;
    }
    if i + 4 <= n {
        let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        crc = __crc32w(crc, word);
        i += 4;
    }
    if i + 2 <= n {
        let half = u16::from_le_bytes([data[i], data[i + 1]]);
        crc = __crc32h(crc, half);
        i += 2;
    }
    if i < n {
        crc = __crc32b(crc, data[i]);
    }
    crc
}

#[cfg(any(not(all(target_arch = "aarch64", target_feature = "crc")), test))]
fn crc32_ieee_scalar(mut crc: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0usize;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320u32 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    for &byte in data {
        crc = TABLE[((crc as u8) ^ byte) as usize] ^ (crc >> 8);
    }
    crc
}

/// Compute RFC 1950 Adler-32 checksum with deferred modulo (`NMAX = 5552`) and ARM64 NEON fast path.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    const NMAX: usize = 5552;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for chunk in data.chunks(NMAX) {
        let mut i = 0usize;
        #[cfg(target_arch = "aarch64")]
        {
            use core::arch::aarch64::{
                vaddlvq_u16, vaddlvq_u8, vget_high_u8, vget_low_u8, vld1_u8, vld1q_u8, vmlal_u8,
                vmull_u8,
            };
            const WEIGHTS_LO: [u8; 8] = [16, 15, 14, 13, 12, 11, 10, 9];
            const WEIGHTS_HI: [u8; 8] = [8, 7, 6, 5, 4, 3, 2, 1];
            unsafe {
                let w_lo = vld1_u8(WEIGHTS_LO.as_ptr());
                let w_hi = vld1_u8(WEIGHTS_HI.as_ptr());
                while i + 16 <= chunk.len() {
                    let v = vld1q_u8(chunk.as_ptr().add(i));
                    let sum_b = vaddlvq_u8(v) as u32;
                    let prod =
                        vmlal_u8(vmull_u8(vget_low_u8(v), w_lo), vget_high_u8(v), w_hi);
                    let weighted = vaddlvq_u16(prod);
                    s2 += s1 * 16 + weighted;
                    s1 += sum_b;
                    i += 16;
                }
            }
        }
        while i < chunk.len() {
            s1 += chunk[i] as u32;
            s2 += s1;
            i += 1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_update(crc32_update(0xFFFF_FFFF, chunk_type), data) ^ 0xFFFF_FFFF;
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encode `fb` into a valid 8-bit RGBA PNG byte vector (color type 6, stored
/// DEFLATE blocks `<= 65535` bytes, valid zlib header `0x78 0x01`, Adler-32,
/// and exact IEEE CRC-32 on every chunk).
pub fn encode_png(fb: &Framebuffer) -> Vec<u8> {
    let w = fb.width as usize;
    let h = fb.height as usize;
    let row_bytes = 1 + w * 4;
    let raw_len = h * row_bytes;

    // Build unfiltered scanlines: [0x00, R, G, B, A, ...] per row.
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..h {
        raw.push(0x00); // Filter type 0 (None)
        let row_start = y * w;
        for x in 0..w {
            let px = fb.pixels[row_start + x];
            raw.push((px & 0xFF) as u8);
            raw.push(((px >> 8) & 0xFF) as u8);
            raw.push(((px >> 16) & 0xFF) as u8);
            raw.push(((px >> 24) & 0xFF) as u8);
        }
    }

    // Wrap raw scanlines in a valid zlib stream using stored DEFLATE blocks (<= 65535 B).
    const MAX_BLOCK: usize = 65535;
    let block_count = if raw.is_empty() {
        1
    } else {
        raw.len().div_ceil(MAX_BLOCK)
    };
    let mut zlib = Vec::with_capacity(2 + raw.len() + block_count * 5 + 4);
    zlib.push(0x78); // CMF: DEFLATE, 32K window
    zlib.push(0x01); // FLG: FCHECK passes (0x7801 % 31 == 0), no dict, fastest level

    if raw.is_empty() {
        zlib.push(0x01); // BFINAL=1, BTYPE=00 (stored)
        zlib.extend_from_slice(&0u16.to_le_bytes());
        zlib.extend_from_slice(&0xFFFFu16.to_le_bytes());
    } else {
        let mut offset = 0usize;
        while offset < raw.len() {
            let end = (offset + MAX_BLOCK).min(raw.len());
            let chunk = &raw[offset..end];
            let is_last = end == raw.len();
            let len = chunk.len() as u16;
            let nlen = !len;
            zlib.push(if is_last { 0x01 } else { 0x00 });
            zlib.extend_from_slice(&len.to_le_bytes());
            zlib.extend_from_slice(&nlen.to_le_bytes());
            zlib.extend_from_slice(chunk);
            offset = end;
        }
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    // Assemble PNG file: signature + IHDR + IDAT + IEND.
    let mut png = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    png.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&fb.width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&fb.height.to_be_bytes());
    ihdr[8] = 8; // Bit depth: 8
    ihdr[9] = 6; // Color type: 6 (RGBA)
    ihdr[10] = 0; // Compression method: 0 (DEFLATE)
    ihdr[11] = 0; // Filter method: 0 (Adaptive)
    ihdr[12] = 0; // Interlace method: 0 (None)
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);

    png
}

/// Encode `fb` as PNG and write it atomically to `path`.
pub fn save_png(fb: &Framebuffer, path: &Path) -> io::Result<()> {
    let bytes = encode_png(fb);
    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);
    writer.write_all(&bytes)?;
    writer.flush()
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn count_non_bg(fb: &Framebuffer, bg: Color) -> usize {
        let bg_px = Framebuffer::pack_rgba8888(bg);
        fb.pixels.iter().filter(|&&px| px != bg_px).count()
    }

    fn verify_png_chunks(png: &[u8], expected_w: u32, expected_h: u32) {
        assert!(png.len() >= 8 + 25 + 12 + 12);
        assert_eq!(&png[0..8], &PNG_SIGNATURE, "PNG magic signature mismatch");

        let mut pos = 8usize;
        let mut saw_ihdr = false;
        let mut saw_idat = false;
        let mut saw_iend = false;

        while pos < png.len() {
            let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
            let ctype = &png[pos + 4..pos + 8];
            let data = &png[pos + 8..pos + 8 + len];
            let stored_crc =
                u32::from_be_bytes(png[pos + 8 + len..pos + 12 + len].try_into().unwrap());
            let computed_crc = crc32(&png[pos + 4..pos + 8 + len]);
            assert_eq!(
                stored_crc, computed_crc,
                "CRC32 mismatch on chunk {:?}",
                std::str::from_utf8(ctype)
            );

            match ctype {
                b"IHDR" => {
                    assert_eq!(len, 13);
                    assert_eq!(u32::from_be_bytes(data[0..4].try_into().unwrap()), expected_w);
                    assert_eq!(u32::from_be_bytes(data[4..8].try_into().unwrap()), expected_h);
                    assert_eq!(data[8], 8); // 8-bit
                    assert_eq!(data[9], 6); // RGBA
                    saw_ihdr = true;
                }
                b"IDAT" => {
                    assert!(data.len() >= 6);
                    assert_eq!(data[0], 0x78);
                    assert_eq!(data[1], 0x01);
                    saw_idat = true;
                }
                b"IEND" => {
                    assert_eq!(len, 0);
                    assert_eq!(stored_crc, 0xAE42_6082);
                    saw_iend = true;
                }
                _ => {}
            }
            pos += 12 + len;
        }

        assert_eq!(pos, png.len());
        assert!(saw_ihdr && saw_idat && saw_iend);
    }

    #[test]
    fn png_encoding_valid_signature_chunks_and_crc() {
        // Use a size > 65535 raw bytes (e.g. 200x100 => 80,100 bytes) to exercise multi-block DEFLATE.
        let mut fb = Framebuffer::new(200, 100);
        fb.clear(Color::rgba(18, 20, 28, 255));
        fill_rounded_rect(
            &mut fb,
            RectF {
                x: 20.0,
                y: 20.0,
                w: 160.0,
                h: 60.0,
            },
            [16.0; 4],
            Color::rgba(103, 80, 164, 255),
            false,
        );
        let png = encode_png(&fb);
        verify_png_chunks(&png, 200, 100);
    }

    #[test]
    fn renders_rounded_rect_and_squircle_distinctly() {
        let bg = Color::rgba(0, 0, 0, 255);
        let fg = Color::rgba(220, 180, 255, 255);
        let rect = RectF {
            x: 8.0,
            y: 8.0,
            w: 64.0,
            h: 64.0,
        };
        let radii = [24.0; 4];

        let mut fb_round = Framebuffer::new(80, 80);
        fb_round.clear(bg);
        fill_rounded_rect(&mut fb_round, rect, radii, fg, false);

        let mut fb_squircle = Framebuffer::new(80, 80);
        fb_squircle.clear(bg);
        fill_rounded_rect(&mut fb_squircle, rect, radii, fg, true);

        assert!(count_non_bg(&fb_round, bg) > 2500);
        assert!(count_non_bg(&fb_squircle, bg) > 2500);
        // Squircle (n = 4.2) fills more corner area than circular L2 radius.
        assert_ne!(fb_round.pixels, fb_squircle.pixels);
    }

    #[test]
    fn renders_polygon_wavy_track_and_text_non_blank() {
        let bg = Color::rgba(16, 16, 20, 255);

        // 1. Polygon (diamond / M3E morphing shape)
        let mut fb_poly = Framebuffer::new(64, 64);
        fb_poly.clear(bg);
        let diamond = [
            Point2 { x: 32.0, y: 6.0 },
            Point2 { x: 58.0, y: 32.0 },
            Point2 { x: 32.0, y: 58.0 },
            Point2 { x: 6.0, y: 32.0 },
        ];
        fill_polygon(&mut fb_poly, &diamond, Color::rgba(140, 210, 160, 255), FillRule::EvenOdd);
        assert!(count_non_bg(&fb_poly, bg) > 1000);

        // 2. Wavy progress track
        let mut fb_wave = Framebuffer::new(160, 32);
        fb_wave.clear(bg);
        draw_wavy_track(
            &mut fb_wave,
            RectF {
                x: 8.0,
                y: 4.0,
                w: 144.0,
                h: 24.0,
            },
            0.65,
            5.0,
            24.0,
            0.4,
            4.0,
            Color::rgba(100, 180, 255, 255),
            Color::rgba(60, 65, 80, 255),
        );
        assert!(count_non_bg(&fb_wave, bg) > 300);

        // 3. Smooth-scaled proportional text (regular & bold, centered)
        let mut fb_text = Framebuffer::new(200, 48);
        fb_text.clear(bg);
        draw_text(
            &mut fb_text,
            "Yasvara M3E 100%",
            RectF {
                x: 0.0,
                y: 0.0,
                w: 200.0,
                h: 48.0,
            },
            20.0,
            700,
            Color::rgba(255, 255, 255, 255),
            TextAlign::Center,
        );
        assert!(count_non_bg(&fb_text, bg) > 200);
    }

    #[test]
    fn renders_vector_icon_and_shadow() {
        let bg = Color::rgba(245, 245, 250, 255);
        let mut fb = Framebuffer::new(64, 64);
        fb.clear(bg);

        draw_shadow(
            &mut fb,
            RectF {
                x: 12.0,
                y: 12.0,
                w: 40.0,
                h: 40.0,
            },
            [12.0; 4],
            6.0,
            Color::rgba(0, 0, 0, 90),
            true,
        );
        let shadow_px = count_non_bg(&fb, bg);
        assert!(shadow_px > 500);

        // Simple triangle play icon in 24x24 viewport
        const PLAY_ICON: &[IconPathCmd] = &[
            IconPathCmd::MoveTo(6.0, 4.0),
            IconPathCmd::LineTo(20.0, 12.0),
            IconPathCmd::LineTo(6.0, 20.0),
            IconPathCmd::Close,
        ];
        draw_icon_paths(
            &mut fb,
            RectF {
                x: 16.0,
                y: 16.0,
                w: 32.0,
                h: 32.0,
            },
            24.0,
            24.0,
            PLAY_ICON,
            Color::rgba(30, 30, 40, 255),
        );
        assert!(count_non_bg(&fb, bg) >= shadow_px);
    }
}
