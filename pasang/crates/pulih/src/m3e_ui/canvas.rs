// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust anti-aliased 2D software rasterizer, vector icon renderer,
//! 5x7 bitmap font, zero-overlap hit-box registry, and fast DRM/KMS XRGB8888
//! scaled blitter for Pulih Recovery's M3E UI (`std` only, zero external crates).

/// Reference logical canvas width (9:20 mobile portrait).
pub const PHONE_W: u32 = 540;

/// Reference logical canvas height (9:20 mobile portrait).
pub const PHONE_H: u32 = 1200;

/// Exact 2x integer-divisible HiDPI backing width (`640 * 2 = 1280` physical pixels).
pub const BUF_W_2X: u32 = 640;

/// Exact 2x integer-divisible HiDPI backing height (`1386 * 2 = 2772` physical pixels).
pub const BUF_H_2X: u32 = 1386;

// ============================================================================
// 1. Zero-Overlap HitBox Tracker
// ============================================================================

/// Axis-aligned interactive hit target bound to a z-layer.
#[derive(Clone, Debug)]
pub struct HitBox {
    pub id: String,
    pub layer: u8,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl HitBox {
    /// Returns `true` if two hit boxes on the same layer overlap beyond epsilon.
    pub fn intersects(&self, other: &Self) -> bool {
        if self.layer != other.layer {
            return false;
        }
        const EPS: f32 = 0.25;
        self.x + EPS < other.x + other.w
            && other.x + EPS < self.x + self.w
            && self.y + EPS < other.y + other.h
            && other.y + EPS < self.y + self.h
    }
}

/// Layer-aware registry for UI touch hit-testing and overlap verification.
#[derive(Default, Clone, Debug)]
pub struct HitBoxRegistry {
    pub boxes: Vec<HitBox>,
}

impl HitBoxRegistry {
    /// Creates an empty hit-box registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes all registered hit boxes.
    pub fn clear(&mut self) {
        self.boxes.clear();
    }

    /// Registers a new interactive hit box on the given z-layer.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        id: impl Into<String>,
        layer: u8,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
    ) {
        self.boxes.push(HitBox {
            id: id.into(),
            layer,
            x,
            y,
            w,
            h,
        });
    }

    /// Returns the topmost hit box containing `(px, py)` (highest layer, latest registered).
    pub fn hit_test(&self, px: f32, py: f32) -> Option<&HitBox> {
        let max_layer = self.boxes.iter().map(|b| b.layer).max().unwrap_or(0);
        for layer in (0..=max_layer).rev() {
            for b in self.boxes.iter().rev() {
                if b.layer == layer
                    && px >= b.x
                    && px <= b.x + b.w
                    && py >= b.y
                    && py <= b.y + b.h
                {
                    return Some(b);
                }
            }
        }
        None
    }

    /// Returns all same-layer overlapping `(id_a, id_b)` pairs.
    pub fn find_overlaps(&self) -> Vec<(String, String)> {
        let mut overlaps = Vec::new();
        for i in 0..self.boxes.len() {
            for j in (i + 1)..self.boxes.len() {
                if self.boxes[i].intersects(&self.boxes[j]) {
                    overlaps.push((self.boxes[i].id.clone(), self.boxes[j].id.clone()));
                }
            }
        }
        overlaps
    }
}

// ============================================================================
// 2. Anti-Aliased Software Rasterizer & Vector Primitives
// ============================================================================

/// Horizontal text alignment for [`Canvas::draw_text`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    Left,
    Center,
    Right,
}

/// Tightly packed RGBA8 software drawing surface.
#[derive(Clone, Debug)]
pub struct Canvas {
    pub w: u32,
    pub h: u32,
    logical_w: u32,
    logical_h: u32,
    pub scale_x: f32,
    pub scale_y: f32,
    pub rgba: Vec<u8>,
    clip_y_min: i32,
    clip_y_max: i32,
}

impl Canvas {
    /// Allocates a `w x h` RGBA8 canvas filled with `bg_argb` (`0xAARRGGBB`) at 1:1 scale.
    pub fn new(w: u32, h: u32, bg_argb: u32) -> Self {
        Self::new_scaled(w, h, w, h, bg_argb)
    }

    /// Allocates a HiDPI `buf_w x buf_h` RGBA8 backing canvas that accepts drawing commands
    /// in `logical_w x logical_h` logical coordinates and scales them cleanly into physical
    /// backing pixels (`scale_x = buf_w / logical_w`, `scale_y = buf_h / logical_h`).
    pub fn new_scaled(
        logical_w: u32,
        logical_h: u32,
        buf_w: u32,
        buf_h: u32,
        bg_argb: u32,
    ) -> Self {
        let mut rgba = vec![0u8; (buf_w as usize) * (buf_h as usize) * 4];
        let (a, r, g, b) = unpack_argb(bg_argb);
        let solid = [r, g, b, a];
        for px in rgba.chunks_exact_mut(4) {
            px.copy_from_slice(&solid);
        }
        let scale_x = if logical_w == 0 || logical_w == buf_w {
            1.0
        } else {
            buf_w as f32 / logical_w as f32
        };
        let scale_y = if logical_h == 0 || logical_h == buf_h {
            1.0
        } else {
            buf_h as f32 / logical_h as f32
        };
        Self {
            w: buf_w,
            h: buf_h,
            logical_w,
            logical_h,
            scale_x,
            scale_y,
            rgba,
            clip_y_min: 0,
            clip_y_max: buf_h as i32,
        }
    }

    /// Returns the logical coordinate dimensions `(logical_w, logical_h)` of this canvas.
    #[inline]
    pub fn logical_size(&self) -> (u32, u32) {
        (self.logical_w, self.logical_h)
    }

    /// Returns the `(scale_x, scale_y)` factors mapping logical coordinates to physical pixels.
    #[inline]
    pub fn scale(&self) -> (f32, f32) {
        (self.scale_x, self.scale_y)
    }

    /// Returns `true` when logical and physical coordinates are 1:1.
    #[inline(always)]
    fn is_unscaled(&self) -> bool {
        self.scale_x == 1.0 && self.scale_y == 1.0
    }

    /// Uniform scale factor for isotropic quantities (radii, stroke widths).
    #[inline(always)]
    fn scale_uniform(&self) -> f32 {
        (self.scale_x + self.scale_y) * 0.5
    }

    /// Resets the vertical clip rect to `[0, self.h]` and fills `self.rgba` in-place
    /// with opaque `[r, g, b, 255]` pixels (zero heap allocation).
    pub fn clear(&mut self, bg: u32) {
        self.clip_y_min = 0;
        self.clip_y_max = self.h as i32;
        let (_a, r, g, b) = unpack_argb(bg);
        let solid = [r, g, b, 255];
        for px in self.rgba.chunks_exact_mut(4) {
            px.copy_from_slice(&solid);
        }
    }

    /// Restricts subsequent drawing operations to logical vertical rows `[min_y, max_y)`,
    /// scaled to physical backing rows and clamped to `[0, self.h as i32]`.
    pub fn set_clip_y(&mut self, min_y: f32, max_y: f32) {
        let h_i32 = self.h as i32;
        let h_f32 = self.h as f32;
        let lo = if min_y.is_nan() {
            0
        } else {
            ((min_y * self.scale_y).floor().clamp(0.0, h_f32) as i32).clamp(0, h_i32)
        };
        let hi = if max_y.is_nan() {
            h_i32
        } else {
            ((max_y * self.scale_y).ceil().clamp(0.0, h_f32) as i32).clamp(0, h_i32)
        };
        self.clip_y_min = lo;
        self.clip_y_max = hi.max(lo);
    }

    /// Resets the vertical clip rect to the full canvas height `[0, self.h as i32]`.
    pub fn clear_clip(&mut self) {
        self.clip_y_min = 0;
        self.clip_y_max = self.h as i32;
    }

    /// Clamps a vertical floating-point range `[y0_f, y1_f]` to `[clip_y_min, clip_y_max)`.
    #[inline(always)]
    fn clip_y_range(&self, y0_f: f32, y1_f: f32) -> (usize, usize) {
        let clip_lo = self.clip_y_min.max(0) as usize;
        let clip_hi = (self.clip_y_max.max(0) as usize).min(self.h as usize);
        if clip_lo >= clip_hi {
            return (0, 0);
        }
        let y0 = (y0_f.floor().max(clip_lo as f32) as usize).min(clip_hi);
        let y1 = (y1_f.ceil().max(clip_lo as f32) as usize).min(clip_hi);
        (y0, y1)
    }

    /// Alpha-blends a single `0xAARRGGBB` pixel with anti-aliasing coverage `cov in [0.0, 1.0]`.
    #[inline]
    pub fn blend_px(&mut self, x: i32, y: i32, argb: u32, cov: f32) {
        if x < 0
            || y < self.clip_y_min
            || x >= self.w as i32
            || y >= self.clip_y_max
            || cov <= 0.001
        {
            return;
        }
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 {
            return;
        }
        let idx = ((y as usize) * (self.w as usize) + (x as usize)) * 4;
        if a == 255 && cov >= 0.999 {
            let px = &mut self.rgba[idx..idx + 4];
            px[0] = sr;
            px[1] = sg;
            px[2] = sb;
            px[3] = 255;
            return;
        }
        let eff_a = ((a as f32) * cov.clamp(0.0, 1.0) + 0.5) as u32;
        if eff_a == 0 {
            return;
        }
        blend_px_u8(&mut self.rgba[idx..idx + 4], sr, sg, sb, eff_a.min(255));
    }

    /// Fills an axis-aligned rectangle with an opaque `alpha == 255` fast path
    /// (zero per-pixel bounds checks or floating-point math).
    pub fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, argb: u32) {
        self.fill_rect_phys(
            x * self.scale_x,
            y * self.scale_y,
            w * self.scale_x,
            h * self.scale_y,
            argb,
        );
    }

    fn fill_rect_phys(&mut self, x: f32, y: f32, w: f32, h: f32, argb: u32) {
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 || w <= 0.0 || h <= 0.0 {
            return;
        }
        let x0 = (x.floor().max(0.0) as usize).min(self.w as usize);
        let x1 = ((x + w).ceil().max(0.0) as usize).min(self.w as usize);
        let (y0, y1) = self.clip_y_range(y, y + h);
        if x0 >= x1 || y0 >= y1 {
            return;
        }

        let stride = self.w as usize * 4;
        if a == 255 {
            for py in y0..y1 {
                let row = &mut self.rgba[py * stride..py * stride + stride];
                fill_span_opaque(row, x0, x1, sr, sg, sb);
            }
        } else {
            for py in y0..y1 {
                let row = &mut self.rgba[py * stride..py * stride + stride];
                blend_span(row, x0, x1, sr, sg, sb, a);
            }
        }
    }

    /// SDF rounded rectangle with independent corner radii `[tl, tr, br, bl]`.
    /// Splits vertically into top corner, straight middle interior (zero `sqrt`),
    /// and bottom corner bands, and fills straight horizontal spans with zero `sqrt`.
    pub fn fill_rrect_corners(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radii: [f32; 4],
        argb: u32,
    ) {
        let su = self.scale_uniform();
        self.fill_rrect_corners_phys(
            x * self.scale_x,
            y * self.scale_y,
            w * self.scale_x,
            h * self.scale_y,
            [
                radii[0] * su,
                radii[1] * su,
                radii[2] * su,
                radii[3] * su,
            ],
            argb,
        );
    }

    fn fill_rrect_corners_phys(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radii: [f32; 4],
        argb: u32,
    ) {
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 || w <= 0.0 || h <= 0.0 {
            return;
        }
        let x0 = ((x - 1.5).floor().max(0.0) as usize).min(self.w as usize);
        let x1 = ((x + w + 1.5).ceil().max(0.0) as usize).min(self.w as usize);
        let (y0, y1) = self.clip_y_range(y - 1.5, y + h + 1.5);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let hw = w * 0.5;
        let hh = h * 0.5;
        let max_r = hw.min(hh);
        let r_tl = radii[0].clamp(0.0, max_r);
        let r_tr = radii[1].clamp(0.0, max_r);
        let r_br = radii[2].clamp(0.0, max_r);
        let r_bl = radii[3].clamp(0.0, max_r);
        let stride = self.w as usize * 4;
        let a_u32 = a as u32;
        let a_f32 = a as f32;

        let r_top_max = r_tl.max(r_tr);
        let r_bot_max = r_bl.max(r_br);
        let mid_y0 = ((y + r_top_max.max(0.5) - 0.5).ceil().max(y0 as f32) as usize).min(y1);
        let mid_y1 =
            ((y + h - r_bot_max.max(0.5) + 0.5).floor().max(mid_y0 as f32) as usize).min(y1);

        // Straight interior horizontal span bounds for the middle vertical band.
        let inner_x0 = ((x + 0.5 - 0.5).ceil().max(x0 as f32) as usize).min(x1);
        let inner_x1 = ((x + w - 0.5 + 0.5).floor().max(inner_x0 as f32) as usize).min(x1);

        // Helper closure to rasterize a single corner-band row with fast middle span.
        let raster_corner_row = |row: &mut [u8], py: usize| {
            let dy = (py as f32 + 0.5) - cy;
            let dy_abs = dy.abs();
            let vert_dist = dy_abs - hh;
            if vert_dist >= 0.5 {
                return;
            }
            let (r_left, r_right) = if dy < 0.0 { (r_tl, r_tr) } else { (r_bl, r_br) };
            let span_x0 =
                ((x + r_left.max(0.5) - 0.5).ceil().max(x0 as f32) as usize).min(x1);
            let span_x1 = ((x + w - r_right.max(0.5) + 0.5)
                .floor()
                .max(span_x0 as f32) as usize)
                .min(x1);

            // Fast middle horizontal span (zero sqrt).
            if span_x0 < span_x1 {
                if vert_dist <= -0.5 {
                    blend_span(row, span_x0, span_x1, sr, sg, sb, a);
                } else {
                    let eff_a = ((a_f32 * (0.5 - vert_dist) + 0.5) as u32).min(255) as u8;
                    if eff_a > 0 {
                        blend_span(row, span_x0, span_x1, sr, sg, sb, eff_a);
                    }
                }
            }

            // Left corner region [x0..span_x0].
            if x0 < span_x0 {
                let qy_l = dy_abs - (hh - r_left);
                let outer_r = r_left + 0.5;
                let inner_r = (r_left - 0.5).max(0.0);
                let outer_r2 = outer_r * outer_r;
                let inner_r2 = inner_r * inner_r;
                let qy_l2 = qy_l * qy_l;
                for px in x0..span_x0 {
                    let dx = (px as f32 + 0.5) - cx;
                    let r = if dx < 0.0 { r_left } else { r_right };
                    let qx = dx.abs() - (hw - r);
                    let qy = if dx < 0.0 { qy_l } else { dy_abs - (hh - r) };
                    if qx > 0.0 && qy > 0.0 {
                        let d2 = if dx < 0.0 {
                            qx * qx + qy_l2
                        } else {
                            qx * qx + qy * qy
                        };
                        let (or2, ir2) = if dx < 0.0 {
                            (outer_r2, inner_r2)
                        } else {
                            let or = r + 0.5;
                            let ir = (r - 0.5).max(0.0);
                            (or * or, ir * ir)
                        };
                        if d2 >= or2 {
                            continue;
                        }
                        let idx = px * 4;
                        if d2 <= ir2 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                        } else {
                            let dist = d2.sqrt() - r;
                            let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                            if eff_a > 0 {
                                blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                            }
                        }
                    } else {
                        let dist = qx.max(qy) - r;
                        if dist >= 0.5 {
                            continue;
                        }
                        let idx = px * 4;
                        if dist <= -0.5 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                        } else {
                            let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                            if eff_a > 0 {
                                blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                            }
                        }
                    }
                }
            }

            // Right corner region [span_x1..x1].
            if span_x1 < x1 {
                let qy_r = dy_abs - (hh - r_right);
                let outer_r = r_right + 0.5;
                let inner_r = (r_right - 0.5).max(0.0);
                let outer_r2 = outer_r * outer_r;
                let inner_r2 = inner_r * inner_r;
                let qy_r2 = qy_r * qy_r;
                for px in span_x1..x1 {
                    let dx = (px as f32 + 0.5) - cx;
                    let r = if dx < 0.0 { r_left } else { r_right };
                    let qx = dx.abs() - (hw - r);
                    let qy = if dx < 0.0 { dy_abs - (hh - r) } else { qy_r };
                    if qx > 0.0 && qy > 0.0 {
                        let d2 = if dx < 0.0 {
                            qx * qx + qy * qy
                        } else {
                            qx * qx + qy_r2
                        };
                        let (or2, ir2) = if dx < 0.0 {
                            let or = r + 0.5;
                            let ir = (r - 0.5).max(0.0);
                            (or * or, ir * ir)
                        } else {
                            (outer_r2, inner_r2)
                        };
                        if d2 >= or2 {
                            continue;
                        }
                        let idx = px * 4;
                        if d2 <= ir2 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                        } else {
                            let dist = d2.sqrt() - r;
                            let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                            if eff_a > 0 {
                                blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                            }
                        }
                    } else {
                        let dist = qx.max(qy) - r;
                        if dist >= 0.5 {
                            continue;
                        }
                        let idx = px * 4;
                        if dist <= -0.5 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                        } else {
                            let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                            if eff_a > 0 {
                                blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                            }
                        }
                    }
                }
            }
        };

        // 1. Top corner band.
        for py in y0..mid_y0 {
            let row = &mut self.rgba[py * stride..py * stride + stride];
            raster_corner_row(row, py);
        }

        // 2. Middle straight-edge band (zero sqrt!).
        for py in mid_y0..mid_y1 {
            let row = &mut self.rgba[py * stride..py * stride + stride];
            // Left AA edge (at most 1-2 px).
            for px in x0..inner_x0 {
                let dist = ((px as f32 + 0.5) - cx).abs() - hw;
                if dist < 0.5 {
                    let idx = px * 4;
                    if dist <= -0.5 {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                    } else {
                        let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                        if eff_a > 0 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                        }
                    }
                }
            }
            // Full-width interior span.
            blend_span(row, inner_x0, inner_x1, sr, sg, sb, a);
            // Right AA edge (at most 1-2 px).
            for px in inner_x1..x1 {
                let dist = ((px as f32 + 0.5) - cx).abs() - hw;
                if dist < 0.5 {
                    let idx = px * 4;
                    if dist <= -0.5 {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                    } else {
                        let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                        if eff_a > 0 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                        }
                    }
                }
            }
        }

        // 3. Bottom corner band.
        for py in mid_y1..y1 {
            let row = &mut self.rgba[py * stride..py * stride + stride];
            raster_corner_row(row, py);
        }
    }

    /// Fills a uniform-radius rounded rectangle.
    pub fn fill_rrect(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, argb: u32) {
        self.fill_rrect_corners(x, y, w, h, [r, r, r, r], argb);
    }

    /// Strokes a uniform-radius rounded rectangle outline.
    #[allow(clippy::too_many_arguments)]
    pub fn stroke_rrect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        r: f32,
        stroke_w: f32,
        argb: u32,
    ) {
        let su = self.scale_uniform();
        self.stroke_rrect_phys(
            x * self.scale_x,
            y * self.scale_y,
            w * self.scale_x,
            h * self.scale_y,
            r * su,
            stroke_w * su,
            argb,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn stroke_rrect_phys(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        r: f32,
        stroke_w: f32,
        argb: u32,
    ) {
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 || w <= 0.0 || h <= 0.0 || stroke_w <= 0.0 {
            return;
        }
        let x0 = ((x - stroke_w - 1.5).floor().max(0.0) as usize).min(self.w as usize);
        let x1 = ((x + w + stroke_w + 1.5).ceil().max(0.0) as usize).min(self.w as usize);
        let (y0, y1) = self.clip_y_range(y - stroke_w - 1.5, y + h + stroke_w + 1.5);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let hw = w * 0.5;
        let hh = h * 0.5;
        let rr = r.clamp(0.0, hw.min(hh));
        let half_s = stroke_w * 0.5;
        let half_s_aa = half_s + 0.5;
        let stride = self.w as usize * 4;
        let a_f32 = a as f32;
        let skip_inner_y_thresh = hh - rr.max(half_s_aa);
        let left_end = ((x + half_s_aa + 0.5).ceil().max(x0 as f32) as usize).min(x1);
        let right_start =
            ((x + w - half_s_aa - 0.5).floor().max(left_end as f32) as usize).min(x1);

        for py in y0..y1 {
            let dy_abs = ((py as f32 + 0.5) - cy).abs();
            let qy = dy_abs - (hh - rr);
            let row = &mut self.rgba[py * stride..py * stride + stride];
            if dy_abs <= skip_inner_y_thresh && left_end < right_start {
                for px in (x0..left_end).chain(right_start..x1) {
                    let dist = ((px as f32 + 0.5) - cx).abs() - hw;
                    let cov = half_s_aa - dist.abs();
                    if cov > 0.0 {
                        let eff_a = (a_f32 * cov.min(1.0) + 0.5) as u32;
                        if eff_a > 0 {
                            let idx = px * 4;
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                        }
                    }
                }
            } else {
                for px in x0..x1 {
                    let dx = (px as f32 + 0.5) - cx;
                    let qx = dx.abs() - (hw - rr);
                    let dist = if qx > 0.0 && qy > 0.0 {
                        (qx * qx + qy * qy).sqrt() - rr
                    } else {
                        qx.max(qy) - rr
                    };
                    let cov = half_s_aa - dist.abs();
                    if cov > 0.0 {
                        let eff_a = (a_f32 * cov.min(1.0) + 0.5) as u32;
                        if eff_a > 0 {
                            let idx = px * 4;
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                        }
                    }
                }
            }
        }
    }

    /// Continuous squircle (superellipse corner smoothing) for authentic iOS cards/icons.
    /// Fast-paths the straight interior and horizontal spans with zero `powf(4.2)` calls,
    /// evaluating the superellipse only on the 4 corner regions.
    pub fn fill_squircle(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, argb: u32) {
        let su = self.scale_uniform();
        self.fill_squircle_phys(
            x * self.scale_x,
            y * self.scale_y,
            w * self.scale_x,
            h * self.scale_y,
            r * su,
            argb,
        );
    }

    fn fill_squircle_phys(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, argb: u32) {
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 || w <= 0.0 || h <= 0.0 {
            return;
        }
        let x0 = ((x - 1.5).floor().max(0.0) as usize).min(self.w as usize);
        let x1 = ((x + w + 1.5).ceil().max(0.0) as usize).min(self.w as usize);
        let (y0, y1) = self.clip_y_range(y - 1.5, y + h + 1.5);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let hw = w * 0.5;
        let hh = h * 0.5;
        let rr = (r * 1.18).clamp(0.0, hw.min(hh));
        let n = 4.2f32;
        let inv_n = 1.0 / n;
        let outer_r_pow = (rr + 0.5).powf(n);
        let inner_r_pow = (rr - 0.5).max(0.0).powf(n);
        let stride = self.w as usize * 4;
        let a_u32 = a as u32;
        let a_f32 = a as f32;

        let mid_y0 = ((y + rr.max(0.5) - 0.5).ceil().max(y0 as f32) as usize).min(y1);
        let mid_y1 = ((y + h - rr.max(0.5) + 0.5).floor().max(mid_y0 as f32) as usize).min(y1);

        let inner_x0 = ((x + 0.5 - 0.5).ceil().max(x0 as f32) as usize).min(x1);
        let inner_x1 = ((x + w - 0.5 + 0.5).floor().max(inner_x0 as f32) as usize).min(x1);

        let span_x0 = ((x + rr.max(0.5) - 0.5).ceil().max(x0 as f32) as usize).min(x1);
        let span_x1 = ((x + w - rr.max(0.5) + 0.5).floor().max(span_x0 as f32) as usize).min(x1);

        let raster_corner_row = |row: &mut [u8], py: usize| {
            let dy = ((py as f32 + 0.5) - cy).abs();
            let vert_dist = dy - hh;
            if vert_dist >= 0.5 {
                return;
            }

            // Fast middle horizontal span (zero powf).
            if span_x0 < span_x1 {
                if vert_dist <= -0.5 {
                    blend_span(row, span_x0, span_x1, sr, sg, sb, a);
                } else {
                    let eff_a = ((a_f32 * (0.5 - vert_dist) + 0.5) as u32).min(255) as u8;
                    if eff_a > 0 {
                        blend_span(row, span_x0, span_x1, sr, sg, sb, eff_a);
                    }
                }
            }

            let qy = (dy - (hh - rr)).max(0.0);
            let qy_pow = if qy > 0.0 { qy.powf(n) } else { 0.0 };

            for px in (x0..span_x0).chain(span_x1..x1) {
                let dx = ((px as f32 + 0.5) - cx).abs();
                let qx = (dx - (hw - rr)).max(0.0);
                if qx > 0.0 && qy > 0.0 {
                    let sum = qx.powf(n) + qy_pow;
                    if sum >= outer_r_pow {
                        continue;
                    }
                    let idx = px * 4;
                    if sum <= inner_r_pow {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                    } else {
                        let dist = sum.powf(inv_n) - rr;
                        let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                        if eff_a > 0 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                        }
                    }
                } else {
                    let dist = (dx - hw).max(vert_dist);
                    if dist >= 0.5 {
                        continue;
                    }
                    let idx = px * 4;
                    if dist <= -0.5 {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                    } else {
                        let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                        if eff_a > 0 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                        }
                    }
                }
            }
        };

        // 1. Top corner band.
        for py in y0..mid_y0 {
            let row = &mut self.rgba[py * stride..py * stride + stride];
            raster_corner_row(row, py);
        }

        // 2. Middle straight-edge band (zero powf!).
        for py in mid_y0..mid_y1 {
            let row = &mut self.rgba[py * stride..py * stride + stride];
            for px in x0..inner_x0 {
                let dist = ((px as f32 + 0.5) - cx).abs() - hw;
                if dist < 0.5 {
                    let idx = px * 4;
                    if dist <= -0.5 {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                    } else {
                        let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                        if eff_a > 0 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                        }
                    }
                }
            }
            blend_span(row, inner_x0, inner_x1, sr, sg, sb, a);
            for px in inner_x1..x1 {
                let dist = ((px as f32 + 0.5) - cx).abs() - hw;
                if dist < 0.5 {
                    let idx = px * 4;
                    if dist <= -0.5 {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                    } else {
                        let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                        if eff_a > 0 {
                            blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                        }
                    }
                }
            }
        }

        // 3. Bottom corner band.
        for py in mid_y1..y1 {
            let row = &mut self.rgba[py * stride..py * stride + stride];
            raster_corner_row(row, py);
        }
    }

    /// Fills an anti-aliased circle using squared-distance early reject/accept
    /// so `f32::sqrt` is only evaluated on the 1-pixel anti-aliased perimeter.
    pub fn fill_circle(&mut self, cx: f32, cy: f32, r: f32, argb: u32) {
        let su = self.scale_uniform();
        self.fill_circle_phys(cx * self.scale_x, cy * self.scale_y, r * su, argb);
    }

    fn fill_circle_phys(&mut self, cx: f32, cy: f32, r: f32, argb: u32) {
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 || r <= 0.0 {
            return;
        }
        let x0 = ((cx - r - 1.5).floor().max(0.0) as usize).min(self.w as usize);
        let x1 = ((cx + r + 1.5).ceil().max(0.0) as usize).min(self.w as usize);
        let (y0, y1) = self.clip_y_range(cy - r - 1.5, cy + r + 1.5);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let outer_r = r + 0.5;
        let inner_r = (r - 0.5).max(0.0);
        let outer_r2 = outer_r * outer_r;
        let inner_r2 = inner_r * inner_r;
        let stride = self.w as usize * 4;
        let a_u32 = a as u32;
        let a_f32 = a as f32;

        for py in y0..y1 {
            let dy = (py as f32 + 0.5) - cy;
            let dy2 = dy * dy;
            if dy2 >= outer_r2 {
                continue;
            }
            let row = &mut self.rgba[py * stride..py * stride + stride];
            for px in x0..x1 {
                let dx = (px as f32 + 0.5) - cx;
                let d2 = dx * dx + dy2;
                if d2 >= outer_r2 {
                    continue;
                }
                let idx = px * 4;
                if d2 <= inner_r2 {
                    blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                } else {
                    let cov = outer_r - d2.sqrt();
                    let eff_a = (a_f32 * cov.clamp(0.0, 1.0) + 0.5) as u32;
                    if eff_a > 0 {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                    }
                }
            }
        }
    }

    /// Strokes an anti-aliased circle outline with squared-distance band culling.
    pub fn stroke_circle(&mut self, cx: f32, cy: f32, r: f32, stroke_w: f32, argb: u32) {
        let su = self.scale_uniform();
        self.stroke_circle_phys(
            cx * self.scale_x,
            cy * self.scale_y,
            r * su,
            stroke_w * su,
            argb,
        );
    }

    fn stroke_circle_phys(&mut self, cx: f32, cy: f32, r: f32, stroke_w: f32, argb: u32) {
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 || stroke_w <= 0.0 {
            return;
        }
        let half = stroke_w * 0.5;
        let x0 = ((cx - r - half - 1.5).floor().max(0.0) as usize).min(self.w as usize);
        let x1 = ((cx + r + half + 1.5).ceil().max(0.0) as usize).min(self.w as usize);
        let (y0, y1) = self.clip_y_range(cy - r - half - 1.5, cy + r + half + 1.5);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let half_aa = half + 0.5;
        let outer_r = r + half_aa;
        let inner_r = (r - half_aa).max(0.0);
        let outer_r2 = outer_r * outer_r;
        let inner_r2 = inner_r * inner_r;
        let stride = self.w as usize * 4;
        let a_f32 = a as f32;

        for py in y0..y1 {
            let dy = (py as f32 + 0.5) - cy;
            let dy2 = dy * dy;
            if dy2 >= outer_r2 {
                continue;
            }
            let row = &mut self.rgba[py * stride..py * stride + stride];
            for px in x0..x1 {
                let dx = (px as f32 + 0.5) - cx;
                let d2 = dx * dx + dy2;
                if d2 >= outer_r2 || d2 <= inner_r2 {
                    continue;
                }
                let dist = (d2.sqrt() - r).abs();
                let cov = half_aa - dist;
                if cov > 0.0 {
                    let eff_a = (a_f32 * cov.min(1.0) + 0.5) as u32;
                    if eff_a > 0 {
                        let idx = px * 4;
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                    }
                }
            }
        }
    }

    /// Draws an anti-aliased line segment with round caps and squared-distance culling.
    pub fn draw_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, argb: u32) {
        let su = self.scale_uniform();
        self.draw_line_phys(
            x0 * self.scale_x,
            y0 * self.scale_y,
            x1 * self.scale_x,
            y1 * self.scale_y,
            width * su,
            argb,
        );
    }

    fn draw_line_phys(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, width: f32, argb: u32) {
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 || width <= 0.0 {
            return;
        }
        let half = width * 0.5;
        let min_x = ((x0.min(x1) - half - 1.5).floor().max(0.0) as usize).min(self.w as usize);
        let max_x = ((x0.max(x1) + half + 1.5).ceil().max(0.0) as usize).min(self.w as usize);
        let (min_y, max_y) = self.clip_y_range(y0.min(y1) - half - 1.5, y0.max(y1) + half + 1.5);
        if min_x >= max_x || min_y >= max_y {
            return;
        }
        let vx = x1 - x0;
        let vy = y1 - y0;
        let inv_len2 = 1.0 / (vx * vx + vy * vy).max(1e-6);
        let outer_r = half + 0.5;
        let inner_r = (half - 0.5).max(0.0);
        let outer_r2 = outer_r * outer_r;
        let inner_r2 = inner_r * inner_r;
        let stride = self.w as usize * 4;
        let a_u32 = a as u32;
        let a_f32 = a as f32;

        for py in min_y..max_y {
            let fy = py as f32 + 0.5;
            let row = &mut self.rgba[py * stride..py * stride + stride];
            for px in min_x..max_x {
                let fx = px as f32 + 0.5;
                let t = (((fx - x0) * vx + (fy - y0) * vy) * inv_len2).clamp(0.0, 1.0);
                let dx = fx - (x0 + t * vx);
                let dy = fy - (y0 + t * vy);
                let d2 = dx * dx + dy * dy;
                if d2 >= outer_r2 {
                    continue;
                }
                let idx = px * 4;
                if d2 <= inner_r2 {
                    blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                } else {
                    let cov = outer_r - d2.sqrt();
                    let eff_a = (a_f32 * cov.clamp(0.0, 1.0) + 0.5) as u32;
                    if eff_a > 0 {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                    }
                }
            }
        }
    }

    /// Draws a horizontal dashed line from `x0` to `x1` at vertical position `y`.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_dashed_hline(
        &mut self,
        x0: f32,
        x1: f32,
        y: f32,
        dash: f32,
        gap: f32,
        width: f32,
        argb: u32,
    ) {
        let mut x = x0;
        while x < x1 {
            let end = (x + dash).min(x1);
            self.draw_line(x, y, end, y, width, argb);
            x += dash + gap;
        }
    }

    /// Draws a connected sequence of line segments.
    pub fn draw_polyline(&mut self, pts: &[(f32, f32)], width: f32, argb: u32) {
        for pair in pts.windows(2) {
            self.draw_line(pair[0].0, pair[0].1, pair[1].0, pair[1].1, width, argb);
        }
    }

    /// 2x2 super-sampled polygon fill for crisp M3E expressive shapes.
    pub fn fill_polygon(&mut self, pts: &[(f32, f32)], argb: u32) {
        if pts.len() < 3 {
            return;
        }
        if self.is_unscaled() {
            self.fill_polygon_phys(pts, argb);
        } else {
            let sx = self.scale_x;
            let sy = self.scale_y;
            let scaled: Vec<(f32, f32)> = pts.iter().map(|&(x, y)| (x * sx, y * sy)).collect();
            self.fill_polygon_phys(&scaled, argb);
        }
    }

    fn fill_polygon_phys(&mut self, pts: &[(f32, f32)], argb: u32) {
        if pts.len() < 3 {
            return;
        }
        let mut min_x = f32::MAX;
        let mut min_y = f32::MAX;
        let mut max_x = f32::MIN;
        let mut max_y = f32::MIN;
        for &(x, y) in pts {
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x);
            max_y = max_y.max(y);
        }
        let x0 = min_x.floor().max(0.0) as i32;
        let x1 = max_x.ceil().min(self.w as f32) as i32;
        let (y0_u, y1_u) = self.clip_y_range(min_y, max_y);
        let y0 = y0_u as i32;
        let y1 = y1_u as i32;
        if x0 >= x1 || y0 >= y1 {
            return;
        }

        const SUB: [(f32, f32); 4] = [(0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75)];
        for py in y0..y1 {
            for px in x0..x1 {
                let mut hits = 0u8;
                for &(ox, oy) in &SUB {
                    if point_in_polygon(px as f32 + ox, py as f32 + oy, pts) {
                        hits += 1;
                    }
                }
                if hits > 0 {
                    self.blend_px(px, py, argb, hits as f32 * 0.25);
                }
            }
        }
    }

    /// M3 Expressive Wavy Progress Bar (sinusoidal active segment + flat track).
    pub fn draw_wavy_progress(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        progress: f32,
        active_color: u32,
        track_color: u32,
    ) {
        self.draw_wavy_progress_phase(x, y, w, progress, 0.0, active_color, track_color);
    }

    /// Animated M3 Expressive Wavy Progress Bar with explicit wave phase offset.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_wavy_progress_phase(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        progress: f32,
        phase: f32,
        active_color: u32,
        track_color: u32,
    ) {
        let p = progress.clamp(0.0, 1.0);
        let split_x = x + w * p;
        let gap = 8.0;

        // Remaining flat track
        if split_x + gap < x + w {
            self.draw_line(split_x + gap, y, x + w, y, 6.0, track_color);
            self.fill_circle(x + w - 1.0, y, 3.0, active_color);
        }

        // Sinusoidal wavy active curve
        let steps = ((w * p) / 2.0).max(8.0) as usize;
        let mut pts = Vec::with_capacity(steps + 1);
        for i in 0..=steps {
            let t = i as f32 / steps as f32;
            let px = x + t * (w * p);
            let py = y + ((px - x) * 0.22 + phase).sin() * 4.5;
            pts.push((px, py));
        }
        self.draw_polyline(&pts, 5.5, active_color);
    }

    /// Crisp 5x7 pixel-clean vector/bitmap font renderer (full printable ASCII).
    pub fn draw_text(
        &mut self,
        x: f32,
        y: f32,
        text: &str,
        scale: f32,
        argb: u32,
        align: Align,
    ) {
        let sx = self.scale_x;
        let sy = self.scale_y;
        let px_x = x * sx;
        let px_y = y * sy;
        let step_x = scale * sx;
        let step_y = scale * sy;
        let char_w = 6.0 * step_x;
        let px_w = step_x.max(1.0);
        let px_h = step_y.max(1.0);
        let glyph_h = 6.0 * step_y + px_h;
        if px_y + glyph_h < self.clip_y_min as f32 || px_y >= self.clip_y_max as f32 {
            return;
        }
        let total_w = (text.chars().count() as f32) * char_w;
        let start_x = match align {
            Align::Left => px_x,
            Align::Center => px_x - total_w * 0.5,
            Align::Right => px_x - total_w,
        };
        let mut cursor_x = start_x;
        for ch in text.chars() {
            let glyph = glyph_5x7(ch);
            for (row, &bits) in glyph.iter().enumerate() {
                for col in 0..5 {
                    if (bits >> (4 - col)) & 1 == 1 {
                        let gx = cursor_x + col as f32 * step_x;
                        let gy = px_y + row as f32 * step_y;
                        self.fill_rect_phys(gx, gy, px_w, px_h, argb);
                    }
                }
            }
            cursor_x += char_w;
        }
    }

    /// Crisp 48px-ready Material Symbols vector icon renderer.
    pub fn draw_icon(&mut self, name: &str, cx: f32, cy: f32, size: f32, color: u32) {
        let r = size * 0.42;
        let sw = (size * 0.095).max(2.0);
        match name {
            "install" => {
                // Downward arrow into tray
                self.draw_line(cx, cy - r * 0.85, cx, cy + r * 0.35, sw, color);
                self.draw_line(cx - r * 0.45, cy - r * 0.05, cx, cy + r * 0.40, sw, color);
                self.draw_line(cx + r * 0.45, cy - r * 0.05, cx, cy + r * 0.40, sw, color);
                self.draw_line(
                    cx - r * 0.75,
                    cy + r * 0.75,
                    cx + r * 0.75,
                    cy + r * 0.75,
                    sw,
                    color,
                );
                self.draw_line(
                    cx - r * 0.75,
                    cy + r * 0.45,
                    cx - r * 0.75,
                    cy + r * 0.75,
                    sw,
                    color,
                );
                self.draw_line(
                    cx + r * 0.75,
                    cy + r * 0.45,
                    cx + r * 0.75,
                    cy + r * 0.75,
                    sw,
                    color,
                );
            }
            "wipe" => {
                // Trash bin
                self.draw_line(
                    cx - r * 0.75,
                    cy - r * 0.55,
                    cx + r * 0.75,
                    cy - r * 0.55,
                    sw,
                    color,
                );
                self.draw_line(
                    cx - r * 0.25,
                    cy - r * 0.82,
                    cx + r * 0.25,
                    cy - r * 0.82,
                    sw,
                    color,
                );
                self.stroke_rrect(
                    cx - r * 0.55,
                    cy - r * 0.52,
                    r * 1.1,
                    r * 1.32,
                    r * 0.16,
                    sw,
                    color,
                );
                self.draw_line(
                    cx - r * 0.18,
                    cy - r * 0.2,
                    cx - r * 0.18,
                    cy + r * 0.45,
                    sw * 0.8,
                    color,
                );
                self.draw_line(
                    cx + r * 0.18,
                    cy - r * 0.2,
                    cx + r * 0.18,
                    cy + r * 0.45,
                    sw * 0.8,
                    color,
                );
            }
            "backup" => {
                // Cloud / archive box with upward arrow
                self.stroke_rrect(
                    cx - r * 0.82,
                    cy - r * 0.65,
                    r * 1.64,
                    r * 1.35,
                    r * 0.28,
                    sw,
                    color,
                );
                self.draw_line(cx, cy + r * 0.35, cx, cy - r * 0.32, sw, color);
                self.draw_line(cx - r * 0.35, cy, cx, cy - r * 0.35, sw, color);
                self.draw_line(cx + r * 0.35, cy, cx, cy - r * 0.35, sw, color);
            }
            "terminal" => {
                // Rounded console with >_
                self.stroke_rrect(
                    cx - r * 0.88,
                    cy - r * 0.70,
                    r * 1.76,
                    r * 1.40,
                    r * 0.24,
                    sw,
                    color,
                );
                self.draw_line(
                    cx - r * 0.48,
                    cy - r * 0.25,
                    cx - r * 0.12,
                    cy + r * 0.02,
                    sw,
                    color,
                );
                self.draw_line(
                    cx - r * 0.48,
                    cy + r * 0.29,
                    cx - r * 0.12,
                    cy + r * 0.02,
                    sw,
                    color,
                );
                self.draw_line(
                    cx + r * 0.06,
                    cy + r * 0.28,
                    cx + r * 0.52,
                    cy + r * 0.28,
                    sw,
                    color,
                );
            }
            "adb" => {
                // USB / debug bridge trident
                self.draw_line(cx, cy + r * 0.8, cx, cy - r * 0.72, sw, color);
                self.draw_line(cx, cy - r * 0.72, cx - r * 0.28, cy - r * 0.42, sw, color);
                self.draw_line(cx, cy - r * 0.72, cx + r * 0.28, cy - r * 0.42, sw, color);
                self.draw_line(cx, cy + r * 0.18, cx - r * 0.52, cy - r * 0.15, sw, color);
                self.fill_circle(cx - r * 0.56, cy - r * 0.20, sw * 0.9, color);
                self.draw_line(cx, cy + r * 0.35, cx + r * 0.52, cy + r * 0.02, sw, color);
                self.fill_rect(cx + r * 0.42, cy - r * 0.12, sw * 1.6, sw * 1.6, color);
            }
            "reboot" => {
                // Circular refresh arrow
                self.stroke_circle(cx, cy, r * 0.68, sw, color);
                self.draw_line(
                    cx + r * 0.40,
                    cy - r * 0.78,
                    cx + r * 0.68,
                    cy - r * 0.35,
                    sw,
                    color,
                );
                self.draw_line(
                    cx + r * 0.22,
                    cy - r * 0.38,
                    cx + r * 0.68,
                    cy - r * 0.35,
                    sw,
                    color,
                );
            }
            "power" => {
                // Power glyph
                self.stroke_circle(cx, cy + r * 0.12, r * 0.65, sw, color);
                self.draw_line(cx, cy - r * 0.85, cx, cy + r * 0.02, sw, color);
            }
            "home" => {
                self.draw_line(cx - r * 0.8, cy - r * 0.05, cx, cy - r * 0.78, sw, color);
                self.draw_line(cx + r * 0.8, cy - r * 0.05, cx, cy - r * 0.78, sw, color);
                self.stroke_rrect(
                    cx - r * 0.55,
                    cy - r * 0.08,
                    r * 1.1,
                    r * 0.88,
                    r * 0.12,
                    sw,
                    color,
                );
            }
            "folder" => {
                self.stroke_rrect(
                    cx - r * 0.85,
                    cy - r * 0.50,
                    r * 1.70,
                    r * 1.20,
                    r * 0.20,
                    sw,
                    color,
                );
                self.draw_line(
                    cx - r * 0.82,
                    cy - r * 0.50,
                    cx - r * 0.25,
                    cy - r * 0.75,
                    sw,
                    color,
                );
                self.draw_line(
                    cx - r * 0.25,
                    cy - r * 0.75,
                    cx + r * 0.12,
                    cy - r * 0.50,
                    sw,
                    color,
                );
            }
            "settings" => {
                self.stroke_circle(cx, cy, r * 0.42, sw, color);
                for k in 0..8 {
                    let ang = k as f32 * core::f32::consts::FRAC_PI_4;
                    self.draw_line(
                        cx + ang.cos() * r * 0.58,
                        cy + ang.sin() * r * 0.58,
                        cx + ang.cos() * r * 0.88,
                        cy + ang.sin() * r * 0.88,
                        sw * 1.05,
                        color,
                    );
                }
            }
            "check" => {
                self.draw_line(
                    cx - r * 0.55,
                    cy + r * 0.05,
                    cx - r * 0.12,
                    cy + r * 0.48,
                    sw,
                    color,
                );
                self.draw_line(
                    cx - r * 0.12,
                    cy + r * 0.48,
                    cx + r * 0.65,
                    cy - r * 0.45,
                    sw,
                    color,
                );
            }
            "chevron_right" => {
                self.draw_line(cx - r * 0.25, cy - r * 0.55, cx + r * 0.32, cy, sw, color);
                self.draw_line(cx + r * 0.32, cy, cx - r * 0.25, cy + r * 0.55, sw, color);
            }
            "chevron_down" => {
                self.draw_line(cx - r * 0.48, cy - r * 0.22, cx, cy + r * 0.28, sw, color);
                self.draw_line(cx, cy + r * 0.28, cx + r * 0.48, cy - r * 0.22, sw, color);
            }
            "lock" => {
                self.stroke_rrect(
                    cx - r * 0.62,
                    cy - r * 0.12,
                    r * 1.24,
                    r * 0.96,
                    r * 0.22,
                    sw,
                    color,
                );
                self.stroke_circle(cx, cy - r * 0.42, r * 0.38, sw, color);
            }
            "wifi" => {
                self.fill_circle(cx, cy + r * 0.55, sw * 0.9, color);
                self.draw_line(cx - r * 0.42, cy + r * 0.15, cx, cy - r * 0.05, sw, color);
                self.draw_line(cx + r * 0.42, cy + r * 0.15, cx, cy - r * 0.05, sw, color);
                self.draw_line(cx - r * 0.78, cy - r * 0.28, cx, cy - r * 0.60, sw, color);
                self.draw_line(cx + r * 0.78, cy - r * 0.28, cx, cy - r * 0.60, sw, color);
            }
            "warning" => {
                self.draw_line(cx, cy - r * 0.80, cx - r * 0.82, cy + r * 0.72, sw, color);
                self.draw_line(cx, cy - r * 0.80, cx + r * 0.82, cy + r * 0.72, sw, color);
                self.draw_line(
                    cx - r * 0.82,
                    cy + r * 0.72,
                    cx + r * 0.82,
                    cy + r * 0.72,
                    sw,
                    color,
                );
                self.draw_line(cx, cy - r * 0.22, cx, cy + r * 0.22, sw, color);
                self.fill_circle(cx, cy + r * 0.48, sw * 0.65, color);
            }
            "search" => {
                // Magnifying glass with 45-degree handle
                let lc_x = cx - r * 0.16;
                let lc_y = cy - r * 0.16;
                let lr = r * 0.54;
                self.stroke_circle(lc_x, lc_y, lr, sw, color);
                let h0 = lr * 0.72;
                self.draw_line(
                    lc_x + h0,
                    lc_y + h0,
                    cx + r * 0.80,
                    cy + r * 0.80,
                    sw * 1.15,
                    color,
                );
            }
            "globe" | "browser" => {
                // Sphere + equator + elliptical meridian
                let gr = r * 0.80;
                self.stroke_circle(cx, cy, gr, sw, color);
                self.draw_line(cx - gr, cy, cx + gr, cy, sw * 0.85, color);
                let segs = 24usize;
                let mut meridian = Vec::with_capacity(segs + 1);
                for i in 0..=segs {
                    let ang = (i as f32 / segs as f32) * core::f32::consts::TAU;
                    meridian.push((cx + ang.cos() * gr * 0.44, cy + ang.sin() * gr));
                }
                self.draw_polyline(&meridian, sw * 0.85, color);
            }
            _ => {
                self.stroke_circle(cx, cy, r * 0.62, sw, color);
            }
        }
    }

    /// Scales this 540x1200 RGBA canvas directly into Pulih's Android DRM/KMS
    /// `DRM_FORMAT_XBGR8888` framebuffer (`0xFF_BB_GG_RR` little-endian `u32`,
    /// i.e. `[R, G, B, 0xFF]` in memory matching `pulih_gfx::Color::to_xbgr8888`).
    pub fn blit_to_xrgb8888_scaled(
        &self,
        dst: &mut [u32],
        dst_w: u32,
        dst_h: u32,
        stride_px: u32,
    ) {
        super::physics::fast_blit_rgba_to_xbgr8888_scaled(
            &self.rgba,
            self.w,
            self.h,
            dst,
            dst_w,
            dst_h,
            stride_px,
        );
    }
}

// ============================================================================
// 3. Color, Geometry & 5x7 Bitmap Font Helpers
// ============================================================================

/// Unpacks a `0xAARRGGBB` color into `(a, r, g, b)`.
#[inline]
pub fn unpack_argb(argb: u32) -> (u8, u8, u8, u8) {
    (
        ((argb >> 24) & 0xFF) as u8,
        ((argb >> 16) & 0xFF) as u8,
        ((argb >> 8) & 0xFF) as u8,
        (argb & 0xFF) as u8,
    )
}

/// Fast integer alpha-blend onto an in-bounds 4-byte RGBA pixel slice.
#[inline(always)]
fn blend_px_u8(px: &mut [u8], sr: u8, sg: u8, sb: u8, eff_a: u32) {
    if eff_a >= 255 {
        px[0] = sr;
        px[1] = sg;
        px[2] = sb;
        px[3] = 255;
    } else if eff_a > 0 {
        let inv = 255 - eff_a;
        px[0] = ((sr as u32 * eff_a + px[0] as u32 * inv + 127) / 255) as u8;
        px[1] = ((sg as u32 * eff_a + px[1] as u32 * inv + 127) / 255) as u8;
        px[2] = ((sb as u32 * eff_a + px[2] as u32 * inv + 127) / 255) as u8;
        px[3] = 255;
    }
}

/// Fills a contiguous horizontal pixel span `[x0, x1)` within `row` with opaque `[r, g, b, 255]`.
#[inline(always)]
fn fill_span_opaque(row: &mut [u8], x0: usize, x1: usize, sr: u8, sg: u8, sb: u8) {
    if x0 >= x1 {
        return;
    }
    let solid = [sr, sg, sb, 255];
    for px in row[x0 * 4..x1 * 4].chunks_exact_mut(4) {
        px.copy_from_slice(&solid);
    }
}

/// Fills or alpha-blends a contiguous horizontal pixel span `[x0, x1)` within `row`.
#[inline(always)]
fn blend_span(row: &mut [u8], x0: usize, x1: usize, sr: u8, sg: u8, sb: u8, alpha: u8) {
    if x0 >= x1 || alpha == 0 {
        return;
    }
    if alpha == 255 {
        fill_span_opaque(row, x0, x1, sr, sg, sb);
        return;
    }
    let eff_a = alpha as u32;
    let inv = 255 - eff_a;
    let sr_a = sr as u32 * eff_a + 127;
    let sg_a = sg as u32 * eff_a + 127;
    let sb_a = sb as u32 * eff_a + 127;
    for px in row[x0 * 4..x1 * 4].chunks_exact_mut(4) {
        px[0] = ((sr_a + px[0] as u32 * inv) / 255) as u8;
        px[1] = ((sg_a + px[1] as u32 * inv) / 255) as u8;
        px[2] = ((sb_a + px[2] as u32 * inv) / 255) as u8;
        px[3] = 255;
    }
}

/// Replaces the alpha channel of a `0xAARRGGBB` color.
#[inline]
pub fn with_alpha(argb: u32, alpha: u8) -> u32 {
    (argb & 0x00FF_FFFF) | ((alpha as u32) << 24)
}

/// Even-odd ray-casting point-in-polygon test.
pub fn point_in_polygon(px: f32, py: f32, pts: &[(f32, f32)]) -> bool {
    if pts.is_empty() {
        return false;
    }
    let mut inside = false;
    let mut j = pts.len() - 1;
    for (i, &(xi, yi)) in pts.iter().enumerate() {
        let (xj, yj) = pts[j];
        let intersect = ((yi > py) != (yj > py))
            && (px < (xj - xi) * (py - yi) / ((yj - yi) + 1e-9) + xi);
        if intersect {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Scales and translates a normalized polygon contour around `(cx, cy)`.
pub fn transform_contour(norm: &[(f32, f32)], cx: f32, cy: f32, radius: f32) -> Vec<(f32, f32)> {
    norm.iter()
        .map(|&(nx, ny)| (cx + nx * radius, cy + ny * radius))
        .collect()
}

/// Compact 5x7 uppercase/lowercase/digit/symbol bitmap font.
pub fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x08],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '%' => [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '>' => [0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '*' => [0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        '#' => [0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '?' => [0x0E, 0x11, 0x01, 0x06, 0x04, 0x00, 0x04],
        ';' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x08],
        '\'' => [0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00],
        '"' => [0x0A, 0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00],
        '\\' => [0x10, 0x08, 0x08, 0x04, 0x02, 0x02, 0x01],
        '~' => [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00],
        '$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        _ => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn px_at(c: &Canvas, x: u32, y: u32) -> [u8; 4] {
        let idx = ((y as usize) * (c.w as usize) + (x as usize)) * 4;
        [c.rgba[idx], c.rgba[idx + 1], c.rgba[idx + 2], c.rgba[idx + 3]]
    }

    fn ref_fill_rrect_corners(
        c: &mut Canvas,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radii: [f32; 4],
        argb: u32,
    ) {
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 || w <= 0.0 || h <= 0.0 {
            return;
        }
        let x0 = ((x - 1.5).floor().max(0.0) as usize).min(c.w as usize);
        let x1 = ((x + w + 1.5).ceil().max(0.0) as usize).min(c.w as usize);
        let (y0, y1) = c.clip_y_range(y - 1.5, y + h + 1.5);
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let hw = w * 0.5;
        let hh = h * 0.5;
        let max_r = hw.min(hh);
        let r_tl = radii[0].clamp(0.0, max_r);
        let r_tr = radii[1].clamp(0.0, max_r);
        let r_br = radii[2].clamp(0.0, max_r);
        let r_bl = radii[3].clamp(0.0, max_r);
        let stride = c.w as usize * 4;
        let a_u32 = a as u32;
        let a_f32 = a as f32;

        for py in y0..y1 {
            let dy = (py as f32 + 0.5) - cy;
            let dy_abs = dy.abs();
            let (r_left, r_right) = if dy < 0.0 { (r_tl, r_tr) } else { (r_bl, r_br) };
            let row = &mut c.rgba[py * stride..py * stride + stride];
            for px in x0..x1 {
                let dx = (px as f32 + 0.5) - cx;
                let r = if dx < 0.0 { r_left } else { r_right };
                let qx = dx.abs() - (hw - r);
                let qy = dy_abs - (hh - r);
                let dist = if qx > 0.0 && qy > 0.0 {
                    (qx * qx + qy * qy).sqrt() - r
                } else {
                    qx.max(qy) - r
                };
                if dist >= 0.5 {
                    continue;
                }
                let idx = px * 4;
                if dist <= -0.5 {
                    blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                } else {
                    let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                    if eff_a > 0 {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                    }
                }
            }
        }
    }

    fn ref_fill_squircle(c: &mut Canvas, x: f32, y: f32, w: f32, h: f32, r: f32, argb: u32) {
        let (a, sr, sg, sb) = unpack_argb(argb);
        if a == 0 || w <= 0.0 || h <= 0.0 {
            return;
        }
        let x0 = ((x - 1.5).floor().max(0.0) as usize).min(c.w as usize);
        let x1 = ((x + w + 1.5).ceil().max(0.0) as usize).min(c.w as usize);
        let (y0, y1) = c.clip_y_range(y - 1.5, y + h + 1.5);
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        let hw = w * 0.5;
        let hh = h * 0.5;
        let rr = (r * 1.18).clamp(0.0, hw.min(hh));
        let n = 4.2f32;
        let inv_n = 1.0 / n;
        let stride = c.w as usize * 4;
        let a_u32 = a as u32;
        let a_f32 = a as f32;

        for py in y0..y1 {
            let dy = ((py as f32 + 0.5) - cy).abs();
            let qy = (dy - (hh - rr)).max(0.0);
            let qy_pow = if qy > 0.0 { qy.powf(n) } else { 0.0 };
            let row = &mut c.rgba[py * stride..py * stride + stride];
            for px in x0..x1 {
                let dx = ((px as f32 + 0.5) - cx).abs();
                let qx = (dx - (hw - rr)).max(0.0);
                let dist = if qx > 0.0 && qy > 0.0 {
                    (qx.powf(n) + qy_pow).powf(inv_n) - rr
                } else {
                    (dx - hw).max(dy - hh)
                };
                if dist >= 0.5 {
                    continue;
                }
                let idx = px * 4;
                if dist <= -0.5 {
                    blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, a_u32);
                } else {
                    let eff_a = (a_f32 * (0.5 - dist) + 0.5) as u32;
                    if eff_a > 0 {
                        blend_px_u8(&mut row[idx..idx + 4], sr, sg, sb, eff_a.min(255));
                    }
                }
            }
        }
    }

    #[test]
    fn clear_reuses_buffer_zero_alloc_and_resets_clip() {
        let mut c = Canvas::new(64, 48, 0xFF11_2233);
        let ptr_before = c.rgba.as_ptr();
        let cap_before = c.rgba.capacity();

        c.set_clip_y(10.0, 20.0);
        c.fill_rect(0.0, 0.0, 64.0, 48.0, 0xFFFF_0000);
        assert_eq!(px_at(&c, 5, 15), [0xFF, 0x00, 0x00, 0xFF]);
        assert_eq!(px_at(&c, 5, 5), [0x11, 0x22, 0x33, 0xFF]);

        c.clear(0x40AA_BBCC);
        // Zero reallocation: buffer pointer and capacity are identical.
        assert_eq!(c.rgba.as_ptr(), ptr_before);
        assert_eq!(c.rgba.capacity(), cap_before);
        // Clip rect is reset to full canvas height.
        assert_eq!(c.clip_y_min, 0);
        assert_eq!(c.clip_y_max, 48);
        // Every pixel is filled with opaque [r, g, b, 255].
        for y in 0..48 {
            for x in 0..64 {
                assert_eq!(px_at(&c, x, y), [0xAA, 0xBB, 0xCC, 0xFF]);
            }
        }
    }

    #[test]
    fn clip_y_clamps_bounds_and_clips_all_primitives() {
        let bg = 0xFF10_2030;
        let bg_px = [0x10, 0x20, 0x30, 0xFF];
        let mut c = Canvas::new(100, 100, bg);

        // Bounds clamping checks.
        c.set_clip_y(-25.0, 250.0);
        assert_eq!(c.clip_y_min, 0);
        assert_eq!(c.clip_y_max, 100);

        c.set_clip_y(60.0, 30.0);
        assert_eq!(c.clip_y_min, 60);
        assert_eq!(c.clip_y_max, 60);

        c.set_clip_y(f32::NAN, f32::NAN);
        assert_eq!(c.clip_y_min, 0);
        assert_eq!(c.clip_y_max, 100);

        // Clip to [30, 70) and exercise every drawing primitive spanning 0..100.
        c.set_clip_y(30.0, 70.0);
        c.fill_rect(5.0, 0.0, 10.0, 100.0, 0xFFFF_0000);
        c.fill_rrect(20.0, 10.0, 20.0, 80.0, 8.0, 0xFF00_FF00);
        c.stroke_rrect(42.0, 10.0, 20.0, 80.0, 6.0, 3.0, 0xFF00_00FF);
        c.fill_squircle(65.0, 10.0, 25.0, 80.0, 10.0, 0xFFFF_FF00);
        c.fill_circle(50.0, 30.0, 15.0, 0xFFFF_00FF);
        c.stroke_circle(50.0, 70.0, 15.0, 3.0, 0xFF00_FFFF);
        c.draw_line(0.0, 0.0, 99.0, 99.0, 4.0, 0xFFFF_8800);
        c.fill_polygon(&[(10.0, 5.0), (90.0, 50.0), (10.0, 95.0)], 0x80FF_FFFF);
        c.draw_text(10.0, 25.0, "CLIP TEST", 2.0, 0xFFFF_FFFF, Align::Left);
        c.draw_text(10.0, 5.0, "OUTSIDE", 2.0, 0xFFFF_FFFF, Align::Left);
        for y in 0..100 {
            c.blend_px(95, y, 0xFF12_3456, 1.0);
        }

        // Rows strictly outside [30, 70) must remain completely untouched.
        for y in (0..30).chain(70..100) {
            for x in 0..100 {
                assert_eq!(
                    px_at(&c, x, y),
                    bg_px,
                    "pixel ({x}, {y}) leaked outside clip_y [30, 70)"
                );
            }
        }
        // Rows inside [30, 70) must have drawn pixels.
        assert_ne!(px_at(&c, 10, 50), bg_px);
        assert_eq!(px_at(&c, 95, 50), [0x12, 0x34, 0x56, 0xFF]);

        // After clear_clip(), drawing reaches full height again.
        c.clear_clip();
        assert_eq!(c.clip_y_min, 0);
        assert_eq!(c.clip_y_max, 100);
        c.fill_rect(0.0, 0.0, 10.0, 10.0, 0xFFAA_5500);
        assert_eq!(px_at(&c, 5, 5), [0xAA, 0x55, 0x00, 0xFF]);
    }

    #[test]
    fn fill_rrect_fast_matches_reference_sdf() {
        let cases: &[(f32, f32, f32, f32, [f32; 4], u32)] = &[
            (10.0, 12.0, 100.0, 60.0, [16.0, 16.0, 16.0, 16.0], 0xFFE5_3935),
            (10.3, 12.7, 80.5, 50.2, [20.0, 8.0, 14.0, 4.0], 0xB022_AAFF),
            (15.0, 20.0, 90.0, 30.0, [15.0, 15.0, 15.0, 15.0], 0xFF43_A047), // full pill
            (8.25, 9.75, 40.0, 24.0, [0.0, 0.0, 0.0, 0.0], 0xCCFF_CC00),     // sharp corners
            (5.0, 5.0, 18.0, 18.0, [12.0, 12.0, 12.0, 12.0], 0xFF99_44CC),   // clamped radius
        ];

        for &(x, y, w, h, radii, color) in cases {
            let mut fast = Canvas::new(140, 100, 0xFF18_1C24);
            let mut reference = Canvas::new(140, 100, 0xFF18_1C24);
            fast.fill_rrect_corners(x, y, w, h, radii, color);
            ref_fill_rrect_corners(&mut reference, x, y, w, h, radii, color);

            for i in 0..fast.rgba.len() {
                let diff = (fast.rgba[i] as i32 - reference.rgba[i] as i32).abs();
                assert!(
                    diff <= 1,
                    "rrect mismatch at byte {i} for ({x},{y},{w},{h},{radii:?}): fast={} ref={}",
                    fast.rgba[i],
                    reference.rgba[i]
                );
            }
        }
    }

    #[test]
    fn fill_squircle_fast_matches_reference_sdf() {
        let cases: &[(f32, f32, f32, f32, f32, u32)] = &[
            (10.0, 10.0, 100.0, 70.0, 18.0, 0xFF1E_88E5),
            (12.4, 15.6, 84.3, 52.7, 14.0, 0x99FF_7043),
            (20.0, 20.0, 48.0, 48.0, 24.0, 0xFFAB_47BC),
            (6.5, 8.2, 50.0, 28.0, 0.0, 0xFF26_A69A),
        ];

        for &(x, y, w, h, r, color) in cases {
            let mut fast = Canvas::new(140, 110, 0xFF12_1418);
            let mut reference = Canvas::new(140, 110, 0xFF12_1418);
            fast.fill_squircle(x, y, w, h, r, color);
            ref_fill_squircle(&mut reference, x, y, w, h, r, color);

            for i in 0..fast.rgba.len() {
                let diff = (fast.rgba[i] as i32 - reference.rgba[i] as i32).abs();
                assert!(
                    diff <= 1,
                    "squircle mismatch at byte {i} for ({x},{y},{w},{h},r={r}): fast={} ref={}",
                    fast.rgba[i],
                    reference.rgba[i]
                );
            }
        }
    }

    #[test]
    fn scaled_2x_canvas_renders_primitives_text_icons_and_coverage() {
        let bg = 0xFF10_141C;
        let bg_px = [0x10, 0x14, 0x1C, 0xFF];
        let mut c = Canvas::new_scaled(PHONE_W, PHONE_H, BUF_W_2X, BUF_H_2X, bg);

        assert_eq!(c.w, BUF_W_2X);
        assert_eq!(c.h, BUF_H_2X);
        assert_eq!(c.logical_size(), (PHONE_W, PHONE_H));
        assert_eq!(c.rgba.len(), (BUF_W_2X as usize) * (BUF_H_2X as usize) * 4);
        let (sx, sy) = c.scale();
        assert!((sx - BUF_W_2X as f32 / PHONE_W as f32).abs() < 1e-6);
        assert!((sy - BUF_H_2X as f32 / PHONE_H as f32).abs() < 1e-6);

        // 1. Rounded rect at logical (40, 60, 200, 100) -> verify scaled physical interior & no double-scaling.
        let rrect_color = 0xFFE5_3935;
        let rrect_px = [0xE5, 0x39, 0x35, 0xFF];
        c.fill_rrect(40.0, 60.0, 200.0, 100.0, 16.0, rrect_color);
        let mid_x = (140.0 * sx) as u32;
        let mid_y = (110.0 * sy) as u32;
        assert_eq!(px_at(&c, mid_x, mid_y), rrect_px);
        // Right outside scaled right edge (logical x=240 -> ~284.4px) must remain bg.
        assert_eq!(px_at(&c, (245.0 * sx) as u32, mid_y), bg_px);

        // 2. Squircle at logical (300, 60, 180, 120).
        let sq_color = 0xFF1E_88E5;
        let sq_px = [0x1E, 0x88, 0xE5, 0xFF];
        c.fill_squircle(300.0, 60.0, 180.0, 120.0, 22.0, sq_color);
        assert_eq!(px_at(&c, (390.0 * sx) as u32, (120.0 * sy) as u32), sq_px);
        assert_eq!(px_at(&c, (295.0 * sx) as u32, (120.0 * sy) as u32), bg_px);

        // 3. Stroked rounded rect, circles, line, polygon, wavy progress (including edge-crossing bounds).
        c.stroke_rrect(20.0, 220.0, 500.0, 80.0, 14.0, 3.0, 0xFF43_A047);
        c.fill_circle(530.0, 1190.0, 25.0, 0xFFFF_B300); // intentionally crosses bottom-right edge
        c.stroke_circle(10.0, 10.0, 20.0, 3.0, 0xFFAB_47BC); // intentionally crosses top-left edge
        c.draw_line(-10.0, 350.0, 560.0, 350.0, 3.0, 0xFF26_A69A);
        c.fill_polygon(&[(40.0, 380.0), (140.0, 420.0), (40.0, 460.0)], 0xFFEC_407A);
        c.draw_wavy_progress(40.0, 500.0, 460.0, 0.6, 0xFF29_B6F6, 0xFF37_474F);

        // 4. Text at logical (270, 560) centered -> verify pixels drawn inside scaled text box.
        c.draw_text(270.0, 560.0, "HIDPI 2X", 3.0, 0xFFFF_FFFF, Align::Center);
        let mut text_lit = 0usize;
        for py in ((558.0 * sy) as u32)..((585.0 * sy) as u32) {
            for px in ((180.0 * sx) as u32)..((360.0 * sx) as u32) {
                if px_at(&c, px, py) == [0xFF, 0xFF, 0xFF, 0xFF] {
                    text_lit += 1;
                }
            }
        }
        assert!(text_lit > 100, "expected scaled text pixels, got {text_lit}");

        // 5. Icons across logical canvas -> verify nonzero scaled coverage and zero OOB panics.
        c.draw_icon("install", 120.0, 700.0, 48.0, 0xFFFF_EE58);
        c.draw_icon("settings", 270.0, 700.0, 48.0, 0xFFFF_EE58);
        c.draw_icon("globe", 420.0, 700.0, 48.0, 0xFFFF_EE58);
        let mut icon_lit = 0usize;
        for py in ((670.0 * sy) as u32)..((730.0 * sy) as u32) {
            for px in ((90.0 * sx) as u32)..((450.0 * sx) as u32) {
                if px_at(&c, px, py) != bg_px {
                    icon_lit += 1;
                }
            }
        }
        assert!(icon_lit > 200, "expected scaled icon pixels, got {icon_lit}");
    }

    #[test]
    fn scaled_2x_canvas_clip_y_confines_primitives_to_scaled_band() {
        let bg = 0xFF0E_1116;
        let bg_px = [0x0E, 0x11, 0x16, 0xFF];
        let mut c = Canvas::new_scaled(PHONE_W, PHONE_H, BUF_W_2X, BUF_H_2X, bg);
        let (_sx, sy) = c.scale();

        let clip_lo_logical = 300.0;
        let clip_hi_logical = 700.0;
        let clip_lo_phys = (clip_lo_logical * sy).floor() as u32;
        let clip_hi_phys = (clip_hi_logical * sy).ceil() as u32;

        c.set_clip_y(clip_lo_logical, clip_hi_logical);
        c.fill_rect(0.0, 0.0, PHONE_W as f32, PHONE_H as f32, 0xFFFF_0000);
        c.fill_rrect(40.0, 200.0, 460.0, 600.0, 24.0, 0xFF00_FF00);
        c.fill_squircle(60.0, 250.0, 420.0, 500.0, 20.0, 0xFF00_00FF);
        c.draw_text(270.0, 290.0, "CLIPPED", 3.0, 0xFFFF_FFFF, Align::Center);
        c.draw_icon("backup", 270.0, 300.0, 64.0, 0xFFFF_FF00);

        for py in (0..clip_lo_phys).chain(clip_hi_phys..BUF_H_2X) {
            for px in 0..BUF_W_2X {
                assert_eq!(
                    px_at(&c, px, py),
                    bg_px,
                    "pixel ({px}, {py}) leaked outside scaled clip_y [{clip_lo_phys}, {clip_hi_phys})"
                );
            }
        }
        assert_ne!(px_at(&c, BUF_W_2X / 2, (clip_lo_phys + clip_hi_phys) / 2), bg_px);

        c.clear_clip();
        assert_eq!(c.clip_y_min, 0);
        assert_eq!(c.clip_y_max, BUF_H_2X as i32);
    }
}
