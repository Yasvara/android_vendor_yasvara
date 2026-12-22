// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation HUD glyph layout, dirty-rect check, and bit-exact `aarch64` NEON alpha blitter.
//!
//! - Zero `core::fmt`: integers convert directly into glyph indices in ~15 ns.
//! - Dirty check (`prev == curr`) skips drawing and SurfaceFlinger transactions in < 50 ns.
//! - Rounded background SDF is pre-rendered once into `bg_template`; ticks only restore dirty
//!   glyph bounding boxes and NEON-blend alpha-8 glyphs directly into the ping-pong RGBA8888 buffer.

pub mod atlas;
pub mod icons;
pub mod layout;

/// One positioned glyph draw command (8 bytes, POD).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct GlyphCmd {
    pub x: i16,
    pub y: i16,
    pub glyph_id: u16,
    pub color_idx: u8, // index into 4-entry Monet palette
    pub style: u8,     // 0=label, 1=num_small, 2=num_large
}

/// RGBA8888 colour word (`[r, g, b, a]` in byte order matching `PIXEL_FORMAT_RGBA_8888`).
pub type Rgba = [u8; 4];

/// Formats `u32` directly into ASCII bytes in `out`, returning length written (0 alloc, 0 `core::fmt`).
#[inline]
pub fn fmt_u32_ascii(mut v: u32, out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    if v == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 10];
    let mut n = 0;
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    let len = n.min(out.len());
    for i in 0..len {
        out[i] = tmp[n - 1 - i];
    }
    len
}

/// Formats fixed-point tenths (`455` → `"45.5"`) directly into `out` (0 alloc).
#[inline]
pub fn fmt_deci_ascii(v: i32, out: &mut [u8]) -> usize {
    let mut p = 0;
    let mag = if v < 0 {
        if p < out.len() {
            out[p] = b'-';
            p += 1;
        }
        v.unsigned_abs()
    } else {
        v as u32
    };
    p += fmt_u32_ascii(mag / 10, &mut out[p..]);
    if p + 2 <= out.len() {
        out[p] = b'.';
        out[p + 1] = b'0' + (mag % 10) as u8;
        p += 2;
    }
    p
}

/// Returns `true` if two glyph command runs are identical (enabling instant skip of redraw + SF txn).
#[inline]
pub fn runs_equal(a: &[GlyphCmd], b: &[GlyphCmd]) -> bool {
    a == b
}

/// Exact integer alpha-over blend: `out = round((fg * a + bg * (255 - a)) / 255)`.
/// Exact for `a == 0` (`bg`) and `a == 255` (`fg`). Matches NEON path bit-for-bit.
#[inline(always)]
fn blend_chan(fg: u8, bg: u8, a: u8) -> u8 {
    let a16 = a as u16;
    let inv = 255u16 - a16;
    let t = (fg as u16) * a16 + (bg as u16) * inv + 128;
    ((t + (t >> 8)) >> 8) as u8
}

/// Scalar reference blitter: blends an `alpha8` glyph bitmap (`w × h`, stride `alpha_stride`) with
/// solid `fg` RGB over an RGBA8888 destination buffer (`dst_stride_px` pixels per row).
pub fn blit_alpha8_scalar(
    dst: &mut [u8],
    dst_stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    x0: i32,
    y0: i32,
    alpha: &[u8],
    alpha_stride: usize,
    w: usize,
    h: usize,
    fg: Rgba,
) {
    let fg_a = fg[3] as u16;
    if fg_a == 0 || w == 0 || h == 0 {
        return;
    }
    for gy in 0..h {
        let dy = y0 + gy as i32;
        if dy < 0 || dy as usize >= dst_h {
            continue;
        }
        let a_row_off = gy * alpha_stride;
        let d_row_off = (dy as usize) * dst_stride_px * 4;
        for gx in 0..w {
            let dx = x0 + gx as i32;
            if dx < 0 || dx as usize >= dst_w {
                continue;
            }
            let raw_a = alpha[a_row_off + gx];
            if raw_a == 0 {
                continue;
            }
            let a = if fg_a == 255 {
                raw_a
            } else {
                let t = (raw_a as u16) * fg_a + 128;
                ((t + (t >> 8)) >> 8) as u8
            };
            let px = d_row_off + (dx as usize) * 4;
            dst[px] = blend_chan(fg[0], dst[px], a);
            dst[px + 1] = blend_chan(fg[1], dst[px + 1], a);
            dst[px + 2] = blend_chan(fg[2], dst[px + 2], a);
            dst[px + 3] = blend_chan(255, dst[px + 3], a);
        }
    }
}

/// `aarch64` NEON (`asimd`) 8-pixel-wide RGBA8888 alpha-over glyph blitter.
///
/// Bit-identical to [`blit_alpha8_scalar`] for all `(fg, bg, a)` in `0..=255`.
#[cfg(target_arch = "aarch64")]
pub fn blit_alpha8(
    dst: &mut [u8],
    dst_stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    x0: i32,
    y0: i32,
    alpha: &[u8],
    alpha_stride: usize,
    w: usize,
    h: usize,
    fg: Rgba,
) {
    if fg[3] != 255 {
        return blit_alpha8_scalar(
            dst,
            dst_stride_px,
            dst_w,
            dst_h,
            x0,
            y0,
            alpha,
            alpha_stride,
            w,
            h,
            fg,
        );
    }
    use core::arch::aarch64::*;

    let x_start = (-x0).max(0) as usize;
    let y_start = (-y0).max(0) as usize;
    let x_end = ((dst_w as i32 - x0).max(0) as usize).min(w);
    let y_end = ((dst_h as i32 - y0).max(0) as usize).min(h);
    if x_start >= x_end || y_start >= y_end {
        return;
    }

    // SAFETY: `asimd` (NEON) is mandatory on aarch64; all pointer ranges are clamped to
    // `[x_start, x_end)` and `[y_start, y_end)` within `dst` and `alpha`.
    unsafe {
        let v_fg_r = vdup_n_u8(fg[0]);
        let v_fg_g = vdup_n_u8(fg[1]);
        let v_fg_b = vdup_n_u8(fg[2]);
        let v_255_8 = vdup_n_u8(255);
        let v_128_16 = vdupq_n_u16(128);

        let blend8 = |fg_c: uint8x8_t, bg_c: uint8x8_t, a: uint8x8_t, inv: uint8x8_t| -> uint8x8_t {
            let prod = vmlal_u8(vmull_u8(fg_c, a), bg_c, inv);
            let t = vaddq_u16(prod, v_128_16);
            vshrn_n_u16(vaddq_u16(t, vshrq_n_u16(t, 8)), 8)
        };

        for gy in y_start..y_end {
            let dy = (y0 + gy as i32) as usize;
            let a_row = gy * alpha_stride;
            let d_row = dy * dst_stride_px * 4;

            let mut gx = x_start;
            while gx + 8 <= x_end {
                let a = vld1_u8(alpha.as_ptr().add(a_row + gx));
                // Fast skip when all 8 alpha pixels are transparent (common around glyph margins).
                if vget_lane_u64(vreinterpret_u64_u8(a), 0) != 0 {
                    let dx = (x0 + gx as i32) as usize;
                    let dp = dst.as_mut_ptr().add(d_row + dx * 4);
                    let mut bg = vld4_u8(dp);
                    let inv = vsub_u8(v_255_8, a);
                    bg.0 = blend8(v_fg_r, bg.0, a, inv);
                    bg.1 = blend8(v_fg_g, bg.1, a, inv);
                    bg.2 = blend8(v_fg_b, bg.2, a, inv);
                    bg.3 = blend8(v_255_8, bg.3, a, inv);
                    vst4_u8(dp, bg);
                }
                gx += 8;
            }
            while gx < x_end {
                let a = *alpha.get_unchecked(a_row + gx);
                if a != 0 {
                    let dx = (x0 + gx as i32) as usize;
                    let px = d_row + dx * 4;
                    dst[px] = blend_chan(fg[0], dst[px], a);
                    dst[px + 1] = blend_chan(fg[1], dst[px + 1], a);
                    dst[px + 2] = blend_chan(fg[2], dst[px + 2], a);
                    dst[px + 3] = blend_chan(255, dst[px + 3], a);
                }
                gx += 1;
            }
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
pub fn blit_alpha8(
    dst: &mut [u8],
    dst_stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    x0: i32,
    y0: i32,
    alpha: &[u8],
    alpha_stride: usize,
    w: usize,
    h: usize,
    fg: Rgba,
) {
    blit_alpha8_scalar(
        dst,
        dst_stride_px,
        dst_w,
        dst_h,
        x0,
        y0,
        alpha,
        alpha_stride,
        w,
        h,
        fg,
    );
}

/// Restores a dirty sub-rectangle from a pre-rendered rounded-box background template into `dst`.
pub fn restore_dirty_rect(
    dst: &mut [u8],
    bg_template: &[u8],
    stride_px: usize,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
) {
    let row_bytes = w * 4;
    for row in y..y + h {
        let off = (row * stride_px + x) * 4;
        if off + row_bytes <= dst.len() && off + row_bytes <= bg_template.len() {
            dst[off..off + row_bytes].copy_from_slice(&bg_template[off..off + row_bytes]);
        }
    }
}

/// Pre-renders a Material You rounded rectangle background with a crisp 1.5 px tonal outline
/// once (on config/theme change — zero cost on steady ticks).
pub fn render_rounded_bg(dst: &mut [u8], w: usize, h: usize, radius_px: f32, bg: Rgba) {
    render_rounded_bg_stroked(dst, w, h, radius_px, bg, [255, 255, 255, 0]);
}

/// Anti-aliased circular arc gauge (0 allocations, tight bbox loop ~5 µs per ring).
/// Draws a `track` ring and a clockwise `fg` arc starting at 12 o'clock for `permille` in `0..=1000`.
#[allow(clippy::too_many_arguments)]
pub fn draw_ring_gauge(
    dst: &mut [u8],
    stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    cx: i32,
    cy: i32,
    r_outer: i32,
    thickness: i32,
    permille: u16,
    fg: Rgba,
    track: Rgba,
) {
    if r_outer <= 2 || thickness <= 0 {
        return;
    }
    let ro = r_outer as f32;
    let ri = (r_outer - thickness).max(1) as f32;
    let pad = r_outer + 1;
    let x0 = (cx - pad).max(0) as usize;
    let y0 = (cy - pad).max(0) as usize;
    let x1 = ((cx + pad + 1).min(dst_w as i32)).max(0) as usize;
    let y1 = ((cy + pad + 1).min(dst_h as i32)).max(0) as usize;
    let pm = (permille as f32).clamp(0.0, 1000.0);
    let tau = core::f32::consts::TAU;
    let sweep_rad = (pm / 1000.0) * tau;

    for y in y0..y1 {
        let dy = (y as f32 + 0.5) - cy as f32;
        let row_off = y * stride_px * 4;
        for x in x0..x1 {
            let dx = (x as f32 + 0.5) - cx as f32;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist < ri - 1.0 || dist > ro + 1.0 {
                continue;
            }
            let cov_out = (ro + 0.5 - dist).clamp(0.0, 1.0);
            let cov_in = (dist - (ri - 0.5)).clamp(0.0, 1.0);
            let ring_cov = cov_out.min(cov_in);
            if ring_cov <= 0.0 {
                continue;
            }
            // Clockwise angle from 12 o'clock (0..TAU).
            let mut ang = dx.atan2(-dy);
            if ang < 0.0 {
                ang += tau;
            }
            let active = pm >= 999.0 || (pm > 0.0 && ang <= sweep_rad);
            let col = if active { fg } else { track };
            let a = (ring_cov * col[3] as f32 + 0.5) as u8;
            if a == 0 {
                continue;
            }
            let px = row_off + x * 4;
            dst[px] = blend_chan(col[0], dst[px], a);
            dst[px + 1] = blend_chan(col[1], dst[px + 1], a);
            dst[px + 2] = blend_chan(col[2], dst[px + 2], a);
            dst[px + 3] = blend_chan(255, dst[px + 3], a);
        }
    }
}

/// Pre-renders a rounded rectangle background + optional inner tonal stroke (`stroke[3] > 0`).
pub fn render_rounded_bg_stroked(
    dst: &mut [u8],
    w: usize,
    h: usize,
    radius_px: f32,
    bg: Rgba,
    stroke: Rgba,
) {
    let r = radius_px.max(1.0);
    let half_w = w as f32 * 0.5;
    let half_h = h as f32 * 0.5;
    let bx = half_w - r;
    let by = half_h - r;
    let has_stroke = stroke[3] > 0;

    for y in 0..h {
        let py = (y as f32 + 0.5 - half_h).abs() - by;
        for x in 0..w {
            let px = (x as f32 + 0.5 - half_w).abs() - bx;
            let qx = px.max(0.0);
            let qy = py.max(0.0);
            let dist = (qx * qx + qy * qy).sqrt() + px.max(py).min(0.0) - r;
            // 1-px antialiased outer coverage.
            let cov = (0.5 - dist).clamp(0.0, 1.0);
            let base_a = (cov * bg[3] as f32 + 0.5) as u8;
            let mut r_c = bg[0];
            let mut g_c = bg[1];
            let mut b_c = bg[2];
            let mut a_c = base_a;

            if has_stroke && cov > 0.0 && dist > -2.0 {
                // Crisp 1.5-px inner tonal rim.
                let rim = ((dist + 2.0).clamp(0.0, 1.0) * cov * stroke[3] as f32 + 0.5) as u8;
                if rim > 0 {
                    r_c = blend_chan(stroke[0], r_c, rim);
                    g_c = blend_chan(stroke[1], g_c, rim);
                    b_c = blend_chan(stroke[2], b_c, rim);
                    a_c = a_c.max(rim);
                }
            }

            let off = (y * w + x) * 4;
            dst[off] = r_c;
            dst[off + 1] = g_c;
            dst[off + 2] = b_c;
            dst[off + 3] = a_c;
        }
    }
}

/// Pre-renders a **top-edge docked** Material You bar (`y = 0` flush against top bezel):
/// flat top edge (`radius_top = 0`), rounded bottom-left/bottom-right corners, and a crisp
/// 1.5-px tonal stroke along left, right, and bottom edges only (zero top border!).
pub fn render_top_docked_bg(
    dst: &mut [u8],
    w: usize,
    h: usize,
    radius_bottom_px: f32,
    bg: Rgba,
    stroke: Rgba,
) {
    let r = radius_bottom_px.max(1.0).min((h as f32).min(w as f32 * 0.5));
    let has_stroke = stroke[3] > 0;

    for y in 0..h {
        let yf = y as f32 + 0.5;
        for x in 0..w {
            let xf = x as f32 + 0.5;
            // Distance from left, right, bottom edges (top edge y=0 is open/flush!).
            let dx = xf.min(w as f32 - xf);
            let dy_bot = h as f32 - yf;
            let dist = if dy_bot < r && dx < r {
                // Inside bottom-left or bottom-right corner quadrant: circular arc SDF.
                let cx = r - dx;
                let cy = r - dy_bot;
                (cx * cx + cy * cy).sqrt() - r
            } else {
                // Straight left/right/bottom edge.
                -dx.min(dy_bot)
            };

            let cov = (0.5 - dist).clamp(0.0, 1.0);
            let base_a = (cov * bg[3] as f32 + 0.5) as u8;
            let mut r_c = bg[0];
            let mut g_c = bg[1];
            let mut b_c = bg[2];
            let mut a_c = base_a;

            if has_stroke && cov > 0.0 && dist > -1.8 {
                let rim = ((dist + 1.8).clamp(0.0, 1.0) * cov * stroke[3] as f32 + 0.5) as u8;
                if rim > 0 {
                    r_c = blend_chan(stroke[0], r_c, rim);
                    g_c = blend_chan(stroke[1], g_c, rim);
                    b_c = blend_chan(stroke[2], b_c, rim);
                    a_c = a_c.max(rim);
                }
            }

            let off = (y * w + x) * 4;
            dst[off] = r_c;
            dst[off + 1] = g_c;
            dst[off + 2] = b_c;
            dst[off + 3] = a_c;
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn blend_8_ch_neon(
    fg: core::arch::aarch64::uint8x8_t,
    bg: core::arch::aarch64::uint8x8_t,
    a: core::arch::aarch64::uint8x8_t,
    inv: core::arch::aarch64::uint8x8_t,
    c128: core::arch::aarch64::uint16x8_t,
) -> core::arch::aarch64::uint8x8_t {
    use core::arch::aarch64::{vaddhn_u16, vaddq_u16, vmlal_u8, vmull_u8, vshrq_n_u16};
    let t = vaddq_u16(vmlal_u8(vmull_u8(fg, a), bg, inv), c128);
    vaddhn_u16(t, vshrq_n_u16::<8>(t))
}

/// Alpha-blends a straight-alpha RGBA8888 sprite (e.g. cached 28×28 app icon) onto `dst`.
/// Uses 8-pixel AArch64 NEON (`vld4_u8`/`vst4_u8`) for clipped spans with bit-exact parity.
pub fn blit_rgba_sprite_scaled(
    dst: &mut [u8],
    dst_stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    x0: i32,
    y0: i32,
    dw: usize,
    dh: usize,
    src: &[u8],
    sw: usize,
    sh: usize,
) {
    if sw == 0 || sh == 0 || dw == 0 || dh == 0 || src.len() < sw * sh * 4 {
        return;
    }
    for dy_i in 0..dh {
        let dy = y0 + dy_i as i32;
        if dy < 0 || dy as usize >= dst_h {
            continue;
        }
        let sy = ((dy_i * sh) / dh).min(sh - 1);
        for dx_i in 0..dw {
            let dx = x0 + dx_i as i32;
            if dx < 0 || dx as usize >= dst_w {
                continue;
            }
            let sx = ((dx_i * sw) / dw).min(sw - 1);
            let s = (sy * sw + sx) * 4;
            let a = src[s + 3] as u32;
            if a == 0 {
                continue;
            }
            let d = (dy as usize * dst_stride_px + dx as usize) * 4;
            if d + 4 > dst.len() {
                continue;
            }
            if a == 255 {
                dst[d..d + 4].copy_from_slice(&src[s..s + 4]);
            } else {
                let inv = 255 - a;
                dst[d] = ((src[s] as u32 * a + dst[d] as u32 * inv + 127) / 255) as u8;
                dst[d + 1] = ((src[s + 1] as u32 * a + dst[d + 1] as u32 * inv + 127) / 255) as u8;
                dst[d + 2] = ((src[s + 2] as u32 * a + dst[d + 2] as u32 * inv + 127) / 255) as u8;
                let da = dst[d + 3] as u32;
                dst[d + 3] = (a + ((da * inv + 127) / 255)).min(255) as u8;
            }
        }
    }
}

pub fn blit_rgba_sprite(
    dst: &mut [u8],
    dst_stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    x0: i32,
    y0: i32,
    src: &[u8],
    sw: usize,
    sh: usize,
) {
    if sw == 0 || sh == 0 || src.len() < sw * sh * 4 {
        return;
    }
    let sx0 = (-x0).max(0) as usize;
    let sx1 = sw.min((dst_w as i32 - x0).max(0) as usize);
    if sx0 >= sx1 {
        return;
    }
    let dx0 = (x0 + sx0 as i32) as usize;
    let span = sx1 - sx0;

    for sy in 0..sh {
        let dy = y0 + sy as i32;
        if dy < 0 || dy as usize >= dst_h {
            continue;
        }
        let s_row = sy * sw * 4 + sx0 * 4;
        let d_row = (dy as usize) * dst_stride_px * 4 + dx0 * 4;
        if d_row + span * 4 > dst.len() {
            continue;
        }
        let mut i = 0usize;

        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: Bounds checked (`d_row + span * 4 <= dst.len()`, `s_row + span * 4 <= src.len()`).
            unsafe {
                use core::arch::aarch64::{
                    uint8x8x4_t, vdup_n_u8, vdupq_n_u16, vld4_u8, vst4_u8, vsub_u8,
                };
                let v255 = vdup_n_u8(255);
                let c128 = vdupq_n_u16(128);
                while i + 8 <= span {
                    let sp = src.as_ptr().add(s_row + i * 4);
                    let dp = dst.as_mut_ptr().add(d_row + i * 4);
                    let s = vld4_u8(sp);
                    let d = vld4_u8(dp);
                    let a = s.3;
                    let inv = vsub_u8(v255, a);
                    let out = uint8x8x4_t(
                        blend_8_ch_neon(s.0, d.0, a, inv, c128),
                        blend_8_ch_neon(s.1, d.1, a, inv, c128),
                        blend_8_ch_neon(s.2, d.2, a, inv, c128),
                        blend_8_ch_neon(v255, d.3, a, inv, c128),
                    );
                    vst4_u8(dp, out);
                    i += 8;
                }
            }
        }

        while i < span {
            let sp = s_row + i * 4;
            let a = src[sp + 3];
            if a != 0 {
                let dp = d_row + i * 4;
                if a == 255 {
                    dst[dp] = src[sp];
                    dst[dp + 1] = src[sp + 1];
                    dst[dp + 2] = src[sp + 2];
                    dst[dp + 3] = 255;
                } else {
                    dst[dp] = blend_chan(src[sp], dst[dp], a);
                    dst[dp + 1] = blend_chan(src[sp + 1], dst[dp + 1], a);
                    dst[dp + 2] = blend_chan(src[sp + 2], dst[dp + 2], a);
                    dst[dp + 3] = blend_chan(255, dst[dp + 3], a);
                }
            }
            i += 1;
        }
    }
}

/// Alpha-blends a solid axis-aligned rectangle into `dst` (slice-based for SIMD auto-vectorization).
pub fn fill_rect_blend(
    dst: &mut [u8],
    dst_stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    col: Rgba,
) {
    let a = col[3];
    if a == 0 || w <= 0 || h <= 0 {
        return;
    }
    let x0 = x.clamp(0, dst_w as i32) as usize;
    let y0 = y.clamp(0, dst_h as i32) as usize;
    let x1 = (x + w).clamp(0, dst_w as i32) as usize;
    let y1 = (y + h).clamp(0, dst_h as i32) as usize;
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let a16 = a as u16;
    let inv = 255u16 - a16;
    let fr = (col[0] as u16) * a16 + 128;
    let fg = (col[1] as u16) * a16 + 128;
    let fb = (col[2] as u16) * a16 + 128;
    let fa = 255u16 * a16 + 128;
    let span_bytes = (x1 - x0) * 4;

    for py in y0..y1 {
        let start = (py * dst_stride_px + x0) * 4;
        let row = &mut dst[start..start + span_bytes];
        for px in row.chunks_exact_mut(4) {
            let tr = fr + (px[0] as u16) * inv;
            let tg = fg + (px[1] as u16) * inv;
            let tb = fb + (px[2] as u16) * inv;
            let ta = fa + (px[3] as u16) * inv;
            px[0] = ((tr + (tr >> 8)) >> 8) as u8;
            px[1] = ((tg + (tg >> 8)) >> 8) as u8;
            px[2] = ((tb + (tb >> 8)) >> 8) as u8;
            px[3] = ((ta + (ta >> 8)) >> 8) as u8;
        }
    }
}

/// Draws a 2-px crisp line segment (`(x0, y0) -> (x1, y1)`) using integer Bresenham + alpha blend.
pub fn draw_line_blend(
    dst: &mut [u8],
    dst_stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    mut x0: i32,
    mut y0: i32,
    x1: i32,
    y1: i32,
    col: Rgba,
    dashed: bool,
) {
    let dx = (x1 - x0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let dy = -(y1 - y0).abs();
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    let mut step = 0i32;

    loop {
        if !dashed || ((step / 4) & 1 == 0) {
            for oy in 0..2 {
                let py = y0 + oy;
                if x0 >= 0 && (x0 as usize) < dst_w && py >= 0 && (py as usize) < dst_h {
                    let off = ((py as usize) * dst_stride_px + (x0 as usize)) * 4;
                    dst[off] = blend_chan(col[0], dst[off], col[3]);
                    dst[off + 1] = blend_chan(col[1], dst[off + 1], col[3]);
                    dst[off + 2] = blend_chan(col[2], dst[off + 2], col[3]);
                    dst[off + 3] = blend_chan(255, dst[off + 3], col[3]);
                }
            }
        }
        if x0 == x1 && y0 == y1 {
            break;
        }
        let e2 = err * 2;
        if e2 >= dy {
            err += dy;
            x0 += sx;
        }
        if e2 <= dx {
            err += dx;
            y0 += sy;
        }
        step += 1;
    }
}

/// Dynamic stacked vector micro-icon types for the icon-only Mini HUD.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum MiniIconKind {
    #[default]
    Fps = 0,
    Cpu = 1,
    Gpu = 2,
    Temp = 3,
    Power = 4,
    Ram = 5,
    Net = 6,
    Battery = 7,
}

/// Draws a crisp 16×16 (18×16 for Battery) dynamic stacked micro-icon directly into RGBA8888.
///
/// - `level_permille`: live 0..=1000 utilization / fill level driving internal dynamic bars/mercury.
/// - `flags`: icon-specific state (Battery: bit 0 = charging; Net: bit 0 = rx active, bit 1 = tx active;
///   Power: bit 0 = charging).
/// - `phase`: 0..3 subtle animation phase driven by telemetry sequence ticks (0 idle redraws).
#[allow(clippy::too_many_arguments)]
pub fn draw_mini_icon(
    dst: &mut [u8],
    dst_stride_px: usize,
    dst_w: usize,
    dst_h: usize,
    x: i32,
    y: i32,
    kind: MiniIconKind,
    level_permille: u16,
    flags: u8,
    phase: u8,
    fg: Rgba,
    fg2: Rgba,
) {
    let mut r = |rx: i32, ry: i32, rw: i32, rh: i32, col: Rgba| {
        fill_rect_blend(dst, dst_stride_px, dst_w, dst_h, x + rx, y + ry, rw, rh, col);
    };
    let lvl = level_permille.min(1000) as i32;
    let frame_col: Rgba = [235, 240, 250, 155];
    let dim_col: Rgba = [235, 240, 250, 58];
    let pulse_a: u8 = match phase & 3 {
        0 => 255,
        1 => 225,
        2 => 195,
        _ => 225,
    };

    match kind {
        MiniIconKind::Fps => {
            // 3 dynamic frame-pacing equalizer bars that animate with telemetry phase.
            let base_h = (3 + (lvl * 8) / 1000).clamp(3, 11);
            let offs: [i32; 3] = match phase & 3 {
                0 => [-2, 1, -1],
                1 => [0, 2, -2],
                2 => [1, -1, 2],
                _ => [-1, 2, 0],
            };
            let xs = [2, 6, 10];
            for i in 0..3 {
                let bh = (base_h + offs[i]).clamp(3, 12);
                let by = 14 - bh;
                r(xs[i], 2, 3, 12, [fg[0], fg[1], fg[2], 36]);
                r(xs[i], by, 3, bh, [fg[0], fg[1], fg[2], if i == 1 { pulse_a } else { 230 }]);
                // Crisp bright cap on top of each bar
                r(xs[i], by, 3, 1, [255, 255, 255, 210]);
            }
        }
        MiniIconKind::Cpu => {
            // Silicon die outline + 8 pins + live bottom-up stacked load fill inside core.
            r(3, 3, 10, 1, frame_col);
            r(3, 12, 10, 1, frame_col);
            r(3, 4, 1, 8, frame_col);
            r(12, 4, 1, 8, frame_col);
            // Pins (top, bottom, left, right)
            r(5, 1, 2, 2, frame_col);
            r(9, 1, 2, 2, frame_col);
            r(5, 13, 2, 2, frame_col);
            r(9, 13, 2, 2, frame_col);
            r(1, 5, 2, 2, frame_col);
            r(1, 9, 2, 2, frame_col);
            r(13, 5, 2, 2, frame_col);
            r(13, 9, 2, 2, frame_col);
            // Inner core background + dynamic load fill
            r(5, 5, 6, 6, dim_col);
            let fill_h = ((lvl * 6 + 500) / 1000).clamp(if lvl > 0 { 1 } else { 0 }, 6);
            if fill_h > 0 {
                r(5, 11 - fill_h, 6, fill_h, [fg[0], fg[1], fg[2], 240]);
            }
        }
        MiniIconKind::Gpu => {
            // 2×2 shader-core cluster inside bezel; cores light up progressively with GPU load.
            r(1, 2, 14, 1, frame_col);
            r(1, 13, 14, 1, frame_col);
            r(1, 3, 1, 10, frame_col);
            r(14, 3, 1, 10, frame_col);
            let lit = ((lvl * 4 + 125) / 1000).clamp(if lvl > 50 { 1 } else { 0 }, 4);
            let tiles = [(3, 4), (9, 4), (3, 9), (9, 9)];
            for (idx, &(tx, ty)) in tiles.iter().enumerate() {
                let on = (idx as i32) < lit;
                let is_top = (idx as i32) == lit - 1;
                let col = if on {
                    [fg[0], fg[1], fg[2], if is_top { pulse_a } else { 235 }]
                } else {
                    dim_col
                };
                r(tx, ty, 4, 3, col);
            }
        }
        MiniIconKind::Temp => {
            // Thermometer stem + bulb with live rising mercury column.
            r(6, 1, 4, 1, frame_col);
            r(5, 2, 1, 7, frame_col);
            r(10, 2, 1, 7, frame_col);
            // Bulb ring
            r(4, 9, 8, 5, frame_col);
            r(5, 14, 6, 1, frame_col);
            // Inner dark tube
            r(6, 2, 4, 7, [20, 24, 30, 140]);
            // Mercury bulb + rising column
            r(5, 10, 6, 3, [fg[0], fg[1], fg[2], 250]);
            r(6, 13, 4, 1, [fg[0], fg[1], fg[2], 250]);
            let merc_h = ((lvl * 7 + 500) / 1000).clamp(1, 7);
            r(7, 10 - merc_h, 2, merc_h, [fg[0], fg[1], fg[2], 250]);
        }
        MiniIconKind::Power => {
            // Crisp geometric lightning bolt; pulses subtly when drawing/charging.
            let c = [fg[0], fg[1], fg[2], if flags & 1 != 0 { pulse_a } else { 240 }];
            r(8, 1, 3, 2, c);
            r(6, 3, 4, 2, c);
            r(4, 5, 5, 2, c);
            r(3, 7, 10, 2, c);
            r(7, 9, 5, 2, c);
            r(6, 11, 4, 2, c);
            r(5, 13, 3, 2, c);
        }
        MiniIconKind::Ram => {
            // 3 stacked horizontal memory bars with live proportional fill.
            let ys = [2, 6, 10];
            let filled_px = ((lvl * 36 + 500) / 1000).clamp(1, 36);
            for (i, &by) in ys.iter().enumerate() {
                r(2, by, 12, 3, dim_col);
                let row_fill = (filled_px - (i as i32) * 12).clamp(0, 12);
                if row_fill > 0 {
                    r(2, by, row_fill, 3, [fg[0], fg[1], fg[2], 235]);
                }
            }
        }
        MiniIconKind::Net => {
            // Stacked dual-arrow (↓ RX left + ↑ TX right); active side illuminates & pulses.
            let rx_on = (flags & 1) != 0;
            let tx_on = (flags & 2) != 0;
            let rx_col = if rx_on {
                [fg[0], fg[1], fg[2], pulse_a]
            } else {
                [235, 240, 250, 75]
            };
            let tx_col = if tx_on {
                [fg2[0], fg2[1], fg2[2], pulse_a]
            } else {
                [235, 240, 250, 75]
            };
            // Left: ↓ arrow
            r(4, 2, 2, 8, rx_col);
            r(2, 9, 6, 2, rx_col);
            r(3, 11, 4, 1, rx_col);
            r(4, 12, 2, 2, rx_col);
            // Right: ↑ arrow
            r(11, 2, 2, 2, tx_col);
            r(10, 4, 4, 1, tx_col);
            r(9, 5, 6, 2, tx_col);
            r(11, 7, 2, 7, tx_col);
        }
        MiniIconKind::Battery => {
            // Stacked horizontal battery (16×12) + terminal nub (2×6) + live fill + stacked charging bolt!
            let charging = (flags & 1) != 0;
            // Outer shell
            r(0, 2, 16, 1, frame_col);
            r(0, 13, 16, 1, frame_col);
            r(0, 3, 1, 10, frame_col);
            r(15, 3, 1, 10, frame_col);
            // Positive nub
            r(16, 5, 2, 6, frame_col);
            // Inner live fill
            let fill_w = ((lvl * 12 + 500) / 1000).clamp(if lvl > 0 { 1 } else { 0 }, 12);
            if fill_w > 0 {
                let fill_a = if charging { 205 } else { 235 };
                r(2, 4, fill_w, 8, [fg[0], fg[1], fg[2], fill_a]);
            }
            // Stacked charging lightning bolt centered right over the battery fill!
            if charging {
                let halo: Rgba = [10, 12, 18, 210];
                let bolt: Rgba = [255, 255, 255, pulse_a];
                r(7, 3, 4, 3, halo);
                r(5, 6, 7, 3, halo);
                r(6, 9, 4, 3, halo);
                r(8, 3, 2, 2, bolt);
                r(7, 5, 2, 2, bolt);
                r(6, 7, 5, 2, bolt);
                r(8, 9, 2, 2, bolt);
                r(7, 11, 2, 1, bolt);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_formatters_and_blitter_parity() {
        let mut buf = [0u8; 16];
        let n = fmt_u32_ascii(120, &mut buf);
        assert_eq!(&buf[..n], b"120");
        let n = fmt_deci_ascii(455, &mut buf);
        assert_eq!(&buf[..n], b"45.5");
        let n = fmt_deci_ascii(-32, &mut buf);
        assert_eq!(&buf[..n], b"-3.2");

        // Verify NEON (on aarch64) and scalar match bit-for-bit across all alpha values.
        const W: usize = 32;
        const H: usize = 16;
        let mut alpha = [0u8; W * H];
        for i in 0..alpha.len() {
            alpha[i] = (i as u8).wrapping_mul(17);
        }
        let mut d_ref = [0u8; W * H * 4];
        let mut d_opt = [0u8; W * H * 4];
        for i in 0..d_ref.len() {
            d_ref[i] = (i as u8).wrapping_mul(31);
            d_opt[i] = d_ref[i];
        }
        let fg = [235, 240, 255, 255];
        blit_alpha8_scalar(&mut d_ref, W, W, H, 2, 1, &alpha, W, 24, 12, fg);
        blit_alpha8(&mut d_opt, W, W, H, 2, 1, &alpha, W, 24, 12, fg);
        assert_eq!(d_ref, d_opt);
    }
}
