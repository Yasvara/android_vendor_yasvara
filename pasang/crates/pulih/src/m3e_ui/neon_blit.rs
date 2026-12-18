// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! AArch64 NEON SIMD 2x2 integer blitter and scanline pixel operations for
//! Pulih Recovery's M3E UI (`std`-only, zero external crates).
//!
//! - [`blit_2x2_rgba_to_xbgr8888_wc`]: Exact 2x2 integer upscale
//!   (e.g. `640x1386` -> `1280x2772`) with zero fractional shimmer, 4-band
//!   parallelism via [`std::thread::scope`], L1-cached `[u32; 2048]` scanline
//!   staging, and pure sequential streaming writes to Write-Combined (WC) DRM
//!   framebuffers (zero WC reads).
//! - [`fill_rgba_span`]: Fast NEON 4-pixel-per-store solid RGBA span fill.
//! - [`blend_rgba_span`]: Fast integer `(src * a + dst * (255 - a) + 128) >> 8`
//!   alpha-blended RGBA span fill with an AArch64 NEON 8-lane/4-pixel fast path
//!   and bit-exact scalar fallback.

/// Number of `u32` destination pixels staged in the stack L1-cached row buffer
/// (8 KiB, fits comfortably in AArch64 L1d cache and covers `640 -> 1280` in a
/// single pass).
const LINE_BUF_PX: usize = 2048;

/// Maximum number of parallel horizontal bands used by the 2x2 blitter.
const PARALLEL_BANDS: usize = 4;

/// Exact 2x2 integer RGBA8 -> XBGR8888 (`0xFF_BB_GG_RR`) blitter tuned for
/// ARM64 Write-Combined (WC) DRM/KMS framebuffer memory.
///
/// - On little-endian targets, RGBA bytes `[R, G, B, A]` interpreted as a `u32`
///   are already `0xAA_BB_GG_RR`, so converting to opaque XBGR8888 requires
///   only `px | 0xFF00_0000` (zero byte swaps).
/// - Each source row in `dirty_y_range` (or `0..src_h` when `None`) is expanded
///   once into an L1-cached `[u32; 2048]` stack buffer and streamed sequentially
///   into both `dst[2 * sy]` and `dst[2 * sy + 1]` via `copy_from_slice`
///   (zero reads from `dst_xbgr`).
/// - Active rows are partitioned across up to 4 parallel horizontal bands using
///   [`std::thread::scope`].
#[allow(clippy::too_many_arguments)]
pub fn blit_2x2_rgba_to_xbgr8888_wc(
    src_rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dst_xbgr: &mut [u32],
    dst_w: usize,
    dst_h: usize,
    dst_stride_px: usize,
    dirty_y_range: Option<(usize, usize)>,
) {
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 || dst_stride_px == 0 {
        return;
    }

    let Some(src_row_bytes) = src_w.checked_mul(4) else {
        return;
    };
    let eff_dst_h = dst_h.min(dst_xbgr.len() / dst_stride_px);
    if eff_dst_h == 0 {
        return;
    }

    let max_src_h = src_h
        .min(src_rgba.len() / src_row_bytes)
        .min(eff_dst_h.div_ceil(2));
    if max_src_h == 0 {
        return;
    }

    let copy_dst_w = src_w.saturating_mul(2).min(dst_w).min(dst_stride_px);
    if copy_dst_w == 0 {
        return;
    }

    let (raw_y0, raw_y1) = dirty_y_range.unwrap_or((0, max_src_h));
    let y_start = raw_y0.min(max_src_h);
    let y_end = raw_y1.min(max_src_h);
    if y_start >= y_end {
        return;
    }

    let active_rows = y_end - y_start;
    let dst_y_start = y_start * 2;
    let dst_y_end = (y_end * 2).min(eff_dst_h);
    if dst_y_start >= dst_y_end {
        return;
    }

    let active_dst = &mut dst_xbgr[dst_y_start * dst_stride_px..dst_y_end * dst_stride_px];

    if active_rows < PARALLEL_BANDS {
        blit_band(
            src_rgba,
            src_row_bytes,
            y_start,
            y_end,
            active_dst,
            dst_y_start,
            dst_y_end,
            copy_dst_w,
            dst_stride_px,
        );
        return;
    }

    let base_rows = active_rows / PARALLEL_BANDS;
    let extra_rows = active_rows % PARALLEL_BANDS;

    std::thread::scope(|scope| {
        let mut rem_dst = active_dst;
        let mut cur_sy = y_start;

        for band_idx in 0..PARALLEL_BANDS {
            let band_src_rows = base_rows + usize::from(band_idx < extra_rows);
            let next_sy = cur_sy + band_src_rows;
            let band_dy0 = cur_sy * 2;
            let band_dy1 = (next_sy * 2).min(dst_y_end);
            let band_dst_elems = (band_dy1 - band_dy0) * dst_stride_px;

            if band_idx + 1 < PARALLEL_BANDS {
                let (band_dst, rest_dst) = rem_dst.split_at_mut(band_dst_elems);
                rem_dst = rest_dst;
                let sy0 = cur_sy;
                let sy1 = next_sy;
                scope.spawn(move || {
                    blit_band(
                        src_rgba,
                        src_row_bytes,
                        sy0,
                        sy1,
                        band_dst,
                        band_dy0,
                        band_dy1,
                        copy_dst_w,
                        dst_stride_px,
                    );
                });
            } else {
                blit_band(
                    src_rgba,
                    src_row_bytes,
                    cur_sy,
                    next_sy,
                    rem_dst,
                    band_dy0,
                    band_dy1,
                    copy_dst_w,
                    dst_stride_px,
                );
            }

            cur_sy = next_sy;
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn blit_band(
    src_rgba: &[u8],
    src_row_bytes: usize,
    sy_start: usize,
    sy_end: usize,
    band_dst: &mut [u32],
    band_dy_start: usize,
    band_dy_end: usize,
    copy_dst_w: usize,
    dst_stride_px: usize,
) {
    let mut line_buf = [0u32; LINE_BUF_PX];

    if copy_dst_w <= LINE_BUF_PX {
        let copy_src_w = copy_dst_w.div_ceil(2);
        for sy in sy_start..sy_end {
            let src_off = sy * src_row_bytes;
            let src_row = &src_rgba[src_off..src_off + src_row_bytes];
            expand_rgba_row_2x(src_row, &mut line_buf, copy_src_w);
            let staged = &line_buf[..copy_dst_w];

            let dy0 = sy * 2;
            if dy0 < band_dy_end {
                let row0 = (dy0 - band_dy_start) * dst_stride_px;
                band_dst[row0..row0 + copy_dst_w].copy_from_slice(staged);
            }
            let dy1 = dy0 + 1;
            if dy1 < band_dy_end {
                let row1 = (dy1 - band_dy_start) * dst_stride_px;
                band_dst[row1..row1 + copy_dst_w].copy_from_slice(staged);
            }
        }
        return;
    }

    // Wide fallback for displays wider than `LINE_BUF_PX` (2048 px): tile in
    // L1-sized horizontal chunks while preserving sequential WC writes.
    let chunk_src_max = LINE_BUF_PX / 2;
    for sy in sy_start..sy_end {
        let src_off = sy * src_row_bytes;
        let src_row = &src_rgba[src_off..src_off + src_row_bytes];
        let dy0 = sy * 2;
        let dy1 = dy0 + 1;

        let mut dst_x = 0usize;
        let mut src_x = 0usize;
        while dst_x < copy_dst_w {
            let chunk_dst_w = (copy_dst_w - dst_x).min(LINE_BUF_PX);
            let chunk_src_w = chunk_dst_w.div_ceil(2).min(chunk_src_max);
            expand_rgba_row_2x(&src_row[src_x * 4..], &mut line_buf, chunk_src_w);
            let staged = &line_buf[..chunk_dst_w];

            if dy0 < band_dy_end {
                let off0 = (dy0 - band_dy_start) * dst_stride_px + dst_x;
                band_dst[off0..off0 + chunk_dst_w].copy_from_slice(staged);
            }
            if dy1 < band_dy_end {
                let off1 = (dy1 - band_dy_start) * dst_stride_px + dst_x;
                band_dst[off1..off1 + chunk_dst_w].copy_from_slice(staged);
            }

            dst_x += chunk_dst_w;
            src_x += chunk_src_w;
        }
    }
}

#[inline]
fn expand_rgba_row_2x(src_row: &[u8], dst_line: &mut [u32], src_pixels: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        expand_rgba_row_2x_neon(src_row, dst_line, src_pixels);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        expand_rgba_row_2x_scalar(src_row, dst_line, src_pixels);
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn expand_rgba_row_2x_scalar(src_row: &[u8], dst_line: &mut [u32], src_pixels: usize) {
    for sx in 0..src_pixels {
        let off = sx * 4;
        let px = u32::from_le_bytes([
            src_row[off],
            src_row[off + 1],
            src_row[off + 2],
            src_row[off + 3],
        ]) | 0xFF00_0000;
        let dx = sx * 2;
        dst_line[dx] = px;
        dst_line[dx + 1] = px;
    }
}

/// Processes 4 RGBA source pixels -> 8 XBGR8888 output pixels per iteration using
/// 4 core NEON instructions (`vorrq_u32`, `vzip1q_u32`, `vzip2q_u32`, `vst1q_u32`).
#[cfg(target_arch = "aarch64")]
#[inline]
fn expand_rgba_row_2x_neon(src_row: &[u8], dst_line: &mut [u32], src_pixels: usize) {
    use std::arch::aarch64::{
        vdupq_n_u32, vld1q_u32, vld1q_u8, vorrq_u32, vreinterpretq_u32_u8, vst1q_u32, vzip1q_u32,
        vzip2q_u32,
    };

    debug_assert!(src_row.len() >= src_pixels * 4);
    debug_assert!(dst_line.len() >= src_pixels * 2);

    let chunks4 = src_pixels / 4;
    let src_ptr = src_row.as_ptr();
    let dst_ptr = dst_line.as_mut_ptr();
    let aligned = (src_ptr as usize) & 3 == 0;

    // SAFETY:
    // - NEON (ASIMD) is mandatory on all AArch64 targets.
    // - `chunks4 * 4 <= src_pixels`, so `i * 16 + 16 <= src_pixels * 4 <= src_row.len()`
    //   and `i * 8 + 8 <= src_pixels * 2 <= dst_line.len()`.
    // - `vld1q_u32` is only called when `src_ptr` is 4-byte aligned; otherwise
    //   `vld1q_u8` + `vreinterpretq_u32_u8` handles arbitrary byte alignment.
    // - `dst_ptr` comes from `&mut [u32]` and is always 4-byte aligned.
    unsafe {
        let alpha_mask = vdupq_n_u32(0xFF00_0000);
        if aligned {
            let src_u32 = src_ptr as *const u32;
            for i in 0..chunks4 {
                let raw = vld1q_u32(src_u32.add(i * 4));
                let px = vorrq_u32(raw, alpha_mask);
                let lo = vzip1q_u32(px, px);
                let hi = vzip2q_u32(px, px);
                let dst_off = i * 8;
                vst1q_u32(dst_ptr.add(dst_off), lo);
                vst1q_u32(dst_ptr.add(dst_off + 4), hi);
            }
        } else {
            for i in 0..chunks4 {
                let raw = vreinterpretq_u32_u8(vld1q_u8(src_ptr.add(i * 16)));
                let px = vorrq_u32(raw, alpha_mask);
                let lo = vzip1q_u32(px, px);
                let hi = vzip2q_u32(px, px);
                let dst_off = i * 8;
                vst1q_u32(dst_ptr.add(dst_off), lo);
                vst1q_u32(dst_ptr.add(dst_off + 4), hi);
            }
        }
    }

    for sx in (chunks4 * 4)..src_pixels {
        let off = sx * 4;
        let px = u32::from_le_bytes([
            src_row[off],
            src_row[off + 1],
            src_row[off + 2],
            src_row[off + 3],
        ]) | 0xFF00_0000;
        let dx = sx * 2;
        dst_line[dx] = px;
        dst_line[dx + 1] = px;
    }
}

/// Fills an RGBA8 pixel span with a solid `[r, g, b, a]` color.
///
/// On AArch64, uses NEON `vdupq_n_u32` + `vst1q_u32` to store 4 pixels (16 bytes)
/// per instruction. Any trailing incomplete bytes (`dst_rgba.len() % 4`) are
/// left untouched.
pub fn fill_rgba_span(dst_rgba: &mut [u8], rgba: [u8; 4]) {
    #[cfg(target_arch = "aarch64")]
    {
        fill_rgba_span_neon(dst_rgba, rgba);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        fill_rgba_span_scalar(dst_rgba, rgba);
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn fill_rgba_span_scalar(dst_rgba: &mut [u8], rgba: [u8; 4]) {
    for px in dst_rgba.chunks_exact_mut(4) {
        px.copy_from_slice(&rgba);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn fill_rgba_span_neon(dst_rgba: &mut [u8], rgba: [u8; 4]) {
    use std::arch::aarch64::{vdupq_n_u32, vreinterpretq_u8_u32, vst1q_u32, vst1q_u8};

    let pixel_count = dst_rgba.len() / 4;
    let chunks4 = pixel_count / 4;
    let dst_ptr = dst_rgba.as_mut_ptr();
    let aligned = (dst_ptr as usize) & 3 == 0;
    let packed = u32::from_le_bytes(rgba);

    // SAFETY:
    // - NEON (ASIMD) is mandatory on all AArch64 targets.
    // - `chunks4 * 16 <= pixel_count * 4 <= dst_rgba.len()`.
    // - `vst1q_u32` is only used when `dst_ptr` is 4-byte aligned; unaligned
    //   buffers use `vst1q_u8`.
    unsafe {
        let v = vdupq_n_u32(packed);
        if aligned {
            let dst_u32 = dst_ptr as *mut u32;
            for i in 0..chunks4 {
                vst1q_u32(dst_u32.add(i * 4), v);
            }
        } else {
            let v8 = vreinterpretq_u8_u32(v);
            for i in 0..chunks4 {
                vst1q_u8(dst_ptr.add(i * 16), v8);
            }
        }
    }

    let tail_start = chunks4 * 16;
    let tail_end = pixel_count * 4;
    for px in dst_rgba[tail_start..tail_end].chunks_exact_mut(4) {
        px.copy_from_slice(&rgba);
    }
}

/// Alpha-blends a solid RGB color with `alpha` onto an opaque RGBA8 span using
/// fast integer arithmetic:
/// `out_c = ((src_c * alpha + dst_c * (255 - alpha) + 128) >> 8) as u8`,
/// setting the output alpha channel to `255`.
///
/// Edge alphas are handled cleanly:
/// - `alpha == 0`: no-op (`dst_rgba` is untouched).
/// - `alpha == 255`: delegates directly to [`fill_rgba_span`] with `[src_r, src_g, src_b, 255]`.
///
/// Any trailing incomplete bytes (`dst_rgba.len() % 4`) are left untouched.
pub fn blend_rgba_span(dst_rgba: &mut [u8], src_r: u8, src_g: u8, src_b: u8, alpha: u8) {
    if alpha == 0 {
        return;
    }
    if alpha == 255 {
        fill_rgba_span(dst_rgba, [src_r, src_g, src_b, 255]);
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        blend_rgba_span_neon(dst_rgba, src_r, src_g, src_b, alpha);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        blend_rgba_span_scalar(dst_rgba, src_r, src_g, src_b, alpha);
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn blend_rgba_span_scalar(dst_rgba: &mut [u8], src_r: u8, src_g: u8, src_b: u8, alpha: u8) {
    let a = u16::from(alpha);
    let inv_a = u16::from(255 - alpha);
    let sr = u16::from(src_r) * a + 128;
    let sg = u16::from(src_g) * a + 128;
    let sb = u16::from(src_b) * a + 128;

    for px in dst_rgba.chunks_exact_mut(4) {
        px[0] = ((sr + u16::from(px[0]) * inv_a) >> 8) as u8;
        px[1] = ((sg + u16::from(px[1]) * inv_a) >> 8) as u8;
        px[2] = ((sb + u16::from(px[2]) * inv_a) >> 8) as u8;
        px[3] = 255;
    }
}

/// AArch64 NEON 8-lane/4-pixel alpha-blend fast path producing bit-exact
/// results with [`blend_rgba_span_scalar`].
#[cfg(target_arch = "aarch64")]
#[inline]
fn blend_rgba_span_neon(dst_rgba: &mut [u8], src_r: u8, src_g: u8, src_b: u8, alpha: u8) {
    use std::arch::aarch64::{
        vcombine_u8, vdup_n_u8, vdupq_n_u32, vget_high_u8, vget_low_u8, vld1q_u16, vld1q_u8,
        vmlal_u8, vorrq_u32, vreinterpretq_u32_u8, vreinterpretq_u8_u32, vshrn_n_u16, vst1q_u8,
    };

    let pixel_count = dst_rgba.len() / 4;
    let chunks4 = pixel_count / 4;
    let dst_ptr = dst_rgba.as_mut_ptr();

    let a = u16::from(alpha);
    let inv_a_u8 = 255 - alpha;
    let sr = u16::from(src_r) * a + 128;
    let sg = u16::from(src_g) * a + 128;
    let sb = u16::from(src_b) * a + 128;
    let src_terms: [u16; 8] = [sr, sg, sb, 0, sr, sg, sb, 0];

    // SAFETY:
    // - NEON (ASIMD) is mandatory on all AArch64 targets.
    // - `src_terms` is an 8-element `[u16; 8]` array aligned to 2 bytes.
    // - `chunks4 * 16 <= pixel_count * 4 <= dst_rgba.len()`.
    // - `vld1q_u8` / `vst1q_u8` require only 1-byte alignment.
    // - Max lane sum: `255 * a + 128 + 255 * (255 - a) = 65153 <= u16::MAX`.
    unsafe {
        let src_term_vec = vld1q_u16(src_terms.as_ptr());
        let inv_a_vec = vdup_n_u8(inv_a_u8);
        let alpha_ff = vdupq_n_u32(0xFF00_0000);

        for i in 0..chunks4 {
            let ptr = dst_ptr.add(i * 16);
            let dst = vld1q_u8(ptr);
            let prod_lo = vmlal_u8(src_term_vec, vget_low_u8(dst), inv_a_vec);
            let prod_hi = vmlal_u8(src_term_vec, vget_high_u8(dst), inv_a_vec);
            let res_lo = vshrn_n_u16::<8>(prod_lo);
            let res_hi = vshrn_n_u16::<8>(prod_hi);
            let combined = vcombine_u8(res_lo, res_hi);
            let opaque = vreinterpretq_u8_u32(vorrq_u32(vreinterpretq_u32_u8(combined), alpha_ff));
            vst1q_u8(ptr, opaque);
        }
    }

    let inv_a = u16::from(inv_a_u8);
    let tail_start = chunks4 * 16;
    let tail_end = pixel_count * 4;
    for px in dst_rgba[tail_start..tail_end].chunks_exact_mut(4) {
        px[0] = ((sr + u16::from(px[0]) * inv_a) >> 8) as u8;
        px[1] = ((sg + u16::from(px[1]) * inv_a) >> 8) as u8;
        px[2] = ((sb + u16::from(px[2]) * inv_a) >> 8) as u8;
        px[3] = 255;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected_xbgr(r: u8, g: u8, b: u8) -> u32 {
        0xFF00_0000 | (u32::from(b) << 16) | (u32::from(g) << 8) | u32::from(r)
    }

    fn expected_blend_ch(src: u8, dst: u8, alpha: u8) -> u8 {
        match alpha {
            0 => dst,
            255 => src,
            a => {
                let a16 = u16::from(a);
                let inv = u16::from(255 - a);
                ((u16::from(src) * a16 + u16::from(dst) * inv + 128) >> 8) as u8
            }
        }
    }

    #[test]
    fn blit_2x2_full_frame_exact_pixels() {
        // Non-multiple-of-4 width (7) and height (9) to exercise both 4-pixel
        // SIMD chunks and scalar tails across all 4 parallel bands.
        let src_w = 7usize;
        let src_h = 9usize;
        let dst_w = src_w * 2;
        let dst_h = src_h * 2;
        let dst_stride = dst_w + 5; // Extra padding pixels per row

        let mut src = vec![0u8; src_w * src_h * 4];
        for sy in 0..src_h {
            for sx in 0..src_w {
                let idx = (sy * src_w + sx) * 4;
                src[idx] = ((sx * 31 + sy * 17) & 0xFF) as u8;
                src[idx + 1] = ((sx * 13 + sy * 43) & 0xFF) as u8;
                src[idx + 2] = ((sx * 59 + sy * 7) & 0xFF) as u8;
                src[idx + 3] = ((sx * 11 + sy * 29) & 0xFF) as u8; // Arbitrary alpha must become 0xFF
            }
        }

        let sentinel = 0x1234_5678u32;
        let mut dst = vec![sentinel; dst_h * dst_stride];

        blit_2x2_rgba_to_xbgr8888_wc(&src, src_w, src_h, &mut dst, dst_w, dst_h, dst_stride, None);

        for sy in 0..src_h {
            for sx in 0..src_w {
                let idx = (sy * src_w + sx) * 4;
                let want = expected_xbgr(src[idx], src[idx + 1], src[idx + 2]);
                for dy_off in 0..2 {
                    for dx_off in 0..2 {
                        let dy = sy * 2 + dy_off;
                        let dx = sx * 2 + dx_off;
                        assert_eq!(
                            dst[dy * dst_stride + dx],
                            want,
                            "mismatch at src=({sx},{sy}) dst=({dx},{dy})"
                        );
                    }
                }
            }
            // Stride padding must remain untouched.
            for dy_off in 0..2 {
                let dy = sy * 2 + dy_off;
                for pad_x in dst_w..dst_stride {
                    assert_eq!(dst[dy * dst_stride + pad_x], sentinel);
                }
            }
        }
    }

    #[test]
    fn blit_2x2_partial_dirty_y_range_preserves_untouched_rows() {
        let src_w = 16usize;
        let src_h = 20usize;
        let dst_w = src_w * 2;
        let dst_h = src_h * 2;
        let dst_stride = dst_w + 4;

        let mut src = vec![0u8; src_w * src_h * 4];
        for sy in 0..src_h {
            for sx in 0..src_w {
                let idx = (sy * src_w + sx) * 4;
                src[idx] = (sx * 15) as u8;
                src[idx + 1] = (sy * 12) as u8;
                src[idx + 2] = ((sx + sy) * 7) as u8;
                src[idx + 3] = 0x42;
            }
        }

        let sentinel = 0xDEAD_BEEFu32;
        let mut dst = vec![sentinel; dst_h * dst_stride];

        let dirty_start = 5usize;
        let dirty_end = 13usize; // 8 source rows -> 16 destination rows (10..26)
        blit_2x2_rgba_to_xbgr8888_wc(
            &src,
            src_w,
            src_h,
            &mut dst,
            dst_w,
            dst_h,
            dst_stride,
            Some((dirty_start, dirty_end)),
        );

        for sy in 0..src_h {
            for dy_off in 0..2 {
                let dy = sy * 2 + dy_off;
                if (dirty_start..dirty_end).contains(&sy) {
                    for sx in 0..src_w {
                        let idx = (sy * src_w + sx) * 4;
                        let want = expected_xbgr(src[idx], src[idx + 1], src[idx + 2]);
                        assert_eq!(dst[dy * dst_stride + sx * 2], want);
                        assert_eq!(dst[dy * dst_stride + sx * 2 + 1], want);
                    }
                    for pad_x in dst_w..dst_stride {
                        assert_eq!(dst[dy * dst_stride + pad_x], sentinel);
                    }
                } else {
                    for dx in 0..dst_stride {
                        assert_eq!(
                            dst[dy * dst_stride + dx],
                            sentinel,
                            "untouched row dy={dy} col={dx} was modified"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn blit_2x2_exact_640x1386_to_1280x2772_and_stride() {
        let src_w = 640usize;
        let src_h = 1386usize;
        let dst_w = 1280usize;
        let dst_h = 2772usize;
        let dst_stride = 1344usize; // 64-pixel aligned DRM pitch

        let mut src = vec![0u8; src_w * src_h * 4];
        // Populate representative rows across all 4 bands plus corners.
        let sample_rows = [0usize, 1, 346, 347, 692, 693, 1039, 1040, 1384, 1385];
        for &sy in &sample_rows {
            for sx in 0..src_w {
                let idx = (sy * src_w + sx) * 4;
                src[idx] = ((sx ^ sy) & 0xFF) as u8;
                src[idx + 1] = ((sx.wrapping_mul(3) + sy) & 0xFF) as u8;
                src[idx + 2] = ((sy.wrapping_mul(5) + sx) & 0xFF) as u8;
                src[idx + 3] = 0x00;
            }
        }

        let sentinel = 0xCAFE_BABEu32;
        let mut dst = vec![sentinel; dst_h * dst_stride];

        blit_2x2_rgba_to_xbgr8888_wc(&src, src_w, src_h, &mut dst, dst_w, dst_h, dst_stride, None);

        for &sy in &sample_rows {
            for sx in [0usize, 1, 3, 4, 319, 320, 638, 639] {
                let idx = (sy * src_w + sx) * 4;
                let want = expected_xbgr(src[idx], src[idx + 1], src[idx + 2]);
                let dy0 = sy * 2;
                let dy1 = dy0 + 1;
                assert_eq!(dst[dy0 * dst_stride + sx * 2], want);
                assert_eq!(dst[dy0 * dst_stride + sx * 2 + 1], want);
                assert_eq!(dst[dy1 * dst_stride + sx * 2], want);
                assert_eq!(dst[dy1 * dst_stride + sx * 2 + 1], want);
            }
            // Verify stride padding on both doubled rows is untouched.
            for dy in [sy * 2, sy * 2 + 1] {
                assert_eq!(dst[dy * dst_stride + dst_w], sentinel);
                assert_eq!(dst[dy * dst_stride + dst_stride - 1], sentinel);
            }
        }
    }

    #[test]
    fn fill_rgba_span_handles_all_lengths_and_trailing_bytes() {
        let color = [0x12, 0x34, 0x56, 0x78];
        for pixel_len in [0usize, 1, 2, 3, 4, 5, 7, 8, 15, 16, 19] {
            for trailing in 0..4 {
                let mut buf = vec![0xAAu8; pixel_len * 4 + trailing];
                fill_rgba_span(&mut buf, color);

                for p in 0..pixel_len {
                    assert_eq!(&buf[p * 4..p * 4 + 4], &color);
                }
                for &b in &buf[pixel_len * 4..] {
                    assert_eq!(b, 0xAA, "trailing incomplete byte was modified");
                }
            }
        }
    }

    #[test]
    fn blend_rgba_span_exact_across_edge_alphas_and_lengths() {
        let src = (200u8, 80u8, 35u8);
        for &alpha in &[0u8, 1, 64, 127, 128, 129, 254, 255] {
            for pixel_len in [0usize, 1, 2, 3, 4, 5, 7, 8, 11, 16, 23] {
                for trailing in 0..4 {
                    let mut buf = vec![0u8; pixel_len * 4 + trailing];
                    for p in 0..pixel_len {
                        buf[p * 4] = ((p * 37 + 11) & 0xFF) as u8;
                        buf[p * 4 + 1] = ((p * 73 + 29) & 0xFF) as u8;
                        buf[p * 4 + 2] = ((p * 19 + 211) & 0xFF) as u8;
                        buf[p * 4 + 3] = 0x99;
                    }
                    for b in &mut buf[pixel_len * 4..] {
                        *b = 0xCC;
                    }
                    let orig = buf.clone();

                    blend_rgba_span(&mut buf, src.0, src.1, src.2, alpha);

                    for p in 0..pixel_len {
                        let base = p * 4;
                        if alpha == 0 {
                            assert_eq!(&buf[base..base + 4], &orig[base..base + 4]);
                        } else {
                            assert_eq!(
                                buf[base],
                                expected_blend_ch(src.0, orig[base], alpha),
                                "R mismatch alpha={alpha} p={p}"
                            );
                            assert_eq!(
                                buf[base + 1],
                                expected_blend_ch(src.1, orig[base + 1], alpha),
                                "G mismatch alpha={alpha} p={p}"
                            );
                            assert_eq!(
                                buf[base + 2],
                                expected_blend_ch(src.2, orig[base + 2], alpha),
                                "B mismatch alpha={alpha} p={p}"
                            );
                            assert_eq!(buf[base + 3], 255);
                        }
                    }
                    for &b in &buf[pixel_len * 4..] {
                        assert_eq!(b, 0xCC, "trailing incomplete byte was modified");
                    }
                }
            }
        }
    }

    #[test]
    fn blit_2x2_handles_empty_and_small_dirty_ranges() {
        let src = vec![0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let mut dst = vec![0xABCD_1234u32; 4 * 4];

        // Empty dirty range -> no-op
        blit_2x2_rgba_to_xbgr8888_wc(&src, 2, 1, &mut dst, 4, 2, 4, Some((1, 1)));
        assert!(dst.iter().all(|&px| px == 0xABCD_1234));

        // 1-row dirty range (< 4 parallel bands)
        blit_2x2_rgba_to_xbgr8888_wc(&src, 2, 1, &mut dst, 4, 2, 4, Some((0, 1)));
        let p0 = expected_xbgr(0x10, 0x20, 0x30);
        let p1 = expected_xbgr(0x50, 0x60, 0x70);
        assert_eq!(&dst[0..4], &[p0, p0, p1, p1]);
        assert_eq!(&dst[4..8], &[p0, p0, p1, p1]);
        assert!(dst[8..].iter().all(|&px| px == 0xABCD_1234));
    }

    #[test]
    fn neon_and_scalar_helpers_match_bit_for_bit() {
        let src_w = 13usize;
        let mut src = vec![0u8; src_w * 4];
        for (i, b) in src.iter_mut().enumerate() {
            *b = ((i * 53 + 7) & 0xFF) as u8;
        }
        let mut out_dispatch = vec![0u32; src_w * 2];
        let mut out_scalar = vec![0u32; src_w * 2];
        expand_rgba_row_2x(&src, &mut out_dispatch, src_w);
        expand_rgba_row_2x_scalar(&src, &mut out_scalar, src_w);
        assert_eq!(out_dispatch, out_scalar);

        let mut span_dispatch = src.clone();
        let mut span_scalar = src.clone();
        fill_rgba_span(&mut span_dispatch, [11, 22, 33, 255]);
        fill_rgba_span_scalar(&mut span_scalar, [11, 22, 33, 255]);
        assert_eq!(span_dispatch, span_scalar);

        let mut blend_dispatch = src.clone();
        let mut blend_scalar = src.clone();
        blend_rgba_span(&mut blend_dispatch, 180, 95, 42, 128);
        blend_rgba_span_scalar(&mut blend_scalar, 180, 95, 42, 128);
        assert_eq!(blend_dispatch, blend_scalar);
    }
}
