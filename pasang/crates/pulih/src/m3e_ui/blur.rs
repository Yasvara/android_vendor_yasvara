// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Ultra-fast Android 17 frosted-glass backdrop blur for 120 Hz Pulih Recovery (`std`-only).
//!
//! Designed to match [`super::canvas::Canvas`]'s tightly packed RGBA8 (`[r, g, b, a]` in `Vec<u8>`)
//! pixel buffer and `0xAARRGGBB` color convention seamlessly, with zero external crates and zero
//! `unsafe` code.
//!
//! # Pipeline
//! 1. **4× Box Downsample**: Averages 4×4 pixel blocks into a tiny scratch buffer
//!    (e.g. `640×1386` -> `160×347`, ~55k pixels), handling odd edges cleanly.
//! 2. **2-Pass Separable Running-Sum Box Blur**: O(1) per pixel horizontal + vertical passes
//!    (configurable radius `3..=8`) with reciprocal multiply-shift division and linear row-wise
//!    vertical accumulation for L1 cache locality on ARM64.
//! 3. **Optional Saturation Boost & Translucent Frosted Scrim**: Applied on the downsampled
//!    buffer (16× fewer pixels than full resolution).
//! 4. **Fast Bilinear Upsample + Optional Subtle Grain**: Fixed-point 16-bit bilinear blitter
//!    directly into the destination RGBA8 framebuffer via [`CachedBlurBackdrop::blit_to_pixels`].

/// Spatial downsampling factor applied before running the separable blur passes.
pub const DOWNSAMPLE_FACTOR: usize = 4;

/// Minimum supported box-blur radius on the downsampled buffer.
pub const MIN_BLUR_RADIUS: usize = 3;

/// Maximum supported box-blur radius on the downsampled buffer.
pub const MAX_BLUR_RADIUS: usize = 8;

/// Configuration options for frosted-glass backdrop capture and upsampling.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BlurOptions {
    /// Box-blur radius on the 4× downsampled buffer (clamped to [`MIN_BLUR_RADIUS`]..=[`MAX_BLUR_RADIUS`]).
    pub radius: usize,
    /// Scrim tint color in `0xAARRGGBB` / `0x00RRGGBB` format (RGB channels used).
    pub scrim_color: u32,
    /// Opacity of the frosted scrim overlay (`0` = transparent, `255` = solid scrim).
    pub scrim_alpha: u8,
    /// Saturation multiplier (`1.0` = unchanged, `> 1.0` = vibrancy boost, clamped to `0.0..=2.5`).
    pub saturation_boost: f32,
    /// Optional monochrome frosted-glass grain amplitude (`0` = disabled, typical subtle value `3..=6`).
    pub noise_strength: u8,
}

impl Default for BlurOptions {
    fn default() -> Self {
        Self {
            radius: 5,
            scrim_color: 0x0000_0000,
            scrim_alpha: 0,
            saturation_boost: 1.0,
            noise_strength: 0,
        }
    }
}

impl BlurOptions {
    /// Android 17 frosted dark-glass preset suitable for Recents / Quick Settings backdrops.
    pub const fn android17_frosted() -> Self {
        Self {
            radius: 6,
            scrim_color: 0x0010_141C,
            scrim_alpha: 112,
            saturation_boost: 1.15,
            noise_strength: 4,
        }
    }

    #[inline]
    fn params_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |h: &mut u64, v: u64| {
            *h ^= v;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        };
        mix(&mut h, self.radius.clamp(MIN_BLUR_RADIUS, MAX_BLUR_RADIUS) as u64);
        mix(&mut h, (self.scrim_color & 0x00FF_FFFF) as u64);
        mix(&mut h, self.scrim_alpha as u64);
        mix(&mut h, self.saturation_boost.clamp(0.0, 2.5).to_bits() as u64);
        mix(&mut h, self.noise_strength as u64);
        h
    }
}

/// Cached downsampled and blurred RGBA8 backdrop for sub-millisecond 120 Hz blitting.
///
/// Captures a snapshot of a `Canvas::rgba` framebuffer once, downsamples 4×, blurs with 2 passes
/// of separable O(1) running-sum box blur, applies optional saturation boost and scrim tint, and
/// caches the tiny result for repeated fast bilinear upsampling on subsequent frames.
#[derive(Clone, Debug, Default)]
pub struct CachedBlurBackdrop {
    /// Cached downsampled + blurred RGBA8 pixels (`width * height * 4` bytes).
    rgba: Vec<u8>,
    /// Reusable ping-pong scratch buffer for separable blur passes.
    scratch: Vec<u8>,
    /// Reusable per-column accumulator for cache-friendly vertical box blur.
    col_sums: Vec<[u32; 4]>,
    /// Width of the cached downsampled buffer in pixels.
    width: usize,
    /// Height of the cached downsampled buffer in pixels.
    height: usize,
    /// Whether the cached blurred buffer currently holds valid pixel data.
    pub valid: bool,
    /// Fast sampled hash of the last captured source framebuffer and dimensions.
    pub source_hash: u64,
    /// Hash of the blur/scrim options used to produce the cached buffer.
    last_params_hash: u64,
    /// Stored subtle grain amplitude for default [`Self::blit_to_pixels`] calls.
    noise_strength: u8,
}

impl CachedBlurBackdrop {
    /// Creates an empty, invalidated backdrop cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if a valid blurred backdrop is cached and ready to blit.
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.valid && self.width > 0 && self.height > 0 && self.rgba.len() == self.width * self.height * 4
    }

    /// Returns the `(width, height)` of the cached downsampled backdrop buffer.
    #[inline]
    pub fn dimensions(&self) -> (usize, usize) {
        (self.width, self.height)
    }

    /// Returns the sampled hash of the most recently captured source framebuffer.
    #[inline]
    pub fn source_hash(&self) -> u64 {
        self.source_hash
    }

    /// Returns a read-only view of the cached downsampled RGBA8 buffer.
    #[inline]
    pub fn blurred_rgba(&self) -> &[u8] {
        &self.rgba
    }

    /// Marks the cached backdrop invalid so the next capture recomputes from scratch.
    #[inline]
    pub fn invalidate(&mut self) {
        self.valid = false;
        self.source_hash = 0;
        self.last_params_hash = 0;
    }

    /// Captures, 4× downsamples, 2-pass blurs, and tints `src_rgba` (`w × h` RGBA8 bytes).
    ///
    /// - `radius` is clamped to `3..=8`.
    /// - `scrim_color` uses `0xAARRGGBB` / `0x00RRGGBB` layout (matching `Canvas`).
    /// - `scrim_alpha` controls the frosted scrim opacity (`0..=255`).
    /// - Skips recomputation if the cache is already valid and the sampled source hash and
    ///   parameters match.
    pub fn capture_from_pixels(
        &mut self,
        src_rgba: &[u8],
        w: usize,
        h: usize,
        radius: usize,
        scrim_color: u32,
        scrim_alpha: u8,
    ) {
        let options = BlurOptions {
            radius,
            scrim_color,
            scrim_alpha,
            saturation_boost: 1.0,
            noise_strength: 0,
        };
        self.capture_from_pixels_with_options(src_rgba, w, h, options);
    }

    /// Captures and blurs `src_rgba` (`w × h` RGBA8 bytes) using full [`BlurOptions`]
    /// (including optional saturation boost and frosted-glass grain strength).
    pub fn capture_from_pixels_with_options(
        &mut self,
        src_rgba: &[u8],
        w: usize,
        h: usize,
        options: BlurOptions,
    ) {
        let Some(expected_len) = checked_rgba_len(w, h) else {
            self.clear_invalid();
            return;
        };
        if expected_len == 0 || src_rgba.len() < expected_len {
            self.clear_invalid();
            return;
        }

        let src_slice = &src_rgba[..expected_len];
        let src_hash = hash_rgba_sample(src_slice, w, h);
        let params_hash = options.params_hash();

        if self.is_valid() && self.source_hash == src_hash && self.last_params_hash == params_hash {
            return;
        }

        let (dw, dh) = downsample_4x(src_slice, w, h, &mut self.rgba);
        if dw == 0 || dh == 0 {
            self.clear_invalid();
            return;
        }

        let radius = options.radius.clamp(MIN_BLUR_RADIUS, MAX_BLUR_RADIUS);
        box_blur_rgba_2pass_with_buffers(
            &mut self.rgba,
            &mut self.scratch,
            &mut self.col_sums,
            dw,
            dh,
            radius,
        );

        apply_saturation_and_scrim(
            &mut self.rgba,
            options.saturation_boost,
            options.scrim_color,
            options.scrim_alpha,
        );

        self.width = dw;
        self.height = dh;
        self.valid = true;
        self.source_hash = src_hash;
        self.last_params_hash = params_hash;
        self.noise_strength = options.noise_strength;
    }

    /// Fast bilinear upsample of the cached backdrop directly into `dst_rgba` (`dst_w × dst_h` RGBA8).
    ///
    /// Uses the `noise_strength` configured during capture (0 for [`Self::capture_from_pixels`]).
    /// Does nothing if the cache is invalid or destination dimensions/length are invalid.
    pub fn blit_to_pixels(&self, dst_rgba: &mut [u8], dst_w: usize, dst_h: usize) {
        self.blit_to_pixels_with_noise(dst_rgba, dst_w, dst_h, self.noise_strength);
    }

    /// Fast bilinear upsample of the cached backdrop into `dst_rgba` with an explicit
    /// monochrome frosted-glass grain amplitude (`0` disables grain).
    pub fn blit_to_pixels_with_noise(
        &self,
        dst_rgba: &mut [u8],
        dst_w: usize,
        dst_h: usize,
        noise_strength: u8,
    ) {
        if !self.is_valid() {
            return;
        }
        let Some(dst_len) = checked_rgba_len(dst_w, dst_h) else {
            return;
        };
        if dst_len == 0 || dst_rgba.len() < dst_len {
            return;
        }

        upsample_bilinear_rgba(
            &self.rgba,
            self.width,
            self.height,
            &mut dst_rgba[..dst_len],
            dst_w,
            dst_h,
            noise_strength,
        );
    }

    fn clear_invalid(&mut self) {
        self.rgba.clear();
        self.width = 0;
        self.height = 0;
        self.valid = false;
        self.source_hash = 0;
        self.last_params_hash = 0;
        self.noise_strength = 0;
    }
}

/// Computes a fast, deterministic 64-bit strided sample hash of an RGBA8 framebuffer.
///
/// Samples up to ~256 evenly distributed pixels plus dimensions so change detection completes
/// in under a microsecond on ARM64.
pub fn hash_rgba_sample(src_rgba: &[u8], w: usize, h: usize) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |hash: &mut u64, v: u64| {
        *hash ^= v;
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };

    mix(&mut hash, w as u64);
    mix(&mut hash, h as u64);

    let Some(byte_len) = checked_rgba_len(w, h) else {
        return hash;
    };
    let pixel_count = w.saturating_mul(h);
    if pixel_count == 0 || src_rgba.len() < byte_len {
        return hash;
    }

    let step = (pixel_count / 256).max(1);
    let mut px = 0usize;
    while px < pixel_count {
        let off = px * 4;
        let word = u32::from_le_bytes([
            src_rgba[off],
            src_rgba[off + 1],
            src_rgba[off + 2],
            src_rgba[off + 3],
        ]);
        mix(&mut hash, word as u64);
        px += step;
    }

    // Always include the final pixel to catch tail-only changes.
    let last_off = (pixel_count - 1) * 4;
    let last_word = u32::from_le_bytes([
        src_rgba[last_off],
        src_rgba[last_off + 1],
        src_rgba[last_off + 2],
        src_rgba[last_off + 3],
    ]);
    mix(&mut hash, last_word as u64);

    hash
}

/// Downsamples an RGBA8 buffer by 4× using 4×4 box averaging into `dst_rgba`.
///
/// Returns the resulting `(dst_w, dst_h)` dimensions (`ceil(w / 4) × ceil(h / 4)`).
/// Partial blocks along odd right/bottom edges are averaged over their exact pixel count.
/// Returns `(0, 0)` and clears `dst_rgba` if inputs are empty or truncated.
pub fn downsample_4x(
    src_rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dst_rgba: &mut Vec<u8>,
) -> (usize, usize) {
    let Some(src_len) = checked_rgba_len(src_w, src_h) else {
        dst_rgba.clear();
        return (0, 0);
    };
    if src_len == 0 || src_rgba.len() < src_len {
        dst_rgba.clear();
        return (0, 0);
    }

    let dw = src_w.div_ceil(DOWNSAMPLE_FACTOR);
    let dh = src_h.div_ceil(DOWNSAMPLE_FACTOR);
    let dst_len = dw * dh * 4;
    dst_rgba.resize(dst_len, 0);

    let full_blocks_x = src_w / DOWNSAMPLE_FACTOR;
    let full_blocks_y = src_h / DOWNSAMPLE_FACTOR;
    let row_stride = src_w * 4;

    // Fast path for interior 4x4 blocks (exact >> 4 with rounding).
    for by in 0..full_blocks_y {
        let sy0 = by * DOWNSAMPLE_FACTOR;
        let r0 = &src_rgba[sy0 * row_stride..(sy0 + 1) * row_stride];
        let r1 = &src_rgba[(sy0 + 1) * row_stride..(sy0 + 2) * row_stride];
        let r2 = &src_rgba[(sy0 + 2) * row_stride..(sy0 + 3) * row_stride];
        let r3 = &src_rgba[(sy0 + 3) * row_stride..(sy0 + 4) * row_stride];
        let dst_row = &mut dst_rgba[by * dw * 4..(by + 1) * dw * 4];

        for bx in 0..full_blocks_x {
            let sx = bx * DOWNSAMPLE_FACTOR * 4;
            let mut sum_r = 8u32;
            let mut sum_g = 8u32;
            let mut sum_b = 8u32;
            let mut sum_a = 8u32;

            for row in [r0, r1, r2, r3] {
                for dx in 0..4 {
                    let o = sx + dx * 4;
                    sum_r += row[o] as u32;
                    sum_g += row[o + 1] as u32;
                    sum_b += row[o + 2] as u32;
                    sum_a += row[o + 3] as u32;
                }
            }

            let d = bx * 4;
            dst_row[d] = (sum_r >> 4) as u8;
            dst_row[d + 1] = (sum_g >> 4) as u8;
            dst_row[d + 2] = (sum_b >> 4) as u8;
            dst_row[d + 3] = (sum_a >> 4) as u8;
        }

        // Right-edge partial block if src_w is not divisible by 4.
        if full_blocks_x < dw {
            let bx = full_blocks_x;
            let sx0 = bx * DOWNSAMPLE_FACTOR;
            let bw = src_w - sx0;
            let count = (bw * 4) as u32;
            let half = count / 2;
            let mut sum_r = half;
            let mut sum_g = half;
            let mut sum_b = half;
            let mut sum_a = half;

            for row in [r0, r1, r2, r3] {
                for dx in 0..bw {
                    let o = (sx0 + dx) * 4;
                    sum_r += row[o] as u32;
                    sum_g += row[o + 1] as u32;
                    sum_b += row[o + 2] as u32;
                    sum_a += row[o + 3] as u32;
                }
            }

            let d = bx * 4;
            dst_row[d] = (sum_r / count) as u8;
            dst_row[d + 1] = (sum_g / count) as u8;
            dst_row[d + 2] = (sum_b / count) as u8;
            dst_row[d + 3] = (sum_a / count) as u8;
        }
    }

    // Bottom-edge partial row if src_h is not divisible by 4.
    if full_blocks_y < dh {
        let by = full_blocks_y;
        let sy0 = by * DOWNSAMPLE_FACTOR;
        let bh = src_h - sy0;
        let dst_row = &mut dst_rgba[by * dw * 4..(by + 1) * dw * 4];

        for bx in 0..dw {
            let sx0 = bx * DOWNSAMPLE_FACTOR;
            let bw = (src_w - sx0).min(DOWNSAMPLE_FACTOR);
            let count = (bw * bh) as u32;
            let half = count / 2;
            let mut sum_r = half;
            let mut sum_g = half;
            let mut sum_b = half;
            let mut sum_a = half;

            for dy in 0..bh {
                let row_off = (sy0 + dy) * row_stride;
                for dx in 0..bw {
                    let o = row_off + (sx0 + dx) * 4;
                    sum_r += src_rgba[o] as u32;
                    sum_g += src_rgba[o + 1] as u32;
                    sum_b += src_rgba[o + 2] as u32;
                    sum_a += src_rgba[o + 3] as u32;
                }
            }

            let d = bx * 4;
            dst_row[d] = (sum_r / count) as u8;
            dst_row[d + 1] = (sum_g / count) as u8;
            dst_row[d + 2] = (sum_b / count) as u8;
            dst_row[d + 3] = (sum_a / count) as u8;
        }
    }

    (dw, dh)
}

/// Runs 2 passes of separable O(1) running-sum horizontal + vertical box blur in-place on `buf`.
///
/// `radius` is clamped to [`MIN_BLUR_RADIUS`]..=[`MAX_BLUR_RADIUS`].
/// `scratch` is resized as needed and reused across passes.
pub fn box_blur_rgba_2pass(
    buf: &mut [u8],
    scratch: &mut Vec<u8>,
    w: usize,
    h: usize,
    radius: usize,
) {
    let mut col_sums = Vec::new();
    box_blur_rgba_2pass_with_buffers(buf, scratch, &mut col_sums, w, h, radius);
}

fn box_blur_rgba_2pass_with_buffers(
    buf: &mut [u8],
    scratch: &mut Vec<u8>,
    col_sums: &mut Vec<[u32; 4]>,
    w: usize,
    h: usize,
    radius: usize,
) {
    let Some(byte_len) = checked_rgba_len(w, h) else {
        return;
    };
    if byte_len == 0 || buf.len() < byte_len || (w <= 1 && h <= 1) {
        return;
    }

    let r = radius.clamp(MIN_BLUR_RADIUS, MAX_BLUR_RADIUS);
    let buf = &mut buf[..byte_len];
    scratch.resize(byte_len, 0);
    col_sums.resize(w, [0; 4]);

    let win = (2 * r + 1) as u32;
    // Fixed-point 12.20 reciprocal: exact for all sums <= 17 * 255 without runtime division.
    let recip = ((1u32 << 20) + (win / 2)) / win;

    for _pass in 0..2 {
        box_blur_h_pass(buf, &mut scratch[..byte_len], w, h, r, recip);
        box_blur_v_pass(&scratch[..byte_len], buf, col_sums, w, h, r, recip);
    }
}

#[inline]
fn div_by_recip(sum: u32, recip: u32) -> u8 {
    ((sum.wrapping_mul(recip) + (1 << 19)) >> 20) as u8
}

fn box_blur_h_pass(src: &[u8], dst: &mut [u8], w: usize, h: usize, r: usize, recip: u32) {
    let row_bytes = w * 4;
    let last_x = w - 1;

    for y in 0..h {
        let srow = &src[y * row_bytes..(y + 1) * row_bytes];
        let drow = &mut dst[y * row_bytes..(y + 1) * row_bytes];

        let left_mult = (r + 1) as u32;
        let mut sum_r = srow[0] as u32 * left_mult;
        let mut sum_g = srow[1] as u32 * left_mult;
        let mut sum_b = srow[2] as u32 * left_mult;
        let mut sum_a = srow[3] as u32 * left_mult;

        for dx in 1..=r {
            let sx = dx.min(last_x) * 4;
            sum_r += srow[sx] as u32;
            sum_g += srow[sx + 1] as u32;
            sum_b += srow[sx + 2] as u32;
            sum_a += srow[sx + 3] as u32;
        }

        drow[0] = div_by_recip(sum_r, recip);
        drow[1] = div_by_recip(sum_g, recip);
        drow[2] = div_by_recip(sum_b, recip);
        drow[3] = div_by_recip(sum_a, recip);

        for x in 1..w {
            let out_x = if x > r { x - r - 1 } else { 0 } * 4;
            let in_x = (x + r).min(last_x) * 4;

            sum_r = sum_r + srow[in_x] as u32 - srow[out_x] as u32;
            sum_g = sum_g + srow[in_x + 1] as u32 - srow[out_x + 1] as u32;
            sum_b = sum_b + srow[in_x + 2] as u32 - srow[out_x + 2] as u32;
            sum_a = sum_a + srow[in_x + 3] as u32 - srow[out_x + 3] as u32;

            let d = x * 4;
            drow[d] = div_by_recip(sum_r, recip);
            drow[d + 1] = div_by_recip(sum_g, recip);
            drow[d + 2] = div_by_recip(sum_b, recip);
            drow[d + 3] = div_by_recip(sum_a, recip);
        }
    }
}

fn box_blur_v_pass(
    src: &[u8],
    dst: &mut [u8],
    col_sums: &mut [[u32; 4]],
    w: usize,
    h: usize,
    r: usize,
    recip: u32,
) {
    let row_bytes = w * 4;
    let last_y = h - 1;
    let top_mult = (r + 1) as u32;

    // Initialize per-column running sums for y = 0.
    let first_row = &src[0..row_bytes];
    for (x, acc) in col_sums.iter_mut().enumerate().take(w) {
        let o = x * 4;
        acc[0] = first_row[o] as u32 * top_mult;
        acc[1] = first_row[o + 1] as u32 * top_mult;
        acc[2] = first_row[o + 2] as u32 * top_mult;
        acc[3] = first_row[o + 3] as u32 * top_mult;
    }

    for dy in 1..=r {
        let sy = dy.min(last_y);
        let srow = &src[sy * row_bytes..(sy + 1) * row_bytes];
        for (x, acc) in col_sums.iter_mut().enumerate().take(w) {
            let o = x * 4;
            acc[0] += srow[o] as u32;
            acc[1] += srow[o + 1] as u32;
            acc[2] += srow[o + 2] as u32;
            acc[3] += srow[o + 3] as u32;
        }
    }

    let dst_row0 = &mut dst[0..row_bytes];
    for (x, acc) in col_sums.iter().enumerate().take(w) {
        let o = x * 4;
        dst_row0[o] = div_by_recip(acc[0], recip);
        dst_row0[o + 1] = div_by_recip(acc[1], recip);
        dst_row0[o + 2] = div_by_recip(acc[2], recip);
        dst_row0[o + 3] = div_by_recip(acc[3], recip);
    }

    // Slide window down one row at a time with 100% sequential row scans.
    for y in 1..h {
        let out_y = if y > r { y - r - 1 } else { 0 };
        let in_y = (y + r).min(last_y);
        let out_row = &src[out_y * row_bytes..(out_y + 1) * row_bytes];
        let in_row = &src[in_y * row_bytes..(in_y + 1) * row_bytes];
        let drow = &mut dst[y * row_bytes..(y + 1) * row_bytes];

        for (x, acc) in col_sums.iter_mut().enumerate().take(w) {
            let o = x * 4;
            acc[0] = acc[0] + in_row[o] as u32 - out_row[o] as u32;
            acc[1] = acc[1] + in_row[o + 1] as u32 - out_row[o + 1] as u32;
            acc[2] = acc[2] + in_row[o + 2] as u32 - out_row[o + 2] as u32;
            acc[3] = acc[3] + in_row[o + 3] as u32 - out_row[o + 3] as u32;

            drow[o] = div_by_recip(acc[0], recip);
            drow[o + 1] = div_by_recip(acc[1], recip);
            drow[o + 2] = div_by_recip(acc[2], recip);
            drow[o + 3] = div_by_recip(acc[3], recip);
        }
    }
}

/// Applies optional saturation boost and translucent scrim tint overlay in-place on an RGBA8 buffer.
///
/// Output alpha is set to `255` (opaque backdrop).
pub fn apply_saturation_and_scrim(
    rgba: &mut [u8],
    saturation_boost: f32,
    scrim_color: u32,
    scrim_alpha: u8,
) {
    let sat_clamped = saturation_boost.clamp(0.0, 2.5);
    let do_sat = (sat_clamped - 1.0).abs() > 1e-4;
    let sat_q8 = (sat_clamped * 256.0 + 0.5) as i32;

    let sr = ((scrim_color >> 16) & 0xFF) as u32;
    let sg = ((scrim_color >> 8) & 0xFF) as u32;
    let sb = (scrim_color & 0xFF) as u32;
    let sa = scrim_alpha as u32;
    let inv_sa = 255 - sa;

    for px in rgba.chunks_exact_mut(4) {
        let mut r = px[0] as u32;
        let mut g = px[1] as u32;
        let mut b = px[2] as u32;

        if do_sat {
            // BT.601 integer luma.
            let luma = ((77 * r + 150 * g + 29 * b + 128) >> 8) as i32;
            let boost = |c: u32| -> u32 {
                let v = luma + (((c as i32 - luma) * sat_q8 + 128) >> 8);
                v.clamp(0, 255) as u32
            };
            r = boost(r);
            g = boost(g);
            b = boost(b);
        }

        if sa > 0 {
            r = div255(r * inv_sa + sr * sa);
            g = div255(g * inv_sa + sg * sa);
            b = div255(b * inv_sa + sb * sa);
        }

        px[0] = r as u8;
        px[1] = g as u8;
        px[2] = b as u8;
        px[3] = 255;
    }
}

/// Bilinearly upsamples `src_rgba` (`src_w × src_h`) directly into `dst_rgba` (`dst_w × dst_h`)
/// with optional deterministic monochrome frosted-glass grain (`noise_strength = 0` disables grain).
pub fn upsample_bilinear_rgba(
    src_rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dst_rgba: &mut [u8],
    dst_w: usize,
    dst_h: usize,
    noise_strength: u8,
) {
    let (Some(src_len), Some(dst_len)) = (
        checked_rgba_len(src_w, src_h),
        checked_rgba_len(dst_w, dst_h),
    ) else {
        return;
    };
    if src_len == 0 || dst_len == 0 || src_rgba.len() < src_len || dst_rgba.len() < dst_len {
        return;
    }

    // Precompute horizontal sample offsets (in bytes) and 8-bit fractional weights (0..=256).
    let mut x_lut: Vec<(usize, usize, u32)> = Vec::with_capacity(dst_w);
    let max_sx = (src_w - 1) as f32;
    let scale_x = src_w as f32 / dst_w as f32;
    for x in 0..dst_w {
        let u = ((x as f32 + 0.5) * scale_x - 0.5).clamp(0.0, max_sx);
        let x0 = u as usize;
        let x1 = (x0 + 1).min(src_w - 1);
        let fx = ((u - x0 as f32) * 256.0 + 0.5) as u32;
        x_lut.push((x0 * 4, x1 * 4, fx.min(256)));
    }

    let src_row_bytes = src_w * 4;
    let dst_row_bytes = dst_w * 4;
    let max_sy = (src_h - 1) as f32;
    let scale_y = src_h as f32 / dst_h as f32;
    let grain_amp = noise_strength as i32;

    for y in 0..dst_h {
        let v = ((y as f32 + 0.5) * scale_y - 0.5).clamp(0.0, max_sy);
        let y0 = v as usize;
        let y1 = (y0 + 1).min(src_h - 1);
        let fy = (((v - y0 as f32) * 256.0 + 0.5) as u32).min(256);
        let ify = 256 - fy;

        let srow0 = &src_rgba[y0 * src_row_bytes..(y0 + 1) * src_row_bytes];
        let srow1 = &src_rgba[y1 * src_row_bytes..(y1 + 1) * src_row_bytes];
        let drow = &mut dst_rgba[y * dst_row_bytes..(y + 1) * dst_row_bytes];

        if grain_amp == 0 {
            for (x, &(ox0, ox1, fx)) in x_lut.iter().enumerate() {
                let ifx = 256 - fx;
                let w00 = ifx * ify;
                let w10 = fx * ify;
                let w01 = ifx * fy;
                let w11 = fx * fy;

                let d = x * 4;
                drow[d] = ((srow0[ox0] as u32 * w00
                    + srow0[ox1] as u32 * w10
                    + srow1[ox0] as u32 * w01
                    + srow1[ox1] as u32 * w11
                    + 32_768)
                    >> 16) as u8;
                drow[d + 1] = ((srow0[ox0 + 1] as u32 * w00
                    + srow0[ox1 + 1] as u32 * w10
                    + srow1[ox0 + 1] as u32 * w01
                    + srow1[ox1 + 1] as u32 * w11
                    + 32_768)
                    >> 16) as u8;
                drow[d + 2] = ((srow0[ox0 + 2] as u32 * w00
                    + srow0[ox1 + 2] as u32 * w10
                    + srow1[ox0 + 2] as u32 * w01
                    + srow1[ox1 + 2] as u32 * w11
                    + 32_768)
                    >> 16) as u8;
                drow[d + 3] = 255;
            }
        } else {
            let y_seed = (y as u32).wrapping_mul(0x9e37_79b1);
            let span = (2 * grain_amp + 1) as u32;
            for (x, &(ox0, ox1, fx)) in x_lut.iter().enumerate() {
                let ifx = 256 - fx;
                let w00 = ifx * ify;
                let w10 = fx * ify;
                let w01 = ifx * fy;
                let w11 = fx * fy;

                let mut h = (x as u32).wrapping_mul(0x85eb_ca77) ^ y_seed;
                h ^= h >> 15;
                h = h.wrapping_mul(0x2c1b_3c6d);
                h ^= h >> 12;
                let delta = ((h % span) as i32) - grain_amp;

                let r = ((srow0[ox0] as u32 * w00
                    + srow0[ox1] as u32 * w10
                    + srow1[ox0] as u32 * w01
                    + srow1[ox1] as u32 * w11
                    + 32_768)
                    >> 16) as i32
                    + delta;
                let g = ((srow0[ox0 + 1] as u32 * w00
                    + srow0[ox1 + 1] as u32 * w10
                    + srow1[ox0 + 1] as u32 * w01
                    + srow1[ox1 + 1] as u32 * w11
                    + 32_768)
                    >> 16) as i32
                    + delta;
                let b = ((srow0[ox0 + 2] as u32 * w00
                    + srow0[ox1 + 2] as u32 * w10
                    + srow1[ox0 + 2] as u32 * w01
                    + srow1[ox1 + 2] as u32 * w11
                    + 32_768)
                    >> 16) as i32
                    + delta;

                let d = x * 4;
                drow[d] = r.clamp(0, 255) as u8;
                drow[d + 1] = g.clamp(0, 255) as u8;
                drow[d + 2] = b.clamp(0, 255) as u8;
                drow[d + 3] = 255;
            }
        }
    }
}

#[inline]
fn checked_rgba_len(w: usize, h: usize) -> Option<usize> {
    w.checked_mul(h)?.checked_mul(4)
}

#[inline]
fn div255(x: u32) -> u32 {
    (x + 128 + ((x + 128) >> 8)) >> 8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_solid_rgba(w: usize, h: usize, r: u8, g: u8, b: u8, a: u8) -> Vec<u8> {
        let mut buf = vec![0u8; w * h * 4];
        for px in buf.chunks_exact_mut(4) {
            px[0] = r;
            px[1] = g;
            px[2] = b;
            px[3] = a;
        }
        buf
    }

    #[test]
    fn uniform_color_stays_uniform_after_blur() {
        let w = 128;
        let h = 96;
        let src = make_solid_rgba(w, h, 73, 149, 211, 255);
        let mut dst = vec![0u8; w * h * 4];

        for radius in MIN_BLUR_RADIUS..=MAX_BLUR_RADIUS {
            let mut backdrop = CachedBlurBackdrop::new();
            backdrop.capture_from_pixels(&src, w, h, radius, 0x0000_0000, 0);
            assert!(backdrop.is_valid());
            assert_eq!(backdrop.dimensions(), (w / 4, h / 4));

            backdrop.blit_to_pixels(&mut dst, w, h);
            for (i, px) in dst.chunks_exact(4).enumerate() {
                assert_eq!(
                    px,
                    &[73, 149, 211, 255],
                    "pixel {i} drifted for radius {radius}"
                );
            }
        }
    }

    #[test]
    fn sharp_edge_softens_smoothly() {
        let w = 160;
        let h = 64;
        let mut src = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 4;
                let v = if x < w / 2 { 0u8 } else { 240u8 };
                src[off] = v;
                src[off + 1] = v;
                src[off + 2] = v;
                src[off + 3] = 255;
            }
        }

        let mut backdrop = CachedBlurBackdrop::new();
        backdrop.capture_from_pixels(&src, w, h, 5, 0x0000_0000, 0);
        let mut dst = vec![0u8; w * h * 4];
        backdrop.blit_to_pixels(&mut dst, w, h);

        let mid_y = h / 2;
        let sample = |x: usize| dst[(mid_y * w + x) * 4];

        // Far left stays near 0, far right stays near 240, center transitions smoothly.
        assert!(sample(4) < 20, "far left should remain dark, got {}", sample(4));
        assert!(
            sample(w - 5) > 220,
            "far right should remain bright, got {}",
            sample(w - 5)
        );

        let center = sample(w / 2);
        assert!(
            (70..=170).contains(&center),
            "center pixel should blend black & white neighbors, got {center}"
        );

        // Monotonic non-decreasing transition across the vertical split.
        for x in 1..w {
            assert!(
                sample(x) >= sample(x - 1),
                "expected monotonic transition at x={x}: {} < {}",
                sample(x),
                sample(x - 1)
            );
        }
    }

    #[test]
    fn scrim_tint_darkens_appropriately() {
        let w = 64;
        let h = 64;
        let src = make_solid_rgba(w, h, 200, 200, 200, 255);
        let mut dst = vec![0u8; w * h * 4];

        // 50% dark blue-tinted scrim (0x00102040, alpha = 128).
        let mut backdrop = CachedBlurBackdrop::new();
        backdrop.capture_from_pixels(&src, w, h, 4, 0x0010_2040, 128);
        backdrop.blit_to_pixels(&mut dst, w, h);

        let r = dst[0];
        let g = dst[1];
        let b = dst[2];
        let a = dst[3];
        assert_eq!(a, 255);
        assert!(r < 200 && g < 200 && b < 200, "scrim must darken bright white");
        // Blue tint should be preserved: b > g > r.
        assert!(b > g && g > r, "expected blue tint b>g>r, got ({r}, {g}, {b})");

        // Full opaque scrim (alpha = 255) replaces color exactly with scrim RGB.
        backdrop.invalidate();
        backdrop.capture_from_pixels(&src, w, h, 4, 0x0012_3456, 255);
        backdrop.blit_to_pixels(&mut dst, w, h);
        assert_eq!(&dst[0..4], &[0x12, 0x34, 0x56, 255]);
    }

    #[test]
    fn saturation_boost_and_noise_behave_cleanly() {
        let w = 32;
        let h = 32;
        // Chromatic color (red-dominant) should gain spread when boosted.
        let mut chroma = make_solid_rgba(w, h, 180, 100, 100, 255);
        apply_saturation_and_scrim(&mut chroma, 1.5, 0x0000_0000, 0);
        assert!(chroma[0] > 180, "red channel should boost, got {}", chroma[0]);
        assert!(chroma[1] < 100, "green channel should drop, got {}", chroma[1]);

        // Neutral gray stays neutral under saturation boost.
        let mut gray = make_solid_rgba(w, h, 120, 120, 120, 255);
        apply_saturation_and_scrim(&mut gray, 1.5, 0x0000_0000, 0);
        assert_eq!(&gray[0..4], &[120, 120, 120, 255]);

        // Noise stays bounded within +-noise_strength.
        let src = make_solid_rgba(w, h, 128, 128, 128, 255);
        let mut backdrop = CachedBlurBackdrop::new();
        let opts = BlurOptions {
            radius: 4,
            scrim_color: 0,
            scrim_alpha: 0,
            saturation_boost: 1.0,
            noise_strength: 5,
        };
        backdrop.capture_from_pixels_with_options(&src, w, h, opts);
        let mut dst = vec![0u8; w * h * 4];
        backdrop.blit_to_pixels(&mut dst, w, h);
        for px in dst.chunks_exact(4) {
            assert!((123..=133).contains(&px[0]));
            assert_eq!(px[0], px[1]);
            assert_eq!(px[1], px[2]);
            assert_eq!(px[3], 255);
        }
    }

    #[test]
    fn zero_panics_on_edge_sizes_and_odd_dimensions() {
        let cases: &[(usize, usize)] = &[
            (0, 0),
            (0, 10),
            (10, 0),
            (1, 1),
            (2, 3),
            (3, 2),
            (5, 7),
            (540, 1200),
            (641, 1385),
        ];

        for &(w, h) in cases {
            let src = make_solid_rgba(w, h, 90, 130, 170, 255);
            let mut backdrop = CachedBlurBackdrop::new();
            backdrop.capture_from_pixels(&src, w, h, 6, 0x0010_1010, 64);

            let mut dst = vec![0u8; w * h * 4];
            backdrop.blit_to_pixels(&mut dst, w, h);

            if w == 0 || h == 0 {
                assert!(!backdrop.is_valid());
                assert_eq!(backdrop.dimensions(), (0, 0));
            } else {
                assert!(backdrop.is_valid());
                assert_eq!(backdrop.dimensions(), (w.div_ceil(4), h.div_ceil(4)));
                // Every pixel should be valid, opaque, and uniform for a uniform input.
                let first = [dst[0], dst[1], dst[2], dst[3]];
                assert_eq!(first[3], 255);
                for px in dst.chunks_exact(4) {
                    assert_eq!(px, &first, "mismatch for size {w}x{h}");
                }
            }
        }

        // Truncated buffers must not panic.
        let mut backdrop = CachedBlurBackdrop::new();
        backdrop.capture_from_pixels(&[1, 2, 3], 16, 16, 4, 0, 0);
        assert!(!backdrop.is_valid());
        let mut tiny_dst = [0u8; 4];
        backdrop.blit_to_pixels(&mut tiny_dst, 16, 16);
    }

    #[test]
    fn cached_blur_backdrop_capture_and_blit_roundtrip() {
        let w = 160;
        let h = 120;
        let mut src = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 4;
                src[off] = ((x * 255) / w) as u8;
                src[off + 1] = ((y * 255) / h) as u8;
                src[off + 2] = 128;
                src[off + 3] = 255;
            }
        }

        let mut backdrop = CachedBlurBackdrop::new();
        assert!(!backdrop.is_valid());
        assert_eq!(backdrop.source_hash(), 0);

        backdrop.capture_from_pixels(&src, w, h, 5, 0x0008_0C14, 80);
        assert!(backdrop.is_valid());
        let hash1 = backdrop.source_hash();
        assert_ne!(hash1, 0);
        assert_eq!(backdrop.dimensions(), (40, 30));

        // Repeated capture with unchanged source hits cache and preserves hash.
        backdrop.capture_from_pixels(&src, w, h, 5, 0x0008_0C14, 80);
        assert_eq!(backdrop.source_hash(), hash1);

        // Blit to same size and to a scaled destination size.
        let mut dst_same = vec![0u8; w * h * 4];
        backdrop.blit_to_pixels(&mut dst_same, w, h);
        assert_eq!(dst_same[3], 255);
        assert_ne!(dst_same[0], dst_same[(w - 1) * 4]);

        let mut dst_scaled = vec![0u8; 320 * 240 * 4];
        backdrop.blit_to_pixels(&mut dst_scaled, 320, 240);
        assert_eq!(dst_scaled[3], 255);
        assert_eq!(dst_scaled[dst_scaled.len() - 1], 255);

        // Invalidate resets validity and hash; subsequent capture works cleanly.
        backdrop.invalidate();
        assert!(!backdrop.is_valid());
        assert_eq!(backdrop.source_hash(), 0);

        let before_blit = dst_same.clone();
        backdrop.blit_to_pixels(&mut dst_same, w, h);
        assert_eq!(dst_same, before_blit, "invalidated backdrop must be a no-op on blit");

        backdrop.capture_from_pixels(&src, w, h, 6, 0x0008_0C14, 80);
        assert!(backdrop.is_valid());
        assert_eq!(backdrop.source_hash(), hash1);
    }
}
