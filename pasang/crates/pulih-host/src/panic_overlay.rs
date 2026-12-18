// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency developer crash / safe-mode overlay renderer for `pulih-host`.
//!
//! Renders directly into a `0xAARRGGBB` / `0xFFRRGGBB` shared framebuffer using an
//! embedded 8×8 printable ASCII (`0x20..=0x7E`) bitmap font with integer scaling
//! so the host supervisor can always display crash diagnostics even when the UI
//! worker process has panicked or aborted.

/// Footer banner displayed at the bottom of the crash overlay.
pub const FOOTER_TEXT: &str = "PULIH-HOST SAFE MODE — Waiting for next hot-reload...";

// Dark-crimson developer crash palette (0xAARRGGBB).
const COL_BG: u32 = 0xFF19_070B;
const COL_HEADER_BG: u32 = 0xFF7A_1622;
const COL_HEADER_BORDER: u32 = 0xFFE5_3935;
const COL_PANEL_BG: u32 = 0xFF26_0C12;
const COL_PANEL_BORDER: u32 = 0xFF5E_1B26;
const COL_FOOTER_BG: u32 = 0xFF2E_0B13;
const COL_FOOTER_BORDER: u32 = 0xFF99_1B1B;
const COL_TITLE_FG: u32 = 0xFFFF_FFFF;
const COL_SUBTITLE_FG: u32 = 0xFFFF_CDD2;
const COL_BODY_FG: u32 = 0xFFF5_E6E8;
const COL_FOOTER_FG: u32 = 0xFFFF_D54F;

/// Returns an 8×8 monochrome bitmap glyph (8 rows, MSB = leftmost pixel) for
/// printable ASCII `0x20..=0x7E`, plus common punctuation fallbacks (`—`, `–`).
fn glyph_8x8(ch: char) -> [u8; 8] {
    match ch {
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '!' => [0x18, 0x3C, 0x3C, 0x18, 0x18, 0x00, 0x18, 0x00],
        '"' => [0x66, 0x66, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00],
        '#' => [0x36, 0x36, 0x7F, 0x36, 0x7F, 0x36, 0x36, 0x00],
        '$' => [0x0C, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x18, 0x00],
        '%' => [0x00, 0x66, 0x6C, 0x18, 0x30, 0x66, 0x46, 0x00],
        '&' => [0x1C, 0x36, 0x1C, 0x38, 0x6F, 0x66, 0x3B, 0x00],
        '\'' => [0x18, 0x18, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00],
        '(' => [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00],
        ')' => [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00],
        '*' => [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00],
        '+' => [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30],
        '-' => [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00],
        '/' => [0x06, 0x0C, 0x18, 0x30, 0x60, 0x40, 0x00, 0x00],
        '0' => [0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x3C, 0x00],
        '1' => [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00],
        '2' => [0x3C, 0x66, 0x06, 0x1C, 0x30, 0x66, 0x7E, 0x00],
        '3' => [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00],
        '4' => [0x0E, 0x1E, 0x36, 0x66, 0x7F, 0x06, 0x06, 0x00],
        '5' => [0x7E, 0x60, 0x7C, 0x06, 0x06, 0x66, 0x3C, 0x00],
        '6' => [0x1C, 0x30, 0x60, 0x7C, 0x66, 0x66, 0x3C, 0x00],
        '7' => [0x7E, 0x66, 0x0C, 0x18, 0x18, 0x18, 0x18, 0x00],
        '8' => [0x3C, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x3C, 0x00],
        '9' => [0x3C, 0x66, 0x66, 0x3E, 0x06, 0x0C, 0x38, 0x00],
        ':' => [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x00, 0x00],
        ';' => [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x30, 0x00],
        '<' => [0x0C, 0x18, 0x30, 0x60, 0x30, 0x18, 0x0C, 0x00],
        '=' => [0x00, 0x00, 0x7E, 0x00, 0x7E, 0x00, 0x00, 0x00],
        '>' => [0x30, 0x18, 0x0C, 0x06, 0x0C, 0x18, 0x30, 0x00],
        '?' => [0x3C, 0x66, 0x0C, 0x18, 0x18, 0x00, 0x18, 0x00],
        '@' => [0x3C, 0x66, 0x6E, 0x6E, 0x60, 0x62, 0x3C, 0x00],
        'A' => [0x18, 0x3C, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x00],
        'B' => [0x7C, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x7C, 0x00],
        'C' => [0x3C, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3C, 0x00],
        'D' => [0x78, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0x78, 0x00],
        'E' => [0x7E, 0x60, 0x60, 0x7C, 0x60, 0x60, 0x7E, 0x00],
        'F' => [0x7E, 0x60, 0x60, 0x7C, 0x60, 0x60, 0x60, 0x00],
        'G' => [0x3C, 0x66, 0x60, 0x6E, 0x66, 0x66, 0x3E, 0x00],
        'H' => [0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00],
        'I' => [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'J' => [0x1E, 0x0C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38, 0x00],
        'K' => [0x66, 0x6C, 0x78, 0x70, 0x78, 0x6C, 0x66, 0x00],
        'L' => [0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7E, 0x00],
        'M' => [0x63, 0x77, 0x7F, 0x6B, 0x63, 0x63, 0x63, 0x00],
        'N' => [0x66, 0x76, 0x7E, 0x7E, 0x6E, 0x66, 0x66, 0x00],
        'O' => [0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        'P' => [0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x00],
        'Q' => [0x3C, 0x66, 0x66, 0x66, 0x6A, 0x6C, 0x36, 0x00],
        'R' => [0x7C, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0x66, 0x00],
        'S' => [0x3C, 0x66, 0x60, 0x3C, 0x06, 0x66, 0x3C, 0x00],
        'T' => [0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
        'U' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        'V' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00],
        'W' => [0x63, 0x63, 0x63, 0x6B, 0x7F, 0x77, 0x63, 0x00],
        'X' => [0x66, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x00],
        'Y' => [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x18, 0x00],
        'Z' => [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0x00],
        '[' => [0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00],
        '\\' => [0x40, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x00, 0x00],
        ']' => [0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00],
        '^' => [0x18, 0x3C, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF],
        '`' => [0x30, 0x18, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00],
        'a' => [0x00, 0x00, 0x3C, 0x06, 0x3E, 0x66, 0x3E, 0x00],
        'b' => [0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x00],
        'c' => [0x00, 0x00, 0x3C, 0x66, 0x60, 0x66, 0x3C, 0x00],
        'd' => [0x06, 0x06, 0x3E, 0x66, 0x66, 0x66, 0x3E, 0x00],
        'e' => [0x00, 0x00, 0x3C, 0x66, 0x7E, 0x60, 0x3C, 0x00],
        'f' => [0x1C, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x30, 0x00],
        'g' => [0x00, 0x00, 0x3E, 0x66, 0x66, 0x3E, 0x06, 0x3C],
        'h' => [0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x00],
        'i' => [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'j' => [0x0C, 0x00, 0x1C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38],
        'k' => [0x60, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0x00],
        'l' => [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'm' => [0x00, 0x00, 0x66, 0x7F, 0x7F, 0x6B, 0x63, 0x00],
        'n' => [0x00, 0x00, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x00],
        'o' => [0x00, 0x00, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0x00],
        'p' => [0x00, 0x00, 0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60],
        'q' => [0x00, 0x00, 0x3E, 0x66, 0x66, 0x3E, 0x06, 0x06],
        'r' => [0x00, 0x00, 0x7C, 0x66, 0x60, 0x60, 0x60, 0x00],
        's' => [0x00, 0x00, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x00],
        't' => [0x30, 0x30, 0x7C, 0x30, 0x30, 0x36, 0x1C, 0x00],
        'u' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x3E, 0x00],
        'v' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00],
        'w' => [0x00, 0x00, 0x63, 0x6B, 0x7F, 0x3E, 0x36, 0x00],
        'x' => [0x00, 0x00, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x00],
        'y' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x3C],
        'z' => [0x00, 0x00, 0x7E, 0x0C, 0x18, 0x30, 0x7E, 0x00],
        '{' => [0x0E, 0x18, 0x18, 0x70, 0x18, 0x18, 0x0E, 0x00],
        '|' => [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00],
        '}' => [0x70, 0x18, 0x18, 0x0E, 0x18, 0x18, 0x70, 0x00],
        '~' => [0x32, 0x4C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        // Em-dash / en-dash rendered cleanly for banners & footer text.
        '\u{2014}' | '\u{2013}' => [0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00],
        // Fallback replacement box for unknown non-ASCII characters.
        _ => [0x7E, 0x42, 0x5A, 0x5A, 0x5A, 0x42, 0x7E, 0x00],
    }
}

struct Canvas<'a> {
    pixels: &'a mut [u32],
    width: u32,
    height: u32,
    stride_px: u32,
}

impl<'a> Canvas<'a> {
    fn new(pixels: &'a mut [u32], width: u32, height: u32, stride_px: u32) -> Self {
        Self {
            pixels,
            width,
            height,
            stride_px,
        }
    }

    #[inline]
    fn set_pixel(&mut self, x: u32, y: u32, color: u32) {
        if x >= self.width || y >= self.height || x >= self.stride_px {
            return;
        }
        let Some(row_off) = (y as usize).checked_mul(self.stride_px as usize) else {
            return;
        };
        let Some(idx) = row_off.checked_add(x as usize) else {
            return;
        };
        if let Some(slot) = self.pixels.get_mut(idx) {
            *slot = color;
        }
    }

    fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, color: u32) {
        if w == 0 || h == 0 || self.width == 0 || self.height == 0 || self.stride_px == 0 {
            return;
        }
        let x0 = x.min(self.width).min(self.stride_px);
        let x1 = x.saturating_add(w).min(self.width).min(self.stride_px);
        let y0 = y.min(self.height);
        let y1 = y.saturating_add(h).min(self.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let stride = self.stride_px as usize;
        for row in y0..y1 {
            let Some(row_start) = (row as usize).checked_mul(stride) else {
                break;
            };
            let start = row_start.saturating_add(x0 as usize);
            let end = row_start.saturating_add(x1 as usize);
            if start >= self.pixels.len() {
                break;
            }
            let clamped_end = end.min(self.pixels.len());
            self.pixels[start..clamped_end].fill(color);
        }
    }

    fn stroke_rect(&mut self, x: u32, y: u32, w: u32, h: u32, thickness: u32, color: u32) {
        if w == 0 || h == 0 || thickness == 0 {
            return;
        }
        let t = thickness.min(w).min(h);
        self.fill_rect(x, y, w, t, color);
        self.fill_rect(x, y.saturating_add(h.saturating_sub(t)), w, t, color);
        self.fill_rect(x, y, t, h, color);
        self.fill_rect(x.saturating_add(w.saturating_sub(t)), y, t, h, color);
    }

    fn draw_glyph(&mut self, x: u32, y: u32, ch: char, scale: u32, color: u32) {
        let s = scale.max(1);
        let bits = glyph_8x8(ch);
        for (row_idx, &row_byte) in bits.iter().enumerate() {
            if row_byte == 0 {
                continue;
            }
            let py = y.saturating_add((row_idx as u32).saturating_mul(s));
            if py >= self.height {
                break;
            }
            for col_idx in 0..8u32 {
                if (row_byte & (0x80 >> col_idx)) != 0 {
                    let px = x.saturating_add(col_idx.saturating_mul(s));
                    if s == 1 {
                        self.set_pixel(px, py, color);
                    } else {
                        self.fill_rect(px, py, s, s, color);
                    }
                }
            }
        }
    }

    fn draw_text_line(&mut self, x: u32, y: u32, text: &str, scale: u32, color: u32, max_x: u32) {
        let s = scale.max(1);
        let step = 8u32.saturating_mul(s);
        let mut cx = x;
        for ch in text.chars() {
            if cx.saturating_add(step) > max_x {
                break;
            }
            self.draw_glyph(cx, y, ch, s, color);
            cx = cx.saturating_add(step);
        }
    }
}

/// Word-wraps `text` into lines of at most `max_cols` characters while honoring
/// explicit `\n` breaks and hard-wrapping overlong tokens (e.g. file paths).
fn wrap_lines(text: &str, max_cols: usize) -> Vec<String> {
    let cols = max_cols.max(1);
    let mut out = Vec::new();

    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            out.push(String::new());
            continue;
        }

        let mut current = String::new();
        let mut current_len = 0usize;

        for word in line.split(' ') {
            let word_len = word.chars().count();
            if current_len == 0 {
                if word_len <= cols {
                    current.push_str(word);
                    current_len = word_len;
                } else {
                    for ch in word.chars() {
                        current.push(ch);
                        current_len += 1;
                        if current_len >= cols {
                            out.push(std::mem::take(&mut current));
                            current_len = 0;
                        }
                    }
                }
            } else if current_len + 1 + word_len <= cols {
                current.push(' ');
                current.push_str(word);
                current_len += 1 + word_len;
            } else {
                out.push(std::mem::take(&mut current));
                current_len = 0;
                if word_len <= cols {
                    current.push_str(word);
                    current_len = word_len;
                } else {
                    for ch in word.chars() {
                        current.push(ch);
                        current_len += 1;
                        if current_len >= cols {
                            out.push(std::mem::take(&mut current));
                            current_len = 0;
                        }
                    }
                }
            }
        }

        if !current.is_empty() {
            out.push(current);
        }
    }

    out
}

/// Renders a dark-crimson developer crash overlay directly into a shared
/// `0xAARRGGBB` / `0xFFRRGGBB` framebuffer.
///
/// Safe against any buffer dimensions (including tiny or truncated slices):
/// never panics on out-of-bounds coordinates.
pub fn render_panic_overlay(
    pixels: &mut [u32],
    width: u32,
    height: u32,
    stride_px: u32,
    title: &str,
    details: &str,
) {
    if pixels.is_empty() || width == 0 || height == 0 || stride_px == 0 {
        return;
    }

    let mut canvas = Canvas::new(pixels, width, height, stride_px);

    // 1. Fill dark-crimson background.
    canvas.fill_rect(0, 0, width, height, COL_BG);

    // Choose readable integer font scales based on viewport dimensions.
    let body_scale = if width >= 900 && height >= 600 {
        2u32
    } else {
        1u32
    };
    let title_scale = if width >= 900 && height >= 600 {
        3u32
    } else if width >= 420 && height >= 240 {
        2u32
    } else {
        1u32
    };
    let footer_scale = body_scale;

    let pad = (width.min(height) / 36).clamp(4, 32);
    let accent_h = (body_scale * 2).clamp(1, 4);

    // 2. Header banner.
    let title_glyph_h = 8 * title_scale;
    let subtitle_glyph_h = 8 * body_scale;
    let header_h = (pad.saturating_mul(2)
        .saturating_add(title_glyph_h)
        .saturating_add(subtitle_glyph_h)
        .saturating_add(body_scale * 6))
    .min(height / 3)
    .max(title_glyph_h.saturating_add(4).min(height));

    canvas.fill_rect(0, 0, width, header_h, COL_HEADER_BG);
    if header_h > accent_h {
        canvas.fill_rect(
            0,
            header_h.saturating_sub(accent_h),
            width,
            accent_h,
            COL_HEADER_BORDER,
        );
    }

    let title_text = if title.trim().is_empty() {
        "WORKER CRASHED"
    } else {
        title.trim()
    };
    let title_y = pad.min(header_h.saturating_sub(title_glyph_h));
    canvas.draw_text_line(
        pad,
        title_y,
        title_text,
        title_scale,
        COL_TITLE_FG,
        width.saturating_sub(pad),
    );

    let sub_y = title_y
        .saturating_add(title_glyph_h)
        .saturating_add(body_scale * 4);
    if sub_y.saturating_add(subtitle_glyph_h) <= header_h.saturating_sub(accent_h) {
        canvas.draw_text_line(
            pad,
            sub_y,
            "PULIH-HOST CRASH OVERLAY",
            body_scale,
            COL_SUBTITLE_FG,
            width.saturating_sub(pad),
        );
    }

    // 3. Footer banner.
    let footer_glyph_h = 8 * footer_scale;
    let footer_h = (pad.saturating_mul(2).saturating_add(footer_glyph_h))
        .min(height.saturating_sub(header_h));
    let footer_y = height.saturating_sub(footer_h);

    if footer_h > 0 && footer_y >= header_h {
        canvas.fill_rect(0, footer_y, width, footer_h, COL_FOOTER_BG);
        canvas.fill_rect(0, footer_y, width, accent_h.min(footer_h), COL_FOOTER_BORDER);
        let text_y = footer_y.saturating_add(footer_h.saturating_sub(footer_glyph_h) / 2);
        canvas.draw_text_line(
            pad,
            text_y,
            FOOTER_TEXT,
            footer_scale,
            COL_FOOTER_FG,
            width.saturating_sub(pad),
        );
    }

    // 4. Body details card & wrapped error/backtrace text.
    let body_top = header_h.saturating_add(pad);
    let body_bottom = footer_y.saturating_sub(pad);
    if body_bottom > body_top && width > pad.saturating_mul(2) {
        let panel_x = pad;
        let panel_w = width.saturating_sub(pad.saturating_mul(2));
        let panel_h = body_bottom.saturating_sub(body_top);
        canvas.fill_rect(panel_x, body_top, panel_w, panel_h, COL_PANEL_BG);
        canvas.stroke_rect(panel_x, body_top, panel_w, panel_h, 1, COL_PANEL_BORDER);

        let inner_pad = (pad / 2).max(2);
        let text_x = panel_x.saturating_add(inner_pad);
        let text_max_x = panel_x.saturating_add(panel_w).saturating_sub(inner_pad);
        let text_top = body_top.saturating_add(inner_pad);
        let text_bottom = body_bottom.saturating_sub(inner_pad);

        let char_w = 8 * body_scale;
        let line_h = 10 * body_scale;

        if text_max_x > text_x && text_bottom > text_top && char_w > 0 && line_h > 0 {
            let max_cols = ((text_max_x - text_x) / char_w).max(1) as usize;
            let max_lines = ((text_bottom - text_top) / line_h).max(1) as usize;

            let detail_text = if details.trim().is_empty() {
                "No stderr or backtrace captured from worker process."
            } else {
                details
            };
            let lines = wrap_lines(detail_text, max_cols);
            let truncated = lines.len() > max_lines;
            let render_count = lines.len().min(max_lines);

            for (idx, line) in lines.iter().take(render_count).enumerate() {
                let ly = text_top.saturating_add((idx as u32).saturating_mul(line_h));
                if truncated && idx + 1 == render_count {
                    canvas.draw_text_line(
                        text_x,
                        ly,
                        "... (truncated)",
                        body_scale,
                        COL_SUBTITLE_FG,
                        text_max_x,
                    );
                } else {
                    canvas.draw_text_line(text_x, ly, line, body_scale, COL_BODY_FG, text_max_x);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_nonzero_pixels_on_standard_framebuffer() {
        let w = 640u32;
        let h = 480u32;
        let stride = 640u32;
        let mut fb = vec![0u32; (stride * h) as usize];

        render_panic_overlay(
            &mut fb,
            w,
            h,
            stride,
            "WORKER PANICKED (SIGABRT)",
            "thread 'main' panicked at 'index out of bounds: the len is 4 but the index is 9'\nstack backtrace:\n  0: pulih_worker::ui::render\n  1: pulih_worker::main",
        );

        let nonzero = fb.iter().filter(|&&px| px != 0).count();
        assert_eq!(nonzero, fb.len(), "every pixel in framebuffer should be painted");
        assert!(
            fb.contains(&COL_TITLE_FG),
            "header title text pixels should be present"
        );
        assert!(
            fb.contains(&COL_BODY_FG),
            "wrapped body details text pixels should be present"
        );
        assert!(
            fb.contains(&COL_FOOTER_FG),
            "footer text pixels should be present"
        );
    }

    #[test]
    fn small_and_degenerate_buffers_do_not_panic() {
        // 16x16 tiny buffer
        let mut tiny = vec![0u32; 16 * 16];
        render_panic_overlay(&mut tiny, 16, 16, 16, "ERR", "backtrace details here");
        assert!(tiny.iter().any(|&px| px != 0));

        // 1x1 buffer
        let mut one = vec![0u32; 1];
        render_panic_overlay(&mut one, 1, 1, 1, "ERR", "x");
        assert_ne!(one[0], 0);

        // 0x0 buffer
        let mut empty: Vec<u32> = Vec::new();
        render_panic_overlay(&mut empty, 0, 0, 0, "ERR", "x");

        // Truncated backing slice (smaller than stride * height)
        let mut truncated = vec![0u32; 32];
        render_panic_overlay(&mut truncated, 100, 100, 128, "TRUNC", "details");
        assert!(truncated.iter().any(|&px| px != 0));

        // Stride larger than width
        let mut padded = vec![0u32; 80 * 40];
        render_panic_overlay(&mut padded, 64, 40, 80, "STRIDE", "stride > width");
        assert!(padded[0] != 0);
        // Padding pixels beyond width in row 0 must remain untouched
        assert_eq!(padded[70], 0);
    }

    #[test]
    fn printable_ascii_table_is_complete() {
        for code in 32u8..=126u8 {
            let ch = code as char;
            let glyph = glyph_8x8(ch);
            if ch != ' ' {
                assert!(
                    glyph.iter().any(|&row| row != 0),
                    "printable ASCII '{}' ({}) should have non-empty glyph",
                    ch,
                    code
                );
            }
        }
    }
}
