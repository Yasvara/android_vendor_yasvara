// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation LiveBoot (`dmesg` / `logcat`) ring buffer & crisp bitmap
//! monospace console renderer for Android `BootAnimation`.

use core::mem::size_of;
use core::slice;

pub const MAX_LINES: usize = 160;
pub const MAX_COLS: usize = 120;

/// Log severity color classes.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogTone {
    Error = 0,   // Red
    Warn = 1,    // Amber
    Kernel = 2,  // Cyan
    InitOk = 3,  // Emerald
    Info = 4,    // Crisp white-gray
    Debug = 5,   // Muted slate
}

impl LogTone {
    pub const fn rgba(self, color_coded: bool) -> [u8; 4] {
        if !color_coded {
            return [226, 232, 240, 255];
        }
        match self {
            Self::Error => [255, 94, 94, 255],
            Self::Warn => [255, 198, 72, 255],
            Self::Kernel => [92, 214, 255, 255],
            Self::InitOk => [76, 228, 146, 255],
            Self::Info => [226, 232, 240, 255],
            Self::Debug => [146, 160, 178, 255],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LineSlot {
    len: u8,
    tone: u8,
    chars: [u8; MAX_COLS],
}

impl LineSlot {
    const EMPTY: Self = Self { len: 0, tone: LogTone::Info as u8, chars: [b' '; MAX_COLS] };
}

/// Fixed-size zero-heap ring buffer (~10 KiB).
#[repr(C)]
pub struct LiveBootState {
    head: u32,
    count: u32,
    color_coded: u8,
    _pad: [u8; 3],
    lines: [LineSlot; MAX_LINES],
}

impl LiveBootState {
    pub fn reset(&mut self, color_coded: bool) {
        self.head = 0;
        self.count = 0;
        self.color_coded = if color_coded { 1 } else { 0 };
        for slot in self.lines.iter_mut() {
            *slot = LineSlot::EMPTY;
        }
        self.push_line(b"[yasvara] liveboot console active (dmesg + logcat)", true);
    }

    pub fn push_line(&mut self, raw: &[u8], is_kernel: bool) {
        // Trim leading/trailing CR/LF.
        let mut start = 0usize;
        let mut end = raw.len();
        while end > start && (raw[end - 1] == b'\n' || raw[end - 1] == b'\r') {
            end -= 1;
        }
        if start >= end {
            return;
        }
        let trimmed = &raw[start..end];
        let tone = classify_line(trimmed, is_kernel);

        // Strip `<prio>` prefix (formatted by BootAnimation) or raw `/dev/kmsg` CSV header.
        if is_kernel {
            if trimmed.len() >= 3 && trimmed[0] == b'<' && trimmed[2] == b'>' {
                start += 3;
            } else if let Some(semi) = trimmed.iter().position(|&b| b == b';') {
                if semi + 1 < trimmed.len() {
                    start += semi + 1;
                }
            }
        }
        let body = &raw[start..end];
        let idx = (self.head as usize) % MAX_LINES;
        let slot = &mut self.lines[idx];
        let copy_len = body.len().min(MAX_COLS);
        for i in 0..copy_len {
            let b = body[i];
            slot.chars[i] = if (0x20..=0x7E).contains(&b) { b } else { b' ' };
        }
        slot.len = copy_len as u8;
        slot.tone = tone as u8;

        self.head = (self.head + 1) % (MAX_LINES as u32);
        if (self.count as usize) < MAX_LINES {
            self.count += 1;
        }
    }

    pub fn render_rgba(&self, out: &mut [u8], width: u32, height: u32, scale: u32) {
        let total = (width as usize).saturating_mul(height as usize).saturating_mul(4);
        if total == 0 || out.len() < total {
            return;
        }
        // Pure OLED black background (`#05070A`)
        for px in out[..total].chunks_exact_mut(4) {
            px[0] = 5;
            px[1] = 7;
            px[2] = 10;
            px[3] = 255;
        }

        let sc = scale.clamp(1, 4) as usize;
        let cell_w = 6 * sc;
        let cell_h = 9 * sc;
        let pad_x = 12 * sc;
        let pad_y = 24 * sc;

        let usable_h = (height as usize).saturating_sub(pad_y * 2);
        let max_vis_rows = (usable_h / cell_h).min(self.count as usize);
        if max_vis_rows == 0 {
            return;
        }
        let max_vis_cols = ((width as usize).saturating_sub(pad_x * 2) / cell_w).min(MAX_COLS);
        let color_coded = self.color_coded != 0;

        // Render newest `max_vis_rows` from top to bottom.
        let oldest_idx = ((self.head as usize) + MAX_LINES - max_vis_rows) % MAX_LINES;
        for row in 0..max_vis_rows {
            let slot = &self.lines[(oldest_idx + row) % MAX_LINES];
            let rgba = tone_from_u8(slot.tone).rgba(color_coded);
            let y0 = pad_y + row * cell_h;
            let len = (slot.len as usize).min(max_vis_cols);
            for col in 0..len {
                let x0 = pad_x + col * cell_w;
                draw_glyph_5x7(
                    out,
                    width as usize,
                    height as usize,
                    x0,
                    y0,
                    sc,
                    slot.chars[col],
                    rgba,
                );
            }
        }
    }
}

pub fn classify_line(line: &[u8], is_kernel: bool) -> LogTone {
    if is_kernel {
        // `/dev/kmsg` priority prefix: "3,..." (ERR) or "4,..." (WARN) or "<3>"
        let first = line.first().copied().unwrap_or(b'6');
        let prio = if first == b'<' && line.len() >= 3 && line[2] == b'>' {
            line[1]
        } else {
            first
        };
        return match prio {
            b'0'..=b'3' => LogTone::Error,
            b'4' => LogTone::Warn,
            _ => {
                if contains_ascii_ci(line, b"mounted")
                    || contains_ascii_ci(line, b"ready")
                    || contains_ascii_ci(line, b"yasvara")
                {
                    LogTone::InitOk
                } else {
                    LogTone::Kernel
                }
            }
        };
    }

    // Logcat brief/threadtime tag detection (`E/`, `W/`, `F/`, `D/`, `V/`, `I/`)
    let is_boot_milestone = contains_ascii_ci(line, b"boot_completed")
        || contains_ascii_ci(line, b"systemserver")
        || contains_ascii_ci(line, b"zygote")
        || contains_ascii_ci(line, b"surfaceflinger");
    if line.len() >= 2 && line[1] == b'/' {
        return match line[0] {
            b'E' | b'F' => LogTone::Error,
            b'W' => LogTone::Warn,
            b'D' | b'V' => LogTone::Debug,
            _ if is_boot_milestone => LogTone::InitOk,
            _ => LogTone::Info,
        };
    }
    if contains_ascii_ci(line, b"error") || contains_ascii_ci(line, b"fatal") {
        LogTone::Error
    } else if contains_ascii_ci(line, b"warn") {
        LogTone::Warn
    } else if is_boot_milestone {
        LogTone::InitOk
    } else {
        LogTone::Info
    }
}

fn contains_ascii_ci(hay: &[u8], needle: &[u8]) -> bool {
    let nlen = needle.len();
    if nlen == 0 || hay.len() < nlen {
        return false;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let max_start = hay.len() - nlen;
    let mut pos = 0usize;

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
        let is_alpha = first_lo.is_ascii_lowercase();
        // SAFETY: `target_feature = "neon"` is enabled on ARM64 builds (`+neon`),
        // and the loop condition guarantees `pos + 16 <= max_start + 1 <= hay.len()`.
        unsafe {
            let vtarget = vdupq_n_u8(first_lo);
            let vcase = vdupq_n_u8(0x20);
            while pos + 16 <= max_start + 1 {
                let chunk = vld1q_u8(hay.as_ptr().add(pos));
                let norm = if is_alpha { vorrq_u8(chunk, vcase) } else { chunk };
                let eq = vceqq_u8(norm, vtarget);
                if vmaxvq_u8(eq) == 0 {
                    pos += 16;
                    continue;
                }
                for j in pos..pos + 16 {
                    if hay[j].to_ascii_lowercase() == first_lo
                        && hay[j..j + nlen].eq_ignore_ascii_case(needle)
                    {
                        return true;
                    }
                }
                pos += 16;
            }
        }
    }

    while pos <= max_start {
        if hay[pos].to_ascii_lowercase() == first_lo
            && hay[pos..pos + nlen].eq_ignore_ascii_case(needle)
        {
            return true;
        }
        pos += 1;
    }
    false
}

fn tone_from_u8(v: u8) -> LogTone {
    match v {
        0 => LogTone::Error,
        1 => LogTone::Warn,
        2 => LogTone::Kernel,
        3 => LogTone::InitOk,
        5 => LogTone::Debug,
        _ => LogTone::Info,
    }
}

/// Compact 5x7 crisp bitmap glyph drawer for printable ASCII (`0x20..=0x7E`).
/// Uses clean algorithmic strokes for full readability with tiny binary footprint (< 1 KiB).
fn draw_glyph_5x7(
    out: &mut [u8],
    w: usize,
    h: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    ch: u8,
    rgba: [u8; 4],
) {
    let rows = glyph_5x7(ch);
    for (ry, &bits) in rows.iter().enumerate() {
        if bits == 0 {
            continue;
        }
        for rx in 0..5usize {
            if (bits & (1u8 << (4 - rx))) == 0 {
                continue;
            }
            for sy in 0..scale {
                let py = y0 + ry * scale + sy;
                if py >= h {
                    continue;
                }
                let row_off = py * w;
                for sx in 0..scale {
                    let px = x0 + rx * scale + sx;
                    if px >= w {
                        continue;
                    }
                    let off = (row_off + px) * 4;
                    out[off..off + 4].copy_from_slice(&rgba);
                }
            }
        }
    }
}

/// Minimal 5x7 uppercase/lowercase/digit/symbol bitmap table (each byte = 5-bit row).
const fn glyph_5x7(ch: u8) -> [u8; 7] {
    let c = if ch >= b'a' && ch <= b'z' { ch - 32 } else { ch };
    match c {
        b'0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        b'1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        b'3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        b'4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        b'5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        b'6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        b'7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        b'9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        b'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        b'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        b'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        b'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        b'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        b'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        b'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        b'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        b'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        b'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        b'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        b'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        b'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        b'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        b'[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        b']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        b'(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        b')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        b':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x04],
        b',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        b'-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        b'/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        b'+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        b'=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        b'!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        _ => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    }
}

// ── C FFI Exports ────────────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn yas_liveboot_state_size() -> usize {
    size_of::<LiveBootState>()
}

#[no_mangle]
pub unsafe extern "C" fn yas_liveboot_init(
    state_buf: *mut u8,
    state_len: usize,
    color_coded: bool,
) {
    if state_buf.is_null() || state_len < size_of::<LiveBootState>() {
        return;
    }
    let state = &mut *(state_buf as *mut LiveBootState);
    state.reset(color_coded);
}

#[no_mangle]
pub unsafe extern "C" fn yas_liveboot_push_line(
    state_buf: *mut u8,
    state_len: usize,
    line: *const u8,
    line_len: usize,
    is_kernel: bool,
) {
    if state_buf.is_null()
        || line.is_null()
        || line_len == 0
        || state_len < size_of::<LiveBootState>()
    {
        return;
    }
    let state = &mut *(state_buf as *mut LiveBootState);
    let bytes = slice::from_raw_parts(line, line_len.min(4096));
    state.push_line(bytes, is_kernel);
}

#[no_mangle]
pub unsafe extern "C" fn yas_liveboot_render_rgba(
    state_buf: *const u8,
    state_len: usize,
    rgba_out: *mut u8,
    width: u32,
    height: u32,
    scale: u32,
) {
    if state_buf.is_null()
        || rgba_out.is_null()
        || state_len < size_of::<LiveBootState>()
        || width == 0
        || height == 0
    {
        return;
    }
    let total = (width as usize).saturating_mul(height as usize).saturating_mul(4);
    let state = &*(state_buf as *const LiveBootState);
    let out = slice::from_raw_parts_mut(rgba_out, total);
    state.render_rgba(out, width, height, scale);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_kernel_and_logcat_lines() {
        assert_eq!(classify_line(b"3,10,100,-;thermal panic", true), LogTone::Error);
        assert_eq!(classify_line(b"4,11,101,-;voltage warn", true), LogTone::Warn);
        assert_eq!(classify_line(b"6,12,102,-;ext4 mounted", true), LogTone::InitOk);
        assert_eq!(classify_line(b"E/ActivityManager: crash", false), LogTone::Error);
        assert_eq!(classify_line(b"W/SurfaceFlinger: drop", false), LogTone::Warn);
        assert_eq!(classify_line(b"D/Init: verbose", false), LogTone::Debug);
    }

    #[test]
    fn ring_buffer_wraps_and_renders_non_black_pixels() {
        let mut st = LiveBootState {
            head: 0,
            count: 0,
            color_coded: 1,
            _pad: [0; 3],
            lines: [LineSlot::EMPTY; MAX_LINES],
        };
        st.reset(true);
        for _ in 0..120 {
            st.push_line(b"6,1,2,-;booting yasvara kernel", true);
        }
        assert_eq!(st.count as usize, MAX_LINES);
        let mut rgba = vec![0u8; 320 * 240 * 4];
        st.render_rgba(&mut rgba, 320, 240, 1);
        let lit_pixels = rgba.chunks_exact(4).filter(|p| p[0] > 20 || p[1] > 20 || p[2] > 20).count();
        assert!(lit_pixels > 100);
    }
}
