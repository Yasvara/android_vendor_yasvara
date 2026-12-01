// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Validator for `healthd` offline charger `animation.txt` & row-interleaved PNG packs.
//! Mirrors `system/core/healthd/AnimationParser.cpp` grammar with strict `/metadata` size caps.

pub const MAX_CHARGER_PACK_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CHARGER_WIDTH_PX: u32 = 720;
pub const MAX_CHARGER_FRAMES: u32 = 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChargerPackError {
    BadSyntax(usize),
    MissingAnimationLine,
    NoFrames,
    TooManyFrames,
    BadPngMagic,
    PngTooWide(u32),
    MissingFramesChunk,
    FramesMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChargerAnimationMeta {
    pub num_cycles: u32,
    pub first_frame_repeats: u32,
    pub animation_file: String,
    pub fail_file: Option<String>,
    pub frame_count: usize,
}

/// Validates `animation.txt` grammar (`animation:`, `percent_display:`, `fail:`, `frame:`).
pub fn validate_animation_txt(text: &str) -> Result<ChargerAnimationMeta, ChargerPackError> {
    let mut anim: Option<(u32, u32, String)> = None;
    let mut fail_file = None;
    let mut frames = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(head) = parts.next() else { continue };
        match head {
            "animation:" => {
                let cycles = parts.next().and_then(|s| s.parse::<u32>().ok()).ok_or(ChargerPackError::BadSyntax(idx + 1))?;
                let repeats = parts.next().and_then(|s| s.parse::<u32>().ok()).ok_or(ChargerPackError::BadSyntax(idx + 1))?;
                let file = parts.next().ok_or(ChargerPackError::BadSyntax(idx + 1))?;
                if !crate::ytheme::is_safe_archive_path(file) {
                    return Err(ChargerPackError::BadSyntax(idx + 1));
                }
                anim = Some((cycles, repeats, file.to_string()));
            }
            "percent_display:" => {
                // percent_display: pos_x pos_y r g b a font_file
                let mut count = 0;
                for tok in parts {
                    count += 1;
                    if count == 7 && !crate::ytheme::is_safe_archive_path(tok) {
                        return Err(ChargerPackError::BadSyntax(idx + 1));
                    }
                }
                if count != 7 {
                    return Err(ChargerPackError::BadSyntax(idx + 1));
                }
            }
            "fail:" => {
                let file = parts.next().ok_or(ChargerPackError::BadSyntax(idx + 1))?;
                if !crate::ytheme::is_safe_archive_path(file) {
                    return Err(ChargerPackError::BadSyntax(idx + 1));
                }
                fail_file = Some(file.to_string());
            }
            "frame:" => {
                let _disp = parts.next().and_then(|s| s.parse::<u32>().ok()).ok_or(ChargerPackError::BadSyntax(idx + 1))?;
                let min_l = parts.next().and_then(|s| s.parse::<u32>().ok()).ok_or(ChargerPackError::BadSyntax(idx + 1))?;
                let max_l = parts.next().and_then(|s| s.parse::<u32>().ok()).ok_or(ChargerPackError::BadSyntax(idx + 1))?;
                if min_l > 100 || max_l > 100 || min_l > max_l {
                    return Err(ChargerPackError::BadSyntax(idx + 1));
                }
                frames += 1;
                if frames > MAX_CHARGER_FRAMES as usize {
                    return Err(ChargerPackError::TooManyFrames);
                }
            }
            _ => return Err(ChargerPackError::BadSyntax(idx + 1)),
        }
    }

    let (num_cycles, first_frame_repeats, animation_file) = anim.ok_or(ChargerPackError::MissingAnimationLine)?;
    if frames == 0 {
        return Err(ChargerPackError::NoFrames);
    }
    Ok(ChargerAnimationMeta { num_cycles, first_frame_repeats, animation_file, fail_file, frame_count: frames })
}

/// Validates a row-interleaved multi-frame PNG (`battery_scale.png`) checking IHDR width & `Frames` tEXt chunk.
pub fn validate_multiframe_png(png: &[u8]) -> Result<(u32, u32, u32), ChargerPackError> {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if png.len() < 33 || &png[..8] != SIG {
        return Err(ChargerPackError::BadPngMagic);
    }
    if &png[12..16] != b"IHDR" {
        return Err(ChargerPackError::BadPngMagic);
    }
    let width = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let height = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    if width == 0 || height == 0 || width > MAX_CHARGER_WIDTH_PX {
        return Err(ChargerPackError::PngTooWide(width));
    }

    let mut pos = 8usize;
    let mut frames_chunk: Option<u32> = None;
    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let ctype = &png[pos + 4..pos + 8];
        let body_start = pos + 8;
        let body_end = body_start.saturating_add(len);
        if body_end + 4 > png.len() {
            break;
        }
        if ctype == b"tEXt" {
            let body = &png[body_start..body_end];
            if let Some(nul) = body.iter().position(|&b| b == 0) {
                if &body[..nul] == b"Frames" {
                    if let Ok(s) = core::str::from_utf8(&body[nul + 1..]) {
                        if let Ok(n) = s.trim().parse::<u32>() {
                            frames_chunk = Some(n);
                        }
                    }
                }
            }
        } else if ctype == b"IEND" {
            break;
        }
        pos = body_end + 4;
    }

    let nframes = frames_chunk.ok_or(ChargerPackError::MissingFramesChunk)?;
    if nframes == 0 || nframes > MAX_CHARGER_FRAMES || height % nframes != 0 {
        return Err(ChargerPackError::FramesMismatch);
    }
    Ok((width, height, nframes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_yasvara_stock_animation_txt() {
        let txt = "# comment\nanimation: 7 1 charger/battery_scale\npercent_display: c c 255 255 255 255 charger/percent_font\nfail: charger/battery_fail\nframe: 500 0 4\nframe: 1000 100 100\n";
        let m = validate_animation_txt(txt).unwrap();
        assert_eq!(m.num_cycles, 7);
        assert_eq!(m.frame_count, 2);
    }

    #[test]
    fn rejects_bad_frame_range() {
        let txt = "animation: 7 1 charger/battery_scale\nframe: 500 90 10\n";
        assert_eq!(validate_animation_txt(txt), Err(ChargerPackError::BadSyntax(2)));
    }
}
