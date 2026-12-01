// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Validator for user-imported `bootanimation.zip` & `desc.txt` grammar.

pub const MAX_BOOTANIM_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_BOOTANIM_WIDTH: u32 = 1440;
pub const MAX_BOOTANIM_HEIGHT: u32 = 3200;
pub const MAX_BOOTANIM_FPS: u32 = 120;
pub const MAX_BOOTANIM_ENTRIES: usize = 640;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootAnimError {
    BadHeader,
    DimensionsOutOfRange,
    FpsOutOfRange,
    BadPartLine(usize),
    NoParts,
    Zip(crate::ytheme::ZipError),
    MissingDescTxt,
    MissingPartFolder(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootAnimPart {
    pub play_until_complete: bool,
    pub count: u32,
    pub pause: u32,
    pub folder: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootAnimDesc {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub parts: Vec<BootAnimPart>,
}

/// Validates Android `desc.txt` grammar (`W H FPS`, followed by `p|c|f COUNT PAUSE FOLDER [#RGB]`).
pub fn validate_desc_txt(text: &str) -> Result<BootAnimDesc, BootAnimError> {
    let mut lines = text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty());
    let (_, first) = lines.next().ok_or(BootAnimError::BadHeader)?;
    let mut hdr = first.split_whitespace();
    let width = hdr.next().and_then(|s| s.parse::<u32>().ok()).ok_or(BootAnimError::BadHeader)?;
    let height = hdr.next().and_then(|s| s.parse::<u32>().ok()).ok_or(BootAnimError::BadHeader)?;
    let fps = hdr.next().and_then(|s| s.parse::<u32>().ok()).ok_or(BootAnimError::BadHeader)?;

    if width == 0 || height == 0 || width > MAX_BOOTANIM_WIDTH || height > MAX_BOOTANIM_HEIGHT {
        return Err(BootAnimError::DimensionsOutOfRange);
    }
    if fps == 0 || fps > MAX_BOOTANIM_FPS {
        return Err(BootAnimError::FpsOutOfRange);
    }

    let mut parts = Vec::new();
    for (idx, raw) in lines {
        let mut tok = raw.split_whitespace();
        let Some(kind) = tok.next() else { continue };
        match kind {
            "p" | "c" | "f" => {
                let count = tok.next().and_then(|s| s.parse::<u32>().ok()).ok_or(BootAnimError::BadPartLine(idx + 1))?;
                let pause = tok.next().and_then(|s| s.parse::<u32>().ok()).ok_or(BootAnimError::BadPartLine(idx + 1))?;
                let folder = tok.next().ok_or(BootAnimError::BadPartLine(idx + 1))?;
                if !crate::ytheme::is_safe_archive_path(folder) || folder.contains('/') {
                    return Err(BootAnimError::BadPartLine(idx + 1));
                }
                parts.push(BootAnimPart {
                    play_until_complete: kind == "c",
                    count,
                    pause,
                    folder: folder.to_string(),
                });
            }
            _ => return Err(BootAnimError::BadPartLine(idx + 1)),
        }
    }
    if parts.is_empty() {
        return Err(BootAnimError::NoParts);
    }
    Ok(BootAnimDesc { width, height, fps, parts })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_standard_desc_txt() {
        let d = validate_desc_txt("1080 2400 60\nc 1 0 part0\np 0 0 part1 #000000\n").unwrap();
        assert_eq!(d.width, 1080);
        assert_eq!(d.fps, 60);
        assert_eq!(d.parts.len(), 2);
        assert!(d.parts[0].play_until_complete);
    }

    #[test]
    fn rejects_oversized_or_traversal_folder() {
        assert_eq!(validate_desc_txt("4096 4096 60\np 0 0 part0\n"), Err(BootAnimError::DimensionsOutOfRange));
        assert_eq!(validate_desc_txt("1080 2400 60\np 0 0 ../part0\n"), Err(BootAnimError::BadPartLine(2)));
    }
}
