// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation validators for custom vector icon paths (Status Bar brand logo,
//! custom UDFPS icons) and bounded small PNG badges (`<= 256x256`).

/// Maximum byte length of a single SVG `pathData` string (8 KiB).
pub const MAX_SVG_PATH_BYTES: usize = 8 * 1024;
/// Maximum number of path commands so Canvas draw stays < 0.1 ms at 120 Hz.
pub const MAX_SVG_COMMANDS: usize = 512;

/// Maximum byte size of a custom PNG icon/logo (128 KiB).
pub const MAX_ICON_PNG_BYTES: usize = 128 * 1024;
/// Maximum width or height in pixels for a custom icon/logo.
pub const MAX_ICON_PNG_DIM: u32 = 256;

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IconError {
    Empty,
    TooLarge,
    InvalidSyntax,
    TooManyCommands,
    InvalidPngHeader,
    DimensionsOutOfRange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SvgPathReport {
    pub command_count: usize,
    pub byte_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PngIconReport {
    pub width: u32,
    pub height: u32,
    pub color_type: u8,
}

/// Validates an SVG / Android `PathParser` `pathData` string.
///
/// Rejects XML/script tokens, unknown commands, non-ASCII control characters,
/// and paths exceeding `MAX_SVG_PATH_BYTES` or `MAX_SVG_COMMANDS`.
pub fn validate_svg_path_data(path: &str) -> Result<SvgPathReport, IconError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(IconError::Empty);
    }
    if trimmed.len() > MAX_SVG_PATH_BYTES {
        return Err(IconError::TooLarge);
    }

    let bytes = trimmed.as_bytes();
    // Must begin with MoveTo ('M' or 'm').
    if bytes[0] != b'M' && bytes[0] != b'm' {
        return Err(IconError::InvalidSyntax);
    }

    let mut commands: usize = 0;
    let mut i: usize = 0;
    let mut has_digit_after_cmd = true;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => {
                i += 1;
            }
            b'M' | b'm' | b'L' | b'l' | b'H' | b'h' | b'V' | b'v' | b'C' | b'c' | b'S' | b's'
            | b'Q' | b'q' | b'T' | b't' | b'A' | b'a' => {
                if !has_digit_after_cmd {
                    return Err(IconError::InvalidSyntax);
                }
                commands += 1;
                if commands > MAX_SVG_COMMANDS {
                    return Err(IconError::TooManyCommands);
                }
                has_digit_after_cmd = false;
                i += 1;
            }
            b'Z' | b'z' => {
                if !has_digit_after_cmd {
                    return Err(IconError::InvalidSyntax);
                }
                commands += 1;
                if commands > MAX_SVG_COMMANDS {
                    return Err(IconError::TooManyCommands);
                }
                has_digit_after_cmd = true;
                i += 1;
            }
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                // Consume one valid floating-point number (optional sign, digits/dot, optional exp).
                if b == b'+' || b == b'-' {
                    i += 1;
                }
                let mut saw_digit = false;
                let mut saw_dot = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'0'..=b'9' => {
                            saw_digit = true;
                            i += 1;
                        }
                        b'.' if !saw_dot => {
                            saw_dot = true;
                            i += 1;
                        }
                        _ => break,
                    }
                }
                if !saw_digit {
                    return Err(IconError::InvalidSyntax);
                }
                // Optional exponent (e.g. `1e-3`).
                if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                    i += 1;
                    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                        i += 1;
                    }
                    let mut exp_digits = false;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        exp_digits = true;
                        i += 1;
                    }
                    if !exp_digits {
                        return Err(IconError::InvalidSyntax);
                    }
                }
                has_digit_after_cmd = true;
            }
            _ => return Err(IconError::InvalidSyntax),
        }
    }

    if !has_digit_after_cmd || commands == 0 {
        return Err(IconError::InvalidSyntax);
    }

    Ok(SvgPathReport { command_count: commands, byte_len: trimmed.len() })
}

/// Validates a custom PNG icon/logo header (`IHDR`) and enforces `1..=256` dimensions.
pub fn validate_icon_png(bytes: &[u8]) -> Result<PngIconReport, IconError> {
    if bytes.is_empty() {
        return Err(IconError::Empty);
    }
    if bytes.len() > MAX_ICON_PNG_BYTES {
        return Err(IconError::TooLarge);
    }
    // Signature (8) + IHDR length (4) + "IHDR" (4) + IHDR data (13) + CRC (4) = 33 bytes min.
    if bytes.len() < 33 || bytes[0..8] != PNG_SIG {
        return Err(IconError::InvalidPngHeader);
    }
    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ihdr_len != 13 || &bytes[12..16] != b"IHDR" {
        return Err(IconError::InvalidPngHeader);
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let bit_depth = bytes[24];
    let color_type = bytes[25];
    let compression = bytes[26];
    let filter = bytes[27];

    if width == 0 || height == 0 || width > MAX_ICON_PNG_DIM || height > MAX_ICON_PNG_DIM {
        return Err(IconError::DimensionsOutOfRange);
    }
    if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16)
        || !matches!(color_type, 0 | 2 | 3 | 4 | 6)
        || compression != 0
        || filter != 0
    {
        return Err(IconError::InvalidPngHeader);
    }

    Ok(PngIconReport { width, height, color_type })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_svg_path_passes() {
        let rep = validate_svg_path_data("M12,2 L22,20 L2,20 Z").expect("triangle path");
        assert_eq!(rep.command_count, 4);
    }

    #[test]
    fn valid_svg_with_curves_and_exponents_passes() {
        let rep = validate_svg_path_data("M0,0 C1.5e-2,-3.2 4,5 6,7 A2,2 0 1,0 10,10 z")
            .expect("curved path");
        assert_eq!(rep.command_count, 4);
    }

    #[test]
    fn invalid_svg_paths_rejected() {
        assert_eq!(validate_svg_path_data(""), Err(IconError::Empty));
        assert_eq!(validate_svg_path_data("L10,10"), Err(IconError::InvalidSyntax));
        assert_eq!(validate_svg_path_data("<svg><script/></svg>"), Err(IconError::InvalidSyntax));
        assert_eq!(validate_svg_path_data("M10,10 L"), Err(IconError::InvalidSyntax));
        assert_eq!(validate_svg_path_data("M10,10 X5,5"), Err(IconError::InvalidSyntax));
    }

    #[test]
    fn valid_png_icon_passes() {
        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIG);
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&64u32.to_be_bytes());
        png.extend_from_slice(&64u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]); // RGBA8
        png.extend_from_slice(&[0u8; 4]); // CRC placeholder
        let rep = validate_icon_png(&png).expect("valid png");
        assert_eq!(rep.width, 64);
        assert_eq!(rep.height, 64);
        assert_eq!(rep.color_type, 6);
    }

    #[test]
    fn oversized_png_dimensions_rejected() {
        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIG);
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&512u32.to_be_bytes());
        png.extend_from_slice(&512u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend_from_slice(&[0u8; 4]);
        assert_eq!(validate_icon_png(&png), Err(IconError::DimensionsOutOfRange));
    }
}
