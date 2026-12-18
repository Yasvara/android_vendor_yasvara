// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Live design tokens for hot-reloading UI, theme, layout, and motion parameters.
//!
//! Parsed from a human-readable `key = value` token file (supporting `#` comments,
//! `0x...` / `#...` hex ARGB colors, booleans, and extensible numeric custom tokens)
//! with zero external crate dependencies.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

/// Dynamic UI, theme, layout, and animation design tokens.
#[derive(Clone, Debug, PartialEq)]
pub struct UiTokens {
    /// Material/Yasvara dynamic theme seed color in `0xAARRGGBB` format.
    pub seed_argb: u32,
    /// Use pure `#000000` OLED black surfaces in dark mode.
    pub oled_black: bool,
    /// Corner radius (px) for cards and containers.
    pub card_radius: f32,
    /// Corner radius (px) for buttons and interactive pills.
    pub button_radius: f32,
    /// Corner radius (px) for bottom sheets and modal dialogs.
    pub sheet_radius: f32,
    /// Horizontal outer padding (px).
    pub pad_x: f32,
    /// Vertical outer padding (px).
    pub pad_y: f32,
    /// Standard spacing gap between sibling elements (px).
    pub gap: f32,
    /// Multiplier for title typography sizes.
    pub title_scale: f32,
    /// Multiplier for body typography sizes.
    pub body_scale: f32,
    /// Spring physics stiffness constant.
    pub spring_stiffness: f32,
    /// Spring physics damping constant.
    pub spring_damping: f32,
    /// Bottom navigation bar height (px).
    pub nav_height: f32,
    /// Top status bar height (px).
    pub status_bar_height: f32,
    /// Extensible arbitrary numeric tokens for experimental or component-specific tweaks.
    pub custom: BTreeMap<String, f32>,
}

impl Default for UiTokens {
    fn default() -> Self {
        Self {
            seed_argb: 0xFF67_50A4,
            oled_black: true,
            card_radius: 28.0,
            button_radius: 20.0,
            sheet_radius: 32.0,
            pad_x: 24.0,
            pad_y: 20.0,
            gap: 16.0,
            title_scale: 1.0,
            body_scale: 1.0,
            spring_stiffness: 380.0,
            spring_damping: 32.0,
            nav_height: 136.0,
            status_bar_height: 88.0,
            custom: BTreeMap::new(),
        }
    }
}

impl UiTokens {
    /// Parses a human-readable `key = value` token specification into `UiTokens`.
    ///
    /// - Missing keys retain their [`Default`] values.
    /// - Full-line and inline `#` comments are ignored.
    /// - `seed_argb` accepts `0xAARRGGBB`, `0XAARRGGBB`, `#AARRGGBB`, `#RRGGBB`
    ///   (opaque alpha `0xFF` assumed), or decimal `u32` values (optional `_` separators).
    /// - Booleans accept `true` or `false` (case-insensitive).
    /// - Unknown keys with finite numeric values are stored in [`Self::custom`].
    /// - Malformed lines, non-finite floats (`NaN`/`inf`), or unparseable values are
    ///   safely skipped without panicking.
    pub fn parse_str(input: &str) -> Self {
        let mut tokens = Self::default();
        let input = input.strip_prefix('\u{feff}').unwrap_or(input);

        for raw_line in input.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                continue;
            };

            let key = raw_key.trim();
            if key.is_empty() || key.contains('#') || key.chars().any(char::is_whitespace) {
                continue;
            }

            let val_trimmed = raw_val.trim();
            let val = strip_inline_comment(val_trimmed);
            if val.is_empty() {
                continue;
            }

            match key {
                "seed_argb" => {
                    if let Some(parsed) = parse_argb(val) {
                        tokens.seed_argb = parsed;
                    }
                }
                "oled_black" => {
                    if let Some(parsed) = parse_bool(val) {
                        tokens.oled_black = parsed;
                    }
                }
                "card_radius" => parse_finite_f32_into(val, &mut tokens.card_radius),
                "button_radius" => parse_finite_f32_into(val, &mut tokens.button_radius),
                "sheet_radius" => parse_finite_f32_into(val, &mut tokens.sheet_radius),
                "pad_x" => parse_finite_f32_into(val, &mut tokens.pad_x),
                "pad_y" => parse_finite_f32_into(val, &mut tokens.pad_y),
                "gap" => parse_finite_f32_into(val, &mut tokens.gap),
                "title_scale" => parse_finite_f32_into(val, &mut tokens.title_scale),
                "body_scale" => parse_finite_f32_into(val, &mut tokens.body_scale),
                "spring_stiffness" => parse_finite_f32_into(val, &mut tokens.spring_stiffness),
                "spring_damping" => parse_finite_f32_into(val, &mut tokens.spring_damping),
                "nav_height" => parse_finite_f32_into(val, &mut tokens.nav_height),
                "status_bar_height" => parse_finite_f32_into(val, &mut tokens.status_bar_height),
                _ => {
                    if let Some(num) = parse_finite_f32(val) {
                        tokens.custom.insert(key.to_string(), num);
                    }
                }
            }
        }

        tokens
    }

    /// Formats `UiTokens` into a clean, human-readable `key = value` token file.
    pub fn to_token_string(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("# Yasvara Pasang Live Design Tokens\n\n");

        out.push_str("# Theme\n");
        let _ = writeln!(out, "seed_argb = 0x{:08X}", self.seed_argb);
        let _ = writeln!(out, "oled_black = {}", self.oled_black);

        out.push_str("\n# Corner Radii\n");
        write_f32_kv(&mut out, "card_radius", self.card_radius);
        write_f32_kv(&mut out, "button_radius", self.button_radius);
        write_f32_kv(&mut out, "sheet_radius", self.sheet_radius);

        out.push_str("\n# Layout & Spacing\n");
        write_f32_kv(&mut out, "pad_x", self.pad_x);
        write_f32_kv(&mut out, "pad_y", self.pad_y);
        write_f32_kv(&mut out, "gap", self.gap);

        out.push_str("\n# Typography\n");
        write_f32_kv(&mut out, "title_scale", self.title_scale);
        write_f32_kv(&mut out, "body_scale", self.body_scale);

        out.push_str("\n# Motion\n");
        write_f32_kv(&mut out, "spring_stiffness", self.spring_stiffness);
        write_f32_kv(&mut out, "spring_damping", self.spring_damping);

        out.push_str("\n# System Bars\n");
        write_f32_kv(&mut out, "nav_height", self.nav_height);
        write_f32_kv(&mut out, "status_bar_height", self.status_bar_height);

        if !self.custom.is_empty() {
            out.push_str("\n# Custom Tokens\n");
            for (k, &v) in &self.custom {
                write_f32_kv(&mut out, k, v);
            }
        }

        out
    }

    /// Loads `UiTokens` from `path`, falling back to [`Default`] if the file is
    /// missing, unreadable, or not valid UTF-8.
    pub fn load_file(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(contents) => Self::parse_str(&contents),
            Err(_) => Self::default(),
        }
    }

    /// Returns the custom token value for `key`, or `default` if absent.
    pub fn get_custom_or(&self, key: &str, default: f32) -> f32 {
        self.custom.get(key).copied().unwrap_or(default)
    }

    /// Serializes `UiTokens` to a compact RFC 8259 JSON object for the desktop
    /// live-preview inspector UI.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push('{');
        let _ = write!(out, "\"seed_argb\":{},", self.seed_argb);
        let _ = write!(out, "\"seed_hex\":\"0x{:08X}\",", self.seed_argb);
        let _ = write!(out, "\"oled_black\":{},", self.oled_black);
        write_json_f32_field(&mut out, "card_radius", self.card_radius);
        out.push(',');
        write_json_f32_field(&mut out, "button_radius", self.button_radius);
        out.push(',');
        write_json_f32_field(&mut out, "sheet_radius", self.sheet_radius);
        out.push(',');
        write_json_f32_field(&mut out, "pad_x", self.pad_x);
        out.push(',');
        write_json_f32_field(&mut out, "pad_y", self.pad_y);
        out.push(',');
        write_json_f32_field(&mut out, "gap", self.gap);
        out.push(',');
        write_json_f32_field(&mut out, "title_scale", self.title_scale);
        out.push(',');
        write_json_f32_field(&mut out, "body_scale", self.body_scale);
        out.push(',');
        write_json_f32_field(&mut out, "spring_stiffness", self.spring_stiffness);
        out.push(',');
        write_json_f32_field(&mut out, "spring_damping", self.spring_damping);
        out.push(',');
        write_json_f32_field(&mut out, "nav_height", self.nav_height);
        out.push(',');
        write_json_f32_field(&mut out, "status_bar_height", self.status_bar_height);
        out.push_str(",\"custom\":{");

        for (idx, (k, &v)) in self.custom.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_json_escaped_str(&mut out, k);
            out.push(':');
            write_json_f32(&mut out, v);
        }

        out.push_str("}}");
        out
    }
}

/// Strips an inline `#` comment from a trimmed value string while preserving a
/// leading `#` used for CSS-style hex colors (e.g. `#FF6750A4 # comment`).
fn strip_inline_comment(val: &str) -> &str {
    if let Some(rest) = val.strip_prefix('#') {
        match rest.find('#') {
            Some(pos) => val[..1 + pos].trim_end(),
            None => val,
        }
    } else {
        match val.find('#') {
            Some(pos) => val[..pos].trim_end(),
            None => val,
        }
    }
}

/// Parses an ARGB color from `0x...`, `0X...`, `#AARRGGBB`, `#RRGGBB`, or decimal `u32`.
fn parse_argb(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let cleaned = strip_underscores(hex);
        if cleaned.is_empty() || cleaned.len() > 8 {
            return None;
        }
        u32::from_str_radix(&cleaned, 16).ok()
    } else if let Some(hex) = s.strip_prefix('#') {
        let cleaned = strip_underscores(hex);
        match cleaned.len() {
            6 => u32::from_str_radix(&cleaned, 16).ok().map(|rgb| 0xFF00_0000 | rgb),
            8 => u32::from_str_radix(&cleaned, 16).ok(),
            _ => None,
        }
    } else {
        let cleaned = strip_underscores(s);
        cleaned.parse::<u32>().ok()
    }
}

fn strip_underscores(s: &str) -> String {
    s.chars().filter(|&c| c != '_').collect()
}

fn parse_bool(s: &str) -> Option<bool> {
    if s.eq_ignore_ascii_case("true") {
        Some(true)
    } else if s.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn parse_finite_f32(s: &str) -> Option<f32> {
    let v = s.parse::<f32>().ok()?;
    if v.is_finite() {
        Some(v)
    } else {
        None
    }
}

fn parse_finite_f32_into(s: &str, target: &mut f32) {
    if let Some(v) = parse_finite_f32(s) {
        *target = v;
    }
}

fn write_f32_kv(out: &mut String, key: &str, val: f32) {
    let safe = if val.is_finite() { val } else { 0.0 };
    if safe.fract() == 0.0 {
        let _ = writeln!(out, "{key} = {safe:.1}");
    } else {
        let _ = writeln!(out, "{key} = {safe}");
    }
}

fn write_json_f32_field(out: &mut String, key: &str, val: f32) {
    write_json_escaped_str(out, key);
    out.push(':');
    write_json_f32(out, val);
}

fn write_json_f32(out: &mut String, val: f32) {
    let safe = if val.is_finite() { val } else { 0.0 };
    if safe.fract() == 0.0 {
        let _ = write!(out, "{safe:.1}");
    } else {
        let _ = write!(out, "{safe}");
    }
}

fn write_json_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn default_values_match_spec() {
        let t = UiTokens::default();
        assert_eq!(t.seed_argb, 0xFF67_50A4);
        assert!(t.oled_black);
        assert_eq!(t.card_radius, 28.0);
        assert_eq!(t.button_radius, 20.0);
        assert_eq!(t.sheet_radius, 32.0);
        assert_eq!(t.pad_x, 24.0);
        assert_eq!(t.pad_y, 20.0);
        assert_eq!(t.gap, 16.0);
        assert_eq!(t.title_scale, 1.0);
        assert_eq!(t.body_scale, 1.0);
        assert_eq!(t.spring_stiffness, 380.0);
        assert_eq!(t.spring_damping, 32.0);
        assert_eq!(t.nav_height, 136.0);
        assert_eq!(t.status_bar_height, 88.0);
        assert!(t.custom.is_empty());
    }

    #[test]
    fn parses_all_standard_fields_and_comments() {
        let input = "\
# Top comment
seed_argb = 0xFF1A2B3C # inline comment
oled_black = false # disable pure black
card_radius = 24.5
button_radius = 12
sheet_radius = 40.25
pad_x = 18.0
pad_y = 14.0
gap = 10.5
title_scale = 1.15
body_scale = 0.95
spring_stiffness = 420.0
spring_damping = 28.5
nav_height = 120.0
status_bar_height = 72.0
";
        let t = UiTokens::parse_str(input);
        assert_eq!(t.seed_argb, 0xFF1A_2B3C);
        assert!(!t.oled_black);
        assert_eq!(t.card_radius, 24.5);
        assert_eq!(t.button_radius, 12.0);
        assert_eq!(t.sheet_radius, 40.25);
        assert_eq!(t.pad_x, 18.0);
        assert_eq!(t.pad_y, 14.0);
        assert_eq!(t.gap, 10.5);
        assert_eq!(t.title_scale, 1.15);
        assert_eq!(t.body_scale, 0.95);
        assert_eq!(t.spring_stiffness, 420.0);
        assert_eq!(t.spring_damping, 28.5);
        assert_eq!(t.nav_height, 120.0);
        assert_eq!(t.status_bar_height, 72.0);
        assert!(t.custom.is_empty());
    }

    #[test]
    fn parses_hex_color_variants() {
        assert_eq!(UiTokens::parse_str("seed_argb = 0xFF00AA55").seed_argb, 0xFF00_AA55);
        assert_eq!(UiTokens::parse_str("seed_argb = 0Xff00aa55").seed_argb, 0xFF00_AA55);
        assert_eq!(UiTokens::parse_str("seed_argb = 0xFF_67_50_A4").seed_argb, 0xFF67_50A4);
        assert_eq!(UiTokens::parse_str("seed_argb = #80112233 # translucent").seed_argb, 0x8011_2233);
        assert_eq!(UiTokens::parse_str("seed_argb = #112233 # rgb only").seed_argb, 0xFF11_2233);
        assert_eq!(UiTokens::parse_str("seed_argb = 4284960932").seed_argb, 0xFF67_50A4);
        // Invalid hex falls back to default without panicking.
        assert_eq!(UiTokens::parse_str("seed_argb = 0xGGGGGGGG").seed_argb, UiTokens::default().seed_argb);
        assert_eq!(UiTokens::parse_str("seed_argb = #12345").seed_argb, UiTokens::default().seed_argb);
    }

    #[test]
    fn parses_custom_tokens_and_get_custom_or() {
        let input = "\
fab_elevation = 6.5
blur_sigma = 24
negative_offset = -4.25 # negative allowed
non_numeric_custom = hello_world
";
        let t = UiTokens::parse_str(input);
        assert_eq!(t.custom.len(), 3);
        assert_eq!(t.get_custom_or("fab_elevation", 0.0), 6.5);
        assert_eq!(t.get_custom_or("blur_sigma", 0.0), 24.0);
        assert_eq!(t.get_custom_or("negative_offset", 0.0), -4.25);
        assert_eq!(t.get_custom_or("non_numeric_custom", 99.0), 99.0);
        assert_eq!(t.get_custom_or("missing_key", 42.0), 42.0);
    }

    #[test]
    fn resilient_to_corrupt_lines_and_bom() {
        let input = "\u{feff}\
not_a_key_value_line
= missing_key
missing_value =
   =   
bad key with spaces = 12.0
#key = 12.0
oled_black = maybe
card_radius = NaN
button_radius = inf
sheet_radius = -inf
pad_x = not_a_float
seed_argb = 0x123456789
gap = 22.0
custom_nan = NaN
custom_ok = 3.5
";
        let t = UiTokens::parse_str(input);
        let d = UiTokens::default();
        assert_eq!(t.seed_argb, d.seed_argb);
        assert_eq!(t.oled_black, d.oled_black);
        assert_eq!(t.card_radius, d.card_radius);
        assert_eq!(t.button_radius, d.button_radius);
        assert_eq!(t.sheet_radius, d.sheet_radius);
        assert_eq!(t.pad_x, d.pad_x);
        assert_eq!(t.gap, 22.0);
        assert_eq!(t.custom.len(), 1);
        assert_eq!(t.get_custom_or("custom_ok", 0.0), 3.5);
    }

    #[test]
    fn roundtrip_token_string() {
        let mut original = UiTokens {
            seed_argb: 0xFF00_B4D8,
            oled_black: false,
            card_radius: 18.5,
            button_radius: 14.0,
            sheet_radius: 36.0,
            pad_x: 20.0,
            pad_y: 16.5,
            gap: 12.0,
            title_scale: 1.2,
            body_scale: 0.9,
            spring_stiffness: 500.0,
            spring_damping: 35.5,
            nav_height: 128.0,
            status_bar_height: 80.0,
            custom: BTreeMap::new(),
        };
        original.custom.insert("alpha_scrim".to_string(), 0.45);
        original.custom.insert("icon_size".to_string(), 24.0);

        let serialized = original.to_token_string();
        let reparsed = UiTokens::parse_str(&serialized);
        assert_eq!(original, reparsed);
    }

    #[test]
    fn load_file_falls_back_when_missing_and_reads_when_present() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let missing = std::env::temp_dir().join(format!("pulih_hot_missing_{unique}.tokens"));
        assert_eq!(UiTokens::load_file(&missing), UiTokens::default());

        let present = std::env::temp_dir().join(format!("pulih_hot_present_{unique}.tokens"));
        let content = "seed_argb = 0xFFABCDEF\ngap = 12.5\naccent_glow = 0.75\n";
        std::fs::write(&present, content).expect("write temp token file");

        let loaded = UiTokens::load_file(&present);
        let _ = std::fs::remove_file(&present);

        assert_eq!(loaded.seed_argb, 0xFFAB_CDEF);
        assert_eq!(loaded.gap, 12.5);
        assert_eq!(loaded.get_custom_or("accent_glow", 0.0), 0.75);
    }

    #[test]
    fn to_json_produces_valid_structure_and_escapes_custom_keys() {
        let mut t = UiTokens::default();
        t.custom.insert("card_blur".to_string(), 16.0);
        t.custom.insert("weird\"key\\name".to_string(), 2.5);

        let json = t.to_json();
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains("\"seed_argb\":4284960932"));
        assert!(json.contains("\"seed_hex\":\"0xFF6750A4\""));
        assert!(json.contains("\"oled_black\":true"));
        assert!(json.contains("\"card_radius\":28.0"));
        assert!(json.contains("\"status_bar_height\":88.0"));
        assert!(json.contains("\"custom\":{\"card_blur\":16.0,\"weird\\\"key\\\\name\":2.5}"));
    }
}
