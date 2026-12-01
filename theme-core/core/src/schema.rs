// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `yasvara_theme` v2 schema, defaults, and safe v1 migration.
//!
//! Zero external crates: uses a tight, non-panicking JSON field extractor tailored to
//! `Secure.yasvara_theme` so malformed or unknown keys fall back strictly per-field.

use yasvara_kaca::{
    ARCH_CUSTOM, ARCH_FLUENT_ACRYLIC, ARCH_FROSTED_HAZE, ARCH_HYPER_FROST,
    ARCH_LIQUID_GLASS_CLEAR, ARCH_LIQUID_GLASS_REGULAR, ARCH_OFF, ARCH_PRISMATIC_CROWN,
    ARCH_STOCK_AOSP,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QsStyle {
    Stock,
    HyperOs4,
    ColorOs,
}

impl QsStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "hyperos4" | "hyperos" => Self::HyperOs4,
            "coloros" | "cos" => Self::ColorOs,
            _ => Self::Stock,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Stock => "aosp",
            Self::HyperOs4 => "hyperos4",
            Self::ColorOs => "coloros",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerMenuStyle {
    Stock,
    HyperOs4,
    ColorOs,
}

impl PowerMenuStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "hyperos4" | "hyperos" => Self::HyperOs4,
            "coloros" | "cos" => Self::ColorOs,
            _ => Self::Stock,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Stock => "aosp",
            Self::HyperOs4 => "hyperos4",
            Self::ColorOs => "coloros",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerMenuConfig {
    pub style: PowerMenuStyle,
    pub show_advanced_reboot: bool,
    pub show_emergency: bool,
}

impl Default for PowerMenuConfig {
    fn default() -> Self {
        Self {
            style: PowerMenuStyle::Stock,
            show_advanced_reboot: true,
            show_emergency: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeDialogStyle {
    Stock,
    HyperOs4,
    ColorOs,
}

impl VolumeDialogStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "hyperos4" | "hyperos" => Self::HyperOs4,
            "coloros" | "cos" => Self::ColorOs,
            _ => Self::Stock,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Stock => "aosp",
            Self::HyperOs4 => "hyperos4",
            Self::ColorOs => "coloros",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeDialogConfig {
    pub style: VolumeDialogStyle,
}

impl Default for VolumeDialogConfig {
    fn default() -> Self {
        Self {
            style: VolumeDialogStyle::Stock,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HyperColorMode {
    HyperOs4Semantic,
    YasvaraMonet,
    HyperOsClassic,
}

impl HyperColorMode {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "yasvara_monet" => Self::YasvaraMonet,
            "hyperos_classic" => Self::HyperOsClassic,
            _ => Self::HyperOs4Semantic,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::HyperOs4Semantic => "hyperos4_semantic",
            Self::YasvaraMonet => "yasvara_monet",
            Self::HyperOsClassic => "hyperos_classic",
        }
    }
}

pub fn archetype_from_wire(s: &str) -> u32 {
    match s {
        "off" => ARCH_OFF,
        "stock_aosp" | "stock" => ARCH_STOCK_AOSP,
        "frosted_haze" => ARCH_FROSTED_HAZE,
        "hyper_frost" | "hyperos_frost" => ARCH_HYPER_FROST,
        "liquid_glass_regular" | "liquid_glass" => ARCH_LIQUID_GLASS_REGULAR,
        "liquid_glass_clear" => ARCH_LIQUID_GLASS_CLEAR,
        "fluent_acrylic" => ARCH_FLUENT_ACRYLIC,
        "prismatic_crown" => ARCH_PRISMATIC_CROWN,
        "custom" => ARCH_CUSTOM,
        _ => ARCH_STOCK_AOSP,
    }
}

pub const fn archetype_to_wire(id: u32) -> &'static str {
    match id {
        ARCH_OFF => "off",
        ARCH_STOCK_AOSP => "stock_aosp",
        ARCH_FROSTED_HAZE => "frosted_haze",
        ARCH_HYPER_FROST => "hyper_frost",
        ARCH_LIQUID_GLASS_REGULAR => "liquid_glass_regular",
        ARCH_LIQUID_GLASS_CLEAR => "liquid_glass_clear",
        ARCH_FLUENT_ACRYLIC => "fluent_acrylic",
        ARCH_PRISMATIC_CROWN => "prismatic_crown",
        ARCH_CUSTOM => "custom",
        _ => "stock_aosp",
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct QsConfig {
    pub style: QsStyle,
    pub split_swipe: bool,
    pub split_ratio: f32,
    pub swap_split_sides: bool,
    pub wordless_tiles: bool,
    pub color_mode: HyperColorMode,
    pub show_device_row: bool,
    pub lockscreen_expand: bool,
}

impl Default for QsConfig {
    fn default() -> Self {
        Self {
            style: QsStyle::Stock,
            split_swipe: true,
            split_ratio: 0.50,
            swap_split_sides: false,
            wordless_tiles: true,
            color_mode: HyperColorMode::HyperOs4Semantic,
            show_device_row: false,
            lockscreen_expand: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BlurSettings {
    pub backdrop_archetype: u32,
    pub surface_archetype: u32,
    pub radius_dp: f32,
    pub vibrancy: f32,
    pub bevel_scale: f32,
    pub dispersion: f32,
    pub rim_intensity: f32,
    pub luma_ceiling: f32,
    pub tint_alpha: f32,
    pub squircle_n: f32,
}

impl Default for BlurSettings {
    fn default() -> Self {
        Self {
            backdrop_archetype: ARCH_STOCK_AOSP,
            surface_archetype: ARCH_STOCK_AOSP,
            radius_dp: 44.0,
            vibrancy: 1.42,
            bevel_scale: 1.0,
            dispersion: 0.048,
            rim_intensity: 0.75,
            luma_ceiling: 0.22,
            tint_alpha: 0.20,
            squircle_n: 4.0,
        }
    }
}

impl BlurSettings {
    /// Formats the compact Studio custom CSV for `persist.yasvara.kaca.custom`.
    pub fn to_custom_csv(&self) -> String {
        let radius_scale = (self.radius_dp / 44.0).clamp(0.25, 2.0);
        format!(
            "{:.2},{:.2},{:.3},{:.2},{:.2},{:.2},{:.2},{:.2}",
            self.vibrancy.clamp(0.80, 1.80),
            self.bevel_scale.clamp(0.0, 1.50),
            self.dispersion.clamp(0.0, 0.10),
            self.rim_intensity.clamp(0.0, 1.0),
            self.luma_ceiling.clamp(0.14, 0.40),
            self.tint_alpha.clamp(0.0, 0.60),
            self.squircle_n.clamp(2.0, 4.0),
            radius_scale,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archetype_wire_roundtrip() {
        for id in 0..=8 {
            assert_eq!(archetype_from_wire(archetype_to_wire(id)), id);
        }
        assert_eq!(archetype_from_wire("unknown_future"), ARCH_STOCK_AOSP);
    }

    #[test]
    fn power_menu_style_wire_roundtrip() {
        for style in [PowerMenuStyle::Stock, PowerMenuStyle::HyperOs4, PowerMenuStyle::ColorOs] {
            assert_eq!(PowerMenuStyle::from_wire(style.wire()), style);
        }
        assert_eq!(PowerMenuStyle::from_wire("unknown"), PowerMenuStyle::Stock);
        let def = PowerMenuConfig::default();
        assert_eq!(def.style, PowerMenuStyle::Stock);
        assert!(def.show_advanced_reboot);
        assert!(def.show_emergency);
    }

    #[test]
    fn volume_dialog_style_wire_roundtrip() {
        for style in [
            VolumeDialogStyle::Stock,
            VolumeDialogStyle::HyperOs4,
            VolumeDialogStyle::ColorOs,
        ] {
            assert_eq!(VolumeDialogStyle::from_wire(style.wire()), style);
        }
        assert_eq!(VolumeDialogStyle::from_wire("unknown"), VolumeDialogStyle::Stock);
        assert_eq!(VolumeDialogConfig::default().style, VolumeDialogStyle::Stock);
    }

    #[test]
    fn custom_csv_roundtrips_through_kaca_parser() {
        let s = BlurSettings {
            backdrop_archetype: ARCH_CUSTOM,
            surface_archetype: ARCH_CUSTOM,
            radius_dp: 66.0,
            vibrancy: 1.55,
            bevel_scale: 1.2,
            dispersion: 0.065,
            rim_intensity: 0.85,
            luma_ceiling: 0.25,
            tint_alpha: 0.18,
            squircle_n: 3.6,
        };
        let csv = s.to_custom_csv();
        let mut cfg = yasvara_kaca::YasKacaConfig::stock_default();
        yasvara_kaca::parse_custom_csv(csv.as_bytes(), &mut cfg);
        assert!((cfg.custom_vibrancy - 1.55).abs() < 0.01);
        assert!((cfg.custom_bevel_scale - 1.20).abs() < 0.01);
        assert!((cfg.custom_dispersion - 0.065).abs() < 0.002);
        assert!((cfg.custom_radius_scale - 1.50).abs() < 0.02);
    }
}
