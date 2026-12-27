// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `yasvara_theme` v2 schema, defaults, and safe v1 migration.
//!
//! Zero external crates: uses a tight, non-panicking JSON field extractor tailored to
//! `Secure.yasvara_theme` so malformed or unknown keys fall back strictly per-field.

use yasvara_kaca::{
    ARCH_CUSTOM, ARCH_FLUENT_ACRYLIC, ARCH_FROSTED_HAZE, ARCH_HYPER_FROST, ARCH_IOS27_GLASS,
    ARCH_IOS27_PASSCODE, ARCH_LIQUID_GLASS_CLEAR, ARCH_LIQUID_GLASS_REGULAR, ARCH_OFF,
    ARCH_PRISMATIC_CROWN, ARCH_STOCK_AOSP,
};

/// Unified top-level skin preset (`aosp`, `hyperos4`, `coloros`, `ios27`).
/// Individual surfaces may still override the preset independently.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkinPreset {
    Aosp = 0,
    HyperOs4 = 1,
    ColorOs = 2,
    Ios27 = 3,
}

impl SkinPreset {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "hyperos4" | "hyperos" => Self::HyperOs4,
            "coloros" | "coloros16" | "cos" => Self::ColorOs,
            "ios27" | "ios" => Self::Ios27,
            _ => Self::Aosp,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Aosp => "aosp",
            Self::HyperOs4 => "hyperos4",
            Self::ColorOs => "coloros",
            Self::Ios27 => "ios27",
        }
    }
}

/// Pluggable Lock Screen skin style (`aosp`, `ios27`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockscreenStyle {
    Stock = 0,
    Ios27 = 1,
}

impl LockscreenStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "ios27" | "ios" => Self::Ios27,
            _ => Self::Stock,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Stock => "aosp",
            Self::Ios27 => "ios27",
        }
    }
}

/// CoverSheet notification presentation mode for iOS 27 Lock Screen.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockscreenNotifMode {
    Stack = 0,
    Count = 1,
    List = 2,
}

impl LockscreenNotifMode {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "count" => Self::Count,
            "list" => Self::List,
            _ => Self::Stack,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Stack => "stack",
            Self::Count => "count",
            Self::List => "list",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockscreenConfig {
    pub style: LockscreenStyle,
    pub notif_mode: LockscreenNotifMode,
    pub clock_glass: bool,
    pub adaptive_stretch: bool,
    pub home_indicator: bool,
}

impl Default for LockscreenConfig {
    fn default() -> Self {
        Self {
            style: LockscreenStyle::Stock,
            notif_mode: LockscreenNotifMode::Stack,
            clock_glass: true,
            adaptive_stretch: true,
            home_indicator: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QsStyle {
    Stock,
    HyperOs4,
    ColorOs,
    Ios27,
}

impl QsStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "hyperos4" | "hyperos" => Self::HyperOs4,
            "coloros" | "cos" => Self::ColorOs,
            "ios27" | "ios" => Self::Ios27,
            _ => Self::Stock,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Stock => "aosp",
            Self::HyperOs4 => "hyperos4",
            Self::ColorOs => "coloros",
            Self::Ios27 => "ios27",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerMenuStyle {
    Stock,
    HyperOs4,
    ColorOs,
    Ios27,
}

impl PowerMenuStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "hyperos4" | "hyperos" => Self::HyperOs4,
            "coloros" | "cos" => Self::ColorOs,
            "ios27" | "ios" => Self::Ios27,
            _ => Self::Stock,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Stock => "aosp",
            Self::HyperOs4 => "hyperos4",
            Self::ColorOs => "coloros",
            Self::Ios27 => "ios27",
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
    Ios27,
}

impl VolumeDialogStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "hyperos4" | "hyperos" => Self::HyperOs4,
            "coloros" | "cos" => Self::ColorOs,
            "ios27" | "ios" => Self::Ios27,
            _ => Self::Stock,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Stock => "aosp",
            Self::HyperOs4 => "hyperos4",
            Self::ColorOs => "coloros",
            Self::Ios27 => "ios27",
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
        "ios27_glass" | "ios_glass" => ARCH_IOS27_GLASS,
        "ios27_passcode" | "ios_passcode" => ARCH_IOS27_PASSCODE,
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
        ARCH_IOS27_GLASS => "ios27_glass",
        ARCH_IOS27_PASSCODE => "ios27_passcode",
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

// ── v3 Schema Extensions (Status Bar Pro, Transitions, Audio, UDFPS, LiveBoot) ──

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusIconSetId {
    Aosp = 0,
    HyperOs4 = 1,
    ColorOs16 = 2,
    Ios = 3,
    Rounded = 4,
    Minimal = 5,
    Outline = 6,
}

impl StatusIconSetId {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "yas-hyperos4" | "hyperos4" => Self::HyperOs4,
            "yas-coloros16" | "coloros16" | "coloros" => Self::ColorOs16,
            "yas-ios" | "ios" => Self::Ios,
            "yas-rounded" | "rounded" => Self::Rounded,
            "yas-minimal" | "minimal" => Self::Minimal,
            "yas-outline" | "outline" => Self::Outline,
            _ => Self::Aosp,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Aosp => "aosp",
            Self::HyperOs4 => "yas-hyperos4",
            Self::ColorOs16 => "yas-coloros16",
            Self::Ios => "yas-ios",
            Self::Rounded => "yas-rounded",
            Self::Minimal => "yas-minimal",
            Self::Outline => "yas-outline",
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolteBadgeStyle {
    PillHd = 0,
    VolteText = 1,
    HdMinimal = 2,
    Hidden = 3,
}

impl VolteBadgeStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "volte" => Self::VolteText,
            "hd_minimal" => Self::HdMinimal,
            "hidden" | "off" => Self::Hidden,
            _ => Self::PillHd,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::PillHd => "pill_hd",
            Self::VolteText => "volte",
            Self::HdMinimal => "hd_minimal",
            Self::Hidden => "hidden",
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkTrafficMode {
    Off = 0,
    Dynamic = 1,
    Stacked = 2,
}

impl NetworkTrafficMode {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "dynamic" => Self::Dynamic,
            "stacked" => Self::Stacked,
            _ => Self::Off,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Dynamic => "dynamic",
            Self::Stacked => "stacked",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusBarProConfig {
    pub icon_set: StatusIconSetId,
    pub sync_with_qs: bool,
    pub volte_style: VolteBadgeStyle,
    pub traffic_mode: NetworkTrafficMode,
    pub traffic_auto_hide_kbps: u16,
    pub show_charging_watt: bool,
    pub brightness_slide: bool,
    pub battery_bar_dp: u8,
    pub cutout_ring: bool,
    pub clock_seconds: bool,
    pub clock_chip: bool,
}

impl Default for StatusBarProConfig {
    fn default() -> Self {
        Self {
            icon_set: StatusIconSetId::Aosp,
            sync_with_qs: true,
            volte_style: VolteBadgeStyle::PillHd,
            traffic_mode: NetworkTrafficMode::Off,
            traffic_auto_hide_kbps: 1,
            show_charging_watt: false,
            brightness_slide: false,
            battery_bar_dp: 0,
            cutout_ring: false,
            clock_seconds: false,
            clock_chip: false,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenOffStyle {
    Aosp = 0,
    CrtHorizontal = 1,
    CrtVertical = 2,
    ScaleCenter = 3,
    BlurFade = 4,
}

impl ScreenOffStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "crt_h" | "crt" => Self::CrtHorizontal,
            "crt_v" => Self::CrtVertical,
            "scale" => Self::ScaleCenter,
            "blur_fade" => Self::BlurFade,
            _ => Self::Aosp,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Aosp => "aosp",
            Self::CrtHorizontal => "crt_h",
            Self::CrtVertical => "crt_v",
            Self::ScaleCenter => "scale",
            Self::BlurFade => "blur_fade",
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenOnStyle {
    Aosp = 0,
    WakeBloomPower = 1,
    WakeBloomUdfps = 2,
    FadeZoom = 3,
}

impl ScreenOnStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "bloom_power" => Self::WakeBloomPower,
            "bloom_udfps" => Self::WakeBloomUdfps,
            "fade_zoom" => Self::FadeZoom,
            _ => Self::Aosp,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Aosp => "aosp",
            Self::WakeBloomPower => "bloom_power",
            Self::WakeBloomUdfps => "bloom_udfps",
            Self::FadeZoom => "fade_zoom",
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoundPackPreset {
    Aosp = 0,
    HyperOs = 1,
    ColorOs = 2,
    Ios = 3,
    Retro = 4,
    Custom = 5,
}

impl SoundPackPreset {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "hyperos" | "hyperos4" => Self::HyperOs,
            "coloros" | "coloros16" => Self::ColorOs,
            "ios" => Self::Ios,
            "retro" => Self::Retro,
            "custom" => Self::Custom,
            _ => Self::Aosp,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Aosp => "aosp",
            Self::HyperOs => "hyperos",
            Self::ColorOs => "coloros",
            Self::Ios => "ios",
            Self::Retro => "retro",
            Self::Custom => "custom",
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdfpsAnimStyle {
    None = 0,
    PulseRing = 1,
    RippleGlass = 2,
    CyberScan = 3,
    AuraGlow = 4,
}

impl UdfpsAnimStyle {
    pub fn from_wire(s: &str) -> Self {
        match s {
            "pulse_ring" => Self::PulseRing,
            "ripple_glass" => Self::RippleGlass,
            "cyber_scan" => Self::CyberScan,
            "aura_glow" => Self::AuraGlow,
            _ => Self::None,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::PulseRing => "pulse_ring",
            Self::RippleGlass => "ripple_glass",
            Self::CyberScan => "cyber_scan",
            Self::AuraGlow => "aura_glow",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveBootConfig {
    pub enabled: bool,
    pub show_dmesg: bool,
    pub show_logcat: bool,
    pub color_coded: bool,
    pub font_scale_pct: u8,
    pub max_lines: u16,
}

impl Default for LiveBootConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            show_dmesg: true,
            show_logcat: true,
            color_coded: true,
            font_scale_pct: 100,
            max_lines: 64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archetype_wire_roundtrip() {
        for id in 0..=10 {
            assert_eq!(archetype_from_wire(archetype_to_wire(id)), id);
        }
        assert_eq!(archetype_from_wire("unknown_future"), ARCH_STOCK_AOSP);
    }

    #[test]
    fn skin_preset_and_lockscreen_wire_roundtrip() {
        for p in [SkinPreset::Aosp, SkinPreset::HyperOs4, SkinPreset::ColorOs, SkinPreset::Ios27] {
            assert_eq!(SkinPreset::from_wire(p.wire()), p);
        }
        for ls in [LockscreenStyle::Stock, LockscreenStyle::Ios27] {
            assert_eq!(LockscreenStyle::from_wire(ls.wire()), ls);
        }
        for nm in [LockscreenNotifMode::Stack, LockscreenNotifMode::Count, LockscreenNotifMode::List] {
            assert_eq!(LockscreenNotifMode::from_wire(nm.wire()), nm);
        }
        assert_eq!(LockscreenConfig::default().style, LockscreenStyle::Stock);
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
    fn v3_wire_enums_roundtrip() {
        for set in [
            StatusIconSetId::Aosp,
            StatusIconSetId::HyperOs4,
            StatusIconSetId::ColorOs16,
            StatusIconSetId::Ios,
            StatusIconSetId::Rounded,
            StatusIconSetId::Minimal,
            StatusIconSetId::Outline,
        ] {
            assert_eq!(StatusIconSetId::from_wire(set.wire()), set);
        }
        for v in [
            VolteBadgeStyle::PillHd,
            VolteBadgeStyle::VolteText,
            VolteBadgeStyle::HdMinimal,
            VolteBadgeStyle::Hidden,
        ] {
            assert_eq!(VolteBadgeStyle::from_wire(v.wire()), v);
        }
        for n in [NetworkTrafficMode::Off, NetworkTrafficMode::Dynamic, NetworkTrafficMode::Stacked] {
            assert_eq!(NetworkTrafficMode::from_wire(n.wire()), n);
        }
        for off in [
            ScreenOffStyle::Aosp,
            ScreenOffStyle::CrtHorizontal,
            ScreenOffStyle::CrtVertical,
            ScreenOffStyle::ScaleCenter,
            ScreenOffStyle::BlurFade,
        ] {
            assert_eq!(ScreenOffStyle::from_wire(off.wire()), off);
        }
        for on in [
            ScreenOnStyle::Aosp,
            ScreenOnStyle::WakeBloomPower,
            ScreenOnStyle::WakeBloomUdfps,
            ScreenOnStyle::FadeZoom,
        ] {
            assert_eq!(ScreenOnStyle::from_wire(on.wire()), on);
        }
        for sp in [
            SoundPackPreset::Aosp,
            SoundPackPreset::HyperOs,
            SoundPackPreset::ColorOs,
            SoundPackPreset::Ios,
            SoundPackPreset::Retro,
            SoundPackPreset::Custom,
        ] {
            assert_eq!(SoundPackPreset::from_wire(sp.wire()), sp);
        }
        for ua in [
            UdfpsAnimStyle::None,
            UdfpsAnimStyle::PulseRing,
            UdfpsAnimStyle::RippleGlass,
            UdfpsAnimStyle::CyberScan,
            UdfpsAnimStyle::AuraGlow,
        ] {
            assert_eq!(UdfpsAnimStyle::from_wire(ua.wire()), ua);
        }
        assert!(!LiveBootConfig::default().enabled);
        assert_eq!(StatusBarProConfig::default().icon_set, StatusIconSetId::Aosp);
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
