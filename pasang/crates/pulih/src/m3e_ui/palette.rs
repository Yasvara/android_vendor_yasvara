// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Self-contained Material 3 Expressive & iOS-style color palettes for Pulih Recovery.
//!
//! 100% pure Rust (`std` only, zero external crates). All ARGB (`0xAARRGGBB`) values
//! match `yasvara_m3e_core::theme::ThemeConfig` presets (`DEFAULT_SEED_ARGB = 0xFF6750A4`),
//! with `surface_container_low` in iOS Dark tuned to `0xFF141416` so unselected rows
//! stand out cleanly against `surface_container` (`0xFF1C1C1E`).

/// Active UI design language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiSystem {
    /// Material 3 Expressive design system.
    M3Expressive,
    /// Apple HIG-inspired iOS design system.
    IosStyle,
}

impl UiSystem {
    /// Return the canonical string identifier for this design system.
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::M3Expressive => "M3Expressive",
            Self::IosStyle => "IosStyle",
        }
    }
}

/// Active theme brightness polarity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiMode {
    /// Dark theme polarity.
    Dark,
    /// Light theme polarity.
    Light,
}

impl UiMode {
    /// Return the canonical string identifier for this brightness mode.
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }
}

/// System navigation bar style.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavMode {
    /// Gesture navigation pill.
    Gesture,
    /// Classic three-button navigation bar.
    ThreeButton,
}

impl NavMode {
    /// Return the canonical string identifier for this navigation mode.
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gesture => "gesture",
            Self::ThreeButton => "three_button",
        }
    }
}

/// Resolved semantic color palette (`0xAARRGGBB`) matching `m3e-preview`.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    /// Brightness polarity of this palette.
    pub mode: UiMode,
    /// Primary background surface.
    pub surface: u32,
    /// Low-emphasis container surface.
    pub surface_container_low: u32,
    /// Default container surface.
    pub surface_container: u32,
    /// High-emphasis container surface.
    pub surface_container_high: u32,
    /// Highest-emphasis container surface.
    pub surface_container_highest: u32,
    /// Primary text and icon color on surface.
    pub on_surface: u32,
    /// Secondary/muted text and icon color on surface.
    pub on_surface_variant: u32,
    /// Primary accent color.
    pub primary: u32,
    /// Foreground color on `primary`.
    pub on_primary: u32,
    /// Primary tonal container color.
    pub primary_container: u32,
    /// Foreground color on `primary_container`.
    pub on_primary_container: u32,
    /// Secondary accent color.
    pub secondary: u32,
    /// Foreground color on `secondary`.
    pub on_secondary: u32,
    /// Secondary tonal container color.
    pub secondary_container: u32,
    /// Foreground color on `secondary_container`.
    pub on_secondary_container: u32,
    /// Tertiary accent color.
    pub tertiary: u32,
    /// Foreground color on `tertiary`.
    pub on_tertiary: u32,
    /// Tertiary tonal container color.
    pub tertiary_container: u32,
    /// Foreground color on `tertiary_container`.
    pub on_tertiary_container: u32,
    /// Error / destructive accent color.
    pub error: u32,
    /// Foreground color on `error`.
    pub on_error: u32,
    /// Standard border / divider outline.
    pub outline: u32,
    /// Subtle border / hairline divider outline.
    pub outline_variant: u32,
    /// Modal scrim overlay color.
    pub scrim: u32,
    /// iOS system green semantic accent.
    pub ios_green: u32,
    /// iOS system orange semantic accent.
    pub ios_orange: u32,
    /// iOS system purple semantic accent.
    pub ios_purple: u32,
    /// iOS system teal/cyan semantic accent.
    pub ios_teal: u32,
}

/// Resolve the full `Palette` for the requested design system and brightness mode.
pub fn resolve_palette(system: UiSystem, mode: UiMode) -> Palette {
    match (system, mode) {
        (UiSystem::M3Expressive, UiMode::Dark) => Palette {
            mode: UiMode::Dark,
            surface: 0xFF13_1318,
            surface_container_low: 0xFF1C_1B20,
            surface_container: 0xFF20_1F24,
            surface_container_high: 0xFF2A_292F,
            surface_container_highest: 0xFF35_343A,
            on_surface: 0xFFE3_E1E9,
            on_surface_variant: 0xFFC7_C4D3,
            primary: 0xFFC9_BBFF,
            on_primary: 0xFF37_1A6A,
            primary_container: 0xFF4C_3385,
            on_primary_container: 0xFFE3_DDFF,
            secondary: 0xFFC7_C1E2,
            on_secondary: 0xFF31_2C45,
            secondary_container: 0xFF48_425D,
            on_secondary_container: 0xFFE3_DDFF,
            tertiary: 0xFFF0_B2CA,
            on_tertiary: 0xFF4D_1D33,
            tertiary_container: 0xFF67_344A,
            on_tertiary_container: 0xFFFF_D5E5,
            error: 0xFFFF_AEA7,
            on_error: 0xFF61_0009,
            outline: 0xFF91_8F9D,
            outline_variant: 0xFF47_4551,
            scrim: 0xFF00_0000,
            ios_green: 0xFF30_D158,
            ios_orange: 0xFFFF_9F0A,
            ios_purple: 0xFFBF_5AF2,
            ios_teal: 0xFF64_D2FF,
        },
        (UiSystem::M3Expressive, UiMode::Light) => Palette {
            mode: UiMode::Light,
            surface: 0xFFF9_F8FF,
            surface_container_low: 0xFFF4_F2FA,
            surface_container: 0xFFEE_EDF4,
            surface_container_high: 0xFFE8_E7EF,
            surface_container_highest: 0xFFE3_E1E9,
            on_surface: 0xFF1C_1B20,
            on_surface_variant: 0xFF47_4551,
            primary: 0xFF63_4CA0,
            on_primary: 0xFFFF_FFFF,
            primary_container: 0xFFE3_DDFF,
            on_primary_container: 0xFF22_004E,
            secondary: 0xFF5F_5A76,
            on_secondary: 0xFFFF_FFFF,
            secondary_container: 0xFFE3_DDFF,
            on_secondary_container: 0xFF1D_172F,
            tertiary: 0xFF81_4B62,
            on_tertiary: 0xFFFF_FFFF,
            tertiary_container: 0xFFFF_D5E5,
            on_tertiary_container: 0xFF35_061E,
            error: 0xFFAA_2328,
            on_error: 0xFFFF_FFFF,
            outline: 0xFF77_7583,
            outline_variant: 0xFFC7_C4D3,
            scrim: 0xFF00_0000,
            ios_green: 0xFF34_C759,
            ios_orange: 0xFFFF_9500,
            ios_purple: 0xFFAF_52DE,
            ios_teal: 0xFF32_ADE6,
        },
        (UiSystem::IosStyle, UiMode::Dark) => Palette {
            mode: UiMode::Dark,
            surface: 0xFF00_0000,
            surface_container_low: 0xFF14_1416,
            surface_container: 0xFF1C_1C1E,
            surface_container_high: 0xFF2C_2C2E,
            surface_container_highest: 0xFF3A_3A3C,
            on_surface: 0xFFFF_FFFF,
            on_surface_variant: 0xFFAE_AEB2,
            primary: 0xFF40_9CFF,
            on_primary: 0xFF00_1D3D,
            primary_container: 0xFF0A_325C,
            on_primary_container: 0xFFD6_E9FF,
            secondary: 0xFF64_D2FF,
            on_secondary: 0xFF00_2638,
            secondary_container: 0xFF16_394A,
            on_secondary_container: 0xFFD8_F3FF,
            tertiary: 0xFFBF_5AF2,
            on_tertiary: 0xFF28_003D,
            tertiary_container: 0xFF44_1D59,
            on_tertiary_container: 0xFFF3_DAFF,
            error: 0xFFFF_6961,
            on_error: 0xFF3D_0002,
            outline: 0xFF63_6366,
            outline_variant: 0xFF38_383A,
            scrim: 0xFF00_0000,
            ios_green: 0xFF30_D158,
            ios_orange: 0xFFFF_9F0A,
            ios_purple: 0xFFBF_5AF2,
            ios_teal: 0xFF64_D2FF,
        },
        (UiSystem::IosStyle, UiMode::Light) => Palette {
            mode: UiMode::Light,
            surface: 0xFFF2_F2F7,
            surface_container_low: 0xFFF9_F9FB,
            surface_container: 0xFFFF_FFFF,
            surface_container_high: 0xFFE5_E5EA,
            surface_container_highest: 0xFFD1_D1D6,
            on_surface: 0xFF00_0000,
            on_surface_variant: 0xFF48_484A,
            primary: 0xFF00_5AB5,
            on_primary: 0xFFFF_FFFF,
            primary_container: 0xFFD6_E9FF,
            on_primary_container: 0xFF00_1D3D,
            secondary: 0xFF00_6B99,
            on_secondary: 0xFFFF_FFFF,
            secondary_container: 0xFFD8_F3FF,
            on_secondary_container: 0xFF00_2638,
            tertiary: 0xFF89_2FBD,
            on_tertiary: 0xFFFF_FFFF,
            tertiary_container: 0xFFF3_DAFF,
            on_tertiary_container: 0xFF2E_0047,
            error: 0xFFC9_1D18,
            on_error: 0xFFFF_FFFF,
            outline: 0xFF8E_8E93,
            outline_variant: 0xFFC6_C6C8,
            scrim: 0xFF00_0000,
            ios_green: 0xFF34_C759,
            ios_orange: 0xFFFF_9500,
            ios_purple: 0xFFAF_52DE,
            ios_teal: 0xFF32_ADE6,
        },
    }
}

/// Replace the alpha byte of a `0xAARRGGBB` color with `alpha`.
#[inline]
pub fn with_alpha(argb: u32, alpha: u8) -> u32 {
    (argb & 0x00FF_FFFF) | ((alpha as u32) << 24)
}
