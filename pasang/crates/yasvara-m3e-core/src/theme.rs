// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Material 3 Expressive (1.5 / 1.6) and iOS-style design tokens: color schemes,
//! shape scales, typography scales, and unified `ThemeConfig` presets.

use crate::color::{Color, TonalPalette};

/// Default Material 3 Expressive seed color (Material purple `#6750A4`).
pub const DEFAULT_SEED_ARGB: u32 = 0xFF67_50A4;

/// Active UI design language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesignSystem {
    M3Expressive,
    IosStyle,
}

impl Default for DesignSystem {
    #[inline]
    fn default() -> Self {
        Self::M3Expressive
    }
}

/// Active theme brightness polarity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
}

impl Default for ThemeMode {
    #[inline]
    fn default() -> Self {
        Self::Dark
    }
}

/// Complete Material 3 Expressive 1.5 / 1.6 semantic color scheme (32 roles).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ColorScheme {
    pub primary: Color,
    pub on_primary: Color,
    pub primary_container: Color,
    pub on_primary_container: Color,
    pub secondary: Color,
    pub on_secondary: Color,
    pub secondary_container: Color,
    pub on_secondary_container: Color,
    pub tertiary: Color,
    pub on_tertiary: Color,
    pub tertiary_container: Color,
    pub on_tertiary_container: Color,
    pub error: Color,
    pub on_error: Color,
    pub error_container: Color,
    pub on_error_container: Color,
    pub surface: Color,
    pub surface_dim: Color,
    pub surface_bright: Color,
    pub surface_container_lowest: Color,
    pub surface_container_low: Color,
    pub surface_container: Color,
    pub surface_container_high: Color,
    pub surface_container_highest: Color,
    pub on_surface: Color,
    pub on_surface_variant: Color,
    pub outline: Color,
    pub outline_variant: Color,
    pub scrim: Color,
    pub inverse_surface: Color,
    pub inverse_on_surface: Color,
    pub inverse_primary: Color,
}

impl ColorScheme {
    /// Generate a dynamic Material 3 Expressive Dark color scheme from an ARGB seed.
    pub fn m3e_dark(seed: u32) -> Self {
        let p = TonalPalette::from_seed_shifted(seed, 0.0, 1.0, 0.08, 0.22);
        let s = TonalPalette::from_seed_shifted(seed, 0.0, 0.35, 0.025, 0.065);
        let t = TonalPalette::from_seed_shifted(seed, 60.0, 0.60, 0.045, 0.13);
        let n = TonalPalette::from_seed_shifted(seed, 0.0, 0.08, 0.004, 0.015);
        let nv = TonalPalette::from_seed_shifted(seed, 0.0, 0.16, 0.008, 0.030);
        let e = TonalPalette::from_oklch(25.0, 0.17);

        Self {
            primary: p.tone(80),
            on_primary: p.tone(20),
            primary_container: p.tone(30),
            on_primary_container: p.tone(90),
            secondary: s.tone(80),
            on_secondary: s.tone(20),
            secondary_container: s.tone(30),
            on_secondary_container: s.tone(90),
            tertiary: t.tone(80),
            on_tertiary: t.tone(20),
            tertiary_container: t.tone(30),
            on_tertiary_container: t.tone(90),
            error: e.tone(80),
            on_error: e.tone(20),
            error_container: e.tone(30),
            on_error_container: e.tone(90),
            surface: n.tone(6),
            surface_dim: n.tone(6),
            surface_bright: n.tone(24),
            surface_container_lowest: n.tone(4),
            surface_container_low: n.tone(10),
            surface_container: n.tone(12),
            surface_container_high: n.tone(17),
            surface_container_highest: n.tone(22),
            on_surface: n.tone(90),
            on_surface_variant: nv.tone(80),
            outline: nv.tone(60),
            outline_variant: nv.tone(30),
            scrim: n.tone(0),
            inverse_surface: n.tone(90),
            inverse_on_surface: n.tone(20),
            inverse_primary: p.tone(40),
        }
    }

    /// Generate a dynamic Material 3 Expressive Light color scheme from an ARGB seed.
    pub fn m3e_light(seed: u32) -> Self {
        let p = TonalPalette::from_seed_shifted(seed, 0.0, 1.0, 0.08, 0.22);
        let s = TonalPalette::from_seed_shifted(seed, 0.0, 0.35, 0.025, 0.065);
        let t = TonalPalette::from_seed_shifted(seed, 60.0, 0.60, 0.045, 0.13);
        let n = TonalPalette::from_seed_shifted(seed, 0.0, 0.08, 0.004, 0.015);
        let nv = TonalPalette::from_seed_shifted(seed, 0.0, 0.16, 0.008, 0.030);
        let e = TonalPalette::from_oklch(25.0, 0.17);

        Self {
            primary: p.tone(40),
            on_primary: p.tone(100),
            primary_container: p.tone(90),
            on_primary_container: p.tone(10),
            secondary: s.tone(40),
            on_secondary: s.tone(100),
            secondary_container: s.tone(90),
            on_secondary_container: s.tone(10),
            tertiary: t.tone(40),
            on_tertiary: t.tone(100),
            tertiary_container: t.tone(90),
            on_tertiary_container: t.tone(10),
            error: e.tone(40),
            on_error: e.tone(100),
            error_container: e.tone(90),
            on_error_container: e.tone(10),
            surface: n.tone(98),
            surface_dim: n.tone(87),
            surface_bright: n.tone(98),
            surface_container_lowest: n.tone(100),
            surface_container_low: n.tone(96),
            surface_container: n.tone(94),
            surface_container_high: n.tone(92),
            surface_container_highest: n.tone(90),
            on_surface: n.tone(10),
            on_surface_variant: nv.tone(30),
            outline: nv.tone(50),
            outline_variant: nv.tone(80),
            scrim: n.tone(0),
            inverse_surface: n.tone(20),
            inverse_on_surface: n.tone(95),
            inverse_primary: p.tone(80),
        }
    }

    /// Apple HIG-inspired iOS Dark Mode color scheme mapped onto M3E semantic roles.
    pub fn ios_dark() -> Self {
        Self {
            primary: Color::rgb(0x40, 0x9C, 0xFF),
            on_primary: Color::rgb(0x00, 0x1D, 0x3D),
            primary_container: Color::rgb(0x0A, 0x32, 0x5C),
            on_primary_container: Color::rgb(0xD6, 0xE9, 0xFF),
            secondary: Color::rgb(0x64, 0xD2, 0xFF),
            on_secondary: Color::rgb(0x00, 0x26, 0x38),
            secondary_container: Color::rgb(0x16, 0x39, 0x4A),
            on_secondary_container: Color::rgb(0xD8, 0xF3, 0xFF),
            tertiary: Color::rgb(0xBF, 0x5A, 0xF2),
            on_tertiary: Color::rgb(0x28, 0x00, 0x3D),
            tertiary_container: Color::rgb(0x44, 0x1D, 0x59),
            on_tertiary_container: Color::rgb(0xF3, 0xDA, 0xFF),
            error: Color::rgb(0xFF, 0x69, 0x61),
            on_error: Color::rgb(0x3D, 0x00, 0x02),
            error_container: Color::rgb(0x5C, 0x14, 0x12),
            on_error_container: Color::rgb(0xFF, 0xDA, 0xD6),
            surface: Color::rgb(0x00, 0x00, 0x00),
            surface_dim: Color::rgb(0x00, 0x00, 0x00),
            surface_bright: Color::rgb(0x3A, 0x3A, 0x3C),
            surface_container_lowest: Color::rgb(0x00, 0x00, 0x00),
            surface_container_low: Color::rgb(0x1C, 0x1C, 0x1E),
            surface_container: Color::rgb(0x1C, 0x1C, 0x1E),
            surface_container_high: Color::rgb(0x2C, 0x2C, 0x2E),
            surface_container_highest: Color::rgb(0x3A, 0x3A, 0x3C),
            on_surface: Color::rgb(0xFF, 0xFF, 0xFF),
            on_surface_variant: Color::rgb(0xAE, 0xAE, 0xB2),
            outline: Color::rgb(0x63, 0x63, 0x66),
            outline_variant: Color::rgb(0x38, 0x38, 0x3A),
            scrim: Color::rgb(0x00, 0x00, 0x00),
            inverse_surface: Color::rgb(0xF2, 0xF2, 0xF7),
            inverse_on_surface: Color::rgb(0x1C, 0x1C, 0x1E),
            inverse_primary: Color::rgb(0x00, 0x5A, 0xB5),
        }
    }

    /// Apple HIG-inspired iOS Light Mode color scheme mapped onto M3E semantic roles.
    pub fn ios_light() -> Self {
        Self {
            primary: Color::rgb(0x00, 0x5A, 0xB5),
            on_primary: Color::rgb(0xFF, 0xFF, 0xFF),
            primary_container: Color::rgb(0xD6, 0xE9, 0xFF),
            on_primary_container: Color::rgb(0x00, 0x1D, 0x3D),
            secondary: Color::rgb(0x00, 0x6B, 0x99),
            on_secondary: Color::rgb(0xFF, 0xFF, 0xFF),
            secondary_container: Color::rgb(0xD8, 0xF3, 0xFF),
            on_secondary_container: Color::rgb(0x00, 0x26, 0x38),
            tertiary: Color::rgb(0x89, 0x2F, 0xBD),
            on_tertiary: Color::rgb(0xFF, 0xFF, 0xFF),
            tertiary_container: Color::rgb(0xF3, 0xDA, 0xFF),
            on_tertiary_container: Color::rgb(0x2E, 0x00, 0x47),
            error: Color::rgb(0xC9, 0x1D, 0x18),
            on_error: Color::rgb(0xFF, 0xFF, 0xFF),
            error_container: Color::rgb(0xFF, 0xDA, 0xD6),
            on_error_container: Color::rgb(0x41, 0x00, 0x02),
            surface: Color::rgb(0xF2, 0xF2, 0xF7),
            surface_dim: Color::rgb(0xE5, 0xE5, 0xEA),
            surface_bright: Color::rgb(0xFF, 0xFF, 0xFF),
            surface_container_lowest: Color::rgb(0xFF, 0xFF, 0xFF),
            surface_container_low: Color::rgb(0xF9, 0xF9, 0xFB),
            surface_container: Color::rgb(0xFF, 0xFF, 0xFF),
            surface_container_high: Color::rgb(0xE5, 0xE5, 0xEA),
            surface_container_highest: Color::rgb(0xD1, 0xD1, 0xD6),
            on_surface: Color::rgb(0x00, 0x00, 0x00),
            on_surface_variant: Color::rgb(0x48, 0x48, 0x4A),
            outline: Color::rgb(0x8E, 0x8E, 0x93),
            outline_variant: Color::rgb(0xC6, 0xC6, 0xC8),
            scrim: Color::rgb(0x00, 0x00, 0x00),
            inverse_surface: Color::rgb(0x1C, 0x1C, 0x1E),
            inverse_on_surface: Color::rgb(0xF2, 0xF2, 0xF7),
            inverse_primary: Color::rgb(0x40, 0x9C, 0xFF),
        }
    }
}

/// Corner radius scale in density-independent pixels (`dp`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShapeScale {
    pub extra_small: f32,
    pub small: f32,
    pub medium: f32,
    pub large: f32,
    pub extra_large: f32,
    pub full: f32,
    pub use_squircle: bool,
}

impl ShapeScale {
    /// Material 3 Expressive corner scale (4 / 8 / 12 / 16 / 28 / 9999 dp, circular arcs).
    pub const fn m3e() -> Self {
        Self {
            extra_small: 4.0,
            small: 8.0,
            medium: 12.0,
            large: 16.0,
            extra_large: 28.0,
            full: 9999.0,
            use_squircle: false,
        }
    }

    /// iOS continuous corner scale (6 / 10 / 14 / 20 / 26 / 9999 dp, squircle curves).
    pub const fn ios() -> Self {
        Self {
            extra_small: 6.0,
            small: 10.0,
            medium: 14.0,
            large: 20.0,
            extra_large: 26.0,
            full: 9999.0,
            use_squircle: true,
        }
    }
}

impl Default for ShapeScale {
    #[inline]
    fn default() -> Self {
        Self::m3e()
    }
}

/// Typographic style token in scale-independent pixels (`sp`) and CSS/OpenType weight.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypeStyle {
    pub size_sp: f32,
    pub line_height_sp: f32,
    pub letter_spacing_sp: f32,
    pub weight: u16,
}

/// Baseline + Material 3 Expressive Emphasized typography scale aligned with AndroidX 1.6.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypographyScale {
    pub display_large: TypeStyle,
    pub display_large_emphasized: TypeStyle,
    pub headline_medium: TypeStyle,
    pub headline_medium_emphasized: TypeStyle,
    pub title_large: TypeStyle,
    pub title_medium: TypeStyle,
    pub title_medium_emphasized: TypeStyle,
    pub body_large: TypeStyle,
    pub body_large_emphasized: TypeStyle,
    pub body_medium: TypeStyle,
    pub label_large: TypeStyle,
    pub label_medium: TypeStyle,
}

impl TypographyScale {
    /// Material 3 Expressive typography scale matching AndroidX Material3 1.6 metrics.
    pub const fn m3e() -> Self {
        Self {
            display_large: TypeStyle {
                size_sp: 57.0,
                line_height_sp: 64.0,
                letter_spacing_sp: -0.25,
                weight: 400,
            },
            display_large_emphasized: TypeStyle {
                size_sp: 57.0,
                line_height_sp: 64.0,
                letter_spacing_sp: -0.25,
                weight: 500,
            },
            headline_medium: TypeStyle {
                size_sp: 28.0,
                line_height_sp: 36.0,
                letter_spacing_sp: 0.0,
                weight: 400,
            },
            headline_medium_emphasized: TypeStyle {
                size_sp: 28.0,
                line_height_sp: 36.0,
                letter_spacing_sp: 0.0,
                weight: 500,
            },
            title_large: TypeStyle {
                size_sp: 22.0,
                line_height_sp: 28.0,
                letter_spacing_sp: 0.0,
                weight: 400,
            },
            title_medium: TypeStyle {
                size_sp: 16.0,
                line_height_sp: 24.0,
                letter_spacing_sp: 0.15,
                weight: 500,
            },
            title_medium_emphasized: TypeStyle {
                size_sp: 16.0,
                line_height_sp: 24.0,
                letter_spacing_sp: 0.15,
                weight: 600,
            },
            body_large: TypeStyle {
                size_sp: 16.0,
                line_height_sp: 24.0,
                letter_spacing_sp: 0.5,
                weight: 400,
            },
            body_large_emphasized: TypeStyle {
                size_sp: 16.0,
                line_height_sp: 24.0,
                letter_spacing_sp: 0.5,
                weight: 500,
            },
            body_medium: TypeStyle {
                size_sp: 14.0,
                line_height_sp: 20.0,
                letter_spacing_sp: 0.25,
                weight: 400,
            },
            label_large: TypeStyle {
                size_sp: 14.0,
                line_height_sp: 20.0,
                letter_spacing_sp: 0.1,
                weight: 500,
            },
            label_medium: TypeStyle {
                size_sp: 12.0,
                line_height_sp: 16.0,
                letter_spacing_sp: 0.5,
                weight: 500,
            },
        }
    }

    /// iOS HIG-inspired typography scale mapped onto the same semantic roles.
    pub const fn ios() -> Self {
        Self {
            display_large: TypeStyle {
                size_sp: 48.0,
                line_height_sp: 56.0,
                letter_spacing_sp: -0.25,
                weight: 400,
            },
            display_large_emphasized: TypeStyle {
                size_sp: 48.0,
                line_height_sp: 56.0,
                letter_spacing_sp: -0.25,
                weight: 700,
            },
            headline_medium: TypeStyle {
                size_sp: 28.0,
                line_height_sp: 34.0,
                letter_spacing_sp: 0.0,
                weight: 400,
            },
            headline_medium_emphasized: TypeStyle {
                size_sp: 28.0,
                line_height_sp: 34.0,
                letter_spacing_sp: 0.0,
                weight: 700,
            },
            title_large: TypeStyle {
                size_sp: 22.0,
                line_height_sp: 28.0,
                letter_spacing_sp: 0.0,
                weight: 600,
            },
            title_medium: TypeStyle {
                size_sp: 17.0,
                line_height_sp: 22.0,
                letter_spacing_sp: 0.15,
                weight: 600,
            },
            title_medium_emphasized: TypeStyle {
                size_sp: 17.0,
                line_height_sp: 22.0,
                letter_spacing_sp: 0.15,
                weight: 700,
            },
            body_large: TypeStyle {
                size_sp: 17.0,
                line_height_sp: 22.0,
                letter_spacing_sp: 0.5,
                weight: 400,
            },
            body_large_emphasized: TypeStyle {
                size_sp: 17.0,
                line_height_sp: 22.0,
                letter_spacing_sp: 0.5,
                weight: 600,
            },
            body_medium: TypeStyle {
                size_sp: 15.0,
                line_height_sp: 20.0,
                letter_spacing_sp: 0.25,
                weight: 400,
            },
            label_large: TypeStyle {
                size_sp: 15.0,
                line_height_sp: 20.0,
                letter_spacing_sp: 0.1,
                weight: 600,
            },
            label_medium: TypeStyle {
                size_sp: 13.0,
                line_height_sp: 18.0,
                letter_spacing_sp: 0.5,
                weight: 500,
            },
        }
    }
}

impl Default for TypographyScale {
    #[inline]
    fn default() -> Self {
        Self::m3e()
    }
}

/// Complete theme configuration bundling design system, mode, colors, shapes,
/// typography, and surface translucency / inset parameters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ThemeConfig {
    pub design: DesignSystem,
    pub mode: ThemeMode,
    pub seed_argb: u32,
    pub colors: ColorScheme,
    pub shapes: ShapeScale,
    pub typography: TypographyScale,
    pub surface_blur_alpha: u8,
    pub group_inset_dp: f32,
}

impl ThemeConfig {
    /// Material 3 Expressive Dark preset using `DEFAULT_SEED_ARGB`.
    pub fn m3e_dark() -> Self {
        Self::with_design_and_mode(DesignSystem::M3Expressive, ThemeMode::Dark, DEFAULT_SEED_ARGB)
    }

    /// Material 3 Expressive Light preset using `DEFAULT_SEED_ARGB`.
    pub fn m3e_light() -> Self {
        Self::with_design_and_mode(DesignSystem::M3Expressive, ThemeMode::Light, DEFAULT_SEED_ARGB)
    }

    /// iOS-style Dark preset.
    pub fn ios_dark() -> Self {
        Self::with_design_and_mode(DesignSystem::IosStyle, ThemeMode::Dark, 0xFF40_9CFF)
    }

    /// iOS-style Light preset.
    pub fn ios_light() -> Self {
        Self::with_design_and_mode(DesignSystem::IosStyle, ThemeMode::Light, 0xFF00_5AB5)
    }

    /// Build a `ThemeConfig` for the requested design system, brightness mode, and seed.
    pub fn with_design_and_mode(design: DesignSystem, mode: ThemeMode, seed: u32) -> Self {
        match (design, mode) {
            (DesignSystem::M3Expressive, ThemeMode::Dark) => Self {
                design,
                mode,
                seed_argb: seed,
                colors: ColorScheme::m3e_dark(seed),
                shapes: ShapeScale::m3e(),
                typography: TypographyScale::m3e(),
                surface_blur_alpha: 240,
                group_inset_dp: 12.0,
            },
            (DesignSystem::M3Expressive, ThemeMode::Light) => Self {
                design,
                mode,
                seed_argb: seed,
                colors: ColorScheme::m3e_light(seed),
                shapes: ShapeScale::m3e(),
                typography: TypographyScale::m3e(),
                surface_blur_alpha: 245,
                group_inset_dp: 12.0,
            },
            (DesignSystem::IosStyle, ThemeMode::Dark) => Self {
                design,
                mode,
                seed_argb: seed,
                colors: ColorScheme::ios_dark(),
                shapes: ShapeScale::ios(),
                typography: TypographyScale::ios(),
                surface_blur_alpha: 204,
                group_inset_dp: 16.0,
            },
            (DesignSystem::IosStyle, ThemeMode::Light) => Self {
                design,
                mode,
                seed_argb: seed,
                colors: ColorScheme::ios_light(),
                shapes: ShapeScale::ios(),
                typography: TypographyScale::ios(),
                surface_blur_alpha: 214,
                group_inset_dp: 16.0,
            },
        }
    }
}

impl Default for ThemeConfig {
    #[inline]
    fn default() -> Self {
        Self::m3e_dark()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn design_system_default_is_m3e() {
        assert_eq!(DesignSystem::default(), DesignSystem::M3Expressive);
    }

    #[test]
    fn shape_scales_match_spec() {
        let m3 = ShapeScale::m3e();
        assert_eq!(
            (m3.extra_small, m3.small, m3.medium, m3.large, m3.extra_large, m3.full, m3.use_squircle),
            (4.0, 8.0, 12.0, 16.0, 28.0, 9999.0, false)
        );
        let ios = ShapeScale::ios();
        assert_eq!(
            (ios.extra_small, ios.small, ios.medium, ios.large, ios.extra_large, ios.full, ios.use_squircle),
            (6.0, 10.0, 14.0, 20.0, 26.0, 9999.0, true)
        );
    }

    #[test]
    fn typography_letter_spacing_matches_androidx_1_6() {
        let typo = TypographyScale::m3e();
        assert_eq!(typo.display_large.letter_spacing_sp, -0.25);
        assert_eq!(typo.title_medium.letter_spacing_sp, 0.15);
        assert_eq!(typo.body_medium.letter_spacing_sp, 0.25);
        assert_eq!(typo.body_large_emphasized.letter_spacing_sp, 0.5);
        assert!(typo.display_large_emphasized.weight > typo.display_large.weight);
        assert!(typo.headline_medium_emphasized.weight > typo.headline_medium.weight);
        assert!(typo.title_medium_emphasized.weight > typo.title_medium.weight);
        assert!(typo.body_large_emphasized.weight > typo.body_large.weight);
    }

    #[test]
    fn wcag_aa_contrast_all_four_presets() {
        let presets = [
            ("m3e_dark", ThemeConfig::m3e_dark()),
            ("m3e_light", ThemeConfig::m3e_light()),
            ("ios_dark", ThemeConfig::ios_dark()),
            ("ios_light", ThemeConfig::ios_light()),
        ];

        for (name, theme) in presets {
            let c = theme.colors;
            let on_surf = c.on_surface.contrast_ratio(c.surface);
            assert!(
                on_surf >= 4.5,
                "{name}: on_surface on surface contrast {on_surf:.2} < 4.5"
            );

            let on_surf_var = c.on_surface_variant.contrast_ratio(c.surface);
            assert!(
                on_surf_var >= 4.5,
                "{name}: on_surface_variant on surface contrast {on_surf_var:.2} < 4.5"
            );

            let pri_on_surf = c.primary.contrast_ratio(c.surface);
            assert!(
                pri_on_surf >= 4.5,
                "{name}: primary on surface contrast {pri_on_surf:.2} < 4.5"
            );

            let on_pri = c.on_primary.contrast_ratio(c.primary);
            assert!(
                on_pri >= 4.5,
                "{name}: on_primary on primary contrast {on_pri:.2} < 4.5"
            );

            let on_pri_cont = c.on_primary_container.contrast_ratio(c.primary_container);
            assert!(
                on_pri_cont >= 4.5,
                "{name}: on_primary_container on primary_container contrast {on_pri_cont:.2} < 4.5"
            );

            let on_err = c.on_error.contrast_ratio(c.error);
            assert!(
                on_err >= 4.5,
                "{name}: on_error on error contrast {on_err:.2} < 4.5"
            );
        }
    }

    #[test]
    fn dynamic_seeds_maintain_wcag_aa_contrast() {
        let seeds = [
            0xFF67_50A4, // Material purple
            0xFF00_6A6A, // Teal
            0xFFB3_261E, // Crimson
            0xFF38_6A20, // Forest green
            0xFFD8_9000, // Amber
            0xFF1A_73E8, // Google blue
        ];
        for seed in seeds {
            for mode in [ThemeMode::Dark, ThemeMode::Light] {
                let theme = ThemeConfig::with_design_and_mode(DesignSystem::M3Expressive, mode, seed);
                let c = theme.colors;
                assert!(
                    c.on_surface.contrast_ratio(c.surface) >= 4.5,
                    "seed {seed:#010X} {mode:?}: on_surface/surface failed"
                );
                assert!(
                    c.primary.contrast_ratio(c.surface) >= 4.5,
                    "seed {seed:#010X} {mode:?}: primary/surface failed"
                );
                assert!(
                    c.on_primary.contrast_ratio(c.primary) >= 4.5,
                    "seed {seed:#010X} {mode:?}: on_primary/primary failed"
                );
            }
        }
    }
}
