// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic Material 3 Expressive (M3E 1.5/1.6) + iOS-switchable UI
//! component builders emitting [`DrawCmd`] display lists and exact hit [`RectF`]s.
//!
//! Shared across `pulih` (Recovery Vulkan/GLES/CPU), Yasvara Android OS native
//! surfaces, and host `m3e-preview` with zero external crate dependencies.

use std::f32::consts::FRAC_PI_2;

use crate::color::Color;
use crate::motion::{MotionScheme, SpringAnim};
use crate::shapes::{morph_polygons, RoundedPoly};
use crate::theme::{DesignSystem, ThemeConfig};

/// M3E `ButtonGroup` pressed-item expansion ratio (`+15%` of base slot width).
pub const M3E_BUTTON_GROUP_EXPANDED_RATIO: f32 = 0.15;

/// M3E `SplitButton` inner gap between leading action and trailing chevron (dp).
pub const M3E_SPLIT_BUTTON_GAP_DP: f32 = 2.0;

/// M3E `SegmentedListItem` outer corner radius (dp).
pub const M3E_LIST_OUTER_RADIUS_DP: f32 = 20.0;

/// M3E `SegmentedListItem` inner corner radius (dp).
pub const M3E_LIST_INNER_RADIUS_DP: f32 = 4.0;

/// M3E `SegmentedListItem` vertical gap between adjacent cards (dp).
pub const M3E_LIST_ITEM_GAP_DP: f32 = 2.0;

/// iOS grouped inset list outer corner radius (dp).
pub const IOS_LIST_OUTER_RADIUS_DP: f32 = 12.0;

/// iOS `UISwitch` active green (`#34C759`).
pub const IOS_SWITCH_GREEN: Color = Color::from_argb(0xFF34_C759);

/// Axis-aligned 2D layout rectangle in logical dp/px coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RectF {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl RectF {
    /// Creates a new rectangle from top-left `(x, y)` and dimensions `(w, h)`.
    #[inline]
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    /// Right edge (`x + w`).
    #[inline]
    pub fn right(&self) -> f32 {
        self.x + self.w
    }

    /// Bottom edge (`y + h`).
    #[inline]
    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }

    /// Horizontal center (`x + w * 0.5`).
    #[inline]
    pub fn center_x(&self) -> f32 {
        self.x + self.w * 0.5
    }

    /// Vertical center (`y + h * 0.5`).
    #[inline]
    pub fn center_y(&self) -> f32 {
        self.y + self.h * 0.5
    }

    /// Returns `true` if point `(x, y)` lies inside (or on the boundary of) this rectangle.
    #[inline]
    pub fn contains(&self, x: f32, y: f32) -> bool {
        self.w > 0.0
            && self.h > 0.0
            && x >= self.x
            && x <= self.x + self.w
            && y >= self.y
            && y <= self.y + self.h
    }

    /// Returns a new rectangle inset by `dx` horizontally and `dy` vertically on both sides.
    /// Negative values expand the rectangle; collapsing dimensions clamp cleanly at `0.0`.
    #[inline]
    pub fn inset(&self, dx: f32, dy: f32) -> Self {
        let w = (self.w - 2.0 * dx).max(0.0);
        let h = (self.h - 2.0 * dy).max(0.0);
        let x = if w > 0.0 {
            self.x + dx
        } else {
            self.x + self.w * 0.5
        };
        let y = if h > 0.0 {
            self.y + dy
        } else {
            self.y + self.h * 0.5
        };
        Self { x, y, w, h }
    }

    /// Returns `true` if the interiors of `self` and `other` intersect with positive area.
    /// Rectangles that merely touch along an edge do not overlap.
    #[inline]
    pub fn overlaps(&self, other: &RectF) -> bool {
        if self.w <= 0.0 || self.h <= 0.0 || other.w <= 0.0 || other.h <= 0.0 {
            return false;
        }
        self.x < other.x + other.w
            && self.x + self.w > other.x
            && self.y < other.y + other.h
            && self.y + self.h > other.y
    }
}

/// Horizontal text alignment for [`DrawCmd::DrawText`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TextAlign {
    #[default]
    Left,
    Center,
    Right,
}

/// Backend-agnostic 2D display command executed identically by `pulih` Recovery,
/// Yasvara Android native surfaces, and host `m3e-preview`.
#[derive(Clone, Debug, PartialEq)]
pub enum DrawCmd {
    /// Filled rounded rectangle with per-corner radii `[top_left, top_right, bottom_right, bottom_left]`.
    FillRoundedRect {
        rect: RectF,
        radii: [f32; 4],
        color: Color,
        squircle: bool,
    },
    /// Stroked rounded rectangle outline with per-corner radii `[tl, tr, br, bl]`.
    StrokeRoundedRect {
        rect: RectF,
        radii: [f32; 4],
        stroke_w: f32,
        color: Color,
        squircle: bool,
    },
    /// Filled M3E [`RoundedPoly`] centered at `(cx, cy)` scaled to `radius` and rotated by `rotation_rad`.
    FillPolygon {
        poly: RoundedPoly,
        cx: f32,
        cy: f32,
        radius: f32,
        rotation_rad: f32,
        color: Color,
    },
    /// Named vector/symbolic icon drawn inside `rect`.
    DrawIcon {
        name: &'static str,
        rect: RectF,
        color: Color,
    },
    /// Text glyph run anchored at `(x, y)` (vertical center baseline) with OpenType weight (`100..=900`).
    DrawText {
        text: String,
        x: f32,
        y: f32,
        size_px: f32,
        weight: u16,
        color: Color,
        align: TextAlign,
    },
    /// M3E sinusoidal wavy progress track (when `amplitude == 0.0`, renders as a flat track).
    DrawWavyTrack {
        rect: RectF,
        progress: f32,
        phase: f32,
        amplitude: f32,
        wavelength: f32,
        active: Color,
        track: Color,
    },
    /// Soft elevation drop shadow beneath a subsequent rounded container.
    PushShadow {
        rect: RectF,
        radius: f32,
        elevation_dp: f32,
        alpha: u8,
    },
}

/// Returns the active [`MotionScheme`] matching `theme.design`.
#[inline]
pub const fn motion_scheme_for_theme(theme: &ThemeConfig) -> MotionScheme {
    match theme.design {
        DesignSystem::M3Expressive => MotionScheme::expressive(),
        DesignSystem::IosStyle => MotionScheme::ios(),
    }
}

/// Creates a component-tuned [`SpringAnim`] using the theme's [`MotionScheme`].
///
/// - `spatial = true`: fast spatial spring for size, position, and corner morphs.
/// - `spatial = false`: fast effects spring for opacity/color transitions.
#[inline]
pub const fn component_spring(theme: &ThemeConfig, initial: f32, spatial: bool) -> SpringAnim {
    let scheme = motion_scheme_for_theme(theme);
    let spec = if spatial {
        scheme.fast_spatial
    } else {
        scheme.fast_effects
    };
    SpringAnim::new(initial, spec)
}

#[inline]
fn lerp(a: f32, b: f32, t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    a + (b - a) * t
}

#[inline]
fn effective_progress(active: bool, progress: f32) -> f32 {
    if progress > 0.0 {
        progress.clamp(0.0, 1.0)
    } else if active {
        1.0
    } else {
        0.0
    }
}

#[inline]
fn scale_alpha(color: Color, factor: f32) -> Color {
    let a = ((color.a as f32) * factor.clamp(0.0, 1.0)).round() as u8;
    color.with_alpha(a)
}

// ============================================================================
// 1. Button (M3E 1.5/1.6 5-size scale & pressed corner morph vs iOS squircle)
// ============================================================================

/// Material 3 Expressive 5-step button size scale.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ButtonSize {
    /// 32 dp container height.
    ExtraSmall,
    /// 40 dp container height (default).
    #[default]
    Small,
    /// 56 dp container height.
    Medium,
    /// 96 dp container height.
    Large,
    /// 136 dp container height.
    ExtraLarge,
}

impl ButtonSize {
    /// Standard M3E container height in dp.
    #[inline]
    pub const fn height_dp(self) -> f32 {
        match self {
            Self::ExtraSmall => 32.0,
            Self::Small => 40.0,
            Self::Medium => 56.0,
            Self::Large => 96.0,
            Self::ExtraLarge => 136.0,
        }
    }

    /// Recommended horizontal content padding in dp.
    #[inline]
    pub const fn horizontal_padding_dp(self) -> f32 {
        match self {
            Self::ExtraSmall => 12.0,
            Self::Small => 16.0,
            Self::Medium => 24.0,
            Self::Large => 48.0,
            Self::ExtraLarge => 64.0,
        }
    }

    /// Label font size in dp/px.
    #[inline]
    pub const fn font_size_dp(self) -> f32 {
        match self {
            Self::ExtraSmall => 14.0,
            Self::Small => 14.0,
            Self::Medium => 16.0,
            Self::Large => 24.0,
            Self::ExtraLarge => 32.0,
        }
    }

    /// Leading icon square size in dp.
    #[inline]
    pub const fn icon_size_dp(self) -> f32 {
        match self {
            Self::ExtraSmall => 18.0,
            Self::Small => 20.0,
            Self::Medium => 24.0,
            Self::Large => 32.0,
            Self::ExtraLarge => 40.0,
        }
    }

    /// Gap between icon and label in dp.
    #[inline]
    pub const fn icon_gap_dp(self) -> f32 {
        match self {
            Self::ExtraSmall => 6.0,
            Self::Small => 8.0,
            Self::Medium => 8.0,
            Self::Large => 12.0,
            Self::ExtraLarge => 16.0,
        }
    }
}

/// Semantic button emphasis variant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ButtonVariant {
    #[default]
    Filled,
    Tonal,
    Outlined,
    Elevated,
    Danger,
}

/// Configuration for [`emit_button`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ButtonSpec<'a> {
    pub label: &'a str,
    pub icon: Option<&'static str>,
    pub size: ButtonSize,
    pub variant: ButtonVariant,
    pub enabled: bool,
    pub pressed: bool,
    /// Optional spring-driven press progress in `0.0..=1.0`.
    /// When `0.0` and `pressed == true`, defaults to `1.0`.
    pub press_progress: f32,
}

impl<'a> ButtonSpec<'a> {
    /// Creates an enabled, unpressed button spec with sensible defaults.
    pub const fn new(label: &'a str, size: ButtonSize, variant: ButtonVariant) -> Self {
        Self {
            label,
            icon: None,
            size,
            variant,
            enabled: true,
            pressed: false,
            press_progress: 0.0,
        }
    }
}

fn button_palette(variant: ButtonVariant, enabled: bool, theme: &ThemeConfig) -> (Option<Color>, Color, Option<Color>) {
    let c = theme.colors;
    if !enabled {
        let bg = match variant {
            ButtonVariant::Outlined => None,
            _ => Some(c.on_surface.with_alpha(31)), // ~12%
        };
        let border = if matches!(variant, ButtonVariant::Outlined) {
            Some(c.on_surface.with_alpha(31))
        } else {
            None
        };
        return (bg, c.on_surface.with_alpha(97), border); // ~38%
    }

    match variant {
        ButtonVariant::Filled => (Some(c.primary), c.on_primary, None),
        ButtonVariant::Tonal => (Some(c.secondary_container), c.on_secondary_container, None),
        ButtonVariant::Outlined => (None, c.primary, Some(c.outline)),
        ButtonVariant::Elevated => (Some(c.surface_container_low), c.primary, None),
        ButtonVariant::Danger => (Some(c.error), c.on_error, None),
    }
}

/// Emits a single M3E or iOS button inside `bounds`, returning `(cmds, hit_rect)`.
///
/// - **M3E**: Full pill (`h / 2`) morphs smoothly to Small (`8dp`) corner radius on press.
/// - **iOS**: Continuous squircle (`squircle: true`) with uniform scale-down and alpha dim on press.
pub fn emit_button(
    bounds: RectF,
    spec: &ButtonSpec<'_>,
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, RectF) {
    let mut cmds = Vec::with_capacity(6);
    let h = if bounds.h > 0.0 {
        bounds.h
    } else {
        spec.size.height_dp()
    };
    let hit_rect = RectF::new(bounds.x, bounds.y, bounds.w.max(h), h);
    let press_t = if spec.enabled {
        effective_progress(spec.pressed, spec.press_progress)
    } else {
        0.0
    };

    let (bg_opt, fg_base, border_opt) = button_palette(spec.variant, spec.enabled, theme);
    let is_ios = matches!(theme.design, DesignSystem::IosStyle);

    let (draw_rect, radius, squircle, fg_color, bg_alpha_scale) = if is_ios {
        // iOS: smooth squircle scale (down to 97%) + opacity dim (down to 75%) on press.
        let shrink_x = hit_rect.w * 0.015 * press_t;
        let shrink_y = hit_rect.h * 0.015 * press_t;
        let r_rect = hit_rect.inset(shrink_x, shrink_y);
        let r = (r_rect.h * 0.28).clamp(theme.shapes.small, theme.shapes.large);
        let alpha_scale = 1.0 - 0.25 * press_t;
        (r_rect, r, true, scale_alpha(fg_base, alpha_scale), alpha_scale)
    } else {
        // M3E: Full pill -> Small (8dp) corner morph on press.
        let full_r = hit_rect.h * 0.5;
        let pressed_r = theme.shapes.small.min(full_r);
        let r = lerp(full_r, pressed_r, press_t);
        (hit_rect, r, false, fg_base, 1.0)
    };

    if matches!(spec.variant, ButtonVariant::Elevated) && spec.enabled {
        let elev = if is_ios {
            lerp(3.0, 1.0, press_t)
        } else {
            lerp(2.0, 1.0, press_t)
        };
        cmds.push(DrawCmd::PushShadow {
            rect: draw_rect,
            radius,
            elevation_dp: elev,
            alpha: if is_ios { 44 } else { 36 },
        });
    }

    let radii = [radius; 4];

    if let Some(bg) = bg_opt {
        cmds.push(DrawCmd::FillRoundedRect {
            rect: draw_rect,
            radii,
            color: scale_alpha(bg, bg_alpha_scale),
            squircle,
        });
    }

    // M3E state layer overlay on press.
    if !is_ios && press_t > 0.0 {
        cmds.push(DrawCmd::FillRoundedRect {
            rect: draw_rect,
            radii,
            color: fg_base.with_alpha((26.0 * press_t).round() as u8),
            squircle: false,
        });
    }

    if let Some(border) = border_opt {
        cmds.push(DrawCmd::StrokeRoundedRect {
            rect: draw_rect,
            radii,
            stroke_w: 1.0,
            color: scale_alpha(border, bg_alpha_scale),
            squircle,
        });
    }

    emit_button_content(
        &mut cmds,
        draw_rect,
        spec.label,
        spec.icon,
        spec.size,
        fg_color,
        theme,
    );

    (cmds, hit_rect)
}

fn emit_button_content(
    cmds: &mut Vec<DrawCmd>,
    rect: RectF,
    label: &str,
    icon: Option<&'static str>,
    size: ButtonSize,
    fg: Color,
    theme: &ThemeConfig,
) {
    let font_size = size.font_size_dp();
    let weight = theme.typography.label_large.weight;
    let icon_sz = size.icon_size_dp().min(rect.h * 0.6);

    match (icon, !label.is_empty()) {
        (Some(name), true) => {
            let gap = size.icon_gap_dp();
            let est_text_w = (label.chars().count() as f32) * font_size * 0.52;
            let total_w = (icon_sz + gap + est_text_w).min(rect.w - 8.0).max(icon_sz);
            let start_x = rect.center_x() - total_w * 0.5;
            let icon_rect = RectF::new(start_x, rect.center_y() - icon_sz * 0.5, icon_sz, icon_sz);
            cmds.push(DrawCmd::DrawIcon {
                name,
                rect: icon_rect,
                color: fg,
            });
            cmds.push(DrawCmd::DrawText {
                text: label.to_string(),
                x: icon_rect.right() + gap,
                y: rect.center_y(),
                size_px: font_size,
                weight,
                color: fg,
                align: TextAlign::Left,
            });
        }
        (Some(name), false) => {
            let icon_rect = RectF::new(
                rect.center_x() - icon_sz * 0.5,
                rect.center_y() - icon_sz * 0.5,
                icon_sz,
                icon_sz,
            );
            cmds.push(DrawCmd::DrawIcon {
                name,
                rect: icon_rect,
                color: fg,
            });
        }
        (None, true) => {
            cmds.push(DrawCmd::DrawText {
                text: label.to_string(),
                x: rect.center_x(),
                y: rect.center_y(),
                size_px: font_size,
                weight,
                color: fg,
                align: TextAlign::Center,
            });
        }
        (None, false) => {}
    }
}

// ============================================================================
// 2. ButtonGroup (M3E ExpandedRatio = 0.15 vs iOS Segmented Pill Bar)
// ============================================================================

/// Single item inside [`emit_button_group`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ButtonGroupItem<'a> {
    pub label: &'a str,
    pub icon: Option<&'static str>,
    pub selected: bool,
    pub pressed: bool,
    /// Optional spring-driven press progress in `0.0..=1.0`.
    pub press_progress: f32,
}

impl<'a> ButtonGroupItem<'a> {
    pub const fn new(label: &'a str, selected: bool) -> Self {
        Self {
            label,
            icon: None,
            selected,
            pressed: false,
            press_progress: 0.0,
        }
    }
}

/// Emits an M3E `ButtonGroup` (with `ExpandedRatio = 0.15` proportional expansion
/// on press) or an iOS segmented pill bar (`UISegmentedControl`).
///
/// Guarantees strictly non-overlapping item hit [`RectF`]s summing cleanly within `bounds`.
pub fn emit_button_group(
    bounds: RectF,
    items: &[ButtonGroupItem<'_>],
    size: ButtonSize,
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, Vec<RectF>) {
    let n = items.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }

    let h = if bounds.h > 0.0 {
        bounds.h
    } else {
        size.height_dp()
    };
    let rect = RectF::new(bounds.x, bounds.y, bounds.w, h);
    let mut cmds = Vec::with_capacity(n * 3 + 2);
    let mut hits = Vec::with_capacity(n);

    if matches!(theme.design, DesignSystem::IosStyle) {
        // iOS Segmented Control pill bar: outer squircle track + elevated white/surface selected pill.
        let track_r = theme.shapes.small.min(h * 0.5);
        cmds.push(DrawCmd::FillRoundedRect {
            rect,
            radii: [track_r; 4],
            color: theme.colors.surface_container_highest,
            squircle: true,
        });

        let inner = rect.inset(2.0, 2.0);
        let seg_w = inner.w / n as f32;
        let pill_r = (track_r - 2.0).max(4.0);

        for (i, item) in items.iter().enumerate() {
            let x = inner.x + seg_w * i as f32;
            let seg_rect = RectF::new(x, inner.y, seg_w, inner.h);
            hits.push(seg_rect);

            let press_t = effective_progress(item.pressed, item.press_progress);

            if item.selected {
                cmds.push(DrawCmd::PushShadow {
                    rect: seg_rect,
                    radius: pill_r,
                    elevation_dp: 2.0,
                    alpha: 38,
                });
                cmds.push(DrawCmd::FillRoundedRect {
                    rect: seg_rect,
                    radii: [pill_r; 4],
                    color: theme.colors.surface_bright,
                    squircle: true,
                });
            } else if i + 1 < n && !items[i + 1].selected {
                // Hairline divider between unselected segments.
                let div = RectF::new(seg_rect.right() - 0.5, inner.y + inner.h * 0.22, 1.0, inner.h * 0.56);
                cmds.push(DrawCmd::FillRoundedRect {
                    rect: div,
                    radii: [0.5; 4],
                    color: theme.colors.outline_variant,
                    squircle: false,
                });
            }

            let fg = if item.selected {
                theme.colors.on_surface
            } else {
                scale_alpha(theme.colors.on_surface_variant, 1.0 - 0.25 * press_t)
            };
            emit_button_content(&mut cmds, seg_rect, item.label, item.icon, size, fg, theme);
        }

        return (cmds, hits);
    }

    // Material 3 Expressive ButtonGroup:
    // Pressed button expands by M3E_BUTTON_GROUP_EXPANDED_RATIO (15%) of base width;
    // neighbors shrink proportionally so total width stays invariant and overlap is zero.
    let gap = 2.0;
    let total_gap = gap * (n.saturating_sub(1) as f32);
    let usable_w = (rect.w - total_gap).max(0.0);
    let base_w = usable_w / n as f32;

    let mut deltas = vec![0.0f32; n];
    if n > 1 {
        let mut active_indices = Vec::new();
        for (i, item) in items.iter().enumerate() {
            let t = effective_progress(item.pressed, item.press_progress);
            if t > 0.0 {
                active_indices.push((i, t));
            }
        }
        let active_count = active_indices.len();
        if active_count > 0 && active_count < n {
            let inactive_count = (n - active_count) as f32;
            let mut total_expansion = 0.0f32;
            for &(idx, t) in &active_indices {
                let exp = base_w * M3E_BUTTON_GROUP_EXPANDED_RATIO * t;
                deltas[idx] += exp;
                total_expansion += exp;
            }
            // Cap total expansion so neighbors never collapse below 40% of base width.
            let max_shrink_total = base_w * 0.6 * inactive_count;
            let scale = if total_expansion > max_shrink_total && total_expansion > 0.0 {
                max_shrink_total / total_expansion
            } else {
                1.0
            };
            let per_neighbor_shrink = (total_expansion * scale) / inactive_count;
            for (i, d) in deltas.iter_mut().enumerate() {
                if *d > 0.0 {
                    *d *= scale;
                } else {
                    *d = -per_neighbor_shrink;
                }
                let _ = i;
            }
        }
    }

    let full_r = h * 0.5;
    let inner_r = theme.shapes.small.min(full_r);
    let mut cursor_x = rect.x;

    for (i, item) in items.iter().enumerate() {
        let w = (base_w + deltas[i]).max(0.0);
        let seg_rect = RectF::new(cursor_x, rect.y, w, h);
        cursor_x += w + gap;
        hits.push(seg_rect);

        let press_t = effective_progress(item.pressed, item.press_progress);
        let radii = if n == 1 || item.selected {
            let r = lerp(full_r, inner_r, press_t);
            [r; 4]
        } else if i == 0 {
            let outer = lerp(full_r, inner_r, press_t);
            [outer, inner_r, inner_r, outer]
        } else if i + 1 == n {
            let outer = lerp(full_r, inner_r, press_t);
            [inner_r, outer, outer, inner_r]
        } else {
            [inner_r; 4]
        };

        let (bg, fg) = if item.selected {
            (theme.colors.primary, theme.colors.on_primary)
        } else {
            (theme.colors.secondary_container, theme.colors.on_secondary_container)
        };

        cmds.push(DrawCmd::FillRoundedRect {
            rect: seg_rect,
            radii,
            color: bg,
            squircle: false,
        });

        if press_t > 0.0 {
            cmds.push(DrawCmd::FillRoundedRect {
                rect: seg_rect,
                radii,
                color: fg.with_alpha((26.0 * press_t).round() as u8),
                squircle: false,
            });
        }

        emit_button_content(&mut cmds, seg_rect, item.label, item.icon, size, fg, theme);
    }

    (cmds, hits)
}

// ============================================================================
// 3. SplitButton (Leading action + trailing chevron with 2dp inner gap & morph)
// ============================================================================

/// Configuration for [`emit_split_button`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitButtonSpec<'a> {
    pub label: &'a str,
    pub leading_icon: Option<&'static str>,
    pub size: ButtonSize,
    pub variant: ButtonVariant,
    pub enabled: bool,
    pub leading_pressed: bool,
    pub leading_press_progress: f32,
    pub trailing_pressed: bool,
    pub trailing_press_progress: f32,
    /// When `true`, the trailing menu is open (chevron flips up & trailing morphs to full circle).
    pub expanded: bool,
}

impl<'a> SplitButtonSpec<'a> {
    pub const fn new(label: &'a str, size: ButtonSize, variant: ButtonVariant) -> Self {
        Self {
            label,
            leading_icon: None,
            size,
            variant,
            enabled: true,
            leading_pressed: false,
            leading_press_progress: 0.0,
            trailing_pressed: false,
            trailing_press_progress: 0.0,
            expanded: false,
        }
    }
}

/// Emits a split button (leading action + trailing chevron) separated by a `2dp`
/// inner gap (`M3E_SPLIT_BUTTON_GAP_DP`), returning `(cmds, [leading_hit, trailing_hit])`.
pub fn emit_split_button(
    bounds: RectF,
    spec: &SplitButtonSpec<'_>,
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, [RectF; 2]) {
    let mut cmds = Vec::with_capacity(10);
    let h = if bounds.h > 0.0 {
        bounds.h
    } else {
        spec.size.height_dp()
    };
    let gap = M3E_SPLIT_BUTTON_GAP_DP;
    let total_w = bounds.w.max(h * 2.0 + gap);
    let trailing_w = (h * 1.1).clamp(36.0, (total_w - gap) * 0.4);
    let leading_w = (total_w - gap - trailing_w).max(1.0);

    let leading_rect = RectF::new(bounds.x, bounds.y, leading_w, h);
    let trailing_rect = RectF::new(bounds.x + leading_w + gap, bounds.y, trailing_w, h);

    let lead_t = if spec.enabled {
        effective_progress(spec.leading_pressed, spec.leading_press_progress)
    } else {
        0.0
    };
    let trail_t = if spec.enabled {
        effective_progress(spec.trailing_pressed, spec.trailing_press_progress)
    } else {
        0.0
    };

    let (bg_opt, fg_base, border_opt) = button_palette(spec.variant, spec.enabled, theme);
    let is_ios = matches!(theme.design, DesignSystem::IosStyle);

    let full_r = h * 0.5;
    let (lead_radii, trail_radii, squircle) = if is_ios {
        let outer = (h * 0.28).clamp(theme.shapes.small, theme.shapes.large);
        let inner = 4.0;
        ([outer, inner, inner, outer], [inner, outer, outer, inner], true)
    } else {
        // M3E inner corner morph: tight 4dp resting -> 8dp pressed;
        // trailing morphs into a full pill/circle when expanded.
        let lead_outer = lerp(full_r, theme.shapes.small.min(full_r), lead_t);
        let lead_inner = lerp(theme.shapes.extra_small, theme.shapes.small, lead_t);

        let trail_outer = lerp(full_r, theme.shapes.small.min(full_r), trail_t);
        let trail_inner = if spec.expanded {
            full_r
        } else {
            lerp(theme.shapes.extra_small, theme.shapes.small, trail_t)
        };
        (
            [lead_outer, lead_inner, lead_inner, lead_outer],
            [trail_inner, trail_outer, trail_outer, trail_inner],
            false,
        )
    };

    // Draw both segments.
    for (seg_rect, radii, press_t) in [
        (leading_rect, lead_radii, lead_t),
        (trailing_rect, trail_radii, trail_t),
    ] {
        let alpha_scale = if is_ios { 1.0 - 0.25 * press_t } else { 1.0 };
        let draw_rect = if is_ios && press_t > 0.0 {
            seg_rect.inset(seg_rect.w * 0.012 * press_t, seg_rect.h * 0.012 * press_t)
        } else {
            seg_rect
        };

        if matches!(spec.variant, ButtonVariant::Elevated) && spec.enabled {
            cmds.push(DrawCmd::PushShadow {
                rect: draw_rect,
                radius: radii[0].max(radii[1]),
                elevation_dp: lerp(2.0, 1.0, press_t),
                alpha: 36,
            });
        }
        if let Some(bg) = bg_opt {
            cmds.push(DrawCmd::FillRoundedRect {
                rect: draw_rect,
                radii,
                color: scale_alpha(bg, alpha_scale),
                squircle,
            });
        }
        if !is_ios && press_t > 0.0 {
            cmds.push(DrawCmd::FillRoundedRect {
                rect: draw_rect,
                radii,
                color: fg_base.with_alpha((26.0 * press_t).round() as u8),
                squircle: false,
            });
        }
        if let Some(border) = border_opt {
            cmds.push(DrawCmd::StrokeRoundedRect {
                rect: draw_rect,
                radii,
                stroke_w: 1.0,
                color: scale_alpha(border, alpha_scale),
                squircle,
            });
        }
    }

    let lead_fg = if is_ios {
        scale_alpha(fg_base, 1.0 - 0.25 * lead_t)
    } else {
        fg_base
    };
    let trail_fg = if is_ios {
        scale_alpha(fg_base, 1.0 - 0.25 * trail_t)
    } else {
        fg_base
    };

    emit_button_content(
        &mut cmds,
        leading_rect,
        spec.label,
        spec.leading_icon,
        spec.size,
        lead_fg,
        theme,
    );

    let chevron_sz = spec.size.icon_size_dp().min(h * 0.55);
    let chevron_rect = RectF::new(
        trailing_rect.center_x() - chevron_sz * 0.5,
        trailing_rect.center_y() - chevron_sz * 0.5,
        chevron_sz,
        chevron_sz,
    );
    cmds.push(DrawCmd::DrawIcon {
        name: if spec.expanded {
            "chevron_up"
        } else {
            "chevron_down"
        },
        rect: chevron_rect,
        color: trail_fg,
    });

    (cmds, [leading_rect, trailing_rect])
}

// ============================================================================
// 4. Switch (M3E 52x32dp thumb 16->24->28dp + checkmark vs iOS 51x31dp #34C759)
// ============================================================================

/// Configuration for [`emit_switch`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SwitchSpec {
    pub checked: bool,
    /// Optional spring-driven checked progress in `0.0..=1.0`.
    pub checked_progress: f32,
    pub pressed: bool,
    /// Optional spring-driven press progress in `0.0..=1.0`.
    pub press_progress: f32,
    pub enabled: bool,
    pub show_icons: bool,
}

impl SwitchSpec {
    pub const fn new(checked: bool) -> Self {
        Self {
            checked,
            checked_progress: 0.0,
            pressed: false,
            press_progress: 0.0,
            enabled: true,
            show_icons: true,
        }
    }
}

/// Emits an M3E Switch (`52x32dp`, thumb expands `16dp -> 24dp -> 28dp` on check/press
/// with checkmark icon) or an iOS `UISwitch` (`51x31dp`, `#34C759` green, crisp white thumb).
pub fn emit_switch(
    bounds: RectF,
    spec: &SwitchSpec,
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, RectF) {
    let mut cmds = Vec::with_capacity(6);
    let check_t = effective_progress(spec.checked, spec.checked_progress);
    let press_t = if spec.enabled {
        effective_progress(spec.pressed, spec.press_progress)
    } else {
        0.0
    };
    let alpha_mul = if spec.enabled { 1.0 } else { 0.38 };

    if matches!(theme.design, DesignSystem::IosStyle) {
        // iOS UISwitch: 51x31dp track, #34C759 green when checked, crisp white 27dp thumb.
        let track_w = 51.0;
        let track_h = 31.0;
        let track = RectF::new(
            bounds.center_x() - track_w * 0.5,
            bounds.center_y() - track_h * 0.5,
            track_w,
            track_h,
        );
        let track_r = track_h * 0.5;
        let off_track = theme.colors.surface_container_highest;
        let track_color = scale_alpha(off_track.lerp(IOS_SWITCH_GREEN, check_t), alpha_mul);

        cmds.push(DrawCmd::FillRoundedRect {
            rect: track,
            radii: [track_r; 4],
            color: track_color,
            squircle: false,
        });

        let thumb_h = 27.0;
        let thumb_w = lerp(27.0, 33.0, press_t); // iOS thumb elongates on press
        let pad = 2.0;
        let travel = track_w - 2.0 * pad - thumb_w;
        let thumb_x = track.x + pad + travel * check_t;
        let thumb_rect = RectF::new(thumb_x, track.y + pad, thumb_w, thumb_h);
        let thumb_r = thumb_h * 0.5;

        cmds.push(DrawCmd::PushShadow {
            rect: thumb_rect,
            radius: thumb_r,
            elevation_dp: 2.0,
            alpha: 48,
        });
        cmds.push(DrawCmd::FillRoundedRect {
            rect: thumb_rect,
            radii: [thumb_r; 4],
            color: scale_alpha(Color::WHITE, alpha_mul),
            squircle: false,
        });

        let hit = RectF::new(
            track.x.min(bounds.x),
            track.y.min(bounds.y),
            track.w.max(bounds.w),
            track.h.max(bounds.h),
        );
        return (cmds, hit);
    }

    // Material 3 Expressive Switch: 52x32dp track, thumb 16dp -> 24dp -> 28dp + checkmark.
    let track_w = 52.0;
    let track_h = 32.0;
    let track = RectF::new(
        bounds.center_x() - track_w * 0.5,
        bounds.center_y() - track_h * 0.5,
        track_w,
        track_h,
    );
    let track_r = track_h * 0.5;
    let track_fill = scale_alpha(
        theme
            .colors
            .surface_container_highest
            .lerp(theme.colors.primary, check_t),
        alpha_mul,
    );
    cmds.push(DrawCmd::FillRoundedRect {
        rect: track,
        radii: [track_r; 4],
        color: track_fill,
        squircle: false,
    });

    if check_t < 0.99 {
        let outline_alpha = (1.0 - check_t) * alpha_mul;
        cmds.push(DrawCmd::StrokeRoundedRect {
            rect: track,
            radii: [track_r; 4],
            stroke_w: 2.0,
            color: scale_alpha(theme.colors.outline, outline_alpha),
            squircle: false,
        });
    }

    // Thumb diameter: 16dp unchecked -> 24dp checked -> 28dp pressed.
    let base_thumb = lerp(16.0, 24.0, check_t);
    let thumb_d = lerp(base_thumb, 28.0, press_t);
    let thumb_cx = lerp(track.x + 16.0, track.x + 36.0, check_t);
    let thumb_cy = track.center_y();
    let thumb_rect = RectF::new(
        thumb_cx - thumb_d * 0.5,
        thumb_cy - thumb_d * 0.5,
        thumb_d,
        thumb_d,
    );
    let thumb_color = scale_alpha(
        theme.colors.outline.lerp(theme.colors.on_primary, check_t),
        alpha_mul,
    );

    cmds.push(DrawCmd::FillRoundedRect {
        rect: thumb_rect,
        radii: [thumb_d * 0.5; 4],
        color: thumb_color,
        squircle: false,
    });

    if spec.show_icons && check_t >= 0.5 {
        let icon_sz = 16.0;
        let icon_rect = RectF::new(
            thumb_cx - icon_sz * 0.5,
            thumb_cy - icon_sz * 0.5,
            icon_sz,
            icon_sz,
        );
        cmds.push(DrawCmd::DrawIcon {
            name: "check",
            rect: icon_rect,
            color: scale_alpha(theme.colors.primary, alpha_mul),
        });
    }

    let hit = RectF::new(
        track.x.min(bounds.x),
        track.y.min(bounds.y),
        track.w.max(bounds.w),
        track.h.max(bounds.h),
    );
    (cmds, hit)
}

// ============================================================================
// 5. Slider (M3E 16dp thick track, 4x44dp handle, 6dp gap, stop dot vs iOS 4dp)
// ============================================================================

/// Configuration for [`emit_slider`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SliderSpec {
    /// Normalized slider value in `0.0..=1.0`.
    pub value: f32,
    pub pressed: bool,
    pub press_progress: f32,
    pub enabled: bool,
    /// Number of discrete steps (`0` = continuous).
    pub steps: u32,
}

impl SliderSpec {
    pub const fn new(value: f32) -> Self {
        Self {
            value,
            pressed: false,
            press_progress: 0.0,
            enabled: true,
            steps: 0,
        }
    }
}

/// Emits an M3E expressive slider (`16dp` thick track, `4x44dp` vertical handle,
/// `6dp` active/inactive gap, trailing stop dot) or an iOS slim `4dp` track + circular thumb.
pub fn emit_slider(
    bounds: RectF,
    spec: &SliderSpec,
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, RectF) {
    let mut cmds = Vec::with_capacity(8);
    let val = spec.value.clamp(0.0, 1.0);
    let press_t = if spec.enabled {
        effective_progress(spec.pressed, spec.press_progress)
    } else {
        0.0
    };
    let alpha_mul = if spec.enabled { 1.0 } else { 0.38 };
    let cy = bounds.center_y();

    if matches!(theme.design, DesignSystem::IosStyle) {
        // iOS UISlider: slim 4dp track + 28dp circular crisp white thumb with shadow.
        let thumb_d = 28.0;
        let track_h = 4.0;
        let track_r = track_h * 0.5;
        let usable_x = bounds.x + thumb_d * 0.5;
        let usable_w = (bounds.w - thumb_d).max(1.0);
        let thumb_cx = usable_x + usable_w * val;

        let full_track = RectF::new(usable_x, cy - track_h * 0.5, usable_w, track_h);
        cmds.push(DrawCmd::FillRoundedRect {
            rect: full_track,
            radii: [track_r; 4],
            color: scale_alpha(theme.colors.surface_container_highest, alpha_mul),
            squircle: false,
        });

        let active_w = (thumb_cx - usable_x).max(0.0);
        if active_w > 0.0 {
            cmds.push(DrawCmd::FillRoundedRect {
                rect: RectF::new(usable_x, cy - track_h * 0.5, active_w, track_h),
                radii: [track_r; 4],
                color: scale_alpha(theme.colors.primary, alpha_mul),
                squircle: false,
            });
        }

        let thumb_rect = RectF::new(
            thumb_cx - thumb_d * 0.5,
            cy - thumb_d * 0.5,
            thumb_d,
            thumb_d,
        );
        cmds.push(DrawCmd::PushShadow {
            rect: thumb_rect,
            radius: thumb_d * 0.5,
            elevation_dp: 3.0,
            alpha: 54,
        });
        cmds.push(DrawCmd::FillRoundedRect {
            rect: thumb_rect,
            radii: [thumb_d * 0.5; 4],
            color: scale_alpha(Color::WHITE, alpha_mul),
            squircle: false,
        });

        let hit = RectF::new(bounds.x, cy - 22.0, bounds.w, 44.0_f32.max(bounds.h));
        return (cmds, hit);
    }

    // Material 3 Expressive Slider:
    // 16dp thick track, 4x44dp handle (narrows to 2dp on press), 6dp gap on each side, stop dot.
    let track_h = 16.0;
    let handle_w = lerp(4.0, 2.0, press_t);
    let handle_h = 44.0;
    let gap = 6.0;
    let outer_r = track_h * 0.5;
    let inner_r = 2.0;

    let handle_min_cx = bounds.x + handle_w * 0.5;
    let handle_max_cx = (bounds.right() - handle_w * 0.5).max(handle_min_cx);
    let handle_cx = lerp(handle_min_cx, handle_max_cx, val);

    let active_right = handle_cx - handle_w * 0.5 - gap;
    let active_w = (active_right - bounds.x).max(0.0);
    if active_w > 0.0 {
        cmds.push(DrawCmd::FillRoundedRect {
            rect: RectF::new(bounds.x, cy - track_h * 0.5, active_w, track_h),
            radii: [outer_r, inner_r, inner_r, outer_r],
            color: scale_alpha(theme.colors.primary, alpha_mul),
            squircle: false,
        });
    }

    let inactive_left = handle_cx + handle_w * 0.5 + gap;
    let inactive_w = (bounds.right() - inactive_left).max(0.0);
    if inactive_w > 0.0 {
        cmds.push(DrawCmd::FillRoundedRect {
            rect: RectF::new(inactive_left, cy - track_h * 0.5, inactive_w, track_h),
            radii: [inner_r, outer_r, outer_r, inner_r],
            color: scale_alpha(theme.colors.secondary_container, alpha_mul),
            squircle: false,
        });

        // Trailing stop indicator dot (4dp diameter) at end of inactive track.
        if val < 0.98 && inactive_w >= 8.0 {
            let dot_d = 4.0;
            let dot_rect = RectF::new(
                bounds.right() - 6.0 - dot_d * 0.5,
                cy - dot_d * 0.5,
                dot_d,
                dot_d,
            );
            cmds.push(DrawCmd::FillRoundedRect {
                rect: dot_rect,
                radii: [dot_d * 0.5; 4],
                color: scale_alpha(theme.colors.primary, alpha_mul),
                squircle: false,
            });
        }
    }

    // Optional discrete step tick marks.
    if spec.steps > 1 {
        let dot_d = 4.0;
        for step in 1..spec.steps {
            let frac = step as f32 / spec.steps as f32;
            let sx = lerp(handle_min_cx, handle_max_cx, frac);
            if (sx - handle_cx).abs() < handle_w * 0.5 + gap + dot_d {
                continue;
            }
            let dot_color = if frac < val {
                theme.colors.on_primary
            } else {
                theme.colors.on_secondary_container
            };
            cmds.push(DrawCmd::FillRoundedRect {
                rect: RectF::new(sx - dot_d * 0.5, cy - dot_d * 0.5, dot_d, dot_d),
                radii: [dot_d * 0.5; 4],
                color: scale_alpha(dot_color, alpha_mul),
                squircle: false,
            });
        }
    }

    // Vertical pill handle (4x44dp).
    let handle_rect = RectF::new(
        handle_cx - handle_w * 0.5,
        cy - handle_h * 0.5,
        handle_w,
        handle_h,
    );
    cmds.push(DrawCmd::FillRoundedRect {
        rect: handle_rect,
        radii: [handle_w * 0.5; 4],
        color: scale_alpha(theme.colors.primary, alpha_mul),
        squircle: false,
    });

    let hit = RectF::new(bounds.x, cy - handle_h * 0.5, bounds.w, handle_h.max(bounds.h));
    (cmds, hit)
}

// ============================================================================
// 6. SegmentedListItem (M3E 20dp/4dp corners + 2dp gap vs iOS 12dp + hairline)
// ============================================================================

/// Position of an item within a segmented card group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ListPosition {
    #[default]
    Single,
    First,
    Middle,
    Last,
}

/// Configuration for [`emit_segmented_list_item`] and [`emit_segmented_list_stack`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SegmentedListItemSpec<'a> {
    pub title: &'a str,
    pub subtitle: Option<&'a str>,
    pub leading_icon: Option<&'static str>,
    pub trailing_icon: Option<&'static str>,
    pub trailing_text: Option<&'a str>,
    pub position: ListPosition,
    pub selected: bool,
    pub pressed: bool,
    pub press_progress: f32,
    pub enabled: bool,
}

impl<'a> SegmentedListItemSpec<'a> {
    pub const fn new(title: &'a str, position: ListPosition) -> Self {
        Self {
            title,
            subtitle: None,
            leading_icon: None,
            trailing_icon: None,
            trailing_text: None,
            position,
            selected: false,
            pressed: false,
            press_progress: 0.0,
            enabled: true,
        }
    }
}

/// Returns the inter-card vertical gap in dp for a segmented list stack
/// (`2.0dp` in M3E, `0.0dp` in iOS grouped inset lists).
#[inline]
pub const fn segmented_list_gap_dp(theme: &ThemeConfig) -> f32 {
    match theme.design {
        DesignSystem::M3Expressive => M3E_LIST_ITEM_GAP_DP,
        DesignSystem::IosStyle => 0.0,
    }
}

/// Emits a single M3E `SegmentedListItem` (`20dp` outer / `4dp` inner corners) or
/// iOS grouped inset list row (`12dp` outer squircle corners + `0.5dp` hairline separator).
pub fn emit_segmented_list_item(
    bounds: RectF,
    spec: &SegmentedListItemSpec<'_>,
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, RectF) {
    let mut cmds = Vec::with_capacity(8);
    let is_ios = matches!(theme.design, DesignSystem::IosStyle);
    let press_t = if spec.enabled {
        effective_progress(spec.pressed, spec.press_progress)
    } else {
        0.0
    };
    let alpha_mul = if spec.enabled { 1.0 } else { 0.38 };

    let (radii, squircle) = if is_ios {
        let o = IOS_LIST_OUTER_RADIUS_DP;
        match spec.position {
            ListPosition::Single => ([o, o, o, o], true),
            ListPosition::First => ([o, o, 0.0, 0.0], true),
            ListPosition::Middle => ([0.0, 0.0, 0.0, 0.0], false),
            ListPosition::Last => ([0.0, 0.0, o, o], true),
        }
    } else {
        let o = M3E_LIST_OUTER_RADIUS_DP;
        let i = M3E_LIST_INNER_RADIUS_DP;
        match spec.position {
            ListPosition::Single => ([o, o, o, o], false),
            ListPosition::First => ([o, o, i, i], false),
            ListPosition::Middle => ([i, i, i, i], false),
            ListPosition::Last => ([i, i, o, o], false),
        }
    };

    let bg = if spec.selected {
        theme.colors.secondary_container
    } else {
        theme.colors.surface_container_low
    };
    cmds.push(DrawCmd::FillRoundedRect {
        rect: bounds,
        radii,
        color: bg,
        squircle,
    });

    if press_t > 0.0 {
        cmds.push(DrawCmd::FillRoundedRect {
            rect: bounds,
            radii,
            color: theme.colors.on_surface.with_alpha((24.0 * press_t).round() as u8),
            squircle,
        });
    }

    // Content layout: optional leading icon, title (+ optional subtitle), trailing text/icon.
    let mut left_x = bounds.x + 16.0;
    let right_x = bounds.right() - 16.0;

    if let Some(icon) = spec.leading_icon {
        let sz = 24.0;
        let icon_rect = RectF::new(left_x, bounds.center_y() - sz * 0.5, sz, sz);
        let icon_color = if spec.selected {
            theme.colors.on_secondary_container
        } else {
            theme.colors.on_surface_variant
        };
        cmds.push(DrawCmd::DrawIcon {
            name: icon,
            rect: icon_rect,
            color: scale_alpha(icon_color, alpha_mul),
        });
        left_x = icon_rect.right() + 16.0;
    }

    let title_color = if spec.selected {
        theme.colors.on_secondary_container
    } else {
        theme.colors.on_surface
    };
    let sub_color = theme.colors.on_surface_variant;

    if let Some(sub) = spec.subtitle {
        cmds.push(DrawCmd::DrawText {
            text: spec.title.to_string(),
            x: left_x,
            y: bounds.center_y() - 9.0,
            size_px: theme.typography.body_large.size_sp,
            weight: theme.typography.title_medium.weight,
            color: scale_alpha(title_color, alpha_mul),
            align: TextAlign::Left,
        });
        cmds.push(DrawCmd::DrawText {
            text: sub.to_string(),
            x: left_x,
            y: bounds.center_y() + 10.0,
            size_px: theme.typography.body_medium.size_sp,
            weight: theme.typography.body_medium.weight,
            color: scale_alpha(sub_color, alpha_mul),
            align: TextAlign::Left,
        });
    } else {
        cmds.push(DrawCmd::DrawText {
            text: spec.title.to_string(),
            x: left_x,
            y: bounds.center_y(),
            size_px: theme.typography.body_large.size_sp,
            weight: theme.typography.title_medium.weight,
            color: scale_alpha(title_color, alpha_mul),
            align: TextAlign::Left,
        });
    }

    let mut trailing_cursor = right_x;
    if let Some(icon) = spec.trailing_icon {
        let sz = 20.0;
        let icon_rect = RectF::new(
            trailing_cursor - sz,
            bounds.center_y() - sz * 0.5,
            sz,
            sz,
        );
        cmds.push(DrawCmd::DrawIcon {
            name: icon,
            rect: icon_rect,
            color: scale_alpha(sub_color, alpha_mul),
        });
        trailing_cursor = icon_rect.x - 8.0;
    }

    if let Some(trailing) = spec.trailing_text {
        cmds.push(DrawCmd::DrawText {
            text: trailing.to_string(),
            x: trailing_cursor,
            y: bounds.center_y(),
            size_px: theme.typography.body_medium.size_sp,
            weight: theme.typography.body_medium.weight,
            color: scale_alpha(sub_color, alpha_mul),
            align: TextAlign::Right,
        });
    }

    // iOS hairline separator at the bottom of First and Middle rows.
    if is_ios && matches!(spec.position, ListPosition::First | ListPosition::Middle) {
        let sep_left = if spec.leading_icon.is_some() {
            bounds.x + 56.0
        } else {
            bounds.x + 16.0
        };
        let sep_w = (bounds.right() - sep_left).max(0.0);
        cmds.push(DrawCmd::FillRoundedRect {
            rect: RectF::new(sep_left, bounds.bottom() - 0.5, sep_w, 0.5),
            radii: [0.0; 4],
            color: theme.colors.outline_variant,
            squircle: false,
        });
    }

    (cmds, bounds)
}

/// Emits a vertical stack of segmented list items with automatic [`ListPosition`]
/// assignment and theme-appropriate spacing (`2dp` card gap in M3E, flush with
/// hairline separator in iOS), returning strictly non-overlapping hit rects.
pub fn emit_segmented_list_stack(
    origin_x: f32,
    origin_y: f32,
    width: f32,
    item_height: f32,
    items: &[SegmentedListItemSpec<'_>],
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, Vec<RectF>) {
    let n = items.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }

    let gap = segmented_list_gap_dp(theme);
    let mut cmds = Vec::with_capacity(n * 6);
    let mut hits = Vec::with_capacity(n);
    let mut y = origin_y;

    for (i, item) in items.iter().enumerate() {
        let mut resolved = *item;
        resolved.position = if n == 1 {
            ListPosition::Single
        } else if i == 0 {
            ListPosition::First
        } else if i + 1 == n {
            ListPosition::Last
        } else {
            ListPosition::Middle
        };

        let row_rect = RectF::new(origin_x, y, width, item_height);
        let (row_cmds, hit) = emit_segmented_list_item(row_rect, &resolved, theme);
        cmds.extend(row_cmds);
        hits.push(hit);
        y += item_height + gap;
    }

    (cmds, hits)
}

// ============================================================================
// 7. FloatingToolbar (M3E HorizontalFloatingToolbar vs iOS Translucent Pill)
// ============================================================================

/// Visual style for [`emit_floating_toolbar`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FloatingToolbarStyle {
    #[default]
    Vibrant,
    Standard,
}

/// Single action item inside [`emit_floating_toolbar`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FloatingToolbarItem<'a> {
    pub icon: &'static str,
    pub label: Option<&'a str>,
    pub selected: bool,
    pub pressed: bool,
    pub press_progress: f32,
}

impl<'a> FloatingToolbarItem<'a> {
    pub const fn new(icon: &'static str, selected: bool) -> Self {
        Self {
            icon,
            label: None,
            selected,
            pressed: false,
            press_progress: 0.0,
        }
    }
}

/// Emits an M3E `HorizontalFloatingToolbar` (vibrant floating pill above content)
/// or an iOS translucent bottom tab pill, returning `(cmds, item_hit_rects)`.
pub fn emit_floating_toolbar(
    bounds: RectF,
    items: &[FloatingToolbarItem<'_>],
    style: FloatingToolbarStyle,
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, Vec<RectF>) {
    let n = items.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }

    let is_ios = matches!(theme.design, DesignSystem::IosStyle);
    let h = if bounds.h > 0.0 {
        bounds.h
    } else if is_ios {
        58.0
    } else {
        64.0
    };
    let bar = RectF::new(bounds.x, bounds.y, bounds.w, h);
    let radius = h * 0.5;
    let mut cmds = Vec::with_capacity(n * 4 + 3);
    let mut hits = Vec::with_capacity(n);

    if is_ios {
        // iOS translucent bottom tab pill with glassmorphic alpha & specular border.
        cmds.push(DrawCmd::PushShadow {
            rect: bar,
            radius,
            elevation_dp: 8.0,
            alpha: 56,
        });
        cmds.push(DrawCmd::FillRoundedRect {
            rect: bar,
            radii: [radius; 4],
            color: theme.colors.surface_container.with_alpha(theme.surface_blur_alpha),
            squircle: true,
        });
        cmds.push(DrawCmd::StrokeRoundedRect {
            rect: bar,
            radii: [radius; 4],
            stroke_w: 0.75,
            color: theme.colors.outline_variant.with_alpha(140),
            squircle: true,
        });
    } else {
        // M3E HorizontalFloatingToolbar: vibrant primary_container or standard surface pill.
        let bg = match style {
            FloatingToolbarStyle::Vibrant => theme.colors.primary_container,
            FloatingToolbarStyle::Standard => theme.colors.surface_container_high,
        };
        cmds.push(DrawCmd::PushShadow {
            rect: bar,
            radius,
            elevation_dp: 6.0,
            alpha: 48,
        });
        cmds.push(DrawCmd::FillRoundedRect {
            rect: bar,
            radii: [radius; 4],
            color: bg,
            squircle: false,
        });
    }

    let pad_x = 8.0;
    let gap = 4.0;
    let inner_w = (bar.w - 2.0 * pad_x - gap * (n.saturating_sub(1) as f32)).max(0.0);
    let item_w = inner_w / n as f32;
    let item_h = (h - 12.0).max(32.0);
    let item_y = bar.center_y() - item_h * 0.5;

    for (i, item) in items.iter().enumerate() {
        let x = bar.x + pad_x + (item_w + gap) * i as f32;
        let slot = RectF::new(x, item_y, item_w, item_h);
        hits.push(slot);

        let press_t = effective_progress(item.pressed, item.press_progress);
        let pill_r = item_h * 0.5;

        let (active_bg, fg) = if is_ios {
            let bg = if item.selected {
                Some(theme.colors.on_surface.with_alpha(32))
            } else {
                None
            };
            let fg = if item.selected {
                theme.colors.primary
            } else {
                theme.colors.on_surface_variant
            };
            (bg, scale_alpha(fg, 1.0 - 0.2 * press_t))
        } else {
            match (style, item.selected) {
                (FloatingToolbarStyle::Vibrant, true) => {
                    (Some(theme.colors.primary), theme.colors.on_primary)
                }
                (FloatingToolbarStyle::Vibrant, false) => {
                    (None, theme.colors.on_primary_container)
                }
                (FloatingToolbarStyle::Standard, true) => {
                    (Some(theme.colors.secondary_container), theme.colors.on_secondary_container)
                }
                (FloatingToolbarStyle::Standard, false) => (None, theme.colors.on_surface),
            }
        };

        if let Some(bg) = active_bg {
            cmds.push(DrawCmd::FillRoundedRect {
                rect: slot,
                radii: [pill_r; 4],
                color: bg,
                squircle: is_ios,
            });
        }

        if let Some(label) = item.label {
            let icon_sz = 20.0;
            let icon_rect = RectF::new(
                slot.center_x() - icon_sz * 0.5,
                slot.y + 4.0,
                icon_sz,
                icon_sz,
            );
            cmds.push(DrawCmd::DrawIcon {
                name: item.icon,
                rect: icon_rect,
                color: fg,
            });
            cmds.push(DrawCmd::DrawText {
                text: label.to_string(),
                x: slot.center_x(),
                y: slot.bottom() - 8.0,
                size_px: theme.typography.label_medium.size_sp,
                weight: theme.typography.label_medium.weight,
                color: fg,
                align: TextAlign::Center,
            });
        } else {
            let icon_sz = 24.0_f32.min(slot.h * 0.65);
            let icon_rect = RectF::new(
                slot.center_x() - icon_sz * 0.5,
                slot.center_y() - icon_sz * 0.5,
                icon_sz,
                icon_sz,
            );
            cmds.push(DrawCmd::DrawIcon {
                name: item.icon,
                rect: icon_rect,
                color: fg,
            });
        }
    }

    (cmds, hits)
}

// ============================================================================
// 8. LoadingIndicator (M3E 7-shape morphing polygon + wavy progress bar)
// ============================================================================

/// Returns the canonical 7-shape Material 3 Expressive `LoadingIndicator` morph cycle.
pub fn m3e_loading_indicator_shapes() -> [RoundedPoly; 7] {
    [
        RoundedPoly::soft_burst(),
        RoundedPoly::cookie(9),
        RoundedPoly::regular_polygon(5, 0.25),
        RoundedPoly::pill(),
        RoundedPoly::star(8, 0.72, 0.25),
        RoundedPoly::cookie(4),
        RoundedPoly::clover_4_leaf(),
    ]
}

/// Configuration for [`emit_loading_indicator`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LoadingIndicatorSpec {
    /// Continuous animation phase (`0.0..7.0` cycles through all 7 M3E morph shapes).
    pub phase: f32,
    /// Optional determinate progress in `0.0..=1.0` for the companion wavy progress bar.
    pub progress: Option<f32>,
    /// Draws a circular `primary_container` backdrop behind the morphing shape.
    pub contained: bool,
    /// Explicitly emit the companion wavy progress bar below the indicator.
    pub show_wavy_bar: bool,
}

impl LoadingIndicatorSpec {
    pub const fn indeterminate(phase: f32, contained: bool) -> Self {
        Self {
            phase,
            progress: None,
            contained,
            show_wavy_bar: false,
        }
    }

    pub const fn with_wavy_progress(phase: f32, progress: f32, contained: bool) -> Self {
        Self {
            phase,
            progress: Some(progress),
            contained,
            show_wavy_bar: true,
        }
    }
}

/// Emits an M3E 7-shape morphing `LoadingIndicator` + optional wavy progress bar
/// (or an iOS flat progress track + subtle circular activity indicator).
pub fn emit_loading_indicator(
    bounds: RectF,
    spec: &LoadingIndicatorSpec,
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, RectF) {
    let mut cmds = Vec::with_capacity(4);
    let is_ios = matches!(theme.design, DesignSystem::IosStyle);
    let show_bar = spec.show_wavy_bar || spec.progress.is_some();

    let bar_space = if show_bar { 18.0 } else { 0.0 };
    let indicator_h = (bounds.h - bar_space).max(24.0);
    let cx = bounds.center_x();
    let cy = bounds.y + indicator_h * 0.5;
    let outer_d = indicator_h.min(bounds.w).min(48.0).max(24.0);

    if is_ios {
        // iOS: crisp circular activity ring + flat (amplitude = 0.0) progress track.
        let ring = RectF::new(cx - outer_d * 0.4, cy - outer_d * 0.4, outer_d * 0.8, outer_d * 0.8);
        cmds.push(DrawCmd::StrokeRoundedRect {
            rect: ring,
            radii: [ring.w * 0.5; 4],
            stroke_w: 2.5,
            color: theme.colors.on_surface_variant.with_alpha(180),
            squircle: false,
        });
        cmds.push(DrawCmd::FillPolygon {
            poly: RoundedPoly::circle(),
            cx,
            cy,
            radius: outer_d * 0.16,
            rotation_rad: spec.phase * FRAC_PI_2,
            color: theme.colors.primary,
        });
    } else {
        if spec.contained {
            let bg_rect = RectF::new(cx - outer_d * 0.5, cy - outer_d * 0.5, outer_d, outer_d);
            cmds.push(DrawCmd::FillRoundedRect {
                rect: bg_rect,
                radii: [outer_d * 0.5; 4],
                color: theme.colors.primary_container,
                squircle: false,
            });
        }

        let shapes = m3e_loading_indicator_shapes();
        let phase = if spec.phase.is_finite() {
            spec.phase.rem_euclid(7.0)
        } else {
            0.0
        };
        let idx_a = (phase.floor() as usize) % 7;
        let idx_b = (idx_a + 1) % 7;
        let local_t = phase - phase.floor();
        let morphed = morph_polygons(&shapes[idx_a], &shapes[idx_b], local_t);

        let poly_radius = if spec.contained {
            outer_d * 0.36
        } else {
            outer_d * 0.46
        };
        let fg = if spec.contained {
            theme.colors.on_primary_container
        } else {
            theme.colors.primary
        };
        cmds.push(DrawCmd::FillPolygon {
            poly: morphed,
            cx,
            cy,
            radius: poly_radius,
            rotation_rad: spec.phase * FRAC_PI_2,
            color: fg,
        });
    }

    if show_bar {
        let progress = spec.progress.unwrap_or(0.5).clamp(0.0, 1.0);
        let bar_h = if is_ios { 4.0 } else { 10.0 };
        let bar_rect = RectF::new(bounds.x, bounds.bottom() - bar_h, bounds.w, bar_h);
        cmds.push(DrawCmd::DrawWavyTrack {
            rect: bar_rect,
            progress,
            phase: spec.phase,
            amplitude: if is_ios { 0.0 } else { 3.0 },
            wavelength: if is_ios { 1.0 } else { 28.0 },
            active: theme.colors.primary,
            track: theme.colors.secondary_container,
        });
    }

    (cmds, bounds)
}

// ============================================================================
// 9. ModalBottomSheet (Drag handle + deterministic anchor height)
// ============================================================================

/// Deterministic anchor height detent for [`emit_modal_bottom_sheet`].
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum SheetDetent {
    /// 35% of viewport height.
    Collapsed,
    /// 50% of viewport height (default).
    #[default]
    Half,
    /// 85% of viewport height.
    Expanded,
    /// Explicit height in dp (clamped to `[120dp, 94% viewport]`).
    CustomDp(f32),
}

impl SheetDetent {
    /// Computes the deterministic sheet height in dp for a given `viewport_h`.
    #[inline]
    pub fn resolve_height(self, viewport_h: f32) -> f32 {
        let raw = match self {
            Self::Collapsed => viewport_h * 0.35,
            Self::Half => viewport_h * 0.50,
            Self::Expanded => viewport_h * 0.85,
            Self::CustomDp(h) => h,
        };
        let max_h = (viewport_h * 0.94).max(120.0);
        raw.clamp(120.0_f32.min(max_h), max_h)
    }
}

/// Configuration for [`emit_modal_bottom_sheet`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ModalBottomSheetSpec<'a> {
    pub title: Option<&'a str>,
    pub detent: SheetDetent,
    /// Spring-driven open progress (`0.0` = closed offscreen, `1.0` = open at anchor height).
    pub open_progress: f32,
    /// Additional downward finger drag offset in dp (`>= 0.0`).
    pub drag_offset_dp: f32,
    pub show_drag_handle: bool,
    pub show_scrim: bool,
}

impl<'a> ModalBottomSheetSpec<'a> {
    pub const fn new(detent: SheetDetent, open_progress: f32) -> Self {
        Self {
            title: None,
            detent,
            open_progress,
            drag_offset_dp: 0.0,
            show_drag_handle: true,
            show_scrim: true,
        }
    }
}

/// Computed hit-test regions returned by [`emit_modal_bottom_sheet`].
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ModalSheetHit {
    pub scrim: RectF,
    pub sheet: RectF,
    pub drag_handle: RectF,
    pub content: RectF,
}

/// Emits an M3E `ModalBottomSheet` (or iOS sheet) with scrim, drag handle,
/// optional title, and deterministic anchor height.
pub fn emit_modal_bottom_sheet(
    viewport: RectF,
    spec: &ModalBottomSheetSpec<'_>,
    theme: &ThemeConfig,
) -> (Vec<DrawCmd>, ModalSheetHit) {
    let mut cmds = Vec::with_capacity(6);
    let open_t = spec.open_progress.clamp(0.0, 1.0);
    let is_ios = matches!(theme.design, DesignSystem::IosStyle);

    let anchor_h = spec.detent.resolve_height(viewport.h);
    let sheet_y = viewport.bottom() - anchor_h * open_t + spec.drag_offset_dp.max(0.0);
    let sheet_rect = RectF::new(viewport.x, sheet_y, viewport.w, anchor_h);

    if spec.show_scrim && open_t > 0.0 {
        let max_alpha = if is_ios { 0.40 } else { 0.32 };
        let scrim_alpha = (255.0 * max_alpha * open_t).round() as u8;
        cmds.push(DrawCmd::FillRoundedRect {
            rect: viewport,
            radii: [0.0; 4],
            color: theme.colors.scrim.with_alpha(scrim_alpha),
            squircle: false,
        });
    }

    let top_r = if is_ios {
        theme.shapes.extra_large
    } else {
        theme.shapes.extra_large // 28dp M3E
    };

    cmds.push(DrawCmd::PushShadow {
        rect: sheet_rect,
        radius: top_r,
        elevation_dp: if is_ios { 12.0 } else { 8.0 },
        alpha: 64,
    });
    cmds.push(DrawCmd::FillRoundedRect {
        rect: sheet_rect,
        radii: [top_r, top_r, 0.0, 0.0],
        color: if is_ios {
            theme.colors.surface_container
        } else {
            theme.colors.surface_container_low
        },
        squircle: is_ios,
    });

    let (handle_rect, mut content_top) = if spec.show_drag_handle {
        let (hw, hh, top_pad, alpha) = if is_ios {
            (36.0, 5.0, 8.0, 77u8)
        } else {
            (32.0, 4.0, 22.0, 102u8)
        };
        let h_rect = RectF::new(
            sheet_rect.center_x() - hw * 0.5,
            sheet_rect.y + top_pad,
            hw,
            hh,
        );
        cmds.push(DrawCmd::FillRoundedRect {
            rect: h_rect,
            radii: [hh * 0.5; 4],
            color: theme.colors.on_surface_variant.with_alpha(alpha),
            squircle: false,
        });
        (h_rect, h_rect.bottom() + if is_ios { 12.0 } else { 18.0 })
    } else {
        (RectF::default(), sheet_rect.y + 20.0)
    };

    if let Some(title) = spec.title {
        let (tx, align) = if is_ios {
            (sheet_rect.center_x(), TextAlign::Center)
        } else {
            (sheet_rect.x + 24.0, TextAlign::Left)
        };
        let title_style = if is_ios {
            theme.typography.title_medium
        } else {
            theme.typography.title_large
        };
        cmds.push(DrawCmd::DrawText {
            text: title.to_string(),
            x: tx,
            y: content_top + title_style.size_sp * 0.5,
            size_px: title_style.size_sp,
            weight: title_style.weight,
            color: theme.colors.on_surface,
            align,
        });
        content_top += title_style.line_height_sp + 12.0;
    }

    let content_rect = RectF::new(
        sheet_rect.x + 16.0,
        content_top,
        (sheet_rect.w - 32.0).max(0.0),
        (sheet_rect.bottom() - content_top - 16.0).max(0.0),
    );

    let hit = ModalSheetHit {
        scrim: viewport,
        sheet: sheet_rect,
        drag_handle: handle_rect,
        content: content_rect,
    };
    (cmds, hit)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_pairwise_zero_overlap(rects: &[RectF], label: &str) {
        for i in 0..rects.len() {
            assert!(
                rects[i].w > 0.0 && rects[i].h > 0.0,
                "{label}: rect[{i}] has non-positive dimensions: {:?}",
                rects[i]
            );
            for j in (i + 1)..rects.len() {
                assert!(
                    !rects[i].overlaps(&rects[j]),
                    "{label}: rect[{i}] {:?} overlaps rect[{j}] {:?}",
                    rects[i],
                    rects[j]
                );
            }
        }
    }

    #[test]
    fn rectf_contains_inset_and_overlaps() {
        let a = RectF::new(10.0, 20.0, 100.0, 50.0);
        assert!(a.contains(10.0, 20.0));
        assert!(a.contains(60.0, 45.0));
        assert!(a.contains(110.0, 70.0));
        assert!(!a.contains(9.9, 20.0));
        assert!(!a.contains(110.1, 70.0));

        let b = a.inset(5.0, 10.0);
        assert_eq!(b, RectF::new(15.0, 30.0, 90.0, 30.0));
        assert!(a.overlaps(&b));

        // Touching edge must NOT count as overlap.
        let adjacent = RectF::new(110.0, 20.0, 40.0, 50.0);
        assert!(!a.overlaps(&adjacent));

        let overlapping = RectF::new(109.5, 20.0, 40.0, 50.0);
        assert!(a.overlaps(&overlapping));
    }

    #[test]
    fn button_group_zero_overlap_and_15pct_expansion() {
        let m3e = ThemeConfig::m3e_dark();
        let ios = ThemeConfig::ios_dark();
        let bounds = RectF::new(16.0, 100.0, 360.0, 40.0);

        let resting = [
            ButtonGroupItem::new("Day", true),
            ButtonGroupItem::new("Week", false),
            ButtonGroupItem::new("Month", false),
        ];
        let mut pressed = resting;
        pressed[1].pressed = true;
        pressed[1].press_progress = 1.0;

        let (_, m3e_rest_hits) = emit_button_group(bounds, &resting, ButtonSize::Small, &m3e);
        let (_, m3e_press_hits) = emit_button_group(bounds, &pressed, ButtonSize::Small, &m3e);
        assert_pairwise_zero_overlap(&m3e_rest_hits, "M3E ButtonGroup resting");
        assert_pairwise_zero_overlap(&m3e_press_hits, "M3E ButtonGroup pressed");

        // Pressed center button expands by exactly 15% of base width; neighbors shrink symmetrically.
        let base_w = m3e_rest_hits[1].w;
        let expected_w = base_w * (1.0 + M3E_BUTTON_GROUP_EXPANDED_RATIO);
        assert!(
            (m3e_press_hits[1].w - expected_w).abs() < 1e-3,
            "expected pressed width {expected_w}, got {}",
            m3e_press_hits[1].w
        );
        assert!(m3e_press_hits[0].w < m3e_rest_hits[0].w);
        assert!(m3e_press_hits[2].w < m3e_rest_hits[2].w);

        // Total group span stays invariant.
        let total_span = m3e_press_hits[2].right() - m3e_press_hits[0].x;
        assert!((total_span - bounds.w).abs() < 1e-3);

        // iOS segmented pill bar also has zero overlap and keeps equal widths on press.
        let (ios_cmds, ios_hits) = emit_button_group(bounds, &pressed, ButtonSize::Small, &ios);
        assert_pairwise_zero_overlap(&ios_hits, "iOS ButtonGroup");
        assert!((ios_hits[0].w - ios_hits[1].w).abs() < 1e-3);
        assert!(ios_cmds.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect { squircle: true, .. }
        )));
    }

    #[test]
    fn segmented_list_stack_zero_overlap_and_m3e_vs_ios_diffs() {
        let m3e = ThemeConfig::m3e_dark();
        let ios = ThemeConfig::ios_dark();
        let items = [
            SegmentedListItemSpec::new("Wi-Fi", ListPosition::First),
            SegmentedListItemSpec::new("Bluetooth", ListPosition::Middle),
            SegmentedListItemSpec::new("Battery", ListPosition::Last),
        ];

        let (m3e_cmds, m3e_hits) =
            emit_segmented_list_stack(16.0, 24.0, 360.0, 56.0, &items, &m3e);
        assert_pairwise_zero_overlap(&m3e_hits, "M3E SegmentedListItem stack");
        // M3E has 2dp gap between adjacent cards.
        assert!((m3e_hits[1].y - m3e_hits[0].bottom() - M3E_LIST_ITEM_GAP_DP).abs() < 1e-4);
        // First card uses 20dp top / 4dp bottom radii.
        assert!(m3e_cmds.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect {
                radii: [20.0, 20.0, 4.0, 4.0],
                squircle: false,
                ..
            }
        )));

        let (ios_cmds, ios_hits) =
            emit_segmented_list_stack(16.0, 24.0, 360.0, 56.0, &items, &ios);
        assert_pairwise_zero_overlap(&ios_hits, "iOS SegmentedListItem stack");
        // iOS grouped inset list is flush (0dp gap) with 12dp outer squircle corners + hairline separator.
        assert!((ios_hits[1].y - ios_hits[0].bottom()).abs() < 1e-4);
        assert!(ios_cmds.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect {
                radii: [12.0, 12.0, 0.0, 0.0],
                squircle: true,
                ..
            }
        )));
        assert!(ios_cmds.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect { rect, .. } if (rect.h - 0.5).abs() < 1e-4
        )));
    }

    #[test]
    fn split_button_zero_overlap_with_2dp_gap() {
        let m3e = ThemeConfig::m3e_dark();
        let ios = ThemeConfig::ios_dark();
        let spec = SplitButtonSpec::new("Flash Zip", ButtonSize::Medium, ButtonVariant::Filled);
        let bounds = RectF::new(20.0, 40.0, 220.0, 56.0);

        let (m3e_cmds, m3e_hits) = emit_split_button(bounds, &spec, &m3e);
        assert_pairwise_zero_overlap(&m3e_hits, "M3E SplitButton");
        assert!((m3e_hits[1].x - m3e_hits[0].right() - M3E_SPLIT_BUTTON_GAP_DP).abs() < 1e-4);

        let (ios_cmds, ios_hits) = emit_split_button(bounds, &spec, &ios);
        assert_pairwise_zero_overlap(&ios_hits, "iOS SplitButton");
        assert!((ios_hits[1].x - ios_hits[0].right() - M3E_SPLIT_BUTTON_GAP_DP).abs() < 1e-4);
        assert_ne!(m3e_cmds, ios_cmds);
    }

    #[test]
    fn m3e_vs_ios_visual_diffs_across_components() {
        let m3e = ThemeConfig::m3e_dark();
        let ios = ThemeConfig::ios_dark();

        // 1. Button: M3E morphs Full -> 8dp on press; iOS uses squircle + scale/alpha.
        let mut btn_spec = ButtonSpec::new("Confirm", ButtonSize::Medium, ButtonVariant::Filled);
        btn_spec.pressed = true;
        btn_spec.press_progress = 1.0;
        let (m3e_btn, _) = emit_button(RectF::new(0.0, 0.0, 160.0, 56.0), &btn_spec, &m3e);
        let (ios_btn, _) = emit_button(RectF::new(0.0, 0.0, 160.0, 56.0), &btn_spec, &ios);
        assert!(m3e_btn.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect { radii: [8.0, 8.0, 8.0, 8.0], squircle: false, .. }
        )));
        assert!(ios_btn.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect { squircle: true, .. }
        )));

        // 2. Switch: M3E 52x32dp + checkmark vs iOS 51x31dp + #34C759 green.
        let sw_spec = SwitchSpec::new(true);
        let (m3e_sw, _) = emit_switch(RectF::new(0.0, 0.0, 60.0, 40.0), &sw_spec, &m3e);
        let (ios_sw, _) = emit_switch(RectF::new(0.0, 0.0, 60.0, 40.0), &sw_spec, &ios);
        assert!(m3e_sw.iter().any(|c| matches!(c, DrawCmd::DrawIcon { name: "check", .. })));
        assert!(!ios_sw.iter().any(|c| matches!(c, DrawCmd::DrawIcon { name: "check", .. })));
        assert!(ios_sw.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect { color, rect, .. }
                if *color == IOS_SWITCH_GREEN && (rect.w - 51.0).abs() < 1e-3 && (rect.h - 31.0).abs() < 1e-3
        )));

        // 3. Slider: M3E 16dp thick track + 4x44dp handle vs iOS 4dp slim track.
        let sl_spec = SliderSpec::new(0.5);
        let (m3e_sl, _) = emit_slider(RectF::new(0.0, 0.0, 240.0, 48.0), &sl_spec, &m3e);
        let (ios_sl, _) = emit_slider(RectF::new(0.0, 0.0, 240.0, 48.0), &sl_spec, &ios);
        assert!(m3e_sl.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect { rect, .. } if (rect.h - 16.0).abs() < 1e-3
        )));
        assert!(m3e_sl.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect { rect, .. }
                if (rect.w - 4.0).abs() < 1e-3 && (rect.h - 44.0).abs() < 1e-3
        )));
        assert!(ios_sl.iter().any(|c| matches!(
            c,
            DrawCmd::FillRoundedRect { rect, .. } if (rect.h - 4.0).abs() < 1e-3
        )));

        // 4. FloatingToolbar: M3E vibrant pill vs iOS translucent squircle pill.
        let tb_items = [
            FloatingToolbarItem::new("home", true),
            FloatingToolbarItem::new("search", false),
            FloatingToolbarItem::new("settings", false),
        ];
        let (m3e_tb, m3e_tb_hits) = emit_floating_toolbar(
            RectF::new(24.0, 700.0, 240.0, 64.0),
            &tb_items,
            FloatingToolbarStyle::Vibrant,
            &m3e,
        );
        let (ios_tb, ios_tb_hits) = emit_floating_toolbar(
            RectF::new(24.0, 700.0, 240.0, 58.0),
            &tb_items,
            FloatingToolbarStyle::Vibrant,
            &ios,
        );
        assert_pairwise_zero_overlap(&m3e_tb_hits, "M3E FloatingToolbar");
        assert_pairwise_zero_overlap(&ios_tb_hits, "iOS FloatingToolbar");
        assert!(ios_tb.iter().any(|c| matches!(c, DrawCmd::StrokeRoundedRect { squircle: true, .. })));
        assert!(!m3e_tb.iter().any(|c| matches!(c, DrawCmd::StrokeRoundedRect { .. })));

        // 5. LoadingIndicator: M3E wavy track (amplitude > 0) vs iOS flat track (amplitude == 0).
        let li_spec = LoadingIndicatorSpec::with_wavy_progress(2.4, 0.65, true);
        let (m3e_li, _) = emit_loading_indicator(RectF::new(0.0, 0.0, 160.0, 72.0), &li_spec, &m3e);
        let (ios_li, _) = emit_loading_indicator(RectF::new(0.0, 0.0, 160.0, 72.0), &li_spec, &ios);
        assert!(m3e_li.iter().any(|c| matches!(c, DrawCmd::DrawWavyTrack { amplitude, .. } if *amplitude > 0.0)));
        assert!(ios_li.iter().any(|c| matches!(c, DrawCmd::DrawWavyTrack { amplitude, .. } if *amplitude == 0.0)));

        // 6. ModalBottomSheet: deterministic anchor height + drag handle.
        let viewport = RectF::new(0.0, 0.0, 400.0, 800.0);
        let sheet_spec = ModalBottomSheetSpec::new(SheetDetent::Half, 1.0);
        let (m3e_sh, m3e_sh_hit) = emit_modal_bottom_sheet(viewport, &sheet_spec, &m3e);
        let (ios_sh, ios_sh_hit) = emit_modal_bottom_sheet(viewport, &sheet_spec, &ios);
        assert!((m3e_sh_hit.sheet.h - 400.0).abs() < 1e-3);
        assert!((ios_sh_hit.sheet.h - 400.0).abs() < 1e-3);
        assert_ne!(m3e_sh, ios_sh);

        // 7. SpringAnim integration via motion_scheme_for_theme / component_spring.
        let mut s = component_spring(&m3e, 0.0, true);
        s.set_target(1.0);
        s.step(0.016);
        assert!(s.value > 0.0);
    }
}
