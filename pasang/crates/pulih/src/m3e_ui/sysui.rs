// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Unified Android 17 SystemUI Chrome & Navigation renderer for Pulih Recovery.
//!
//! 100% pure Rust (`std` only, zero external crates, warning-free under `-D warnings`).
//! Drawn consistently across the Launcher and all full-screen apps in the
//! `540x1200` logical portrait coordinate space (and scaled cleanly to `640x1386`
//! HiDPI backing canvases).

use super::canvas::{Align, Canvas, HitBoxRegistry, PHONE_H, PHONE_W};
use super::palette::{with_alpha, Palette, UiMode};

/// Status bar height in logical pixels (`y = 0..46`).
pub const STATUS_BAR_H: f32 = 46.0;

/// 3-button navigation bar top coordinate (`y = 1148..1200`).
pub const THREE_BTN_BAR_Y: f32 = 1148.0;

/// Gesture navigation hit-zone top coordinate (`y = 1164..1200`).
pub const GESTURE_HIT_Y: f32 = 1164.0;

/// Visual backdrop mode for the Android 17 top status bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusBarStyle {
    /// Edge-to-edge transparent/wallpaper-blended chrome for the Home Launcher
    /// (`screen == 0`). Omits the solid tonal slab and bottom hairline divider,
    /// applying only a feather-soft top scrim gradient and frosted status pills
    /// so the wallpaper flows cleanly behind the status bar.
    TransparentWallpaper,
    /// Tonal translucent surface bar with a subtle bottom hairline divider for
    /// full-screen apps (`screen != 0`).
    TonalAppBar,
}

impl StatusBarStyle {
    /// Selects [`StatusBarStyle::TransparentWallpaper`] on Home Launcher
    /// (`screen == 0`) and [`StatusBarStyle::TonalAppBar`] inside apps (`screen != 0`).
    #[inline]
    pub const fn for_screen(screen: usize) -> Self {
        if screen == 0 {
            Self::TransparentWallpaper
        } else {
            Self::TonalAppBar
        }
    }
}

/// Interactive state for the Android 17 system navigation bar and gesture pill.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NavBarState {
    /// `true` when classic 3-button navigation is active; `false` for gesture pill.
    pub three_button: bool,
    /// Upward gesture drag offset in logical pixels (`0.0..=24.0`).
    pub pill_drag_y: f32,
    /// `true` when the Recents task switcher overlay is open over a blurred backdrop.
    pub recents_open: bool,
    /// `true` when rendered over the Home Launcher wallpaper (`screen == 0`).
    pub on_wallpaper: bool,
}

impl NavBarState {
    /// Constructs a [`NavBarState`] from the active navigation and overlay flags.
    #[inline]
    pub const fn new(
        three_button: bool,
        pill_drag_y: f32,
        recents_open: bool,
        on_wallpaper: bool,
    ) -> Self {
        Self {
            three_button,
            pill_drag_y,
            recents_open,
            on_wallpaper,
        }
    }
}

/// Returns the maximum vertical coordinate available for full-screen app content
/// above the active Android 17 system navigation chrome.
#[inline]
pub fn app_content_bottom_y(three_button: bool) -> f32 {
    if three_button {
        1144.0
    } else {
        1168.0
    }
}

/// Resolves the logical `(width, height)` of `c`, falling back to `PHONE_W x PHONE_H`
/// if either dimension is zero.
#[inline]
fn canvas_logical_dims(c: &Canvas) -> (f32, f32) {
    let (lw, lh) = c.logical_size();
    let w = if lw > 0 { lw as f32 } else { PHONE_W as f32 };
    let h = if lh > 0 { lh as f32 } else { PHONE_H as f32 };
    (w, h)
}

/// Linearly interpolates two `0xAARRGGBB` colors by `t` clamped to `0.0..=1.0`.
#[inline]
fn lerp_argb(a: u32, b: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let lerp_ch = |shift: u32| -> u32 {
        let ca = ((a >> shift) & 0xFF) as f32;
        let cb = ((b >> shift) & 0xFF) as f32;
        ((ca + (cb - ca) * t).round().clamp(0.0, 255.0)) as u32
    };
    (lerp_ch(24) << 24) | (lerp_ch(16) << 16) | (lerp_ch(8) << 8) | lerp_ch(0)
}

/// Draws the unified Android 17 top status bar (`y = 0..46`) using the default
/// tonal app bar style.
///
/// Renders the left clock (`time_str`), a compact right status cluster
/// (`SLOT B`, `120HZ`, `VK`/`CPU`, battery capsule + `%`), and registers the
/// invisible pull-down hitbox `sys_status_bar` (`layer = 0`) so tapping or
/// pulling the top edge opens the Quick Settings Shade.
#[allow(clippy::too_many_arguments)]
pub fn draw_status_bar(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    time_str: &str,
    slot: &str,
    hz: u32,
    battery_pct: u8,
    gpu_active: bool,
) {
    draw_status_bar_styled(
        c,
        hb,
        pal,
        time_str,
        slot,
        hz,
        battery_pct,
        gpu_active,
        StatusBarStyle::TonalAppBar,
    );
}

/// Draws the unified Android 17 top status bar (`y = 0..46`) with an explicit
/// [`StatusBarStyle`] (`TransparentWallpaper` for Home Launcher vs `TonalAppBar`
/// inside apps).
#[allow(clippy::too_many_arguments)]
pub fn draw_status_bar_styled(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    time_str: &str,
    slot: &str,
    hz: u32,
    battery_pct: u8,
    gpu_active: bool,
    style: StatusBarStyle,
) {
    let (w, _h) = canvas_logical_dims(c);
    let transparent = style == StatusBarStyle::TransparentWallpaper;

    if transparent {
        // Pixel / Android 17 edge-to-edge wallpaper mode: feather-soft top scrim
        // fade (no opaque slab or bottom hairline) so wallpaper flows seamlessly.
        const BANDS: usize = 6;
        let band_h = STATUS_BAR_H / BANDS as f32;
        let max_scrim_alpha: f32 = match pal.mode {
            UiMode::Dark => 48.0,
            UiMode::Light => 26.0,
        };
        for i in 0..BANDS {
            let t = 1.0 - (i as f32 / BANDS as f32);
            let alpha = (max_scrim_alpha * t * t).round().clamp(0.0, 255.0) as u8;
            if alpha > 0 {
                c.fill_rect(
                    0.0,
                    i as f32 * band_h,
                    w,
                    band_h + 0.5,
                    with_alpha(pal.scrim, alpha),
                );
            }
        }
    } else {
        // Subtle translucent edge-to-edge top chrome + hairline separator.
        c.fill_rect(0.0, 0.0, w, STATUS_BAR_H, with_alpha(pal.surface, 224));
        c.fill_rect(
            0.0,
            STATUS_BAR_H - 1.0,
            w,
            1.0,
            with_alpha(pal.outline_variant, 64),
        );
    }

    // Left clock (vertically centered in y = 0..46).
    let clock_fg = if transparent {
        match pal.mode {
            UiMode::Dark => 0xFFFF_FFFF,
            UiMode::Light => pal.on_surface,
        }
    } else {
        pal.on_surface
    };
    if transparent {
        c.draw_text(
            22.0,
            17.0,
            time_str,
            2.0,
            with_alpha(pal.scrim, 96),
            Align::Left,
        );
    }
    c.draw_text(22.0, 16.0, time_str, 2.0, clock_fg, Align::Left);

    // Right compact status cluster laid out right-to-left to guarantee zero overlap.
    let mut cursor_x = w - 20.0;
    let cy = STATUS_BAR_H * 0.5;

    // 1. Battery percentage label.
    let pct = battery_pct.min(100);
    let pct_str = format!("{pct}%");
    let pct_scale = 1.5;
    if transparent {
        c.draw_text(
            cursor_x,
            19.0,
            &pct_str,
            pct_scale,
            with_alpha(pal.scrim, 96),
            Align::Right,
        );
    }
    c.draw_text(cursor_x, 18.0, &pct_str, pct_scale, clock_fg, Align::Right);
    cursor_x -= pct_str.chars().count() as f32 * (6.0 * pct_scale) + 6.0;

    // 2. Android 17 horizontal battery capsule with positive terminal nub.
    let batt_w = 26.0;
    let batt_h = 13.0;
    let batt_x = cursor_x - batt_w - 3.0;
    let batt_y = cy - batt_h * 0.5;
    let batt_outline = if transparent {
        with_alpha(clock_fg, 224)
    } else {
        pal.on_surface_variant
    };
    if transparent {
        c.fill_rrect(
            batt_x,
            batt_y,
            batt_w,
            batt_h,
            3.0,
            with_alpha(pal.scrim, 64),
        );
    }
    c.stroke_rrect(batt_x, batt_y, batt_w, batt_h, 3.0, 1.6, batt_outline);
    c.fill_rrect(
        batt_x + batt_w + 0.5,
        cy - 2.75,
        2.5,
        5.5,
        1.0,
        batt_outline,
    );

    let fill_max_w = batt_w - 4.4;
    let fill_w = fill_max_w * (pct as f32 / 100.0);
    if fill_w >= 1.0 {
        let fill_color = if pct <= 15 {
            pal.error
        } else if pct <= 30 {
            pal.ios_orange
        } else {
            pal.ios_green
        };
        c.fill_rrect(
            batt_x + 2.2,
            batt_y + 2.2,
            fill_w,
            batt_h - 4.4,
            1.4,
            fill_color,
        );
    }
    cursor_x = batt_x - 8.0;

    // 3. Renderer badge (`VK` or `CPU`).
    let chip_alpha = if transparent { 164 } else { 224 };
    let gpu_label = if gpu_active { "VK" } else { "CPU" };
    let (gpu_bg, gpu_fg) = if gpu_active {
        (
            with_alpha(pal.primary_container, chip_alpha),
            pal.on_primary_container,
        )
    } else {
        (
            with_alpha(pal.surface_container_highest, chip_alpha),
            pal.on_surface_variant,
        )
    };
    cursor_x = draw_status_chip(c, cursor_x, cy, gpu_label, gpu_bg, gpu_fg) - 6.0;

    // 4. Refresh-rate badge (`120HZ`).
    let hz_label = format!("{hz}HZ");
    let hz_alpha = if transparent { 156 } else { 208 };
    cursor_x = draw_status_chip(
        c,
        cursor_x,
        cy,
        &hz_label,
        with_alpha(pal.secondary_container, hz_alpha),
        pal.on_secondary_container,
    ) - 6.0;

    // 5. Active A/B slot badge (`SLOT B`).
    let slot_clean = slot.trim().trim_start_matches('_').to_ascii_uppercase();
    let slot_label = if slot_clean.is_empty() {
        "SLOT A".to_string()
    } else if slot_clean.starts_with("SLOT") {
        slot_clean
    } else {
        format!("SLOT {slot_clean}")
    };
    let _ = draw_status_chip(
        c,
        cursor_x,
        cy,
        &slot_label,
        with_alpha(pal.surface_container_high, chip_alpha),
        pal.on_surface_variant,
    );

    // Invisible top pull-down hitbox for Quick Settings Shade.
    hb.register("sys_status_bar", 0, 0.0, 0.0, w, STATUS_BAR_H);
}

/// Draws a right-anchored compact status pill and returns its left edge `x`.
fn draw_status_chip(
    c: &mut Canvas,
    right_x: f32,
    cy: f32,
    label: &str,
    bg: u32,
    fg: u32,
) -> f32 {
    let scale = 1.35;
    let text_w = label.chars().count() as f32 * (6.0 * scale);
    let pad_x = 6.5;
    let chip_w = text_w + pad_x * 2.0;
    let chip_h = 20.0;
    let chip_x = right_x - chip_w;
    let chip_y = cy - chip_h * 0.5;
    c.fill_rrect(chip_x, chip_y, chip_w, chip_h, chip_h * 0.5, bg);
    c.draw_text(
        chip_x + chip_w * 0.5,
        cy - (7.0 * scale) * 0.5 + 0.5,
        label,
        scale,
        fg,
        Align::Center,
    );
    chip_x
}

/// Draws the Android 17 system navigation bar (Gesture Pill or 3-Button Navbar).
///
/// - When `three_button == false` (Gesture Nav): draws the centered gesture pill
///   (`w = 156`, `h = 5`) at `y = 1184 - pill_drag_y.min(24.0)` and registers
///   `sys_gesture_pill` covering `y = 1164..1200`.
/// - When `three_button == true`: draws the 3-button navbar (`y = 1148..1200`)
///   with vector `<` (`nav3_back`), `O` (`nav3_home`), and `[]` (`nav3_recents`)
///   hitboxes guaranteed free of overlaps.
pub fn draw_system_nav_bar(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    three_button: bool,
    pill_drag_y: f32,
) {
    draw_system_nav_bar_with_state(
        c,
        hb,
        pal,
        NavBarState::new(three_button, pill_drag_y, false, false),
    );
}

/// Draws the Android 17 system navigation bar with full interactive state
/// (width/brightness morph during drag or `recents_open`, and crisp high-contrast
/// rim + drop-shadow rendering over dark wallpapers and blurred Recents backdrops).
pub fn draw_system_nav_bar_with_state(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    state: NavBarState,
) {
    let (w, h) = canvas_logical_dims(c);

    if !state.three_button {
        let drag = state.pill_drag_y.clamp(0.0, 24.0);
        let drag_t = drag / 24.0;

        // Subtle interactive width & height morph on Recents or active gesture drag.
        let recents_bonus_w: f32 = if state.recents_open { 12.0 } else { 0.0 };
        let drag_bonus_w = drag_t * 20.0;
        let pill_w = 156.0 + recents_bonus_w.max(drag_bonus_w);
        let pill_h = 5.0 + drag_t * 0.7 + if state.recents_open { 0.3 } else { 0.0 };
        let pill_r = pill_h * 0.5;
        let pill_x = (w - pill_w) * 0.5;
        let pill_y = (h - 16.0) - drag - (pill_h - 5.0) * 0.5;

        // Crisp high-contrast backdrop halo + subtle rim for legibility over dark
        // wallpapers, light app surfaces, and blurred Recents backdrops.
        let high_contrast_bg = state.on_wallpaper || state.recents_open;
        let halo_alpha = if high_contrast_bg { 108 } else { 76 };
        c.fill_rrect(
            pill_x - 1.5,
            pill_y + 1.0,
            pill_w + 3.0,
            pill_h + 0.5,
            pill_r + 0.5,
            with_alpha(pal.scrim, halo_alpha),
        );
        if high_contrast_bg {
            c.stroke_rrect(
                pill_x - 0.75,
                pill_y - 0.75,
                pill_w + 1.5,
                pill_h + 1.5,
                pill_r + 0.75,
                1.0,
                with_alpha(pal.scrim, 92),
            );
        }

        // Brightness & accent color morph across idle, wallpaper, Recents, and drag.
        let base_pill = if state.recents_open {
            match pal.mode {
                UiMode::Dark => lerp_argb(0xFFFF_FFFF, pal.primary, 0.22),
                UiMode::Light => lerp_argb(pal.on_surface, pal.primary, 0.30),
            }
        } else if state.on_wallpaper {
            match pal.mode {
                UiMode::Dark => lerp_argb(pal.on_surface, 0xFFFF_FFFF, 0.65),
                UiMode::Light => pal.on_surface,
            }
        } else {
            pal.on_surface
        };

        let base_alpha: u8 = if state.recents_open {
            250
        } else if state.on_wallpaper {
            244
        } else {
            228
        };

        let pill_color = if drag > 1.0 {
            let morphed = lerp_argb(base_pill, pal.primary, (0.35 + drag_t * 0.65).min(1.0));
            with_alpha(morphed, 255)
        } else {
            with_alpha(base_pill, base_alpha)
        };
        c.fill_rrect(pill_x, pill_y, pill_w, pill_h, pill_r, pill_color);

        // Subtle top specular highlight during active drag or Recents for tactile pop.
        if drag > 1.0 || state.recents_open {
            let sheen_alpha = if drag > 1.0 {
                (70.0 + drag_t * 60.0) as u8
            } else {
                56
            };
            let sheen_inset = 6.0;
            c.fill_rrect(
                pill_x + sheen_inset,
                pill_y + 0.75,
                (pill_w - sheen_inset * 2.0).max(4.0),
                1.4,
                0.7,
                with_alpha(0xFFFF_FFFF, sheen_alpha),
            );
        }

        let gesture_hit_y = (h - (PHONE_H as f32 - GESTURE_HIT_Y)).clamp(0.0, h);
        hb.register(
            "sys_gesture_pill",
            0,
            0.0,
            gesture_hit_y,
            w,
            (h - gesture_hit_y).max(1.0),
        );
        return;
    }

    // Android 17 3-Button Navigation Bar (bottom 52 logical px; y = 1148..1200 at 540x1200).
    let bar_h = PHONE_H as f32 - THREE_BTN_BAR_Y;
    let bar_y = (h - bar_h).clamp(0.0, h);
    c.fill_rect(
        0.0,
        bar_y,
        w,
        bar_h,
        with_alpha(pal.surface_container_low, 244),
    );
    c.fill_rect(0.0, bar_y, w, 1.0, with_alpha(pal.outline_variant, 160));

    let cy = bar_y + bar_h * 0.5;
    let hit_y = bar_y + 4.0;
    let hit_h = (bar_h - 8.0).max(1.0);
    let slot_w = (w * (144.0 / PHONE_W as f32)).min(w / 3.0 - 2.0);

    // Left: Back triangle (<).
    let back_cx = w * (108.0 / PHONE_W as f32);
    let back_pts = [
        (back_cx + 7.5, cy - 9.0),
        (back_cx - 8.5, cy),
        (back_cx + 7.5, cy + 9.0),
        (back_cx + 7.5, cy - 9.0),
    ];
    c.draw_polyline(&back_pts, 2.4, pal.on_surface_variant);
    hb.register(
        "nav3_back",
        0,
        (back_cx - slot_w * 0.5).max(0.0),
        hit_y,
        slot_w,
        hit_h,
    );

    // Center: Home circle (O).
    let home_cx = w * 0.5;
    c.stroke_circle(home_cx, cy, 9.5, 2.4, pal.on_surface);
    hb.register("nav3_home", 0, home_cx - slot_w * 0.5, hit_y, slot_w, hit_h);

    // Right: Recents rounded square ([]).
    let rec_cx = w * (432.0 / PHONE_W as f32);
    c.stroke_rrect(
        rec_cx - 9.0,
        cy - 9.0,
        18.0,
        18.0,
        4.0,
        2.4,
        pal.on_surface_variant,
    );
    hb.register(
        "nav3_recents",
        0,
        (rec_cx - slot_w * 0.5).min(w - slot_w),
        hit_y,
        slot_w,
        hit_h,
    );
}

/// Draws the Android 17 Predictive Back spring pill on the left (`edge == -1`)
/// or right (`edge == 1`) screen edge with dynamic curvature and vector arrow.
pub fn draw_edge_back_indicator(
    c: &mut Canvas,
    pal: &Palette,
    edge: i8,
    pull: f32,
    y: f32,
) {
    if (edge != -1 && edge != 1) || pull <= 1.0 {
        return;
    }

    let progress = (pull / 72.0).clamp(0.0, 1.0);
    // Expressive cubic ease-out spring curve.
    let inv = 1.0 - progress;
    let eased = 1.0 - inv * inv * inv;
    let ready = pull >= 42.0;

    let cy = y.clamp(112.0, PHONE_H as f32 - 168.0);
    let edge_x = if edge < 0 { 0.0 } else { PHONE_W as f32 };
    let dir = if edge < 0 { 1.0 } else { -1.0 };

    // Dynamic organic spring bulge anchored to the screen edge.
    let half_h = 54.0 + (1.0 - eased) * 16.0;
    let depth = 14.0 + eased * 44.0;
    const SAMPLES: usize = 28;
    let mut bulge = Vec::with_capacity(SAMPLES + 3);
    bulge.push((edge_x, cy - half_h));
    for i in 0..=SAMPLES {
        let u = (i as f32 / SAMPLES as f32) * 2.0 - 1.0;
        let py = cy + u * half_h;
        let bell = (0.5 * (1.0 + (u * std::f32::consts::PI).cos())).powf(1.35);
        let px = edge_x + dir * (depth * bell);
        bulge.push((px, py));
    }
    bulge.push((edge_x, cy + half_h));

    let bulge_alpha = (130.0 + eased * 95.0).clamp(0.0, 225.0) as u8;
    let bulge_color = if ready {
        with_alpha(pal.primary_container, bulge_alpha)
    } else {
        with_alpha(pal.surface_container_highest, bulge_alpha)
    };
    c.fill_polygon(&bulge, bulge_color);

    // Inner spring pill badge + vector chevron arrow.
    if eased > 0.15 {
        let badge_cx = edge_x + dir * (depth * 0.56);
        let badge_r = 11.0 + eased * 8.0;
        let (badge_bg, badge_fg) = if ready {
            (pal.primary, pal.on_primary)
        } else {
            (pal.surface_container_high, pal.on_surface)
        };
        c.fill_circle(badge_cx, cy, badge_r, badge_bg);

        let arrow_s = 5.0 + eased * 3.0;
        let chevron = if edge < 0 {
            [
                (badge_cx + arrow_s * 0.45, cy - arrow_s),
                (badge_cx - arrow_s * 0.55, cy),
                (badge_cx + arrow_s * 0.45, cy + arrow_s),
            ]
        } else {
            [
                (badge_cx - arrow_s * 0.45, cy - arrow_s),
                (badge_cx + arrow_s * 0.55, cy),
                (badge_cx - arrow_s * 0.45, cy + arrow_s),
            ]
        };
        c.draw_polyline(&chevron, 2.4, badge_fg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m3e_ui::canvas::{BUF_H_2X, BUF_W_2X};
    use crate::m3e_ui::palette::{resolve_palette, UiMode, UiSystem};

    fn px_at(c: &Canvas, x: u32, y: u32) -> [u8; 4] {
        let idx = ((y * c.w + x) as usize) * 4;
        [c.rgba[idx], c.rgba[idx + 1], c.rgba[idx + 2], c.rgba[idx + 3]]
    }

    #[test]
    fn gesture_nav_has_zero_hitbox_overlaps() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let mut c = Canvas::new(PHONE_W, PHONE_H, pal.surface);
        let mut hb = HitBoxRegistry::new();

        draw_status_bar(&mut c, &mut hb, &pal, "12:34", "B", 120, 88, true);
        draw_system_nav_bar(&mut c, &mut hb, &pal, false, 0.0);

        assert!(
            hb.find_overlaps().is_empty(),
            "gesture nav hitboxes must not overlap: {:?}",
            hb.find_overlaps()
        );
        assert_eq!(
            hb.hit_test(270.0, 20.0).map(|b| b.id.as_str()),
            Some("sys_status_bar")
        );
        assert_eq!(
            hb.hit_test(270.0, 1184.0).map(|b| b.id.as_str()),
            Some("sys_gesture_pill")
        );
    }

    #[test]
    fn three_button_nav_has_zero_hitbox_overlaps() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Light);
        let mut c = Canvas::new(PHONE_W, PHONE_H, pal.surface);
        let mut hb = HitBoxRegistry::new();

        draw_status_bar(&mut c, &mut hb, &pal, "09:41", "SLOT B", 120, 14, false);
        draw_system_nav_bar(&mut c, &mut hb, &pal, true, 0.0);

        assert!(
            hb.find_overlaps().is_empty(),
            "3-button nav hitboxes must not overlap: {:?}",
            hb.find_overlaps()
        );
        assert_eq!(
            hb.hit_test(108.0, 1174.0).map(|b| b.id.as_str()),
            Some("nav3_back")
        );
        assert_eq!(
            hb.hit_test(270.0, 1174.0).map(|b| b.id.as_str()),
            Some("nav3_home")
        );
        assert_eq!(
            hb.hit_test(432.0, 1174.0).map(|b| b.id.as_str()),
            Some("nav3_recents")
        );
    }

    #[test]
    fn content_bottom_y_matches_nav_modes() {
        assert_eq!(app_content_bottom_y(true), 1144.0);
        assert_eq!(app_content_bottom_y(false), 1168.0);
    }

    #[test]
    fn edge_back_indicator_renders_left_and_right() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let baseline = Canvas::new(PHONE_W, PHONE_H, pal.surface);

        let mut left = baseline.clone();
        draw_edge_back_indicator(&mut left, &pal, -1, 56.0, 600.0);
        assert_ne!(left.rgba, baseline.rgba);

        let mut right = baseline.clone();
        draw_edge_back_indicator(&mut right, &pal, 1, 56.0, 600.0);
        assert_ne!(right.rgba, baseline.rgba);

        let mut idle = baseline.clone();
        draw_edge_back_indicator(&mut idle, &pal, 0, 56.0, 600.0);
        assert_eq!(idle.rgba, baseline.rgba);
    }

    #[test]
    fn status_bar_transparent_vs_tonal_modes() {
        assert_eq!(StatusBarStyle::for_screen(0), StatusBarStyle::TransparentWallpaper);
        assert_eq!(StatusBarStyle::for_screen(1), StatusBarStyle::TonalAppBar);
        assert_eq!(StatusBarStyle::for_screen(5), StatusBarStyle::TonalAppBar);

        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        // Vibrant wallpaper backdrop so transparent vs tonal difference is unmistakable.
        let wallpaper_bg = 0xFF28_55C0;

        let mut home = Canvas::new(PHONE_W, PHONE_H, wallpaper_bg);
        let mut hb_home = HitBoxRegistry::new();
        draw_status_bar_styled(
            &mut home,
            &mut hb_home,
            &pal,
            "12:00",
            "B",
            120,
            92,
            true,
            StatusBarStyle::for_screen(0),
        );

        let mut app = Canvas::new(PHONE_W, PHONE_H, wallpaper_bg);
        let mut hb_app = HitBoxRegistry::new();
        draw_status_bar_styled(
            &mut app,
            &mut hb_app,
            &pal,
            "12:00",
            "B",
            120,
            92,
            true,
            StatusBarStyle::for_screen(1),
        );

        assert_ne!(home.rgba, app.rgba);
        // Near the bottom of the status bar (y = 42, center x = 150 where no text/chips sit),
        // TransparentWallpaper preserves the blue wallpaper channel far more than TonalAppBar.
        let home_px = px_at(&home, 150, 42);
        let app_px = px_at(&app, 150, 42);
        assert!(
            home_px[2] > app_px[2] + 80,
            "expected transparent status bar to preserve wallpaper blue channel: home={home_px:?}, app={app_px:?}"
        );
        assert_eq!(
            hb_home.hit_test(270.0, 20.0).map(|b| b.id.as_str()),
            Some("sys_status_bar")
        );
        assert_eq!(
            hb_app.hit_test(270.0, 20.0).map(|b| b.id.as_str()),
            Some("sys_status_bar")
        );
    }

    #[test]
    fn nav_pill_interactive_morph_on_recents_and_drag() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let backdrop = 0xFF10_141E;

        let mut idle = Canvas::new(PHONE_W, PHONE_H, backdrop);
        let mut hb_idle = HitBoxRegistry::new();
        draw_system_nav_bar_with_state(
            &mut idle,
            &mut hb_idle,
            &pal,
            NavBarState::new(false, 0.0, false, false),
        );

        let mut recents = Canvas::new(PHONE_W, PHONE_H, backdrop);
        let mut hb_rec = HitBoxRegistry::new();
        draw_system_nav_bar_with_state(
            &mut recents,
            &mut hb_rec,
            &pal,
            NavBarState::new(false, 0.0, true, false),
        );

        let mut dragging = Canvas::new(PHONE_W, PHONE_H, backdrop);
        let mut hb_drag = HitBoxRegistry::new();
        draw_system_nav_bar_with_state(
            &mut dragging,
            &mut hb_drag,
            &pal,
            NavBarState::new(false, 14.0, false, true),
        );

        assert_ne!(idle.rgba, recents.rgba, "recents_open must visibly morph pill");
        assert_ne!(idle.rgba, dragging.rgba, "dragging must visibly morph pill");
        assert_ne!(recents.rgba, dragging.rgba, "dragging and recents states must differ");

        // Recents widens the pill beyond the idle 156px span (center=270 => idle edge=348, recents edge=354).
        let idle_ext = px_at(&idle, 351, 1186);
        let rec_ext = px_at(&recents, 351, 1186);
        assert_ne!(
            idle_ext, rec_ext,
            "recents pill should morph wider past idle edge: idle={idle_ext:?}, rec={rec_ext:?}"
        );
        assert!(hb_rec.find_overlaps().is_empty());
        assert!(hb_drag.find_overlaps().is_empty());
    }

    #[test]
    fn status_bar_and_nav_pill_render_cleanly_at_540x1200_and_640x1386() {
        let canvases = [
            // Standard 540x1200 1:1 logical canvas
            (PHONE_W, PHONE_H, PHONE_W, PHONE_H),
            // HiDPI 640x1386 backing canvas mapped from 540x1200 logical space
            (PHONE_W, PHONE_H, BUF_W_2X, BUF_H_2X),
            // Direct 1:1 640x1386 canvas
            (BUF_W_2X, BUF_H_2X, BUF_W_2X, BUF_H_2X),
        ];

        for &(lw, lh, bw, bh) in &canvases {
            for mode in [UiMode::Dark, UiMode::Light] {
                let pal = resolve_palette(UiSystem::M3Expressive, mode);
                let bg = if mode == UiMode::Dark {
                    0xFF14_1E30
                } else {
                    0xFFE8_EEF8
                };

                for style in [StatusBarStyle::TransparentWallpaper, StatusBarStyle::TonalAppBar] {
                    for &(three_btn, drag_y, recents_open, on_wallpaper) in &[
                        (false, 0.0_f32, false, true),
                        (false, 0.0, true, false),
                        (false, 12.0, false, false),
                        (false, 999.0, true, true), // extreme drag clamps cleanly
                        (true, 0.0, false, false),
                    ] {
                        let baseline = Canvas::new_scaled(lw, lh, bw, bh, bg);
                        let mut c = baseline.clone();
                        let mut hb = HitBoxRegistry::new();

                        draw_status_bar_styled(
                            &mut c,
                            &mut hb,
                            &pal,
                            "17:20",
                            "B",
                            120,
                            84,
                            true,
                            style,
                        );
                        draw_system_nav_bar_with_state(
                            &mut c,
                            &mut hb,
                            &pal,
                            NavBarState::new(three_btn, drag_y, recents_open, on_wallpaper),
                        );

                        assert_eq!(c.rgba.len(), (bw as usize) * (bh as usize) * 4);
                        assert_ne!(c.rgba, baseline.rgba);

                        // Top status bar band must have drawn pixels inside bounds.
                        let top_rows_bytes = ((STATUS_BAR_H as usize).min(bh as usize)) * (bw as usize) * 4;
                        assert_ne!(
                            &c.rgba[..top_rows_bytes],
                            &baseline.rgba[..top_rows_bytes],
                            "status bar drew nothing at {lw}x{lh} -> {bw}x{bh}"
                        );

                        // Bottom nav bar band must have drawn pixels inside bounds.
                        let bottom_start = (bh.saturating_sub(80) as usize) * (bw as usize) * 4;
                        assert_ne!(
                            &c.rgba[bottom_start..],
                            &baseline.rgba[bottom_start..],
                            "nav bar drew nothing at {lw}x{lh} -> {bw}x{bh}"
                        );

                        // Zero hitbox overlaps and all hitboxes strictly within logical bounds.
                        assert!(
                            hb.find_overlaps().is_empty(),
                            "hitbox overlaps at {lw}x{lh} -> {bw}x{bh}: {:?}",
                            hb.find_overlaps()
                        );
                        for b in &hb.boxes {
                            assert!(
                                b.x >= 0.0
                                    && b.y >= 0.0
                                    && b.x + b.w <= lw as f32 + 0.01
                                    && b.y + b.h <= lh as f32 + 0.01,
                                "hitbox '{}' out of bounds ({lw}x{lh}): {:?}",
                                b.id,
                                b
                            );
                        }
                    }
                }
            }
        }
    }
}
