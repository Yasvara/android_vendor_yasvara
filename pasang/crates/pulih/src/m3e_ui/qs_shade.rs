// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Android 17 Material 3 Expressive Quick Settings Shade Engine for Pulih Recovery.
//!
//! 100% pure Rust (`std`-only, zero external crates, warning-free under
//! `RUSTFLAGS="-D warnings"`). Renders a top-sliding Quick Settings shade on
//! z-layer `2` above applications (`0`) and modal overlays (`1`).

use super::canvas::{Align, Canvas, HitBoxRegistry, PHONE_H, PHONE_W};
use super::palette::{with_alpha, Palette, UiMode, UiSystem};

/// Z-layer for the Quick Settings Shade (above apps on layer 0 and modals on layer 1).
const QS_LAYER: u8 = 2;

/// Total logical height of the expanded Quick Settings Shade panel.
const SHADE_H: f32 = 680.0;

/// Hit-box identifier for the blurred dismiss region below the Quick Settings Shade panel.
pub const QS_DISMISS_ID: &str = "qs_dismiss";

/// Read-only snapshot of live recovery state rendered inside the Quick Settings Shade.
#[derive(Clone, Debug)]
pub struct QsSnapshot {
    /// Animated pull-down fraction in `0.0..=1.0`.
    pub progress: f32,
    /// Display backlight brightness percentage (`0..=100`).
    pub brightness_pct: u8,
    /// Active panel refresh rate in Hz (e.g., `120`, `90`, `60`).
    pub refresh_hz: u32,
    /// Active theme polarity (`Dark` or `Light`).
    pub mode: UiMode,
    /// Active UI design language (`M3Expressive` or `IosStyle`).
    pub system: UiSystem,
    /// `true` when classic 3-button navigation is active; `false` for Gesture nav.
    pub three_button_nav: bool,
    /// `true` when ADB sideload / USB debug bridge is active.
    pub adb_active: bool,
    /// `true` when Vulkan GPU acceleration is active; `false` for fast CPU path.
    pub gpu_active: bool,
    /// Active A/B boot slot identifier (e.g., `"B"` or `"SLOT B"`).
    pub active_slot: String,
    /// Battery state-of-charge percentage (`0..=100`).
    pub battery_pct: u8,
    /// Battery/SoC thermal reading in degrees Celsius.
    pub temp_c: f32,
}

/// Scales a base alpha channel (`0..=255`) by normalized animation progress `p`.
#[inline]
fn scaled_alpha(base: u8, p: f32) -> u8 {
    ((base as f32) * p).round().clamp(0.0, 255.0) as u8
}

/// Composites a pre-blurred full-viewport RGBA8 backdrop into `c.rgba`
/// proportional to `progress` (`0.0..=1.0`). Returns `true` when a matching
/// backdrop buffer was composited.
fn composite_blurred_backdrop(
    c: &mut Canvas,
    blurred_backdrop: Option<&[u8]>,
    progress: f32,
) -> bool {
    let Some(src) = blurred_backdrop else {
        return false;
    };
    if src.len() != c.rgba.len() || src.is_empty() {
        return false;
    }

    let alpha = (progress * 255.0).round().clamp(0.0, 255.0) as u32;
    if alpha == 0 {
        return false;
    }
    if alpha >= 255 {
        c.rgba.copy_from_slice(src);
        return true;
    }

    let inv = 255 - alpha;
    for (dst_px, src_px) in c.rgba.chunks_exact_mut(4).zip(src.chunks_exact(4)) {
        dst_px[0] = ((src_px[0] as u32 * alpha + dst_px[0] as u32 * inv + 127) / 255) as u8;
        dst_px[1] = ((src_px[1] as u32 * alpha + dst_px[1] as u32 * inv + 127) / 255) as u8;
        dst_px[2] = ((src_px[2] as u32 * alpha + dst_px[2] as u32 * inv + 127) / 255) as u8;
        dst_px[3] = 255;
    }
    true
}

/// Renders the Android 17 Material 3 Expressive Quick Settings Shade onto `c`
/// and registers its layer-2 interactive hit boxes into `hb`.
pub fn render_qs_shade(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    qs: &QsSnapshot,
) {
    draw_qs_shade_with_backdrop(c, hb, pal, qs, None);
}

/// Renders the Android 17 Material 3 Expressive Quick Settings Shade onto `c`,
/// optionally compositing a pre-blurred full-viewport RGBA8 backdrop behind a
/// translucent M3E frosted glass scrim matching the Recents blurred launcher
/// aesthetic, and registers all layer-2 hit boxes into `hb`.
///
/// When `blurred_backdrop` is `Some(rgba)` with length matching `c.rgba.len()`,
/// the blurred buffer is cross-faded by `qs.progress` beneath a tonal frosted
/// veil and a slightly translucent QS panel. The empty blurred region below
/// the panel registers [`QS_DISMISS_ID`] (`"qs_dismiss"`) first on layer 2 so
/// taps outside the shade dismiss it without overlapping interactive QS tiles.
pub fn draw_qs_shade_with_backdrop(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    qs: &QsSnapshot,
    blurred_backdrop: Option<&[u8]>,
) {
    let progress = qs.progress.clamp(0.0, 1.0);
    if progress <= 0.001 {
        return;
    }

    let (logical_w, logical_h) = c.logical_size();
    let w = logical_w.max(PHONE_W) as f32;
    let h = logical_h.max(PHONE_H) as f32;
    let y_offset = -(1.0 - progress) * SHADE_H;

    // 1. Android 17 frosted glass backdrop: composite optional pre-blurred
    //    launcher buffer beneath a translucent M3E frosted scrim.
    let has_backdrop = composite_blurred_backdrop(c, blurred_backdrop, progress);
    if has_backdrop {
        let (scrim_base, frost_base) = match pal.mode {
            UiMode::Dark => (118u8, 38u8),
            UiMode::Light => (68u8, 60u8),
        };
        c.fill_rect(
            0.0,
            0.0,
            w,
            h,
            with_alpha(pal.scrim, scaled_alpha(scrim_base, progress)),
        );
        c.fill_rect(
            0.0,
            0.0,
            w,
            h,
            with_alpha(pal.surface_container_low, scaled_alpha(frost_base, progress)),
        );
    } else {
        let scrim_alpha = scaled_alpha(176, progress);
        c.fill_rect(0.0, 0.0, w, h, with_alpha(pal.scrim, scrim_alpha));
    }

    // Register dismiss hitbox for the empty blurred area below the QS panel
    // first on QS_LAYER so it sits cleanly behind all interactive QS controls.
    let panel_bottom = (y_offset + SHADE_H).clamp(0.0, h);
    let dismiss_h = h - panel_bottom;
    if dismiss_h > 1.0 {
        hb.register(QS_DISMISS_ID, QS_LAYER, 0.0, panel_bottom, w, dismiss_h);
    }

    // 2. Main M3E Quick Settings Shade panel sliding from the top.
    let panel_bg = if has_backdrop {
        let panel_alpha = match pal.mode {
            UiMode::Dark => 224u8,
            UiMode::Light => 232u8,
        };
        with_alpha(pal.surface_container_low, panel_alpha)
    } else {
        pal.surface_container_low
    };
    c.fill_rrect_corners(
        0.0,
        y_offset,
        w,
        SHADE_H,
        [0.0, 0.0, 36.0, 36.0],
        panel_bg,
    );
    // Subtle frosted glass bottom contour highlight for crisp separation over the scrim.
    if has_backdrop {
        c.draw_line(
            36.0,
            y_offset + SHADE_H - 2.5,
            w - 36.0,
            y_offset + SHADE_H - 2.5,
            1.0,
            with_alpha(pal.on_surface, 26),
        );
    }
    c.draw_line(
        36.0,
        y_offset + SHADE_H - 1.0,
        w - 36.0,
        y_offset + SHADE_H - 1.0,
        1.5,
        with_alpha(pal.outline_variant, if has_backdrop { 175 } else { 150 }),
    );

    // 3. Top status row: Clock, Battery % + Temp °C, and Active Slot badge.
    draw_status_row(c, pal, qs, y_offset);

    // 4. Thick M3E Brightness Pill Slider.
    draw_brightness_slider(c, hb, pal, qs.brightness_pct, y_offset);

    // 5. 2x3 Expressive QS Pill Tiles (large 28px rounded pills, zero overlap).
    draw_qs_tile_grid(c, hb, pal, qs, y_offset);

    // 6. Footer action row (GPU chip, Settings, Reboot Menu) & bottom drag handle.
    draw_footer_and_handle(c, hb, pal, qs.gpu_active, y_offset);
}

/// Renders the top status row (`"12:00"`, Battery `%` + Temp `°C`, Active Slot badge).
fn draw_status_row(c: &mut Canvas, pal: &Palette, qs: &QsSnapshot, y_offset: f32) {
    let row_y = y_offset + 32.0;

    // Clock on the left.
    c.draw_text(28.0, row_y + 2.0, "12:00", 2.4, pal.on_surface, Align::Left);

    // Active Slot badge on the far right (`SLOT B`).
    let slot_trimmed = qs.active_slot.trim();
    let slot_label = if slot_trimmed.is_empty() {
        "SLOT A".to_string()
    } else if slot_trimmed.to_ascii_uppercase().starts_with("SLOT") {
        slot_trimmed.to_ascii_uppercase()
    } else {
        format!("SLOT {}", slot_trimmed.to_ascii_uppercase())
    };
    let badge_w = 102.0;
    let badge_h = 30.0;
    let badge_x = PHONE_W as f32 - 24.0 - badge_w;
    let badge_y = row_y - 2.0;
    c.fill_rrect(
        badge_x,
        badge_y,
        badge_w,
        badge_h,
        15.0,
        pal.tertiary_container,
    );
    c.draw_text(
        badge_x + badge_w * 0.5,
        badge_y + 10.0,
        &slot_label,
        1.5,
        pal.on_tertiary_container,
        Align::Center,
    );

    // Battery icon + percentage and temperature in °C in the center-right.
    let batt = qs.battery_pct.min(100);
    let batt_x = 186.0;
    let batt_cy = row_y + 13.0;
    draw_battery_icon(c, batt_x, batt_cy, batt, pal);

    let batt_text = format!("{batt}%");
    c.draw_text(
        batt_x + 22.0,
        row_y + 8.0,
        &batt_text,
        1.55,
        pal.on_surface,
        Align::Left,
    );

    // Temperature reading with crisp vector degree ring before 'C'.
    let temp_val = format!("{:.1}", qs.temp_c);
    let temp_right_x = badge_x - 16.0;
    c.draw_text(
        temp_right_x,
        row_y + 8.0,
        "C",
        1.55,
        pal.on_surface_variant,
        Align::Right,
    );
    // Degree ring just left of 'C' (char width = 6.0 * 1.55 = 9.3).
    let deg_cx = temp_right_x - 12.5;
    let deg_cy = row_y + 10.5;
    c.stroke_circle(deg_cx, deg_cy, 2.2, 1.3, pal.on_surface_variant);
    c.draw_text(
        deg_cx - 4.5,
        row_y + 8.0,
        &temp_val,
        1.55,
        pal.on_surface_variant,
        Align::Right,
    );
}

/// Renders the thick M3E Brightness Pill Slider (`qs_brightness_slider`).
fn draw_brightness_slider(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    brightness_pct: u8,
    y_offset: f32,
) {
    let pct = brightness_pct.min(100);
    let frac = pct as f32 / 100.0;

    let sx = 24.0;
    let sy = y_offset + 96.0;
    let sw = 492.0;
    let sh = 62.0;
    let sr = sh * 0.5;

    // Inactive full pill track.
    c.fill_rrect(sx, sy, sw, sh, sr, pal.surface_container_highest);

    // Active filled pill track (minimum width keeps the sun icon well intact).
    let fill_w = sh + frac * (sw - sh);
    c.fill_rrect(sx, sy, fill_w, sh, sr, pal.primary);

    // Sun icon anchored at the left end of the active fill.
    draw_sun_icon(c, sx + sr, sy + sr, 13.0, pal.on_primary);

    // Subtle M3E vertical handle bar near the right edge of the fill when space allows.
    if fill_w < sw - 74.0 {
        c.fill_rrect(
            sx + fill_w - 16.0,
            sy + 19.0,
            4.0,
            24.0,
            2.0,
            with_alpha(pal.on_primary, 190),
        );
    }

    // Live brightness percentage readout on the right side of the pill.
    let pct_label = format!("{pct}%");
    let label_color = if fill_w >= sw - 78.0 {
        pal.on_primary
    } else {
        pal.on_surface
    };
    c.draw_text(
        sx + sw - 22.0,
        sy + 24.0,
        &pct_label,
        1.75,
        label_color,
        Align::Right,
    );

    hb.register("qs_brightness_slider", QS_LAYER, sx, sy, sw, sh);
}

/// Renders the 2x3 Expressive QS Pill Tiles with zero overlap.
fn draw_qs_tile_grid(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    qs: &QsSnapshot,
    y_offset: f32,
) {
    let hz_label = match qs.refresh_hz {
        120 => "120HZ".to_string(),
        90 => "90HZ".to_string(),
        60 => "60HZ".to_string(),
        other => format!("{other}HZ"),
    };
    let theme_label = match qs.mode {
        UiMode::Dark => "DARK",
        UiMode::Light => "LIGHT",
    };
    let style_label = match qs.system {
        UiSystem::M3Expressive => "M3E 17",
        UiSystem::IosStyle => "IOS",
    };
    let nav_label = if qs.three_button_nav {
        "3-BTN"
    } else {
        "GESTURE"
    };

    let tiles: [(&str, &str, &str, bool, QsTileIcon); 6] = [
        (
            "qs_tile_hz",
            &hz_label,
            "Refresh",
            qs.refresh_hz > 60,
            QsTileIcon::Refresh,
        ),
        (
            "qs_tile_theme",
            theme_label,
            "Appearance",
            qs.mode == UiMode::Dark,
            if qs.mode == UiMode::Dark {
                QsTileIcon::Moon
            } else {
                QsTileIcon::Sun
            },
        ),
        (
            "qs_tile_style",
            style_label,
            "Design",
            qs.system == UiSystem::M3Expressive,
            QsTileIcon::Design,
        ),
        (
            "qs_tile_nav",
            nav_label,
            "Navigation",
            !qs.three_button_nav,
            QsTileIcon::Nav,
        ),
        (
            "qs_tile_adb",
            "ADB",
            "Sideload",
            qs.adb_active,
            QsTileIcon::Adb,
        ),
        (
            "qs_tile_fastbootd",
            "FASTBOOTD",
            "Userspace",
            false,
            QsTileIcon::Fastbootd,
        ),
    ];

    const MARGIN_X: f32 = 24.0;
    const COL_GAP: f32 = 14.0;
    const ROW_GAP: f32 = 16.0;
    const TILE_W: f32 = 239.0;
    const TILE_H: f32 = 104.0;
    const TILE_R: f32 = 28.0;
    let start_y = y_offset + 180.0;

    for (idx, &(id, title, subtitle, active, icon)) in tiles.iter().enumerate() {
        let col = (idx % 2) as f32;
        let row = (idx / 2) as f32;
        let tx = MARGIN_X + col * (TILE_W + COL_GAP);
        let ty = start_y + row * (TILE_H + ROW_GAP);

        let (bg, icon_well, icon_fg, title_fg, sub_fg) = if active {
            (
                pal.primary_container,
                pal.primary,
                pal.on_primary,
                pal.on_primary_container,
                with_alpha(pal.on_primary_container, 205),
            )
        } else {
            (
                pal.surface_container_high,
                pal.surface_container_highest,
                pal.on_surface_variant,
                pal.on_surface,
                pal.on_surface_variant,
            )
        };

        // Expressive 28px rounded pill tile.
        c.fill_rrect(tx, ty, TILE_W, TILE_H, TILE_R, bg);

        // Circular icon container on the left of the pill.
        let ic_cx = tx + 38.0;
        let ic_cy = ty + TILE_H * 0.5;
        c.fill_circle(ic_cx, ic_cy, 22.0, icon_well);
        draw_tile_icon(c, icon, ic_cx, ic_cy, icon_fg);

        // Primary label & secondary subtitle.
        let text_x = tx + 72.0;
        c.draw_text(text_x, ty + 30.0, title, 1.85, title_fg, Align::Left);
        c.draw_text(text_x, ty + 58.0, subtitle, 1.45, sub_fg, Align::Left);

        hb.register(id, QS_LAYER, tx, ty, TILE_W, TILE_H);
    }
}

/// Renders the bottom footer action row (GPU chip, Settings, Reboot Menu) and drag handle.
fn draw_footer_and_handle(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    gpu_active: bool,
    y_offset: f32,
) {
    let footer_y = y_offset + 548.0;
    let btn_h = 56.0;
    let btn_r = btn_h * 0.5;

    // 1. GPU status chip on the left (`GPU: VULKAN` or `CPU: FAST`).
    let chip_x = 24.0;
    let chip_y = footer_y + 4.0;
    let chip_w = 216.0;
    let chip_h = 48.0;
    let (chip_bg, chip_fg, dot_color, chip_text) = if gpu_active {
        (
            pal.secondary_container,
            pal.on_secondary_container,
            pal.ios_green,
            "GPU: VULKAN",
        )
    } else {
        (
            pal.surface_container_high,
            pal.on_surface_variant,
            pal.ios_orange,
            "CPU: FAST",
        )
    };
    c.fill_rrect(chip_x, chip_y, chip_w, chip_h, chip_h * 0.5, chip_bg);
    c.fill_circle(chip_x + 22.0, chip_y + chip_h * 0.5, 5.0, dot_color);
    c.draw_text(
        chip_x + 36.0,
        chip_y + 18.0,
        chip_text,
        1.55,
        chip_fg,
        Align::Left,
    );

    // 2. Settings button (`qs_open_settings`).
    let set_x = 264.0;
    let set_w = 118.0;
    c.fill_rrect(
        set_x,
        footer_y,
        set_w,
        btn_h,
        btn_r,
        pal.surface_container_high,
    );
    c.draw_icon(
        "settings",
        set_x + 26.0,
        footer_y + btn_h * 0.5,
        22.0,
        pal.on_surface,
    );
    c.draw_text(
        set_x + 44.0,
        footer_y + 23.0,
        "SETTINGS",
        1.3,
        pal.on_surface,
        Align::Left,
    );
    hb.register("qs_open_settings", QS_LAYER, set_x, footer_y, set_w, btn_h);

    // 3. Reboot Menu button (`qs_open_reboot`).
    let reb_x = 394.0;
    let reb_w = 122.0;
    c.fill_rrect(
        reb_x,
        footer_y,
        reb_w,
        btn_h,
        btn_r,
        with_alpha(pal.error, 48),
    );
    c.stroke_rrect(
        reb_x,
        footer_y,
        reb_w,
        btn_h,
        btn_r,
        1.5,
        with_alpha(pal.error, 150),
    );
    c.draw_icon(
        "power",
        reb_x + 26.0,
        footer_y + btn_h * 0.5,
        22.0,
        pal.error,
    );
    c.draw_text(
        reb_x + 46.0,
        footer_y + 23.0,
        "REBOOT",
        1.35,
        pal.error,
        Align::Left,
    );
    hb.register("qs_open_reboot", QS_LAYER, reb_x, footer_y, reb_w, btn_h);

    // 4. Drag handle pill (`qs_close_handle`) at the bottom edge of the shade.
    let handle_w = 96.0;
    let handle_h = 6.0;
    let handle_x = (PHONE_W as f32 - handle_w) * 0.5;
    let handle_y = y_offset + SHADE_H - 26.0;
    c.fill_rrect(
        handle_x,
        handle_y,
        handle_w,
        handle_h,
        3.0,
        with_alpha(pal.on_surface_variant, 185),
    );
    hb.register(
        "qs_close_handle",
        QS_LAYER,
        160.0,
        y_offset + SHADE_H - 56.0,
        220.0,
        52.0,
    );
}

/// Vector icon variants for the 2x3 Quick Settings tiles.
#[derive(Clone, Copy)]
enum QsTileIcon {
    Refresh,
    Moon,
    Sun,
    Design,
    Nav,
    Adb,
    Fastbootd,
}

/// Draws a compact anti-aliased vector icon centered at `(cx, cy)` inside a QS tile well.
fn draw_tile_icon(c: &mut Canvas, icon: QsTileIcon, cx: f32, cy: f32, color: u32) {
    match icon {
        QsTileIcon::Refresh => {
            c.draw_icon("reboot", cx, cy, 24.0, color);
        }
        QsTileIcon::Sun => {
            draw_sun_icon(c, cx, cy, 11.0, color);
        }
        QsTileIcon::Moon => {
            // Crescent moon built from stroked arc outline + star accent.
            c.stroke_circle(cx - 1.5, cy, 8.0, 2.3, color);
            c.fill_circle(cx + 5.5, cy - 5.5, 2.0, color);
        }
        QsTileIcon::Design => {
            // M3E expressive 4-petal / 2x2 rounded shape glyph.
            c.fill_circle(cx - 5.0, cy - 5.0, 3.6, color);
            c.fill_circle(cx + 5.0, cy - 5.0, 3.6, color);
            c.fill_circle(cx - 5.0, cy + 5.0, 3.6, color);
            c.fill_rrect(cx + 1.4, cy + 1.4, 7.2, 7.2, 2.2, color);
        }
        QsTileIcon::Nav => {
            // Bottom gesture pill with subtle screen frame.
            c.stroke_rrect(cx - 9.0, cy - 8.0, 18.0, 16.0, 3.5, 2.0, color);
            c.draw_line(cx - 5.0, cy + 4.0, cx + 5.0, cy + 4.0, 2.4, color);
        }
        QsTileIcon::Adb => {
            c.draw_icon("adb", cx, cy, 24.0, color);
        }
        QsTileIcon::Fastbootd => {
            // Stylized lightning / fastboot flash bolt.
            let pts = [
                (cx + 1.5, cy - 9.5),
                (cx - 5.5, cy + 0.5),
                (cx + 0.5, cy + 0.5),
                (cx - 1.5, cy + 9.5),
                (cx + 5.5, cy - 0.5),
                (cx - 0.5, cy - 0.5),
            ];
            c.fill_polygon(&pts, color);
        }
    }
}

/// Draws a crisp 8-ray vector sun icon centered at `(cx, cy)`.
fn draw_sun_icon(c: &mut Canvas, cx: f32, cy: f32, radius: f32, color: u32) {
    c.fill_circle(cx, cy, radius * 0.44, color);
    let inner = radius * 0.68;
    let outer = radius * 1.02;
    for k in 0..8 {
        let ang = k as f32 * core::f32::consts::FRAC_PI_4;
        c.draw_line(
            cx + ang.cos() * inner,
            cy + ang.sin() * inner,
            cx + ang.cos() * outer,
            cy + ang.sin() * outer,
            2.1,
            color,
        );
    }
}

/// Draws a compact horizontal battery icon with charge level fill.
fn draw_battery_icon(c: &mut Canvas, x: f32, cy: f32, pct: u8, pal: &Palette) {
    let bw = 16.0;
    let bh = 10.0;
    let by = cy - bh * 0.5;
    c.stroke_rrect(x, by, bw, bh, 2.2, 1.4, pal.on_surface);
    c.fill_rect(x + bw + 0.5, cy - 2.2, 2.0, 4.4, pal.on_surface);

    let fill_max = bw - 4.0;
    let fill_w = (fill_max * (pct.min(100) as f32 / 100.0)).max(1.5);
    let fill_color = if pct <= 15 {
        pal.error
    } else if pct <= 35 {
        pal.ios_orange
    } else {
        pal.ios_green
    };
    c.fill_rrect(x + 2.0, by + 2.0, fill_w, bh - 4.0, 1.0, fill_color);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m3e_ui::canvas::{BUF_H_2X, BUF_W_2X};
    use crate::m3e_ui::palette::resolve_palette;

    fn sample_snapshot(progress: f32) -> QsSnapshot {
        QsSnapshot {
            progress,
            brightness_pct: 72,
            refresh_hz: 120,
            mode: UiMode::Dark,
            system: UiSystem::M3Expressive,
            three_button_nav: false,
            adb_active: true,
            gpu_active: true,
            active_slot: "B".to_string(),
            battery_pct: 84,
            temp_c: 34.5,
        }
    }

    fn synthetic_blurred_backdrop(w: u32, h: u32) -> Vec<u8> {
        let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y as usize) * (w as usize) + (x as usize)) * 4;
                rgba[idx] = ((x * 190) / w.max(1) + 40) as u8;
                rgba[idx + 1] = ((y * 160) / h.max(1) + 50) as u8;
                rgba[idx + 2] = 185;
                rgba[idx + 3] = 255;
            }
        }
        rgba
    }

    #[test]
    fn qs_shade_has_zero_hitbox_overlaps_at_full_expansion() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let mut c = Canvas::new(PHONE_W, PHONE_H, pal.surface);
        let mut hb = HitBoxRegistry::new();
        let qs = sample_snapshot(1.0);

        render_qs_shade(&mut c, &mut hb, &pal, &qs);

        let overlaps = hb.find_overlaps();
        assert!(
            overlaps.is_empty(),
            "expected 0 hitbox overlaps at progress=1.0, found: {overlaps:?}"
        );

        let expected_ids = [
            QS_DISMISS_ID,
            "qs_brightness_slider",
            "qs_tile_hz",
            "qs_tile_theme",
            "qs_tile_style",
            "qs_tile_nav",
            "qs_tile_adb",
            "qs_tile_fastbootd",
            "qs_open_settings",
            "qs_open_reboot",
            "qs_close_handle",
        ];
        assert_eq!(hb.boxes.len(), expected_ids.len());
        assert_eq!(
            hb.boxes[0].id, QS_DISMISS_ID,
            "qs_dismiss must be registered first so it sits cleanly behind interactive QS tiles"
        );
        for id in expected_ids {
            let b = hb
                .boxes
                .iter()
                .find(|box_item| box_item.id == id)
                .unwrap_or_else(|| panic!("missing hitbox: {id}"));
            assert_eq!(b.layer, QS_LAYER, "hitbox {id} must be on layer 2");
            let hit = hb.hit_test(b.x + b.w * 0.5, b.y + b.h * 0.5);
            assert_eq!(
                hit.map(|h| h.id.as_str()),
                Some(id),
                "center of {id} must hit-test to itself"
            );
        }
    }

    #[test]
    fn qs_shade_registers_no_hitboxes_when_closed_and_zero_overlaps_mid_slide() {
        let pal = resolve_palette(UiSystem::IosStyle, UiMode::Light);
        let mut c = Canvas::new(PHONE_W, PHONE_H, pal.surface);
        let mut hb = HitBoxRegistry::new();

        render_qs_shade(&mut c, &mut hb, &pal, &sample_snapshot(0.0));
        assert!(hb.boxes.is_empty());

        let mut mid = sample_snapshot(0.5);
        mid.mode = UiMode::Light;
        mid.system = UiSystem::IosStyle;
        mid.refresh_hz = 60;
        mid.three_button_nav = true;
        mid.adb_active = false;
        mid.gpu_active = false;
        mid.brightness_pct = 100;
        mid.battery_pct = 12;

        render_qs_shade(&mut c, &mut hb, &pal, &mid);
        assert!(hb.find_overlaps().is_empty());
        assert_eq!(hb.boxes.len(), 11);
    }

    #[test]
    fn qs_shade_renders_cleanly_at_540x1200_and_640x1386_with_zero_overlapping_hitboxes() {
        let tile_ids = [
            "qs_tile_hz",
            "qs_tile_theme",
            "qs_tile_style",
            "qs_tile_nav",
            "qs_tile_adb",
            "qs_tile_fastbootd",
        ];

        for &(buf_w, buf_h, mode) in &[
            (PHONE_W, PHONE_H, UiMode::Dark),
            (PHONE_W, PHONE_H, UiMode::Light),
            (BUF_W_2X, BUF_H_2X, UiMode::Dark),
            (BUF_W_2X, BUF_H_2X, UiMode::Light),
        ] {
            let pal = resolve_palette(UiSystem::M3Expressive, mode);
            let mut c = Canvas::new_scaled(PHONE_W, PHONE_H, buf_w, buf_h, pal.surface);
            let mut hb = HitBoxRegistry::new();
            let mut qs = sample_snapshot(1.0);
            qs.mode = mode;

            let backdrop = synthetic_blurred_backdrop(buf_w, buf_h);
            let initial_px = [c.rgba[0], c.rgba[1], c.rgba[2], c.rgba[3]];

            draw_qs_shade_with_backdrop(&mut c, &mut hb, &pal, &qs, Some(&backdrop));

            assert_eq!(c.w, buf_w);
            assert_eq!(c.h, buf_h);
            assert_eq!(c.rgba.len(), (buf_w as usize) * (buf_h as usize) * 4);

            // Zero overlapping hitboxes across the entire shade.
            let overlaps = hb.find_overlaps();
            assert!(
                overlaps.is_empty(),
                "expected 0 overlaps at {buf_w}x{buf_h} ({mode:?}), found: {overlaps:?}"
            );

            // Every QS tile hit-tests cleanly to itself on QS_LAYER.
            for id in tile_ids {
                let b = hb
                    .boxes
                    .iter()
                    .find(|item| item.id == id)
                    .unwrap_or_else(|| panic!("missing tile hitbox {id} at {buf_w}x{buf_h}"));
                assert_eq!(b.layer, QS_LAYER);
                let hit = hb.hit_test(b.x + b.w * 0.5, b.y + b.h * 0.5);
                assert_eq!(hit.map(|h| h.id.as_str()), Some(id));
            }

            // Tapping the empty blurred area below the QS panel hits `qs_dismiss`.
            let dismiss_hit = hb.hit_test(PHONE_W as f32 * 0.5, SHADE_H + 120.0);
            assert_eq!(
                dismiss_hit.map(|h| h.id.as_str()),
                Some(QS_DISMISS_ID),
                "tap below QS shade must hit qs_dismiss at {buf_w}x{buf_h}"
            );

            // Verify blurred backdrop + frosted scrim visibly composited below the panel.
            let sample_x = (buf_w / 2) as usize;
            let sample_y = ((buf_h as f32) * 0.80) as usize;
            let idx = (sample_y * (buf_w as usize) + sample_x) * 4;
            let rendered_px = &c.rgba[idx..idx + 4];
            let raw_backdrop_px = &backdrop[idx..idx + 4];
            assert_ne!(
                rendered_px, &initial_px,
                "frosted blurred backdrop must alter pixels below QS shade at {buf_w}x{buf_h}"
            );
            assert_ne!(
                rendered_px, raw_backdrop_px,
                "translucent M3E frosted scrim must tint the blurred backdrop at {buf_w}x{buf_h}"
            );
        }

        // Mismatched backdrop slice length must fall back gracefully without panicking.
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let mut c = Canvas::new_scaled(PHONE_W, PHONE_H, BUF_W_2X, BUF_H_2X, pal.surface);
        let mut hb = HitBoxRegistry::new();
        let bad_backdrop = vec![128u8; 64];
        draw_qs_shade_with_backdrop(
            &mut c,
            &mut hb,
            &pal,
            &sample_snapshot(0.75),
            Some(&bad_backdrop),
        );
        assert!(hb.find_overlaps().is_empty());
        assert_eq!(
            hb.hit_test(PHONE_W as f32 * 0.5, PHONE_H as f32 - 80.0)
                .map(|h| h.id.as_str()),
            Some(QS_DISMISS_ID)
        );
    }
}
