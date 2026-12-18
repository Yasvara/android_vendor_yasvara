// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust core screen renderers and navigation overlays for Pulih Recovery
//! (`screens_core.rs`).
//!
//! 100% `std`-only, zero external crates, and warning-free under Android Soong
//! `lints: "vendor"`.

use super::canvas::*;
use super::files_engine::PulihFileManager;
use super::palette::{with_alpha, *};
use super::{NavMode, PulihUiState, MAIN_PAGER_SCREENS};

/// Logical portrait canvas width (540x1200 reference coordinate space).
const LOGICAL_W: f32 = 540.0;

/// Content viewport top (below fixed header bar).
const CONTENT_TOP: f32 = 116.0;

/// Content viewport bottom (strictly above bottom toolbar).
const CONTENT_BOTTOM: f32 = 1054.0;

fn trunc_chars(s: &str, max_c: usize) -> String {
    let cnt = s.chars().count();
    if cnt <= max_c {
        return s.to_string();
    }
    if max_c <= 2 {
        return s.chars().take(max_c).collect();
    }
    let mut out: String = s.chars().take(max_c - 2).collect();
    out.push_str("..");
    out
}

/// Renders a subtle horizontal pager dot indicator in the top status strip
/// for screens in [`MAIN_PAGER_SCREENS`].
pub fn draw_pager_dots(c: &mut Canvas, p: &Palette, active_screen: usize) {
    let Some(active_idx) = MAIN_PAGER_SCREENS.iter().position(|&s| s == active_screen) else {
        return;
    };
    let count = MAIN_PAGER_SCREENS.len();
    let dot_r = 3.2;
    let active_w = 18.0;
    let gap = 7.0;
    let total_w = (count.saturating_sub(1) as f32) * (dot_r * 2.0 + gap) + active_w;
    let mut x = (LOGICAL_W - total_w) * 0.5;
    let cy = 27.0;
    for i in 0..count {
        if i == active_idx {
            c.fill_rrect(x, cy - dot_r, active_w, dot_r * 2.0, dot_r, p.primary);
            x += active_w + gap;
        } else {
            c.fill_circle(
                x + dot_r,
                cy,
                dot_r,
                with_alpha(p.on_surface_variant, 115),
            );
            x += dot_r * 2.0 + gap;
        }
    }
}

/// Renders the Material 3 Expressive floating bottom toolbar and companion FAB.
pub fn draw_m3e_bottom_toolbar(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    active_screen: usize,
    nav_mode: NavMode,
) {
    let (tb_y, tb_h, btn_pad, fab_r) = if nav_mode == NavMode::ThreeButton {
        (1058.0, 80.0, 10.0, 26.0)
    } else {
        (1074.0, 84.0, 12.0, 28.0)
    };
    let pill_r = tb_h * 0.5;
    c.fill_rrect(36.0, tb_y, 376.0, tb_h, pill_r, p.surface_container_highest);
    let tb_icons = ["home", "folder", "globe", "settings"];
    let active_tab = match active_screen {
        0 => 0,
        1 => 1,
        2 => 2,
        4 => 3,
        _ => 99,
    };
    for (idx, ic) in tb_icons.iter().enumerate() {
        let bx = 54.0 + idx as f32 * 88.0;
        let active = idx == active_tab;
        let (bg, fg) = if active {
            (p.primary_container, p.on_primary_container)
        } else {
            (p.surface_container_high, p.on_surface_variant)
        };
        c.fill_rrect(bx, tb_y + btn_pad, 76.0, 60.0, 30.0, bg);
        c.draw_icon(ic, bx + 38.0, tb_y + tb_h * 0.5, 28.0, fg);
        hb.register(
            format!("toolbar_btn_{idx}"),
            0,
            bx,
            tb_y + btn_pad,
            76.0,
            60.0,
        );
    }
    // Companion vibrant Install FAB
    c.fill_rrect(424.0, tb_y, 84.0, tb_h, fab_r, p.primary);
    c.draw_icon("install", 466.0, tb_y + tb_h * 0.5, 34.0, p.on_primary);
    hb.register("toolbar_fab", 0, 424.0, tb_y, 84.0, tb_h);
}

/// Renders the iOS-style translucent bottom tab bar (and home indicator in Gesture mode).
pub fn draw_ios_bottom_bar(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    active_screen: usize,
    nav_mode: NavMode,
) {
    let is_3btn = nav_mode == NavMode::ThreeButton;
    let bar_y = if is_3btn { 1062.0 } else { 1076.0 };
    let bar_h = if is_3btn { 84.0 } else { 124.0 };
    c.fill_rect(
        0.0,
        bar_y,
        LOGICAL_W,
        bar_h,
        with_alpha(p.surface_container, 232),
    );
    c.fill_rect(0.0, bar_y, LOGICAL_W, 1.0, p.outline_variant);
    let tabs = [
        ("Home", "home"),
        ("Files", "folder"),
        ("Browser", "globe"),
        ("Settings", "settings"),
    ];
    let active_tab = match active_screen {
        0 => 0,
        1 => 1,
        2 => 2,
        4 => 3,
        _ => 99,
    };
    let tab_w = LOGICAL_W / tabs.len() as f32;
    for (idx, (label, icon)) in tabs.iter().enumerate() {
        let tx = idx as f32 * tab_w;
        let fg = if idx == active_tab {
            p.primary
        } else {
            p.on_surface_variant
        };
        if is_3btn {
            c.draw_icon(icon, tx + tab_w * 0.5, bar_y + 30.0, 26.0, fg);
            c.draw_text(
                tx + tab_w * 0.5,
                bar_y + 56.0,
                label,
                1.45,
                fg,
                Align::Center,
            );
            hb.register(
                format!("ios_tab_{idx}"),
                0,
                tx + 6.0,
                bar_y + 6.0,
                tab_w - 12.0,
                72.0,
            );
        } else {
            c.draw_icon(icon, tx + tab_w * 0.5, bar_y + 38.0, 28.0, fg);
            c.draw_text(
                tx + tab_w * 0.5,
                bar_y + 66.0,
                label,
                1.5,
                fg,
                Align::Center,
            );
            hb.register(
                format!("ios_tab_{idx}"),
                0,
                tx + 6.0,
                bar_y + 8.0,
                tab_w - 12.0,
                80.0,
            );
        }
    }
    if !is_3btn {
        c.fill_rrect(192.0, 1176.0, 156.0, 6.0, 3.0, p.on_surface_variant);
    }
}

/// Renders the classic Android 3-button navigation bar (Back, Home, Recents).
pub fn draw_three_button_navbar(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    st: &PulihUiState,
) {
    c.fill_rect(0.0, 1148.0, LOGICAL_W, 52.0, p.surface_container_low);
    c.fill_rect(0.0, 1148.0, LOGICAL_W, 1.0, p.outline_variant);

    let cy = 1174.0;
    // Left: Back triangle (<)
    let back_cx = 108.0;
    let back_pts = [
        (back_cx + 7.5, cy - 9.0),
        (back_cx - 8.5, cy),
        (back_cx + 7.5, cy + 9.0),
        (back_cx + 7.5, cy - 9.0),
    ];
    c.draw_polyline(&back_pts, 2.4, p.on_surface_variant);
    hb.register("nav3_back", 0, 40.0, 1152.0, 136.0, 44.0);

    // Center: Home circle (O)
    let home_cx = 270.0;
    c.stroke_circle(home_cx, cy, 9.5, 2.4, p.on_surface);
    hb.register("nav3_home", 0, 202.0, 1152.0, 136.0, 44.0);

    // Right: Recents rounded square ([])
    let rec_cx = 432.0;
    let rec_fg = if st.recents_open {
        c.fill_rrect(392.0, 1156.0, 80.0, 36.0, 18.0, p.primary_container);
        p.on_primary_container
    } else {
        p.on_surface_variant
    };
    c.stroke_rrect(rec_cx - 9.0, cy - 9.0, 18.0, 18.0, 4.0, 2.4, rec_fg);
    hb.register("nav3_recents", 0, 364.0, 1152.0, 136.0, 44.0);
}

/// Renders the Recent Apps 3x3 screen switcher modal overlay.
pub fn draw_recents_overlay(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    st: &PulihUiState,
) {
    c.fill_rect(0.0, 0.0, LOGICAL_W, 1144.0, with_alpha(p.scrim, 180));
    c.fill_rrect(20.0, 120.0, 500.0, 996.0, 28.0, p.surface_container_low);
    c.stroke_rrect(20.0, 120.0, 500.0, 996.0, 28.0, 1.2, p.outline_variant);

    c.draw_text(42.0, 148.0, "RECENT APPS", 2.2, p.on_surface, Align::Left);
    c.draw_text(
        42.0,
        180.0,
        "TAP A CARD TO SWITCH SCREEN",
        1.4,
        p.on_surface_variant,
        Align::Left,
    );

    let mut apps: Vec<(&'static str, &'static str)> = Vec::with_capacity(9);
    apps.push(("Home", "home"));
    for idx in 1..=8 {
        if let Some(m) = super::apps::AppManifest::by_screen_id(idx) {
            apps.push((m.title, m.icon));
        }
    }
    let col_w = 146.0;
    let col_gap = 15.0;
    let row_h = 236.0;
    let row_gap = 16.0;
    for (idx, (title, icon)) in apps.iter().enumerate() {
        let col = (idx % 3) as f32;
        let row = (idx / 3) as f32;
        let cx = 36.0 + col * (col_w + col_gap);
        let cy = 224.0 + row * (row_h + row_gap);
        let active = idx == st.screen;
        let (card_bg, title_fg) = if active {
            (p.primary_container, p.on_primary_container)
        } else {
            (p.surface_container_high, p.on_surface)
        };
        c.fill_rrect(cx, cy, col_w, row_h, 22.0, card_bg);
        if active {
            c.stroke_rrect(cx, cy, col_w, row_h, 22.0, 2.0, p.primary);
        } else {
            c.stroke_rrect(cx, cy, col_w, row_h, 22.0, 1.0, p.outline_variant);
        }
        c.fill_rrect(cx + 12.0, cy + 14.0, col_w - 24.0, 134.0, 14.0, p.surface);
        c.draw_icon(
            icon,
            cx + col_w * 0.5,
            cy + 81.0,
            38.0,
            if active {
                p.primary
            } else {
                p.on_surface_variant
            },
        );
        c.draw_text(
            cx + col_w * 0.5,
            cy + 166.0,
            title,
            1.65,
            title_fg,
            Align::Center,
        );
        let badge = if active { "ACTIVE" } else { "OPEN" };
        c.draw_text(
            cx + col_w * 0.5,
            cy + 198.0,
            badge,
            1.2,
            if active {
                p.primary
            } else {
                p.on_surface_variant
            },
            Align::Center,
        );
        hb.register(format!("recents_scr_{idx}"), 1, cx, cy, col_w, row_h);
    }

    c.fill_rrect(36.0, 1020.0, 468.0, 64.0, 32.0, p.primary);
    c.draw_text(270.0, 1044.0, "CLOSE", 2.0, p.on_primary, Align::Center);
    hb.register("recents_close", 1, 36.0, 1020.0, 468.0, 64.0);
}

/// Renders the OrangeFox / TWRP-style Reboot & Power modal sheet on Layer 1.
pub fn draw_reboot_sheet(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    st: &PulihUiState,
) {
    c.fill_rect(0.0, 0.0, LOGICAL_W, 1144.0, with_alpha(p.scrim, 185));

    let sx = 20.0;
    let sy = 216.0;
    let sw = 500.0;
    let sh = 824.0; // ends at 1040.0 (< 1148)
    let r = if matches!(st.system, UiSystem::IosStyle) {
        24.0
    } else {
        30.0
    };
    c.fill_rrect(sx, sy, sw, sh, r, p.surface_container_low);
    c.stroke_rrect(sx, sy, sw, sh, r, 1.5, p.outline_variant);
    c.fill_rrect(236.0, sy + 14.0, 68.0, 6.0, 3.0, p.outline_variant);

    c.draw_text(
        42.0,
        sy + 38.0,
        "REBOOT & POWER",
        2.35,
        p.on_surface,
        Align::Left,
    );
    let sub = format!("ACTIVE SLOT: {}  |  {}", st.active_slot, st.device_model);
    let sub_txt = trunc_chars(&sub, 42);
    c.draw_text(
        42.0,
        sy + 72.0,
        &sub_txt,
        1.4,
        p.on_surface_variant,
        Align::Left,
    );

    let slot_btn_lbl = format!("SWITCH ACTIVE SLOT (CURRENT: {})", st.active_slot);
    let actions: [(&str, &str, &str, u32, u32); 6] = [
        ("reboot_system", "REBOOT SYSTEM", "reboot", p.primary, p.on_primary),
        (
            "reboot_recovery",
            "REBOOT RECOVERY",
            "reboot",
            p.surface_container_high,
            p.on_surface,
        ),
        (
            "reboot_bootloader",
            "REBOOT BOOTLOADER",
            "adb",
            p.surface_container_high,
            p.on_surface,
        ),
        (
            "reboot_fastbootd",
            "REBOOT FASTBOOTD",
            "adb",
            p.surface_container_high,
            p.on_surface,
        ),
        (
            "reboot_switch_slot",
            &slot_btn_lbl,
            "settings",
            p.secondary_container,
            p.on_secondary_container,
        ),
        ("reboot_poweroff", "POWER OFF", "power", p.error, p.on_error),
    ];

    let btn_x = 40.0;
    let btn_w = 460.0;
    let btn_h = 68.0;
    let btn_gap = 12.0;
    let btn_r = if matches!(st.system, UiSystem::IosStyle) {
        16.0
    } else {
        22.0
    };
    let start_y = sy + 114.0; // 330.0
    for (idx, (id, lbl, icon, bg, fg)) in actions.iter().enumerate() {
        let by = start_y + idx as f32 * (btn_h + btn_gap);
        c.fill_rrect(btn_x, by, btn_w, btn_h, btn_r, *bg);
        c.draw_icon(icon, btn_x + 34.0, by + btn_h * 0.5, 24.0, *fg);
        let txt = trunc_chars(lbl, 34);
        c.draw_text(btn_x + 64.0, by + 25.0, &txt, 1.7, *fg, Align::Left);
        hb.register(*id, 1, btn_x, by, btn_w, btn_h);
    }

    // Cancel button at bottom of sheet
    let cancel_y = sy + sh - 84.0; // 956.0
    let cancel_h = 62.0;
    c.fill_rrect(
        btn_x,
        cancel_y,
        btn_w,
        cancel_h,
        31.0,
        p.surface_container_highest,
    );
    c.draw_text(
        270.0,
        cancel_y + 22.0,
        "CANCEL",
        1.9,
        p.on_surface,
        Align::Center,
    );
    hb.register("reboot_close", 1, btn_x, cancel_y, btn_w, cancel_h);
}

/// Renders the professional Pulih Recovery Dashboard Home screen (shared by M3E & iOS).
pub fn render_home_screen(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihUiState) {
    let is_ios = matches!(st.system, UiSystem::IosStyle);
    let card_r = if is_ios { 18.0 } else { 26.0 };
    let scroll = st.scroll_y[0].clamp(0.0, 120.0);

    c.set_clip_y(CONTENT_TOP, CONTENT_BOTTOM);

    // 1. Live Device Status Card (base y = 128..280, h = 152)
    let status_y = 128.0 - scroll;
    if status_y + 152.0 > CONTENT_TOP && status_y < CONTENT_BOTTOM {
        c.fill_rrect(20.0, status_y, 500.0, 152.0, card_r, p.surface_container);
        c.stroke_rrect(20.0, status_y, 500.0, 152.0, card_r, 1.0, p.outline_variant);

        let model_txt = trunc_chars(&st.device_model, 24);
        c.draw_text(
            40.0,
            status_y + 20.0,
            &model_txt,
            2.05,
            p.on_surface,
            Align::Left,
        );

        let slot_pill = format!("SLOT {}", st.active_slot);
        c.fill_rrect(
            404.0,
            status_y + 14.0,
            96.0,
            34.0,
            17.0,
            p.primary_container,
        );
        c.draw_text(
            452.0,
            status_y + 24.0,
            &slot_pill,
            1.5,
            p.on_primary_container,
            Align::Center,
        );

        // Three real telemetry mini-cards inside the status card
        let data_val = if st.data_free_gib > 0.01 {
            format!("{:.1} GiB", st.data_free_gib)
        } else {
            "-- GiB".to_string()
        };
        let batt_val = format!("{}%", st.battery_pct);
        let temp_val = format!("{:.1}C | {}HZ", st.temp_c, st.refresh_hz);
        let metrics: [(&str, &str, f32, f32); 3] = [
            ("/DATA FREE", &data_val, 36.0, 148.0),
            ("BATTERY", &batt_val, 194.0, 120.0),
            ("THERMAL", &temp_val, 324.0, 180.0),
        ];
        for (lbl, val, mx, mw) in metrics {
            c.fill_rrect(
                mx,
                status_y + 66.0,
                mw,
                68.0,
                16.0,
                p.surface_container_high,
            );
            c.draw_text(
                mx + 12.0,
                status_y + 80.0,
                lbl,
                1.15,
                p.on_surface_variant,
                Align::Left,
            );
            c.draw_text(
                mx + 12.0,
                status_y + 104.0,
                val,
                1.55,
                p.on_surface,
                Align::Left,
            );
        }
    }

    // 2. 2x3 Functional Quick Action Grid (base y = 298..752)
    let tiles: [(&str, &str, &str, &str, bool); 6] = [
        ("home_tile_install", "INSTALL", "ZIP & IMG Picker", "install", true),
        ("home_tile_files", "FILES", "Dual-Pane Manager", "folder", false),
        ("home_tile_wipe", "WIPE", "Format & Cache", "wipe", false),
        ("home_tile_backup", "BACKUP", "Partition Snapshot", "backup", false),
        ("home_tile_reboot", "REBOOT", "Power & Slot Menu", "reboot", false),
        ("home_tile_settings", "SETTINGS", "Display & Theme", "settings", false),
    ];
    let col_w = 242.0;
    let col_gap = 16.0;
    let row_h = 142.0;
    let row_gap = 14.0;
    let grid_y0 = 298.0 - scroll;

    for (idx, (id, title, sub, icon, accent)) in tiles.iter().enumerate() {
        let col = (idx % 2) as f32;
        let row = (idx / 2) as f32;
        let tx = 20.0 + col * (col_w + col_gap);
        let ty = grid_y0 + row * (row_h + row_gap);
        if ty + row_h <= CONTENT_TOP || ty >= CONTENT_BOTTOM {
            continue;
        }
        let (card_bg, icon_bg, icon_fg, title_fg, sub_fg) = if *accent {
            (
                p.primary_container,
                p.primary,
                p.on_primary,
                p.on_primary_container,
                p.on_primary_container,
            )
        } else {
            (
                p.surface_container,
                p.surface_container_high,
                p.primary,
                p.on_surface,
                p.on_surface_variant,
            )
        };
        c.fill_rrect(tx, ty, col_w, row_h, card_r, card_bg);
        if !*accent {
            c.stroke_rrect(tx, ty, col_w, row_h, card_r, 1.0, p.outline_variant);
        }
        c.fill_rrect(tx + 18.0, ty + 18.0, 50.0, 50.0, 16.0, icon_bg);
        c.draw_icon(icon, tx + 43.0, ty + 43.0, 26.0, icon_fg);
        c.draw_text(tx + 18.0, ty + 82.0, title, 2.0, title_fg, Align::Left);
        c.draw_text(tx + 18.0, ty + 112.0, sub, 1.3, sub_fg, Align::Left);

        let hb_top = ty.max(CONTENT_TOP);
        let hb_bottom = (ty + row_h).min(CONTENT_BOTTOM);
        let hb_h = hb_bottom - hb_top;
        if hb_h >= 4.0 {
            hb.register(*id, 0, tx, hb_top, col_w, hb_h);
        }
    }

    // 3. Compact Secondary Row: ADB / SIDELOAD and BROWSER (base y = 770..848)
    let sec_y = 770.0 - scroll;
    let sec_h = 78.0;
    if sec_y + sec_h > CONTENT_TOP && sec_y < CONTENT_BOTTOM {
        let sec_items: [(&str, &str, &str, f32); 2] = [
            ("home_sec_adb", "ADB / SIDELOAD", "adb", 20.0),
            ("home_sec_browser", "BROWSER", "globe", 278.0),
        ];
        let hb_top = sec_y.max(CONTENT_TOP);
        let hb_bottom = (sec_y + sec_h).min(CONTENT_BOTTOM);
        let hb_h = hb_bottom - hb_top;
        for (id, lbl, icon, sx) in sec_items {
            c.fill_rrect(sx, sec_y, col_w, sec_h, card_r, p.surface_container_high);
            c.draw_icon(icon, sx + 34.0, sec_y + sec_h * 0.5, 24.0, p.primary);
            c.draw_text(sx + 60.0, sec_y + 31.0, lbl, 1.6, p.on_surface, Align::Left);
            if hb_h >= 4.0 {
                hb.register(id, 0, sx, hb_top, col_w, hb_h);
            }
        }
    }

    c.clear_clip();

    // 4. Fixed Header Band (redrawn on top to cleanly clip scrolled content)
    c.fill_rect(0.0, 0.0, LOGICAL_W, CONTENT_TOP, p.surface);
    c.draw_text(24.0, 18.0, "PULIH", 1.75, p.on_surface, Align::Left);
    let top_stat = format!("SLOT {} | {}%", st.active_slot, st.battery_pct);
    c.draw_text(
        516.0,
        18.0,
        &top_stat,
        1.55,
        p.on_surface_variant,
        Align::Right,
    );

    let hdr_r = if is_ios { 18.0 } else { 26.0 };
    c.fill_rrect(20.0, 46.0, 500.0, 62.0, hdr_r, p.surface_container);
    c.draw_text(
        40.0,
        62.0,
        "PULIH RECOVERY",
        2.3,
        p.on_surface,
        Align::Left,
    );
    c.draw_text(
        40.0,
        89.0,
        "YASVARA RECOVERY ENVIRONMENT",
        1.25,
        p.on_surface_variant,
        Align::Left,
    );

    // Top-right Power icon -> opens Reboot Menu sheet
    c.fill_rrect(458.0, 53.0, 52.0, 48.0, 18.0, p.error);
    c.draw_icon("power", 484.0, 77.0, 24.0, p.on_error);
    hb.register("home_power_btn", 0, 458.0, 53.0, 52.0, 48.0);

    // 5. Fixed Bottom Toolbar Band (redrawn on top to clip scrolled content)
    c.fill_rect(0.0, CONTENT_BOTTOM, LOGICAL_W, PHONE_H as f32 - CONTENT_BOTTOM, p.surface);
    if is_ios {
        draw_ios_bottom_bar(c, hb, p, 0, st.nav_mode);
    } else {
        draw_m3e_bottom_toolbar(c, hb, p, 0, st.nav_mode);
    }
}

/// Renders the Material 3 Expressive Home screen.
pub fn render_m3e_home(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihUiState) {
    render_home_screen(c, hb, p, st);
}

/// Renders the iOS-style Home screen.
pub fn render_ios_home(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihUiState) {
    render_home_screen(c, hb, p, st);
}

/// Renders the OrangeFox / TWRP-style Install screen (real ZIP/IMG directory picker + Flash Queue).
pub fn render_ota_screen(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    st: &PulihUiState,
) {
    let is_ios = matches!(st.system, UiSystem::IosStyle);
    let card_r = if is_ios { 16.0 } else { 22.0 };

    // Header bar (y = 48..110, below unified Android 17 status bar)
    c.fill_rrect(20.0, 48.0, 500.0, 62.0, card_r, p.surface_container);
    c.draw_text(
        40.0,
        64.0,
        "INSTALL ZIP / IMG",
        2.25,
        p.on_surface,
        Align::Left,
    );
    let sub = format!("{} ITEM(S) IN FOLDER", st.install_entries.len());
    c.draw_text(
        40.0,
        91.0,
        &sub,
        1.25,
        p.on_surface_variant,
        Align::Left,
    );
    c.fill_rrect(458.0, 55.0, 52.0, 48.0, 18.0, p.error);
    c.draw_icon("power", 484.0, 79.0, 24.0, p.on_error);
    hb.register("home_power_btn", 0, 458.0, 55.0, 52.0, 48.0);

    // Breadcrumb + Quick Jump Bar (y = 116..202)
    c.fill_rrect(20.0, 116.0, 500.0, 86.0, 18.0, p.surface_container);
    let dir_lbl = trunc_chars(&st.install_dir, 40);
    c.draw_text(34.0, 126.0, &dir_lbl, 1.45, p.primary, Align::Left);

    let nav_btns: [(&str, &str, f32, f32); 4] = [
        ("install_up", "UP", 30.0, 84.0),
        ("install_root_sdcard", "/sdcard", 122.0, 122.0),
        ("install_root_dl", "Download", 252.0, 134.0),
        ("install_refresh", "REFRESH", 394.0, 116.0),
    ];
    for (id, lbl, bx, bw) in nav_btns {
        c.fill_rrect(bx, 154.0, bw, 38.0, 12.0, p.surface_container_high);
        c.draw_text(
            bx + bw * 0.5,
            166.0,
            lbl,
            1.35,
            p.on_surface,
            Align::Center,
        );
        hb.register(id, 0, bx, 154.0, bw, 38.0);
    }

    // Scrollable Directory & ZIP/IMG Picker List (y = 210..814, clipped content y = 218..806)
    c.fill_rrect(20.0, 210.0, 500.0, 604.0, 20.0, p.surface_container);
    let list_top = 218.0;
    let list_bottom = 806.0;
    let list_h = list_bottom - list_top;
    let row_h = 54.0;
    let row_gap = 5.0;
    let row_step = row_h + row_gap;
    let start_y = list_top;
    let content_h = st.install_entries.len() as f32 * row_step;
    let clamped_scroll = super::files_touch::clamp_scroll_y(st.install_scroll, list_h, content_h);
    let first_idx = (clamped_scroll / row_step).floor().max(0.0) as usize;
    let sub_y = clamped_scroll - (first_idx as f32) * row_step;
    let max_vis = (list_h / row_step).ceil() as usize + 2;

    if st.install_entries.is_empty() {
        c.draw_text(
            270.0,
            490.0,
            "NO FOLDERS OR .ZIP / .IMG FILES",
            1.5,
            p.on_surface_variant,
            Align::Center,
        );
    } else {
        c.set_clip_y(list_top, list_bottom);
        for vis in 0..max_vis {
            let idx = first_idx + vis;
            let Some(entry) = st.install_entries.get(idx) else {
                break;
            };
            let ry = start_y - sub_y + (vis as f32) * row_step;
            if ry >= list_bottom {
                break;
            }
            if ry + row_h <= list_top {
                continue;
            }
            let q_pos = st.queue_position(&entry.full_path);
            let row_bg = if q_pos.is_some() {
                with_alpha(p.primary, 52)
            } else {
                p.surface_container_low
            };
            c.fill_rrect(30.0, ry, 480.0, row_h, 12.0, row_bg);

            // Badge: [DIR], [Q1]..[Qn], or [+]
            let (badge_txt, badge_bg, badge_fg) = if entry.is_dir {
                ("DIR".to_string(), p.secondary_container, p.on_secondary_container)
            } else if let Some(pos) = q_pos {
                (format!("Q{}", pos + 1), p.primary, p.on_primary)
            } else {
                ("+".to_string(), p.surface_container_high, p.on_surface)
            };
            c.fill_rrect(38.0, ry + 11.0, 44.0, 32.0, 9.0, badge_bg);
            c.draw_text(
                60.0,
                ry + 20.0,
                &badge_txt,
                1.3,
                badge_fg,
                Align::Center,
            );

            let name_txt = trunc_chars(&entry.name, 28);
            c.draw_text(92.0, ry + 10.0, &name_txt, 1.5, p.on_surface, Align::Left);

            let meta_txt = if entry.is_dir {
                "FOLDER (TAP TO OPEN)".to_string()
            } else {
                let sz = PulihFileManager::format_bytes(entry.size_bytes);
                if let Some(pos) = q_pos {
                    format!("{sz}  |  QUEUED #{}", pos + 1)
                } else {
                    format!("{sz}  |  TAP TO QUEUE")
                }
            };
            c.draw_text(
                92.0,
                ry + 33.0,
                &meta_txt,
                1.15,
                p.on_surface_variant,
                Align::Left,
            );

            let hb_top = ry.max(list_top);
            let hb_bottom = (ry + row_h).min(list_bottom);
            let hb_h = hb_bottom - hb_top;
            if hb_h >= 4.0 {
                hb.register(format!("install_row_{vis}"), 0, 30.0, hb_top, 480.0, hb_h);
            }
        }
        c.clear_clip();

        super::files_touch::draw_thin_scrollbar(
            c,
            p,
            513.0,
            list_top,
            list_h,
            content_h,
            clamped_scroll,
        );
    }

    // Compact Install Log Box (y = 822..916)
    c.fill_rrect(20.0, 822.0, 500.0, 94.0, 16.0, p.surface_container_low);
    c.stroke_rrect(20.0, 822.0, 500.0, 94.0, 16.0, 1.0, p.outline_variant);
    if st.install_log.is_empty() {
        c.draw_text(
            34.0,
            860.0,
            "SELECT .ZIP / .IMG FILES ABOVE TO BUILD FLASH QUEUE",
            1.25,
            p.on_surface_variant,
            Align::Left,
        );
    } else {
        let start = st.install_log.len().saturating_sub(3);
        for (i, line) in st.install_log[start..].iter().enumerate() {
            let short = trunc_chars(line, 44);
            c.draw_text(
                34.0,
                834.0 + i as f32 * 26.0,
                &short,
                1.2,
                p.on_surface,
                Align::Left,
            );
        }
    }

    // Bottom Flash Queue Bar (y = 924..1048, strictly above bottom toolbar)
    c.fill_rrect(20.0, 924.0, 500.0, 124.0, 22.0, p.surface_container);
    c.stroke_rrect(20.0, 924.0, 500.0, 124.0, 22.0, 1.0, p.outline_variant);

    let q_hdr = format!("QUEUE: {} FILE(S)", st.flash_queue.len());
    c.draw_text(36.0, 940.0, &q_hdr, 1.65, p.on_surface, Align::Left);
    if let Some(first) = st.flash_queue.first() {
        let fname = std::path::Path::new(first)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| first.clone());
        let first_txt = trunc_chars(&fname, 24);
        c.draw_text(504.0, 942.0, &first_txt, 1.3, p.primary, Align::Right);
    }

    c.fill_rrect(34.0, 976.0, 146.0, 58.0, 24.0, p.surface_container_highest);
    c.draw_text(107.0, 997.0, "CLEAR", 1.7, p.on_surface, Align::Center);
    hb.register("install_clear_queue", 0, 34.0, 976.0, 146.0, 58.0);

    let (flash_bg, flash_fg) = if st.flash_queue.is_empty() {
        (p.surface_container_high, p.on_surface_variant)
    } else {
        (p.primary, p.on_primary)
    };
    c.fill_rrect(192.0, 976.0, 314.0, 58.0, 24.0, flash_bg);
    c.draw_text(349.0, 997.0, "FLASH QUEUE", 1.8, flash_fg, Align::Center);
    hb.register("install_flash_now", 0, 192.0, 976.0, 314.0, 58.0);
    let _ = is_ios;
}

/// Alias preserved for callers referencing the OTA screen renderer.
pub fn render_m3e_ota_components(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    st: &PulihUiState,
) {
    render_ota_screen(c, hb, p, st);
}

/// Renders the Pulih Shell & live trace screen.
pub fn render_shell_screen(c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette, st: &PulihUiState) {
    c.fill_rrect(20.0, 56.0, 500.0, 72.0, 24.0, p.surface_container);
    c.draw_text(
        42.0,
        78.0,
        "PULIH SHELL & TRACE",
        2.4,
        p.on_surface,
        Align::Left,
    );

    // Partition & Mount Status Card
    c.fill_rrect(20.0, 146.0, 500.0, 180.0, 22.0, p.surface_container);
    c.draw_text(
        38.0,
        166.0,
        "MOUNTED PARTITIONS (ONYX)",
        1.6,
        p.on_surface_variant,
        Align::Left,
    );
    c.draw_text(
        38.0,
        202.0,
        "/SYSTEM   EROFS   RO  MOUNTED",
        1.7,
        p.on_surface,
        Align::Left,
    );
    c.draw_text(
        38.0,
        234.0,
        "/VENDOR   EROFS   RO  MOUNTED",
        1.7,
        p.on_surface,
        Align::Left,
    );
    c.draw_text(
        38.0,
        266.0,
        "/DATA     F2FS    RW  DECRYPTED",
        1.7,
        p.primary,
        Align::Left,
    );
    let super_txt = if st.switch_automount {
        "/SUPER    DYNAMIC RW  AUTO-MOUNT"
    } else {
        "/SUPER    DYNAMIC RO  MANUAL"
    };
    c.draw_text(
        38.0,
        298.0,
        super_txt,
        1.7,
        p.on_surface_variant,
        Align::Left,
    );

    // Live Trace Terminal Box
    c.fill_rrect(20.0, 344.0, 500.0, 610.0, 22.0, p.surface_container_low);
    c.stroke_rrect(20.0, 344.0, 500.0, 610.0, 22.0, 1.5, p.outline_variant);
    c.draw_text(
        38.0,
        366.0,
        "PULIH-SH # TRACE --LIVE",
        1.7,
        p.primary,
        Align::Left,
    );
    let start = st.trace_log.len().saturating_sub(14);
    for (i, line) in st.trace_log[start..].iter().enumerate() {
        let short: String = line.chars().take(42).collect();
        c.draw_text(
            38.0,
            408.0 + i as f32 * 36.0,
            &short,
            1.35,
            p.on_surface,
            Align::Left,
        );
    }

    // Quick shell action buttons
    c.fill_rrect(20.0, 974.0, 240.0, 64.0, 22.0, p.primary_container);
    c.draw_text(
        140.0,
        998.0,
        "MOUNT /SUPER",
        1.9,
        p.on_primary_container,
        Align::Center,
    );
    hb.register("shell_mount_super", 0, 20.0, 974.0, 240.0, 64.0);

    c.fill_rrect(280.0, 974.0, 240.0, 64.0, 22.0, p.secondary_container);
    c.draw_text(
        400.0,
        998.0,
        "CLEAR TRACE",
        1.9,
        p.on_secondary_container,
        Align::Center,
    );
    hb.register("shell_clear_trace", 0, 280.0, 974.0, 240.0, 64.0);
}

/// Renders the Pulih Settings screen (Design System, real switches, brightness slider,
/// Refresh Rate, System Navigation, and Appearance) with smooth vertical scrolling and clipping.
pub fn render_settings_screen(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    st: &PulihUiState,
) {
    let is_ios = matches!(st.system, UiSystem::IosStyle);
    let scroll = st.scroll_y[4].clamp(0.0, 220.0);

    let reg_if_visible = |hb: &mut HitBoxRegistry, id: &str, x: f32, y: f32, w: f32, h: f32| {
        let top = y.max(CONTENT_TOP);
        let bottom = (y + h).min(CONTENT_BOTTOM);
        let ch = bottom - top;
        if ch >= 4.0 {
            hb.register(id, 0, x, top, w, ch);
        }
    };

    c.set_clip_y(CONTENT_TOP, CONTENT_BOTTOM);

    // Card 1: Design System & Theme (base y = 126..232, h = 106)
    let y1 = 126.0 - scroll;
    if y1 + 106.0 > CONTENT_TOP && y1 < CONTENT_BOTTOM {
        c.fill_rrect(20.0, y1, 500.0, 106.0, 24.0, p.surface_container);
        c.draw_text(
            42.0,
            y1 + 16.0,
            "DESIGN SYSTEM & THEME",
            1.55,
            p.on_surface_variant,
            Align::Left,
        );
        let m3e_active = matches!(st.system, UiSystem::M3Expressive);
        c.fill_rrect(
            40.0,
            y1 + 46.0,
            220.0,
            46.0,
            23.0,
            if m3e_active {
                p.primary
            } else {
                p.surface_container_high
            },
        );
        c.draw_text(
            150.0,
            y1 + 62.0,
            "M3 EXPRESSIVE",
            1.75,
            if m3e_active {
                p.on_primary
            } else {
                p.on_surface
            },
            Align::Center,
        );
        reg_if_visible(hb, "settings_sys_m3e", 40.0, y1 + 46.0, 220.0, 46.0);

        c.fill_rrect(
            280.0,
            y1 + 46.0,
            220.0,
            46.0,
            23.0,
            if !m3e_active {
                p.primary
            } else {
                p.surface_container_high
            },
        );
        c.draw_text(
            390.0,
            y1 + 62.0,
            "IOS STYLE",
            1.75,
            if !m3e_active {
                p.on_primary
            } else {
                p.on_surface
            },
            Align::Center,
        );
        reg_if_visible(hb, "settings_sys_ios", 280.0, y1 + 46.0, 220.0, 46.0);
    }

    // Card 2: Recovery Toggles (real toggles only, base y = 244..376, h = 132)
    let y2 = 244.0 - scroll;
    if y2 + 132.0 > CONTENT_TOP && y2 < CONTENT_BOTTOM {
        c.fill_rrect(20.0, y2, 500.0, 132.0, 24.0, p.surface_container);
        let rows = [
            ("Auto-Mount Super", st.switch_automount, "ios_switch_blue"),
            ("Show HitBox Overlay", st.show_hitboxes, "settings_toggle_hb"),
        ];
        for (i, (lbl, on, id)) in rows.iter().enumerate() {
            let ry = y2 + 18.0 + i as f32 * 56.0;
            c.draw_text(42.0, ry + 11.0, lbl, 1.85, p.on_surface, Align::Left);
            let track = if *on {
                if is_ios {
                    p.ios_green
                } else {
                    p.primary
                }
            } else {
                p.surface_container_highest
            };
            c.fill_rrect(418.0, ry, 78.0, 40.0, 20.0, track);
            c.fill_circle(
                if *on { 474.0 } else { 440.0 },
                ry + 20.0,
                15.0,
                0xFFFF_FFFF,
            );
            reg_if_visible(hb, id, 418.0, ry, 78.0, 40.0);
        }
    }

    // Card 3: Display Brightness Slider (base y = 388..492, h = 104)
    let y3 = 388.0 - scroll;
    if y3 + 104.0 > CONTENT_TOP && y3 < CONTENT_BOTTOM {
        c.fill_rrect(20.0, y3, 500.0, 104.0, 24.0, p.surface_container);
        c.draw_text(
            42.0,
            y3 + 18.0,
            "DISPLAY BRIGHTNESS",
            1.6,
            p.on_surface_variant,
            Align::Left,
        );
        let pct_txt = format!("{}%", (st.slider_val * 100.0).round() as u32);
        c.draw_text(496.0, y3 + 18.0, &pct_txt, 1.8, p.primary, Align::Right);
        let sx = 42.0;
        let sw = 456.0;
        let sy = y3 + 66.0;
        let handle_x = sx + sw * st.slider_val.clamp(0.05, 0.95);
        c.fill_rrect(
            sx,
            sy - 8.0,
            (handle_x - sx - 8.0).max(16.0),
            16.0,
            8.0,
            p.primary,
        );
        c.fill_rrect(
            handle_x + 8.0,
            sy - 8.0,
            (sx + sw - handle_x - 8.0).max(16.0),
            16.0,
            8.0,
            p.secondary_container,
        );
        c.fill_rrect(handle_x - 3.5, sy - 22.0, 7.0, 44.0, 3.5, p.primary);
        reg_if_visible(hb, "settings_brightness_slider", sx, sy - 22.0, sw, 44.0);
    }

    // Card 4: Refresh Rate Selector (base y = 504..608, h = 104)
    let y4 = 504.0 - scroll;
    if y4 + 104.0 > CONTENT_TOP && y4 < CONTENT_BOTTOM {
        c.fill_rrect(20.0, y4, 500.0, 104.0, 24.0, p.surface_container);
        c.draw_text(
            42.0,
            y4 + 16.0,
            "REFRESH RATE",
            1.55,
            p.on_surface_variant,
            Align::Left,
        );
        let hz_r = if is_ios { 14.0 } else { 22.0 };
        let hz_opts: [(u32, &str, &str, f32); 3] = [
            (60, "60HZ", "settings_hz_60", 40.0),
            (90, "90HZ", "settings_hz_90", 198.0),
            (120, "120HZ", "settings_hz_120", 356.0),
        ];
        for (hz, lbl, id, bx) in hz_opts {
            let active = st.refresh_hz == hz;
            c.fill_rrect(
                bx,
                y4 + 46.0,
                144.0,
                44.0,
                hz_r,
                if active {
                    p.primary
                } else {
                    p.surface_container_high
                },
            );
            c.draw_text(
                bx + 72.0,
                y4 + 61.0,
                lbl,
                1.75,
                if active { p.on_primary } else { p.on_surface },
                Align::Center,
            );
            reg_if_visible(hb, id, bx, y4 + 46.0, 144.0, 44.0);
        }
    }

    // Card 5: System Navigation Mode (base y = 620..756, h = 136)
    let y5 = 620.0 - scroll;
    if y5 + 136.0 > CONTENT_TOP && y5 < CONTENT_BOTTOM {
        c.fill_rrect(20.0, y5, 500.0, 136.0, 24.0, p.surface_container);
        c.draw_text(
            42.0,
            y5 + 16.0,
            "SYSTEM NAVIGATION",
            1.55,
            p.on_surface_variant,
            Align::Left,
        );
        let gesture_active = st.nav_mode == NavMode::Gesture;
        let btn_r = if is_ios { 15.0 } else { 23.0 };
        c.fill_rrect(
            40.0,
            y5 + 46.0,
            220.0,
            46.0,
            btn_r,
            if gesture_active {
                p.primary
            } else {
                p.surface_container_high
            },
        );
        c.draw_text(
            150.0,
            y5 + 62.0,
            "GESTURE NAV",
            1.7,
            if gesture_active {
                p.on_primary
            } else {
                p.on_surface
            },
            Align::Center,
        );
        reg_if_visible(hb, "settings_nav_gesture", 40.0, y5 + 46.0, 220.0, 46.0);

        c.fill_rrect(
            280.0,
            y5 + 46.0,
            220.0,
            46.0,
            btn_r,
            if !gesture_active {
                p.primary
            } else {
                p.surface_container_high
            },
        );
        c.draw_text(
            390.0,
            y5 + 62.0,
            "3-BUTTON NAV",
            1.7,
            if !gesture_active {
                p.on_primary
            } else {
                p.on_surface
            },
            Align::Center,
        );
        reg_if_visible(hb, "settings_nav_3btn", 280.0, y5 + 46.0, 220.0, 46.0);

        let nav_sub = if gesture_active {
            "Edge swipe back + horizontal pager"
        } else {
            "Classic Back | Home | Recents bar"
        };
        c.draw_text(
            42.0,
            y5 + 108.0,
            nav_sub,
            1.35,
            p.on_surface_variant,
            Align::Left,
        );
    }

    // Card 6: Appearance Dark / Light (base y = 768..872, h = 104)
    let y6 = 768.0 - scroll;
    if y6 + 104.0 > CONTENT_TOP && y6 < CONTENT_BOTTOM {
        c.fill_rrect(20.0, y6, 500.0, 104.0, 24.0, p.surface_container);
        c.draw_text(
            42.0,
            y6 + 16.0,
            "APPEARANCE",
            1.55,
            p.on_surface_variant,
            Align::Left,
        );
        let dark_active = matches!(st.mode, UiMode::Dark);
        let mode_r = if is_ios { 14.0 } else { 22.0 };
        c.fill_rrect(
            40.0,
            y6 + 46.0,
            220.0,
            44.0,
            mode_r,
            if dark_active {
                p.primary
            } else {
                p.surface_container_high
            },
        );
        c.draw_text(
            150.0,
            y6 + 61.0,
            "DARK",
            1.75,
            if dark_active {
                p.on_primary
            } else {
                p.on_surface
            },
            Align::Center,
        );
        reg_if_visible(hb, "settings_mode_dark", 40.0, y6 + 46.0, 220.0, 44.0);

        c.fill_rrect(
            280.0,
            y6 + 46.0,
            220.0,
            44.0,
            mode_r,
            if !dark_active {
                p.primary
            } else {
                p.surface_container_high
            },
        );
        c.draw_text(
            390.0,
            y6 + 61.0,
            "LIGHT",
            1.75,
            if !dark_active {
                p.on_primary
            } else {
                p.on_surface
            },
            Align::Center,
        );
        reg_if_visible(hb, "settings_mode_light", 280.0, y6 + 46.0, 220.0, 44.0);
    }

    c.clear_clip();

    // Fixed Header Band (clips scrolled cards above y = 116)
    c.fill_rect(0.0, 0.0, LOGICAL_W, CONTENT_TOP, p.surface);

    c.fill_rrect(20.0, 48.0, 500.0, 62.0, 24.0, p.surface_container);
    c.draw_text(42.0, 67.0, "PULIH SETTINGS", 2.35, p.on_surface, Align::Left);

    // Top-right Power icon -> opens Reboot Menu sheet
    c.fill_rrect(458.0, 55.0, 52.0, 48.0, 18.0, p.error);
    c.draw_icon("power", 484.0, 79.0, 24.0, p.on_error);
    hb.register("settings_power_btn", 0, 458.0, 55.0, 52.0, 48.0);

    // Sleek Android 17 thin scrollbar for scrollable settings viewport
    super::files_touch::draw_thin_scrollbar(
        c,
        p,
        528.0,
        CONTENT_TOP + 6.0,
        CONTENT_BOTTOM - CONTENT_TOP - 12.0,
        (CONTENT_BOTTOM - CONTENT_TOP) + 220.0,
        scroll,
    );

    // Clean bottom clip band above system nav bar (no legacy bottom recovery tab bar)
    c.fill_rect(0.0, CONTENT_BOTTOM, LOGICAL_W, PHONE_H as f32 - CONTENT_BOTTOM, p.surface);
    let _ = is_ios;
}
