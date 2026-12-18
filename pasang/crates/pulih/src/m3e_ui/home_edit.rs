// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Android 17 "Customize Home / Wallpaper & Style" bottom-sheet overlay for Pulih Recovery.
//!
//! 100% pure Rust (`std`-only), zero external crates, zero warnings under
//! `RUSTFLAGS="-D warnings"`. Renders onto `layer = 1` with dynamic scaling to
//! `Canvas::logical_size()` (zero hardcoded screen dimensions) and guaranteed
//! zero hit-box overlaps among all foreground controls across all three tabs.

use super::canvas::{Align, Canvas, HitBoxRegistry};
use super::palette::{with_alpha, Palette};

/// Overlay z-layer for the Customize Home bottom sheet.
pub const HOME_EDIT_LAYER: u8 = 1;

/// Tab index for the Widgets customization panel.
pub const TAB_WIDGETS: u8 = 0;

/// Tab index for the Layout customization panel.
pub const TAB_LAYOUT: u8 = 1;

/// Tab index for the Style (Wallpaper & Material You Accent) panel.
pub const TAB_STYLE: u8 = 2;

/// Number of configurable launcher widgets displayed in the Widgets tab.
pub const WIDGET_COUNT: usize = 6;

/// Number of wallpaper presets displayed in the Style tab.
pub const WALLPAPER_COUNT: usize = 5;

/// Number of Material You accent presets displayed in the Style tab.
pub const ACCENT_COUNT: usize = 5;

/// Canonical tab segment hitbox IDs.
const TAB_IDS: [&str; 3] = ["home_edit_tab_0", "home_edit_tab_1", "home_edit_tab_2"];

/// Tab segment display titles.
const TAB_LABELS: [&str; 3] = ["Widgets", "Layout", "Style"];

/// Canonical widget toggle hitbox IDs.
const WIDGET_TOG_IDS: [&str; WIDGET_COUNT] = [
    "home_edit_wtog_0",
    "home_edit_wtog_1",
    "home_edit_wtog_2",
    "home_edit_wtog_3",
    "home_edit_wtog_4",
    "home_edit_wtog_5",
];

/// Canonical widget page-assignment chip hitbox IDs.
const WIDGET_PAGE_IDS: [&str; WIDGET_COUNT] = [
    "home_edit_wpage_0",
    "home_edit_wpage_1",
    "home_edit_wpage_2",
    "home_edit_wpage_3",
    "home_edit_wpage_4",
    "home_edit_wpage_5",
];

/// Material Symbols icon names paired with the 6 default launcher widgets.
const WIDGET_ICONS: [&str; WIDGET_COUNT] = [
    "home",
    "settings",
    "folder",
    "adb",
    "install",
    "wifi",
];

/// Canonical grid density card specs: `(label, cols, rows, hitbox_id)`.
const GRID_SPECS: [(&str, usize, usize, &str); 3] = [
    ("4x4", 4, 4, "home_edit_grid_0"),
    ("4x5", 4, 5, "home_edit_grid_1"),
    ("5x5", 5, 5, "home_edit_grid_2"),
];

/// Curated wallpaper swatch preview specs: `(name, base, bloom, glow, hitbox_id)`.
const WALLPAPER_SPECS: [(&str, u32, u32, u32, &str); WALLPAPER_COUNT] = [
    ("Bloom", 0xFF1A_1628, 0xFFC9_BBFF, 0xFFF0_B2CA, "home_edit_wp_0"),
    ("Onyx", 0xFF12_1316, 0xFF7A_8499, 0xFF3E_4656, "home_edit_wp_1"),
    ("Forest", 0xFF10_1F18, 0xFF88_D9A6, 0xFF3D_8B68, "home_edit_wp_2"),
    ("Sunset", 0xFF23_161A, 0xFFFF_B4A8, 0xFFFF_CE73, "home_edit_wp_3"),
    ("Ocean", 0xFF0E_1B29, 0xFF7D_C8FF, 0xFF4C_B8C4, "home_edit_wp_4"),
];

/// Curated Material You accent circle specs: `(name, primary, container, hitbox_id)`.
const ACCENT_SPECS: [(&str, u32, u32, &str); ACCENT_COUNT] = [
    ("Iris", 0xFFC9_BBFF, 0xFF4C_3385, "home_edit_accent_0"),
    ("Sky", 0xFF7D_C8FF, 0xFF00_4B73, "home_edit_accent_1"),
    ("Sage", 0xFF88_D9A6, 0xFF14_5131, "home_edit_accent_2"),
    ("Coral", 0xFFFF_B4A8, 0xFF7A_2A1F, "home_edit_accent_3"),
    ("Amber", 0xFFFF_CE73, 0xFF6B_4A00, "home_edit_accent_4"),
];

/// Lightweight read-only view model for [`draw_home_edit_sheet`].
///
/// Decouples the Customize Home bottom-sheet renderer from persistent launcher
/// configuration structs so callers can project any state into a stack value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HomeEditView {
    /// Active segment tab (`0` = Widgets, `1` = Layout, `2` = Style).
    pub active_tab: u8,
    /// Selected grid density preset index (`0` = `4x4`, `1` = `4x5`, `2` = `5x5`).
    pub grid_idx: u8,
    /// Selected wallpaper swatch index (`0..=4`).
    pub wp_idx: u8,
    /// Selected Material You accent color index (`0..=4`).
    pub accent_idx: u8,
    /// Active workspace page count (`2`, `3`, or `4`).
    pub page_count: usize,
    /// Whether app labels are shown beneath floating dock icons.
    pub show_dock_labels: bool,
    /// Widget rows as `(label, enabled, page_index)` where `page_index` is 0-based (`0` -> `P1`).
    pub widgets: [(&'static str, bool, usize); WIDGET_COUNT],
}

impl Default for HomeEditView {
    fn default() -> Self {
        Self {
            active_tab: TAB_WIDGETS,
            grid_idx: 1,
            wp_idx: 0,
            accent_idx: 0,
            page_count: 2,
            show_dock_labels: true,
            widgets: [
                ("At a Glance", true, 0),
                ("Clock", true, 0),
                ("Storage", true, 1),
                ("Hardware", true, 1),
                ("Quick Flash", false, 1),
                ("Controls", false, 1),
            ],
        }
    }
}

/// Computes the vertical baseline for vertically centering 5x7 bitmap text in a box.
#[inline]
fn center_text_y(box_y: f32, box_h: f32, text_scale: f32) -> f32 {
    box_y + (box_h - 7.0 * text_scale) * 0.5
}

/// Renders an M3E pill toggle switch (`ON` / `OFF`) inside `(x, y, w, h)`.
fn draw_m3e_toggle(c: &mut Canvas, pal: &Palette, x: f32, y: f32, w: f32, h: f32, enabled: bool) {
    let r = h * 0.5;
    if enabled {
        c.fill_rrect(x, y, w, h, r, pal.primary);
        let knob_r = (h * 0.36).max(3.0);
        let knob_cx = x + w - r;
        let knob_cy = y + r;
        c.fill_circle(knob_cx, knob_cy, knob_r, pal.on_primary);
        c.draw_icon("check", knob_cx, knob_cy, knob_r * 1.15, pal.primary);
    } else {
        c.fill_rrect(x, y, w, h, r, pal.surface_container_highest);
        let sw = (h * 0.055).max(1.5);
        c.stroke_rrect(x, y, w, h, r, sw, pal.outline);
        let knob_r = (h * 0.28).max(2.5);
        let knob_cx = x + r;
        let knob_cy = y + r;
        c.fill_circle(knob_cx, knob_cy, knob_r, pal.outline);
    }
}

/// Renders the Android 17 "Customize Home / Wallpaper & Style" bottom-sheet overlay
/// on `layer = 1`, dynamically scaled to `c.logical_size()`.
///
/// Registers the full-screen dimmed backdrop hitbox `"home_edit_dismiss"` FIRST on
/// `layer = 1` so every foreground control inside the sheet sits above it in hit-test order.
pub fn draw_home_edit_sheet(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    view: &HomeEditView,
) {
    let (lw, lh) = c.logical_size();
    if lw == 0 || lh == 0 {
        return;
    }
    let cw = lw as f32;
    let ch = lh as f32;

    // 1. Full-screen dimmed backdrop + dismiss hitbox registered FIRST on layer 1.
    c.fill_rect(0.0, 0.0, cw, ch, with_alpha(pal.scrim, 168));
    hb.register("home_edit_dismiss", HOME_EDIT_LAYER, 0.0, 0.0, cw, ch);

    // 2. Rounded M3E bottom sheet occupying bottom ~64% of screen height.
    let sheet_h = ch * 0.64;
    let sheet_y = ch - sheet_h;
    let sheet_r = (cw * 0.056).min(sheet_h * 0.06);
    c.fill_rrect_corners(
        0.0,
        sheet_y,
        cw,
        sheet_h,
        [sheet_r, sheet_r, 0.0, 0.0],
        pal.surface_container_low,
    );
    // Subtle top edge highlight separating sheet from dimmed backdrop.
    let border_w = (cw * 0.0022).max(1.0);
    c.draw_line(
        sheet_r,
        sheet_y + border_w * 0.5,
        cw - sheet_r,
        sheet_y + border_w * 0.5,
        border_w,
        with_alpha(pal.outline_variant, 130),
    );

    let pad_x = cw * 0.044;
    let content_w = cw - pad_x * 2.0;

    // 3. Top drag handle pill.
    let handle_w = cw * 0.11;
    let handle_h = (sheet_h * 0.007).max(4.0);
    let handle_x = (cw - handle_w) * 0.5;
    let handle_y = sheet_y + sheet_h * 0.018;
    c.fill_rrect(
        handle_x,
        handle_y,
        handle_w,
        handle_h,
        handle_h * 0.5,
        with_alpha(pal.outline, 175),
    );

    // 4. Header row: Title "Customize Home" + circular Close button.
    let header_y = sheet_y + sheet_h * 0.042;
    let header_h = sheet_h * 0.068;
    let title_scale = (cw * 0.0040).clamp(1.2, 3.2);
    c.draw_text(
        pad_x,
        center_text_y(header_y, header_h, title_scale),
        "Customize Home",
        title_scale,
        pal.on_surface,
        Align::Left,
    );

    let close_sz = header_h.min(cw * 0.095);
    let close_x = cw - pad_x - close_sz;
    let close_y = header_y + (header_h - close_sz) * 0.5;
    let close_cx = close_x + close_sz * 0.5;
    let close_cy = close_y + close_sz * 0.5;
    let close_r = close_sz * 0.5;
    c.fill_circle(close_cx, close_cy, close_r, pal.surface_container_high);
    c.stroke_circle(
        close_cx,
        close_cy,
        close_r,
        border_w,
        with_alpha(pal.outline_variant, 140),
    );
    let x_arm = close_r * 0.34;
    let x_sw = (close_sz * 0.065).max(2.0);
    c.draw_line(
        close_cx - x_arm,
        close_cy - x_arm,
        close_cx + x_arm,
        close_cy + x_arm,
        x_sw,
        pal.on_surface,
    );
    c.draw_line(
        close_cx + x_arm,
        close_cy - x_arm,
        close_cx - x_arm,
        close_cy + x_arm,
        x_sw,
        pal.on_surface,
    );
    hb.register("home_edit_close", HOME_EDIT_LAYER, close_x, close_y, close_sz, close_sz);

    // 5. 3 Pill Segment Tabs: Widgets / Layout / Style.
    let tabs_y = header_y + header_h + sheet_h * 0.020;
    let tabs_h = sheet_h * 0.068;
    c.fill_rrect(
        pad_x,
        tabs_y,
        content_w,
        tabs_h,
        tabs_h * 0.5,
        pal.surface_container_high,
    );
    c.stroke_rrect(
        pad_x,
        tabs_y,
        content_w,
        tabs_h,
        tabs_h * 0.5,
        border_w,
        with_alpha(pal.outline_variant, 115),
    );

    let tab_pad = tabs_h * 0.10;
    let tab_gap = cw * 0.012;
    let inner_tabs_w = content_w - tab_pad * 2.0;
    let tab_w = (inner_tabs_w - tab_gap * 2.0) / 3.0;
    let tab_h = tabs_h - tab_pad * 2.0;
    let tab_y = tabs_y + tab_pad;
    let tab_scale = (cw * 0.0030).clamp(1.0, 2.4);
    let active_tab = view.active_tab.min(TAB_STYLE) as usize;

    for i in 0..3 {
        let tx = pad_x + tab_pad + (i as f32) * (tab_w + tab_gap);
        let is_active = i == active_tab;
        if is_active {
            c.fill_rrect(tx, tab_y, tab_w, tab_h, tab_h * 0.5, pal.primary_container);
            c.stroke_rrect(
                tx,
                tab_y,
                tab_w,
                tab_h,
                tab_h * 0.5,
                border_w,
                with_alpha(pal.primary, 150),
            );
        }
        let fg = if is_active {
            pal.on_primary_container
        } else {
            pal.on_surface_variant
        };
        c.draw_text(
            tx + tab_w * 0.5,
            center_text_y(tab_y, tab_h, tab_scale),
            TAB_LABELS[i],
            tab_scale,
            fg,
            Align::Center,
        );
        hb.register(TAB_IDS[i], HOME_EDIT_LAYER, tx, tab_y, tab_w, tab_h);
    }

    // 6. Active Tab Body.
    let body_y = tabs_y + tabs_h + sheet_h * 0.026;
    let bottom_safe = sheet_h * 0.036;
    let body_h = (sheet_y + sheet_h - bottom_safe) - body_y;

    match active_tab as u8 {
        TAB_WIDGETS => draw_widgets_tab(c, hb, pal, view, pad_x, body_y, content_w, body_h, cw),
        TAB_LAYOUT => draw_layout_tab(c, hb, pal, view, pad_x, body_y, content_w, body_h, cw),
        _ => draw_style_tab(c, hb, pal, view, pad_x, body_y, content_w, body_h, cw),
    }

    // Subtle bottom home-indicator bar inside safe area.
    let nav_w = cw * 0.28;
    let nav_h = (sheet_h * 0.0065).max(4.0);
    c.fill_rrect(
        (cw - nav_w) * 0.5,
        ch - bottom_safe * 0.45 - nav_h * 0.5,
        nav_w,
        nav_h,
        nav_h * 0.5,
        with_alpha(pal.on_surface_variant, 130),
    );
}

/// Renders Tab 0: Widgets (6 widget rows with ON/OFF toggle pills and `P1`/`P2` page chips).
#[allow(clippy::too_many_arguments)]
fn draw_widgets_tab(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    view: &HomeEditView,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    cw: f32,
) {
    let sec_h = h * 0.050;
    let sec_scale = (cw * 0.0024).clamp(0.95, 2.0);
    c.draw_text(
        x,
        center_text_y(y, sec_h, sec_scale),
        "HOME SCREEN WIDGETS",
        sec_scale,
        pal.on_surface_variant,
        Align::Left,
    );

    let list_y = y + sec_h + h * 0.014;
    let list_h = h - sec_h - h * 0.014;
    let row_gap = list_h * 0.022;
    let row_h = (list_h - row_gap * ((WIDGET_COUNT - 1) as f32)) / (WIDGET_COUNT as f32);
    let border_w = (cw * 0.0020).max(1.0);
    let name_scale = (cw * 0.0031).clamp(1.05, 2.5);
    let sub_scale = (cw * 0.0023).clamp(0.9, 1.9);
    let chip_scale = (cw * 0.0027).clamp(0.95, 2.2);

    let ctrl_gap = w * 0.024;
    let tog_w = w * 0.145;
    let tog_h = row_h * 0.52;
    let chip_w = w * 0.125;
    let chip_h = row_h * 0.52;
    let pad_in = row_h * 0.22;

    for i in 0..WIDGET_COUNT {
        let (label, enabled, page_idx) = view.widgets[i];
        let ry = list_y + (i as f32) * (row_h + row_gap);
        let row_r = row_h * 0.28;

        c.fill_rrect(x, ry, w, row_h, row_r, pal.surface_container);
        let stroke_col = if enabled {
            with_alpha(pal.primary, 110)
        } else {
            with_alpha(pal.outline_variant, 95)
        };
        c.stroke_rrect(x, ry, w, row_h, row_r, border_w, stroke_col);

        // Leading icon badge.
        let badge_sz = row_h * 0.56;
        let badge_x = x + pad_in;
        let badge_y = ry + (row_h - badge_sz) * 0.5;
        let badge_bg = if enabled {
            pal.primary_container
        } else {
            pal.surface_container_highest
        };
        let badge_fg = if enabled {
            pal.on_primary_container
        } else {
            pal.on_surface_variant
        };
        c.fill_squircle(badge_x, badge_y, badge_sz, badge_sz, badge_sz * 0.30, badge_bg);
        c.draw_icon(
            WIDGET_ICONS[i],
            badge_x + badge_sz * 0.5,
            badge_y + badge_sz * 0.5,
            badge_sz * 0.62,
            badge_fg,
        );

        // Widget title & status subtitle.
        let text_x = badge_x + badge_sz + pad_in * 0.85;
        c.draw_text(
            text_x,
            ry + row_h * 0.24,
            label,
            name_scale,
            if enabled {
                pal.on_surface
            } else {
                pal.on_surface_variant
            },
            Align::Left,
        );
        let page_num = page_idx + 1;
        let status_text = if enabled {
            format!("Active on P{page_num}")
        } else {
            format!("Hidden (P{page_num})")
        };
        c.draw_text(
            text_x,
            ry + row_h * 0.58,
            &status_text,
            sub_scale,
            pal.on_surface_variant,
            Align::Left,
        );

        // Right-aligned ON/OFF M3E toggle pill.
        let tog_x = x + w - pad_in - tog_w;
        let tog_y = ry + (row_h - tog_h) * 0.5;
        draw_m3e_toggle(c, pal, tog_x, tog_y, tog_w, tog_h, enabled);
        hb.register(WIDGET_TOG_IDS[i], HOME_EDIT_LAYER, tog_x, tog_y, tog_w, tog_h);

        // Page assignment chip (P1 / P2 / ...).
        let chip_x = tog_x - ctrl_gap - chip_w;
        let chip_y = ry + (row_h - chip_h) * 0.5;
        let chip_bg = if enabled {
            pal.secondary_container
        } else {
            pal.surface_container_high
        };
        let chip_fg = if enabled {
            pal.on_secondary_container
        } else {
            pal.on_surface_variant
        };
        c.fill_rrect(chip_x, chip_y, chip_w, chip_h, chip_h * 0.5, chip_bg);
        c.stroke_rrect(
            chip_x,
            chip_y,
            chip_w,
            chip_h,
            chip_h * 0.5,
            border_w,
            with_alpha(pal.outline_variant, 130),
        );
        let page_label = format!("P{page_num}");
        c.draw_text(
            chip_x + chip_w * 0.5,
            center_text_y(chip_y, chip_h, chip_scale),
            &page_label,
            chip_scale,
            chip_fg,
            Align::Center,
        );
        hb.register(
            WIDGET_PAGE_IDS[i],
            HOME_EDIT_LAYER,
            chip_x,
            chip_y,
            chip_w,
            chip_h,
        );
    }
}

/// Renders Tab 1: Layout (Grid Density cards, Workspace Pages stepper, Dock Labels toggle, Reset).
#[allow(clippy::too_many_arguments)]
fn draw_layout_tab(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    view: &HomeEditView,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    cw: f32,
) {
    let border_w = (cw * 0.0022).max(1.0);
    let sec_h = h * 0.050;
    let sec_scale = (cw * 0.0024).clamp(0.95, 2.0);
    let title_scale = (cw * 0.0031).clamp(1.05, 2.5);
    let sub_scale = (cw * 0.0023).clamp(0.9, 1.9);

    // 1. Grid Density cards (4x4, 4x5, 5x5).
    c.draw_text(
        x,
        center_text_y(y, sec_h, sec_scale),
        "GRID DENSITY",
        sec_scale,
        pal.on_surface_variant,
        Align::Left,
    );

    let grid_y = y + sec_h + h * 0.015;
    let grid_h = h * 0.30;
    let card_gap = w * 0.028;
    let card_w = (w - card_gap * 2.0) / 3.0;
    let card_r = card_w * 0.14;
    let selected_grid = view.grid_idx.min(2) as usize;

    for (i, &(label, cols, rows, hit_id)) in GRID_SPECS.iter().enumerate() {
        let cx = x + (i as f32) * (card_w + card_gap);
        let selected = i == selected_grid;
        let bg = if selected {
            pal.primary_container
        } else {
            pal.surface_container
        };
        let fg = if selected {
            pal.on_primary_container
        } else {
            pal.on_surface
        };
        let dot_col = if selected {
            pal.primary
        } else {
            with_alpha(pal.on_surface_variant, 180)
        };

        c.fill_rrect(cx, grid_y, card_w, grid_h, card_r, bg);
        c.stroke_rrect(
            cx,
            grid_y,
            card_w,
            grid_h,
            card_r,
            if selected { border_w * 2.2 } else { border_w },
            if selected {
                pal.primary
            } else {
                with_alpha(pal.outline_variant, 120)
            },
        );

        // Mini wireframe grid preview inside upper area of card.
        let prev_pad_x = card_w * 0.20;
        let prev_top = grid_y + grid_h * 0.14;
        let prev_w = card_w - prev_pad_x * 2.0;
        let prev_h = grid_h * 0.56;
        let cell_w = prev_w / (cols as f32);
        let cell_h = prev_h / (rows as f32);
        let dot_sz = cell_w.min(cell_h) * 0.56;
        let dot_r = dot_sz * 0.32;

        for r_idx in 0..rows {
            for c_idx in 0..cols {
                let dx = cx + prev_pad_x + (c_idx as f32) * cell_w + (cell_w - dot_sz) * 0.5;
                let dy = prev_top + (r_idx as f32) * cell_h + (cell_h - dot_sz) * 0.5;
                c.fill_rrect(dx, dy, dot_sz, dot_sz, dot_r, dot_col);
            }
        }

        // Selected badge in top-right corner.
        if selected {
            let b_r = card_w * 0.085;
            let bx = cx + card_w - b_r * 1.65;
            let by = grid_y + b_r * 1.65;
            c.fill_circle(bx, by, b_r, pal.primary);
            c.draw_icon("check", bx, by, b_r * 1.25, pal.on_primary);
        }

        // Grid density label centered at bottom of card.
        c.draw_text(
            cx + card_w * 0.5,
            grid_y + grid_h * 0.78,
            label,
            title_scale,
            fg,
            Align::Center,
        );
        hb.register(hit_id, HOME_EDIT_LAYER, cx, grid_y, card_w, grid_h);
    }

    // 2. Workspace Pages stepper (2 / 3 / 4).
    let pages_y = grid_y + grid_h + h * 0.040;
    let pages_h = h * 0.18;
    let row_r = pages_h * 0.24;
    let pad_in = pages_h * 0.22;
    c.fill_rrect(x, pages_y, w, pages_h, row_r, pal.surface_container);
    c.stroke_rrect(
        x,
        pages_y,
        w,
        pages_h,
        row_r,
        border_w,
        with_alpha(pal.outline_variant, 110),
    );

    c.draw_text(
        x + pad_in,
        pages_y + pages_h * 0.24,
        "Workspace Pages",
        title_scale,
        pal.on_surface,
        Align::Left,
    );
    c.draw_text(
        x + pad_in,
        pages_y + pages_h * 0.58,
        "2 to 4 home screens",
        sub_scale,
        pal.on_surface_variant,
        Align::Left,
    );

    let btn_sz = pages_h * 0.54;
    let val_w = w * 0.11;
    let step_gap = w * 0.018;
    let inc_x = x + w - pad_in - btn_sz;
    let val_x = inc_x - step_gap - val_w;
    let dec_x = val_x - step_gap - btn_sz;
    let btn_y = pages_y + (pages_h - btn_sz) * 0.5;
    let sym_sw = (btn_sz * 0.075).max(2.0);
    let sym_arm = btn_sz * 0.20;

    // Decrement button ("-").
    let can_dec = view.page_count > 2;
    let dec_bg = if can_dec {
        pal.secondary_container
    } else {
        pal.surface_container_high
    };
    let dec_fg = if can_dec {
        pal.on_secondary_container
    } else {
        with_alpha(pal.on_surface_variant, 120)
    };
    c.fill_circle(dec_x + btn_sz * 0.5, btn_y + btn_sz * 0.5, btn_sz * 0.5, dec_bg);
    c.draw_line(
        dec_x + btn_sz * 0.5 - sym_arm,
        btn_y + btn_sz * 0.5,
        dec_x + btn_sz * 0.5 + sym_arm,
        btn_y + btn_sz * 0.5,
        sym_sw,
        dec_fg,
    );
    hb.register("home_edit_pages_dec", HOME_EDIT_LAYER, dec_x, btn_y, btn_sz, btn_sz);

    // Current page count display.
    let count_str = format!("{}", view.page_count.clamp(2, 4));
    let count_scale = (cw * 0.0036).clamp(1.15, 2.8);
    c.draw_text(
        val_x + val_w * 0.5,
        center_text_y(btn_y, btn_sz, count_scale),
        &count_str,
        count_scale,
        pal.on_surface,
        Align::Center,
    );

    // Increment button ("+").
    let can_inc = view.page_count < 4;
    let inc_bg = if can_inc {
        pal.secondary_container
    } else {
        pal.surface_container_high
    };
    let inc_fg = if can_inc {
        pal.on_secondary_container
    } else {
        with_alpha(pal.on_surface_variant, 120)
    };
    let inc_cx = inc_x + btn_sz * 0.5;
    let inc_cy = btn_y + btn_sz * 0.5;
    c.fill_circle(inc_cx, inc_cy, btn_sz * 0.5, inc_bg);
    c.draw_line(inc_cx - sym_arm, inc_cy, inc_cx + sym_arm, inc_cy, sym_sw, inc_fg);
    c.draw_line(inc_cx, inc_cy - sym_arm, inc_cx, inc_cy + sym_arm, sym_sw, inc_fg);
    hb.register("home_edit_pages_inc", HOME_EDIT_LAYER, inc_x, btn_y, btn_sz, btn_sz);

    // 3. Dock Labels toggle row.
    let dock_y = pages_y + pages_h + h * 0.032;
    let dock_h = h * 0.17;
    c.fill_rrect(x, dock_y, w, dock_h, row_r, pal.surface_container);
    c.stroke_rrect(
        x,
        dock_y,
        w,
        dock_h,
        row_r,
        border_w,
        with_alpha(pal.outline_variant, 110),
    );
    c.draw_text(
        x + pad_in,
        dock_y + dock_h * 0.24,
        "Dock Labels",
        title_scale,
        pal.on_surface,
        Align::Left,
    );
    c.draw_text(
        x + pad_in,
        dock_y + dock_h * 0.58,
        "Show app names in dock",
        sub_scale,
        pal.on_surface_variant,
        Align::Left,
    );

    let tog_w = w * 0.15;
    let tog_h = dock_h * 0.48;
    let tog_x = x + w - pad_in - tog_w;
    let tog_y = dock_y + (dock_h - tog_h) * 0.5;
    draw_m3e_toggle(c, pal, tog_x, tog_y, tog_w, tog_h, view.show_dock_labels);
    hb.register("home_edit_dock_labels", HOME_EDIT_LAYER, x, dock_y, w, dock_h);

    // 4. Reset Defaults tonal destructive pill button.
    let reset_y = dock_y + dock_h + h * 0.042;
    let reset_h = h * 0.135;
    let reset_r = reset_h * 0.5;
    c.fill_rrect(x, reset_y, w, reset_h, reset_r, with_alpha(pal.error, 34));
    c.stroke_rrect(
        x,
        reset_y,
        w,
        reset_h,
        reset_r,
        border_w * 1.4,
        with_alpha(pal.error, 165),
    );
    let icon_sz = reset_h * 0.36;
    let reset_cx = x + w * 0.5;
    let reset_cy = reset_y + reset_h * 0.5;
    c.draw_icon(
        "reboot",
        reset_cx - w * 0.18,
        reset_cy,
        icon_sz,
        pal.error,
    );
    c.draw_text(
        reset_cx + w * 0.03,
        center_text_y(reset_y, reset_h, title_scale),
        "Reset Defaults",
        title_scale,
        pal.error,
        Align::Center,
    );
    hb.register("home_edit_reset", HOME_EDIT_LAYER, x, reset_y, w, reset_h);
}

/// Renders Tab 2: Style (5 Wallpaper preview swatches + 5 Material You Accent circles).
#[allow(clippy::too_many_arguments)]
fn draw_style_tab(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    view: &HomeEditView,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    cw: f32,
) {
    let border_w = (cw * 0.0022).max(1.0);
    let sec_h = h * 0.050;
    let sec_scale = (cw * 0.0024).clamp(0.95, 2.0);
    let lbl_scale = (cw * 0.0022).clamp(0.88, 1.85);

    // 1. Wallpaper preview swatches.
    c.draw_text(
        x,
        center_text_y(y, sec_h, sec_scale),
        "WALLPAPER",
        sec_scale,
        pal.on_surface_variant,
        Align::Left,
    );

    let wp_y = y + sec_h + h * 0.018;
    let wp_h = h * 0.38;
    let wp_gap = w * 0.022;
    let wp_w = (w - wp_gap * ((WALLPAPER_COUNT - 1) as f32)) / (WALLPAPER_COUNT as f32);
    let wp_r = wp_w * 0.20;
    let selected_wp = (view.wp_idx as usize).min(WALLPAPER_COUNT - 1);

    for (i, &(name, base, bloom, glow, hit_id)) in WALLPAPER_SPECS.iter().enumerate() {
        let sx = x + (i as f32) * (wp_w + wp_gap);
        let selected = i == selected_wp;

        // Swatch base surface.
        c.fill_rrect(sx, wp_y, wp_w, wp_h, wp_r, base);

        // Layered atmospheric wallpaper blooms kept cleanly inside swatch bounds.
        let r_bloom = wp_w * 0.28;
        c.fill_circle(
            sx + wp_w * 0.62,
            wp_y + wp_h * 0.24,
            r_bloom,
            with_alpha(bloom, 125),
        );
        c.fill_circle(
            sx + wp_w * 0.62,
            wp_y + wp_h * 0.24,
            r_bloom * 0.58,
            with_alpha(bloom, 185),
        );

        let r_glow = wp_w * 0.26;
        c.fill_circle(
            sx + wp_w * 0.36,
            wp_y + wp_h * 0.56,
            r_glow,
            with_alpha(glow, 115),
        );

        // Miniature Android 17 lock/home clock bar & dock preview inside swatch.
        let pill_w = wp_w * 0.46;
        let pill_h = (wp_h * 0.032).max(3.0);
        c.fill_rrect(
            sx + (wp_w - pill_w) * 0.5,
            wp_y + wp_h * 0.16,
            pill_w,
            pill_h,
            pill_h * 0.5,
            with_alpha(0xFFFF_FFFF, 185),
        );
        let dock_w = wp_w * 0.68;
        let dock_h = (wp_h * 0.068).max(6.0);
        c.fill_rrect(
            sx + (wp_w - dock_w) * 0.5,
            wp_y + wp_h * 0.67,
            dock_w,
            dock_h,
            dock_h * 0.5,
            with_alpha(0xFFFF_FFFF, 56),
        );

        // Bottom caption band inside swatch.
        let cap_h = wp_h * 0.20;
        let cap_y = wp_y + wp_h - cap_h;
        c.fill_rrect_corners(
            sx,
            cap_y,
            wp_w,
            cap_h,
            [0.0, 0.0, wp_r, wp_r],
            with_alpha(0xFF00_0000, 145),
        );
        c.draw_text(
            sx + wp_w * 0.5,
            center_text_y(cap_y, cap_h, lbl_scale),
            name,
            lbl_scale,
            0xFFFF_FFFF,
            Align::Center,
        );

        // Active selection border + check badge.
        if selected {
            c.stroke_rrect(sx, wp_y, wp_w, wp_h, wp_r, border_w * 2.4, pal.primary);
            let b_r = wp_w * 0.14;
            let bx = sx + wp_w - b_r * 1.45;
            let by = wp_y + b_r * 1.45;
            c.fill_circle(bx, by, b_r, pal.primary);
            c.draw_icon("check", bx, by, b_r * 1.25, pal.on_primary);
        } else {
            c.stroke_rrect(
                sx,
                wp_y,
                wp_w,
                wp_h,
                wp_r,
                border_w,
                with_alpha(pal.outline_variant, 120),
            );
        }

        hb.register(hit_id, HOME_EDIT_LAYER, sx, wp_y, wp_w, wp_h);
    }

    // 2. Material You Accent color circles.
    let acc_lbl_y = wp_y + wp_h + h * 0.055;
    c.draw_text(
        x,
        center_text_y(acc_lbl_y, sec_h, sec_scale),
        "MATERIAL YOU ACCENT",
        sec_scale,
        pal.on_surface_variant,
        Align::Left,
    );

    let acc_card_y = acc_lbl_y + sec_h + h * 0.018;
    let acc_card_h = h * 0.34;
    let acc_card_r = acc_card_h * 0.16;
    c.fill_rrect(x, acc_card_y, w, acc_card_h, acc_card_r, pal.surface_container);
    c.stroke_rrect(
        x,
        acc_card_y,
        w,
        acc_card_h,
        acc_card_r,
        border_w,
        with_alpha(pal.outline_variant, 110),
    );

    let inner_pad = w * 0.036;
    let slot_gap = w * 0.022;
    let slot_w = (w - inner_pad * 2.0 - slot_gap * ((ACCENT_COUNT - 1) as f32)) / (ACCENT_COUNT as f32);
    let diam = slot_w.min(acc_card_h * 0.52);
    let radius = diam * 0.5;
    let cy = acc_card_y + acc_card_h * 0.42;
    let selected_acc = (view.accent_idx as usize).min(ACCENT_COUNT - 1);

    for (i, &(name, primary_col, container_col, hit_id)) in ACCENT_SPECS.iter().enumerate() {
        let cx = x + inner_pad + (i as f32) * (slot_w + slot_gap) + slot_w * 0.5;
        let selected = i == selected_acc;

        // Outer tonal container wheel + inner vibrant primary core.
        c.fill_circle(cx, cy, radius, container_col);
        c.fill_circle(cx, cy, radius * 0.66, primary_col);

        if selected {
            c.stroke_circle(cx, cy, radius, border_w * 2.5, pal.on_surface);
            c.draw_icon("check", cx, cy, radius * 0.85, container_col);
        } else {
            c.stroke_circle(
                cx,
                cy,
                radius,
                border_w,
                with_alpha(pal.outline_variant, 120),
            );
        }

        // Accent color label centered beneath the circle.
        c.draw_text(
            cx,
            cy + radius + acc_card_h * 0.09,
            name,
            lbl_scale,
            if selected {
                pal.on_surface
            } else {
                pal.on_surface_variant
            },
            Align::Center,
        );

        hb.register(
            hit_id,
            HOME_EDIT_LAYER,
            cx - radius,
            cy - radius,
            diam,
            diam,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m3e_ui::palette::{resolve_palette, UiMode, UiSystem};

    /// Verifies that all foreground hitboxes (excluding `"home_edit_dismiss"`) are
    /// on `layer = 1`, stay within canvas bounds, have positive dimensions, and
    /// have zero pairwise overlaps.
    fn assert_clean_sheet(w: u32, h: u32, view: &HomeEditView, expected_ids: &[&str]) {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let mut canvas = Canvas::new(w, h, pal.surface);
        let mut hb = HitBoxRegistry::new();

        draw_home_edit_sheet(&mut canvas, &mut hb, &pal, view);

        // Backdrop must be registered FIRST on layer 1 and cover the full logical canvas.
        assert!(
            !hb.boxes.is_empty(),
            "hitboxes must not be empty for tab {}",
            view.active_tab
        );
        let dismiss = &hb.boxes[0];
        assert_eq!(dismiss.id, "home_edit_dismiss");
        assert_eq!(dismiss.layer, HOME_EDIT_LAYER);
        assert!((dismiss.w - w as f32).abs() < 0.5);
        assert!((dismiss.h - h as f32).abs() < 0.5);

        // Tapping near top of screen (dimmed backdrop above sheet) must hit home_edit_dismiss.
        let top_hit = hb.hit_test(w as f32 * 0.5, h as f32 * 0.10);
        assert_eq!(
            top_hit.map(|b| b.id.as_str()),
            Some("home_edit_dismiss"),
            "tapping dimmed backdrop above sheet must hit home_edit_dismiss"
        );

        // Filter out the full-screen backdrop to check foreground controls for zero overlaps.
        let mut fg = HitBoxRegistry::new();
        for b in &hb.boxes {
            if b.id == "home_edit_dismiss" {
                continue;
            }
            assert_eq!(
                b.layer, HOME_EDIT_LAYER,
                "foreground hitbox '{}' must be on layer {}",
                b.id, HOME_EDIT_LAYER
            );
            assert!(
                b.w > 0.0 && b.h > 0.0,
                "hitbox '{}' must have positive dimensions ({}x{})",
                b.id,
                b.w,
                b.h
            );
            assert!(
                b.x >= -0.5 && b.y >= -0.5 && b.x + b.w <= w as f32 + 0.5 && b.y + b.h <= h as f32 + 0.5,
                "hitbox '{}' out of bounds: ({}, {}, {}, {}) vs {}x{}",
                b.id,
                b.x,
                b.y,
                b.w,
                b.h,
                w,
                h
            );
            // Tapping the center of every foreground control must resolve to that control (not dismiss).
            let center_hit = hb.hit_test(b.x + b.w * 0.5, b.y + b.h * 0.5);
            assert_eq!(
                center_hit.map(|h| h.id.as_str()),
                Some(b.id.as_str()),
                "center of '{}' did not resolve to itself",
                b.id
            );
            fg.boxes.push(b.clone());
        }

        let overlaps = fg.find_overlaps();
        assert!(
            overlaps.is_empty(),
            "Expected 0 foreground hitbox overlaps (tab={}, {}x{}), got: {:?}",
            view.active_tab,
            w,
            h,
            overlaps
        );

        for &id in expected_ids {
            assert!(
                fg.boxes.iter().any(|b| b.id == id),
                "Missing expected hitbox '{}' on tab {} ({}x{})",
                id,
                view.active_tab,
                w,
                h
            );
        }
    }

    #[test]
    fn home_edit_renders_cleanly_all_tabs_540x1200_and_640x1386() {
        let sizes = [(540u32, 1200u32), (640u32, 1386u32)];

        let tab0_ids = [
            "home_edit_close",
            "home_edit_tab_0",
            "home_edit_tab_1",
            "home_edit_tab_2",
            "home_edit_wtog_0",
            "home_edit_wtog_1",
            "home_edit_wtog_2",
            "home_edit_wtog_3",
            "home_edit_wtog_4",
            "home_edit_wtog_5",
            "home_edit_wpage_0",
            "home_edit_wpage_1",
            "home_edit_wpage_2",
            "home_edit_wpage_3",
            "home_edit_wpage_4",
            "home_edit_wpage_5",
        ];

        let tab1_ids = [
            "home_edit_close",
            "home_edit_tab_0",
            "home_edit_tab_1",
            "home_edit_tab_2",
            "home_edit_grid_0",
            "home_edit_grid_1",
            "home_edit_grid_2",
            "home_edit_pages_dec",
            "home_edit_pages_inc",
            "home_edit_dock_labels",
            "home_edit_reset",
        ];

        let tab2_ids = [
            "home_edit_close",
            "home_edit_tab_0",
            "home_edit_tab_1",
            "home_edit_tab_2",
            "home_edit_wp_0",
            "home_edit_wp_1",
            "home_edit_wp_2",
            "home_edit_wp_3",
            "home_edit_wp_4",
            "home_edit_accent_0",
            "home_edit_accent_1",
            "home_edit_accent_2",
            "home_edit_accent_3",
            "home_edit_accent_4",
        ];

        for &(w, h) in &sizes {
            let v0 = HomeEditView {
                active_tab: 0,
                ..HomeEditView::default()
            };
            assert_clean_sheet(w, h, &v0, &tab0_ids);

            let v1 = HomeEditView {
                active_tab: 1,
                grid_idx: 2,
                page_count: 3,
                show_dock_labels: false,
                ..HomeEditView::default()
            };
            assert_clean_sheet(w, h, &v1, &tab1_ids);

            let v2 = HomeEditView {
                active_tab: 2,
                wp_idx: 3,
                accent_idx: 2,
                ..HomeEditView::default()
            };
            assert_clean_sheet(w, h, &v2, &tab2_ids);
        }
    }

    #[test]
    fn home_edit_light_mode_and_scaled_canvas_zero_overlaps() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Light);
        for tab in 0..=2u8 {
            let mut canvas = Canvas::new_scaled(540, 1200, 640, 1386, pal.surface);
            let mut hb = HitBoxRegistry::new();
            let view = HomeEditView {
                active_tab: tab,
                ..HomeEditView::default()
            };
            draw_home_edit_sheet(&mut canvas, &mut hb, &pal, &view);

            let mut fg = HitBoxRegistry::new();
            for b in &hb.boxes {
                if b.id != "home_edit_dismiss" {
                    fg.boxes.push(b.clone());
                }
            }
            assert!(
                fg.find_overlaps().is_empty(),
                "scaled canvas light mode tab {tab} had overlaps"
            );
        }
    }
}
