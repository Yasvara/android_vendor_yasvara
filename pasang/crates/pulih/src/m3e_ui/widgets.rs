// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Android 17 Material 3 Expressive recovery widgets for Pulih (`widgets.rs`).
//!
//! 100% pure Rust (`std`-only, zero external crates, zero warnings under
//! `RUSTFLAGS="-D warnings"`). Every widget renders live recovery telemetry or
//! real recovery actions directly onto [`Canvas`] and registers non-overlapping
//! interactive touch targets into [`HitBoxRegistry`].

use super::canvas::{Align, Canvas, HitBoxRegistry};
use super::palette::{with_alpha, Palette, UiMode};

/// Canonical widget identifiers supported by [`draw_widget_by_id`].
pub const WIDGET_IDS: [&str; 6] = [
    "at_a_glance",
    "expressive_clock",
    "storage_meter",
    "hardware_gauge",
    "quick_flash_bar",
    "system_controls",
];

/// Layer index used for launcher/home widget hitboxes.
const WIDGET_HIT_LAYER: u8 = 0;

/// Live recovery telemetry passed into widget renderers from `MiniOsState` / `PulihApp`.
#[derive(Clone, Copy, Debug)]
pub struct WidgetTelemetry<'a> {
    /// Formatted local time string (e.g. `"09:41"`).
    pub time_str: &'a str,
    /// Formatted date string (e.g. `"Tue, Dec 15"`).
    pub date_str: &'a str,
    /// Active A/B slot suffix (e.g. `"_b"` or `"_a"`).
    pub active_slot: &'a str,
    /// Device marketing name (e.g. `"Poco F7"`).
    pub device_name: &'a str,
    /// Battery charge level percentage (`0..=100`).
    pub battery_pct: u8,
    /// `true` when external power / USB charging is active.
    pub charging: bool,
    /// Battery / SoC thermal reading in degrees Celsius.
    pub temp_c: f32,
    /// Active display refresh rate in Hz (e.g. `120`).
    pub refresh_hz: u32,
    /// Active GPU / renderer label (e.g. `"Adreno 840"`).
    pub gpu_label: &'a str,
    /// Used `/data` partition space in GB.
    pub data_used_gb: f32,
    /// Total `/data` partition capacity in GB.
    pub data_total_gb: f32,
    /// Used `/cache` partition space in MB.
    pub cache_used_mb: u32,
    /// Total `/cache` partition capacity in MB.
    pub cache_total_mb: u32,
    /// Current display backlight brightness percentage (`0..=100`).
    pub brightness_pct: u8,
}

impl Default for WidgetTelemetry<'static> {
    fn default() -> Self {
        Self {
            time_str: "09:41",
            date_str: "Tue, Dec 15",
            active_slot: "_b",
            device_name: "Poco F7",
            battery_pct: 84,
            charging: false,
            temp_c: 33.0,
            refresh_hz: 120,
            gpu_label: "Adreno 840",
            data_used_gb: 64.5,
            data_total_gb: 256.0,
            cache_used_mb: 128,
            cache_total_mb: 512,
            brightness_pct: 75,
        }
    }
}

/// Dispatches rendering to the widget matching `widget_id` and returns its rendered height.
///
/// Recognized IDs:
/// - `"at_a_glance"`
/// - `"expressive_clock"`
/// - `"storage_meter"`
/// - `"hardware_gauge"`
/// - `"quick_flash_bar"`
/// - `"system_controls"`
///
/// Unknown IDs are ignored and return `0`.
#[allow(clippy::too_many_arguments)]
pub fn draw_widget_by_id(
    widget_id: &str,
    canvas: &mut Canvas,
    hitboxes: &mut HitBoxRegistry,
    x: i32,
    y: i32,
    w: i32,
    theme: &Palette,
    telemetry: &WidgetTelemetry<'_>,
) -> i32 {
    match widget_id {
        "at_a_glance" => draw_at_a_glance(canvas, hitboxes, x, y, w, theme, telemetry),
        "expressive_clock" => draw_expressive_clock(canvas, hitboxes, x, y, w, theme, telemetry),
        "storage_meter" => draw_storage_meter(canvas, hitboxes, x, y, w, theme, telemetry),
        "hardware_gauge" => draw_hardware_gauge(canvas, hitboxes, x, y, w, theme, telemetry),
        "quick_flash_bar" => draw_quick_flash_bar(canvas, hitboxes, x, y, w, theme, telemetry),
        "system_controls" => draw_system_controls(canvas, hitboxes, x, y, w, theme, telemetry),
        _ => 0,
    }
}

/// Renders a clean Android Pixel "At a Glance" recovery header:
/// date headline, active A/B slot badge, and an inline battery/thermal telemetry pill.
pub fn draw_at_a_glance(
    canvas: &mut Canvas,
    _hitboxes: &mut HitBoxRegistry,
    x: i32,
    y: i32,
    w: i32,
    theme: &Palette,
    telemetry: &WidgetTelemetry<'_>,
) -> i32 {
    let h = 76;
    if w <= 0 {
        return h;
    }

    let fx = x as f32;
    let fy = y as f32;
    let fw = w as f32;

    // Top row: crisp date headline on the left, active slot badge on the right
    let date_scale = 2.25;
    let date_max = ((fw - 116.0) / (6.0 * date_scale)).floor().max(6.0) as usize;
    let date_txt = truncate_ascii(telemetry.date_str, date_max);
    canvas.draw_text(
        fx + 4.0,
        fy + 8.0,
        &date_txt,
        date_scale,
        theme.on_surface,
        Align::Left,
    );

    let slot_txt = format_slot_badge(telemetry.active_slot);
    let slot_w = (slot_txt.len() as f32 * 6.0 * 1.35 + 24.0).clamp(76.0, 112.0);
    let slot_h = 26.0;
    let slot_x = fx + fw - slot_w;
    let slot_y = fy + 4.0;
    canvas.fill_rrect(
        slot_x,
        slot_y,
        slot_w,
        slot_h,
        slot_h * 0.5,
        theme.primary_container,
    );
    canvas.draw_text(
        slot_x + slot_w * 0.5,
        slot_y + 8.5,
        &slot_txt,
        1.35,
        theme.on_primary_container,
        Align::Center,
    );

    // Bottom row: compact inline telemetry pill (device + battery + thermal)
    let pill_y = fy + 38.0;
    let pill_h = 32.0;
    let pill_r = pill_h * 0.5;
    let pill_alpha = match theme.mode {
        UiMode::Dark => 214,
        UiMode::Light => 232,
    };

    let bat_pct = telemetry.battery_pct.min(100);
    let bat_txt = if telemetry.charging {
        format!("{}% CHG", bat_pct)
    } else {
        format!("{}%", bat_pct)
    };
    let temp_num = format!("{}", telemetry.temp_c.round() as i32);
    let dev_txt = truncate_ascii(telemetry.device_name, 14);

    let text_scale = 1.4;
    let char_w = 6.0 * text_scale;
    let dot_r = 3.2;
    let dev_w = dev_txt.len() as f32 * char_w;
    let bat_w = bat_txt.len() as f32 * char_w;
    let temp_w = (temp_num.len() as f32 * char_w) + 9.0 + char_w; // num + degree ring + 'C'
    let content_w = 16.0 + (dot_r * 2.0 + 8.0) + dev_w + 18.0 + bat_w + 18.0 + temp_w + 16.0;
    let pill_w = content_w.min(fw);

    canvas.fill_rrect(
        fx,
        pill_y,
        pill_w,
        pill_h,
        pill_r,
        with_alpha(theme.surface_container_high, pill_alpha),
    );
    canvas.stroke_rrect(
        fx,
        pill_y,
        pill_w,
        pill_h,
        pill_r,
        1.0,
        with_alpha(theme.outline_variant, 110),
    );

    let status_color = battery_accent_color(bat_pct, telemetry.charging, theme);
    let mut cx = fx + 14.0;
    let cy = pill_y + pill_h * 0.5;
    let ty = pill_y + 11.0;

    // Status dot + device name
    canvas.fill_circle(cx + dot_r, cy, dot_r, status_color);
    cx += dot_r * 2.0 + 8.0;
    if cx + dev_w < fx + pill_w - 8.0 {
        canvas.draw_text(cx, ty, &dev_txt, text_scale, theme.on_surface, Align::Left);
        cx += dev_w;
    }

    // Separator + battery readout
    if cx + 18.0 + bat_w < fx + pill_w - 8.0 {
        canvas.fill_circle(cx + 9.0, cy, 2.0, theme.outline);
        cx += 18.0;
        let bat_fg = if bat_pct <= 20 && !telemetry.charging {
            theme.error
        } else {
            theme.on_surface
        };
        canvas.draw_text(cx, ty, &bat_txt, text_scale, bat_fg, Align::Left);
        cx += bat_w;
    }

    // Separator + temperature readout with crisp vector degree ring
    if cx + 18.0 + temp_w <= fx + pill_w - 4.0 {
        canvas.fill_circle(cx + 9.0, cy, 2.0, theme.outline);
        cx += 18.0;
        let temp_fg = thermal_accent_color(telemetry.temp_c, theme);
        draw_temp_celsius(canvas, cx, ty, &temp_num, text_scale, temp_fg);
    }

    h
}

/// Renders an oversized Material 3 Expressive pill-container clock with 2-tone
/// typography, date subtitle, and active A/B slot chip.
pub fn draw_expressive_clock(
    canvas: &mut Canvas,
    _hitboxes: &mut HitBoxRegistry,
    x: i32,
    y: i32,
    w: i32,
    theme: &Palette,
    telemetry: &WidgetTelemetry<'_>,
) -> i32 {
    let h = 128;
    if w <= 0 {
        return h;
    }

    let fx = x as f32;
    let fy = y as f32;
    let fw = w as f32;
    let fh = h as f32;
    let radius = 36.0_f32.min(fh * 0.5).min(fw * 0.5);

    draw_m3e_card(canvas, fx, fy, fw, fh, radius, theme);

    // Subtle expressive tonal accent disc on the right interior
    if fw >= 260.0 {
        canvas.fill_circle(
            fx + fw - 56.0,
            fy + fh * 0.5,
            40.0,
            with_alpha(theme.primary_container, 84),
        );
        canvas.stroke_circle(
            fx + fw - 56.0,
            fy + fh * 0.5,
            40.0,
            1.2,
            with_alpha(theme.primary, 64),
        );
    }

    // Oversized 2-tone clock typography (hours in primary, colon in tertiary, minutes in on_surface)
    let time_scale = if fw < 320.0 { 4.2 } else { 5.2 };
    let char_w = 6.0 * time_scale;
    let clock_x = fx + 26.0;
    let clock_y = fy + 24.0;

    if let Some((hh, mm)) = telemetry.time_str.split_once(':') {
        let hh_txt = truncate_ascii(hh, 3);
        let mm_txt = truncate_ascii(mm, 3);
        canvas.draw_text(
            clock_x,
            clock_y,
            &hh_txt,
            time_scale,
            theme.primary,
            Align::Left,
        );
        let colon_x = clock_x + hh_txt.len() as f32 * char_w;
        canvas.draw_text(
            colon_x,
            clock_y,
            ":",
            time_scale,
            theme.tertiary,
            Align::Left,
        );
        let mm_x = colon_x + char_w;
        canvas.draw_text(
            mm_x,
            clock_y,
            &mm_txt,
            time_scale,
            theme.on_surface,
            Align::Left,
        );
    } else {
        let fallback = truncate_ascii(telemetry.time_str, 8);
        canvas.draw_text(
            clock_x,
            clock_y,
            &fallback,
            time_scale,
            theme.primary,
            Align::Left,
        );
    }

    // Date subtitle beneath the clock
    let sub_scale = 1.6;
    let sub_max = ((fw - 168.0) / (6.0 * sub_scale)).floor().max(8.0) as usize;
    let date_txt = truncate_ascii(telemetry.date_str, sub_max);
    canvas.draw_text(
        clock_x,
        fy + fh - 32.0,
        &date_txt,
        sub_scale,
        theme.on_surface_variant,
        Align::Left,
    );

    // Right-side active slot chip + refresh rate micro-label
    let chip_w = 104.0_f32.min((fw * 0.30).max(76.0));
    let chip_h = 34.0;
    let chip_x = fx + fw - 22.0 - chip_w;
    let chip_y = fy + 28.0;
    let slot_txt = format_slot_badge(telemetry.active_slot);
    canvas.fill_rrect(
        chip_x,
        chip_y,
        chip_w,
        chip_h,
        chip_h * 0.5,
        theme.primary_container,
    );
    canvas.draw_text(
        chip_x + chip_w * 0.5,
        chip_y + 11.5,
        &slot_txt,
        1.5,
        theme.on_primary_container,
        Align::Center,
    );

    let hz_txt = format!("{} HZ", telemetry.refresh_hz);
    canvas.draw_text(
        chip_x + chip_w * 0.5,
        chip_y + chip_h + 16.0,
        &hz_txt,
        1.35,
        theme.on_surface_variant,
        Align::Center,
    );

    h
}

/// Renders real `/data` and `/cache` partition usage progress bars with rounded
/// tracks, percentage, and free GB readout.
///
/// Registers tap hitbox `"widget_open_storage"`.
pub fn draw_storage_meter(
    canvas: &mut Canvas,
    hitboxes: &mut HitBoxRegistry,
    x: i32,
    y: i32,
    w: i32,
    theme: &Palette,
    telemetry: &WidgetTelemetry<'_>,
) -> i32 {
    let h = 138;
    if w <= 0 {
        return h;
    }

    let fx = x as f32;
    let fy = y as f32;
    let fw = w as f32;
    let fh = h as f32;
    let pad = 18.0;

    draw_m3e_card(canvas, fx, fy, fw, fh, 26.0, theme);

    // Header row: folder icon + "STORAGE" + free GB pill
    canvas.draw_icon("folder", fx + pad + 10.0, fy + 25.0, 20.0, theme.primary);
    canvas.draw_text(
        fx + pad + 28.0,
        fy + 18.5,
        "STORAGE",
        1.75,
        theme.on_surface,
        Align::Left,
    );

    let data_total = telemetry.data_total_gb.max(0.0);
    let data_used = telemetry.data_used_gb.clamp(0.0, data_total.max(telemetry.data_used_gb.max(0.0)));
    let data_free = (data_total - data_used).max(0.0);
    let free_txt = format!("{:.1} GB FREE", data_free);

    let badge_w = (free_txt.len() as f32 * 6.0 * 1.3 + 20.0).min(fw * 0.45);
    let badge_h = 24.0;
    let badge_x = fx + fw - pad - badge_w;
    let badge_y = fy + 13.0;
    canvas.fill_rrect(
        badge_x,
        badge_y,
        badge_w,
        badge_h,
        badge_h * 0.5,
        theme.secondary_container,
    );
    canvas.draw_text(
        badge_x + badge_w * 0.5,
        badge_y + 7.5,
        &free_txt,
        1.3,
        theme.on_secondary_container,
        Align::Center,
    );

    // Bar 1: /data partition
    let data_ratio = safe_ratio(data_used, data_total);
    let data_pct = (data_ratio * 100.0).round() as u32;
    let data_meta = format!("{:.1}/{:.0} GB  {}%", data_used, data_total, data_pct);
    let data_fill = usage_bar_color(data_ratio, theme.primary, theme);
    draw_partition_bar(
        canvas,
        fx + pad,
        fy + 50.0,
        fw - pad * 2.0,
        "/DATA",
        &data_meta,
        data_ratio,
        data_fill,
        theme,
    );

    // Bar 2: /cache partition
    let cache_ratio = safe_ratio(telemetry.cache_used_mb as f32, telemetry.cache_total_mb as f32);
    let cache_pct = (cache_ratio * 100.0).round() as u32;
    let cache_meta = format!(
        "{}/{} MB  {}%",
        telemetry.cache_used_mb, telemetry.cache_total_mb, cache_pct
    );
    let cache_fill = usage_bar_color(cache_ratio, theme.tertiary, theme);
    draw_partition_bar(
        canvas,
        fx + pad,
        fy + 94.0,
        fw - pad * 2.0,
        "/CACHE",
        &cache_meta,
        cache_ratio,
        cache_fill,
        theme,
    );

    hitboxes.register("widget_open_storage", WIDGET_HIT_LAYER, fx, fy, fw, fh);
    h
}

/// Renders a compact 3-tile horizontal hardware telemetry card:
/// Battery (percentage + charging state), Thermal (°C), and Display/GPU (`Hz` + GPU label).
///
/// Registers tap hitbox `"widget_open_sysinfo"`.
pub fn draw_hardware_gauge(
    canvas: &mut Canvas,
    hitboxes: &mut HitBoxRegistry,
    x: i32,
    y: i32,
    w: i32,
    theme: &Palette,
    telemetry: &WidgetTelemetry<'_>,
) -> i32 {
    let h = 104;
    if w <= 0 {
        return h;
    }

    let fx = x as f32;
    let fy = y as f32;
    let fw = w as f32;
    let fh = h as f32;
    let pad = 12.0;
    let gap = 10.0;

    draw_m3e_card(canvas, fx, fy, fw, fh, 26.0, theme);

    let inner_w = (fw - pad * 2.0 - gap * 2.0).max(0.0);
    let tile_w = inner_w / 3.0;
    let tile_h = fh - pad * 2.0;
    let tile_y = fy + pad;
    let tile_r = 18.0_f32.min(tile_h * 0.5).min(tile_w * 0.5);

    // Tile 1: Battery
    let t1_x = fx + pad;
    let bat_pct = telemetry.battery_pct.min(100);
    let bat_accent = battery_accent_color(bat_pct, telemetry.charging, theme);
    canvas.fill_rrect(t1_x, tile_y, tile_w, tile_h, tile_r, theme.surface_container_high);
    canvas.fill_circle(t1_x + 14.0, tile_y + 16.0, 3.5, bat_accent);
    canvas.draw_text(
        t1_x + 24.0,
        tile_y + 12.0,
        "BATTERY",
        1.2,
        theme.on_surface_variant,
        Align::Left,
    );
    let bat_val = format!("{}%", bat_pct);
    canvas.draw_text(
        t1_x + tile_w * 0.5,
        tile_y + 34.0,
        &bat_val,
        2.35,
        bat_accent,
        Align::Center,
    );
    let bat_sub = if telemetry.charging { "CHARGING" } else { "ON BATTERY" };
    let sub_max = ((tile_w - 12.0) / (6.0 * 1.15)).floor().max(4.0) as usize;
    canvas.draw_text(
        t1_x + tile_w * 0.5,
        tile_y + tile_h - 17.0,
        &truncate_ascii(bat_sub, sub_max),
        1.15,
        theme.on_surface_variant,
        Align::Center,
    );

    // Tile 2: Thermal
    let t2_x = t1_x + tile_w + gap;
    let temp_accent = thermal_accent_color(telemetry.temp_c, theme);
    canvas.fill_rrect(t2_x, tile_y, tile_w, tile_h, tile_r, theme.surface_container_high);
    canvas.fill_circle(t2_x + 14.0, tile_y + 16.0, 3.5, temp_accent);
    canvas.draw_text(
        t2_x + 24.0,
        tile_y + 12.0,
        "THERMAL",
        1.2,
        theme.on_surface_variant,
        Align::Left,
    );
    let temp_num = format!("{}", telemetry.temp_c.round() as i32);
    let temp_scale = 2.35;
    let temp_total_w = (temp_num.len() as f32 * 6.0 * temp_scale) + 12.0 + (6.0 * temp_scale);
    draw_temp_celsius(
        canvas,
        t2_x + (tile_w - temp_total_w) * 0.5,
        tile_y + 34.0,
        &temp_num,
        temp_scale,
        temp_accent,
    );
    let temp_state = if telemetry.temp_c >= 48.0 {
        "HOT"
    } else if telemetry.temp_c >= 41.0 {
        "WARM"
    } else {
        "NOMINAL"
    };
    canvas.draw_text(
        t2_x + tile_w * 0.5,
        tile_y + tile_h - 17.0,
        temp_state,
        1.15,
        theme.on_surface_variant,
        Align::Center,
    );

    // Tile 3: Display & GPU
    let t3_x = t2_x + tile_w + gap;
    canvas.fill_rrect(t3_x, tile_y, tile_w, tile_h, tile_r, theme.surface_container_high);
    canvas.fill_circle(t3_x + 14.0, tile_y + 16.0, 3.5, theme.primary);
    canvas.draw_text(
        t3_x + 24.0,
        tile_y + 12.0,
        "DISPLAY",
        1.2,
        theme.on_surface_variant,
        Align::Left,
    );
    let hz_val = format!("{} HZ", telemetry.refresh_hz);
    let hz_scale = if tile_w < 130.0 { 1.85 } else { 2.1 };
    canvas.draw_text(
        t3_x + tile_w * 0.5,
        tile_y + 35.0,
        &hz_val,
        hz_scale,
        theme.primary,
        Align::Center,
    );
    let gpu_sub = truncate_ascii(telemetry.gpu_label, sub_max);
    canvas.draw_text(
        t3_x + tile_w * 0.5,
        tile_y + tile_h - 17.0,
        &gpu_sub,
        1.15,
        theme.on_surface_variant,
        Align::Center,
    );

    hitboxes.register("widget_open_sysinfo", WIDGET_HIT_LAYER, fx, fy, fw, fh);
    h
}

/// Renders 3 pill recovery action buttons inside a tonal M3E card:
/// **Flash ZIP** (`"widget_flash"`), **Sideload** (`"widget_sideload"`), and
/// **Reboot** (`"widget_reboot"`).
pub fn draw_quick_flash_bar(
    canvas: &mut Canvas,
    hitboxes: &mut HitBoxRegistry,
    x: i32,
    y: i32,
    w: i32,
    theme: &Palette,
    _telemetry: &WidgetTelemetry<'_>,
) -> i32 {
    let h = 76;
    if w <= 0 {
        return h;
    }

    let fx = x as f32;
    let fy = y as f32;
    let fw = w as f32;
    let fh = h as f32;
    let pad = 12.0;
    let gap = 10.0;

    draw_m3e_card(canvas, fx, fy, fw, fh, 28.0, theme);

    let btn_w = ((fw - pad * 2.0 - gap * 2.0) / 3.0).max(0.0);
    let btn_h = fh - pad * 2.0; // 52.0
    let btn_y = fy + pad;
    let btn_r = btn_h * 0.5;

    let actions: [(&str, &str, &str, u32, u32); 3] = [
        (
            "widget_flash",
            "install",
            "FLASH ZIP",
            theme.primary_container,
            theme.on_primary_container,
        ),
        (
            "widget_sideload",
            "adb",
            "SIDELOAD",
            theme.secondary_container,
            theme.on_secondary_container,
        ),
        (
            "widget_reboot",
            "reboot",
            "REBOOT",
            theme.tertiary_container,
            theme.on_tertiary_container,
        ),
    ];

    let text_scale = if btn_w < 138.0 { 1.25 } else { 1.4 };
    let char_w = 6.0 * text_scale;

    for (idx, (hit_id, icon, label, bg, fg)) in actions.iter().enumerate() {
        let bx = fx + pad + (idx as f32) * (btn_w + gap);
        canvas.fill_rrect(bx, btn_y, btn_w, btn_h, btn_r, *bg);

        let icon_sz = 18.0;
        let label_w = label.len() as f32 * char_w;
        let group_w = icon_sz + 8.0 + label_w;
        let start_x = bx + (btn_w - group_w).max(8.0) * 0.5;
        let cy = btn_y + btn_h * 0.5;

        canvas.draw_icon(icon, start_x + icon_sz * 0.5, cy, icon_sz, *fg);
        canvas.draw_text(
            start_x + icon_sz + 8.0,
            cy - 3.5 * text_scale,
            label,
            text_scale,
            *fg,
            Align::Left,
        );

        hitboxes.register(*hit_id, WIDGET_HIT_LAYER, bx, btn_y, btn_w, btn_h);
    }

    h
}

/// Renders a compact display brightness stepper (`"widget_bright_down"`, `"widget_bright_up"`)
/// paired with active A/B slot status and a partition Mount toggle (`"widget_mount"`).
pub fn draw_system_controls(
    canvas: &mut Canvas,
    hitboxes: &mut HitBoxRegistry,
    x: i32,
    y: i32,
    w: i32,
    theme: &Palette,
    telemetry: &WidgetTelemetry<'_>,
) -> i32 {
    let h = 116;
    if w <= 0 {
        return h;
    }

    let fx = x as f32;
    let fy = y as f32;
    let fw = w as f32;
    let fh = h as f32;
    let pad = 14.0;
    let gap = 10.0;

    draw_m3e_card(canvas, fx, fy, fw, fh, 26.0, theme);

    // Row 1: Brightness stepper [ - ] [ bar + percentage ] [ + ]
    let row1_y = fy + pad;
    let row1_h = 40.0;
    let step_w = 50.0_f32.min((fw - pad * 2.0) * 0.22);
    let down_x = fx + pad;
    let up_x = fx + fw - pad - step_w;

    canvas.fill_rrect(
        down_x,
        row1_y,
        step_w,
        row1_h,
        row1_h * 0.5,
        theme.surface_container_high,
    );
    canvas.draw_text(
        down_x + step_w * 0.5,
        row1_y + 12.0,
        "-",
        2.2,
        theme.on_surface,
        Align::Center,
    );
    hitboxes.register(
        "widget_bright_down",
        WIDGET_HIT_LAYER,
        down_x,
        row1_y,
        step_w,
        row1_h,
    );

    canvas.fill_rrect(
        up_x,
        row1_y,
        step_w,
        row1_h,
        row1_h * 0.5,
        theme.primary_container,
    );
    canvas.draw_text(
        up_x + step_w * 0.5,
        row1_y + 12.0,
        "+",
        2.2,
        theme.on_primary_container,
        Align::Center,
    );
    hitboxes.register(
        "widget_bright_up",
        WIDGET_HIT_LAYER,
        up_x,
        row1_y,
        step_w,
        row1_h,
    );

    // Center brightness meter pill
    let mid_x = down_x + step_w + gap;
    let mid_w = (up_x - gap - mid_x).max(0.0);
    if mid_w > 24.0 {
        let pct = telemetry.brightness_pct.min(100);
        let ratio = pct as f32 / 100.0;
        let r = row1_h * 0.5;
        canvas.fill_rrect(
            mid_x,
            row1_y,
            mid_w,
            row1_h,
            r,
            theme.surface_container_highest,
        );
        let fill_w = (mid_w * ratio).clamp(0.0, mid_w);
        if fill_w >= 8.0 {
            canvas.fill_rrect(
                mid_x,
                row1_y,
                fill_w,
                row1_h,
                r.min(fill_w * 0.5),
                with_alpha(theme.primary, 96),
            );
        }
        let bright_label = format!("BRIGHTNESS {}%", pct);
        canvas.draw_text(
            mid_x + mid_w * 0.5,
            row1_y + 15.0,
            &bright_label,
            1.4,
            theme.on_surface,
            Align::Center,
        );
    }

    // Row 2: Slot info pill on the left + Mount action pill on the right
    let row2_y = row1_y + row1_h + gap;
    let row2_h = 38.0;
    let mount_w = (fw * 0.34).clamp(112.0, 168.0).min((fw - pad * 2.0) * 0.5);
    let slot_w = (fw - pad * 2.0 - gap - mount_w).max(0.0);

    if slot_w > 40.0 {
        let slot_x = fx + pad;
        canvas.fill_rrect(
            slot_x,
            row2_y,
            slot_w,
            row2_h,
            row2_h * 0.5,
            theme.surface_container_high,
        );
        let slot_badge = format_slot_badge(telemetry.active_slot);
        let max_dev = ((slot_w - 110.0) / (6.0 * 1.35)).floor().max(0.0) as usize;
        let info_txt = if max_dev >= 4 {
            format!("ACTIVE {}  {}", slot_badge, truncate_ascii(telemetry.device_name, max_dev))
        } else {
            format!("ACTIVE {}", slot_badge)
        };
        canvas.fill_circle(slot_x + 16.0, row2_y + row2_h * 0.5, 3.5, theme.primary);
        canvas.draw_text(
            slot_x + 28.0,
            row2_y + 14.0,
            &info_txt,
            1.35,
            theme.on_surface,
            Align::Left,
        );
    }

    let mount_x = fx + fw - pad - mount_w;
    canvas.fill_rrect(
        mount_x,
        row2_y,
        mount_w,
        row2_h,
        row2_h * 0.5,
        theme.secondary_container,
    );
    let m_cy = row2_y + row2_h * 0.5;
    let m_scale = 1.4;
    let m_label = "MOUNT";
    let m_group_w = 16.0 + 8.0 + (m_label.len() as f32 * 6.0 * m_scale);
    let m_start_x = mount_x + (mount_w - m_group_w).max(8.0) * 0.5;
    canvas.draw_icon(
        "folder",
        m_start_x + 8.0,
        m_cy,
        16.0,
        theme.on_secondary_container,
    );
    canvas.draw_text(
        m_start_x + 24.0,
        m_cy - 3.5 * m_scale,
        m_label,
        m_scale,
        theme.on_secondary_container,
        Align::Left,
    );
    hitboxes.register(
        "widget_mount",
        WIDGET_HIT_LAYER,
        mount_x,
        row2_y,
        mount_w,
        row2_h,
    );

    h
}

// ============================================================================
// Internal M3E Drawing & Formatting Helpers
// ============================================================================

/// Draws a standard Material 3 Expressive tonal surface card with hairline border.
fn draw_m3e_card(
    canvas: &mut Canvas,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    r: f32,
    theme: &Palette,
) {
    let alpha = match theme.mode {
        UiMode::Dark => 214,
        UiMode::Light => 232,
    };
    canvas.fill_rrect(
        x,
        y,
        w,
        h,
        r,
        with_alpha(theme.surface_container_low, alpha),
    );
    canvas.stroke_rrect(
        x,
        y,
        w,
        h,
        r,
        1.0,
        with_alpha(theme.outline_variant, 128),
    );
}

/// Draws a labeled partition usage row with a rounded M3E progress track.
#[allow(clippy::too_many_arguments)]
fn draw_partition_bar(
    canvas: &mut Canvas,
    x: f32,
    y: f32,
    w: f32,
    label: &str,
    meta: &str,
    ratio: f32,
    fill_color: u32,
    theme: &Palette,
) {
    canvas.draw_text(x, y, label, 1.4, theme.on_surface, Align::Left);
    canvas.draw_text(x + w, y, meta, 1.35, theme.on_surface_variant, Align::Right);

    let track_y = y + 18.0;
    let track_h = 10.0;
    let track_r = track_h * 0.5;
    canvas.fill_rrect(
        x,
        track_y,
        w,
        track_h,
        track_r,
        theme.surface_container_highest,
    );
    let fill_w = (w * ratio.clamp(0.0, 1.0)).min(w);
    if fill_w >= 2.0 {
        canvas.fill_rrect(
            x,
            track_y,
            fill_w,
            track_h,
            track_r.min(fill_w * 0.5),
            fill_color,
        );
    }
}

/// Draws a Celsius temperature string with an anti-aliased vector degree ring (`°C`),
/// since the 5x7 bitmap font is pure ASCII.
fn draw_temp_celsius(
    canvas: &mut Canvas,
    x: f32,
    y: f32,
    num_txt: &str,
    scale: f32,
    color: u32,
) {
    let char_w = 6.0 * scale;
    canvas.draw_text(x, y, num_txt, scale, color, Align::Left);
    let deg_r = (scale * 1.15).clamp(1.6, 3.0);
    let deg_cx = x + num_txt.len() as f32 * char_w + deg_r + 1.5;
    let deg_cy = y + deg_r + 0.8;
    canvas.stroke_circle(deg_cx, deg_cy, deg_r, (scale * 0.65).max(1.1), color);
    canvas.draw_text(deg_cx + deg_r + 2.5, y, "C", scale, color, Align::Left);
}

/// Normalizes A/B slot suffixes (`"_a"`, `"_b"`, `"a"`, `"b"`) to `"SLOT A"` / `"SLOT B"`.
fn format_slot_badge(active_slot: &str) -> String {
    let trimmed = active_slot.trim().trim_start_matches('_');
    if trimmed.is_empty() {
        "SLOT A".to_string()
    } else {
        format!("SLOT {}", trimmed.to_ascii_uppercase())
    }
}

/// Computes `used / total` clamped into `[0.0, 1.0]`, returning `0.0` when `total <= 0.0`.
#[inline]
fn safe_ratio(used: f32, total: f32) -> f32 {
    if total <= 0.0 || !total.is_finite() || !used.is_finite() {
        return 0.0;
    }
    (used / total).clamp(0.0, 1.0)
}

/// Selects semantic accent color for battery percentage & charging state.
#[inline]
fn battery_accent_color(battery_pct: u8, charging: bool, theme: &Palette) -> u32 {
    if charging {
        theme.ios_green
    } else if battery_pct <= 20 {
        theme.error
    } else {
        theme.on_surface
    }
}

/// Selects semantic accent color for thermal reading in degrees Celsius.
#[inline]
fn thermal_accent_color(temp_c: f32, theme: &Palette) -> u32 {
    if temp_c >= 48.0 {
        theme.error
    } else if temp_c >= 41.0 {
        theme.ios_orange
    } else {
        theme.on_surface
    }
}

/// Selects semantic fill color for partition utilization progress bars.
#[inline]
fn usage_bar_color(ratio: f32, normal: u32, theme: &Palette) -> u32 {
    if ratio >= 0.90 {
        theme.error
    } else if ratio >= 0.80 {
        theme.ios_orange
    } else {
        normal
    }
}

/// Truncates `s` to at most `max_chars` ASCII-safe characters without panicking on UTF-8 boundaries.
fn truncate_ascii(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars <= 2 {
        s.chars().take(max_chars).collect()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('.');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m3e_ui::canvas::{BUF_H_2X, BUF_W_2X, PHONE_H, PHONE_W};
    use crate::m3e_ui::palette::{resolve_palette, UiSystem};

    fn assert_all_widgets_at_resolution(w: u32, h: u32, system: UiSystem, mode: UiMode) {
        let pal = resolve_palette(system, mode);
        let mut canvas = Canvas::new(w, h, pal.surface);
        let mut hb = HitBoxRegistry::new();
        let telemetry = WidgetTelemetry::default();

        let margin = 24i32;
        let widget_w = (w as i32) - margin * 2;
        let mut cursor_y = 24i32;

        for &id in &WIDGET_IDS {
            let rendered_h = draw_widget_by_id(
                id,
                &mut canvas,
                &mut hb,
                margin,
                cursor_y,
                widget_w,
                &pal,
                &telemetry,
            );
            assert!(
                rendered_h > 0,
                "widget `{id}` returned non-positive height {rendered_h} at {w}x{h}"
            );
            cursor_y += rendered_h + 12;
        }

        // Verify all expected interactive hitboxes are registered
        let expected_ids = [
            "widget_open_storage",
            "widget_open_sysinfo",
            "widget_flash",
            "widget_sideload",
            "widget_reboot",
            "widget_bright_down",
            "widget_bright_up",
            "widget_mount",
        ];
        for expected in expected_ids {
            assert!(
                hb.boxes.iter().any(|b| b.id == expected),
                "missing expected hitbox `{expected}` at {w}x{h}"
            );
        }

        // Verify zero overlapping hitboxes
        let overlaps = hb.find_overlaps();
        assert!(
            overlaps.is_empty(),
            "overlapping widget hitboxes at {w}x{h}: {overlaps:?}"
        );

        // Verify pixels were actually painted onto the canvas
        let bg = [
            ((pal.surface >> 16) & 0xFF) as u8,
            ((pal.surface >> 8) & 0xFF) as u8,
            (pal.surface & 0xFF) as u8,
            255u8,
        ];
        let painted = canvas.rgba.chunks_exact(4).any(|px| px != bg);
        assert!(painted, "widgets painted no pixels at {w}x{h}");
    }

    #[test]
    fn widgets_render_cleanly_at_540x1200_and_640x1386() {
        assert_all_widgets_at_resolution(PHONE_W, PHONE_H, UiSystem::M3Expressive, UiMode::Dark);
        assert_all_widgets_at_resolution(PHONE_W, PHONE_H, UiSystem::M3Expressive, UiMode::Light);
        assert_all_widgets_at_resolution(BUF_W_2X, BUF_H_2X, UiSystem::M3Expressive, UiMode::Dark);
        assert_all_widgets_at_resolution(BUF_W_2X, BUF_H_2X, UiSystem::IosStyle, UiMode::Light);
    }

    #[test]
    fn individual_widget_renderers_return_positive_height_and_no_overlaps() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let telemetry = WidgetTelemetry {
            time_str: "23:59",
            date_str: "Tue, Dec 15",
            active_slot: "_a",
            device_name: "Poco F7",
            battery_pct: 15,
            charging: true,
            temp_c: 49.5,
            refresh_hz: 120,
            gpu_label: "Adreno 840",
            data_used_gb: 240.0,
            data_total_gb: 256.0,
            cache_used_mb: 480,
            cache_total_mb: 512,
            brightness_pct: 100,
        };

        let mut canvas = Canvas::new(PHONE_W, PHONE_H, pal.surface);
        let mut hb = HitBoxRegistry::new();
        let w = (PHONE_W as i32) - 48;
        let mut y = 20;

        y += draw_at_a_glance(&mut canvas, &mut hb, 24, y, w, &pal, &telemetry) + 12;
        y += draw_expressive_clock(&mut canvas, &mut hb, 24, y, w, &pal, &telemetry) + 12;
        y += draw_storage_meter(&mut canvas, &mut hb, 24, y, w, &pal, &telemetry) + 12;
        y += draw_hardware_gauge(&mut canvas, &mut hb, 24, y, w, &pal, &telemetry) + 12;
        y += draw_quick_flash_bar(&mut canvas, &mut hb, 24, y, w, &pal, &telemetry) + 12;
        let last_h = draw_system_controls(&mut canvas, &mut hb, 24, y, w, &pal, &telemetry);

        assert!(last_h > 0);
        assert!(y + last_h <= PHONE_H as i32);
        assert!(hb.find_overlaps().is_empty());
    }

    #[test]
    fn edge_cases_zero_totals_and_unknown_widget_id() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let mut canvas = Canvas::new(BUF_W_2X, BUF_H_2X, pal.surface);
        let mut hb = HitBoxRegistry::new();
        let edge_telemetry = WidgetTelemetry {
            time_str: "INVALID",
            date_str: "",
            active_slot: "",
            device_name: "Very Long Device Marketing Name",
            battery_pct: 255,
            charging: false,
            temp_c: 0.0,
            refresh_hz: 60,
            gpu_label: "Software Renderer Backend",
            data_used_gb: 0.0,
            data_total_gb: 0.0,
            cache_used_mb: 0,
            cache_total_mb: 0,
            brightness_pct: 0,
        };

        for &id in &WIDGET_IDS {
            let h = draw_widget_by_id(id, &mut canvas, &mut hb, 20, 20, 480, &pal, &edge_telemetry);
            assert!(h > 0);
            hb.clear();
        }

        assert_eq!(
            draw_widget_by_id("nonexistent_widget", &mut canvas, &mut hb, 20, 20, 480, &pal, &edge_telemetry),
            0
        );
    }
}
