// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust touch-drag list viewport, thin scrollbar indicator, and Android 17
//! full-screen app top bar helpers for Pulih Recovery (`std`-only, zero external crates).
//!
//! Designed to be shared across all full-screen apps (Files, Install ZIP picker,
//! Browser, Settings) so legacy `< UP > DOWN` scroll buttons can be replaced by
//! direct touch-drag scrolling with 120 FPS viewport culling.

use super::canvas::{Align, Canvas, HitBoxRegistry, PHONE_H, PHONE_W};
use super::palette::{with_alpha, Palette};

/// Top Y coordinate of the standard Android 17 full-screen app top bar.
pub const APP_TOP_BAR_Y: f32 = 48.0;

/// Height of the standard Android 17 full-screen app top bar (`y = 48..112`).
pub const APP_TOP_BAR_H: f32 = 64.0;

/// Bottom Y coordinate of the standard Android 17 full-screen app top bar.
pub const APP_TOP_BAR_BOTTOM: f32 = APP_TOP_BAR_Y + APP_TOP_BAR_H;

/// Width in logical pixels of the sleek Android 17 thin scrollbar thumb.
pub const SCROLLBAR_W: f32 = 4.0;

/// Minimum scrollbar thumb height in logical pixels so huge lists remain legible.
const MIN_THUMB_H: f32 = 28.0;

fn trunc_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 2 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 2).collect();
    out.push_str("..");
    out
}

#[inline]
fn max_chars_for_width(avail_w: f32, scale: f32) -> usize {
    let char_w = (6.0 * scale).max(1.0);
    (avail_w / char_w).floor().max(1.0) as usize
}

/// Clamps `scroll_y` into the valid `[0.0, max_scroll]` range for a viewport.
#[inline]
pub fn clamp_scroll_y(scroll_y: f32, viewport_h: f32, content_h: f32) -> f32 {
    if !scroll_y.is_finite()
        || !viewport_h.is_finite()
        || !content_h.is_finite()
        || viewport_h <= 0.0
        || content_h <= viewport_h
    {
        return 0.0;
    }
    scroll_y.clamp(0.0, content_h - viewport_h)
}

/// Draws a sleek 4px rounded Android 17 scrollbar indicator along `(x, top_y..top_y + viewport_h)`.
///
/// Renders nothing when `content_h <= viewport_h` (no scrollable overflow) or when
/// coordinates/dimensions are non-finite or completely off-canvas.
#[allow(clippy::too_many_arguments)]
pub fn draw_thin_scrollbar(
    c: &mut Canvas,
    pal: &Palette,
    x: f32,
    top_y: f32,
    viewport_h: f32,
    content_h: f32,
    scroll_y: f32,
) {
    if !x.is_finite()
        || !top_y.is_finite()
        || !viewport_h.is_finite()
        || !content_h.is_finite()
        || viewport_h <= 0.0
        || content_h <= viewport_h
    {
        return;
    }

    let canvas_w = (c.w as f32).min(PHONE_W as f32);
    let canvas_h = (c.h as f32).min(PHONE_H as f32);
    if x + SCROLLBAR_W <= 0.0 || x >= canvas_w || top_y + viewport_h <= 0.0 || top_y >= canvas_h {
        return;
    }

    let radius = SCROLLBAR_W * 0.5;
    let clamped_scroll = clamp_scroll_y(scroll_y, viewport_h, content_h);
    let max_scroll = (content_h - viewport_h).max(1.0);
    let ratio = (viewport_h / content_h).clamp(0.0, 1.0);
    let min_thumb = MIN_THUMB_H.min(viewport_h);
    let thumb_h = (viewport_h * ratio).clamp(min_thumb, viewport_h);
    let travel = (viewport_h - thumb_h).max(0.0);
    let frac = (clamped_scroll / max_scroll).clamp(0.0, 1.0);
    let thumb_y = top_y + frac * travel;

    // Subtle recessed track behind the active thumb.
    c.fill_rrect(
        x,
        top_y,
        SCROLLBAR_W,
        viewport_h,
        radius,
        with_alpha(pal.outline_variant, 44),
    );
    // Sleek 4px rounded Android 17 thumb.
    c.fill_rrect(
        x,
        thumb_y,
        SCROLLBAR_W,
        thumb_h,
        radius,
        with_alpha(pal.on_surface_variant, 180),
    );
}

/// Draws a consistent full-screen Android 17 app top bar at `y = 48..112`.
///
/// Includes:
/// - Left back chevron button registered as hitbox `"app_back"` (48x48 touch target)
/// - Title and optional subtitle, automatically truncated to avoid collisions
/// - Optional right tonal action pill when both `right_btn_id` and `right_btn_label` are `Some`
#[allow(clippy::too_many_arguments)]
pub fn draw_app_top_bar(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    title: &str,
    subtitle: &str,
    right_btn_id: Option<&str>,
    right_btn_label: Option<&str>,
) {
    let bar_w = PHONE_W as f32;

    // Clean top bar surface and 1px bottom hairline divider.
    c.fill_rect(0.0, APP_TOP_BAR_Y, bar_w, APP_TOP_BAR_H, pal.surface);
    c.fill_rect(
        0.0,
        APP_TOP_BAR_BOTTOM - 1.0,
        bar_w,
        1.0,
        with_alpha(pal.outline_variant, 110),
    );

    // Back chevron button (48x48 touch target vertically centered in y = 48..112).
    let back_x = 12.0;
    let back_y = APP_TOP_BAR_Y + 8.0;
    let back_size = 48.0;
    let back_cx = back_x + back_size * 0.5;
    let back_cy = back_y + back_size * 0.5;

    c.fill_circle(back_cx, back_cy, 20.0, pal.surface_container_high);
    let chevron = [
        (back_cx + 4.0, back_cy - 8.0),
        (back_cx - 4.5, back_cy),
        (back_cx + 4.0, back_cy + 8.0),
    ];
    c.draw_polyline(&chevron, 2.8, pal.on_surface);
    hb.register("app_back", 0, back_x, back_y, back_size, back_size);

    // Optional right action pill.
    let text_right = match (right_btn_id, right_btn_label) {
        (Some(btn_id), Some(btn_label)) if !btn_id.is_empty() && !btn_label.is_empty() => {
            let pill_scale = 1.45;
            let raw_w = (btn_label.chars().count() as f32) * 6.0 * pill_scale + 28.0;
            let pill_w = raw_w.clamp(68.0, 168.0);
            let pill_h = 40.0;
            let pill_x = bar_w - 14.0 - pill_w;
            let pill_y = APP_TOP_BAR_Y + (APP_TOP_BAR_H - pill_h) * 0.5;

            c.fill_rrect(
                pill_x,
                pill_y,
                pill_w,
                pill_h,
                pill_h * 0.5,
                pal.secondary_container,
            );
            c.stroke_rrect(
                pill_x,
                pill_y,
                pill_w,
                pill_h,
                pill_h * 0.5,
                1.0,
                with_alpha(pal.outline_variant, 110),
            );

            let lbl = trunc_chars(btn_label, max_chars_for_width(pill_w - 20.0, pill_scale));
            let lbl_y = pill_y + (pill_h - 7.0 * pill_scale) * 0.5;
            c.draw_text(
                pill_x + pill_w * 0.5,
                lbl_y,
                &lbl,
                pill_scale,
                pal.on_secondary_container,
                Align::Center,
            );
            hb.register(btn_id, 0, pill_x, pill_y, pill_w, pill_h);
            pill_x - 10.0
        }
        _ => bar_w - 16.0,
    };

    // Title and optional subtitle.
    let text_left = back_x + back_size + 10.0;
    let avail_w = (text_right - text_left).max(24.0);
    if subtitle.is_empty() {
        let title_scale = 2.15;
        let title_y = APP_TOP_BAR_Y + (APP_TOP_BAR_H - 7.0 * title_scale) * 0.5;
        let t = trunc_chars(title, max_chars_for_width(avail_w, title_scale));
        c.draw_text(text_left, title_y, &t, title_scale, pal.on_surface, Align::Left);
    } else {
        let title_scale = 2.0;
        let sub_scale = 1.35;
        let title_y = APP_TOP_BAR_Y + 12.0;
        let sub_y = APP_TOP_BAR_Y + 37.0;
        let t = trunc_chars(title, max_chars_for_width(avail_w, title_scale));
        let s = trunc_chars(subtitle, max_chars_for_width(avail_w, sub_scale));
        c.draw_text(text_left, title_y, &t, title_scale, pal.on_surface, Align::Left);
        c.draw_text(
            text_left,
            sub_y,
            &s,
            sub_scale,
            pal.on_surface_variant,
            Align::Left,
        );
    }
}

/// Computes the exact half-open visible row range `(start, end)` for a scrollable list.
///
/// Row `i` spans `[i * row_h, (i + 1) * row_h)`. Any row intersecting
/// `[scroll_y.max(0.0), scroll_y.max(0.0) + viewport_h)` is included, enabling
/// O(1) viewport culling for 120 FPS rendering of huge `/sdcard` directories.
pub fn visible_row_range(
    scroll_y: f32,
    viewport_h: f32,
    row_h: f32,
    total_rows: usize,
) -> (usize, usize) {
    if total_rows == 0
        || !scroll_y.is_finite()
        || !viewport_h.is_finite()
        || !row_h.is_finite()
        || viewport_h <= 0.0
        || row_h <= 0.0
    {
        return (0, 0);
    }

    let top = scroll_y.max(0.0);
    let start = (top / row_h).floor() as usize;
    if start >= total_rows {
        return (total_rows, total_rows);
    }

    let end = ((top + viewport_h) / row_h).ceil() as usize;
    let clamped_end = end.min(total_rows);
    (start.min(clamped_end), clamped_end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m3e_ui::palette::{resolve_palette, UiMode, UiSystem};

    #[test]
    fn culling_handles_empty_and_invalid_inputs() {
        assert_eq!(visible_row_range(0.0, 600.0, 60.0, 0), (0, 0));
        assert_eq!(visible_row_range(0.0, 0.0, 60.0, 50), (0, 0));
        assert_eq!(visible_row_range(0.0, -100.0, 60.0, 50), (0, 0));
        assert_eq!(visible_row_range(0.0, 600.0, 0.0, 50), (0, 0));
        assert_eq!(visible_row_range(0.0, 600.0, -10.0, 50), (0, 0));
        assert_eq!(visible_row_range(f32::NAN, 600.0, 60.0, 50), (0, 0));
        assert_eq!(visible_row_range(0.0, f32::INFINITY, 60.0, 50), (0, 0));
    }

    #[test]
    fn culling_exact_aligned_and_partial_scroll() {
        // Exact alignment at top: 10 rows of 50px fit in 500px viewport.
        assert_eq!(visible_row_range(0.0, 500.0, 50.0, 100), (0, 10));
        // Mid-row offset: row 0 partially visible at top, row 10 partially visible at bottom.
        assert_eq!(visible_row_range(25.0, 500.0, 50.0, 100), (0, 11));
        // Exact row boundary: row 0 scrolled completely off-screen.
        assert_eq!(visible_row_range(50.0, 500.0, 50.0, 100), (1, 11));
        // Negative rubberband overscroll at top still includes first page.
        assert_eq!(visible_row_range(-36.0, 500.0, 50.0, 100), (0, 10));
    }

    #[test]
    fn culling_clamps_end_and_handles_huge_sdcard_folder() {
        // Near end clamping.
        assert_eq!(visible_row_range(4750.0, 500.0, 50.0, 100), (95, 100));
        // Past end returns empty range at total_rows.
        assert_eq!(visible_row_range(5000.0, 500.0, 50.0, 100), (100, 100));
        // Huge 100,000-entry /sdcard directory culls down to just 15 visible rows.
        let (start, end) = visible_row_range(320_000.0, 960.0, 64.0, 100_000);
        assert_eq!((start, end), (5000, 5015));
        assert_eq!(end - start, 15);
    }

    #[test]
    fn top_bar_zero_hitbox_overlaps_and_bounds() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let mut canvas = Canvas::new(PHONE_W, PHONE_H, pal.surface);
        let mut hb = HitBoxRegistry::new();

        draw_app_top_bar(
            &mut canvas,
            &mut hb,
            &pal,
            "Files",
            "/storage/emulated/0/Download",
            Some("files_sort"),
            Some("Sort"),
        );

        assert!(
            hb.find_overlaps().is_empty(),
            "top bar hitboxes must never overlap"
        );
        assert_eq!(hb.boxes.len(), 2);

        for b in &hb.boxes {
            assert!(b.y >= APP_TOP_BAR_Y && b.y + b.h <= APP_TOP_BAR_BOTTOM);
            assert!(b.x >= 0.0 && b.x + b.w <= PHONE_W as f32);
        }

        let back = hb.hit_test(36.0, 80.0).expect("app_back should hit");
        assert_eq!(back.id, "app_back");

        let right = hb.hit_test(490.0, 80.0).expect("right pill should hit");
        assert_eq!(right.id, "files_sort");
    }

    #[test]
    fn top_bar_without_right_button_and_long_labels_zero_overlaps() {
        let pal = resolve_palette(UiSystem::IosStyle, UiMode::Light);
        let mut canvas = Canvas::new(PHONE_W, PHONE_H, pal.surface);
        let mut hb = HitBoxRegistry::new();

        draw_app_top_bar(&mut canvas, &mut hb, &pal, "Settings", "", None, None);
        assert!(hb.find_overlaps().is_empty());
        assert_eq!(hb.boxes.len(), 1);
        assert_eq!(hb.boxes[0].id, "app_back");

        hb.clear();
        draw_app_top_bar(
            &mut canvas,
            &mut hb,
            &pal,
            "Very Long Fullscreen Recovery Title That Must Truncate Cleanly",
            "/data/media/0/Android/data/com.yasvara.pulih/files/backups",
            Some("action_very_long"),
            Some("Super Long Right Action Label"),
        );
        assert!(hb.find_overlaps().is_empty());
        assert_eq!(hb.boxes.len(), 2);
    }

    #[test]
    fn thin_scrollbar_hidden_when_content_fits_and_visible_when_overflowing() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let mut canvas = Canvas::new(PHONE_W, PHONE_H, pal.surface);
        let baseline = canvas.rgba.clone();

        // Content fits in viewport -> nothing should be drawn.
        draw_thin_scrollbar(&mut canvas, &pal, 530.0, 120.0, 800.0, 800.0, 0.0);
        assert_eq!(canvas.rgba, baseline);

        draw_thin_scrollbar(&mut canvas, &pal, 530.0, 120.0, 800.0, 400.0, 0.0);
        assert_eq!(canvas.rgba, baseline);

        // Content overflows viewport -> scrollbar thumb should draw pixels.
        draw_thin_scrollbar(&mut canvas, &pal, 530.0, 120.0, 800.0, 3200.0, 1200.0);
        assert_ne!(canvas.rgba, baseline);
    }
}
