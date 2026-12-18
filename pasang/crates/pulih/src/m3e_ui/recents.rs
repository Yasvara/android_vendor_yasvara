// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Android 17 Horizontal Card Recents / App Switcher overlay for Pulih Recovery.
//!
//! 100% pure Rust (`std`-only), zero external crates, zero warnings under
//! `RUSTFLAGS="-D warnings"`. Renders onto `layer = 1` over a pre-blurred live
//! Launcher RGBA backdrop (with translucent frosted M3E scrim + vignette fallback),
//! smooth `progress` scale/scrim animation, tap-outside-to-Home (`recents_bg_home`),
//! and guaranteed zero hit-box overlaps between foreground cards and buttons.

use super::canvas::{Align, Canvas, HitBoxRegistry, PHONE_H, PHONE_W};
use super::palette::{with_alpha, Palette};

/// Overlay z-layer for the Recents app switcher.
const RECENTS_LAYER: u8 = 1;

/// Hit-box identifier for the full-screen Layer-1 blurred backdrop (returns to Home).
pub const RECENTS_BG_HOME_ID: &str = "recents_bg_home";

/// Full-scale card width in logical 540x1200 pixels.
const CARD_BASE_W: f32 = 340.0;

/// Full-scale card height in logical 540x1200 pixels.
const CARD_BASE_H: f32 = 620.0;

/// Full-scale horizontal gap between adjacent cards.
const CARD_BASE_GAP: f32 = 24.0;

/// Top y-coordinate of the classic 3-button navigation bar.
const NAV3_TOP_Y: f32 = 1148.0;

/// Pre-blurred live Launcher RGBA8 backdrop buffer composited behind the Recents cards.
///
/// Supports both 1:1 native-resolution buffers (`width == canvas.w && height == canvas.h`)
/// and downscaled pre-blurred buffers (bilinearly upsampled onto the target canvas).
#[derive(Clone, Copy, Debug)]
pub struct RecentsBackdrop<'a> {
    /// Tightly packed RGBA8 pixel slice (`width * height * 4` bytes).
    pub rgba: &'a [u8],
    /// Buffer width in pixels.
    pub width: u32,
    /// Buffer height in pixels.
    pub height: u32,
}

impl<'a> RecentsBackdrop<'a> {
    /// Creates a new [`RecentsBackdrop`] referencing a tightly packed RGBA8 pixel slice.
    #[inline]
    pub const fn new(rgba: &'a [u8], width: u32, height: u32) -> Self {
        Self {
            rgba,
            width,
            height,
        }
    }

    /// Returns `true` when dimensions are non-zero and `rgba` contains at least
    /// `width * height * 4` bytes.
    #[inline]
    pub fn is_valid(&self) -> bool {
        if self.width == 0 || self.height == 0 {
            return false;
        }
        let needed = (self.width as usize)
            .saturating_mul(self.height as usize)
            .saturating_mul(4);
        needed > 0 && self.rgba.len() >= needed
    }
}

/// Descriptor for a single recent app preview card in the horizontal switcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentAppCard {
    /// Target Pulih screen index activated when this card is tapped.
    pub screen_id: usize,
    /// Human-readable application title rendered above and inside the card.
    pub title: String,
    /// Contextual subtitle (e.g. current path `/sdcard/Download`, active URL, or status).
    pub subtitle: String,
    /// Material Symbols icon name supported by [`Canvas::draw_icon`].
    pub icon: &'static str,
    /// Accent color (`0xAARRGGBB`) tinting the icon badge and preview highlights.
    pub accent: u32,
}

/// Scales a base alpha channel (`0..=255`) by normalized animation progress `p`.
#[inline]
fn scaled_alpha(base: u8, p: f32) -> u8 {
    ((base as f32) * p).round().clamp(0.0, 255.0) as u8
}

/// Truncates `text` to at most `max_chars` characters, appending `"..."` if clipped.
fn truncate_text(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Clamps a horizontal interval `[x, x + w]` to `[0.0, max_w]`, returning `Some((cx, cw))`
/// when the visible width is at least `min_visible`.
#[inline]
fn clamp_horiz_hitbox(x: f32, w: f32, max_w: f32, min_visible: f32) -> Option<(f32, f32)> {
    let x0 = x.max(0.0);
    let x1 = (x + w).min(max_w);
    let cw = x1 - x0;
    if cw >= min_visible {
        Some((x0, cw))
    } else {
        None
    }
}

/// Composites a pre-blurred live Launcher RGBA8 buffer onto `c` over `[0, max_y_logical)`.
///
/// Uses a zero-overhead fast path when `bg` matches `c`'s physical dimensions, and smooth
/// bilinear upsampling when `bg` is a downscaled blur buffer.
fn composite_blurred_backdrop(
    c: &mut Canvas,
    bg: RecentsBackdrop<'_>,
    max_y_logical: f32,
    p: f32,
) {
    if !bg.is_valid() {
        return;
    }
    let dst_w = c.w as usize;
    let dst_h = c.h as usize;
    let max_y_phys = ((max_y_logical * c.scale_y).round().clamp(0.0, c.h as f32) as usize).min(dst_h);
    if dst_w == 0 || max_y_phys == 0 {
        return;
    }

    let alpha = scaled_alpha(255, p) as u32;
    if alpha == 0 {
        return;
    }
    let inv_alpha = 255 - alpha;

    let src_w = bg.width as usize;
    let src_h = bg.height as usize;

    // Fast path: 1:1 physical pixel dimensions.
    if src_w == dst_w && src_h == dst_h {
        let byte_len = max_y_phys * dst_w * 4;
        if alpha == 255 {
            c.rgba[..byte_len].copy_from_slice(&bg.rgba[..byte_len]);
        } else {
            let dst = &mut c.rgba[..byte_len];
            let src = &bg.rgba[..byte_len];
            for (d, s) in dst.chunks_exact_mut(4).zip(src.chunks_exact(4)) {
                d[0] = ((s[0] as u32 * alpha + d[0] as u32 * inv_alpha + 127) / 255) as u8;
                d[1] = ((s[1] as u32 * alpha + d[1] as u32 * inv_alpha + 127) / 255) as u8;
                d[2] = ((s[2] as u32 * alpha + d[2] as u32 * inv_alpha + 127) / 255) as u8;
                d[3] = 255;
            }
        }
        return;
    }

    // Scaled path: bilinear upsampling from a downscaled pre-blurred Launcher buffer.
    let mut x_map: Vec<(usize, usize, u32)> = Vec::with_capacity(dst_w);
    let sx_scale = if dst_w > 1 {
        (src_w.saturating_sub(1) as f32) / ((dst_w - 1) as f32)
    } else {
        0.0
    };
    for x in 0..dst_w {
        let fx = (x as f32) * sx_scale;
        let x0 = (fx.floor() as usize).min(src_w - 1);
        let x1 = (x0 + 1).min(src_w - 1);
        let wx = ((fx - x0 as f32) * 256.0).round().clamp(0.0, 256.0) as u32;
        x_map.push((x0 * 4, x1 * 4, wx));
    }

    let sy_scale = if dst_h > 1 {
        (src_h.saturating_sub(1) as f32) / ((dst_h - 1) as f32)
    } else {
        0.0
    };
    let src_stride = src_w * 4;
    let dst_stride = dst_w * 4;

    for y in 0..max_y_phys {
        let fy = (y as f32) * sy_scale;
        let y0 = (fy.floor() as usize).min(src_h - 1);
        let y1 = (y0 + 1).min(src_h - 1);
        let wy = ((fy - y0 as f32) * 256.0).round().clamp(0.0, 256.0) as u32;
        let iwy = 256 - wy;

        let row0 = &bg.rgba[y0 * src_stride..(y0 + 1) * src_stride];
        let row1 = &bg.rgba[y1 * src_stride..(y1 + 1) * src_stride];
        let dst_row = &mut c.rgba[y * dst_stride..(y + 1) * dst_stride];

        for (x, &(o0, o1, wx)) in x_map.iter().enumerate() {
            let iwx = 256 - wx;
            let w00 = iwx * iwy;
            let w10 = wx * iwy;
            let w01 = iwx * wy;
            let w11 = wx * wy;

            let sr = (row0[o0] as u32 * w00
                + row0[o1] as u32 * w10
                + row1[o0] as u32 * w01
                + row1[o1] as u32 * w11
                + 32768)
                >> 16;
            let sg = (row0[o0 + 1] as u32 * w00
                + row0[o1 + 1] as u32 * w10
                + row1[o0 + 1] as u32 * w01
                + row1[o1 + 1] as u32 * w11
                + 32768)
                >> 16;
            let sb = (row0[o0 + 2] as u32 * w00
                + row0[o1 + 2] as u32 * w10
                + row1[o0 + 2] as u32 * w01
                + row1[o1 + 2] as u32 * w11
                + 32768)
                >> 16;

            let di = x * 4;
            if alpha == 255 {
                dst_row[di] = sr as u8;
                dst_row[di + 1] = sg as u8;
                dst_row[di + 2] = sb as u8;
                dst_row[di + 3] = 255;
            } else {
                dst_row[di] =
                    ((sr * alpha + dst_row[di] as u32 * inv_alpha + 127) / 255) as u8;
                dst_row[di + 1] =
                    ((sg * alpha + dst_row[di + 1] as u32 * inv_alpha + 127) / 255) as u8;
                dst_row[di + 2] =
                    ((sb * alpha + dst_row[di + 2] as u32 * inv_alpha + 127) / 255) as u8;
                dst_row[di + 3] = 255;
            }
        }
    }
}

/// Applies a subtle frosted M3E scrim and radial/edge vignette over `[0, scrim_h)`.
///
/// Never wipes the canvas with an opaque fill: when a pre-blurred Launcher backdrop is
/// present it uses a lighter glass veil so the blurred home screen shines through; in
/// fallback mode (no pre-blurred buffer) it applies a translucent frosted scrim over
/// whatever was already rendered beneath.
fn apply_frosted_scrim_and_vignette(
    c: &mut Canvas,
    pal: &Palette,
    phone_w: f32,
    scrim_h: f32,
    p: f32,
    has_blurred_backdrop: bool,
) {
    // 1. Subtle M3E frosted surface tint + translucent scrim wash.
    let (frost_alpha, scrim_alpha) = if has_blurred_backdrop {
        (scaled_alpha(34, p), scaled_alpha(96, p))
    } else {
        (scaled_alpha(28, p), scaled_alpha(156, p))
    };

    if frost_alpha > 0 {
        c.fill_rect(
            0.0,
            0.0,
            phone_w,
            scrim_h,
            with_alpha(pal.surface_container_low, frost_alpha),
        );
    }
    if scrim_alpha > 0 {
        c.fill_rect(0.0, 0.0, phone_w, scrim_h, with_alpha(pal.scrim, scrim_alpha));
    }

    // 2. Smooth radial/edge vignette so floating cards pop crisply in the center band.
    let dst_w = c.w as usize;
    let dst_h = c.h as usize;
    let max_y_phys = ((scrim_h * c.scale_y).round().clamp(0.0, c.h as f32) as usize).min(dst_h);
    if dst_w == 0 || max_y_phys == 0 {
        return;
    }

    let max_darken = (0.26 * p).clamp(0.0, 0.26);
    if max_darken <= 0.002 {
        return;
    }

    let inv_half_w = 2.0 / (dst_w as f32);
    let inv_half_h = 2.0 / (dst_h as f32);
    let mut x_sq: Vec<f32> = Vec::with_capacity(dst_w);
    for x in 0..dst_w {
        let nx = (x as f32 + 0.5) * inv_half_w - 1.0;
        x_sq.push(nx * nx);
    }

    let dst_stride = dst_w * 4;
    for y in 0..max_y_phys {
        let ny = (y as f32 + 0.5) * inv_half_h - 1.0;
        let y_sq = ny * ny;
        let row = &mut c.rgba[y * dst_stride..(y + 1) * dst_stride];
        for (x, &dx2) in x_sq.iter().enumerate() {
            // Keep the inner card zone bright (r^2 <= 0.35 -> 0 vignette), gently darken edges.
            let r2 = dx2 * 0.65 + y_sq * 0.85;
            if r2 <= 0.35 {
                continue;
            }
            let t = ((r2 - 0.35) / 1.15).clamp(0.0, 1.0);
            let keep = ((1.0 - max_darken * t * t) * 256.0).round() as u32;
            let i = x * 4;
            row[i] = ((row[i] as u32 * keep) >> 8) as u8;
            row[i + 1] = ((row[i + 1] as u32 * keep) >> 8) as u8;
            row[i + 2] = ((row[i + 2] as u32 * keep) >> 8) as u8;
        }
    }
}

/// Renders the Android 17 Horizontal Card Recents Switcher on `layer = 1`.
///
/// Uses the translucent frosted M3E scrim + vignette fallback over whatever is already
/// drawn on `c`. To composite a pre-blurred live Launcher RGBA buffer directly behind
/// the cards, call [`render_recents_switcher_with_backdrop`] or
/// [`draw_recents_overlay_with_backdrop`].
///
/// - `cards`: Ordered list of recent app cards to display horizontally.
/// - `scroll_x`: Horizontal scroll offset in logical pixels (`0.0` centers card 0).
/// - `progress`: Opening animation progress in `0.0..=1.0` controlling scrim & card scale.
/// - `has_3btn`: `true` when the classic 3-button navbar is active; `false` for gesture pill.
#[allow(clippy::too_many_arguments)]
pub fn render_recents_switcher(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    cards: &[RecentAppCard],
    scroll_x: f32,
    progress: f32,
    has_3btn: bool,
) {
    render_recents_switcher_with_backdrop(c, hb, pal, cards, scroll_x, progress, has_3btn, None);
}

/// Companion alias for [`render_recents_switcher`] (translucent frosted scrim fallback).
#[allow(clippy::too_many_arguments)]
pub fn draw_recents_overlay(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    cards: &[RecentAppCard],
    scroll_x: f32,
    progress: f32,
    has_3btn: bool,
) {
    render_recents_switcher_with_backdrop(c, hb, pal, cards, scroll_x, progress, has_3btn, None);
}

/// Companion alias for [`render_recents_switcher_with_backdrop`] that composites an
/// optional pre-blurred live Launcher RGBA backdrop behind the Android 17 Recents cards.
#[allow(clippy::too_many_arguments)]
pub fn draw_recents_overlay_with_backdrop(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    cards: &[RecentAppCard],
    scroll_x: f32,
    progress: f32,
    has_3btn: bool,
    backdrop: Option<RecentsBackdrop<'_>>,
) {
    render_recents_switcher_with_backdrop(
        c, hb, pal, cards, scroll_x, progress, has_3btn, backdrop,
    );
}

/// Renders the Android 17 Horizontal Card Recents Switcher on `layer = 1` with an
/// optional pre-blurred live Launcher RGBA backdrop.
///
/// Registers a full-screen Layer-1 background hitbox (`"recents_bg_home"`) FIRST so
/// tapping any empty blurred backdrop area returns cleanly to Home, while tapping any
/// card (`recents_scr_<id>`), close button (`recents_dismiss_<id>`), `CLEAR ALL`
/// (`recents_clear_all`), or `HOME` (`recents_close`) takes priority.
#[allow(clippy::too_many_arguments)]
pub fn render_recents_switcher_with_backdrop(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    cards: &[RecentAppCard],
    scroll_x: f32,
    progress: f32,
    has_3btn: bool,
    backdrop: Option<RecentsBackdrop<'_>>,
) {
    let p = progress.clamp(0.0, 1.0);
    if p <= 0.001 {
        return;
    }

    let phone_w = PHONE_W as f32;
    let phone_h = PHONE_H as f32;

    // Smooth cubic ease-out for card entrance scale and vertical lift.
    let ease = 1.0 - (1.0 - p).powi(3);
    let scale = 0.86 + 0.14 * ease;
    let lift_y = (1.0 - ease) * 32.0;

    // 1. Blurred live Launcher backdrop + subtle frosted M3E scrim + vignette
    //    (leaves 3-button navbar uncovered when active).
    let scrim_h = if has_3btn { NAV3_TOP_Y } else { phone_h };
    let has_valid_backdrop = backdrop.map(|b| b.is_valid()).unwrap_or(false);
    if let Some(bg) = backdrop.filter(|b| b.is_valid()) {
        composite_blurred_backdrop(c, bg, scrim_h, p);
    }
    apply_frosted_scrim_and_vignette(c, pal, phone_w, scrim_h, p, has_valid_backdrop);

    // Register full-screen Layer-1 background hitbox FIRST so tapping any empty
    // blurred background area outside cards/buttons returns cleanly to Home.
    hb.register(RECENTS_BG_HOME_ID, RECENTS_LAYER, 0.0, 0.0, phone_w, scrim_h);

    // Subtle top overview label.
    let header_label = if cards.is_empty() {
        "RECENTS".to_string()
    } else if cards.len() == 1 {
        "1 RECENT APP".to_string()
    } else {
        format!("{} RECENT APPS", cards.len())
    };
    c.draw_text(
        phone_w * 0.5,
        74.0 + lift_y * 0.35,
        &header_label,
        1.55,
        with_alpha(pal.on_surface_variant, scaled_alpha(228, p)),
        Align::Center,
    );

    // 2. Main switcher content: horizontal card carousel or empty state.
    if cards.is_empty() {
        draw_empty_state(c, pal, phone_w, scale, lift_y, p);
    } else {
        draw_card_carousel(c, hb, pal, cards, scroll_x, phone_w, scale, lift_y, p);
    }

    // 3. Bottom action bar cleanly positioned above Gesture Pill / 3-Button Navbar.
    let bar_h = 54.0;
    let bar_y = if has_3btn {
        NAV3_TOP_Y - bar_h - 46.0
    } else {
        phone_h - bar_h - 74.0
    } + lift_y * 0.5;

    // Subtle Android 17 tap-outside hint cleanly above the bottom action pills.
    c.draw_text(
        phone_w * 0.5,
        bar_y - 26.0,
        "Tap outside to return Home",
        1.25,
        with_alpha(pal.on_surface_variant, scaled_alpha(185, p)),
        Align::Center,
    );

    draw_bottom_action_bar(c, hb, pal, cards.is_empty(), phone_w, bar_y, bar_h, p);

    // Subtle gesture home-indicator pill when in gesture navigation mode.
    if !has_3btn {
        c.fill_rrect(
            (phone_w - 156.0) * 0.5,
            phone_h - 24.0,
            156.0,
            6.0,
            3.0,
            with_alpha(pal.on_surface_variant, scaled_alpha(180, p)),
        );
    }
}

/// Renders the centered empty state when no recent apps exist.
///
/// Intentionally registers no blocking hitbox over the empty-state card so tapping
/// anywhere on the blurred backdrop (outside the `HOME` pill) hits `recents_bg_home`.
fn draw_empty_state(
    c: &mut Canvas,
    pal: &Palette,
    phone_w: f32,
    scale: f32,
    lift_y: f32,
    p: f32,
) {
    let box_w = 340.0 * scale;
    let box_h = 228.0 * scale;
    let box_x = (phone_w - box_w) * 0.5;
    let box_y = 430.0 + (228.0 - box_h) * 0.5 + lift_y;
    let r = 28.0 * scale;

    // Layered elevation shadow so the empty card floats cleanly over the blurred backdrop.
    c.fill_rrect(
        box_x - 2.0,
        box_y + 12.0,
        box_w + 4.0,
        box_h + 2.0,
        r + 2.0,
        with_alpha(pal.scrim, scaled_alpha(46, p)),
    );
    c.fill_rrect(
        box_x + 1.0,
        box_y + 5.0,
        box_w - 2.0,
        box_h,
        r,
        with_alpha(pal.scrim, scaled_alpha(64, p)),
    );

    c.fill_rrect(
        box_x,
        box_y,
        box_w,
        box_h,
        r,
        with_alpha(pal.surface_container, scaled_alpha(238, p)),
    );
    c.stroke_rrect(
        box_x,
        box_y,
        box_w,
        box_h,
        r,
        1.4,
        with_alpha(pal.outline_variant, scaled_alpha(210, p)),
    );

    let cx = box_x + box_w * 0.5;
    let icon_cy = box_y + box_h * 0.34;
    let badge_r = 30.0 * scale;
    c.fill_circle(
        cx,
        icon_cy,
        badge_r,
        with_alpha(pal.surface_container_highest, scaled_alpha(245, p)),
    );
    c.draw_icon(
        "home",
        cx,
        icon_cy,
        28.0 * scale,
        with_alpha(pal.on_surface_variant, scaled_alpha(230, p)),
    );

    c.draw_text(
        cx,
        box_y + box_h * 0.62,
        "No recent apps",
        2.1 * scale,
        with_alpha(pal.on_surface, scaled_alpha(250, p)),
        Align::Center,
    );
    c.draw_text(
        cx,
        box_y + box_h * 0.78,
        "OPEN AN APP TO SEE IT HERE",
        1.3 * scale,
        with_alpha(pal.on_surface_variant, scaled_alpha(200, p)),
        Align::Center,
    );
}

/// Renders the horizontally scrollable Android 17 app preview cards and page indicators.
#[allow(clippy::too_many_arguments)]
fn draw_card_carousel(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    cards: &[RecentAppCard],
    scroll_x: f32,
    phone_w: f32,
    scale: f32,
    lift_y: f32,
    p: f32,
) {
    let card_w = CARD_BASE_W * scale;
    let card_h = CARD_BASE_H * scale;
    let gap = CARD_BASE_GAP * scale;
    let step = card_w + gap;

    let base_x = (phone_w - card_w) * 0.5;
    let card_y = 224.0 + (CARD_BASE_H - card_h) * 0.5 + lift_y;
    let header_h = 40.0 * scale;
    let header_gap = 12.0 * scale;
    let header_y = card_y - header_h - header_gap;

    let screen_cx = phone_w * 0.5;
    let mut focused_idx = 0usize;
    let mut min_center_dist = f32::MAX;

    for (idx, card) in cards.iter().enumerate() {
        let card_x = base_x + (idx as f32) * step - scroll_x;
        let card_cx = card_x + card_w * 0.5;
        let dist = (card_cx - screen_cx).abs();
        if dist < min_center_dist {
            min_center_dist = dist;
            focused_idx = idx;
        }

        // Skip cards completely outside the logical viewport.
        if card_x + card_w <= 0.0 || card_x >= phone_w {
            continue;
        }

        let is_focused = dist < step * 0.45;
        draw_single_card(
            c,
            hb,
            pal,
            card,
            card_x,
            card_y,
            card_w,
            card_h,
            header_y,
            header_h,
            phone_w,
            scale,
            p,
            is_focused,
        );
    }

    // Subtle page indicator dots below the carousel when multiple cards exist.
    if cards.len() > 1 {
        let dot_y = card_y + card_h + 26.0;
        let active_w = 18.0;
        let dot_d = 6.0;
        let dot_gap = 8.0;
        let total_w = active_w
            + (cards.len().saturating_sub(1) as f32) * dot_d
            + (cards.len().saturating_sub(1) as f32) * dot_gap;
        let mut cursor_x = (phone_w - total_w) * 0.5;
        for idx in 0..cards.len() {
            let w = if idx == focused_idx { active_w } else { dot_d };
            let col = if idx == focused_idx {
                with_alpha(pal.primary, scaled_alpha(245, p))
            } else {
                with_alpha(pal.outline_variant, scaled_alpha(200, p))
            };
            c.fill_rrect(cursor_x, dot_y, w, dot_d, dot_d * 0.5, col);
            cursor_x += w + dot_gap;
        }
    }
}

/// Renders one card's header (app icon + title + top-right `"X"` close button) and
/// rounded miniature app preview body, registering disjoint hit-boxes on `layer = 1`.
#[allow(clippy::too_many_arguments)]
fn draw_single_card(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    card: &RecentAppCard,
    card_x: f32,
    card_y: f32,
    card_w: f32,
    card_h: f32,
    header_y: f32,
    header_h: f32,
    phone_w: f32,
    scale: f32,
    p: f32,
    is_focused: bool,
) {
    let accent_full = with_alpha(card.accent, scaled_alpha(255, p));

    // --- Header Row (strictly above card_y for zero hit-box overlap) ---
    let badge_sz = 36.0 * scale;
    let badge_y = header_y + (header_h - badge_sz) * 0.5;
    c.fill_squircle(
        card_x,
        badge_y,
        badge_sz,
        badge_sz,
        10.0 * scale,
        with_alpha(card.accent, scaled_alpha(56, p)),
    );
    c.stroke_rrect(
        card_x,
        badge_y,
        badge_sz,
        badge_sz,
        10.0 * scale,
        1.2,
        with_alpha(card.accent, scaled_alpha(165, p)),
    );
    c.draw_icon(
        card.icon,
        card_x + badge_sz * 0.5,
        badge_y + badge_sz * 0.5,
        20.0 * scale,
        accent_full,
    );

    let title_x = card_x + badge_sz + 12.0 * scale;
    let header_title = truncate_text(&card.title, 18);
    c.draw_text(
        title_x,
        header_y + header_h * 0.5 - 7.0 * scale,
        &header_title,
        1.95 * scale,
        with_alpha(pal.on_surface, scaled_alpha(252, p)),
        Align::Left,
    );

    // Compact "X" close button aligned flush with top-right of the card.
    let close_sz = 36.0 * scale;
    let close_x = card_x + card_w - close_sz;
    let close_y = header_y + (header_h - close_sz) * 0.5;
    let close_cx = close_x + close_sz * 0.5;
    let close_cy = close_y + close_sz * 0.5;
    c.fill_circle(
        close_cx,
        close_cy,
        close_sz * 0.5,
        with_alpha(pal.surface_container_high, scaled_alpha(240, p)),
    );
    c.stroke_circle(
        close_cx,
        close_cy,
        close_sz * 0.5,
        1.2,
        with_alpha(pal.outline_variant, scaled_alpha(205, p)),
    );
    let x_arm = 5.8 * scale;
    let x_col = with_alpha(pal.on_surface_variant, scaled_alpha(245, p));
    c.draw_line(
        close_cx - x_arm,
        close_cy - x_arm,
        close_cx + x_arm,
        close_cy + x_arm,
        2.2 * scale,
        x_col,
    );
    c.draw_line(
        close_cx + x_arm,
        close_cy - x_arm,
        close_cx - x_arm,
        close_cy + x_arm,
        2.2 * scale,
        x_col,
    );

    if let Some((hx, hw)) = clamp_horiz_hitbox(close_x, close_sz, phone_w, 12.0) {
        hb.register(
            format!("recents_dismiss_{}", card.screen_id),
            RECENTS_LAYER,
            hx,
            close_y,
            hw,
            close_sz,
        );
    }

    // --- Large Rounded App Preview Card ---
    let card_r = 28.0 * scale;

    // Multi-layer Android 17 elevation shadows (ambient spread + tight key shadow)
    // so each card floats cleanly above the blurred live Launcher backdrop.
    let (amb_a, key_a) = if is_focused { (44, 76) } else { (30, 54) };
    c.fill_rrect(
        card_x - 3.0,
        card_y + 16.0,
        card_w + 6.0,
        card_h + 2.0,
        card_r + 3.0,
        with_alpha(pal.scrim, scaled_alpha(amb_a, p)),
    );
    c.fill_rrect(
        card_x + 2.0,
        card_y + 8.0,
        card_w - 4.0,
        card_h,
        card_r,
        with_alpha(pal.scrim, scaled_alpha(key_a, p)),
    );

    // Card surface & crisp contour border.
    c.fill_rrect(
        card_x,
        card_y,
        card_w,
        card_h,
        card_r,
        with_alpha(pal.surface_container, scaled_alpha(252, p)),
    );
    let (border_w, border_col) = if is_focused {
        (2.0, with_alpha(card.accent, scaled_alpha(200, p)))
    } else {
        (1.2, with_alpha(pal.outline_variant, scaled_alpha(185, p)))
    };
    c.stroke_rrect(card_x, card_y, card_w, card_h, card_r, border_w, border_col);

    // Mini status bar strip inside preview.
    let pad = 18.0 * scale;
    let inner_x = card_x + pad;
    let inner_w = card_w - pad * 2.0;
    let mini_status_y = card_y + 16.0 * scale;
    c.fill_rrect(
        inner_x,
        mini_status_y,
        36.0 * scale,
        6.0 * scale,
        3.0 * scale,
        with_alpha(pal.on_surface_variant, scaled_alpha(110, p)),
    );
    c.fill_circle(
        card_x + card_w - pad - 18.0 * scale,
        mini_status_y + 3.0 * scale,
        3.0 * scale,
        with_alpha(pal.on_surface_variant, scaled_alpha(110, p)),
    );
    c.fill_rrect(
        card_x + card_w - pad - 11.0 * scale,
        mini_status_y,
        11.0 * scale,
        6.0 * scale,
        2.5 * scale,
        with_alpha(pal.on_surface_variant, scaled_alpha(130, p)),
    );

    // Mini app top bar inside preview.
    let topbar_y = card_y + 34.0 * scale;
    let topbar_h = 56.0 * scale;
    c.fill_rrect(
        inner_x,
        topbar_y,
        inner_w,
        topbar_h,
        16.0 * scale,
        with_alpha(pal.surface_container_high, scaled_alpha(245, p)),
    );
    // Accent indicator bar on left of mini top bar.
    c.fill_rrect(
        inner_x + 10.0 * scale,
        topbar_y + 12.0 * scale,
        4.0 * scale,
        topbar_h - 24.0 * scale,
        2.0 * scale,
        accent_full,
    );
    let preview_title = truncate_text(&card.title, 20);
    c.draw_text(
        inner_x + 22.0 * scale,
        topbar_y + 13.0 * scale,
        &preview_title,
        1.65 * scale,
        with_alpha(pal.on_surface, scaled_alpha(245, p)),
        Align::Left,
    );
    let preview_sub = truncate_text(&card.subtitle, 28);
    c.draw_text(
        inner_x + 22.0 * scale,
        topbar_y + 34.0 * scale,
        &preview_sub,
        1.25 * scale,
        with_alpha(pal.on_surface_variant, scaled_alpha(210, p)),
        Align::Left,
    );

    // Mini hero preview panel.
    let hero_y = topbar_y + topbar_h + 14.0 * scale;
    let hero_h = 212.0 * scale;
    c.fill_rrect(
        inner_x,
        hero_y,
        inner_w,
        hero_h,
        20.0 * scale,
        with_alpha(pal.surface_container_low, scaled_alpha(248, p)),
    );
    c.stroke_rrect(
        inner_x,
        hero_y,
        inner_w,
        hero_h,
        20.0 * scale,
        1.0,
        with_alpha(pal.outline_variant, scaled_alpha(120, p)),
    );

    let hero_cx = inner_x + inner_w * 0.5;
    let hero_icon_cy = hero_y + hero_h * 0.42;
    c.fill_circle(
        hero_cx,
        hero_icon_cy,
        42.0 * scale,
        with_alpha(card.accent, scaled_alpha(44, p)),
    );
    c.draw_icon(card.icon, hero_cx, hero_icon_cy, 44.0 * scale, accent_full);

    // Subtitle pill chip inside hero preview.
    let chip_h = 28.0 * scale;
    let chip_w = (inner_w - 28.0 * scale).max(60.0);
    let chip_x = hero_cx - chip_w * 0.5;
    let chip_y = hero_y + hero_h - chip_h - 18.0 * scale;
    c.fill_rrect(
        chip_x,
        chip_y,
        chip_w,
        chip_h,
        chip_h * 0.5,
        with_alpha(pal.surface_container_high, scaled_alpha(235, p)),
    );
    let chip_text = truncate_text(&card.subtitle, 24);
    c.draw_text(
        hero_cx,
        chip_y + chip_h * 0.5 - 4.5 * scale,
        &chip_text,
        1.25 * scale,
        with_alpha(pal.on_surface_variant, scaled_alpha(225, p)),
        Align::Center,
    );

    // Mini content list skeleton rows inside lower preview body.
    let list_start_y = hero_y + hero_h + 14.0 * scale;
    let row_h = 68.0 * scale;
    let row_gap = 12.0 * scale;
    let bar_widths = [0.68f32, 0.54, 0.76];
    let sub_widths = [0.46f32, 0.62, 0.40];
    for i in 0..3 {
        let ry = list_start_y + (i as f32) * (row_h + row_gap);
        if ry + row_h > card_y + card_h - 28.0 * scale {
            break;
        }
        c.fill_rrect(
            inner_x,
            ry,
            inner_w,
            row_h,
            16.0 * scale,
            with_alpha(pal.surface_container_low, scaled_alpha(238, p)),
        );
        // Leading tonal dot.
        let dot_x = inner_x + 22.0 * scale;
        let dot_y = ry + row_h * 0.5;
        let dot_col = if i == 0 {
            with_alpha(card.accent, scaled_alpha(150, p))
        } else {
            with_alpha(pal.surface_container_highest, scaled_alpha(240, p))
        };
        c.fill_circle(dot_x, dot_y, 11.0 * scale, dot_col);

        // Two simulated text bars.
        let text_x = inner_x + 44.0 * scale;
        let avail_w = (inner_w - 60.0 * scale).max(20.0);
        c.fill_rrect(
            text_x,
            ry + 18.0 * scale,
            avail_w * bar_widths[i],
            10.0 * scale,
            5.0 * scale,
            with_alpha(pal.on_surface, scaled_alpha(72, p)),
        );
        c.fill_rrect(
            text_x,
            ry + 38.0 * scale,
            avail_w * sub_widths[i],
            8.0 * scale,
            4.0 * scale,
            with_alpha(pal.on_surface_variant, scaled_alpha(52, p)),
        );
    }

    // Mini gesture pill at bottom edge of the preview window.
    let mini_pill_w = 82.0 * scale;
    c.fill_rrect(
        card_x + (card_w - mini_pill_w) * 0.5,
        card_y + card_h - 14.0 * scale,
        mini_pill_w,
        4.0 * scale,
        2.0 * scale,
        with_alpha(pal.on_surface_variant, scaled_alpha(110, p)),
    );

    // Register card tap hit-box (clamped to visible viewport width).
    if let Some((hx, hw)) = clamp_horiz_hitbox(card_x, card_w, phone_w, 16.0) {
        hb.register(
            format!("recents_scr_{}", card.screen_id),
            RECENTS_LAYER,
            hx,
            card_y,
            hw,
            card_h,
        );
    }
}

/// Renders the bottom action bar with `CLEAR ALL` (`recents_clear_all`) and
/// `HOME` (`recents_close`) pills on `layer = 1`.
#[allow(clippy::too_many_arguments)]
fn draw_bottom_action_bar(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    is_empty: bool,
    phone_w: f32,
    bar_y: f32,
    bar_h: f32,
    p: f32,
) {
    let pill_r = bar_h * 0.5;

    if is_empty {
        // Centered HOME pill only when there are no recent apps to clear.
        let home_w = 196.0;
        let home_x = (phone_w - home_w) * 0.5;
        draw_home_pill(c, hb, pal, home_x, bar_y, home_w, bar_h, pill_r, p);
        return;
    }

    let pill_w = 196.0;
    let pill_gap = 20.0;
    let total_w = pill_w * 2.0 + pill_gap;
    let start_x = (phone_w - total_w) * 0.5;

    // Left pill: CLEAR ALL
    let clear_x = start_x;
    c.fill_rrect(
        clear_x,
        bar_y,
        pill_w,
        bar_h,
        pill_r,
        with_alpha(pal.surface_container_high, scaled_alpha(244, p)),
    );
    c.stroke_rrect(
        clear_x,
        bar_y,
        pill_w,
        bar_h,
        pill_r,
        1.2,
        with_alpha(pal.outline_variant, scaled_alpha(210, p)),
    );
    c.draw_text(
        clear_x + pill_w * 0.5,
        bar_y + bar_h * 0.5 - 6.0,
        "CLEAR ALL",
        1.75,
        with_alpha(pal.on_surface, scaled_alpha(250, p)),
        Align::Center,
    );
    hb.register(
        "recents_clear_all",
        RECENTS_LAYER,
        clear_x,
        bar_y,
        pill_w,
        bar_h,
    );

    // Right pill: HOME
    let home_x = start_x + pill_w + pill_gap;
    draw_home_pill(c, hb, pal, home_x, bar_y, pill_w, bar_h, pill_r, p);
}

/// Renders the `HOME` action pill and registers its `recents_close` hit-box.
#[allow(clippy::too_many_arguments)]
fn draw_home_pill(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    r: f32,
    p: f32,
) {
    c.fill_rrect(
        x,
        y,
        w,
        h,
        r,
        with_alpha(pal.primary_container, scaled_alpha(248, p)),
    );
    c.stroke_rrect(
        x,
        y,
        w,
        h,
        r,
        1.2,
        with_alpha(pal.primary, scaled_alpha(150, p)),
    );
    let fg = with_alpha(pal.on_primary_container, scaled_alpha(252, p));
    c.draw_icon("home", x + w * 0.5 - 38.0, y + h * 0.5, 22.0, fg);
    c.draw_text(
        x + w * 0.5 + 14.0,
        y + h * 0.5 - 6.0,
        "HOME",
        1.75,
        fg,
        Align::Center,
    );
    hb.register("recents_close", RECENTS_LAYER, x, y, w, h);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m3e_ui::apps::{AppId, AppManifest};
    use crate::m3e_ui::palette::{resolve_palette, UiMode, UiSystem};

    fn sample_cards(pal: &Palette) -> Vec<RecentAppCard> {
        let specs = [
            (AppId::Files, "/sdcard/Download"),
            (AppId::Browser, "https://yasvara.org/ota"),
            (AppId::Terminal, "root@onyx:/ #"),
            (AppId::Settings, "M3E Dark · 120Hz"),
        ];
        specs
            .into_iter()
            .filter_map(|(id, subtitle)| {
                let m = AppManifest::by_id(id)?;
                Some(RecentAppCard {
                    screen_id: m.screen_id?,
                    title: m.title.to_string(),
                    subtitle: subtitle.to_string(),
                    icon: m.icon,
                    accent: m.accent.resolve(pal),
                })
            })
            .collect()
    }

    /// Returns any overlapping pairs among foreground Recents controls
    /// (excluding the intentional full-screen `recents_bg_home` backdrop).
    fn foreground_overlaps(hb: &HitBoxRegistry) -> Vec<(String, String)> {
        hb.find_overlaps()
            .into_iter()
            .filter(|(a, b)| a != RECENTS_BG_HOME_ID && b != RECENTS_BG_HOME_ID)
            .collect()
    }

    #[test]
    fn recents_four_cards_zero_hitbox_overlaps() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let cards = sample_cards(&pal);

        for &has_3btn in &[false, true] {
            for &scroll_x in &[0.0f32, 180.0, 364.0, 728.0, 1092.0] {
                let mut canvas = Canvas::new(PHONE_W, PHONE_H, pal.surface);
                let mut hb = HitBoxRegistry::new();
                render_recents_switcher(&mut canvas, &mut hb, &pal, &cards, scroll_x, 1.0, has_3btn);

                assert_eq!(
                    hb.boxes.first().map(|b| (b.id.as_str(), b.layer)),
                    Some((RECENTS_BG_HOME_ID, RECENTS_LAYER)),
                    "recents_bg_home must be registered first on layer 1"
                );

                let overlaps = foreground_overlaps(&hb);
                assert!(
                    overlaps.is_empty(),
                    "Expected 0 foreground hitbox overlaps (has_3btn={has_3btn}, scroll_x={scroll_x}), got: {overlaps:?}"
                );
                assert!(
                    hb.boxes.iter().any(|b| b.id == "recents_clear_all" && b.layer == 1),
                    "Missing recents_clear_all hitbox"
                );
                assert!(
                    hb.boxes.iter().any(|b| b.id == "recents_close" && b.layer == 1),
                    "Missing recents_close hitbox"
                );
                assert!(
                    hb.boxes.iter().any(|b| b.id.starts_with("recents_scr_") && b.layer == 1),
                    "Missing recents_scr_<id> hitbox"
                );
                assert!(
                    hb.boxes.iter().any(|b| b.id.starts_with("recents_dismiss_") && b.layer == 1),
                    "Missing recents_dismiss_<id> hitbox"
                );
            }
        }
    }

    #[test]
    fn recents_empty_zero_hitbox_overlaps_and_bg_tap_returns_home() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Light);
        let cards: Vec<RecentAppCard> = Vec::new();

        for &has_3btn in &[false, true] {
            let mut canvas = Canvas::new(PHONE_W, PHONE_H, pal.surface);
            let mut hb = HitBoxRegistry::new();
            render_recents_switcher(&mut canvas, &mut hb, &pal, &cards, 0.0, 1.0, has_3btn);

            let overlaps = foreground_overlaps(&hb);
            assert!(
                overlaps.is_empty(),
                "Expected 0 foreground hitbox overlaps in empty state (has_3btn={has_3btn}), got: {overlaps:?}"
            );
            assert_eq!(
                hb.boxes.len(),
                2,
                "Empty state should register recents_bg_home followed by HOME pill"
            );
            assert_eq!(hb.boxes[0].id, RECENTS_BG_HOME_ID);
            assert_eq!(hb.boxes[0].layer, RECENTS_LAYER);
            assert_eq!(hb.boxes[1].id, "recents_close");
            assert_eq!(hb.boxes[1].layer, RECENTS_LAYER);

            // Tapping anywhere on the empty blurred background resolves to recents_bg_home.
            assert_eq!(
                hb.hit_test(24.0, 120.0).map(|b| b.id.as_str()),
                Some(RECENTS_BG_HOME_ID)
            );
            assert_eq!(
                hb.hit_test(270.0, 520.0).map(|b| b.id.as_str()),
                Some(RECENTS_BG_HOME_ID)
            );

            // Tapping the HOME pill still resolves to recents_close.
            let home = &hb.boxes[1];
            assert_eq!(
                hb.hit_test(home.x + home.w * 0.5, home.y + home.h * 0.5)
                    .map(|b| b.id.as_str()),
                Some("recents_close")
            );
        }
    }

    #[test]
    fn recents_bg_home_behind_cards_and_card_tap_takes_priority() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let cards = sample_cards(&pal);
        let mut canvas = Canvas::new(PHONE_W, PHONE_H, pal.surface);
        let mut hb = HitBoxRegistry::new();

        render_recents_switcher(&mut canvas, &mut hb, &pal, &cards, 0.0, 1.0, false);

        // 1. recents_bg_home is registered first (behind all cards and action buttons).
        let bg_idx = hb
            .boxes
            .iter()
            .position(|b| b.id == RECENTS_BG_HOME_ID)
            .expect("recents_bg_home must be registered");
        let first_card_idx = hb
            .boxes
            .iter()
            .position(|b| b.id.starts_with("recents_scr_"))
            .expect("at least one recents card hitbox must be registered");
        assert!(
            bg_idx < first_card_idx,
            "recents_bg_home (idx={bg_idx}) must be registered before cards (idx={first_card_idx})"
        );

        // 2. Tapping empty blurred backdrop margins resolves to recents_bg_home.
        for &(tx, ty) in &[(20.0f32, 80.0), (20.0, 500.0), (270.0, 120.0), (50.0, 960.0)] {
            assert_eq!(
                hb.hit_test(tx, ty).map(|b| b.id.as_str()),
                Some(RECENTS_BG_HOME_ID),
                "Expected tap at ({tx}, {ty}) on empty backdrop to hit recents_bg_home"
            );
        }

        // 3. Tapping the centered card resolves to its recents_scr_<id> hitbox (not recents_bg_home).
        let expected_card_id = format!("recents_scr_{}", cards[0].screen_id);
        let card_box = hb
            .boxes
            .iter()
            .find(|b| b.id == expected_card_id)
            .expect("centered card hitbox missing");
        let card_hit = hb
            .hit_test(card_box.x + card_box.w * 0.5, card_box.y + card_box.h * 0.5)
            .map(|b| b.id.as_str());
        assert_eq!(card_hit, Some(expected_card_id.as_str()));

        // 4. Dismiss button, Clear All, and Home pill also take priority over recents_bg_home.
        let expected_dismiss_id = format!("recents_dismiss_{}", cards[0].screen_id);
        for target_id in [
            expected_dismiss_id.as_str(),
            "recents_clear_all",
            "recents_close",
        ] {
            let b = hb
                .boxes
                .iter()
                .find(|box_item| box_item.id == target_id)
                .unwrap_or_else(|| panic!("missing hitbox {target_id}"));
            assert_eq!(
                hb.hit_test(b.x + b.w * 0.5, b.y + b.h * 0.5)
                    .map(|hit| hit.id.as_str()),
                Some(target_id),
                "Foreground control {target_id} must take priority over recents_bg_home"
            );
        }
    }

    #[test]
    fn recents_blurred_backdrop_composites_and_fallback_stays_translucent() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let cards = sample_cards(&pal);

        // A. Pre-blurred downscaled live Launcher buffer (135x300, vibrant teal) is
        //    bilinearly composited behind cards with frosted scrim + vignette.
        let bg_w = 135u32;
        let bg_h = 300u32;
        let mut blurred_launcher = vec![0u8; (bg_w * bg_h * 4) as usize];
        for px in blurred_launcher.chunks_exact_mut(4) {
            px.copy_from_slice(&[20, 210, 190, 255]);
        }
        let backdrop = RecentsBackdrop::new(&blurred_launcher, bg_w, bg_h);

        let mut canvas_with_bg = Canvas::new(PHONE_W, PHONE_H, 0xFF00_0000);
        let mut hb = HitBoxRegistry::new();
        draw_recents_overlay_with_backdrop(
            &mut canvas_with_bg,
            &mut hb,
            &pal,
            &cards,
            0.0,
            1.0,
            false,
            Some(backdrop),
        );

        // Sample an exposed blurred-backdrop pixel in the left margin (x=24, y=500).
        let idx = ((500 * PHONE_W + 24) * 4) as usize;
        let g = canvas_with_bg.rgba[idx + 1];
        let b = canvas_with_bg.rgba[idx + 2];
        let r = canvas_with_bg.rgba[idx];
        assert!(
            g > r + 40 && b > r + 30,
            "Expected blurred teal launcher backdrop to shine through frosted scrim, got RGB=({r}, {g}, {b})"
        );

        // B. Fallback without pre-blurred buffer must NOT wipe underlying canvas with an
        //    opaque flat color: distinct underlying launcher colors remain distinguishable.
        let mut canvas_red = Canvas::new(PHONE_W, PHONE_H, 0xFFE0_2020);
        let mut canvas_blue = Canvas::new(PHONE_W, PHONE_H, 0xFF20_20E0);
        let mut hb_r = HitBoxRegistry::new();
        let mut hb_b = HitBoxRegistry::new();
        draw_recents_overlay(&mut canvas_red, &mut hb_r, &pal, &cards, 0.0, 1.0, false);
        draw_recents_overlay(&mut canvas_blue, &mut hb_b, &pal, &cards, 0.0, 1.0, false);

        assert!(
            canvas_red.rgba[idx] > canvas_blue.rgba[idx] + 20
                && canvas_blue.rgba[idx + 2] > canvas_red.rgba[idx + 2] + 20,
            "Fallback scrim must stay translucent over underlying canvas content"
        );
    }
}
