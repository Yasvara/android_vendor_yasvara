// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Chrome Android (M3E) & Safari (iOS) Mobile Browser UI (`ui_browser.rs`).

use super::browser_engine::{wrap_lines, DomBlock, PulihBrowser};
use super::canvas::{Align, Canvas, HitBoxRegistry, PHONE_W};
use super::palette::{with_alpha, NavMode, Palette, UiSystem};

fn trunc(s: &str, max_c: usize) -> String {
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

/// Conservative max character count for our 5x7 bitmap font (6.2px advance/char)
/// so text never clips or collides inside a bounded pixel width.
fn max_chars_for_width(avail_px: f32, scale: f32) -> usize {
    ((avail_px / (6.4 * scale)).floor() as usize).max(3)
}

/// Computes the exact vertical pixel height of a single [`DomBlock`] inside `content_w`.
fn measure_dom_block_h(block: &DomBlock, content_w: f32) -> f32 {
    match block {
        DomBlock::Heading { level, text } => {
            let (sc, line_h, pad_b) = match level {
                1 => (1.85, 24.0, 10.0),
                2 => (1.55, 20.0, 8.0),
                _ => (1.42, 18.0, 6.0),
            };
            let cols = max_chars_for_width(content_w, sc);
            let lines = wrap_lines(text, cols);
            (lines.len().max(1) as f32) * line_h + pad_b
        }
        DomBlock::Paragraph { text } => {
            let sc = 1.36;
            let line_h = 22.0;
            let cols = max_chars_for_width(content_w, sc);
            let lines = wrap_lines(text, cols);
            (lines.len().max(1) as f32) * line_h + 6.0
        }
        DomBlock::Link { .. } => 58.0 + 10.0,
        DomBlock::Code { text } => {
            let lines = text.lines().take(4).count().max(1);
            (lines as f32) * 21.0 + 18.0 + 10.0
        }
        DomBlock::ListItem { text } => {
            let sc = 1.35;
            let line_h = 22.0;
            let cols = max_chars_for_width(content_w - 18.0, sc);
            let lines = wrap_lines(text, cols);
            (lines.len().max(1) as f32) * line_h + 4.0
        }
        DomBlock::Divider => 16.0,
    }
}

pub fn render_browser_screen(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    system: UiSystem,
    br: &PulihBrowser,
    nav_mode: NavMode,
) {
    let is_ios = matches!(system, UiSystem::IosStyle);

    // 0. Unified Android 17 Status Bar (y = 0..46) is drawn by sysui::draw_status_bar

    // 1. Chrome / Safari Tab Strip (y = 46..88)
    let new_x = 482.0;
    let can_add_tab = br.tabs.len() < 4;
    let (new_bg, new_fg) = if can_add_tab {
        (p.secondary_container, p.on_secondary_container)
    } else {
        (p.surface_container_high, with_alpha(p.on_surface_variant, 130))
    };
    c.fill_rrect(new_x, 46.0, 44.0, 42.0, if is_ios { 14.0 } else { 21.0 }, new_bg);
    c.draw_text(new_x + 22.0, 59.5, "+", 2.1, new_fg, Align::Center);
    hb.register("br_tab_new", 0, new_x, 46.0, 44.0, 42.0);

    let n_tabs = br.tabs.len().clamp(1, 4);
    let avail_w = 460.0;
    let gap = 6.0;
    let tab_w = (avail_w - gap * (n_tabs as f32 - 1.0)) / n_tabs as f32;
    let tab_scale = if n_tabs >= 4 { 1.15 } else if n_tabs == 3 { 1.22 } else { 1.3 };

    for (i, tab) in br.tabs.iter().take(4).enumerate() {
        let tx = 14.0 + i as f32 * (tab_w + gap);
        let active = i == br.active_tab;
        let (bg, fg) = if active {
            (p.primary_container, p.on_primary_container)
        } else {
            (p.surface_container_high, p.on_surface_variant)
        };
        if is_ios {
            c.fill_squircle(tx, 46.0, tab_w, 42.0, 13.0, bg);
            if active {
                c.stroke_rrect(tx, 46.0, tab_w, 42.0, 13.0, 1.5, p.primary);
            }
        } else {
            c.fill_rrect_corners(tx, 46.0, tab_w, 42.0, [16.0, 16.0, 6.0, 6.0], bg);
            if active {
                c.stroke_rrect(tx, 46.0, tab_w, 42.0, 12.0, 1.25, with_alpha(p.primary, 160));
                c.fill_rrect(tx + 12.0, 84.0, (tab_w - 24.0).max(16.0), 3.0, 1.5, p.primary);
            }
        }

        let text_y = 46.0 + (42.0 - 7.0 * tab_scale) * 0.5;
        if active {
            // Reserve 30px on right for close button; keep 2px gap between hitboxes
            let body_w = (tab_w - 30.0).max(40.0);
            let show_dot = tab_w >= 140.0;
            let text_left = if show_dot {
                c.fill_circle(tx + 14.0, 67.0, 3.5, p.primary);
                tx + 24.0
            } else {
                tx + 10.0
            };
            let text_avail = (tx + body_w - text_left - 4.0).max(20.0);
            let t_lbl = trunc(&tab.title, max_chars_for_width(text_avail, tab_scale));
            c.draw_text(text_left, text_y, &t_lbl, tab_scale, fg, Align::Left);
            hb.register(format!("br_tab_{i}"), 0, tx, 46.0, body_w, 42.0);

            let cx = tx + body_w + 2.0;
            let close_w = (tab_w - body_w - 2.0).max(24.0);
            let close_cx = cx + close_w * 0.5;
            c.fill_circle(close_cx, 67.0, 10.5, with_alpha(fg, 42));
            c.draw_text(close_cx, 62.5, "X", 1.2, fg, Align::Center);
            hb.register("br_tab_close", 0, cx, 48.0, close_w, 38.0);
        } else {
            let t_lbl = trunc(&tab.title, max_chars_for_width(tab_w - 14.0, tab_scale));
            c.draw_text(tx + tab_w * 0.5, text_y, &t_lbl, tab_scale, fg, Align::Center);
            hb.register(format!("br_tab_{i}"), 0, tx, 46.0, tab_w, 42.0);
        }
    }

    // 2. Omnibox / URL Bar (y = 96..148)
    let tab = br.active();
    let omni_bg = p.surface_container_highest;
    let omni_r = if is_ios { 16.0 } else { 26.0 };
    if is_ios {
        c.fill_squircle(14.0, 96.0, 512.0, 52.0, omni_r, omni_bg);
    } else {
        c.fill_rrect(14.0, 96.0, 512.0, 52.0, omni_r, omni_bg);
    }
    let omni_border = if br.url_picker_open { p.primary } else { p.outline_variant };
    c.stroke_rrect(14.0, 96.0, 512.0, 52.0, omni_r, if br.url_picker_open { 1.5 } else { 1.0 }, omni_border);

    // Lock icon + HTTPS / PULIH / HTTP scheme badge
    let (scheme_lbl, scheme_bg, scheme_fg) = if tab.url.starts_with("pulih://") {
        ("PULIH", p.primary_container, p.on_primary_container)
    } else if tab.url.starts_with("https://") {
        ("HTTPS", p.primary, p.on_primary)
    } else {
        ("HTTP", p.secondary_container, p.on_secondary_container)
    };
    c.draw_icon("lock", 33.0, 122.0, 16.0, p.primary);
    c.fill_rrect(46.0, 110.0, 56.0, 24.0, 12.0, scheme_bg);
    c.draw_text(74.0, 118.0, scheme_lbl, 1.12, scheme_fg, Align::Center);

    // Readable URL text (x = 110..412 -> 302px)
    let url_scale = 1.35;
    let url_disp = trunc(&tab.url, max_chars_for_width(300.0, url_scale));
    c.draw_text(110.0, 117.0, &url_disp, url_scale, p.on_surface, Align::Left);
    hb.register("br_omnibox", 0, 14.0, 96.0, 456.0, 52.0);

    // HTTP status code badge (x = 416..466)
    let code_lbl = format!("{}", tab.status_code);
    let (code_bg, code_fg) = if tab.status_code < 400 {
        (p.surface_container, p.on_surface_variant)
    } else {
        (p.secondary_container, p.on_secondary_container)
    };
    c.fill_rrect(416.0, 109.0, 50.0, 26.0, 13.0, code_bg);
    c.draw_text(441.0, 118.0, &code_lbl, 1.15, code_fg, Align::Center);

    // Reload button (x = 474..526, zero overlap with br_omnibox)
    c.fill_circle(498.0, 122.0, 18.0, p.surface_container);
    c.draw_text(498.0, 117.0, "R", 1.4, p.on_surface, Align::Center);
    hb.register("br_reload", 0, 474.0, 96.0, 52.0, 52.0);

    // 3. Responsive 6-Button Navigation Bar (y = 156..196)
    let can_back = tab.hist_idx > 0;
    let can_fwd = tab.hist_idx + 1 < tab.history.len();
    let can_up = tab.scroll_y > 0;
    let can_dn = tab.scroll_y + 1 < tab.blocks.len();
    let navs = [
        ("br_back", "< BACK", can_back),
        ("br_fwd", "FWD >", can_fwd),
        ("br_home", "HOME", true),
        ("br_bookmarks", "URLS", true),
        ("br_scr_up", "PG UP", can_up),
        ("br_scr_dn", "PG DN", can_dn),
    ];
    let nw = 80.0;
    let ngap = 6.4;
    let nav_r = if is_ios { 12.0 } else { 20.0 };
    for (i, (id, lbl, enabled)) in navs.iter().enumerate() {
        let nx = 14.0 + i as f32 * (nw + ngap);
        let active = *id == "br_bookmarks" && br.url_picker_open;
        let (bg, fg) = if active {
            (p.primary, p.on_primary)
        } else if *enabled {
            (p.surface_container_high, p.on_surface)
        } else {
            (p.surface_container, with_alpha(p.on_surface_variant, 120))
        };
        c.fill_rrect(nx, 156.0, nw, 40.0, nav_r, bg);
        c.draw_text(nx + nw * 0.5, 171.5, lbl, 1.2, fg, Align::Center);
        hb.register(*id, 0, nx, 156.0, nw, 40.0);
    }

    // 4. Full-Screen Scrollable DOM Viewport (y = 204..1158 in Gesture, 204..1140 in 3-Button)
    let vp_y = 204.0;
    let vp_bottom = if nav_mode == NavMode::ThreeButton { 1140.0 } else { 1158.0 };
    let vp_h = vp_bottom - vp_y;
    let vp_r = if is_ios { 18.0 } else { 22.0 };
    c.fill_rrect(14.0, vp_y, 512.0, vp_h, vp_r, p.surface_container_low);
    c.stroke_rrect(14.0, vp_y, 512.0, vp_h, vp_r, 1.0, p.outline_variant);

    let vp_top = vp_y + 12.0;
    let vp_content_bottom = vp_y + vp_h - 40.0;
    let vp_content_h = (vp_content_bottom - vp_top).max(1.0);
    let content_w = 472.0; // x = 30..502, leaving clean right margin for scrollbar

    let mut content_blocks_h = 0.0_f32;
    let mut raw_scroll_px = 0.0_f32;
    for (idx, block) in tab.blocks.iter().enumerate() {
        let bh = measure_dom_block_h(block, content_w);
        if idx < tab.scroll_y {
            raw_scroll_px += bh;
        }
        content_blocks_h += bh;
    }
    let total_content_h = content_blocks_h + 16.0;
    let max_scroll_px = (total_content_h - vp_content_h).max(0.0);
    let scroll_px = raw_scroll_px.clamp(0.0, max_scroll_px);

    let mut cy = vp_top + 8.0 - scroll_px;
    c.set_clip_y(vp_top, vp_content_bottom);
    for (b_idx, block) in tab.blocks.iter().enumerate() {
        let block_h = measure_dom_block_h(block, content_w);
        if cy >= vp_content_bottom {
            break;
        }
        if cy + block_h <= vp_top {
            cy += block_h;
            continue;
        }
        let next_cy = cy + block_h;
        match block {
            DomBlock::Heading { level, text } => {
                let (sc, line_h) = match level {
                    1 => (1.85, 24.0),
                    2 => (1.55, 20.0),
                    _ => (1.42, 18.0),
                };
                let cols = max_chars_for_width(content_w, sc);
                let lines = wrap_lines(text, cols);
                let mut ly = cy;
                for l in &lines {
                    c.draw_text(30.0, ly, &trunc(l, cols), sc, p.on_surface, Align::Left);
                    ly += line_h;
                }
            }
            DomBlock::Paragraph { text } => {
                let sc = 1.36;
                let line_h = 22.0;
                let cols = max_chars_for_width(content_w, sc);
                let lines = wrap_lines(text, cols);
                let mut ly = cy;
                for l in &lines {
                    c.draw_text(30.0, ly, &trunc(l, cols), sc, p.on_surface_variant, Align::Left);
                    ly += line_h;
                }
            }
            DomBlock::Link { label, href } => {
                let card_h = 58.0;
                let card_r = if is_ios { 14.0 } else { 18.0 };
                c.fill_rrect(28.0, cy, 476.0, card_h, card_r, p.primary_container);
                c.stroke_rrect(28.0, cy, 476.0, card_h, card_r, 1.0, with_alpha(p.primary, 65));
                let lbl_max = max_chars_for_width(420.0, 1.42);
                let href_max = max_chars_for_width(420.0, 1.15);
                c.draw_text(42.0, cy + 13.0, &trunc(label, lbl_max), 1.42, p.on_primary_container, Align::Left);
                c.draw_text(42.0, cy + 36.0, &trunc(href, href_max), 1.15, p.primary, Align::Left);
                c.draw_icon("chevron_right", 484.0, cy + 29.0, 18.0, p.on_primary_container);
                let hb_top = cy.max(vp_top);
                let hb_bottom = (cy + card_h).min(vp_content_bottom);
                let hb_h = hb_bottom - hb_top;
                if hb_h >= 4.0 {
                    hb.register(format!("br_link_{b_idx}"), 0, 28.0, hb_top, 476.0, hb_h);
                }
            }
            DomBlock::Code { text } => {
                let sc = 1.22;
                let cols = max_chars_for_width(452.0, sc);
                let lines: Vec<&str> = text.lines().take(4).collect();
                let ch = (lines.len().max(1) as f32) * 21.0 + 18.0;
                c.fill_rrect(28.0, cy, 476.0, ch, 12.0, p.surface);
                c.stroke_rrect(28.0, cy, 476.0, ch, 12.0, 1.0, p.outline_variant);
                for (li, l) in lines.iter().enumerate() {
                    c.draw_text(40.0, cy + 11.0 + li as f32 * 21.0, &trunc(l, cols), sc, p.tertiary, Align::Left);
                }
            }
            DomBlock::ListItem { text } => {
                let sc = 1.35;
                let line_h = 22.0;
                let cols = max_chars_for_width(content_w - 18.0, sc);
                let lines = wrap_lines(text, cols);
                c.fill_circle(36.0, cy + 5.5, 3.5, p.primary);
                let mut ly = cy;
                for l in &lines {
                    c.draw_text(48.0, ly, &trunc(l, cols), sc, p.on_surface, Align::Left);
                    ly += line_h;
                }
            }
            DomBlock::Divider => {
                c.fill_rect(30.0, cy + 7.0, 472.0, 1.0, p.outline_variant);
            }
        }
        cy = next_cy;
    }
    c.clear_clip();

    // Scrollbar track & thumb on viewport right edge
    let total_blocks = tab.blocks.len().max(1);
    if max_scroll_px > 0.5 {
        let track_y = vp_y + 18.0;
        let track_h = vp_h - 68.0;
        c.fill_rrect(514.0, track_y, 4.0, track_h, 2.0, with_alpha(p.outline_variant, 110));
        let thumb_h = (track_h * (vp_content_h / total_content_h.max(1.0)))
            .clamp(36.0, track_h * 0.45);
        let frac = (scroll_px / max_scroll_px).clamp(0.0, 1.0);
        let thumb_y = track_y + frac * (track_h - thumb_h);
        c.fill_rrect(514.0, thumb_y, 4.0, thumb_h, 2.0, with_alpha(p.primary, 190));
    }

    // Status footer inside viewport (y = 1122..1158)
    c.fill_rect(24.0, vp_y + vp_h - 36.0, 492.0, 1.0, p.outline_variant);
    let pos_lbl = format!("T{}/{} | L{}/{}", br.active_tab + 1, br.tabs.len().max(1), tab.scroll_y + 1, total_blocks);
    c.draw_text(510.0, vp_y + vp_h - 24.0, &pos_lbl, 1.15, p.on_surface_variant, Align::Right);
    let footer_max = max_chars_for_width(355.0, 1.15);
    c.draw_text(30.0, vp_y + vp_h - 24.0, &trunc(&br.status_msg, footer_max), 1.15, p.on_surface_variant, Align::Left);

    // 4b. System Gesture Pill / 3-Button Navbar is drawn uniformly by sysui::draw_system_nav_bar
    let _ = nav_mode;

    // 5. Layer 1 URL / Bookmark Picker Sheet
    if br.url_picker_open {
        c.fill_rect(0.0, 0.0, PHONE_W as f32, 1200.0, with_alpha(p.scrim, 160));
        let sy = 440.0;
        let sh = 696.0;
        // Tap scrim above sheet to dismiss
        hb.register("br_picker_close", 1, 0.0, 0.0, PHONE_W as f32, sy - 2.0);

        c.fill_rrect(16.0, sy, 508.0, sh, 28.0, p.surface_container_low);
        c.stroke_rrect(16.0, sy, 508.0, sh, 28.0, 1.0, p.outline_variant);
        // Bottom sheet grabber pill
        c.fill_rrect(246.0, sy + 12.0, 48.0, 4.0, 2.0, p.outline_variant);

        c.draw_text(34.0, sy + 30.0, "QUICK URLS & BOOKMARKS", 1.85, p.on_surface, Align::Left);
        c.draw_text(34.0, sy + 60.0, "TAP TO NAVIGATE IN PURE RUST", 1.28, p.on_surface_variant, Align::Left);

        for (i, (title, url)) in br.bookmarks.iter().take(6).enumerate() {
            let by = sy + 94.0 + i as f32 * 74.0;
            let is_cur = tab.url == *url;
            let card_bg = if is_cur { p.primary_container } else { p.surface_container_high };
            let title_fg = if is_cur { p.on_primary_container } else { p.on_surface };
            c.fill_rrect(32.0, by, 476.0, 64.0, 18.0, card_bg);
            if is_cur {
                c.stroke_rrect(32.0, by, 476.0, 64.0, 18.0, 1.25, p.primary);
            }
            let bm_title_max = max_chars_for_width(410.0, 1.5);
            let bm_url_max = max_chars_for_width(410.0, 1.18);
            c.draw_text(48.0, by + 13.0, &trunc(title, bm_title_max), 1.5, title_fg, Align::Left);
            c.draw_text(48.0, by + 39.0, &trunc(url, bm_url_max), 1.18, p.primary, Align::Left);
            c.draw_icon("chevron_right", 486.0, by + 32.0, 17.0, title_fg);
            hb.register(format!("br_bm_{i}"), 1, 32.0, by, 476.0, 64.0);
        }

        c.fill_rrect(32.0, sy + sh - 74.0, 476.0, 54.0, 27.0, p.primary);
        c.draw_text(270.0, sy + sh - 53.0, "CLOSE", 1.75, p.on_primary, Align::Center);
        hb.register("br_picker_close", 1, 32.0, sy + sh - 74.0, 476.0, 54.0);
    }
}

pub fn handle_browser_touch(br: &mut PulihBrowser, id: &str) -> Option<String> {
    if !id.starts_with("br_") {
        return None;
    }
    match id {
        "br_tab_new" => { br.new_tab(); Some(br.status_msg.clone()) }
        "br_tab_close" => { let i = br.active_tab; br.close_tab(i); Some(br.status_msg.clone()) }
        "br_omnibox" | "br_bookmarks" => {
            br.url_picker_open = !br.url_picker_open;
            Some(if br.url_picker_open { "Opened URL Picker".into() } else { "Closed URL Picker".into() })
        }
        "br_picker_close" => { br.url_picker_open = false; Some("Closed URL Picker".into()) }
        "br_reload" => { br.reload(); Some(br.status_msg.clone()) }
        "br_back" => { br.go_back(); Some(br.status_msg.clone()) }
        "br_fwd" => { br.go_forward(); Some(br.status_msg.clone()) }
        "br_home" => { br.navigate("pulih://home"); Some(br.status_msg.clone()) }
        "br_scr_up" => { br.scroll(-3); Some("Browser scroll up".into()) }
        "br_scr_dn" => { br.scroll(3); Some("Browser scroll down".into()) }
        _ => {
            if let Some(rest) = id.strip_prefix("br_tab_") {
                if let Ok(idx) = rest.parse::<usize>() {
                    br.select_tab(idx);
                    return Some(br.status_msg.clone());
                }
            } else if let Some(rest) = id.strip_prefix("br_link_") {
                if let Ok(b_idx) = rest.parse::<usize>() {
                    br.follow_block_link(b_idx);
                    return Some(br.status_msg.clone());
                }
            } else if let Some(rest) = id.strip_prefix("br_bm_") {
                if let Ok(bm_idx) = rest.parse::<usize>() {
                    if let Some(&(_, url)) = br.bookmarks.get(bm_idx) {
                        br.navigate(url);
                        return Some(br.status_msg.clone());
                    }
                }
            }
            None
        }
    }
}
