// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Recovery File Manager UI (`ui_files.rs`) for Pulih.
//!
//! Designed for 540x1200 portrait mobile recovery screens with M3 Expressive and
//! iOS Style support across Dark and Light palettes.

use super::canvas::{Align, Canvas, HitBoxRegistry, PHONE_W};
use super::files_engine::{FmEntry, FmKind, FmOverlay, PulihFileManager};
use super::files_touch::{draw_thin_scrollbar, visible_row_range};
use super::palette::{with_alpha, Palette, UiSystem};

fn trunc(s: &str, max_c: usize) -> String {
    let cnt = s.chars().count();
    if cnt <= max_c {
        return s.to_string();
    }
    if max_c <= 2 {
        return s.chars().take(max_c).collect();
    }
    let keep = max_c - 2;
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("..");
    out
}

#[inline]
fn max_chars_for_width(avail_w: f32, scale: f32) -> usize {
    let cw = (6.0 * scale).max(1.0);
    (avail_w / cw).floor().max(1.0) as usize
}

fn trunc_to_width(s: &str, avail_w: f32, scale: f32) -> String {
    trunc(s, max_chars_for_width(avail_w, scale))
}

#[inline]
fn text_width(s: &str, scale: f32) -> f32 {
    (s.chars().count() as f32) * 6.0 * scale
}

#[inline]
fn center_text_y(box_y: f32, box_h: f32, scale: f32) -> f32 {
    box_y + (box_h - 7.0 * scale) * 0.5
}

#[inline]
fn is_dir(entry: &FmEntry) -> bool {
    matches!(entry.kind, FmKind::Dir)
}

#[inline]
fn is_flashable(entry: &FmEntry) -> bool {
    matches!(entry.kind, FmKind::Zip | FmKind::Img)
}

fn size_or_dir_label(entry: &FmEntry) -> String {
    if is_dir(entry) {
        "DIR".to_string()
    } else {
        PulihFileManager::format_bytes(entry.size)
    }
}

#[allow(unreachable_patterns)]
fn kind_badge_colors(kind: FmKind, p: &Palette) -> (u32, u32) {
    match kind {
        FmKind::Dir => (p.primary, p.on_primary),
        FmKind::Zip => (p.ios_orange, 0xFF111114),
        FmKind::Img => (p.ios_purple, 0xFF111114),
        FmKind::Apk => (p.ios_green, 0xFF111114),
        FmKind::Text => (p.ios_teal, 0xFF111114),
        FmKind::Bin => (p.error, p.on_error),
        _ => (p.outline, p.surface),
    }
}

fn mode_to_rwx(mode: u32) -> String {
    let m = mode & 0o777;
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    bits.iter()
        .map(|(b, ch)| if m & b != 0 { *ch } else { '-' })
        .collect()
}

pub fn render_files_screen(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    system: UiSystem,
    fm: &PulihFileManager,
    scroll_px: f32,
) {
    let is_ios = matches!(system, UiSystem::IosStyle);

    // 1. Top Bar (y = 48..100, h = 52; below unified Android 17 status bar y = 0..46)
    let hdr_bg = p.surface_container;
    if is_ios {
        c.fill_squircle(12.0, 48.0, 516.0, 52.0, 16.0, hdr_bg);
    } else {
        c.fill_rrect(12.0, 48.0, 516.0, 52.0, 22.0, hdr_bg);
    }
    c.draw_text(
        24.0,
        center_text_y(48.0, 52.0, 1.9),
        "FILES",
        1.9,
        p.on_surface,
        Align::Left,
    );

    // 5 crisp pill buttons (strictly disjoint, no '*' character)
    let sel_lbl = if fm.selection_count() > 0 {
        format!("SEL:{}", fm.selection_count())
    } else if fm.multi_select {
        "SEL:ON".to_string()
    } else {
        "SELECT".to_string()
    };
    let dual_lbl = if fm.dual_pane { "2-PANE" } else { "1-PANE" };
    let sort_lbl = fm.sort.label();
    let dot_lbl = if fm.show_hidden { "DOT:ON" } else { "DOT:OFF" };
    let pills: [(&str, &str, bool, f32, f32); 5] = [
        ("fm_toggle_select", &sel_lbl, fm.multi_select || fm.selection_count() > 0, 90.0, 88.0),
        ("fm_toggle_dual", dual_lbl, fm.dual_pane, 183.0, 84.0),
        ("fm_sort", sort_lbl, false, 272.0, 74.0),
        ("fm_toggle_hidden", dot_lbl, fm.show_hidden, 351.0, 94.0),
        ("fm_mkdir", "+DIR", false, 450.0, 72.0),
    ];
    let pill_r = if is_ios { 11.0 } else { 18.0 };
    for (idx, (id, lbl, active, x, w)) in pills.iter().enumerate() {
        let (bg, fg) = if *active {
            (p.primary_container, p.on_primary_container)
        } else if idx == 4 {
            (p.secondary_container, p.on_secondary_container)
        } else {
            (p.surface_container_high, p.on_surface)
        };
        c.fill_rrect(*x, 54.0, *w, 36.0, pill_r, bg);
        c.draw_text(
            *x + *w * 0.5,
            center_text_y(54.0, 36.0, 1.15),
            lbl,
            1.15,
            fg,
            Align::Center,
        );
        hb.register(*id, 0, *x, 54.0, *w, 36.0);
    }

    // 3. Bookmark Chips (y = 106..140, h = 34)
    let bookmarks = PulihFileManager::root_bookmarks();
    let active_cwd = &fm.panes[fm.active_pane].virt_path;
    let count = bookmarks.len().max(1);
    let gap = 6.0;
    let chip_w = (516.0 - gap * (count.saturating_sub(1) as f32)) / (count as f32);
    let chip_r = if is_ios { 10.0 } else { 14.0 };
    for (i, rpath) in bookmarks.iter().enumerate() {
        let rx = 12.0 + i as f32 * (chip_w + gap);
        let on = active_cwd == *rpath
            || active_cwd
                .strip_prefix(*rpath)
                .map(|rest| rest.starts_with('/'))
                .unwrap_or(false);
        let (bg, fg) = if on {
            (p.primary, p.on_primary)
        } else {
            (p.surface_container_high, p.on_surface_variant)
        };
        c.fill_rrect(rx, 106.0, chip_w, 34.0, chip_r, bg);
        let lbl = trunc_to_width(rpath, chip_w - 10.0, 1.2);
        c.draw_text(
            rx + chip_w * 0.5,
            center_text_y(106.0, 34.0, 1.2),
            &lbl,
            1.2,
            fg,
            Align::Center,
        );
        hb.register(format!("fm_root_{i}"), 0, rx, 106.0, chip_w, 34.0);
    }

    // 4. Compact, High-Density Touch-Scrollable File List (y = 148..904, h = 756)
    if fm.dual_pane {
        let s0 = if fm.active_pane == 0 { scroll_px } else { fm.panes[0].scroll as f32 * 56.0 };
        let s1 = if fm.active_pane == 1 { scroll_px } else { fm.panes[1].scroll as f32 * 56.0 };
        render_dual_pane(c, hb, p, is_ios, fm, 0, 12.0, 148.0, 252.0, 756.0, s0);
        render_dual_pane(c, hb, p, is_ios, fm, 1, 276.0, 148.0, 252.0, 756.0, s1);
    } else {
        render_single_pane(
            c,
            hb,
            p,
            is_ios,
            fm,
            fm.active_pane,
            12.0,
            148.0,
            516.0,
            756.0,
            scroll_px,
        );
    }

    // 5. Selected File Inspector Card (y = 912..986, h = 74)
    render_inspector_card(c, p, is_ios, fm);

    // 6. Action Dock or Multi-Select Action Bar (y = 994..1054, h = 60)
    let act_y = 994.0;
    let act_h = 60.0;
    let act_r = if is_ios { 14.0 } else { 22.0 };
    if fm.selection_count() > 0 {
        let batch_acts: [(&str, &str, f32, f32, u32, u32); 6] = [
            ("fm_sel_all", "ALL", 12.0, 74.0, p.surface_container_high, p.on_surface),
            ("fm_sel_none", "NONE", 91.0, 78.0, p.surface_container_high, p.on_surface),
            ("fm_sel_copy", "COPY", 174.0, 82.0, p.primary_container, p.on_primary_container),
            ("fm_sel_move", "MOVE", 261.0, 82.0, p.secondary_container, p.on_secondary_container),
            ("fm_sel_del", "DEL", 348.0, 78.0, p.error, p.on_error),
            ("fm_sel_flash", "FLASH", 431.0, 97.0, p.primary, p.on_primary),
        ];
        for (id, lbl, x, w, bg, fg) in batch_acts {
            c.fill_rrect(x, act_y, w, act_h, act_r, bg);
            c.draw_text(
                x + w * 0.5,
                center_text_y(act_y, act_h, 1.3),
                lbl,
                1.3,
                fg,
                Align::Center,
            );
            hb.register(id, 0, x, act_y, w, act_h);
        }
    } else {
        let acts = [
            ("fm_act_copy", "COPY", 12.0, 123.0, p.primary, p.on_primary),
            (
                "fm_act_move",
                "MOVE",
                143.0,
                123.0,
                p.secondary_container,
                p.on_secondary_container,
            ),
            (
                "fm_act_chmod",
                "CHMOD",
                274.0,
                123.0,
                p.surface_container_high,
                p.on_surface,
            ),
            (
                "fm_act_more",
                "MORE",
                405.0,
                123.0,
                p.tertiary_container,
                p.on_tertiary_container,
            ),
        ];
        for (id, lbl, x, w, bg, fg) in acts {
            c.fill_rrect(x, act_y, w, act_h, act_r, bg);
            c.draw_text(
                x + w * 0.5,
                center_text_y(act_y, act_h, 1.45),
                lbl,
                1.45,
                fg,
                Align::Center,
            );
            hb.register(id, 0, x, act_y, w, act_h);
        }
    }

    // 7. Layer 1 Overlays (strictly above y = 1068.0)
    match &fm.overlay {
        FmOverlay::None => {}
        FmOverlay::ActionSheet => {
            if let Some(entry) = fm.selected_entry() {
                render_action_sheet(c, hb, p, is_ios, entry, fm);
            }
        }
        FmOverlay::ChmodSheet { target, name, mode_bits } => {
            let path_s = target.to_string_lossy();
            render_chmod_sheet(c, hb, p, is_ios, &path_s, name, *mode_bits);
        }
        FmOverlay::TextViewer { title, lines, scroll } => {
            render_text_viewer(c, hb, p, is_ios, title, lines, *scroll);
        }
        FmOverlay::HashSheet {
            title,
            size_str,
            mode_str,
            sha256,
        } => {
            render_hash_sheet(c, hb, p, is_ios, title, size_str, mode_str, sha256);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_dual_pane(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    is_ios: bool,
    fm: &PulihFileManager,
    pane_idx: usize,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    scroll_px: f32,
) {
    let pane = &fm.panes[pane_idx];
    let active = pane_idx == fm.active_pane;
    let border = if active { p.primary } else { p.outline_variant };
    let r = if is_ios { 14.0 } else { 18.0 };

    c.fill_rrect(x, y, w, h, r, p.surface_container);
    c.stroke_rrect(x, y, w, h, r, if active { 2.2 } else { 1.0 }, border);

    // Pane header (h = 38)
    let hdr_h = 38.0;
    let hdr_bg = if active {
        p.primary_container
    } else {
        p.surface_container_high
    };
    let hdr_fg = if active {
        p.on_primary_container
    } else {
        p.on_surface
    };
    c.fill_rrect_corners(
        x + 2.0,
        y + 2.0,
        w - 4.0,
        hdr_h,
        [r - 2.0, r - 2.0, 6.0, 6.0],
        hdr_bg,
    );

    // `..` up button
    let up_x = x + 6.0;
    let up_y = y + 6.0;
    let up_w = 32.0;
    let up_h = 30.0;
    c.fill_rrect(up_x, up_y, up_w, up_h, 8.0, p.surface_container);
    c.draw_text(
        up_x + up_w * 0.5,
        center_text_y(up_y, up_h, 1.35),
        "..",
        1.35,
        p.on_surface,
        Align::Center,
    );
    hb.register(format!("fm_up_{pane_idx}"), 0, up_x, up_y, up_w, up_h);

    // Subtle item count badge on right
    let cnt_str = format!("{}", pane.entries.len());
    let cnt_w = (text_width(&cnt_str, 1.05) + 12.0).clamp(24.0, 42.0);
    let cnt_x = x + w - cnt_w - 6.0;
    let cnt_y = y + 10.0;
    let cnt_bg = if active {
        with_alpha(p.primary, 48)
    } else {
        p.surface_container
    };
    c.fill_rrect(cnt_x, cnt_y, cnt_w, 22.0, 8.0, cnt_bg);
    c.draw_text(
        cnt_x + cnt_w * 0.5,
        center_text_y(cnt_y, 22.0, 1.05),
        &cnt_str,
        1.05,
        hdr_fg,
        Align::Center,
    );

    // Path title (clicks activate pane)
    let path_x = up_x + up_w + 6.0;
    let path_avail = (cnt_x - path_x - 4.0).max(24.0);
    let path_lbl = trunc_to_width(&pane.virt_path, path_avail, 1.15);
    c.draw_text(
        path_x,
        center_text_y(y + 2.0, hdr_h, 1.15),
        &path_lbl,
        1.15,
        hdr_fg,
        Align::Left,
    );
    hb.register(
        format!("fm_pane_{pane_idx}"),
        0,
        up_x + up_w + 2.0,
        up_y,
        w - (up_w + 14.0),
        up_h,
    );

    // Pure touch-drag kinetic scrollable rows (h = 52, gap = 4, sub-pixel clipped)
    let row_h = 52.0;
    let row_gap = 4.0;
    let row_step = row_h + row_gap;
    let start_y = y + hdr_h + 8.0;
    let list_top = start_y;
    let list_bottom = y + h - 8.0;
    let viewport_h = (list_bottom - start_y).max(row_h);
    let rx = x + 6.0;
    let row_w = w - 18.0;

    if pane.entries.is_empty() {
        c.draw_text(
            x + w * 0.5,
            start_y + 42.0,
            "(EMPTY FOLDER)",
            1.25,
            p.on_surface_variant,
            Align::Center,
        );
    } else {
        let content_h = pane.entries.len() as f32 * row_step;
        let clamped_scroll = scroll_px.clamp(0.0, (content_h - viewport_h).max(0.0));
        let first_idx = ((clamped_scroll / row_step).floor().max(0.0) as usize)
            .min(pane.entries.len());
        let sub_y = clamped_scroll - (first_idx as f32) * row_step;
        let (_, raw_end) =
            visible_row_range(clamped_scroll, viewport_h, row_step, pane.entries.len());
        let vis_end = raw_end
            .saturating_add(2)
            .min(pane.entries.len())
            .max(first_idx);
        let base_scroll = pane.scroll;
        c.set_clip_y(list_top, list_bottom);
        for (vis_slot, idx) in (first_idx..vis_end).enumerate() {
            let Some(entry) = pane.entries.get(idx) else {
                break;
            };
            let ry = start_y - sub_y + (vis_slot as f32) * row_step;
            if ry >= list_bottom {
                break;
            }
            if ry + row_h <= list_top {
                continue;
            }
            let hit_top = ry.max(list_top);
            let hit_bottom = (ry + row_h).min(list_bottom);
            let hit_h = hit_bottom - hit_top;
            let vis = idx.saturating_sub(base_scroll);
            let sel = pane.selected == idx;
            let checked = fm
                .entry_virt_path(pane_idx, idx)
                .map(|vp| fm.is_selected(&vp))
                .unwrap_or(false);
            let row_bg = if checked {
                with_alpha(p.primary, 68)
            } else if sel {
                with_alpha(p.primary, if active { 42 } else { 22 })
            } else {
                p.surface_container_low
            };
            c.fill_rrect(rx, ry, row_w, row_h, 10.0, row_bg);
            if sel && active {
                c.fill_rrect(rx + 1.0, ry + 8.0, 3.0, row_h - 16.0, 1.5, p.primary);
            }

            // Dedicated left checkbox tap zone (rx..rx+28)
            let chk_w = 28.0;
            let box_x = rx + 6.0;
            let box_y = ry + (row_h - 16.0) * 0.5;
            if checked {
                c.fill_rrect(box_x, box_y, 16.0, 16.0, 4.0, p.primary);
                c.draw_icon("check", box_x + 8.0, box_y + 8.0, 13.0, p.on_primary);
            } else {
                c.stroke_rrect(box_x, box_y, 16.0, 16.0, 4.0, 1.5, p.outline);
            }
            if hit_h >= 4.0 {
                hb.register(
                    format!("fm_chk_{pane_idx}_{vis}"),
                    0,
                    rx,
                    hit_top,
                    chk_w,
                    hit_h,
                );
            }

            // Row body (strictly disjoint from checkbox)
            let body_x = rx + chk_w + 2.0;
            let body_w = row_w - chk_w - 2.0;

            // Line 1: compact colored type pill (w=32, h=20, scale 1.0) + filename (scale 1.3)
            let (bcol, bfg) = kind_badge_colors(entry.kind, p);
            let bx = body_x + 2.0;
            let by = ry + 6.0;
            c.fill_rrect(bx, by, 32.0, 20.0, 6.0, bcol);
            c.draw_text(
                bx + 16.0,
                center_text_y(by, 20.0, 1.0),
                entry.badge(),
                1.0,
                bfg,
                Align::Center,
            );

            let name_x = bx + 36.0;
            let name_avail = (rx + row_w - name_x - 4.0).max(20.0);
            let name_txt = trunc_to_width(&entry.name, name_avail, 1.3);
            c.draw_text(
                name_x,
                center_text_y(by, 20.0, 1.3),
                &name_txt,
                1.3,
                p.on_surface,
                Align::Left,
            );

            // Line 2: size/dir + octal perm + short date (scale 1.0)
            let size_or_dir = size_or_dir_label(entry);
            let short_date: String = entry.modified_short.chars().take(5).collect();
            let meta = format!("{} {} {}", size_or_dir, entry.mode_octal(), short_date);
            let meta_txt = trunc_to_width(&meta, body_w - 6.0, 1.0);
            c.draw_text(
                body_x + 2.0,
                ry + 33.0,
                &meta_txt,
                1.0,
                p.on_surface_variant,
                Align::Left,
            );

            if hit_h >= 4.0 {
                hb.register(
                    format!("fm_row_{pane_idx}_{vis}"),
                    0,
                    body_x,
                    hit_top,
                    body_w,
                    hit_h,
                );
            }
        }
        c.clear_clip();

        draw_thin_scrollbar(
            c,
            p,
            x + w - 7.0,
            start_y,
            viewport_h,
            content_h,
            clamped_scroll,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn render_single_pane(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    is_ios: bool,
    fm: &PulihFileManager,
    pane_idx: usize,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    scroll_px: f32,
) {
    let pane = &fm.panes[pane_idx];
    let r = if is_ios { 16.0 } else { 20.0 };

    c.fill_rrect(x, y, w, h, r, p.surface_container);
    c.stroke_rrect(x, y, w, h, r, 1.8, p.primary);

    // Pane header (h = 40)
    let hdr_h = 40.0;
    c.fill_rrect_corners(
        x + 2.0,
        y + 2.0,
        w - 4.0,
        hdr_h,
        [r - 2.0, r - 2.0, 6.0, 6.0],
        p.primary_container,
    );

    let up_x = x + 8.0;
    let up_y = y + 7.0;
    let up_w = 38.0;
    let up_h = 30.0;
    c.fill_rrect(up_x, up_y, up_w, up_h, 9.0, p.surface_container);
    c.draw_text(
        up_x + up_w * 0.5,
        center_text_y(up_y, up_h, 1.45),
        "..",
        1.45,
        p.on_surface,
        Align::Center,
    );
    hb.register(format!("fm_up_{pane_idx}"), 0, up_x, up_y, up_w, up_h);

    let summary = fm.pane_summary(pane_idx);
    let summary_txt = trunc_to_width(&summary, 180.0, 1.15);
    let summary_w = text_width(&summary_txt, 1.15);
    c.draw_text(
        x + w - 12.0,
        center_text_y(y + 2.0, hdr_h, 1.15),
        &summary_txt,
        1.15,
        p.on_primary_container,
        Align::Right,
    );

    let path_x = up_x + up_w + 8.0;
    let path_avail = (w - (path_x - x) - summary_w - 22.0).max(48.0);
    let path_lbl = trunc_to_width(&pane.virt_path, path_avail, 1.3);
    c.draw_text(
        path_x,
        center_text_y(y + 2.0, hdr_h, 1.3),
        &path_lbl,
        1.3,
        p.on_primary_container,
        Align::Left,
    );
    hb.register(
        format!("fm_pane_{pane_idx}"),
        0,
        up_x + up_w + 4.0,
        up_y,
        w - (up_w + 20.0),
        up_h,
    );

    // Pure touch-drag kinetic scrollable rows (h = 54, gap = 5, sub-pixel clipped)
    let row_h = 54.0;
    let row_gap = 5.0;
    let row_step = row_h + row_gap;
    let start_y = y + hdr_h + 8.0;
    let list_top = start_y;
    let list_bottom = y + h - 8.0;
    let viewport_h = (list_bottom - start_y).max(row_h);
    let rx = x + 8.0;
    let row_w = w - 22.0;

    if pane.entries.is_empty() {
        c.draw_text(
            x + w * 0.5,
            start_y + 44.0,
            "(EMPTY FOLDER)",
            1.4,
            p.on_surface_variant,
            Align::Center,
        );
    } else {
        let content_h = pane.entries.len() as f32 * row_step;
        let clamped_scroll = scroll_px.clamp(0.0, (content_h - viewport_h).max(0.0));
        let first_idx = ((clamped_scroll / row_step).floor().max(0.0) as usize)
            .min(pane.entries.len());
        let sub_y = clamped_scroll - (first_idx as f32) * row_step;
        let (_, raw_end) =
            visible_row_range(clamped_scroll, viewport_h, row_step, pane.entries.len());
        let vis_end = raw_end
            .saturating_add(2)
            .min(pane.entries.len())
            .max(first_idx);
        let base_scroll = pane.scroll;
        c.set_clip_y(list_top, list_bottom);
        for (vis_slot, idx) in (first_idx..vis_end).enumerate() {
            let Some(entry) = pane.entries.get(idx) else {
                break;
            };
            let ry = start_y - sub_y + (vis_slot as f32) * row_step;
            if ry >= list_bottom {
                break;
            }
            if ry + row_h <= list_top {
                continue;
            }
            let hit_top = ry.max(list_top);
            let hit_bottom = (ry + row_h).min(list_bottom);
            let hit_h = hit_bottom - hit_top;
            let vis = idx.saturating_sub(base_scroll);
            let sel = pane.selected == idx;
            let checked = fm
                .entry_virt_path(pane_idx, idx)
                .map(|vp| fm.is_selected(&vp))
                .unwrap_or(false);
            let row_bg = if checked {
                with_alpha(p.primary, 68)
            } else if sel {
                with_alpha(p.primary, 42)
            } else {
                p.surface_container_low
            };
            c.fill_rrect(rx, ry, row_w, row_h, 11.0, row_bg);
            if sel {
                c.fill_rrect(rx + 1.0, ry + 8.0, 3.5, row_h - 16.0, 1.75, p.primary);
            }

            // Dedicated left checkbox tap zone (rx..rx+34)
            let chk_w = 34.0;
            let box_x = rx + 8.0;
            let box_y = ry + (row_h - 18.0) * 0.5;
            if checked {
                c.fill_rrect(box_x, box_y, 18.0, 18.0, 5.0, p.primary);
                c.draw_icon("check", box_x + 9.0, box_y + 9.0, 14.0, p.on_primary);
            } else {
                c.stroke_rrect(box_x, box_y, 18.0, 18.0, 5.0, 1.6, p.outline);
            }
            if hit_h >= 4.0 {
                hb.register(
                    format!("fm_chk_{pane_idx}_{vis}"),
                    0,
                    rx,
                    hit_top,
                    chk_w,
                    hit_h,
                );
            }

            // Row body (strictly disjoint from checkbox)
            let body_x = rx + chk_w + 2.0;
            let body_w = row_w - chk_w - 2.0;

            // Line 1: type badge (w=42, h=22, scale 1.1) + full filename (scale 1.5) + right-aligned size (scale 1.25)
            let (bcol, bfg) = kind_badge_colors(entry.kind, p);
            let bx = body_x + 4.0;
            let by = ry + 6.0;
            c.fill_rrect(bx, by, 42.0, 22.0, 7.0, bcol);
            c.draw_text(
                bx + 21.0,
                center_text_y(by, 22.0, 1.1),
                entry.badge(),
                1.1,
                bfg,
                Align::Center,
            );

            let size_lbl = size_or_dir_label(entry);
            let size_w = text_width(&size_lbl, 1.25);
            c.draw_text(
                rx + row_w - 10.0,
                center_text_y(by, 22.0, 1.25),
                &size_lbl,
                1.25,
                if is_dir(entry) {
                    p.primary
                } else {
                    p.on_surface_variant
                },
                Align::Right,
            );

            let name_x = bx + 50.0;
            let name_avail = (body_w - 54.0 - size_w - 18.0).max(48.0);
            let name_txt = trunc_to_width(&entry.name, name_avail, 1.5);
            c.draw_text(
                name_x,
                center_text_y(by, 22.0, 1.5),
                &name_txt,
                1.5,
                p.on_surface,
                Align::Left,
            );

            // Line 2: full date | rwx (octal) | owner (scale 1.1)
            let meta = format!(
                "{}  |  {} ({})  |  {}",
                entry.modified_full,
                entry.rwx_str,
                entry.mode_octal(),
                entry.owner_str
            );
            let meta_txt = trunc_to_width(&meta, body_w - 12.0, 1.1);
            c.draw_text(
                body_x + 4.0,
                ry + 34.0,
                &meta_txt,
                1.1,
                p.on_surface_variant,
                Align::Left,
            );

            if hit_h >= 4.0 {
                hb.register(
                    format!("fm_row_{pane_idx}_{vis}"),
                    0,
                    body_x,
                    hit_top,
                    body_w,
                    hit_h,
                );
            }
        }
        c.clear_clip();

        draw_thin_scrollbar(
            c,
            p,
            x + w - 7.0,
            start_y,
            viewport_h,
            content_h,
            clamped_scroll,
        );
    }
}

fn render_inspector_card(c: &mut Canvas, p: &Palette, is_ios: bool, fm: &PulihFileManager) {
    let x = 12.0;
    let y = 912.0;
    let w = 516.0;
    let h = 74.0;
    let r = if is_ios { 14.0 } else { 18.0 };

    c.fill_rrect(x, y, w, h, r, p.surface_container_low);
    c.stroke_rrect(x, y, w, h, r, 1.0, p.outline_variant);

    // Active pane badge (L or R)
    let pane_lbl = if fm.active_pane == 0 { "L" } else { "R" };
    c.fill_rrect(x + 10.0, y + 8.0, 24.0, 22.0, 7.0, p.primary);
    c.draw_text(
        x + 22.0,
        center_text_y(y + 8.0, 22.0, 1.15),
        pane_lbl,
        1.15,
        p.on_primary,
        Align::Center,
    );

    if fm.selection_count() > 0 {
        let sel_badge = format!("{} SEL", fm.selection_count());
        let badge_w = (text_width(&sel_badge, 1.2) + 16.0).clamp(56.0, 110.0);
        let badge_x = x + w - badge_w - 10.0;
        c.fill_rrect(badge_x, y + 8.0, badge_w, 22.0, 8.0, p.primary_container);
        c.draw_text(
            badge_x + badge_w * 0.5,
            center_text_y(y + 8.0, 22.0, 1.2),
            &sel_badge,
            1.2,
            p.on_primary_container,
            Align::Center,
        );
        let msg = trunc_to_width(&fm.status_msg, w - badge_w - 64.0, 1.3);
        c.draw_text(
            x + 42.0,
            center_text_y(y + 8.0, 22.0, 1.3),
            &msg,
            1.3,
            p.on_surface,
            Align::Left,
        );
        let zips = fm.selected_zips().len();
        let sub = if zips > 0 {
            format!("MULTI-SELECT ACTIVE | {zips} FLASHABLE ZIP/IMG READY")
        } else {
            "MULTI-SELECT ACTIVE | USE ACTION BAR BELOW".to_string()
        };
        let sub_txt = trunc_to_width(&sub, w - 24.0, 1.15);
        c.draw_text(
            x + 12.0,
            y + 44.0,
            &sub_txt,
            1.15,
            p.on_surface_variant,
            Align::Left,
        );
        return;
    }

    if let Some(entry) = fm.selected_entry() {
        let size_lbl = size_or_dir_label(entry);
        let size_w = text_width(&size_lbl, 1.25);
        c.draw_text(
            x + w - 12.0,
            center_text_y(y + 8.0, 22.0, 1.25),
            &size_lbl,
            1.25,
            p.primary,
            Align::Right,
        );

        let name_x = x + 42.0;
        let name_avail = (w - 54.0 - size_w - 10.0).max(48.0);
        let name_txt = trunc_to_width(&entry.name, name_avail, 1.4);
        c.draw_text(
            name_x,
            center_text_y(y + 8.0, 22.0, 1.4),
            &name_txt,
            1.4,
            p.on_surface,
            Align::Left,
        );

        let detail = format!(
            "DATE: {}  |  PERM: {} ({})  |  {}",
            entry.modified_full,
            entry.rwx_str,
            entry.mode_octal(),
            entry.owner_str
        );
        let detail_txt = trunc_to_width(&detail, w - 20.0, 1.1);
        c.draw_text(
            x + 10.0,
            y + 37.0,
            &detail_txt,
            1.1,
            p.on_surface_variant,
            Align::Left,
        );

        let st_txt = trunc_to_width(&fm.status_msg, w - 20.0, 1.0);
        c.draw_text(x + 10.0, y + 55.0, &st_txt, 1.0, p.primary, Align::Left);
    } else {
        c.draw_text(
            x + 42.0,
            center_text_y(y + 8.0, 22.0, 1.35),
            "(NO ITEM SELECTED)",
            1.35,
            p.on_surface_variant,
            Align::Left,
        );
        let st_txt = trunc_to_width(&fm.status_msg, w - 20.0, 1.1);
        c.draw_text(
            x + 10.0,
            y + 42.0,
            &st_txt,
            1.1,
            p.primary,
            Align::Left,
        );
    }
}

fn render_action_sheet(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    is_ios: bool,
    entry: &FmEntry,
    fm: &PulihFileManager,
) {
    c.fill_rect(0.0, 0.0, PHONE_W as f32, 1068.0, with_alpha(p.scrim, 145));
    let sy = 486.0;
    let sh = 572.0; // ends at 1058.0 (< 1068.0)
    let r = if is_ios { 24.0 } else { 32.0 };
    c.fill_rrect(16.0, sy, 508.0, sh, r, p.surface_container_low);
    c.stroke_rrect(16.0, sy, 508.0, sh, r, 1.5, p.outline_variant);

    // Grabber pill
    c.fill_rrect(236.0, sy + 12.0, 68.0, 5.0, 2.5, p.outline);

    let title = trunc_to_width(&entry.name, 468.0, 1.95);
    c.draw_text(34.0, sy + 30.0, &title, 1.95, p.on_surface, Align::Left);

    let meta = format!(
        "{} | {} ({}) | {}",
        size_or_dir_label(entry),
        entry.rwx_str,
        entry.mode_octal(),
        entry.owner_str
    );
    let meta_txt = trunc_to_width(&meta, 468.0, 1.15);
    c.draw_text(34.0, sy + 58.0, &meta_txt, 1.15, p.on_surface_variant, Align::Left);

    let dst = &fm.panes[1 - fm.active_pane].virt_path;
    let dst_line = format!("DATE: {}  |  DEST: {}", entry.modified_full, dst);
    let dst_txt = trunc_to_width(&dst_line, 468.0, 1.1);
    c.draw_text(34.0, sy + 78.0, &dst_txt, 1.1, p.primary, Align::Left);

    let mut btns: Vec<(&str, &str, u32, u32)> = Vec::with_capacity(6);
    if is_flashable(entry) {
        btns.push((
            "fm_ov_flash",
            "FLASH ZIP IN PULIH",
            p.ios_orange,
            0xFF111114,
        ));
    } else {
        btns.push(("fm_ov_copy", "COPY TO OTHER PANE", p.primary, p.on_primary));
    }
    btns.push((
        "fm_ov_view",
        "VIEW TEXT / LOG",
        p.surface_container_high,
        p.on_surface,
    ));
    btns.push((
        "fm_ov_chmod",
        "CHMOD (9-BIT RWX)",
        p.secondary_container,
        p.on_secondary_container,
    ));
    btns.push((
        "fm_ov_hash",
        "SHA-256 CHECKSUM",
        p.tertiary_container,
        p.on_tertiary_container,
    ));
    if is_flashable(entry) {
        btns.push(("fm_ov_copy", "COPY TO OTHER PANE", p.primary, p.on_primary));
    } else {
        btns.push((
            "fm_ov_move",
            "MOVE TO OTHER PANE",
            p.surface_container_high,
            p.on_surface,
        ));
    }
    btns.push(("fm_ov_del", "DELETE (SAFE GUARD)", p.error, p.on_error));

    let btn_h = 52.0;
    let btn_gap = 8.0;
    let btn_r = if is_ios { 14.0 } else { 20.0 };
    let mut by = sy + 106.0;
    for (id, lbl, bg, fg) in btns {
        c.fill_rrect(32.0, by, 476.0, btn_h, btn_r, bg);
        c.draw_text(
            270.0,
            center_text_y(by, btn_h, 1.55),
            lbl,
            1.55,
            fg,
            Align::Center,
        );
        hb.register(id, 1, 32.0, by, 476.0, btn_h);
        by += btn_h + btn_gap;
    }

    let close_y = sy + sh - 70.0;
    c.fill_rrect(32.0, close_y, 476.0, 52.0, 26.0, p.surface_container_highest);
    c.draw_text(
        270.0,
        center_text_y(close_y, 52.0, 1.65),
        "CLOSE",
        1.65,
        p.on_surface,
        Align::Center,
    );
    hb.register("fm_ov_close", 1, 32.0, close_y, 476.0, 52.0);
}

#[allow(clippy::too_many_arguments)]
fn render_chmod_sheet(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    is_ios: bool,
    path: &str,
    name: &str,
    mode: u32,
) {
    c.fill_rect(0.0, 0.0, PHONE_W as f32, 1068.0, with_alpha(p.scrim, 150));
    let sy = 368.0;
    let sh = 688.0; // ends at 1056.0 (< 1068.0)
    let r = if is_ios { 24.0 } else { 28.0 };
    c.fill_rrect(16.0, sy, 508.0, sh, r, p.surface_container_low);
    c.stroke_rrect(16.0, sy, 508.0, sh, r, 1.5, p.outline_variant);

    c.draw_text(34.0, sy + 26.0, "CHMOD PERMISSIONS", 2.0, p.on_surface, Align::Left);
    let name_txt = trunc_to_width(name, 468.0, 1.4);
    c.draw_text(34.0, sy + 58.0, &name_txt, 1.4, p.on_surface_variant, Align::Left);

    let mode_line = format!(
        "OCTAL: {:04o}  ({})  {}",
        mode & 0o777,
        mode_to_rwx(mode),
        path
    );
    let mode_txt = trunc_to_width(&mode_line, 468.0, 1.3);
    c.draw_text(34.0, sy + 84.0, &mode_txt, 1.3, p.primary, Align::Left);

    // Interactive 9-bit rwx grid
    let rows = [("OWNER", 6u32), ("GROUP", 3u32), ("OTHER", 0u32)];
    let cols = [("R", 4u32), ("W", 2u32), ("X", 1u32)];
    for (ri, (rlbl, shift)) in rows.iter().enumerate() {
        let ry = sy + 132.0 + ri as f32 * 80.0;
        c.draw_text(
            34.0,
            center_text_y(ry, 58.0, 1.55),
            rlbl,
            1.55,
            p.on_surface,
            Align::Left,
        );
        for (ci, (clbl, bit)) in cols.iter().enumerate() {
            let mask = bit << shift;
            let on = (mode & mask) != 0;
            let bx = 156.0 + ci as f32 * 116.0;
            let (bg, fg) = if on {
                (p.primary, p.on_primary)
            } else {
                (p.surface_container_high, p.on_surface_variant)
            };
            c.fill_rrect(bx, ry, 102.0, 58.0, 16.0, bg);
            c.draw_text(
                bx + 51.0,
                center_text_y(ry, 58.0, 1.8),
                clbl,
                1.8,
                fg,
                Align::Center,
            );
            let bit_idx = ri * 3 + ci;
            hb.register(format!("fm_chmod_bit_{bit_idx}"), 1, bx, ry, 102.0, 58.0);
        }
    }

    // Quick Presets
    let presets = [
        ("0644", "fm_chmod_0644", 0o644u32),
        ("0755", "fm_chmod_0755", 0o755u32),
        ("0600", "fm_chmod_0600", 0o600u32),
        ("0777", "fm_chmod_0777", 0o777u32),
    ];
    let py = sy + 404.0;
    for (i, (lbl, id, preset_val)) in presets.iter().enumerate() {
        let px = 32.0 + i as f32 * 121.0;
        let active = (mode & 0o777) == *preset_val;
        let (bg, fg) = if active {
            (p.primary_container, p.on_primary_container)
        } else {
            (p.secondary_container, p.on_secondary_container)
        };
        c.fill_rrect(px, py, 112.0, 52.0, 16.0, bg);
        c.draw_text(
            px + 56.0,
            center_text_y(py, 52.0, 1.55),
            lbl,
            1.55,
            fg,
            Align::Center,
        );
        hb.register(*id, 1, px, py, 112.0, 52.0);
    }

    // Cancel / Apply
    let by = sy + sh - 82.0;
    c.fill_rrect(32.0, by, 226.0, 60.0, 30.0, p.surface_container_highest);
    c.draw_text(
        145.0,
        center_text_y(by, 60.0, 1.7),
        "CANCEL",
        1.7,
        p.on_surface,
        Align::Center,
    );
    hb.register("fm_ov_close", 1, 32.0, by, 226.0, 60.0);

    c.fill_rrect(282.0, by, 226.0, 60.0, 30.0, p.primary);
    c.draw_text(
        395.0,
        center_text_y(by, 60.0, 1.7),
        "APPLY CHMOD",
        1.7,
        p.on_primary,
        Align::Center,
    );
    hb.register("fm_chmod_apply", 1, 282.0, by, 226.0, 60.0);
}

#[allow(clippy::too_many_arguments)]
fn render_text_viewer(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    is_ios: bool,
    title: &str,
    lines: &[String],
    scroll: usize,
) {
    c.fill_rect(0.0, 0.0, PHONE_W as f32, 1068.0, with_alpha(p.scrim, 165));
    let r = if is_ios { 22.0 } else { 26.0 };
    c.fill_rrect(16.0, 60.0, 508.0, 996.0, r, p.surface_container_low);
    c.stroke_rrect(16.0, 60.0, 508.0, 996.0, r, 1.5, p.outline_variant);

    let line_ind = format!(
        "L{}/{}",
        (scroll + 1).min(lines.len().max(1)),
        lines.len().max(1)
    );
    let ind_w = text_width(&line_ind, 1.25);
    c.draw_text(508.0, 88.0, &line_ind, 1.25, p.on_surface_variant, Align::Right);

    let hdr = format!("VIEW: {title}");
    let hdr_txt = trunc_to_width(&hdr, (464.0 - ind_w - 14.0).max(48.0), 1.75);
    c.draw_text(34.0, 84.0, &hdr_txt, 1.75, p.primary, Align::Left);

    let box_top = 126.0;
    let box_h = 842.0;
    let box_bottom = box_top + box_h;
    c.fill_rrect(28.0, box_top, 484.0, box_h, 16.0, p.surface);
    c.set_clip_y(box_top + 6.0, box_bottom - 6.0);
    for (i, line) in lines.iter().skip(scroll).take(26).enumerate() {
        let ltxt = trunc_to_width(line, 456.0, 1.25);
        c.draw_text(
            40.0,
            142.0 + i as f32 * 31.0,
            &ltxt,
            1.25,
            p.on_surface,
            Align::Left,
        );
    }
    c.clear_clip();

    draw_thin_scrollbar(
        c,
        p,
        504.0,
        142.0,
        26.0 * 31.0,
        lines.len() as f32 * 31.0,
        scroll as f32 * 31.0,
    );

    let by = 984.0;
    let bh = 56.0;
    c.fill_rrect(28.0, by, 484.0, bh, 22.0, p.primary);
    c.draw_text(
        270.0,
        center_text_y(by, bh, 1.55),
        "CLOSE",
        1.55,
        p.on_primary,
        Align::Center,
    );
    hb.register("fm_ov_close", 1, 28.0, by, 484.0, bh);
}

#[allow(clippy::too_many_arguments)]
fn render_hash_sheet(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    is_ios: bool,
    title: &str,
    size_str: &str,
    mode_str: &str,
    sha256: &str,
) {
    c.fill_rect(0.0, 0.0, PHONE_W as f32, 1068.0, with_alpha(p.scrim, 160));
    let sy = 520.0;
    let sh = 448.0; // ends at 968.0 (< 1068.0)
    let r = if is_ios { 24.0 } else { 28.0 };
    c.fill_rrect(16.0, sy, 508.0, sh, r, p.surface_container_low);
    c.stroke_rrect(16.0, sy, 508.0, sh, r, 1.5, p.outline_variant);

    c.draw_text(36.0, sy + 30.0, "SHA-256 VERIFICATION", 1.95, p.primary, Align::Left);
    let title_txt = trunc_to_width(title, 468.0, 1.5);
    c.draw_text(36.0, sy + 68.0, &title_txt, 1.5, p.on_surface, Align::Left);
    let info = format!("SIZE: {size_str}  |  MODE: {mode_str}");
    let info_txt = trunc_to_width(&info, 468.0, 1.3);
    c.draw_text(
        36.0,
        sy + 98.0,
        &info_txt,
        1.3,
        p.on_surface_variant,
        Align::Left,
    );

    c.fill_rrect(32.0, sy + 142.0, 476.0, 148.0, 18.0, p.surface);
    let h1: String = sha256.chars().take(32).collect();
    let h2: String = sha256.chars().skip(32).take(32).collect();
    c.draw_text(48.0, sy + 182.0, &h1, 1.4, p.on_surface, Align::Left);
    c.draw_text(48.0, sy + 222.0, &h2, 1.4, p.on_surface, Align::Left);

    let done_y = sy + sh - 86.0;
    c.fill_rrect(32.0, done_y, 476.0, 62.0, 31.0, p.primary);
    c.draw_text(
        270.0,
        center_text_y(done_y, 62.0, 1.8),
        "DONE",
        1.8,
        p.on_primary,
        Align::Center,
    );
    hb.register("fm_ov_close", 1, 32.0, done_y, 476.0, 62.0);
}

pub fn handle_files_touch(fm: &mut PulihFileManager, id: &str) -> Option<String> {
    if !id.starts_with("fm_") {
        return None;
    }
    match id {
        "fm_toggle_select" => {
            fm.toggle_multi_select();
            Some(fm.status_msg.clone())
        }
        "fm_sel_all" => {
            fm.select_all_active_pane();
            Some(fm.status_msg.clone())
        }
        "fm_sel_none" => {
            fm.clear_selection();
            Some(fm.status_msg.clone())
        }
        "fm_sel_copy" => {
            fm.copy_selected_to_other_pane();
            Some(fm.status_msg.clone())
        }
        "fm_sel_move" => {
            fm.move_selected_to_other_pane();
            Some(fm.status_msg.clone())
        }
        "fm_sel_del" => {
            fm.delete_selected();
            Some(fm.status_msg.clone())
        }
        "fm_sel_flash" => {
            let zips = fm.selected_zips();
            if zips.is_empty() {
                fm.status_msg = "No .zip/.img files selected to flash".to_string();
                Some(fm.status_msg.clone())
            } else {
                fm.clear_selection();
                Some(format!("FLASH_QUEUE:{}", zips.join("\n")))
            }
        }
        "fm_toggle_dual" => {
            fm.toggle_dual_pane();
            Some(fm.status_msg.clone())
        }
        "fm_sort" => {
            fm.cycle_sort();
            Some(fm.status_msg.clone())
        }
        "fm_toggle_hidden" => {
            fm.toggle_hidden();
            Some(fm.status_msg.clone())
        }
        "fm_mkdir" => {
            fm.mkdir_in_active();
            Some(fm.status_msg.clone())
        }
        "fm_pane_0" => {
            fm.active_pane = 0;
            fm.status_msg = format!("Active: L ({})", fm.panes[0].virt_path);
            Some(fm.status_msg.clone())
        }
        "fm_pane_1" => {
            fm.active_pane = 1;
            fm.status_msg = format!("Active: R ({})", fm.panes[1].virt_path);
            Some(fm.status_msg.clone())
        }
        "fm_up_0" => {
            fm.navigate_up(0);
            Some(fm.status_msg.clone())
        }
        "fm_up_1" => {
            fm.navigate_up(1);
            Some(fm.status_msg.clone())
        }
        "fm_act_copy" | "fm_ov_copy" => {
            fm.copy_selected_to_other();
            Some(fm.status_msg.clone())
        }
        "fm_act_move" | "fm_ov_move" => {
            fm.move_selected_to_other();
            Some(fm.status_msg.clone())
        }
        "fm_act_chmod" | "fm_ov_chmod" => {
            fm.open_chmod_sheet();
            Some(fm.status_msg.clone())
        }
        "fm_act_more" => {
            fm.open_action_sheet();
            Some(fm.status_msg.clone())
        }
        "fm_ov_close" => {
            fm.close_overlay();
            Some("Closed overlay".into())
        }
        "fm_ov_flash" => {
            let name = fm.selected_entry().map(|e| e.name.clone());
            fm.close_overlay();
            if let Some(n) = name {
                return Some(format!("FLASH_ZIP:{n}"));
            }
            Some("Flash".into())
        }
        "fm_ov_view" => {
            fm.open_text_viewer();
            Some(fm.status_msg.clone())
        }
        "fm_ov_hash" => {
            fm.open_hash_sheet();
            Some(fm.status_msg.clone())
        }
        "fm_ov_del" => {
            fm.delete_selected();
            Some(fm.status_msg.clone())
        }
        "fm_chmod_0644" | "fm_chmod_0755" | "fm_chmod_0600" | "fm_chmod_0777" => {
            let preset = match id {
                "fm_chmod_0644" => 0o644,
                "fm_chmod_0755" => 0o755,
                "fm_chmod_0600" => 0o600,
                _ => 0o777,
            };
            if let FmOverlay::ChmodSheet { mode_bits, .. } = &mut fm.overlay {
                *mode_bits = preset;
            }
            Some(format!("Preset {:04o}", preset))
        }
        "fm_chmod_apply" => {
            fm.apply_chmod();
            Some(fm.status_msg.clone())
        }
        _ => {
            if let Some(r_s) = id.strip_prefix("fm_root_") {
                if let Ok(idx) = r_s.parse::<usize>() {
                    if let Some(target) = PulihFileManager::root_bookmarks().get(idx).copied() {
                        fm.navigate_to(fm.active_pane, target);
                        return Some(fm.status_msg.clone());
                    }
                }
            } else if let Some(rest) = id.strip_prefix("fm_chk_") {
                let mut sp = rest.split('_');
                if let (Some(p_s), Some(r_s)) = (sp.next(), sp.next()) {
                    if let (Ok(pane), Ok(vis)) = (p_s.parse::<usize>(), r_s.parse::<usize>()) {
                        let p = pane.min(1);
                        let row = fm.panes[p].scroll + vis;
                        fm.active_pane = p;
                        if let Some(virt) = fm.entry_virt_path(p, row) {
                            fm.toggle_select(&virt);
                            return Some(fm.status_msg.clone());
                        }
                    }
                }
            } else if let Some(rest) = id.strip_prefix("fm_row_") {
                let mut sp = rest.split('_');
                if let (Some(p_s), Some(r_s)) = (sp.next(), sp.next()) {
                    if let (Ok(pane), Ok(vis)) = (p_s.parse::<usize>(), r_s.parse::<usize>()) {
                        let p = pane.min(1);
                        let row = fm.panes[p].scroll + vis;
                        fm.select_or_open_row(p, row);
                        return Some(fm.status_msg.clone());
                    }
                }
            } else if let Some(b_s) = id.strip_prefix("fm_chmod_bit_") {
                if let Ok(bit_idx) = b_s.parse::<usize>() {
                    let masks = [
                        0o400u32, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001,
                    ];
                    if let Some(&mask) = masks.get(bit_idx) {
                        fm.toggle_chmod_bit(mask);
                        return Some(fm.status_msg.clone());
                    }
                }
            }
            None
        }
    }
}
