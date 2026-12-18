// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Pulih Recovery interactive screens: Wipe & Format, Padat ZSTD Backup,
//! and ADB Sideload & FastbootD (`ui_recovery_screens.rs`).

use crate::{with_alpha, Align, Canvas, HitBoxRegistry, Palette, UiSystem, PHONE_W};

const IOS_BLUE: u32 = 0xFF0A84FF;
const IOS_BLUE_TEXT: u32 = 0xFF64D2FF;
const IOS_RED: u32 = 0xFFFF453A;
const WHITE: u32 = 0xFFFFFFFF;

struct StyleTokens {
    is_ios: bool,
    header_r: f32,
    card_r: f32,
    row_r: f32,
    chip_r: f32,
    btn_r: f32,
    small_btn_r: f32,
    sheet_r: f32,
    accent: u32,
    on_accent: u32,
    danger: u32,
    on_danger: u32,
    secondary_bg: u32,
    secondary_fg: u32,
    tertiary_bg: u32,
    tertiary_fg: u32,
    progress_fg: u32,
    card_border: u32,
}

fn style_tokens(p: &Palette, system: UiSystem) -> StyleTokens {
    let is_ios = matches!(system, UiSystem::IosStyle);
    if is_ios {
        StyleTokens {
            is_ios: true,
            header_r: 14.0,
            card_r: 14.0,
            row_r: 12.0,
            chip_r: 9.0,
            btn_r: 14.0,
            small_btn_r: 11.0,
            sheet_r: 20.0,
            accent: IOS_BLUE,
            on_accent: WHITE,
            danger: IOS_RED,
            on_danger: WHITE,
            secondary_bg: with_alpha(IOS_BLUE, 46),
            secondary_fg: IOS_BLUE_TEXT,
            tertiary_bg: with_alpha(p.ios_green, 44),
            tertiary_fg: p.ios_green,
            progress_fg: p.ios_green,
            card_border: with_alpha(p.outline, 68),
        }
    } else {
        StyleTokens {
            is_ios: false,
            header_r: 26.0,
            card_r: 22.0,
            row_r: 20.0,
            chip_r: 22.0,
            btn_r: 33.0,
            small_btn_r: 23.0,
            sheet_r: 30.0,
            accent: p.primary,
            on_accent: p.on_primary,
            danger: p.error,
            on_danger: p.on_error,
            secondary_bg: p.secondary_container,
            secondary_fg: p.on_secondary_container,
            tertiary_bg: p.tertiary_container,
            tertiary_fg: p.on_tertiary_container,
            progress_fg: p.primary,
            card_border: with_alpha(p.primary, 130),
        }
    }
}

fn center_y(y: f32, h: f32, scale: f32) -> f32 {
    y + (h - 7.0 * scale) * 0.5
}

fn clip_text(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars <= 2 {
        s.chars().take(max_chars).collect()
    } else {
        let mut out: String = s.chars().take(max_chars - 2).collect();
        out.push_str("..");
        out
    }
}

fn draw_card(
    c: &mut Canvas,
    p: &Palette,
    st: &StyleTokens,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    r: f32,
    selected: bool,
) {
    let bg = if selected {
        with_alpha(st.accent, if st.is_ios { 32 } else { 42 })
    } else {
        p.surface_container
    };
    c.fill_rrect(x, y, w, h, r, bg);
    if st.is_ios {
        let stroke = if selected {
            with_alpha(st.accent, 150)
        } else {
            st.card_border
        };
        c.stroke_rrect(x, y, w, h, r, 1.0, stroke);
    } else if selected {
        c.stroke_rrect(x, y, w, h, r, 1.5, st.card_border);
    }
}

fn draw_sw(c: &mut Canvas, p: &Palette, system: UiSystem, x: f32, y: f32, on: bool) {
    let is_ios = matches!(system, UiSystem::IosStyle);
    let track = if on {
        if is_ios { p.ios_green } else { p.primary }
    } else if is_ios {
        with_alpha(p.outline, 80)
    } else {
        p.surface_container_highest
    };
    c.fill_rrect(x, y, 74.0, 38.0, 19.0, track);
    if !on && !is_ios {
        c.stroke_rrect(x, y, 74.0, 38.0, 19.0, 2.0, p.outline);
    }
    if is_ios {
        let kx = if on { x + 55.0 } else { x + 19.0 };
        c.fill_circle(kx, y + 19.0, 15.0, WHITE);
    } else {
        let kx = if on { x + 54.0 } else { x + 20.0 };
        let kr = if on { 14.0 } else { 10.0 };
        c.fill_circle(kx, y + 19.0, kr, if on { p.on_primary } else { p.outline });
    }
}

fn draw_header(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    tk: &StyleTokens,
    back_id: &str,
    title: &str,
) {
    draw_card(c, p, tk, 16.0, 48.0, 508.0, 72.0, tk.header_r, false);
    let back_r = if tk.is_ios { 11.0 } else { 18.0 };
    c.fill_rrect(28.0, 62.0, 84.0, 44.0, back_r, tk.secondary_bg);
    c.draw_text(
        70.0,
        center_y(62.0, 44.0, 1.45),
        "< HOME",
        1.45,
        tk.secondary_fg,
        Align::Center,
    );
    hb.register(back_id, 0, 28.0, 62.0, 84.0, 44.0);
    c.draw_text(
        126.0,
        center_y(48.0, 72.0, 2.15),
        title,
        2.15,
        p.on_surface,
        Align::Left,
    );
}

// ============================================================================
// 1. Wipe & Format Screen
// ============================================================================

#[derive(Clone, Debug)]
pub(crate) struct WipeState {
    pub partitions: [bool; 5],
    pub fs_type: usize,
    pub confirm_sheet: bool,
    pub progress: f32,
    pub status_msg: String,
}

impl Default for WipeState {
    fn default() -> Self {
        Self {
            partitions: [true, true, false, false, false],
            fs_type: 0,
            confirm_sheet: false,
            progress: 0.0,
            status_msg: "Select partitions to wipe or format /data".to_string(),
        }
    }
}

pub(crate) fn render_wipe_screen(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    system: UiSystem,
    st: &WipeState,
) {
    let tk = style_tokens(p, system);

    // Status bar (540px safe: "09:30" ~54px left, "WIPE & FORMAT | ONYX" ~186px right)
    c.draw_text(20.0, 18.0, "09:30", 1.8, p.on_surface, Align::Left);
    c.draw_text(520.0, 18.0, "WIPE & FORMAT | ONYX", 1.55, p.on_surface_variant, Align::Right);

    draw_header(c, hb, p, &tk, "wipe_back", "WIPE & FORMAT");

    let parts = [
        ("Dalvik / ART Cache", "EXT4 | 1.8 GB"),
        ("Cache Partition", "EXT4 | 384 MB"),
        ("Data (Keep Internal)", "F2FS | 12.4 GB"),
        ("Internal Storage", "F2FS | 184.2 GB"),
        ("Metadata", "EXT4 | 16 MB"),
    ];
    for (i, (name, meta)) in parts.iter().enumerate() {
        let ry = 138.0 + i as f32 * 88.0;
        let on = st.partitions[i];
        draw_card(c, p, &tk, 16.0, ry, 508.0, 78.0, tk.row_r, on);
        c.draw_text(34.0, ry + 18.0, name, 1.8, p.on_surface, Align::Left);
        c.draw_text(34.0, ry + 48.0, meta, 1.35, p.on_surface_variant, Align::Left);
        draw_sw(c, p, system, 434.0, ry + 20.0, on);
        hb.register(format!("wipe_part_{i}"), 0, 16.0, ry, 508.0, 78.0);
    }

    // Filesystem selector (M3 expressive chips vs iOS segmented control)
    c.draw_text(22.0, 592.0, "TARGET FILESYSTEM", 1.4, p.on_surface_variant, Align::Left);
    let fss = ["F2FS", "EXT4", "EROFS"];
    if tk.is_ios {
        c.fill_rrect(16.0, 620.0, 508.0, 52.0, 12.0, p.surface_container_highest);
        c.stroke_rrect(16.0, 620.0, 508.0, 52.0, 12.0, 1.0, tk.card_border);
    }
    for (i, lbl) in fss.iter().enumerate() {
        let fx = if tk.is_ios {
            20.0 + i as f32 * 168.0
        } else {
            16.0 + i as f32 * 172.0
        };
        let fw = 164.0;
        let fy = if tk.is_ios { 624.0 } else { 620.0 };
        let fh = if tk.is_ios { 44.0 } else { 50.0 };
        let on = st.fs_type == i;
        if on {
            c.fill_rrect(fx, fy, fw, fh, tk.chip_r, tk.accent);
        } else if !tk.is_ios {
            c.fill_rrect(fx, fy, fw, fh, tk.chip_r, p.surface_container_high);
        }
        c.draw_text(
            fx + fw * 0.5,
            center_y(fy, fh, 1.65),
            lbl,
            1.65,
            if on { tk.on_accent } else { p.on_surface },
            Align::Center,
        );
        hb.register(format!("wipe_fs_{i}"), 0, fx, fy, fw, fh);
    }

    // Progress card
    draw_card(c, p, &tk, 16.0, 692.0, 508.0, 136.0, tk.card_r, false);
    let pct = (st.progress.clamp(0.0, 1.0) * 100.0).round() as u32;
    let status_clip = clip_text(&st.status_msg, 46);
    c.draw_text(34.0, 714.0, &status_clip, 1.38, p.on_surface, Align::Left);
    c.draw_text(506.0, 714.0, &format!("{pct}%"), 1.5, tk.accent, Align::Right);
    c.draw_wavy_progress(
        34.0,
        772.0,
        472.0,
        st.progress.clamp(0.0, 1.0),
        tk.progress_fg,
        p.surface_container_highest,
    );

    // Actions (Layer 0, >= 44px height, 16px horizontal gap)
    c.fill_rrect(16.0, 854.0, 246.0, 66.0, tk.btn_r, tk.accent);
    c.draw_text(
        139.0,
        center_y(854.0, 66.0, 1.75),
        "WIPE SELECTED",
        1.75,
        tk.on_accent,
        Align::Center,
    );
    hb.register("wipe_run", 0, 16.0, 854.0, 246.0, 66.0);

    c.fill_rrect(278.0, 854.0, 246.0, 66.0, tk.btn_r, tk.danger);
    c.draw_text(
        401.0,
        center_y(854.0, 66.0, 1.75),
        "FORMAT DATA",
        1.75,
        tk.on_danger,
        Align::Center,
    );
    hb.register("wipe_format_open", 0, 278.0, 854.0, 246.0, 66.0);

    // Layer 1 Confirmation Sheet (non-overlapping hitboxes, >= 44px height, zero clipping)
    if st.confirm_sheet {
        c.fill_rect(0.0, 0.0, PHONE_W as f32, 1068.0, with_alpha(p.scrim, 175));
        c.fill_rrect(20.0, 560.0, 500.0, 400.0, tk.sheet_r, p.surface_container_low);
        if tk.is_ios {
            c.stroke_rrect(20.0, 560.0, 500.0, 400.0, tk.sheet_r, 1.0, tk.card_border);
        }
        // Top grabber handle
        c.fill_rrect(240.0, 574.0, 60.0, 5.0, 2.5, with_alpha(p.outline, 150));

        c.draw_text(40.0, 600.0, "CONFIRM FORMAT /DATA", 2.05, tk.danger, Align::Left);
        c.draw_text(40.0, 644.0, "ERASES ALL APPS, FBE KEYS & STORAGE!", 1.42, p.on_surface, Align::Left);

        // Info callout box
        let box_r = if tk.is_ios { 12.0 } else { 18.0 };
        c.fill_rrect(36.0, 690.0, 468.0, 132.0, box_r, p.surface_container);
        c.stroke_rrect(36.0, 690.0, 468.0, 132.0, box_r, 1.0, with_alpha(tk.danger, 120));
        c.draw_text(54.0, 712.0, &format!("FILESYSTEM: {}", fss[st.fs_type]), 1.6, tk.accent, Align::Left);
        c.draw_text(54.0, 748.0, "TARGET: /data + /sdcard (FBE)", 1.4, p.on_surface, Align::Left);
        c.draw_text(54.0, 782.0, "THIS ACTION CANNOT BE UNDONE.", 1.35, p.on_surface_variant, Align::Left);

        let sheet_btn_r = if tk.is_ios { 14.0 } else { 31.0 };
        c.fill_rrect(36.0, 868.0, 220.0, 62.0, sheet_btn_r, p.surface_container_highest);
        c.draw_text(146.0, center_y(868.0, 62.0, 1.75), "CANCEL", 1.75, p.on_surface, Align::Center);
        hb.register("wipe_confirm_cancel", 1, 36.0, 868.0, 220.0, 62.0);

        c.fill_rrect(284.0, 868.0, 220.0, 62.0, sheet_btn_r, tk.danger);
        c.draw_text(394.0, center_y(868.0, 62.0, 1.75), "FORMAT NOW", 1.75, tk.on_danger, Align::Center);
        hb.register("wipe_confirm_exec", 1, 284.0, 868.0, 220.0, 62.0);
    }
}

pub(crate) fn handle_wipe_touch(st: &mut WipeState, id: &str) -> Option<String> {
    if !id.starts_with("wipe_") {
        return None;
    }
    match id {
        "wipe_back" => Some("NAV_HOME".into()),
        "wipe_run" => {
            let n = st.partitions.iter().filter(|&&b| b).count();
            st.progress = if n > 0 { 1.0 } else { 0.0 };
            st.status_msg = if n > 0 {
                format!("Wiped {n} partition(s) cleanly")
            } else {
                "Select a partition first".into()
            };
            Some(st.status_msg.clone())
        }
        "wipe_format_open" => {
            st.confirm_sheet = true;
            Some("Open Format Confirm".into())
        }
        "wipe_confirm_cancel" => {
            st.confirm_sheet = false;
            st.status_msg = "Format cancelled".into();
            Some(st.status_msg.clone())
        }
        "wipe_confirm_exec" => {
            st.confirm_sheet = false;
            st.progress = 1.0;
            st.status_msg = "Formatted /data cleanly! Reboot recovery.".into();
            Some(st.status_msg.clone())
        }
        _ => {
            if let Some(s) = id.strip_prefix("wipe_part_") {
                if let Ok(i) = s.parse::<usize>() {
                    if i < 5 {
                        st.partitions[i] = !st.partitions[i];
                        st.progress = 0.0;
                        return Some(format!("Wipe partition {i}: {}", st.partitions[i]));
                    }
                }
            } else if let Some(s) = id.strip_prefix("wipe_fs_") {
                if let Ok(i) = s.parse::<usize>() {
                    if i < 3 {
                        st.fs_type = i;
                        return Some(format!("FS index: {i}"));
                    }
                }
            }
            None
        }
    }
}

// ============================================================================
// 2. Padat ZSTD Backup & Restore Screen
// ============================================================================

#[derive(Clone, Debug)]
pub(crate) struct BackupState {
    pub partitions: [bool; 5],
    pub compression: usize,
    pub snapshots: Vec<(String, String)>,
    pub progress: f32,
    pub status_msg: String,
    counter: u32,
}

impl Default for BackupState {
    fn default() -> Self {
        Self {
            partitions: [true, true, true, false, false],
            compression: 0,
            snapshots: vec![
                ("2026-12-15_onyx_slotA".into(), "224 MB ZSTD".into()),
                ("2026-12-10_yasvara_16".into(), "1.9 GB ZSTD".into()),
            ],
            progress: 0.0,
            status_msg: "Padat ZSTD Backup ready".into(),
            counter: 1,
        }
    }
}

pub(crate) fn render_backup_screen(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    system: UiSystem,
    st: &BackupState,
) {
    let tk = style_tokens(p, system);

    // Status bar
    c.draw_text(20.0, 18.0, "09:30", 1.8, p.on_surface, Align::Left);
    c.draw_text(520.0, 18.0, "PADAT ZSTD BACKUP", 1.55, p.on_surface_variant, Align::Right);

    draw_header(c, hb, p, &tk, "bk_back", "PADAT BACKUP");

    let specs = [
        ("Boot", "192 MB"),
        ("Init_Boot", "8 MB"),
        ("DTBO", "24 MB"),
        ("Super", "4.8 GB"),
        ("Data", "12.4 GB"),
    ];
    for (i, (name, sz)) in specs.iter().enumerate() {
        let ry = 132.0 + i as f32 * 64.0;
        let on = st.partitions[i];
        draw_card(c, p, &tk, 16.0, ry, 508.0, 56.0, tk.row_r, on);
        c.draw_text(34.0, center_y(ry, 56.0, 1.7), name, 1.7, p.on_surface, Align::Left);
        c.draw_text(414.0, center_y(ry, 56.0, 1.5), sz, 1.5, p.on_surface_variant, Align::Right);
        draw_sw(c, p, system, 434.0, ry + 9.0, on);
        hb.register(format!("bk_part_{i}"), 0, 16.0, ry, 508.0, 56.0);
    }

    // Compression selector (M3 chips vs iOS segmented control)
    let comps = ["ZSTD FAST", "ZSTD ULTRA", "RAW"];
    if tk.is_ios {
        c.fill_rrect(16.0, 464.0, 508.0, 50.0, 12.0, p.surface_container_highest);
        c.stroke_rrect(16.0, 464.0, 508.0, 50.0, 12.0, 1.0, tk.card_border);
    }
    for (i, lbl) in comps.iter().enumerate() {
        let cx = if tk.is_ios {
            20.0 + i as f32 * 168.0
        } else {
            16.0 + i as f32 * 172.0
        };
        let cw = 164.0;
        let cy = if tk.is_ios { 467.0 } else { 466.0 };
        let ch = if tk.is_ios { 44.0 } else { 46.0 };
        let on = st.compression == i;
        if on {
            c.fill_rrect(cx, cy, cw, ch, tk.chip_r, tk.accent);
        } else if !tk.is_ios {
            c.fill_rrect(cx, cy, cw, ch, tk.chip_r, p.surface_container_high);
        }
        c.draw_text(
            cx + cw * 0.5,
            center_y(cy, ch, 1.45),
            lbl,
            1.45,
            if on { tk.on_accent } else { p.on_surface },
            Align::Center,
        );
        hb.register(format!("bk_comp_{i}"), 0, cx, cy, cw, ch);
    }

    c.draw_text(22.0, 530.0, "SNAPSHOTS", 1.4, p.on_surface_variant, Align::Left);
    if st.snapshots.is_empty() {
        draw_card(c, p, &tk, 16.0, 556.0, 508.0, 80.0, tk.row_r, false);
        c.draw_text(
            270.0,
            center_y(556.0, 80.0, 1.45),
            "No snapshots saved yet",
            1.45,
            p.on_surface_variant,
            Align::Center,
        );
    } else {
        for (i, (name, meta)) in st.snapshots.iter().take(3).enumerate() {
            let sy = 556.0 + i as f32 * 90.0;
            draw_card(c, p, &tk, 16.0, sy, 508.0, 80.0, tk.row_r, false);
            let name_clip = clip_text(name, 30);
            let meta_clip = clip_text(meta, 34);
            c.draw_text(32.0, sy + 18.0, &name_clip, 1.5, p.on_surface, Align::Left);
            c.draw_text(32.0, sy + 48.0, &meta_clip, 1.35, p.on_surface_variant, Align::Left);

            // Action buttons: 46px height (>= 44px touch target), 10px horizontal gap
            c.fill_rrect(334.0, sy + 17.0, 102.0, 46.0, tk.small_btn_r, tk.secondary_bg);
            c.draw_text(
                385.0,
                center_y(sy + 17.0, 46.0, 1.35),
                "RESTORE",
                1.35,
                tk.secondary_fg,
                Align::Center,
            );
            hb.register(format!("bk_restore_{i}"), 0, 334.0, sy + 17.0, 102.0, 46.0);

            c.fill_rrect(446.0, sy + 17.0, 66.0, 46.0, tk.small_btn_r, tk.danger);
            c.draw_text(
                479.0,
                center_y(sy + 17.0, 46.0, 1.35),
                "DEL",
                1.35,
                tk.on_danger,
                Align::Center,
            );
            hb.register(format!("bk_del_{i}"), 0, 446.0, sy + 17.0, 66.0, 46.0);
        }
    }

    // Status & progress card
    draw_card(c, p, &tk, 16.0, 834.0, 508.0, 94.0, tk.card_r, false);
    let status_clip = clip_text(&st.status_msg, 52);
    c.draw_text(34.0, 850.0, &status_clip, 1.35, tk.accent, Align::Left);
    c.draw_wavy_progress(
        34.0,
        888.0,
        472.0,
        st.progress.clamp(0.0, 1.0),
        tk.progress_fg,
        p.surface_container_highest,
    );

    c.fill_rrect(16.0, 946.0, 508.0, 66.0, tk.btn_r, tk.accent);
    c.draw_text(
        270.0,
        center_y(946.0, 66.0, 1.85),
        "CREATE BACKUP SNAPSHOT",
        1.85,
        tk.on_accent,
        Align::Center,
    );
    hb.register("bk_create", 0, 16.0, 946.0, 508.0, 66.0);
}

pub(crate) fn handle_backup_touch(st: &mut BackupState, id: &str) -> Option<String> {
    if !id.starts_with("bk_") {
        return None;
    }
    match id {
        "bk_back" => Some("NAV_HOME".into()),
        "bk_create" => {
            let selected = st.partitions.iter().filter(|&&b| b).count();
            if selected == 0 {
                st.progress = 0.0;
                st.status_msg = "Select at least 1 partition".into();
                return Some(st.status_msg.clone());
            }
            let tag = ["ZSTD", "ZSTD-U", "RAW"][st.compression];
            let name = format!("2026-12-15_snap_{}", st.counter);
            st.counter += 1;
            st.snapshots.insert(0, (name.clone(), format!("312 MB {tag}")));
            st.progress = 1.0;
            st.status_msg = format!("Backup created: {name}");
            Some(st.status_msg.clone())
        }
        _ => {
            if let Some(s) = id.strip_prefix("bk_part_") {
                if let Ok(i) = s.parse::<usize>() {
                    if i < 5 {
                        st.partitions[i] = !st.partitions[i];
                        return Some(format!("Backup part {i}: {}", st.partitions[i]));
                    }
                }
            } else if let Some(s) = id.strip_prefix("bk_comp_") {
                if let Ok(i) = s.parse::<usize>() {
                    if i < 3 {
                        st.compression = i;
                        return Some(format!("Compression: {i}"));
                    }
                }
            } else if let Some(s) = id.strip_prefix("bk_restore_") {
                if let Ok(i) = s.parse::<usize>() {
                    if let Some((n, _)) = st.snapshots.get(i) {
                        st.progress = 1.0;
                        st.status_msg = format!("Restored {n}");
                        return Some(st.status_msg.clone());
                    }
                }
            } else if let Some(s) = id.strip_prefix("bk_del_") {
                if let Ok(i) = s.parse::<usize>() {
                    if i < st.snapshots.len() {
                        let (n, _) = st.snapshots.remove(i);
                        st.status_msg = format!("Deleted {n}");
                        return Some(st.status_msg.clone());
                    }
                }
            }
            None
        }
    }
}

// ============================================================================
// 3. ADB Sideload & FastbootD Screen
// ============================================================================

#[derive(Clone, Debug)]
pub(crate) struct AdbState {
    pub sideload_active: bool,
    pub wipe_dalvik: bool,
    pub wipe_cache: bool,
    pub progress: f32,
    pub logs: Vec<String>,
}

impl Default for AdbState {
    fn default() -> Self {
        Self {
            sideload_active: false,
            wipe_dalvik: true,
            wipe_cache: true,
            progress: 0.0,
            logs: vec![
                "[ADB] Pulih minadbd ready (USB-C 3.2)".into(),
                "[SYS] Run: adb sideload yasvara.zip".into(),
            ],
        }
    }
}

pub(crate) fn render_adb_screen(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    p: &Palette,
    system: UiSystem,
    st: &AdbState,
) {
    let tk = style_tokens(p, system);

    // Status bar
    c.draw_text(20.0, 18.0, "09:30", 1.8, p.on_surface, Align::Left);
    c.draw_text(520.0, 18.0, "USB-C 3.2 | ADB", 1.55, p.on_surface_variant, Align::Right);

    draw_header(c, hb, p, &tk, "adb_back", "ADB SIDELOAD");

    // Switches card (full-width 52px hitboxes, 14px gap, subtle divider)
    draw_card(c, p, &tk, 16.0, 138.0, 508.0, 132.0, tk.card_r, false);
    c.draw_text(34.0, center_y(144.0, 52.0, 1.75), "Wipe Dalvik / ART", 1.75, p.on_surface, Align::Left);
    draw_sw(c, p, system, 434.0, 151.0, st.wipe_dalvik);
    hb.register("adb_sw_dalvik", 0, 16.0, 144.0, 508.0, 52.0);

    c.fill_rect(34.0, 203.0, 472.0, 1.0, with_alpha(p.outline, 55));

    c.draw_text(34.0, center_y(210.0, 52.0, 1.75), "Wipe Cache", 1.75, p.on_surface, Align::Left);
    draw_sw(c, p, system, 434.0, 217.0, st.wipe_cache);
    hb.register("adb_sw_cache", 0, 16.0, 210.0, 508.0, 52.0);

    // Progress card
    draw_card(c, p, &tk, 16.0, 288.0, 508.0, 194.0, tk.card_r, false);
    let pct = (st.progress.clamp(0.0, 1.0) * 100.0).round() as u32;
    c.draw_text(34.0, 310.0, "SIDELOAD PROGRESS", 1.5, p.on_surface_variant, Align::Left);
    c.draw_text(506.0, 310.0, &format!("{pct}%"), 1.85, tk.accent, Align::Right);
    c.draw_wavy_progress(
        34.0,
        362.0,
        472.0,
        st.progress.clamp(0.0, 1.0),
        tk.progress_fg,
        p.surface_container_highest,
    );

    let (tbg, tfg, tlbl) = if st.sideload_active {
        (tk.danger, tk.on_danger, "STOP SIDELOAD")
    } else {
        (tk.accent, tk.on_accent, "START SIDELOAD")
    };
    let adb_btn_r = if tk.is_ios { 14.0 } else { 29.0 };
    c.fill_rrect(32.0, 404.0, 314.0, 58.0, adb_btn_r, tbg);
    c.draw_text(189.0, center_y(404.0, 58.0, 1.65), tlbl, 1.65, tfg, Align::Center);
    hb.register("adb_toggle_sideload", 0, 32.0, 404.0, 314.0, 58.0);

    c.fill_rrect(358.0, 404.0, 150.0, 58.0, adb_btn_r, tk.tertiary_bg);
    c.draw_text(433.0, center_y(404.0, 58.0, 1.5), "STEP +25%", 1.5, tk.tertiary_fg, Align::Center);
    hb.register("adb_step", 0, 358.0, 404.0, 150.0, 58.0);

    // FastbootD / Reboot row (62px height >= 44px, 8px gaps)
    let modes = [
        ("adb_fastbootd", "FASTBOOTD", tk.secondary_bg, tk.secondary_fg),
        ("adb_bootloader", "BOOTLOADER", p.surface_container_high, p.on_surface),
        ("adb_edl", "EDL 9008", tk.danger, tk.on_danger),
    ];
    let mode_r = if tk.is_ios { 12.0 } else { 20.0 };
    for (i, (id, lbl, bg, fg)) in modes.iter().enumerate() {
        let mx = 16.0 + i as f32 * 172.0;
        c.fill_rrect(mx, 502.0, 164.0, 62.0, mode_r, *bg);
        if tk.is_ios && i == 1 {
            c.stroke_rrect(mx, 502.0, 164.0, 62.0, mode_r, 1.0, tk.card_border);
        }
        c.draw_text(mx + 82.0, center_y(502.0, 62.0, 1.45), lbl, 1.45, *fg, Align::Center);
        hb.register(*id, 0, mx, 502.0, 164.0, 62.0);
    }

    // Console (472px inner width -> at scale 1.35, 8.1px/char -> 54 chars max = 437.4px)
    c.fill_rrect(16.0, 584.0, 508.0, 466.0, tk.card_r, p.surface_container_low);
    if tk.is_ios {
        c.stroke_rrect(16.0, 584.0, 508.0, 466.0, tk.card_r, 1.0, tk.card_border);
    }
    c.draw_text(34.0, 606.0, "LIVE ADB CONSOLE", 1.5, tk.accent, Align::Left);
    let start = st.logs.len().saturating_sub(11);
    for (i, l) in st.logs[start..].iter().enumerate() {
        let s = clip_text(l, 54);
        c.draw_text(34.0, 646.0 + i as f32 * 34.0, &s, 1.35, p.on_surface, Align::Left);
    }
}

pub(crate) fn handle_adb_touch(st: &mut AdbState, id: &str) -> Option<String> {
    if !id.starts_with("adb_") {
        return None;
    }
    match id {
        "adb_back" => Some("NAV_HOME".into()),
        "adb_sw_dalvik" => {
            st.wipe_dalvik = !st.wipe_dalvik;
            st.logs.push(format!("[OPT] Dalvik: {}", st.wipe_dalvik));
            Some("Toggle Dalvik".into())
        }
        "adb_sw_cache" => {
            st.wipe_cache = !st.wipe_cache;
            st.logs.push(format!("[OPT] Cache: {}", st.wipe_cache));
            Some("Toggle Cache".into())
        }
        "adb_toggle_sideload" => {
            st.sideload_active = !st.sideload_active;
            st.logs.push(if st.sideload_active {
                "[ADB] Sideload listening...".into()
            } else {
                "[ADB] Sideload stopped".into()
            });
            Some(if st.sideload_active {
                "ADB Sideload ON".into()
            } else {
                "ADB Sideload OFF".into()
            })
        }
        "adb_step" => {
            st.sideload_active = true;
            st.progress = if st.progress >= 1.0 {
                0.25
            } else {
                (st.progress + 0.25).min(1.0)
            };
            let pct = (st.progress * 100.0) as u32;
            st.logs.push(format!("[ADB] Serving OTA package: {pct}%"));
            if st.progress >= 1.0 {
                st.sideload_active = false;
                st.logs.push("[OK] Sideload complete (100%)".into());
            }
            Some(format!("ADB {pct}%"))
        }
        "adb_fastbootd" => {
            st.logs.push("[REBOOT] Entering userspace FastbootD".into());
            Some("FastbootD".into())
        }
        "adb_bootloader" => {
            st.logs.push("[REBOOT] Entering Bootloader".into());
            Some("Bootloader".into())
        }
        "adb_edl" => {
            st.logs.push("[REBOOT] Entering QDL EDL 9008".into());
            Some("EDL 9008".into())
        }
        _ => None,
    }
}
