// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Self-contained Android 17 Lite Mini-OS & Material 3 Expressive / iOS-style
//! Pure-Rust Recovery UI for Pulih.
//!
//! 100% `std`-only, zero external crates, and warning-free under Android Soong
//! `lints: "vendor"`. Renders into a 540x1200 virtual RGBA canvas and scales cleanly
//! at 120Hz into any physical DRM/KMS XBGR8888 framebuffer.

pub mod apps;
pub mod blur;
pub mod browser_engine;
pub mod canvas;
pub mod files_engine;
pub mod files_touch;
pub mod home_config;
pub mod home_edit;
pub mod launcher;
pub mod layers;
pub mod mini_os;
pub mod neon_blit;
pub mod palette;
pub mod physics;
pub mod qs_shade;
pub mod recents;
pub mod resampler;
pub mod screens_core;
pub mod sysui;
pub mod ui_browser;
pub mod ui_files;
pub mod ui_recovery;
pub mod widgets;

use std::fs;
use std::path::{Component, Path, PathBuf};

use browser_engine::PulihBrowser;
pub use canvas::{Align, Canvas, HitBox, HitBoxRegistry, PHONE_H, PHONE_W};
use files_engine::{FmOverlay, PulihFileManager};
use launcher::LauncherSnapshot;
use mini_os::{
    ActiveGesture, MiniOsController, EDGE_BACK_LEFT_X, EDGE_BACK_RIGHT_X, PILL_MAX_DRAG_Y,
    QS_PULL_TOP_Y, RECENTS_PULL_BOTTOM_Y,
};
pub use palette::{resolve_palette, with_alpha, NavMode, Palette, UiMode, UiSystem};
use qs_shade::QsSnapshot;
use ui_recovery::{AdbState, BackupState, WipeState};

/// Ordered horizontal swipe pager sequence:
/// Home (0) -> Files (1) -> Install (5) -> Wipe (6) -> Backup (7) -> Settings (4).
pub const MAIN_PAGER_SCREENS: [usize; 6] = [0, 1, 5, 6, 7, 4];

/// Hardware or recovery-system action triggered by a user interaction in the M3E UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceAction {
    None,
    RebootSystem,
    RebootBootloader,
    RebootRecovery,
    PowerOff,
    SwitchSlot,
    SetBrightness(u8),
    SetRefreshHz(u32),
    FlashZip(String),
    WipeData,
    WipeSelected,
    CreateBackup,
    RestoreBackup(String),
    StartAdbSideload,
    StopAdbSideload,
    StartFastbootd,
}

/// Real directory or flashable image entry shown on the Install screen (`screen == 5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallEntry {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

/// Touch gesture disambiguation state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GestureMode {
    Idle,
    Pending,
    VerticalScroll,
    HorizontalPager,
    SliderDrag,
    EdgeBack,
    QsPullDown,
    RecentsPullUp,
    RecentsScrollX,
}

/// Complete stateful Pulih Recovery Android 17 Lite Mini-OS UI model.
#[derive(Clone, Debug)]
pub struct PulihUiState {
    pub system: UiSystem,
    pub mode: UiMode,
    pub nav_mode: NavMode,
    pub recents_open: bool,
    /// 0=Launcher, 1=Files, 2=Browser, 3=Shell, 4=Settings, 5=Install, 6=Wipe, 7=Backup, 8=ADB
    pub screen: usize,
    pub os: MiniOsController,
    pub home_cfg: home_config::HomeConfig,
    pub blur_backdrop: std::cell::RefCell<blur::CachedBlurBackdrop>,
    pub gpu_active: bool,
    pub gpu_label: String,
    pub fm: PulihFileManager,
    pub browser: PulihBrowser,
    pub wipe: WipeState,
    pub backup: BackupState,
    pub adb: AdbState,

    // Real device telemetry shown on Launcher, QS Shade & Reboot sheet
    pub active_slot: String,
    pub data_free_gib: f32,
    pub battery_pct: u8,
    pub temp_c: f32,
    pub device_model: String,

    // Reboot & Power modal sheet
    pub reboot_sheet_open: bool,

    // OrangeFox / TWRP-style Install screen state
    pub install_dir: String,
    pub install_entries: Vec<InstallEntry>,
    pub install_scroll: f32,
    pub flash_queue: Vec<String>,
    pub install_log: Vec<String>,

    // Settings & display controls
    pub switch_automount: bool,
    pub slider_val: f32,
    pub refresh_hz: u32,
    pub show_hitboxes: bool,

    // Touch gesture disambiguation & viewport scroll
    pub gesture_mode: GestureMode,
    pub touch_down_x: f32,
    pub touch_down_y: f32,
    pub touch_last_x: f32,
    pub touch_last_y: f32,
    pub touch_down_id: Option<String>,
    pub scroll_y: [f32; 9],
    pub pager_drag_x: f32,

    // Animations & diagnostics
    pub anim_time: f32,
    pub transition_t: f32,
    pub ripple_x: f32,
    pub ripple_y: f32,
    pub ripple_t: f32,
    pub back_edge: i8,
    pub back_pull: f32,
    pub back_y: f32,
    pub last_action: String,
    pub last_hit_id: String,
    pub trace_log: Vec<String>,
    pub last_hitboxes: std::cell::RefCell<HitBoxRegistry>,
}

impl Default for PulihUiState {
    fn default() -> Self {
        Self::new()
    }
}

impl PulihUiState {
    /// Creates a new UI state initialized to Android 17 Lite Mini-OS (M3E Dark, Gesture Nav, Launcher).
    pub fn new() -> Self {
        let home_cfg = home_config::HomeConfig::load_default();
        let mut os = MiniOsController::new();
        os.home_page_count = home_cfg.page_count;
        let mut st = Self {
            system: UiSystem::M3Expressive,
            mode: UiMode::Dark,
            nav_mode: NavMode::Gesture,
            recents_open: false,
            screen: 0,
            os,
            home_cfg,
            blur_backdrop: std::cell::RefCell::new(blur::CachedBlurBackdrop::new()),
            gpu_active: false,
            gpu_label: "CPU FAST".to_string(),
            fm: PulihFileManager::new(),
            browser: PulihBrowser::new(),
            wipe: WipeState::default(),
            backup: BackupState::default(),
            adb: AdbState::default(),
            active_slot: "A".to_string(),
            data_free_gib: 0.0,
            battery_pct: 85,
            temp_c: 32.0,
            device_model: "Poco F7".to_string(),
            reboot_sheet_open: false,
            install_dir: "/sdcard".to_string(),
            install_entries: Vec::new(),
            install_scroll: 0.0,
            flash_queue: Vec::new(),
            install_log: Vec::new(),
            switch_automount: true,
            slider_val: 0.72,
            refresh_hz: 120,
            show_hitboxes: false,
            gesture_mode: GestureMode::Idle,
            touch_down_x: 0.0,
            touch_down_y: 0.0,
            touch_last_x: 0.0,
            touch_last_y: 0.0,
            touch_down_id: None,
            scroll_y: [0.0; 9],
            pager_drag_x: 0.0,
            anim_time: 0.0,
            transition_t: 1.0,
            ripple_x: 0.0,
            ripple_y: 0.0,
            ripple_t: 1.0,
            back_edge: 0,
            back_pull: 0.0,
            back_y: 600.0,
            last_action: "Ready (Android 17 Mini-OS)".to_string(),
            last_hit_id: "none".to_string(),
            trace_log: vec![
                "[init] Pulih OS 17 Pure-Rust Framebuffer (540x1200 RGBA @ 120Hz)".to_string(),
                "[init] Preset: M3Expressive / Dark | Screen: Launcher".to_string(),
            ],
            last_hitboxes: std::cell::RefCell::new(HitBoxRegistry::default()),
        };
        st.refresh_install_dir();
        st
    }

    /// Returns the human-readable name of the active screen from [`apps::AppManifest`].
    pub fn screen_name(&self) -> &'static str {
        apps::AppManifest::by_screen_id(self.screen)
            .map(|m| m.title)
            .unwrap_or("Home")
    }

    /// Switches to `scr` (`0..=8`), recording it in the Mini-OS LRU recent apps stack when `scr != 0`.
    pub fn open_app(&mut self, scr: usize) {
        let target = scr.min(8);
        self.screen = target;
        self.os.scroll_accum_y = 0.0;
        if target != 0 {
            self.os.record_app_open(target);
        }
        if target == 5 {
            self.refresh_install_dir();
        }
        self.sync_scroll_bounds();
        self.transition_t = 0.0;
    }

    /// Appends a trace line to the rolling recovery console log (capped at 24 lines).
    pub fn push_trace(&mut self, msg: impl Into<String>) {
        self.trace_log.push(msg.into());
        if self.trace_log.len() > 24 {
            let drain = self.trace_log.len() - 24;
            self.trace_log.drain(0..drain);
        }
    }

    /// Appends a line to the Install screen output log (capped at 24 lines).
    pub fn push_install_log(&mut self, msg: impl Into<String>) {
        self.install_log.push(msg.into());
        if self.install_log.len() > 24 {
            let drain = self.install_log.len() - 24;
            self.install_log.drain(0..drain);
        }
    }

    /// Resolves `install_dir` to a host filesystem path (handling Android `/data/media/0`
    /// fallback and non-Android VFS fallback for host testing).
    fn resolve_install_host_dir(&self, dir: &str) -> PathBuf {
        #[cfg(target_os = "android")]
        {
            if dir == "/sdcard" || dir.starts_with("/sdcard/") {
                let sdcard_empty = fs::read_dir("/sdcard")
                    .ok()
                    .and_then(|mut rd| rd.next())
                    .is_none();
                let media0 = Path::new("/data/media/0");
                let media0_non_empty = media0.is_dir()
                    && fs::read_dir(media0)
                        .ok()
                        .and_then(|mut rd| rd.next())
                        .is_some();
                if sdcard_empty && media0_non_empty {
                    let suffix = dir.strip_prefix("/sdcard").unwrap_or("");
                    let mut rel = PathBuf::new();
                    for comp in Path::new(suffix).components() {
                        if let Component::Normal(seg) = comp {
                            rel.push(seg);
                        }
                    }
                    return media0.join(rel);
                }
            }
            PathBuf::from(dir)
        }
        #[cfg(not(target_os = "android"))]
        {
            let direct = PathBuf::from(dir);
            if direct.is_dir() {
                return direct;
            }
            let mut rel = PathBuf::new();
            for comp in Path::new(dir).components() {
                if let Component::Normal(seg) = comp {
                    rel.push(seg);
                }
            }
            self.fm.root.join(rel)
        }
    }

    /// Refreshes `install_entries` from `install_dir`, listing subdirectories first
    /// followed by `.zip` and `.img` files, both sorted case-insensitively by name.
    pub fn refresh_install_dir(&mut self) {
        let host_dir = self.resolve_install_host_dir(&self.install_dir);
        let base_virt = if self.install_dir == "/" {
            String::new()
        } else {
            self.install_dir.trim_end_matches('/').to_string()
        };

        let mut dirs = Vec::new();
        let mut files = Vec::new();
        if let Ok(rd) = fs::read_dir(&host_dir) {
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().to_string();
                let meta = match item.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                let full_path = if base_virt.is_empty() {
                    format!("/{name}")
                } else {
                    format!("{base_virt}/{name}")
                };
                if meta.is_dir() {
                    dirs.push(InstallEntry {
                        name,
                        full_path,
                        is_dir: true,
                        size_bytes: 0,
                    });
                } else {
                    let lower = name.to_ascii_lowercase();
                    if lower.ends_with(".zip") || lower.ends_with(".img") {
                        files.push(InstallEntry {
                            name,
                            full_path,
                            is_dir: false,
                            size_bytes: meta.len(),
                        });
                    }
                }
            }
        }
        dirs.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
        files.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
        dirs.extend(files);
        self.install_entries = dirs;

        let max_px = self.install_entries.len().saturating_sub(10) as f32 * 59.0;
        self.os.scroll_install.clamp(max_px);
        self.install_scroll = self.os.scroll_install.offset;
    }

    /// Synchronizes kinetic scroller bounds with current content sizes.
    fn sync_scroll_bounds(&mut self) {
        let fm_pane = &self.fm.panes[self.fm.active_pane];
        let row_step = if self.fm.dual_pane { 56.0 } else { 59.0 };
        let viewport_h = 700.0;
        let files_max = (fm_pane.entries.len() as f32 * row_step - viewport_h).max(0.0);
        self.os.scroll_files.clamp(files_max);

        let install_max = self.install_entries.len().saturating_sub(10) as f32 * 59.0;
        self.os.scroll_install.clamp(install_max);

        self.os.scroll_settings.clamp(220.0);
        self.os.scroll_browser.clamp(600.0);
    }

    /// Synchronizes legacy scroll fields from the 120Hz `KineticScroll` controllers.
    fn sync_from_kinetic_scrolls(&mut self) {
        self.install_scroll = self.os.scroll_install.offset.max(0.0);
        self.scroll_y[4] = self.os.scroll_settings.offset.clamp(0.0, 220.0);
        let row_step = if self.fm.dual_pane { 56.0 } else { 59.0 };
        let pane_idx = self.fm.active_pane;
        let max_row = self.fm.panes[pane_idx].entries.len().saturating_sub(1);
        self.fm.panes[pane_idx].scroll = ((self.os.scroll_files.offset.max(0.0) / row_step)
            .floor() as usize)
            .min(max_row);
    }

    /// Returns the 0-based position of `path` inside `flash_queue`, if present.
    pub fn queue_position(&self, path: &str) -> Option<usize> {
        self.flash_queue.iter().position(|p| p == path)
    }

    /// Toggles `path` in `flash_queue` (adds to tail if absent, removes if present).
    pub fn toggle_flash_queue(&mut self, path: &str) {
        if let Some(pos) = self.queue_position(path) {
            self.flash_queue.remove(pos);
            self.last_action = format!("Removed from queue ({} left)", self.flash_queue.len());
        } else {
            self.flash_queue.push(path.to_string());
            self.last_action = format!("Queued #{} ({})", self.flash_queue.len(), path);
        }
    }

    /// Returns `true` when any modal sheet or system overlay is currently open.
    pub fn has_modal_open(&self) -> bool {
        self.reboot_sheet_open
            || self.os.is_qs_open()
            || self.os.is_recents_open()
            || self.recents_open
            || self.os.home_edit_open
            || (self.screen == 1 && !matches!(self.fm.overlay, FmOverlay::None))
            || (self.screen == 2 && self.browser.url_picker_open)
    }

    /// Returns `true` when active interactive animations (120Hz springs, kinetic
    /// scrolls, ripples, transitions, predictive edge-back, or live sideload progress)
    /// require high-FPS redraws. Returns `false` when settled for 0.0% idle CPU.
    pub fn is_animating(&self) -> bool {
        let home_target = (self.os.home_page as f32) * (PHONE_W as f32);
        let home_settling = (self.os.home_scroll_x - home_target).abs() >= 0.5;
        self.os.is_animating()
            || home_settling
            || self.ripple_t < 1.0
            || self.transition_t < 1.0
            || self.back_edge != 0
            || (self.screen == 8 && self.adb.sideload_active)
    }

    /// Serializes the active UI state as compact JSON for IPC `DumpUi` / `pulih ui-dump`.
    pub fn dump_ui_json(&self) -> String {
        let escaped_action = self
            .last_action
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let escaped_gpu = self
            .gpu_label
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        format!(
            "{{\"screen\":{},\"screen_name\":\"{}\",\"nav_mode\":\"{}\",\"active_slot\":\"{}\",\"gpu_active\":{},\"gpu_label\":\"{}\",\"qs_open\":{},\"recents_open\":{},\"recent_apps\":{},\"reboot_sheet_open\":{},\"flash_queue_len\":{},\"last_action\":\"{}\"}}",
            self.screen,
            self.screen_name(),
            self.nav_mode.as_str(),
            self.active_slot,
            self.gpu_active,
            escaped_gpu,
            self.os.is_qs_open(),
            self.os.is_recents_open(),
            self.os.recent_apps.len(),
            self.reboot_sheet_open,
            self.flash_queue.len(),
            escaped_action
        )
    }

    /// Advances active 120Hz springs, kinetic scrolls, and transitions by `dt_secs`.
    /// Returns `false` as soon as everything settles so idle CPU remains 0.0%.
    pub fn tick(&mut self, dt_secs: f32) -> bool {
        if !self.is_animating() {
            return false;
        }
        let dt = dt_secs.clamp(0.0, 0.1);
        self.anim_time += dt;
        let os_moved = self.os.step(dt);
        let home_moved = self.os.tick_home_paging(dt, PHONE_W as f32);
        self.recents_open = self.os.is_recents_open();
        self.sync_from_kinetic_scrolls();
        let ripple_moved = self.ripple_t < 1.0;
        let trans_moved = self.transition_t < 1.0;
        self.ripple_t = (self.ripple_t + dt * 3.8).min(1.0);
        self.transition_t = (self.transition_t + dt * 4.5).min(1.0);
        os_moved
            || home_moved
            || ripple_moved
            || trans_moved
            || self.back_edge != 0
            || (self.screen == 8 && self.adb.sideload_active)
    }

    const fn widget_height_px(kind: home_config::WidgetKind) -> i32 {
        match kind {
            home_config::WidgetKind::AtAGlance => 76,
            home_config::WidgetKind::ExpressiveClock => 128,
            home_config::WidgetKind::StorageMeter => 138,
            home_config::WidgetKind::HardwareGauge => 104,
            home_config::WidgetKind::QuickFlashBar => 76,
            home_config::WidgetKind::SystemControls => 116,
        }
    }

    fn build_launcher_snapshot(&self) -> LauncherSnapshot {
        LauncherSnapshot {
            device_model: self.device_model.clone(),
            active_slot: self.active_slot.clone(),
            data_free_gib: self.data_free_gib,
            battery_pct: self.battery_pct,
            temp_c: self.temp_c,
            refresh_hz: self.refresh_hz,
            gpu_label: self.gpu_label.clone(),
            queued_zips: self.flash_queue.len(),
            has_3btn: self.nav_mode == NavMode::ThreeButton,
            system: self.system,
            mode: self.mode,
        }
    }

    fn build_home_edit_view(&self) -> home_edit::HomeEditView {
        let grid_idx = match self.home_cfg.grid {
            home_config::GridPreset::Compact4x4 => 0,
            home_config::GridPreset::Standard4x5 => 1,
            home_config::GridPreset::Dense5x5 => 2,
        };
        let wp_idx = home_config::WallpaperPreset::ALL
            .iter()
            .position(|&w| w == self.home_cfg.wallpaper)
            .unwrap_or(0) as u8;
        let accent_idx = home_config::AccentPreset::ALL
            .iter()
            .position(|&a| a == self.home_cfg.accent)
            .unwrap_or(0) as u8;

        let mut widget_rows = [("At a Glance", false, 0usize); home_edit::WIDGET_COUNT];
        for (i, &kind) in home_config::WidgetKind::all()
            .iter()
            .enumerate()
            .take(home_edit::WIDGET_COUNT)
        {
            let (enabled, page) = self
                .home_cfg
                .widgets
                .iter()
                .find(|w| w.kind == kind)
                .map(|w| (w.enabled, w.page))
                .unwrap_or((kind.default_enabled(), kind.default_page()));
            widget_rows[i] = (kind.label(), enabled, page);
        }

        home_edit::HomeEditView {
            active_tab: self.os.home_edit_tab,
            grid_idx,
            wp_idx,
            accent_idx,
            page_count: self.home_cfg.page_count,
            show_dock_labels: self.home_cfg.show_dock_labels,
            widgets: widget_rows,
        }
    }

    fn render_home_launcher(&self, c: &mut Canvas, hb: &mut HitBoxRegistry, p: &Palette) {
        let snap = self.build_launcher_snapshot();
        let (wp_top, wp_mid, wp_bot) = self.home_cfg.wallpaper.gradient_colors();
        let wallpaper = launcher::WallpaperPreset::custom(
            self.home_cfg.wallpaper.label(),
            wp_top,
            wp_mid,
            wp_bot,
        );
        let page_count = self.home_cfg.page_count.max(1);
        let mut page_widget_heights = Vec::with_capacity(page_count);
        for p_idx in 0..page_count {
            let ws = self.home_cfg.widgets_on_page(p_idx);
            let h = if ws.is_empty() {
                0.0
            } else {
                let sum: i32 = ws.iter().map(|&k| Self::widget_height_px(k)).sum();
                let gaps = (ws.len().saturating_sub(1) as i32) * 10;
                (sum + gaps) as f32
            };
            page_widget_heights.push(h);
        }
        let cfg = launcher::LauncherViewportConfig {
            wallpaper,
            page_count,
            current_page: self.os.home_page.min(page_count - 1),
            scroll_offset_x: self.os.home_scroll_x,
            cols: self.home_cfg.grid.cols(),
            rows: self.home_cfg.grid.rows(),
            page_widget_heights,
            default_page0_widget_height: 0.0,
            max_apps_per_page: None,
            show_dock_labels: self.home_cfg.show_dock_labels,
            show_customize_button: true,
        };

        let data_total_gb = 256.0f32;
        let data_used_gb = if self.data_free_gib > 0.0 && self.data_free_gib <= data_total_gb {
            (data_total_gb - self.data_free_gib).max(0.0)
        } else {
            64.0
        };
        let telemetry = widgets::WidgetTelemetry {
            time_str: "12:00",
            date_str: "Tue, Dec 15",
            active_slot: &self.active_slot,
            device_name: &self.device_model,
            battery_pct: self.battery_pct,
            charging: false,
            temp_c: self.temp_c,
            refresh_hz: self.refresh_hz,
            gpu_label: &self.gpu_label,
            data_used_gb,
            data_total_gb,
            cache_used_mb: 128,
            cache_total_mb: 512,
            brightness_pct: (self.slider_val * 100.0).round().clamp(0.0, 100.0) as u8,
        };

        launcher::draw_launcher_paged(c, hb, p, &snap, &cfg, |canvas, hitboxes, slot| {
            let page_widgets = self.home_cfg.widgets_on_page(slot.page_index);
            let mut cur_y = slot.y.round() as i32;
            let max_y = (slot.y + slot.h).round() as i32;
            for kind in page_widgets {
                let wh = Self::widget_height_px(kind);
                if cur_y + wh > max_y + 1 {
                    break;
                }
                let drawn_h = widgets::draw_widget_by_id(
                    kind.id(),
                    canvas,
                    hitboxes,
                    slot.x.round() as i32,
                    cur_y,
                    slot.w.round() as i32,
                    p,
                    &telemetry,
                );
                if drawn_h > 0 {
                    cur_y += drawn_h + 10;
                }
            }
        });
    }

    fn ensure_blur_backdrop(&self, c: &Canvas, p: &Palette) {
        if self.blur_backdrop.borrow().is_valid() {
            return;
        }
        let (lw, lh) = c.logical_size();
        let mut scratch = Canvas::new_scaled(lw, lh, c.w, c.h, p.surface);
        let mut scratch_hb = HitBoxRegistry::default();
        self.render_home_launcher(&mut scratch, &mut scratch_hb, p);
        self.blur_backdrop.borrow_mut().capture_from_pixels(
            &scratch.rgba,
            scratch.w as usize,
            scratch.h as usize,
            self.home_cfg.blur_radius as usize,
            0x0A0C14,
            96,
        );
    }

    fn sync_home_config_and_save(&mut self) {
        self.os.home_page_count = self.home_cfg.page_count;
        if self.os.home_page >= self.os.home_page_count {
            let clamped = self.os.home_page_count.saturating_sub(1);
            self.os.set_home_page(clamped, PHONE_W as f32);
        }
        self.blur_backdrop.borrow_mut().invalidate();
        self.home_cfg.save_default();
    }

    /// Renders the complete 540x1200 virtual Android 17 Lite Mini-OS frame and its hit-test registry.
    pub fn render_frame(&self) -> (Canvas, HitBoxRegistry) {
        let p = resolve_palette(self.system, self.mode);
        let mut c = Canvas::new(PHONE_W, PHONE_H, p.surface);
        let hb = self.render_frame_into(&mut c);
        (c, hb)
    }

    /// Renders the complete Android 17 Lite Mini-OS frame directly into a pre-allocated
    /// (optionally scaled) persistent `Canvas`, eliminating per-frame heap allocations.
    pub fn render_frame_into(&self, c: &mut Canvas) -> HitBoxRegistry {
        let p = resolve_palette(self.system, self.mode);
        c.clear_clip();
        c.clear(p.surface);
        let mut hb = HitBoxRegistry::default();

        // Layer 0: Android 17 Customizable Multi-Page Launcher (Screen 0) or Full-Screen App (Screens 1..=8)
        match self.screen {
            0 => self.render_home_launcher(c, &mut hb, &p),
            1 => {
                ui_files::render_files_screen(
                    c,
                    &mut hb,
                    &p,
                    self.system,
                    &self.fm,
                    self.os.scroll_files.offset,
                );
            }
            2 => {
                ui_browser::render_browser_screen(
                    c,
                    &mut hb,
                    &p,
                    self.system,
                    &self.browser,
                    self.nav_mode,
                );
            }
            3 => screens_core::render_shell_screen(c, &mut hb, &p, self),
            4 => screens_core::render_settings_screen(c, &mut hb, &p, self),
            5 => screens_core::render_ota_screen(c, &mut hb, &p, self),
            6 => ui_recovery::render_wipe_screen(c, &mut hb, &p, self.system, &self.wipe),
            7 => ui_recovery::render_backup_screen(c, &mut hb, &p, self.system, &self.backup),
            8 => ui_recovery::render_adb_screen(c, &mut hb, &p, self.system, &self.adb),
            _ => self.render_home_launcher(c, &mut hb, &p),
        }

        // Unified Android 17 SystemUI Top Status Bar (transparent on Home, tonal in apps)
        sysui::draw_status_bar_styled(
            c,
            &mut hb,
            &p,
            "12:00",
            &self.active_slot,
            self.refresh_hz,
            self.battery_pct,
            self.gpu_active,
            sysui::StatusBarStyle::for_screen(self.screen),
        );

        // Unified Android 17 System Navigation Bar (Gesture Pill or 3-Button Navbar)
        sysui::draw_system_nav_bar(
            c,
            &mut hb,
            &p,
            self.nav_mode == NavMode::ThreeButton,
            self.os.pill_drag_y,
        );

        // Layer 1: Reboot & Power Modal Sheet
        if self.reboot_sheet_open {
            screens_core::draw_reboot_sheet(c, &mut hb, &p, self);
        }

        // Layer 1: Android 17 Customize Home Sheet
        if self.os.home_edit_open {
            let view = self.build_home_edit_view();
            home_edit::draw_home_edit_sheet(c, &mut hb, &p, &view);
        }

        // Layer 1: Horizontal Card Recents Switcher with Blurred Live Launcher Backdrop
        if self.os.is_recents_open() || self.os.recents_spring.pos > 0.01 {
            self.ensure_blur_backdrop(c, &p);
            let blur_ref = self.blur_backdrop.borrow();
            let (bw, bh) = blur_ref.dimensions();
            let backdrop = if blur_ref.is_valid() && bw > 0 && bh > 0 {
                Some(recents::RecentsBackdrop::new(
                    blur_ref.blurred_rgba(),
                    bw as u32,
                    bh as u32,
                ))
            } else {
                None
            };
            let files_path = &self.fm.active_pane().virt_path;
            let browser_url = &self.browser.active().url;
            let cards = self.os.build_recent_cards(
                &p,
                files_path,
                browser_url,
                self.flash_queue.len(),
            );
            recents::render_recents_switcher_with_backdrop(
                c,
                &mut hb,
                &p,
                &cards,
                self.os.recents_scroll_x.offset,
                self.os.recents_spring.pos,
                self.nav_mode == NavMode::ThreeButton,
                backdrop,
            );
        }

        // Layer 2: Android 17 Quick Settings Shade with Blurred Backdrop
        if self.os.is_qs_open() {
            self.ensure_blur_backdrop(c, &p);
            let qs_blur = {
                let blur_ref = self.blur_backdrop.borrow();
                if blur_ref.is_valid() {
                    let mut buf = vec![0u8; c.rgba.len()];
                    blur_ref.blit_to_pixels(&mut buf, c.w as usize, c.h as usize);
                    Some(buf)
                } else {
                    None
                }
            };
            let qs_snap = QsSnapshot {
                progress: self.os.qs_spring.pos,
                brightness_pct: (self.slider_val * 100.0).round().clamp(0.0, 100.0) as u8,
                refresh_hz: self.refresh_hz,
                mode: self.mode,
                system: self.system,
                three_button_nav: self.nav_mode == NavMode::ThreeButton,
                adb_active: self.adb.sideload_active,
                gpu_active: self.gpu_active,
                active_slot: self.active_slot.clone(),
                battery_pct: self.battery_pct,
                temp_c: self.temp_c,
            };
            qs_shade::draw_qs_shade_with_backdrop(
                c,
                &mut hb,
                &p,
                &qs_snap,
                qs_blur.as_deref(),
            );
        }

        // Real-Time Pure-Rust Touch Ripple
        if self.ripple_t < 1.0 {
            let ease = 1.0 - (1.0 - self.ripple_t) * (1.0 - self.ripple_t);
            let rad = 10.0 + ease * 52.0;
            let alpha = ((1.0 - self.ripple_t) * 90.0).clamp(0.0, 90.0) as u8;
            c.fill_circle(
                self.ripple_x,
                self.ripple_y,
                rad * 0.72,
                with_alpha(p.primary, alpha / 2),
            );
            c.stroke_circle(
                self.ripple_x,
                self.ripple_y,
                rad,
                2.5,
                with_alpha(p.primary, alpha),
            );
        }

        // Unified Android 17 Predictive Edge-Back Spring Pill
        let edge_pull_px = if self.back_pull > 1.0 {
            self.back_pull
        } else if self.os.edge_back_pull > 0.02 {
            self.os.edge_back_pull * 72.0
        } else {
            0.0
        };
        if self.back_edge != 0 && edge_pull_px > 1.0 {
            sysui::draw_edge_back_indicator(c, &p, self.back_edge, edge_pull_px, self.back_y);
        }

        // Subtle Screen Transition Accent Bar
        if self.transition_t < 1.0 {
            let rem = (1.0 - self.transition_t).clamp(0.0, 1.0);
            let veil_a = (rem * 24.0) as u8;
            c.fill_rect(
                0.0,
                0.0,
                PHONE_W as f32,
                PHONE_H as f32,
                with_alpha(p.primary, veil_a),
            );
            let bar_w = (PHONE_W as f32) * (1.0 - rem * 0.65);
            c.fill_rrect(
                0.0,
                0.0,
                bar_w,
                4.0,
                2.0,
                with_alpha(p.primary, (rem * 220.0) as u8),
            );
        }

        // Optional pixel-exact HitBox overlay
        if self.show_hitboxes {
            for b in &hb.boxes {
                let color = if b.layer >= 2 {
                    0xFFFF_5252
                } else if b.layer == 1 {
                    0xFFFF_B74D
                } else {
                    0xFF00_E5FF
                };
                c.stroke_rrect(b.x, b.y, b.w, b.h, 8.0, 2.0, color);
            }
        }

        *self.last_hitboxes.borrow_mut() = hb.clone();
        hb
    }

    /// Renders the UI frame and scales it directly into an XBGR8888 DRM/KMS framebuffer
    /// using the 120Hz fixed-point fast blitter.
    pub fn render_to_xrgb8888(
        &self,
        dst: &mut [u32],
        dst_w: u32,
        dst_h: u32,
        stride_px: u32,
    ) {
        let (canvas, _hb) = self.render_frame();
        canvas.blit_to_xrgb8888_scaled(dst, dst_w, dst_h, stride_px);
    }

    /// Context-aware back navigation used by Predictive Edge-Swipe Back, App Top Bar Back, and 3-Button Back.
    fn execute_smart_back(&mut self) {
        if self.os.is_qs_open() {
            self.os.close_qs();
            self.last_action = "Back: Closed Quick Settings".to_string();
        } else if self.os.is_recents_open() {
            self.os.close_recents();
            self.recents_open = false;
            self.last_action = "Back: Closed Recents".to_string();
        } else if self.os.home_edit_open {
            self.os.home_edit_open = false;
            self.last_action = "Back: Closed Customize Home".to_string();
        } else if self.reboot_sheet_open {
            self.reboot_sheet_open = false;
            self.last_action = "Back: Closed Reboot Menu".to_string();
        } else if self.screen == 2 && self.browser.url_picker_open {
            self.browser.url_picker_open = false;
            self.last_action = "Back: Closed URL Picker".to_string();
        } else if self.screen == 1 && !matches!(self.fm.overlay, FmOverlay::None) {
            self.fm.close_overlay();
            self.os.scroll_accum_y = 0.0;
            self.last_action = "Back: Closed File Sheet".to_string();
        } else if self.screen == 2 && self.browser.active().hist_idx > 0 {
            self.browser.go_back();
            self.os.scroll_accum_y = 0.0;
            self.last_action = self.browser.status_msg.clone();
        } else if self.screen == 1 && self.fm.active_pane().virt_path != "/" {
            let p = self.fm.active_pane;
            self.fm.navigate_up(p);
            self.os.scroll_files.offset = 0.0;
            self.sync_scroll_bounds();
            self.last_action = self.fm.status_msg.clone();
        } else if self.screen == 5 && self.install_dir != "/" {
            self.install_navigate_up();
        } else if self.screen != 0 {
            self.screen = 0;
            self.os.scroll_accum_y = 0.0;
            self.transition_t = 0.0;
            self.last_action = "Back -> Launcher".to_string();
        } else {
            self.last_action = "Back (Launcher)".to_string();
        }
        self.push_trace("[gesture] Predictive Back");
    }

    fn install_navigate_up(&mut self) {
        if self.install_dir == "/" {
            return;
        }
        let parent = Path::new(&self.install_dir)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "/".to_string());
        self.install_dir = if parent.is_empty() {
            "/".to_string()
        } else {
            parent
        };
        self.os.scroll_install.offset = 0.0;
        self.install_scroll = 0.0;
        self.refresh_install_dir();
        self.last_action = format!("Install -> {}", self.install_dir);
    }

    fn apply_brightness_at_x(&mut self, x: f32) -> DeviceAction {
        let norm = ((x - 42.0) / 456.0).clamp(0.0, 1.0);
        self.slider_val = norm;
        let pct = (norm * 100.0).round() as u32;
        let level = ((norm * 255.0).round() as u32).clamp(16, 255) as u8;
        self.last_action = format!("Brightness {pct}%");
        DeviceAction::SetBrightness(level)
    }

    fn apply_qs_brightness_at_x(&mut self, x: f32) -> DeviceAction {
        // QS Brightness Slider spans x = 24.0..516.0 (width = 492.0)
        let norm = ((x - 24.0) / 492.0).clamp(0.0, 1.0);
        self.slider_val = norm;
        let pct = (norm * 100.0).round().clamp(5.0, 100.0) as u8;
        self.last_action = format!("QS Brightness {pct}%");
        DeviceAction::SetBrightness(pct)
    }

    fn apply_vertical_scroll(&mut self, dy_step: f32) {
        self.sync_scroll_bounds();
        match self.screen {
            0 => {
                self.scroll_y[0] = (self.scroll_y[0] - dy_step).clamp(0.0, 120.0);
            }
            1 => {
                if matches!(self.fm.overlay, FmOverlay::TextViewer { .. }) {
                    self.os.scroll_accum_y += -dy_step;
                    let lines = (self.os.scroll_accum_y / 24.0).trunc() as isize;
                    if lines != 0 {
                        self.os.scroll_accum_y -= (lines as f32) * 24.0;
                        self.fm.scroll_text_viewer(lines);
                    }
                } else {
                    self.os.scroll_files.on_drag_delta(-dy_step);
                    self.sync_from_kinetic_scrolls();
                }
            }
            2 => {
                self.os.scroll_browser.on_drag_delta(-dy_step);
                self.os.scroll_accum_y += -dy_step;
                let delta = (self.os.scroll_accum_y / 24.0).trunc() as i32;
                if delta != 0 {
                    self.os.scroll_accum_y -= (delta as f32) * 24.0;
                    self.browser.scroll(delta);
                }
            }
            4 => {
                self.os.scroll_settings.on_drag_delta(-dy_step);
                self.scroll_y[4] = self.os.scroll_settings.offset.clamp(0.0, 220.0);
            }
            5 => {
                self.os.scroll_install.on_drag_delta(-dy_step);
                self.install_scroll = self.os.scroll_install.offset.max(0.0);
            }
            _ => {
                if self.screen < self.scroll_y.len() {
                    self.scroll_y[self.screen] =
                        (self.scroll_y[self.screen] - dy_step).clamp(0.0, 220.0);
                }
            }
        }
    }

    fn release_vertical_scroll(&mut self, vel_y: f32) {
        match self.screen {
            1 => self.os.scroll_files.on_release(-vel_y),
            2 => self.os.scroll_browser.on_release(-vel_y),
            4 => self.os.scroll_settings.on_release(-vel_y),
            5 => self.os.scroll_install.on_release(-vel_y),
            _ => {}
        }
    }

    fn cached_hitboxes(&self) -> HitBoxRegistry {
        let cached = self.last_hitboxes.borrow();
        if !cached.boxes.is_empty() {
            cached.clone()
        } else {
            drop(cached);
            self.render_frame().1
        }
    }

    /// Executes a resolved tap on `id` at virtual coordinates `(x, y)`.
    fn dispatch_tap(&mut self, id: &str, x: f32, y: f32) -> DeviceAction {
        let mut action = DeviceAction::None;
        self.last_hit_id = id.to_string();

        match id {
            // Unified Android 17 SystemUI & Quick Settings Shade controls
            "sys_status_bar" => {
                self.blur_backdrop.borrow_mut().invalidate();
                self.os.open_qs();
                self.last_action = "Open Quick Settings".to_string();
            }
            "qs_close_handle" | "qs_dismiss" => {
                self.os.close_qs();
                self.last_action = "Closed Quick Settings".to_string();
            }
            "qs_brightness_slider" => {
                action = self.apply_qs_brightness_at_x(x);
            }
            "qs_tile_hz" => {
                let next_hz = match self.refresh_hz {
                    120 => 90,
                    90 => 60,
                    _ => 120,
                };
                self.refresh_hz = next_hz;
                self.last_action = format!("QS Refresh: {next_hz}Hz");
                action = DeviceAction::SetRefreshHz(next_hz);
            }
            "qs_tile_theme" => {
                self.mode = match self.mode {
                    UiMode::Dark => UiMode::Light,
                    UiMode::Light => UiMode::Dark,
                };
                self.blur_backdrop.borrow_mut().invalidate();
                self.last_action = format!(
                    "QS Theme: {}",
                    if self.mode == UiMode::Dark { "Dark" } else { "Light" }
                );
            }
            "qs_tile_style" => {
                self.system = match self.system {
                    UiSystem::M3Expressive => UiSystem::IosStyle,
                    UiSystem::IosStyle => UiSystem::M3Expressive,
                };
                self.blur_backdrop.borrow_mut().invalidate();
                self.last_action = format!(
                    "QS Style: {}",
                    if self.system == UiSystem::M3Expressive {
                        "M3E 17"
                    } else {
                        "iOS"
                    }
                );
            }
            "qs_tile_nav" => {
                self.nav_mode = match self.nav_mode {
                    NavMode::Gesture => NavMode::ThreeButton,
                    NavMode::ThreeButton => NavMode::Gesture,
                };
                self.last_action = format!("QS Nav: {}", self.nav_mode.as_str());
            }
            "qs_tile_adb" => {
                self.os.close_qs();
                self.open_app(8);
                self.adb.sideload_active = true;
                self.last_action = "QS -> ADB Sideload".to_string();
                action = DeviceAction::StartAdbSideload;
            }
            "qs_tile_fastbootd" => {
                self.os.close_qs();
                self.last_action = "QS -> Fastbootd".to_string();
                action = DeviceAction::StartFastbootd;
            }
            "qs_open_settings" => {
                self.os.close_qs();
                self.open_app(4);
                self.last_action = "QS -> Settings".to_string();
            }
            "qs_open_reboot" => {
                self.os.close_qs();
                self.reboot_sheet_open = true;
                self.last_action = "QS -> Reboot Menu".to_string();
            }

            // Android 17 Launcher & Dock Hitboxes (single source of truth in apps.rs)
            hit if apps::parse_launcher_hit(hit).is_some() => {
                if let Some(manifest) = apps::parse_launcher_hit(hit) {
                    if let Some(screen_id) = manifest.screen_id {
                        self.open_app(screen_id);
                        self.last_action = format!("Open {}", manifest.title);
                    } else if manifest.id == apps::AppId::Reboot {
                        self.reboot_sheet_open = true;
                        self.last_action = "Open Reboot Menu".to_string();
                    }
                }
            }
            "home_tile_files" | "toolbar_btn_1" | "ios_tab_1" => {
                self.open_app(1);
                self.last_action = "Open Files".to_string();
            }
            "home_sec_browser" | "toolbar_btn_2" | "ios_tab_2" => {
                self.open_app(2);
                self.last_action = "Open Browser".to_string();
            }
            "home_tile_settings" | "toolbar_btn_3" | "ios_tab_3" => {
                self.open_app(4);
                self.last_action = "Open Settings".to_string();
            }
            "launcher_quick_install" | "home_tile_install" | "toolbar_fab" => {
                self.open_app(5);
                self.last_action = "Open Install".to_string();
            }
            "home_tile_wipe" => {
                self.open_app(6);
                self.last_action = "Open Wipe".to_string();
            }
            "home_tile_backup" => {
                self.open_app(7);
                self.last_action = "Open Backup".to_string();
            }
            "home_sec_adb" => {
                self.open_app(8);
                self.last_action = "Open ADB".to_string();
            }
            "home_power_btn" | "settings_power_btn" | "home_tile_reboot" => {
                self.reboot_sheet_open = true;
                self.last_action = "Open Reboot Menu".to_string();
            }

            // Home Widgets & Customize Sheet controls
            "widget_open_storage" | "widget_mount" => {
                self.open_app(1);
                self.last_action = "Widget -> Files".to_string();
            }
            "widget_open_sysinfo" => {
                self.open_app(4);
                self.last_action = "Widget -> Settings".to_string();
            }
            "widget_flash" => {
                self.open_app(5);
                self.last_action = "Widget -> Install".to_string();
            }
            "widget_sideload" => {
                self.open_app(8);
                self.last_action = "Widget -> ADB Sideload".to_string();
            }
            "widget_reboot" => {
                self.reboot_sheet_open = true;
                self.last_action = "Widget -> Reboot Menu".to_string();
            }
            "widget_bright_down" => {
                self.slider_val = (self.slider_val - 0.15).clamp(0.05, 1.0);
                let pct = (self.slider_val * 100.0).round().clamp(5.0, 100.0) as u8;
                self.last_action = format!("Brightness {pct}%");
                action = DeviceAction::SetBrightness(pct);
            }
            "widget_bright_up" => {
                self.slider_val = (self.slider_val + 0.15).clamp(0.05, 1.0);
                let pct = (self.slider_val * 100.0).round().clamp(5.0, 100.0) as u8;
                self.last_action = format!("Brightness {pct}%");
                action = DeviceAction::SetBrightness(pct);
            }
            "home_customize_open" => {
                self.os.home_edit_open = true;
                self.os.home_edit_tab = 0;
                self.last_action = "Customize Home".to_string();
            }
            "home_edit_dismiss" | "home_edit_close" => {
                self.os.home_edit_open = false;
                self.last_action = "Closed Customize Home".to_string();
            }
            "home_edit_tab_0" | "home_edit_tab_1" | "home_edit_tab_2" => {
                let tab = match id {
                    "home_edit_tab_0" => 0,
                    "home_edit_tab_1" => 1,
                    _ => 2,
                };
                self.os.home_edit_tab = tab;
                self.last_action = format!("Customize Tab {tab}");
            }
            "home_edit_pages_dec" => {
                let next = self.home_cfg.page_count.saturating_sub(1);
                self.home_cfg.set_page_count(next);
                self.sync_home_config_and_save();
                self.last_action = format!("Home Pages: {}", self.home_cfg.page_count);
            }
            "home_edit_pages_inc" => {
                let next = self.home_cfg.page_count + 1;
                self.home_cfg.set_page_count(next);
                self.sync_home_config_and_save();
                self.last_action = format!("Home Pages: {}", self.home_cfg.page_count);
            }
            "home_edit_dock_labels" => {
                self.home_cfg.show_dock_labels = !self.home_cfg.show_dock_labels;
                self.sync_home_config_and_save();
                self.last_action = format!(
                    "Dock Labels: {}",
                    if self.home_cfg.show_dock_labels { "ON" } else { "OFF" }
                );
            }
            "home_edit_reset" => {
                self.home_cfg.reset_defaults();
                self.sync_home_config_and_save();
                self.last_action = "Home Layout Reset".to_string();
            }

            // Navigation & App Back
            "app_back" | "nav3_back" => {
                self.execute_smart_back();
            }
            "toolbar_btn_0"
            | "ios_tab_0"
            | "wipe_back"
            | "bk_back"
            | "adb_back"
            | "sys_gesture_home"
            | "sys_gesture_pill"
            | "nav3_home" => {
                self.os.close_qs();
                self.os.close_recents();
                self.os.home_edit_open = false;
                self.recents_open = false;
                self.reboot_sheet_open = false;
                self.screen = 0;
                self.os.scroll_accum_y = 0.0;
                self.transition_t = 0.0;
                self.last_action = "Home".to_string();
            }
            "nav3_recents" => {
                if self.os.is_recents_open() {
                    self.os.close_recents();
                } else {
                    self.os.open_recents_blurred();
                    self.blur_backdrop.borrow_mut().invalidate();
                }
                self.recents_open = self.os.is_recents_open();
                self.last_action = "Nav: Recents Switcher".to_string();
            }
            "recents_bg_home" => {
                self.os.go_home_from_recents();
                self.recents_open = false;
                self.screen = 0;
                self.os.scroll_accum_y = 0.0;
                self.transition_t = 0.0;
                self.last_action = "Home".to_string();
            }
            "recents_clear_all" => {
                self.os.clear_recents();
                self.last_action = "Recents cleared".to_string();
            }
            "recents_close" => {
                self.os.go_home_from_recents();
                self.recents_open = false;
                self.screen = 0;
                self.transition_t = 0.0;
                self.last_action = "Recents -> Home".to_string();
            }

            // Reboot & Power Modal Sheet actions
            "reboot_system" => {
                self.reboot_sheet_open = false;
                self.last_action = "Rebooting System...".to_string();
                action = DeviceAction::RebootSystem;
            }
            "reboot_recovery" => {
                self.reboot_sheet_open = false;
                self.last_action = "Rebooting Recovery...".to_string();
                action = DeviceAction::RebootRecovery;
            }
            "reboot_bootloader" => {
                self.reboot_sheet_open = false;
                self.last_action = "Rebooting Bootloader...".to_string();
                action = DeviceAction::RebootBootloader;
            }
            "reboot_fastbootd" => {
                self.reboot_sheet_open = false;
                self.last_action = "Entering Fastbootd...".to_string();
                action = DeviceAction::StartFastbootd;
            }
            "reboot_switch_slot" => {
                self.last_action = format!("Switching Active Slot (from {})...", self.active_slot);
                action = DeviceAction::SwitchSlot;
            }
            "reboot_poweroff" => {
                self.reboot_sheet_open = false;
                self.last_action = "Powering Off...".to_string();
                action = DeviceAction::PowerOff;
            }
            "reboot_close" => {
                self.reboot_sheet_open = false;
                self.last_action = "Closed Reboot Menu".to_string();
            }

            // Install Screen (screen == 5) controls
            "install_up" => {
                self.install_navigate_up();
            }
            "install_root_sdcard" => {
                self.install_dir = "/sdcard".to_string();
                self.os.scroll_install.offset = 0.0;
                self.install_scroll = 0.0;
                self.refresh_install_dir();
                self.last_action = "Install -> /sdcard".to_string();
            }
            "install_root_dl" => {
                self.install_dir = "/sdcard/Download".to_string();
                self.os.scroll_install.offset = 0.0;
                self.install_scroll = 0.0;
                self.refresh_install_dir();
                self.last_action = "Install -> /sdcard/Download".to_string();
            }
            "install_refresh" => {
                self.refresh_install_dir();
                self.last_action = format!("Refreshed {}", self.install_dir);
            }
            "install_clear_queue" => {
                self.flash_queue.clear();
                self.last_action = "Flash queue cleared".to_string();
            }
            "install_flash_now" => {
                if !self.flash_queue.is_empty() {
                    let first = self.flash_queue.remove(0);
                    self.push_install_log(format!("Starting flash: {first}"));
                    self.last_action = format!("Flashing {first}");
                    action = DeviceAction::FlashZip(first);
                } else {
                    self.last_action = "Flash queue is empty".to_string();
                }
            }

            // Settings controls
            "ios_switch_blue" | "shell_mount_super" => {
                self.switch_automount = !self.switch_automount;
                self.last_action = format!(
                    "Auto-Mount Super: {}",
                    if self.switch_automount { "ON" } else { "OFF" }
                );
            }
            "settings_sys_m3e" => {
                self.system = UiSystem::M3Expressive;
                self.last_action = "System: M3 Expressive".to_string();
            }
            "settings_sys_ios" => {
                self.system = UiSystem::IosStyle;
                self.last_action = "System: iOS Style".to_string();
            }
            "settings_nav_gesture" => {
                self.nav_mode = NavMode::Gesture;
                self.os.close_recents();
                self.recents_open = false;
                self.last_action = "Nav: Gesture Navigation".to_string();
            }
            "settings_nav_3btn" => {
                self.nav_mode = NavMode::ThreeButton;
                self.last_action = "Nav: 3-Button Navigation".to_string();
            }
            "settings_mode_dark" => {
                self.mode = UiMode::Dark;
                self.last_action = "Mode: Dark".to_string();
            }
            "settings_mode_light" => {
                self.mode = UiMode::Light;
                self.last_action = "Mode: Light".to_string();
            }
            "settings_hz_60" | "settings_hz_90" | "settings_hz_120" => {
                let hz = match id {
                    "settings_hz_60" => 60,
                    "settings_hz_90" => 90,
                    _ => 120,
                };
                self.refresh_hz = hz;
                self.last_action = format!("Refresh: {hz}Hz");
                action = DeviceAction::SetRefreshHz(hz);
            }
            "settings_toggle_hb" => {
                self.show_hitboxes = !self.show_hitboxes;
                self.last_action = format!(
                    "Hitboxes: {}",
                    if self.show_hitboxes { "ON" } else { "OFF" }
                );
            }
            "settings_brightness_slider" | "brightness_slider" => {
                action = self.apply_brightness_at_x(x);
            }
            "shell_clear_trace" => {
                self.trace_log.clear();
                self.last_action = "Trace cleared".to_string();
            }

            other => {
                if let Some(rest) = other.strip_prefix("home_page_") {
                    if let Ok(idx) = rest.parse::<usize>() {
                        self.os.home_page_count = self.home_cfg.page_count;
                        self.os.set_home_page(idx, PHONE_W as f32);
                        self.blur_backdrop.borrow_mut().invalidate();
                        self.last_action = format!("Home Page {}", self.os.home_page + 1);
                    }
                } else if let Some(rest) = other.strip_prefix("home_edit_wtog_") {
                    if let Ok(idx) = rest.parse::<usize>() {
                        if let Some(&kind) = home_config::WidgetKind::all().get(idx) {
                            self.home_cfg.toggle_widget(kind);
                            self.sync_home_config_and_save();
                            self.last_action = format!("Toggled {}", kind.label());
                        }
                    }
                } else if let Some(rest) = other.strip_prefix("home_edit_wpage_") {
                    if let Ok(idx) = rest.parse::<usize>() {
                        if let Some(&kind) = home_config::WidgetKind::all().get(idx) {
                            self.home_cfg.cycle_widget_page(kind);
                            self.sync_home_config_and_save();
                            self.last_action = format!("Moved {} page", kind.label());
                        }
                    }
                } else if let Some(rest) = other.strip_prefix("home_edit_grid_") {
                    if let Ok(idx) = rest.parse::<usize>() {
                        if let Some(&preset) = home_config::GridPreset::ALL.get(idx) {
                            self.home_cfg.set_grid(preset);
                            self.sync_home_config_and_save();
                            self.last_action = format!("Grid: {}", preset.label());
                        }
                    }
                } else if let Some(rest) = other.strip_prefix("home_edit_wp_") {
                    if let Ok(idx) = rest.parse::<usize>() {
                        if let Some(&wp) = home_config::WallpaperPreset::ALL.get(idx) {
                            self.home_cfg.set_wallpaper(wp);
                            self.sync_home_config_and_save();
                            self.last_action = format!("Wallpaper: {}", wp.label());
                        }
                    }
                } else if let Some(rest) = other.strip_prefix("home_edit_accent_") {
                    if let Ok(idx) = rest.parse::<usize>() {
                        if let Some(&accent) = home_config::AccentPreset::ALL.get(idx) {
                            self.home_cfg.set_accent(accent);
                            self.sync_home_config_and_save();
                            self.last_action = format!("Accent: {}", accent.label());
                        }
                    }
                } else if let Some(rest) = other.strip_prefix("install_row_") {
                    if let Ok(vis) = rest.parse::<usize>() {
                        let row_offset = (self.install_scroll / 59.0).floor().max(0.0) as usize;
                        if let Some(entry) = self.install_entries.get(row_offset + vis).cloned() {
                            if entry.is_dir {
                                self.install_dir = entry.full_path;
                                self.os.scroll_install.offset = 0.0;
                                self.install_scroll = 0.0;
                                self.refresh_install_dir();
                                self.last_action = format!("Install -> {}", self.install_dir);
                            } else {
                                self.toggle_flash_queue(&entry.full_path);
                            }
                        }
                    }
                } else if let Some(rest) = other.strip_prefix("recents_scr_") {
                    if let Ok(idx) = rest.parse::<usize>() {
                        self.open_app(idx);
                        self.os.close_recents();
                        self.recents_open = false;
                        self.last_action = format!("Recents -> {}", self.screen_name());
                    }
                } else if let Some(rest) = other.strip_prefix("recents_dismiss_") {
                    if let Ok(idx) = rest.parse::<usize>() {
                        self.os.dismiss_recent(idx);
                        self.last_action = format!("Dismissed App {idx}");
                    }
                } else if let Some(msg) = ui_files::handle_files_touch(&mut self.fm, other) {
                    if let Some(list) = msg.strip_prefix("FLASH_QUEUE:") {
                        let mut added = 0usize;
                        for p in list.lines().filter(|l| !l.is_empty()) {
                            if self.queue_position(p).is_none() {
                                self.flash_queue.push(p.to_string());
                                added += 1;
                            }
                        }
                        self.open_app(5);
                        self.last_action = format!(
                            "Added {added} file(s) to Flash Queue ({})",
                            self.flash_queue.len()
                        );
                    } else if let Some(zip) = msg.strip_prefix("FLASH_ZIP:") {
                        let full = if zip.starts_with('/') {
                            zip.to_string()
                        } else {
                            let base = self.fm.active_pane().virt_path.trim_end_matches('/');
                            if base.is_empty() {
                                format!("/{zip}")
                            } else {
                                format!("{base}/{zip}")
                            }
                        };
                        if self.queue_position(&full).is_none() {
                            self.flash_queue.push(full.clone());
                        }
                        self.open_app(5);
                        self.last_action = format!("Queued for Install: {full}");
                    } else {
                        self.os.scroll_files.offset =
                            self.fm.active_pane().scroll as f32 * if self.fm.dual_pane { 56.0 } else { 59.0 };
                        self.sync_scroll_bounds();
                        self.last_action = msg;
                    }
                } else if let Some(msg) = ui_browser::handle_browser_touch(&mut self.browser, other)
                {
                    self.last_action = msg;
                } else if let Some(msg) = ui_recovery::handle_wipe_touch(&mut self.wipe, other) {
                    self.last_action = msg;
                    if other == "wipe_confirm_exec" {
                        action = DeviceAction::WipeData;
                    } else if other == "wipe_run" {
                        action = DeviceAction::WipeSelected;
                    }
                } else if let Some(msg) = ui_recovery::handle_backup_touch(&mut self.backup, other)
                {
                    self.last_action = msg;
                    if other == "bk_create" {
                        action = DeviceAction::CreateBackup;
                    } else if let Some(idx_str) = other.strip_prefix("bk_restore_") {
                        if let Ok(i) = idx_str.parse::<usize>() {
                            if let Some((name, _)) = self.backup.snapshots.get(i) {
                                action = DeviceAction::RestoreBackup(name.clone());
                            }
                        }
                    }
                } else if let Some(msg) = ui_recovery::handle_adb_touch(&mut self.adb, other) {
                    self.last_action = msg;
                    match other {
                        "adb_toggle_sideload" if self.adb.sideload_active => {
                            action = DeviceAction::StartAdbSideload;
                        }
                        "adb_toggle_sideload" => {
                            action = DeviceAction::StopAdbSideload;
                        }
                        "adb_fastbootd" => {
                            action = DeviceAction::StartFastbootd;
                        }
                        "adb_bootloader" => {
                            action = DeviceAction::RebootBootloader;
                        }
                        _ => {}
                    }
                } else {
                    self.last_action = format!("Hit: {other}");
                }
            }
        }

        let act = self.last_action.clone();
        self.push_trace(format!("[tap] ({x:.0},{y:.0}) -> {id} | {act}"));
        action
    }

    /// Maps a physical touch event (`"down"`, `"move"`, `"up"`) in `(screen_w x screen_h)`
    /// into virtual `540x1200` coordinates, disambiguates Android 17 gestures (top QS pull-down,
    /// bottom gesture pill swipe-up -> Recents/Home, Recents horizontal carousel scroll, predictive
    /// edge-back, kinetic vertical scroll, slider drag, and clean tap), updates UI state, and
    /// returns any `DeviceAction`.
    pub fn handle_touch_px(
        &mut self,
        kind: &str,
        px: i32,
        py: i32,
        screen_w: u32,
        screen_h: u32,
    ) -> DeviceAction {
        if screen_w == 0 || screen_h == 0 {
            return DeviceAction::None;
        }

        let x = ((px as f32) * (PHONE_W as f32) / (screen_w as f32)).clamp(0.0, PHONE_W as f32);
        let y = ((py as f32) * (PHONE_H as f32) / (screen_h as f32)).clamp(0.0, PHONE_H as f32);

        match kind {
            "down" => {
                self.touch_down_x = x;
                self.touch_down_y = y;
                self.touch_last_x = x;
                self.touch_last_y = y;
                self.os.touch_start_x = x;
                self.os.touch_start_y = y;
                self.os.last_x = x;
                self.os.last_y = y;
                self.os.last_vel_x = 0.0;
                self.os.last_vel_y = 0.0;
                self.os.is_dragging = true;
                self.os.scroll_accum_y = 0.0;
                self.os.clear_touch_samples();
                self.os.record_touch_sample(x, y);
                self.pager_drag_x = 0.0;
                self.ripple_x = x;
                self.ripple_y = y;
                self.ripple_t = 0.0;

                let hb = self.cached_hitboxes();
                self.touch_down_id = hb.hit_test(x, y).map(|b| b.id.clone());

                if !self.os.is_qs_open() && y < QS_PULL_TOP_Y {
                    self.gesture_mode = GestureMode::QsPullDown;
                    self.os.gesture = ActiveGesture::QsPullDown;
                    self.back_edge = 0;
                    self.back_pull = 0.0;
                } else if self.nav_mode == NavMode::Gesture
                    && !self.os.is_qs_open()
                    && y > RECENTS_PULL_BOTTOM_Y
                {
                    self.gesture_mode = GestureMode::RecentsPullUp;
                    self.os.gesture = ActiveGesture::RecentsPullUp;
                    self.os.pill_drag_y = 0.0;
                    self.back_edge = 0;
                    self.back_pull = 0.0;
                } else if self.nav_mode == NavMode::Gesture
                    && !self.os.is_qs_open()
                    && !(EDGE_BACK_LEFT_X..=EDGE_BACK_RIGHT_X).contains(&x)
                {
                    self.gesture_mode = GestureMode::EdgeBack;
                    self.back_edge = if x < EDGE_BACK_LEFT_X { -1 } else { 1 };
                    self.os.gesture = ActiveGesture::EdgeBack {
                        side: self.back_edge,
                    };
                    self.back_pull = 0.0;
                    self.os.edge_back_pull = 0.0;
                    self.back_y = y;
                    self.os.edge_back_y = y;
                } else {
                    self.gesture_mode = GestureMode::Pending;
                    self.os.gesture = ActiveGesture::None;
                    self.back_edge = 0;
                    self.back_pull = 0.0;
                }
                DeviceAction::None
            }
            "move" => {
                let dx_total = x - self.touch_down_x;
                let dy_total = y - self.touch_down_y;
                let dx_step = x - self.touch_last_x;
                let dy_step = y - self.touch_last_y;
                self.touch_last_x = x;
                self.touch_last_y = y;
                self.os.last_x = x;
                self.os.last_y = y;
                self.os.record_touch_sample(x, y);

                match self.gesture_mode {
                    GestureMode::QsPullDown => {
                        let frac = if self.touch_down_y < QS_PULL_TOP_Y {
                            (y / 680.0).clamp(0.0, 1.0)
                        } else {
                            (1.0 + dy_total / 680.0).clamp(0.0, 1.0)
                        };
                        self.os.qs_spring.snap(frac);
                        DeviceAction::None
                    }
                    GestureMode::RecentsPullUp => {
                        self.os.pill_drag_y = (-dy_total * 0.45).clamp(0.0, PILL_MAX_DRAG_Y);
                        DeviceAction::None
                    }
                    GestureMode::RecentsScrollX => {
                        self.os.recents_scroll_x.on_drag_delta(-dx_step);
                        DeviceAction::None
                    }
                    GestureMode::EdgeBack => {
                        if self.back_edge == -1 {
                            self.back_pull = (x - 10.0).clamp(0.0, 120.0);
                        } else if self.back_edge == 1 {
                            self.back_pull = (530.0 - x).clamp(0.0, 120.0);
                        }
                        self.os.edge_back_pull = (self.back_pull / 72.0).clamp(0.0, 1.0);
                        self.back_y = y;
                        self.os.edge_back_y = y;
                        DeviceAction::None
                    }
                    GestureMode::Pending => {
                        let dist = dx_total.abs().max(dy_total.abs());
                        if dist > 12.0 {
                            let on_qs_slider =
                                self.touch_down_id.as_deref() == Some("qs_brightness_slider");
                            let on_settings_slider = matches!(
                                self.touch_down_id.as_deref(),
                                Some("settings_brightness_slider") | Some("brightness_slider")
                            );
                            if (on_qs_slider || on_settings_slider)
                                && dx_total.abs() >= dy_total.abs()
                            {
                                self.gesture_mode = GestureMode::SliderDrag;
                                self.os.gesture = ActiveGesture::SliderDrag;
                                return if on_qs_slider {
                                    self.apply_qs_brightness_at_x(x)
                                } else {
                                    self.apply_brightness_at_x(x)
                                };
                            } else if self.os.is_qs_open() && dy_total < -14.0 {
                                self.gesture_mode = GestureMode::QsPullDown;
                                self.os.gesture = ActiveGesture::QsPullDown;
                                let frac = (1.0 + dy_total / 680.0).clamp(0.0, 1.0);
                                self.os.qs_spring.snap(frac);
                            } else if self.os.is_recents_open()
                                && dx_total.abs() > dy_total.abs()
                            {
                                self.gesture_mode = GestureMode::RecentsScrollX;
                                self.os.gesture = ActiveGesture::RecentsScrollX;
                                self.os.recents_scroll_x.on_drag_delta(-dx_step);
                            } else if dy_total.abs() > dx_total.abs() * 1.1
                                && !self.os.is_qs_open()
                                && !self.os.is_recents_open()
                            {
                                self.gesture_mode = GestureMode::VerticalScroll;
                                self.os.gesture = ActiveGesture::ContentScrollY;
                                self.apply_vertical_scroll(dy_step);
                            } else if dx_total.abs() > dy_total.abs() * 1.25
                                && !self.has_modal_open()
                            {
                                self.gesture_mode = GestureMode::HorizontalPager;
                                self.pager_drag_x = dx_total;
                                if self.screen == 0 {
                                    self.os.home_page_count = self.home_cfg.page_count;
                                    self.os.home_drag_begin();
                                    self.os.home_drag_move(dx_total, PHONE_W as f32);
                                }
                            }
                        }
                        DeviceAction::None
                    }
                    GestureMode::SliderDrag => {
                        if self.touch_down_id.as_deref() == Some("qs_brightness_slider") {
                            self.apply_qs_brightness_at_x(x)
                        } else {
                            self.apply_brightness_at_x(x)
                        }
                    }
                    GestureMode::VerticalScroll => {
                        self.apply_vertical_scroll(dy_step);
                        DeviceAction::None
                    }
                    GestureMode::HorizontalPager => {
                        self.pager_drag_x = dx_total;
                        if self.screen == 0 {
                            self.os.home_drag_move(dx_step, PHONE_W as f32);
                        }
                        DeviceAction::None
                    }
                    GestureMode::Idle => DeviceAction::None,
                }
            }
            "up" => {
                let mode = self.gesture_mode;
                self.gesture_mode = GestureMode::Idle;
                self.os.gesture = ActiveGesture::None;
                self.os.is_dragging = false;
                let (vx, vy) = self.os.compute_fling_velocity();
                self.os.last_vel_x = vx;
                self.os.last_vel_y = vy;
                self.os.clear_touch_samples();
                self.os.scroll_accum_y = 0.0;
                let dx_total = x - self.touch_down_x;
                let dy_total = y - self.touch_down_y;
                let down_id = self.touch_down_id.take();

                match mode {
                    GestureMode::QsPullDown => {
                        if self.touch_down_y < QS_PULL_TOP_Y && dy_total.abs() < 12.0 {
                            self.blur_backdrop.borrow_mut().invalidate();
                            self.os.open_qs();
                            self.last_action = "Open Quick Settings".to_string();
                        } else if self.os.qs_spring.pos > 0.35 || dy_total > 48.0 {
                            self.blur_backdrop.borrow_mut().invalidate();
                            self.os.open_qs();
                            self.last_action = "Open Quick Settings".to_string();
                        } else {
                            self.os.close_qs();
                            self.last_action = "Closed Quick Settings".to_string();
                        }
                        DeviceAction::None
                    }
                    GestureMode::RecentsPullUp => {
                        if -dy_total > 48.0 {
                            self.os.open_recents_blurred();
                            self.blur_backdrop.borrow_mut().invalidate();
                            self.recents_open = true;
                            self.last_action = "Open Recents Switcher".to_string();
                        } else if dy_total.abs() < 16.0 {
                            self.os.go_home_from_recents();
                            self.recents_open = false;
                            self.reboot_sheet_open = false;
                            self.screen = 0;
                            self.transition_t = 0.0;
                            self.last_action = "Gesture Home".to_string();
                        }
                        DeviceAction::None
                    }
                    GestureMode::RecentsScrollX => {
                        self.os.recents_scroll_x.on_release(-vx);
                        DeviceAction::None
                    }
                    GestureMode::EdgeBack => {
                        let pull = self.back_pull;
                        self.back_edge = 0;
                        self.back_pull = 0.0;
                        self.os.edge_back_pull = 0.0;
                        if pull >= 42.0 {
                            self.execute_smart_back();
                            return DeviceAction::None;
                        } else if pull >= 14.0 {
                            return DeviceAction::None;
                        }
                        let hit = down_id.or_else(|| {
                            self.cached_hitboxes()
                                .hit_test(x, y)
                                .map(|b| b.id.clone())
                        });
                        if let Some(id) = hit {
                            return self.dispatch_tap(&id, x, y);
                        }
                        DeviceAction::None
                    }
                    GestureMode::HorizontalPager => {
                        self.pager_drag_x = 0.0;
                        if self.screen == 0 {
                            let rem_dx = x - self.touch_last_x;
                            if rem_dx.abs() > 0.0 {
                                self.os.home_drag_move(rem_dx, PHONE_W as f32);
                            }
                            self.os.home_drag_end(vx, PHONE_W as f32);
                            self.last_action = format!("Home Page {}", self.os.home_page + 1);
                        } else if dx_total.abs() > 56.0 {
                            let cur_pos = MAIN_PAGER_SCREENS
                                .iter()
                                .position(|&s| s == self.screen)
                                .unwrap_or(0);
                            let next_pos = if dx_total < -56.0 {
                                (cur_pos + 1).min(MAIN_PAGER_SCREENS.len() - 1)
                            } else {
                                cur_pos.saturating_sub(1)
                            };
                            if next_pos != cur_pos {
                                self.open_app(MAIN_PAGER_SCREENS[next_pos]);
                                self.last_action = format!("Swipe -> {}", self.screen_name());
                                let act = self.last_action.clone();
                                self.push_trace(format!("[pager] {act}"));
                            }
                        }
                        DeviceAction::None
                    }
                    GestureMode::VerticalScroll => {
                        self.release_vertical_scroll(vy);
                        DeviceAction::None
                    }
                    GestureMode::SliderDrag => {
                        if down_id.as_deref() == Some("qs_brightness_slider") {
                            self.apply_qs_brightness_at_x(x)
                        } else {
                            self.apply_brightness_at_x(x)
                        }
                    }
                    GestureMode::Pending => {
                        let hb = self.cached_hitboxes();
                        let hit = hb.hit_test(x, y).map(|b| b.id.clone()).or(down_id);
                        if self.os.is_qs_open() && y > 680.0 {
                            self.os.close_qs();
                            self.last_action = "Closed Quick Settings".to_string();
                            return DeviceAction::None;
                        }
                        if let Some(id) = hit {
                            self.dispatch_tap(&id, x, y)
                        } else {
                            self.last_hit_id = "miss".to_string();
                            DeviceAction::None
                        }
                    }
                    GestureMode::Idle => DeviceAction::None,
                }
            }
            _ => DeviceAction::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pulih_gfx::Color;

    fn foreground_overlaps(hb: &HitBoxRegistry) -> Vec<(String, String)> {
        const BACKDROP_IDS: [&str; 3] = ["recents_bg_home", "home_edit_dismiss", "qs_dismiss"];
        hb.find_overlaps()
            .into_iter()
            .filter(|(a, b)| {
                !BACKDROP_IDS.contains(&a.as_str()) && !BACKDROP_IDS.contains(&b.as_str())
            })
            .collect()
    }

    fn tap_hitbox(ui: &mut PulihUiState, id: &str) -> DeviceAction {
        let (_c, hb) = ui.render_frame();
        let b = hb
            .boxes
            .iter()
            .rev()
            .find(|b| b.id == id)
            .unwrap_or_else(|| panic!("hitbox '{id}' not found on screen {}", ui.screen));
        let cx = (b.x + b.w * 0.5) as i32;
        let cy = (b.y + b.h * 0.5) as i32;
        let d = ui.handle_touch_px("down", cx, cy, PHONE_W, PHONE_H);
        assert_eq!(
            d,
            DeviceAction::None,
            "tap down should not fire action prematurely"
        );
        ui.handle_touch_px("up", cx, cy, PHONE_W, PHONE_H)
    }

    #[test]
    fn blit_matches_drm_format_xbgr8888_without_rb_swap() {
        let c = Canvas::new(4, 4, 0xFFE5_3935);
        let mut dst = vec![0u32; 8 * 8];
        c.blit_to_xrgb8888_scaled(&mut dst, 8, 8, 8);
        let expected = Color::rgb(0xE5, 0x39, 0x35).to_xbgr8888();
        assert_eq!(dst[0], expected);
        assert_eq!(dst[0], 0xFF35_39E5);
    }

    #[test]
    fn dump_ui_json_contains_required_fields() {
        let ui = PulihUiState::new();
        let json = ui.dump_ui_json();
        assert!(json.contains("\"screen\":0"));
        assert!(json.contains("\"screen_name\":\"Home\""));
        assert!(json.contains("\"nav_mode\":\"gesture\""));
        assert!(json.contains("\"gpu_label\":\"CPU FAST\""));
        assert!(json.contains("\"qs_open\":false"));
        assert!(json.contains("\"recents_open\":false"));
    }

    #[test]
    fn idle_home_and_ota_do_not_animate_or_tick() {
        let mut ui = PulihUiState::new();
        ui.transition_t = 1.0;
        ui.ripple_t = 1.0;
        ui.back_edge = 0;

        ui.screen = 0;
        assert!(!ui.is_animating());
        assert!(!ui.tick(0.016));

        ui.screen = 5;
        assert!(!ui.is_animating());
        assert!(!ui.tick(0.016));
    }

    #[test]
    fn all_screens_have_zero_hitbox_overlaps_across_gesture_and_3btn_modes() {
        for nav in [NavMode::Gesture, NavMode::ThreeButton] {
            for sys in [UiSystem::M3Expressive, UiSystem::IosStyle] {
                for scr in 0usize..=8 {
                    let mut ui = PulihUiState::new();
                    ui.screen = scr;
                    ui.nav_mode = nav;
                    ui.system = sys;
                    let (_c, hb) = ui.render_frame();
                    let overlaps = hb.find_overlaps();
                    assert!(
                        overlaps.is_empty(),
                        "screen {scr} overlaps for {:?}/{:?}: {:?}",
                        sys,
                        nav,
                        overlaps
                    );
                }
            }
        }

        let mut ui = PulihUiState::new();
        ui.screen = 4;
        let act = tap_hitbox(&mut ui, "settings_hz_90");
        assert_eq!(act, DeviceAction::SetRefreshHz(90));
        assert_eq!(ui.refresh_hz, 90);
    }

    #[test]
    fn launcher_opens_apps_records_recents_and_opens_reboot_sheet() {
        let mut ui = PulihUiState::new();
        ui.screen = 0;
        ui.active_slot = "B".to_string();

        // Tap Files icon on Android 17 Launcher -> screen 1 & recorded in recent_apps
        assert_eq!(tap_hitbox(&mut ui, "app_open_files"), DeviceAction::None);
        assert_eq!(ui.screen, 1);
        assert_eq!(ui.os.recent_apps, vec![1]);

        // Tap Gesture Pill to return Home (Launcher)
        assert_eq!(tap_hitbox(&mut ui, "sys_gesture_pill"), DeviceAction::None);
        assert_eq!(ui.screen, 0);

        // Tap Reboot icon on Launcher -> opens Reboot Sheet with 0 overlaps
        assert_eq!(tap_hitbox(&mut ui, "app_open_reboot"), DeviceAction::None);
        assert!(ui.reboot_sheet_open);
        let (_c, hb) = ui.render_frame();
        assert!(
            hb.find_overlaps().is_empty(),
            "reboot sheet overlaps: {:?}",
            hb.find_overlaps()
        );
        assert_eq!(tap_hitbox(&mut ui, "reboot_switch_slot"), DeviceAction::SwitchSlot);
        assert_eq!(tap_hitbox(&mut ui, "reboot_recovery"), DeviceAction::RebootRecovery);
        assert!(!ui.reboot_sheet_open);
    }

    #[test]
    fn qs_shade_pull_down_tiles_slider_and_zero_overlaps() {
        let mut ui = PulihUiState::new();
        ui.screen = 0;
        let _ = ui.render_frame();

        // Pull down from top status bar
        assert_eq!(ui.handle_touch_px("down", 270, 20, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("move", 270, 380, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("up", 270, 380, PHONE_W, PHONE_H), DeviceAction::None);
        assert!(ui.os.is_qs_open());

        // Settle QS spring at 120Hz
        for _ in 0..120 {
            ui.tick(1.0 / 120.0);
        }
        assert!((ui.os.qs_spring.pos - 1.0).abs() < 0.01);

        let (_c, hb) = ui.render_frame();
        let overlaps = foreground_overlaps(&hb);
        assert!(overlaps.is_empty(), "QS shade overlaps: {:?}", overlaps);

        // Cycle Hz tile: 120 -> 90
        let hz_act = tap_hitbox(&mut ui, "qs_tile_hz");
        assert_eq!(hz_act, DeviceAction::SetRefreshHz(90));
        assert_eq!(ui.refresh_hz, 90);

        // Toggle theme Dark -> Light
        assert_eq!(tap_hitbox(&mut ui, "qs_tile_theme"), DeviceAction::None);
        assert_eq!(ui.mode, UiMode::Light);

        // Brightness slider tap emits SetBrightness
        let br_act = tap_hitbox(&mut ui, "qs_brightness_slider");
        assert!(matches!(br_act, DeviceAction::SetBrightness(_)));

        // Close QS via handle and settle to 0% idle CPU
        assert_eq!(tap_hitbox(&mut ui, "qs_close_handle"), DeviceAction::None);
        for _ in 0..180 {
            ui.tick(1.0 / 120.0);
        }
        assert!(!ui.os.is_qs_open());
        assert!(!ui.is_animating());
    }

    #[test]
    fn recents_switcher_gesture_open_switch_dismiss_and_zero_overlaps() {
        let mut ui = PulihUiState::new();
        ui.open_app(1); // Files
        ui.open_app(5); // Install
        ui.open_app(2); // Browser
        assert_eq!(ui.os.recent_apps, vec![2, 5, 1]);

        let _ = ui.render_frame();
        // Swipe up from bottom gesture pill (y > 1136) by > 48px
        assert_eq!(ui.handle_touch_px("down", 270, 1185, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("move", 270, 1100, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("up", 270, 1100, PHONE_W, PHONE_H), DeviceAction::None);
        assert!(ui.os.is_recents_open());

        for _ in 0..120 {
            ui.tick(1.0 / 120.0);
        }
        let (_c, hb) = ui.render_frame();
        let overlaps = foreground_overlaps(&hb);
        assert!(overlaps.is_empty(), "Recents overlaps: {:?}", overlaps);

        // Dismiss top card (Browser = 2)
        assert_eq!(tap_hitbox(&mut ui, "recents_dismiss_2"), DeviceAction::None);
        assert_eq!(ui.os.recent_apps, vec![5, 1]);

        // Tap Install card (5) -> switches to screen 5 & closes Recents
        assert_eq!(tap_hitbox(&mut ui, "recents_scr_5"), DeviceAction::None);
        assert_eq!(ui.screen, 5);
        for _ in 0..180 {
            ui.tick(1.0 / 120.0);
        }
        assert!(!ui.os.is_recents_open());
        assert!(!ui.is_animating());
    }

    #[test]
    fn files_screen_has_zero_legacy_scroll_buttons() {
        for dual in [false, true] {
            let mut ui = PulihUiState::new();
            ui.screen = 1;
            ui.fm.dual_pane = dual;
            let (_c, hb) = ui.render_frame();
            for b in &hb.boxes {
                assert!(
                    !b.id.starts_with("fm_scr_up_") && !b.id.starts_with("fm_scr_dn_"),
                    "legacy scroll button '{}' must be removed",
                    b.id
                );
            }
            assert!(hb.find_overlaps().is_empty());
        }
    }

    #[test]
    fn install_zip_picker_and_flash_queue_workflow() {
        let tmp = std::env::temp_dir().join("pulih_test_install_dir");
        let sub = tmp.join("roms");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&sub).unwrap();
        fs::write(tmp.join("a_test.zip"), b"PK\x03\x04dummy").unwrap();
        fs::write(tmp.join("b_boot.img"), b"ANDROID!").unwrap();
        fs::write(tmp.join("ignore.txt"), b"not flashable").unwrap();

        let mut ui = PulihUiState::new();
        ui.screen = 5;
        ui.install_dir = tmp.to_string_lossy().to_string();
        ui.refresh_install_dir();

        assert_eq!(ui.install_entries.len(), 3);
        assert!(ui.install_entries[0].is_dir);
        assert_eq!(ui.install_entries[0].name, "roms");
        assert_eq!(ui.install_entries[1].name, "a_test.zip");
        assert_eq!(ui.install_entries[2].name, "b_boot.img");

        assert_eq!(tap_hitbox(&mut ui, "install_row_1"), DeviceAction::None);
        assert_eq!(tap_hitbox(&mut ui, "install_row_2"), DeviceAction::None);
        assert_eq!(ui.flash_queue.len(), 2);

        let act = tap_hitbox(&mut ui, "install_flash_now");
        assert_eq!(
            act,
            DeviceAction::FlashZip(format!("{}/a_test.zip", tmp.to_string_lossy()))
        );
        assert_eq!(ui.flash_queue.len(), 1);

        assert_eq!(tap_hitbox(&mut ui, "install_clear_queue"), DeviceAction::None);
        assert!(ui.flash_queue.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn files_multi_select_batch_ops_and_flash_handoff() {
        let mut ui = PulihUiState::new();
        ui.screen = 1;
        ui.fm.navigate_to(0, "/sdcard/Download");
        assert!(ui.fm.panes[0].entries.len() >= 2);

        assert_eq!(tap_hitbox(&mut ui, "fm_chk_0_0"), DeviceAction::None);
        assert_eq!(ui.fm.selection_count(), 1);

        let (_c, hb) = ui.render_frame();
        assert!(
            hb.find_overlaps().is_empty(),
            "files multi-select overlaps: {:?}",
            hb.find_overlaps()
        );

        assert_eq!(tap_hitbox(&mut ui, "fm_sel_all"), DeviceAction::None);
        assert_eq!(ui.fm.selection_count(), ui.fm.panes[0].entries.len());

        ui.fm.toggle_select("/system");
        assert!(ui.fm.is_selected("/system"));

        let zip_count = ui.fm.selected_zips().len();
        if zip_count > 0 {
            assert_eq!(tap_hitbox(&mut ui, "fm_sel_flash"), DeviceAction::None);
            assert_eq!(ui.screen, 5);
            assert_eq!(ui.flash_queue.len(), zip_count);
            assert_eq!(ui.fm.selection_count(), 0);
        }
    }

    #[test]
    fn vertical_scroll_on_brightness_slider_does_not_change_brightness() {
        let mut ui = PulihUiState::new();
        ui.screen = 4;
        let orig_slider = ui.slider_val;
        let (_c, hb) = ui.render_frame();
        let slider = hb
            .boxes
            .iter()
            .find(|b| b.id == "settings_brightness_slider")
            .expect("settings_brightness_slider missing");
        let sx = (slider.x + slider.w * 0.25) as i32;
        let sy = (slider.y + slider.h * 0.5) as i32;

        assert_eq!(ui.handle_touch_px("down", sx, sy, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("move", sx + 2, sy - 40, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.gesture_mode, GestureMode::VerticalScroll);
        assert_eq!(ui.handle_touch_px("move", sx + 4, sy - 90, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("up", sx + 4, sy - 90, PHONE_W, PHONE_H), DeviceAction::None);

        assert!(
            (ui.slider_val - orig_slider).abs() < 1e-6,
            "vertical scroll must not change brightness"
        );
        assert!(ui.scroll_y[4] > 0.0, "settings scroll_y should advance");

        ui.scroll_y[4] = 0.0;
        ui.os.scroll_settings.offset = 0.0;
        let _ = ui.render_frame();
        assert_eq!(ui.handle_touch_px("down", sx, sy, PHONE_W, PHONE_H), DeviceAction::None);
        let act = ui.handle_touch_px("move", sx + 120, sy + 2, PHONE_W, PHONE_H);
        assert_eq!(ui.gesture_mode, GestureMode::SliderDrag);
        assert!(matches!(act, DeviceAction::SetBrightness(_)));
        let up_act = ui.handle_touch_px("up", sx + 120, sy + 2, PHONE_W, PHONE_H);
        assert!(matches!(up_act, DeviceAction::SetBrightness(_)));
        assert!((ui.slider_val - orig_slider).abs() > 0.05);
    }

    #[test]
    fn horizontal_swipe_pager_switches_main_screens() {
        let mut ui = PulihUiState::new();
        ui.screen = 1;
        let _ = ui.render_frame();

        assert_eq!(ui.handle_touch_px("down", 380, 600, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("move", 240, 600, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.gesture_mode, GestureMode::HorizontalPager);
        assert_eq!(ui.handle_touch_px("up", 200, 600, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.screen, 5);

        assert_eq!(ui.handle_touch_px("down", 140, 600, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("move", 280, 602, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("up", 320, 602, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.screen, 1);
    }

    #[test]
    fn home_horizontal_swipe_pans_workspace_pages_never_switches_apps() {
        let mut ui = PulihUiState::new();
        ui.home_cfg = home_config::HomeConfig::default();
        ui.os.home_page_count = ui.home_cfg.page_count;
        ui.os.set_home_page(0, PHONE_W as f32);
        ui.screen = 0;
        let _ = ui.render_frame();

        // Swipe left on Home -> pans to Page 1, NEVER switches screen to Files (1) or Browser (2)
        assert_eq!(ui.handle_touch_px("down", 440, 600, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("move", 320, 602, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.gesture_mode, GestureMode::HorizontalPager);
        assert!(ui.os.home_dragging);
        assert_eq!(ui.handle_touch_px("move", 180, 604, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("up", 140, 604, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.screen, 0, "horizontal swipe on Home must NEVER switch apps");
        assert_eq!(ui.os.home_page, 1);

        // 120Hz spring settles cleanly to Page 1 (540.0) and reaches 0% idle CPU
        for _ in 0..240 {
            ui.tick(1.0 / 120.0);
        }
        assert!((ui.os.home_scroll_x - PHONE_W as f32).abs() < 0.5);
        assert!(!ui.is_animating());

        // Render Page 1 with widgets -> zero overlaps
        let (_c, hb1) = ui.render_frame();
        assert!(
            foreground_overlaps(&hb1).is_empty(),
            "Home Page 1 overlaps: {:?}",
            foreground_overlaps(&hb1)
        );

        // Swipe right back to Page 0
        assert_eq!(ui.handle_touch_px("down", 100, 600, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("move", 280, 602, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("up", 420, 604, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.screen, 0);
        assert_eq!(ui.os.home_page, 0);
        for _ in 0..240 {
            ui.tick(1.0 / 120.0);
        }
        assert!(ui.os.home_scroll_x.abs() < 0.5);
        assert!(!ui.is_animating());

        // Tapping page indicator dot jumps directly to Page 1 without switching apps
        assert_eq!(tap_hitbox(&mut ui, "home_page_1"), DeviceAction::None);
        assert_eq!(ui.screen, 0);
        assert_eq!(ui.os.home_page, 1);
    }

    #[test]
    fn recents_blurred_backdrop_and_tap_empty_background_returns_home() {
        let mut ui = PulihUiState::new();
        ui.home_cfg = home_config::HomeConfig::default();
        ui.os.home_page_count = ui.home_cfg.page_count;
        ui.open_app(1);
        ui.open_app(5);
        assert_eq!(ui.screen, 5);

        // Open Recents via gesture pull-up from bottom pill
        let _ = ui.render_frame();
        assert_eq!(ui.handle_touch_px("down", 270, 1185, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("move", 270, 1090, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("up", 270, 1090, PHONE_W, PHONE_H), DeviceAction::None);
        assert!(ui.os.is_recents_open());
        assert!(!ui.blur_backdrop.borrow().is_valid(), "backdrop invalidated on Recents open");

        for _ in 0..120 {
            ui.tick(1.0 / 120.0);
        }
        let (_c, hb) = ui.render_frame();
        assert!(
            ui.blur_backdrop.borrow().is_valid(),
            "Recents render must capture and cache blurred live Launcher backdrop"
        );
        assert!(!ui.blur_backdrop.borrow().blurred_rgba().is_empty());
        assert!(
            foreground_overlaps(&hb).is_empty(),
            "Recents overlaps: {:?}",
            foreground_overlaps(&hb)
        );
        assert!(
            hb.boxes.iter().any(|b| b.id == "recents_bg_home"),
            "recents_bg_home backdrop hitbox must be registered"
        );

        // Tap empty blurred backdrop area (top-left outside cards) -> returns cleanly to Home
        assert_eq!(ui.handle_touch_px("down", 40, 120, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.handle_touch_px("up", 40, 120, PHONE_W, PHONE_H), DeviceAction::None);
        assert_eq!(ui.screen, 0);
        assert_eq!(ui.os.recents_spring.target, 0.0);
        assert!(!ui.recents_open);
        assert_eq!(ui.last_action, "Home");

        for _ in 0..180 {
            ui.tick(1.0 / 120.0);
        }
        assert!(!ui.os.is_recents_open());
        assert!(!ui.is_animating());
    }

    #[test]
    fn home_customize_sheet_toggles_widgets_grid_wallpaper_with_zero_overlaps() {
        let mut ui = PulihUiState::new();
        ui.home_cfg = home_config::HomeConfig::default();
        ui.os.home_page_count = ui.home_cfg.page_count;
        ui.os.set_home_page(0, PHONE_W as f32);
        ui.screen = 0;

        // Open Customize Home sheet from top-right pill
        assert_eq!(tap_hitbox(&mut ui, "home_customize_open"), DeviceAction::None);
        assert!(ui.os.home_edit_open);
        assert_eq!(ui.os.home_edit_tab, 0);

        // Tab 0 (Widgets): zero overlaps + toggle widget + cycle page
        let (_c, hb0) = ui.render_frame();
        assert!(
            foreground_overlaps(&hb0).is_empty(),
            "Customize Tab 0 overlaps: {:?}",
            foreground_overlaps(&hb0)
        );
        let hw_before = ui
            .home_cfg
            .widgets
            .iter()
            .find(|w| w.kind == home_config::WidgetKind::HardwareGauge)
            .unwrap()
            .enabled;
        assert_eq!(tap_hitbox(&mut ui, "home_edit_wtog_3"), DeviceAction::None);
        let hw_after = ui
            .home_cfg
            .widgets
            .iter()
            .find(|w| w.kind == home_config::WidgetKind::HardwareGauge)
            .unwrap()
            .enabled;
        assert_ne!(hw_before, hw_after);

        assert_eq!(tap_hitbox(&mut ui, "home_edit_wpage_0"), DeviceAction::None);
        let glance_page = ui
            .home_cfg
            .widgets
            .iter()
            .find(|w| w.kind == home_config::WidgetKind::AtAGlance)
            .unwrap()
            .page;
        assert_eq!(glance_page, 1);

        // Tab 1 (Layout): zero overlaps + grid + page count + dock labels
        assert_eq!(tap_hitbox(&mut ui, "home_edit_tab_1"), DeviceAction::None);
        assert_eq!(ui.os.home_edit_tab, 1);
        let (_c, hb1) = ui.render_frame();
        assert!(
            foreground_overlaps(&hb1).is_empty(),
            "Customize Tab 1 overlaps: {:?}",
            foreground_overlaps(&hb1)
        );
        assert_eq!(tap_hitbox(&mut ui, "home_edit_grid_2"), DeviceAction::None);
        assert_eq!(ui.home_cfg.grid, home_config::GridPreset::Dense5x5);
        assert_eq!(tap_hitbox(&mut ui, "home_edit_pages_inc"), DeviceAction::None);
        assert_eq!(ui.home_cfg.page_count, 3);
        assert_eq!(ui.os.home_page_count, 3);
        assert_eq!(tap_hitbox(&mut ui, "home_edit_dock_labels"), DeviceAction::None);
        assert!(ui.home_cfg.show_dock_labels);

        // Tab 2 (Style): zero overlaps + wallpaper + accent
        assert_eq!(tap_hitbox(&mut ui, "home_edit_tab_2"), DeviceAction::None);
        assert_eq!(ui.os.home_edit_tab, 2);
        let (_c, hb2) = ui.render_frame();
        assert!(
            foreground_overlaps(&hb2).is_empty(),
            "Customize Tab 2 overlaps: {:?}",
            foreground_overlaps(&hb2)
        );
        assert_eq!(tap_hitbox(&mut ui, "home_edit_wp_1"), DeviceAction::None);
        assert_eq!(ui.home_cfg.wallpaper, home_config::WallpaperPreset::CobaltAurora);
        assert_eq!(tap_hitbox(&mut ui, "home_edit_accent_2"), DeviceAction::None);
        assert_eq!(ui.home_cfg.accent, home_config::AccentPreset::MintTeal);

        // Close Customize Home and verify customized Home Launcher renders with zero overlaps
        assert_eq!(tap_hitbox(&mut ui, "home_edit_close"), DeviceAction::None);
        assert!(!ui.os.home_edit_open);
        let (_c, hb_home) = ui.render_frame();
        assert!(
            foreground_overlaps(&hb_home).is_empty(),
            "Customized Home overlaps: {:?}",
            foreground_overlaps(&hb_home)
        );

        let _ = fs::remove_file(home_config::FALLBACK_CONF_PATH);
    }

    #[test]
    fn fractional_scroll_accumulates_sub_12px_120hz_drags_in_text_viewer_and_browser() {
        let mut ui = PulihUiState::new();

        // Files TextViewer: 6px upward drags (dy_step = -6.0) must accumulate into whole lines.
        ui.open_app(1);
        ui.fm.overlay = FmOverlay::TextViewer {
            title: "test.log".to_string(),
            lines: (0..60).map(|i| format!("line {i}")).collect(),
            scroll: 0,
        };
        for _ in 0..8 {
            ui.apply_vertical_scroll(-6.0);
        }
        match &ui.fm.overlay {
            FmOverlay::TextViewer { scroll, .. } => {
                assert_eq!(*scroll, 2, "8 * 6px = 48px must advance 2 lines without dropping");
            }
            _ => panic!("expected TextViewer overlay"),
        }
        assert!(ui.os.scroll_accum_y.abs() < 1e-4);

        // Browser: 8px upward drags (dy_step = -8.0) must accumulate and advance scroll_y.
        ui.open_app(2);
        assert_eq!(ui.os.scroll_accum_y, 0.0);
        let before = ui.browser.active().scroll_y;
        for _ in 0..6 {
            ui.apply_vertical_scroll(-8.0);
        }
        assert!(
            ui.browser.active().scroll_y > before,
            "6 * 8px = 48px must advance browser scroll_y without dropping sub-12px steps"
        );
    }

    #[test]
    fn active_touch_drag_keeps_ui_animating_for_120hz_pacing() {
        let mut ui = PulihUiState::new();
        ui.open_app(4);
        ui.transition_t = 1.0;
        ui.ripple_t = 1.0;
        assert!(!ui.is_animating());

        assert_eq!(ui.handle_touch_px("down", 270, 600, PHONE_W, PHONE_H), DeviceAction::None);
        ui.ripple_t = 1.0;
        assert!(
            ui.is_animating(),
            "active touch_down/drag must keep is_animating() true"
        );

        assert_eq!(ui.handle_touch_px("move", 270, 560, PHONE_W, PHONE_H), DeviceAction::None);
        assert!(ui.is_animating());

        assert_eq!(ui.handle_touch_px("up", 270, 560, PHONE_W, PHONE_H), DeviceAction::None);
        for _ in 0..240 {
            ui.tick(1.0 / 120.0);
        }
        assert!(!ui.is_animating());
    }
}
