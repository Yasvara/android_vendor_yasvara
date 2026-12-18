// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Android 17 Pure Multi-Page Home Launcher for Pulih Recovery (`launcher.rs`).
//!
//! 100% pure Rust (`std`-only, zero external crates, zero warnings under
//! `RUSTFLAGS="-D warnings"`). Dynamically computes all layout geometry from
//! `canvas.w` and `canvas.h` (zero hardcoded `540x1200` assumptions), rendering:
//! - Material You tonal wallpaper gradient (configurable `(top, mid, bottom)` stops
//!   via [`WallpaperPreset`], cached per viewport/palette for 120Hz frame pacing)
//! - Horizontal multi-page Home workspace (`page_count`, `current_page`, continuous
//!   `scroll_offset_x` in logical pixels) with dynamic 4x4..5x5 app grid density
//! - Per-page top widget slot area driven by pre-measured heights and a render callback
//! - Pinned top-right M3E `"Customize"` pill trigger (`"home_customize_open"`)
//! - Android 17 morphing page indicator dots (`"home_page_0"`, `"home_page_1"`, ...)
//! - Pinned floating glass Dock (with optional `show_dock_labels`) and bottom Search
//!   Pill (`"home_search"`) anchored across all Home pages.

use super::apps::{self, AppId};
use super::canvas::{Align, Canvas, HitBoxRegistry};
use super::palette::{with_alpha, Palette, UiMode, UiSystem};
use std::cell::RefCell;

/// Static hitbox identifiers for workspace page indicator dots (`0..16`).
const PAGE_DOT_HIT_IDS: [&str; 16] = [
    "home_page_0",
    "home_page_1",
    "home_page_2",
    "home_page_3",
    "home_page_4",
    "home_page_5",
    "home_page_6",
    "home_page_7",
    "home_page_8",
    "home_page_9",
    "home_page_10",
    "home_page_11",
    "home_page_12",
    "home_page_13",
    "home_page_14",
    "home_page_15",
];

/// Material You tonal wallpaper gradient preset (`(top, mid, bottom)` colors).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WallpaperPreset {
    /// Human-readable preset display name.
    pub name: &'static str,
    /// Top gradient stop in native Canvas/Palette `u32` color format.
    pub top: u32,
    /// Mid gradient stop in native Canvas/Palette `u32` color format.
    pub mid: u32,
    /// Bottom gradient stop in native Canvas/Palette `u32` color format.
    pub bottom: u32,
}

impl WallpaperPreset {
    /// Creates a custom Material You tonal wallpaper preset from native `u32` colors.
    pub const fn custom(name: &'static str, top: u32, mid: u32, bottom: u32) -> Self {
        Self {
            name,
            top,
            mid,
            bottom,
        }
    }

    /// Default Obsidian Tonal dark Material You wallpaper gradient.
    pub fn obsidian_tonal() -> Self {
        Self {
            name: "Obsidian Tonal",
            top: pack_rgb_native(14, 17, 26),
            mid: pack_rgb_native(22, 24, 38),
            bottom: pack_rgb_native(11, 13, 20),
        }
    }

    /// Deep Sapphire Night tonal gradient.
    pub fn sapphire_night() -> Self {
        Self {
            name: "Sapphire Night",
            top: pack_rgb_native(12, 22, 40),
            mid: pack_rgb_native(19, 34, 58),
            bottom: pack_rgb_native(10, 16, 28),
        }
    }

    /// Deep Emerald Dusk tonal gradient.
    pub fn emerald_dusk() -> Self {
        Self {
            name: "Emerald Dusk",
            top: pack_rgb_native(12, 28, 26),
            mid: pack_rgb_native(19, 42, 38),
            bottom: pack_rgb_native(10, 19, 18),
        }
    }

    /// Rich Amethyst Bloom tonal gradient.
    pub fn amethyst_bloom() -> Self {
        Self {
            name: "Amethyst Bloom",
            top: pack_rgb_native(26, 17, 38),
            mid: pack_rgb_native(39, 25, 56),
            bottom: pack_rgb_native(17, 12, 26),
        }
    }

    /// Soft Dawn Mist tonal gradient suited for light mode.
    pub fn dawn_mist() -> Self {
        Self {
            name: "Dawn Mist",
            top: pack_rgb_native(234, 239, 249),
            mid: pack_rgb_native(244, 242, 250),
            bottom: pack_rgb_native(229, 235, 246),
        }
    }

    /// Returns the built-in Material You tonal wallpaper presets.
    pub fn presets() -> [Self; 5] {
        [
            Self::obsidian_tonal(),
            Self::sapphire_night(),
            Self::emerald_dusk(),
            Self::amethyst_bloom(),
            Self::dawn_mist(),
        ]
    }

    /// Derives a harmonious tonal gradient from the active [`Palette`] and [`UiMode`].
    pub fn from_palette(pal: &Palette, mode: UiMode) -> Self {
        let (top_mix, mid_mix, bot_mix) = match mode {
            UiMode::Dark => (0.16, 0.10, 0.22),
            UiMode::Light => (0.12, 0.08, 0.14),
        };
        Self {
            name: "Dynamic Tonal",
            top: lerp_color(pal.surface, pal.primary_container, top_mix),
            mid: lerp_color(pal.surface, pal.secondary_container, mid_mix),
            bottom: lerp_color(pal.surface, pal.tertiary_container, bot_mix),
        }
    }
}

impl Default for WallpaperPreset {
    fn default() -> Self {
        Self::obsidian_tonal()
    }
}

/// Cache key for the rendered Launcher tonal wallpaper backdrop.
#[derive(Clone, Copy, PartialEq, Eq)]
struct BackdropCacheKey {
    w: u32,
    h: u32,
    wp_top: u32,
    wp_mid: u32,
    wp_bottom: u32,
    primary: u32,
    primary_container: u32,
    secondary: u32,
    secondary_container: u32,
    tertiary: u32,
    tertiary_container: u32,
    outline_variant: u32,
    mode: UiMode,
}

thread_local! {
    static BACKDROP_CACHE: RefCell<Option<(BackdropCacheKey, Vec<u8>)>> = const { RefCell::new(None) };
}

/// Immutable telemetry and UI configuration snapshot for rendering the Home Launcher.
#[derive(Clone, Debug)]
pub struct LauncherSnapshot {
    /// Device marketing name (e.g. `"Poco F7"`).
    pub device_model: String,
    /// Active A/B slot suffix (e.g. `"_b"` or `"_a"`).
    pub active_slot: String,
    /// Available `/data` free space in GiB.
    pub data_free_gib: f32,
    /// Current battery charge percentage (`0..=100`).
    pub battery_pct: u8,
    /// Current battery / SoC temperature in degrees Celsius.
    pub temp_c: f32,
    /// Active display refresh rate in Hz (e.g. `120`).
    pub refresh_hz: u32,
    /// Active graphics backend label (e.g. `"CPU FAST"` or `"ADRENO VK"`).
    pub gpu_label: String,
    /// Number of queued flashable ZIP packages awaiting installation.
    pub queued_zips: usize,
    /// `true` when the classic 3-button navigation bar occupies the bottom inset.
    pub has_3btn: bool,
    /// Active visual design language (`M3Expressive` or `IosStyle`).
    pub system: UiSystem,
    /// Active brightness polarity (`Dark` or `Light`).
    pub mode: UiMode,
}

impl Default for LauncherSnapshot {
    fn default() -> Self {
        Self {
            device_model: "Poco F7".to_string(),
            active_slot: "_b".to_string(),
            data_free_gib: 142.6,
            battery_pct: 84,
            temp_c: 33.0,
            refresh_hz: 120,
            gpu_label: "CPU FAST".to_string(),
            queued_zips: 0,
            has_3btn: false,
            system: UiSystem::M3Expressive,
            mode: UiMode::Dark,
        }
    }
}

/// Viewport, multi-page workspace, grid density, and wallpaper configuration for
/// [`draw_launcher_paged`].
#[derive(Clone, Debug)]
pub struct LauncherViewportConfig {
    /// Material You tonal wallpaper gradient preset (defaults to Obsidian Tonal dark).
    pub wallpaper: WallpaperPreset,
    /// Total number of horizontal Home workspace pages (`>= 1`, clamped to `1..=16`).
    pub page_count: usize,
    /// Zero-based active Home page index (`0..page_count`).
    pub current_page: usize,
    /// Continuous horizontal scroll offset in logical pixels (`0.0` = Page 0 centered,
    /// `canvas_w` = Page 1 centered, `page as f32 * canvas_w` = `page` centered).
    pub scroll_offset_x: f32,
    /// App grid columns (`4` or `5`; clamped to `4..=5`).
    pub cols: usize,
    /// Maximum app grid rows per page (`4` or `5`; clamped to `4..=5`).
    pub rows: usize,
    /// Optional per-page pre-measured widget slot heights in logical pixels.
    /// Pages without an entry default to `default_page0_widget_height` on Page 0
    /// and `0.0` on subsequent pages.
    pub page_widget_heights: Vec<f32>,
    /// Fallback Page 0 widget slot height in logical pixels when `page_widget_heights`
    /// is empty (`<= 0.0` selects an automatic proportional height).
    pub default_page0_widget_height: f32,
    /// Optional explicit cap on apps placed per page (useful for balanced multi-page
    /// layouts); `None` fills each page up to `cols * available_rows`.
    pub max_apps_per_page: Option<usize>,
    /// When `true`, renders crisp app titles underneath icons in the pinned floating dock.
    pub show_dock_labels: bool,
    /// When `true`, renders the minimal M3E `"Customize"` trigger pill top-right.
    pub show_customize_button: bool,
}

impl Default for LauncherViewportConfig {
    fn default() -> Self {
        Self {
            wallpaper: WallpaperPreset::obsidian_tonal(),
            page_count: 1,
            current_page: 0,
            scroll_offset_x: 0.0,
            cols: 4,
            rows: 4,
            page_widget_heights: Vec::new(),
            default_page0_widget_height: 0.0,
            max_apps_per_page: None,
            show_dock_labels: false,
            show_customize_button: true,
        }
    }
}

impl LauncherViewportConfig {
    /// Creates a default config whose wallpaper adapts to `snap.mode` while defaulting
    /// to Obsidian Tonal in dark mode and Dawn Mist in light mode.
    pub fn from_snapshot(snap: &LauncherSnapshot) -> Self {
        let wallpaper = match snap.mode {
            UiMode::Dark => WallpaperPreset::obsidian_tonal(),
            UiMode::Light => WallpaperPreset::dawn_mist(),
        };
        Self {
            wallpaper,
            ..Self::default()
        }
    }

    /// Returns the snapped `scroll_offset_x` for `page` at the given `canvas_w`.
    pub fn scroll_x_for_page(page: usize, page_count: usize, canvas_w: f32) -> f32 {
        let clamped_count = page_count.clamp(1, PAGE_DOT_HIT_IDS.len());
        let clamped_page = page.min(clamped_count - 1);
        clamped_page as f32 * canvas_w.max(1.0)
    }

    /// Effective clamped page count (`1..=16`).
    pub fn effective_page_count(&self) -> usize {
        self.page_count.clamp(1, PAGE_DOT_HIT_IDS.len())
    }

    /// Effective clamped column count (`4..=5`).
    pub fn effective_cols(&self) -> usize {
        self.cols.clamp(4, 5)
    }

    /// Effective clamped row count (`4..=5`).
    pub fn effective_rows(&self) -> usize {
        self.rows.clamp(4, 5)
    }

    /// Resolves the widget slot height in logical pixels for `page_index`.
    fn widget_height_for_page(&self, page_index: usize, auto_page0_h: f32, max_h: f32) -> f32 {
        let raw = if let Some(&h) = self.page_widget_heights.get(page_index) {
            h.max(0.0)
        } else if page_index == 0 {
            if self.default_page0_widget_height > 0.0 {
                self.default_page0_widget_height
            } else {
                auto_page0_h
            }
        } else {
            0.0
        };
        raw.min(max_h.max(0.0))
    }
}

/// Geometry descriptor for a single Home page's top widget slot area.
///
/// Passed to the `render_page_widget` callback of [`draw_launcher_paged`] so external
/// widget modules (such as `widgets.rs`) can render live widgets inside each scrolling
/// workspace page.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageWidgetSlot {
    /// Zero-based workspace page index (`0..page_count`).
    pub page_index: usize,
    /// Left edge of the widget slot in canvas logical pixels (shifted by `scroll_offset_x`).
    pub x: f32,
    /// Top edge of the widget slot in canvas logical pixels.
    pub y: f32,
    /// Width of the widget slot in canvas logical pixels.
    pub w: f32,
    /// Height of the widget slot in canvas logical pixels (`0.0` if no widget is reserved).
    pub h: f32,
    /// `true` when the widget slot intersects the visible horizontal canvas `[0, canvas_w]`.
    pub visible: bool,
}

/// Computed dynamic layout metrics derived strictly from `(canvas.w, canvas.h)`.
#[derive(Clone, Copy, Debug)]
struct DynamicMetrics {
    w: f32,
    h: f32,
    u: f32,
    side_margin: f32,
    customize_x: f32,
    customize_y: f32,
    customize_w: f32,
    customize_h: f32,
    workspace_top: f32,
    workspace_bottom: f32,
    dots_y: f32,
    dots_h: f32,
    dock_x: f32,
    dock_y: f32,
    dock_w: f32,
    dock_h: f32,
    search_x: f32,
    search_y: f32,
    search_w: f32,
    search_h: f32,
    gesture_pill_y: f32,
}

impl DynamicMetrics {
    fn compute(w: f32, h: f32, has_3btn: bool, show_dock_labels: bool, show_customize: bool) -> Self {
        let sx = (w / 540.0).clamp(0.55, 4.0);
        let sy = (h / 1200.0).clamp(0.55, 4.0);
        let u = sx.min(sy);

        let side_margin = (w * 0.048).clamp(14.0 * u, 42.0 * u);
        let status_bar_h = (h * 0.042).max(34.0 * u);

        // Top-right minimal M3E Customize trigger pill
        let customize_h = 30.0 * u;
        let customize_w = (118.0 * u).min(w - side_margin * 2.0);
        let customize_x = w - side_margin - customize_w;
        let customize_y = status_bar_h + 6.0 * u;

        let workspace_top = if show_customize {
            customize_y + customize_h + 10.0 * u
        } else {
            status_bar_h + 10.0 * u
        };

        // Bottom pinned chrome: nav inset -> Search Pill -> Floating Glass Dock -> Page Dots
        // Clears both the interactive gesture pill (`sys_gesture_pill`) and 3-button nav bar.
        let nav_inset = if has_3btn {
            (h * 0.095).max(88.0 * u)
        } else {
            (h * 0.062).max(66.0 * u)
        };

        let search_h = (52.0 * u).min(h * 0.065);
        let search_w = w - side_margin * 2.0;
        let search_x = side_margin;
        let search_y = (h - nav_inset - search_h).max(workspace_top + 40.0 * u);

        let dock_gap = 12.0 * u;
        let dock_h = if show_dock_labels {
            (102.0 * u).min(h * 0.115)
        } else {
            (86.0 * u).min(h * 0.10)
        };
        let dock_w = w - side_margin * 2.0;
        let dock_x = side_margin;
        let dock_y = (search_y - dock_gap - dock_h).max(workspace_top + 20.0 * u);

        let dots_gap = 10.0 * u;
        let dots_h = (22.0 * u).max(16.0 * u);
        let dots_y = (dock_y - dots_gap - dots_h).max(workspace_top + 4.0 * u);

        let workspace_bottom = (dots_y - 10.0 * u).max(workspace_top);
        let gesture_pill_y = h - (14.0 * u).min(nav_inset * 0.5);

        Self {
            w,
            h,
            u,
            side_margin,
            customize_x,
            customize_y,
            customize_w,
            customize_h,
            workspace_top,
            workspace_bottom,
            dots_y,
            dots_h,
            dock_x,
            dock_y,
            dock_w,
            dock_h,
            search_x,
            search_y,
            search_w,
            search_h,
            gesture_pill_y,
        }
    }
}

/// Renders the Android 17 Lite Mini-OS Home Launcher onto the canvas with default
/// single-page configuration and populates `hb` with zero-overlap interactive hitboxes.
///
/// Preserves the legacy signature so existing callers continue compiling seamlessly.
pub fn render_launcher(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    snap: &LauncherSnapshot,
) {
    let cfg = LauncherViewportConfig::from_snapshot(snap);
    draw_launcher_paged(c, hb, pal, snap, &cfg, |canvas, _hitboxes, slot| {
        if slot.page_index == 0 {
            draw_at_a_glance_card(canvas, pal, snap, slot);
        }
    });
}

/// Renders the multi-page Android 17 Home Launcher using a default At-a-Glance widget
/// on Page 0 (convenience wrapper over [`draw_launcher_paged`]).
pub fn render_launcher_paged(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    snap: &LauncherSnapshot,
    cfg: &LauncherViewportConfig,
) {
    draw_launcher_paged(c, hb, pal, snap, cfg, |canvas, _hitboxes, slot| {
        if slot.page_index == 0 {
            draw_at_a_glance_card(canvas, pal, snap, slot);
        }
    });
}

/// Renders the full 1:1 Android 17 Multi-Page Home Workspace onto `c` (dynamically sized
/// from `c.w` and `c.h`) and populates `hb` with zero-overlap interactive hitboxes.
///
/// `render_page_widget` is invoked once per visible workspace page whose reserved widget
/// slot height is positive, allowing `mod.rs` / `widgets.rs` to draw live widgets inside
/// each horizontally scrolling page.
pub fn draw_launcher_paged<F>(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    snap: &LauncherSnapshot,
    cfg: &LauncherViewportConfig,
    mut render_page_widget: F,
) where
    F: FnMut(&mut Canvas, &mut HitBoxRegistry, &PageWidgetSlot),
{
    let w = c.w.max(1) as f32;
    let h = c.h.max(1) as f32;
    let metrics = DynamicMetrics::compute(
        w,
        h,
        snap.has_3btn,
        cfg.show_dock_labels,
        cfg.show_customize_button,
    );

    // 1. Sleek Material You tonal wallpaper gradient (cached per viewport/preset/palette)
    render_wallpaper_backdrop(c, pal, snap.mode, cfg.wallpaper);

    // 2. Pinned top-right M3E Customize trigger pill
    if cfg.show_customize_button {
        render_customize_trigger(c, hb, pal, snap, &metrics);
    }

    // 3. Horizontal multi-page Home workspace (widget slot + dynamic app grid)
    render_workspace_pages(c, hb, pal, snap, cfg, &metrics, &mut render_page_widget);

    // 4. Android 17 morphing page indicator dots right above the floating glass Dock
    render_page_indicator_dots(c, hb, pal, cfg, &metrics);

    // 5. Pinned floating glass Dock (anchored across all Home pages)
    render_floating_dock(c, hb, pal, snap, cfg, &metrics);

    // 6. Pinned bottom Search Pill ("home_search") + gesture indicator
    render_bottom_search_pill(c, hb, pal, snap, &metrics);
}

/// Renders the built-in At-a-Glance telemetry hero card inside `slot`, scaled dynamically
/// to `slot.x, slot.y, slot.w, slot.h`.
pub fn draw_at_a_glance_card(
    c: &mut Canvas,
    pal: &Palette,
    snap: &LauncherSnapshot,
    slot: &PageWidgetSlot,
) {
    if !slot.visible || slot.w <= 8.0 || slot.h <= 8.0 {
        return;
    }

    let card_x = slot.x;
    let card_y = slot.y;
    let card_w = slot.w;
    let card_h = slot.h;
    let u = (card_w / 488.0).min(card_h / 138.0).clamp(0.55, 3.0);

    let card_alpha = match snap.mode {
        UiMode::Dark => 206u8,
        UiMode::Light => 226u8,
    };
    let card_r = match snap.system {
        UiSystem::M3Expressive => (26.0 * u).min(card_h * 0.25),
        UiSystem::IosStyle => (22.0 * u).min(card_h * 0.22),
    };

    c.fill_rrect(
        card_x,
        card_y,
        card_w,
        card_h,
        card_r,
        with_alpha(pal.surface_container_low, card_alpha),
    );
    c.stroke_rrect(
        card_x,
        card_y,
        card_w,
        card_h,
        card_r,
        (1.0 * u).max(1.0),
        with_alpha(pal.outline_variant, 130),
    );

    let pad_x = 16.0 * u;
    let title_y = card_y + 18.0 * u;
    let title_scale = 1.95 * u;
    let prefix = "Pulih OS 17";
    let prefix_w = prefix.chars().count() as f32 * 6.0 * title_scale;
    let title_x = card_x + pad_x;
    c.draw_text(
        title_x,
        title_y,
        prefix,
        title_scale,
        pal.on_surface,
        Align::Left,
    );

    let dot_cx = title_x + prefix_w + 8.5 * u;
    let dot_cy = title_y + 3.5 * title_scale;
    c.fill_circle(dot_cx, dot_cy, 2.5 * u, pal.primary);

    let model_max_chars = if snap.queued_zips > 0 { 11 } else { 15 };
    let model_label = truncate_ascii(&snap.device_model, model_max_chars);
    c.draw_text(
        dot_cx + 9.0 * u,
        title_y,
        &model_label,
        title_scale,
        pal.on_surface_variant,
        Align::Left,
    );

    if snap.queued_zips > 0 {
        let badge_text = if snap.queued_zips == 1 {
            "1 ZIP".to_string()
        } else {
            format!("{} ZIPS", snap.queued_zips.min(99))
        };
        let badge_w = 92.0 * u;
        let badge_h = 25.0 * u;
        let badge_x = card_x + card_w - pad_x - badge_w;
        let badge_y = card_y + 13.0 * u;
        c.fill_rrect(
            badge_x,
            badge_y,
            badge_w,
            badge_h,
            badge_h * 0.5,
            pal.tertiary_container,
        );
        c.fill_circle(
            badge_x + 12.0 * u,
            badge_y + badge_h * 0.5,
            3.0 * u,
            pal.tertiary,
        );
        c.draw_text(
            badge_x + 21.0 * u,
            badge_y + 8.0 * u,
            &badge_text,
            1.3 * u,
            pal.on_tertiary_container,
            Align::Left,
        );
    }

    // Telemetry Chip Row 1: SLOT, /data FREE, REFRESH HZ
    let inner_w = card_w - pad_x * 2.0;
    let chip_gap = 9.0 * u;
    let chip_h = (31.0 * u).min((card_h - 56.0 * u) * 0.44);
    if chip_h < 14.0 * u {
        return;
    }
    let chip_r = chip_h * 0.5;
    let chip_scale = 1.35 * u;
    let text_dy = (chip_h - 7.0 * chip_scale) * 0.5;
    let row1_y = card_y + 49.0 * u;

    let slot_label = format_slot_label(&snap.active_slot);
    let c1_x = card_x + pad_x;
    let c1_w = inner_w * 0.21;
    c.fill_rrect(c1_x, row1_y, c1_w, chip_h, chip_r, pal.primary_container);
    c.draw_text(
        c1_x + c1_w * 0.5,
        row1_y + text_dy,
        &slot_label,
        chip_scale,
        pal.on_primary_container,
        Align::Center,
    );

    let data_gib = snap.data_free_gib.max(0.0);
    let data_label = format!("/data {:.1} GB FREE", data_gib);
    let c2_x = c1_x + c1_w + chip_gap;
    let c2_w = inner_w * 0.52;
    c.fill_rrect(c2_x, row1_y, c2_w, chip_h, chip_r, pal.secondary_container);
    c.draw_text(
        c2_x + c2_w * 0.5,
        row1_y + text_dy,
        &data_label,
        chip_scale,
        pal.on_secondary_container,
        Align::Center,
    );

    let hz_label = format!("{}HZ", snap.refresh_hz);
    let c3_x = c2_x + c2_w + chip_gap;
    let c3_w = (card_x + card_w - pad_x - c3_x).max(20.0 * u);
    c.fill_rrect(
        c3_x,
        row1_y,
        c3_w,
        chip_h,
        chip_r,
        pal.surface_container_high,
    );
    c.draw_text(
        c3_x + c3_w * 0.5,
        row1_y + text_dy,
        &hz_label,
        chip_scale,
        pal.on_surface,
        Align::Center,
    );

    // Telemetry Chip Row 2: BAT XX% • XX C, GPU backend pill
    let row2_y = row1_y + chip_h + 9.0 * u;
    if row2_y + chip_h > card_y + card_h - 4.0 * u {
        return;
    }

    let bat_pct = snap.battery_pct.min(100);
    let temp_i = snap.temp_c.round() as i32;
    let bat_part = format!("BAT {}%", bat_pct);
    let temp_part = format!("{} C", temp_i);

    let b_x = card_x + pad_x;
    let b_w = inner_w * 0.56;
    c.fill_rrect(
        b_x,
        row2_y,
        b_w,
        chip_h,
        chip_r,
        pal.surface_container_high,
    );
    let bat_color = if bat_pct <= 20 {
        pal.error
    } else {
        pal.on_surface
    };
    let char_w = 6.0 * chip_scale;
    let bat_w = bat_part.chars().count() as f32 * char_w;
    let temp_w = temp_part.chars().count() as f32 * char_w;
    let sep_w = 16.0 * u;
    let group_x = b_x + (b_w - (bat_w + sep_w + temp_w)) * 0.5;
    c.draw_text(
        group_x,
        row2_y + text_dy,
        &bat_part,
        chip_scale,
        bat_color,
        Align::Left,
    );
    c.fill_circle(
        group_x + bat_w + sep_w * 0.5,
        row2_y + chip_h * 0.5,
        2.2 * u,
        pal.primary,
    );
    c.draw_text(
        group_x + bat_w + sep_w,
        row2_y + text_dy,
        &temp_part,
        chip_scale,
        pal.on_surface_variant,
        Align::Left,
    );

    let gpu_x = b_x + b_w + chip_gap;
    let gpu_w = (card_x + card_w - pad_x - gpu_x).max(20.0 * u);
    let gpu_text = truncate_ascii(&snap.gpu_label, 14);
    c.fill_rrect(
        gpu_x,
        row2_y,
        gpu_w,
        chip_h,
        chip_r,
        with_alpha(pal.surface_container_highest, 210),
    );
    c.draw_text(
        gpu_x + gpu_w * 0.5,
        row2_y + text_dy,
        &gpu_text,
        chip_scale,
        pal.on_surface_variant,
        Align::Center,
    );
}

/// Renders and caches the Material You tonal wallpaper gradient backdrop for `(c.w, c.h)`.
fn render_wallpaper_backdrop(
    c: &mut Canvas,
    pal: &Palette,
    mode: UiMode,
    wallpaper: WallpaperPreset,
) {
    let key = BackdropCacheKey {
        w: c.w,
        h: c.h,
        wp_top: wallpaper.top,
        wp_mid: wallpaper.mid,
        wp_bottom: wallpaper.bottom,
        primary: pal.primary,
        primary_container: pal.primary_container,
        secondary: pal.secondary,
        secondary_container: pal.secondary_container,
        tertiary: pal.tertiary,
        tertiary_container: pal.tertiary_container,
        outline_variant: pal.outline_variant,
        mode,
    };

    BACKDROP_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let needs_rebuild = match cache.as_ref() {
            Some((cached_key, cached_rgba)) => {
                *cached_key != key || cached_rgba.len() != c.rgba.len()
            }
            None => true,
        };

        if needs_rebuild {
            let mut bg = Canvas::new(c.w, c.h, wallpaper.top);
            paint_wallpaper_backdrop(&mut bg, pal, mode, wallpaper);
            *cache = Some((key, bg.rgba));
        }

        if let Some((_, cached_rgba)) = cache.as_ref() {
            c.rgba.copy_from_slice(cached_rgba);
        }
    });
}

/// Software-renders the 3-stop Material You tonal gradient (`top -> mid -> bottom`)
/// layered with soft atmospheric blooms scaled dynamically to `(c.w, c.h)`.
fn paint_wallpaper_backdrop(
    c: &mut Canvas,
    pal: &Palette,
    mode: UiMode,
    wallpaper: WallpaperPreset,
) {
    let w = c.w.max(1) as f32;
    let h = c.h.max(1) as f32;
    let min_dim = w.min(h);

    // Smooth vertical 3-stop tonal gradient (top -> mid at 0.52 -> bottom)
    let bands = (c.h.clamp(1, 240)) as usize;
    let band_h = (h / bands as f32).ceil().max(1.0);
    for i in 0..bands {
        let t = if bands <= 1 {
            0.0
        } else {
            i as f32 / (bands - 1) as f32
        };
        let color = if t < 0.52 {
            lerp_color(wallpaper.top, wallpaper.mid, t / 0.52)
        } else {
            lerp_color(wallpaper.mid, wallpaper.bottom, (t - 0.52) / 0.48)
        };
        let y = (i as f32 / bands as f32) * h;
        c.fill_rect(0.0, y, w, band_h + 0.5, color);
    }

    let (a_outer, a_mid, a_inner) = match mode {
        UiMode::Dark => (12u8, 18u8, 24u8),
        UiMode::Light => (14u8, 20u8, 26u8),
    };

    // Upper-right expressive primary tonal bloom
    c.fill_circle(w * 0.86, h * 0.11, min_dim * 0.46, with_alpha(pal.primary, a_outer));
    c.fill_circle(
        w * 0.86,
        h * 0.11,
        min_dim * 0.32,
        with_alpha(pal.primary_container, a_mid),
    );
    c.fill_circle(w * 0.88, h * 0.09, min_dim * 0.19, with_alpha(pal.primary, a_inner));

    // Lower-left warm tertiary atmospheric glow
    c.fill_circle(w * 0.14, h * 0.68, min_dim * 0.44, with_alpha(pal.tertiary, a_outer));
    c.fill_circle(
        w * 0.14,
        h * 0.68,
        min_dim * 0.29,
        with_alpha(pal.tertiary_container, a_mid),
    );
    c.fill_circle(
        w * 0.12,
        h * 0.70,
        min_dim * 0.16,
        with_alpha(pal.tertiary, a_inner.saturating_sub(4)),
    );

    // Soft bottom-center secondary horizon glow behind the pinned floating dock
    c.fill_circle(w * 0.54, h * 0.90, min_dim * 0.39, with_alpha(pal.secondary, a_outer));
    c.fill_circle(
        w * 0.54,
        h * 0.90,
        min_dim * 0.24,
        with_alpha(pal.secondary_container, a_mid),
    );

    // Subtle geometric accent rings for M3E depth without visual clutter
    c.stroke_circle(
        w * 0.92,
        h * 0.44,
        min_dim * 0.25,
        (min_dim * 0.0028).max(1.0),
        with_alpha(pal.outline_variant, 32),
    );
    c.stroke_circle(
        w * 0.08,
        h * 0.24,
        min_dim * 0.16,
        (min_dim * 0.0022).max(1.0),
        with_alpha(pal.primary, 24),
    );
}

/// Renders the minimal M3E `"Customize"` pill button top-right (`"home_customize_open"`).
fn render_customize_trigger(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    snap: &LauncherSnapshot,
    m: &DynamicMetrics,
) {
    let x = m.customize_x;
    let y = m.customize_y;
    let w = m.customize_w;
    let h = m.customize_h;
    let r = h * 0.5;
    let u = m.u;

    let bg_alpha = match snap.mode {
        UiMode::Dark => 196u8,
        UiMode::Light => 224u8,
    };
    c.fill_rrect(
        x,
        y,
        w,
        h,
        r,
        with_alpha(pal.surface_container_high, bg_alpha),
    );
    c.stroke_rrect(
        x,
        y,
        w,
        h,
        r,
        (1.0 * u).max(1.0),
        with_alpha(pal.outline_variant, 136),
    );

    // Minimal M3E 2x2 tonal palette / widget-grid glyph on the left of the pill
    let gx = x + 15.0 * u;
    let gy = y + h * 0.5;
    let d = 2.6 * u;
    let off = 3.2 * u;
    c.fill_circle(gx - off, gy - off, d * 0.72, pal.primary);
    c.fill_circle(gx + off, gy - off, d * 0.72, pal.secondary);
    c.fill_circle(gx - off, gy + off, d * 0.72, pal.tertiary);
    c.fill_circle(gx + off, gy + off, d * 0.72, pal.on_surface_variant);

    let text_scale = 1.32 * u;
    let text_y = y + (h - 7.0 * text_scale) * 0.5;
    c.draw_text(
        x + 28.0 * u,
        text_y,
        "Customize",
        text_scale,
        pal.on_surface,
        Align::Left,
    );

    hb.register("home_customize_open", 0, x, y, w, h);
}

/// Renders all visible pages in the horizontal multi-page Home workspace.
fn render_workspace_pages<F>(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    snap: &LauncherSnapshot,
    cfg: &LauncherViewportConfig,
    m: &DynamicMetrics,
    render_page_widget: &mut F,
) where
    F: FnMut(&mut Canvas, &mut HitBoxRegistry, &PageWidgetSlot),
{
    let page_count = cfg.effective_page_count();
    let cols = cfg.effective_cols();
    let rows = cfg.effective_rows();
    let u = m.u;

    let all_apps: Vec<_> = apps::launcher_apps().collect();
    let workspace_h = (m.workspace_bottom - m.workspace_top).max(0.0);
    let auto_page0_h = (m.h * 0.125).clamp(108.0 * u, 162.0 * u).min(workspace_h * 0.34);
    let max_widget_h = workspace_h * 0.55;
    let grid_widget_gap = 16.0 * u;

    // Pre-compute per-page app ranges so multi-page distribution is deterministic
    // regardless of which pages are currently culled off-screen.
    let mut app_cursor = 0usize;
    let mut page_ranges: Vec<(usize, usize, f32, usize)> = Vec::with_capacity(page_count);
    for page_idx in 0..page_count {
        let widget_h = cfg.widget_height_for_page(page_idx, auto_page0_h, max_widget_h);
        let grid_top = if widget_h > 0.0 {
            m.workspace_top + widget_h + grid_widget_gap
        } else {
            m.workspace_top
        };
        let avail_h = (m.workspace_bottom - grid_top).max(0.0);
        let min_row_pitch = if cols >= 5 { 96.0 * u } else { 104.0 * u };
        let fit_rows = ((avail_h / min_row_pitch).floor() as usize).clamp(1, rows);
        let page_cap = match cfg.max_apps_per_page {
            Some(cap) => cap.min(cols * fit_rows),
            None => cols * fit_rows,
        };
        let start = app_cursor;
        let end = (start + page_cap).min(all_apps.len());
        app_cursor = end;
        page_ranges.push((start, end, widget_h, fit_rows));
    }

    // Render each page shifted horizontally by `scroll_offset_x`
    for (page_idx, &(start, end, widget_h, fit_rows)) in page_ranges.iter().enumerate() {
        let page_origin_x = page_idx as f32 * m.w - cfg.scroll_offset_x;
        let page_visible = page_origin_x + m.w > 0.0 && page_origin_x < m.w;
        if !page_visible {
            continue;
        }

        // Top widget slot area for this page
        let slot = PageWidgetSlot {
            page_index: page_idx,
            x: page_origin_x + m.side_margin,
            y: m.workspace_top,
            w: m.w - m.side_margin * 2.0,
            h: widget_h,
            visible: page_visible,
        };
        if slot.h > 0.0 {
            render_page_widget(c, hb, &slot);
        }

        // App grid for this page
        if start >= end {
            continue;
        }
        let grid_top = if slot.h > 0.0 {
            slot.y + slot.h + grid_widget_gap
        } else {
            m.workspace_top
        };
        let avail_h = (m.workspace_bottom - grid_top).max(1.0);

        let grid_margin_x = m.side_margin + 6.0 * u;
        let grid_w = (m.w - grid_margin_x * 2.0).max(1.0);
        let col_w = grid_w / cols as f32;

        let used_rows = (end - start).div_ceil(cols).clamp(1, fit_rows);
        let row_pitch = (avail_h / fit_rows as f32).clamp(92.0 * u, 140.0 * u);
        let tile_size = (col_w * 0.58).min(row_pitch * 0.54).clamp(44.0 * u, 72.0 * u);
        let tile_r = match snap.system {
            UiSystem::M3Expressive => tile_size * 0.295,
            UiSystem::IosStyle => tile_size * 0.25,
        };
        let icon_size = tile_size * 0.47;
        let label_scale = if cols >= 5 { 1.32 * u } else { 1.46 * u };
        let label_gap = 10.0 * u;
        let label_h = 8.0 * label_scale;

        // Keep total grid strictly inside `[grid_top, m.workspace_bottom]`
        let total_grid_h = (used_rows.saturating_sub(1) as f32) * row_pitch
            + tile_size
            + label_gap
            + label_h;
        let effective_row_pitch = if used_rows > 1 && total_grid_h > avail_h {
            ((avail_h - tile_size - label_gap - label_h) / (used_rows - 1) as f32).max(tile_size + label_gap)
        } else {
            row_pitch
        };

        for (local_idx, app) in all_apps[start..end].iter().enumerate() {
            let col = (local_idx % cols) as f32;
            let row = (local_idx / cols) as f32;
            let cell_x = page_origin_x + grid_margin_x + col * col_w;
            let cx = cell_x + col_w * 0.5;
            let tile_x = cx - tile_size * 0.5;
            let tile_y = grid_top + row * effective_row_pitch;

            // Skip individual icons completely outside the horizontal viewport
            if cell_x + col_w <= 0.0 || cell_x >= m.w {
                continue;
            }

            let (tile_bg, icon_fg, is_destructive) = app.accent.tile_colors(pal, snap.system);
            if is_destructive {
                c.fill_squircle(
                    tile_x,
                    tile_y,
                    tile_size,
                    tile_size,
                    tile_r,
                    pal.surface_container_high,
                );
                c.fill_squircle(
                    tile_x,
                    tile_y,
                    tile_size,
                    tile_size,
                    tile_r,
                    with_alpha(pal.error, 42),
                );
            } else {
                c.fill_squircle(tile_x, tile_y, tile_size, tile_size, tile_r, tile_bg);
            }

            c.stroke_rrect(
                tile_x,
                tile_y,
                tile_size,
                tile_size,
                tile_r,
                (1.0 * u).max(1.0),
                with_alpha(pal.outline_variant, 88),
            );

            c.draw_icon(
                app.icon,
                cx,
                tile_y + tile_size * 0.5,
                icon_size,
                icon_fg,
            );

            // Queued ZIP badge on Install tile
            if app.id == AppId::Install && snap.queued_zips > 0 {
                let bx = tile_x + tile_size - 5.0 * u;
                let by = tile_y + 5.0 * u;
                c.fill_circle(bx, by, 10.5 * u, pal.tertiary);
                let count_txt = if snap.queued_zips > 9 {
                    "9+".to_string()
                } else {
                    snap.queued_zips.to_string()
                };
                c.draw_text(
                    bx,
                    by - 3.6 * u,
                    &count_txt,
                    1.15 * u,
                    pal.on_tertiary,
                    Align::Center,
                );
            }

            let max_label_chars = if cols >= 5 { 9 } else { 11 };
            let title = truncate_ascii(app.title, max_label_chars);
            c.draw_text(
                cx,
                tile_y + tile_size + label_gap,
                &title,
                label_scale,
                pal.on_surface,
                Align::Center,
            );

            // Clip hitbox to visible viewport bounds so mid-swipe frames stay strictly in-bounds
            // and never overlap with neighboring pages or bottom chrome.
            let pad_x = (6.0 * u).min(col_w * 0.1);
            let raw_x0 = cell_x + pad_x;
            let raw_x1 = cell_x + col_w - pad_x;
            let raw_y0 = (tile_y - 4.0 * u).max(m.workspace_top);
            let raw_y1 = (tile_y + tile_size + label_gap + label_h + 4.0 * u)
                .min(tile_y + effective_row_pitch - 4.0 * u)
                .min(m.workspace_bottom);

            let clip_x0 = raw_x0.clamp(0.0, m.w);
            let clip_x1 = raw_x1.clamp(0.0, m.w);
            let clip_w = clip_x1 - clip_x0;
            let clip_h = raw_y1 - raw_y0;
            if clip_w >= 8.0 * u && clip_h >= 8.0 * u {
                hb.register(app.hit_id_launcher(), 0, clip_x0, raw_y0, clip_w, clip_h);
            }
        }
    }
}

/// Renders Android 17 page indicator dots centered right above the floating glass Dock.
///
/// Active page is an elongated pill; inactive pages are soft circular dots, smoothly
/// morphing with `scroll_offset_x` at 120 Hz. Each dot registers `"home_page_0"`,
/// `"home_page_1"`, etc.
fn render_page_indicator_dots(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    cfg: &LauncherViewportConfig,
    m: &DynamicMetrics,
) {
    let page_count = cfg.effective_page_count();
    let u = m.u;
    let dot_h = (7.0 * u).clamp(4.0, m.dots_h * 0.55);
    let inactive_w = dot_h;
    let active_w = dot_h * 3.1;
    let dot_gap = 10.0 * u;

    // Continuous fractional page index for smooth 120Hz pill morphing
    let scroll_page = if cfg.scroll_offset_x.abs() > 0.001 || cfg.current_page == 0 {
        (cfg.scroll_offset_x / m.w.max(1.0)).clamp(0.0, (page_count - 1) as f32)
    } else {
        cfg.current_page.min(page_count - 1) as f32
    };

    let mut dot_widths = Vec::with_capacity(page_count);
    let mut dot_weights = Vec::with_capacity(page_count);
    let mut total_visual_w = 0.0f32;
    for i in 0..page_count {
        let dist = (scroll_page - i as f32).abs().min(1.0);
        let weight = 1.0 - dist;
        let dw = inactive_w + (active_w - inactive_w) * weight;
        dot_widths.push(dw);
        dot_weights.push(weight);
        total_visual_w += dw;
        if i + 1 < page_count {
            total_visual_w += dot_gap;
        }
    }

    // Reserve a non-overlapping touch slot per dot while keeping visual dots centered
    let slot_pad = 3.0 * u;
    let slot_gap = 2.0 * u;
    let mut cur_x = (m.w - total_visual_w) * 0.5;
    let dot_y = m.dots_y + (m.dots_h - dot_h) * 0.5;

    for i in 0..page_count {
        let dw = dot_widths[i];
        let weight = dot_weights[i];
        let color = lerp_color(
            with_alpha(pal.on_surface_variant, 128),
            pal.primary,
            weight,
        );
        c.fill_rrect(cur_x, dot_y, dw, dot_h, dot_h * 0.5, color);

        // Compute strictly disjoint hitbox within `[0, m.w]`
        let hit_x0 = (cur_x - slot_pad).max(0.0);
        let hit_x1 = (cur_x + dw + slot_pad).min(m.w);
        let hit_w = (hit_x1 - hit_x0).max(1.0);
        hb.register(PAGE_DOT_HIT_IDS[i], 0, hit_x0, m.dots_y, hit_w, m.dots_h);

        cur_x += dw + dot_gap.max(slot_pad * 2.0 + slot_gap);
    }
}

/// Renders the Pinned Floating Glass Dock anchored across all Home pages.
fn render_floating_dock(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    snap: &LauncherSnapshot,
    cfg: &LauncherViewportConfig,
    m: &DynamicMetrics,
) {
    let dock_x = m.dock_x;
    let dock_y = m.dock_y;
    let dock_w = m.dock_w;
    let dock_h = m.dock_h;
    let u = m.u;
    let dock_r = (30.0 * u).min(dock_h * 0.42);

    let (dock_bg, dock_alpha) = match snap.mode {
        UiMode::Dark => (pal.surface_container_highest, 196u8),
        UiMode::Light => (pal.surface_container_high, 224u8),
    };
    c.fill_rrect(
        dock_x,
        dock_y,
        dock_w,
        dock_h,
        dock_r,
        with_alpha(dock_bg, dock_alpha),
    );
    // Subtle translucent glass rim
    c.stroke_rrect(
        dock_x,
        dock_y,
        dock_w,
        dock_h,
        dock_r,
        (1.0 * u).max(1.0),
        with_alpha(pal.outline_variant, 136),
    );

    let dock = apps::dock_apps();
    let inner_pad = (16.0 * u).min(dock_w * 0.06);
    let slot_w = (dock_w - inner_pad * 2.0) / (dock.len().max(1) as f32);
    let icon_box = if cfg.show_dock_labels {
        (54.0 * u).min(slot_w * 0.64).min(dock_h * 0.56)
    } else {
        (58.0 * u).min(slot_w * 0.68).min(dock_h * 0.70)
    };
    let icon_r = match snap.system {
        UiSystem::M3Expressive => icon_box * 0.31,
        UiSystem::IosStyle => icon_box * 0.26,
    };
    let glyph_size = icon_box * 0.47;

    for (idx, app) in dock.iter().enumerate() {
        let slot_x = dock_x + inner_pad + idx as f32 * slot_w;
        let cx = slot_x + slot_w * 0.5;
        let cy = if cfg.show_dock_labels {
            dock_y + dock_h * 0.39
        } else {
            dock_y + dock_h * 0.5
        };
        let bx = cx - icon_box * 0.5;
        let by = cy - icon_box * 0.5;

        let (bg, fg, _) = app.accent.tile_colors(pal, snap.system);
        c.fill_squircle(bx, by, icon_box, icon_box, icon_r, bg);
        c.draw_icon(app.icon, cx, cy, glyph_size, fg);

        if cfg.show_dock_labels {
            let label = truncate_ascii(app.title, 9);
            c.draw_text(
                cx,
                by + icon_box + 7.0 * u,
                &label,
                1.22 * u,
                pal.on_surface,
                Align::Center,
            );
        }

        let hit_pad_x = (8.0 * u).min(slot_w * 0.14);
        let hit_pad_y = (6.0 * u).min(dock_h * 0.10);
        hb.register(
            app.hit_id_dock(),
            0,
            slot_x + hit_pad_x,
            dock_y + hit_pad_y,
            (slot_w - hit_pad_x * 2.0).max(4.0),
            (dock_h - hit_pad_y * 2.0).max(4.0),
        );
    }
}

/// Renders the Pinned Bottom Search Pill (`"home_search"`) and gesture indicator bar.
fn render_bottom_search_pill(
    c: &mut Canvas,
    hb: &mut HitBoxRegistry,
    pal: &Palette,
    snap: &LauncherSnapshot,
    m: &DynamicMetrics,
) {
    let pill_x = m.search_x;
    let pill_y = m.search_y;
    let pill_w = m.search_w;
    let pill_h = m.search_h;
    let pill_r = pill_h * 0.5;
    let u = m.u;

    let bg_alpha = match snap.mode {
        UiMode::Dark => 224u8,
        UiMode::Light => 238u8,
    };
    c.fill_rrect(
        pill_x,
        pill_y,
        pill_w,
        pill_h,
        pill_r,
        with_alpha(pal.surface_container_high, bg_alpha),
    );
    c.stroke_rrect(
        pill_x,
        pill_y,
        pill_w,
        pill_h,
        pill_r,
        (1.1 * u).max(1.0),
        with_alpha(pal.outline_variant, 150),
    );

    let cy = pill_y + pill_h * 0.5;

    // Leading search icon
    c.draw_icon("search", pill_x + 28.0 * u, cy, 20.0 * u, pal.primary);

    // Search prompt text
    let text_scale = 1.55 * u;
    c.draw_text(
        pill_x + 52.0 * u,
        cy - 3.5 * text_scale,
        "Search apps & recovery...",
        text_scale,
        pal.on_surface_variant,
        Align::Left,
    );

    // Trailing quick-flash icon badge
    let badge_r = (pill_h * 0.34).min(18.0 * u);
    let badge_cx = pill_x + pill_w - pill_h * 0.5;
    c.fill_circle(badge_cx, cy, badge_r, pal.primary_container);
    c.draw_icon(
        "install",
        badge_cx,
        cy,
        badge_r * 0.95,
        pal.on_primary_container,
    );

    hb.register("home_search", 0, pill_x, pill_y, pill_w, pill_h);

    // Gesture navigation home indicator pill (non-interactive)
    if !snap.has_3btn {
        let ind_w = (m.w * 0.275).clamp(80.0 * u, 220.0 * u);
        let ind_h = (4.5 * u).max(3.0);
        c.fill_rrect(
            (m.w - ind_w) * 0.5,
            m.gesture_pill_y,
            ind_w,
            ind_h,
            ind_h * 0.5,
            with_alpha(pal.on_surface_variant, 175),
        );
    }
}

/// Packs `(r, g, b)` with opaque alpha into the crate's native `u32` color encoding
/// (works identically whether `Palette` uses `0xRRGGBBAA` or `0xAARRGGBB`).
fn pack_rgb_native(r: u8, g: u8, b: u8) -> u32 {
    if with_alpha(0, 0xFF) == 0xFF00_0000 {
        0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
    } else {
        ((r as u32) << 24) | ((g as u32) << 16) | ((b as u32) << 8) | 0xFF
    }
}

/// Channel-wise linear interpolation between two packed `u32` colors (order-agnostic).
fn lerp_color(c0: u32, c1: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let lerp_byte = |shift: u32| -> u32 {
        let a = ((c0 >> shift) & 0xFF) as f32;
        let b = ((c1 >> shift) & 0xFF) as f32;
        ((a + (b - a) * t).round().clamp(0.0, 255.0) as u32) << shift
    };
    lerp_byte(24) | lerp_byte(16) | lerp_byte(8) | lerp_byte(0)
}

/// Formats an A/B slot suffix such as `"_b"`, `"b"`, or `"_a"` as `"SLOT B"` / `"SLOT A"`.
fn format_slot_label(raw_slot: &str) -> String {
    let trimmed = raw_slot.trim().trim_start_matches('_');
    if trimmed.is_empty() {
        "SLOT A".to_string()
    } else {
        format!("SLOT {}", trimmed.to_ascii_uppercase())
    }
}

/// Truncates a string to at most `max_chars` characters cleanly.
fn truncate_ascii(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::palette::resolve_palette;
    use super::*;

    fn assert_in_bounds_and_no_overlaps(c: &Canvas, hb: &HitBoxRegistry, label: &str) {
        let overlaps = hb.find_overlaps();
        assert!(
            overlaps.is_empty(),
            "[{}] Expected 0 same-layer hitbox overlaps, got {:?}",
            label,
            overlaps
        );

        let max_w = c.w as f32;
        let max_h = c.h as f32;
        for b in &hb.boxes {
            assert!(
                b.w > 0.0 && b.h > 0.0,
                "[{}] HitBox '{}' has non-positive dimensions: {}x{}",
                label,
                b.id,
                b.w,
                b.h
            );
            assert!(
                b.x >= -0.01
                    && b.y >= -0.01
                    && b.x + b.w <= max_w + 0.01
                    && b.y + b.h <= max_h + 0.01,
                "[{}] HitBox '{}' is out of bounds: ({}, {}, {}, {}) vs {}x{}",
                label,
                b.id,
                b.x,
                b.y,
                b.w,
                b.h,
                max_w,
                max_h
            );
        }
    }

    #[test]
    fn legacy_render_launcher_zero_overlaps_across_resolutions_and_modes() {
        let resolutions = [(540u32, 1200u32), (720, 1600), (1080, 2400), (1280, 2772)];
        for (w, h) in resolutions {
            for has_3btn in [false, true] {
                for (system, mode) in [
                    (UiSystem::M3Expressive, UiMode::Dark),
                    (UiSystem::IosStyle, UiMode::Light),
                ] {
                    let snap = LauncherSnapshot {
                        has_3btn,
                        queued_zips: 2,
                        system,
                        mode,
                        ..LauncherSnapshot::default()
                    };
                    let pal = resolve_palette(snap.system, snap.mode);
                    let mut c = Canvas::new(w, h, pal.surface);
                    let mut hb = HitBoxRegistry::new();

                    render_launcher(&mut c, &mut hb, &pal, &snap);
                    assert_in_bounds_and_no_overlaps(
                        &c,
                        &hb,
                        &format!("{}x{} 3btn={} {:?}/{:?}", w, h, has_3btn, system, mode),
                    );

                    assert!(hb.boxes.iter().any(|b| b.id == "home_search"));
                    assert!(hb.boxes.iter().any(|b| b.id == "home_customize_open"));
                    assert!(hb.boxes.iter().any(|b| b.id == "home_page_0"));
                    for dock_app in apps::dock_apps() {
                        assert!(hb.boxes.iter().any(|b| b.id == dock_app.hit_id_dock()));
                    }
                }
            }
        }
    }

    #[test]
    fn multipage_icons_shift_with_scroll_offset_and_dock_stays_pinned() {
        let w = 1080u32;
        let h = 2400u32;
        let snap = LauncherSnapshot::default();
        let pal = resolve_palette(snap.system, snap.mode);

        let base_cfg = LauncherViewportConfig {
            page_count: 3,
            current_page: 0,
            scroll_offset_x: 0.0,
            cols: 4,
            rows: 4,
            max_apps_per_page: Some(4),
            show_dock_labels: true,
            ..LauncherViewportConfig::default()
        };

        // Frame A: Page 0 at scroll_offset_x = 0
        let mut c0 = Canvas::new(w, h, pal.surface);
        let mut hb0 = HitBoxRegistry::new();
        draw_launcher_paged(&mut c0, &mut hb0, &pal, &snap, &base_cfg, |_, _, _| {});
        assert_in_bounds_and_no_overlaps(&c0, &hb0, "page0_scroll0");

        // Frame B: Smooth mid-swipe at scroll_offset_x = 270.0 (25% of width)
        let mut mid_cfg = base_cfg.clone();
        mid_cfg.scroll_offset_x = 270.0;
        let mut c_mid = Canvas::new(w, h, pal.surface);
        let mut hb_mid = HitBoxRegistry::new();
        draw_launcher_paged(&mut c_mid, &mut hb_mid, &pal, &snap, &mid_cfg, |_, _, _| {});
        assert_in_bounds_and_no_overlaps(&c_mid, &hb_mid, "mid_swipe_270");

        // Frame C: Page 1 fully centered at scroll_offset_x = w
        let mut p1_cfg = base_cfg.clone();
        p1_cfg.current_page = 1;
        p1_cfg.scroll_offset_x = w as f32;
        let mut c1 = Canvas::new(w, h, pal.surface);
        let mut hb1 = HitBoxRegistry::new();
        draw_launcher_paged(&mut c1, &mut hb1, &pal, &snap, &p1_cfg, |_, _, _| {});
        assert_in_bounds_and_no_overlaps(&c1, &hb1, "page1_centered");

        // Verify a Page 0 icon shifted left by ~270px on the mid-swipe frame
        let first_app_id = apps::launcher_apps()
            .next()
            .expect("at least one launcher app")
            .hit_id_launcher();
        let icon_at_0 = hb0
            .boxes
            .iter()
            .find(|b| b.id == first_app_id)
            .expect("first app on page 0");
        // Pick an app on the right side of Page 0 so it isn't clipped at x=0 when shifted by 270
        let right_app_id = apps::launcher_apps()
            .nth(2)
            .map(|a| a.hit_id_launcher())
            .unwrap_or(first_app_id);
        let right_at_0 = hb0
            .boxes
            .iter()
            .find(|b| b.id == right_app_id)
            .expect("right app on page 0");
        let right_at_mid = hb_mid
            .boxes
            .iter()
            .find(|b| b.id == right_app_id)
            .expect("right app still visible mid-swipe");
        assert!(
            ((right_at_0.x - right_at_mid.x) - 270.0).abs() < 1.5,
            "Expected icon to shift left by 270.0px, got delta={}",
            right_at_0.x - right_at_mid.x
        );
        // Page 0's first icon must NOT appear on Page 1 when scrolled to Page 1
        assert!(
            !hb1.boxes.iter().any(|b| b.id == icon_at_0.id),
            "Page 0 icon should be culled when Page 1 is centered"
        );

        // Verify pinned Dock & Search Pill & Customize button stay at identical coordinates
        for pinned_id in ["dock_install", "home_search", "home_customize_open"] {
            let b0 = hb0
                .boxes
                .iter()
                .find(|b| b.id == pinned_id)
                .unwrap_or_else(|| panic!("missing pinned hitbox '{}' on page 0", pinned_id));
            let b_mid = hb_mid
                .boxes
                .iter()
                .find(|b| b.id == pinned_id)
                .unwrap_or_else(|| panic!("missing pinned hitbox '{}' mid-swipe", pinned_id));
            let b1 = hb1
                .boxes
                .iter()
                .find(|b| b.id == pinned_id)
                .unwrap_or_else(|| panic!("missing pinned hitbox '{}' on page 1", pinned_id));

            assert!(
                (b0.x - b_mid.x).abs() < 0.01 && (b0.y - b_mid.y).abs() < 0.01,
                "Pinned '{}' moved during swipe",
                pinned_id
            );
            assert!(
                (b0.x - b1.x).abs() < 0.01 && (b0.y - b1.y).abs() < 0.01,
                "Pinned '{}' moved on page 1",
                pinned_id
            );
        }
    }

    #[test]
    fn page_indicator_dots_match_page_count_and_callback_receives_shifted_slots() {
        let w = 720u32;
        let h = 1600u32;
        let snap = LauncherSnapshot::default();
        let pal = resolve_palette(snap.system, snap.mode);

        for page_count in [1usize, 2, 3, 5] {
            let cfg = LauncherViewportConfig {
                page_count,
                current_page: page_count - 1,
                scroll_offset_x: LauncherViewportConfig::scroll_x_for_page(
                    page_count - 1,
                    page_count,
                    w as f32,
                ),
                page_widget_heights: vec![160.0; page_count],
                cols: 5,
                rows: 5,
                ..LauncherViewportConfig::default()
            };

            let mut c = Canvas::new(w, h, pal.surface);
            let mut hb = HitBoxRegistry::new();
            let mut visited_slots = Vec::new();
            draw_launcher_paged(&mut c, &mut hb, &pal, &snap, &cfg, |_, _, slot| {
                visited_slots.push(*slot);
            });

            assert_in_bounds_and_no_overlaps(&c, &hb, &format!("dots_count_{}", page_count));

            let dot_boxes: Vec<_> = hb
                .boxes
                .iter()
                .filter(|b| b.id.starts_with("home_page_"))
                .collect();
            assert_eq!(
                dot_boxes.len(),
                page_count,
                "Expected {} page indicator dots, found {}",
                page_count,
                dot_boxes.len()
            );
            for i in 0..page_count {
                let expected = format!("home_page_{}", i);
                assert!(
                    dot_boxes.iter().any(|b| b.id == expected),
                    "Missing dot hitbox '{}'",
                    expected
                );
            }

            // Only the active centered page's widget slot should be visible
            assert_eq!(visited_slots.len(), 1);
            assert_eq!(visited_slots[0].page_index, page_count - 1);
            assert!(visited_slots[0].visible);
            assert!((visited_slots[0].h - 160.0).abs() < 0.5);
        }
    }

    #[test]
    fn wallpaper_preset_cache_matches_and_invalidates_on_preset_change() {
        let pal = resolve_palette(UiSystem::M3Expressive, UiMode::Dark);
        let mut c1 = Canvas::new(540, 1200, pal.surface);
        let mut c2 = Canvas::new(540, 1200, pal.surface);
        render_wallpaper_backdrop(&mut c1, &pal, UiMode::Dark, WallpaperPreset::obsidian_tonal());
        render_wallpaper_backdrop(&mut c2, &pal, UiMode::Dark, WallpaperPreset::obsidian_tonal());
        assert_eq!(
            c1.rgba, c2.rgba,
            "cached tonal wallpaper must match first render bit-for-bit"
        );

        let mut c_sapphire = Canvas::new(540, 1200, pal.surface);
        render_wallpaper_backdrop(
            &mut c_sapphire,
            &pal,
            UiMode::Dark,
            WallpaperPreset::sapphire_night(),
        );
        assert_ne!(
            c_sapphire.rgba, c1.rgba,
            "wallpaper cache must invalidate when WallpaperPreset changes"
        );
    }
}
