// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Declarative Pure Android 17 Launcher Customization state (`home_config.rs`).
//!
//! 100% pure Rust (`std`-only, zero external crates, zero warnings under
//! `RUSTFLAGS="-D warnings"` and Android Soong `lints: "vendor"`).
//!
//! Manages grid density presets, Material You dark wallpaper gradients,
//! dynamic accent seeds, multi-page widget placements, floating dock apps,
//! and zero-dependency `key=value` persistence for Pulih Recovery.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;

use super::apps::{AppId, AppManifest};

/// Primary recovery-partition configuration file path.
pub const PRIMARY_CONF_PATH: &str = "/cache/recovery/pulih_launcher.conf";

/// Fallback temporary configuration file path (used when `/cache/recovery` is unavailable).
pub const FALLBACK_CONF_PATH: &str = "/tmp/pulih_launcher.conf";

/// Minimum number of launcher home pages.
pub const MIN_PAGES: usize = 2;

/// Maximum number of launcher home pages.
pub const MAX_PAGES: usize = 4;

/// Minimum background blur radius for launcher surfaces.
pub const MIN_BLUR_RADIUS: u8 = 2;

/// Maximum background blur radius for launcher surfaces.
pub const MAX_BLUR_RADIUS: u8 = 10;

/// Launcher icon grid density presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum GridPreset {
    /// 4 columns × 4 rows compact grid.
    Compact4x4,
    /// 4 columns × 5 rows standard Pixel-style grid (default).
    #[default]
    Standard4x5,
    /// 5 columns × 5 rows dense grid.
    Dense5x5,
}

impl GridPreset {
    /// All supported grid presets in cycling order.
    pub const ALL: &'static [Self] = &[Self::Compact4x4, Self::Standard4x5, Self::Dense5x5];

    /// Number of icon columns in this grid preset.
    #[inline]
    #[must_use]
    pub const fn cols(self) -> usize {
        match self {
            Self::Compact4x4 => 4,
            Self::Standard4x5 => 4,
            Self::Dense5x5 => 5,
        }
    }

    /// Number of icon rows in this grid preset.
    #[inline]
    #[must_use]
    pub const fn rows(self) -> usize {
        match self {
            Self::Compact4x4 => 4,
            Self::Standard4x5 => 5,
            Self::Dense5x5 => 5,
        }
    }

    /// Human-readable display label for this grid preset.
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Compact4x4 => "4 × 4 Compact",
            Self::Standard4x5 => "4 × 5 Standard",
            Self::Dense5x5 => "5 × 5 Dense",
        }
    }

    /// Canonical lowercase persistence identifier.
    #[inline]
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Compact4x4 => "compact_4x4",
            Self::Standard4x5 => "standard_4x5",
            Self::Dense5x5 => "dense_5x5",
        }
    }

    /// Parses a [`GridPreset`] from its canonical persistence identifier.
    #[inline]
    #[must_use]
    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "compact_4x4" => Some(Self::Compact4x4),
            "standard_4x5" => Some(Self::Standard4x5),
            "dense_5x5" => Some(Self::Dense5x5),
            _ => None,
        }
    }

    /// Advances to the next grid preset, wrapping around.
    #[inline]
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Compact4x4 => Self::Standard4x5,
            Self::Standard4x5 => Self::Dense5x5,
            Self::Dense5x5 => Self::Compact4x4,
        }
    }
}

/// Built-in Material You dark wallpaper gradient presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum WallpaperPreset {
    /// Deep Material You obsidian tonal dark gradient (default).
    #[default]
    ObsidianTonal,
    /// Deep cobalt-blue aurora dark gradient.
    CobaltAurora,
    /// Rich emerald-forest dark depth gradient.
    EmeraldDepth,
    /// Warm amber-dusk dark gradient.
    AmberDusk,
    /// True `#000000` power-saving AMOLED black.
    PureAmoled,
}

impl WallpaperPreset {
    /// All supported wallpaper presets in cycling order.
    pub const ALL: &'static [Self] = &[
        Self::ObsidianTonal,
        Self::CobaltAurora,
        Self::EmeraldDepth,
        Self::AmberDusk,
        Self::PureAmoled,
    ];

    /// Returns `(top, mid, bottom)` ARGB (`0xAARRGGBB`) gradient stops matching `palette.rs`.
    #[inline]
    #[must_use]
    pub const fn gradient_colors(&self) -> (u32, u32, u32) {
        match self {
            Self::ObsidianTonal => (0xFF1A_1826, 0xFF13_1318, 0xFF0C_0B10),
            Self::CobaltAurora => (0xFF10_2342, 0xFF0C_182D, 0xFF08_101E),
            Self::EmeraldDepth => (0xFF0E_2922, 0xFF0A_1D18, 0xFF07_1310),
            Self::AmberDusk => (0xFF2E_1C14, 0xFF1F_1410, 0xFF13_0C0A),
            Self::PureAmoled => (0xFF00_0000, 0xFF00_0000, 0xFF00_0000),
        }
    }

    /// Human-readable display label for this wallpaper preset.
    #[inline]
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::ObsidianTonal => "Obsidian Tonal",
            Self::CobaltAurora => "Cobalt Aurora",
            Self::EmeraldDepth => "Emerald Depth",
            Self::AmberDusk => "Amber Dusk",
            Self::PureAmoled => "Pure AMOLED",
        }
    }

    /// Canonical lowercase persistence identifier.
    #[inline]
    #[must_use]
    pub const fn id(&self) -> &'static str {
        match self {
            Self::ObsidianTonal => "obsidian_tonal",
            Self::CobaltAurora => "cobalt_aurora",
            Self::EmeraldDepth => "emerald_depth",
            Self::AmberDusk => "amber_dusk",
            Self::PureAmoled => "pure_amoled",
        }
    }

    /// Parses a [`WallpaperPreset`] from its canonical persistence identifier.
    #[inline]
    #[must_use]
    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "obsidian_tonal" => Some(Self::ObsidianTonal),
            "cobalt_aurora" => Some(Self::CobaltAurora),
            "emerald_depth" => Some(Self::EmeraldDepth),
            "amber_dusk" => Some(Self::AmberDusk),
            "pure_amoled" => Some(Self::PureAmoled),
            _ => None,
        }
    }

    /// Advances to the next wallpaper preset, wrapping around.
    #[inline]
    #[must_use]
    pub const fn next(&self) -> Self {
        match self {
            Self::ObsidianTonal => Self::CobaltAurora,
            Self::CobaltAurora => Self::EmeraldDepth,
            Self::EmeraldDepth => Self::AmberDusk,
            Self::AmberDusk => Self::PureAmoled,
            Self::PureAmoled => Self::ObsidianTonal,
        }
    }
}

/// Dynamic Material 3 Expressive accent seed presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum AccentPreset {
    /// Google/Android system blue accent.
    SystemBlue,
    /// Material 3 Expressive violet seed (`0xFF6750A4`, default).
    #[default]
    ExpressiveViolet,
    /// Cool mint-teal accent.
    MintTeal,
    /// Warm coral-terracotta accent.
    WarmCoral,
    /// Neutral monochrome slate accent.
    Monochrome,
}

impl AccentPreset {
    /// All supported accent presets in cycling order.
    pub const ALL: &'static [Self] = &[
        Self::SystemBlue,
        Self::ExpressiveViolet,
        Self::MintTeal,
        Self::WarmCoral,
        Self::Monochrome,
    ];

    /// Returns the `(r, g, b)` dynamic color seed for this accent preset.
    #[inline]
    #[must_use]
    pub const fn seed_rgb(&self) -> (u8, u8, u8) {
        match self {
            Self::SystemBlue => (0x42, 0x85, 0xF4),
            Self::ExpressiveViolet => (0x67, 0x50, 0xA4),
            Self::MintTeal => (0x2A, 0xB8, 0xA6),
            Self::WarmCoral => (0xE8, 0x6F, 0x51),
            Self::Monochrome => (0x8E, 0x8E, 0x93),
        }
    }

    /// Human-readable display label for this accent preset.
    #[inline]
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::SystemBlue => "System Blue",
            Self::ExpressiveViolet => "Expressive Violet",
            Self::MintTeal => "Mint Teal",
            Self::WarmCoral => "Warm Coral",
            Self::Monochrome => "Monochrome",
        }
    }

    /// Canonical lowercase persistence identifier.
    #[inline]
    #[must_use]
    pub const fn id(&self) -> &'static str {
        match self {
            Self::SystemBlue => "system_blue",
            Self::ExpressiveViolet => "expressive_violet",
            Self::MintTeal => "mint_teal",
            Self::WarmCoral => "warm_coral",
            Self::Monochrome => "monochrome",
        }
    }

    /// Parses an [`AccentPreset`] from its canonical persistence identifier.
    #[inline]
    #[must_use]
    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "system_blue" => Some(Self::SystemBlue),
            "expressive_violet" => Some(Self::ExpressiveViolet),
            "mint_teal" => Some(Self::MintTeal),
            "warm_coral" => Some(Self::WarmCoral),
            "monochrome" => Some(Self::Monochrome),
            _ => None,
        }
    }

    /// Advances to the next accent preset, wrapping around.
    #[inline]
    #[must_use]
    pub const fn next(&self) -> Self {
        match self {
            Self::SystemBlue => Self::ExpressiveViolet,
            Self::ExpressiveViolet => Self::MintTeal,
            Self::MintTeal => Self::WarmCoral,
            Self::WarmCoral => Self::Monochrome,
            Self::Monochrome => Self::SystemBlue,
        }
    }
}

/// Built-in launcher home-screen widget kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WidgetKind {
    /// Pixel-style contextual date, battery, and recovery status header.
    AtAGlance,
    /// Large Material 3 Expressive clock widget.
    ExpressiveClock,
    /// Internal / `/data` / `/cache` storage utilization meter.
    StorageMeter,
    /// Live CPU, thermal, and battery telemetry gauge.
    HardwareGauge,
    /// One-tap flash / sideload shortcut bar.
    QuickFlashBar,
    /// Quick toggles for brightness, ADB, and mount controls.
    SystemControls,
}

impl WidgetKind {
    const ALL_KINDS: [Self; 6] = [
        Self::AtAGlance,
        Self::ExpressiveClock,
        Self::StorageMeter,
        Self::HardwareGauge,
        Self::QuickFlashBar,
        Self::SystemControls,
    ];

    /// Returns all supported [`WidgetKind`] variants in canonical order.
    #[inline]
    #[must_use]
    pub const fn all() -> &'static [WidgetKind] {
        &Self::ALL_KINDS
    }

    /// Canonical lowercase persistence identifier.
    #[inline]
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::AtAGlance => "at_a_glance",
            Self::ExpressiveClock => "expressive_clock",
            Self::StorageMeter => "storage_meter",
            Self::HardwareGauge => "hardware_gauge",
            Self::QuickFlashBar => "quick_flash_bar",
            Self::SystemControls => "system_controls",
        }
    }

    /// Parses a [`WidgetKind`] from its canonical persistence identifier.
    #[inline]
    #[must_use]
    pub fn from_id(s: &str) -> Option<Self> {
        match s {
            "at_a_glance" => Some(Self::AtAGlance),
            "expressive_clock" => Some(Self::ExpressiveClock),
            "storage_meter" => Some(Self::StorageMeter),
            "hardware_gauge" => Some(Self::HardwareGauge),
            "quick_flash_bar" => Some(Self::QuickFlashBar),
            "system_controls" => Some(Self::SystemControls),
            _ => None,
        }
    }

    /// Human-readable display label for this widget.
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AtAGlance => "At a Glance",
            Self::ExpressiveClock => "Expressive Clock",
            Self::StorageMeter => "Storage Meter",
            Self::HardwareGauge => "Hardware Gauge",
            Self::QuickFlashBar => "Quick Flash Bar",
            Self::SystemControls => "System Controls",
        }
    }

    /// Default 0-based home page index for this widget.
    #[inline]
    #[must_use]
    pub const fn default_page(self) -> usize {
        match self {
            Self::AtAGlance | Self::ExpressiveClock | Self::QuickFlashBar => 0,
            Self::StorageMeter | Self::HardwareGauge | Self::SystemControls => 1,
        }
    }

    /// Whether this widget is enabled on a fresh default configuration.
    #[inline]
    #[must_use]
    pub const fn default_enabled(self) -> bool {
        match self {
            Self::AtAGlance
            | Self::ExpressiveClock
            | Self::StorageMeter
            | Self::QuickFlashBar => true,
            Self::HardwareGauge | Self::SystemControls => false,
        }
    }
}

/// Placement and visibility state for a single launcher widget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WidgetPlacement {
    /// Widget type identifier.
    pub kind: WidgetKind,
    /// 0-based home screen page index (`0..page_count`).
    pub page: usize,
    /// Whether this widget is currently visible on the home screen.
    pub enabled: bool,
}

/// Declarative, ultra-lightweight Pure Android 17 Launcher customization state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeConfig {
    /// Active icon grid density preset.
    pub grid: GridPreset,
    /// Active dark wallpaper gradient preset.
    pub wallpaper: WallpaperPreset,
    /// Active Material 3 Expressive accent seed preset.
    pub accent: AccentPreset,
    /// Number of launcher home screen pages (clamped to `2..=4`).
    pub page_count: usize,
    /// Whether to render text labels under floating dock icons (default `false`).
    pub show_dock_labels: bool,
    /// Background blur radius for glass/tonal launcher surfaces (clamped to `2..=10`).
    pub blur_radius: u8,
    /// Per-widget placement and enabled state.
    pub widgets: Vec<WidgetPlacement>,
    /// Ordered list of apps pinned to the floating bottom dock.
    pub dock_apps: Vec<AppId>,
}

impl Default for HomeConfig {
    fn default() -> Self {
        let widgets = WidgetKind::all()
            .iter()
            .copied()
            .map(|kind| WidgetPlacement {
                kind,
                page: kind.default_page(),
                enabled: kind.default_enabled(),
            })
            .collect();

        Self {
            grid: GridPreset::Standard4x5,
            wallpaper: WallpaperPreset::ObsidianTonal,
            accent: AccentPreset::ExpressiveViolet,
            page_count: MIN_PAGES,
            show_dock_labels: false,
            blur_radius: 5,
            widgets,
            dock_apps: vec![
                AppId::Install,
                AppId::Files,
                AppId::Browser,
                AppId::Settings,
            ],
        }
    }
}

impl HomeConfig {
    /// Toggles the enabled state of the specified widget.
    pub fn toggle_widget(&mut self, kind: WidgetKind) {
        if let Some(slot) = self.widgets.iter_mut().find(|w| w.kind == kind) {
            slot.enabled = !slot.enabled;
        } else {
            self.widgets.push(WidgetPlacement {
                kind,
                page: kind.default_page().min(self.page_count.saturating_sub(1)),
                enabled: !kind.default_enabled(),
            });
        }
    }

    /// Moves the specified widget to the next launcher page, wrapping around `page_count`.
    pub fn cycle_widget_page(&mut self, kind: WidgetKind) {
        let pages = self.page_count.clamp(MIN_PAGES, MAX_PAGES);
        if let Some(slot) = self.widgets.iter_mut().find(|w| w.kind == kind) {
            slot.page = (slot.page + 1) % pages;
        } else {
            self.widgets.push(WidgetPlacement {
                kind,
                page: (kind.default_page() + 1) % pages,
                enabled: kind.default_enabled(),
            });
        }
    }

    /// Updates the active icon grid density preset.
    #[inline]
    pub fn set_grid(&mut self, grid: GridPreset) {
        self.grid = grid;
    }

    /// Updates the active wallpaper gradient preset.
    #[inline]
    pub fn set_wallpaper(&mut self, wp: WallpaperPreset) {
        self.wallpaper = wp;
    }

    /// Updates the active dynamic accent preset.
    #[inline]
    pub fn set_accent(&mut self, accent: AccentPreset) {
        self.accent = accent;
    }

    /// Updates the launcher page count (clamped to `2..=4`) and clamps widget pages into range.
    pub fn set_page_count(&mut self, pages: usize) {
        self.page_count = pages.clamp(MIN_PAGES, MAX_PAGES);
        let max_page = self.page_count - 1;
        for widget in &mut self.widgets {
            if widget.page > max_page {
                widget.page = max_page;
            }
        }
    }

    /// Resets all customization fields back to factory defaults.
    #[inline]
    pub fn reset_defaults(&mut self) {
        *self = Self::default();
    }

    /// Returns all enabled widgets currently assigned to `page`, in declaration order.
    #[must_use]
    pub fn widgets_on_page(&self, page: usize) -> Vec<WidgetKind> {
        self.widgets
            .iter()
            .filter(|w| w.enabled && w.page == page)
            .map(|w| w.kind)
            .collect()
    }

    /// Serializes this configuration into a zero-dependency `key=value` text format.
    #[must_use]
    pub fn to_conf_string(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("# Pulih Recovery Launcher Configuration\n");
        let _ = writeln!(out, "grid={}", self.grid.id());
        let _ = writeln!(out, "wallpaper={}", self.wallpaper.id());
        let _ = writeln!(out, "accent={}", self.accent.id());
        let _ = writeln!(
            out,
            "page_count={}",
            self.page_count.clamp(MIN_PAGES, MAX_PAGES)
        );
        let _ = writeln!(out, "show_dock_labels={}", self.show_dock_labels);
        let _ = writeln!(
            out,
            "blur_radius={}",
            self.blur_radius.clamp(MIN_BLUR_RADIUS, MAX_BLUR_RADIUS)
        );

        out.push_str("dock_apps=");
        for (idx, app_id) in self.dock_apps.iter().copied().enumerate() {
            if let Some(manifest) = AppManifest::by_id(app_id) {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(manifest.slug);
            }
        }
        out.push('\n');

        for w in &self.widgets {
            let enabled_flag = if w.enabled { 1 } else { 0 };
            let _ = writeln!(out, "widget.{}={}:{}", w.kind.id(), w.page, enabled_flag);
        }

        out
    }

    /// Parses a [`HomeConfig`] from a `key=value` configuration string.
    ///
    /// Unknown keys, malformed lines, or out-of-range values gracefully fall back
    /// to defaults without failing or panicking.
    #[must_use]
    pub fn from_conf_str(s: &str) -> Self {
        let mut cfg = Self::default();

        for raw_line in s.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            let val = raw_val.trim();

            match key {
                "grid" => {
                    if let Some(grid) = GridPreset::from_id(val) {
                        cfg.grid = grid;
                    }
                }
                "wallpaper" => {
                    if let Some(wp) = WallpaperPreset::from_id(val) {
                        cfg.wallpaper = wp;
                    }
                }
                "accent" => {
                    if let Some(accent) = AccentPreset::from_id(val) {
                        cfg.accent = accent;
                    }
                }
                "page_count" => {
                    if let Ok(pages) = val.parse::<usize>() {
                        cfg.page_count = pages.clamp(MIN_PAGES, MAX_PAGES);
                    }
                }
                "show_dock_labels" => {
                    if let Some(flag) = parse_bool(val) {
                        cfg.show_dock_labels = flag;
                    }
                }
                "blur_radius" => {
                    if let Ok(radius) = val.parse::<u8>() {
                        cfg.blur_radius = radius.clamp(MIN_BLUR_RADIUS, MAX_BLUR_RADIUS);
                    }
                }
                "dock_apps" => {
                    let mut parsed = Vec::new();
                    for slug in val.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                        if let Some(manifest) = AppManifest::by_slug(slug) {
                            if !parsed.contains(&manifest.id) {
                                parsed.push(manifest.id);
                            }
                        }
                    }
                    if !parsed.is_empty() {
                        cfg.dock_apps = parsed;
                    }
                }
                _ => {
                    if let Some(widget_id) = key.strip_prefix("widget.") {
                        if let Some(kind) = WidgetKind::from_id(widget_id) {
                            if let Some((page_str, enabled_str)) = val.split_once(':') {
                                if let (Ok(page), Some(enabled)) = (
                                    page_str.trim().parse::<usize>(),
                                    parse_bool(enabled_str.trim()),
                                ) {
                                    if let Some(slot) =
                                        cfg.widgets.iter_mut().find(|w| w.kind == kind)
                                    {
                                        slot.page = page;
                                        slot.enabled = enabled;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Clamp widget pages against the final resolved page_count regardless of key order.
        let max_page = cfg.page_count.clamp(MIN_PAGES, MAX_PAGES) - 1;
        for widget in &mut cfg.widgets {
            if widget.page > max_page {
                widget.page = max_page;
            }
        }

        cfg
    }

    /// Loads configuration from [`PRIMARY_CONF_PATH`], falling back to
    /// [`FALLBACK_CONF_PATH`], or [`HomeConfig::default`] if neither is readable.
    #[must_use]
    pub fn load_default() -> Self {
        if let Ok(contents) = fs::read_to_string(PRIMARY_CONF_PATH) {
            return Self::from_conf_str(&contents);
        }
        if let Ok(contents) = fs::read_to_string(FALLBACK_CONF_PATH) {
            return Self::from_conf_str(&contents);
        }
        Self::default()
    }

    /// Persists configuration to [`PRIMARY_CONF_PATH`] if writable, otherwise
    /// falls back to [`FALLBACK_CONF_PATH`]. Never panics on I/O errors.
    pub fn save_default(&self) {
        let payload = self.to_conf_string();
        if write_conf_file(Path::new(PRIMARY_CONF_PATH), &payload).is_ok() {
            return;
        }
        let _ = write_conf_file(Path::new(FALLBACK_CONF_PATH), &payload);
    }
}

/// Parses boolean tokens (`"true"`, `"1"`, `"false"`, `"0"`).
#[inline]
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// Writes `content` atomically via a sibling `.tmp` file and rename, falling back
/// to a direct write if atomic rename is unsupported on the target filesystem.
fn write_conf_file(path: &Path, content: &str) -> io::Result<()> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = Path::new(&tmp_os);

    if fs::write(tmp_path, content).is_ok() {
        if fs::rename(tmp_path, path).is_ok() {
            return Ok(());
        }
        let _ = fs::remove_file(tmp_path);
    }

    fs::write(path, content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_presets_and_invariants() {
        let cfg = HomeConfig::default();
        assert_eq!(cfg.grid, GridPreset::Standard4x5);
        assert_eq!(cfg.grid.cols(), 4);
        assert_eq!(cfg.grid.rows(), 5);
        assert_eq!(cfg.wallpaper, WallpaperPreset::ObsidianTonal);
        assert_eq!(cfg.accent, AccentPreset::ExpressiveViolet);
        assert_eq!(cfg.page_count, 2);
        assert!(!cfg.show_dock_labels);
        assert_eq!(cfg.blur_radius, 5);
        assert_eq!(cfg.widgets.len(), WidgetKind::all().len());
        assert_eq!(
            cfg.dock_apps,
            vec![
                AppId::Install,
                AppId::Files,
                AppId::Browser,
                AppId::Settings
            ]
        );

        let page0 = cfg.widgets_on_page(0);
        assert_eq!(
            page0,
            vec![
                WidgetKind::AtAGlance,
                WidgetKind::ExpressiveClock,
                WidgetKind::QuickFlashBar
            ]
        );
        let page1 = cfg.widgets_on_page(1);
        assert_eq!(page1, vec![WidgetKind::StorageMeter]);
        assert!(cfg.widgets_on_page(2).is_empty());
    }

    #[test]
    fn preset_helpers_and_cycles() {
        assert_eq!(GridPreset::Compact4x4.cols(), 4);
        assert_eq!(GridPreset::Compact4x4.rows(), 4);
        assert_eq!(GridPreset::Compact4x4.next(), GridPreset::Standard4x5);
        assert_eq!(GridPreset::Standard4x5.next(), GridPreset::Dense5x5);
        assert_eq!(GridPreset::Dense5x5.cols(), 5);
        assert_eq!(GridPreset::Dense5x5.rows(), 5);
        assert_eq!(GridPreset::Dense5x5.next(), GridPreset::Compact4x4);
        assert!(!GridPreset::Standard4x5.label().is_empty());

        for wp in WallpaperPreset::ALL {
            let (top, mid, bot) = wp.gradient_colors();
            assert_eq!(top >> 24, 0xFF);
            assert_eq!(mid >> 24, 0xFF);
            assert_eq!(bot >> 24, 0xFF);
            assert!(!wp.label().is_empty());
            assert_eq!(WallpaperPreset::from_id(wp.id()), Some(*wp));
        }
        assert_eq!(
            WallpaperPreset::PureAmoled.gradient_colors(),
            (0xFF00_0000, 0xFF00_0000, 0xFF00_0000)
        );

        for accent in AccentPreset::ALL {
            let (r, g, b) = accent.seed_rgb();
            assert!(r > 0 || g > 0 || b > 0);
            assert!(!accent.label().is_empty());
            assert_eq!(AccentPreset::from_id(accent.id()), Some(*accent));
        }

        for kind in WidgetKind::all() {
            assert!(!kind.id().is_empty());
            assert!(!kind.label().is_empty());
            assert_eq!(WidgetKind::from_id(kind.id()), Some(*kind));
        }
    }

    #[test]
    fn widget_toggling_page_cycling_and_clamping() {
        let mut cfg = HomeConfig::default();

        // Toggle HardwareGauge on (starts disabled on page 1).
        assert!(!cfg.widgets_on_page(1).contains(&WidgetKind::HardwareGauge));
        cfg.toggle_widget(WidgetKind::HardwareGauge);
        assert!(cfg.widgets_on_page(1).contains(&WidgetKind::HardwareGauge));

        // Cycle HardwareGauge page: 1 -> 0 (since page_count == 2).
        cfg.cycle_widget_page(WidgetKind::HardwareGauge);
        assert!(cfg.widgets_on_page(0).contains(&WidgetKind::HardwareGauge));
        assert!(!cfg.widgets_on_page(1).contains(&WidgetKind::HardwareGauge));

        // Expand page count to 4 and move HardwareGauge to page 3.
        cfg.set_page_count(10);
        assert_eq!(cfg.page_count, MAX_PAGES);
        cfg.cycle_widget_page(WidgetKind::HardwareGauge); // 1
        cfg.cycle_widget_page(WidgetKind::HardwareGauge); // 2
        cfg.cycle_widget_page(WidgetKind::HardwareGauge); // 3
        assert!(cfg.widgets_on_page(3).contains(&WidgetKind::HardwareGauge));

        // Shrinking page_count below 2 clamps to 2 and pulls page-3 widgets onto page 1.
        cfg.set_page_count(1);
        assert_eq!(cfg.page_count, MIN_PAGES);
        assert!(cfg.widgets_on_page(1).contains(&WidgetKind::HardwareGauge));
        assert!(cfg.widgets_on_page(3).is_empty());

        // Other mutators & reset_defaults.
        cfg.set_grid(GridPreset::Dense5x5);
        cfg.set_wallpaper(WallpaperPreset::CobaltAurora);
        cfg.set_accent(AccentPreset::MintTeal);
        assert_eq!(cfg.grid, GridPreset::Dense5x5);
        assert_eq!(cfg.wallpaper, WallpaperPreset::CobaltAurora);
        assert_eq!(cfg.accent, AccentPreset::MintTeal);

        cfg.reset_defaults();
        assert_eq!(cfg, HomeConfig::default());
    }

    #[test]
    fn serialize_deserialize_roundtrip() {
        let mut cfg = HomeConfig::default();
        cfg.set_grid(GridPreset::Compact4x4);
        cfg.set_wallpaper(WallpaperPreset::EmeraldDepth);
        cfg.set_accent(AccentPreset::WarmCoral);
        cfg.set_page_count(3);
        cfg.show_dock_labels = true;
        cfg.blur_radius = 8;
        cfg.dock_apps = vec![AppId::Terminal, AppId::Files, AppId::Adb];
        cfg.toggle_widget(WidgetKind::SystemControls);
        cfg.cycle_widget_page(WidgetKind::SystemControls); // 1 -> 2
        cfg.toggle_widget(WidgetKind::AtAGlance); // true -> false

        let encoded = cfg.to_conf_string();
        let decoded = HomeConfig::from_conf_str(&encoded);
        assert_eq!(decoded, cfg);
    }

    #[test]
    fn corrupt_input_resilience() {
        let garbage = "\
# comment line
not_even_a_key_value_line
=missing_key
grid=nonexistent_grid
wallpaper=rainbow_unicorn
accent=ultraviolet_9000
page_count=not_a_number
show_dock_labels=maybe
blur_radius=999
dock_apps=unknown1,unknown2
widget.unknown_widget=0:1
widget.at_a_glance=bad_format
widget.expressive_clock=99:1
widget.storage_meter=1:invalid_bool
";
        let cfg = HomeConfig::from_conf_str(garbage);
        let def = HomeConfig::default();

        assert_eq!(cfg.grid, def.grid);
        assert_eq!(cfg.wallpaper, def.wallpaper);
        assert_eq!(cfg.accent, def.accent);
        assert_eq!(cfg.page_count, def.page_count);
        assert_eq!(cfg.show_dock_labels, def.show_dock_labels);
        // 999 is not a valid u8, so blur_radius stays default.
        assert_eq!(cfg.blur_radius, def.blur_radius);
        assert_eq!(cfg.dock_apps, def.dock_apps);

        // ExpressiveClock had valid page=99:1, which must be clamped to page_count - 1 (1).
        let clock = cfg
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::ExpressiveClock)
            .expect("expressive_clock placement must exist");
        assert_eq!(clock.page, 1);
        assert!(clock.enabled);

        // Numeric values that parse as u8/usize out of bounds must clamp cleanly.
        let clamped = HomeConfig::from_conf_str(
            "page_count=1\nblur_radius=250\nwidget.quick_flash_bar=3:true\n",
        );
        assert_eq!(clamped.page_count, MIN_PAGES);
        assert_eq!(clamped.blur_radius, MAX_BLUR_RADIUS);
        let qf = clamped
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::QuickFlashBar)
            .expect("quick_flash_bar placement must exist");
        assert_eq!(qf.page, MIN_PAGES - 1);
        assert!(qf.enabled);
    }
}
