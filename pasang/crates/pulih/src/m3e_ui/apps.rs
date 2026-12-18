// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Single source of truth for all Pulih Recovery applications (`apps.rs`).
//!
//! 100% pure Rust (`std`-only, zero external crates, zero warnings under
//! `RUSTFLAGS="-D warnings"` and Android Soong `lints: "vendor"`).
//!
//! Adding a new recovery app requires only adding a variant to [`AppId`] and a
//! single declarative entry to [`APP_MANIFESTS`]. The Launcher 4-column grid,
//! floating 4-icon dock, hitbox routing, Recents card metadata, and active
//! screen titles all derive from this registry.

use super::palette::{Palette, UiSystem};

/// Built-in Pulih Recovery application identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AppId {
    /// Flashable ZIP / IMG package installer (`screen_id = 5`).
    Install,
    /// Dual-pane root file manager (`screen_id = 1`).
    Files,
    /// Pure-Rust recovery web browser (`screen_id = 2`).
    Browser,
    /// Partition wipe & format utility (`screen_id = 6`).
    Wipe,
    /// Partition backup & restore utility (`screen_id = 7`).
    Backup,
    /// ADB sideload & fastbootd utility (`screen_id = 8`).
    Adb,
    /// Interactive recovery shell (`screen_id = 3`).
    Terminal,
    /// Reboot & power modal sheet (modal action, no dedicated screen).
    Reboot,
    /// Display, theme, and navigation settings (`screen_id = 4`).
    Settings,
}

/// Semantic Material 3 Expressive / iOS accent role for an application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccentRole {
    /// Primary brand accent.
    Primary,
    /// Secondary tonal accent.
    Secondary,
    /// Tertiary expressive accent.
    Tertiary,
    /// Destructive / danger accent (e.g. Wipe, Reboot).
    Error,
}

impl AccentRole {
    /// Resolves this semantic accent role into an ARGB (`0xAARRGGBB`) color from `pal`.
    #[inline]
    #[must_use]
    pub fn resolve(self, pal: &Palette) -> u32 {
        match self {
            Self::Primary => pal.primary,
            Self::Secondary => pal.secondary,
            Self::Tertiary => pal.tertiary,
            Self::Error => pal.error,
        }
    }

    /// Resolves `(tile_background, icon_foreground, is_destructive)` colors for
    /// Launcher and Dock tiles under the active [`UiSystem`].
    #[inline]
    #[must_use]
    pub fn tile_colors(self, pal: &Palette, system: UiSystem) -> (u32, u32, bool) {
        match system {
            UiSystem::M3Expressive => match self {
                Self::Primary => (pal.primary_container, pal.on_primary_container, false),
                Self::Secondary => (pal.secondary_container, pal.on_secondary_container, false),
                Self::Tertiary => (pal.tertiary_container, pal.on_tertiary_container, false),
                Self::Error => (pal.surface_container_high, pal.error, true),
            },
            UiSystem::IosStyle => match self {
                Self::Primary => (pal.primary_container, pal.primary, false),
                Self::Secondary => (pal.secondary_container, pal.ios_teal, false),
                Self::Tertiary => (pal.tertiary_container, pal.ios_purple, false),
                Self::Error => (pal.surface_container_high, pal.error, true),
            },
        }
    }
}

/// Declarative manifest describing a single Pulih Recovery application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppManifest {
    /// Unique compile-time application identifier.
    pub id: AppId,
    /// Target Pulih screen index (`1..=8`), or `None` for modal-only actions (e.g. `Reboot`).
    pub screen_id: Option<usize>,
    /// Canonical lowercase slug used for hitbox IDs (e.g. `"install"`, `"files"`).
    pub slug: &'static str,
    /// Human-readable display title rendered in Launcher, Recents, and UI dumps.
    pub title: &'static str,
    /// Material Symbols icon name supported by [`super::canvas::Canvas::draw_icon`].
    pub icon: &'static str,
    /// Semantic accent role resolved against the active [`Palette`].
    pub accent: AccentRole,
    /// Whether this app appears in the 4-column Launcher grid.
    pub in_launcher: bool,
    /// Optional 0-based slot in the floating bottom dock (`Some(0..4)`).
    pub dock_order: Option<u8>,
    /// Whether opening this app records its `screen_id` in the Recents LRU stack.
    pub track_in_recents: bool,
}

/// Single declarative table of all built-in Pulih Recovery applications.
///
/// The order of entries with `in_launcher: true` defines the 4-column Launcher grid order.
pub const APP_MANIFESTS: &[AppManifest] = &[
    // Row 1
    AppManifest {
        id: AppId::Install,
        screen_id: Some(5),
        slug: "install",
        title: "Install",
        icon: "install",
        accent: AccentRole::Primary,
        in_launcher: true,
        dock_order: Some(0),
        track_in_recents: true,
    },
    AppManifest {
        id: AppId::Files,
        screen_id: Some(1),
        slug: "files",
        title: "Files",
        icon: "folder",
        accent: AccentRole::Secondary,
        in_launcher: true,
        dock_order: Some(1),
        track_in_recents: true,
    },
    AppManifest {
        id: AppId::Browser,
        screen_id: Some(2),
        slug: "browser",
        title: "Browser",
        icon: "globe",
        accent: AccentRole::Tertiary,
        in_launcher: true,
        dock_order: Some(2),
        track_in_recents: true,
    },
    AppManifest {
        id: AppId::Wipe,
        screen_id: Some(6),
        slug: "wipe",
        title: "Wipe",
        icon: "wipe",
        accent: AccentRole::Error,
        in_launcher: true,
        dock_order: None,
        track_in_recents: true,
    },
    // Row 2
    AppManifest {
        id: AppId::Backup,
        screen_id: Some(7),
        slug: "backup",
        title: "Backup",
        icon: "backup",
        accent: AccentRole::Primary,
        in_launcher: true,
        dock_order: None,
        track_in_recents: true,
    },
    AppManifest {
        id: AppId::Adb,
        screen_id: Some(8),
        slug: "adb",
        title: "ADB",
        icon: "adb",
        accent: AccentRole::Secondary,
        in_launcher: true,
        dock_order: None,
        track_in_recents: true,
    },
    AppManifest {
        id: AppId::Terminal,
        screen_id: Some(3),
        slug: "terminal",
        title: "Terminal",
        icon: "terminal",
        accent: AccentRole::Tertiary,
        in_launcher: true,
        dock_order: None,
        track_in_recents: true,
    },
    AppManifest {
        id: AppId::Reboot,
        screen_id: None,
        slug: "reboot",
        title: "Reboot",
        icon: "reboot",
        accent: AccentRole::Error,
        in_launcher: true,
        dock_order: None,
        track_in_recents: false,
    },
    // Row 3
    AppManifest {
        id: AppId::Settings,
        screen_id: Some(4),
        slug: "settings",
        title: "Settings",
        icon: "settings",
        accent: AccentRole::Secondary,
        in_launcher: true,
        dock_order: Some(3),
        track_in_recents: true,
    },
];

impl AppManifest {
    /// Looks up a built-in app manifest by its [`AppId`].
    #[inline]
    #[must_use]
    pub fn by_id(id: AppId) -> Option<&'static AppManifest> {
        APP_MANIFESTS.iter().find(|m| m.id == id)
    }

    /// Looks up a screen-backed app manifest by its numeric `screen_id` (`1..=8`).
    #[inline]
    #[must_use]
    pub fn by_screen_id(screen_id: usize) -> Option<&'static AppManifest> {
        APP_MANIFESTS
            .iter()
            .find(|m| m.screen_id == Some(screen_id))
    }

    /// Looks up a built-in app manifest by its lowercase `slug` (e.g. `"files"`).
    #[inline]
    #[must_use]
    pub fn by_slug(slug: &str) -> Option<&'static AppManifest> {
        APP_MANIFESTS.iter().find(|m| m.slug == slug)
    }

    /// Returns the static Launcher grid hitbox ID (`"app_open_<slug>"`).
    #[inline]
    #[must_use]
    pub const fn hit_id_launcher(self) -> &'static str {
        match self.id {
            AppId::Install => "app_open_install",
            AppId::Files => "app_open_files",
            AppId::Browser => "app_open_browser",
            AppId::Wipe => "app_open_wipe",
            AppId::Backup => "app_open_backup",
            AppId::Adb => "app_open_adb",
            AppId::Terminal => "app_open_terminal",
            AppId::Reboot => "app_open_reboot",
            AppId::Settings => "app_open_settings",
        }
    }

    /// Returns the static floating dock hitbox ID (`"dock_<slug>"`).
    #[inline]
    #[must_use]
    pub const fn hit_id_dock(self) -> &'static str {
        match self.id {
            AppId::Install => "dock_install",
            AppId::Files => "dock_files",
            AppId::Browser => "dock_browser",
            AppId::Wipe => "dock_wipe",
            AppId::Backup => "dock_backup",
            AppId::Adb => "dock_adb",
            AppId::Terminal => "dock_terminal",
            AppId::Reboot => "dock_reboot",
            AppId::Settings => "dock_settings",
        }
    }
}

/// Returns an iterator over all apps displayed in the 4-column Launcher grid, in grid order.
#[inline]
pub fn launcher_apps() -> impl Iterator<Item = &'static AppManifest> {
    APP_MANIFESTS.iter().filter(|m| m.in_launcher)
}

/// Returns all apps pinned to the floating bottom dock, sorted by `dock_order`.
#[must_use]
pub fn dock_apps() -> Vec<&'static AppManifest> {
    let mut pinned: Vec<&'static AppManifest> = APP_MANIFESTS
        .iter()
        .filter(|m| m.dock_order.is_some())
        .collect();
    pinned.sort_by_key(|m| m.dock_order.unwrap_or(u8::MAX));
    pinned
}

/// Looks up a built-in app manifest by its string slug (e.g. `"install"`, `"files"`).
///
/// Trims surrounding whitespace and matches ASCII case-insensitively against
/// [`AppManifest::slug`].
#[inline]
#[must_use]
pub fn app_by_id_str(id: &str) -> Option<&'static AppManifest> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return None;
    }
    APP_MANIFESTS
        .iter()
        .find(|m| m.slug.eq_ignore_ascii_case(trimmed))
}

/// Returns the minimum number of Home workspace pages required to display all
/// [`launcher_apps()`] cleanly without clipping.
///
/// Page 0 typically has fewer rows (`page0_capacity`) to accommodate At-a-Glance
/// or Clock widgets, while subsequent pages (`page >= 1`) use `other_page_capacity`.
#[must_use]
pub fn required_app_pages(page0_capacity: usize, other_page_capacity: usize) -> usize {
    let total = launcher_apps().count();
    if total <= page0_capacity || other_page_capacity == 0 {
        return 1;
    }
    let remaining = total - page0_capacity;
    1 + remaining.div_ceil(other_page_capacity)
}

/// Returns the [`launcher_apps()`] assigned to Home workspace `page` (`0`-based).
///
/// Accounts for Page 0 having a smaller capacity (`page0_capacity`) due to
/// top-of-screen At-a-Glance / Clock widgets, while subsequent pages hold up to
/// `other_page_capacity` apps each. Returns an empty `Vec` if `page` is past the
/// last populated page or if the target page's capacity is `0`.
#[must_use]
pub fn launcher_apps_for_page(
    page: usize,
    page0_capacity: usize,
    other_page_capacity: usize,
) -> Vec<&'static AppManifest> {
    if page == 0 {
        return launcher_apps().take(page0_capacity).collect();
    }
    if other_page_capacity == 0 {
        return Vec::new();
    }
    let offset = page0_capacity.saturating_add((page - 1).saturating_mul(other_page_capacity));
    launcher_apps()
        .skip(offset)
        .take(other_page_capacity)
        .collect()
}

/// Resolves custom pinned dock app IDs (slugs) into [`AppManifest`] references,
/// preserving requested order and deduplicating repeated entries.
///
/// Gracefully falls back to the default [`dock_apps()`] if `custom_ids` is empty
/// or contains no valid app IDs.
#[must_use]
pub fn resolve_dock_apps(custom_ids: &[&str]) -> Vec<&'static AppManifest> {
    if custom_ids.is_empty() {
        return dock_apps();
    }
    let mut resolved: Vec<&'static AppManifest> = Vec::with_capacity(custom_ids.len());
    for &raw_id in custom_ids {
        if let Some(manifest) = app_by_id_str(raw_id) {
            if !resolved.iter().any(|existing| existing.id == manifest.id) {
                resolved.push(manifest);
            }
        }
    }
    if resolved.is_empty() {
        dock_apps()
    } else {
        resolved
    }
}

/// Resolves a Launcher or Dock hitbox ID to its [`AppManifest`].
///
/// Supports:
/// - Canonical launcher grid IDs: `"app_open_<slug>"` (e.g. `"app_open_files"`, `"app_open_reboot"`)
/// - Floating dock IDs: `"dock_<slug>"` (e.g. `"dock_install"`, `"dock_settings"`)
/// - Backward-compatible numeric screen IDs: `"app_open_<screen_id>"` (e.g. `"app_open_1"`, `"app_open_5"`)
#[must_use]
pub fn parse_launcher_hit(hit: &str) -> Option<&'static AppManifest> {
    if let Some(rest) = hit.strip_prefix("app_open_") {
        if let Some(manifest) = AppManifest::by_slug(rest) {
            return Some(manifest);
        }
        if let Ok(screen_id) = rest.parse::<usize>() {
            return AppManifest::by_screen_id(screen_id);
        }
        return None;
    }
    if let Some(slug) = hit.strip_prefix("dock_") {
        return AppManifest::by_slug(slug);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m3e_ui::palette::{resolve_palette, UiMode};
    use std::collections::HashSet;

    #[test]
    fn manifests_have_unique_ids_slugs_screens_and_dock_slots() {
        let mut ids = HashSet::new();
        let mut slugs = HashSet::new();
        let mut screen_ids = HashSet::new();
        let mut dock_orders = HashSet::new();

        for m in APP_MANIFESTS {
            assert!(ids.insert(m.id), "duplicate AppId: {:?}", m.id);
            assert!(!m.slug.is_empty(), "empty slug for {:?}", m.id);
            assert!(
                m.slug.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "non-canonical slug '{}' for {:?}",
                m.slug,
                m.id
            );
            assert!(slugs.insert(m.slug), "duplicate slug: {}", m.slug);
            assert!(!m.title.is_empty(), "empty title for {:?}", m.id);
            assert!(!m.icon.is_empty(), "empty icon for {:?}", m.id);

            if let Some(sid) = m.screen_id {
                assert!(sid > 0, "screen_id 0 is reserved for Home ({:?})", m.id);
                assert!(
                    screen_ids.insert(sid),
                    "duplicate screen_id {sid} for {:?}",
                    m.id
                );
            } else {
                assert!(
                    !m.track_in_recents,
                    "modal-only app {:?} must not set track_in_recents",
                    m.id
                );
            }

            if let Some(slot) = m.dock_order {
                assert!(
                    dock_orders.insert(slot),
                    "duplicate dock_order {slot} for {:?}",
                    m.id
                );
            }
        }

        // Verify 4 dock items ordered 0..4
        let dock = dock_apps();
        assert_eq!(dock.len(), 4, "expected exactly 4 dock apps");
        for (idx, m) in dock.iter().enumerate() {
            assert_eq!(m.dock_order, Some(idx as u8));
        }
        assert_eq!(dock[0].id, AppId::Install);
        assert_eq!(dock[1].id, AppId::Files);
        assert_eq!(dock[2].id, AppId::Browser);
        assert_eq!(dock[3].id, AppId::Settings);
    }

    #[test]
    fn lookup_and_hitbox_parsing_cover_canonical_dock_and_legacy_ids() {
        for m in APP_MANIFESTS {
            assert_eq!(AppManifest::by_id(m.id), Some(m));
            assert_eq!(AppManifest::by_slug(m.slug), Some(m));
            if let Some(sid) = m.screen_id {
                assert_eq!(AppManifest::by_screen_id(sid), Some(m));
                let legacy = format!("app_open_{sid}");
                assert_eq!(parse_launcher_hit(&legacy), Some(m));
            }
            assert_eq!(m.hit_id_launcher(), format!("app_open_{}", m.slug));
            assert_eq!(m.hit_id_dock(), format!("dock_{}", m.slug));
            assert_eq!(parse_launcher_hit(m.hit_id_launcher()), Some(m));
            assert_eq!(parse_launcher_hit(m.hit_id_dock()), Some(m));
        }

        assert_eq!(AppManifest::by_screen_id(0), None);
        assert_eq!(parse_launcher_hit("app_open_unknown"), None);
        assert_eq!(parse_launcher_hit("dock_unknown"), None);
        assert_eq!(parse_launcher_hit("unrelated_hit"), None);
    }

    #[test]
    fn accent_roles_resolve_nonzero_colors_for_all_themes() {
        for system in [UiSystem::M3Expressive, UiSystem::IosStyle] {
            for mode in [UiMode::Dark, UiMode::Light] {
                let pal = resolve_palette(system, mode);
                for role in [
                    AccentRole::Primary,
                    AccentRole::Secondary,
                    AccentRole::Tertiary,
                    AccentRole::Error,
                ] {
                    assert_ne!(role.resolve(&pal), 0);
                    let (bg, fg, _destructive) = role.tile_colors(&pal, system);
                    assert_ne!(bg, 0);
                    assert_ne!(fg, 0);
                }
            }
        }
    }

    #[test]
    fn pagination_covers_all_launcher_apps_without_duplicates_or_drops() {
        let all_expected: Vec<&'static AppManifest> = launcher_apps().collect();
        assert!(!all_expected.is_empty());

        // Explicit 3-page layout check (Page 0 / Page 1 / Page 2) with 4 apps per page.
        assert_eq!(required_app_pages(4, 4), 3);
        let p0 = launcher_apps_for_page(0, 4, 4);
        let p1 = launcher_apps_for_page(1, 4, 4);
        let p2 = launcher_apps_for_page(2, 4, 4);
        let p3 = launcher_apps_for_page(3, 4, 4);
        assert_eq!(p0.len(), 4);
        assert_eq!(p1.len(), 4);
        assert_eq!(p2.len(), all_expected.len() - 8);
        assert!(p3.is_empty());

        // Exhaustive matrix covering unequal Page 0 vs Page 1/2 capacities, exact fits,
        // single-page overflow, and zero Page 0 capacity (widget-only Page 0).
        let capacity_cases = [
            (4, 4),
            (4, 8),
            (2, 3),
            (1, 2),
            (0, 4),
            (8, 4),
            (all_expected.len(), 4),
            (all_expected.len() + 4, 16),
        ];

        for (page0_cap, other_cap) in capacity_cases {
            let pages = required_app_pages(page0_cap, other_cap);
            assert!(pages >= 1);

            let mut collected: Vec<&'static AppManifest> = Vec::new();
            let mut seen_ids = HashSet::new();

            for page in 0..pages {
                let slice = launcher_apps_for_page(page, page0_cap, other_cap);
                let max_cap = if page == 0 { page0_cap } else { other_cap };
                assert!(
                    slice.len() <= max_cap,
                    "page {page} exceeded capacity {max_cap} for ({page0_cap}, {other_cap})"
                );
                for manifest in slice {
                    assert!(
                        seen_ids.insert(manifest.id),
                        "duplicate app {:?} on page {page} for ({page0_cap}, {other_cap})",
                        manifest.id
                    );
                    collected.push(manifest);
                }
            }

            assert_eq!(
                collected, all_expected,
                "pagination mismatch for ({page0_cap}, {other_cap})"
            );
            assert!(launcher_apps_for_page(pages, page0_cap, other_cap).is_empty());
            assert!(launcher_apps_for_page(usize::MAX, page0_cap, other_cap).is_empty());
        }

        // Zero other-page capacity must never panic or divide by zero.
        assert_eq!(required_app_pages(4, 0), 1);
        assert!(launcher_apps_for_page(1, 4, 0).is_empty());
    }

    #[test]
    fn app_by_id_str_and_resolve_dock_apps_handle_custom_dedup_and_fallback() {
        for m in APP_MANIFESTS {
            assert_eq!(app_by_id_str(m.slug), Some(m));
            let upper_padded = format!("  {}  ", m.slug.to_ascii_uppercase());
            assert_eq!(app_by_id_str(&upper_padded), Some(m));
        }
        assert_eq!(app_by_id_str(""), None);
        assert_eq!(app_by_id_str("   "), None);
        assert_eq!(app_by_id_str("nonexistent"), None);

        let default_dock = dock_apps();
        assert_eq!(resolve_dock_apps(&[]), default_dock);
        assert_eq!(resolve_dock_apps(&["unknown", "", "   "]), default_dock);

        let custom = resolve_dock_apps(&["terminal", "adb", "wipe", "reboot"]);
        let custom_ids: Vec<AppId> = custom.iter().map(|m| m.id).collect();
        assert_eq!(
            custom_ids,
            vec![AppId::Terminal, AppId::Adb, AppId::Wipe, AppId::Reboot]
        );

        let deduped = resolve_dock_apps(&["files", "bogus", "FILES", " settings "]);
        let deduped_ids: Vec<AppId> = deduped.iter().map(|m| m.id).collect();
        assert_eq!(deduped_ids, vec![AppId::Files, AppId::Settings]);
    }
}
