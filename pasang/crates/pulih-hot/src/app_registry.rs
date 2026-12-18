// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Modular per-app hot-update registry for `pulih-shell` and external
//! `pulih-app-<id>` workers.
//!
//! Scans configured search directories (by default `/tmp/pulih-apps` followed
//! by `/system/bin`) for executable `pulih-app-<id>` binaries and tracks their
//! modification timestamps in nanoseconds. When `./yv install pulih-app-<id>`
//! pushes a fresh binary into `/tmp/pulih-apps`, [`AppRegistry::has_newer_version`]
//! detects the newer mtime immediately so `pulih-shell` can hot-swap just that
//! single app worker without restarting the shell.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Filename prefix for external modular app worker binaries.
pub const APP_BINARY_PREFIX: &str = "pulih-app-";

/// Primary hot-push directory for developer-installed app binaries.
pub const DEFAULT_HOT_APPS_DIR: &str = "/tmp/pulih-apps";

/// Fallback system directory for preinstalled recovery app binaries.
pub const DEFAULT_SYSTEM_APPS_DIR: &str = "/system/bin";

/// Metadata describing a single Lite Android 17 recovery app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppManifest {
    /// Stable app identifier (e.g. `"install"`, `"files"`, `"browser"`).
    pub id: String,
    /// Human-readable display title shown in `pulih-shell`.
    pub title: String,
    /// Path to the app binary on disk.
    pub binary_path: PathBuf,
    /// File modification timestamp in nanoseconds since `UNIX_EPOCH`
    /// (`0` for built-in defaults not yet backed by an on-disk worker binary).
    pub version_mtime: u64,
    /// `true` when backed by a discovered external `pulih-app-<id>` executable.
    pub is_external_worker: bool,
}

/// Registry of built-in and discovered external `pulih-app-<id>` workers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRegistry {
    apps: BTreeMap<String, AppManifest>,
    search_dirs: Vec<PathBuf>,
}

impl AppRegistry {
    /// Scans `search_dirs` (e.g. `["/tmp/pulih-apps", "/system/bin"]`) for
    /// `pulih-app-<id>` executables and merges them over [`Self::builtin_defaults`].
    ///
    /// When multiple directories contain a binary for the same `<id>`, the
    /// candidate with the newer modification timestamp (`version_mtime`) wins.
    /// On an equal timestamp, the directory listed earlier in `search_dirs`
    /// (such as `/tmp/pulih-apps` ahead of `/system/bin`) takes precedence.
    pub fn discover(search_dirs: &[&Path]) -> Self {
        let mut apps = BTreeMap::new();
        for default_app in Self::builtin_defaults() {
            apps.insert(default_app.id.clone(), default_app);
        }

        for dir in search_dirs {
            let entries = match fs::read_dir(dir) {
                Ok(entries) => entries,
                Err(_) => continue,
            };

            for entry in entries.flatten() {
                let path = entry.path();
                let Some(app_id) = parse_app_id(&path) else {
                    continue;
                };
                let Some(mtime) = executable_mtime_nanos(&path) else {
                    continue;
                };

                match apps.get_mut(&app_id) {
                    Some(existing) => {
                        if !existing.is_external_worker || mtime > existing.version_mtime {
                            existing.binary_path = path;
                            existing.version_mtime = mtime;
                            existing.is_external_worker = true;
                        }
                    }
                    None => {
                        let title = default_title_for_id(&app_id);
                        apps.insert(
                            app_id.clone(),
                            AppManifest {
                                id: app_id,
                                title,
                                binary_path: path,
                                version_mtime: mtime,
                                is_external_worker: true,
                            },
                        );
                    }
                }
            }
        }

        Self {
            apps,
            search_dirs: search_dirs.iter().map(|p| p.to_path_buf()).collect(),
        }
    }

    /// Discovers apps from the default search directories
    /// (`/tmp/pulih-apps`, `/system/bin`).
    pub fn discover_default() -> Self {
        Self::discover(&[
            Path::new(DEFAULT_HOT_APPS_DIR),
            Path::new(DEFAULT_SYSTEM_APPS_DIR),
        ])
    }

    /// Checks on disk whether a newer executable for `app_id` is available,
    /// either at the currently registered `binary_path` or in any configured
    /// search directory (e.g. a newly pushed `/tmp/pulih-apps/pulih-app-<id>`).
    pub fn has_newer_version(&self, app_id: &str) -> bool {
        let Some(current) = self.apps.get(app_id) else {
            return self.find_best_candidate(app_id).is_some();
        };

        if let Some(disk_mtime) = executable_mtime_nanos(&current.binary_path) {
            if !current.is_external_worker || disk_mtime > current.version_mtime {
                return true;
            }
        }

        if let Some((_, candidate_mtime)) = self.find_best_candidate(app_id) {
            if !current.is_external_worker || candidate_mtime > current.version_mtime {
                return true;
            }
        }

        false
    }

    /// Re-scans the configured search directories for `app_id` and updates the
    /// registered [`AppManifest`] in place if a newer external binary is found.
    pub fn refresh_app(&mut self, app_id: &str) -> Option<&AppManifest> {
        let candidate = self.find_best_candidate(app_id);
        if let Some((path, mtime)) = candidate {
            match self.apps.get_mut(app_id) {
                Some(existing) => {
                    if !existing.is_external_worker || mtime > existing.version_mtime {
                        existing.binary_path = path;
                        existing.version_mtime = mtime;
                        existing.is_external_worker = true;
                    }
                }
                None => {
                    self.apps.insert(
                        app_id.to_string(),
                        AppManifest {
                            id: app_id.to_string(),
                            title: default_title_for_id(app_id),
                            binary_path: path,
                            version_mtime: mtime,
                            is_external_worker: true,
                        },
                    );
                }
            }
        }
        self.apps.get(app_id)
    }

    /// Returns the manifest for `app_id`, if registered.
    pub fn get(&self, app_id: &str) -> Option<&AppManifest> {
        self.apps.get(app_id)
    }

    /// Returns all registered manifests in deterministic `id` order.
    pub fn list(&self) -> Vec<&AppManifest> {
        self.apps.values().collect()
    }

    /// Returns only manifests backed by discovered external worker executables.
    pub fn external_workers(&self) -> Vec<&AppManifest> {
        self.apps
            .values()
            .filter(|m| m.is_external_worker)
            .collect()
    }

    /// Number of registered apps.
    pub fn len(&self) -> usize {
        self.apps.len()
    }

    /// Returns `true` if no apps are registered.
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    /// Returns the directories scanned by this registry.
    pub fn search_dirs(&self) -> &[PathBuf] {
        &self.search_dirs
    }

    /// Returns the 8 core Lite Android 17 recovery apps.
    pub fn builtin_defaults() -> Vec<AppManifest> {
        const CORE_APPS: [(&str, &str); 8] = [
            ("install", "Install"),
            ("files", "Files"),
            ("browser", "Browser"),
            ("wipe", "Wipe"),
            ("backup", "Backup"),
            ("adb", "ADB"),
            ("terminal", "Terminal"),
            ("settings", "Settings"),
        ];

        CORE_APPS
            .iter()
            .map(|(id, title)| AppManifest {
                id: (*id).to_string(),
                title: (*title).to_string(),
                binary_path: PathBuf::from(format!(
                    "{DEFAULT_SYSTEM_APPS_DIR}/{APP_BINARY_PREFIX}{id}"
                )),
                version_mtime: 0,
                is_external_worker: false,
            })
            .collect()
    }

    fn find_best_candidate(&self, app_id: &str) -> Option<(PathBuf, u64)> {
        if app_id.is_empty() {
            return None;
        }
        let binary_name = format!("{APP_BINARY_PREFIX}{app_id}");
        let mut best: Option<(PathBuf, u64)> = None;

        for dir in &self.search_dirs {
            let candidate = dir.join(&binary_name);
            let Some(mtime) = executable_mtime_nanos(&candidate) else {
                continue;
            };
            let replace = match &best {
                None => true,
                Some((_, best_mtime)) => mtime > *best_mtime,
            };
            if replace {
                best = Some((candidate, mtime));
            }
        }

        best
    }
}

fn parse_app_id(path: &Path) -> Option<String> {
    let file_name = path.file_name()?.to_str()?;
    let id = file_name.strip_prefix(APP_BINARY_PREFIX)?;
    if id.is_empty() {
        return None;
    }
    Some(id.to_string())
}

fn executable_mtime_nanos(path: &Path) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        if meta.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    let modified = meta.modified().ok()?;
    let nanos = modified
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    Some(nanos)
}

fn default_title_for_id(id: &str) -> String {
    id.split(['-', '_'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut word = first.to_uppercase().to_string();
                    word.push_str(chars.as_str());
                    word
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "pulih-hot-registry-test-{}-{}-{}",
                std::process::id(),
                tag,
                seq
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_binary(dir: &Path, name: &str, executable: bool, mtime_secs: u64) -> PathBuf {
        let path = dir.join(name);
        let mut file = File::create(&path).expect("create binary");
        file.write_all(b"#!/bin/sh\nexit 0\n")
            .expect("write stub binary");
        file.sync_all().expect("sync stub binary");

        #[cfg(unix)]
        {
            let mode = if executable { 0o755 } else { 0o644 };
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))
                .expect("set permissions");
        }

        let ts = UNIX_EPOCH + Duration::from_secs(mtime_secs);
        file.set_modified(ts).expect("set modified time");
        path
    }

    #[test]
    fn builtin_defaults_contains_eight_core_apps() {
        let defaults = AppRegistry::builtin_defaults();
        assert_eq!(defaults.len(), 8);

        let ids: Vec<&str> = defaults.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "install", "files", "browser", "wipe", "backup", "adb", "terminal", "settings"
            ]
        );
        for app in &defaults {
            assert!(!app.title.is_empty());
            assert_eq!(app.version_mtime, 0);
            assert!(!app.is_external_worker);
            assert_eq!(
                app.binary_path,
                PathBuf::from(format!("/system/bin/pulih-app-{}", app.id))
            );
        }
    }

    #[test]
    fn discover_prefers_newer_hot_pushed_binary_over_system_bin() {
        let hot_dir = TempDir::new("hot");
        let sys_dir = TempDir::new("sys");

        let sys_files = write_binary(sys_dir.path(), "pulih-app-files", true, 1_700_000_100);
        let hot_files = write_binary(hot_dir.path(), "pulih-app-files", true, 1_700_000_200);
        let sys_terminal = write_binary(sys_dir.path(), "pulih-app-terminal", true, 1_700_000_300);
        let _hot_older_terminal =
            write_binary(hot_dir.path(), "pulih-app-terminal", true, 1_700_000_150);
        let _non_exec = write_binary(hot_dir.path(), "pulih-app-wipe", false, 1_700_000_999);
        let _unrelated = write_binary(hot_dir.path(), "other-binary", true, 1_700_000_999);

        let registry = AppRegistry::discover(&[hot_dir.path(), sys_dir.path()]);

        // Newer hot-pushed binary wins over older /system/bin binary.
        let files_app = registry.get("files").expect("files app");
        assert_eq!(files_app.binary_path, hot_files);
        assert_eq!(files_app.title, "Files");
        assert!(files_app.is_external_worker);
        assert_eq!(files_app.version_mtime, 1_700_000_200 * 1_000_000_000);
        assert_ne!(files_app.binary_path, sys_files);

        // If /system/bin actually has a strictly newer mtime, newer mtime wins.
        let term_app = registry.get("terminal").expect("terminal app");
        assert_eq!(term_app.binary_path, sys_terminal);
        assert!(term_app.is_external_worker);
        assert_eq!(term_app.version_mtime, 1_700_000_300 * 1_000_000_000);

        // Non-executable file is ignored, leaving builtin default intact.
        let wipe_app = registry.get("wipe").expect("wipe app");
        assert!(!wipe_app.is_external_worker);
        assert_eq!(wipe_app.version_mtime, 0);

        // Unrelated binary is ignored.
        assert!(registry.get("other-binary").is_none());
    }

    #[test]
    fn discover_breaks_equal_mtime_ties_by_search_dir_order() {
        let hot_dir = TempDir::new("tie-hot");
        let sys_dir = TempDir::new("tie-sys");

        let hot_bin = write_binary(hot_dir.path(), "pulih-app-browser", true, 1_700_000_500);
        let _sys_bin = write_binary(sys_dir.path(), "pulih-app-browser", true, 1_700_000_500);

        let registry = AppRegistry::discover(&[hot_dir.path(), sys_dir.path()]);
        let browser = registry.get("browser").expect("browser app");
        assert_eq!(browser.binary_path, hot_bin);
        assert!(browser.is_external_worker);
    }

    #[test]
    fn has_newer_version_detects_in_place_and_hot_dir_pushes() {
        let hot_dir = TempDir::new("watch-hot");
        let sys_dir = TempDir::new("watch-sys");

        write_binary(sys_dir.path(), "pulih-app-install", true, 1_700_000_100);
        let mut registry = AppRegistry::discover(&[hot_dir.path(), sys_dir.path()]);

        assert!(!registry.has_newer_version("install"));
        assert!(!registry.has_newer_version("settings"));

        // Case 1: ./yv install pulih-app-install pushes newer binary into /tmp/pulih-apps.
        let hot_install = write_binary(hot_dir.path(), "pulih-app-install", true, 1_700_000_250);
        assert!(registry.has_newer_version("install"));

        let refreshed = registry.refresh_app("install").expect("refreshed install");
        assert_eq!(refreshed.binary_path, hot_install);
        assert_eq!(refreshed.version_mtime, 1_700_000_250 * 1_000_000_000);
        assert!(!registry.has_newer_version("install"));

        // Case 2: Subsequent in-place update of the same hot binary.
        let file = File::options()
            .write(true)
            .open(&hot_install)
            .expect("reopen hot binary");
        let newer_ts: SystemTime = UNIX_EPOCH + Duration::from_secs(1_700_000_300);
        file.set_modified(newer_ts).expect("bump mtime");
        assert!(registry.has_newer_version("install"));

        // Case 3: Built-in app receives its first external hot-pushed worker binary.
        write_binary(hot_dir.path(), "pulih-app-settings", true, 1_700_000_400);
        assert!(registry.has_newer_version("settings"));
    }

    #[test]
    fn discover_registers_custom_external_apps() {
        let hot_dir = TempDir::new("custom");
        let custom_path = write_binary(
            hot_dir.path(),
            "pulih-app-partition-info",
            true,
            1_700_000_700,
        );

        let registry = AppRegistry::discover(&[hot_dir.path()]);
        assert_eq!(registry.len(), 9);
        let custom = registry.get("partition-info").expect("custom app");
        assert_eq!(custom.title, "Partition Info");
        assert_eq!(custom.binary_path, custom_path);
        assert!(custom.is_external_worker);
        assert_eq!(registry.external_workers().len(), 1);
    }
}
