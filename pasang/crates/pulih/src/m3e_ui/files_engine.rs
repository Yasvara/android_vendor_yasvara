// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Dual-Pane Recovery File Manager Engine for Pulih (`m3e_ui`).
//!
//! Zero external crates (`std` only).
//! - On Android (`target_os = "android"`), operates directly on the real device
//!   filesystem rooted at `/` (defaulting left pane to `/sdcard` or `/`, right
//!   pane to `/data` or `/tmp`) with real `std::fs::Metadata` timestamps, sizes,
//!   permissions, ownership, streaming SHA-256, and anti-brick delete guards.
//! - On non-Android hosts, operates on a sandboxed Recovery VFS
//!   (`/tmp/pulih_files_vfs`) pre-seeded with a realistic Poco F7 (`onyx`) tree
//!   for host testing.

use std::fmt::Write as _;
use std::fs;
use std::io::Read;
#[cfg(target_os = "android")]
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

/// +07:00 Western Indonesian Time (WIB) offset in seconds.
const WIB_OFFSET_SECS: i64 = 7 * 3600;

/// Critical system paths protected against accidental deletion, move, or chmod.
pub const PROTECTED_PATHS: &[&str] = &[
    "/",
    "/sdcard",
    "/data",
    "/system",
    "/vendor",
    "/tmp",
    "/proc",
    "/sys",
    "/dev",
    "/metadata",
    "/product",
    "/system_ext",
    "/odm",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FmSort {
    Name,
    Size,
    Date,
}

impl FmSort {
    pub fn next(self) -> Self {
        match self {
            Self::Name => Self::Size,
            Self::Size => Self::Date,
            Self::Date => Self::Name,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "NAME",
            Self::Size => "SIZE",
            Self::Date => "DATE",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FmKind {
    Dir,
    Zip,
    Img,
    Apk,
    Text,
    Bin,
}

#[derive(Clone, Debug)]
pub struct FmEntry {
    pub name: String,
    pub path: PathBuf,
    pub kind: FmKind,
    pub size: u64,
    pub mode: u32,
    pub is_hidden: bool,
    pub modified_unix: u64,
    pub modified_short: String,
    pub modified_full: String,
    pub rwx_str: String,
    pub owner_str: String,
}

impl FmEntry {
    pub fn is_dir(&self) -> bool {
        matches!(self.kind, FmKind::Dir)
    }

    pub fn is_flashable(&self) -> bool {
        matches!(self.kind, FmKind::Zip | FmKind::Img)
    }

    pub fn badge(&self) -> &'static str {
        match self.kind {
            FmKind::Dir => "DIR",
            FmKind::Zip => "ZIP",
            FmKind::Img => "IMG",
            FmKind::Apk => "APK",
            FmKind::Text => "TXT",
            FmKind::Bin => "BIN",
        }
    }

    pub fn mode_octal(&self) -> String {
        format!("{:04o}", self.mode & 0o7777)
    }

    pub fn size_human(&self) -> String {
        if self.is_dir() {
            return "DIR".to_string();
        }
        PulihFileManager::format_bytes(self.size)
    }
}

#[derive(Clone, Debug)]
pub struct PaneState {
    pub virt_path: String,
    pub entries: Vec<FmEntry>,
    pub selected: usize,
    pub scroll: usize,
}

#[derive(Clone, Debug)]
pub enum FmOverlay {
    None,
    ActionSheet,
    ChmodSheet {
        target: PathBuf,
        name: String,
        mode_bits: u32,
    },
    TextViewer {
        title: String,
        lines: Vec<String>,
        scroll: usize,
    },
    HashSheet {
        title: String,
        size_str: String,
        mode_str: String,
        sha256: String,
    },
}

#[derive(Clone, Debug)]
pub struct PulihFileManager {
    pub root: PathBuf,
    pub panes: [PaneState; 2],
    pub active_pane: usize,
    pub dual_pane: bool,
    pub multi_select: bool,
    pub selected_paths: Vec<String>,
    pub sort: FmSort,
    pub show_hidden: bool,
    pub overlay: FmOverlay,
    pub status_msg: String,
    mkdir_counter: u32,
}

impl Default for PulihFileManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PulihFileManager {
    #[cfg(target_os = "android")]
    pub fn new() -> Self {
        let root = PathBuf::from("/");
        let left_path = if Path::new("/sdcard").is_dir() || Path::new("/data/media/0").is_dir() {
            "/sdcard".to_string()
        } else {
            "/".to_string()
        };
        let right_path = if Path::new("/data").is_dir() {
            "/data".to_string()
        } else if Path::new("/tmp").is_dir() {
            "/tmp".to_string()
        } else {
            "/".to_string()
        };
        let mut fm = Self {
            root,
            panes: [
                PaneState {
                    virt_path: left_path,
                    entries: Vec::new(),
                    selected: 0,
                    scroll: 0,
                },
                PaneState {
                    virt_path: right_path,
                    entries: Vec::new(),
                    selected: 0,
                    scroll: 0,
                },
            ],
            active_pane: 0,
            dual_pane: true,
            multi_select: false,
            selected_paths: Vec::new(),
            sort: FmSort::Name,
            show_hidden: true,
            overlay: FmOverlay::None,
            status_msg: "Pulih Files Ready | Tap item to inspect or open".to_string(),
            mkdir_counter: 1,
        };
        fm.refresh_all();
        fm
    }

    #[cfg(not(target_os = "android"))]
    pub fn new() -> Self {
        let root = PathBuf::from("/tmp/pulih_files_vfs");
        let _ = seed_vfs(&root);
        let mut fm = Self {
            root,
            panes: [
                PaneState {
                    virt_path: "/sdcard/Download".to_string(),
                    entries: Vec::new(),
                    selected: 0,
                    scroll: 0,
                },
                PaneState {
                    virt_path: "/data/adb/modules".to_string(),
                    entries: Vec::new(),
                    selected: 0,
                    scroll: 0,
                },
            ],
            active_pane: 0,
            dual_pane: true,
            multi_select: false,
            selected_paths: Vec::new(),
            sort: FmSort::Name,
            show_hidden: true,
            overlay: FmOverlay::None,
            status_msg: "Pulih Files Ready | Tap item to inspect or open".to_string(),
            mkdir_counter: 1,
        };
        fm.refresh_all();
        fm
    }

    pub fn root_bookmarks() -> &'static [&'static str] {
        &["/sdcard", "/mnt/usbotg", "/data", "/system", "/vendor", "/tmp"]
    }

    pub fn active_pane(&self) -> &PaneState {
        &self.panes[self.active_pane.min(1)]
    }

    pub fn active_pane_mut(&mut self) -> &mut PaneState {
        let idx = self.active_pane.min(1);
        &mut self.panes[idx]
    }

    pub fn selected_entry(&self) -> Option<&FmEntry> {
        let pane = self.active_pane();
        pane.entries.get(pane.selected)
    }

    pub fn select_or_open_row(&mut self, pane_idx: usize, row_idx: usize) -> String {
        let pane_idx = pane_idx.min(1);
        let Some(entry) = self.panes[pane_idx].entries.get(row_idx).cloned() else {
            self.status_msg = "No item at row".to_string();
            return self.status_msg.clone();
        };

        let already_selected =
            self.active_pane == pane_idx && self.panes[pane_idx].selected == row_idx;
        self.active_pane = pane_idx;
        self.panes[pane_idx].selected = row_idx;

        if entry.is_dir() {
            let child_virt = join_virt(&self.panes[pane_idx].virt_path, &entry.name);
            self.navigate_to(pane_idx, &child_virt);
            return self.status_msg.clone();
        }

        if self.multi_select {
            let full_virt = join_virt(&self.panes[pane_idx].virt_path, &entry.name);
            self.toggle_select(&full_virt);
            return self.status_msg.clone();
        }

        if already_selected {
            match entry.kind {
                FmKind::Text => self.open_text_viewer(),
                _ => self.open_action_sheet(),
            }
        } else {
            self.status_msg = format!(
                "{} | {} | {} | {} | {}",
                entry.name,
                entry.size_human(),
                entry.rwx_str,
                entry.owner_str,
                entry.modified_short
            );
        }

        self.status_msg.clone()
    }

    pub fn navigate_up(&mut self, pane_idx: usize) {
        let pane_idx = pane_idx.min(1);
        self.active_pane = pane_idx;
        let cur = self.panes[pane_idx].virt_path.clone();
        if cur == "/" {
            self.status_msg = "Already at / root".to_string();
            return;
        }
        let parent = Path::new(&cur)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "/".to_string());
        let parent = if parent.is_empty() {
            "/".to_string()
        } else {
            parent
        };
        self.panes[pane_idx].virt_path = parent;
        self.panes[pane_idx].selected = 0;
        self.panes[pane_idx].scroll = 0;
        self.refresh_pane(pane_idx);
        self.status_msg = format!("Up -> {}", self.panes[pane_idx].virt_path);
    }

    pub fn navigate_to(&mut self, pane_idx: usize, virt: &str) {
        let pane_idx = pane_idx.min(1);
        let norm = normalize_vpath(virt);
        let host = self.resolve_host(&norm);
        if host.is_dir() {
            self.active_pane = pane_idx;
            self.panes[pane_idx].virt_path = norm;
            self.panes[pane_idx].selected = 0;
            self.panes[pane_idx].scroll = 0;
            self.refresh_pane(pane_idx);
            let side = if pane_idx == 0 { "L" } else { "R" };
            self.status_msg = format!("Pane {side} -> {}", self.panes[pane_idx].virt_path);
        } else {
            self.status_msg = format!("Directory not found: {norm}");
        }
    }

    pub fn toggle_dual_pane(&mut self) {
        self.dual_pane = !self.dual_pane;
        self.status_msg = if self.dual_pane {
            "Dual-pane mode enabled".to_string()
        } else {
            "Single-pane mode enabled".to_string()
        };
    }

    pub fn cycle_sort(&mut self) {
        self.sort = self.sort.next();
        self.refresh_all();
        self.status_msg = format!("Sort: {}", self.sort.label());
    }

    pub fn toggle_hidden(&mut self) {
        self.show_hidden = !self.show_hidden;
        self.refresh_all();
        self.status_msg = if self.show_hidden {
            "Hidden files: SHOWN".to_string()
        } else {
            "Hidden files: HIDDEN".to_string()
        };
    }

    pub fn scroll_pane(&mut self, pane_idx: usize, delta: isize) {
        let pane_idx = pane_idx.min(1);
        self.active_pane = pane_idx;
        let len = self.panes[pane_idx].entries.len();
        if len == 0 {
            self.panes[pane_idx].scroll = 0;
            return;
        }
        let max_scroll = len.saturating_sub(1) as isize;
        let cur = self.panes[pane_idx].scroll as isize;
        self.panes[pane_idx].scroll = (cur + delta).clamp(0, max_scroll) as usize;
    }

    pub fn copy_selected_to_other(&mut self) {
        let src_pane = self.active_pane.min(1);
        let Some(entry) = self.panes[src_pane].entries.get(self.panes[src_pane].selected).cloned()
        else {
            self.status_msg = "No item selected to copy".to_string();
            return;
        };
        let dst_pane = 1 - src_pane;
        let dst_virt = self.panes[dst_pane].virt_path.clone();
        let dst_host = self.resolve_host(&dst_virt).join(&entry.name);
        if entry.path == dst_host {
            self.status_msg = "Same source & destination!".to_string();
            return;
        }
        match copy_recursive(&entry.path, &dst_host) {
            Ok(()) => {
                self.overlay = FmOverlay::None;
                self.refresh_all();
                self.status_msg = format!("Copied {} -> {dst_virt}", entry.name);
            }
            Err(e) => {
                self.status_msg = format!("Copy err: {e}");
            }
        }
    }

    pub fn move_selected_to_other(&mut self) {
        let src_pane = self.active_pane.min(1);
        let Some(entry) = self.panes[src_pane].entries.get(self.panes[src_pane].selected).cloned()
        else {
            self.status_msg = "No item selected to move".to_string();
            return;
        };
        let src_virt = join_virt(&self.panes[src_pane].virt_path, &entry.name);
        if is_protected(&src_virt) {
            self.status_msg = format!("ANTI-BRICK: {src_virt} is protected!");
            return;
        }
        let dst_pane = 1 - src_pane;
        let dst_virt = self.panes[dst_pane].virt_path.clone();
        let dst_host = self.resolve_host(&dst_virt).join(&entry.name);
        if entry.path == dst_host {
            self.status_msg = "Same source & destination!".to_string();
            return;
        }
        let res = fs::rename(&entry.path, &dst_host).or_else(|_| {
            copy_recursive(&entry.path, &dst_host)?;
            remove_recursive(&entry.path)
        });
        match res {
            Ok(()) => {
                self.overlay = FmOverlay::None;
                self.refresh_all();
                self.status_msg = format!("Moved {} -> {dst_virt}", entry.name);
            }
            Err(e) => {
                self.status_msg = format!("Move err: {e}");
            }
        }
    }

    pub fn mkdir_in_active(&mut self) {
        let p = self.active_pane.min(1);
        let cur_virt = self.panes[p].virt_path.clone();
        let parent_host = self.resolve_host(&cur_virt);

        let mut name = format!("new_folder_{}", self.mkdir_counter);
        while parent_host.join(&name).exists() {
            self.mkdir_counter += 1;
            name = format!("new_folder_{}", self.mkdir_counter);
        }
        self.mkdir_counter += 1;

        let host = parent_host.join(&name);
        match fs::create_dir_all(&host) {
            Ok(()) => {
                let _ = fs::set_permissions(&host, fs::Permissions::from_mode(0o755));
                self.refresh_all();
                let created_virt = join_virt(&cur_virt, &name);
                self.status_msg = format!("Created {created_virt}");
            }
            Err(e) => {
                self.status_msg = format!("Mkdir err: {e}");
            }
        }
    }

    pub fn delete_selected(&mut self) {
        if !self.selected_paths.is_empty() {
            let targets = self.selected_paths.clone();
            let mut deleted = 0usize;
            let mut skipped_protected = 0usize;
            let mut failed = 0usize;
            for virt in &targets {
                let norm = normalize_vpath(virt);
                if is_protected(&norm) {
                    skipped_protected += 1;
                    continue;
                }
                let host = self.resolve_host(&norm);
                match remove_recursive(&host) {
                    Ok(()) => deleted += 1,
                    Err(_) => failed += 1,
                }
            }
            self.clear_selection();
            self.overlay = FmOverlay::None;
            self.refresh_all();
            self.status_msg = if skipped_protected > 0 {
                format!(
                    "Deleted {deleted}, blocked {skipped_protected} protected, {failed} err"
                )
            } else if failed > 0 {
                format!("Deleted {deleted} item(s), {failed} failed")
            } else {
                format!("Deleted {deleted} selected item(s)")
            };
            return;
        }
        let p = self.active_pane.min(1);
        let Some(entry) = self.panes[p].entries.get(self.panes[p].selected).cloned() else {
            self.status_msg = "No item selected to delete".to_string();
            return;
        };
        let virt = join_virt(&self.panes[p].virt_path, &entry.name);
        if is_protected(&virt) {
            self.status_msg = format!("ANTI-BRICK: {virt} is protected!");
            return;
        }
        match remove_recursive(&entry.path) {
            Ok(()) => {
                self.overlay = FmOverlay::None;
                self.refresh_all();
                self.status_msg = format!("Deleted {}", entry.name);
            }
            Err(e) => {
                self.status_msg = format!("Delete err: {e}");
            }
        }
    }

    pub fn entry_virt_path(&self, pane_idx: usize, row_idx: usize) -> Option<String> {
        let pane = &self.panes[pane_idx.min(1)];
        let entry = pane.entries.get(row_idx)?;
        Some(join_virt(&pane.virt_path, &entry.name))
    }

    pub fn toggle_multi_select(&mut self) {
        self.multi_select = !self.multi_select;
        if !self.multi_select {
            self.selected_paths.clear();
            self.status_msg = "Multi-select OFF".to_string();
        } else {
            self.status_msg = "Multi-select ON | Tap rows or checkboxes".to_string();
        }
    }

    pub fn toggle_select(&mut self, full_path: &str) {
        let norm = normalize_vpath(full_path);
        match self.selected_paths.binary_search(&norm) {
            Ok(idx) => {
                self.selected_paths.remove(idx);
            }
            Err(idx) => {
                self.selected_paths.insert(idx, norm);
                self.multi_select = true;
            }
        }
        self.status_msg = format!("{} selected", self.selected_paths.len());
    }

    pub fn is_selected(&self, full_path: &str) -> bool {
        let norm = normalize_vpath(full_path);
        self.selected_paths.binary_search(&norm).is_ok()
    }

    pub fn select_all_active_pane(&mut self) {
        let idx = self.active_pane.min(1);
        let base = self.panes[idx].virt_path.clone();
        let names: Vec<String> = self.panes[idx].entries.iter().map(|e| e.name.clone()).collect();
        for name in names {
            let norm = normalize_vpath(&join_virt(&base, &name));
            if let Err(pos) = self.selected_paths.binary_search(&norm) {
                self.selected_paths.insert(pos, norm);
            }
        }
        if !self.selected_paths.is_empty() {
            self.multi_select = true;
        }
        self.status_msg = format!("Selected {} item(s)", self.selected_paths.len());
    }

    pub fn clear_selection(&mut self) {
        self.selected_paths.clear();
        self.status_msg = "Selection cleared".to_string();
    }

    pub fn selection_count(&self) -> usize {
        self.selected_paths.len()
    }

    pub fn copy_selected_to_other_pane(&mut self) {
        if self.selected_paths.is_empty() {
            self.copy_selected_to_other();
            return;
        }
        let src_pane = self.active_pane.min(1);
        let dst_pane = 1 - src_pane;
        let dst_virt = self.panes[dst_pane].virt_path.clone();
        let dst_dir = self.resolve_host(&dst_virt);
        let targets = self.selected_paths.clone();
        let mut copied = 0usize;
        let mut failed = 0usize;
        for virt in &targets {
            let norm = normalize_vpath(virt);
            let src_host = self.resolve_host(&norm);
            let Some(fname) = src_host.file_name() else {
                failed += 1;
                continue;
            };
            let dst_host = dst_dir.join(fname);
            if src_host == dst_host {
                continue;
            }
            match copy_recursive(&src_host, &dst_host) {
                Ok(()) => copied += 1,
                Err(_) => failed += 1,
            }
        }
        self.clear_selection();
        self.overlay = FmOverlay::None;
        self.refresh_all();
        self.status_msg = if failed > 0 {
            format!("Copied {copied} -> {dst_virt} ({failed} err)")
        } else {
            format!("Copied {copied} item(s) -> {dst_virt}")
        };
    }

    pub fn move_selected_to_other_pane(&mut self) {
        if self.selected_paths.is_empty() {
            self.move_selected_to_other();
            return;
        }
        let src_pane = self.active_pane.min(1);
        let dst_pane = 1 - src_pane;
        let dst_virt = self.panes[dst_pane].virt_path.clone();
        let dst_dir = self.resolve_host(&dst_virt);
        let targets = self.selected_paths.clone();
        let mut moved = 0usize;
        let mut blocked = 0usize;
        let mut failed = 0usize;
        for virt in &targets {
            let norm = normalize_vpath(virt);
            if is_protected(&norm) {
                blocked += 1;
                continue;
            }
            let src_host = self.resolve_host(&norm);
            let Some(fname) = src_host.file_name() else {
                failed += 1;
                continue;
            };
            let dst_host = dst_dir.join(fname);
            if src_host == dst_host {
                continue;
            }
            let res = fs::rename(&src_host, &dst_host).or_else(|_| {
                copy_recursive(&src_host, &dst_host)?;
                remove_recursive(&src_host)
            });
            match res {
                Ok(()) => moved += 1,
                Err(_) => failed += 1,
            }
        }
        self.clear_selection();
        self.overlay = FmOverlay::None;
        self.refresh_all();
        self.status_msg = if blocked > 0 {
            format!("Moved {moved} -> {dst_virt} ({blocked} protected, {failed} err)")
        } else if failed > 0 {
            format!("Moved {moved} -> {dst_virt} ({failed} err)")
        } else {
            format!("Moved {moved} item(s) -> {dst_virt}")
        };
    }

    pub fn selected_zips(&self) -> Vec<String> {
        self.selected_paths
            .iter()
            .filter(|p| {
                let lower = p.to_ascii_lowercase();
                lower.ends_with(".zip") || lower.ends_with(".img")
            })
            .cloned()
            .collect()
    }

    pub fn open_action_sheet(&mut self) {
        if let Some(entry) = self.selected_entry().cloned() {
            self.overlay = FmOverlay::ActionSheet;
            self.status_msg = format!("Actions: {} ({})", entry.name, entry.mode_octal());
        } else {
            self.status_msg = "No item selected".to_string();
        }
    }

    pub fn open_chmod_sheet(&mut self) {
        if let Some(entry) = self.selected_entry().cloned() {
            let bits = entry.mode & 0o777;
            self.overlay = FmOverlay::ChmodSheet {
                target: entry.path.clone(),
                name: entry.name.clone(),
                mode_bits: bits,
            };
            self.status_msg = format!("Chmod {} ({:04o})", entry.name, bits);
        } else {
            self.status_msg = "No item selected for chmod".to_string();
        }
    }

    pub fn toggle_chmod_bit(&mut self, bit: u32) {
        if let FmOverlay::ChmodSheet {
            name, mode_bits, ..
        } = &mut self.overlay
        {
            *mode_bits ^= bit & 0o777;
            let updated = *mode_bits;
            let title = name.clone();
            self.status_msg = format!("Chmod {title} -> {:04o}", updated);
        }
    }

    pub fn apply_chmod(&mut self) {
        let (target, name, mode_bits) = match &self.overlay {
            FmOverlay::ChmodSheet {
                target,
                name,
                mode_bits,
            } => (target.clone(), name.clone(), *mode_bits & 0o777),
            _ => return,
        };
        let virt = self.host_to_virt(&target);
        if is_protected(&virt) {
            self.status_msg = format!("ANTI-BRICK: chmod {virt} blocked!");
            return;
        }
        match fs::set_permissions(&target, fs::Permissions::from_mode(mode_bits)) {
            Ok(()) => {
                self.overlay = FmOverlay::None;
                self.refresh_all();
                self.status_msg = format!("chmod {:04o} OK on {name}", mode_bits);
            }
            Err(e) => {
                self.status_msg = format!("chmod err: {e}");
            }
        }
    }

    pub fn open_text_viewer(&mut self) {
        let Some(entry) = self.selected_entry().cloned() else {
            self.status_msg = "No item selected to view".to_string();
            return;
        };
        if entry.is_dir() {
            self.status_msg = format!("{} is a directory", entry.name);
            return;
        }
        let mut buf = vec![0u8; 16384];
        let text = match fs::File::open(&entry.path).and_then(|mut f| f.read(&mut buf)) {
            Ok(n) => String::from_utf8_lossy(&buf[..n]).to_string(),
            Err(e) => format!("Error reading {}: {e}", entry.name),
        };
        let mut lines = Vec::new();
        for raw in text.lines() {
            if raw.is_empty() {
                lines.push(String::new());
            } else {
                for chunk in raw.as_bytes().chunks(42) {
                    lines.push(String::from_utf8_lossy(chunk).to_string());
                }
            }
        }
        if lines.is_empty() {
            lines.push("(empty file)".to_string());
        }
        self.overlay = FmOverlay::TextViewer {
            title: entry.name.clone(),
            lines,
            scroll: 0,
        };
        self.status_msg = format!("Viewing {}", entry.name);
    }

    pub fn scroll_text_viewer(&mut self, delta: isize) {
        if let FmOverlay::TextViewer { lines, scroll, .. } = &mut self.overlay {
            if lines.is_empty() {
                *scroll = 0;
                return;
            }
            let max_scroll = lines.len().saturating_sub(1) as isize;
            let cur = *scroll as isize;
            *scroll = (cur + delta).clamp(0, max_scroll) as usize;
        }
    }

    pub fn open_hash_sheet(&mut self) {
        let Some(entry) = self.selected_entry().cloned() else {
            self.status_msg = "No item selected to hash".to_string();
            return;
        };
        if entry.is_dir() {
            self.status_msg = format!("Cannot hash directory {}", entry.name);
            return;
        }
        let hash = Self::sha256_file(&entry.path).unwrap_or_else(|e| format!("ERR: {e}"));
        self.overlay = FmOverlay::HashSheet {
            title: entry.name.clone(),
            size_str: entry.size_human(),
            mode_str: format!("{} ({})", entry.mode_octal(), entry.rwx_str),
            sha256: hash,
        };
        self.status_msg = format!("SHA-256 computed for {}", entry.name);
    }

    pub fn close_overlay(&mut self) {
        self.overlay = FmOverlay::None;
    }

    pub fn pane_summary(&self, pane_idx: usize) -> String {
        let pane = &self.panes[pane_idx.min(1)];
        let count = pane.entries.len();
        let total_bytes: u64 = pane
            .entries
            .iter()
            .filter(|e| !e.is_dir())
            .map(|e| e.size)
            .sum();
        let noun = if count == 1 { "ITEM" } else { "ITEMS" };
        format!("{count} {noun} | {}", Self::format_bytes(total_bytes))
    }

    pub fn format_bytes(b: u64) -> String {
        if b >= 1024 * 1024 * 1024 {
            format!("{:.1}G", b as f64 / (1024.0 * 1024.0 * 1024.0))
        } else if b >= 1024 * 1024 {
            format!("{:.1}M", b as f64 / (1024.0 * 1024.0))
        } else if b >= 1024 {
            format!("{:.1}K", b as f64 / 1024.0)
        } else {
            format!("{b}B")
        }
    }

    /// Pure-Rust streaming FIPS 180-4 SHA-256 over a file (zero external crates).
    pub fn sha256_file(path: &Path) -> std::io::Result<String> {
        let mut file = fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(hex, "{b:02x}");
        }
        Ok(hex)
    }

    fn resolve_host(&self, vpath: &str) -> PathBuf {
        #[cfg(target_os = "android")]
        if vpath == "/sdcard" || vpath.starts_with("/sdcard/") {
            let media0 = Path::new("/data/media/0");
            let sdcard_empty = fs::read_dir("/sdcard")
                .ok()
                .and_then(|mut rd| rd.next())
                .is_none();
            let media0_non_empty = media0.is_dir()
                && fs::read_dir(media0)
                    .ok()
                    .and_then(|mut rd| rd.next())
                    .is_some();
            if sdcard_empty && media0_non_empty {
                let mut rel = PathBuf::new();
                let suffix = vpath.strip_prefix("/sdcard").unwrap_or("");
                for comp in Path::new(suffix).components() {
                    if let Component::Normal(seg) = comp {
                        rel.push(seg);
                    }
                }
                return media0.join(rel);
            }
        }
        let mut rel = PathBuf::new();
        for comp in Path::new(vpath).components() {
            if let Component::Normal(seg) = comp {
                rel.push(seg);
            }
        }
        self.root.join(rel)
    }

    fn host_to_virt(&self, host: &Path) -> String {
        match host.strip_prefix(&self.root) {
            Ok(rel) => {
                let s = rel.to_string_lossy();
                if s.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{s}")
                }
            }
            Err(_) => "/".to_string(),
        }
    }

    pub fn refresh_all(&mut self) {
        self.refresh_pane(0);
        self.refresh_pane(1);
    }

    fn refresh_pane(&mut self, idx: usize) {
        let virt_dir = self.panes[idx].virt_path.clone();
        let host_dir = self.resolve_host(&virt_dir);
        let mut entries = Vec::new();

        if let Ok(rd) = fs::read_dir(&host_dir) {
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().to_string();
                let is_hidden = name.starts_with('.');
                if !self.show_hidden && is_hidden {
                    continue;
                }
                let meta = match item.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                let is_dir = meta.is_dir();
                let mode = meta.permissions().mode() & 0o7777;
                let kind = classify_entry(&name, is_dir);
                let modified_unix = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let (modified_short, modified_full) = format_unix_wib(modified_unix);
                let rwx_str = format_rwx(is_dir, mode);
                #[cfg(target_os = "android")]
                let owner_str = format_owner_ids(meta.uid(), meta.gid());
                #[cfg(not(target_os = "android"))]
                let owner_str = {
                    let entry_virt = join_virt(&virt_dir, &name);
                    owner_for_vpath(&entry_virt).to_string()
                };

                entries.push(FmEntry {
                    name,
                    path: item.path(),
                    kind,
                    size: meta.len(),
                    mode,
                    is_hidden,
                    modified_unix,
                    modified_short,
                    modified_full,
                    rwx_str,
                    owner_str,
                });
            }
        }

        // Directories always first, then active sort order.
        entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| match self.sort {
                    FmSort::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                    FmSort::Size => b
                        .size
                        .cmp(&a.size)
                        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
                    FmSort::Date => b
                        .modified_unix
                        .cmp(&a.modified_unix)
                        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
                })
        });

        let pane = &mut self.panes[idx];
        pane.entries = entries;
        if pane.entries.is_empty() {
            pane.selected = 0;
            pane.scroll = 0;
        } else {
            if pane.selected >= pane.entries.len() {
                pane.selected = pane.entries.len() - 1;
            }
            if pane.scroll >= pane.entries.len() {
                pane.scroll = 0;
            }
        }
    }
}

/// Howard Hinnant's `civil_from_days` algorithm: converts days since 1970-01-01
/// to proleptic Gregorian `(year, month, day)`.
pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

/// Converts a Unix timestamp (seconds since 1970-01-01 UTC) into
/// `(YYYY, MM, DD, HH, MM)` in +07:00 WIB.
pub fn unix_to_wib_datetime(unix_secs: u64) -> (i32, u32, u32, u32, u32) {
    let local = unix_secs as i64 + WIB_OFFSET_SECS;
    let days = local.div_euclid(86_400);
    let rem = local.rem_euclid(86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let (year, month, day) = civil_from_days(days);
    (year, month, day, hour, minute)
}

/// Formats a Unix timestamp as `(short, full)` in +07:00 WIB:
/// - `short`: `"MM-DD HH:MM"`
/// - `full`:  `"YYYY-MM-DD HH:MM"`
pub fn format_unix_wib(unix_secs: u64) -> (String, String) {
    let (y, m, d, hh, mm) = unix_to_wib_datetime(unix_secs);
    let short = format!("{m:02}-{d:02} {hh:02}:{mm:02}");
    let full = format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}");
    (short, full)
}

/// Formats a 10-character Unix permission string such as `"drwxr-xr-x"` or `"-rw-r--r--"`.
pub fn format_rwx(is_dir: bool, mode: u32) -> String {
    let m = mode & 0o777;
    let mut out = String::with_capacity(10);
    out.push(if is_dir { 'd' } else { '-' });
    const BITS: [(u32, char); 9] = [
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
    for (bit, ch) in BITS {
        out.push(if m & bit != 0 { ch } else { '-' });
    }
    out
}

#[cfg(target_os = "android")]
fn format_android_id(id: u32) -> String {
    match id {
        0 => "root".to_string(),
        1000 => "system".to_string(),
        1023 => "media_rw".to_string(),
        2000 => "shell".to_string(),
        other => other.to_string(),
    }
}

#[cfg(target_os = "android")]
fn format_owner_ids(uid: u32, gid: u32) -> String {
    format!("{}:{}", format_android_id(uid), format_android_id(gid))
}

#[cfg(not(target_os = "android"))]
fn owner_for_vpath(vpath: &str) -> &'static str {
    let norm = normalize_vpath(vpath);
    if norm == "/sdcard" || norm.starts_with("/sdcard/") {
        "media:rw"
    } else {
        "root:root"
    }
}

fn is_protected(vpath: &str) -> bool {
    let norm = normalize_vpath(vpath);
    PROTECTED_PATHS.iter().any(|p| *p == norm)
}

fn normalize_vpath(p: &str) -> String {
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn join_virt(base: &str, name: &str) -> String {
    let norm = normalize_vpath(base);
    if norm == "/" {
        format!("/{name}")
    } else {
        format!("{norm}/{name}")
    }
}

fn classify_entry(name: &str, is_dir: bool) -> FmKind {
    if is_dir {
        return FmKind::Dir;
    }
    let lower = name.to_lowercase();
    if lower.ends_with(".zip") {
        FmKind::Zip
    } else if lower.ends_with(".img") {
        FmKind::Img
    } else if lower.ends_with(".apk") {
        FmKind::Apk
    } else if lower.ends_with(".prop")
        || lower.ends_with(".log")
        || lower.ends_with(".txt")
        || lower.ends_with(".sh")
        || lower.ends_with(".rc")
        || lower.ends_with(".conf")
        || lower.ends_with(".json")
        || lower.ends_with(".xml")
        || lower.ends_with(".cfg")
        || lower.ends_with(".md")
        || lower.ends_with(".fstab")
        || lower == "hosts"
        || lower == ".nomedia"
    {
        FmKind::Text
    } else {
        FmKind::Bin
    }
}

fn copy_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    if src.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        fs::copy(src, dst)?;
    }
    Ok(())
}

fn remove_recursive(p: &Path) -> std::io::Result<()> {
    if p.is_dir() {
        fs::remove_dir_all(p)
    } else {
        fs::remove_file(p)
    }
}

#[cfg(not(target_os = "android"))]
fn make_blob(header: &[u8], total_len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(total_len.max(header.len()));
    buf.extend_from_slice(header);
    let mut seed: u32 = 0x5941_5356;
    while buf.len() < total_len {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        buf.push((seed >> 24) as u8);
    }
    buf
}

#[cfg(not(target_os = "android"))]
fn seed_vfs(root: &Path) -> std::io::Result<()> {
    let sentinel = root.join(".pulih_vfs_seeded");
    if sentinel.exists() {
        return Ok(());
    }

    let dirs = [
        "sdcard/Download/OTA",
        "sdcard/Documents/Logs",
        "sdcard/Backup",
        "sdcard/DCIM",
        "data/adb/modules/yasvara_props",
        "data/adb/modules/f2fs_padat",
        "data/adb/modules/onyx_camera_hal",
        "data/adb/modules/audio_spatial",
        "data/adb/modules/framefx_120hz",
        "system/bin",
        "system/etc/init",
        "system/etc/permissions",
        "vendor/bin",
        "vendor/etc/vintf",
        "vendor/firmware",
        "tmp/pulih_cache",
    ];
    for d in dirs {
        let p = root.join(d);
        fs::create_dir_all(&p)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755))?;
    }

    let write_f = |rel: &str, data: &[u8], mode: u32| -> std::io::Result<()> {
        let p = root.join(rel);
        fs::write(&p, data)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(mode))?;
        Ok(())
    };

    // /sdcard/Download (7 entries: 1 dir + 6 varied files)
    write_f(
        "sdcard/Download/YASVARA-16.0-ONYX.zip",
        &make_blob(b"PK\x03\x04YASVARA-16.0-ONYX-OTA-PAYLOAD-ZSTD-RSA4096", 2_457_600),
        0o644,
    )?;
    write_f(
        "sdcard/Download/KernelSU-Next-onyx-6.6.zip",
        &make_blob(b"PK\x03\x04KERNELSU-NEXT-GKI-6.6-SM8735-ONYX", 393_216),
        0o644,
    )?;
    write_f(
        "sdcard/Download/boot_onyx_6.6_a.img",
        &make_blob(b"ANDROID!BOOTIMG-SM8735-ONYX-6.6-LZ4", 1_048_576),
        0o600,
    )?;
    write_f(
        "sdcard/Download/Magisk-28.1.apk",
        &make_blob(b"PK\x03\x04MAGISK-28.1-RECOVERY-INSTALLER", 184_320),
        0o644,
    )?;
    write_f(
        "sdcard/Download/recovery.log",
        b"[00.01] Pulih Recovery v1.2 (onyx / SM8735)\n[00.04] DRM 120Hz OLED panel ready (1280x2772)\n[00.09] F2FS /data decrypted with FBEv2 OK\n[00.12] AVB RSA-4096 vbmeta verified\n[00.18] M3E Pure-Rust dual-pane engine active\n",
        0o644,
    )?;
    write_f(
        "sdcard/Download/.download_state.json",
        b"{\"device\":\"onyx\",\"slot\":\"_a\",\"verified\":true}\n",
        0o640,
    )?;
    write_f(
        "sdcard/Download/OTA/yasvara_ota_manifest.json",
        b"{\"version\":\"16.0-Expressive\",\"device\":\"onyx\",\"sha256_verified\":true}\n",
        0o644,
    )?;

    // /sdcard/Documents (6 entries: 1 dir + 5 files)
    write_f(
        "sdcard/Documents/onyx_flash_notes.md",
        b"# Poco F7 (onyx) Recovery Notes\n\n- Slot A/B seamless OTA verified\n- Super partition dynamic RW supported\n- Padat F2FS compression active on /data\n",
        0o644,
    )?;
    write_f(
        "sdcard/Documents/partition_map.txt",
        b"boot_a        64M   ext/raw  slot_a\ninit_boot_a    8M   raw      ramdisk\nvendor_boot_a 96M   raw      dtb+ramdisk\nsuper          9G   dynamic  system+vendor+product\nuserdata     224G   f2fs     fbe_v2\n",
        0o644,
    )?;
    write_f(
        "sdcard/Documents/vbmeta_flags.conf",
        b"avb.verity=enforcing\navb.rollback_index=0\navb.key=yasvara_rsa4096\n",
        0o640,
    )?;
    write_f(
        "sdcard/Documents/backup_script.sh",
        b"#!/system/bin/sh\necho \"[pulih] backing up boot_a & dtbo_a...\"\ndd if=/dev/block/by-name/boot_a of=/sdcard/Backup/boot_a.img bs=4M\n",
        0o755,
    )?;
    write_f("sdcard/Documents/.nomedia", b"", 0o644)?;
    write_f(
        "sdcard/Documents/Logs/last_kmsg.log",
        b"[    0.000000] Linux version 6.6.56-yasvara-onyx (clang 19)\n[    1.421008] f2fs: mounted /data with compress_algorithm=zstd\n",
        0o644,
    )?;

    // /sdcard root files
    write_f("sdcard/.nomedia", b"", 0o644)?;
    write_f(
        "sdcard/Backup/2026-12-15_onyx_boot.img",
        &make_blob(b"ANDROID!BACKUP-BOOT-SLOT-A-ONYX", 524_288),
        0o600,
    )?;

    // /data/adb/modules (7 entries: 5 module dirs + 2 files)
    write_f(
        "data/adb/ksud",
        &make_blob(b"\x7fELF-KSUD-AARCH64-ONYX-BINARY", 98_304),
        0o755,
    )?;
    write_f(
        "data/adb/modules/modules_manifest.json",
        b"{\"active\":5,\"engine\":\"ksu-next\",\"device\":\"onyx\"}\n",
        0o644,
    )?;
    write_f("data/adb/modules/.boot_count", b"42\n", 0o600)?;
    write_f(
        "data/adb/modules/yasvara_props/module.prop",
        b"id=yasvara_props\nname=Yasvara Onyx Props\nversion=v16.0\nauthor=IRedDragonICY\ndescription=Poco F7 onyx tuning\n",
        0o644,
    )?;
    write_f(
        "data/adb/modules/yasvara_props/system.prop",
        b"persist.sys.yasvara.hz=120\nro.surface_flinger.use_content_detection_for_refresh_rate=true\n",
        0o644,
    )?;
    write_f(
        "data/adb/modules/f2fs_padat/module.prop",
        b"id=f2fs_padat\nname=Padat F2FS Compression\nversion=v2.4\nauthor=Yasvara\ndescription=ZSTD F2FS tuning for /data\n",
        0o644,
    )?;
    write_f(
        "data/adb/modules/onyx_camera_hal/module.prop",
        b"id=onyx_camera_hal\nname=Onyx Lazy Camera HAL\nversion=v1.3\nauthor=Yasvara\ndescription=FastRPC lazy camera provider\n",
        0o644,
    )?;
    write_f(
        "data/adb/modules/audio_spatial/module.prop",
        b"id=audio_spatial\nname=Nada Spatial Audio\nversion=v1.1\nauthor=Yasvara\n",
        0o644,
    )?;
    write_f(
        "data/adb/modules/framefx_120hz/module.prop",
        b"id=framefx_120hz\nname=FrameFX LTPO Scheduler\nversion=v3.0\nauthor=Yasvara\n",
        0o644,
    )?;

    // /system (6 entries: 2 dirs + 4 files)
    write_f(
        "system/build.prop",
        b"ro.product.device=onyx\nro.product.brand=POCO\nro.product.model=POCO F7\nro.yasvara.version=16.0-Expressive\nro.build.type=userdebug\nro.build.version.release=16\n",
        0o644,
    )?;
    write_f(
        "system/compatibility_matrix.xml",
        b"<compatibility-matrix version=\"9.0\" type=\"framework\">\n  <hal format=\"aidl\"><name>android.hardware.graphics.composer3</name></hal>\n</compatibility-matrix>\n",
        0o644,
    )?;
    write_f(
        "system/init.yasvara.rc",
        b"on early-init\n    write /proc/sys/vm/swappiness 60\non property:sys.boot_completed=1\n    start padat_daemon\n",
        0o644,
    )?;
    write_f(
        "system/manifest.json",
        b"{\"partition\":\"system\",\"fs\":\"erofs\",\"ro\":true}\n",
        0o644,
    )?;
    write_f(
        "system/bin/pulih",
        &make_blob(b"\x7fELF-PULIH-RECOVERY-AARCH64", 163_840),
        0o755,
    )?;

    // /system/etc (6 entries: 2 dirs + 4 files)
    write_f(
        "system/etc/hosts",
        b"127.0.0.1       localhost\n::1             ip6-localhost\n",
        0o644,
    )?;
    write_f(
        "system/etc/fstab.onyx",
        b"/dev/block/by-name/userdata /data f2fs noatime,nosuid,nodev,compress_algorithm=zstd wait,fileencryption=aes-256-xts\n/dev/block/by-name/metadata /metadata ext4 noatime,nosuid,nodev wait\n",
        0o640,
    )?;
    write_f(
        "system/etc/recovery.conf",
        b"ui.theme=m3e_expressive\nui.refresh_hz=120\nvfs.anti_brick=true\n",
        0o644,
    )?;
    write_f(
        "system/etc/selinux_policy.cfg",
        b"SELINUX=enforcing\nPOLICY_VERSION=33\n",
        0o600,
    )?;
    write_f(
        "system/etc/init/pulih.rc",
        b"service pulih /system/bin/pulih\n    class core\n    user root\n    group root\n",
        0o644,
    )?;
    write_f(
        "system/etc/permissions/yasvara.xml",
        b"<permissions>\n  <feature name=\"org.yasvara.pulih.recovery\" />\n</permissions>\n",
        0o644,
    )?;

    // /vendor (6 entries: 3 dirs + 3 files)
    write_f(
        "vendor/build.prop",
        b"ro.board.platform=sm8735\nro.vendor.qti.soc_name=SM8735\nro.hardware.vulkan.version=4198400\nro.vendor.display.panel=onyx_oled_120hz\n",
        0o644,
    )?;
    write_f(
        "vendor/default.prop",
        b"ro.vendor.camera.lazy_hal=1\npersist.vendor.audio.sco_hfp=enabled\n",
        0o644,
    )?;
    write_f(
        "vendor/ueventd.rc",
        b"/dev/kgsl-3d0             0666   root       root\n/dev/fastrpc-cdsp         0660   system     camera\n",
        0o644,
    )?;
    write_f(
        "vendor/bin/fastrpcd",
        &make_blob(b"\x7fELF-FASTRPCD-SM8735", 73_728),
        0o755,
    )?;
    write_f(
        "vendor/etc/vintf/manifest.xml",
        b"<manifest version=\"1.0\" type=\"device\">\n  <kernel target-level=\"202504\" />\n</manifest>\n",
        0o644,
    )?;
    write_f(
        "vendor/firmware/a810_zap.mdt",
        &make_blob(b"\x7fELF-ADRENO-ZAP-ONYX", 32_768),
        0o644,
    )?;

    // /tmp (6 entries: 1 dir + 5 files)
    write_f(
        "tmp/recovery.log",
        b"[pulih] live framebuffer 540x1200\n[pulih] slot_suffix=_a active\n[pulih] super partition rw ready\n[pulih] thermal sensor: 34.2 C\n",
        0o644,
    )?;
    write_f(
        "tmp/dmesg_tail.log",
        b"[  12.004] drm: onyx panel initialized at 120Hz\n[  12.118] ufshcd: UFS 4.0 gear 5 link active\n",
        0o644,
    )?;
    write_f(
        "tmp/sideload_stage.zip",
        &make_blob(b"PK\x03\x04PULIH-ADB-SIDELOAD-STAGE", 131_072),
        0o600,
    )?;
    write_f(
        "tmp/thermal_dump.txt",
        b"cpu-0-0: 36200\ngpu-0: 34800\nbattery: 31500\n",
        0o644,
    )?;
    write_f(
        "tmp/verify_ota.sh",
        b"#!/system/bin/sh\necho \"Verifying AVB RSA-4096 signature...\"\nexit 0\n",
        0o755,
    )?;
    write_f(
        "tmp/pulih_cache/index.bin",
        &make_blob(b"PULIHIDX", 4_096),
        0o640,
    )?;

    fs::write(&sentinel, b"v1\n")?;
    Ok(())
}

/// Streaming Pure-Rust FIPS 180-4 SHA-256 hasher (constant memory for multi-GB OTAs).
struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }

        let chunks = data.chunks_exact(64);
        let rem = chunks.remainder();
        for chunk in chunks {
            let mut block = [0u8; 64];
            block.copy_from_slice(chunk);
            self.compress(&block);
        }

        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }

        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, chunk: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];

        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        let add = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            self.h[i] = self.h[i].wrapping_add(add[i]);
        }
    }
}

#[cfg(test)]
fn sha256_bytes(msg: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(msg);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_timestamp_formatting_wib() {
        // 1970-01-01 00:00 UTC -> 1970-01-01 07:00 WIB
        let (short, full) = format_unix_wib(0);
        assert_eq!(short, "01-01 07:00");
        assert_eq!(full, "1970-01-01 07:00");

        // 2026-12-15 03:21:00 UTC -> 2026-12-15 10:21 WIB
        let ts_2026_12_15_1021_wib: u64 = 1_797_304_860;
        let (short2, full2) = format_unix_wib(ts_2026_12_15_1021_wib);
        assert_eq!(short2, "12-15 10:21");
        assert_eq!(full2, "2026-12-15 10:21");

        // Leap day check: 2024-02-29 16:59:00 UTC -> 2024-02-29 23:59 WIB
        let ts_leap_wib: u64 = 1_709_225_940;
        let (short3, full3) = format_unix_wib(ts_leap_wib);
        assert_eq!(short3, "02-29 23:59");
        assert_eq!(full3, "2024-02-29 23:59");
    }

    #[test]
    fn test_rwx_str_formatting() {
        assert_eq!(format_rwx(true, 0o755), "drwxr-xr-x");
        assert_eq!(format_rwx(false, 0o644), "-rw-r--r--");
        assert_eq!(format_rwx(false, 0o600), "-rw-------");
        assert_eq!(format_rwx(false, 0o777), "-rwxrwxrwx");
        assert_eq!(format_rwx(true, 0o700), "drwx------");
        assert_eq!(format_rwx(false, 0o000), "----------");
    }

    #[test]
    fn test_zero_legacy_brand_strings() {
        let src = include_str!("files_engine.rs");
        let forbidden_upper = String::from_utf8(vec![0x4d, 0x54]).unwrap();
        let forbidden_camel = String::from_utf8(vec![
            0x4d, 0x74, 0x46, 0x69, 0x6c, 0x65, 0x4d, 0x61, 0x6e, 0x61, 0x67, 0x65, 0x72,
        ])
        .unwrap();
        let forbidden_mgr = String::from_utf8(vec![
            0x4d, 0x54, 0x20, 0x4d, 0x61, 0x6e, 0x61, 0x67, 0x65, 0x72,
        ])
        .unwrap();
        assert!(
            !src.contains(&forbidden_upper),
            "found forbidden legacy uppercase token in files_engine.rs"
        );
        assert!(
            !src.contains(&forbidden_camel),
            "found forbidden legacy struct name in files_engine.rs"
        );
        assert!(
            !src.contains(&forbidden_mgr),
            "found forbidden legacy manager name in files_engine.rs"
        );
    }

    #[test]
    fn test_sha256_nist_vectors() {
        let empty_digest = sha256_bytes(b"");
        let hex: String = empty_digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let abc_digest = sha256_bytes(b"abc");
        let abc_hex: String = abc_digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            abc_hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn test_seeded_panes_and_operations() {
        let mut fm = PulihFileManager::new();
        assert_eq!(fm.root, PathBuf::from("/tmp/pulih_files_vfs"));
        assert!(fm.panes[0].entries.len() >= 5);
        assert!(fm.panes[1].entries.len() >= 5);
        assert_eq!(FmSort::Name.label(), "NAME");
        assert_eq!(FmSort::Name.next(), FmSort::Size);
        assert_eq!(FmSort::Size.label(), "SIZE");
        assert_eq!(FmSort::Size.next(), FmSort::Date);
        assert_eq!(FmSort::Date.label(), "DATE");
        assert_eq!(FmSort::Date.next(), FmSort::Name);
        assert_eq!(
            PulihFileManager::root_bookmarks(),
            &["/sdcard", "/mnt/usbotg", "/data", "/system", "/vendor", "/tmp"]
        );

        let summary = fm.pane_summary(0);
        assert!(summary.contains("ITEMS |"));

        // Verify owner mapping and anti-brick protection
        fm.navigate_to(0, "/sdcard/Download");
        assert!(fm.panes[0].entries.iter().all(|e| e.owner_str == "media:rw"));
        fm.navigate_to(1, "/system");
        assert!(fm.panes[1].entries.iter().all(|e| e.owner_str == "root:root"));
        assert!(is_protected("/system"));
        assert!(is_protected("/data"));
        assert!(is_protected("/sdcard"));
        assert!(is_protected("/"));
    }
}
