// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Developer OverlayFS inspector, VINTF/SELinux mismatch auditor, and safe upperdir cleaner
//! (`/mnt/scratch/overlay`).
//!
//! Used by:
//! - Optional post-OTA auto-clean (`OtaOptions::clean_overlay`, gated to dev/debug settings in Laras)
//! - On-demand "Clean OverlayFS Now" button in Laras Debug Options & `pasang overlay clean`
//! - Pre-boot / recovery VINTF duplicate manifest & stale SELinux audit (`pasang overlay check`)
//! - Targeted single-file overlay removal (`pasang overlay rm <partition>/<rel_path>`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::slot::json_escape;

pub const DEFAULT_OVERLAY_ROOT: &str = "/mnt/scratch/overlay";
pub const DEFAULT_PROC_MOUNTS: &str = "/proc/mounts";

/// Standard Android dynamic partitions checked by `pasang overlay check`.
pub const DEFAULT_AUDIT_PARTITIONS: &[(&str, &str)] = &[
    ("vendor", "/vendor"),
    ("odm", "/odm"),
    ("system", "/system"),
    ("system_ext", "/system_ext"),
    ("product", "/product"),
];

/// SELinux policy files in `upper` that commonly go stale after an OTA and break boot/domain rules
/// when masking updated files in `lower`.
pub const RISKY_SELINUX_PATHS: &[&str] = &[
    "etc/selinux/precompiled_sepolicy",
    "etc/selinux/vendor_sepolicy.cil",
    "etc/selinux/vendor_file_contexts",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionOverlayInfo {
    pub partition: String,
    pub mounted: bool,
    pub file_count: u64,
    pub total_bytes: u64,
    pub upper_path: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub struct OverlayStatus {
    pub overlay_active: bool,
    pub scratch_mounted: bool,
    pub total_files: u64,
    pub total_bytes: u64,
    pub partitions: Vec<PartitionOverlayInfo>,
}

impl OverlayStatus {
    pub fn to_json(&self) -> String {
        let mut s = String::from("{");
        s.push_str(&format!("\"overlay_active\":{},", self.overlay_active));
        s.push_str(&format!("\"scratch_mounted\":{},", self.scratch_mounted));
        s.push_str(&format!("\"total_files\":{},", self.total_files));
        s.push_str(&format!("\"total_bytes\":{},", self.total_bytes));
        s.push_str("\"partitions\":[");
        for (i, p) in self.partitions.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"partition\":\"{}\",\"mounted\":{},\"file_count\":{},\"total_bytes\":{}}}",
                json_escape(&p.partition),
                p.mounted,
                p.file_count,
                p.total_bytes
            ));
        }
        s.push_str("]}");
        s
    }
}

#[derive(Debug, Clone, Default)]
pub struct OverlayCleanReport {
    pub cleaned_partitions: Vec<String>,
    pub removed_entries: u64,
    pub freed_bytes: u64,
    pub errors: Vec<String>,
}

impl OverlayCleanReport {
    pub fn to_json(&self) -> String {
        let mut s = String::from("{");
        s.push_str(&format!("\"removed_entries\":{},", self.removed_entries));
        s.push_str(&format!("\"freed_bytes\":{},", self.freed_bytes));
        s.push_str("\"cleaned_partitions\":[");
        for (i, p) in self.cleaned_partitions.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{}\"", json_escape(p)));
        }
        s.push_str("],\"errors\":[");
        for (i, e) in self.errors.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{}\"", json_escape(e)));
        }
        s.push_str("]}");
        s
    }
}

fn count_dir_recursive(dir: &Path) -> (u64, u64) {
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut files = 0u64;
    let mut bytes = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_dir() {
            let (cf, cb) = count_dir_recursive(&p);
            files += cf;
            bytes += cb;
        } else {
            files += 1;
            bytes += meta.len();
        }
    }
    (files, bytes)
}

/// Inspect active overlayfs mounts from `proc_mounts_path` and count overlaid files under
/// `overlay_root/<part>/upper`.
pub fn inspect_overlays(proc_mounts_path: &Path, overlay_root: &Path) -> OverlayStatus {
    let mounts_txt = fs::read_to_string(proc_mounts_path).unwrap_or_default();
    let mut mounted_parts = Vec::new();
    let mut scratch_mounted = false;

    for line in mounts_txt.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let target = cols[1];
        let fstype = cols[2];
        if target == "/mnt/scratch" {
            scratch_mounted = true;
        }
        if fstype == "overlay" {
            let name = target.trim_start_matches('/');
            if !name.is_empty() && !name.contains('/') {
                mounted_parts.push(name.to_string());
            }
        }
    }

    let mut seen = Vec::new();
    let mut partitions = Vec::new();

    if let Ok(rd) = fs::read_dir(overlay_root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let part = entry.file_name().to_string_lossy().into_owned();
            let upper = p.join("upper");
            let (fc, tb) = if upper.is_dir() {
                count_dir_recursive(&upper)
            } else {
                (0, 0)
            };
            let mounted = mounted_parts.iter().any(|m| m == &part);
            seen.push(part.clone());
            partitions.push(PartitionOverlayInfo {
                partition: part,
                mounted,
                file_count: fc,
                total_bytes: tb,
                upper_path: upper,
            });
        }
    }

    for mp in mounted_parts {
        if !seen.iter().any(|s| s == &mp) {
            let upper = overlay_root.join(&mp).join("upper");
            partitions.push(PartitionOverlayInfo {
                partition: mp,
                mounted: true,
                file_count: 0,
                total_bytes: 0,
                upper_path: upper,
            });
        }
    }

    partitions.sort_by(|a, b| a.partition.cmp(&b.partition));
    let total_files = partitions.iter().map(|p| p.file_count).sum();
    let total_bytes = partitions.iter().map(|p| p.total_bytes).sum();
    let overlay_active = partitions.iter().any(|p| p.mounted || p.file_count > 0);

    OverlayStatus {
        overlay_active,
        scratch_mounted,
        total_files,
        total_bytes,
        partitions,
    }
}

fn clear_dir_contents(dir: &Path) -> Result<(u64, u64), String> {
    if !dir.is_dir() {
        return Ok((0, 0));
    }
    let mut removed = 0u64;
    let mut freed = 0u64;
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| format!("lstat {}: {e}", p.display()))?;
        if meta.file_type().is_dir() {
            let (cf, cb) = count_dir_recursive(&p);
            fs::remove_dir_all(&p).map_err(|e| format!("rmdir {}: {e}", p.display()))?;
            removed += cf.max(1);
            freed += cb;
        } else {
            let sz = meta.len();
            fs::remove_file(&p).map_err(|e| format!("unlink {}: {e}", p.display()))?;
            removed += 1;
            freed += sz;
        }
    }
    Ok((removed, freed))
}

/// Safely wipe all overlaid upperdir + workdir entries under `overlay_root` (either for
/// specific partition names or every partition directory present). Never removes the
/// `overlay_root` or `<part>/upper` directories themselves so active mounts stay consistent
/// until reboot into the new slot.
pub fn clean_overlays(
    overlay_root: &Path,
    only_partitions: Option<&[String]>,
) -> OverlayCleanReport {
    let mut report = OverlayCleanReport::default();
    let Ok(rd) = fs::read_dir(overlay_root) else {
        return report;
    };

    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let part = entry.file_name().to_string_lossy().into_owned();
        if let Some(filter) = only_partitions {
            if !filter.iter().any(|x| x == &part) {
                continue;
            }
        }
        let upper = p.join("upper");
        let work = p.join("work");
        let mut touched = false;
        match clear_dir_contents(&upper) {
            Ok((r, b)) => {
                if r > 0 {
                    touched = true;
                }
                report.removed_entries += r;
                report.freed_bytes += b;
            }
            Err(e) => report.errors.push(format!("{part}/upper: {e}")),
        }
        if work.is_dir() {
            if let Err(e) = clear_dir_contents(&work) {
                report.errors.push(format!("{part}/work: {e}"));
            }
        }
        if touched {
            report.cleaned_partitions.push(part);
        }
    }
    report.cleaned_partitions.sort();
    report
}

// ====================================================== VINTF & SELinux Overlay Audit

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VintfConflict {
    pub partition: String,
    pub hal_name: String,
    pub fqname: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelinuxOverrideWarning {
    pub partition: String,
    pub rel_path: String,
    pub upper_path: String,
    pub lower_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverlayAuditReport {
    pub checked_partitions: Vec<String>,
    pub vintf_conflicts: Vec<VintfConflict>,
    pub selinux_warnings: Vec<SelinuxOverrideWarning>,
}

impl OverlayAuditReport {
    pub fn has_vintf_conflicts(&self) -> bool {
        !self.vintf_conflicts.is_empty()
    }

    pub fn has_warnings(&self) -> bool {
        !self.selinux_warnings.is_empty()
    }

    pub fn is_clean(&self) -> bool {
        self.vintf_conflicts.is_empty() && self.selinux_warnings.is_empty()
    }

    pub fn to_json(&self) -> String {
        let mut s = String::from("{");
        s.push_str(&format!(
            "\"has_vintf_conflicts\":{},",
            self.has_vintf_conflicts()
        ));
        s.push_str(&format!(
            "\"conflict_count\":{},",
            self.vintf_conflicts.len()
        ));
        s.push_str(&format!(
            "\"selinux_warning_count\":{},",
            self.selinux_warnings.len()
        ));
        s.push_str("\"checked_partitions\":[");
        for (i, p) in self.checked_partitions.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{}\"", json_escape(p)));
        }
        s.push_str("],\"vintf_conflicts\":[");
        for (i, c) in self.vintf_conflicts.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"partition\":\"{}\",\"hal_name\":\"{}\",\"fqname\":\"{}\",\"files\":[",
                json_escape(&c.partition),
                json_escape(&c.hal_name),
                json_escape(&c.fqname),
            ));
            for (j, f) in c.files.iter().enumerate() {
                if j > 0 {
                    s.push(',');
                }
                s.push_str(&format!("\"{}\"", json_escape(f)));
            }
            s.push_str("]}");
        }
        s.push_str("],\"selinux_warnings\":[");
        for (i, w) in self.selinux_warnings.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"partition\":\"{}\",\"rel_path\":\"{}\",\"upper_path\":\"{}\",\"lower_path\":\"{}\",\"reason\":\"{}\"}}",
                json_escape(&w.partition),
                json_escape(&w.rel_path),
                json_escape(&w.upper_path),
                json_escape(&w.lower_path),
                json_escape(&w.reason),
            ));
        }
        s.push_str("]}");
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayRemoveReport {
    pub partition: String,
    pub rel_path: String,
    pub removed_path: PathBuf,
    pub freed_bytes: u64,
    pub pruned_dirs: u64,
}

impl OverlayRemoveReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"ok\":true,\"partition\":\"{}\",\"rel_path\":\"{}\",\"removed_path\":\"{}\",\"freed_bytes\":{},\"pruned_dirs\":{}}}",
            json_escape(&self.partition),
            json_escape(&self.rel_path),
            json_escape(&self.removed_path.to_string_lossy()),
            self.freed_bytes,
            self.pruned_dirs,
        )
    }
}

#[cfg(unix)]
fn is_overlay_whiteout(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    meta.file_type().is_char_device() && meta.rdev() == 0
}

#[cfg(not(unix))]
fn is_overlay_whiteout(_meta: &fs::Metadata) -> bool {
    false
}

fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn find_tag_start(s: &str, tag: &str) -> Option<usize> {
    let needle = format!("<{tag}");
    let mut offset = 0usize;
    while let Some(pos) = s[offset..].find(&needle) {
        let abs = offset + pos;
        let next = s.as_bytes().get(abs + needle.len()).copied();
        if matches!(next, Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r')) {
            return Some(abs);
        }
        offset = abs + needle.len();
    }
    None
}

fn extract_tag_text<'a>(s: &'a str, tag: &str) -> Option<(&'a str, &'a str)> {
    let start = find_tag_start(s, tag)?;
    let after_open = &s[start + 1 + tag.len()..];
    let gt = after_open.find('>')?;
    if gt > 0 && after_open.as_bytes()[gt - 1] == b'/' {
        return Some(("", &after_open[gt + 1..]));
    }
    let body_start = &after_open[gt + 1..];
    let close_needle = format!("</{tag}>");
    let close_pos = body_start.find(&close_needle)?;
    let inner = body_start[..close_pos].trim();
    let rest = &body_start[close_pos + close_needle.len()..];
    Some((inner, rest))
}

fn strip_tag_blocks(s: &str, tag: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let close_needle = format!("</{tag}>");
    let mut rest = s;
    while let Some(start) = find_tag_start(rest, tag) {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1 + tag.len()..];
        let Some(gt) = after.find('>') else {
            return out;
        };
        if gt > 0 && after.as_bytes()[gt - 1] == b'/' {
            rest = &after[gt + 1..];
            continue;
        }
        let body = &after[gt + 1..];
        if let Some(close) = body.find(&close_needle) {
            rest = &body[close + close_needle.len()..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Pure-Rust scanner extracting all `(hal_name, fqname)` declarations from a VINTF manifest XML.
pub fn parse_vintf_hal_fqnames(xml: &str) -> Vec<(String, String)> {
    let cleaned = strip_xml_comments(xml);
    let mut pairs = BTreeSet::new();
    let mut rest = cleaned.as_str();

    while let Some(start) = find_tag_start(rest, "hal") {
        let after_hal = &rest[start + 4..];
        let Some(gt) = after_hal.find('>') else {
            break;
        };
        if gt > 0 && after_hal.as_bytes()[gt - 1] == b'/' {
            rest = &after_hal[gt + 1..];
            continue;
        }
        let body_and_rest = &after_hal[gt + 1..];
        let Some(close_pos) = body_and_rest.find("</hal>") else {
            break;
        };
        let hal_body = &body_and_rest[..close_pos];
        rest = &body_and_rest[close_pos + 6..];

        // Exclude nested <interface><name>...</name></interface> when picking the HAL <name>.
        let without_iface = strip_tag_blocks(hal_body, "interface");
        let Some((hal_name, _)) = extract_tag_text(&without_iface, "name") else {
            continue;
        };
        if hal_name.is_empty() {
            continue;
        }

        let mut fq_rest = hal_body;
        while let Some((fqname, next)) = extract_tag_text(fq_rest, "fqname") {
            if !fqname.is_empty() {
                pairs.insert((hal_name.to_string(), fqname.to_string()));
            }
            fq_rest = next;
        }
    }

    pairs.into_iter().collect()
}

/// Detect duplicate VINTF `(hal_name, fqname)` declarations across active manifest fragments in
/// `lower_vintf_dir` and `upper_vintf_dir`, respecting OverlayFS semantics:
/// - Same filename in `upper` overrides `lower` (no self-conflict).
/// - A `0:0` character device whiteout in `upper` masks the corresponding `lower` file.
pub fn check_vintf_conflicts(
    lower_vintf_dir: &Path,
    upper_vintf_dir: &Path,
) -> Vec<VintfConflict> {
    let mut upper_entries: BTreeMap<String, Option<PathBuf>> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(upper_vintf_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let fname = entry.file_name().to_string_lossy().into_owned();
            if is_overlay_whiteout(&meta) {
                upper_entries.insert(fname, None);
            } else if !meta.file_type().is_dir() && fname.ends_with(".xml") {
                upper_entries.insert(fname, Some(p));
            }
        }
    }

    let mut active_files: Vec<PathBuf> = upper_entries.values().flatten().cloned().collect();

    if let Ok(rd) = fs::read_dir(lower_vintf_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname.ends_with(".xml") || upper_entries.contains_key(&fname) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.file_type().is_dir() {
                active_files.push(p);
            }
        }
    }

    active_files.sort();

    let mut decls: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for path in active_files {
        let Ok(xml) = fs::read_to_string(&path) else {
            continue;
        };
        let path_str = path.to_string_lossy().into_owned();
        for (hal_name, fqname) in parse_vintf_hal_fqnames(&xml) {
            decls
                .entry((hal_name, fqname))
                .or_default()
                .push(path_str.clone());
        }
    }

    let mut conflicts = Vec::new();
    for ((hal_name, fqname), mut files) in decls {
        files.sort();
        files.dedup();
        if files.len() >= 2 {
            conflicts.push(VintfConflict {
                partition: String::new(),
                hal_name,
                fqname,
                files,
            });
        }
    }
    conflicts
}

/// Default `(partition, lower_root)` pairs for `audit_overlay_mismatches`.
pub fn default_lower_roots() -> Vec<(&'static str, &'static Path)> {
    DEFAULT_AUDIT_PARTITIONS
        .iter()
        .map(|&(part, root)| (part, Path::new(root)))
        .collect()
}

/// Audit `overlay_root` against each `(partition, lower_root)` pair for:
/// 1. Duplicate VINTF manifest HAL `(name, fqname)` conflicts (critical — causes `servicemanager`
///    `NULL VINTF MANIFEST!: device` bootloops).
/// 2. Risky SELinux policy overrides in `upper` masking updated files in `lower`.
pub fn audit_overlay_mismatches(
    overlay_root: &Path,
    lower_roots: &[(&str, &Path)],
) -> OverlayAuditReport {
    let mut report = OverlayAuditReport::default();

    for &(part, lower_root) in lower_roots {
        report.checked_partitions.push(part.to_string());
        let upper_root = overlay_root.join(part).join("upper");

        let lower_vintf = lower_root.join("etc/vintf/manifest");
        let upper_vintf = upper_root.join("etc/vintf/manifest");
        for mut c in check_vintf_conflicts(&lower_vintf, &upper_vintf) {
            c.partition = part.to_string();
            report.vintf_conflicts.push(c);
        }

        for &rel in RISKY_SELINUX_PATHS {
            let upper_file = upper_root.join(rel);
            let lower_file = lower_root.join(rel);
            let upper_active = fs::symlink_metadata(&upper_file)
                .map(|m| !m.file_type().is_dir() && !is_overlay_whiteout(&m))
                .unwrap_or(false);
            let lower_exists = fs::symlink_metadata(&lower_file)
                .map(|m| !m.file_type().is_dir())
                .unwrap_or(false);
            if upper_active && lower_exists {
                report.selinux_warnings.push(SelinuxOverrideWarning {
                    partition: part.to_string(),
                    rel_path: rel.to_string(),
                    upper_path: upper_file.to_string_lossy().into_owned(),
                    lower_path: lower_file.to_string_lossy().into_owned(),
                    reason: "Stale SELinux policy override in scratch upperdir masks lower partition after OTA".into(),
                });
            }
        }
    }

    report
}

/// Convenience guard returning `true` if any active VINTF duplicate manifest conflict exists
/// across `lower_roots` and `overlay_root`.
pub fn has_vintf_conflicts(overlay_root: &Path, lower_roots: &[(&str, &Path)]) -> bool {
    audit_overlay_mismatches(overlay_root, lower_roots).has_vintf_conflicts()
}

/// Safely remove a single overlaid file specified as `<partition>/<rel_path>` from
/// `<overlay_root>/<partition>/upper/<rel_path>`, pruning now-empty parent directories up to
/// (but never removing) `<overlay_root>/<partition>/upper`.
pub fn remove_overlay_file(
    overlay_root: &Path,
    spec: &str,
) -> Result<OverlayRemoveReport, String> {
    let trimmed = spec.trim().trim_start_matches('/');
    let Some((partition, rel_path)) = trimmed.split_once('/') else {
        return Err(format!(
            "Invalid overlay path '{spec}' (expected <partition>/<rel_path>)"
        ));
    };
    if partition.is_empty()
        || partition == "."
        || partition == ".."
        || partition.contains('\\')
    {
        return Err(format!("Invalid partition name in '{spec}'"));
    }
    let rel = Path::new(rel_path);
    if rel_path.is_empty()
        || rel.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!(
            "Unsafe relative path '{rel_path}' (must be normalized without '..' or leading '/')"
        ));
    }

    let upper_root = overlay_root.join(partition).join("upper");
    let target = upper_root.join(rel);
    let meta = fs::symlink_metadata(&target)
        .map_err(|e| format!("stat {}: {e}", target.display()))?;
    if meta.file_type().is_dir() {
        return Err(format!(
            "Refusing to remove directory '{}'; specify a single file",
            target.display()
        ));
    }

    let freed_bytes = meta.len();
    fs::remove_file(&target).map_err(|e| format!("unlink {}: {e}", target.display()))?;

    let mut pruned_dirs = 0u64;
    let mut cur = target.parent();
    while let Some(dir) = cur {
        if dir == upper_root || !dir.starts_with(&upper_root) {
            break;
        }
        match fs::remove_dir(dir) {
            Ok(()) => {
                pruned_dirs += 1;
                cur = dir.parent();
            }
            Err(_) => break,
        }
    }

    Ok(OverlayRemoveReport {
        partition: partition.to_string(),
        rel_path: rel_path.to_string(),
        removed_path: target,
        freed_bytes,
        pruned_dirs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("pasang-ovl-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn test_overlay_inspect_and_clean() {
        let root = temp_test_dir("inspect-clean");
        let mounts = root.join("mounts");
        let ovl = root.join("overlay");
        fs::create_dir_all(ovl.join("system_ext/upper/priv-app/Laras")).unwrap();
        fs::create_dir_all(ovl.join("vendor/upper/etc")).unwrap();
        fs::create_dir_all(ovl.join("vendor/work/work")).unwrap();
        fs::write(ovl.join("system_ext/upper/priv-app/Laras/Laras.apk"), vec![1u8; 4096]).unwrap();
        fs::write(ovl.join("vendor/upper/etc/test.conf"), b"abc").unwrap();
        fs::write(
            &mounts,
            "/dev/block/dm-9 /mnt/scratch f2fs rw 0 0\noverlay /system_ext overlay rw,lowerdir=/system_ext 0 0\n",
        )
        .unwrap();

        let st = inspect_overlays(&mounts, &ovl);
        assert!(st.overlay_active);
        assert!(st.scratch_mounted);
        assert_eq!(st.total_files, 2);
        assert_eq!(st.total_bytes, 4099);

        let rep = clean_overlays(&ovl, None);
        assert_eq!(rep.removed_entries, 2);
        assert_eq!(rep.freed_bytes, 4099);
        assert_eq!(rep.cleaned_partitions, vec!["system_ext", "vendor"]);
        assert!(rep.errors.is_empty());

        let st2 = inspect_overlays(&mounts, &ovl);
        assert_eq!(st2.total_files, 0);
        assert_eq!(st2.total_bytes, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_vintf_duplicate_hal_conflict_detected() {
        let root = temp_test_dir("vintf-dup");
        let lower_vendor = root.join("lower/vendor");
        let ovl = root.join("overlay");
        let lower_vintf = lower_vendor.join("etc/vintf/manifest");
        let upper_vintf = ovl.join("vendor/upper/etc/vintf/manifest");
        fs::create_dir_all(&lower_vintf).unwrap();
        fs::create_dir_all(&upper_vintf).unwrap();

        let radio_config_xml = r#"
<!-- comment with <hal><name>android.hardware.fake</name><fqname>IFake/default</fqname></hal> -->
<manifest version="1.0" type="device">
    <hal format="aidl">
        <name>android.hardware.radio.config</name>
        <version>3</version>
        <fqname>IRadioConfig/default</fqname>
    </hal>
    <hal format="aidl">
        <name>android.hardware.radio.data</name>
        <version>3</version>
        <fqname>IRadioData/slot1</fqname>
        <fqname>IRadioData/slot2</fqname>
    </hal>
</manifest>
"#;
        let radio_yasvara_xml = r#"
<manifest version="1.0" type="device">
    <hal format="aidl">
        <name>android.hardware.radio.config</name>
        <version>3</version>
        <fqname>IRadioConfig/default</fqname>
    </hal>
    <hal format="aidl">
        <name>android.hardware.radio.data</name>
        <version>3</version>
        <fqname>IRadioData/slot2</fqname>
    </hal>
</manifest>
"#;
        fs::write(lower_vintf.join("android.hardware.radio.config.xml"), radio_config_xml).unwrap();
        fs::write(upper_vintf.join("android.hardware.radio.yasvara.xml"), radio_yasvara_xml).unwrap();

        let conflicts = check_vintf_conflicts(&lower_vintf, &upper_vintf);
        assert_eq!(conflicts.len(), 2);
        assert_eq!(conflicts[0].hal_name, "android.hardware.radio.config");
        assert_eq!(conflicts[0].fqname, "IRadioConfig/default");
        assert_eq!(conflicts[0].files.len(), 2);
        assert_eq!(conflicts[1].hal_name, "android.hardware.radio.data");
        assert_eq!(conflicts[1].fqname, "IRadioData/slot2");
        assert_eq!(conflicts[1].files.len(), 2);

        let report = audit_overlay_mismatches(&ovl, &[("vendor", lower_vendor.as_path())]);
        assert!(report.has_vintf_conflicts());
        assert!(has_vintf_conflicts(&ovl, &[("vendor", lower_vendor.as_path())]));
        assert_eq!(report.vintf_conflicts.len(), 2);
        assert_eq!(report.vintf_conflicts[0].partition, "vendor");
        let json = report.to_json();
        assert!(json.contains("\"has_vintf_conflicts\":true"));
        assert!(json.contains("\"conflict_count\":2"));
        assert!(json.contains("android.hardware.radio.yasvara.xml"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_vintf_same_filename_override_no_false_positive() {
        let root = temp_test_dir("vintf-override");
        let lower_vintf = root.join("lower/etc/vintf/manifest");
        let upper_vintf = root.join("upper/etc/vintf/manifest");
        fs::create_dir_all(&lower_vintf).unwrap();
        fs::create_dir_all(&upper_vintf).unwrap();

        let xml = r#"
<manifest version="1.0" type="device">
    <hal format="aidl">
        <name>android.hardware.radio.config</name>
        <version>3</version>
        <fqname>IRadioConfig/default</fqname>
    </hal>
</manifest>
"#;
        fs::write(lower_vintf.join("android.hardware.radio.config.xml"), xml).unwrap();
        fs::write(upper_vintf.join("android.hardware.radio.config.xml"), xml).unwrap();

        let conflicts = check_vintf_conflicts(&lower_vintf, &upper_vintf);
        assert!(
            conflicts.is_empty(),
            "same filename in upper should override lower without self-conflict: {conflicts:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_selinux_stale_override_warning() {
        let root = temp_test_dir("selinux-warn");
        let lower_vendor = root.join("lower/vendor");
        let ovl = root.join("overlay");
        fs::create_dir_all(lower_vendor.join("etc/selinux")).unwrap();
        fs::create_dir_all(ovl.join("vendor/upper/etc/selinux")).unwrap();

        fs::write(lower_vendor.join("etc/selinux/precompiled_sepolicy"), b"new_policy").unwrap();
        fs::write(ovl.join("vendor/upper/etc/selinux/precompiled_sepolicy"), b"old_policy").unwrap();
        fs::write(lower_vendor.join("etc/selinux/vendor_file_contexts"), b"/vendor u:object_r:vendor_file:s0").unwrap();
        fs::write(ovl.join("vendor/upper/etc/selinux/vendor_file_contexts"), b"/vendor u:object_r:vendor_file:s0").unwrap();
        // Upper-only file without a lower counterpart should NOT trigger a stale override warning.
        fs::write(ovl.join("vendor/upper/etc/selinux/vendor_sepolicy.cil"), b"(allow a b (c (d)))").unwrap();

        let report = audit_overlay_mismatches(&ovl, &[("vendor", lower_vendor.as_path())]);
        assert!(!report.has_vintf_conflicts());
        assert!(report.has_warnings());
        assert!(!report.is_clean());
        assert_eq!(report.selinux_warnings.len(), 2);
        assert_eq!(report.selinux_warnings[0].rel_path, "etc/selinux/precompiled_sepolicy");
        assert_eq!(report.selinux_warnings[1].rel_path, "etc/selinux/vendor_file_contexts");
        let json = report.to_json();
        assert!(json.contains("\"has_vintf_conflicts\":false"));
        assert!(json.contains("\"selinux_warning_count\":2"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_remove_overlay_file_and_prune_empty_parents() {
        let root = temp_test_dir("rm-single");
        let ovl = root.join("overlay");
        let upper = ovl.join("vendor/upper");
        let nested = upper.join("etc/vintf/manifest");
        fs::create_dir_all(&nested).unwrap();
        let target = nested.join("android.hardware.radio.yasvara.xml");
        fs::write(&target, b"<manifest/>").unwrap();

        // Reject path traversal and malformed specs.
        assert!(remove_overlay_file(&ovl, "vendor/../etc/foo").is_err());
        assert!(remove_overlay_file(&ovl, "no_slash").is_err());
        assert!(remove_overlay_file(&ovl, "vendor/etc/vintf").is_err());

        let rep = remove_overlay_file(
            &ovl,
            "vendor/etc/vintf/manifest/android.hardware.radio.yasvara.xml",
        )
        .unwrap();
        assert_eq!(rep.partition, "vendor");
        assert_eq!(
            rep.rel_path,
            "etc/vintf/manifest/android.hardware.radio.yasvara.xml"
        );
        assert_eq!(rep.freed_bytes, 11);
        assert_eq!(rep.pruned_dirs, 3); // manifest, vintf, etc
        assert!(!target.exists());
        assert!(!upper.join("etc").exists());
        // Upper root itself must never be removed.
        assert!(upper.is_dir());

        let _ = fs::remove_dir_all(&root);
    }
}
