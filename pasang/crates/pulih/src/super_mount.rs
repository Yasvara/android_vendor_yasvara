// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Dynamic `super` Read-Only `dm-linear` Mapper & `modules.dep` Kernel
//! Module Dependency Loader for `Pulih` Recovery.
//!
//! Uses `pasang_core::lp` (SHA-256 verified AOSP `liblp` v10.0/v10.2 parser) +
//! Linux `/dev/device-mapper` (`DM_READONLY_FLAG`) to mount `vendor_dlkm_<slot>`,
//! `vendor_<slot>`, and `system_dlkm_<slot>` read-only on demand with **0 bytes
//! added to `recovery.img`**, enabling real Adreno GPU (`msm_kgsl.ko`), Vulkan/DOOM,
//! and Wi-Fi 7 (`qca_cld3_wcn7750.ko`) straight from the installed Android ROM!

use pasang_core::lp::{
    parse_geometry, parse_slot_metadata, LpMetadata, LP_SECTOR_SIZE, LP_TARGET_TYPE_LINEAR,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

pub use pulih_sys::dm::DmExtent as PulihDmExtent;

const SUPER_CANDIDATES: &[&str] = &[
    "/dev/block/by-name/super",
    "/dev/block/bootdevice/by-name/super",
];

/// Parse `androidboot.slot_suffix = "_a"` / `"_b"` from `/proc/bootconfig` content.
pub fn parse_slot_suffix_from_bootconfig(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        if lhs.trim() == "androidboot.slot_suffix" {
            let val = rhs.trim().trim_matches('"').trim_matches('\'').trim();
            if val == "_a" || val == "_b" {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Detect active A/B slot suffix (`"_a"` or `"_b"`) from `/proc/bootconfig`
/// (Android 12+ / GKI 6.12), `/proc/cmdline`, or `getprop ro.boot.slot_suffix`.
pub fn detect_active_slot_suffix() -> String {
    if let Ok(bc) = fs::read_to_string("/proc/bootconfig") {
        if let Some(s) = parse_slot_suffix_from_bootconfig(&bc) {
            return s;
        }
    }
    if let Ok(cmd) = fs::read_to_string("/proc/cmdline") {
        if let Some(tok) = cmd
            .split_whitespace()
            .find(|t| t.starts_with("androidboot.slot_suffix="))
        {
            let s = tok
                .trim_start_matches("androidboot.slot_suffix=")
                .trim_matches('"');
            if s == "_a" || s == "_b" {
                return s.to_string();
            }
        }
    }
    if let Ok(out) = Command::new("/system/bin/getprop")
        .arg("ro.boot.slot_suffix")
        .output()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s == "_a" || s == "_b" {
            return s;
        }
    }
    "_a".to_string()
}

/// Read and parse verified `LpMetadata` from `/dev/block/by-name/super`.
pub fn load_super_metadata(active_slot_suffix: &str) -> Result<(String, LpMetadata), String> {
    let super_path = SUPER_CANDIDATES
        .iter()
        .find(|p| Path::new(p).exists())
        .copied()
        .ok_or_else(|| "super block device not found".to_string())?;

    let mut f = fs::File::open(super_path)
        .map_err(|e| format!("open {super_path} failed: {e}"))?;
    let mut buf = vec![0u8; 1024 * 1024]; // 1 MiB covers geometry + primary & backup slots
    let mut total = 0usize;
    while total < buf.len() {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) => return Err(format!("read {super_path} failed: {e}")),
        }
    }
    buf.truncate(total);

    let geom = parse_geometry(&buf)?;
    let slot_idx: u32 = if active_slot_suffix.ends_with('b') { 1 } else { 0 };
    let meta = parse_slot_metadata(&buf, &geom, slot_idx)
        .or_else(|_| parse_slot_metadata(&buf, &geom, 0))?;
    Ok((super_path.to_string(), meta))
}

/// Compute real unallocated space on `super` in GiB from verified LP metadata.
pub fn read_super_free_gib(active_slot_suffix: &str) -> Option<f32> {
    let (_, meta) = load_super_metadata(active_slot_suffix).ok()?;
    let total_bytes = meta.super_size_bytes();
    if total_bytes == 0 {
        return None;
    }
    let used_sectors: u64 = meta
        .extents
        .iter()
        .filter(|e| e.target_type == LP_TARGET_TYPE_LINEAR)
        .map(|e| e.num_sectors)
        .sum();
    let used_bytes = used_sectors.saturating_mul(LP_SECTOR_SIZE);
    let free_bytes = total_bytes.saturating_sub(used_bytes);
    Some(free_bytes as f32 / (1024.0 * 1024.0 * 1024.0))
}

/// Map a dynamic partition (e.g. `"vendor_dlkm_a"`, `"vendor_a"`, `"system_dlkm_a"`)
/// read-only via Linux `dm-linear` -> `/dev/block/mapper/<part_name>`.
pub fn map_super_partition_ro(part_name: &str, active_slot_suffix: &str) -> Result<PathBuf, String> {
    let mapper_node = PathBuf::from(format!("/dev/block/mapper/{part_name}"));
    if mapper_node.exists() {
        return Ok(mapper_node);
    }

    let (super_path, meta) = load_super_metadata(active_slot_suffix)?;
    let part = meta
        .partitions
        .iter()
        .find(|p| p.name == part_name)
        .ok_or_else(|| format!("partition '{part_name}' not found in super LP metadata"))?;
    let lp_extents = meta.partition_extents(part);
    if lp_extents.is_empty() {
        return Err(format!("partition '{part_name}' has 0 extents in super"));
    }

    let mut dm_extents = Vec::with_capacity(lp_extents.len());
    let mut logical = 0u64;
    for e in lp_extents {
        dm_extents.push(PulihDmExtent {
            logical_sector: logical,
            num_sectors: e.num_sectors,
            physical_sector: e.target_data,
            target_type: if e.target_type == LP_TARGET_TYPE_LINEAR { 0 } else { 1 },
        });
        logical += e.num_sectors;
    }

    #[cfg(target_os = "android")]
    {
        pulih_sys::dm::dm_map_ro(part_name, &super_path, &dm_extents)?;
        Ok(mapper_node)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (super_path, dm_extents);
        Err("dm-linear requires Android kernel".into())
    }
}

/// Remove a read-only `dm-linear` device cleanly after unmounting.
pub fn remove_dm_device(part_name: &str) {
    #[cfg(target_os = "android")]
    {
        let _ = pulih_sys::dm::dm_remove(part_name);
    }
    #[cfg(not(target_os = "android"))]
    let _ = part_name;
}

/// Unmount every read-only `super` dynamic partition mountpoint used by Pulih
/// (GPU/Vulkan/Wi-Fi) and remove all mapped `dm-linear` devices under
/// `/dev/block/mapper/` so `fastbootd` (`CreateLogicalPartition(..., force_writable=true)`)
/// and active-slot OTA/flashing never fail with `ENOENT` or `EBUSY`.
pub fn teardown_all_super_ro_mounts() {
    const RO_MOUNTS: &[&str] = &[
        "/mnt/vendor_dlkm_ro",
        "/mnt/vendor_ro",
        "/mnt/odm_ro",
        "/mnt/system_ro",
        "/vendor_dlkm",
        "/system_dlkm",
    ];
    for mp in RO_MOUNTS {
        if is_mounted(mp) {
            let ok = Command::new("/system/bin/umount")
                .arg(mp)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                let _ = Command::new("/system/bin/umount")
                    .args(["-l", mp])
                    .status();
            }
        }
    }

    // Remove any live dm-linear mapper nodes created from `super` (both slots & unslotted).
    const DYNAMIC_BASES: &[&str] = &[
        "vendor_dlkm",
        "vendor",
        "odm",
        "system",
        "system_dlkm",
        "system_ext",
        "product",
        "mi_ext",
    ];
    for base in DYNAMIC_BASES {
        for suf in ["_a", "_b", ""] {
            let name = format!("{base}{suf}");
            if Path::new(&format!("/dev/block/mapper/{name}")).exists() {
                remove_dm_device(&name);
            }
        }
    }
}

/// Parse `/proc/mounts` content and return the active (last) mounted source
/// device for `mountpoint`, if mounted.
pub fn parse_mounted_source(proc_mounts: &str, mountpoint: &str) -> Option<String> {
    let mut found = None;
    for line in proc_mounts.lines() {
        let mut cols = line.split_whitespace();
        let Some(src) = cols.next() else {
            continue;
        };
        let Some(mp) = cols.next() else {
            continue;
        };
        if mp == mountpoint {
            found = Some(src.to_string());
        }
    }
    found
}

/// Return the currently mounted source device for `mountpoint` from `/proc/mounts`.
pub fn mounted_source_for(mountpoint: &str) -> Option<String> {
    let content = fs::read_to_string("/proc/mounts").ok()?;
    parse_mounted_source(&content, mountpoint)
}

/// Check if `mountpoint` is already mounted according to `/proc/mounts`.
pub fn is_mounted(mountpoint: &str) -> bool {
    mounted_source_for(mountpoint).is_some()
}

/// Returns `true` if a `/proc/mounts` source device matches the expected
/// dynamic partition name (slotted `full_name` like `vendor_dlkm_b` or
/// unslotted fallback `part_base` like `vendor_dlkm`).
pub fn mount_source_matches_partition(src: &str, full_name: &str, part_base: &str) -> bool {
    let base = Path::new(src)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| src.to_string());
    base == full_name || base == part_base
}

/// Map and mount a dynamic partition (e.g. `part_base = "vendor_dlkm"`, `slot = "_b"`)
/// read-only at `mountpoint`. Returns `Ok(true)` if freshly mounted by this call,
/// or `Ok(false)` if the requested slot's partition is already mounted there.
///
/// If `mountpoint` currently holds a stale or wrong-slot mount (e.g. `vendor_a`
/// mounted when `vendor_b` is requested), it is cleanly unmounted first before
/// mapping and mounting the requested active slot.
pub fn mount_super_ro(
    part_base: &str,
    active_slot_suffix: &str,
    mountpoint: &str,
) -> Result<bool, String> {
    let full_name = format!("{part_base}{active_slot_suffix}");
    if let Some(current_src) = mounted_source_for(mountpoint) {
        if mount_source_matches_partition(&current_src, &full_name, part_base) {
            return Ok(false);
        }
        // Stale or wrong-slot mount on this mountpoint — unmount before remounting active slot.
        let unmounted = Command::new("/system/bin/umount")
            .arg(mountpoint)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !unmounted {
            let _ = Command::new("/system/bin/umount")
                .args(["-l", mountpoint])
                .status();
        }
        if let Some(old_dm) = current_src.strip_prefix("/dev/block/mapper/") {
            if !old_dm.is_empty() && old_dm != full_name {
                remove_dm_device(old_dm);
            }
        }
    }
    let dev = map_super_partition_ro(&full_name, active_slot_suffix)
        .or_else(|_| map_super_partition_ro(part_base, active_slot_suffix))?;
    let _ = fs::create_dir_all(mountpoint);
    let dev_s = dev.to_string_lossy().to_string();
    for fst in ["erofs", "ext4"] {
        if Command::new("/system/bin/mount")
            .args(["-t", fst, "-o", "ro", &dev_s, mountpoint])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return Ok(true);
        }
    }
    Err(format!("mount -o ro {dev_s} -> {mountpoint} failed (erofs/ext4)"))
}

/// Default read-only mountpoint for the active slot's `system_<slot>` dynamic partition.
pub const SYSTEM_RO_MOUNT: &str = "/mnt/system_ro";

/// Safely locate the active slot's `system_<slot>` (`system_b`/`system_a`, falling back
/// to unslotted `system`) in `super` via `dm-linear` (or an existing
/// `/dev/block/mapper/system_<slot>` node) and mount it read-only (`MS_RDONLY` via `-o ro`,
/// with `erofs`/`ext4` auto-detect) at `/mnt/system_ro`.
pub fn ensure_system_ro_mounted() -> Result<PathBuf, String> {
    let suf = detect_active_slot_suffix();
    mount_super_ro("system", &suf, SYSTEM_RO_MOUNT)?;
    Ok(PathBuf::from(SYSTEM_RO_MOUNT))
}

/// Normalize a Linux kernel module name (`foo-bar.ko` / `/path/foo-bar.ko` -> `"foo_bar"`).
pub fn normalize_mod_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| raw.to_string());
    base.strip_suffix(".ko")
        .unwrap_or(&base)
        .replace('-', "_")
}

/// Read currently loaded kernel module names from `/proc/modules`.
pub fn read_loaded_modules() -> HashSet<String> {
    fs::read_to_string("/proc/modules")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(normalize_mod_name)
        .collect()
}

/// Parse `modules.dep` into a map: `normalized_mod_name -> (module_path, Vec<dep_paths>)`.
pub fn parse_modules_dep(content: &str) -> HashMap<String, (String, Vec<String>)> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let target = lhs.trim().to_string();
        let deps: Vec<String> = rhs.split_whitespace().map(|s| s.to_string()).collect();
        map.insert(normalize_mod_name(&target), (target, deps));
    }
    map
}

/// Compute exact topological load order (dependencies FIRST, target LAST) for `target_mod`,
/// skipping any module already present in `already_loaded`.
pub fn resolve_load_order(
    dep_map: &HashMap<String, (String, Vec<String>)>,
    already_loaded: &HashSet<String>,
    target_mod: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    fn dfs(
        key: &str,
        dep_map: &HashMap<String, (String, Vec<String>)>,
        already_loaded: &HashSet<String>,
        visited: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) {
        if already_loaded.contains(key) || !visited.insert(key.to_string()) {
            return;
        }
        if let Some((path, deps)) = dep_map.get(key) {
            // In modules.dep, dependencies are listed left-to-right (direct -> deeper);
            // visiting deeper deps first ensures bottom-up insmod order!
            for d in deps.iter().rev() {
                let dk = normalize_mod_name(d);
                if dep_map.contains_key(&dk) {
                    dfs(&dk, dep_map, already_loaded, visited, out);
                } else if !already_loaded.contains(&dk) && visited.insert(dk) {
                    out.push(d.clone());
                }
            }
            out.push(path.clone());
        }
    }
    dfs(&normalize_mod_name(target_mod), dep_map, already_loaded, &mut visited, &mut out);
    out
}

/// Resolve a module path from `modules.dep`, preferring `mod_dirs` (in priority
/// order by basename) BEFORE falling back to the literal `raw_path`.
///
/// This prevents loading stale `.ko` files from `/vendor_dlkm/lib/modules/`
/// (embedded as absolute paths inside `modules.dep`) when the active slot is
/// mounted at `/mnt/vendor_dlkm_ro/lib/modules/`.
pub fn resolve_module_path(raw_path: &str, mod_dirs: &[&Path]) -> Option<PathBuf> {
    if let Some(fname) = Path::new(raw_path).file_name() {
        for dir in mod_dirs {
            let cand = dir.join(fname);
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    let direct = PathBuf::from(raw_path);
    if direct.exists() {
        Some(direct)
    } else {
        None
    }
}

/// Resolve all missing dependencies from `modules.dep` across `mod_dirs` and `insmod`
/// them in dependency order, finally loading `target_ko`.
pub fn load_module_with_deps(target_ko: &str, mod_dirs: &[&Path]) -> Result<(), String> {
    let loaded = read_loaded_modules();
    let target_key = normalize_mod_name(target_ko);
    if loaded.contains(&target_key) {
        return Ok(());
    }

    // Merge all available modules.dep tables
    let mut dep_map = HashMap::new();
    for dir in mod_dirs {
        if let Ok(txt) = fs::read_to_string(dir.join("modules.dep")) {
            for (k, v) in parse_modules_dep(&txt) {
                dep_map.entry(k).or_insert(v);
            }
        }
    }

    let order = if dep_map.contains_key(&target_key) {
        resolve_load_order(&dep_map, &loaded, target_ko)
    } else {
        // Direct fallback when modules.dep lacks entry
        let mut v = Vec::new();
        for dir in mod_dirs {
            let p = dir.join(target_ko);
            if p.exists() {
                v.push(p.to_string_lossy().to_string());
                break;
            }
        }
        v
    };

    if order.is_empty() {
        return Err(format!("{target_ko} not found in mounted module directories"));
    }

    let mut current_loaded = loaded;
    let mut first_dep_err: Option<String> = None;
    for raw_path in order {
        let key = normalize_mod_name(&raw_path);
        if current_loaded.contains(&key) {
            continue;
        }
        // Resolve basename inside `mod_dirs` FIRST so active-slot `/mnt/vendor_dlkm_ro`
        // always overrides literal `/vendor_dlkm/...` paths embedded in modules.dep!
        let Some(resolved) = resolve_module_path(&raw_path, mod_dirs) else {
            if key == target_key {
                return Err(format!("target module missing: {raw_path}"));
            }
            continue;
        };

        let output = Command::new("/system/bin/insmod")
            .arg(&resolved)
            .output()
            .map_err(|e| format!("insmod {} exec failed: {e}", resolved.display()))?;
        if output.status.success() {
            current_loaded.insert(key);
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            // Ignore EEXIST ("File exists") if built-in or already loaded under alias
            if !stderr.contains("File exists") {
                let err_msg = if stderr.is_empty() {
                    format!("exit {:?}", output.status.code())
                } else {
                    stderr
                };
                if key == target_key {
                    let dep_note = first_dep_err
                        .as_deref()
                        .map(|d| format!(" (first dep error: {d})"))
                        .unwrap_or_default();
                    return Err(format!(
                        "insmod {} failed: {}{dep_note}",
                        resolved.display(),
                        err_msg
                    ));
                } else if first_dep_err.is_none() {
                    first_dep_err = Some(format!("{}: {err_msg}", resolved.display()));
                }
            }
        }
    }
    Ok(())
}

/// Symlink matching firmware files/directories from `src_dir` into `dst_dir`
/// so kernel Direct Firmware Loader finds Adreno GMU/SQE/AQE/ZAP & WCN7750 firmware.
/// Replaces stale or dangling symlinks pointing elsewhere.
pub fn expose_firmware_into_dir(src_dir: &Path, dst_dir: &Path, prefixes: &[&str]) -> usize {
    let mut linked = 0usize;
    let Ok(rd) = fs::read_dir(src_dir) else {
        return 0;
    };
    let _ = fs::create_dir_all(dst_dir);
    for ent in rd.flatten() {
        let p = ent.path();
        let Some(name) = p.file_name() else {
            continue;
        };
        let ns = name.to_string_lossy().to_ascii_lowercase();
        if prefixes.iter().any(|pref| ns.contains(pref)) {
            let dst = dst_dir.join(name);
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                if meta.file_type().is_symlink() {
                    if fs::read_link(&dst).ok().as_deref() == Some(p.as_path()) && dst.exists() {
                        continue;
                    }
                    let _ = fs::remove_file(&dst);
                } else {
                    continue;
                }
            }
            if std::os::unix::fs::symlink(&p, &dst).is_ok() {
                linked += 1;
            }
        }
    }
    linked
}

/// Symlink matching firmware files/directories from `src_dir` into `/lib/firmware`
/// so kernel Direct Firmware Loader finds Adreno GMU/SQE/AQE & WCN7750 firmware.
pub fn expose_firmware_by_prefix(src_dir: &Path, prefixes: &[&str]) -> usize {
    expose_firmware_into_dir(src_dir, Path::new("/lib/firmware"), prefixes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_onyx_msm_kgsl_and_wcn7750_modules_dep_order() {
        let dep_txt = "\
/vendor_dlkm/lib/modules/msm_kgsl.ko: /vendor_dlkm/lib/modules/msm_performance.ko /vendor_dlkm/lib/modules/sched-walt.ko /vendor_dlkm/lib/modules/ipclite.ko /vendor_dlkm/lib/modules/msm_hw_fence.ko
/vendor_dlkm/lib/modules/msm_performance.ko: /vendor_dlkm/lib/modules/sched-walt.ko
/vendor_dlkm/lib/modules/ipclite.ko:
/vendor_dlkm/lib/modules/qca_cld3_wcn7750.ko: /vendor_dlkm/lib/modules/icnss2.ko /system_dlkm/lib/modules/rfkill.ko
/vendor_dlkm/lib/modules/icnss2.ko: /vendor_dlkm/lib/modules/cnss_prealloc.ko
/vendor_dlkm/lib/modules/cnss_prealloc.ko:
";
        let map = parse_modules_dep(dep_txt);
        let mut already = HashSet::new();
        already.insert("sched_walt".into());
        already.insert("msm_hw_fence".into());

        let kgsl_order = resolve_load_order(&map, &already, "msm_kgsl.ko");
        // sched-walt & msm_hw_fence already loaded -> skipped; ipclite & msm_performance BEFORE msm_kgsl!
        assert!(!kgsl_order.iter().any(|p| p.contains("sched-walt")));
        assert!(!kgsl_order.iter().any(|p| p.contains("msm_hw_fence")));
        let idx_perf = kgsl_order.iter().position(|p| p.contains("msm_performance")).unwrap();
        let idx_ipc = kgsl_order.iter().position(|p| p.contains("ipclite")).unwrap();
        let idx_kgsl = kgsl_order.iter().position(|p| p.contains("msm_kgsl")).unwrap();
        assert!(idx_perf < idx_kgsl);
        assert!(idx_ipc < idx_kgsl);

        let wifi_order = resolve_load_order(&map, &already, "qca_cld3_wcn7750.ko");
        let idx_pre = wifi_order.iter().position(|p| p.contains("cnss_prealloc")).unwrap();
        let idx_icnss = wifi_order.iter().position(|p| p.contains("icnss2")).unwrap();
        let idx_rfkill = wifi_order.iter().position(|p| p.contains("rfkill")).unwrap();
        let idx_wlan = wifi_order.iter().position(|p| p.contains("qca_cld3_wcn7750")).unwrap();
        assert!(idx_pre < idx_icnss);
        assert!(idx_icnss < idx_wlan);
        assert!(idx_rfkill < idx_wlan);
    }

    #[test]
    fn parses_slot_suffix_from_android_bootconfig() {
        let bc = "androidboot.hardware = \"qcom\"\nandroidboot.slot_suffix = \"_b\"\nandroidboot.vbmeta.device_state = \"unlocked\"\n";
        assert_eq!(parse_slot_suffix_from_bootconfig(bc).as_deref(), Some("_b"));
        assert_eq!(
            parse_slot_suffix_from_bootconfig("androidboot.slot_suffix=\"_a\"").as_deref(),
            Some("_a")
        );
        assert_eq!(parse_slot_suffix_from_bootconfig("androidboot.slot_suffix = \"_c\""), None);
    }

    #[test]
    fn detects_wrong_slot_mount_source_and_prefers_mod_dirs_over_stale_dep_paths() {
        let mounts = "\
/dev/block/mapper/vendor_a /mnt/vendor_ro erofs ro 0 0
/dev/block/mapper/vendor_dlkm_a /vendor_dlkm erofs ro 0 0
/dev/block/mapper/vendor_dlkm_b /mnt/vendor_dlkm_ro erofs ro 0 0
";
        assert_eq!(
            parse_mounted_source(mounts, "/mnt/vendor_ro").as_deref(),
            Some("/dev/block/mapper/vendor_a")
        );
        assert!(!mount_source_matches_partition(
            "/dev/block/mapper/vendor_a",
            "vendor_b",
            "vendor"
        ));
        assert!(mount_source_matches_partition(
            "/dev/block/mapper/vendor_dlkm_b",
            "vendor_dlkm_b",
            "vendor_dlkm"
        ));

        // Verify resolve_module_path prefers mod_dirs (/mnt/vendor_dlkm_ro) over literal
        // /vendor_dlkm/... paths embedded in modules.dep even when the stale path exists!
        let tmp = std::env::temp_dir().join(format!("pulih_moddir_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let stale_dir = tmp.join("stale_vendor_dlkm");
        let active_dir = tmp.join("active_vendor_dlkm_ro");
        fs::create_dir_all(&stale_dir).unwrap();
        fs::create_dir_all(&active_dir).unwrap();
        let stale_ko = stale_dir.join("msm_kgsl.ko");
        let active_ko = active_dir.join("msm_kgsl.ko");
        fs::write(&stale_ko, b"slot_a").unwrap();
        fs::write(&active_ko, b"slot_b").unwrap();

        let resolved = resolve_module_path(&stale_ko.to_string_lossy(), &[active_dir.as_path()])
            .expect("must resolve active module");
        assert_eq!(resolved, active_ko);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn recognizes_system_ro_mountpoint_and_slot_matching() {
        assert_eq!(SYSTEM_RO_MOUNT, "/mnt/system_ro");
        let mounts = "\
/dev/block/mapper/system_b /mnt/system_ro erofs ro 0 0
/dev/block/mapper/vendor_b /mnt/vendor_ro erofs ro 0 0
";
        assert_eq!(
            parse_mounted_source(mounts, SYSTEM_RO_MOUNT).as_deref(),
            Some("/dev/block/mapper/system_b")
        );
        assert!(mount_source_matches_partition(
            "/dev/block/mapper/system_b",
            "system_b",
            "system"
        ));
        assert!(mount_source_matches_partition(
            "/dev/block/mapper/system",
            "system_b",
            "system"
        ));
        assert!(!mount_source_matches_partition(
            "/dev/block/mapper/system_a",
            "system_b",
            "system"
        ));
    }
}
