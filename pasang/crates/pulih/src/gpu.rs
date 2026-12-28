// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Lazy Zero-Bloat Adreno GPU Stack (`msm_kgsl`) & External App/DOOM Launcher
//! for `Pulih` Recovery (`SPEC-0051` + GPU/DOOM Extension).
//!
//! Architecture:
//! - **0 bytes added to `recovery.img`**, **0 KB RAM & 0 ms boot delay while OFF**.
//! - Lazily mounts the active slot's read-only `vendor_dlkm` (`/mnt/vdlkm_ro`) and
//!   `vendor` (`/mnt/vendor_ro`) via `dm-linear` (`pasang_core::lp`) or existing mounts,
//!   exposes Adreno GMU/SQE firmware, and loads `governor_msm_adreno_tz.ko` + `msm_kgsl.ko`.
//! - Exposes `/dev/kgsl-3d0`, `/dev/dri/card0`, `/dev/dri/renderD128`, live GPU
//!   clock/temp/load telemetry, and full Adreno EGL/GLES/Vulkan `LD_LIBRARY_PATH`
//!   environment ready to run native ARM64 ports (e.g. DOOM / SDL2 / Vulkan / WPE)!
//! - Enforces anti-brick safety: refuses active-slot writes while ro vendor is mounted
//!   and provides clean `disable()` teardown (`rmmod` + `umount`).

use crate::super_mount::{
    detect_active_slot_suffix, ensure_system_ro_mounted, expose_firmware_into_dir, is_mounted,
    load_module_with_deps, mount_super_ro, remove_dm_device,
};
pub use crate::super_mount::SYSTEM_RO_MOUNT;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Kernel modules loaded lazily in strict dependency order from `/mnt/vendor_dlkm_ro/lib/modules/`.
pub const KGSL_MODULE_ORDER: &[&str] = &[
    "gpucc-tuna.ko",
    "governor_msm_adreno_tz.ko",
    "governor_gpubw_mon.ko",
    "msm_kgsl.ko",
];

pub const VDLKM_RO_MOUNT: &str = "/mnt/vendor_dlkm_ro";
pub const VENDOR_RO_MOUNT: &str = "/mnt/vendor_ro";
pub const ODM_RO_MOUNT: &str = "/mnt/odm_ro";
pub const KGSL_DEV: &str = "/dev/kgsl-3d0";
pub const KGSL_SYSFS: &str = "/sys/class/kgsl/kgsl-3d0";

/// Adreno GPU firmware filename substrings exposed to the kernel firmware loader.
pub const ADRENO_FW_PREFIXES: &[&str] = &[
    "gen7", "gen8", "a7", "a8", "gmu", "sqe", "aqe", "zap", "adreno",
];

/// Core recovery/Bionic shared libraries that must NEVER be overwritten or shadowed.
pub const PROTECTED_RECOVERY_LIBS: &[&str] = &[
    "libc.so",
    "libm.so",
    "libdl.so",
    "linker64",
    "liblog.so",
    "libc++.so",
    "ld-android.so",
    "libz.so",
    "libbase.so",
    "libcutils.so",
    "libutils.so",
    "libbinder.so",
    "libbinder_ndk.so",
    "libhidlbase.so",
    "libcrypto.so",
    "libssl.so",
];

/// Core Bionic / dynamic linker binaries that must NEVER be staged from `system_ro`
/// into `/system/lib64` even if absent.
pub const STRICT_CORE_LINKER_LIBS: &[&str] = &[
    "libc.so",
    "libm.so",
    "libdl.so",
    "linker64",
    "ld-android.so",
    "libc++.so",
];

/// Android `system_ro` graphics/Vulkan runtime libraries needed by `vulkan.adreno.so`
/// in recovery's default linker namespace (`/system/lib64`), staged ONLY when missing
/// from `/system/lib64`.
pub const SYSTEM_RO_VULKAN_RUNTIME_LIBS: &[&str] = &[
    "libvulkan.so",
    "libgraphicsenv.so",
    "libdl_android.so",
    "libnativewindow.so",
    "libvndksupport.so",
    "libhardware.so",
    "libsync.so",
    "libui.so",
    "libgralloctypes.so",
    "libbase.so",
    "libhidlbase.so",
    "libutils.so",
    "libcutils.so",
    "liblog.so",
    "libz.so",
    "libion.so",
    "libdmabufheap.so",
    "android.hardware.graphics.mapper@4.0.so",
    "android.hardware.graphics.common-V5-ndk.so",
    "android.hardware.graphics.common-V4-ndk.so",
    "android.hardware.graphics.common@1.2.so",
];

/// Adreno/QTI Vulkan shared library dependencies exposed into recovery's default
/// linker namespace (`/system/lib64`) ONLY when missing from `/system/lib64`.
pub const ADRENO_VULKAN_SYSTEM_DEPS: &[&str] = &[
    "libadreno_utils.so",
    "libgsl.so",
    "libllvm-qgl.so",
    "libllvm-glnext.so",
    "libCB.so",
    "libdmabufheap.so",
    "libgrallocutils.so",
    "libgralloc.qti.so",
    "libgralloctypes.so",
    "libmapperutils.so",
    "libqdMetaData.so",
    "libqservice.so",
    "libEGL_adreno.so",
    "libGLESv2_adreno.so",
    "libhardware.so",
    "libui.so",
    "libutilscallstack.so",
    "libaconfig_storage_read_api_cc.so",
    "libvulkan.so",
    "libnativewindow.so",
    "libsync.so",
    "libvndksupport.so",
    "libdl_android.so",
];

/// Prefix-matched QTI/Android graphics mapper/allocator HAL libs needed by `vulkan.adreno.so`
/// in recovery's default linker namespace (`/system/lib64`) when missing.
pub const ADRENO_VULKAN_SYSTEM_DEP_PREFIXES: &[&str] = &[
    "vendor.qti.hardware.display.mapper",
    "android.hardware.graphics.mapper",
    "android.hardware.graphics.allocator",
    "android.hardware.graphics.common",
    "android.hardware.common-",
];

fn is_protected_recovery_lib(name: &str) -> bool {
    PROTECTED_RECOVERY_LIBS.contains(&name) || name.starts_with("libpulih")
}

fn is_adreno_vulkan_system_dep(name: &str) -> bool {
    if !name.ends_with(".so") || is_protected_recovery_lib(name) {
        return false;
    }
    name.starts_with("libadreno")
        || ADRENO_VULKAN_SYSTEM_DEPS.contains(&name)
        || ADRENO_VULKAN_SYSTEM_DEP_PREFIXES
            .iter()
            .any(|p| name.starts_with(p))
}

fn is_strict_core_linker_lib(name: &str) -> bool {
    STRICT_CORE_LINKER_LIBS.contains(&name) || name.starts_with("libpulih")
}

fn symlink_system_runtime_lib_if_missing(src: &Path, dst: &Path) -> bool {
    let Some(name) = dst.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if is_strict_core_linker_lib(name) {
        return false;
    }
    // Check `symlink_metadata` (not `exists`) so we NEVER overwrite existing files OR symlinks.
    if dst.symlink_metadata().is_ok() {
        return false;
    }
    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = src;
        false
    }
}

fn symlink_lib_if_missing(src: &Path, dst: &Path) -> bool {
    let Some(name) = dst.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if is_protected_recovery_lib(name) {
        return false;
    }
    // Check `symlink_metadata` (not `exists`) so we NEVER overwrite existing files OR symlinks.
    if dst.symlink_metadata().is_ok() {
        return false;
    }
    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = src;
        false
    }
}

/// Expose Adreno Vulkan ICD and non-conflicting vendor/odm `.so` dependencies into
/// `dst_vendor_lib64` (`/vendor/lib64`) and missing Adreno/QTI Vulkan deps into
/// `dst_system_lib64` (`/system/lib64`, which recovery's default linker namespace searches).
///
/// NEVER overwrites existing files or protected recovery libraries (`libc.so`, `libm.so`,
/// `libdl.so`, `liblog.so`, `libc++.so`, `libpulih*.so`, etc.).
pub fn expose_adreno_vulkan_libs_into(
    vendor_ro: &Path,
    odm_ro: &Path,
    dst_vendor_lib64: &Path,
    dst_system_lib64: &Path,
) -> usize {
    let mut created = 0usize;
    let src_roots = [vendor_ro.join("lib64"), odm_ro.join("lib64")];

    for src_lib64 in &src_roots {
        if !src_lib64.is_dir() {
            continue;
        }
        // 1. Symlink safe non-conflicting top-level `.so` files into `/vendor/lib64/`,
        //    and missing Adreno/QTI Vulkan deps into `/system/lib64/`.
        if let Ok(entries) = fs::read_dir(src_lib64) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name_os) = path.file_name() else {
                    continue;
                };
                let Some(name) = name_os.to_str() else {
                    continue;
                };
                if !name.ends_with(".so") || is_protected_recovery_lib(name) {
                    continue;
                }
                if !path.is_file() {
                    continue;
                }
                if symlink_lib_if_missing(&path, &dst_vendor_lib64.join(name)) {
                    created += 1;
                }
                if is_adreno_vulkan_system_dep(name)
                    && symlink_lib_if_missing(&path, &dst_system_lib64.join(name))
                {
                    created += 1;
                }
            }
        }

        // 2. Expose `hw/vulkan*.so` (including `vulkan.adreno.so`) into `/vendor/lib64/hw/`.
        let src_hw = src_lib64.join("hw");
        let dst_hw = dst_vendor_lib64.join("hw");
        if let Ok(entries) = fs::read_dir(&src_hw) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with("vulkan") && name.ends_with(".so") && path.is_file() {
                    if symlink_lib_if_missing(&path, &dst_hw.join(name)) {
                        created += 1;
                    }
                }
            }
        }

        // 3. Expose Adreno EGL/GLES libs (`egl/*.so`) into `/vendor/lib64/egl/`
        //    and missing Adreno Vulkan/EGL deps into `/system/lib64/`.
        let src_egl = src_lib64.join("egl");
        let dst_egl = dst_vendor_lib64.join("egl");
        if let Ok(entries) = fs::read_dir(&src_egl) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.ends_with(".so") && !is_protected_recovery_lib(name) && path.is_file() {
                    if symlink_lib_if_missing(&path, &dst_egl.join(name)) {
                        created += 1;
                    }
                    if is_adreno_vulkan_system_dep(name)
                        && symlink_lib_if_missing(&path, &dst_system_lib64.join(name))
                    {
                        created += 1;
                    }
                }
            }
        }
    }

    created
}

/// Stage safe non-colliding symlinks for graphics/Vulkan runtime libraries from
/// `/mnt/system_ro/system/lib64/` (or `/mnt/system_ro/lib64/`) into `dst_system_lib64`
/// (`/system/lib64/`), ONLY when the target does not already exist.
///
/// NEVER overwrites existing recovery files/symlinks and NEVER stages core Bionic/linker
/// binaries (`libc.so`, `libm.so`, `libdl.so`, `linker64`, `ld-android.so`, `libc++.so`).
pub fn expose_system_ro_vulkan_libs_into(system_ro: &Path, dst_system_lib64: &Path) -> usize {
    let mut staged = 0usize;
    let src_dirs = [system_ro.join("system/lib64"), system_ro.join("lib64")];

    for src_dir in &src_dirs {
        if !src_dir.is_dir() {
            continue;
        }
        for &lib_name in SYSTEM_RO_VULKAN_RUNTIME_LIBS {
            if is_strict_core_linker_lib(lib_name) {
                continue;
            }
            let src = src_dir.join(lib_name);
            if !src.is_file() {
                continue;
            }
            if symlink_system_runtime_lib_if_missing(&src, &dst_system_lib64.join(lib_name)) {
                staged += 1;
            }
        }
    }

    staged
}

/// Expose Adreno Vulkan ICD and its non-conflicting dependencies from `/mnt/vendor_ro/lib64`,
/// `/mnt/odm_ro/lib64`, and `/mnt/system_ro/(system/)lib64` into `/vendor/lib64` and
/// (for missing recovery-namespace Vulkan deps) `/system/lib64`.
pub fn expose_adreno_vulkan_libs() -> usize {
    let vendor_staged = expose_adreno_vulkan_libs_into(
        Path::new(VENDOR_RO_MOUNT),
        Path::new(ODM_RO_MOUNT),
        Path::new("/vendor/lib64"),
        Path::new("/system/lib64"),
    );
    let system_staged = expose_system_ro_vulkan_libs_into(
        Path::new(SYSTEM_RO_MOUNT),
        Path::new("/system/lib64"),
    );
    vendor_staged + system_staged
}

/// Ensure KGSL devfreq has a valid non-zero frequency floor after coming up so the GPU
/// stays ready for Vulkan/EGL probes and recovery rendering. Returns active floor in MHz.
pub fn ensure_gpu_freq_floor(sysfs_kgsl: &Path) -> Option<u64> {
    if !sysfs_kgsl.is_dir() {
        return None;
    }
    let avail_raw = fs::read_to_string(sysfs_kgsl.join("devfreq/available_frequencies")).ok()?;
    let mut freqs_hz: Vec<u64> = avail_raw
        .split_whitespace()
        .filter_map(|t| t.parse::<u64>().ok())
        .filter(|&hz| hz > 0)
        .collect();
    freqs_hz.sort_unstable();
    freqs_hz.dedup();
    let lowest_hz = *freqs_hz.first()?;

    let min_path = sysfs_kgsl.join("devfreq/min_freq");
    let cur_min_hz = fs::read_to_string(&min_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    if cur_min_hz < lowest_hz {
        let _ = fs::write(&min_path, format!("{lowest_hz}\n"));
        Some(lowest_hz / 1_000_000)
    } else {
        Some(cur_min_hz / 1_000_000)
    }
}

/// Extract the NUL-terminated `vermagic=` string from raw `.ko` ELF bytes (pure Rust).
/// Prefers `.modinfo`-style NUL-delimited `vermagic=` entries to avoid false hits.
pub fn parse_vermagic_from_bytes(bytes: &[u8]) -> Option<String> {
    const NEEDLE: &[u8] = b"vermagic=";
    let pos = bytes
        .windows(NEEDLE.len())
        .enumerate()
        .find(|&(i, w)| w == NEEDLE && (i == 0 || bytes[i - 1] == 0))
        .map(|(i, _)| i)
        .or_else(|| bytes.windows(NEEDLE.len()).position(|w| w == NEEDLE))?;
    let rest = &bytes[pos + NEEDLE.len()..];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let s = std::str::from_utf8(&rest[..end]).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// Read the `vermagic=` string embedded in a kernel module file on disk.
pub fn read_ko_vermagic(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    parse_vermagic_from_bytes(&bytes)
}

/// Read the running kernel release (`uname -r`) from `/proc/sys/kernel/osrelease`.
pub fn read_kernel_release() -> Option<String> {
    let s = fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Returns `true` when the kernel release token (first whitespace-delimited field of
/// `vermagic`) matches the running kernel release (`uname -r`).
pub fn vermagic_matches_release(vermagic: &str, kernel_release: &str) -> bool {
    vermagic
        .split_whitespace()
        .next()
        .map(|rel| rel == kernel_release.trim())
        .unwrap_or(false)
}

fn alternate_slot_suffix(suf: &str) -> &'static str {
    if suf == "_b" {
        "_a"
    } else {
        "_b"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuDriverState {
    Off,
    Active,
}

/// Live Adreno GPU telemetry read from `/sys/class/kgsl/kgsl-3d0/`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GpuTelemetry {
    pub kgsl_present: bool,
    pub dri_render_present: bool,
    pub model: String,
    pub cur_mhz: u64,
    pub min_mhz: u64,
    pub max_mhz: u64,
    pub temp_tenths_c: i32,
    pub gpu_busy_pct: u32,
    pub governor: String,
    pub available_mhz: Vec<u64>,
}

impl GpuTelemetry {
    pub fn probe(sysfs_kgsl: &Path, dev_kgsl: &Path, dev_render: &Path) -> Self {
        let kgsl_present = dev_kgsl.exists() || sysfs_kgsl.is_dir();
        let dri_render_present = dev_render.exists();
        if !sysfs_kgsl.is_dir() {
            return Self {
                kgsl_present,
                dri_render_present,
                model: if dri_render_present {
                    "DRM/KMS (kgsl OFF - tap Enable GPU)".into()
                } else {
                    "Unavailable".into()
                },
                ..Default::default()
            };
        }

        let read_s = |rel: &str| {
            fs::read_to_string(sysfs_kgsl.join(rel))
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        let read_u64 = |rel: &str| read_s(rel).parse::<u64>().unwrap_or(0);

        let model = {
            let m = read_s("gpu_model");
            if m.is_empty() { "Adreno (kgsl-3d0)".into() } else { m }
        };
        let cur_hz = read_u64("devfreq/cur_freq");
        let min_hz = read_u64("devfreq/min_freq");
        let max_hz = read_u64("devfreq/max_freq");
        let temp_raw = read_s("temp").parse::<i32>().unwrap_or(0);
        // Some kernels expose millidegrees C (e.g. 38500), others tenths C (385).
        let temp_tenths_c = if temp_raw > 1000 { temp_raw / 100 } else { temp_raw };
        let gpu_busy_pct = read_s("gpu_busy_percentage")
            .trim_end_matches('%')
            .trim()
            .parse::<u32>()
            .unwrap_or(0);
        let governor = read_s("devfreq/governor");
        let mut available_mhz: Vec<u64> = read_s("devfreq/available_frequencies")
            .split_whitespace()
            .filter_map(|t| t.parse::<u64>().ok())
            .map(|hz| hz / 1_000_000)
            .collect();
        available_mhz.sort_unstable();
        available_mhz.dedup();

        Self {
            kgsl_present,
            dri_render_present,
            model,
            cur_mhz: cur_hz / 1_000_000,
            min_mhz: min_hz / 1_000_000,
            max_mhz: max_hz / 1_000_000,
            temp_tenths_c,
            gpu_busy_pct,
            governor,
            available_mhz,
        }
    }

    pub fn read_live() -> Self {
        Self::probe(
            Path::new(KGSL_SYSFS),
            Path::new(KGSL_DEV),
            Path::new("/dev/dri/renderD128"),
        )
    }
}

/// Manages lazy zero-bloat Adreno GPU lifecycle in Pulih Recovery.
#[derive(Clone, Debug)]
pub struct GpuManager {
    pub state: GpuDriverState,
    pub ro_vendor_mounted: bool,
    pub ro_vdlkm_mounted: bool,
    pub ro_odm_mounted: bool,
    pub ro_system_mounted: bool,
    pub active_slot_suffix: String,
}

impl Default for GpuManager {
    fn default() -> Self {
        let already_up = Path::new(KGSL_DEV).exists() || Path::new(KGSL_SYSFS).is_dir();
        Self {
            state: if already_up {
                GpuDriverState::Active
            } else {
                GpuDriverState::Off
            },
            ro_vendor_mounted: false,
            ro_vdlkm_mounted: false,
            ro_odm_mounted: false,
            ro_system_mounted: false,
            active_slot_suffix: detect_active_slot_suffix(),
        }
    }
}

/// Expose Adreno GMU / SQE / AQE / ZAP firmware from mounted `vendor_ro` and `odm_ro`
/// into all kernel firmware loader search directories (`/lib/firmware`, `/vendor/firmware`,
/// `/odm/firmware`, and any custom `/sys/module/firmware_class/parameters/path`).
pub fn expose_adreno_firmware(
    vendor_ro: &Path,
    odm_ro: &Path,
    extra_dst_dirs: &[&Path],
) -> usize {
    let src_dirs = [
        vendor_ro.join("firmware"),
        odm_ro.join("firmware"),
        odm_ro.join("firmware/o10u"),
    ];
    let mut dst_dirs: Vec<PathBuf> = extra_dst_dirs.iter().map(|p| p.to_path_buf()).collect();
    if let Ok(custom) = fs::read_to_string("/sys/module/firmware_class/parameters/path") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if !dst_dirs.iter().any(|d| d == &p) {
                dst_dirs.push(p);
            }
        }
    }
    let mut total = 0usize;
    for src in &src_dirs {
        if !src.is_dir() {
            continue;
        }
        for dst in &dst_dirs {
            total += expose_firmware_into_dir(src, dst, ADRENO_FW_PREFIXES);
        }
    }
    total
}

impl GpuManager {
    /// Environment variables passed to GPU-accelerated recovery apps / DOOM ports
    /// so EGL, GLESv2/v3, Vulkan (`vulkan.adreno.so`), and DRM work with zero ramdisk bloat!
    pub fn app_launch_env(&self, width: u32, height: u32, refresh_hz: u32) -> Vec<(String, String)> {
        vec![
            (
                "LD_LIBRARY_PATH".into(),
                format!(
                    "{v}/lib64:{v}/lib64/egl:{v}/lib64/hw:{o}/lib64:/vendor/lib64:/system/lib64",
                    v = VENDOR_RO_MOUNT,
                    o = ODM_RO_MOUNT,
                ),
            ),
            ("PULIH_GPU_KGSL".into(), KGSL_DEV.into()),
            ("PULIH_DRM_CARD".into(), "/dev/dri/card0".into()),
            ("PULIH_DRM_RENDER".into(), "/dev/dri/renderD128".into()),
            ("PULIH_FB_WIDTH".into(), width.to_string()),
            ("PULIH_FB_HEIGHT".into(), height.to_string()),
            ("PULIH_FB_HZ".into(), refresh_hz.to_string()),
            ("SDL_VIDEODRIVER".into(), "kmsdrm".into()),
            ("SDL_AUDIODRIVER".into(), "dummy".into()),
        ]
    }

    /// Enable Adreno GPU (`msm_kgsl.ko`) from active slot's read-only `vendor_dlkm`, `vendor`,
    /// and `odm` (auto-mapped from `super` via `dm-linear` onto dedicated `/mnt/*_ro` paths).
    ///
    /// Strictly verifies ELF `.modinfo` `vermagic=` against `/proc/sys/kernel/osrelease`
    /// with ZERO vermagic bypass!
    pub fn enable_lazy(&mut self) -> Result<GpuTelemetry, String> {
        // Ensure active_slot_suffix is populated from /proc/bootconfig -> cmdline -> getprop
        if self.active_slot_suffix != "_a" && self.active_slot_suffix != "_b" {
            self.active_slot_suffix = detect_active_slot_suffix();
        }
        let mut suf = self.active_slot_suffix.clone();

        if Path::new(KGSL_DEV).exists() && Path::new(KGSL_SYSFS).is_dir() {
            // Even if KGSL is already live, ensure vendor_ro, odm_ro & system_ro are mounted
            // and Adreno/system Vulkan libs are symlinked into /vendor/lib64 and /system/lib64.
            if !Path::new(VENDOR_RO_MOUNT).join("lib64").is_dir() {
                if let Ok(fresh) = mount_super_ro("vendor", &suf, VENDOR_RO_MOUNT) {
                    if fresh {
                        self.ro_vendor_mounted = true;
                    }
                }
            }
            if !Path::new(ODM_RO_MOUNT).join("lib64").is_dir() {
                if let Ok(fresh) = mount_super_ro("odm", &suf, ODM_RO_MOUNT) {
                    if fresh {
                        self.ro_odm_mounted = true;
                    }
                }
            }
            let had_system_ro = is_mounted(SYSTEM_RO_MOUNT);
            let system_ro_ok = ensure_system_ro_mounted().is_ok();
            if system_ro_ok && !had_system_ro {
                self.ro_system_mounted = true;
            }
            let staged = expose_adreno_vulkan_libs();
            eprintln!(
                "pulih-gpu: staged {staged} Vulkan runtime libs into /vendor/lib64 & /system/lib64 (system_ro={system_ro_ok})"
            );
            let _ = ensure_gpu_freq_floor(Path::new(KGSL_SYSFS));
            self.state = GpuDriverState::Active;
            return Ok(GpuTelemetry::read_live());
        }

        let vdlkm_mod_dir = Path::new(VDLKM_RO_MOUNT).join("lib/modules");
        let kgsl_ko_path = vdlkm_mod_dir.join("msm_kgsl.ko");

        // 1. Always map & mount the active slot's vendor_dlkm_<suf> at /mnt/vendor_dlkm_ro
        // (avoids stale /vendor_dlkm ramdisk or wrong-slot vendor_dlkm_a mounts!).
        match mount_super_ro("vendor_dlkm", &suf, VDLKM_RO_MOUNT) {
            Ok(fresh) => {
                if fresh {
                    self.ro_vdlkm_mounted = true;
                }
            }
            Err(e) => {
                return Err(format!("vendor_dlkm{suf} RO mount failed: {e}"));
            }
        }

        if !kgsl_ko_path.exists() {
            return Err(format!(
                "msm_kgsl.ko not found at {} (slot {suf})",
                kgsl_ko_path.display()
            ));
        }

        // 1b. Strictly verify ELF .modinfo vermagic= of /mnt/vendor_dlkm_ro/lib/modules/msm_kgsl.ko
        // against /proc/sys/kernel/osrelease before insmod (ZERO vermagic bypass!).
        if let (Some(krel), Some(vm)) = (read_kernel_release(), read_ko_vermagic(&kgsl_ko_path)) {
            if !vermagic_matches_release(&vm, &krel) {
                // Attempt clean fallback to alternate A/B slot only if active slot's vendor_dlkm
                // genuinely has a different kernel build.
                let alt = alternate_slot_suffix(&suf).to_string();
                let _ = Command::new("/system/bin/umount").arg(VDLKM_RO_MOUNT).status();
                remove_dm_device(&format!("vendor_dlkm{suf}"));
                self.ro_vdlkm_mounted = false;
                if let Ok(fresh) = mount_super_ro("vendor_dlkm", &alt, VDLKM_RO_MOUNT) {
                    if fresh {
                        self.ro_vdlkm_mounted = true;
                    }
                    if let Some(vm2) = read_ko_vermagic(&kgsl_ko_path) {
                        if vermagic_matches_release(&vm2, &krel) {
                            suf = alt;
                            self.active_slot_suffix = suf.clone();
                        } else {
                            return Err(format!(
                                "msm_kgsl.ko vermagic mismatch: slot {suf}='{vm}', slot {alt}='{vm2}' != running kernel '{krel}' (refusing to insmod)"
                            ));
                        }
                    } else {
                        return Err(format!(
                            "msm_kgsl.ko vermagic mismatch: slot {suf}='{vm}' != running kernel '{krel}' (alternate slot {alt} missing vermagic)"
                        ));
                    }
                } else {
                    return Err(format!(
                        "msm_kgsl.ko vermagic mismatch: slot {suf}='{vm}' != running kernel '{krel}' (would fail with Exec format error)"
                    ));
                }
            }
        }

        // 2. Mount active slot's vendor_<suf> -> /mnt/vendor_ro, odm_<suf> -> /mnt/odm_ro,
        // and best-effort system_<suf> -> /mnt/system_ro so Adreno firmware,
        // /mnt/vendor_ro/lib64/hw/vulkan.adreno.so, and libnativewindow.so are accessible!
        if let Ok(fresh) = mount_super_ro("vendor", &suf, VENDOR_RO_MOUNT) {
            if fresh {
                self.ro_vendor_mounted = true;
            }
        }
        if let Ok(fresh) = mount_super_ro("odm", &suf, ODM_RO_MOUNT) {
            if fresh {
                self.ro_odm_mounted = true;
            }
        }
        let had_system_ro = is_mounted(SYSTEM_RO_MOUNT);
        let system_ro_ok = ensure_system_ro_mounted().is_ok();
        if system_ro_ok && !had_system_ro {
            self.ro_system_mounted = true;
        }

        // Expose Adreno GMU / SQE / AQE / ZAP firmware BEFORE insmod!
        let _ = expose_adreno_firmware(
            Path::new(VENDOR_RO_MOUNT),
            Path::new(ODM_RO_MOUNT),
            &[
                Path::new("/lib/firmware"),
                Path::new("/vendor/firmware"),
                Path::new("/odm/firmware"),
            ],
        );

        // Expose Adreno Vulkan ICD (`vulkan.adreno.so`) & non-conflicting vendor/system_ro
        // Vulkan runtime deps into `/vendor/lib64/` and `/system/lib64/`.
        let staged = expose_adreno_vulkan_libs();
        eprintln!(
            "pulih-gpu: staged {staged} Vulkan runtime libs into /vendor/lib64 & /system/lib64 (system_ro={system_ro_ok})"
        );

        // 3. Load Adreno governor + msm_kgsl.ko + all transitive deps strictly from
        // /mnt/vendor_dlkm_ro/lib/modules/modules.dep (never touching stale /vendor_dlkm!).
        let mod_dirs: &[&Path] = &[vdlkm_mod_dir.as_path(), Path::new("/lib/modules")];
        for ko in KGSL_MODULE_ORDER {
            let res = load_module_with_deps(ko, mod_dirs);
            if *ko == "msm_kgsl.ko" {
                res?;
            }
        }

        // Wait briefly for ueventd/sysfs to create /dev/kgsl-3d0 & /sys/class/kgsl/kgsl-3d0
        for _ in 0..10 {
            if Path::new(KGSL_DEV).exists() && Path::new(KGSL_SYSFS).is_dir() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
        }

        let _ = ensure_gpu_freq_floor(Path::new(KGSL_SYSFS));

        self.state = GpuDriverState::Active;
        Ok(GpuTelemetry::read_live())
    }

    /// Cleanly unload `msm_kgsl.ko` and unmount read-only `vendor_dlkm`/`vendor`/`odm`/`system`
    /// before any active-slot OTA flash (anti-brick safety invariant!).
    pub fn disable_safe(&mut self) {
        let _ = Command::new("/system/bin/rmmod").arg("msm_kgsl").status();
        let _ = Command::new("/system/bin/rmmod")
            .arg("governor_gpubw_mon")
            .status();
        let _ = Command::new("/system/bin/rmmod")
            .arg("governor_msm_adreno_tz")
            .status();
        let suf = self.active_slot_suffix.clone();
        if self.ro_vdlkm_mounted {
            let _ = Command::new("/system/bin/umount").arg(VDLKM_RO_MOUNT).status();
            remove_dm_device(&format!("vendor_dlkm{suf}"));
            self.ro_vdlkm_mounted = false;
        }
        if self.ro_vendor_mounted {
            let _ = Command::new("/system/bin/umount").arg(VENDOR_RO_MOUNT).status();
            remove_dm_device(&format!("vendor{suf}"));
            self.ro_vendor_mounted = false;
        }
        if self.ro_odm_mounted {
            let _ = Command::new("/system/bin/umount").arg(ODM_RO_MOUNT).status();
            remove_dm_device(&format!("odm{suf}"));
            self.ro_odm_mounted = false;
        }
        if self.ro_system_mounted {
            let _ = Command::new("/system/bin/umount").arg(SYSTEM_RO_MOUNT).status();
            remove_dm_device(&format!("system{suf}"));
            self.ro_system_mounted = false;
        }
        crate::super_mount::teardown_all_super_ro_mounts();
        self.state = GpuDriverState::Off;
    }

    /// Returns `true` if read-only active-slot mounts are active (used by anti-brick slot guard).
    pub fn holds_active_slot_ro_mounts(&self) -> bool {
        self.ro_vendor_mounted
            || self.ro_vdlkm_mounted
            || self.ro_odm_mounted
            || self.ro_system_mounted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_mock_adreno_kgsl_telemetry_and_doom_launch_env() {
        let tmp = std::env::temp_dir().join(format!("pulih_gpu_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let kgsl = tmp.join("kgsl-3d0");
        fs::create_dir_all(kgsl.join("devfreq")).unwrap();
        fs::write(kgsl.join("gpu_model"), "Adreno825\n").unwrap();
        fs::write(kgsl.join("temp"), "39200\n").unwrap();
        fs::write(kgsl.join("gpu_busy_percentage"), " 12 %\n").unwrap();
        fs::write(kgsl.join("devfreq/cur_freq"), "515000000\n").unwrap();
        fs::write(kgsl.join("devfreq/min_freq"), "150000000\n").unwrap();
        fs::write(kgsl.join("devfreq/max_freq"), "1162000000\n").unwrap();
        fs::write(kgsl.join("devfreq/governor"), "msm-adreno-tz\n").unwrap();
        fs::write(
            kgsl.join("devfreq/available_frequencies"),
            "1162000000 763000000 515000000 300000000 150000000\n",
        )
        .unwrap();

        let t = GpuTelemetry::probe(&kgsl, Path::new("/nonexistent"), Path::new("/nonexistent"));
        assert!(t.kgsl_present);
        assert_eq!(t.model, "Adreno825");
        assert_eq!(t.cur_mhz, 515);
        assert_eq!(t.min_mhz, 150);
        assert_eq!(t.max_mhz, 1162);
        assert_eq!(t.temp_tenths_c, 392);
        assert_eq!(t.gpu_busy_pct, 12);
        assert_eq!(t.available_mhz, vec![150, 300, 515, 763, 1162]);

        let mgr = GpuManager::default();
        let env = mgr.app_launch_env(1280, 2772, 120);
        assert!(env.iter().any(|(k, v)| k == "SDL_VIDEODRIVER" && v == "kmsdrm"));
        assert!(env.iter().any(|(k, v)| k == "LD_LIBRARY_PATH" && v.contains("/mnt/vendor_ro/lib64/egl")));
        assert!(env.iter().any(|(k, v)| k == "PULIH_DRM_CARD" && v == "/dev/dri/card0"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_ko_vermagic_and_detects_slot_mismatch() {
        let mut fake_elf = b"\x7fELF\x02\x01\x01\0some_modinfo\0".to_vec();
        fake_elf.extend_from_slice(
            b"vermagic=6.12.119-Drago-g05ec3718469f SMP preempt mod_unload aarch64\0license=GPL v2\0",
        );
        let vm = parse_vermagic_from_bytes(&fake_elf).expect("vermagic must parse");
        assert_eq!(vm, "6.12.119-Drago-g05ec3718469f SMP preempt mod_unload aarch64");
        assert!(vermagic_matches_release(&vm, "6.12.119-Drago-g05ec3718469f"));
        // Slot A vs Slot B mismatch must be caught before insmod hits ENOEXEC
        assert!(!vermagic_matches_release(&vm, "6.12.119-Drago-g359e25d91a5b"));
        assert_eq!(alternate_slot_suffix("_a"), "_b");
        assert_eq!(alternate_slot_suffix("_b"), "_a");
        assert_eq!(VDLKM_RO_MOUNT, "/mnt/vendor_dlkm_ro");
        assert_eq!(VENDOR_RO_MOUNT, "/mnt/vendor_ro");
        assert_eq!(ODM_RO_MOUNT, "/mnt/odm_ro");
    }

    #[test]
    fn exposes_adreno_firmware_from_vendor_and_odm_into_loader_dirs() {
        let tmp = std::env::temp_dir().join(format!("pulih_adreno_fw_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let vendor_ro = tmp.join("vendor_ro");
        let odm_ro = tmp.join("odm_ro");
        let dst_lib = tmp.join("lib_fw");
        let dst_vendor = tmp.join("vendor_fw");
        let dst_odm = tmp.join("odm_fw");
        fs::create_dir_all(vendor_ro.join("firmware")).unwrap();
        fs::create_dir_all(odm_ro.join("firmware")).unwrap();
        fs::write(vendor_ro.join("firmware/gen80000_sqe.fw"), b"sqe").unwrap();
        fs::write(vendor_ro.join("firmware/gen80000_aqe.fw"), b"aqe").unwrap();
        fs::write(vendor_ro.join("firmware/gen80600_gmu.bin"), b"gmu").unwrap();
        fs::write(odm_ro.join("firmware/gen80000_zap.mbn"), b"zap").unwrap();

        let count = expose_adreno_firmware(
            &vendor_ro,
            &odm_ro,
            &[dst_lib.as_path(), dst_vendor.as_path(), dst_odm.as_path()],
        );
        assert!(count >= 12); // 4 firmware files x 3 destination dirs
        assert!(dst_vendor.join("gen80000_sqe.fw").exists());
        assert!(dst_vendor.join("gen80000_aqe.fw").exists());
        assert!(dst_vendor.join("gen80600_gmu.bin").exists());
        assert!(dst_odm.join("gen80000_zap.mbn").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn exposes_adreno_vulkan_libs_without_overwriting_protected_recovery_libs() {
        let tmp = std::env::temp_dir().join(format!("pulih_adreno_vk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let vendor_ro = tmp.join("vendor_ro");
        let odm_ro = tmp.join("odm_ro");
        let dst_vendor = tmp.join("vendor_lib64");
        let dst_system = tmp.join("system_lib64");

        fs::create_dir_all(vendor_ro.join("lib64/hw")).unwrap();
        fs::create_dir_all(vendor_ro.join("lib64/egl")).unwrap();
        fs::create_dir_all(&dst_system).unwrap();

        // Populate mock vendor_ro Adreno Vulkan stack + conflicting core recovery libs.
        fs::write(vendor_ro.join("lib64/hw/vulkan.adreno.so"), b"vk-icd").unwrap();
        fs::write(vendor_ro.join("lib64/libadreno_utils.so"), b"adreno-utils").unwrap();
        fs::write(vendor_ro.join("lib64/libgsl.so"), b"gsl").unwrap();
        fs::write(vendor_ro.join("lib64/libllvm-glnext.so"), b"llvm-glnext").unwrap();
        fs::write(vendor_ro.join("lib64/libdmabufheap.so"), b"dmabuf").unwrap();
        fs::write(
            vendor_ro.join("lib64/vendor.qti.hardware.display.mapper@4.0.so"),
            b"mapper4",
        )
        .unwrap();
        fs::write(vendor_ro.join("lib64/libunrelated_vendor.so"), b"other").unwrap();
        fs::write(vendor_ro.join("lib64/egl/libEGL_adreno.so"), b"egl").unwrap();
        fs::write(vendor_ro.join("lib64/libc.so"), b"vendor-libc-DO-NOT-USE").unwrap();
        fs::write(vendor_ro.join("lib64/libpulih_fake.so"), b"DO-NOT-USE").unwrap();

        // Pre-existing recovery libs in /system/lib64 must NEVER be overwritten.
        fs::write(dst_system.join("libc.so"), b"recovery-libc").unwrap();
        fs::write(dst_system.join("libgsl.so"), b"existing-gsl").unwrap();

        let count = expose_adreno_vulkan_libs_into(&vendor_ro, &odm_ro, &dst_vendor, &dst_system);
        assert!(count >= 10);

        // ICD & vendor deps symlinked into /vendor/lib64.
        assert!(dst_vendor.join("hw/vulkan.adreno.so").symlink_metadata().is_ok());
        assert!(dst_vendor.join("egl/libEGL_adreno.so").symlink_metadata().is_ok());
        assert!(dst_vendor.join("libadreno_utils.so").symlink_metadata().is_ok());
        assert!(dst_vendor.join("libunrelated_vendor.so").symlink_metadata().is_ok());

        // Missing Vulkan deps symlinked into /system/lib64; unrelated vendor libs are NOT.
        assert!(dst_system.join("libadreno_utils.so").symlink_metadata().is_ok());
        assert!(dst_system.join("libllvm-glnext.so").symlink_metadata().is_ok());
        assert!(dst_system.join("libdmabufheap.so").symlink_metadata().is_ok());
        assert!(dst_system
            .join("vendor.qti.hardware.display.mapper@4.0.so")
            .symlink_metadata()
            .is_ok());
        assert!(dst_system.join("libunrelated_vendor.so").symlink_metadata().is_err());

        // Protected recovery libs & pre-existing files untouched.
        assert_eq!(fs::read(dst_system.join("libc.so")).unwrap(), b"recovery-libc");
        assert_eq!(fs::read(dst_system.join("libgsl.so")).unwrap(), b"existing-gsl");
        assert!(dst_vendor.join("libc.so").symlink_metadata().is_err());
        assert!(dst_vendor.join("libpulih_fake.so").symlink_metadata().is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ensures_gpu_freq_floor_without_lowering_existing_floor() {
        let tmp = std::env::temp_dir().join(format!("pulih_gpu_floor_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let kgsl = tmp.join("kgsl-3d0");
        fs::create_dir_all(kgsl.join("devfreq")).unwrap();
        fs::write(
            kgsl.join("devfreq/available_frequencies"),
            "1162000000 515000000 150000000\n",
        )
        .unwrap();
        fs::write(kgsl.join("devfreq/min_freq"), "0\n").unwrap();

        let floor = ensure_gpu_freq_floor(&kgsl);
        assert_eq!(floor, Some(150));
        assert_eq!(
            fs::read_to_string(kgsl.join("devfreq/min_freq")).unwrap().trim(),
            "150000000"
        );

        // Existing higher floor is preserved.
        fs::write(kgsl.join("devfreq/min_freq"), "515000000\n").unwrap();
        assert_eq!(ensure_gpu_freq_floor(&kgsl), Some(515));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stages_system_ro_vulkan_runtime_libs_without_overwriting_core_libs() {
        let tmp = std::env::temp_dir().join(format!("pulih_sysro_vk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let system_ro = tmp.join("system_ro");
        let vendor_ro = tmp.join("vendor_ro");
        let odm_ro = tmp.join("odm_ro");
        let dst_vendor = tmp.join("vendor_lib64");
        let dst_system = tmp.join("system_lib64");

        fs::create_dir_all(system_ro.join("system/lib64")).unwrap();
        fs::create_dir_all(vendor_ro.join("lib64/egl")).unwrap();
        fs::create_dir_all(&dst_system).unwrap();

        // Populate system_ro with Vulkan runtime libs + core Bionic/linker libs.
        for lib in SYSTEM_RO_VULKAN_RUNTIME_LIBS {
            fs::write(system_ro.join("system/lib64").join(lib), b"sysro-lib").unwrap();
        }
        for core in ["libc.so", "libm.so", "libdl.so", "linker64"] {
            fs::write(
                system_ro.join("system/lib64").join(core),
                b"sysro-core-DO-NOT-STAGE",
            )
            .unwrap();
        }
        fs::write(
            vendor_ro.join("lib64/libadreno_app_profiles.so"),
            b"adreno-profiles",
        )
        .unwrap();
        fs::write(vendor_ro.join("lib64/egl/libEGL_adreno.so"), b"egl-adreno").unwrap();
        fs::write(
            vendor_ro.join("lib64/egl/libGLESv2_adreno.so"),
            b"glesv2-adreno",
        )
        .unwrap();

        // Pre-existing recovery libs in /system/lib64 must NEVER be overwritten.
        fs::write(dst_system.join("libc.so"), b"recovery-libc").unwrap();
        fs::write(dst_system.join("liblog.so"), b"recovery-liblog").unwrap();
        fs::write(dst_system.join("libbase.so"), b"recovery-libbase").unwrap();

        let sys_staged = expose_system_ro_vulkan_libs_into(&system_ro, &dst_system);
        assert_eq!(sys_staged, SYSTEM_RO_VULKAN_RUNTIME_LIBS.len() - 2);

        let vendor_staged =
            expose_adreno_vulkan_libs_into(&vendor_ro, &odm_ro, &dst_vendor, &dst_system);
        assert!(vendor_staged >= 6);

        // Key Vulkan runtime deps staged into /system/lib64.
        assert!(dst_system.join("libnativewindow.so").symlink_metadata().is_ok());
        assert!(dst_system.join("libvulkan.so").symlink_metadata().is_ok());
        assert!(dst_system.join("libvndksupport.so").symlink_metadata().is_ok());
        assert!(dst_system.join("libhidlbase.so").symlink_metadata().is_ok());
        assert!(dst_system.join("libion.so").symlink_metadata().is_ok());
        assert!(dst_system
            .join("android.hardware.graphics.mapper@4.0.so")
            .symlink_metadata()
            .is_ok());
        assert!(dst_system
            .join("android.hardware.graphics.common-V5-ndk.so")
            .symlink_metadata()
            .is_ok());
        assert!(dst_system
            .join("libadreno_app_profiles.so")
            .symlink_metadata()
            .is_ok());
        assert!(dst_system.join("libEGL_adreno.so").symlink_metadata().is_ok());
        assert!(dst_system.join("libGLESv2_adreno.so").symlink_metadata().is_ok());

        // Pre-existing recovery libs untouched; core Bionic/linker libs never staged.
        assert_eq!(fs::read(dst_system.join("libc.so")).unwrap(), b"recovery-libc");
        assert_eq!(
            fs::read(dst_system.join("liblog.so")).unwrap(),
            b"recovery-liblog"
        );
        assert_eq!(
            fs::read(dst_system.join("libbase.so")).unwrap(),
            b"recovery-libbase"
        );
        assert!(dst_system.join("libm.so").symlink_metadata().is_err());
        assert!(dst_system.join("libdl.so").symlink_metadata().is_err());
        assert!(dst_system.join("linker64").symlink_metadata().is_err());

        // Also verify fallback layout `/mnt/system_ro/lib64/` (non-SAR layout).
        let alt_sysro = tmp.join("alt_system_ro");
        let alt_dst = tmp.join("alt_dst_lib64");
        fs::create_dir_all(alt_sysro.join("lib64")).unwrap();
        fs::write(alt_sysro.join("lib64/libnativewindow.so"), b"alt-nw").unwrap();
        assert_eq!(expose_system_ro_vulkan_libs_into(&alt_sysro, &alt_dst), 1);
        assert!(alt_dst.join("libnativewindow.so").symlink_metadata().is_ok());

        let _ = fs::remove_dir_all(&tmp);
    }
}
