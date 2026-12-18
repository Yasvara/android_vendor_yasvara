// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust USB OTG block-device scanner & auto-mounter for Pulih recovery.
//!
//! Strictly filters `/sys/block/sd*` by canonical USB host controller topology
//! (`.ssusb` / `xhci-hcd` / `/usb`) so internal UFS (`sda*`..`sdf*`) is NEVER
//! touched or unmounted.

use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};

pub const OTG_MOUNT_POINT: &str = "/mnt/usbotg";

/// Returns true if a `/sys/block/<dev>` canonical path belongs to a USB host
/// controller (DWC3 `ssusb` / `xhci-hcd` / USB bus) and NOT internal UFS/NVMe.
pub fn is_usb_block_sysfs_path(canon_path: &str) -> bool {
    let lower = canon_path.to_ascii_lowercase();
    if lower.contains("ufshc") || lower.contains("mmcblk") || lower.contains("nvme") {
        return false;
    }
    lower.contains("ssusb") || lower.contains("xhci-hcd") || lower.contains("/usb")
}

/// Checks `/proc/mounts` to see whether `/mnt/usbotg` is currently mounted.
pub fn is_otg_mounted() -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    mounts
        .lines()
        .any(|line| line.split_whitespace().nth(1) == Some(OTG_MOUNT_POINT))
}

/// Discovers candidate USB OTG block device nodes (`/dev/block/sdX1`, ..., `/dev/block/sdX`).
pub fn discover_usb_otg_devices() -> Vec<PathBuf> {
    let mut devs = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return devs;
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("sd"))
        .collect();
    names.sort();

    for name in names {
        let sys_path = Path::new("/sys/block").join(&name);
        let Ok(canon) = fs::canonicalize(&sys_path) else {
            continue;
        };
        let canon_str = canon.to_string_lossy();
        if !is_usb_block_sysfs_path(&canon_str) {
            continue;
        }
        // Prefer numbered partitions (sdX1, sdX2, ...) before whole-disk fallback (sdX)
        let mut parts = Vec::new();
        if let Ok(sub) = fs::read_dir(&sys_path) {
            for e in sub.filter_map(|e| e.ok()) {
                let pname = e.file_name().to_string_lossy().to_string();
                if pname.starts_with(&name) && pname.len() > name.len() {
                    parts.push(pname);
                }
            }
        }
        parts.sort();
        for p in parts {
            for prefix in ["/dev/block", "/dev"] {
                let cand = Path::new(prefix).join(&p);
                if cand.exists() {
                    devs.push(cand);
                    break;
                }
            }
        }
        for prefix in ["/dev/block", "/dev"] {
            let cand = Path::new(prefix).join(&name);
            if cand.exists() {
                devs.push(cand);
                break;
            }
        }
    }
    devs
}

#[cfg(target_os = "android")]
unsafe fn libc_mount(
    src: &str,
    dst: &str,
    fstype: &str,
    flags: u64,
    data: Option<&str>,
) -> Result<(), i32> {
    extern "C" {
        fn mount(
            source: *const std::ffi::c_char,
            target: *const std::ffi::c_char,
            filesystemtype: *const std::ffi::c_char,
            mountflags: std::ffi::c_ulong,
            data: *const std::ffi::c_void,
        ) -> std::ffi::c_int;
    }
    let c_src = CString::new(src).map_err(|_| -22)?;
    let c_dst = CString::new(dst).map_err(|_| -22)?;
    let c_fs = CString::new(fstype).map_err(|_| -22)?;
    let c_data = data.and_then(|d| CString::new(d).ok());
    let data_ptr = c_data
        .as_ref()
        .map(|s| s.as_ptr() as *const std::ffi::c_void)
        .unwrap_or(std::ptr::null());
    let rc = mount(c_src.as_ptr(), c_dst.as_ptr(), c_fs.as_ptr(), flags as _, data_ptr);
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1))
    }
}

#[cfg(target_os = "android")]
unsafe fn libc_umount2(dst: &str, flags: i32) -> Result<(), i32> {
    extern "C" {
        fn umount2(target: *const std::ffi::c_char, flags: std::ffi::c_int) -> std::ffi::c_int;
    }
    let c_dst = CString::new(dst).map_err(|_| -22)?;
    let rc = umount2(c_dst.as_ptr(), flags);
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1))
    }
}

/// Scans for a connected USB OTG mass-storage device and mounts it on `/mnt/usbotg`.
/// Returns `Some(device_and_fs)` if newly mounted (or already mounted), `None` otherwise.
pub fn scan_and_mount_otg() -> Option<String> {
    if is_otg_mounted() {
        // Verify backing device didn't disappear; if no USB block devices exist, lazy-unmount stale mount.
        if discover_usb_otg_devices().is_empty() {
            let _ = unmount_otg();
            return None;
        }
        return Some(format!("{OTG_MOUNT_POINT} (mounted)"));
    }

    let devs = discover_usb_otg_devices();
    if devs.is_empty() {
        return None;
    }

    let _ = fs::create_dir_all(OTG_MOUNT_POINT);

    #[cfg(target_os = "android")]
    {
        const MS_NOATIME: u64 = 1024;
        const MS_NODEV: u64 = 4;
        const MS_NOSUID: u64 = 2;
        const MS_RDONLY: u64 = 1;
        let base_flags = MS_NOATIME | MS_NODEV | MS_NOSUID;

        // Try native kernel filesystems in priority order: exFAT, FAT32, NTFS3, ext4, f2fs
        let fs_specs: &[(&str, Option<&str>)] = &[
            ("exfat", Some("iocharset=utf8,umask=0000")),
            ("vfat", Some("utf8,umask=0000")),
            ("ntfs3", Some("iocharset=utf8,umask=0000,force")),
            ("ext4", None),
            ("f2fs", None),
        ];

        for dev in &devs {
            let dev_s = dev.to_string_lossy();
            for &(fstype, opts) in fs_specs {
                // First try RW, then fall back to RO (e.g. dirty NTFS/exFAT volume)
                if unsafe { libc_mount(&dev_s, OTG_MOUNT_POINT, fstype, base_flags, opts) }.is_ok()
                {
                    return Some(format!("{dev_s} ({fstype} rw) -> {OTG_MOUNT_POINT}"));
                }
                if unsafe {
                    libc_mount(&dev_s, OTG_MOUNT_POINT, fstype, base_flags | MS_RDONLY, opts)
                }
                .is_ok()
                {
                    return Some(format!("{dev_s} ({fstype} ro) -> {OTG_MOUNT_POINT}"));
                }
            }
        }
    }

    None
}

/// Unmounts `/mnt/usbotg` cleanly (falling back to MNT_DETACH if busy).
pub fn unmount_otg() -> bool {
    #[cfg(target_os = "android")]
    {
        const MNT_DETACH: i32 = 2;
        if unsafe { libc_umount2(OTG_MOUNT_POINT, 0) }.is_ok() {
            return true;
        }
        unsafe { libc_umount2(OTG_MOUNT_POINT, MNT_DETACH) }.is_ok()
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = CString::new(OTG_MOUNT_POINT);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usb_sysfs_filter_accepts_ssusb_and_rejects_ufs() {
        assert!(is_usb_block_sysfs_path(
            "/sys/devices/platform/soc/a600000.ssusb/a600000.dwc3/xhci-hcd.1.auto/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0/block/sdg"
        ));
        assert!(is_usb_block_sysfs_path(
            "/sys/devices/platform/soc/xhci-hcd.0.auto/usb1/1-1/block/sdh"
        ));
        assert!(!is_usb_block_sysfs_path(
            "/sys/devices/platform/soc/1d84000.ufshc/host0/target0:0:0/0:0:0:0/block/sda"
        ));
        assert!(!is_usb_block_sysfs_path(
            "/sys/devices/platform/soc/1d84000.ufshc/host0/target0:0:0/0:0:0:4/block/sde"
        ));
    }
}
