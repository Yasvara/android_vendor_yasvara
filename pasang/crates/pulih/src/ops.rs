// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Real recovery execution engine for Pulih:
//! - Clean USB gadget mode transitions (`sys.usb.config=none` -> target)
//! - Standard AOSP `minadbd --socket_fd` ADB sideload (`COMD`/`STAT` 8-byte IPC + FUSE `/sideload/package.zip`)
//! - Safe partition wipe & `/data` formatting (`make_f2fs` / `mke2fs`)
//! - Real partition backup & restore (1 MiB buffered I/O + optional gzip + manifest)

use pasang_core::safety::validate_wipe_or_format;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[cfg(target_os = "android")]
const FUSE_SIDELOAD_HOST_PATHNAME: &str = "/sideload/package.zip";
#[cfg(target_os = "android")]
const FUSE_SIDELOAD_HOST_EXIT_PATHNAME: &str = "/sideload/exit";
const MINADBD_CMD_PREFIX: &[u8; 4] = b"COMD";
const MINADBD_STAT_PREFIX: &[u8; 4] = b"STAT";

fn getprop_trimmed(key: &str) -> String {
    Command::new("/system/bin/getprop")
        .arg(key)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn wait_for_usb_state(target: &str, timeout_ms: u64) {
    let steps = (timeout_ms / 50).max(1);
    for _ in 0..steps {
        if getprop_trimmed("sys.usb.state") == target {
            if target != "none" || getprop_trimmed("init.svc.adbd") != "running" {
                return;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Safely switches `sys.usb.config` by transitioning through `none` first and waiting
/// for `sys.usb.state=none` (and `adbd` stopped) so ConfigFS/FunctionFS unbinds cleanly
/// without UDC or `/dev/usb-ffs/adb/ep0` EBUSY errors.
pub fn set_usb_config_clean(mode: &str) {
    let _ = Command::new("/system/bin/setprop")
        .args(["sys.usb.config", "none"])
        .status();
    wait_for_usb_state("none", 3000);
    if mode != "none" {
        let _ = Command::new("/system/bin/setprop")
            .args(["sys.usb.config", mode])
            .status();
    }
}

static RECOVERY_SOCKET_WAKE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static RECOVERY_SOCKET_STARTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Returns `true` (and clears the flag) if `fastbootd` requested switching back to
/// recovery UI via `/dev/socket/recovery` (`fastboot reboot recovery`).
pub fn take_recovery_socket_wake() -> bool {
    RECOVERY_SOCKET_WAKE.swap(false, std::sync::atomic::Ordering::AcqRel)
}

/// Spawns a background listener on Android's init-provisioned `/dev/socket/recovery`
/// (`ANDROID_SOCKET_recovery` env var) so `fastboot reboot recovery` from `fastbootd`
/// succeeds (`OKAY`) instead of failing with `Unable to reboot to recovery`.
pub fn spawn_android_recovery_socket_listener() {
    #[cfg(unix)]
    {
        use std::io::Read as _;
        use std::os::unix::io::FromRawFd;
        use std::os::unix::net::UnixListener;

        if RECOVERY_SOCKET_STARTED.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        let Ok(fd_str) = std::env::var("ANDROID_SOCKET_recovery") else {
            return;
        };
        let Ok(fd) = fd_str.trim().parse::<std::ffi::c_int>() else {
            return;
        };
        if fd < 0 {
            return;
        }
        extern "C" {
            fn listen(sockfd: std::ffi::c_int, backlog: std::ffi::c_int) -> std::ffi::c_int;
        }
        // `init` creates and binds `/dev/socket/recovery` but leaves `listen()` to recovery.
        unsafe {
            let _ = listen(fd, 4);
        }
        let listener = unsafe { UnixListener::from_raw_fd(fd) };
        let _ = std::thread::Builder::new()
            .name("pulih-rec-sock".into())
            .spawn(move || {
                for stream in listener.incoming().flatten() {
                    let mut stream = stream;
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 4];
                    if let Ok(n) = stream.read(&mut buf) {
                        if n > 0 && buf[0] == b'r' {
                            // Give fastbootd 150ms to flush `OKAY Rebooting to recovery` to USB host
                            // before tearing down ffs.fastboot and stopping fastbootd.
                            std::thread::sleep(std::time::Duration::from_millis(150));
                            let _ = Command::new("/system/bin/setprop")
                                .args(["ctl.stop", "fastbootd"])
                                .status();
                            set_usb_config_clean("mtp,adb");
                            RECOVERY_SOCKET_WAKE.store(true, std::sync::atomic::Ordering::Release);
                        }
                    }
                }
            });
    }
}

/// Switches recovery cleanly into userspace `fastbootd` managed by `init` (`service fastbootd`
/// in `u:r:fastbootd:s0`). Never double-spawns `/system/bin/fastbootd` directly alongside `init`,
/// which would race on `/dev/usb-ffs/fastboot/ep0` and break USB enumeration.
///
/// When `wait_for_exit` is true (e.g. BCB `boot-fastboot` or `--fastboot` CLI), keeps the
/// recovery process alive while `init.svc.fastbootd` is running so `init` does not respawn
/// `service recovery` and clobber `sys.usb.config` back to `mtp,adb`.
pub fn enter_fastbootd_service(wait_for_exit: bool) {
    // CRITICAL: Release all read-only super/dm-linear mounts (vendor_dlkm, vendor, odm,
    // system) before starting fastbootd so CreateLogicalPartition(..., force_writable=true)
    // never fails with ENOENT/EBUSY when flashing logical partitions!
    crate::super_mount::teardown_all_super_ro_mounts();
    set_usb_config_clean("fastboot");
    // Wait up to 3s for init's `on property:sys.usb.config=fastboot` to start `service fastbootd`.
    let start_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < start_deadline {
        if getprop_trim("init.svc.fastbootd").as_deref() == Some("running") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !wait_for_exit {
        return;
    }
    // Block cleanly until fastbootd exits or `fastboot reboot recovery` wakes us.
    loop {
        if RECOVERY_SOCKET_WAKE.load(std::sync::atomic::Ordering::Acquire) {
            break;
        }
        match getprop_trim("init.svc.fastbootd").as_deref() {
            Some("running") | Some("restarting") => {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            _ => break,
        }
    }
}

fn getprop_trim(key: &str) -> Option<String> {
    Command::new("/system/bin/getprop")
        .arg(key)
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Reads the active A/B slot suffix (`_a` or `_b`) from `/proc/cmdline`.
pub fn active_slot_suffix() -> String {
    fs::read_to_string("/proc/cmdline")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .find(|t| t.starts_with("androidboot.slot_suffix="))
                .map(|t| t.trim_start_matches("androidboot.slot_suffix=").to_string())
        })
        .filter(|s| s == "_a" || s == "_b")
        .unwrap_or_else(|| "_a".to_string())
}

/// Parses an 8-byte AOSP `minadbd` command frame (`"COMD" + u32_le`).
pub fn parse_minadbd_cmd(frame: &[u8; 8]) -> Option<u32> {
    if &frame[0..4] != MINADBD_CMD_PREFIX {
        return None;
    }
    Some(u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]))
}

/// Encodes an 8-byte AOSP `minadbd` status frame (`"STAT" + u32_le`).
pub fn encode_minadbd_stat(success: bool) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(MINADBD_STAT_PREFIX);
    let code: u32 = if success { 0 } else { 1 };
    out[4..8].copy_from_slice(&code.to_le_bytes());
    out
}

/// Runs the real AOSP `minadbd --socket_fd` sideload session and installs
/// `/sideload/package.zip` via `pasang install`.
#[cfg(target_os = "android")]
pub fn run_adb_sideload(auto_reboot: bool, pasang_bin: &str) -> Result<String, String> {
    let never = std::sync::atomic::AtomicBool::new(false);
    run_adb_sideload_cancelable(auto_reboot, pasang_bin, &never)
}

/// Cancelable variant of `run_adb_sideload` designed to run on a background thread
/// without freezing the Pulih UI loop. Polls `cancel` every 200ms via `poll(2)`.
#[cfg(target_os = "android")]
pub fn run_adb_sideload_cancelable(
    auto_reboot: bool,
    pasang_bin: &str,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<String, String> {
    use std::os::unix::io::{FromRawFd, RawFd};
    use std::sync::atomic::Ordering;

    #[repr(C)]
    struct PollFd {
        fd: std::ffi::c_int,
        events: i16,
        revents: i16,
    }
    const POLLIN: i16 = 0x0001;
    extern "C" {
        fn socketpair(
            domain: std::ffi::c_int,
            ty: std::ffi::c_int,
            protocol: std::ffi::c_int,
            sv: *mut std::ffi::c_int,
        ) -> std::ffi::c_int;
        fn fcntl(fd: std::ffi::c_int, cmd: std::ffi::c_int, ...) -> std::ffi::c_int;
        fn close(fd: std::ffi::c_int) -> std::ffi::c_int;
        fn poll(fds: *mut PollFd, nfds: usize, timeout: std::ffi::c_int) -> std::ffi::c_int;
    }
    const AF_UNIX: std::ffi::c_int = 1;
    const SOCK_STREAM: std::ffi::c_int = 1;
    const F_SETFD: std::ffi::c_int = 2;
    const FD_CLOEXEC: std::ffi::c_int = 1;

    // 1. Unbind USB gadget & stop adbd/pulih_mtpd cleanly before spawning minadbd
    //    so /dev/usb-ffs/adb/ep0 is completely free (prevents immediate minadbd EBUSY crash).
    set_usb_config_clean("none");
    let _ = fs::create_dir_all("/sideload");

    let mut fds = [-1i32; 2];
    if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, fds.as_mut_ptr()) } != 0 {
        set_usb_config_clean("mtp,adb");
        return Err("socketpair(AF_UNIX) failed".into());
    }
    let parent_fd: RawFd = fds[0];
    let child_fd: RawFd = fds[1];
    // Mark parent_fd CLOEXEC, keep child_fd inheritable by minadbd
    unsafe {
        fcntl(parent_fd, F_SETFD, FD_CLOEXEC);
        fcntl(child_fd, F_SETFD, 0);
    }

    // 2. Spawn minadbd BEFORE setting sys.usb.config=sideload (matches AOSP adb_install.cpp:
    //    init waits for sys.usb.ffs.ready=1 which minadbd sets after opening ffs.adb/ep0).
    let mut child = match Command::new("/system/bin/minadbd")
        .args(["--socket_fd", &child_fd.to_string()])
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            unsafe {
                close(parent_fd);
                close(child_fd);
            }
            set_usb_config_clean("mtp,adb");
            return Err(format!("failed to spawn minadbd: {e}"));
        }
    };
    unsafe {
        close(child_fd);
    }

    let _ = Command::new("/system/bin/setprop")
        .args(["sys.usb.config", "sideload"])
        .status();
    wait_for_usb_state("sideload", 3000);

    let mut sock = unsafe { File::from_raw_fd(parent_fd) };
    let mut frame = [0u8; 8];
    let mut summary = "Sideload ended without package".to_string();

    loop {
        if cancel.load(Ordering::Relaxed) {
            summary = "Sideload cancelled".to_string();
            break;
        }
        let mut pfd = PollFd {
            fd: parent_fd,
            events: POLLIN,
            revents: 0,
        };
        let prc = unsafe { poll(&mut pfd as *mut PollFd, 1, 200) };
        if prc == 0 {
            continue;
        }
        if prc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if sock.read_exact(&mut frame).is_err() {
            break;
        }
        let Some(cmd) = parse_minadbd_cmd(&frame) else {
            break;
        };
        match cmd {
            0 => {
                // MinadbdCommand::kInstall
                let mut found = false;
                for _ in 0..30 {
                    if Path::new(FUSE_SIDELOAD_HOST_PATHNAME).exists() {
                        found = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                let ok = if found {
                    let st = Command::new(pasang_bin)
                        .args(["install", FUSE_SIDELOAD_HOST_PATHNAME])
                        .status();
                    match st {
                        Ok(s) if s.success() => {
                            summary = "Sideload install succeeded".into();
                            true
                        }
                        Ok(s) => {
                            summary = format!("Sideload install failed (exit {:?})", s.code());
                            false
                        }
                        Err(e) => {
                            summary = format!("Failed to invoke pasang: {e}");
                            false
                        }
                    }
                } else {
                    summary = "Timed out waiting for /sideload/package.zip".into();
                    false
                };
                // Signal FUSE sideload provider to exit
                let _ = fs::metadata(FUSE_SIDELOAD_HOST_EXIT_PATHNAME);
                let _ = sock.write_all(&encode_minadbd_stat(ok));
                if ok && auto_reboot {
                    let _ = Command::new("/system/bin/setprop")
                        .args(["sys.powerctl", "reboot"])
                        .status();
                }
                break;
            }
            7 => {
                // kWipeCache
                let ok = execute_wipe("cache", None).is_ok();
                let _ = sock.write_all(&encode_minadbd_stat(ok));
            }
            8 => {
                // kWipeData
                let ok = execute_wipe("data", None).is_ok();
                let _ = sock.write_all(&encode_minadbd_stat(ok));
            }
            9 => {
                // kNoOp
                let _ = sock.write_all(&encode_minadbd_stat(true));
            }
            _ => {
                let _ = sock.write_all(&encode_minadbd_stat(false));
                break;
            }
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    set_usb_config_clean("mtp,adb");
    Ok(summary)
}

#[cfg(not(target_os = "android"))]
pub fn run_adb_sideload(_auto_reboot: bool, _pasang_bin: &str) -> Result<String, String> {
    Ok("Host stub: sideload ready".into())
}

#[cfg(not(target_os = "android"))]
pub fn run_adb_sideload_cancelable(
    _auto_reboot: bool,
    _pasang_bin: &str,
    _cancel: &std::sync::atomic::AtomicBool,
) -> Result<String, String> {
    Ok("Host stub: sideload ready".into())
}

#[cfg(target_os = "android")]
fn clear_dir_except(dir: &Path, keep_names: &[&str]) -> Result<usize, String> {
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut removed = 0usize;
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in rd.filter_map(|e| e.ok()) {
        let name = entry.file_name().to_string_lossy().to_string();
        if keep_names.iter().any(|&k| k == name) {
            continue;
        }
        let p = entry.path();
        let res = if p.is_dir() && !p.is_symlink() {
            fs::remove_dir_all(&p)
        } else {
            fs::remove_file(&p)
        };
        if res.is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Executes a validated wipe or format operation.
pub fn execute_wipe(target: &str, fs_type: Option<&str>) -> Result<String, String> {
    let norm = target.trim().to_ascii_lowercase();
    let guard_name = match norm.as_str() {
        "format_data" | "format-data" | "userdata" => "data",
        "dalvik" | "dalvik-cache" | "art" => "dalvik",
        other => other,
    };
    validate_wipe_or_format(guard_name).map_err(|e| e.to_string())?;

    #[cfg(not(target_os = "android"))]
    {
        return Ok(format!("Host dry-run wipe '{norm}' (fs={fs_type:?})"));
    }

    #[cfg(target_os = "android")]
    match norm.as_str() {
        "dalvik" | "dalvik-cache" | "art" => {
            let n = clear_dir_except(Path::new("/data/dalvik-cache"), &[])?;
            Ok(format!("Wiped Dalvik/ART cache ({n} entries)"))
        }
        "cache" => {
            let n1 = clear_dir_except(Path::new("/cache"), &[]).unwrap_or(0);
            let n2 = clear_dir_except(Path::new("/data/cache"), &[]).unwrap_or(0);
            Ok(format!("Wiped cache ({} entries)", n1 + n2))
        }
        "metadata" => {
            // Preserve /metadata/yasvara so adb_keys and recovery theme survive!
            let n = clear_dir_except(Path::new("/metadata"), &["yasvara", "lost+found"])?;
            Ok(format!("Wiped /metadata ({n} entries, preserved adb_keys)"))
        }
        "data" => {
            // Standard factory reset: preserve /data/media (Internal Storage)
            let n = clear_dir_except(Path::new("/data"), &["media"])?;
            Ok(format!("Factory reset /data ({n} entries, preserved /data/media)"))
        }
        "format_data" | "format-data" | "userdata" => {
            let _ = Command::new("/system/bin/umount").arg("-l").arg("/data").status();
            let blk = "/dev/block/bootdevice/by-name/userdata";
            let fstype = fs_type.unwrap_or("f2fs").to_ascii_lowercase();
            let status = if fstype == "ext4" {
                Command::new("/system/bin/mke2fs")
                    .args(["-t", "ext4", "-F", blk])
                    .status()
            } else {
                Command::new("/system/bin/make_f2fs")
                    .args([
                        "-f",
                        "-O",
                        "extra_attr,inode_checksum,sb_checksum,compression",
                        blk,
                    ])
                    .status()
            };
            match status {
                Ok(s) if s.success() => Ok(format!("Formatted /data as {fstype}")),
                Ok(s) => Err(format!("Format {fstype} failed (exit {:?})", s.code())),
                Err(e) => Err(format!("Failed to run formatter ({fstype}): {e}")),
            }
        }
        other => Err(format!("Unsupported wipe target '{other}'")),
    }
}

fn resolve_partition_block(part: &str, slot: &str) -> Option<PathBuf> {
    let base = Path::new("/dev/block/by-name");
    let slotted = base.join(format!("{part}{slot}"));
    if slotted.exists() {
        return Some(slotted);
    }
    let unslotted = base.join(part);
    if unslotted.exists() {
        return Some(unslotted);
    }
    None
}

/// Returns the preferred backup root (`/mnt/usbotg/Pulih/Backups` if OTG is mounted, else `/sdcard/Pulih/Backups`).
pub fn default_backup_root() -> PathBuf {
    if crate::otg::is_otg_mounted() {
        PathBuf::from("/mnt/usbotg/Pulih/Backups")
    } else {
        PathBuf::from("/sdcard/Pulih/Backups")
    }
}

/// Lists real backup snapshot directories from `/sdcard/Pulih/Backups` and `/mnt/usbotg/Pulih/Backups`.
pub fn list_real_backups() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for root in ["/sdcard/Pulih/Backups", "/mnt/usbotg/Pulih/Backups"] {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for e in rd.filter_map(|e| e.ok()) {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let mut total: u64 = 0;
            let mut count: usize = 0;
            if let Ok(files) = fs::read_dir(&p) {
                for f in files.filter_map(|f| f.ok()) {
                    if let Ok(md) = f.metadata() {
                        if md.is_file() {
                            total += md.len();
                            count += 1;
                        }
                    }
                }
            }
            let mb = total as f64 / (1024.0 * 1024.0);
            let tag = if root.starts_with("/mnt/usbotg") { "OTG" } else { "INT" };
            out.push((name, format!("{mb:.1} MB | {count} files ({tag})")));
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out
}

/// Backs up selected partitions into `out_dir` using 1 MiB buffered streaming (+ optional gzip).
pub fn execute_backup(
    out_dir: &Path,
    targets: &[String],
    compress: bool,
) -> Result<String, String> {
    if targets.is_empty() {
        return Err("No partitions selected for backup".into());
    }
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    let slot = active_slot_suffix();
    let mut manifest = String::new();
    let mut backed_up = 0usize;

    for raw_t in targets {
        let part = raw_t.trim().to_ascii_lowercase();
        if part == "data" {
            let archive = out_dir.join("data.tar.gz");
            let st = Command::new("/system/bin/tar")
                .args([
                    "-czf",
                    &archive.to_string_lossy(),
                    "--exclude=./media",
                    "-C",
                    "/data",
                    ".",
                ])
                .status()
                .map_err(|e| format!("tar /data failed: {e}"))?;
            if !st.success() {
                return Err(format!("tar /data exited {:?}", st.code()));
            }
            let sz = fs::metadata(&archive).map(|m| m.len()).unwrap_or(0);
            manifest.push_str(&format!("data.tar.gz {sz}\n"));
            backed_up += 1;
            continue;
        }

        let Some(blk) = resolve_partition_block(&part, &slot) else {
            continue;
        };
        let mut src = BufReader::with_capacity(
            1024 * 1024,
            File::open(&blk).map_err(|e| format!("open {}: {e}", blk.display()))?,
        );
        if compress {
            let dst_path = out_dir.join(format!("{part}.img.gz"));
            let dst_file = File::create(&dst_path)
                .map_err(|e| format!("create {}: {e}", dst_path.display()))?;
            let mut gz = Command::new("/system/bin/gzip")
                .arg("-1")
                .stdin(Stdio::piped())
                .stdout(Stdio::from(dst_file))
                .spawn()
                .map_err(|e| format!("spawn gzip: {e}"))?;
            if let Some(mut stdin) = gz.stdin.take() {
                let mut buf = vec![0u8; 1024 * 1024];
                loop {
                    let n = src.read(&mut buf).map_err(|e| format!("read {part}: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    stdin
                        .write_all(&buf[..n])
                        .map_err(|e| format!("gzip write {part}: {e}"))?;
                }
            }
            let st = gz.wait().map_err(|e| format!("wait gzip: {e}"))?;
            if !st.success() {
                return Err(format!("gzip {part} exited {:?}", st.code()));
            }
            let sz = fs::metadata(&dst_path).map(|m| m.len()).unwrap_or(0);
            manifest.push_str(&format!("{part}.img.gz {sz}\n"));
        } else {
            let dst_path = out_dir.join(format!("{part}.img"));
            let mut dst = BufWriter::with_capacity(
                1024 * 1024,
                File::create(&dst_path)
                    .map_err(|e| format!("create {}: {e}", dst_path.display()))?,
            );
            let copied = std::io::copy(&mut src, &mut dst)
                .map_err(|e| format!("copy {part}: {e}"))?;
            dst.flush().map_err(|e| format!("flush {part}: {e}"))?;
            let _ = dst.get_ref().sync_data();
            manifest.push_str(&format!("{part}.img {copied}\n"));
        }
        backed_up += 1;
    }

    let _ = fs::write(out_dir.join("manifest.txt"), manifest);
    Ok(format!(
        "Backed up {backed_up} partition(s) -> {}",
        out_dir.display()
    ))
}

/// Restores backed-up `.img` / `.img.gz` / `data.tar.gz` files from `snapshot_dir`.
pub fn execute_restore(snapshot_dir: &Path) -> Result<String, String> {
    if !snapshot_dir.is_dir() {
        return Err(format!("Backup dir not found: {}", snapshot_dir.display()));
    }
    let slot = active_slot_suffix();
    let mut restored = 0usize;

    let rd = fs::read_dir(snapshot_dir)
        .map_err(|e| format!("read_dir {}: {e}", snapshot_dir.display()))?;
    for entry in rd.filter_map(|e| e.ok()) {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        if fname == "data.tar.gz" {
            let st = Command::new("/system/bin/tar")
                .args(["-xzf", &p.to_string_lossy(), "-C", "/data"])
                .status()
                .map_err(|e| format!("tar restore /data failed: {e}"))?;
            if !st.success() {
                return Err(format!("tar restore /data exited {:?}", st.code()));
            }
            restored += 1;
            continue;
        }
        let (part, is_gz) = if let Some(s) = fname.strip_suffix(".img.gz") {
            (s, true)
        } else if let Some(s) = fname.strip_suffix(".img") {
            (s, false)
        } else {
            continue;
        };
        let Some(blk) = resolve_partition_block(part, &slot) else {
            continue;
        };
        let mut dst = OpenOptions::new()
            .write(true)
            .open(&blk)
            .map_err(|e| format!("open {} rw: {e}", blk.display()))?;
        let part_len = dst.seek(SeekFrom::End(0)).unwrap_or(0);
        dst.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek {}: {e}", blk.display()))?;

        if is_gz {
            let mut gz = Command::new("/system/bin/gzip")
                .args(["-dc", &p.to_string_lossy()])
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|e| format!("spawn gzip -dc: {e}"))?;
            let mut written = 0u64;
            if let Some(mut stdout) = gz.stdout.take() {
                let mut buf = vec![0u8; 1024 * 1024];
                loop {
                    let n = stdout
                        .read(&mut buf)
                        .map_err(|e| format!("read gz {part}: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    if part_len > 0 && written + n as u64 > part_len {
                        let _ = gz.kill();
                        return Err(format!("{fname} exceeds {part} size ({part_len} B)"));
                    }
                    dst.write_all(&buf[..n])
                        .map_err(|e| format!("write {part}: {e}"))?;
                    written += n as u64;
                }
            }
            let st = gz.wait().map_err(|e| format!("wait gzip: {e}"))?;
            if !st.success() {
                return Err(format!("gzip -dc {fname} exited {:?}", st.code()));
            }
        } else {
            let src_len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            if part_len > 0 && src_len > part_len {
                return Err(format!("{fname} ({src_len} B) exceeds {part} ({part_len} B)"));
            }
            let mut src = BufReader::with_capacity(
                1024 * 1024,
                File::open(&p).map_err(|e| format!("open {}: {e}", p.display()))?,
            );
            std::io::copy(&mut src, &mut dst).map_err(|e| format!("restore {part}: {e}"))?;
        }
        dst.sync_all().map_err(|e| format!("sync {part}: {e}"))?;
        restored += 1;
    }

    Ok(format!(
        "Restored {restored} partition(s) from {}",
        snapshot_dir.display()
    ))
}


fn is_critical_boot_log_line(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    low.contains("init:")
        || low.contains("modprobe")
        || low.contains("wait_for_prop")
        || low.contains("panic")
        || low.contains("kernel panic")
        || low.contains("unable to handle")
        || low.contains("unhandled fault")
        || low.contains("call trace:")
        || low.contains("bug:")
        || low.contains("oops")
        || low.contains("serror")
        || low.contains("pc :")
        || low.contains("lr :")
        || low.contains("watchdog")
        || low.contains("warning:")
        || low.contains("avc:")
        || low.contains("fatal")
        || low.contains("crash")
        || low.contains("killed")
        || low.contains("deadlock")
}

/// Captures kernel/init crash & deadlock logs from `/sys/fs/pstore/`
/// (`console-ramoops-*`, `dmesg-ramoops-*`, `pmsg-ramoops-*`), `mtdoops`
/// (`/dev/block/by-name/oops`), AND smart boot-watchdog dumps from
/// `/metadata/yasvara/boot_fail/` into `/tmp/last_boot/` and
/// `/sdcard/Pulih/last_boot/`, returning a concise summary for Pulih's trace log.
pub fn capture_last_boot_logs() -> Vec<String> {
    let mut summary = Vec::new();
    let tmp_dir = Path::new("/tmp/last_boot");
    let sd_dir = Path::new("/sdcard/Pulih/last_boot");
    let _ = fs::create_dir_all(tmp_dir);
    let sd_ok = Path::new("/sdcard").is_dir() && fs::create_dir_all(sd_dir).is_ok();

    let mut copied = Vec::new();
    let mut watchdog_lines = Vec::new();
    let mut pstore_lines = Vec::new();
    let mut mtdoops_lines = Vec::new();

    // 1. Capture smart boot-watchdog dump from unencrypted `/metadata/yasvara/boot_fail/`.
    let bf_dir = Path::new("/metadata/yasvara/boot_fail");
    if let Ok(rd) = fs::read_dir(bf_dir) {
        let mut bf_copied = Vec::new();
        for entry in rd.filter_map(|e| e.ok()) {
            let src = entry.path();
            if !src.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(bytes) = fs::read(&src) else { continue };
            if bytes.is_empty() {
                continue;
            }
            let dst_name = format!("watchdog_{name}");
            let _ = fs::write(tmp_dir.join(&dst_name), &bytes);
            if sd_ok {
                let _ = fs::write(sd_dir.join(&dst_name), &bytes);
            }
            bf_copied.push(format!("{name} ({} KB)", (bytes.len() + 1023) / 1024));
            if name == "reason.txt" {
                for line in String::from_utf8_lossy(&bytes).lines().take(6) {
                    if !line.trim().is_empty() {
                        summary.push(format!("[watchdog] {line}"));
                    }
                }
            } else if name == "dmesg.log" || name == "logcat.log" {
                for line in String::from_utf8_lossy(&bytes).lines() {
                    if is_critical_boot_log_line(line) {
                        watchdog_lines.push(line.to_string());
                    }
                }
            }
        }
        if !bf_copied.is_empty() {
            summary.insert(
                0,
                format!(
                    "[watchdog] Auto-captured {} -> /tmp/last_boot{}",
                    bf_copied.join(", "),
                    if sd_ok { " & /sdcard/Pulih/last_boot" } else { "" }
                ),
            );
        }
    }

    // 2. Capture kernel/early-boot ramoops from `/sys/fs/pstore/`.
    let pstore = Path::new("/sys/fs/pstore");
    if let Ok(rd) = fs::read_dir(pstore) {
        for entry in rd.filter_map(|e| e.ok()) {
            let src = entry.path();
            if !src.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(bytes) = fs::read(&src) else {
                continue;
            };
            if bytes.is_empty() {
                continue;
            }
            let _ = fs::write(tmp_dir.join(&name), &bytes);
            if sd_ok {
                let _ = fs::write(sd_dir.join(&name), &bytes);
            }
            copied.push(format!("{name} ({} KB)", (bytes.len() + 1023) / 1024));

            if name.contains("console-ramoops") || name.contains("dmesg-ramoops") {
                let text = String::from_utf8_lossy(&bytes);
                for line in text.lines() {
                    if is_critical_boot_log_line(line) {
                        pstore_lines.push(line.to_string());
                    }
                }
            }
        }
    }

    if !copied.is_empty() {
        summary.push(format!(
            "[pstore] Saved {} -> /tmp/last_boot{}",
            copied.join(", "),
            if sd_ok { " & /sdcard/Pulih/last_boot" } else { "" }
        ));
    }

    // 3. Capture kernel `mtdoops` panic dump from `/dev/block/by-name/oops` (if non-empty/non-0xFF).
    const OOPS_CANDIDATES: &[&str] = &[
        "/dev/block/by-name/oops",
        "/dev/block/bootdevice/by-name/oops",
    ];
    for cand in OOPS_CANDIDATES {
        let p = Path::new(cand);
        if !p.exists() {
            continue;
        }
        if let Ok(mut f) = fs::File::open(p) {
            use std::io::Read as _;
            let mut raw = vec![0u8; 256 * 1024];
            if let Ok(n) = f.read(&mut raw) {
                raw.truncate(n);
                let has_data = raw.iter().any(|&b| b != 0x00 && b != 0xFF);
                if has_data {
                    // Extract printable ASCII/newline lines from the ring buffer.
                    let clean: String = raw
                        .iter()
                        .filter_map(|&b| {
                            if b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b) {
                                Some(b as char)
                            } else {
                                None
                            }
                        })
                        .collect();
                    if !clean.trim().is_empty() {
                        let _ = fs::write(tmp_dir.join("mtdoops.log"), clean.as_bytes());
                        if sd_ok {
                            let _ = fs::write(sd_dir.join("mtdoops.log"), clean.as_bytes());
                        }
                        summary.push(format!(
                            "[mtdoops] Saved mtdoops.log ({} KB) -> /tmp/last_boot{}",
                            (clean.len() + 1023) / 1024,
                            if sd_ok { " & /sdcard/Pulih/last_boot" } else { "" }
                        ));
                        for line in clean.lines() {
                            if is_critical_boot_log_line(line) {
                                mtdoops_lines.push(line.to_string());
                            }
                        }
                    }
                }
            }
        }
        break;
    }

    let mut sections = Vec::new();
    let mut trace_tail = Vec::new();
    for (hdr, lines) in [
        ("=== WATCHDOG ===", &watchdog_lines),
        ("=== PSTORE ===", &pstore_lines),
        ("=== MTDOOPS ===", &mtdoops_lines),
    ] {
        if !lines.is_empty() {
            let start = lines.len().saturating_sub(25);
            let slice = &lines[start..];
            sections.push(format!("{hdr}\n{}", slice.join("\n")));
            for l in slice.iter().rev().take(4).rev() {
                trace_tail.push(l.clone());
            }
        }
    }
    if !sections.is_empty() {
        let diag_text = sections.join("\n\n") + "\n";
        let _ = fs::write(tmp_dir.join("summary.txt"), &diag_text);
        if sd_ok {
            let _ = fs::write(sd_dir.join("summary.txt"), &diag_text);
        }
        for l in trace_tail.iter().rev().take(6).rev() {
            summary.push(format!("[last_boot] {l}"));
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minadbd_ipc_frame_roundtrip() {
        let mut cmd = [0u8; 8];
        cmd[0..4].copy_from_slice(b"COMD");
        cmd[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_minadbd_cmd(&cmd), Some(0));
        assert_eq!(parse_minadbd_cmd(b"XXXX\0\0\0\0"), None);

        let ok = encode_minadbd_stat(true);
        assert_eq!(&ok[0..4], b"STAT");
        assert_eq!(u32::from_le_bytes([ok[4], ok[5], ok[6], ok[7]]), 0);

        let fail = encode_minadbd_stat(false);
        assert_eq!(u32::from_le_bytes([fail[4], fail[5], fail[6], fail[7]]), 1);
    }
}
