// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `pulih` recovery executable entry point (`/system/bin/pulih` with TWRP/OrangeFox
//! multi-call aliases `twrp`, `fox`, `ors`, and optional `/system/bin/recovery`
//! when `YASVARA_RECOVERY_PULIH := true`).
//!
//! Anti-brick boot & CLI discipline:
//! 1. `--fastboot` hands off immediately to `/system/bin/fastbootd` (ultimate unbrick layer).
//! 2. Standard AOSP `adb sideload` (`sideload` / `--sideload` / `--sideload_auto_reboot`)
//!    works out of the box alongside TWRP/OrangeFox CLI (`install`, `flash`, `wipe`, `ors`, etc.).
//! 3. Every destructive command (`wipe`, `flash`, `ors`, `kernel cpu`, `kernel io`) passes
//!    through `pasang_core::safety` and `pulih::kernel` anti-brick guards BEFORE touching storage/sysfs.
//! 4. Interactive event loop uses kernel `poll(2)` on `/dev/input/event*` — 0 FPS / 0% CPU idle,
//!    with automatic low-battery Ultra Powersave + Xiaomi MCA Thermal Safety Governor.

use pulih::cli::{
    parse_cli_args, parse_openrecoveryscript, preflight_cli_flash, RebootTarget, RecoveryAction,
    CLI_HELP,
};
use pulih::doctor::{
    disable_all_modules, scan_root_modules, set_module_disabled, DevicePassport,
};
use pulih::drm::DisplayEngine;
use pulih::evdev_linux::EvdevPoller;
use pulih::gpu::{GpuManager, GpuTelemetry};
use pulih::hardware::{
    evaluate_oled_idle, set_backlight_pct, set_bypass_charge, DisplayPowerState, PowerTelemetry,
};
use pulih::input::{trigger_haptic_click, trigger_haptic_with_status, InputEvent};
use pulih::ipc::{send_ipc_command, IpcRequest, IpcServer, CONTROL_SOCK_PATH};
use pulih::kernel::{
    apply_power_profile, discover_kernel, set_cluster_policy, set_io_queue, set_tcp_congestion,
    PowerProfile,
};
use pulih::m3e_ui::resampler::{TouchResampler, VsyncChoreographer};
use pulih::m3e_ui::{Canvas, DeviceAction, GestureMode, PulihUiState, PHONE_H, PHONE_W};
use pulih::super_mount::detect_active_slot_suffix;
use pulih::{clear_bcb_command, BootContext};
use pulih_sys::rt_sched::{
    enable_rt_priority, monotonic_ns, pin_to_perf_cores, CpuDmaLatencyGuard,
};
use pulih_sys::vk_engine::VkHeadlessEngine;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SYSFS_ROOT: &str = "/sys";
const PROC_ROOT: &str = "/proc";
const BACKLIGHT_DIR: &str = "/sys/class/backlight/panel0-backlight";
const MODULES_DIR: &str = "/data/adb/modules";

fn pasang_bin() -> &'static str {
    if Path::new("/system/bin/pasang").exists() {
        "/system/bin/pasang"
    } else {
        "/system_ext/bin/pasang"
    }
}

fn main() {
    // Recovery FunctionFS MTP responder (`service pulih_mtpd /system/bin/pulih --mtpd`).
    if env::args().nth(1).as_deref() == Some("--mtpd") {
        if let Err(e) = pulih::mtp::run_mtpd() {
            let _ = std::fs::write("/dev/kmsg", format!("<3>pulih-mtpd error: {e}; falling back to adb\n"));
            eprintln!("pulih-mtpd error: {e}");
            let _ = std::process::Command::new("/system/bin/setprop")
                .args(["sys.usb.config", "adb"])
                .status();
            std::process::exit(1);
        }
        return;
    }

    // Hot-reload worker mode when launched by `pulih-host` micro-supervisor.
    if let Ok(sock) = env::var("PULIH_WORKER_SOCK") {
        if !sock.is_empty() {
            if let Err(e) = pulih::worker::run_worker_session(&sock) {
                eprintln!("pulih worker error: {e}");
                std::process::exit(1);
            }
            return;
        }
    }

    let argv0 = env::args().next().unwrap_or_default();
    let prog = Path::new(&argv0)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut raw_args: Vec<String> = env::args().skip(1).collect();

    // Multi-call symlink dispatch: `screencap -p /tmp/a.png` & `input tap 640 2650`!
    if prog == "screencap" {
        raw_args.insert(0, "screencap".into());
    } else if prog == "input" {
        raw_args.insert(0, "input".into());
    }

    let action = match parse_cli_args(&raw_args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pulih: {e}");
            std::process::exit(2);
        }
    };

    if execute_action(action) {
        return;
    }

    run_interactive_ui(&raw_args);
}

/// Executes non-UI CLI / BCB / OpenRecoveryScript actions. Returns `true` if handled & should exit.
fn execute_action(action: RecoveryAction) -> bool {
    match action {
        RecoveryAction::LaunchUi => return false,
        RecoveryAction::Help => {
            print!("{CLI_HELP}");
        }
        RecoveryAction::EnterFastbootd => {
            pulih::ops::enter_fastbootd_service(true);
        }
        RecoveryAction::Sideload { auto_reboot } => {
            println!("pulih: starting standard AOSP adb sideload receiver (auto_reboot={auto_reboot})...");
            match pulih::ops::run_adb_sideload(auto_reboot, pasang_bin()) {
                Ok(msg) => println!("pulih: {msg}"),
                Err(e) => {
                    eprintln!("pulih: sideload error: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::InstallZip {
            path,
            clean_overlay,
            dry_run,
        } => {
            if !path.exists() {
                eprintln!("pulih: OTA zip not found: {}", path.display());
                std::process::exit(1);
            }
            let mut cmd = Command::new(pasang_bin());
            cmd.arg("install").arg(&path);
            if clean_overlay {
                cmd.arg("--clean-overlay");
            }
            if dry_run {
                cmd.arg("--dry-run");
            }
            println!("pulih: installing {} via Pasang CoW engine...", path.display());
            match cmd.status() {
                Ok(s) if s.success() => println!("pulih: install completed cleanly"),
                Ok(s) => {
                    eprintln!("pulih: install failed (exit {:?})", s.code());
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("pulih: failed to invoke pasang: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::FlashRaw {
            partition,
            image_path,
        } => {
            let data = match fs::read(&image_path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("pulih: cannot read {}: {e}", image_path.display());
                    std::process::exit(1);
                }
            };
            let dev_path = format!("/dev/block/by-name/{partition}");
            let mut dev_file = match fs::OpenOptions::new().write(true).open(&dev_path) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("pulih: cannot open block device {dev_path}: {e}");
                    std::process::exit(1);
                }
            };
            use std::io::{Seek, SeekFrom, Write};
            let part_len = dev_file.seek(SeekFrom::End(0)).unwrap_or(0);
            let _ = dev_file.seek(SeekFrom::Start(0));
            let active_slot = detect_active_slot_suffix();
            let hdr = &data[..data.len().min(64)];
            if let Err(e) = preflight_cli_flash(&partition, hdr, data.len() as u64, part_len, &active_slot, false) {
                eprintln!("pulih: {e}");
                std::process::exit(1);
            }
            if let Err(e) = dev_file.write_all(&data).and_then(|_| dev_file.sync_all()) {
                eprintln!("pulih: write to {dev_path} failed: {e}");
                std::process::exit(1);
            }
            println!(
                "pulih: flashed {} ({} bytes) -> {dev_path}",
                image_path.display(),
                data.len()
            );
        }
        RecoveryAction::Wipe { target } => {
            match pulih::ops::execute_wipe(&target, None) {
                Ok(msg) => println!("pulih: {msg}"),
                Err(e) => {
                    eprintln!("pulih: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::Mount { target, rw } => {
            let mut cmd = Command::new("/system/bin/mount");
            if !rw {
                cmd.arg("-o").arg("ro");
            }
            let _ = cmd.arg(&target).status();
        }
        RecoveryAction::Unmount { target } => {
            let _ = Command::new("/system/bin/umount").arg(&target).status();
        }
        RecoveryAction::SlotGet => {
            let slot = fs::read_to_string("/proc/cmdline")
                .ok()
                .and_then(|s| {
                    s.split_whitespace()
                        .find(|t| t.starts_with("androidboot.slot_suffix="))
                        .map(|t| t.trim_start_matches("androidboot.slot_suffix=").to_string())
                })
                .unwrap_or_else(|| "unknown".into());
            println!("active_slot={slot}");
        }
        RecoveryAction::SlotSwitch { target } => {
            println!("pulih: slot switch requested -> {:?}", target);
            let _ = Command::new(pasang_bin()).arg("slot").status();
        }
        RecoveryAction::ModulesList { json } => {
            let mods = scan_root_modules(Path::new(MODULES_DIR));
            if json {
                let items: Vec<String> = mods
                    .iter()
                    .map(|m| {
                        format!(
                            "{{\"id\":\"{}\",\"name\":\"{}\",\"version\":\"{}\",\"disabled\":{}}}",
                            m.id, m.name, m.version, m.disabled
                        )
                    })
                    .collect();
                println!("[{}]", items.join(","));
            } else if mods.is_empty() {
                println!("pulih: no root modules found in {MODULES_DIR}");
            } else {
                for m in mods {
                    println!(
                        "  [{}] {} ({}) - {}",
                        if m.disabled { "DISABLED" } else { "ENABLED " },
                        m.id,
                        m.version,
                        m.name
                    );
                }
            }
        }
        RecoveryAction::ModulesDisable { id } => {
            if let Err(e) = set_module_disabled(&Path::new(MODULES_DIR).join(&id), true) {
                eprintln!("pulih: disable module '{id}' failed: {e}");
                std::process::exit(1);
            }
            println!("pulih: disabled module '{id}'");
        }
        RecoveryAction::ModulesEnable { id } => {
            if let Err(e) = set_module_disabled(&Path::new(MODULES_DIR).join(&id), false) {
                eprintln!("pulih: enable module '{id}' failed: {e}");
                std::process::exit(1);
            }
            println!("pulih: enabled module '{id}'");
        }
        RecoveryAction::ModulesDisableAll => match disable_all_modules(Path::new(MODULES_DIR)) {
            Ok(n) => println!("pulih: disabled {n} root modules (Safe Mode)"),
            Err(e) => {
                eprintln!("pulih: disable-all failed: {e}");
                std::process::exit(1);
            }
        },
        RecoveryAction::KernelInfo { json } => {
            let snap = discover_kernel(Path::new(SYSFS_ROOT), Path::new(PROC_ROOT));
            if json {
                let clusters: Vec<String> = snap
                    .clusters
                    .iter()
                    .map(|c| {
                        format!(
                            "{{\"policy\":\"{}\",\"cur_khz\":{},\"min_khz\":{},\"max_khz\":{},\"gov\":\"{}\"}}",
                            c.name, c.cur_freq_khz, c.scaling_min_khz, c.scaling_max_khz, c.governor
                        )
                    })
                    .collect();
                println!(
                    "{{\"clusters\":[{}],\"tcp\":\"{}\"}}",
                    clusters.join(","),
                    snap.tcp_active
                );
            } else {
                println!("Pulih Kernel Snapshot ({} CPU clusters):", snap.clusters.len());
                for c in &snap.clusters {
                    println!(
                        "  {} (cpus {:?}): cur={} MHz, range={}..{} MHz, gov={}",
                        c.name,
                        c.related_cpus,
                        c.cur_freq_khz / 1000,
                        c.scaling_min_khz / 1000,
                        c.scaling_max_khz / 1000,
                        c.governor
                    );
                }
                if let Some(g) = &snap.gpu {
                    println!(
                        "  GPU kgsl-3d0: cur={} MHz, range={}..{} MHz, gov={}",
                        g.cur_freq_hz / 1_000_000,
                        g.min_freq_hz / 1_000_000,
                        g.max_freq_hz / 1_000_000,
                        g.governor
                    );
                }
                if let Some(io) = &snap.io_queue {
                    println!(
                        "  UFS sda: scheduler={} (avail {:?}), read_ahead={} KiB",
                        io.active_scheduler, io.available_schedulers, io.read_ahead_kb
                    );
                }
                println!("  TCP congestion: {} (avail {:?})", snap.tcp_active, snap.tcp_available);
            }
        }
        RecoveryAction::KernelProfile { profile } => {
            match apply_power_profile(Path::new(SYSFS_ROOT), Path::new(PROC_ROOT), profile) {
                Ok(sum) => {
                    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), sum.backlight_pct);
                    println!(
                        "pulih: applied {:?} (clusters={}, parked={}, gpu={}, io={}, {}Hz, backlight={}%)",
                        sum.profile,
                        sum.clusters_tuned,
                        sum.cores_parked,
                        sum.gpu_tuned,
                        sum.io_tuned,
                        sum.refresh_hz,
                        sum.backlight_pct
                    );
                }
                Err(e) => {
                    eprintln!("pulih: failed to apply {:?}: {e}", profile);
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::KernelCpu {
            policy,
            min_khz,
            max_khz,
            governor,
        } => {
            let snap = discover_kernel(Path::new(SYSFS_ROOT), Path::new(PROC_ROOT));
            let Some(cluster) = snap.clusters.iter().find(|c| c.name == policy) else {
                eprintln!("pulih: CPU cluster '{policy}' not found");
                std::process::exit(1);
            };
            if let Err(e) = set_cluster_policy(cluster, governor.as_deref(), min_khz, max_khz) {
                eprintln!("pulih: {e}");
                std::process::exit(1);
            }
            println!(
                "pulih: {policy} updated -> {}..{} kHz (gov={:?})",
                min_khz, max_khz, governor
            );
        }
        RecoveryAction::KernelIo {
            scheduler,
            read_ahead_kb,
        } => {
            let snap = discover_kernel(Path::new(SYSFS_ROOT), Path::new(PROC_ROOT));
            let Some(io) = snap.io_queue.as_ref() else {
                eprintln!("pulih: /sys/block/sda/queue not found");
                std::process::exit(1);
            };
            if let Err(e) = set_io_queue(io, Some(&scheduler), read_ahead_kb) {
                eprintln!("pulih: {e}");
                std::process::exit(1);
            }
            println!(
                "pulih: UFS sda updated -> scheduler={scheduler}, read_ahead_kb={read_ahead_kb:?}"
            );
        }
        RecoveryAction::KernelTcp { algo } => {
            let snap = discover_kernel(Path::new(SYSFS_ROOT), Path::new(PROC_ROOT));
            if let Err(e) = set_tcp_congestion(Path::new(PROC_ROOT), &snap.tcp_available, &algo) {
                eprintln!("pulih: {e}");
                std::process::exit(1);
            }
            println!("pulih: TCP congestion control -> {algo}");
        }
        RecoveryAction::PowerStatus { json } => {
            let p = PowerTelemetry::read_live();
            if json {
                println!(
                    "{{\"capacity_pct\":{},\"watts\":{:.2},\"temp_c\":{:.1},\"status\":\"{}\",\"soh_pct\":{},\"cycles\":{},\"bypass_charge\":{}}}",
                    p.capacity_pct,
                    p.watts(),
                    p.temp_tenths_c as f32 / 10.0,
                    p.status,
                    p.soh_pct,
                    p.cycle_count,
                    p.bypass_charge
                );
            } else {
                println!(
                    "Battery: {}% ({}) | {:.1} W | {:.1} C | SoH: {}% | Cycles: {} | Bypass: {}",
                    p.capacity_pct,
                    p.status,
                    p.watts(),
                    p.temp_tenths_c as f32 / 10.0,
                    p.soh_pct,
                    p.cycle_count,
                    if p.bypass_charge { "ON" } else { "OFF" }
                );
            }
        }
        RecoveryAction::PowerBypass { enable } => {
            if let Err(e) = set_bypass_charge(enable) {
                eprintln!("pulih: bypass_charge failed: {e}");
                std::process::exit(1);
            }
            println!("pulih: Bypass Charge -> {}", if enable { "ON" } else { "OFF" });
        }
        RecoveryAction::PowerBacklight { pct } => {
            match set_backlight_pct(Path::new(BACKLIGHT_DIR), pct) {
                Ok(raw) => println!("pulih: backlight -> {pct}% (raw={raw})"),
                Err(e) => {
                    eprintln!("pulih: backlight failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::GpuStatus { json } => {
            let t = GpuTelemetry::read_live();
            if json {
                println!(
                    "{{\"kgsl_present\":{},\"dri_render\":{},\"model\":\"{}\",\"cur_mhz\":{},\"min_mhz\":{},\"max_mhz\":{},\"temp_c\":{:.1},\"busy_pct\":{},\"gov\":\"{}\"}}",
                    t.kgsl_present,
                    t.dri_render_present,
                    t.model,
                    t.cur_mhz,
                    t.min_mhz,
                    t.max_mhz,
                    t.temp_tenths_c as f32 / 10.0,
                    t.gpu_busy_pct,
                    t.governor
                );
            } else {
                println!(
                    "GPU: {} | kgsl={} | renderD128={} | {} MHz ({}..{} MHz) | {:.1} C | busy {}% | gov={}",
                    t.model,
                    t.kgsl_present,
                    t.dri_render_present,
                    t.cur_mhz,
                    t.min_mhz,
                    t.max_mhz,
                    t.temp_tenths_c as f32 / 10.0,
                    t.gpu_busy_pct,
                    t.governor
                );
            }
        }
        RecoveryAction::GpuEnable => {
            let mut gm = GpuManager::default();
            gm.active_slot_suffix = detect_active_slot_suffix();
            match gm.enable_lazy() {
                Ok(t) => println!(
                    "pulih: Adreno GPU ENABLED ({}, {}..{} MHz, {:.1} C, /dev/kgsl-3d0 ready for Vulkan/GLES/DOOM)",
                    t.model,
                    t.min_mhz,
                    t.max_mhz,
                    t.temp_tenths_c as f32 / 10.0
                ),
                Err(e) => {
                    eprintln!("pulih: GPU enable failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::GpuDisable => {
            let mut gm = GpuManager::default();
            gm.active_slot_suffix = detect_active_slot_suffix();
            gm.disable_safe();
            println!("pulih: Adreno GPU disabled & vendor_ro unmounted cleanly");
        }
        RecoveryAction::GpuLaunch { bin, args } => {
            if !bin.exists() {
                eprintln!("pulih: executable not found: {}", bin.display());
                std::process::exit(1);
            }
            let mut gm = GpuManager::default();
            gm.active_slot_suffix = detect_active_slot_suffix();
            let _ = gm.enable_lazy();
            let mut cmd = Command::new(&bin);
            cmd.args(&args);
            for (k, v) in gm.app_launch_env(1280, 2772, 120) {
                cmd.env(k, v);
            }
            println!("pulih: launching {} with Adreno GPU + KMS/DRM environment...", bin.display());
            match cmd.status() {
                Ok(s) if s.success() => println!("pulih: app exited cleanly"),
                Ok(s) => {
                    eprintln!("pulih: app exited with code {:?}", s.code());
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("pulih: launch failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::Screencap { out_path } => {
            match send_ipc_command(Path::new(CONTROL_SOCK_PATH), &format!("SCREENCAP {out_path}")) {
                Ok(resp) => print!("{resp}"),
                Err(e) => {
                    eprintln!("screencap: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::InputTap { x, y } => {
            match send_ipc_command(Path::new(CONTROL_SOCK_PATH), &format!("TAP {x} {y}")) {
                Ok(resp) => print!("{resp}"),
                Err(e) => {
                    eprintln!("input tap: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::InputSwipe { x1, y1, x2, y2 } => {
            match send_ipc_command(
                Path::new(CONTROL_SOCK_PATH),
                &format!("SWIPE {x1} {y1} {x2} {y2}"),
            ) {
                Ok(resp) => print!("{resp}"),
                Err(e) => {
                    eprintln!("input swipe: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::InputKey { key } => {
            match send_ipc_command(Path::new(CONTROL_SOCK_PATH), &format!("KEY {key}")) {
                Ok(resp) => print!("{resp}"),
                Err(e) => {
                    eprintln!("input keyevent: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::UiDump => {
            match send_ipc_command(Path::new(CONTROL_SOCK_PATH), "DUMP") {
                Ok(resp) => print!("{resp}"),
                Err(e) => {
                    eprintln!("ui-dump: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::Vibrate { ms } => {
            let rc = trigger_haptic_with_status(ms);
            if rc == 0 {
                println!("pulih: vibrate OK ({ms} ms via si_haptic / EV_FF)");
            } else {
                eprintln!("pulih: vibrate failed (rc={rc})");
                std::process::exit(1);
            }
        }
        RecoveryAction::Passport { reveal, json } => {
            let dp = DevicePassport {
                model: "POCO F7".into(),
                codename: "onyx".into(),
                serial: fs::read_to_string("/sys/devices/soc0/serial_number")
                    .unwrap_or_else(|_| "unknown".into())
                    .trim()
                    .to_string(),
                wifi_mac: fs::read_to_string("/sys/class/net/wlan0/address")
                    .unwrap_or_else(|_| "unknown".into())
                    .trim()
                    .to_string(),
                kernel: fs::read_to_string("/proc/sys/kernel/osrelease")
                    .unwrap_or_else(|_| "unknown".into())
                    .trim()
                    .to_string(),
                verified_boot: "orange".into(),
                active_slot: "auto".into(),
            };
            if json {
                println!(
                    "{{\"model\":\"{}\",\"codename\":\"{}\",\"kernel\":\"{}\",\"revealed\":{}}}",
                    dp.model, dp.codename, dp.kernel, reveal
                );
            } else {
                print!("{}", dp.format_export(reveal));
            }
        }
        RecoveryAction::Doctor { json } => {
            let ctx = BootContext::load_from(Path::new("/metadata/yasvara"), &[]);
            let power = PowerTelemetry::read_live();
            let kern = discover_kernel(Path::new(SYSFS_ROOT), Path::new(PROC_ROOT));
            let mods = scan_root_modules(Path::new(MODULES_DIR));
            if json {
                println!(
                    "{{\"version\":\"{}\",\"bootloop_canary\":{},\"battery_pct\":{},\"temp_c\":{:.1},\"cpu_clusters\":{},\"modules\":{}}}",
                    pasang_core::PASANG_VERSION,
                    ctx.canary.is_bootlooping(),
                    power.capacity_pct,
                    power.temp_tenths_c as f32 / 10.0,
                    kern.clusters.len(),
                    mods.len()
                );
            } else {
                println!("Pulih Doctor ({})", pasang_core::PASANG_VERSION);
                println!("  Bootloop Canary: {}", if ctx.canary.is_bootlooping() { "TRIGGERED" } else { "OK" });
                println!("  Battery:         {}% ({:.1} C, SoH {}%)", power.capacity_pct, power.temp_tenths_c as f32 / 10.0, power.soh_pct);
                println!("  CPU Clusters:    {} | TCP: {}", kern.clusters.len(), kern.tcp_active);
                println!("  Root Modules:    {}", mods.len());
            }
        }
        RecoveryAction::SelfCheck { json } => {
            let ctx = BootContext::load_from(Path::new("/metadata/yasvara"), &[]);
            let mut display =
                DisplayEngine::open_or_fallback(1280, 2772, ctx.theme.refresh_hz as u32);
            let ui = PulihUiState::new();
            let w = display.surface.width;
            let h = display.surface.height;
            ui.render_to_xrgb8888(&mut display.surface.pixels, w, h, w);
            display.surface.dirty = display.surface.full_bounds();
            let _ = display.present();
            if json {
                println!(
                    "{{\"ok\":true,\"version\":\"{}\",\"backend\":\"{:?}\",\"width\":{},\"height\":{},\"refresh_hz\":{},\"flips\":{}}}",
                    pasang_core::PASANG_VERSION,
                    display.kind,
                    display.width,
                    display.height,
                    display.refresh_hz,
                    display.flip_count
                );
            } else {
                println!(
                    "pulih {} self-check OK: backend={:?}, {}x{} @ {}Hz, flips={}, canary={}",
                    pasang_core::PASANG_VERSION,
                    display.kind,
                    display.width,
                    display.height,
                    display.refresh_hz,
                    display.flip_count,
                    ctx.canary.is_bootlooping()
                );
            }
        }
        RecoveryAction::Backup { out_path, targets } => {
            match pulih::ops::execute_backup(&out_path, &targets, true) {
                Ok(msg) => println!("pulih: {msg}"),
                Err(e) => {
                    eprintln!("pulih: backup failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::Restore { archive_path } => {
            match pulih::ops::execute_restore(&archive_path) {
                Ok(msg) => println!("pulih: {msg}"),
                Err(e) => {
                    eprintln!("pulih: restore failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        RecoveryAction::RunOrsScript { script_path } => {
            let content = match fs::read_to_string(&script_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("pulih: cannot read ORS script {}: {e}", script_path.display());
                    std::process::exit(1);
                }
            };
            let actions = match parse_openrecoveryscript(&content) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("pulih: {e}");
                    std::process::exit(1);
                }
            };
            println!(
                "pulih: executing {} validated OpenRecoveryScript steps...",
                actions.len()
            );
            for step in actions {
                execute_action(step);
            }
        }
        RecoveryAction::Reboot { mode } => match mode {
            RebootTarget::System => powerctl_reboot("reboot"),
            RebootTarget::Recovery => powerctl_reboot("reboot,recovery"),
            RebootTarget::Bootloader => powerctl_reboot("reboot,bootloader"),
            RebootTarget::Fastbootd => {
                pulih::ops::enter_fastbootd_service(true);
            }
            RebootTarget::PowerOff => powerctl_reboot("shutdown"),
        },
    }
    true
}

fn powerctl_reboot(arg: &str) {
    // Release any active read-only super/dm-linear mounts cleanly before reboot/shutdown.
    pulih::super_mount::teardown_all_super_ro_mounts();
    // Primary: Android init sys.powerctl (always works in recovery even without /system/bin/reboot!)
    let _ = Command::new("/system/bin/setprop")
        .args(["sys.powerctl", arg])
        .status();
    // Give init time to process `sys.powerctl` cleanly before invoking `/system/bin/reboot`.
    std::thread::sleep(std::time::Duration::from_millis(1500));
    // Fallback: /system/bin/reboot
    match arg {
        "reboot" => {
            let _ = Command::new("/system/bin/reboot").status();
        }
        "shutdown" => {
            let _ = Command::new("/system/bin/reboot").arg("-p").status();
        }
        other => {
            let mode = other.strip_prefix("reboot,").unwrap_or(other);
            let _ = Command::new("/system/bin/reboot").arg(mode).status();
        }
    }
}

fn ensure_touch_firmware() {
    // Expose recovery-ramdisk Novatek touch firmware directly in /lib/firmware/
    // so kernel direct firmware loader finds it on the very first probe!
    let src_dir = Path::new("/lib/firmware/o10u");
    if let Ok(rd) = fs::read_dir(src_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Some(name) = p.file_name() {
                let dst = Path::new("/lib/firmware").join(name);
                if !dst.exists() {
                    let _ = fs::copy(&p, &dst);
                }
            }
        }
    }
}

fn ensure_recovery_adb_keys() -> bool {
    let dst = Path::new("/adb_keys");
    if dst.metadata().map(|m| m.len() > 0).unwrap_or(false) {
        let _ = Command::new("/system/bin/chmod").args(["0644", "/adb_keys"]).status();
        let _ = Command::new("/system/bin/restorecon").arg("/adb_keys").status();
        return true;
    }
    let meta_key = Path::new("/metadata/yasvara/adb_keys");
    if !meta_key.exists() {
        let _ = fs::create_dir_all("/metadata");
        'mount_meta: for dev in [
            "/dev/block/by-name/metadata",
            "/dev/block/bootdevice/by-name/metadata",
        ] {
            for opts in ["ro", "ro,norecovery"] {
                if Command::new("/system/bin/mount")
                    .args(["-t", "f2fs", "-o", opts, dev, "/metadata"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {
                    break 'mount_meta;
                }
            }
        }
    }
    if let Ok(bytes) = fs::read(meta_key) {
        if !bytes.is_empty() {
            let _ = fs::write(dst, &bytes);
            let _ = Command::new("/system/bin/chmod").args(["0644", "/adb_keys"]).status();
            let _ = Command::new("/system/bin/restorecon").arg("/adb_keys").status();
            let _ = fs::create_dir_all("/data/misc/adb");
            let _ = fs::write("/data/misc/adb/adb_keys", &bytes);
            let _ = Command::new("/system/bin/chmod")
                .args(["0644", "/data/misc/adb/adb_keys"])
                .status();
            let _ = Command::new("/system/bin/restorecon")
                .args(["-R", "/data/misc/adb"])
                .status();
            // Restart adbd now that /adb_keys is guaranteed populated and labeled!
            let _ = Command::new("/system/bin/setprop")
                .args(["sys.usb.config", "none"])
                .status();
            std::thread::sleep(Duration::from_millis(150));
            let _ = Command::new("/system/bin/setprop")
                .args(["service.adb.root", "1"])
                .status();
            let _ = Command::new("/system/bin/setprop")
                .args(["sys.usb.config", "mtp,adb"])
                .status();
            return true;
        }
    }
    false
}

fn is_mountpoint(target: &str) -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    mounts
        .lines()
        .any(|line| line.split_whitespace().nth(1) == Some(target))
}

fn ensure_data_and_sdcard_mounted() -> String {
    let mut data_mounted = is_mountpoint("/data");
    if !data_mounted {
        let _ = fs::create_dir_all("/data");
        'mount_data: for dev in [
            "/dev/block/by-name/userdata",
            "/dev/block/bootdevice/by-name/userdata",
        ] {
            if !Path::new(dev).exists() {
                continue;
            }
            for args in [
                ["-t", "f2fs", "-o", "rw,noatime,nosuid,nodev", dev, "/data"],
                ["-t", "f2fs", "-o", "ro,norecovery", dev, "/data"],
                ["-t", "ext4", "-o", "rw,noatime", dev, "/data"],
            ] {
                if Command::new("/system/bin/mount")
                    .args(args)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {
                    data_mounted = true;
                    break 'mount_data;
                }
            }
        }
    }

    let mut sdcard_bound = is_mountpoint("/sdcard");
    if Path::new("/data/media/0").is_dir() && !sdcard_bound {
        let _ = fs::create_dir_all("/sdcard");
        if Command::new("/system/bin/mount")
            .args(["--bind", "/data/media/0", "/sdcard"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            sdcard_bound = true;
        }
    }

    format!(
        "data={} sdcard={}",
        if data_mounted { "mounted" } else { "unmounted" },
        if sdcard_bound { "bound" } else { "unbound" }
    )
}

/// Per-frame timing breakdown (microseconds) + VBlank timestamp for 120Hz telemetry.
#[derive(Clone, Copy, Debug, Default)]
struct FrameTimings {
    render_us: u64,
    blit_us: u64,
    flip_us: u64,
    vblank_ns: u64,
}

/// Accumulates animated frame timings and emits one concise summary line every
/// 60 animated frames (zero log spam while idle).
struct FramePerfTracker {
    frames: u32,
    sum_render_us: u64,
    sum_blit_us: u64,
    sum_flip_us: u64,
}

impl FramePerfTracker {
    fn new() -> Self {
        Self {
            frames: 0,
            sum_render_us: 0,
            sum_blit_us: 0,
            sum_flip_us: 0,
        }
    }

    /// Records one animated frame and returns a formatted summary string every 60 frames.
    fn record_animated(&mut self, t: FrameTimings, choreo: &VsyncChoreographer) -> Option<String> {
        self.frames += 1;
        self.sum_render_us += t.render_us;
        self.sum_blit_us += t.blit_us;
        self.sum_flip_us += t.flip_us;

        if self.frames >= 60 {
            let n = self.frames as u64;
            let avg_render = self.sum_render_us / n;
            let avg_blit = self.sum_blit_us / n;
            let avg_flip = self.sum_flip_us / n;
            let (fps, missed, jitter_us) = choreo.summary();
            self.frames = 0;
            self.sum_render_us = 0;
            self.sum_blit_us = 0;
            self.sum_flip_us = 0;
            return Some(format!(
                "pulih perf (60f): render_us={avg_render} blit_us={avg_blit} flip_us={avg_flip} fps={fps:.1} missed={missed} jitter_us={jitter_us}"
            ));
        }
        None
    }
}

/// Coalesces consecutive `InputEvent::TouchMove` events within the same frame
/// down to the latest coordinates so 240Hz touch bursts never queue up behind
/// 8.3ms VSync flips, while preserving all `TouchDown`, `TouchUp`, and key boundaries.
#[cfg(test)]
fn coalesce_input_events(events: Vec<InputEvent>) -> Vec<InputEvent> {
    let mut out = Vec::with_capacity(events.len());
    for ev in events {
        if matches!(ev, InputEvent::TouchMove { .. })
            && matches!(out.last(), Some(InputEvent::TouchMove { .. }))
        {
            if let Some(last) = out.last_mut() {
                *last = ev;
            }
        } else {
            out.push(ev);
        }
    }
    out
}

/// Spawns a lightweight background thread that polls `/system/bin/df -k /data`
/// every 5 seconds and publishes `free_gib.to_bits()` into a lock-free
/// `AtomicU32`, eliminating synchronous fork/exec hitches on the 120Hz UI thread.
fn spawn_data_free_monitor(initial_gib: f32) -> Arc<AtomicU32> {
    let shared = Arc::new(AtomicU32::new(initial_gib.to_bits()));
    let bg = Arc::clone(&shared);
    let _ = std::thread::Builder::new()
        .name("pulih-df-mon".into())
        .spawn(move || loop {
            let free_gib = read_data_free_gib();
            bg.store(free_gib.to_bits(), Ordering::Relaxed);
            std::thread::sleep(Duration::from_secs(5));
        });
    shared
}

/// Returns `true` only when a `TouchUp` represents an actual tap/button action
/// rather than a scroll drag release, kinetic fling, or slider drag.
fn should_trigger_touch_up_haptic(
    pre_up_mode: GestureMode,
    back_pull: f32,
    had_hit_target: bool,
    action: &DeviceAction,
) -> bool {
    let is_tap_on_target = had_hit_target
        && (pre_up_mode == GestureMode::Pending
            || (pre_up_mode == GestureMode::EdgeBack && back_pull < 14.0));
    let is_button_action = !matches!(action, DeviceAction::None | DeviceAction::SetBrightness(_));
    is_tap_on_target || is_button_action
}

fn render_ui_to_display(
    ui: &PulihUiState,
    canvas: &mut Canvas,
    display: &mut DisplayEngine,
    int_scale: u32,
) -> FrameTimings {
    let t0 = Instant::now();
    let _hb = ui.render_frame_into(canvas);
    let render_us = t0.elapsed().as_micros() as u64;

    let (dw, dh) = display.info();
    let (blit_us, flip_us, vblank_ns) = if int_scale == 2
        && canvas.w.saturating_mul(2) == dw
        && canvas.h.saturating_mul(2) == dh
    {
        display
            .blit_2x2_and_present_vsync(&canvas.rgba, canvas.w as usize, canvas.h as usize, None)
            .unwrap_or((0, 0, monotonic_ns()))
    } else if int_scale == 1 && canvas.w == dw && canvas.h == dh {
        display
            .blit_1x1_and_present_vsync(&canvas.rgba, canvas.w as usize, canvas.h as usize, None)
            .unwrap_or((0, 0, monotonic_ns()))
    } else {
        let (b, f) = display
            .blit_and_present_rgba(&canvas.rgba, canvas.w as usize, canvas.h as usize)
            .unwrap_or((0, 0));
        (b, f, monotonic_ns())
    };

    FrameTimings {
        render_us,
        blit_us,
        flip_us,
        vblank_ns,
    }
}

fn run_interactive_ui(args: &[String]) {
    // Start listening on init's `/dev/socket/recovery` (`ANDROID_SOCKET_recovery`) immediately
    // so `fastboot reboot recovery` from `fastbootd` succeeds in all recovery entry paths!
    pulih::ops::spawn_android_recovery_socket_listener();

    let rt_status = match enable_rt_priority(5) {
        Ok(mode) => format!("ok({mode})"),
        Err(e) => format!("fallback({e})"),
    };
    let pin_status = match pin_to_perf_cores() {
        Ok(cpus) => format!("ok({cpus:?})"),
        Err(e) => format!("skipped({e})"),
    };
    let mut dma_guard = CpuDmaLatencyGuard::new();

    let ctx = BootContext::load_from(Path::new("/metadata/yasvara"), args);

    // Honor BCB `boot-fastboot` / `--fastboot` cleanly so `adb reboot fastboot` always works!
    if ctx.enter_fastbootd {
        let _ = clear_bcb_command(pulih::resolve_misc_block_path());
        pulih::ops::enter_fastbootd_service(true);
        if !pulih::ops::take_recovery_socket_wake() {
            return;
        }
    }

    // CRITICAL: Clear full Android BCB (`command[0..32]` + `recovery[64..832]`) in `/misc`
    // immediately on recovery entry so rebooting normally ALWAYS returns to Android OS
    // instead of looping back to recovery or fastbootd!
    ensure_touch_firmware();
    let (cleared_bcb, bcb_err) = match clear_bcb_command(pulih::resolve_misc_block_path()) {
        Ok(v) => (v, None),
        Err(e) => (false, Some(e.to_string())),
    };
    let adb_keys_ok = ensure_recovery_adb_keys();
    let storage_status = ensure_data_and_sdcard_mounted();
    let otg_status = pulih::otg::scan_and_mount_otg().unwrap_or_else(|| "otg=none".into());

    let mut display = DisplayEngine::open_or_fallback(1280, 2772, ctx.theme.refresh_hz as u32);
    let (dw, dh) = display.info();
    let int_scale = if env::var("PULIH_NATIVE_1X").as_deref() == Ok("1") {
        1
    } else if dw >= 1000 && dw % 2 == 0 && dh % 2 == 0 {
        2
    } else {
        1
    };
    let canvas_w = dw / int_scale;
    let canvas_h = dh / int_scale;

    let mut backlight_pct: u8 = 60;
    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), backlight_pct);

    let mut ui = PulihUiState::new();
    ui.refresh_hz = display.refresh_hz;
    if cfg!(target_os = "android") {
        let real_bks = pulih::ops::list_real_backups();
        if !real_bks.is_empty() {
            ui.backup.snapshots = real_bks;
        }
    }
    if let Some(ref e) = bcb_err {
        ui.push_trace(format!("[bcb WARN] clear_bcb_command failed: {e}"));
    }
    ui.push_trace(format!("[otg] {otg_status}"));
    for line in pulih::ops::capture_last_boot_logs() {
        ui.push_trace(line);
    }
    ui.push_trace(format!(
        "[boot] {} {}x{} (canvas {}x{} scale={}x) @ {}Hz | rt={} pin={} | bcb_cleared={} | adb_keys={} | {}",
        pasang_core::PASANG_VERSION,
        dw,
        dh,
        canvas_w,
        canvas_h,
        int_scale,
        display.refresh_hz,
        rt_status,
        pin_status,
        cleared_bcb,
        adb_keys_ok,
        storage_status
    ));

    let _ = fs::write(
        "/tmp/pulih.log",
        format!(
            "pulih {} (m3e_ui) started: backend={:?} {}x{} (canvas {}x{} scale={}x) @ {}Hz, rt={}, pin={}, seed=0x{:08X}, oled_black={}, cleared_bcb={}, adb_keys={}, {}\n",
            pasang_core::PASANG_VERSION,
            display.kind,
            dw,
            dh,
            canvas_w,
            canvas_h,
            int_scale,
            display.refresh_hz,
            rt_status,
            pin_status,
            ctx.theme.seed_argb,
            ctx.theme.oled_black,
            cleared_bcb,
            adb_keys_ok,
            storage_status
        ),
    );

    let mut power = PowerTelemetry::read_live();
    let initial_prof = if power.capacity_pct <= 10 {
        PowerProfile::UltraPowersave
    } else if power.capacity_pct <= 20 {
        PowerProfile::Powersave
    } else {
        PowerProfile::Balanced
    };
    let _ = apply_power_profile(Path::new(SYSFS_ROOT), Path::new(PROC_ROOT), initial_prof);
    display.set_refresh_hz(initial_prof.target_refresh_hz());
    ui.refresh_hz = display.refresh_hz;
    backlight_pct = initial_prof.target_backlight_pct();
    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), backlight_pct);

    let mut gpu_mgr = GpuManager::default();
    gpu_mgr.active_slot_suffix = detect_active_slot_suffix();
    ui.active_slot = slot_letter_from_suffix(&gpu_mgr.active_slot_suffix);
    ui.battery_pct = power.capacity_pct;
    ui.temp_c = (power.temp_tenths_c as f32) / 10.0;
    let data_free_bits = spawn_data_free_monitor(0.0);
    ui.data_free_gib = f32::from_bits(data_free_bits.load(Ordering::Relaxed));
    ui.refresh_install_dir();

    let mut canvas = Canvas::new_scaled(PHONE_W, PHONE_H, canvas_w, canvas_h, 0xFF000000);
    let mut choreo = VsyncChoreographer::new(display.refresh_hz);
    let mut resampler = TouchResampler::new();
    let init_timings = render_ui_to_display(&ui, &mut canvas, &mut display, int_scale);
    let _ = choreo.on_vblank(init_timings.vblank_ns);

    let mut poller = EvdevPoller::open_all(dw as i32, dh as i32);

    // Auto-enable Adreno GPU (msm_kgsl) BY DEFAULT on Pulih boot (read-only dm-linear
    // from super -> 0 B ramdisk bloat, ready for Vulkan/GLES/DOOM & live GPU clocks!)
    match gpu_mgr.enable_lazy() {
        Ok(t) => {
            ui.push_trace(format!(
                "[gpu] {} ({}..{} MHz, kgsl={})",
                t.model, t.min_mhz, t.max_mhz, t.kgsl_present
            ));
            let _ = fs::OpenOptions::new()
                .append(true)
                .open("/tmp/pulih.log")
                .and_then(|mut f| {
                    use std::io::Write as _;
                    writeln!(
                        f,
                        "pulih gpu auto-enabled: {} ({}..{} MHz, kgsl={})",
                        t.model, t.min_mhz, t.max_mhz, t.kgsl_present
                    )
                });
        }
        Err(e) => {
            let _ = fs::OpenOptions::new()
                .append(true)
                .open("/tmp/pulih.log")
                .and_then(|mut f| {
                    use std::io::Write as _;
                    writeln!(f, "pulih gpu auto-enable skipped: {e}")
                });
        }
    }

    // Adreno 840 Headless Vulkan 1.3 Compute + DMA-BUF Engine probe (non-fatal fallback to NEON CPU)
    let _vk_engine = match VkHeadlessEngine::try_init() {
        Ok(engine) => {
            let info = engine.info();
            ui.push_trace(format!(
                "[vk_engine] ready dev='{}' api=0x{:x} dmabuf={} qfam={}",
                info.device_name,
                info.api_version,
                info.supports_dmabuf_export,
                info.compute_queue_family
            ));
            let _ = fs::OpenOptions::new()
                .append(true)
                .open("/tmp/pulih.log")
                .and_then(|mut f| {
                    use std::io::Write as _;
                    writeln!(
                        f,
                        "pulih vk_engine ready: dev='{}' api=0x{:x} dmabuf={} qfam={}",
                        info.device_name,
                        info.api_version,
                        info.supports_dmabuf_export,
                        info.compute_queue_family
                    )
                });
            Some(engine)
        }
        Err(e) => {
            ui.push_trace(format!(
                "[vk_engine] unavailable ({e}); using NEON CPU engine"
            ));
            let _ = fs::OpenOptions::new()
                .append(true)
                .open("/tmp/pulih.log")
                .and_then(|mut f| {
                    use std::io::Write as _;
                    writeln!(f, "pulih vk_engine fallback to NEON CPU: {e}")
                });
            None
        }
    };

    // Live Vulkan GPU probe (libvulkan.so / Adreno ICD) + /dev/kgsl-3d0 check
    let vk = pulih_sys::vulkan_probe::probe_vulkan_gpu();
    let kgsl_live = Path::new("/dev/kgsl-3d0").exists();
    ui.gpu_active = vk.available || kgsl_live || _vk_engine.is_some();
    ui.gpu_label = if vk.available || _vk_engine.is_some() {
        "ADRENO VK".to_string()
    } else if kgsl_live {
        "KGSL GPU".to_string()
    } else {
        "CPU FAST".to_string()
    };
    ui.push_trace(format!(
        "[vk] avail={} dev='{}' api={} kgsl={} label={}",
        vk.available, vk.device_name, vk.api_version, kgsl_live, ui.gpu_label
    ));
    let _ = fs::OpenOptions::new()
        .append(true)
        .open("/tmp/pulih.log")
        .and_then(|mut f| {
            use std::io::Write as _;
            writeln!(
                f,
                "pulih vulkan probe: avail={} device='{}' api='{}' kgsl={} label={} detail={}",
                vk.available, vk.device_name, vk.api_version, kgsl_live, ui.gpu_label, vk.detail
            )
        });
    if ui.gpu_active {
        let t = render_ui_to_display(&ui, &mut canvas, &mut display, int_scale);
        let _ = choreo.on_vblank(t.vblank_ns);
    }

    let ipc_server = IpcServer::bind(CONTROL_SOCK_PATH).ok();
    let mut last_frame = Instant::now();
    let mut last_vblank_dt: Option<f32> = None;
    let mut last_activity = Instant::now();
    let mut last_telemetry = Instant::now();
    let mut last_otg_scan = Instant::now();
    let mut otg_was_mounted = pulih::otg::is_otg_mounted();
    let mut perf_tracker = FramePerfTracker::new();
    let mut screen_dimmed = false;
    let mut dragging = false;
    let mut sideload_cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>> = None;
    let mut sideload_rx: Option<std::sync::mpsc::Receiver<Result<String, String>>> = None;

    loop {
        if let Some(rx) = &sideload_rx {
            if let Ok(res) = rx.try_recv() {
                match res {
                    Ok(msg) => {
                        ui.push_trace(format!("[adb] {msg}"));
                        ui.adb.logs.push(msg);
                        ui.adb.progress = 1.0;
                    }
                    Err(e) => {
                        ui.push_trace(format!("[adb ERR] {e}"));
                        ui.adb.logs.push(format!("ERR: {e}"));
                    }
                }
                ui.adb.sideload_active = false;
                sideload_cancel = None;
                sideload_rx = None;
                let t = render_ui_to_display(&ui, &mut canvas, &mut display, int_scale);
                let _ = choreo.on_vblank(t.vblank_ns);
            }
        }
        let animating = !display.blanked && ui.is_animating();
        if animating || dragging {
            let _ = dma_guard.acquire();
        } else {
            dma_guard.release();
            if last_otg_scan.elapsed().as_secs() >= 2 {
                last_otg_scan = Instant::now();
                let res = pulih::otg::scan_and_mount_otg();
                let now_mounted = res.is_some();
                if now_mounted != otg_was_mounted {
                    otg_was_mounted = now_mounted;
                    if let Some(msg) = res {
                        ui.push_trace(format!("[otg] Mounted {msg}"));
                    } else {
                        ui.push_trace("[otg] USB OTG disconnected");
                    }
                    ui.fm.refresh_all();
                }
            }
        }

        // When animating/dragging at 120Hz, poll non-blocking (0ms) so `flip_vsync`
        // paces VSync cleanly; when idle, sleep in `poll(2)` for 0.0% CPU.
        let poll_ms = if animating || dragging { 0 } else { 120 };
        let mut events = poller.poll_timestamped(poll_ms);
        // Drain ALL remaining queued 240Hz kernel-timestamped samples non-blocking.
        let drained = poller.drain_timestamped();
        if !drained.is_empty() {
            events.extend(drained);
        }
        let mut dirty = false;

        // Drain AI / Android automation IPC commands (`screencap`, `input tap/swipe/key`, `ui-dump`)
        if let Some(ref srv) = ipc_server {
            while let Some((req, mut stream)) = srv.try_accept() {
                use std::io::Write as _;
                let now_ns = monotonic_ns();
                match req {
                    IpcRequest::Screencap(path) => {
                        let sw = display.surface.width;
                        let sh = display.surface.height;
                        canvas.blit_to_xrgb8888_scaled(&mut display.surface.pixels, sw, sh, sw);
                        let data = if path.ends_with(".ppm") {
                            display.surface.to_ppm()
                        } else {
                            display.surface.to_png()
                        };
                        match fs::write(&path, &data) {
                            Ok(()) => {
                                let _ = writeln!(stream, "OK {path} ({} bytes)", data.len());
                            }
                            Err(e) => {
                                let _ = writeln!(stream, "ERR {e}");
                            }
                        }
                    }
                    IpcRequest::Tap(x, y) => {
                        events.push((InputEvent::TouchDown { x, y }, now_ns));
                        events.push((InputEvent::TouchUp { x, y }, now_ns.saturating_add(1_000)));
                        let _ = writeln!(stream, "OK TAP {x} {y}");
                    }
                    IpcRequest::Swipe(x1, y1, x2, y2) => {
                        events.push((InputEvent::TouchDown { x: x1, y: y1 }, now_ns));
                        for step in 1..=6 {
                            let mx = x1 + ((x2 - x1) * step) / 6;
                            let my = y1 + ((y2 - y1) * step) / 6;
                            events.push((
                                InputEvent::TouchMove { x: mx, y: my },
                                now_ns.saturating_add((step as u64) * 4_000_000),
                            ));
                        }
                        events.push((
                            InputEvent::TouchUp { x: x2, y: y2 },
                            now_ns.saturating_add(28_000_000),
                        ));
                        let _ = writeln!(stream, "OK SWIPE {x1} {y1} -> {x2} {y2}");
                    }
                    IpcRequest::Key(k) => {
                        let ev = match k.to_ascii_uppercase().as_str() {
                            "BACK" | "4" => Some(InputEvent::SwipeBack),
                            "POWER" | "26" => Some(InputEvent::PowerToggle),
                            "ENTER" | "66" => Some(InputEvent::KeySelect),
                            "VOLUME_UP" | "VOL_UP" | "24" => Some(InputEvent::KeyFocusPrev),
                            "VOLUME_DOWN" | "VOL_DOWN" | "25" => Some(InputEvent::KeyFocusNext),
                            "QUICK_SETTINGS" | "QS" => Some(InputEvent::PullDownQuickSettings),
                            "SCREENSHOT" => Some(InputEvent::ScreenshotCombo),
                            _ => None,
                        };
                        if let Some(e) = ev {
                            events.push((e, now_ns));
                            let _ = writeln!(stream, "OK KEY {k}");
                        } else {
                            let _ = writeln!(stream, "ERR unknown key {k}");
                        }
                    }
                    IpcRequest::DumpUi => {
                        let _ = writeln!(stream, "{}", ui.dump_ui_json());
                    }
                }
            }
        }

        if pulih::ops::take_recovery_socket_wake() {
            display.set_master();
            ui.push_trace("[fastbootd] Returned to Pulih recovery via fastboot reboot recovery.");
            dirty = true;
        }

        let (w, h) = display.info();
        let mut pending_move: Option<(i32, i32)> = None;
        for (ev, ts_ns) in events {
            // 1. Physical Power button ALWAYS cleanly toggles Screen Sleep <-> Wake!
            if ev == InputEvent::PowerToggle {
                pending_move = None;
                dragging = false;
                resampler.reset();
                last_activity = Instant::now();
                trigger_haptic_click(18);
                if display.blanked {
                    display.set_blank(false);
                    screen_dimmed = false;
                    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), backlight_pct.max(25));
                    let t = render_ui_to_display(&ui, &mut canvas, &mut display, int_scale);
                    last_vblank_dt = Some(choreo.on_vblank(t.vblank_ns));
                } else {
                    display.set_blank(true);
                    screen_dimmed = true;
                    dma_guard.release();
                    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), 0);
                }
                continue;
            }

            // 2. While screen is blanked, ignore stray touches/volume keys (anti-pocket wake)
            if display.blanked {
                continue;
            }

            last_activity = Instant::now();
            if screen_dimmed {
                screen_dimmed = false;
                let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), backlight_pct.max(25));
            }

            // Flush any buffered TouchMove before a non-TouchMove event in the same batch
            // (e.g. IPC Swipe pushing TouchDown -> TouchMove* -> TouchUp in one turn).
            if !matches!(ev, InputEvent::TouchMove { .. }) {
                if let Some((mx, my)) = pending_move.take() {
                    if let DeviceAction::SetBrightness(level) =
                        ui.handle_touch_px("move", mx, my, w, h)
                    {
                        let pct = ((level as u32 * 100 + 127) / 255).clamp(5, 100) as u8;
                        backlight_pct = pct;
                        let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), pct);
                    }
                }
            }

            let sample_ts = if ts_ns > 0 { ts_ns } else { monotonic_ns() };
            let action = match ev {
                InputEvent::TouchDown { x, y } => {
                    resampler.reset();
                    resampler.push(x as f32, y as f32, sample_ts);
                    dragging = true;
                    dirty = true;
                    ui.handle_touch_px("down", x, y, w, h)
                }
                InputEvent::TouchMove { x, y } => {
                    resampler.push(x as f32, y as f32, sample_ts);
                    dragging = true;
                    pending_move = Some((x, y));
                    dirty = true;
                    DeviceAction::None
                }
                InputEvent::TouchUp { x, y } => {
                    dragging = false;
                    resampler.reset();
                    let pre_mode = ui.gesture_mode;
                    let pre_back_pull = ui.back_pull;
                    let had_hit = ui.touch_down_id.is_some();
                    let act = ui.handle_touch_px("up", x, y, w, h);
                    if should_trigger_touch_up_haptic(pre_mode, pre_back_pull, had_hit, &act) {
                        trigger_haptic_click(14);
                    }
                    dirty = true;
                    act
                }
                InputEvent::ScreenshotCombo => {
                    canvas.blit_to_xrgb8888_scaled(&mut display.surface.pixels, w, h, w);
                    let _ = fs::write("/tmp/pulih-screenshot.png", display.surface.to_png());
                    ui.push_trace("[sys] Saved /tmp/pulih-screenshot.png");
                    dirty = true;
                    DeviceAction::None
                }
                InputEvent::SwipeBack => {
                    trigger_haptic_click(14);
                    // Simulate predictive edge-back pull from left edge
                    let _ = ui.handle_touch_px("down", 8, (h / 2) as i32, w, h);
                    let _ = ui.handle_touch_px("move", (w / 4) as i32, (h / 2) as i32, w, h);
                    dirty = true;
                    ui.handle_touch_px("up", (w / 4) as i32, (h / 2) as i32, w, h)
                }
                InputEvent::KeyFocusPrev | InputEvent::KeyFocusNext => {
                    trigger_haptic_click(14);
                    DeviceAction::None
                }
                _ => DeviceAction::None,
            };

            match action {
                DeviceAction::None => {}
                DeviceAction::RebootSystem => {
                    powerctl_reboot("reboot");
                    return;
                }
                DeviceAction::RebootBootloader => {
                    powerctl_reboot("reboot,bootloader");
                    return;
                }
                DeviceAction::RebootRecovery => {
                    powerctl_reboot("reboot,recovery");
                    return;
                }
                DeviceAction::PowerOff => {
                    powerctl_reboot("shutdown");
                    return;
                }
                DeviceAction::SwitchSlot => {
                    let next_letter = if ui.active_slot == "A" { "b" } else { "a" };
                    let next_idx = if next_letter == "b" { "1" } else { "0" };
                    let mut switched = false;
                    let mut status_detail = String::new();

                    if let Ok(out) = Command::new(pasang_bin())
                        .args(["slot", next_letter])
                        .output()
                    {
                        if out.status.success() {
                            switched = true;
                            status_detail = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        } else {
                            status_detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        }
                    }

                    if !switched {
                        if let Ok(out) = Command::new("bootctl")
                            .args(["set-active-boot-slot", next_idx])
                            .output()
                        {
                            if out.status.success() {
                                switched = true;
                                status_detail = format!("bootctl set-active-boot-slot {next_idx} OK");
                            } else {
                                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                                if !err.is_empty() {
                                    status_detail = err;
                                }
                            }
                        }
                    }

                    if switched {
                        gpu_mgr.active_slot_suffix = format!("_{next_letter}");
                        ui.active_slot = next_letter.to_ascii_uppercase();
                        ui.last_action = format!("Active Slot -> {}", ui.active_slot);
                        ui.push_trace(format!(
                            "[slot] Switched active slot -> {} ({})",
                            ui.active_slot, status_detail
                        ));
                    } else {
                        gpu_mgr.active_slot_suffix = detect_active_slot_suffix();
                        ui.active_slot = slot_letter_from_suffix(&gpu_mgr.active_slot_suffix);
                        ui.last_action = format!("Slot switch failed (still {})", ui.active_slot);
                        ui.push_trace(format!(
                            "[slot ERR] Failed to switch slot -> {next_letter}: {status_detail}"
                        ));
                    }
                    dirty = true;
                }
                DeviceAction::SetBrightness(level) => {
                    let pct = ((level as u32 * 100 + 127) / 255).clamp(5, 100) as u8;
                    backlight_pct = pct;
                    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), pct);
                }
                DeviceAction::SetRefreshHz(hz) => {
                    display.set_refresh_hz(hz);
                    ui.refresh_hz = display.refresh_hz;
                    choreo.set_refresh_hz(display.refresh_hz);
                    dirty = true;
                }
                DeviceAction::StartAdbSideload => {
                    if sideload_rx.is_none() {
                        ui.push_trace("[adb] Launching minadbd sideload (background)...");
                        let cancel =
                            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let cancel_bg = std::sync::Arc::clone(&cancel);
                        let (tx, rx) = std::sync::mpsc::channel();
                        let bin = pasang_bin().to_string();
                        std::thread::spawn(move || {
                            let res =
                                pulih::ops::run_adb_sideload_cancelable(false, &bin, &cancel_bg);
                            let _ = tx.send(res);
                        });
                        sideload_cancel = Some(cancel);
                        sideload_rx = Some(rx);
                    }
                    dirty = true;
                }
                DeviceAction::StopAdbSideload => {
                    if let Some(cancel) = &sideload_cancel {
                        cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                        ui.push_trace("[adb] Stopping sideload & restoring mtp,adb...");
                    }
                    dirty = true;
                }
                DeviceAction::StartFastbootd => {
                    ui.push_trace("[fastbootd] Releasing super dm-linear mounts & switching USB to fastbootd...");
                    gpu_mgr.disable_safe();
                    pulih::super_mount::teardown_all_super_ro_mounts();
                    pulih::ops::enter_fastbootd_service(false);
                    ui.push_trace("[fastbootd] Active — connect via `fastboot` on PC.");
                    dirty = true;
                }
                DeviceAction::FlashZip(first_path) => {
                    let mut batch = vec![first_path];
                    batch.extend(ui.flash_queue.drain(..));
                    for path in batch {
                        let start_msg = format!("[ota] Installing {path} via pasang...");
                        ui.push_trace(&start_msg);
                        ui.push_install_log(format!("Installing {path}..."));
                        let t = render_ui_to_display(&ui, &mut canvas, &mut display, int_scale);
                        let _ = choreo.on_vblank(t.vblank_ns);
                        match Command::new(pasang_bin())
                            .args(["install", &path])
                            .output()
                        {
                            Ok(out) => {
                                let ok = out.status.success();
                                let msg = String::from_utf8_lossy(&out.stdout);
                                for line in msg.lines().take(6) {
                                    ui.push_trace(format!("[ota] {line}"));
                                    ui.push_install_log(line.to_string());
                                }
                                if !ok {
                                    let err = String::from_utf8_lossy(&out.stderr);
                                    for line in err.lines().take(4) {
                                        ui.push_trace(format!("[ota ERR] {line}"));
                                        ui.push_install_log(format!("ERR: {line}"));
                                    }
                                }
                                let summary = if ok {
                                    format!("OK: {path}")
                                } else {
                                    format!("FAILED: {path}")
                                };
                                ui.push_install_log(&summary);
                                ui.push_trace(format!("[ota] {summary}"));
                                if !ok {
                                    break;
                                }
                            }
                            Err(e) => {
                                let err_line = format!("failed to launch pasang: {e}");
                                ui.push_install_log(format!("ERR: {err_line}"));
                                ui.push_trace(format!("[ota ERR] {err_line}"));
                                break;
                            }
                        }
                    }
                    dirty = true;
                }
                DeviceAction::WipeData => {
                    let fstype = if ui.wipe.fs_type == 1 { "ext4" } else { "f2fs" };
                    ui.push_trace(format!("[wipe] Formatting /data ({fstype})..."));
                    let t = render_ui_to_display(&ui, &mut canvas, &mut display, int_scale);
                    let _ = choreo.on_vblank(t.vblank_ns);
                    match pulih::ops::execute_wipe("format_data", Some(fstype)) {
                        Ok(msg) => {
                            ui.wipe.status_msg = msg.clone();
                            ui.push_trace(format!("[wipe] {msg}"));
                        }
                        Err(e) => {
                            ui.wipe.status_msg = format!("ERR: {e}");
                            ui.push_trace(format!("[wipe ERR] {e}"));
                        }
                    }
                    dirty = true;
                }
                DeviceAction::WipeSelected => {
                    let names = ["dalvik", "cache", "data", "metadata", "data"];
                    let parts = ui.wipe.partitions;
                    let mut done = Vec::new();
                    for (i, on) in parts.into_iter().enumerate() {
                        if !on {
                            continue;
                        }
                        let target = names.get(i).copied().unwrap_or("cache");
                        if done.contains(&target) {
                            continue;
                        }
                        done.push(target);
                        match pulih::ops::execute_wipe(target, None) {
                            Ok(msg) => {
                                ui.wipe.status_msg = msg.clone();
                                ui.push_trace(format!("[wipe] {msg}"));
                            }
                            Err(e) => {
                                ui.wipe.status_msg = format!("ERR: {e}");
                                ui.push_trace(format!("[wipe ERR] {e}"));
                            }
                        }
                    }
                    dirty = true;
                }
                DeviceAction::CreateBackup => {
                    let names = ["boot", "init_boot", "dtbo", "super", "data"];
                    let targets: Vec<String> = ui
                        .backup
                        .partitions
                        .iter()
                        .enumerate()
                        .filter(|(_, &on)| on)
                        .filter_map(|(i, _)| names.get(i).map(|s| (*s).to_string()))
                        .collect();
                    let compress = ui.backup.compression != 2;
                    let ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let out_dir = pulih::ops::default_backup_root().join(format!("pulih_snap_{ts}"));
                    ui.push_trace(format!("[backup] Creating {}...", out_dir.display()));
                    let t = render_ui_to_display(&ui, &mut canvas, &mut display, int_scale);
                    let _ = choreo.on_vblank(t.vblank_ns);
                    match pulih::ops::execute_backup(&out_dir, &targets, compress) {
                        Ok(msg) => {
                            ui.backup.status_msg = msg.clone();
                            ui.push_trace(format!("[backup] {msg}"));
                            let real_bks = pulih::ops::list_real_backups();
                            if !real_bks.is_empty() {
                                ui.backup.snapshots = real_bks;
                            }
                        }
                        Err(e) => {
                            ui.backup.status_msg = format!("ERR: {e}");
                            ui.push_trace(format!("[backup ERR] {e}"));
                        }
                    }
                    dirty = true;
                }
                DeviceAction::RestoreBackup(name) => {
                    let cand_otg = Path::new("/mnt/usbotg/Pulih/Backups").join(&name);
                    let cand_int = Path::new("/sdcard/Pulih/Backups").join(&name);
                    let snap_dir = if cand_otg.is_dir() { cand_otg } else { cand_int };
                    ui.push_trace(format!("[restore] Restoring {}...", snap_dir.display()));
                    let t = render_ui_to_display(&ui, &mut canvas, &mut display, int_scale);
                    let _ = choreo.on_vblank(t.vblank_ns);
                    match pulih::ops::execute_restore(&snap_dir) {
                        Ok(msg) => {
                            ui.backup.status_msg = msg.clone();
                            ui.push_trace(format!("[restore] {msg}"));
                        }
                        Err(e) => {
                            ui.backup.status_msg = format!("ERR: {e}");
                            ui.push_trace(format!("[restore ERR] {e}"));
                        }
                    }
                    dirty = true;
                }
            }
        }

        // Resample 240Hz touch trajectory to `next_vsync - 2.0ms` before rendering while dragging.
        if dragging && !display.blanked {
            let sample_time = choreo.sample_time_for_next_frame(monotonic_ns());
            if let Some((rx, ry)) = resampler.resample(sample_time) {
                if let DeviceAction::SetBrightness(level) =
                    ui.handle_touch_px("move", rx.round() as i32, ry.round() as i32, w, h)
                {
                    let pct = ((level as u32 * 100 + 127) / 255).clamp(5, 100) as u8;
                    backlight_pct = pct;
                    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), pct);
                }
                dirty = true;
            } else if let Some((mx, my)) = pending_move.take() {
                if let DeviceAction::SetBrightness(level) =
                    ui.handle_touch_px("move", mx, my, w, h)
                {
                    let pct = ((level as u32 * 100 + 127) / 255).clamp(5, 100) as u8;
                    backlight_pct = pct;
                    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), pct);
                }
                dirty = true;
            }
        }

        // Advance 120Hz Android 17 Mini-OS springs, kinetic scrolling & ripples (0.0% idle CPU when settled)
        let dt_s = last_vblank_dt
            .take()
            .unwrap_or_else(|| last_frame.elapsed().as_secs_f32().clamp(0.001, 0.033));
        last_frame = Instant::now();
        if !display.blanked && ui.tick(dt_s) {
            dirty = true;
        }

        if last_telemetry.elapsed() >= Duration::from_secs(2) {
            last_telemetry = Instant::now();
            power = PowerTelemetry::read_live();
            let _ = power.step_thermal_governor();
            let new_batt = power.capacity_pct;
            let new_temp = (power.temp_tenths_c as f32) / 10.0;
            let new_free = f32::from_bits(data_free_bits.load(Ordering::Relaxed));
            if new_batt != ui.battery_pct
                || (new_temp - ui.temp_c).abs() >= 0.5
                || (new_free - ui.data_free_gib).abs() >= 0.1
            {
                ui.battery_pct = new_batt;
                ui.temp_c = new_temp;
                ui.data_free_gib = new_free;
                if ui.screen == 0 || ui.screen == 4 || ui.screen == 5 {
                    dirty = true;
                }
            }
            match evaluate_oled_idle(last_activity.elapsed().as_secs(), false) {
                DisplayPowerState::Blanked if !display.blanked => {
                    display.set_blank(true);
                    screen_dimmed = true;
                    dragging = false;
                    dma_guard.release();
                    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), 0);
                }
                DisplayPowerState::Dimmed if !display.blanked && !screen_dimmed => {
                    screen_dimmed = true;
                    let _ = set_backlight_pct(Path::new(BACKLIGHT_DIR), 10);
                }
                _ => {}
            }
        }

        // Hardware VSync-paced 60-120 Hz presentation via `flip_vsync` + `VsyncChoreographer`
        if dirty && !display.blanked {
            let timings = render_ui_to_display(&ui, &mut canvas, &mut display, int_scale);
            let vblank_dt = choreo.on_vblank(timings.vblank_ns);
            last_vblank_dt = Some(vblank_dt);
            if animating || dragging || ui.is_animating() {
                if let Some(line) = perf_tracker.record_animated(timings, &choreo) {
                    let _ = fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open("/tmp/pulih.log")
                        .and_then(|mut f| {
                            use std::io::Write as _;
                            writeln!(f, "{line}")
                        });
                }
            }
        }
    }
}

fn slot_letter_from_suffix(suffix: &str) -> String {
    if suffix.eq_ignore_ascii_case("_b") || suffix.eq_ignore_ascii_case("b") {
        "B".to_string()
    } else {
        "A".to_string()
    }
}

fn read_data_free_gib() -> f32 {
    for bin in ["/system/bin/df", "df"] {
        if let Ok(out) = Command::new(bin).args(["-k", "/data"]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(line) = text.lines().nth(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 4 {
                        if let Ok(avail_kib) = cols[3].parse::<u64>() {
                            return (avail_kib as f64 / (1024.0 * 1024.0)) as f32;
                        }
                    }
                }
            }
        }
    }
    0.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_consecutive_touch_moves_preserving_boundaries() {
        let input = vec![
            InputEvent::TouchDown { x: 10, y: 20 },
            InputEvent::TouchMove { x: 12, y: 25 },
            InputEvent::TouchMove { x: 15, y: 30 },
            InputEvent::TouchMove { x: 20, y: 40 },
            InputEvent::TouchUp { x: 20, y: 40 },
            InputEvent::TouchMove { x: 50, y: 60 },
            InputEvent::TouchMove { x: 55, y: 65 },
            InputEvent::PowerToggle,
            InputEvent::TouchMove { x: 70, y: 80 },
        ];
        let out = coalesce_input_events(input);
        assert_eq!(
            out,
            vec![
                InputEvent::TouchDown { x: 10, y: 20 },
                InputEvent::TouchMove { x: 20, y: 40 },
                InputEvent::TouchUp { x: 20, y: 40 },
                InputEvent::TouchMove { x: 55, y: 65 },
                InputEvent::PowerToggle,
                InputEvent::TouchMove { x: 70, y: 80 },
            ]
        );
    }

    #[test]
    fn frame_perf_tracker_logs_every_60_animated_frames_only() {
        let mut tracker = FramePerfTracker::new();
        let mut choreo = VsyncChoreographer::new(120);
        for i in 0..59 {
            let vblank_ns = 1_000_000_000u64 + (i as u64) * 8_333_333;
            let _ = choreo.on_vblank(vblank_ns);
            assert!(
                tracker
                    .record_animated(
                        FrameTimings {
                            render_us: 1500,
                            blit_us: 1200,
                            flip_us: 500,
                            vblank_ns,
                        },
                        &choreo,
                    )
                    .is_none(),
                "must not log before 60th frame (frame {i})"
            );
        }
        let vblank_ns = 1_000_000_000u64 + 59 * 8_333_333;
        let _ = choreo.on_vblank(vblank_ns);
        let summary = tracker
            .record_animated(
                FrameTimings {
                    render_us: 1500,
                    blit_us: 1200,
                    flip_us: 500,
                    vblank_ns,
                },
                &choreo,
            )
            .expect("must emit summary on 60th animated frame");
        assert!(summary.contains("render_us=1500"));
        assert!(summary.contains("blit_us=1200"));
        assert!(summary.contains("flip_us=500"));
        assert!(summary.contains("fps="));
        assert!(summary.contains("missed="));
        assert!(summary.contains("jitter_us="));
        assert!(tracker
            .record_animated(FrameTimings::default(), &choreo)
            .is_none());
    }

    #[test]
    fn touch_up_haptic_fires_only_on_taps_or_button_actions_not_flings() {
        assert!(should_trigger_touch_up_haptic(
            GestureMode::Pending,
            0.0,
            true,
            &DeviceAction::None
        ));
        assert!(!should_trigger_touch_up_haptic(
            GestureMode::VerticalScroll,
            0.0,
            true,
            &DeviceAction::None
        ));
        assert!(!should_trigger_touch_up_haptic(
            GestureMode::RecentsScrollX,
            0.0,
            true,
            &DeviceAction::None
        ));
        assert!(!should_trigger_touch_up_haptic(
            GestureMode::HorizontalPager,
            0.0,
            true,
            &DeviceAction::None
        ));
        assert!(!should_trigger_touch_up_haptic(
            GestureMode::SliderDrag,
            0.0,
            true,
            &DeviceAction::SetBrightness(128)
        ));
        assert!(should_trigger_touch_up_haptic(
            GestureMode::Pending,
            0.0,
            false,
            &DeviceAction::SwitchSlot
        ));
    }
}
