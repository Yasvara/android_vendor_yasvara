// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `pulih-host` — Minimal pure-Rust display/input supervisor for `Pulih`
//! recovery hot-reload architecture.
//!
//! Launches and supervises a hot-swappable `pulih-worker` process over a shared
//! `memfd` framebuffer and Unix domain socket. On Android devices, drives the
//! display via `pulih_sys::drm::DrmDevice` + `pulih_sys::evdev::EvdevDevices` +
//! `pulih_sys::haptics::haptic_click`; on Linux desktops (or when `--desktop`
//! is passed), serves an interactive HTML5 live preview over loopback HTTP.

mod desktop;
mod panic_overlay;
mod supervisor;

use desktop::DesktopBackend;
use pulih_hot::DEFAULT_TOKENS_PATH;
use supervisor::Supervisor;

use std::env;
use std::path::PathBuf;
use std::process;

const DEFAULT_WIDTH: u32 = 1280;
const DEFAULT_HEIGHT: u32 = 2772;
const DEFAULT_HZ: u32 = 120;

#[derive(Clone, Debug, PartialEq, Eq)]
struct CliArgs {
    worker: PathBuf,
    tokens: PathBuf,
    width: u32,
    height: u32,
    hz: u32,
    desktop: bool,
    show_help: bool,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            worker: default_worker_path(),
            tokens: PathBuf::from(DEFAULT_TOKENS_PATH),
            width: DEFAULT_WIDTH,
            height: DEFAULT_HEIGHT,
            hz: DEFAULT_HZ,
            desktop: false,
            show_help: false,
        }
    }
}

fn default_worker_path() -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("pulih-worker");
            if sibling.exists() {
                return sibling;
            }
        }
    }
    #[cfg(target_os = "android")]
    {
        PathBuf::from("/system/bin/pulih-worker")
    }
    #[cfg(not(target_os = "android"))]
    {
        PathBuf::from("pulih-worker")
    }
}

fn parse_args<I, S>(iter: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut args = CliArgs::default();
    let mut it = iter.into_iter().peekable();

    while let Some(raw) = it.next() {
        let arg = raw.as_ref();
        if arg == "-h" || arg == "--help" {
            args.show_help = true;
            return Ok(args);
        }
        if arg == "--desktop" {
            args.desktop = true;
            continue;
        }

        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v.to_owned())),
            None => (arg, None),
        };

        let next_val = |flag_name: &str,
                        inline: Option<String>,
                        it: &mut std::iter::Peekable<_>|
         -> Result<String, String> {
            if let Some(v) = inline {
                return Ok(v);
            }
            it.next()
                .map(|s: S| s.as_ref().to_owned())
                .ok_or_else(|| format!("missing value for {flag_name}"))
        };

        match flag {
            "--worker" => {
                let v = next_val("--worker", inline_val, &mut it)?;
                args.worker = PathBuf::from(v);
            }
            "--tokens" => {
                let v = next_val("--tokens", inline_val, &mut it)?;
                args.tokens = PathBuf::from(v);
            }
            "--width" => {
                let v = next_val("--width", inline_val, &mut it)?;
                args.width = v
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --width value: {v}"))?;
                if args.width == 0 {
                    return Err("--width must be > 0".to_owned());
                }
            }
            "--height" => {
                let v = next_val("--height", inline_val, &mut it)?;
                args.height = v
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --height value: {v}"))?;
                if args.height == 0 {
                    return Err("--height must be > 0".to_owned());
                }
            }
            "--hz" => {
                let v = next_val("--hz", inline_val, &mut it)?;
                args.hz = v
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --hz value: {v}"))?;
                if args.hz == 0 {
                    return Err("--hz must be > 0".to_owned());
                }
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    Ok(args)
}

fn print_usage() {
    eprintln!(
        "Usage: pulih-host [OPTIONS]\n\n\
         Options:\n\
         \x20 --worker <path>   Path to pulih-worker binary\n\
         \x20 --tokens <path>   Path to live design tokens file (default: {DEFAULT_TOKENS_PATH})\n\
         \x20 --width <u32>     Desktop framebuffer width in px (default: {DEFAULT_WIDTH})\n\
         \x20 --height <u32>    Desktop framebuffer height in px (default: {DEFAULT_HEIGHT})\n\
         \x20 --hz <u32>        Target refresh rate in Hz (default: {DEFAULT_HZ})\n\
         \x20 --desktop         Force desktop HTTP live-preview backend\n\
         \x20 -h, --help        Show this help message"
    );
}

// ---------------------------------------------------------------------------
// Android DRM/KMS + evdev + haptics HostBackend
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
mod android_backend {
    use crate::supervisor::HostBackend;
    use pulih_hot::protocol::HostToWorker;
    use pulih_sys::drm::{DrmDevice, DrmInfo};
    use pulih_sys::evdev::{EvdevDevices, RawInputEvent};
    use pulih_sys::haptics::haptic_click;

    const EV_SYN: u16 = 0x00;
    const EV_KEY: u16 = 0x01;
    const EV_ABS: u16 = 0x03;

    const SYN_REPORT: u16 = 0x00;
    const BTN_TOUCH: u16 = 0x14a;

    const ABS_X: u16 = 0x00;
    const ABS_Y: u16 = 0x01;
    const ABS_MT_SLOT: u16 = 0x2f;
    const ABS_MT_POSITION_X: u16 = 0x35;
    const ABS_MT_POSITION_Y: u16 = 0x36;
    const ABS_MT_TRACKING_ID: u16 = 0x39;

    /// Thin `HostBackend` wrapping `pulih_sys::drm::DrmDevice`,
    /// `pulih_sys::evdev::EvdevDevices`, and `pulih_sys::haptics::haptic_click`.
    pub struct DrmHostBackend {
        drm: DrmDevice,
        info: DrmInfo,
        evdev: EvdevDevices,
        raw_buf: Vec<RawInputEvent>,
        slot: i32,
        raw_x: i32,
        raw_y: i32,
        min_x: i32,
        max_x: i32,
        min_y: i32,
        max_y: i32,
        touching: bool,
        pending_down: bool,
        pending_up: bool,
        pos_dirty: bool,
    }

    impl DrmHostBackend {
        pub fn init(target_hz: u32) -> Result<Self, String> {
            let drm = DrmDevice::init(target_hz)?;
            let info = drm.info();
            let evdev = EvdevDevices::open_all();
            let (_dev_cnt, diag_max_x, diag_max_y) = evdev.diagnostics();

            Ok(Self {
                drm,
                info,
                evdev,
                raw_buf: Vec::with_capacity(64),
                slot: 0,
                raw_x: 0,
                raw_y: 0,
                min_x: 0,
                max_x: if diag_max_x > 0 {
                    diag_max_x
                } else {
                    info.width.saturating_sub(1) as i32
                },
                min_y: 0,
                max_y: if diag_max_y > 0 {
                    diag_max_y
                } else {
                    info.height.saturating_sub(1) as i32
                },
                touching: false,
                pending_down: false,
                pending_up: false,
                pos_dirty: false,
            })
        }

        #[inline]
        fn map_x(&self, raw: i32) -> i32 {
            let span = (self.max_x - self.min_x).max(1) as i64;
            let rel = (raw - self.min_x) as i64;
            let max_px = self.info.width.saturating_sub(1) as i64;
            ((rel * max_px) / span).clamp(0, max_px) as i32
        }

        #[inline]
        fn map_y(&self, raw: i32) -> i32 {
            let span = (self.max_y - self.min_y).max(1) as i64;
            let rel = (raw - self.min_y) as i64;
            let max_px = self.info.height.saturating_sub(1) as i64;
            ((rel * max_px) / span).clamp(0, max_px) as i32
        }
    }

    impl HostBackend for DrmHostBackend {
        fn width(&self) -> u32 {
            self.info.width
        }

        fn height(&self) -> u32 {
            self.info.height
        }

        fn stride_px(&self) -> u32 {
            self.info.stride_px
        }

        fn refresh_hz(&self) -> u32 {
            self.info.refresh_hz
        }

        fn present(&mut self, pixels: &[u32], _dirty: (u32, u32, u32, u32)) {
            let w = self.info.width as usize;
            let h = self.info.height as usize;
            let stride = self.info.stride_px as usize;
            let dst = self.drm.backbuffer_mut();

            if stride == w {
                let copy_len = (w * h).min(pixels.len()).min(dst.len());
                dst[..copy_len].copy_from_slice(&pixels[..copy_len]);
            } else {
                for y in 0..h {
                    let src_start = y * w;
                    let src_end = src_start + w;
                    let dst_start = y * stride;
                    let dst_end = dst_start + w;
                    if src_end <= pixels.len() && dst_end <= dst.len() {
                        dst[dst_start..dst_end].copy_from_slice(&pixels[src_start..src_end]);
                    }
                }
            }

            if let Err(err) = self.drm.flip() {
                eprintln!("pulih-host: drm flip failed: {err}");
            }
        }

        fn poll_inputs(&mut self, timeout_ms: i32) -> Vec<HostToWorker> {
            self.raw_buf.clear();
            let _ = self.evdev.poll(timeout_ms, &mut self.raw_buf);
            if self.raw_buf.is_empty() {
                return Vec::new();
            }

            let mut out = Vec::with_capacity(self.raw_buf.len());
            for i in 0..self.raw_buf.len() {
                let ev = self.raw_buf[i];
                if ev.has_abs != 0 && ev.max_x > ev.min_x && ev.max_y > ev.min_y {
                    self.min_x = ev.min_x;
                    self.max_x = ev.max_x;
                    self.min_y = ev.min_y;
                    self.max_y = ev.max_y;
                }

                match ev.type_ {
                    EV_ABS => match ev.code {
                        ABS_MT_SLOT => self.slot = ev.value,
                        ABS_MT_TRACKING_ID if self.slot == 0 => {
                            if ev.value >= 0 {
                                self.touching = true;
                                self.pending_down = true;
                            } else {
                                self.touching = false;
                                self.pending_up = true;
                            }
                        }
                        ABS_MT_POSITION_X | ABS_X if self.slot == 0 => {
                            self.raw_x = ev.value;
                            self.pos_dirty = true;
                        }
                        ABS_MT_POSITION_Y | ABS_Y if self.slot == 0 => {
                            self.raw_y = ev.value;
                            self.pos_dirty = true;
                        }
                        _ => {}
                    },
                    EV_KEY => {
                        if ev.code == BTN_TOUCH {
                            if ev.value != 0 {
                                if !self.touching {
                                    self.touching = true;
                                    self.pending_down = true;
                                }
                            } else if self.touching {
                                self.touching = false;
                                self.pending_up = true;
                            }
                        } else if ev.value == 0 || ev.value == 1 {
                            let pressed = ev.value == 1;
                            if pressed {
                                let _ = haptic_click(12);
                            }
                            out.push(HostToWorker::Key {
                                code: ev.code,
                                pressed,
                            });
                        }
                    }
                    EV_SYN if ev.code == SYN_REPORT => {
                        let x = self.map_x(self.raw_x);
                        let y = self.map_y(self.raw_y);
                        if self.pending_down {
                            self.pending_down = false;
                            self.pos_dirty = false;
                            let _ = haptic_click(10);
                            out.push(HostToWorker::TouchDown { x, y });
                        } else if self.pending_up {
                            self.pending_up = false;
                            self.pos_dirty = false;
                            out.push(HostToWorker::TouchUp { x, y });
                        } else if self.touching && self.pos_dirty {
                            self.pos_dirty = false;
                            out.push(HostToWorker::TouchMove { x, y });
                        }
                    }
                    _ => {}
                }
            }

            out
        }

        fn set_refresh_hz(&mut self, hz: u32) {
            match self.drm.set_refresh(hz) {
                Ok(actual) => self.info.refresh_hz = actual,
                Err(err) => eprintln!("pulih-host: drm set_refresh({hz}) failed: {err}"),
            }
        }

        fn set_blank(&mut self, blank: bool) {
            if let Err(err) = self.drm.set_blank(blank) {
                eprintln!("pulih-host: drm set_blank({blank}) failed: {err}");
            }
        }
    }
}

fn run(args: CliArgs) -> Result<(), String> {
    #[cfg(target_os = "android")]
    if !args.desktop {
        let backend = android_backend::DrmHostBackend::init(args.hz)?;
        let mut sup = Supervisor::new(backend, args.worker, args.tokens)?;
        return sup.run_loop();
    }

    let backend = DesktopBackend::new(args.width, args.height, args.hz, Some(args.tokens.clone()))
        .map_err(|e| format!("failed to start desktop live-preview backend: {e}"))?;
    let mut sup = Supervisor::new(backend, args.worker, args.tokens)?;
    sup.run_loop()
}

fn main() {
    let args = match parse_args(env::args().skip(1)) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("pulih-host: {err}");
            print_usage();
            process::exit(2);
        }
    };

    if args.show_help {
        print_usage();
        return;
    }

    if let Err(err) = run(args) {
        eprintln!("pulih-host: fatal: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_args_defaults() {
        let parsed = parse_args(Vec::<&str>::new()).expect("default args");
        assert_eq!(parsed.width, DEFAULT_WIDTH);
        assert_eq!(parsed.height, DEFAULT_HEIGHT);
        assert_eq!(parsed.hz, DEFAULT_HZ);
        assert_eq!(parsed.tokens, PathBuf::from(DEFAULT_TOKENS_PATH));
        assert!(!parsed.desktop);
        assert!(!parsed.show_help);
    }

    #[test]
    fn test_parse_args_custom_flags() {
        let parsed = parse_args([
            "--worker",
            "/tmp/custom-worker",
            "--tokens=/tmp/my.tokens",
            "--width",
            "1080",
            "--height=2400",
            "--hz",
            "60",
            "--desktop",
        ])
        .expect("custom args");

        assert_eq!(parsed.worker, PathBuf::from("/tmp/custom-worker"));
        assert_eq!(parsed.tokens, PathBuf::from("/tmp/my.tokens"));
        assert_eq!(parsed.width, 1080);
        assert_eq!(parsed.height, 2400);
        assert_eq!(parsed.hz, 60);
        assert!(parsed.desktop);
    }

    #[test]
    fn test_parse_args_rejects_invalid() {
        assert!(parse_args(["--width", "0"]).is_err());
        assert!(parse_args(["--hz", "abc"]).is_err());
        assert!(parse_args(["--unknown"]).is_err());
        assert!(parse_args(["--worker"]).is_err());
    }
}
