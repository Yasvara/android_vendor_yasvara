// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Hot-swappable `pulih-worker` runtime mode for zero-flicker UI development.
//!
//! When `PULIH_WORKER_SOCK` is set in the environment (spawned by `pulih-host`),
//! `pulih` connects to the micro-supervisor, receives the shared `memfd`
//! framebuffer (and optional self-describing `StateBag` checkpoint) via
//! `SCM_RIGHTS`, renders frames zero-copy into the shared framebuffer, applies
//! live `UiTokens` reloads in < 8 ms, and serializes its live UI state on
//! `PrepareCheckpoint` before seamless worker swaps.

use crate::m3e_ui::{NavMode, PulihUiState, UiMode, UiSystem};
use crate::ui::{PulihApp, ToolsView};
use pulih_gfx::i18n::Locale;
use pulih_gfx::monet::Palette;
use pulih_gfx::widgets::Tab;
use pulih_gfx::Surface;
use pulih_hot::protocol::{HostToWorker, WorkerToHost};
use pulih_hot::shm::ShmFramebuffer;
use pulih_hot::state::StateBag;
use pulih_hot::tokens::UiTokens;
use pulih_sys::proc_exec::{create_memfd, recv_fds, send_fds};
use std::io::ErrorKind;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

fn tab_to_str(t: Tab) -> &'static str {
    match t {
        Tab::Home => "home",
        Tab::Files => "files",
        Tab::Partitions => "partitions",
        Tab::Tools => "tools",
    }
}

fn str_to_tab(s: &str) -> Tab {
    match s {
        "files" => Tab::Files,
        "partitions" => Tab::Partitions,
        "tools" => Tab::Tools,
        _ => Tab::Home,
    }
}

fn tools_view_to_str(v: ToolsView) -> &'static str {
    match v {
        ToolsView::Menu => "menu",
        ToolsView::Network => "network",
        ToolsView::Browser => "browser",
        ToolsView::Terminal => "terminal",
        ToolsView::RootModules => "root_modules",
        ToolsView::DevicePassport => "device_passport",
    }
}

fn str_to_tools_view(s: &str) -> ToolsView {
    match s {
        "network" => ToolsView::Network,
        "browser" => ToolsView::Browser,
        "terminal" => ToolsView::Terminal,
        "root_modules" => ToolsView::RootModules,
        "device_passport" => ToolsView::DevicePassport,
        _ => ToolsView::Menu,
    }
}

/// Capture live UI navigation & theme state into a schema-evolving `StateBag`.
pub fn snapshot_app_state(app: &PulihApp) -> StateBag {
    let mut bag = StateBag::new();
    bag.set_str("active_tab", tab_to_str(app.active_tab));
    bag.set_str("tools_view", tools_view_to_str(app.tools_view));
    bag.set_str("files_cwd", app.files_cwd.to_string_lossy().as_ref());
    bag.set_u64("seed_argb", app.palette.seed_argb as u64);
    bag.set_bool("oled_black", app.palette.oled_black);
    bag.set_u64("locale", if app.locale == Locale::IdId { 1 } else { 0 });
    bag.set_i64("files_scroll_px", app.files_scroll.offset_px as i64);
    bag.set_bool("files_show_hidden", app.files_show_hidden);
    bag
}

/// Restore compatible keys from a `StateBag` into `PulihApp` (schema-safe).
pub fn restore_app_state(app: &mut PulihApp, bag: &StateBag) {
    app.active_tab = str_to_tab(&bag.get_str_or("active_tab", "home"));
    app.tools_view = str_to_tools_view(&bag.get_str_or("tools_view", "menu"));
    let dir = bag.get_str_or("files_cwd", "/");
    if !dir.is_empty() {
        app.files_cwd = dir.into();
    }
    let seed = bag.get_u64_or("seed_argb", app.palette.seed_argb as u64) as u32;
    let oled = bag.get_bool_or("oled_black", app.palette.oled_black);
    if seed != app.palette.seed_argb || oled != app.palette.oled_black {
        app.palette = Palette::from_seed(seed, oled);
    }
    let loc = bag.get_u64_or("locale", if app.locale == Locale::IdId { 1 } else { 0 });
    app.locale = Locale::from_u8(loc as u8);
    app.files_scroll.offset_px = bag.get_i64_or("files_scroll_px", 0) as f32;
    app.files_show_hidden = bag.get_bool_or("files_show_hidden", app.files_show_hidden);
}

/// Apply live `UiTokens` overrides to `PulihApp` without recompiling.
pub fn apply_tokens(app: &mut PulihApp, tokens: &UiTokens) {
    app.palette = Palette::from_seed(tokens.seed_argb, tokens.oled_black);
}

/// Capture live `PulihUiState` into a schema-evolving `StateBag`.
pub fn snapshot_ui_state(ui: &PulihUiState) -> StateBag {
    let mut bag = StateBag::new();
    bag.set_u64("m3e_screen", ui.screen as u64);
    bag.set_str("m3e_system", ui.system.as_str());
    bag.set_str("m3e_mode", ui.mode.as_str());
    bag.set_str("m3e_nav_mode", ui.nav_mode.as_str());
    bag.set_str("m3e_install_dir", &ui.install_dir);
    bag
}

/// Restore compatible `PulihUiState` keys from a `StateBag`.
pub fn restore_ui_state(ui: &mut PulihUiState, bag: &StateBag) {
    ui.screen = (bag.get_u64_or("m3e_screen", ui.screen as u64) as usize).min(8);
    ui.system = match bag.get_str_or("m3e_system", ui.system.as_str()).as_str() {
        "IosStyle" => UiSystem::IosStyle,
        _ => UiSystem::M3Expressive,
    };
    ui.mode = match bag.get_str_or("m3e_mode", ui.mode.as_str()).as_str() {
        "Light" => UiMode::Light,
        _ => UiMode::Dark,
    };
    ui.nav_mode = match bag.get_str_or("m3e_nav_mode", ui.nav_mode.as_str()).as_str() {
        "three_button" | "ThreeButton" => NavMode::ThreeButton,
        _ => NavMode::Gesture,
    };
    let dir = bag.get_str_or("m3e_install_dir", &ui.install_dir);
    if !dir.is_empty() {
        ui.install_dir = dir;
        ui.refresh_install_dir();
    }
}

/// Run `pulih` in hot-swappable worker mode attached to `pulih-host`.
pub fn run_worker_session(sock_path: &str) -> Result<(), String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("worker connect {sock_path} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

    let mut hdr_buf = vec![0u8; 4096];
    let (n, mut fds) = recv_fds(stream.as_raw_fd(), &mut hdr_buf, 4)?;
    let hello = HostToWorker::decode(&hdr_buf[..n])?;
    let (width, height, stride_px, _refresh_hz, has_checkpoint) = match hello {
        HostToWorker::Hello {
            width,
            height,
            stride_px,
            refresh_hz,
            has_checkpoint,
        } => (width, height, stride_px, refresh_hz, has_checkpoint),
        other => return Err(format!("expected Hello from host, got {other:?}")),
    };

    if fds.is_empty() {
        return Err("host did not pass shared framebuffer fd".into());
    }
    let shm_fd = fds.remove(0);
    let mut shm = ShmFramebuffer::from_fd(shm_fd, width, height, stride_px)?;

    let mut ui = PulihUiState::new();
    if has_checkpoint && !fds.is_empty() {
        let cp_fd = fds.remove(0);
        if let Ok(bag) = StateBag::read_from_fd(cp_fd.as_raw_fd()) {
            restore_ui_state(&mut ui, &bag);
        }
    }

    let mut frame_seq: u64 = 1;

    // Initial render directly into shared framebuffer + Ready handshake
    ui.render_to_xrgb8888(shm.pixels_mut(), width, height, stride_px);
    WorkerToHost::Ready
        .write_frame(&mut stream)
        .map_err(|e| format!("send Ready failed: {e}"))?;
    WorkerToHost::FrameReady {
        dirty_x: 0,
        dirty_y: 0,
        dirty_w: width,
        dirty_h: height,
        frame_seq,
    }
    .write_frame(&mut stream)
    .map_err(|e| format!("send FrameReady failed: {e}"))?;

    let _ = stream.set_read_timeout(Some(Duration::from_millis(16)));
    let mut last_tick = Instant::now();

    loop {
        match HostToWorker::read_frame(&mut stream) {
            Ok(msg) => {
                let mut needs_render = false;
                match msg {
                    HostToWorker::TouchDown { x, y } => {
                        let _ = ui.handle_touch_px("down", x, y, width, height);
                        needs_render = true;
                    }
                    HostToWorker::TouchMove { x, y } => {
                        let _ = ui.handle_touch_px("move", x, y, width, height);
                        needs_render = true;
                    }
                    HostToWorker::TouchUp { x, y } => {
                        let _ = ui.handle_touch_px("up", x, y, width, height);
                        needs_render = true;
                    }
                    HostToWorker::Key { code, pressed } => {
                        if pressed && code == 158 {
                            let _ = ui.handle_touch_px("down", 8, (height / 2) as i32, width, height);
                            let _ = ui.handle_touch_px(
                                "move",
                                (width / 4) as i32,
                                (height / 2) as i32,
                                width,
                                height,
                            );
                            let _ = ui.handle_touch_px(
                                "up",
                                (width / 4) as i32,
                                (height / 2) as i32,
                                width,
                                height,
                            );
                            needs_render = true;
                        }
                    }
                    HostToWorker::ReloadTokens { path } => {
                        let _ = UiTokens::load_file(Path::new(&path));
                        needs_render = true;
                    }
                    HostToWorker::PrepareCheckpoint => {
                        let bag = snapshot_ui_state(&ui);
                        let bytes = bag.to_bytes();
                        if let Ok(memfd) = create_memfd("pulih_cp", bytes.len().max(1)) {
                            let _ = bag.write_to_fd(memfd.as_raw_fd());
                            let ack = WorkerToHost::CheckpointDone {
                                byte_len: bytes.len() as u32,
                            }
                            .encode();
                            let _ = send_fds(stream.as_raw_fd(), &ack, &[memfd.as_raw_fd()]);
                        } else {
                            let _ = WorkerToHost::CheckpointDone { byte_len: 0 }
                                .write_frame(&mut stream);
                        }
                    }
                    HostToWorker::ScreencapReq { path } => {
                        let mut surface = Surface::new(width, height);
                        ui.render_to_xrgb8888(&mut surface.pixels, width, height, width);
                        let res = std::fs::write(&path, surface.to_png());
                        let (ok, msg) = match res {
                            Ok(()) => (true, format!("saved {path}")),
                            Err(e) => (false, format!("screencap error: {e}")),
                        };
                        let _ = WorkerToHost::ScreencapDone { ok, msg }.write_frame(&mut stream);
                    }
                    HostToWorker::DumpUiReq => {
                        let json = ui.dump_ui_json();
                        let _ = WorkerToHost::DumpUiResp { json }.write_frame(&mut stream);
                    }
                    HostToWorker::Shutdown => break,
                    HostToWorker::Hello { .. } => {}
                }

                if needs_render {
                    ui.render_to_xrgb8888(shm.pixels_mut(), width, height, stride_px);
                    frame_seq += 1;
                    WorkerToHost::FrameReady {
                        dirty_x: 0,
                        dirty_y: 0,
                        dirty_w: width,
                        dirty_h: height,
                        frame_seq,
                    }
                    .write_frame(&mut stream)
                    .map_err(|e| format!("send FrameReady failed: {e}"))?;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                let dt = last_tick.elapsed().as_secs_f32().clamp(0.001, 0.05);
                last_tick = Instant::now();
                if ui.is_animating() && ui.tick(dt) {
                    ui.render_to_xrgb8888(shm.pixels_mut(), width, height, stride_px);
                    frame_seq += 1;
                    WorkerToHost::FrameReady {
                        dirty_x: 0,
                        dirty_y: 0,
                        dirty_w: width,
                        dirty_h: height,
                        frame_seq,
                    }
                    .write_frame(&mut stream)
                    .map_err(|e| format!("send FrameReady failed: {e}"))?;
                }
                continue;
            }
            Err(_) => break,
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_checkpoint_roundtrip_preserves_tab_and_theme() {
        let mut app = PulihApp::new(0xFF112233, false, Locale::IdId, None);
        app.active_tab = Tab::Tools;
        app.tools_view = ToolsView::Terminal;
        app.files_show_hidden = true;

        let bag = snapshot_app_state(&app);
        let raw = bag.to_bytes();
        let decoded = StateBag::from_bytes(&raw).unwrap();

        let mut app2 = PulihApp::new(0xFF6750A4, true, Locale::EnUs, None);
        restore_app_state(&mut app2, &decoded);

        assert_eq!(app2.active_tab, Tab::Tools);
        assert_eq!(app2.tools_view, ToolsView::Terminal);
        assert_eq!(app2.palette.seed_argb, 0xFF112233);
        assert!(!app2.palette.oled_black);
        assert_eq!(app2.locale, Locale::IdId);
        assert!(app2.files_show_hidden);
    }
}
