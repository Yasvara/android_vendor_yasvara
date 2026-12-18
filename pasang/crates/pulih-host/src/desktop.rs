// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust desktop live-preview backend for `pulih-host` (zero external crates).
//!
//! Serves an interactive dark-studio HTML5 canvas over a lightweight local HTTP
//! server (`127.0.0.1:8787` by default, override via `PULIH_PREVIEW_PORT`) so
//! `pulih` recovery UI can be developed and hot-reloaded on Linux desktops
//! without X11/Wayland C libraries.
//!
//! Endpoints:
//! - `GET /`          — Dark studio HTML5 preview, FPS/swap HUD, quick hardware
//!                      key buttons, and collapsible Live Tokens editor sidebar.
//! - `GET /frame.bmp` — Uncompressed 32-bit top-down BGRA BMP (<2 ms encode in
//!                      pure Rust) with `X-Frame-Seq` & `ETag` / `304` idle skip.
//! - `POST /input`    — Parses `down x y`, `move x y`, `up x y`, `key code pressed`
//!                      into `HostToWorker` events drained by `poll_inputs()`.
//! - `GET /tokens`    — Reads the current tokens file for the Live Tokens sidebar.
//! - `POST /tokens`   — Writes updated tokens to disk and queues `ReloadTokens`.

use crate::supervisor::HostBackend;
use pulih_hot::protocol::HostToWorker;
use pulih_hot::DEFAULT_TOKENS_PATH;

use std::collections::VecDeque;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

/// Default loopback TCP port for the desktop live-preview HTTP server.
pub const DEFAULT_PREVIEW_PORT: u16 = 8787;

/// Maximum accepted HTTP request body size (1 MiB) for `/input` and `/tokens`.
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;

/// Shared framebuffer state between `HostBackend::present` and the HTTP server.
struct FrameBuf {
    width: u32,
    height: u32,
    /// `DRM_FORMAT_XBGR8888` (`0xAA_BB_GG_RR` in little-endian `u32`).
    pixels: Vec<u32>,
    frame_seq: u64,
    blank: bool,
    refresh_hz: u32,
    cached_bmp_seq: u64,
    cached_bmp: Vec<u8>,
}

impl FrameBuf {
    fn new(width: u32, height: u32, refresh_hz: u32) -> Self {
        let count = (width as usize).saturating_mul(height as usize);
        // Dark studio initial fill (#141218 in XBGR8888 -> 0xFF181214).
        let init_px = 0xFF18_1214u32;
        Self {
            width,
            height,
            pixels: vec![init_px; count],
            frame_seq: 1,
            blank: false,
            refresh_hz: refresh_hz.max(1),
            cached_bmp_seq: 0,
            cached_bmp: Vec::new(),
        }
    }

    fn bmp_bytes(&mut self) -> (&[u8], u64, u32, bool) {
        if self.cached_bmp_seq != self.frame_seq || self.cached_bmp.is_empty() {
            self.cached_bmp = encode_bmp_32(self.width, self.height, &self.pixels, self.blank);
            self.cached_bmp_seq = self.frame_seq;
        }
        (
            &self.cached_bmp,
            self.frame_seq,
            self.refresh_hz,
            self.blank,
        )
    }
}

type InputQueue = Arc<(Mutex<VecDeque<HostToWorker>>, Condvar)>;

/// Pure-Rust desktop live-preview `HostBackend` driven by a local HTTP server.
pub struct DesktopBackend {
    width: u32,
    height: u32,
    refresh_hz: u32,
    port: u16,
    tokens_path: PathBuf,
    fb: Arc<Mutex<FrameBuf>>,
    inputs: InputQueue,
}

impl DesktopBackend {
    /// Creates a new desktop live-preview backend listening on `127.0.0.1:8787`
    /// (or the port specified by `PULIH_PREVIEW_PORT`).
    pub fn new(
        width: u32,
        height: u32,
        refresh_hz: u32,
        tokens_path: Option<PathBuf>,
    ) -> io::Result<Self> {
        let port = env::var("PULIH_PREVIEW_PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(DEFAULT_PREVIEW_PORT);
        Self::bind_on_port(width, height, refresh_hz, tokens_path, port)
    }

    /// Creates a desktop live-preview backend bound to an explicit loopback port
    /// (pass `0` to let the OS assign an ephemeral port).
    pub fn bind_on_port(
        width: u32,
        height: u32,
        refresh_hz: u32,
        tokens_path: Option<PathBuf>,
        port: u16,
    ) -> io::Result<Self> {
        let w = width.max(1);
        let h = height.max(1);
        let hz = refresh_hz.max(1);
        let tokens_path = tokens_path.unwrap_or_else(|| PathBuf::from(DEFAULT_TOKENS_PATH));

        let listener = TcpListener::bind(("127.0.0.1", port))?;
        let bound_port = listener.local_addr()?.port();

        let fb = Arc::new(Mutex::new(FrameBuf::new(w, h, hz)));
        let inputs: InputQueue = Arc::new((Mutex::new(VecDeque::new()), Condvar::new()));

        let fb_bg = Arc::clone(&fb);
        let inputs_bg = Arc::clone(&inputs);
        let tokens_bg = tokens_path.clone();

        thread::Builder::new()
            .name("pulih-desktop-http".to_owned())
            .spawn(move || {
                http_accept_loop(listener, fb_bg, inputs_bg, tokens_bg);
            })?;

        eprintln!(
            "pulih-host: desktop live-preview listening on http://127.0.0.1:{bound_port}/ ({w}x{h} @ {hz} Hz, tokens: {})",
            tokens_path.display()
        );

        Ok(Self {
            width: w,
            height: h,
            refresh_hz: hz,
            port: bound_port,
            tokens_path,
            fb,
            inputs,
        })
    }

    /// Returns the bound loopback HTTP port.
    #[allow(dead_code)]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the tokens file path managed by `/tokens`.
    #[allow(dead_code)]
    pub fn tokens_path(&self) -> &Path {
        &self.tokens_path
    }
}

impl HostBackend for DesktopBackend {
    fn width(&self) -> u32 {
        self.width
    }

    fn height(&self) -> u32 {
        self.height
    }

    fn stride_px(&self) -> u32 {
        self.width
    }

    fn refresh_hz(&self) -> u32 {
        self.refresh_hz
    }

    fn present(&mut self, pixels: &[u32], dirty: (u32, u32, u32, u32)) {
        let Ok(mut fb) = self.fb.lock() else {
            return;
        };
        let w = fb.width as usize;
        let h = fb.height as usize;
        let expected = w.saturating_mul(h);
        if pixels.is_empty() || expected == 0 {
            return;
        }

        let (dx, dy, dw, dh) = dirty;
        let full_copy = dw == 0
            || dh == 0
            || (dx == 0 && dy == 0 && dw >= fb.width && dh >= fb.height);

        if full_copy {
            let copy_len = expected.min(pixels.len()).min(fb.pixels.len());
            fb.pixels[..copy_len].copy_from_slice(&pixels[..copy_len]);
        } else {
            let x0 = (dx as usize).min(w);
            let y0 = (dy as usize).min(h);
            let x1 = (dx.saturating_add(dw) as usize).min(w);
            let y1 = (dy.saturating_add(dh) as usize).min(h);
            for y in y0..y1 {
                let row_start = y * w + x0;
                let row_end = y * w + x1;
                if row_end <= pixels.len() && row_end <= fb.pixels.len() {
                    fb.pixels[row_start..row_end].copy_from_slice(&pixels[row_start..row_end]);
                }
            }
        }

        fb.frame_seq = fb.frame_seq.wrapping_add(1);
        if fb.frame_seq == 0 {
            fb.frame_seq = 1;
        }
    }

    fn poll_inputs(&mut self, timeout_ms: i32) -> Vec<HostToWorker> {
        let (lock, cvar) = &*self.inputs;
        let Ok(mut queue) = lock.lock() else {
            return Vec::new();
        };

        if queue.is_empty() && timeout_ms != 0 {
            let wait_ms = if timeout_ms < 0 {
                50u64
            } else {
                timeout_ms as u64
            };
            let result = cvar.wait_timeout(queue, Duration::from_millis(wait_ms));
            queue = match result {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }

        queue.drain(..).collect()
    }

    fn set_refresh_hz(&mut self, hz: u32) {
        let clamped = hz.max(1);
        self.refresh_hz = clamped;
        if let Ok(mut fb) = self.fb.lock() {
            fb.refresh_hz = clamped;
        }
    }

    fn set_blank(&mut self, blank: bool) {
        if let Ok(mut fb) = self.fb.lock() {
            if fb.blank != blank {
                fb.blank = blank;
                fb.frame_seq = fb.frame_seq.wrapping_add(1);
                if fb.frame_seq == 0 {
                    fb.frame_seq = 1;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Uncompressed 32-bit BGRA BMP encoder (pure Rust, zero dependencies)
// ---------------------------------------------------------------------------

/// Encodes an `XBGR8888` (`0xAA_BB_GG_RR`) framebuffer into an uncompressed
/// 32-bit top-down BGRA BMP image (14-byte file header + 40-byte DIB header +
/// `width * height * 4` pixel bytes).
pub fn encode_bmp_32(width: u32, height: u32, pixels: &[u32], blank: bool) -> Vec<u8> {
    let pixel_count = (width as usize).saturating_mul(height as usize);
    let pixel_bytes = pixel_count.saturating_mul(4);
    let file_size = 54usize.saturating_add(pixel_bytes);

    let mut out = Vec::with_capacity(file_size);

    // BITMAPFILEHEADER (14 bytes)
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes()); // bfSize
    out.extend_from_slice(&0u16.to_le_bytes()); // bfReserved1
    out.extend_from_slice(&0u16.to_le_bytes()); // bfReserved2
    out.extend_from_slice(&54u32.to_le_bytes()); // bfOffBits

    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&(width as i32).to_le_bytes()); // biWidth
    // Negative height selects top-down scanline order (no vertical flip needed).
    out.extend_from_slice(&(-(height as i32)).to_le_bytes()); // biHeight
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount (BGRA)
    out.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes()); // biSizeImage
    out.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    out.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    let header_len = out.len();
    debug_assert_eq!(header_len, 54);
    out.resize(file_size, 0);

    let dst = &mut out[header_len..];
    if blank {
        for chunk in dst.chunks_exact_mut(4) {
            chunk[0] = 0;
            chunk[1] = 0;
            chunk[2] = 0;
            chunk[3] = 0xFF;
        }
        return out;
    }

    let copy_px = pixel_count.min(pixels.len());
    for (i, &px) in pixels[..copy_px].iter().enumerate() {
        // Input XBGR8888: 0xAA_BB_GG_RR -> BMP BGRA LE u32: 0xFF_RR_GG_BB
        let bgra = ((px & 0x00FF_0000) >> 16)
            | (px & 0x0000_FF00)
            | ((px & 0x0000_00FF) << 16)
            | 0xFF00_0000;
        let off = i * 4;
        dst[off..off + 4].copy_from_slice(&bgra.to_le_bytes());
    }

    // Pad any trailing pixels if `pixels` was shorter than `width * height`.
    for chunk in dst[copy_px * 4..].chunks_exact_mut(4) {
        chunk[3] = 0xFF;
    }

    out
}

// ---------------------------------------------------------------------------
// `/input` command parser
// ---------------------------------------------------------------------------

/// Parses one or more text input commands into `HostToWorker` events.
///
/// Supported commands (newline or `;` separated, URL-encoding decoded):
/// - `down <x> <y>`
/// - `move <x> <y>`
/// - `up <x> <y>`
/// - `key <code> <pressed>` (`1`/`0`/`true`/`false`/`down`/`up`)
pub fn parse_input_commands(raw: &str) -> Vec<HostToWorker> {
    let decoded = url_decode_lossy(raw);
    let mut events = Vec::new();

    for segment in decoded.split(|c| c == '\n' || c == '\r' || c == ';') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(cmd) = parts.next() else {
            continue;
        };

        if cmd.eq_ignore_ascii_case("down") {
            if let (Some(x), Some(y)) = (
                parts.next().and_then(|s| s.parse::<i32>().ok()),
                parts.next().and_then(|s| s.parse::<i32>().ok()),
            ) {
                events.push(HostToWorker::TouchDown { x, y });
            }
        } else if cmd.eq_ignore_ascii_case("move") {
            if let (Some(x), Some(y)) = (
                parts.next().and_then(|s| s.parse::<i32>().ok()),
                parts.next().and_then(|s| s.parse::<i32>().ok()),
            ) {
                events.push(HostToWorker::TouchMove { x, y });
            }
        } else if cmd.eq_ignore_ascii_case("up") {
            if let (Some(x), Some(y)) = (
                parts.next().and_then(|s| s.parse::<i32>().ok()),
                parts.next().and_then(|s| s.parse::<i32>().ok()),
            ) {
                events.push(HostToWorker::TouchUp { x, y });
            }
        } else if cmd.eq_ignore_ascii_case("key") {
            if let (Some(code), Some(pressed_tok)) = (
                parts.next().and_then(|s| s.parse::<u16>().ok()),
                parts.next(),
            ) {
                if let Some(pressed) = parse_bool_flag(pressed_tok) {
                    events.push(HostToWorker::Key { code, pressed });
                }
            }
        }
    }

    events
}

fn parse_bool_flag(s: &str) -> Option<bool> {
    if s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("down") {
        Some(true)
    } else if s == "0" || s.eq_ignore_ascii_case("false") || s.eq_ignore_ascii_case("up") {
        Some(false)
    } else {
        None
    }
}

fn url_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Lightweight pure-std HTTP/1.1 server
// ---------------------------------------------------------------------------

fn http_accept_loop(
    listener: TcpListener,
    fb: Arc<Mutex<FrameBuf>>,
    inputs: InputQueue,
    tokens_path: PathBuf,
) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        let fb_c = Arc::clone(&fb);
        let inputs_c = Arc::clone(&inputs);
        let tokens_c = tokens_path.clone();
        let _ = thread::Builder::new()
            .name("pulih-http-req".to_owned())
            .spawn(move || {
                let _ = handle_connection(stream, &fb_c, &inputs_c, &tokens_c);
            });
    }
}

fn handle_connection(
    mut stream: TcpStream,
    fb: &Arc<Mutex<FrameBuf>>,
    inputs: &InputQueue,
    tokens_path: &Path,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let target = req_parts.next().unwrap_or("/");

    let mut content_length: usize = 0;
    let mut last_seq_hdr: Option<u64> = None;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let name = name.trim();
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val.parse::<usize>() {
                    content_length = len.min(MAX_HTTP_BODY_BYTES);
                }
            } else if name.eq_ignore_ascii_case("if-none-match") {
                let stripped = val.trim_matches('"').trim();
                if let Ok(seq) = stripped.parse::<u64>() {
                    last_seq_hdr = Some(seq);
                }
            } else if name.eq_ignore_ascii_case("x-last-seq") {
                if let Ok(seq) = val.parse::<u64>() {
                    last_seq_hdr = Some(seq);
                }
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let (w, h, hz) = fb
                .lock()
                .map(|g| (g.width, g.height, g.refresh_hz))
                .unwrap_or((1280, 2772, 120));
            let html = build_studio_html(w, h, hz, tokens_path);
            write_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                &[],
                html.as_bytes(),
            )?;
        }
        ("GET", "/frame.bmp") => {
            let Ok(mut guard) = fb.lock() else {
                return write_response(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain",
                    &[],
                    b"framebuffer lock poisoned\n",
                );
            };
            let seq = guard.frame_seq;
            let hz = guard.refresh_hz;
            let blank = guard.blank;

            let seq_str = seq.to_string();
            let etag = format!("\"{seq}\"");
            let hz_str = hz.to_string();
            let blank_str = if blank { "1" } else { "0" };

            if last_seq_hdr == Some(seq) {
                write_response(
                    &mut stream,
                    "304 Not Modified",
                    "image/bmp",
                    &[
                        ("X-Frame-Seq", &seq_str),
                        ("ETag", &etag),
                        ("X-Refresh-Hz", &hz_str),
                        ("X-Blank", blank_str),
                        ("Cache-Control", "no-store"),
                    ],
                    &[],
                )?;
            } else {
                let (bmp, _, _, _) = guard.bmp_bytes();
                let bmp_copy = bmp.to_vec();
                drop(guard);
                write_response(
                    &mut stream,
                    "200 OK",
                    "image/bmp",
                    &[
                        ("X-Frame-Seq", &seq_str),
                        ("ETag", &etag),
                        ("X-Refresh-Hz", &hz_str),
                        ("X-Blank", blank_str),
                        ("Cache-Control", "no-store"),
                    ],
                    &bmp_copy,
                )?;
            }
        }
        ("POST", "/input") => {
            let raw = if !body.is_empty() {
                String::from_utf8_lossy(&body).into_owned()
            } else {
                query.to_owned()
            };
            let parsed = parse_input_commands(&raw);
            let count = parsed.len();
            if count > 0 {
                push_inputs(inputs, parsed);
            }
            let resp = format!("ok {count}\n");
            write_response(&mut stream, "200 OK", "text/plain", &[], resp.as_bytes())?;
        }
        ("GET", "/tokens") => {
            let content = fs::read_to_string(tokens_path).unwrap_or_else(|_| {
                "# Pulih Live Tokens\n# Edit tokens and press Apply & Reload.\n".to_owned()
            });
            write_response(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                &[("Cache-Control", "no-store")],
                content.as_bytes(),
            )?;
        }
        ("POST", "/tokens") => {
            if let Some(parent) = tokens_path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            match fs::write(tokens_path, &body) {
                Ok(()) => {
                    push_inputs(
                        inputs,
                        vec![HostToWorker::ReloadTokens {
                            path: tokens_path.to_string_lossy().into_owned(),
                        }],
                    );
                    write_response(&mut stream, "200 OK", "text/plain", &[], b"ok\n")?;
                }
                Err(err) => {
                    let msg = format!("error: {err}\n");
                    write_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "text/plain",
                        &[],
                        msg.as_bytes(),
                    )?;
                }
            }
        }
        _ => {
            write_response(
                &mut stream,
                "404 Not Found",
                "text/plain",
                &[],
                b"not found\n",
            )?;
        }
    }

    Ok(())
}

fn push_inputs(inputs: &InputQueue, events: Vec<HostToWorker>) {
    let (lock, cvar) = &**inputs;
    if let Ok(mut queue) = lock.lock() {
        for ev in events {
            queue.push_back(ev);
        }
        cvar.notify_all();
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

// ---------------------------------------------------------------------------
// Dark Studio HTML5 Live-Preview UI
// ---------------------------------------------------------------------------

fn build_studio_html(width: u32, height: u32, refresh_hz: u32, tokens_path: &Path) -> String {
    let css_w = 380u32;
    let css_h = ((css_w as f64) * (height as f64) / (width.max(1) as f64)).round() as u32;
    let tokens_display = tokens_path
        .display()
        .to_string()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pulih Live Preview ({width}x{height})</title>
<style>
  :root {{
    --bg: #0e0d12;
    --panel: #17151f;
    --panel-border: #2b2738;
    --accent: #a78bfa;
    --accent-dim: #2e2547;
    --text: #ece9f5;
    --muted: #9892a8;
    --ok: #34d399;
    --warn: #fbbf24;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    min-height: 100vh;
    background: radial-gradient(circle at 30% 15%, #1d182b 0%, var(--bg) 60%);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    display: flex;
    flex-direction: column;
  }}
  header {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 20px;
    background: rgba(23, 21, 31, 0.9);
    border-bottom: 1px solid var(--panel-border);
    gap: 12px;
    flex-wrap: wrap;
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 600;
    letter-spacing: 0.02em;
  }}
  .dot {{
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--ok);
    box-shadow: 0 0 8px var(--ok);
  }}
  .dot.offline {{ background: #f87171; box-shadow: 0 0 8px #f87171; }}
  .hud {{
    display: flex;
    gap: 14px;
    font-size: 13px;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
  }}
  .hud b {{ color: var(--text); font-weight: 600; }}
  main {{
    flex: 1;
    display: flex;
    justify-content: center;
    align-items: flex-start;
    gap: 24px;
    padding: 20px;
    flex-wrap: wrap;
  }}
  .stage {{
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 14px;
  }}
  .bezel {{
    padding: 12px;
    border-radius: 34px;
    background: linear-gradient(160deg, #272334, #14121b);
    border: 1px solid #353048;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65);
  }}
  canvas {{
    display: block;
    width: {css_w}px;
    height: {css_h}px;
    border-radius: 24px;
    background: #000;
    cursor: crosshair;
    touch-action: none;
    user-select: none;
  }}
  .keys {{
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    justify-content: center;
  }}
  button {{
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--panel-border);
    border-radius: 10px;
    padding: 8px 14px;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    transition: background 0.12s, border-color 0.12s, transform 0.06s;
  }}
  button:hover {{ background: #221f2e; border-color: #463f5e; }}
  button:active {{ transform: scale(0.97); }}
  button.primary {{
    background: var(--accent-dim);
    border-color: var(--accent);
    color: #f5f0ff;
  }}
  button.primary:hover {{ background: #3b2f5c; }}
  aside.tokens {{
    width: 340px;
    background: var(--panel);
    border: 1px solid var(--panel-border);
    border-radius: 16px;
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }}
  aside.tokens.collapsed {{ display: none; }}
  .tokens-head {{
    display: flex;
    align-items: center;
    justify-content: space-between;
  }}
  .tokens-path {{
    font-size: 11px;
    color: var(--muted);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    word-break: break-all;
  }}
  textarea {{
    width: 100%;
    min-height: 460px;
    resize: vertical;
    background: #100e16;
    color: #e4dff2;
    border: 1px solid var(--panel-border);
    border-radius: 10px;
    padding: 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    line-height: 1.45;
  }}
  .tokens-foot {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }}
  #tokenStatus {{ font-size: 12px; color: var(--muted); }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <span id="connDot" class="dot"></span>
    <span>Pulih Desktop Studio</span>
  </div>
  <div class="hud">
    <span>Res: <b>{width}&times;{height}</b></span>
    <span>FPS: <b id="hudFps">0.0</b></span>
    <span>Swaps: <b id="hudSeq">0</b></span>
    <span>Target: <b id="hudHz">{refresh_hz} Hz</b></span>
    <span id="hudBlank"></span>
  </div>
  <div>
    <button id="toggleTokens" type="button">Live Tokens</button>
  </div>
</header>

<main>
  <section class="stage">
    <div class="bezel">
      <canvas id="screen" width="{width}" height="{height}"></canvas>
    </div>
    <div class="keys">
      <button type="button" data-key="116">Power</button>
      <button type="button" data-key="115">Vol+</button>
      <button type="button" data-key="114">Vol-</button>
      <button type="button" data-key="158">Back</button>
    </div>
  </section>

  <aside id="tokensPanel" class="tokens">
    <div class="tokens-head">
      <strong>Live Tokens</strong>
      <button id="reloadDiskBtn" type="button">Reload</button>
    </div>
    <div class="tokens-path">{tokens_display}</div>
    <textarea id="tokensEditor" spellcheck="false" placeholder="Loading tokens..."></textarea>
    <div class="tokens-foot">
      <span id="tokenStatus">Ready</span>
      <button id="applyTokensBtn" class="primary" type="button">Apply &amp; Reload</button>
    </div>
  </aside>
</main>

<script>
(() => {{
  const FB_W = {width};
  const FB_H = {height};
  const canvas = document.getElementById('screen');
  const ctx = canvas.getContext('2d', {{ alpha: false }});
  const hudFps = document.getElementById('hudFps');
  const hudSeq = document.getElementById('hudSeq');
  const hudHz = document.getElementById('hudHz');
  const hudBlank = document.getElementById('hudBlank');
  const connDot = document.getElementById('connDot');

  let lastSeq = 0;
  let swapsInWindow = 0;
  let fpsWindowStart = performance.now();
  let inflight = false;

  async function pollFrame() {{
    if (inflight) return;
    inflight = true;
    try {{
      const resp = await fetch('/frame.bmp', {{
        cache: 'no-store',
        headers: {{ 'If-None-Match': '"' + lastSeq + '"', 'X-Last-Seq': String(lastSeq) }}
      }});
      connDot.classList.remove('offline');
      const hz = resp.headers.get('X-Refresh-Hz');
      if (hz) hudHz.textContent = hz + ' Hz';
      const blank = resp.headers.get('X-Blank');
      hudBlank.textContent = blank === '1' ? 'BLANK' : '';

      const seq = Number(resp.headers.get('X-Frame-Seq') || 0);
      if (resp.status === 200 && seq !== lastSeq) {{
        const blob = await resp.blob();
        const bmp = await createImageBitmap(blob);
        ctx.drawImage(bmp, 0, 0, FB_W, FB_H);
        bmp.close();
        lastSeq = seq;
        hudSeq.textContent = String(seq);
        swapsInWindow += 1;
      }}
    }} catch (_) {{
      connDot.classList.add('offline');
    }} finally {{
      inflight = false;
      const now = performance.now();
      const dt = now - fpsWindowStart;
      if (dt >= 500) {{
        hudFps.textContent = ((swapsInWindow * 1000) / dt).toFixed(1);
        swapsInWindow = 0;
        fpsWindowStart = now;
      }}
    }}
  }}

  function loop() {{
    pollFrame();
    requestAnimationFrame(loop);
  }}
  requestAnimationFrame(loop);

  function sendInput(cmd) {{
    fetch('/input', {{ method: 'POST', body: cmd }}).catch(() => {{}});
  }}

  function canvasCoords(ev) {{
    const rect = canvas.getBoundingClientRect();
    const x = Math.max(0, Math.min(FB_W - 1, Math.round(((ev.clientX - rect.left) / rect.width) * FB_W)));
    const y = Math.max(0, Math.min(FB_H - 1, Math.round(((ev.clientY - rect.top) / rect.height) * FB_H)));
    return [x, y];
  }}

  let dragging = false;
  let lastMoveAt = 0;

  canvas.addEventListener('pointerdown', (ev) => {{
    canvas.setPointerCapture(ev.pointerId);
    dragging = true;
    const [x, y] = canvasCoords(ev);
    sendInput('down ' + x + ' ' + y);
  }});

  canvas.addEventListener('pointermove', (ev) => {{
    if (!dragging) return;
    const now = performance.now();
    if (now - lastMoveAt < 12) return;
    lastMoveAt = now;
    const [x, y] = canvasCoords(ev);
    sendInput('move ' + x + ' ' + y);
  }});

  function endDrag(ev) {{
    if (!dragging) return;
    dragging = false;
    const [x, y] = canvasCoords(ev);
    sendInput('up ' + x + ' ' + y);
  }}
  canvas.addEventListener('pointerup', endDrag);
  canvas.addEventListener('pointercancel', endDrag);

  document.querySelectorAll('button[data-key]').forEach((btn) => {{
    const code = btn.getAttribute('data-key');
    btn.addEventListener('click', () => {{
      sendInput('key ' + code + ' 1\nkey ' + code + ' 0');
    }});
  }});

  const tokensPanel = document.getElementById('tokensPanel');
  const tokensEditor = document.getElementById('tokensEditor');
  const tokenStatus = document.getElementById('tokenStatus');

  document.getElementById('toggleTokens').addEventListener('click', () => {{
    tokensPanel.classList.toggle('collapsed');
  }});

  async function loadTokens() {{
    try {{
      const r = await fetch('/tokens', {{ cache: 'no-store' }});
      if (r.ok) {{
        tokensEditor.value = await r.text();
        tokenStatus.textContent = 'Loaded';
      }}
    }} catch (_) {{
      tokenStatus.textContent = 'Load failed';
    }}
  }}

  document.getElementById('reloadDiskBtn').addEventListener('click', loadTokens);
  document.getElementById('applyTokensBtn').addEventListener('click', async () => {{
    tokenStatus.textContent = 'Applying...';
    try {{
      const r = await fetch('/tokens', {{ method: 'POST', body: tokensEditor.value }});
      tokenStatus.textContent = r.ok ? 'Applied & Reloaded' : 'Save failed';
    }} catch (_) {{
      tokenStatus.textContent = 'Network error';
    }}
  }});

  loadTokens();
}})();
</script>
</body>
</html>
"##
    )
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_bmp_32_header_and_pixels() {
        // 2x2 XBGR8888 test image:
        // (0,0) = Red   (R=0xFF, G=0x00, B=0x00) -> 0xFF0000FF
        // (1,0) = Green (R=0x00, G=0xFF, B=0x00) -> 0xFF00FF00
        // (0,1) = Blue  (R=0x00, G=0x00, B=0xFF) -> 0xFFFF0000
        // (1,1) = Teal  (R=0x11, G=0x22, B=0x33) -> 0xFF332211
        let pixels = [0xFF00_00FFu32, 0xFF00_FF00, 0xFFFF_0000, 0xFF33_2211];
        let bmp = encode_bmp_32(2, 2, &pixels, false);

        assert_eq!(bmp.len(), 54 + 2 * 2 * 4);
        assert_eq!(&bmp[0..2], b"BM");
        assert_eq!(u32::from_le_bytes(bmp[2..6].try_into().unwrap()), 70);
        assert_eq!(u32::from_le_bytes(bmp[10..14].try_into().unwrap()), 54);
        assert_eq!(u32::from_le_bytes(bmp[14..18].try_into().unwrap()), 40);
        assert_eq!(i32::from_le_bytes(bmp[18..22].try_into().unwrap()), 2);
        assert_eq!(i32::from_le_bytes(bmp[22..26].try_into().unwrap()), -2);
        assert_eq!(u16::from_le_bytes(bmp[26..28].try_into().unwrap()), 1);
        assert_eq!(u16::from_le_bytes(bmp[28..30].try_into().unwrap()), 32);
        assert_eq!(u32::from_le_bytes(bmp[30..34].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(bmp[34..38].try_into().unwrap()), 16);

        // Verify BGRA pixel order in body
        assert_eq!(&bmp[54..58], &[0x00, 0x00, 0xFF, 0xFF]); // Red
        assert_eq!(&bmp[58..62], &[0x00, 0xFF, 0x00, 0xFF]); // Green
        assert_eq!(&bmp[62..66], &[0xFF, 0x00, 0x00, 0xFF]); // Blue
        assert_eq!(&bmp[66..70], &[0x33, 0x22, 0x11, 0xFF]); // Teal

        // Verify blank mode produces opaque black pixels
        let blank_bmp = encode_bmp_32(2, 2, &pixels, true);
        assert_eq!(blank_bmp.len(), 70);
        assert_eq!(&blank_bmp[54..58], &[0x00, 0x00, 0x00, 0xFF]);
        assert_eq!(&blank_bmp[66..70], &[0x00, 0x00, 0x00, 0xFF]);
    }

    #[test]
    fn test_parse_input_commands_touch_and_key() {
        let parsed = parse_input_commands("down 120 340\nmove 125 360\nup 130 380\nkey 116 1\nkey 116 0");
        assert_eq!(
            parsed,
            vec![
                HostToWorker::TouchDown { x: 120, y: 340 },
                HostToWorker::TouchMove { x: 125, y: 360 },
                HostToWorker::TouchUp { x: 130, y: 380 },
                HostToWorker::Key {
                    code: 116,
                    pressed: true,
                },
                HostToWorker::Key {
                    code: 116,
                    pressed: false,
                },
            ]
        );

        // URL-encoded query string & boolean flags & invalid lines ignored
        let encoded = parse_input_commands("DOWN+42+99;invalid+line;key%20115%20true;key+114+false");
        assert_eq!(
            encoded,
            vec![
                HostToWorker::TouchDown { x: 42, y: 99 },
                HostToWorker::Key {
                    code: 115,
                    pressed: true,
                },
                HostToWorker::Key {
                    code: 114,
                    pressed: false,
                },
            ]
        );
    }
}
