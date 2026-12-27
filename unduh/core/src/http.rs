// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` (`core` + `alloc`) multi-segment parallel HTTP/HTTPS download engine.
//! Supports `Range` probing, redirect hops, dynamic work-stealing up to 16 workers,
//! lock-free `pwrite64`, chunked transfer encoding fallback, and EMA speed reporting.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::bencode::percent_decode;
use crate::sys::{
    file_size, monotonic_ms, path_exists, remove_file, resolve_ipv4, sleep_ms, spawn_thread,
    write_atomic, Mutex, RawFile, TcpSocket,
};
use crate::tls::{NetStream, TlsStream};

pub const DEFAULT_SEGMENTS: usize = 8;
pub const MAX_SEGMENTS: usize = 16;
pub const MIN_SEGMENT_BYTES: u64 = 128 * 1024;
const IO_BUF_SIZE: usize = 256 * 1024;
const CURSOR_FLUSH_BYTES: u64 = 256 * 1024;
const STATE_SAVE_INTERVAL_MS: u64 = 1_000;
const MAX_REDIRECTS: usize = 10;
const CONNECT_TIMEOUT_MS: u64 = 15_000;
const IO_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone)]
pub struct ParsedUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = raw.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!("unsupported URL scheme: {raw}"));
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let default_port = if is_https { 443 } else { 80 };
        let (host, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| String::from("invalid port"))?;
            (h.to_string(), p)
        } else {
            (authority.to_string(), default_port)
        };
        if host.is_empty() {
            return Err(String::from("empty host in URL"));
        }
        Ok(Self {
            is_https,
            host,
            port,
            path: path.to_string(),
        })
    }

    pub fn host_header(&self) -> String {
        let is_default = (self.is_https && self.port == 443) || (!self.is_https && self.port == 80);
        if is_default {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn resolve_redirect(&self, location: &str) -> Result<Self, String> {
        if location.starts_with("http://") || location.starts_with("https://") {
            Self::parse(location)
        } else if location.starts_with("//") {
            let scheme = if self.is_https { "https:" } else { "http:" };
            Self::parse(&format!("{scheme}{location}"))
        } else if location.starts_with('/') {
            Ok(Self {
                is_https: self.is_https,
                host: self.host.clone(),
                port: self.port,
                path: location.to_string(),
            })
        } else {
            let base_dir = match self.path.rfind('/') {
                Some(i) => &self.path[..=i],
                None => "/",
            };
            Ok(Self {
                is_https: self.is_https,
                host: self.host.clone(),
                port: self.port,
                path: format!("{base_dir}{location}"),
            })
        }
    }

    pub fn filename_hint(&self) -> String {
        if let Some(name) = extract_query_disposition_filename(&self.path) {
            return name;
        }
        let no_query = self.path.split('?').next().unwrap_or("/");
        let seg = no_query.rsplit('/').next().unwrap_or("");
        if seg.is_empty() {
            String::from("download.bin")
        } else {
            sanitize_filename(&percent_decode(seg)).unwrap_or_else(|| String::from("download.bin"))
        }
    }
}

fn decode_query_value(raw: &str) -> String {
    let plus_spaces: String = raw
        .chars()
        .map(|c| if c == '+' { ' ' } else { c })
        .collect();
    percent_decode(&plus_spaces)
}

fn sanitize_filename(raw: &str) -> Option<String> {
    // Strip any path prefix (both POSIX '/' and Windows '\').
    let base = raw.rsplit(&['/', '\\'][..]).next().unwrap_or("").trim();
    if base.is_empty() || base == "." || base == ".." {
        return None;
    }
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        let c = ch as u32;
        if c < 0x20 || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Parses RFC 6266 / RFC 5987 `Content-Disposition` values, prioritizing `filename*=`
/// (UTF-8 percent-encoded) over `filename="..."` / `filename=...`.
pub fn parse_content_disposition_filename(header: &str) -> Option<String> {
    let mut ext_name: Option<String> = None;
    let mut plain_name: Option<String> = None;

    for part in header.split(';') {
        let p = part.trim();
        let Some((k, v)) = p.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("filename*") {
            let unquoted = val.trim_matches('"');
            let encoded = if let Some(idx) = unquoted.find("''") {
                &unquoted[idx + 2..]
            } else {
                unquoted
            };
            let decoded = percent_decode(encoded);
            if let Some(clean) = sanitize_filename(&decoded) {
                ext_name = Some(clean);
            }
        } else if key.eq_ignore_ascii_case("filename") {
            let unquoted = if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
                &val[1..val.len() - 1]
            } else {
                val.trim_matches('"')
            };
            let decoded = percent_decode(unquoted);
            if let Some(clean) = sanitize_filename(&decoded) {
                plain_name = Some(clean);
            }
        }
    }
    ext_name.or(plain_name)
}

/// Extracts real filenames embedded in presigned cloud storage query parameters
/// (GitHub Releases Azure Blob `rscd=`, AWS S3 `response-content-disposition=`, etc.).
pub fn extract_query_disposition_filename(path_with_query: &str) -> Option<String> {
    let (_, query) = path_with_query.split_once('?')?;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k.eq_ignore_ascii_case("rscd")
            || k.eq_ignore_ascii_case("response-content-disposition")
        {
            let decoded = decode_query_value(v);
            if let Some(name) = parse_content_disposition_filename(&decoded) {
                return Some(name);
            }
        }
    }
    None
}

fn looks_like_generic_or_hash_name(name: &str, server_name: &str) -> bool {
    if name.is_empty()
        || name == "download.bin"
        || (name.starts_with("unduh_") && name.ends_with(".bin"))
    {
        return true;
    }
    let has_ext = name.rfind('.').is_some_and(|i| i > 0 && i + 1 < name.len());
    let server_has_ext = server_name
        .rfind('.')
        .is_some_and(|i| i > 0 && i + 1 < server_name.len());
    // If local name has no extension (e.g. GitHub release asset UUID / random hash)
    // while the server gave us a real filename with an extension, prefer the server name.
    if !has_ext && server_has_ext {
        return true;
    }
    // Pure hex / UUID-like stem >= 16 chars (e.g. 36-char UUID or 32/64-char hash).
    let stem = name.split('.').next().unwrap_or(name);
    if stem.len() >= 16
        && stem
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_')
    {
        return true;
    }
    false
}

fn unique_file_path(dir: &str, filename: &str) -> String {
    let join = |name: &str| -> String {
        if dir.is_empty() || dir == "." {
            name.to_string()
        } else if dir.ends_with('/') {
            format!("{dir}{name}")
        } else {
            format!("{dir}/{name}")
        }
    };
    let first = join(filename);
    if !path_exists(&first) {
        return first;
    }
    let (base, ext) = match filename.rfind('.') {
        Some(dot) if dot > 0 => (&filename[..dot], &filename[dot..]),
        _ => (filename, ""),
    };
    for i in 1..=999u32 {
        let cand = join(&format!("{base}_{i}{ext}"));
        if !path_exists(&cand) {
            return cand;
        }
    }
    join(&format!("{base}_{}{ext}", monotonic_ms()))
}

fn resolve_effective_output_path(
    configured_out: &str,
    server_filename: Option<&str>,
    final_url: &ParsedUrl,
) -> String {
    if configured_out.is_empty() || configured_out == "." || configured_out.ends_with('/') {
        let dir = configured_out.trim_end_matches('/');
        let name = server_filename
            .map(ToString::to_string)
            .unwrap_or_else(|| final_url.filename_hint());
        return unique_file_path(dir, &name);
    }
    if let Some(real_name) = server_filename {
        let (dir, cur_name) = match configured_out.rfind('/') {
            Some(i) => (&configured_out[..i], &configured_out[i + 1..]),
            None => ("", configured_out),
        };
        if cur_name != real_name && looks_like_generic_or_hash_name(cur_name, real_name) {
            return unique_file_path(dir, real_name);
        }
    }
    configured_out.to_string()
}

fn is_presigned_cloud_url(url: &ParsedUrl) -> bool {
    let q = url.path.split_once('?').map(|(_, q)| q).unwrap_or("");
    if q.is_empty() {
        return false;
    }
    q.contains("X-Amz-Signature=")
        || q.contains("x-amz-signature=")
        || (q.contains("sig=") && (q.contains("se=") || q.contains("sv=") || q.contains("sp=")))
}

#[derive(Debug, Clone)]
pub struct HttpRequestConfig {
    pub url: String,
    pub output_path: String,
    pub segments: usize,
    pub headers: Vec<(String, String)>,
    pub user_agent: String,
    pub verify_tls: bool,
}

impl HttpRequestConfig {
    pub fn new(url: impl Into<String>, output_path: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            output_path: output_path.into(),
            segments: DEFAULT_SEGMENTS,
            headers: Vec::new(),
            user_agent: String::from("YasvaraUnduh/1.0 (Android 17; ARM64; no_std)"),
            verify_tls: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DownloadProgress {
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub active_segments: usize,
    pub output_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DownloadOutcome {
    pub output_path: String,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    pub segments_used: usize,
    pub avg_speed_bps: u64,
}

struct HttpResponseHead {
    status: u16,
    content_length: Option<u64>,
    content_range_total: Option<u64>,
    accept_ranges: bool,
    location: Option<String>,
    etag: Option<String>,
    content_disposition: Option<String>,
    is_chunked: bool,
    retry_after_secs: Option<u64>,
}

struct BufferedStream {
    stream: NetStream,
    buf: Vec<u8>,
    pos: usize,
}

impl BufferedStream {
    fn new(stream: NetStream) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(16 * 1024),
            pos: 0,
        }
    }

    fn read_head(&mut self) -> Result<HttpResponseHead, String> {
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            if let Some(idx) = find_crlf_crlf(&self.buf) {
                header_end = idx;
                break;
            }
            if self.buf.len() > 64 * 1024 {
                return Err(String::from("HTTP headers too large"));
            }
            let n = self.stream.read(&mut tmp)?;
            if n == 0 {
                return Err(String::from("EOF reading HTTP headers"));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }

        let header_str = core::str::from_utf8(&self.buf[..header_end])
            .map_err(|_| String::from("invalid UTF-8 in HTTP headers"))?;
        let mut lines = header_str.split("\r\n");
        let status_line = lines.next().ok_or_else(|| String::from("empty status"))?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("malformed status: {status_line}"))?;

        let mut head = HttpResponseHead {
            status,
            content_length: None,
            content_range_total: None,
            accept_ranges: false,
            location: None,
            etag: None,
            content_disposition: None,
            is_chunked: false,
            retry_after_secs: None,
        };
        let mut last_modified: Option<String> = None;

        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("content-length") {
                    head.content_length = val.parse::<u64>().ok();
                } else if key.eq_ignore_ascii_case("accept-ranges") {
                    if val.to_ascii_lowercase().contains("bytes") {
                        head.accept_ranges = true;
                    }
                } else if key.eq_ignore_ascii_case("content-range") {
                    if let Some((_, total_s)) = val.rsplit_once('/') {
                        head.content_range_total = total_s.trim().parse::<u64>().ok();
                        head.accept_ranges = true;
                    }
                } else if key.eq_ignore_ascii_case("location") {
                    head.location = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("etag") {
                    head.etag = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("content-disposition") {
                    head.content_disposition = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("last-modified") {
                    last_modified = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("transfer-encoding") {
                    if val.to_ascii_lowercase().contains("chunked") {
                        head.is_chunked = true;
                    }
                } else if key.eq_ignore_ascii_case("retry-after") {
                    head.retry_after_secs = val.parse::<u64>().ok();
                }
            }
        }
        if head.etag.is_none() {
            head.etag = last_modified;
        }
        self.pos = header_end + 4;
        Ok(head)
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, String> {
        if self.pos < self.buf.len() {
            let avail = self.buf.len() - self.pos;
            let n = avail.min(out.len());
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.stream.read(out)
    }
    fn read_byte(&mut self) -> Result<Option<u8>, String> {
        let mut b = [0u8; 1];
        let n = self.read(&mut b)?;
        if n == 0 {
            Ok(None)
        } else {
            Ok(Some(b[0]))
        }
    }

    fn read_line_crlf(&mut self, max_len: usize) -> Result<String, String> {
        let mut line = Vec::with_capacity(64);
        loop {
            let Some(b) = self.read_byte()? else {
                if line.is_empty() {
                    return Err(String::from("unexpected EOF in chunked stream"));
                }
                break;
            };
            if b == b'\n' {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                break;
            }
            if line.len() >= max_len {
                return Err(String::from("chunked line too long"));
            }
            line.push(b);
        }
        String::from_utf8(line).map_err(|_| String::from("invalid UTF-8 in chunk header"))
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn connect_stream(url: &ParsedUrl, timeout_ms: u64, verify_tls: bool) -> Result<NetStream, String> {
    connect_stream_ip(url, None, timeout_ms, verify_tls)
}

fn connect_stream_ip(
    url: &ParsedUrl,
    cached_ip: Option<[u8; 4]>,
    timeout_ms: u64,
    verify_tls: bool,
) -> Result<NetStream, String> {
    let tcp = match cached_ip {
        Some(ip) => match TcpSocket::connect_ipv4(ip, url.port, timeout_ms) {
            Ok(s) => s,
            Err(_) => TcpSocket::connect_host(&url.host, url.port, timeout_ms)?,
        },
        None => TcpSocket::connect_host(&url.host, url.port, timeout_ms)?,
    };
    tcp.set_timeouts(IO_TIMEOUT_MS, IO_TIMEOUT_MS);
    if url.is_https {
        Ok(NetStream::Tls(TlsStream::connect(
            tcp, &url.host, verify_tls,
        )?))
    } else {
        Ok(NetStream::Plain(tcp))
    }
}

fn send_request(
    stream: &mut NetStream,
    url: &ParsedUrl,
    cfg: &HttpRequestConfig,
    range: Option<(u64, u64)>,
    strip_sensitive_headers: bool,
) -> Result<(), String> {
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n",
        url.path,
        url.host_header(),
        cfg.user_agent
    );
    if let Some((start, end)) = range {
        req.push_str(&format!("Range: bytes={start}-{end}\r\n"));
    }
    let strip = strip_sensitive_headers || is_presigned_cloud_url(url);
    for (k, v) in &cfg.headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("range")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("accept-encoding")
        {
            continue;
        }
        if strip
            && (k.eq_ignore_ascii_case("cookie")
                || k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("referer"))
        {
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())
}

#[derive(Clone, Debug)]
struct SegmentState {
    cursor: u64,
    end: u64,
    done: bool,
    in_use: bool,
}

pub fn http_state_path(output_path: &str) -> String {
    format!("{output_path}.unduh.state")
}

fn load_http_state(path: &str) -> Option<(u64, String, Vec<SegmentState>)> {
    let raw = RawFile::open_read(path).ok()?.read_to_end().ok()?;
    let text = core::str::from_utf8(&raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != "UNDUH1" {
        return None;
    }
    let mut total: Option<u64> = None;
    let mut etag = String::new();
    let mut segs = Vec::new();
    for line in lines {
        if let Some(v) = line.strip_prefix("total=") {
            total = v.parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("etag=") {
            etag = v.to_string();
        } else if let Some(v) = line.strip_prefix("seg=") {
            if let Some((c_str, e_str)) = v.split_once('-') {
                if let (Ok(cursor), Ok(end)) = (c_str.parse::<u64>(), e_str.parse::<u64>()) {
                    segs.push(SegmentState {
                        cursor,
                        end,
                        done: cursor > end,
                        in_use: false,
                    });
                }
            }
        }
    }
    let total = total?;
    if segs.is_empty() {
        return None;
    }
    Some((total, etag, segs))
}

fn save_http_state(path: &str, total: u64, etag: &str, segs: &[SegmentState]) {
    let mut out = format!("UNDUH1\ntotal={total}\netag={etag}\n");
    for s in segs {
        out.push_str(&format!("seg={}-{}\n", s.cursor, s.end));
    }
    let _ = write_atomic(path, out.as_bytes());
}

/// Small in-memory HTTP GET helper (used by HTTP BitTorrent tracker).
pub fn http_get_bytes(url_str: &str, timeout_ms: u64, verify_tls: bool) -> Result<Vec<u8>, String> {
    let mut url = ParsedUrl::parse(url_str)?;
    let initial_host = url.host.clone();
    let cfg = HttpRequestConfig::new(url_str, "");
    for _ in 0..=MAX_REDIRECTS {
        let mut stream = connect_stream(&url, timeout_ms, verify_tls)?;
        let cross_host = !url.host.eq_ignore_ascii_case(&initial_host);
        send_request(&mut stream, &url, &cfg, None, cross_host)?;
        let mut bs = BufferedStream::new(stream);
        let head = bs.read_head()?;
        if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            let loc = head
                .location
                .ok_or_else(|| String::from("redirect without Location"))?;
            url = url.resolve_redirect(&loc)?;
            continue;
        }
        if head.status != 200 {
            return Err(format!("HTTP status {}", head.status));
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = bs.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            if out.len() > 8 * 1024 * 1024 {
                return Err(String::from("http_get_bytes exceeded 8 MiB"));
            }
        }
        return Ok(out);
    }
    Err(String::from("too many redirects"))
}

enum FetchError {
    RateLimited(u64),
    Other(String),
}

fn sleep_interruptible(total_ms: u64, cancel: &AtomicBool) -> bool {
    let mut rem = total_ms;
    while rem > 0 {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        let step = rem.min(100);
        sleep_ms(step);
        rem -= step;
    }
    !cancel.load(Ordering::Relaxed)
}

pub fn download_http<F>(
    cfg: &HttpRequestConfig,
    cancel: &Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<DownloadOutcome, String>
where
    F: FnMut(DownloadProgress) + Send,
{
    let t0 = monotonic_ms();
    let orig_url = ParsedUrl::parse(&cfg.url)?;
    let initial_host = orig_url.host.clone();
    let mut url = orig_url.clone();
    let total_bytes: Option<u64>;
    let supports_range: bool;
    let mut head_etag = String::new();
    let mut server_filename: Option<String> = None;
    let mut hops = 0usize;
    let mut probe_rate_limited = false;
    let mut probe_429_retries = 0u32;
    let mut probe_with_range = true;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(String::from("download canceled"));
        }
        let cross_host = !url.host.eq_ignore_ascii_case(&initial_host);
        let mut stream = connect_stream(&url, CONNECT_TIMEOUT_MS, cfg.verify_tls)?;
        let range = if probe_with_range { Some((0, 0)) } else { None };
        send_request(&mut stream, &url, cfg, range, cross_host)?;
        let mut bs = BufferedStream::new(stream);
        let head = bs.read_head()?;
        if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            let loc = head
                .location
                .ok_or_else(|| String::from("redirect without Location"))?;
            hops += 1;
            if hops > MAX_REDIRECTS {
                return Err(String::from("too many redirects"));
            }
            url = url.resolve_redirect(&loc)?;
            continue;
        }
        if matches!(head.status, 429 | 503) {
            probe_rate_limited = true;
            probe_429_retries += 1;
            if probe_429_retries > 5 {
                return Err(format!("HTTP error status {}", head.status));
            }
            let wait_ms = head
                .retry_after_secs
                .map(|s| s.clamp(1, 15).saturating_mul(1000))
                .unwrap_or_else(|| (1200u64 * probe_429_retries as u64).min(10_000));
            if !sleep_interruptible(wait_ms, cancel) {
                return Err(String::from("download canceled"));
            }
            continue;
        }
        if probe_with_range && matches!(head.status, 400 | 403 | 405 | 416 | 501) {
            // Some presigned URLs / dynamic endpoints reject `Range: bytes=0-0`; retry full GET.
            probe_with_range = false;
            continue;
        }
        if let Some(et) = head.etag {
            head_etag = et;
        }
        if let Some(ref cd) = head.content_disposition {
            server_filename = parse_content_disposition_filename(cd);
        }
        if server_filename.is_none() {
            server_filename = extract_query_disposition_filename(&url.path)
                .or_else(|| extract_query_disposition_filename(&orig_url.path));
        }
        if head.status == 206 {
            supports_range = true;
            total_bytes = head.content_range_total.or(head.content_length);
            break;
        } else if head.status == 200 {
            supports_range = head.accept_ranges && probe_with_range;
            total_bytes = head.content_length;
            break;
        } else {
            return Err(format!("HTTP error status {}", head.status));
        }
    }

    let effective_output =
        resolve_effective_output_path(&cfg.output_path, server_filename.as_deref(), &url);
    let mut effective_cfg = cfg.clone();
    effective_cfg.output_path = effective_output.clone();
    let cross_host_final = !url.host.eq_ignore_ascii_case(&initial_host);

    // Immediately notify manager/UI of the resolved filename (e.g. GitHub Releases Content-Disposition).
    on_progress(DownloadProgress {
        downloaded_bytes: 0,
        total_bytes: total_bytes.unwrap_or(0),
        speed_bps: 0,
        active_segments: 0,
        output_path: Some(effective_output.clone()),
    });

    let req_segments = if probe_rate_limited {
        effective_cfg.segments.clamp(1, 2)
    } else {
        effective_cfg.segments.clamp(1, MAX_SEGMENTS)
    };
    let use_parallel = supports_range
        && total_bytes.is_some_and(|t| t >= MIN_SEGMENT_BYTES * 2)
        && req_segments > 1;

    if !use_parallel {
        remove_file(&http_state_path(&effective_cfg.output_path));
        return download_single_stream(
            &url,
            &effective_cfg,
            cross_host_final,
            total_bytes,
            cancel,
            &mut on_progress,
            t0,
        );
    }

    let total = total_bytes.unwrap();
    let seg_count = req_segments
        .min((total / MIN_SEGMENT_BYTES) as usize)
        .max(1);
    let state_path = http_state_path(&effective_cfg.output_path);

    // Pre-resolve DNS once so all parallel workers & work-steals connect with 0 ms DNS overhead.
    let resolved_ip = resolve_ipv4(&url.host).ok();

    let (file, initial_segs, already_done) = match load_http_state(&state_path) {
        Some((saved_total, saved_etag, saved_segs))
            if saved_total == total
                && file_size(&effective_cfg.output_path) == Some(total)
                && (saved_etag.is_empty() || head_etag.is_empty() || saved_etag == head_etag) =>
        {
            let remaining: u64 = saved_segs
                .iter()
                .filter(|s| !s.done && s.cursor <= s.end)
                .map(|s| s.end - s.cursor + 1)
                .sum();
            let done_bytes = total.saturating_sub(remaining);
            let f = RawFile::open_rw_no_trunc(&effective_cfg.output_path, total)?;
            (Arc::new(f), saved_segs, done_bytes)
        }
        _ => {
            remove_file(&state_path);
            let f = RawFile::create_rw_prealloc(&effective_cfg.output_path, total)?;
            let chunk = total / seg_count as u64;
            let mut segs = Vec::with_capacity(seg_count);
            for i in 0..seg_count {
                let start = i as u64 * chunk;
                let end = if i + 1 == seg_count {
                    total - 1
                } else {
                    (i as u64 + 1) * chunk - 1
                };
                segs.push(SegmentState {
                    cursor: start,
                    end,
                    done: false,
                    in_use: false,
                });
            }
            (Arc::new(f), segs, 0u64)
        }
    };

    if already_done >= total {
        file.sync_all();
        remove_file(&state_path);
        let elapsed_ms = monotonic_ms().saturating_sub(t0).max(1);
        return Ok(DownloadOutcome {
            output_path: effective_cfg.output_path.clone(),
            total_bytes: total,
            elapsed_ms,
            segments_used: seg_count,
            avg_speed_bps: total.saturating_mul(1000) / elapsed_ms,
        });
    }

    // Write initial checkpoint so a quick pause/crash immediately preserves segment map.
    save_http_state(&state_path, total, &head_etag, &initial_segs);

    let shared_segs = Arc::new(Mutex::new(initial_segs));
    let downloaded = Arc::new(AtomicU64::new(already_done));
    let first_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let active_workers = Arc::new(AtomicU64::new(seg_count as u64));
    let rate_limited = Arc::new(AtomicBool::new(probe_rate_limited));

    let mut handles = Vec::with_capacity(seg_count);
    for worker_id in 0..seg_count {
        let url_c = url.clone();
        let cfg_c = effective_cfg.clone();
        let file_c = Arc::clone(&file);
        let segs_c = Arc::clone(&shared_segs);
        let dl_c = Arc::clone(&downloaded);
        let cancel_c = Arc::clone(cancel);
        let err_c = Arc::clone(&first_err);
        let active_c = Arc::clone(&active_workers);
        let rl_c = Arc::clone(&rate_limited);

        let h = spawn_thread(move || {
            let mut buf = vec![0u8; IO_BUF_SIZE];

            // Stagger initial connections (60 ms per worker) to avoid tripping burst 429 limits.
            if worker_id > 0 && !sleep_interruptible(worker_id as u64 * 60, &cancel_c) {
                active_c.fetch_sub(1, Ordering::Relaxed);
                return;
            }
            if worker_id > 0 && rl_c.load(Ordering::Relaxed) {
                // Earlier worker already hit 429 — retire cleanly so healthy workers finish.
                active_c.fetch_sub(1, Ordering::Relaxed);
                return;
            }

            'outer: loop {
                if cancel_c.load(Ordering::Relaxed) || err_c.lock().is_some() {
                    break;
                }

                // 1. Claim an unclaimed unfinished segment, or dynamically split the largest active tail
                //    (work-stealing is disabled once the host signals HTTP 429/503).
                let allow_steal = !rl_c.load(Ordering::Relaxed);
                let claimed: Option<(usize, u64, u64)> = {
                    let mut g = segs_c.lock();
                    if let Some(idx) = g
                        .iter()
                        .position(|s| !s.done && !s.in_use && s.cursor <= s.end)
                    {
                        g[idx].in_use = true;
                        Some((idx, g[idx].cursor, g[idx].end))
                    } else if allow_steal {
                        let mut best: Option<(usize, u64)> = None;
                        for (idx, s) in g.iter().enumerate() {
                            if !s.done && s.end >= s.cursor {
                                let rem = s.end - s.cursor + 1;
                                if rem >= MIN_SEGMENT_BYTES * 2
                                    && best.is_none_or(|(_, brem)| rem > brem)
                                {
                                    best = Some((idx, rem));
                                }
                            }
                        }
                        if let Some((victim_idx, rem)) = best {
                            let new_end = g[victim_idx].end;
                            let split_start = g[victim_idx].cursor + rem / 2;
                            g[victim_idx].end = split_start - 1;
                            let new_idx = g.len();
                            g.push(SegmentState {
                                cursor: split_start,
                                end: new_end,
                                done: false,
                                in_use: true,
                            });
                            Some((new_idx, split_start, new_end))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };

                let Some((my_idx, mut cur, mut end)) = claimed else {
                    break;
                };

                let mut attempts = 0u64;
                let mut rl_attempts = 0u64;
                while cur <= end && !cancel_c.load(Ordering::Relaxed) {
                    match fetch_range_into_file(
                        &url_c,
                        resolved_ip,
                        &cfg_c,
                        cross_host_final,
                        cur,
                        end,
                        &file_c,
                        &mut buf,
                        &dl_c,
                        &cancel_c,
                        &segs_c,
                        my_idx,
                    ) {
                        Ok(next_cur) => {
                            cur = next_cur;
                            attempts = 0;
                            rl_attempts = 0;
                            let mut g = segs_c.lock();
                            g[my_idx].cursor = cur;
                            end = g[my_idx].end;
                            if cur > end {
                                g[my_idx].done = true;
                                g[my_idx].in_use = false;
                                break;
                            }
                        }
                        Err(FetchError::RateLimited(retry_ms)) => {
                            rl_c.store(true, Ordering::Relaxed);
                            // If other workers are still running, step down concurrency cleanly by
                            // releasing this segment back to the queue and retiring this worker.
                            let prev_active = active_c
                                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                                    if v > 1 {
                                        Some(v - 1)
                                    } else {
                                        None
                                    }
                                });
                            if prev_active.is_ok() {
                                let mut g = segs_c.lock();
                                g[my_idx].in_use = false;
                                return;
                            }
                            // Last remaining worker: honor Retry-After / exponential backoff.
                            rl_attempts += 1;
                            if rl_attempts > 6 || cancel_c.load(Ordering::Relaxed) {
                                {
                                    let mut g = segs_c.lock();
                                    g[my_idx].in_use = false;
                                }
                                let mut eg = err_c.lock();
                                if eg.is_none() {
                                    *eg = Some(String::from("segment HTTP status 429"));
                                }
                                break 'outer;
                            }
                            let backoff_ms = if retry_ms > 0 {
                                retry_ms
                            } else {
                                (1500u64 * rl_attempts).min(12_000)
                            };
                            if !sleep_interruptible(backoff_ms, &cancel_c) {
                                break 'outer;
                            }
                            let g = segs_c.lock();
                            cur = g[my_idx].cursor;
                            end = g[my_idx].end;
                        }
                        Err(FetchError::Other(e)) => {
                            attempts += 1;
                            if attempts >= 3 || cancel_c.load(Ordering::Relaxed) {
                                {
                                    let mut g = segs_c.lock();
                                    g[my_idx].in_use = false;
                                }
                                let mut eg = err_c.lock();
                                if eg.is_none() {
                                    *eg = Some(e);
                                }
                                break 'outer;
                            }
                            if !sleep_interruptible(250 * attempts, &cancel_c) {
                                break 'outer;
                            }
                            let g = segs_c.lock();
                            cur = g[my_idx].cursor;
                            end = g[my_idx].end;
                        }
                    }
                }
                {
                    let mut g = segs_c.lock();
                    g[my_idx].in_use = false;
                }
            }
            active_c.fetch_sub(1, Ordering::Relaxed);
        })?;
        handles.push(h);
    }

    let mut last_bytes = already_done;
    let mut last_tick = monotonic_ms();
    let mut last_save = last_tick;
    let mut ema_speed = 0.0f64;
    while active_workers.load(Ordering::Relaxed) > 0 {
        sleep_ms(100);
        let now_ms = monotonic_ms();
        let now_bytes = downloaded.load(Ordering::Relaxed);
        let dt = now_ms.saturating_sub(last_tick).max(1) as f64 / 1000.0;
        let inst_speed = (now_bytes.saturating_sub(last_bytes)) as f64 / dt;
        ema_speed = if ema_speed == 0.0 {
            inst_speed
        } else {
            0.35 * inst_speed + 0.65 * ema_speed
        };
        last_bytes = now_bytes;
        last_tick = now_ms;

        if now_ms.saturating_sub(last_save) >= STATE_SAVE_INTERVAL_MS {
            let snap = shared_segs.lock().clone();
            save_http_state(&state_path, total, &head_etag, &snap);
            last_save = now_ms;
        }

        on_progress(DownloadProgress {
            downloaded_bytes: now_bytes,
            total_bytes: total,
            speed_bps: ema_speed as u64,
            active_segments: active_workers.load(Ordering::Relaxed) as usize,
            output_path: None,
        });
    }

    for h in handles {
        h.join();
    }

    if cancel.load(Ordering::Relaxed) {
        file.sync_all();
        let snap = shared_segs.lock().clone();
        save_http_state(&state_path, total, &head_etag, &snap);
        return Err(String::from("download canceled"));
    }
    if let Some(err) = first_err.lock().take() {
        file.sync_all();
        let snap = shared_segs.lock().clone();
        save_http_state(&state_path, total, &head_etag, &snap);
        return Err(err);
    }

    file.sync_all();
    remove_file(&state_path);

    let elapsed_ms = monotonic_ms().saturating_sub(t0).max(1);
    let session_bytes = total.saturating_sub(already_done).max(1);
    let avg_speed_bps = session_bytes.saturating_mul(1000) / elapsed_ms;
    on_progress(DownloadProgress {
        downloaded_bytes: total,
        total_bytes: total,
        speed_bps: avg_speed_bps,
        active_segments: 0,
        output_path: Some(effective_cfg.output_path.clone()),
    });

    Ok(DownloadOutcome {
        output_path: effective_cfg.output_path.clone(),
        total_bytes: total,
        elapsed_ms,
        segments_used: seg_count,
        avg_speed_bps,
    })
}

#[allow(clippy::too_many_arguments)]
fn fetch_range_into_file(
    url: &ParsedUrl,
    cached_ip: Option<[u8; 4]>,
    cfg: &HttpRequestConfig,
    strip_sensitive_headers: bool,
    start: u64,
    end: u64,
    file: &RawFile,
    buf: &mut [u8],
    downloaded: &AtomicU64,
    cancel: &AtomicBool,
    segs: &Mutex<Vec<SegmentState>>,
    seg_idx: usize,
) -> Result<u64, FetchError> {
    let mut cur_url = url.clone();
    let mut cur_ip = cached_ip;
    let mut strip = strip_sensitive_headers;
    let (mut bs, head) = {
        let mut hops = 0usize;
        loop {
            let mut stream =
                connect_stream_ip(&cur_url, cur_ip, CONNECT_TIMEOUT_MS, cfg.verify_tls)
                    .map_err(FetchError::Other)?;
            send_request(&mut stream, &cur_url, cfg, Some((start, end)), strip)
                .map_err(FetchError::Other)?;
            let mut bs = BufferedStream::new(stream);
            let head = bs.read_head().map_err(FetchError::Other)?;
            if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                let loc = head
                    .location
                    .ok_or_else(|| FetchError::Other(String::from("redirect without Location")))?;
                hops += 1;
                if hops > 4 {
                    return Err(FetchError::Other(String::from(
                        "too many segment redirects",
                    )));
                }
                let next_url = cur_url.resolve_redirect(&loc).map_err(FetchError::Other)?;
                if !next_url.host.eq_ignore_ascii_case(&cur_url.host) {
                    strip = true;
                    cur_ip = None;
                }
                cur_url = next_url;
                continue;
            }
            break (bs, head);
        }
    };
    if matches!(head.status, 429 | 503) {
        let retry_ms = head
            .retry_after_secs
            .map(|s| s.clamp(1, 15).saturating_mul(1000))
            .unwrap_or(0);
        return Err(FetchError::RateLimited(retry_ms));
    }
    if head.status != 206 && head.status != 200 {
        return Err(FetchError::Other(format!(
            "segment HTTP status {}",
            head.status
        )));
    }

    let mut cur = start;
    let mut cur_end = end;
    let mut unflushed = 0u64;
    while cur <= cur_end {
        if cancel.load(Ordering::Relaxed) {
            segs.lock()[seg_idx].cursor = cur;
            return Err(FetchError::Other(String::from("canceled")));
        }
        let want = ((cur_end - cur + 1) as usize).min(buf.len());
        let n = match bs.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                segs.lock()[seg_idx].cursor = cur;
                return Err(FetchError::Other(e));
            }
        };
        if let Err(e) = file.pwrite_all(cur, &buf[..n]) {
            segs.lock()[seg_idx].cursor = cur;
            return Err(FetchError::Other(e));
        }
        cur += n as u64;
        unflushed += n as u64;
        downloaded.fetch_add(n as u64, Ordering::Relaxed);

        if unflushed >= CURSOR_FLUSH_BYTES || cur > cur_end {
            let mut g = segs.lock();
            g[seg_idx].cursor = cur;
            cur_end = g[seg_idx].end;
            unflushed = 0;
        }
    }
    if unflushed > 0 {
        segs.lock()[seg_idx].cursor = cur;
    }
    Ok(cur)
}

fn download_single_stream<F>(
    url: &ParsedUrl,
    cfg: &HttpRequestConfig,
    strip_sensitive_headers: bool,
    expected_total: Option<u64>,
    cancel: &AtomicBool,
    on_progress: &mut F,
    t0: u64,
) -> Result<DownloadOutcome, String>
where
    F: FnMut(DownloadProgress),
{
    let mut cur_url = url.clone();
    let mut strip = strip_sensitive_headers;
    let (mut bs, head) = {
        let mut retries = 0u32;
        let mut hops = 0usize;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(String::from("download canceled"));
            }
            let mut stream = connect_stream(&cur_url, CONNECT_TIMEOUT_MS, cfg.verify_tls)?;
            send_request(&mut stream, &cur_url, cfg, None, strip)?;
            let mut bs = BufferedStream::new(stream);
            let head = bs.read_head()?;
            if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                let loc = head
                    .location
                    .ok_or_else(|| String::from("redirect without Location"))?;
                hops += 1;
                if hops > MAX_REDIRECTS {
                    return Err(String::from("too many redirects"));
                }
                let next_url = cur_url.resolve_redirect(&loc)?;
                if !next_url.host.eq_ignore_ascii_case(&cur_url.host) {
                    strip = true;
                }
                cur_url = next_url;
                continue;
            }
            if matches!(head.status, 429 | 503) {
                retries += 1;
                if retries > 5 {
                    return Err(format!("HTTP status {}", head.status));
                }
                let wait_ms = head
                    .retry_after_secs
                    .map(|s| s.clamp(1, 15).saturating_mul(1000))
                    .unwrap_or_else(|| (1500u64 * retries as u64).min(10_000));
                if !sleep_interruptible(wait_ms, cancel) {
                    return Err(String::from("download canceled"));
                }
                continue;
            }
            if head.status != 200 {
                return Err(format!("HTTP status {}", head.status));
            }
            break (bs, head);
        }
    };
    let file = RawFile::create_rw_prealloc(&cfg.output_path, 0)?;
    let mut buf = vec![0u8; IO_BUF_SIZE];
    let mut total = 0u64;
    let expected = head.content_length.or(expected_total).unwrap_or(0);

    if head.is_chunked {
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(String::from("download canceled"));
            }
            let size_line = bs.read_line_crlf(128)?;
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            if size_hex.is_empty() {
                continue;
            }
            let mut rem = u64::from_str_radix(size_hex, 16)
                .map_err(|_| format!("invalid chunk size: {size_hex}"))?;
            if rem == 0 {
                break;
            }
            while rem > 0 {
                if cancel.load(Ordering::Relaxed) {
                    return Err(String::from("download canceled"));
                }
                let want = (rem as usize).min(buf.len());
                let n = bs.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(String::from("unexpected EOF in chunk payload"));
                }
                file.pwrite_all(total, &buf[..n])?;
                total += n as u64;
                rem -= n as u64;
                let elapsed_ms = monotonic_ms().saturating_sub(t0).max(1);
                on_progress(DownloadProgress {
                    downloaded_bytes: total,
                    total_bytes: expected,
                    speed_bps: total.saturating_mul(1000) / elapsed_ms,
                    active_segments: 1,
                    output_path: None,
                });
            }
            // Consume trailing CRLF after each chunk.
            let _ = bs.read_line_crlf(16);
        }
    } else {
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(String::from("download canceled"));
            }
            let n = bs.read(&mut buf)?;
            if n == 0 {
                break;
            }
            file.pwrite_all(total, &buf[..n])?;
            total += n as u64;
            let elapsed_ms = monotonic_ms().saturating_sub(t0).max(1);
            on_progress(DownloadProgress {
                downloaded_bytes: total,
                total_bytes: expected,
                speed_bps: total.saturating_mul(1000) / elapsed_ms,
                active_segments: 1,
                output_path: None,
            });
        }
    }
    file.sync_all();

    let elapsed_ms = monotonic_ms().saturating_sub(t0).max(1);
    Ok(DownloadOutcome {
        output_path: cfg.output_path.clone(),
        total_bytes: total,
        elapsed_ms,
        segments_used: 1,
        avg_speed_bps: total.saturating_mul(1000) / elapsed_ms,
    })
}

pub fn resolve_output_path(url: &str, out: &str) -> String {
    if out.is_empty() || out == "." || out.ends_with('/') {
        let name = ParsedUrl::parse(url)
            .map(|u| u.filename_hint())
            .unwrap_or_else(|_| String::from("download.bin"));
        if out.is_empty() || out == "." {
            name
        } else {
            format!("{out}{name}")
        }
    } else {
        out.to_string()
    }
}
