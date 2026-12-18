// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! PulihBrowser: 100% Pure-Rust (`std` only, zero external crates) Chrome-like
//! multi-tab mini browser engine for Pulih Recovery (`pulih::m3e_ui`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

const VIEWPORT_WRAP_COLS: usize = 38;
const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);
const IO_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomBlock {
    Heading { level: u8, text: String },
    Paragraph { text: String },
    Link { label: String, href: String },
    Code { text: String },
    ListItem { text: String },
    Divider,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserTab {
    pub id: u32,
    pub url: String,
    pub title: String,
    pub status_code: u16,
    pub status_text: String,
    pub blocks: Vec<DomBlock>,
    pub history: Vec<String>,
    pub hist_idx: usize,
    pub scroll_y: usize,
    pub loading_ms: u64,
}

#[derive(Debug, Clone)]
pub struct PulihBrowser {
    pub tabs: Vec<BrowserTab>,
    pub active_tab: usize,
    pub bookmarks: Vec<(&'static str, &'static str)>,
    pub url_picker_open: bool,
    pub status_msg: String,
    next_tab_id: u32,
}

impl Default for PulihBrowser {
    fn default() -> Self {
        Self::new()
    }
}

impl PulihBrowser {
    pub fn new() -> Self {
        let mut browser = Self {
            tabs: Vec::with_capacity(4),
            active_tab: 0,
            bookmarks: vec![
                ("Pulih Home", "pulih://home"),
                ("Yasvara 16 OTA", "pulih://ota"),
                ("Recovery Docs", "pulih://docs"),
                ("Poco F7 Specs", "pulih://device"),
                ("Local Audit JSON", "http://127.0.0.1:8788/api/audit.json"),
                ("Example.com (HTTP)", "http://example.com/"),
            ],
            url_picker_open: false,
            status_msg: String::from("PulihChrome Pure-Rust Ready"),
            next_tab_id: 1,
        };
        let t0 = browser.create_tab("pulih://home");
        let t1 = browser.create_tab("pulih://ota");
        browser.tabs.push(t0);
        browser.tabs.push(t1);
        browser
    }

    pub fn active(&self) -> &BrowserTab {
        &self.tabs[self.active_tab.min(self.tabs.len().saturating_sub(1))]
    }

    pub fn navigate(&mut self, url: &str) {
        let target = normalize_url(url);
        let page = fetch_page(&target);
        let tab = &mut self.tabs[self.active_tab];
        let should_push = tab.history.get(tab.hist_idx) != Some(&page.final_url);
        if should_push {
            if tab.hist_idx + 1 < tab.history.len() {
                tab.history.truncate(tab.hist_idx + 1);
            }
            tab.history.push(page.final_url.clone());
            tab.hist_idx = tab.history.len().saturating_sub(1);
        }
        apply_page(tab, page);
        tab.scroll_y = 0;
        self.url_picker_open = false;
        self.status_msg = format!("{} {} ({}ms)", tab.status_code, tab.status_text, tab.loading_ms);
    }

    pub fn go_back(&mut self) {
        let target = {
            let tab = &mut self.tabs[self.active_tab];
            if tab.hist_idx == 0 {
                self.status_msg = "Start of history".to_string();
                return;
            }
            tab.hist_idx -= 1;
            tab.history[tab.hist_idx].clone()
        };
        let page = fetch_page(&target);
        let tab = &mut self.tabs[self.active_tab];
        apply_page(tab, page);
        tab.scroll_y = 0;
        self.status_msg = format!("Back -> {}", tab.url);
    }

    pub fn go_forward(&mut self) {
        let target = {
            let tab = &mut self.tabs[self.active_tab];
            if tab.hist_idx + 1 >= tab.history.len() {
                self.status_msg = "End of history".to_string();
                return;
            }
            tab.hist_idx += 1;
            tab.history[tab.hist_idx].clone()
        };
        let page = fetch_page(&target);
        let tab = &mut self.tabs[self.active_tab];
        apply_page(tab, page);
        tab.scroll_y = 0;
        self.status_msg = format!("Fwd -> {}", tab.url);
    }

    pub fn reload(&mut self) {
        let target = self.tabs[self.active_tab].url.clone();
        let page = fetch_page(&target);
        let tab = &mut self.tabs[self.active_tab];
        apply_page(tab, page);
        self.status_msg = format!("Reloaded ({}ms)", tab.loading_ms);
    }

    pub fn new_tab(&mut self) {
        if self.tabs.len() >= 4 {
            self.status_msg = "Max 4 tabs open".to_string();
            return;
        }
        let tab = self.create_tab("pulih://home");
        self.tabs.push(tab);
        self.active_tab = self.tabs.len() - 1;
        self.status_msg = format!("New tab {}", self.tabs[self.active_tab].id);
    }

    pub fn close_tab(&mut self, idx: usize) {
        if idx >= self.tabs.len() {
            return;
        }
        if self.tabs.len() == 1 {
            self.tabs[0] = self.create_tab("pulih://home");
            self.active_tab = 0;
            self.status_msg = "Reset tab -> pulih://home".to_string();
            return;
        }
        self.tabs.remove(idx);
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        } else if idx < self.active_tab {
            self.active_tab -= 1;
        }
        self.status_msg = format!("Closed tab {}", idx + 1);
    }

    pub fn select_tab(&mut self, idx: usize) {
        if idx < self.tabs.len() {
            self.active_tab = idx;
            self.status_msg = format!("Tab: {}", self.tabs[idx].title);
        }
    }

    pub fn scroll(&mut self, delta: i32) {
        let tab = &mut self.tabs[self.active_tab];
        let max_s = tab.blocks.len().saturating_sub(1);
        let cur = tab.scroll_y as i32;
        tab.scroll_y = (cur + delta).clamp(0, max_s as i32) as usize;
    }

    pub fn follow_block_link(&mut self, block_idx: usize) {
        let href = self.tabs[self.active_tab].blocks.get(block_idx).and_then(|b| match b {
            DomBlock::Link { href, .. } => Some(href.clone()),
            _ => None,
        });
        if let Some(target) = href {
            self.navigate(&target);
        }
    }

    #[allow(dead_code)]
    fn create_tab(&mut self, url: &str) -> BrowserTab {
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        let page = fetch_page(url);
        BrowserTab {
            id,
            url: page.final_url.clone(),
            title: page.title,
            status_code: page.status_code,
            status_text: page.status_text,
            blocks: page.blocks,
            history: vec![page.final_url],
            hist_idx: 0,
            scroll_y: 0,
            loading_ms: page.loading_ms,
        }
    }
}

#[allow(dead_code)]
struct FetchedPage {
    final_url: String,
    title: String,
    status_code: u16,
    status_text: String,
    blocks: Vec<DomBlock>,
    loading_ms: u64,
}

#[allow(dead_code)]
fn apply_page(tab: &mut BrowserTab, p: FetchedPage) {
    tab.url = p.final_url;
    tab.title = p.title;
    tab.status_code = p.status_code;
    tab.status_text = p.status_text;
    tab.blocks = p.blocks;
    tab.loading_ms = p.loading_ms;
}

#[allow(dead_code)]
fn normalize_url(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return "pulih://home".to_string();
    }
    if t.starts_with("pulih://") || t.starts_with("http://") || t.starts_with("https://") {
        t.to_string()
    } else {
        format!("http://{t}")
    }
}

#[allow(dead_code)]
fn fetch_page(url: &str) -> FetchedPage {
    let t0 = Instant::now();
    let mut page = if let Some(route) = url.strip_prefix("pulih://") {
        virtual_page(route)
    } else if url.starts_with("https://") {
        https_notice_page(url)
    } else {
        fetch_http(url, 1)
    };
    page.loading_ms = t0.elapsed().as_millis() as u64;
    page
}

#[allow(dead_code)]
fn virtual_page(route: &str) -> FetchedPage {
    let clean = route.split(['?', '#']).next().unwrap_or("").trim_matches('/');
    match clean {
        "" | "home" => FetchedPage {
            final_url: "pulih://home".to_string(),
            title: "Pulih Chrome".to_string(),
            status_code: 200,
            status_text: "LOCAL".to_string(),
            blocks: vec![
                DomBlock::Heading { level: 1, text: "PULIH RECOVERY BROWSER".to_string() },
                DomBlock::Paragraph { text: "100% Pure-Rust Chrome-like browser running inside Pulih ramdisk.".to_string() },
                DomBlock::Divider,
                DomBlock::Heading { level: 2, text: "BOOKMARKS & LIVE ENDPOINTS".to_string() },
                DomBlock::Link { label: "Yasvara OS 16.0 OTA Changelog".to_string(), href: "pulih://ota".to_string() },
                DomBlock::Link { label: "Pulih Docs & FastbootD Guide".to_string(), href: "pulih://docs".to_string() },
                DomBlock::Link { label: "Poco F7 (onyx) Device Info".to_string(), href: "pulih://device".to_string() },
                DomBlock::Link { label: "Live Local Audit API (HTTP)".to_string(), href: "http://127.0.0.1:8788/api/audit.json".to_string() },
                DomBlock::Link { label: "Live Internet Test: example.com".to_string(), href: "http://example.com/".to_string() },
                DomBlock::Divider,
                DomBlock::Code { text: "Engine: PulihChrome/1.0 PureRust\nNet: std::net HTTP/1.1 + HTML5".to_string() },
            ],
            loading_ms: 0,
        },
        "ota" => FetchedPage {
            final_url: "pulih://ota".to_string(),
            title: "Yasvara OTA".to_string(),
            status_code: 200,
            status_text: "LOCAL".to_string(),
            blocks: vec![
                DomBlock::Heading { level: 1, text: "YASVARA OS 16.0 OTA".to_string() },
                DomBlock::Paragraph { text: "Device: Poco F7 (onyx / SM8735). Virtual A/B with Padat F2FS ZSTD.".to_string() },
                DomBlock::Divider,
                DomBlock::Heading { level: 2, text: "CHANGELOG".to_string() },
                DomBlock::ListItem { text: "M3 Expressive + iOS Style Pulih UI".to_string() },
                DomBlock::ListItem { text: "Pulih Dual-Pane File Manager in Rust".to_string() },
                DomBlock::ListItem { text: "Built-in Chrome-like HTTP Browser".to_string() },
                DomBlock::ListItem { text: "120Hz DRM/KMS & Camera Lazy HAL".to_string() },
                DomBlock::Divider,
                DomBlock::Link { label: "Back to Pulih Home".to_string(), href: "pulih://home".to_string() },
                DomBlock::Link { label: "View Poco F7 Hardware Specs".to_string(), href: "pulih://device".to_string() },
            ],
            loading_ms: 0,
        },
        "docs" => FetchedPage {
            final_url: "pulih://docs".to_string(),
            title: "Pulih Docs".to_string(),
            status_code: 200,
            status_text: "LOCAL".to_string(),
            blocks: vec![
                DomBlock::Heading { level: 1, text: "PULIH RECOVERY DOCS".to_string() },
                DomBlock::Paragraph { text: "Zero-dependency Pure-Rust recovery engineered for Poco F7 onyx.".to_string() },
                DomBlock::Heading { level: 2, text: "FASTBOOTD COMMANDS".to_string() },
                DomBlock::Code { text: "adb reboot fastboot\nfastboot set_active other\nfastboot flash boot boot.img".to_string() },
                DomBlock::Divider,
                DomBlock::Link { label: "Open Yasvara OTA".to_string(), href: "pulih://ota".to_string() },
                DomBlock::Link { label: "Back to Pulih Home".to_string(), href: "pulih://home".to_string() },
            ],
            loading_ms: 0,
        },
        "device" => FetchedPage {
            final_url: "pulih://device".to_string(),
            title: "Poco F7 onyx".to_string(),
            status_code: 200,
            status_text: "LOCAL".to_string(),
            blocks: vec![
                DomBlock::Heading { level: 1, text: "POCO F7 (ONYX)".to_string() },
                DomBlock::ListItem { text: "SoC: Qualcomm SM8735 (8s Gen 4)".to_string() },
                DomBlock::ListItem { text: "Panel: 120Hz AMOLED DRM/KMS".to_string() },
                DomBlock::ListItem { text: "Data FS: F2FS Inline ZSTD".to_string() },
                DomBlock::ListItem { text: "Slots: Virtual A/B (_a active)".to_string() },
                DomBlock::Code { text: "ro.product.device=onyx\nro.boot.slot_suffix=_a\nro.yasvara.version=16.0".to_string() },
                DomBlock::Link { label: "Back to Pulih Home".to_string(), href: "pulih://home".to_string() },
            ],
            loading_ms: 0,
        },
        _ => FetchedPage {
            final_url: format!("pulih://{clean}"),
            title: "404".to_string(),
            status_code: 404,
            status_text: "NOT FOUND".to_string(),
            blocks: vec![
                DomBlock::Heading { level: 1, text: "404 PAGE NOT FOUND".to_string() },
                DomBlock::Paragraph { text: format!("Unknown route: pulih://{clean}") },
                DomBlock::Link { label: "Return Home".to_string(), href: "pulih://home".to_string() },
            ],
            loading_ms: 0,
        },
    }
}

#[allow(dead_code)]
fn https_notice_page(url: &str) -> FetchedPage {
    let http_alt = url.replacen("https://", "http://", 1);
    FetchedPage {
        final_url: url.to_string(),
        title: "HTTPS Info".to_string(),
        status_code: 501,
        status_text: "NO TLS".to_string(),
        blocks: vec![
            DomBlock::Heading { level: 1, text: "TLS/HTTPS NOT IN RAMDISK".to_string() },
            DomBlock::Paragraph { text: "Pure-Rust std recovery browser supports http:// and pulih:// without OpenSSL.".to_string() },
            DomBlock::Link { label: format!("Try HTTP: {http_alt}"), href: http_alt },
            DomBlock::Link { label: "Back to pulih://home".to_string(), href: "pulih://home".to_string() },
        ],
        loading_ms: 0,
    }
}

#[allow(dead_code)]
fn fetch_http(url: &str, redirects_left: u8) -> FetchedPage {
    let rest = match url.strip_prefix("http://") {
        Some(r) => r,
        None => return err_page(url, 400, "BAD URL", "URL must start with http:// or pulih://"),
    };
    let clean = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match clean.find('/') {
        Some(i) => (&clean[..i], &clean[i..]),
        None => (clean, "/"),
    };
    let (host, port) = match authority.rfind(':') {
        Some(i) => {
            let p = authority[i + 1..].parse::<u16>().unwrap_or(80);
            (&authority[..i], p)
        }
        None => (authority, 80u16),
    };
    let addr_str = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = match addr_str.to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => return err_page(url, 502, "DNS ERR", &format!("Resolve {addr_str}: {e}")),
    };
    let Some(first_addr) = addrs.first().copied() else {
        return err_page(url, 502, "NO ADDR", "No IP address returned");
    };
    let mut stream = match TcpStream::connect_timeout(&first_addr, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return err_page(url, 504, "CONN ERR", &format!("Connect {first_addr}: {e}")),
    };
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: PulihChrome/1.0 (PureRust)\r\nAccept: text/html,application/json,text/plain\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return err_page(url, 502, "WRITE ERR", &e.to_string());
    }

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    while raw.len() < MAX_HTTP_BODY_BYTES {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }

    let text = String::from_utf8_lossy(&raw);
    let (hdrs, body) = match text.find("\r\n\r\n") {
        Some(i) => (&text[..i], &text[i + 4..]),
        None => ("", text.as_ref()),
    };

    let mut status_code = 200u16;
    let mut status_text = "OK".to_string();
    let mut content_type = String::new();
    let mut location = String::new();
    let mut is_chunked = false;

    for (i, line) in hdrs.lines().enumerate() {
        if i == 0 {
            let mut sp = line.split_whitespace();
            let _http = sp.next();
            if let Some(c) = sp.next().and_then(|s| s.parse::<u16>().ok()) {
                status_code = c;
            }
            let rem: Vec<&str> = sp.collect();
            if !rem.is_empty() {
                status_text = rem.join(" ");
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-type" {
                content_type = val.to_ascii_lowercase();
            } else if kl == "location" {
                location = val.to_string();
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let decoded_body;
    let body = if is_chunked {
        decoded_body = decode_chunked(body);
        decoded_body.as_str()
    } else {
        body
    };

    if (300..400).contains(&status_code) && !location.is_empty() && redirects_left > 0 {
        let next = resolve_href(url, &location);
        if next.starts_with("http://") {
            return fetch_http(&next, redirects_left - 1);
        } else if next.starts_with("https://") {
            return https_notice_page(&next);
        }
    }

    if content_type.contains("json") || content_type.contains("text/plain") {
        let mut blocks = vec![
            DomBlock::Heading { level: 2, text: format!("{authority}{path}") },
            DomBlock::Divider,
        ];
        for l in body.lines().take(48) {
            for wrapped in wrap_lines(l, VIEWPORT_WRAP_COLS) {
                blocks.push(DomBlock::Code { text: wrapped });
            }
        }
        blocks.push(DomBlock::Link { label: "Back to pulih://home".to_string(), href: "pulih://home".to_string() });
        return FetchedPage {
            final_url: url.to_string(),
            title: host.to_string(),
            status_code,
            status_text,
            blocks,
            loading_ms: 0,
        };
    }

    let (title, mut blocks) = parse_html(body, url);
    if blocks.is_empty() {
        blocks.push(DomBlock::Paragraph { text: "(Empty HTML response)".to_string() });
    }
    FetchedPage {
        final_url: url.to_string(),
        title: if title.is_empty() { host.to_string() } else { title },
        status_code,
        status_text,
        blocks,
        loading_ms: 0,
    }
}

#[allow(dead_code)]
fn err_page(url: &str, code: u16, status: &str, detail: &str) -> FetchedPage {
    FetchedPage {
        final_url: url.to_string(),
        title: status.to_string(),
        status_code: code,
        status_text: status.to_string(),
        blocks: vec![
            DomBlock::Heading { level: 1, text: format!("HTTP {code} - {status}") },
            DomBlock::Paragraph { text: detail.to_string() },
            DomBlock::Divider,
            DomBlock::Link { label: "Back to pulih://home".to_string(), href: "pulih://home".to_string() },
        ],
        loading_ms: 0,
    }
}

#[allow(dead_code)]
pub fn decode_chunked(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos] == b'\r' || bytes[pos] == b'\n') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let line_start = pos;
        while pos < bytes.len() && bytes[pos] != b'\n' {
            pos += 1;
        }
        let line_end = if pos > line_start && bytes[pos - 1] == b'\r' {
            pos - 1
        } else {
            pos
        };
        if pos < bytes.len() && bytes[pos] == b'\n' {
            pos += 1;
        }
        let size_line = String::from_utf8_lossy(&bytes[line_start..line_end]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            out.extend_from_slice(&bytes[line_start..]);
            break;
        };
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(bytes.len());
        out.extend_from_slice(&bytes[pos..end]);
        pos = end;
        if pos < bytes.len() && bytes[pos] == b'\r' {
            pos += 1;
        }
        if pos < bytes.len() && bytes[pos] == b'\n' {
            pos += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[allow(dead_code)]
pub fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

#[allow(dead_code)]
pub fn resolve_href(base: &str, href: &str) -> String {
    let h = href.trim();
    if h.starts_with("http://") || h.starts_with("https://") || h.starts_with("pulih://") {
        return h.to_string();
    }
    if h.starts_with("//") {
        return format!("http:{h}");
    }
    if let Some(rest) = base.strip_prefix("http://") {
        let origin = rest.split('/').next().unwrap_or("");
        if h.starts_with('/') {
            return format!("http://{origin}{h}");
        }
        return format!("http://{origin}/{h}");
    }
    h.to_string()
}

pub fn wrap_lines(text: &str, max_cols: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(word);
        } else if cur.chars().count() + 1 + word.chars().count() <= max_cols {
            cur.push(' ');
            cur.push_str(word);
        } else {
            out.push(cur);
            cur = word.to_string();
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[allow(dead_code)]
pub fn parse_html(html: &str, base_url: &str) -> (String, Vec<DomBlock>) {
    let stripped = strip_tag_block(&strip_tag_block(html, "script"), "style");
    let mut title = String::new();
    let mut blocks = Vec::new();

    let mut i = 0usize;
    let bytes = stripped.as_bytes();
    let mut active_tag = String::new();
    let mut active_href = String::new();
    let mut text_buf = String::new();

    let flush = |tag: &str, href: &str, buf: &mut String, title: &mut String, blocks: &mut Vec<DomBlock>| {
        let cleaned = decode_entities(buf.trim());
        buf.clear();
        if cleaned.is_empty() {
            return;
        }
        match tag {
            "title" => *title = cleaned,
            "h1" => blocks.push(DomBlock::Heading { level: 1, text: cleaned }),
            "h2" => blocks.push(DomBlock::Heading { level: 2, text: cleaned }),
            "h3" => blocks.push(DomBlock::Heading { level: 3, text: cleaned }),
            "a" if !href.is_empty() => blocks.push(DomBlock::Link {
                label: cleaned,
                href: resolve_href(base_url, href),
            }),
            "li" => blocks.push(DomBlock::ListItem { text: cleaned }),
            "pre" | "code" => blocks.push(DomBlock::Code { text: cleaned }),
            _ => {
                for line in wrap_lines(&cleaned, VIEWPORT_WRAP_COLS) {
                    blocks.push(DomBlock::Paragraph { text: line });
                }
            }
        }
    };

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if let Some(rel_end) = stripped[i..].find('>') {
                let raw_tag = stripped[i + 1..i + rel_end].trim();
                let lower = raw_tag.to_ascii_lowercase();
                if lower.starts_with('/') {
                    flush(&active_tag, &active_href, &mut text_buf, &mut title, &mut blocks);
                    active_tag.clear();
                    active_href.clear();
                } else if lower.starts_with("hr") {
                    flush(&active_tag, &active_href, &mut text_buf, &mut title, &mut blocks);
                    blocks.push(DomBlock::Divider);
                } else if lower.starts_with("br") {
                    flush(&active_tag, &active_href, &mut text_buf, &mut title, &mut blocks);
                } else {
                    flush(&active_tag, &active_href, &mut text_buf, &mut title, &mut blocks);
                    let tag_name = lower.split_whitespace().next().unwrap_or("").trim_end_matches('/');
                    active_tag = tag_name.to_string();
                    active_href = if tag_name == "a" {
                        extract_attr(raw_tag, "href").unwrap_or_default()
                    } else {
                        String::new()
                    };
                }
                i += rel_end + 1;
                continue;
            }
        }
        let ch = stripped[i..].chars().next().unwrap();
        text_buf.push(ch);
        i += ch.len_utf8();
    }
    flush(&active_tag, &active_href, &mut text_buf, &mut title, &mut blocks);
    (title, blocks)
}

#[allow(dead_code)]
fn strip_tag_block(html: &str, tag: &str) -> String {
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(&open_pat) {
        let start = pos + rel;
        out.push_str(&html[pos..start]);
        if let Some(rel_end) = lower[start..].find(&close_pat) {
            pos = start + rel_end + close_pat.len();
        } else {
            return out;
        }
    }
    out.push_str(&html[pos..]);
    out
}

#[allow(dead_code)]
fn extract_attr(tag_inner: &str, attr: &str) -> Option<String> {
    let lower = tag_inner.to_ascii_lowercase();
    let needle = format!("{attr}=");
    let idx = lower.find(&needle)?;
    let rest = tag_inner[idx + needle.len()..].trim_start();
    if let Some(q) = rest.strip_prefix('"') {
        return Some(q.split('"').next()?.to_string());
    }
    if let Some(q) = rest.strip_prefix('\'') {
        return Some(q.split('\'').next()?.to_string());
    }
    Some(rest.split_whitespace().next()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_html_and_entities() {
        let html = "<html><head><title>Yasvara &amp; Pulih</title><style>body{color:red}</style></head><body><h1>Hello &lt;Onyx&gt;</h1><p>Fast recovery.</p><a href=\"/ota\">Download</a></body></html>";
        let (title, blocks) = parse_html(html, "http://example.com/index.html");
        assert_eq!(title, "Yasvara & Pulih");
        assert!(blocks.iter().any(|b| matches!(b, DomBlock::Heading { level: 1, text } if text == "Hello <Onyx>")));
        assert!(blocks.iter().any(|b| matches!(b, DomBlock::Link { href, .. } if href == "http://example.com/ota")));
    }

    #[test]
    fn test_decode_chunked() {
        let raw = "e\r\n<h1>Hello</h1>\r\n12;ext=1\r\n<p>Pure Rust!</p>\n\r\n0\r\n\r\n";
        let decoded = decode_chunked(raw);
        assert_eq!(decoded, "<h1>Hello</h1><p>Pure Rust!</p>\n");
        let simple = "5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(simple), "Hello World");
    }

    #[test]
    fn test_multi_tab_and_history() {
        let mut br = PulihBrowser::new();
        assert_eq!(br.tabs.len(), 2);
        br.navigate("pulih://docs");
        assert_eq!(br.active().url, "pulih://docs");
        br.go_back();
        assert_eq!(br.active().url, "pulih://home");
        br.go_forward();
        assert_eq!(br.active().url, "pulih://docs");
        br.new_tab();
        assert_eq!(br.tabs.len(), 3);
        br.close_tab(2);
        assert_eq!(br.tabs.len(), 2);
    }
}
