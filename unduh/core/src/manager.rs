// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` unified download queue manager (HTTP/HTTPS, `.torrent`, `magnet:`)
//! and zero-dependency JSON serialization for `unduhd`.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::bencode::{MagnetUri, TorrentMeta};
use crate::http::{
    download_http, http_state_path, DownloadOutcome, DownloadProgress, HttpRequestConfig,
};
use crate::peer::TransferMode;
use crate::piece::{download_torrent_with_mode, TorrentSource};
use crate::sys::{monotonic_ms, remove_file, spawn_thread, Mutex, RawFile};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskKind {
    Http,
    TorrentFile,
    Magnet,
}

impl TaskKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskKind::Http => "http",
            TaskKind::TorrentFile => "torrent",
            TaskKind::Magnet => "magnet",
        }
    }

    pub fn detect(uri: &str) -> Option<Self> {
        let lower = uri.trim().to_ascii_lowercase();
        if lower.starts_with("magnet:?") {
            Some(TaskKind::Magnet)
        } else if lower.starts_with("http://") || lower.starts_with("https://") {
            Some(TaskKind::Http)
        } else if lower.ends_with(".torrent") {
            Some(TaskKind::TorrentFile)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TaskStatus {
    Running,
    Paused,
    Completed,
    Failed(String),
    Canceled,
}

#[derive(Clone, Debug)]
pub struct DownloadSpec {
    pub uri: String,
    pub output_path: String,
    pub segments: usize,
    pub max_peers: usize,
    pub headers: Vec<(String, String)>,
    pub user_agent: String,
    pub verify_tls: bool,
    pub download_only: bool,
}

impl DownloadSpec {
    pub fn new(uri: impl Into<String>, output_path: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            output_path: output_path.into(),
            segments: crate::http::DEFAULT_SEGMENTS,
            max_peers: 16,
            headers: Vec::new(),
            user_agent: String::from("YasvaraUnduh/1.0 (Android 17; ARM64; no_std)"),
            verify_tls: true,
            download_only: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TaskSnapshot {
    pub id: u64,
    pub kind: TaskKind,
    pub uri: String,
    pub output_path: String,
    pub status: TaskStatus,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub active_workers: usize,
    pub elapsed_ms: u64,
}

struct TaskEntry {
    spec: DownloadSpec,
    kind: TaskKind,
    snapshot: Mutex<TaskSnapshot>,
    cancel: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
}

fn spawn_task_worker(entry: Arc<TaskEntry>) -> Result<(), String> {
    let mut spec = entry.spec.clone();
    // Preserve any resolved output path (e.g. from Content-Disposition) across pause/resume.
    {
        let snap = entry.snapshot.lock();
        if !snap.output_path.is_empty() {
            spec.output_path = snap.output_path.clone();
        }
    }
    let kind = entry.kind;
    let cancel = Arc::clone(&entry.cancel);
    let paused = Arc::clone(&entry.paused);
    let _ = spawn_thread(move || {
        let res = run_download_spec(&spec, kind, &cancel, |p| {
            let mut snap = entry.snapshot.lock();
            snap.downloaded_bytes = p.downloaded_bytes;
            snap.total_bytes = p.total_bytes;
            snap.speed_bps = p.speed_bps;
            snap.active_workers = p.active_segments;
            if let Some(resolved_out) = p.output_path {
                if !resolved_out.is_empty() {
                    snap.output_path = resolved_out;
                }
            }
        });
        let mut snap = entry.snapshot.lock();
        snap.active_workers = 0;
        snap.speed_bps = 0;
        match res {
            Ok(out) => {
                snap.status = TaskStatus::Completed;
                if !out.output_path.is_empty() {
                    snap.output_path = out.output_path;
                }
                snap.downloaded_bytes = out.total_bytes;
                snap.total_bytes = out.total_bytes;
                snap.speed_bps = out.avg_speed_bps;
                snap.elapsed_ms = out.elapsed_ms;
            }
            Err(e) => {
                if paused.load(Ordering::Relaxed) {
                    snap.status = TaskStatus::Paused;
                } else if cancel.load(Ordering::Relaxed) {
                    snap.status = TaskStatus::Canceled;
                    if kind == TaskKind::Http {
                        remove_file(&http_state_path(&snap.output_path));
                    }
                } else {
                    snap.status = TaskStatus::Failed(e);
                }
            }
        }
    })?;
    Ok(())
}

pub struct DownloadManager {
    next_id: AtomicU64,
    last_activity_ms: AtomicU64,
    tasks: Mutex<Vec<Arc<TaskEntry>>>,
}

impl Default for DownloadManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DownloadManager {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            last_activity_ms: AtomicU64::new(monotonic_ms()),
            tasks: Mutex::new(Vec::new()),
        }
    }

    pub fn touch(&self) {
        self.last_activity_ms
            .store(monotonic_ms(), Ordering::Relaxed);
    }

    pub fn start(&self, spec: DownloadSpec) -> Result<u64, String> {
        let kind =
            TaskKind::detect(&spec.uri).ok_or_else(|| String::from("unsupported URI/file"))?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let entry = Arc::new(TaskEntry {
            spec: spec.clone(),
            kind,
            snapshot: Mutex::new(TaskSnapshot {
                id,
                kind,
                uri: spec.uri.clone(),
                output_path: spec.output_path.clone(),
                status: TaskStatus::Running,
                downloaded_bytes: 0,
                total_bytes: 0,
                speed_bps: 0,
                active_workers: 0,
                elapsed_ms: 0,
            }),
            cancel,
            paused,
        });
        self.tasks.lock().push(Arc::clone(&entry));
        self.touch();

        spawn_task_worker(entry)?;
        Ok(id)
    }

    pub fn pause(&self, id: u64) -> bool {
        let guard = self.tasks.lock();
        if let Some(e) = guard.iter().find(|t| t.snapshot.lock().id == id) {
            let is_running = e.snapshot.lock().status == TaskStatus::Running;
            if is_running {
                e.paused.store(true, Ordering::Relaxed);
                e.cancel.store(true, Ordering::Relaxed);
                self.touch();
                return true;
            }
        }
        false
    }

    pub fn resume(&self, id: u64) -> Result<bool, String> {
        let entry = {
            let guard = self.tasks.lock();
            guard.iter().find(|t| t.snapshot.lock().id == id).cloned()
        };
        let Some(e) = entry else {
            return Ok(false);
        };
        {
            let mut snap = e.snapshot.lock();
            if !matches!(snap.status, TaskStatus::Paused | TaskStatus::Failed(_)) {
                return Ok(false);
            }
            e.paused.store(false, Ordering::Relaxed);
            e.cancel.store(false, Ordering::Relaxed);
            snap.status = TaskStatus::Running;
        }
        self.touch();
        spawn_task_worker(e)?;
        Ok(true)
    }

    pub fn cancel(&self, id: u64) -> bool {
        let guard = self.tasks.lock();
        if let Some(e) = guard.iter().find(|t| t.snapshot.lock().id == id) {
            e.paused.store(false, Ordering::Relaxed);
            e.cancel.store(true, Ordering::Relaxed);
            let mut snap = e.snapshot.lock();
            if snap.status == TaskStatus::Paused {
                snap.status = TaskStatus::Canceled;
                if e.kind == TaskKind::Http {
                    remove_file(&http_state_path(&snap.output_path));
                }
            }
            self.touch();
            true
        } else {
            false
        }
    }

    pub fn remove(&self, id: u64, delete_file: bool) -> bool {
        let mut guard = self.tasks.lock();
        let Some(pos) = guard.iter().position(|t| t.snapshot.lock().id == id) else {
            return false;
        };
        let entry = guard.remove(pos);
        entry.paused.store(false, Ordering::Relaxed);
        entry.cancel.store(true, Ordering::Relaxed);
        let actual_out = entry.snapshot.lock().output_path.clone();
        if entry.kind == TaskKind::Http {
            remove_file(&http_state_path(&actual_out));
        }
        if delete_file {
            let p = actual_out.trim_end_matches('/');
            // Never delete a root Download directory; only remove specific output files.
            if !p.is_empty()
                && !p.ends_with("/Download")
                && !p.ends_with("/Downloads")
                && entry.kind == TaskKind::Http
            {
                remove_file(p);
            }
        }
        self.touch();
        true
    }

    pub fn clear_terminal(&self) -> usize {
        let mut guard = self.tasks.lock();
        let before = guard.len();
        guard.retain(|t| {
            matches!(
                t.snapshot.lock().status,
                TaskStatus::Running | TaskStatus::Paused
            )
        });
        let removed = before.saturating_sub(guard.len());
        if removed > 0 {
            self.touch();
        }
        removed
    }

    pub fn get(&self, id: u64) -> Option<TaskSnapshot> {
        let guard = self.tasks.lock();
        guard
            .iter()
            .find(|t| t.snapshot.lock().id == id)
            .map(|t| t.snapshot.lock().clone())
    }

    pub fn list(&self) -> Vec<TaskSnapshot> {
        let guard = self.tasks.lock();
        guard.iter().map(|t| t.snapshot.lock().clone()).collect()
    }

    pub fn active_count(&self) -> usize {
        let guard = self.tasks.lock();
        guard
            .iter()
            .filter(|t| t.snapshot.lock().status == TaskStatus::Running)
            .count()
    }

    pub fn idle_for_ms(&self) -> u64 {
        if self.active_count() > 0 {
            self.touch();
            return 0;
        }
        monotonic_ms().saturating_sub(self.last_activity_ms.load(Ordering::Relaxed))
    }
}

pub fn run_download_spec<F>(
    spec: &DownloadSpec,
    kind: TaskKind,
    cancel: &Arc<AtomicBool>,
    on_progress: F,
) -> Result<DownloadOutcome, String>
where
    F: FnMut(DownloadProgress) + Send,
{
    match kind {
        TaskKind::Http => {
            let mut cfg = HttpRequestConfig::new(spec.uri.clone(), spec.output_path.clone());
            cfg.segments = spec.segments;
            cfg.headers = spec.headers.clone();
            cfg.user_agent = spec.user_agent.clone();
            cfg.verify_tls = spec.verify_tls;
            download_http(&cfg, cancel, on_progress)
        }
        TaskKind::TorrentFile => {
            let raw = RawFile::open_read(&spec.uri)?.read_to_end()?;
            let meta = TorrentMeta::parse(&raw)?;
            let mode = if spec.download_only {
                TransferMode::DownloadOnly
            } else {
                TransferMode::Standard
            };
            download_torrent_with_mode(
                TorrentSource::Meta(meta),
                &spec.output_path,
                spec.max_peers,
                mode,
                cancel,
                on_progress,
            )
        }
        TaskKind::Magnet => {
            let mag = MagnetUri::parse(&spec.uri)?;
            let mode = if spec.download_only {
                TransferMode::DownloadOnly
            } else {
                TransferMode::Standard
            };
            download_torrent_with_mode(
                TorrentSource::Magnet(mag),
                &spec.output_path,
                spec.max_peers,
                mode,
                cancel,
                on_progress,
            )
        }
    }
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

impl TaskSnapshot {
    pub fn to_json(&self) -> String {
        let (st, err) = match &self.status {
            TaskStatus::Running => ("running", String::new()),
            TaskStatus::Paused => ("paused", String::new()),
            TaskStatus::Completed => ("completed", String::new()),
            TaskStatus::Canceled => ("canceled", String::new()),
            TaskStatus::Failed(e) => ("failed", format!(",\"error\":\"{}\"", json_escape(e))),
        };
        format!(
            "{{\"id\":{},\"kind\":\"{}\",\"uri\":\"{}\",\"output\":\"{}\",\"status\":\"{}\",\"downloaded\":{},\"total\":{},\"speed_bps\":{},\"active_workers\":{},\"elapsed_ms\":{}{}}}",
            self.id,
            self.kind.as_str(),
            json_escape(&self.uri),
            json_escape(&self.output_path),
            st,
            self.downloaded_bytes,
            self.total_bytes,
            self.speed_bps,
            self.active_workers,
            self.elapsed_ms,
            err
        )
    }
}
