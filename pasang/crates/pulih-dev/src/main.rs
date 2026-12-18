// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust developer CLI orchestrator for instant Pulih hot-reload.
//!
//! Supports two live-development workflows plus direct host control commands:
//! - `pulih-dev desktop [--tokens pulih.tokens] [--port 8787]`
//! - `pulih-dev device [--tokens pulih.tokens] [--adb adb]`
//! - `pulih-dev status`
//! - `pulih-dev swap <path>`

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

const DEFAULT_SOCK_PATH: &str = "/tmp/pulih-hot.sock";
const DEFAULT_TOKENS_PATH: &str = "pulih.tokens";
const DEFAULT_PORT: u16 = 8787;
const DEFAULT_ADB: &str = "adb";
const ANDROID_TARGET: &str = "aarch64-linux-android";
const BUILD_PROFILE: &str = "dev-fast";

const POLL_INTERVAL: Duration = Duration::from_millis(120);
const DEBOUNCE_WINDOW: Duration = Duration::from_millis(150);
const SOCK_IO_TIMEOUT: Duration = Duration::from_secs(5);
const HOST_READY_TIMEOUT: Duration = Duration::from_secs(6);

const WATCH_SRC_DIRS: &[&str] = &[
    "crates/pulih/src",
    "crates/pulih-gfx/src",
    "crates/pulih-hot/src",
];

const DEVICE_HOST_BIN: &str = "/tmp/pulih-host";
const DEVICE_INITIAL_WORKER: &str = "/tmp/pulih";
const DEVICE_TOKENS_PATH: &str = "/tmp/pulih.tokens";

#[derive(Debug, Clone, PartialEq, Eq)]
struct DesktopConfig {
    tokens: PathBuf,
    port: u16,
    sock: PathBuf,
    root: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeviceConfig {
    tokens: PathBuf,
    adb: String,
    sock: PathBuf,
    root: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    Desktop(DesktopConfig),
    Device(DeviceConfig),
    Status { sock: PathBuf },
    Swap { path: PathBuf, sock: PathBuf },
    ReloadTokens { path: PathBuf, sock: PathBuf },
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    modified: SystemTime,
    len: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct FileSnapshot {
    rs_files: BTreeMap<PathBuf, FileStamp>,
    tokens_stamp: Option<FileStamp>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ChangeSet {
    rs_changed: Vec<PathBuf>,
    tokens_changed: bool,
}

impl ChangeSet {
    fn is_empty(&self) -> bool {
        self.rs_changed.is_empty() && !self.tokens_changed
    }

    fn is_tokens_only(&self) -> bool {
        self.tokens_changed && self.rs_changed.is_empty()
    }

    fn has_rs_changes(&self) -> bool {
        !self.rs_changed.is_empty()
    }

    fn merge(&mut self, other: ChangeSet) {
        self.tokens_changed |= other.tokens_changed;
        for path in other.rs_changed {
            if !self.rs_changed.contains(&path) {
                self.rs_changed.push(path);
            }
        }
    }
}

/// Ensures a spawned background process (local `pulih-host` or `adb shell`) is
/// cleaned up when `pulih-dev` exits.
struct ChildGuard {
    child: Child,
    label: &'static str,
}

impl ChildGuard {
    fn new(child: Child, label: &'static str) -> Self {
        Self { child, label }
    }

    fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, std::io::Error> {
        self.child.try_wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
            eprintln!("[pulih-dev] stopped background {}", self.label);
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}\n");
            print_usage();
            return ExitCode::from(2);
        }
    };

    let result = match cmd {
        CliCommand::Help => {
            print_usage();
            Ok(())
        }
        CliCommand::Desktop(cfg) => run_desktop(&cfg),
        CliCommand::Device(cfg) => run_device(&cfg),
        CliCommand::Status { sock } => run_status(&sock),
        CliCommand::Swap { path, sock } => run_swap(&path, &sock),
        CliCommand::ReloadTokens { path, sock } => run_reload_tokens(&path, &sock),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("[pulih-dev] error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "pulih-dev — Pure-Rust hot-reload watcher & ADB orchestrator for Pulih\n\
         \n\
         USAGE:\n\
           pulih-dev desktop [--tokens <path>] [--port <port>] [--sock <path>] [--root <dir>]\n\
           pulih-dev device  [--tokens <path>] [--adb <bin>]   [--sock <path>] [--root <dir>]\n\
           pulih-dev status  [--sock <path>]\n\
           pulih-dev swap    <worker-path> [--sock <path>]\n\
           pulih-dev reload-tokens <tokens-path> [--sock <path>]\n\
         \n\
         DEFAULTS:\n\
           --tokens {DEFAULT_TOKENS_PATH}\n\
           --port   {DEFAULT_PORT}\n\
           --adb    {DEFAULT_ADB}\n\
           --sock   {DEFAULT_SOCK_PATH}"
    );
}

fn parse_args(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() {
        return Err("missing subcommand (expected: desktop, device, status, swap)".to_string());
    }

    let sub = args[0].as_str();
    let rest = &args[1..];

    match sub {
        "-h" | "--help" | "help" => Ok(CliCommand::Help),
        "desktop" => parse_desktop_args(rest),
        "device" => parse_device_args(rest),
        "status" => parse_status_args(rest),
        "swap" => parse_swap_args(rest),
        "reload-tokens" => parse_reload_tokens_args(rest),
        other => Err(format!(
            "unknown subcommand '{other}' (expected: desktop, device, status, swap)"
        )),
    }
}

fn take_flag_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    if let Some((_, val)) = args[*idx].split_once('=') {
        if val.is_empty() {
            return Err(format!("flag '{flag}' requires a non-empty value"));
        }
        return Ok(val.to_string());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("flag '{flag}' requires a value"))
}

fn parse_desktop_args(args: &[String]) -> Result<CliCommand, String> {
    let mut cfg = DesktopConfig {
        tokens: PathBuf::from(DEFAULT_TOKENS_PATH),
        port: DEFAULT_PORT,
        sock: PathBuf::from(DEFAULT_SOCK_PATH),
        root: None,
    };

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--tokens" || arg.starts_with("--tokens=") {
            cfg.tokens = PathBuf::from(take_flag_value(args, &mut i, "--tokens")?);
        } else if arg == "--port" || arg.starts_with("--port=") {
            let raw = take_flag_value(args, &mut i, "--port")?;
            cfg.port = raw
                .parse::<u16>()
                .map_err(|_| format!("invalid --port value '{raw}'"))?;
        } else if arg == "--sock" || arg.starts_with("--sock=") {
            cfg.sock = PathBuf::from(take_flag_value(args, &mut i, "--sock")?);
        } else if arg == "--root" || arg.starts_with("--root=") {
            cfg.root = Some(PathBuf::from(take_flag_value(args, &mut i, "--root")?));
        } else if arg == "-h" || arg == "--help" {
            return Ok(CliCommand::Help);
        } else {
            return Err(format!("unknown argument for desktop: '{arg}'"));
        }
        i += 1;
    }

    Ok(CliCommand::Desktop(cfg))
}

fn parse_device_args(args: &[String]) -> Result<CliCommand, String> {
    let mut cfg = DeviceConfig {
        tokens: PathBuf::from(DEFAULT_TOKENS_PATH),
        adb: DEFAULT_ADB.to_string(),
        sock: PathBuf::from(DEFAULT_SOCK_PATH),
        root: None,
    };

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--tokens" || arg.starts_with("--tokens=") {
            cfg.tokens = PathBuf::from(take_flag_value(args, &mut i, "--tokens")?);
        } else if arg == "--adb" || arg.starts_with("--adb=") {
            cfg.adb = take_flag_value(args, &mut i, "--adb")?;
        } else if arg == "--sock" || arg.starts_with("--sock=") {
            cfg.sock = PathBuf::from(take_flag_value(args, &mut i, "--sock")?);
        } else if arg == "--root" || arg.starts_with("--root=") {
            cfg.root = Some(PathBuf::from(take_flag_value(args, &mut i, "--root")?));
        } else if arg == "-h" || arg == "--help" {
            return Ok(CliCommand::Help);
        } else {
            return Err(format!("unknown argument for device: '{arg}'"));
        }
        i += 1;
    }

    Ok(CliCommand::Device(cfg))
}

fn parse_status_args(args: &[String]) -> Result<CliCommand, String> {
    let mut sock = PathBuf::from(DEFAULT_SOCK_PATH);
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--sock" || arg.starts_with("--sock=") {
            sock = PathBuf::from(take_flag_value(args, &mut i, "--sock")?);
        } else if arg == "-h" || arg == "--help" {
            return Ok(CliCommand::Help);
        } else {
            return Err(format!("unknown argument for status: '{arg}'"));
        }
        i += 1;
    }
    Ok(CliCommand::Status { sock })
}

fn parse_swap_args(args: &[String]) -> Result<CliCommand, String> {
    let mut path: Option<PathBuf> = None;
    let mut sock = PathBuf::from(DEFAULT_SOCK_PATH);
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--sock" || arg.starts_with("--sock=") {
            sock = PathBuf::from(take_flag_value(args, &mut i, "--sock")?);
        } else if arg == "-h" || arg == "--help" {
            return Ok(CliCommand::Help);
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag for swap: '{arg}'"));
        } else if path.is_none() {
            path = Some(PathBuf::from(arg));
        } else {
            return Err(format!("unexpected extra argument for swap: '{arg}'"));
        }
        i += 1;
    }
    let path = path.ok_or_else(|| "swap requires a worker binary <path>".to_string())?;
    Ok(CliCommand::Swap { path, sock })
}

fn parse_reload_tokens_args(args: &[String]) -> Result<CliCommand, String> {
    let mut path: Option<PathBuf> = None;
    let mut sock = PathBuf::from(DEFAULT_SOCK_PATH);
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--sock" || arg.starts_with("--sock=") {
            sock = PathBuf::from(take_flag_value(args, &mut i, "--sock")?);
        } else if arg == "-h" || arg == "--help" {
            return Ok(CliCommand::Help);
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag for reload-tokens: '{arg}'"));
        } else if path.is_none() {
            path = Some(PathBuf::from(arg));
        } else {
            return Err(format!(
                "unexpected extra argument for reload-tokens: '{arg}'"
            ));
        }
        i += 1;
    }
    let path = path.ok_or_else(|| "reload-tokens requires a tokens <path>".to_string())?;
    Ok(CliCommand::ReloadTokens { path, sock })
}

// ---------------------------------------------------------------------------
// Workspace & path helpers
// ---------------------------------------------------------------------------

fn resolve_project_root(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        return fs::canonicalize(dir)
            .map_err(|e| format!("failed to resolve --root {}: {e}", dir.display()));
    }

    let cwd = env::current_dir().map_err(|e| format!("failed to read cwd: {e}"))?;
    let mut cur = cwd.as_path();
    loop {
        if cur.join("Cargo.toml").is_file() && cur.join("crates").join("pulih").is_dir() {
            return Ok(cur.to_path_buf());
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => return Ok(cwd),
        }
    }
}

fn resolve_path(root: &Path, path: &Path) -> PathBuf {
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    fs::canonicalize(&candidate).unwrap_or(candidate)
}

fn watch_dirs_for_root(root: &Path) -> Vec<PathBuf> {
    WATCH_SRC_DIRS.iter().map(|rel| root.join(rel)).collect()
}

// ---------------------------------------------------------------------------
// Recursive mtime snapshot watcher (zero OS watch-limit issues)
// ---------------------------------------------------------------------------

fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified = meta.modified().ok()?;
    Some(FileStamp {
        modified,
        len: meta.len(),
    })
}

fn scan_rs_dir(dir: &Path, out: &mut BTreeMap<PathBuf, FileStamp>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if file_type.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.starts_with('.') {
                    continue;
                }
            }
            scan_rs_dir(&path, out);
        } else if file_type.is_file() {
            let is_rs = path
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext == "rs")
                .unwrap_or(false);
            if is_rs {
                if let Some(stamp) = read_file_stamp(&path) {
                    out.insert(path, stamp);
                }
            }
        }
    }
}

fn take_snapshot(watch_dirs: &[PathBuf], tokens_path: &Path) -> FileSnapshot {
    let mut rs_files = BTreeMap::new();
    for dir in watch_dirs {
        scan_rs_dir(dir, &mut rs_files);
    }
    let tokens_stamp = read_file_stamp(tokens_path);
    FileSnapshot {
        rs_files,
        tokens_stamp,
    }
}

fn diff_snapshots(prev: &FileSnapshot, next: &FileSnapshot) -> ChangeSet {
    let mut changes = ChangeSet::default();

    for (path, next_stamp) in &next.rs_files {
        match prev.rs_files.get(path) {
            Some(prev_stamp) if prev_stamp == next_stamp => {}
            _ => changes.rs_changed.push(path.clone()),
        }
    }
    for path in prev.rs_files.keys() {
        if !next.rs_files.contains_key(path) {
            changes.rs_changed.push(path.clone());
        }
    }

    if prev.tokens_stamp != next.tokens_stamp {
        changes.tokens_changed = true;
    }

    changes
}

// ---------------------------------------------------------------------------
// Unix domain socket control client
// ---------------------------------------------------------------------------

fn send_sock_command(sock_path: &Path, command: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed to connect to host socket {}: {e}",
            sock_path.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(SOCK_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCK_IO_TIMEOUT));

    let payload = if command.ends_with('\n') {
        command.to_string()
    } else {
        format!("{command}\n")
    };

    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("failed to write command to {}: {e}", sock_path.display()))?;
    stream
        .flush()
        .map_err(|e| format!("failed to flush socket {}: {e}", sock_path.display()))?;

    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    match reader.read_line(&mut response) {
        Ok(_) => Ok(response.trim().to_string()),
        Err(e) => Err(format!(
            "failed to read response from {}: {e}",
            sock_path.display()
        )),
    }
}

fn wait_for_socket(sock_path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if UnixStream::connect(sock_path).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

// ---------------------------------------------------------------------------
// Direct control subcommands
// ---------------------------------------------------------------------------

fn run_status(sock: &Path) -> Result<(), String> {
    let start = Instant::now();
    let resp = send_sock_command(sock, "STATUS")?;
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    println!("{resp} ({ms:.1} ms)");
    Ok(())
}

fn run_swap(path: &Path, sock: &Path) -> Result<(), String> {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let start = Instant::now();
    let resp = send_sock_command(sock, &format!("SWAP {}", abs.display()))?;
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    println!("{resp} ({ms:.1} ms)");
    Ok(())
}

fn run_reload_tokens(path: &Path, sock: &Path) -> Result<(), String> {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let start = Instant::now();
    let resp = send_sock_command(sock, &format!("RELOAD_TOKENS {}", abs.display()))?;
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    println!("{resp} ({ms:.1} ms)");
    Ok(())
}

// ---------------------------------------------------------------------------
// Cargo & ADB command runners
// ---------------------------------------------------------------------------

fn run_cargo_build(root: &Path, packages: &[&str], target: Option<&str>) -> Result<Duration, String> {
    let start = Instant::now();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .arg("build")
        .arg("--profile")
        .arg(BUILD_PROFILE);

    if let Some(triple) = target {
        cmd.arg("--target").arg(triple);
    }
    for pkg in packages {
        cmd.arg("-p").arg(pkg);
    }

    let status = cmd
        .status()
        .map_err(|e| format!("failed to execute cargo build: {e}"))?;
    if !status.success() {
        return Err(format!("cargo build exited with status {status}"));
    }
    Ok(start.elapsed())
}

fn run_adb_checked(adb: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(adb)
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute '{adb} {}': {e}", args.join(" ")))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "'{adb} {}' failed ({}): {detail}",
            args.join(" "),
            output.status
        ));
    }
    Ok(stdout)
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Builds a device-side shell command that prefers `/tmp/pulih-host --send`
/// (zero dependency on `nc`) and falls back to `nc -U <sock>`.
fn build_device_send_shell_cmd(sock_path: &str, hot_cmd: &str) -> String {
    let q_cmd = shell_single_quote(hot_cmd);
    let q_sock = shell_single_quote(sock_path);
    format!(
        "{DEVICE_HOST_BIN} --send {q_cmd} 2>/dev/null || printf '%s\\n' {q_cmd} | nc -U {q_sock}"
    )
}

fn send_device_hot_command(adb: &str, sock_path: &Path, hot_cmd: &str) -> Result<String, String> {
    let sock_str = sock_path.to_string_lossy();
    let shell_cmd = build_device_send_shell_cmd(&sock_str, hot_cmd);
    run_adb_checked(adb, &["shell", &shell_cmd])
}

// ---------------------------------------------------------------------------
// Desktop hot-reload orchestrator
// ---------------------------------------------------------------------------

fn run_desktop(cfg: &DesktopConfig) -> Result<(), String> {
    let root = resolve_project_root(cfg.root.as_deref())?;
    let tokens_path = resolve_path(&root, &cfg.tokens);
    let watch_dirs = watch_dirs_for_root(&root);

    println!(
        "[pulih-dev] desktop mode | root={} | tokens={} | port={}",
        root.display(),
        tokens_path.display(),
        cfg.port
    );

    // 1. Initial build of pulih-host and pulih.
    println!("[pulih-dev] building pulih-host and pulih (--profile {BUILD_PROFILE})...");
    let build_dur = run_cargo_build(&root, &["pulih-host", "pulih"], None)?;
    println!(
        "[pulih-dev] initial build ready in {:.0} ms",
        build_dur.as_secs_f64() * 1000.0
    );

    let host_bin = root.join("target").join(BUILD_PROFILE).join("pulih-host");
    let worker_bin = root.join("target").join(BUILD_PROFILE).join("pulih");

    // 2. Spawn pulih-host in background.
    println!(
        "[pulih-dev] spawning {} --worker {} --tokens {}",
        host_bin.display(),
        worker_bin.display(),
        tokens_path.display()
    );
    let child = Command::new(&host_bin)
        .current_dir(&root)
        .arg("--worker")
        .arg(&worker_bin)
        .arg("--tokens")
        .arg(&tokens_path)
        .env("PULIH_PORT", cfg.port.to_string())
        .env("PULIH_PREVIEW_PORT", cfg.port.to_string())
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", host_bin.display()))?;
    let mut host_guard = ChildGuard::new(child, "pulih-host");

    if wait_for_socket(&cfg.sock, HOST_READY_TIMEOUT) {
        println!(
            "[pulih-dev] host control socket ready at {}",
            cfg.sock.display()
        );
    } else {
        eprintln!(
            "[pulih-dev] warning: socket {} not yet accepting connections; watcher will continue",
            cfg.sock.display()
        );
    }

    // 3. Watch loop (120ms poll + 150ms debounce).
    let mut snapshot = take_snapshot(&watch_dirs, &tokens_path);
    println!(
        "[pulih-dev] watching {} .rs files + {} (poll={}ms, debounce={}ms)",
        snapshot.rs_files.len(),
        tokens_path.display(),
        POLL_INTERVAL.as_millis(),
        DEBOUNCE_WINDOW.as_millis()
    );

    let mut pending = ChangeSet::default();
    let mut last_change_at: Option<Instant> = None;
    let mut seq: u64 = 0;

    loop {
        thread::sleep(POLL_INTERVAL);

        if let Ok(Some(status)) = host_guard.try_wait() {
            return Err(format!("pulih-host exited unexpectedly with {status}"));
        }

        let next = take_snapshot(&watch_dirs, &tokens_path);
        let delta = diff_snapshots(&snapshot, &next);
        if !delta.is_empty() {
            pending.merge(delta);
            last_change_at = Some(Instant::now());
            snapshot = next;
            continue;
        }

        let ready = last_change_at
            .map(|t| t.elapsed() >= DEBOUNCE_WINDOW)
            .unwrap_or(false);
        if !ready || pending.is_empty() {
            continue;
        }

        let batch = std::mem::take(&mut pending);
        last_change_at = None;

        // 4. Tokens-only fast path: zero rebuild, instant RELOAD_TOKENS.
        if batch.is_tokens_only() {
            let start = Instant::now();
            let abs_tokens = resolve_path(&root, &tokens_path);
            let cmd = format!("RELOAD_TOKENS {}", abs_tokens.display());
            match send_sock_command(&cfg.sock, &cmd) {
                Ok(resp) => {
                    let ms = start.elapsed().as_secs_f64() * 1000.0;
                    println!("[pulih-dev] tokens reloaded in {ms:.2} ms -> {resp}");
                }
                Err(err) => {
                    eprintln!("[pulih-dev] RELOAD_TOKENS failed: {err}");
                }
            }
            continue;
        }

        // 5. Rust source change: incremental build -> versioned copy -> SWAP.
        if batch.has_rs_changes() {
            seq += 1;
            println!(
                "[pulih-dev] {} .rs file(s) changed -> incremental build (#{seq})...",
                batch.rs_changed.len()
            );
            match run_cargo_build(&root, &["pulih"], None) {
                Ok(build_time) => {
                    let staged = PathBuf::from(format!("/tmp/pulih-worker-{seq}"));
                    if let Err(e) = fs::copy(&worker_bin, &staged) {
                        eprintln!(
                            "[pulih-dev] failed to stage worker binary to {}: {e}",
                            staged.display()
                        );
                        continue;
                    }
                    // Best-effort cleanup of older staged workers (keep seq-1 alive during handoff).
                    if seq > 2 {
                        let _ = fs::remove_file(format!("/tmp/pulih-worker-{}", seq - 2));
                    }

                    let swap_start = Instant::now();
                    let cmd = format!("SWAP {}", staged.display());
                    match send_sock_command(&cfg.sock, &cmd) {
                        Ok(resp) => {
                            let build_ms = build_time.as_secs_f64() * 1000.0;
                            let swap_ms = swap_start.elapsed().as_secs_f64() * 1000.0;
                            println!(
                                "[pulih-dev] build {build_ms:.0} ms | swap {swap_ms:.2} ms -> {resp}"
                            );
                        }
                        Err(err) => {
                            eprintln!("[pulih-dev] SWAP failed: {err}");
                        }
                    }

                    if batch.tokens_changed {
                        let t_start = Instant::now();
                        let abs_tokens = resolve_path(&root, &tokens_path);
                        let t_cmd = format!("RELOAD_TOKENS {}", abs_tokens.display());
                        match send_sock_command(&cfg.sock, &t_cmd) {
                            Ok(resp) => {
                                let ms = t_start.elapsed().as_secs_f64() * 1000.0;
                                println!("[pulih-dev] tokens reloaded in {ms:.2} ms -> {resp}");
                            }
                            Err(err) => eprintln!("[pulih-dev] RELOAD_TOKENS failed: {err}"),
                        }
                    }
                }
                Err(err) => {
                    eprintln!("[pulih-dev] incremental build failed: {err} (watching for next edit)");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Device (ADB) hot-reload orchestrator
// ---------------------------------------------------------------------------

fn run_device(cfg: &DeviceConfig) -> Result<(), String> {
    let root = resolve_project_root(cfg.root.as_deref())?;
    let tokens_path = resolve_path(&root, &cfg.tokens);
    let watch_dirs = watch_dirs_for_root(&root);

    println!(
        "[pulih-dev] device mode | root={} | tokens={} | adb={}",
        root.display(),
        tokens_path.display(),
        cfg.adb
    );

    // 1. Stop stock recovery once (ignore error if already stopped).
    println!("[pulih-dev] running `{} shell stop recovery`...", cfg.adb);
    let _ = Command::new(&cfg.adb)
        .args(["shell", "stop", "recovery"])
        .status();

    // 2. Cross-compile pulih-host and pulih for aarch64-linux-android.
    println!(
        "[pulih-dev] cross-compiling pulih-host and pulih (--profile {BUILD_PROFILE} --target {ANDROID_TARGET})..."
    );
    let build_dur = run_cargo_build(&root, &["pulih-host", "pulih"], Some(ANDROID_TARGET))?;
    println!(
        "[pulih-dev] initial cross-compile ready in {:.0} ms",
        build_dur.as_secs_f64() * 1000.0
    );

    let target_dir = root.join("target").join(ANDROID_TARGET).join(BUILD_PROFILE);
    let host_bin = target_dir.join("pulih-host");
    let worker_bin = target_dir.join("pulih");

    let host_bin_str = host_bin.to_string_lossy().to_string();
    let worker_bin_str = worker_bin.to_string_lossy().to_string();

    println!("[pulih-dev] pushing pulih-host and initial pulih to device /tmp/...");
    run_adb_checked(&cfg.adb, &["push", &host_bin_str, DEVICE_HOST_BIN])?;
    run_adb_checked(&cfg.adb, &["push", &worker_bin_str, DEVICE_INITIAL_WORKER])?;
    if tokens_path.is_file() {
        let tokens_str = tokens_path.to_string_lossy().to_string();
        run_adb_checked(&cfg.adb, &["push", &tokens_str, DEVICE_TOKENS_PATH])?;
    }
    run_adb_checked(
        &cfg.adb,
        &[
            "shell",
            &format!("chmod +x {DEVICE_HOST_BIN} {DEVICE_INITIAL_WORKER}"),
        ],
    )?;

    let launch_cmd = format!(
        "{DEVICE_HOST_BIN} --worker {DEVICE_INITIAL_WORKER} --tokens {DEVICE_TOKENS_PATH}"
    );
    println!("[pulih-dev] launching on device: {launch_cmd}");
    let child = Command::new(&cfg.adb)
        .args(["shell", &launch_cmd])
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to launch pulih-host via adb shell: {e}"))?;
    let mut adb_guard = ChildGuard::new(child, "adb pulih-host");

    // 3. Watch loop (120ms poll + 150ms debounce).
    let mut snapshot = take_snapshot(&watch_dirs, &tokens_path);
    println!(
        "[pulih-dev] watching {} .rs files + {} for device hot-reload (poll={}ms, debounce={}ms)",
        snapshot.rs_files.len(),
        tokens_path.display(),
        POLL_INTERVAL.as_millis(),
        DEBOUNCE_WINDOW.as_millis()
    );

    let mut pending = ChangeSet::default();
    let mut last_change_at: Option<Instant> = None;
    let mut seq: u64 = 0;

    loop {
        thread::sleep(POLL_INTERVAL);

        if let Ok(Some(status)) = adb_guard.try_wait() {
            return Err(format!("device pulih-host exited unexpectedly with {status}"));
        }

        let next = take_snapshot(&watch_dirs, &tokens_path);
        let delta = diff_snapshots(&snapshot, &next);
        if !delta.is_empty() {
            pending.merge(delta);
            last_change_at = Some(Instant::now());
            snapshot = next;
            continue;
        }

        let ready = last_change_at
            .map(|t| t.elapsed() >= DEBOUNCE_WINDOW)
            .unwrap_or(false);
        if !ready || pending.is_empty() {
            continue;
        }

        let batch = std::mem::take(&mut pending);
        last_change_at = None;

        // 4. Tokens-only change: push tokens and send RELOAD_TOKENS.
        if batch.is_tokens_only() {
            let start = Instant::now();
            let tokens_str = tokens_path.to_string_lossy().to_string();
            match run_adb_checked(&cfg.adb, &["push", &tokens_str, DEVICE_TOKENS_PATH])
                .and_then(|_| {
                    send_device_hot_command(
                        &cfg.adb,
                        &cfg.sock,
                        &format!("RELOAD_TOKENS {DEVICE_TOKENS_PATH}"),
                    )
                }) {
                Ok(resp) => {
                    let ms = start.elapsed().as_secs_f64() * 1000.0;
                    println!("[pulih-dev] device tokens reloaded in {ms:.1} ms -> {resp}");
                }
                Err(err) => {
                    eprintln!("[pulih-dev] device RELOAD_TOKENS failed: {err}");
                }
            }
            continue;
        }

        // 5. Rust source change: cross-compile -> push versioned worker -> SWAP.
        if batch.has_rs_changes() {
            seq += 1;
            println!(
                "[pulih-dev] {} .rs file(s) changed -> incremental cross-compile (#{seq})...",
                batch.rs_changed.len()
            );
            match run_cargo_build(&root, &["pulih"], Some(ANDROID_TARGET)) {
                Ok(build_time) => {
                    let remote_worker = format!("/tmp/pulih-worker-{seq}");
                    let push_start = Instant::now();
                    if let Err(err) = run_adb_checked(
                        &cfg.adb,
                        &["push", &worker_bin_str, &remote_worker],
                    )
                    .and_then(|_| {
                        run_adb_checked(
                            &cfg.adb,
                            &["shell", &format!("chmod +x {remote_worker}")],
                        )
                    }) {
                        eprintln!("[pulih-dev] adb push failed: {err}");
                        continue;
                    }
                    let push_ms = push_start.elapsed().as_secs_f64() * 1000.0;

                    let swap_start = Instant::now();
                    let swap_cmd = format!("SWAP {remote_worker}");
                    match send_device_hot_command(&cfg.adb, &cfg.sock, &swap_cmd) {
                        Ok(resp) => {
                            let build_ms = build_time.as_secs_f64() * 1000.0;
                            let swap_ms = swap_start.elapsed().as_secs_f64() * 1000.0;
                            println!(
                                "[pulih-dev] device build {build_ms:.0} ms | push {push_ms:.0} ms | swap {swap_ms:.1} ms -> {resp}"
                            );
                        }
                        Err(err) => {
                            eprintln!("[pulih-dev] device SWAP failed: {err}");
                        }
                    }

                    if seq > 2 {
                        let old = format!("rm -f /tmp/pulih-worker-{}", seq - 2);
                        let _ = Command::new(&cfg.adb).args(["shell", &old]).status();
                    }

                    if batch.tokens_changed && tokens_path.is_file() {
                        let t_start = Instant::now();
                        let tokens_str = tokens_path.to_string_lossy().to_string();
                        match run_adb_checked(&cfg.adb, &["push", &tokens_str, DEVICE_TOKENS_PATH])
                            .and_then(|_| {
                                send_device_hot_command(
                                    &cfg.adb,
                                    &cfg.sock,
                                    &format!("RELOAD_TOKENS {DEVICE_TOKENS_PATH}"),
                                )
                            }) {
                            Ok(resp) => {
                                let ms = t_start.elapsed().as_secs_f64() * 1000.0;
                                println!(
                                    "[pulih-dev] device tokens reloaded in {ms:.1} ms -> {resp}"
                                );
                            }
                            Err(err) => eprintln!("[pulih-dev] device RELOAD_TOKENS failed: {err}"),
                        }
                    }
                }
                Err(err) => {
                    eprintln!(
                        "[pulih-dev] incremental cross-compile failed: {err} (watching for next edit)"
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = env::temp_dir().join(format!("pulih-dev-test-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn cli_parses_desktop_defaults_and_overrides() {
        let def = parse_args(&s(&["desktop"])).expect("desktop defaults");
        assert_eq!(
            def,
            CliCommand::Desktop(DesktopConfig {
                tokens: PathBuf::from("pulih.tokens"),
                port: 8787,
                sock: PathBuf::from("/tmp/pulih-hot.sock"),
                root: None,
            })
        );

        let custom = parse_args(&s(&[
            "desktop",
            "--tokens",
            "theme/custom.tokens",
            "--port=9191",
            "--sock",
            "/tmp/alt.sock",
        ]))
        .expect("desktop custom");
        assert_eq!(
            custom,
            CliCommand::Desktop(DesktopConfig {
                tokens: PathBuf::from("theme/custom.tokens"),
                port: 9191,
                sock: PathBuf::from("/tmp/alt.sock"),
                root: None,
            })
        );
    }

    #[test]
    fn cli_parses_device_defaults_and_overrides() {
        let def = parse_args(&s(&["device"])).expect("device defaults");
        assert_eq!(
            def,
            CliCommand::Device(DeviceConfig {
                tokens: PathBuf::from("pulih.tokens"),
                adb: "adb".to_string(),
                sock: PathBuf::from("/tmp/pulih-hot.sock"),
                root: None,
            })
        );

        let custom = parse_args(&s(&[
            "device",
            "--tokens=dev.tokens",
            "--adb",
            "/opt/sdk/adb",
        ]))
        .expect("device custom");
        assert_eq!(
            custom,
            CliCommand::Device(DeviceConfig {
                tokens: PathBuf::from("dev.tokens"),
                adb: "/opt/sdk/adb".to_string(),
                sock: PathBuf::from("/tmp/pulih-hot.sock"),
                root: None,
            })
        );
    }

    #[test]
    fn cli_parses_status_and_swap_and_rejects_bad_input() {
        assert_eq!(
            parse_args(&s(&["status"])).expect("status"),
            CliCommand::Status {
                sock: PathBuf::from("/tmp/pulih-hot.sock"),
            }
        );

        assert_eq!(
            parse_args(&s(&["swap", "/tmp/pulih-worker-4"])).expect("swap"),
            CliCommand::Swap {
                path: PathBuf::from("/tmp/pulih-worker-4"),
                sock: PathBuf::from("/tmp/pulih-hot.sock"),
            }
        );

        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["unknown"])).is_err());
        assert!(parse_args(&s(&["desktop", "--port", "not-a-port"])).is_err());
        assert!(parse_args(&s(&["swap"])).is_err());
    }

    #[test]
    fn recursive_watcher_detects_nested_rs_and_tokens_changes() {
        let root = make_temp_dir("watch");
        let src_dir = root.join("crates/pulih/src");
        let nested_dir = src_dir.join("ui/widgets");
        fs::create_dir_all(&nested_dir).expect("create nested dirs");

        let main_rs = src_dir.join("main.rs");
        let ignored_txt = src_dir.join("notes.txt");
        let tokens = root.join("pulih.tokens");

        fs::write(&main_rs, "fn main() {}\n").expect("write main.rs");
        fs::write(&ignored_txt, "ignore me\n").expect("write notes.txt");
        fs::write(&tokens, "accent=#FF00AA\n").expect("write tokens");

        let watch_dirs = vec![src_dir.clone()];
        let snap0 = take_snapshot(&watch_dirs, &tokens);
        assert_eq!(snap0.rs_files.len(), 1);
        assert!(snap0.rs_files.contains_key(&main_rs));
        assert!(snap0.tokens_stamp.is_some());

        // 1. Tokens-only edit.
        fs::write(&tokens, "accent=#00FFAA\nsurface=#101014\n").expect("update tokens");
        let snap1 = take_snapshot(&watch_dirs, &tokens);
        let diff1 = diff_snapshots(&snap0, &snap1);
        assert!(diff1.is_tokens_only());
        assert!(!diff1.has_rs_changes());

        // 2. Non-.rs file change should be ignored.
        fs::write(&ignored_txt, "updated notes with more bytes\n").expect("update notes.txt");
        let snap2 = take_snapshot(&watch_dirs, &tokens);
        let diff2 = diff_snapshots(&snap1, &snap2);
        assert!(diff2.is_empty());

        // 3. New nested .rs file added.
        let nested_rs = nested_dir.join("button.rs");
        fs::write(&nested_rs, "pub struct Button;\n").expect("write nested button.rs");
        let snap3 = take_snapshot(&watch_dirs, &tokens);
        let diff3 = diff_snapshots(&snap2, &snap3);
        assert!(diff3.has_rs_changes());
        assert!(!diff3.is_tokens_only());
        assert_eq!(diff3.rs_changed, vec![nested_rs.clone()]);

        // 4. Existing .rs file modified + file deleted.
        fs::write(&main_rs, "fn main() { println!(\"hi\"); }\n").expect("modify main.rs");
        fs::remove_file(&nested_rs).expect("delete nested button.rs");
        let snap4 = take_snapshot(&watch_dirs, &tokens);
        let diff4 = diff_snapshots(&snap3, &snap4);
        assert!(diff4.has_rs_changes());
        assert!(diff4.rs_changed.contains(&main_rs));
        assert!(diff4.rs_changed.contains(&nested_rs));

        // 5. Merge deduplicates paths across debounce ticks.
        let mut merged = ChangeSet::default();
        merged.merge(diff1);
        merged.merge(diff4);
        assert!(merged.tokens_changed);
        assert!(merged.has_rs_changes());
        assert!(!merged.is_tokens_only());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn device_send_shell_cmd_includes_host_send_and_nc_fallback() {
        let cmd = build_device_send_shell_cmd("/tmp/pulih-hot.sock", "SWAP /tmp/pulih-worker-3");
        assert!(cmd.contains("/tmp/pulih-host --send 'SWAP /tmp/pulih-worker-3'"));
        assert!(cmd.contains("nc -U '/tmp/pulih-hot.sock'"));
    }
}
