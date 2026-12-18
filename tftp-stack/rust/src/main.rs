// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Full-Rust OSS replacement for proprietary vendor/bin/tftp_server.
// Single-epoll multi-session TFTP server over AF_QIPCRTR (service 4096)
// supporting RFC 1350/2347/2348/2349/7440 and QCOM RFS extensions with
// strict canonical path containment and privilege dropping.

use std::ffi::c_int;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};

use yasvara_qrtr::log::Logger;
use yasvara_qrtr::qrtr::{QrtrSocket, SockAddrQrtr, QRTR_PORT_CTRL};
use yasvara_qrtr::sys::{
    self, EpollEvent, OwnedFd, EAGAIN, EINTR, EPOLLIN, EPOLL_CLOEXEC, EPOLL_CTL_ADD,
    EPOLL_CTL_DEL, EWOULDBLOCK,
};

static LOG: Logger = Logger::new("tftp_server");

const QRTR_SERVICE_ID: u32 = 4096;
const MAX_SESSIONS: usize = 32;
const HEADER_SIZE: usize = 4;
const DEFAULT_BLKSIZE: usize = 512;
const MIN_BLKSIZE: usize = 8;
const MAX_BLKSIZE: usize = 65464;
const MAX_PACKET_SIZE: usize = HEADER_SIZE + MAX_BLKSIZE;
const DEFAULT_WSIZE: u16 = 1;
const MAX_WSIZE: u16 = 64;
const DEFAULT_TIMEOUT_MS: u64 = 1000;
const MAX_RETRIES: u32 = 10;
const REANNOUNCE_INTERVAL_MS: u64 = 1000;

const TFTP_UID: u32 = 2903;
const TFTP_GID: u32 = 2903;
const TFTP_SUPP_GROUPS: [u32; 3] = [2903, 2904, 1000];

const EPOLL_KIND_SIGNAL: u64 = 1u64 << 56;
const EPOLL_KIND_LISTENER: u64 = 2u64 << 56;
const EPOLL_KIND_SESSION: u64 = 3u64 << 56;
const EPOLL_KIND_MASK: u64 = 0xFFu64 << 56;
const EPOLL_INDEX_MASK: u64 = !EPOLL_KIND_MASK;

extern "C" {
    fn umask(mask: u32) -> u32;
    fn setgroups(size: usize, list: *const u32) -> c_int;
    fn setgid(gid: u32) -> c_int;
    fn setuid(uid: u32) -> c_int;
    fn fdatasync(fd: c_int) -> c_int;
}

#[derive(Clone, Copy)]
struct InstanceRoot {
    instance_id: u32,
    root_path: &'static str,
}

const INSTANCE_ROOTS: [InstanceRoot; 13] = [
    InstanceRoot { instance_id: 1, root_path: "/vendor/rfs/msm/mpss" },
    InstanceRoot { instance_id: 2, root_path: "/vendor/rfs/msm/adsp" },
    InstanceRoot { instance_id: 3, root_path: "/vendor/rfs/mdm/mpss" },
    InstanceRoot { instance_id: 4, root_path: "/vendor/rfs/mdm/adsp" },
    InstanceRoot { instance_id: 5, root_path: "/vendor/rfs/mdm/tn" },
    InstanceRoot { instance_id: 6, root_path: "/vendor/rfs/apq/gnss" },
    InstanceRoot { instance_id: 7, root_path: "/vendor/rfs/msm/slpi" },
    InstanceRoot { instance_id: 8, root_path: "/vendor/rfs/mdm/slpi" },
    InstanceRoot { instance_id: 9, root_path: "/vendor/rfs/msm/cdsp" },
    InstanceRoot { instance_id: 10, root_path: "/vendor/rfs/mdm/cdsp" },
    InstanceRoot { instance_id: 15, root_path: "/vendor/rfs/msm/ois" },
    InstanceRoot { instance_id: 16, root_path: "/vendor/rfs/mdm/ois" },
    InstanceRoot { instance_id: 0, root_path: "/data/vendor/tftp" },
];

const ALLOWED_RO_ROOTS: [&str; 3] = [
    "/vendor/firmware_mnt",
    "/vendor/modem_firmware",
    "/vendor/firmware",
];

const ALLOWED_RW_ROOTS: [&str; 5] = [
    "/mnt/vendor/persist/rfs",
    "/mnt/vendor/persist/hlos_rfs",
    "/data/vendor/tftp",
    "/data/vendor/tombstones/rfs",
    "/vendor/rfs",
];

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opcode {
    Rrq = 1,
    Wrq = 2,
    Data = 3,
    Ack = 4,
    Error = 5,
    Oack = 6,
}

impl Opcode {
    fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Rrq),
            2 => Some(Self::Wrq),
            3 => Some(Self::Data),
            4 => Some(Self::Ack),
            5 => Some(Self::Error),
            6 => Some(Self::Oack),
            _ => None,
        }
    }
}

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ErrorCode {
    Undefined = 0,
    FileNotFound = 1,
    AccessViolation = 2,
    DiskFull = 3,
    IllegalOp = 4,
    UnknownTid = 5,
    BadOption = 8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TransferOptions {
    blksize: usize,
    has_blksize: bool,
    wsize: u16,
    has_wsize: bool,
    timeout_ms: u64,
    has_timeout_s: bool,
    timeout_s: u64,
    has_timeout_ms: bool,
    has_tsize: bool,
    tsize: u64,
    has_rsize: bool,
    rsize: u64,
    has_seek: bool,
    seek: u64,
    has_append: bool,
    has_unlink: bool,
    any_option: bool,
}

impl Default for TransferOptions {
    fn default() -> Self {
        Self {
            blksize: DEFAULT_BLKSIZE,
            has_blksize: false,
            wsize: DEFAULT_WSIZE,
            has_wsize: false,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            has_timeout_s: false,
            timeout_s: 1,
            has_timeout_ms: false,
            has_tsize: false,
            tsize: 0,
            has_rsize: false,
            rsize: 0,
            has_seek: false,
            seek: 0,
            has_append: false,
            has_unlink: false,
            any_option: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRequest {
    opcode: Opcode,
    filename: String,
    opts: TransferOptions,
}

#[inline]
fn load_be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

#[inline]
fn store_be16(b: &mut [u8], v: u16) {
    b[0..2].copy_from_slice(&v.to_be_bytes());
}

fn parse_request_packet(pkt: &[u8]) -> Result<ParsedRequest, ErrorCode> {
    if pkt.len() < 4 {
        return Err(ErrorCode::IllegalOp);
    }
    let Some(opcode) = Opcode::from_u16(load_be16(pkt)) else {
        return Err(ErrorCode::IllegalOp);
    };
    if opcode != Opcode::Rrq && opcode != Opcode::Wrq {
        return Err(ErrorCode::IllegalOp);
    }

    let fields: Vec<&[u8]> = pkt[2..].split(|&b| b == 0).collect();
    if fields.len() < 3 || fields[0].is_empty() || fields[1].is_empty() {
        return Err(ErrorCode::IllegalOp);
    }
    let filename = std::str::from_utf8(fields[0])
        .map_err(|_| ErrorCode::IllegalOp)?
        .to_owned();
    let mode = std::str::from_utf8(fields[1]).map_err(|_| ErrorCode::IllegalOp)?;
    if !mode.eq_ignore_ascii_case("octet") && !mode.eq_ignore_ascii_case("netascii") {
        return Err(ErrorCode::IllegalOp);
    }

    let mut opts = TransferOptions::default();
    let mut i = 2usize;
    while i + 1 < fields.len() {
        if fields[i].is_empty() {
            break;
        }
        let key = std::str::from_utf8(fields[i]).map_err(|_| ErrorCode::BadOption)?;
        let val = std::str::from_utf8(fields[i + 1]).map_err(|_| ErrorCode::BadOption)?;
        i += 2;

        if key.eq_ignore_ascii_case("blksize") {
            let v: usize = val.parse().map_err(|_| ErrorCode::BadOption)?;
            if !(MIN_BLKSIZE..=MAX_BLKSIZE).contains(&v) {
                return Err(ErrorCode::BadOption);
            }
            opts.blksize = v;
            opts.has_blksize = true;
            opts.any_option = true;
        } else if key.eq_ignore_ascii_case("tsize") {
            let v: u64 = val.parse().map_err(|_| ErrorCode::BadOption)?;
            opts.tsize = v;
            opts.has_tsize = true;
            opts.any_option = true;
        } else if key.eq_ignore_ascii_case("rsize") {
            let v: u64 = val.parse().map_err(|_| ErrorCode::BadOption)?;
            opts.rsize = v;
            opts.has_rsize = true;
            opts.any_option = true;
        } else if key.eq_ignore_ascii_case("wsize") || key.eq_ignore_ascii_case("windowsize") {
            let v: u16 = val.parse().map_err(|_| ErrorCode::BadOption)?;
            if !(1..=MAX_WSIZE).contains(&v) {
                return Err(ErrorCode::BadOption);
            }
            opts.wsize = v;
            opts.has_wsize = true;
            opts.any_option = true;
        } else if key.eq_ignore_ascii_case("timeout") {
            let v: u64 = val.parse().map_err(|_| ErrorCode::BadOption)?;
            if !(1..=255).contains(&v) {
                return Err(ErrorCode::BadOption);
            }
            opts.timeout_s = v;
            opts.timeout_ms = v * 1000;
            opts.has_timeout_s = true;
            opts.any_option = true;
        } else if key.eq_ignore_ascii_case("timeoutms") {
            let v: u64 = val.parse().map_err(|_| ErrorCode::BadOption)?;
            if !(10..=60000).contains(&v) {
                return Err(ErrorCode::BadOption);
            }
            opts.timeout_ms = v;
            opts.has_timeout_ms = true;
            opts.any_option = true;
        } else if key.eq_ignore_ascii_case("seek") {
            let v: u64 = val.parse().map_err(|_| ErrorCode::BadOption)?;
            opts.seek = v;
            opts.has_seek = true;
            opts.any_option = true;
        } else if key.eq_ignore_ascii_case("append") {
            opts.has_append = true;
            opts.any_option = true;
        } else if key.eq_ignore_ascii_case("unlink") {
            opts.has_unlink = true;
            opts.any_option = true;
        }
    }

    Ok(ParsedRequest {
        opcode,
        filename,
        opts,
    })
}

fn build_error_packet(code: ErrorCode, msg: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + msg.len());
    out.extend_from_slice(&(Opcode::Error as u16).to_be_bytes());
    out.extend_from_slice(&(code as u16).to_be_bytes());
    out.extend_from_slice(msg.as_bytes());
    out.push(0);
    out
}

fn build_oack_packet(opts: &TransferOptions) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&(Opcode::Oack as u16).to_be_bytes());
    let mut push_kv = |k: &str, v: String| {
        out.extend_from_slice(k.as_bytes());
        out.push(0);
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    };
    if opts.has_blksize {
        push_kv("blksize", opts.blksize.to_string());
    }
    if opts.has_tsize {
        push_kv("tsize", opts.tsize.to_string());
    }
    if opts.has_rsize {
        push_kv("rsize", opts.rsize.to_string());
    }
    if opts.has_wsize {
        push_kv("wsize", opts.wsize.to_string());
    }
    if opts.has_timeout_ms {
        push_kv("timeoutms", opts.timeout_ms.to_string());
    } else if opts.has_timeout_s {
        push_kv("timeout", opts.timeout_s.to_string());
    }
    if opts.has_seek {
        push_kv("seek", opts.seek.to_string());
    }
    if opts.has_append {
        push_kv("append", "1".to_owned());
    }
    if opts.has_unlink {
        push_kv("unlink", "1".to_owned());
    }
    out
}

fn is_under_root(path: &Path, root: &str) -> bool {
    let root_p = Path::new(root);
    path == root_p || path.starts_with(root_p)
}

fn is_canonical_allowed(path: &Path, is_write: bool, extra_root: Option<&Path>) -> bool {
    if let Some(er) = extra_root {
        if path == er || path.starts_with(er) {
            return true;
        }
    }
    if ALLOWED_RW_ROOTS.iter().any(|r| is_under_root(path, r)) {
        return true;
    }
    if !is_write && ALLOWED_RO_ROOTS.iter().any(|r| is_under_root(path, r)) {
        return true;
    }
    false
}

/// Strictly validates a modem-supplied TFTP relative filename against traversal,
/// control characters, `readonly/` writes, and canonical root escape via symlinks.
fn resolve_and_validate_path(
    root: &str,
    rel_name: &str,
    is_write: bool,
    extra_allowed_root: Option<&Path>,
) -> Result<PathBuf, ErrorCode> {
    if rel_name.is_empty() || rel_name.len() > 512 {
        return Err(ErrorCode::AccessViolation);
    }
    if rel_name.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(ErrorCode::AccessViolation);
    }
    let trimmed = rel_name.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(ErrorCode::AccessViolation);
    }
    if is_write && (trimmed == "readonly" || trimmed.starts_with("readonly/")) {
        return Err(ErrorCode::AccessViolation);
    }

    let mut clean_rel = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(c) => clean_rel.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ErrorCode::AccessViolation);
            }
        }
    }
    if clean_rel.as_os_str().is_empty() {
        return Err(ErrorCode::AccessViolation);
    }

    let joined = Path::new(root).join(&clean_rel);

    if !is_write {
        let canon = fs::canonicalize(&joined).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ErrorCode::FileNotFound
            } else {
                ErrorCode::AccessViolation
            }
        })?;
        if !is_canonical_allowed(&canon, false, extra_allowed_root) {
            return Err(ErrorCode::AccessViolation);
        }
        Ok(canon)
    } else {
        let parent = joined.parent().ok_or(ErrorCode::AccessViolation)?;
        let fname = joined.file_name().ok_or(ErrorCode::AccessViolation)?;
        if !parent.exists() {
            let _ = fs::create_dir_all(parent);
        }
        let canon_parent = fs::canonicalize(parent).map_err(|_| ErrorCode::AccessViolation)?;
        if !is_canonical_allowed(&canon_parent, true, extra_allowed_root) {
            return Err(ErrorCode::AccessViolation);
        }
        let candidate = canon_parent.join(fname);
        if candidate.exists() {
            let canon_file =
                fs::canonicalize(&candidate).map_err(|_| ErrorCode::AccessViolation)?;
            if !is_canonical_allowed(&canon_file, true, extra_allowed_root) {
                return Err(ErrorCode::AccessViolation);
            }
            Ok(canon_file)
        } else {
            Ok(candidate)
        }
    }
}

struct WakeLock {
    held: bool,
}

impl WakeLock {
    fn new() -> Self {
        Self { held: false }
    }

    fn acquire(&mut self) {
        if !self.held {
            if let Ok(mut f) = OpenOptions::new().write(true).open("/sys/power/wake_lock") {
                let _ = f.write_all(b"tftp_server_wakelock");
            }
            self.held = true;
        }
    }

    fn release(&mut self) {
        if self.held {
            if let Ok(mut f) = OpenOptions::new()
                .write(true)
                .open("/sys/power/wake_unlock")
            {
                let _ = f.write_all(b"tftp_server_wakelock");
            }
            self.held = false;
        }
    }
}

impl Drop for WakeLock {
    fn drop(&mut self) {
        self.release();
    }
}

struct Listener {
    sock: QrtrSocket,
    instance_id: u32,
    root_path: &'static str,
    published: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionState {
    RrqWaitOackAck,
    RrqSending,
    RrqWaitFinalAck,
    WrqReceiving,
}

struct Session {
    sock: QrtrSocket,
    file: File,
    peer: SockAddrQrtr,
    state: SessionState,
    opts: TransferOptions,
    file_offset: u64,
    rrq_remaining: u64,
    rrq_bounded: bool,
    window_base_offset: u64,
    window_start_block: u16,
    last_sent_block: u16,
    expected_block: u16,
    wrq_window_count: u16,
    eof_sent: bool,
    retries: u32,
    deadline_ms: u64,
    oack_pkt: Vec<u8>,
    tx_buf: Vec<u8>,
}

struct TftpServer {
    epfd: OwnedFd,
    _sigfd: Option<OwnedFd>,
    listeners: Vec<Listener>,
    sessions: Vec<Option<Session>>,
    active_sessions: usize,
    wakelock: WakeLock,
    rx_buf: Vec<u8>,
}

impl TftpServer {
    fn init() -> Option<Self> {
        let ep_raw = unsafe { sys::epoll_create1(EPOLL_CLOEXEC) };
        let epfd = OwnedFd::from_raw(ep_raw)?;

        let sig_raw = sys::create_shutdown_signalfd();
        let sigfd = sig_raw.and_then(OwnedFd::from_raw);
        if let Some(ref s) = sigfd {
            let mut ev = EpollEvent {
                events: EPOLLIN,
                data: EPOLL_KIND_SIGNAL,
            };
            unsafe {
                sys::epoll_ctl(epfd.as_raw(), EPOLL_CTL_ADD, s.as_raw(), &mut ev);
            }
        }

        let mut listeners = Vec::with_capacity(INSTANCE_ROOTS.len());
        for spec in INSTANCE_ROOTS {
            let Ok(sock) = QrtrSocket::open(true) else {
                continue;
            };
            sock.set_rcvbuf(256 * 1024);
            let published = sock
                .publish_service(QRTR_SERVICE_ID, spec.instance_id)
                .is_ok();
            let idx = listeners.len() as u64;
            let mut ev = EpollEvent {
                events: EPOLLIN,
                data: EPOLL_KIND_LISTENER | idx,
            };
            unsafe {
                sys::epoll_ctl(epfd.as_raw(), EPOLL_CTL_ADD, sock.as_raw_fd(), &mut ev);
            }
            listeners.push(Listener {
                sock,
                instance_id: spec.instance_id,
                root_path: spec.root_path,
                published,
            });
        }

        if listeners.is_empty() {
            LOG.error("Failed to open any AF_QIPCRTR listener sockets");
            return None;
        }

        // Drop privileges after binding/publishing QRTR listeners.
        unsafe {
            let _ = setgroups(TFTP_SUPP_GROUPS.len(), TFTP_SUPP_GROUPS.as_ptr());
            let _ = setgid(TFTP_GID);
            let _ = setuid(TFTP_UID);
        }

        LOG.info(&format!(
            "tftp_server (Rust) initialized {} QRTR listeners (service={})",
            listeners.len(),
            QRTR_SERVICE_ID
        ));

        let mut sessions = Vec::with_capacity(MAX_SESSIONS);
        for _ in 0..MAX_SESSIONS {
            sessions.push(None);
        }

        Some(Self {
            epfd,
            _sigfd: sigfd,
            listeners,
            sessions,
            active_sessions: 0,
            wakelock: WakeLock::new(),
            rx_buf: vec![0u8; MAX_PACKET_SIZE],
        })
    }

    fn send_error_direct(sock: &QrtrSocket, peer: SockAddrQrtr, code: ErrorCode, msg: &str) {
        let pkt = build_error_packet(code, msg);
        let _ = sock.send_to(peer.sq_node, peer.sq_port, &pkt, true);
    }

    fn send_ack(sock: &QrtrSocket, peer: SockAddrQrtr, block: u16) {
        let mut pkt = [0u8; 4];
        store_be16(&mut pkt[0..2], Opcode::Ack as u16);
        store_be16(&mut pkt[2..4], block);
        let _ = sock.send_to(peer.sq_node, peer.sq_port, &pkt, true);
    }

    fn handle_listener_rx(&mut self, lidx: usize) {
        loop {
            let res = self.listeners[lidx].sock.recv_from(&mut self.rx_buf, true);
            let (n, peer) = match res {
                Ok(v) if v.0 > 0 => v,
                Ok(_) => continue,
                Err(e) if e == EAGAIN || e == EWOULDBLOCK || e == EINTR => return,
                Err(_) => return,
            };
            if peer.sq_port == QRTR_PORT_CTRL {
                continue;
            }
            match parse_request_packet(&self.rx_buf[..n]) {
                Ok(req) => self.start_session(lidx, peer, req),
                Err(code) => {
                    Self::send_error_direct(
                        &self.listeners[lidx].sock,
                        peer,
                        code,
                        "Malformed TFTP request",
                    );
                }
            }
        }
    }

    fn start_session(&mut self, lidx: usize, peer: SockAddrQrtr, req: ParsedRequest) {
        let is_write = req.opcode == Opcode::Wrq;
        let root_path = self.listeners[lidx].root_path;

        if !is_write && req.opts.has_unlink {
            Self::send_error_direct(
                &self.listeners[lidx].sock,
                peer,
                ErrorCode::IllegalOp,
                "unlink invalid on RRQ",
            );
            return;
        }

        let resolved = match resolve_and_validate_path(root_path, &req.filename, is_write, None) {
            Ok(p) => p,
            Err(code) => {
                Self::send_error_direct(
                    &self.listeners[lidx].sock,
                    peer,
                    code,
                    "Path denied or not found",
                );
                return;
            }
        };

        if is_write && req.opts.has_unlink {
            let tmp_sock = QrtrSocket::open(true).ok();
            let reply_sock = tmp_sock.as_ref().unwrap_or(&self.listeners[lidx].sock);
            match fs::remove_file(&resolved) {
                Ok(()) => {
                    let oack = build_oack_packet(&req.opts);
                    let _ = reply_sock.send_to(peer.sq_node, peer.sq_port, &oack, true);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let oack = build_oack_packet(&req.opts);
                    let _ = reply_sock.send_to(peer.sq_node, peer.sq_port, &oack, true);
                }
                Err(_) => {
                    Self::send_error_direct(
                        reply_sock,
                        peer,
                        ErrorCode::AccessViolation,
                        "unlink failed",
                    );
                }
            }
            return;
        }

        let Some(sidx) = self.sessions.iter().position(|s| s.is_none()) else {
            Self::send_error_direct(
                &self.listeners[lidx].sock,
                peer,
                ErrorCode::Undefined,
                "Max sessions reached",
            );
            return;
        };

        let Ok(s_sock) = QrtrSocket::open(true) else {
            Self::send_error_direct(
                &self.listeners[lidx].sock,
                peer,
                ErrorCode::Undefined,
                "Session socket failed",
            );
            return;
        };

        let mut opts = req.opts;
        let mut rrq_remaining = 0u64;
        let mut rrq_bounded = false;

        let file = if !is_write {
            let f = match File::open(&resolved) {
                Ok(f) => f,
                Err(e) => {
                    let code = if e.kind() == std::io::ErrorKind::NotFound {
                        ErrorCode::FileNotFound
                    } else {
                        ErrorCode::AccessViolation
                    };
                    Self::send_error_direct(&s_sock, peer, code, "Open failed");
                    return;
                }
            };
            let Ok(meta) = f.metadata() else {
                Self::send_error_direct(&s_sock, peer, ErrorCode::AccessViolation, "Stat failed");
                return;
            };
            if !meta.is_file() {
                Self::send_error_direct(
                    &s_sock,
                    peer,
                    ErrorCode::AccessViolation,
                    "Not a regular file",
                );
                return;
            }
            let fsize = meta.len();
            if opts.has_seek && opts.seek > fsize {
                Self::send_error_direct(&s_sock, peer, ErrorCode::BadOption, "seek past EOF");
                return;
            }
            let mut avail = fsize - if opts.has_seek { opts.seek } else { 0 };
            if opts.has_rsize && opts.rsize < avail {
                avail = opts.rsize;
                rrq_bounded = true;
            }
            rrq_remaining = avail;
            if opts.has_tsize {
                opts.tsize = avail;
            }
            f
        } else {
            let mut oo = OpenOptions::new();
            oo.write(true).create(true).mode(0o660);
            if opts.has_append {
                oo.append(true);
            } else if !opts.has_seek {
                oo.truncate(true);
            }
            match oo.open(&resolved) {
                Ok(f) => f,
                Err(e) => {
                    let code = if e.raw_os_error() == Some(28) {
                        ErrorCode::DiskFull
                    } else {
                        ErrorCode::AccessViolation
                    };
                    Self::send_error_direct(&s_sock, peer, code, "Create/open failed");
                    return;
                }
            }
        };

        let mut ev = EpollEvent {
            events: EPOLLIN,
            data: EPOLL_KIND_SESSION | (sidx as u64),
        };
        if unsafe { sys::epoll_ctl(self.epfd.as_raw(), EPOLL_CTL_ADD, s_sock.as_raw_fd(), &mut ev) }
            < 0
        {
            return;
        }

        let start_off = if opts.has_seek { opts.seek } else { 0 };
        let oack_pkt = if opts.any_option {
            build_oack_packet(&opts)
        } else {
            Vec::new()
        };
        let state = if !is_write {
            if opts.any_option {
                SessionState::RrqWaitOackAck
            } else {
                SessionState::RrqSending
            }
        } else {
            SessionState::WrqReceiving
        };

        let mut sess = Session {
            sock: s_sock,
            file,
            peer,
            state,
            opts,
            file_offset: start_off,
            rrq_remaining,
            rrq_bounded,
            window_base_offset: start_off,
            window_start_block: 1,
            last_sent_block: 0,
            expected_block: 1,
            wrq_window_count: 0,
            eof_sent: false,
            retries: 0,
            deadline_ms: sys::monotonic_ms() + opts.timeout_ms,
            oack_pkt,
            tx_buf: vec![0u8; HEADER_SIZE + opts.blksize],
        };

        self.active_sessions += 1;
        if self.active_sessions == 1 {
            self.wakelock.acquire();
        }

        if !is_write {
            if opts.any_option {
                let _ = sess
                    .sock
                    .send_to(peer.sq_node, peer.sq_port, &sess.oack_pkt, true);
            } else if !Self::send_rrq_window(&mut sess) {
                self.finish_removed_session(sess);
                return;
            }
        } else if opts.any_option {
            let _ = sess
                .sock
                .send_to(peer.sq_node, peer.sq_port, &sess.oack_pkt, true);
        } else {
            Self::send_ack(&sess.sock, peer, 0);
        }

        self.sessions[sidx] = Some(sess);
    }

    fn send_rrq_window(s: &mut Session) -> bool {
        let mut off = s.window_base_offset;
        let mut blk = s.window_start_block;
        s.eof_sent = false;
        let seek_base = if s.opts.has_seek { s.opts.seek } else { 0 };

        for _ in 0..s.opts.wsize {
            let mut to_read = s.opts.blksize;
            if s.rrq_bounded {
                let consumed = off.saturating_sub(seek_base);
                if consumed >= s.rrq_remaining {
                    to_read = 0;
                } else {
                    let left = (s.rrq_remaining - consumed) as usize;
                    to_read = to_read.min(left);
                }
            }
            let got = if to_read > 0 {
                match s.file.read_at(&mut s.tx_buf[HEADER_SIZE..HEADER_SIZE + to_read], off) {
                    Ok(n) => n,
                    Err(_) => {
                        Self::send_error_direct(
                            &s.sock,
                            s.peer,
                            ErrorCode::AccessViolation,
                            "Read error",
                        );
                        return false;
                    }
                }
            } else {
                0
            };

            store_be16(&mut s.tx_buf[0..2], Opcode::Data as u16);
            store_be16(&mut s.tx_buf[2..4], blk);
            let _ = s.sock.send_to(
                s.peer.sq_node,
                s.peer.sq_port,
                &s.tx_buf[..HEADER_SIZE + got],
                true,
            );

            s.last_sent_block = blk;
            off += got as u64;
            if got < s.opts.blksize {
                s.eof_sent = true;
                s.state = SessionState::RrqWaitFinalAck;
                break;
            }
            blk = blk.wrapping_add(1);
        }

        s.file_offset = off;
        s.deadline_ms = sys::monotonic_ms() + s.opts.timeout_ms;
        true
    }

    fn finish_removed_session(&mut self, sess: Session) {
        unsafe {
            sys::epoll_ctl(
                self.epfd.as_raw(),
                EPOLL_CTL_DEL,
                sess.sock.as_raw_fd(),
                std::ptr::null_mut(),
            );
        }
        drop(sess);
        self.active_sessions = self.active_sessions.saturating_sub(1);
        if self.active_sessions == 0 {
            self.wakelock.release();
        }
    }

    fn close_session(&mut self, sidx: usize) {
        if let Some(sess) = self.sessions[sidx].take() {
            self.finish_removed_session(sess);
        }
    }

    fn handle_session_rx(&mut self, sidx: usize) {
        loop {
            let Some(mut sess) = self.sessions[sidx].take() else {
                return;
            };
            let res = sess.sock.recv_from(&mut self.rx_buf, true);
            let (n, peer) = match res {
                Ok(v) => v,
                Err(e) if e == EAGAIN || e == EWOULDBLOCK || e == EINTR => {
                    self.sessions[sidx] = Some(sess);
                    return;
                }
                Err(_) => {
                    self.finish_removed_session(sess);
                    return;
                }
            };
            if n < HEADER_SIZE {
                self.sessions[sidx] = Some(sess);
                continue;
            }
            if peer.sq_node != sess.peer.sq_node || peer.sq_port != sess.peer.sq_port {
                Self::send_error_direct(&sess.sock, peer, ErrorCode::UnknownTid, "Unknown TID");
                self.sessions[sidx] = Some(sess);
                continue;
            }
            let Some(op) = Opcode::from_u16(load_be16(&self.rx_buf)) else {
                self.finish_removed_session(sess);
                return;
            };
            if op == Opcode::Error {
                self.finish_removed_session(sess);
                return;
            }

            let keep_alive = match sess.state {
                SessionState::RrqWaitOackAck => {
                    if op == Opcode::Ack && load_be16(&self.rx_buf[2..4]) == 0 {
                        sess.retries = 0;
                        sess.state = SessionState::RrqSending;
                        Self::send_rrq_window(&mut sess)
                    } else {
                        true
                    }
                }
                SessionState::RrqSending | SessionState::RrqWaitFinalAck => {
                    if op != Opcode::Ack {
                        Self::send_error_direct(
                            &sess.sock,
                            sess.peer,
                            ErrorCode::IllegalOp,
                            "Expected ACK",
                        );
                        false
                    } else {
                        let ack_blk = load_be16(&self.rx_buf[2..4]);
                        if ack_blk == sess.last_sent_block {
                            if sess.eof_sent {
                                false
                            } else {
                                sess.retries = 0;
                                sess.window_base_offset = sess.file_offset;
                                sess.window_start_block = ack_blk.wrapping_add(1);
                                Self::send_rrq_window(&mut sess)
                            }
                        } else {
                            let delta = ack_blk.wrapping_sub(sess.window_start_block);
                            let span = sess.last_sent_block.wrapping_sub(sess.window_start_block);
                            if delta < span {
                                sess.retries = 0;
                                let acked = (delta as u64) + 1;
                                sess.window_base_offset += acked * (sess.opts.blksize as u64);
                                sess.window_start_block = ack_blk.wrapping_add(1);
                                sess.state = SessionState::RrqSending;
                                Self::send_rrq_window(&mut sess)
                            } else {
                                true
                            }
                        }
                    }
                }
                SessionState::WrqReceiving => {
                    if op != Opcode::Data {
                        Self::send_error_direct(
                            &sess.sock,
                            sess.peer,
                            ErrorCode::IllegalOp,
                            "Expected DATA",
                        );
                        false
                    } else {
                        let blk = load_be16(&self.rx_buf[2..4]);
                        let payload = &self.rx_buf[HEADER_SIZE..n];
                        if payload.len() > sess.opts.blksize {
                            Self::send_error_direct(
                                &sess.sock,
                                sess.peer,
                                ErrorCode::IllegalOp,
                                "Block too large",
                            );
                            false
                        } else if blk == sess.expected_block {
                            let write_ok = if payload.is_empty() {
                                true
                            } else if sess.opts.has_append {
                                sess.file.write_all(payload).is_ok()
                            } else {
                                sess.file.write_all_at(payload, sess.file_offset).is_ok()
                            };
                            if !write_ok {
                                Self::send_error_direct(
                                    &sess.sock,
                                    sess.peer,
                                    ErrorCode::AccessViolation,
                                    "Write failed",
                                );
                                false
                            } else {
                                sess.file_offset += payload.len() as u64;
                                sess.retries = 0;
                                sess.expected_block = sess.expected_block.wrapping_add(1);
                                sess.wrq_window_count += 1;
                                sess.deadline_ms = sys::monotonic_ms() + sess.opts.timeout_ms;

                                let is_final = payload.len() < sess.opts.blksize;
                                if is_final || sess.wrq_window_count >= sess.opts.wsize {
                                    if is_final {
                                        unsafe {
                                            let _ = fdatasync(sess.file.as_raw_fd());
                                        }
                                    }
                                    Self::send_ack(&sess.sock, sess.peer, blk);
                                    sess.wrq_window_count = 0;
                                }
                                !is_final
                            }
                        } else if blk == sess.expected_block.wrapping_sub(1) {
                            Self::send_ack(&sess.sock, sess.peer, blk);
                            sess.deadline_ms = sys::monotonic_ms() + sess.opts.timeout_ms;
                            true
                        } else {
                            true
                        }
                    }
                }
            };

            if keep_alive {
                self.sessions[sidx] = Some(sess);
            } else {
                self.finish_removed_session(sess);
                return;
            }
        }
    }

    fn sweep_timeouts(&mut self, now: u64) {
        for sidx in 0..MAX_SESSIONS {
            let Some(mut sess) = self.sessions[sidx].take() else {
                continue;
            };
            if now < sess.deadline_ms {
                self.sessions[sidx] = Some(sess);
                continue;
            }
            sess.retries += 1;
            if sess.retries > MAX_RETRIES {
                Self::send_error_direct(
                    &sess.sock,
                    sess.peer,
                    ErrorCode::Undefined,
                    "Transfer timed out",
                );
                self.finish_removed_session(sess);
                continue;
            }
            let ok = match sess.state {
                SessionState::RrqWaitOackAck => {
                    let _ = sess
                        .sock
                        .send_to(sess.peer.sq_node, sess.peer.sq_port, &sess.oack_pkt, true);
                    sess.deadline_ms = now + sess.opts.timeout_ms;
                    true
                }
                SessionState::RrqSending | SessionState::RrqWaitFinalAck => {
                    Self::send_rrq_window(&mut sess)
                }
                SessionState::WrqReceiving => {
                    if sess.expected_block == 1 && !sess.oack_pkt.is_empty() {
                        let _ = sess.sock.send_to(
                            sess.peer.sq_node,
                            sess.peer.sq_port,
                            &sess.oack_pkt,
                            true,
                        );
                    } else {
                        Self::send_ack(
                            &sess.sock,
                            sess.peer,
                            sess.expected_block.wrapping_sub(1),
                        );
                    }
                    sess.wrq_window_count = 0;
                    sess.deadline_ms = now + sess.opts.timeout_ms;
                    true
                }
            };
            if ok {
                self.sessions[sidx] = Some(sess);
            } else {
                self.finish_removed_session(sess);
            }
        }
    }

    fn compute_timeout(&self, now: u64, next_reannounce: u64) -> c_int {
        let mut earliest = u64::MAX;
        if self.listeners.iter().any(|l| !l.published) {
            earliest = earliest.min(next_reannounce);
        }
        for sess in self.sessions.iter().flatten() {
            earliest = earliest.min(sess.deadline_ms);
        }
        if earliest == u64::MAX {
            return -1;
        }
        if earliest <= now {
            return 0;
        }
        (earliest - now).min(30_000) as c_int
    }

    fn run(&mut self) {
        let mut events = [EpollEvent::default(); 32];
        let mut next_reannounce = sys::monotonic_ms() + REANNOUNCE_INTERVAL_MS;

        loop {
            let now = sys::monotonic_ms();
            if now >= next_reannounce {
                for l in &mut self.listeners {
                    if !l.published {
                        l.published = l.sock.publish_service(QRTR_SERVICE_ID, l.instance_id).is_ok();
                    }
                }
                next_reannounce = now + REANNOUNCE_INTERVAL_MS;
            }

            let timeout = self.compute_timeout(now, next_reannounce);
            let n = unsafe { sys::epoll_wait(self.epfd.as_raw(), events.as_mut_ptr(), 32, timeout) };
            if n < 0 {
                if sys::last_errno() == EINTR {
                    continue;
                }
                break;
            }

            let mut stop = false;
            for ev in &events[..n as usize] {
                let kind = ev.data & EPOLL_KIND_MASK;
                let idx = (ev.data & EPOLL_INDEX_MASK) as usize;
                if kind == EPOLL_KIND_SIGNAL {
                    stop = true;
                } else if kind == EPOLL_KIND_LISTENER && idx < self.listeners.len() {
                    self.handle_listener_rx(idx);
                } else if kind == EPOLL_KIND_SESSION && idx < MAX_SESSIONS {
                    self.handle_session_rx(idx);
                }
            }

            self.sweep_timeouts(sys::monotonic_ms());
            if stop {
                break;
            }
        }

        for i in 0..MAX_SESSIONS {
            self.close_session(i);
        }
        for l in &self.listeners {
            let _ = l.sock.del_service(QRTR_SERVICE_ID, l.instance_id);
        }
        LOG.info("tftp_server exiting cleanly");
    }
}

fn main() {
    unsafe {
        umask(0o007);
    }
    let Some(mut server) = TftpServer::init() else {
        std::process::exit(1);
    };
    server.run();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_rrq_and_options() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(b"readwrite/dhcps.cfg\0octet\0blksize\04096\0wsize\08\0timeoutms\0250\0seek\0128\0");
        let req = parse_request_packet(&pkt).unwrap();
        assert_eq!(req.opcode, Opcode::Rrq);
        assert_eq!(req.filename, "readwrite/dhcps.cfg");
        assert_eq!(req.opts.blksize, 4096);
        assert_eq!(req.opts.wsize, 8);
        assert_eq!(req.opts.timeout_ms, 250);
        assert_eq!(req.opts.seek, 128);
        assert!(req.opts.any_option);

        let oack = build_oack_packet(&req.opts);
        assert_eq!(load_be16(&oack), Opcode::Oack as u16);
    }

    #[test]
    fn test_reject_malformed_and_bad_options() {
        assert_eq!(parse_request_packet(&[0, 1]), Err(ErrorCode::IllegalOp));
        let mut bad_blk = Vec::new();
        bad_blk.extend_from_slice(&1u16.to_be_bytes());
        bad_blk.extend_from_slice(b"foo\0octet\0blksize\0999999\0");
        assert_eq!(parse_request_packet(&bad_blk), Err(ErrorCode::BadOption));
    }

    #[test]
    fn test_path_traversal_and_readonly_containment() {
        let tmp = std::env::temp_dir().join(format!("yasvara_tftp_test_{}", unsafe { sys::getpid() }));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("readwrite")).unwrap();
        fs::write(tmp.join("readwrite/ok.bin"), b"ok").unwrap();
        let root_str = tmp.to_str().unwrap();

        // Must reject parent traversal, backslash, control chars, and readonly/ writes
        assert_eq!(
            resolve_and_validate_path(root_str, "../../etc/passwd", false, Some(&tmp)),
            Err(ErrorCode::AccessViolation)
        );
        assert_eq!(
            resolve_and_validate_path(root_str, "a\\b", false, Some(&tmp)),
            Err(ErrorCode::AccessViolation)
        );
        assert_eq!(
            resolve_and_validate_path(root_str, "bad\x01name", false, Some(&tmp)),
            Err(ErrorCode::AccessViolation)
        );
        assert_eq!(
            resolve_and_validate_path(root_str, "readonly/modem.mbn", true, Some(&tmp)),
            Err(ErrorCode::AccessViolation)
        );

        // Valid read & write inside sandboxed root succeed
        let ok_r = resolve_and_validate_path(root_str, "readwrite/ok.bin", false, Some(&tmp));
        assert!(ok_r.is_ok());
        let ok_w = resolve_and_validate_path(root_str, "readwrite/new.bin", true, Some(&tmp));
        assert!(ok_w.is_ok());

        let _ = fs::remove_dir_all(&tmp);
    }
}
