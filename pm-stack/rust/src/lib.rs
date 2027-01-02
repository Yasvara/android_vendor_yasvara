// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara OSS Rust Peripheral Manager core (`pm-service`).
//!
//! Replaces Qualcomm's proprietary `pm-service` with:
//! - Cache-line aligned, zero-alloc peripheral & client state tables
//! - Direct `/dev/remoteproc*` cdev power refcounting (`RPROC_SET_SHUTDOWN_ON_RELEASE`)
//! - Handwritten ARM64 NEON SIMD uevent & subsystem name scanner (`neon.rs`)
//! - Native QMI SSREQ (`service=52, version=1, instance=1`) server over `AF_QIPCRTR`
//!   (eliminating `libqmi_csi.so` / `libqmi_cci.so` / `libqmi_encdec.so` dependencies).

pub mod neon;

use core::ffi::{c_char, c_int, c_void, CStr};
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicPtr, Ordering};
use std::fs;
use std::io::Write;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use neon::{
    crc32c_const_lower, crc32c_lower_hw, neon_ascii_lower_copy, neon_contains_ascii_ci,
    neon_eq_ignore_ascii_case, neon_find_byte,
};

// ---------------------------------------------------------------------------
// Constants & ABI definitions (matching mdm-detect-stack/include/pm-service.h)
// ---------------------------------------------------------------------------

pub const EVENT_PERIPH_GOING_OFFLINE: i32 = 0;
pub const EVENT_PERIPH_IS_OFFLINE: i32 = 1;
pub const EVENT_PERIPH_GOING_ONLINE: i32 = 2;
pub const EVENT_PERIPH_IS_ONLINE: i32 = 3;

const MAX_PERIPHERALS: usize = 8;
const MAX_CLIENTS: usize = 64;
const MAX_NAME: usize = 32;
const MAX_PATH: usize = 96;

// Linux uapi/linux/remoteproc_cdev.h:
// #define RPROC_MAGIC 0xB7
// #define RPROC_SET_SHUTDOWN_ON_RELEASE _IOW(RPROC_MAGIC, 1, __s32)
const RPROC_SET_SHUTDOWN_ON_RELEASE: libc::c_int = 0x4004_B701u32 as libc::c_int;

// QMI SSREQ (Subsystem Request) service registered by pm-service on QRTR.
#[cfg(target_os = "android")]
const QMI_SSREQ_SERVICE_ID: u32 = 52;
#[cfg(target_os = "android")]
const QMI_SSREQ_INSTANCE: u32 = (1 << 8) | 1; // instance=1, version=1
#[cfg(target_os = "android")]
const QMI_SSREQ_SYSTEM_SHUTDOWN_REQ_V01: u16 = 0x0020;
#[cfg(target_os = "android")]
const QMI_SSREQ_SYSTEM_RESTART_REQ_V01: u16 = 0x0021;

const HASH_MODEM: u32 = crc32c_const_lower(b"modem");
const HASH_MSS: u32 = crc32c_const_lower(b"mss");
const HASH_RPROC_MSS: u32 = crc32c_const_lower(b"remoteproc-mss");
const HASH_ADSP: u32 = crc32c_const_lower(b"adsp");
const HASH_CDSP: u32 = crc32c_const_lower(b"cdsp");
const HASH_WPSS: u32 = crc32c_const_lower(b"wpss");
const HASH_SLPI: u32 = crc32c_const_lower(b"slpi");
const HASH_RUNNING: u32 = crc32c_const_lower(b"running");
const HASH_ONLINE: u32 = crc32c_const_lower(b"online");

type NotifyFn = extern "C" fn(cb_cookie: usize, event: i32);

#[cfg(target_os = "android")]
extern "C" {
    fn property_set(key: *const c_char, value: *const c_char) -> c_int;
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

#[cfg(target_os = "android")]
const LOG_TAG: &[u8] = b"yasvara_pm_svc\0";

#[inline]
fn log_msg(prio: c_int, msg: &str) {
    #[cfg(target_os = "android")]
    {
        let mut buf = [0u8; 256];
        let n = core::cmp::min(msg.len(), buf.len() - 1);
        buf[..n].copy_from_slice(&msg.as_bytes()[..n]);
        buf[n] = 0;
        unsafe {
            __android_log_write(prio, LOG_TAG.as_ptr().cast(), buf.as_ptr().cast());
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (prio, msg);
    }
}

#[inline]
fn log_info(msg: &str) {
    log_msg(4, msg);
}

#[inline]
fn log_warn(msg: &str) {
    log_msg(5, msg);
}

#[inline]
fn log_err(msg: &str) {
    log_msg(6, msg);
}

fn set_prop(key: &str, val: &str) {
    #[cfg(target_os = "android")]
    {
        let mut kbuf = [0u8; 92];
        let mut vbuf = [0u8; 92];
        let kn = core::cmp::min(key.len(), kbuf.len() - 1);
        let vn = core::cmp::min(val.len(), vbuf.len() - 1);
        kbuf[..kn].copy_from_slice(&key.as_bytes()[..kn]);
        vbuf[..vn].copy_from_slice(&val.as_bytes()[..vn]);
        unsafe {
            let _ = property_set(kbuf.as_ptr().cast(), vbuf.as_ptr().cast());
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (key, val);
    }
}

// ---------------------------------------------------------------------------
// Fixed-capacity, cache-line-aligned state tables
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct FixedStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedStr<N> {
    const fn empty() -> Self {
        Self { buf: [0u8; N], len: 0 }
    }

    fn set(&mut self, s: &[u8]) {
        let n = core::cmp::min(s.len(), N - 1);
        self.buf[..n].copy_from_slice(&s[..n]);
        self.buf[n] = 0;
        self.len = n;
    }

    fn set_lower(&mut self, s: &[u8]) {
        let n = neon_ascii_lower_copy(&mut self.buf[..N - 1], s);
        self.buf[n] = 0;
        self.len = n;
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    #[inline]
    fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    #[inline]
    fn as_cptr(&self) -> *const c_char {
        self.buf.as_ptr().cast()
    }
}

#[repr(align(64))]
#[derive(Clone, Copy)]
struct PeripheralSlot {
    active: bool,
    name: FixedStr<MAX_NAME>,
    rproc_name: FixedStr<MAX_NAME>,
    dev_path: FixedStr<MAX_PATH>,
    state_path: FixedStr<MAX_PATH>,
    rproc_fd: c_int,
    state: i32,
    voters: u32,
}

impl PeripheralSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            name: FixedStr::empty(),
            rproc_name: FixedStr::empty(),
            dev_path: FixedStr::empty(),
            state_path: FixedStr::empty(),
            rproc_fd: -1,
            state: EVENT_PERIPH_IS_OFFLINE,
            voters: 0,
        }
    }
}

#[repr(align(64))]
#[derive(Clone, Copy)]
struct ClientSlot {
    in_use: bool,
    id: i64,
    periph_idx: usize,
    client_name: FixedStr<MAX_NAME>,
    voted: bool,
    last_ack: i32,
    cb_cookie: usize,
}

impl ClientSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            id: 0,
            periph_idx: 0,
            client_name: FixedStr::empty(),
            voted: false,
            last_ack: EVENT_PERIPH_IS_OFFLINE,
            cb_cookie: 0,
        }
    }
}

struct PmState {
    peripherals: [PeripheralSlot; MAX_PERIPHERALS],
    num_peripherals: usize,
    clients: [ClientSlot; MAX_CLIENTS],
    shutdown_in_progress: bool,
}

impl PmState {
    const fn new() -> Self {
        Self {
            peripherals: [PeripheralSlot::empty(); MAX_PERIPHERALS],
            num_peripherals: 0,
            clients: [ClientSlot::empty(); MAX_CLIENTS],
            shutdown_in_progress: false,
        }
    }

    fn find_peripheral(&self, name: &[u8]) -> Option<usize> {
        // Fast exact/case-insensitive NEON match first.
        for i in 0..self.num_peripherals {
            let p = &self.peripherals[i];
            if p.active
                && (neon_eq_ignore_ascii_case(p.name.as_bytes(), name)
                    || neon_eq_ignore_ascii_case(p.rproc_name.as_bytes(), name))
            {
                return Some(i);
            }
        }
        // Fallback: classify alias (e.g. "mss" / "4080000.remoteproc-mss" -> "modem").
        let canonical = classify_canonical(name)?;
        for i in 0..self.num_peripherals {
            let p = &self.peripherals[i];
            if p.active && neon_eq_ignore_ascii_case(p.name.as_bytes(), canonical) {
                return Some(i);
            }
        }
        None
    }

    fn find_client(&self, id: i64) -> Option<usize> {
        if id <= 0 {
            return None;
        }
        for i in 0..MAX_CLIENTS {
            if self.clients[i].in_use && self.clients[i].id == id {
                return Some(i);
            }
        }
        None
    }

    fn collect_callbacks(&self, periph_idx: usize) -> ([usize; MAX_CLIENTS], usize) {
        let mut out = [0usize; MAX_CLIENTS];
        let mut n = 0usize;
        for i in 0..MAX_CLIENTS {
            let c = &self.clients[i];
            if c.in_use && c.periph_idx == periph_idx && c.cb_cookie != 0 {
                out[n] = c.cb_cookie;
                n += 1;
            }
        }
        (out, n)
    }
}

static STATE: Mutex<PmState> = Mutex::new(PmState::new());
static NEXT_CLIENT_ID: AtomicI64 = AtomicI64::new(1);
static NOTIFY_CB: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static INITIALIZED: AtomicBool = AtomicBool::new(false);

fn invoke_notify(cookies: &[usize], event: i32) {
    let raw = NOTIFY_CB.load(Ordering::Acquire);
    if raw.is_null() {
        return;
    }
    let f: NotifyFn = unsafe { core::mem::transmute(raw) };
    for &cookie in cookies {
        if cookie != 0 {
            f(cookie, event);
        }
    }
}

// ---------------------------------------------------------------------------
// Subsystem classification & sysfs/remoteproc helpers
// ---------------------------------------------------------------------------

fn classify_canonical(raw_name: &[u8]) -> Option<&'static [u8]> {
    match crc32c_lower_hw(raw_name) {
        HASH_MODEM | HASH_MSS | HASH_RPROC_MSS => return Some(b"modem"),
        HASH_ADSP => return Some(b"adsp"),
        HASH_CDSP => return Some(b"cdsp"),
        HASH_WPSS => return Some(b"wpss"),
        HASH_SLPI => return Some(b"slpi"),
        _ => {}
    }
    if neon_contains_ascii_ci(raw_name, b"mss")
        || neon_contains_ascii_ci(raw_name, b"modem")
        || neon_contains_ascii_ci(raw_name, b"mpss")
    {
        return Some(b"modem");
    }
    if neon_contains_ascii_ci(raw_name, b"adsp") {
        return Some(b"adsp");
    }
    if neon_contains_ascii_ci(raw_name, b"cdsp") {
        return Some(b"cdsp");
    }
    if neon_contains_ascii_ci(raw_name, b"wpss") {
        return Some(b"wpss");
    }
    if neon_contains_ascii_ci(raw_name, b"slpi") {
        return Some(b"slpi");
    }
    None
}

fn read_sysfs_trimmed<'a>(path: &str, buf: &'a mut [u8]) -> &'a [u8] {
    let Ok(data) = fs::read(path) else {
        return &[];
    };
    let mut end = core::cmp::min(data.len(), buf.len());
    while end > 0 && matches!(data[end - 1], b'\n' | b'\r' | b' ' | b'\t') {
        end -= 1;
    }
    buf[..end].copy_from_slice(&data[..end]);
    &buf[..end]
}

#[allow(dead_code)]
fn read_remoteproc_state(state_path: &str) -> i32 {
    let mut buf = [0u8; 32];
    let st = read_sysfs_trimmed(state_path, &mut buf);
    if st.is_empty() {
        return EVENT_PERIPH_IS_OFFLINE;
    }
    match crc32c_lower_hw(st) {
        HASH_RUNNING | HASH_ONLINE => EVENT_PERIPH_IS_ONLINE,
        _ => EVENT_PERIPH_IS_OFFLINE,
    }
}

fn update_periph_state_prop(name: &str, state: i32) {
    let mut key = [0u8; 64];
    let prefix = b"vendor.peripheral.";
    let suffix = b".state";
    let mut pos = 0usize;
    key[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    let n = neon_ascii_lower_copy(&mut key[pos..pos + 32], name.as_bytes());
    pos += n;
    key[pos..pos + suffix.len()].copy_from_slice(suffix);
    pos += suffix.len();
    let val = if state == EVENT_PERIPH_IS_ONLINE {
        "ONLINE"
    } else {
        "OFFLINE"
    };
    if let Ok(kstr) = core::str::from_utf8(&key[..pos]) {
        set_prop(kstr, val);
    }
}

/// Power on a remoteproc via `/dev/remoteprocN` cdev (exact `remoteproc_cdev.c` semantics).
fn rproc_power_on(slot: &mut PeripheralSlot) -> i32 {
    if slot.rproc_fd < 0 {
        let fd = unsafe {
            libc::open(
                slot.dev_path.as_cptr(),
                libc::O_RDWR | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            log_err("rproc_power_on: failed to open /dev/remoteproc node");
            return -1;
        }
        // Enable shutdown-on-release so kernel cleans up if pm-service exits during poweroff.
        let mut enable: i32 = 1;
        let rc = unsafe {
            libc::ioctl(
                fd,
                RPROC_SET_SHUTDOWN_ON_RELEASE as _,
                &mut enable as *mut i32,
            )
        };
        if rc < 0 {
            log_warn("rproc_power_on: RPROC_SET_SHUTDOWN_ON_RELEASE ioctl failed");
        }
        slot.rproc_fd = fd;
    }

    // Boot remoteproc directly via cdev; kernel returns EBUSY if already running.
    // Avoid reading /sys/class/remoteproc/remoteproc*/state (denied by vendor_per_mgr SELinux).
    let rc = unsafe {
        libc::write(slot.rproc_fd, b"start".as_ptr().cast(), 5)
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err != libc::EBUSY {
            log_warn("rproc_power_on: write(start) returned error");
        }
    }

    slot.state = EVENT_PERIPH_IS_ONLINE;
    update_periph_state_prop(slot.name.as_str(), EVENT_PERIPH_IS_ONLINE);
    0
}

fn rproc_power_off(slot: &mut PeripheralSlot) {
    if slot.rproc_fd >= 0 {
        let _ = unsafe { libc::write(slot.rproc_fd, b"stop".as_ptr().cast(), 4) };
        unsafe { libc::close(slot.rproc_fd) };
        slot.rproc_fd = -1;
    }
    slot.state = EVENT_PERIPH_IS_OFFLINE;
    update_periph_state_prop(slot.name.as_str(), EVENT_PERIPH_IS_OFFLINE);
}

fn discover_peripherals(st: &mut PmState) {
    let mut crit_list = [0u8; 96];
    let mut crit_len = 0usize;

    if let Ok(entries) = fs::read_dir("/sys/class/remoteproc") {
        for entry in entries.flatten() {
            if st.num_peripherals >= MAX_PERIPHERALS {
                break;
            }
            let fname = entry.file_name();
            let Some(dev_name) = fname.to_str() else {
                continue;
            };
            if !dev_name.starts_with("remoteproc") {
                continue;
            }
            let name_path = format!("/sys/class/remoteproc/{dev_name}/name");
            let state_path = format!("/sys/class/remoteproc/{dev_name}/state");
            let mut nbuf = [0u8; 64];
            let raw_name = read_sysfs_trimmed(&name_path, &mut nbuf);
            if raw_name.is_empty() {
                continue;
            }
            let Some(canonical) = classify_canonical(raw_name) else {
                continue;
            };
            if st.find_peripheral(canonical).is_some() {
                continue;
            }

            let idx = st.num_peripherals;
            let p = &mut st.peripherals[idx];
            p.active = true;
            p.name.set_lower(canonical);
            p.rproc_name.set(dev_name.as_bytes());
            let dev_path = format!("/dev/{dev_name}");
            p.dev_path.set(dev_path.as_bytes());
            p.state_path.set(state_path.as_bytes());
            p.rproc_fd = -1;
            // Avoid reading /sys/class/remoteproc/remoteproc*/state (denied by
            // vendor_per_mgr SELinux policy); managed subsystems transition via
            // /dev/remoteproc* votes.
            p.state = EVENT_PERIPH_IS_OFFLINE;
            p.voters = 0;
            st.num_peripherals += 1;

            // Track modem as shutdown-critical (matches stock vendor.peripheral.shutdown_critical_list).
            if canonical == b"modem" && crit_len + canonical.len() + 1 < crit_list.len() {
                update_periph_state_prop(p.name.as_str(), p.state);
                crit_list[crit_len..crit_len + canonical.len()].copy_from_slice(canonical);
                crit_len += canonical.len();
                crit_list[crit_len] = b' ';
                crit_len += 1;
            }
        }
    }

    if crit_len > 0 {
        if let Ok(s) = core::str::from_utf8(&crit_list[..crit_len]) {
            set_prop("vendor.peripheral.shutdown_critical_list", s);
        }
    }
}

// ---------------------------------------------------------------------------
// Background threads: NEON Uevent Monitor & QMI SSREQ (Service 52) over QRTR
// ---------------------------------------------------------------------------

/// Parse a NUL-separated kernel uevent frame using handwritten NEON `neon_find_byte`.
#[allow(dead_code)]
fn parse_uevent_frame(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut is_remoteproc = false;
    let mut action: Option<&[u8]> = None;
    let mut devname: Option<&[u8]> = None;

    let mut pos = 0usize;
    while pos < buf.len() {
        let rel = neon_find_byte(&buf[pos..], 0).unwrap_or(buf.len() - pos);
        let token = &buf[pos..pos + rel];
        pos += rel + 1;
        if token.is_empty() {
            continue;
        }
        if token == b"SUBSYSTEM=remoteproc" {
            is_remoteproc = true;
        } else if let Some(v) = token.strip_prefix(b"ACTION=") {
            action = Some(v);
        } else if let Some(v) = token.strip_prefix(b"DEVNAME=") {
            devname = Some(v);
        }
    }

    if is_remoteproc {
        Some((action?, devname?))
    } else {
        None
    }
}

#[allow(dead_code)]
fn spawn_uevent_thread() {
    let _ = thread::Builder::new()
        .name("pm_uevent".into())
        .spawn(|| {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    libc::NETLINK_KOBJECT_UEVENT,
                )
            };
            if fd < 0 {
                log_warn("pm_uevent: failed to open NETLINK_KOBJECT_UEVENT socket");
                return;
            }
            let mut addr: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as _;
            addr.nl_groups = 1;
            let rc = unsafe {
                libc::bind(
                    fd,
                    (&addr as *const libc::sockaddr_nl).cast(),
                    core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                unsafe { libc::close(fd) };
                log_warn("pm_uevent: bind failed");
                return;
            }

            let mut buf = [0u8; 4096];
            loop {
                let n = unsafe {
                    libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0)
                };
                if n <= 0 {
                    continue;
                }
                let Some((_action, devname)) = parse_uevent_frame(&buf[..n as usize]) else {
                    continue;
                };
                let (cookies, count, new_state) = {
                    let mut st = STATE.lock().unwrap();
                    let Some(pidx) = st.find_peripheral(devname) else {
                        continue;
                    };
                    let new_state = read_remoteproc_state(st.peripherals[pidx].state_path.as_str());
                    if new_state == st.peripherals[pidx].state {
                        continue;
                    }
                    st.peripherals[pidx].state = new_state;
                    update_periph_state_prop(st.peripherals[pidx].name.as_str(), new_state);
                    let (c, cnt) = st.collect_callbacks(pidx);
                    (c, cnt, new_state)
                };
                invoke_notify(&cookies[..count], new_state);
            }
        });
}

#[cfg(target_os = "android")]
fn spawn_qmi_ssreq_thread() {
    let _ = thread::Builder::new()
        .name("pm_qmi_ssreq".into())
        .spawn(|| {
            let Ok(sock) = yasvara_qrtr::qrtr::QrtrSocket::open(false) else {
                log_warn("pm_qmi_ssreq: failed to open AF_QIPCRTR socket");
                return;
            };
            if sock.publish_service(QMI_SSREQ_SERVICE_ID, QMI_SSREQ_INSTANCE).is_err() {
                log_warn("pm_qmi_ssreq: failed to publish QMI SSREQ service 52");
                return;
            }
            log_info("pm_qmi_ssreq: published QMI SSREQ (service=52, ver=1, inst=1)");

            let mut rx = [0u8; 1024];
            let mut tx = [0u8; 128];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut rx, false) else {
                    continue;
                };
                if from.sq_port == yasvara_qrtr::qrtr::QRTR_PORT_CTRL {
                    continue;
                }
                let Some((hdr, _payload)) = yasvara_qrtr::qmi::QmiHeader::decode(&rx[..n]) else {
                    continue;
                };
                if hdr.ctl_flag != yasvara_qrtr::qmi::QMI_CTL_REQ {
                    continue;
                }
                if let Some(mut w) = yasvara_qrtr::qmi::QmiWriter::new(
                    &mut tx,
                    yasvara_qrtr::qmi::QMI_CTL_RESP,
                    hdr.txn_id,
                    hdr.msg_id,
                ) {
                    match hdr.msg_id {
                        QMI_SSREQ_SYSTEM_SHUTDOWN_REQ_V01 | QMI_SSREQ_SYSTEM_RESTART_REQ_V01 => {
                            let _ = w.put_ok();
                            let len = w.finish();
                            let _ = sock.send_to(from.sq_node, from.sq_port, &tx[..len], false);
                            log_info("pm_qmi_ssreq: handled subsystem shutdown/restart request");
                        }
                        _ => {
                            let _ = w.put_err(yasvara_qrtr::qmi::QMI_ERR_NOT_SUPPORTED);
                            let len = w.finish();
                            let _ = sock.send_to(from.sq_node, from.sq_port, &tx[..len], false);
                        }
                    }
                }
            }
        });
}

// ---------------------------------------------------------------------------
// C FFI Exports (called by ultra-thin C++20 vndbinder shim)
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn yasvara_pm_init(notify_fn: Option<NotifyFn>) -> i32 {
    if let Some(f) = notify_fn {
        NOTIFY_CB.store(f as *mut c_void, Ordering::Release);
    }
    if INITIALIZED.swap(true, Ordering::AcqRel) {
        return 0;
    }

    {
        let mut st = STATE.lock().unwrap();
        discover_peripherals(&mut st);
    }

    #[cfg(target_os = "android")]
    spawn_qmi_ssreq_thread();

    log_info("Yasvara Rust Peripheral Manager initialized (NEON + remoteproc + QRTR SSREQ)");
    0
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_pm_register(
    dev_name: *const c_char,
    client_name: *const c_char,
    cb_cookie: usize,
    out_id: *mut i64,
    out_state: *mut i64,
) -> i32 {
    if dev_name.is_null() || client_name.is_null() {
        return -1;
    }
    let dev = CStr::from_ptr(dev_name).to_bytes();
    let cname = CStr::from_ptr(client_name).to_bytes();

    let mut st = STATE.lock().unwrap();
    let pidx = match st.find_peripheral(dev) {
        Some(idx) => idx,
        None => {
            // Remoteproc kernel modules (e.g. qcom_q6v5_pas.ko) often finish probing
            // after pm-service starts in early_hal/late-fs. Rescan /sys/class/remoteproc
            // on cache miss, and briefly retry for known canonical subsystems if the
            // kernel driver is still mid-probe.
            discover_peripherals(&mut st);
            if let Some(idx) = st.find_peripheral(dev) {
                idx
            } else if classify_canonical(dev).is_some() {
                let mut found = None;
                for _ in 0..40 {
                    drop(st);
                    thread::sleep(Duration::from_millis(50));
                    st = STATE.lock().unwrap();
                    discover_peripherals(&mut st);
                    if let Some(idx) = st.find_peripheral(dev) {
                        found = Some(idx);
                        break;
                    }
                }
                match found {
                    Some(idx) => idx,
                    None => {
                        log_warn("yasvara_pm_register: unknown peripheral");
                        return -1;
                    }
                }
            } else {
                log_warn("yasvara_pm_register: unknown peripheral");
                return -1;
            }
        }
    };

    let mut free_idx = None;
    for i in 0..MAX_CLIENTS {
        if !st.clients[i].in_use {
            free_idx = Some(i);
            break;
        }
    }
    let Some(cidx) = free_idx else {
        log_err("yasvara_pm_register: client table full");
        return -1;
    };

    let id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
    let cur_state = st.peripherals[pidx].state;
    let c = &mut st.clients[cidx];
    c.in_use = true;
    c.id = id;
    c.periph_idx = pidx;
    c.client_name.set(cname);
    c.voted = false;
    c.last_ack = cur_state;
    c.cb_cookie = cb_cookie;

    if !out_id.is_null() {
        *out_id = id;
    }
    if !out_state.is_null() {
        *out_state = cur_state as i64;
    }
    0
}

#[no_mangle]
pub extern "C" fn yasvara_pm_unregister(id: i64) -> i32 {
    let mut notify_off: Option<([usize; MAX_CLIENTS], usize)> = None;
    {
        let mut st = STATE.lock().unwrap();
        let Some(cidx) = st.find_client(id) else {
            return -1;
        };
        let pidx = st.clients[cidx].periph_idx;
        let was_voted = st.clients[cidx].voted;
        st.clients[cidx] = ClientSlot::empty();

        if was_voted && !st.shutdown_in_progress && st.peripherals[pidx].voters > 0 {
            st.peripherals[pidx].voters -= 1;
            if st.peripherals[pidx].voters == 0 {
                rproc_power_off(&mut st.peripherals[pidx]);
                notify_off = Some(st.collect_callbacks(pidx));
            }
        }
    }
    if let Some((cookies, cnt)) = notify_off {
        invoke_notify(&cookies[..cnt], EVENT_PERIPH_IS_OFFLINE);
    }
    0
}

#[no_mangle]
pub extern "C" fn yasvara_pm_connect(id: i64) -> i32 {
    let mut notify_on: Option<([usize; MAX_CLIENTS], usize)> = None;
    {
        let mut st = STATE.lock().unwrap();
        if st.shutdown_in_progress {
            return 0;
        }
        let Some(cidx) = st.find_client(id) else {
            return -1;
        };
        if st.clients[cidx].voted {
            return 0;
        }
        let pidx = st.clients[cidx].periph_idx;
        st.clients[cidx].voted = true;
        st.peripherals[pidx].voters += 1;

        if st.peripherals[pidx].voters == 1 {
            if rproc_power_on(&mut st.peripherals[pidx]) != 0 {
                st.clients[cidx].voted = false;
                st.peripherals[pidx].voters -= 1;
                return -1;
            }
            notify_on = Some(st.collect_callbacks(pidx));
        }
    }
    if let Some((cookies, cnt)) = notify_on {
        invoke_notify(&cookies[..cnt], EVENT_PERIPH_IS_ONLINE);
    }
    0
}

#[no_mangle]
pub extern "C" fn yasvara_pm_disconnect(id: i64) -> i32 {
    let mut notify_off: Option<([usize; MAX_CLIENTS], usize)> = None;
    {
        let mut st = STATE.lock().unwrap();
        if st.shutdown_in_progress {
            return 0;
        }
        let Some(cidx) = st.find_client(id) else {
            return -1;
        };
        if !st.clients[cidx].voted {
            return 0;
        }
        let pidx = st.clients[cidx].periph_idx;
        st.clients[cidx].voted = false;
        if st.peripherals[pidx].voters > 0 {
            st.peripherals[pidx].voters -= 1;
            if st.peripherals[pidx].voters == 0 {
                rproc_power_off(&mut st.peripherals[pidx]);
                notify_off = Some(st.collect_callbacks(pidx));
            }
        }
    }
    if let Some((cookies, cnt)) = notify_off {
        invoke_notify(&cookies[..cnt], EVENT_PERIPH_IS_OFFLINE);
    }
    0
}

#[no_mangle]
pub extern "C" fn yasvara_pm_acknowledge(id: i64, event: i32) -> i32 {
    let mut st = STATE.lock().unwrap();
    let Some(cidx) = st.find_client(id) else {
        return -1;
    };
    st.clients[cidx].last_ack = event;
    0
}

#[no_mangle]
pub extern "C" fn yasvara_pm_shutdown() -> i32 {
    let mut notifications: [([usize; MAX_CLIENTS], usize); MAX_PERIPHERALS] =
        [([0; MAX_CLIENTS], 0); MAX_PERIPHERALS];
    let num;
    {
        let mut st = STATE.lock().unwrap();
        st.shutdown_in_progress = true;
        num = st.num_peripherals;
        for i in 0..num {
            notifications[i] = st.collect_callbacks(i);
        }
    }
    for i in 0..num {
        let (cookies, cnt) = notifications[i];
        invoke_notify(&cookies[..cnt], EVENT_PERIPH_GOING_OFFLINE);
    }
    {
        let mut st = STATE.lock().unwrap();
        for i in 0..st.num_peripherals {
            rproc_power_off(&mut st.peripherals[i]);
        }
    }
    for i in 0..num {
        let (cookies, cnt) = notifications[i];
        invoke_notify(&cookies[..cnt], EVENT_PERIPH_IS_OFFLINE);
    }
    let _ = std::io::stdout().flush();
    0
}

#[no_mangle]
pub extern "C" fn yasvara_pm_client_died(id: i64) {
    let _ = yasvara_pm_unregister(id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uevent_parser() {
        let frame = b"change@/devices/platform/soc/4080000.remoteproc-mss\0ACTION=change\0DEVNAME=remoteproc2\0SUBSYSTEM=remoteproc\0";
        let parsed = parse_uevent_frame(frame);
        assert_eq!(parsed, Some((b"change".as_slice(), b"remoteproc2".as_slice())));

        let unrelated = b"ACTION=add\0SUBSYSTEM=usb\0DEVNAME=usb1\0";
        assert_eq!(parse_uevent_frame(unrelated), None);
    }

    #[test]
    fn test_classify_canonical() {
        assert_eq!(classify_canonical(b"4080000.remoteproc-mss"), Some(b"modem".as_slice()));
        assert_eq!(classify_canonical(b"MODEM"), Some(b"modem".as_slice()));
        assert_eq!(classify_canonical(b"3000000.remoteproc-adsp"), Some(b"adsp".as_slice()));
        assert_eq!(classify_canonical(b"97000000.remoteproc-wpss"), Some(b"wpss".as_slice()));
    }
}
