// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full-Rust `time_daemon` for Yasvara OS:
//! - Single-threaded `epoll` multiplexer over `AF_QIPCRTR` QMI TIME (`0x18`) and
//!   abstract Unix socket `"\0time_genoff"` (32-byte wire-compatible with `libtime_genoff.so`).
//! - `/dev/rtc0` (`RTC_RD_TIME`) + `CLOCK_BOOTTIME` fallback.
//! - Atomic persistence (`/data/vendor/time/ats_<base>` via tmp + fsync + rename).
//! - HW CRC32C offset integrity verification via `yasvara_qrtr`.

use std::collections::HashMap;
use std::ffi::c_int;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::io::{AsRawFd, RawFd};
use std::process::ExitCode;
use yasvara_qrtr::qmi::{
    QmiHeader, QmiTlvIter, QmiWriter, QMI_CTL_IND, QMI_CTL_REQ, QMI_CTL_RESP,
};
use yasvara_qrtr::qrtr::{
    QrtrCtrlPkt, QrtrSocket, QRTR_PORT_CTRL, QRTR_TYPE_DEL_SERVER, QRTR_TYPE_NEW_SERVER,
};
use yasvara_qrtr::sys::{
    self, EpollEvent, Timespec, AF_UNIX, CLOCK_BOOTTIME, CLOCK_REALTIME, EAGAIN, EINTR, EPOLLERR,
    EPOLLHUP, EPOLLIN, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, MSG_DONTWAIT, MSG_NOSIGNAL,
    SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM,
};
use yasvara_qrtr::{ylog_e, ylog_i, ylog_w};

const TAG: &str = "time_daemon";
const RTC_DEVICE_PATH: &str = "/dev/rtc0";
const DATA_TIME_DIR: &str = "/data/vendor/time";
const PERSIST_TIME_DIR: &str = "/mnt/vendor/persist/time";
const GENOFF_ABSTRACT_NAME: &[u8] = b"time_genoff";
const CRC_SEED: u32 = 0x5954_494D; // "YTIM"

const MIN_VALID_EPOCH_MS: i64 = 1_577_836_800_000; // 2020-01-01
const MAX_VALID_EPOCH_MS: i64 = 4_102_444_800_000; // 2100-01-01

const QMI_SERVICE_TIME: u32 = 0x18;
const QMI_TIME_GENOFF_SET_REQ: u16 = 0x0020;
const QMI_TIME_GENOFF_GET_REQ: u16 = 0x0021;
const QMI_TIME_TURN_ON_IND_REQ: u16 = 0x0023;

const QMI_TIME_IND_MASK_DEFAULT: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0400 | 0x0000_0080;

const ATS_RTC: usize = 0;
const ATS_TOD: usize = 1;
#[allow(dead_code)]
const ATS_UTC: usize = 13;
#[allow(dead_code)]
const ATS_INVALID: usize = 18;
const ATS_MAX: usize = 19;

// Ghidra-verified Qualcomm `time_unit_type` ABI (libtime_genoff.so & libdrmtime.so):
// TIME_STAMP = 0, TIME_MSEC = 1, TIME_SECS = 2, TIME_JULIAN = 3, TIME_20MS_FRAME = 4.
const TIME_STAMP: i32 = 0;
const TIME_MSEC: i32 = 1;
const TIME_SECS: i32 = 2;
#[allow(dead_code)]
const TIME_JULIAN: i32 = 3;
const TIME_20MS_FRAME: i32 = 4;

const T_SET: i32 = 0;
const T_GET: i32 = 1;
const T_IS_SET: i32 = 2;
const T_DISABLE: i32 = 3;
const T_ENABLE: i32 = 4;

const FLAG_INITIALIZED: u32 = 1 << 0;
const FLAG_VALID: u32 = 1 << 1;
const FLAG_PERSISTED: u32 = 1 << 2;
const FLAG_DISABLED: u32 = 1 << 3;

const EPOLLRDHUP: u32 = 0x2000;
const EINVAL: i32 = 22;
const EIO: i32 = 5;
const EPERM: i32 = 1;

// Linux `RTC_RD_TIME = _IOR('p', 0x09, struct rtc_time)` (sizeof(rtc_time) == 36).
const RTC_RD_TIME: std::ffi::c_ulong = 0x8024_7009;

#[repr(C)]
#[derive(Default)]
struct RtcTime {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
}

/// Exact 32-byte wire layout exchanged with `libtime_genoff.so` on `"\0time_genoff"`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GenoffWirePacket {
    base: i32,
    unit: i32,
    operation: i32,
    reserved: i32,
    value: u64,
    result: i32,
    pad: i32,
}

impl GenoffWirePacket {
    const SIZE: usize = 32;

    fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            base: i32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
            unit: i32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
            operation: i32::from_ne_bytes([b[8], b[9], b[10], b[11]]),
            reserved: i32::from_ne_bytes([b[12], b[13], b[14], b[15]]),
            value: u64::from_ne_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            result: i32::from_ne_bytes([b[24], b[25], b[26], b[27]]),
            pad: i32::from_ne_bytes([b[28], b[29], b[30], b[31]]),
        }
    }

    fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.base.to_ne_bytes());
        b[4..8].copy_from_slice(&self.unit.to_ne_bytes());
        b[8..12].copy_from_slice(&self.operation.to_ne_bytes());
        b[12..16].copy_from_slice(&self.reserved.to_ne_bytes());
        b[16..24].copy_from_slice(&self.value.to_ne_bytes());
        b[24..28].copy_from_slice(&self.result.to_ne_bytes());
        b[28..32].copy_from_slice(&self.pad.to_ne_bytes());
        b
    }
}

#[derive(Clone, Copy, Default)]
struct OffsetSlot {
    offset_ms: i64,
    flags: u32,
    crc32c: u32,
}

fn compute_slot_crc(base: usize, offset_ms: i64, flags: u32) -> u32 {
    let mut data = [0u8; 16];
    data[0..8].copy_from_slice(&(offset_ms as u64).to_le_bytes());
    data[8..12].copy_from_slice(&(base as u32).to_le_bytes());
    data[12..16].copy_from_slice(&flags.to_le_bytes());
    sys::crc32c(CRC_SEED, &data)
}

struct OffsetTable {
    slots: [OffsetSlot; ATS_MAX],
    generation: u64,
}

impl OffsetTable {
    fn new() -> Self {
        let mut t = Self {
            slots: [OffsetSlot::default(); ATS_MAX],
            generation: 0,
        };
        for base in 0..ATS_MAX {
            let flags = if base == ATS_RTC {
                FLAG_INITIALIZED | FLAG_VALID
            } else {
                0
            };
            t.slots[base] = OffsetSlot {
                offset_ms: 0,
                flags,
                crc32c: compute_slot_crc(base, 0, flags),
            };
        }
        t
    }

    fn write_offset(&mut self, base: usize, offset_ms: i64, set_flags: u32, clear_flags: u32) {
        if base >= ATS_MAX {
            return;
        }
        let new_flags = (self.slots[base].flags | set_flags) & !clear_flags;
        self.slots[base] = OffsetSlot {
            offset_ms,
            flags: new_flags,
            crc32c: compute_slot_crc(base, offset_ms, new_flags),
        };
        self.generation = self.generation.wrapping_add(1);
    }

    fn read_slot(&self, base: usize) -> Option<(i64, u32)> {
        if base >= ATS_MAX {
            return None;
        }
        let s = self.slots[base];
        let expected = compute_slot_crc(base, s.offset_ms, s.flags);
        if s.crc32c != expected {
            ylog_e!(
                TAG,
                "CRC32C mismatch on base={base} (stored=0x{:08x} expected=0x{expected:08x})",
                s.crc32c
            );
            return None;
        }
        Some((s.offset_ms, s.flags))
    }
}

fn days_from_civil(mut y: i64, m: u32, d: u32) -> i64 {
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let m_adj = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * m_adj + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn read_rtc_ms() -> Option<i64> {
    if let Ok(f) = fs::File::open(RTC_DEVICE_PATH) {
        let mut rt = RtcTime::default();
        if unsafe { sys::ioctl(f.as_raw_fd(), RTC_RD_TIME, &mut rt) } == 0
            && (0..=11).contains(&rt.tm_mon)
            && (1..=31).contains(&rt.tm_mday)
            && (0..=23).contains(&rt.tm_hour)
            && (0..=59).contains(&rt.tm_min)
            && (0..=60).contains(&rt.tm_sec)
        {
            let days = days_from_civil(rt.tm_year as i64 + 1900, (rt.tm_mon + 1) as u32, rt.tm_mday as u32);
            let secs = days * 86_400
                + (rt.tm_hour as i64) * 3600
                + (rt.tm_min as i64) * 60
                + (rt.tm_sec as i64);
            return Some(secs * 1000);
        }
    }
    let mut ts = Timespec::default();
    if unsafe { sys::clock_gettime(CLOCK_BOOTTIME, &mut ts) } == 0 {
        return Some((ts.tv_sec as i64) * 1000 + (ts.tv_nsec as i64) / 1_000_000);
    }
    None
}

fn set_system_tod_ms(epoch_ms: i64) -> bool {
    if !(MIN_VALID_EPOCH_MS..MAX_VALID_EPOCH_MS).contains(&epoch_ms) {
        ylog_w!(TAG, "Ignoring out-of-range TOD update: {epoch_ms} ms");
        return false;
    }
    let ts = Timespec {
        tv_sec: (epoch_ms / 1000) as _,
        tv_nsec: ((epoch_ms % 1000) * 1_000_000) as _,
    };
    unsafe { sys::clock_settime(CLOCK_REALTIME, &ts) == 0 }
}

fn unit_to_ms(unit: i32, value: u64) -> Option<i64> {
    match unit {
        TIME_STAMP | TIME_MSEC => Some(value as i64),
        TIME_SECS => (value as i64).checked_mul(1000),
        TIME_20MS_FRAME => (value as i64).checked_mul(20),
        _ => None,
    }
}

fn ms_to_unit(unit: i32, time_ms: i64) -> Option<u64> {
    let clamped = time_ms.max(0) as u64;
    match unit {
        TIME_STAMP | TIME_MSEC => Some(clamped),
        TIME_SECS => Some(clamped / 1000),
        TIME_20MS_FRAME => Some(clamped / 20),
        _ => None,
    }
}

fn load_persisted_offset(base: usize) -> Option<i64> {
    for dir in [DATA_TIME_DIR, PERSIST_TIME_DIR] {
        let path = format!("{dir}/ats_{base}");
        if let Ok(bytes) = fs::read(&path) {
            if bytes.len() == 8 {
                return Some(i64::from_ne_bytes(bytes.try_into().unwrap()));
            }
        }
    }
    None
}

fn persist_offset_atomic(base: usize, offset_ms: i64) -> bool {
    if base == ATS_RTC || base >= ATS_MAX {
        return false;
    }
    let _ = fs::create_dir_all(DATA_TIME_DIR);
    let pid = unsafe { sys::getpid() };
    let tmp_path = format!("{DATA_TIME_DIR}/.ats_{base}.tmp.{pid}");
    let dst_path = format!("{DATA_TIME_DIR}/ats_{base}");

    let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
    else {
        return false;
    };
    if f.write_all(&offset_ms.to_ne_bytes()).is_err() || f.sync_all().is_err() {
        let _ = fs::remove_file(&tmp_path);
        return false;
    }
    drop(f);
    if fs::rename(&tmp_path, &dst_path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return false;
    }
    if let Ok(dir) = fs::File::open(DATA_TIME_DIR) {
        unsafe {
            let _ = sys::fsync(dir.as_raw_fd());
        }
    }
    true
}

fn ind_msg_id_to_base(msg_id: u16) -> Option<usize> {
    match msg_id {
        0x0026 => Some(0),
        0x0027 => Some(1),
        0x0028 => Some(2),
        0x0029 => Some(3),
        0x002A => Some(4),
        0x002B => Some(5),
        0x002C => Some(6),
        0x002D => Some(7),
        0x002E => Some(8),
        0x002F => Some(9),
        0x0030 => Some(10),
        0x0031 => Some(11),
        0x0032 => Some(12),
        0x0033 => Some(17),
        _ => None,
    }
}

fn open_genoff_listener() -> Option<RawFd> {
    #[repr(C)]
    struct SockAddrUn {
        sun_family: u16,
        sun_path: [u8; 108],
    }
    let fd = unsafe { sys::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    addr.sun_path[0] = 0;
    addr.sun_path[1..1 + GENOFF_ABSTRACT_NAME.len()].copy_from_slice(GENOFF_ABSTRACT_NAME);
    let addrlen = (2 + 1 + GENOFF_ABSTRACT_NAME.len()) as u32;
    if unsafe { sys::bind(fd, (&addr as *const SockAddrUn).cast(), addrlen) } != 0
        || unsafe { sys::listen(fd, 16) } != 0
    {
        unsafe { sys::close(fd) };
        return None;
    }
    Some(fd)
}

#[derive(Clone, Copy)]
struct QmiServer {
    node: u32,
    port: u32,
}

struct TimeDaemon {
    offsets: OffsetTable,
    qmi_servers: Vec<QmiServer>,
    qmi_txn_id: u16,
    delta_time_enabled: bool,
}

impl TimeDaemon {
    fn new() -> Self {
        let delta_time_enabled = !matches!(
            sys::get_property("persist.vendor.delta_time.enable").as_deref(),
            Some("0" | "false" | "no")
        );
        let mut offsets = OffsetTable::new();
        for base in 1..ATS_MAX {
            if let Some(ms) = load_persisted_offset(base) {
                offsets.write_offset(base, ms, FLAG_INITIALIZED | FLAG_VALID | FLAG_PERSISTED, 0);
            } else {
                offsets.write_offset(base, 0, FLAG_INITIALIZED, 0);
            }
        }
        if let (Some(rtc_ms), Some((tod_off, tod_flags))) = (read_rtc_ms(), offsets.read_slot(ATS_TOD)) {
            if (tod_flags & FLAG_VALID) != 0 && tod_off > 0 {
                let candidate = rtc_ms.saturating_add(tod_off);
                let now = sys::realtime_ms();
                if (MIN_VALID_EPOCH_MS..MAX_VALID_EPOCH_MS).contains(&candidate) && candidate > now
                {
                    let _ = set_system_tod_ms(candidate);
                }
            }
        }
        Self {
            offsets,
            qmi_servers: Vec::with_capacity(8),
            qmi_txn_id: 0,
            delta_time_enabled,
        }
    }

    fn next_txn_id(&mut self) -> u16 {
        self.qmi_txn_id = self.qmi_txn_id.wrapping_add(1);
        if self.qmi_txn_id == 0 {
            self.qmi_txn_id = 1;
        }
        self.qmi_txn_id
    }

    fn send_qmi_turn_on_ind(&mut self, sock: &QrtrSocket, ep: QmiServer, mask: u32) {
        let mut buf = [0u8; 32];
        let txn = self.next_txn_id();
        if let Some(mut w) = QmiWriter::new(&mut buf, QMI_CTL_REQ, txn, QMI_TIME_TURN_ON_IND_REQ) {
            w.put_u32(0x01, mask);
            let n = w.finish();
            let _ = sock.send_to(ep.node, ep.port, &buf[..n], true);
        }
    }

    fn send_qmi_genoff_set(&mut self, sock: &QrtrSocket, ep: QmiServer, base: usize, off_ms: i64) {
        let mut buf = [0u8; 32];
        let txn = self.next_txn_id();
        if let Some(mut w) = QmiWriter::new(&mut buf, QMI_CTL_REQ, txn, QMI_TIME_GENOFF_SET_REQ) {
            w.put_u32(0x01, base as u32);
            w.put_u64(0x02, off_ms as u64);
            let n = w.finish();
            let _ = sock.send_to(ep.node, ep.port, &buf[..n], true);
        }
    }

    fn broadcast_qmi_genoff_set(&mut self, sock: Option<&QrtrSocket>, base: usize, off_ms: i64) {
        let Some(s) = sock else { return };
        let eps = self.qmi_servers.clone();
        for ep in eps {
            self.send_qmi_genoff_set(s, ep, base, off_ms);
        }
    }

    fn process_genoff(&mut self, pkt: &mut GenoffWirePacket, qrtr: Option<&QrtrSocket>) {
        pkt.result = -EINVAL;
        if pkt.base < 0 || (pkt.base as usize) >= ATS_MAX {
            return;
        }
        let base = pkt.base as usize;
        match pkt.operation {
            T_GET => {
                let Some(rtc_ms) = read_rtc_ms() else {
                    pkt.result = -EIO;
                    return;
                };
                let Some((off_ms, _)) = self.offsets.read_slot(base) else {
                    pkt.result = -EIO;
                    return;
                };
                let total = if base == ATS_RTC {
                    rtc_ms
                } else {
                    rtc_ms.saturating_add(off_ms)
                };
                let Some(val) = ms_to_unit(pkt.unit, total) else {
                    pkt.result = -EINVAL;
                    return;
                };
                pkt.value = val;
                pkt.result = 0;
            }
            T_SET => {
                if base == ATS_RTC {
                    pkt.result = -EPERM;
                    return;
                }
                let Some(target_ms) = unit_to_ms(pkt.unit, pkt.value) else {
                    pkt.result = -EINVAL;
                    return;
                };
                let Some(rtc_ms) = read_rtc_ms() else {
                    pkt.result = -EIO;
                    return;
                };
                let new_off = target_ms - rtc_ms;
                let persisted = persist_offset_atomic(base, new_off);
                let flg = FLAG_INITIALIZED | FLAG_VALID | if persisted { FLAG_PERSISTED } else { 0 };
                self.offsets.write_offset(base, new_off, flg, 0);
                if base == ATS_TOD {
                    let _ = set_system_tod_ms(target_ms);
                }
                self.broadcast_qmi_genoff_set(qrtr, base, new_off);
                pkt.result = 0;
            }
            T_IS_SET => {
                if let Some((_, flg)) = self.offsets.read_slot(base) {
                    pkt.value = u64::from((flg & FLAG_VALID) != 0);
                    pkt.result = 0;
                } else {
                    pkt.result = -EIO;
                }
            }
            T_DISABLE => {
                if let Some((off, _)) = self.offsets.read_slot(base) {
                    self.offsets.write_offset(base, off, FLAG_DISABLED, 0);
                }
                pkt.result = 0;
            }
            T_ENABLE => {
                if let Some((off, _)) = self.offsets.read_slot(base) {
                    self.offsets.write_offset(base, off, 0, FLAG_DISABLED);
                }
                pkt.result = 0;
            }
            _ => pkt.result = -EINVAL,
        }
    }

    fn handle_qrtr_packet(&mut self, sock: &QrtrSocket, port: u32, data: &[u8]) {
        if port == QRTR_PORT_CTRL {
            let Some(pkt) = QrtrCtrlPkt::from_le_bytes(data) else { return };
            if pkt.cmd == QRTR_TYPE_NEW_SERVER
                && pkt.arg0 == QMI_SERVICE_TIME
                && !(pkt.arg2 == 0 && pkt.arg3 == 0)
            {
                let ep = QmiServer { node: pkt.arg2, port: pkt.arg3 };
                if !self.qmi_servers.iter().any(|s| s.node == ep.node && s.port == ep.port) {
                    self.qmi_servers.push(ep);
                    ylog_i!(TAG, "QMI TIME (0x18) online: node={} port={}", ep.node, ep.port);
                    self.send_qmi_turn_on_ind(sock, ep, QMI_TIME_IND_MASK_DEFAULT);
                    if let Some((off, flg)) = self.offsets.read_slot(ATS_TOD) {
                        if (flg & FLAG_VALID) != 0 {
                            self.send_qmi_genoff_set(sock, ep, ATS_TOD, off);
                        }
                    }
                }
            } else if pkt.cmd == QRTR_TYPE_DEL_SERVER && pkt.arg0 == QMI_SERVICE_TIME {
                self.qmi_servers
                    .retain(|s| !(s.node == pkt.arg2 && s.port == pkt.arg3));
            }
            return;
        }

        let Some((hdr, payload)) = QmiHeader::decode(data) else { return };
        if hdr.ctl_flag == QMI_CTL_IND {
            let Some(base) = ind_msg_id_to_base(hdr.msg_id) else { return };
            let mut offset_raw = None;
            for (ty, val) in QmiTlvIter::new(payload) {
                if ty == 0x01 && val.len() >= 8 {
                    offset_raw = Some(i64::from_le_bytes(val[0..8].try_into().unwrap()));
                }
            }
            let Some(new_off) = offset_raw else { return };
            if let Some((_, flg)) = self.offsets.read_slot(base) {
                if (flg & FLAG_DISABLED) != 0 {
                    return;
                }
            }
            let persisted = base != ATS_RTC && persist_offset_atomic(base, new_off);
            let flg = FLAG_INITIALIZED | FLAG_VALID | if persisted { FLAG_PERSISTED } else { 0 };
            self.offsets.write_offset(base, new_off, flg, 0);
            if base == ATS_TOD && self.delta_time_enabled {
                if let Some(rtc_ms) = read_rtc_ms() {
                    let _ = set_system_tod_ms(rtc_ms.saturating_add(new_off));
                }
            }
        } else if hdr.ctl_flag == QMI_CTL_RESP && hdr.msg_id == QMI_TIME_GENOFF_GET_REQ {
            let mut base = None;
            let mut off = None;
            for (ty, val) in QmiTlvIter::new(payload) {
                if ty == 0x10 && val.len() >= 4 {
                    base = Some(u32::from_le_bytes(val[0..4].try_into().unwrap()) as usize);
                } else if ty == 0x11 && val.len() >= 8 {
                    off = Some(i64::from_le_bytes(val[0..8].try_into().unwrap()));
                }
            }
            if let (Some(b), Some(o)) = (base, off) {
                if b < ATS_MAX {
                    let persisted = b != ATS_RTC && persist_offset_atomic(b, o);
                    let flg =
                        FLAG_INITIALIZED | FLAG_VALID | if persisted { FLAG_PERSISTED } else { 0 };
                    self.offsets.write_offset(b, o, flg, 0);
                }
            }
        }
    }
}

fn main() -> ExitCode {
    let mut daemon = TimeDaemon::new();
    let Some(sig_fd) = sys::create_shutdown_signalfd() else {
        ylog_e!(TAG, "signalfd failed");
        return ExitCode::FAILURE;
    };
    let Some(listen_fd) = open_genoff_listener() else {
        ylog_e!(TAG, "bind(\\0time_genoff) failed");
        return ExitCode::FAILURE;
    };
    let qrtr = QrtrSocket::open(true).ok();
    if let Some(ref q) = qrtr {
        let _ = q.new_lookup(QMI_SERVICE_TIME, 0);
    }

    let epfd = unsafe { sys::epoll_create1(EPOLL_CLOEXEC) };
    if epfd < 0 {
        return ExitCode::FAILURE;
    }
    for fd in [Some(sig_fd), Some(listen_fd), qrtr.as_ref().map(QrtrSocket::as_raw_fd)]
        .into_iter()
        .flatten()
    {
        let mut ev = EpollEvent { events: EPOLLIN, data: fd as u64 };
        unsafe { let _ = sys::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev); }
    }

    ylog_i!(
        TAG,
        "Yasvara time_daemon (Rust) ready (genoff=\\0time_genoff, qrtr={})",
        if qrtr.is_some() { "active" } else { "inactive" }
    );

    let mut clients: HashMap<RawFd, ([u8; GenoffWirePacket::SIZE], usize)> = HashMap::new();
    let mut events = [EpollEvent::default(); 32];
    let mut qrtr_buf = [0u8; 512];
    let mut running = true;

    while running {
        let n = unsafe { sys::epoll_wait(epfd, events.as_mut_ptr(), events.len() as i32, -1) };
        if n < 0 {
            if sys::last_errno() == EINTR {
                continue;
            }
            break;
        }
        for e in &events[..n as usize] {
            let fd = e.data as RawFd;
            let mask = e.events;
            if fd == sig_fd {
                running = false;
            } else if fd == listen_fd {
                loop {
                    let cfd = unsafe {
                        sys::accept4(
                            listen_fd,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            SOCK_NONBLOCK | SOCK_CLOEXEC,
                        )
                    };
                    if cfd < 0 {
                        break;
                    }
                    let mut cev = EpollEvent { events: EPOLLIN | EPOLLRDHUP, data: cfd as u64 };
                    if unsafe { sys::epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &mut cev) } == 0 {
                        clients.insert(cfd, ([0u8; GenoffWirePacket::SIZE], 0));
                    } else {
                        unsafe { sys::close(cfd) };
                    }
                }
            } else if qrtr.as_ref().is_some_and(|q| q.as_raw_fd() == fd) {
                let q = qrtr.as_ref().unwrap();
                while let Ok((len, src)) = q.recv_from(&mut qrtr_buf, true) {
                    daemon.handle_qrtr_packet(q, src.sq_port, &qrtr_buf[..len]);
                }
            } else {
                let mut close_it = (mask & (EPOLLERR | EPOLLHUP)) != 0 && (mask & EPOLLIN) == 0;
                if !close_it {
                    if let Some((buf, rx_len)) = clients.get_mut(&fd) {
                        while *rx_len < GenoffWirePacket::SIZE {
                            let r = unsafe {
                                sys::recv(
                                    fd,
                                    buf[*rx_len..].as_mut_ptr().cast(),
                                    GenoffWirePacket::SIZE - *rx_len,
                                    MSG_DONTWAIT,
                                )
                            };
                            if r < 0 {
                                let err = sys::last_errno();
                                if err == EINTR {
                                    continue;
                                }
                                if err == EAGAIN {
                                    break;
                                }
                                close_it = true;
                                break;
                            } else if r == 0 {
                                close_it = true;
                                break;
                            } else {
                                *rx_len += r as usize;
                            }
                        }
                        if !close_it && (*rx_len == GenoffWirePacket::SIZE || *rx_len == 24) {
                            let is_java_24 = *rx_len == 24;
                            let mut pkt = if is_java_24 {
                                GenoffWirePacket {
                                    base: i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]),
                                    unit: i32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]),
                                    operation: i32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]),
                                    reserved: i32::from_ne_bytes([buf[12], buf[13], buf[14], buf[15]]),
                                    value: u64::from_ne_bytes([
                                        buf[16], buf[17], buf[18], buf[19],
                                        buf[20], buf[21], buf[22], buf[23],
                                    ]),
                                    result: i32::from_ne_bytes([buf[12], buf[13], buf[14], buf[15]]),
                                    pad: 0,
                                }
                            } else {
                                GenoffWirePacket::from_bytes(buf)
                            };
                            *rx_len = 0;
                            daemon.process_genoff(&mut pkt, qrtr.as_ref());
                            if is_java_24 {
                                // TimeServiceBroadcastReceiver sends 24B (result@12, value@16)
                                // and reads up to BYTES_TO_RECEIVE = 28B.
                                let mut out = [0u8; 28];
                                out[0..4].copy_from_slice(&pkt.base.to_ne_bytes());
                                out[4..8].copy_from_slice(&pkt.unit.to_ne_bytes());
                                out[8..12].copy_from_slice(&pkt.operation.to_ne_bytes());
                                out[12..16].copy_from_slice(&pkt.result.to_ne_bytes());
                                out[16..24].copy_from_slice(&pkt.value.to_ne_bytes());
                                out[24..28].copy_from_slice(&pkt.result.to_ne_bytes());
                                unsafe {
                                    let _ = sys::send(fd, out.as_ptr().cast(), out.len(), MSG_NOSIGNAL);
                                }
                            } else {
                                let out = pkt.to_bytes();
                                unsafe {
                                    let _ = sys::send(fd, out.as_ptr().cast(), out.len(), MSG_NOSIGNAL);
                                }
                            }
                            if (mask & EPOLLRDHUP) != 0 {
                                close_it = true;
                            }
                        }
                    }
                }
                if close_it {
                    unsafe {
                        let _ = sys::epoll_ctl(epfd, EPOLL_CTL_DEL, fd, std::ptr::null_mut());
                        sys::close(fd);
                    }
                    clients.remove(&fd);
                }
            }
        }
    }

    for (cfd, _) in clients.drain() {
        unsafe { sys::close(cfd) };
    }
    unsafe {
        sys::close(listen_fd);
        sys::close(sig_fd);
        sys::close(epfd);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_genoff_wire_protocol_abi_constants() {
        // Must match Ghidra-verified libtime_genoff.so & libdrmtime.so wire ABI.
        assert_eq!(TIME_STAMP, 0);
        assert_eq!(TIME_MSEC, 1);
        assert_eq!(TIME_SECS, 2);
        assert_eq!(TIME_JULIAN, 3);
        assert_eq!(TIME_20MS_FRAME, 4);
        assert_eq!(ATS_MAX, 19);
        assert_eq!(ATS_INVALID, 18);

        // Verify no 1,000x unit swap regression: wire unit=1 (TIME_MSEC) is 1:1 ms.
        assert_eq!(unit_to_ms(TIME_MSEC, 1_700_000_000_123), Some(1_700_000_000_123));
        assert_eq!(unit_to_ms(TIME_SECS, 1_700_000_000), Some(1_700_000_000_000));
        assert_eq!(unit_to_ms(TIME_JULIAN, 1_700_000_000), None);
        assert_eq!(unit_to_ms(TIME_20MS_FRAME, 50), Some(1_000));

        assert_eq!(ms_to_unit(TIME_MSEC, 1_700_000_000_999), Some(1_700_000_000_999));
        assert_eq!(ms_to_unit(TIME_SECS, 1_700_000_000_999), Some(1_700_000_000));
        assert_eq!(ms_to_unit(TIME_JULIAN, 1_700_000_000_999), None);
        assert_eq!(ms_to_unit(TIME_20MS_FRAME, 1_000), Some(50));
    }

    #[test]
    fn test_genoff_wire_packet_and_offset_crc() {
        assert_eq!(std::mem::size_of::<GenoffWirePacket>(), 32);
        let pkt = GenoffWirePacket {
            base: ATS_TOD as i32,
            unit: TIME_MSEC,
            operation: T_GET,
            reserved: 0,
            value: 1_700_000_000_000,
            result: 0,
            pad: 0,
        };
        assert_eq!(GenoffWirePacket::from_bytes(&pkt.to_bytes()), pkt);

        let mut table = OffsetTable::new();
        table.write_offset(ATS_TOD, 123_456, FLAG_INITIALIZED | FLAG_VALID, 0);
        assert_eq!(table.read_slot(ATS_TOD), Some((123_456, FLAG_INITIALIZED | FLAG_VALID)));

        // base == 18 (ATS_INVALID) is valid in libtime_genoff.so (base <= 0x12).
        table.write_offset(ATS_INVALID, 999, FLAG_INITIALIZED | FLAG_VALID, 0);
        assert_eq!(table.read_slot(ATS_INVALID), Some((999, FLAG_INITIALIZED | FLAG_VALID)));
        assert_eq!(table.read_slot(ATS_MAX), None);

        // Unix epoch 1970-01-01 == day 0
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 12, 17), 20804);
    }

    #[test]
    fn test_process_genoff_roundtrip_msec_and_base_18() {
        let mut daemon = TimeDaemon {
            offsets: OffsetTable::new(),
            qmi_servers: Vec::new(),
            qmi_txn_id: 0,
            delta_time_enabled: false,
        };

        // Initially ATS_UTC (13) is not set.
        let mut pkt = GenoffWirePacket {
            base: ATS_UTC as i32,
            unit: TIME_MSEC,
            operation: T_IS_SET,
            reserved: 0,
            value: 0,
            result: -1,
            pad: 0,
        };
        daemon.process_genoff(&mut pkt, None);
        assert_eq!(pkt.result, 0);
        assert_eq!(pkt.value, 0);

        // T_SET with wire unit=1 (TIME_MSEC) must store millisecond timestamp without 1000x scaling.
        let target_ms: u64 = 1_750_000_000_500;
        let mut set_pkt = GenoffWirePacket {
            base: ATS_UTC as i32,
            unit: TIME_MSEC,
            operation: T_SET,
            reserved: 0,
            value: target_ms,
            result: -1,
            pad: 0,
        };
        daemon.process_genoff(&mut set_pkt, None);
        assert_eq!(set_pkt.result, 0);

        // T_IS_SET now returns 1.
        let mut is_set_pkt = GenoffWirePacket {
            base: ATS_UTC as i32,
            unit: TIME_MSEC,
            operation: T_IS_SET,
            reserved: 0,
            value: 0,
            result: -1,
            pad: 0,
        };
        daemon.process_genoff(&mut is_set_pkt, None);
        assert_eq!(is_set_pkt.result, 0);
        assert_eq!(is_set_pkt.value, 1);

        // T_GET returns ~target_ms (within 5 seconds of wall/boottime jitter).
        let mut get_pkt = GenoffWirePacket {
            base: ATS_UTC as i32,
            unit: TIME_MSEC,
            operation: T_GET,
            reserved: 0,
            value: 0,
            result: -1,
            pad: 0,
        };
        daemon.process_genoff(&mut get_pkt, None);
        assert_eq!(get_pkt.result, 0);
        assert!(
            get_pkt.value.abs_diff(target_ms) < 5_000,
            "expected ~{target_ms} ms, got {} ms",
            get_pkt.value
        );

        // base=18 (0x12) accepted; base=19 and base=-1 rejected with -EINVAL.
        let mut b18 = GenoffWirePacket {
            base: 18,
            unit: TIME_MSEC,
            operation: T_IS_SET,
            reserved: 0,
            value: 0,
            result: -1,
            pad: 0,
        };
        daemon.process_genoff(&mut b18, None);
        assert_eq!(b18.result, 0);

        let mut b19 = GenoffWirePacket {
            base: 19,
            unit: TIME_MSEC,
            operation: T_IS_SET,
            reserved: 0,
            value: 0,
            result: -1,
            pad: 0,
        };
        daemon.process_genoff(&mut b19, None);
        assert_eq!(b19.result, -EINVAL);

        let mut bneg = GenoffWirePacket {
            base: -1,
            unit: TIME_MSEC,
            operation: T_GET,
            reserved: 0,
            value: 0,
            result: -1,
            pad: 0,
        };
        daemon.process_genoff(&mut bneg, None);
        assert_eq!(bneg.result, -EINVAL);
    }
}
