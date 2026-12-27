// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Transport layer, refcounted `Diag_LSM_Init`/`Diag_LSM_DeInit`, handshake drain, lazy
//! `poll([diag_fd, shutdown_efd])` RX thread, and bounded non-blocking ioctl demux.
//!
//! Eliminates every stock `libdiag.so` hazard:
//! - Zero `sigprocmask(SIG_BLOCK, {SIGUSR2})` signal mask mutation.
//! - Zero 100 KiB `memset()` per `read()`.
//! - Zero untimed `pthread_cond_wait` deadlocks against `yasvara-diagd`.
//! - Zero permanent background threads when masks are empty and no tables/callbacks/DCI are active.

use alloc::vec;
use core::ffi::{c_char, c_int, c_ulong, c_void};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use crate::abi::{
    Boolean, DCI_BUFFERING_STATUS_TYPE, DCI_DATA_TYPE, DCI_EVENT_MASKS_TYPE,
    DCI_EVENT_STATUS_RSP_TYPE, DCI_HEALTH_STATS_RSP_TYPE, DCI_LOG_MASKS_TYPE,
    DCI_LOG_STATUS_RSP_TYPE, DCI_PKT_TYPE, DCI_REG_CLIENT_RSP_TYPE, DCI_RX_DATA_TYPE,
    DCI_SUPPORT_RSP_TYPE, DBG_MASK_UPDATE_TYPE, DEBUG_ALL_RSP_TYPE, DEINIT_TYPE,
    DELAYED_RSP_ID_RSP_TYPE,
    DIAG_DCI_NO_ERROR, DIAG_IOCTL_BUFFERING_DRAIN_IMMEDIATE, DIAG_IOCTL_COMMAND_DEREG,
    DIAG_IOCTL_COMMAND_REG, DIAG_IOCTL_CONFIG_BUFFERING_TX_MODE, DIAG_IOCTL_DCI_CLEAR_EVENTS,
    DIAG_IOCTL_DCI_CLEAR_LOGS, DIAG_IOCTL_DCI_DEINIT, DIAG_IOCTL_DCI_DRAIN_IMMEDIATE,
    DIAG_IOCTL_DCI_EVENT_STATUS, DIAG_IOCTL_DCI_HEALTH_STATS, DIAG_IOCTL_DCI_LOG_STATUS,
    DIAG_IOCTL_DCI_REG, DIAG_IOCTL_DCI_SUPPORT, DIAG_IOCTL_GET_DELAYED_RSP_ID,
    DIAG_IOCTL_GET_REAL_TIME, DIAG_IOCTL_HDLC_TOGGLE, DIAG_IOCTL_HDLC_TOGGLE_MDM,
    DIAG_IOCTL_LSM_DEINIT, DIAG_IOCTL_QUERY_CON_ALL, DIAG_IOCTL_QUERY_DEBUG_ALL,
    DIAG_IOCTL_QUERY_MD_PID, DIAG_IOCTL_QUERY_REG_TABLE, DIAG_IOCTL_REGISTER_CALLBACK,
    DIAG_IOCTL_REMOTE_DEV, DIAG_IOCTL_SET_DBG_MASK, DIAG_IOCTL_SET_OVERRIDE_PID,
    DIAG_IOCTL_SWITCH_LOGGING, DIAG_IOCTL_UPDATE_QDSS_ETR1_SUP,
    DIAG_IOCTL_VOTE_DCI_BUFFERING_MODE, DIAG_IOCTL_VOTE_REAL_TIME, EVENT_MASKS_TYPE, FALSE,
    HDLC_SUPPORT_TYPE, LOG_MASKS_TYPE, MSG_MASKS_TYPE, PKT_REQ_TYPE, QUERY_CON_ALL_RSP_TYPE,
    QUERY_MD_PID_RSP_TYPE, REAL_TIME_STATUS_RSP_TYPE, REGISTER_CB_RSP_TYPE, REG_TABLE_RSP_TYPE,
    REMOTE_DEV_RSP_TYPE, SWITCH_LOGGING_RSP_TYPE, TIMEOUT_CFG_TYPE, TIMESTAMP_SWITCH_TYPE, TRUE,
    USER_SPACE_RX_DATA_TYPE, WIRE_OP_COMMAND_DEREG, WIRE_OP_COMMAND_REG, WIRE_OP_REMOTE_DEV,
};
use crate::sys::{
    self, PollFd, PthreadT, RawCondCell, RawMutexCell, SockAddrUn, AF_UNIX, EAGAIN, EFD_CLOEXEC,
    EFD_NONBLOCK, EINTR, EINVAL, ENOENT, MSG_DONTWAIT, MSG_NOSIGNAL, O_CLOEXEC, O_RDWR, POLLERR,
    POLLHUP, POLLIN, POLLNVAL, SOCK_CLOEXEC, SOCK_SEQPACKET,
};
use crate::{dci, hdlc_buf, masks, pkt, pool, time_ts};

/// Default bounded wait for synchronous daemon ioctl replies (25 ms — never deadlocks `yasvara-diagd`).
const IOCTL_REPLY_TIMEOUT_MS: u32 = 25;

/// Heap RX buffer size allocated ONLY when the lazy RX thread actually starts (zero static `.bss`!).
const RX_THREAD_BUF_SIZE: usize = 32_768;

// Exported ABI globals kept in sync with internal atomics.
#[no_mangle]
pub static mut diag_fd: c_int = -1;
#[no_mangle]
pub static mut diag_use_dev_node: c_int = 0;
#[no_mangle]
pub static mut diag_disable_console: c_int = 1;

static DIAG_FD_ATOMIC: AtomicI32 = AtomicI32::new(-1);
static USE_DEV_NODE: AtomicBool = AtomicBool::new(false);

static INIT_LOCK: RawMutexCell = RawMutexCell::new();
static INIT_COUNT: AtomicU32 = AtomicU32::new(0);
static SYNC_MASK: AtomicU32 = AtomicU32::new(0);
static TS_SWITCH_SEEN: AtomicBool = AtomicBool::new(false);
static DIAG_LIB_DBG_MASK: AtomicU32 = AtomicU32::new(0);

// Per-subsystem write retry timeouts (microseconds; stock default = 1000 us).
static MSG_TIMEOUT_US: AtomicU32 = AtomicU32::new(1000);
static LOG_TIMEOUT_US: AtomicU32 = AtomicU32::new(1000);
static EVENT_TIMEOUT_US: AtomicU32 = AtomicU32::new(1000);

// Lazy RX thread management (poll([diag_fd, shutdown_efd]) — ZERO SIGUSR2!).
static RX_LOCK: RawMutexCell = RawMutexCell::new();
static RX_RUNNING: AtomicBool = AtomicBool::new(false);
static RX_THREAD_HDL: AtomicU32 = AtomicU32::new(0); // flag for joinable handle stored below
static mut RX_PTHREAD: PthreadT = 0;
static SHUTDOWN_EFD: AtomicI32 = AtomicI32::new(-1);

// Tracks opcodes that timed out against a silent daemon (`yasvara-diagd`) so repeated calls
// return immediately (< 100 ns) without burning another 25 ms timeout.
static SILENT_OPCODES: AtomicU32 = AtomicU32::new(0);

const SILENT_BIT_REMOTE_DEV: u32 = 1 << 0;
const SILENT_BIT_DCI_SUPPORT: u32 = 1 << 1;
const SILENT_BIT_DCI_REG: u32 = 1 << 2;
const SILENT_BIT_DCI_HEALTH: u32 = 1 << 3;
const SILENT_BIT_DCI_LOG_STATUS: u32 = 1 << 4;
const SILENT_BIT_DCI_EVENT_STATUS: u32 = 1 << 5;
const SILENT_BIT_REAL_TIME: u32 = 1 << 6;
const SILENT_BIT_REG_CB: u32 = 1 << 7;
const SILENT_BIT_CON_ALL: u32 = 1 << 8;
const SILENT_BIT_MD_PID: u32 = 1 << 9;

// Single bounded reply waiter demuxed by the RX thread (never races a second `read()`).
static REPLY_LOCK: RawMutexCell = RawMutexCell::new();
static REPLY_COND: RawCondCell = RawCondCell::new();

struct ReplyInbox {
    expecting_type: u32,
    received: bool,
    len: usize,
    data: [u8; 64],
}

impl ReplyInbox {
    const fn new() -> Self {
        Self {
            expecting_type: 0,
            received: false,
            len: 0,
            data: [0u8; 64],
        }
    }
}

static mut REPLY_INBOX: ReplyInbox = ReplyInbox::new();

// Test-only custom transport fd injection (so host tests run against real SOCK_SEQPACKET pairs).
#[cfg(test)]
static TEST_INJECTED_FD: AtomicI32 = AtomicI32::new(-1);

#[cfg(test)]
pub fn test_set_injected_fd(fd: c_int) {
    TEST_INJECTED_FD.store(fd, Ordering::SeqCst);
}

#[inline]
pub fn current_fd() -> c_int {
    DIAG_FD_ATOMIC.load(Ordering::Acquire)
}

#[inline]
pub fn is_connected() -> bool {
    current_fd() >= 0
}

#[inline]
pub fn use_dev_node() -> bool {
    USE_DEV_NODE.load(Ordering::Acquire)
}

#[inline]
fn set_fd_state(fd: c_int, dev_node: bool) {
    DIAG_FD_ATOMIC.store(fd, Ordering::Release);
    USE_DEV_NODE.store(dev_node, Ordering::Release);
    unsafe {
        diag_fd = fd;
        diag_use_dev_node = if dev_node { 1 } else { 0 };
    }
}

pub fn set_msg_timeout_us(us: u32) {
    MSG_TIMEOUT_US.store(us, Ordering::Release);
}

pub fn set_log_timeout_us(us: u32) {
    LOG_TIMEOUT_US.store(us, Ordering::Release);
}

pub fn set_event_timeout_us(us: u32) {
    EVENT_TIMEOUT_US.store(us, Ordering::Release);
}

pub fn set_dbg_mask(mask: u32) {
    DIAG_LIB_DBG_MASK.store(mask, Ordering::Release);
}

pub fn get_sync_mask() -> u32 {
    SYNC_MASK.load(Ordering::Acquire)
}

pub fn update_sync_mask(bit: u32) {
    SYNC_MASK.fetch_or(bit, Ordering::AcqRel);
}

pub fn mask_sync_initialize() {
    SYNC_MASK.store(0, Ordering::Release);
    TS_SWITCH_SEEN.store(false, Ordering::Release);
}

pub fn do_mask_sync() -> c_int {
    // Handshake is drained synchronously in `Diag_LSM_Init`; if already synced return 1.
    if get_sync_mask() == 7 {
        return 1;
    }
    let fd = current_fd();
    if fd >= 0 && !use_dev_node() && !RX_RUNNING.load(Ordering::Acquire) {
        drain_initial_handshake(fd);
    }
    if get_sync_mask() == 7 {
        1
    } else {
        0
    }
}

// ============================================================================
// Socket Open (`diag_lsm_comm_open`: `/dev/diag` -> 108-NUL `AF_UNIX` `SOCK_SEQPACKET`)
// ============================================================================

/// Constructs the exact 110-byte `sockaddr_un` with 108 NUL bytes in `sun_path` matching
/// `yasvara-diagd` and stock Qualcomm `diag-router` bit-for-bit.
#[inline]
pub fn build_diag_sockaddr_un() -> (SockAddrUn, u32) {
    let addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    (addr, size_of::<SockAddrUn>() as u32)
}

/// Opens `/dev/diag` (`O_RDWR | O_CLOEXEC`), falling back on `ENOENT` to
/// `socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)` connected to the 108-NUL abstract socket.
pub fn diag_lsm_comm_open() -> c_int {
    #[cfg(test)]
    {
        let injected = TEST_INJECTED_FD.swap(-1, Ordering::SeqCst);
        if injected >= 0 {
            set_fd_state(injected, false);
            return injected;
        }
    }

    const DEV_DIAG: &[u8] = b"/dev/diag\0";
    let fd = unsafe { sys::open(DEV_DIAG.as_ptr() as *const c_char, O_RDWR | O_CLOEXEC) };
    if fd >= 0 {
        set_fd_state(fd, true);
        return fd;
    }

    if sys::last_errno() != ENOENT {
        return -1;
    }

    let sock = unsafe { sys::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return -1;
    }

    let (addr, addrlen) = build_diag_sockaddr_un();
    if unsafe { sys::connect(sock, (&addr as *const SockAddrUn).cast(), addrlen) } < 0 {
        unsafe { sys::close(sock) };
        return -1;
    }

    set_fd_state(sock, false);
    sock
}

// ============================================================================
// Client -> Daemon Writes (`diag_lsm_comm_write` / `diag_send_data`)
// ============================================================================

/// Writes a raw binary frame to `fd`.
///
/// Exact stock ABI return value:
/// - Returns `0x3e9` (`1001` = `DIAG_DCI_NO_ERROR`) when `*(u32*)buf == 0x40` (`DCI_DATA_TYPE`).
/// - Returns `0` for all other `data_type` values on success.
/// - Returns `-1` on error.
pub unsafe fn diag_lsm_comm_write_flags(
    fd: c_int,
    buf: *const u8,
    len: usize,
    flags: c_int,
) -> c_int {
    if fd < 0 || buf.is_null() || len == 0 {
        return -1;
    }
    let data_type = if len >= 4 {
        u32::from_le_bytes([*buf, *buf.add(1), *buf.add(2), *buf.add(3)])
    } else {
        0
    };

    if use_dev_node() {
        let rc = sys::write(fd, buf.cast(), len);
        if rc < 0 {
            return -1;
        }
        return if data_type == DCI_DATA_TYPE {
            DIAG_DCI_NO_ERROR
        } else {
            0
        };
    }

    let rc = sys::sendto(fd, buf.cast(), len, flags | MSG_NOSIGNAL, ptr::null(), 0);
    if rc < 0 {
        return -1;
    }
    if data_type == DCI_DATA_TYPE {
        DIAG_DCI_NO_ERROR
    } else {
        0
    }
}

#[inline]
pub unsafe fn diag_lsm_comm_write(fd: c_int, buf: *const u8, len: usize) -> c_int {
    diag_lsm_comm_write_flags(fd, buf, len, 0)
}

/// Non-blocking write for `log` / `msg` / `event` hot paths (`MSG_DONTWAIT`).
#[inline]
pub unsafe fn write_nonblock(buf: &[u8]) -> c_int {
    let fd = current_fd();
    if fd < 0 {
        return -1;
    }
    diag_lsm_comm_write_flags(fd, buf.as_ptr(), buf.len(), MSG_DONTWAIT)
}

/// Blocking write for `diagpkt` / `DCI` / `diag_send_data`.
#[inline]
pub unsafe fn write_blocking(buf: &[u8]) -> c_int {
    let fd = current_fd();
    if fd < 0 {
        return -EINVAL;
    }
    diag_lsm_comm_write_flags(fd, buf.as_ptr(), buf.len(), 0)
}

// ============================================================================
// Daemon -> Client Frame Dispatcher (Shared by Handshake Drain & Lazy RX Thread)
// ============================================================================

/// Delivers a reply frame payload to a waiting `send_ioctl_and_wait` caller if matched.
fn deliver_reply_if_expected(data_type: u32, payload: &[u8]) {
    unsafe {
        REPLY_LOCK.lock();
        let inbox = &mut *ptr::addr_of_mut!(REPLY_INBOX);
        if inbox.expecting_type == data_type && !inbox.received {
            let n = payload.len().min(inbox.data.len());
            if n > 0 {
                ptr::copy_nonoverlapping(payload.as_ptr(), inbox.data.as_mut_ptr(), n);
            }
            inbox.len = n;
            inbox.received = true;
            REPLY_COND.broadcast();
        }
        REPLY_LOCK.unlock();
    }
}

/// Processes a single complete `SOCK_SEQPACKET` / `/dev/diag` frame from the daemon.
/// Returns `true` if `DEINIT_TYPE` (`0x10`) was received and the RX thread should exit.
pub fn dispatch_rx_frame(frame: &[u8]) -> bool {
    if frame.len() < 4 {
        return false;
    }
    let data_type = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let payload = &frame[4..];

    match data_type {
        MSG_MASKS_TYPE => {
            masks::update_msg_mask(payload);
            update_sync_mask(1);
        }
        LOG_MASKS_TYPE => {
            masks::update_log_mask(payload);
            update_sync_mask(2);
        }
        EVENT_MASKS_TYPE => {
            masks::update_event_mask(payload);
            update_sync_mask(4);
        }
        PKT_REQ_TYPE => {
            unsafe {
                pkt::process_request(payload.as_ptr(), payload.len() as u32, PKT_REQ_TYPE as i32);
            }
        }
        DEINIT_TYPE => {
            deliver_reply_if_expected(DEINIT_TYPE, payload);
            return true;
        }
        USER_SPACE_RX_DATA_TYPE => {
            hdlc_buf::dispatch_user_space_data(payload);
        }
        DCI_RX_DATA_TYPE => {
            dci::process_rx_data(payload);
        }
        DCI_LOG_MASKS_TYPE => {
            masks::update_dci_log_mask(payload);
        }
        DCI_EVENT_MASKS_TYPE => {
            masks::update_dci_event_mask(payload);
        }
        DCI_PKT_TYPE => {
            unsafe {
                pkt::process_request(payload.as_ptr(), payload.len() as u32, DCI_PKT_TYPE as i32);
            }
        }
        HDLC_SUPPORT_TYPE if !payload.is_empty() => {
            hdlc_buf::set_hdlc_disabled(payload[0] != 0);
        }
        DCI_BUFFERING_STATUS_TYPE if payload.len() >= 8 => {
            let proc_id = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let status = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            dci::notify_buffering_status(proc_id, status);
        }
        TIMESTAMP_SWITCH_TYPE => {
            if payload.len() >= 4 {
                let ts_sw = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                time_ts::set_timestamp_switch(ts_sw);
            }
            TS_SWITCH_SEEN.store(true, Ordering::Release);
        }
        TIMEOUT_CFG_TYPE if payload.len() >= 8 => {
            let msg_ms = u16::from_le_bytes([payload[2], payload[3]]) as u32;
            let log_ms = u16::from_le_bytes([payload[4], payload[5]]) as u32;
            let evt_ms = u16::from_le_bytes([payload[6], payload[7]]) as u32;
            if msg_ms > 0 {
                set_msg_timeout_us(msg_ms.saturating_mul(1000));
            }
            if log_ms > 0 {
                set_log_timeout_us(log_ms.saturating_mul(1000));
            }
            if evt_ms > 0 {
                set_event_timeout_us(evt_ms.saturating_mul(1000));
            }
        }
        DBG_MASK_UPDATE_TYPE if payload.len() >= 4 => {
            let m = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            set_dbg_mask(m);
        }
        DELAYED_RSP_ID_RSP_TYPE
        | REMOTE_DEV_RSP_TYPE
        | QUERY_CON_ALL_RSP_TYPE
        | DCI_REG_CLIENT_RSP_TYPE
        | QUERY_MD_PID_RSP_TYPE
        | DCI_SUPPORT_RSP_TYPE
        | REGISTER_CB_RSP_TYPE
        | DCI_HEALTH_STATS_RSP_TYPE
        | DCI_LOG_STATUS_RSP_TYPE
        | SWITCH_LOGGING_RSP_TYPE
        | DCI_EVENT_STATUS_RSP_TYPE
        | REAL_TIME_STATUS_RSP_TYPE
        | REG_TABLE_RSP_TYPE
        | DEBUG_ALL_RSP_TYPE => {
            // Daemon responded to a query opcode -> clear silent hint!
            SILENT_OPCODES.store(0, Ordering::Release);
            deliver_reply_if_expected(data_type, payload);
        }
        _ => {}
    }

    false
}

/// Synchronously drains the initial 4-frame startup handshake from `yasvara-diagd` / `diag-router`
/// without spawning a background thread when masks are empty.
fn drain_initial_handshake(fd: c_int) {
    let mut stack_buf = [0u8; 4096];
    for step in 0..8 {
        let timeout_ms = if get_sync_mask() == 7 && TS_SWITCH_SEEN.load(Ordering::Acquire) {
            break;
        } else if get_sync_mask() == 7 {
            5
        } else if step == 0 {
            50
        } else {
            15
        };

        let mut pfd = PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        let ready = unsafe { sys::poll(&mut pfd, 1, timeout_ms) };
        if ready <= 0 {
            break;
        }
        if (pfd.revents & POLLIN) == 0 {
            break;
        }
        let n = unsafe {
            sys::recv(
                fd,
                stack_buf.as_mut_ptr().cast(),
                stack_buf.len(),
                MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            break;
        }
        if dispatch_rx_frame(&stack_buf[..n as usize]) {
            break;
        }
    }
}

// ============================================================================
// Lazy RX Thread (`poll([diag_fd, shutdown_efd])`, ZERO SIGUSR2, ZERO 100KB memset)
// ============================================================================

extern "C" fn rx_thread_entry(_arg: *mut c_void) -> *mut c_void {
    let mut rx_buf = vec![0u8; RX_THREAD_BUF_SIZE];

    loop {
        if !RX_RUNNING.load(Ordering::Acquire) {
            break;
        }
        let fd = current_fd();
        let efd = SHUTDOWN_EFD.load(Ordering::Acquire);
        if fd < 0 || efd < 0 {
            break;
        }

        let mut pfds = [
            PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: efd,
                events: POLLIN,
                revents: 0,
            },
        ];

        let ready = unsafe { sys::poll(pfds.as_mut_ptr(), 2, -1) };
        if ready < 0 {
            if sys::last_errno() == EINTR {
                continue;
            }
            break;
        }

        // Shutdown eventfd signaled -> exit cleanly!
        if (pfds[1].revents & POLLIN) != 0 {
            let mut val: u64 = 0;
            unsafe {
                let _ = sys::read(efd, (&mut val as *mut u64).cast(), size_of::<u64>());
            }
            break;
        }

        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0
            && (pfds[0].revents & POLLIN) == 0
        {
            break;
        }

        if (pfds[0].revents & POLLIN) != 0 {
            // NO 100KB memset before read — slice strictly by returned byte count `n`!
            let n = if use_dev_node() {
                unsafe { sys::read(fd, rx_buf.as_mut_ptr().cast(), rx_buf.len()) }
            } else {
                unsafe {
                    sys::recv(
                        fd,
                        rx_buf.as_mut_ptr().cast(),
                        rx_buf.len(),
                        MSG_DONTWAIT,
                    )
                }
            };

            if n > 0 {
                if dispatch_rx_frame(&rx_buf[..n as usize]) {
                    break;
                }
            } else if n == 0 {
                break;
            } else {
                let err = sys::last_errno();
                if err == EINTR || err == EAGAIN {
                    continue;
                }
                break;
            }
        }
    }

    RX_RUNNING.store(false, Ordering::Release);
    ptr::null_mut()
}

/// Lazily spawns the single RX thread if connected and not already running.
pub fn ensure_rx_thread() -> bool {
    if RX_RUNNING.load(Ordering::Acquire) {
        return true;
    }
    if current_fd() < 0 {
        return false;
    }

    unsafe {
        RX_LOCK.lock();
        if RX_RUNNING.load(Ordering::Acquire) {
            RX_LOCK.unlock();
            return true;
        }

        // Clean up any previously exited thread handle before creating a new one.
        if RX_THREAD_HDL.swap(0, Ordering::AcqRel) != 0 {
            let hdl = ptr::read(ptr::addr_of!(RX_PTHREAD));
            let _ = sys::pthread_join(hdl, ptr::null_mut());
        }
        let old_efd = SHUTDOWN_EFD.swap(-1, Ordering::AcqRel);
        if old_efd >= 0 {
            let _ = sys::close(old_efd);
        }

        let efd = sys::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if efd < 0 {
            RX_LOCK.unlock();
            return false;
        }
        SHUTDOWN_EFD.store(efd, Ordering::Release);
        RX_RUNNING.store(true, Ordering::Release);

        let mut tid: PthreadT = 0;
        let rc = sys::pthread_create(&mut tid, ptr::null(), rx_thread_entry, ptr::null_mut());
        if rc != 0 {
            RX_RUNNING.store(false, Ordering::Release);
            let _ = sys::close(efd);
            SHUTDOWN_EFD.store(-1, Ordering::Release);
            RX_LOCK.unlock();
            return false;
        }

        ptr::write(ptr::addr_of_mut!(RX_PTHREAD), tid);
        RX_THREAD_HDL.store(1, Ordering::Release);
        RX_LOCK.unlock();
        true
    }
}

/// Signals `shutdown_efd` and joins the RX thread cleanly (zero signals, zero hang).
fn stop_rx_thread() {
    unsafe {
        RX_LOCK.lock();
        RX_RUNNING.store(false, Ordering::Release);
        let efd = SHUTDOWN_EFD.load(Ordering::Acquire);
        if efd >= 0 {
            let one: u64 = 1;
            let _ = sys::write(efd, (&one as *const u64).cast(), size_of::<u64>());
        }
        let has_hdl = RX_THREAD_HDL.swap(0, Ordering::AcqRel) != 0;
        let hdl = ptr::read(ptr::addr_of!(RX_PTHREAD));
        RX_LOCK.unlock();

        if has_hdl {
            let _ = sys::pthread_join(hdl, ptr::null_mut());
        }

        let efd_close = SHUTDOWN_EFD.swap(-1, Ordering::AcqRel);
        if efd_close >= 0 {
            let _ = sys::close(efd_close);
        }
    }
}

// ============================================================================
// Bounded Request-Reply IOCTL Translation (`diag_lsm_comm_ioctl`)
// ============================================================================

/// Sends a wire ioctl frame `[u32 opcode][payload]` and waits (bounded!) for `expected_rsp_type`.
/// Returns `Some(payload_len)` with bytes copied to `out_buf`, or `None` on timeout/error.
fn send_ioctl_and_wait(
    fd: c_int,
    wire_frame: &[u8],
    expected_rsp_type: u32,
    silent_bit: u32,
    timeout_ms: u32,
    out_buf: &mut [u8],
) -> Option<usize> {
    if silent_bit != 0 && (SILENT_OPCODES.load(Ordering::Acquire) & silent_bit) != 0 {
        return None;
    }

    // Ensure the single RX thread is running before sending so the reply is never missed or raced.
    if !ensure_rx_thread() {
        return None;
    }

    unsafe {
        REPLY_LOCK.lock();
        REPLY_COND.ensure_init_monotonic();
        {
            let inbox = &mut *ptr::addr_of_mut!(REPLY_INBOX);
            inbox.expecting_type = expected_rsp_type;
            inbox.received = false;
            inbox.len = 0;
        }

        let sent = sys::sendto(
            fd,
            wire_frame.as_ptr().cast(),
            wire_frame.len(),
            MSG_NOSIGNAL,
            ptr::null(),
            0,
        );
        if sent < 0 {
            (*ptr::addr_of_mut!(REPLY_INBOX)).expecting_type = 0;
            REPLY_LOCK.unlock();
            return None;
        }

        loop {
            if ptr::read_volatile(ptr::addr_of!((*ptr::addr_of!(REPLY_INBOX)).received)) {
                break;
            }
            if !REPLY_COND.timedwait_ms(&REPLY_LOCK, timeout_ms) {
                break;
            }
        }

        let inbox = &mut *ptr::addr_of_mut!(REPLY_INBOX);
        let got = inbox.received;
        let n = inbox.len.min(out_buf.len());
        if got && n > 0 {
            ptr::copy_nonoverlapping(inbox.data.as_ptr(), out_buf.as_mut_ptr(), n);
        }
        inbox.expecting_type = 0;
        REPLY_LOCK.unlock();

        if got {
            Some(n)
        } else {
            if silent_bit != 0 {
                SILENT_OPCODES.fetch_or(silent_bit, Ordering::AcqRel);
            }
            None
        }
    }
}

/// Fire-and-forget wire ioctl write `[u32 wire_op][arg[..arg_len]]`.
unsafe fn send_ioctl_fire_and_forget(
    fd: c_int,
    wire_op: u32,
    arg: *const u8,
    arg_len: usize,
) -> bool {
    let mut stack = [0u8; 512];
    if 4 + arg_len <= stack.len() {
        stack[0..4].copy_from_slice(&wire_op.to_le_bytes());
        if arg_len > 0 && !arg.is_null() {
            ptr::copy_nonoverlapping(arg, stack.as_mut_ptr().add(4), arg_len);
        }
        sys::sendto(
            fd,
            stack.as_ptr().cast(),
            4 + arg_len,
            MSG_NOSIGNAL,
            ptr::null(),
            0,
        ) >= 0
    } else {
        let mut heap = vec![0u8; 4 + arg_len];
        heap[0..4].copy_from_slice(&wire_op.to_le_bytes());
        if arg_len > 0 && !arg.is_null() {
            ptr::copy_nonoverlapping(arg, heap.as_mut_ptr().add(4), arg_len);
        }
        sys::sendto(
            fd,
            heap.as_ptr().cast(),
            heap.len(),
            MSG_NOSIGNAL,
            ptr::null(),
            0,
        ) >= 0
    }
}

/// Full `diag_lsm_comm_ioctl` implementation matching stock wire opcodes with bounded waits.
pub unsafe fn diag_lsm_comm_ioctl(
    fd: c_int,
    cmd: c_ulong,
    arg: *mut c_void,
    arg_len: usize,
) -> c_int {
    if fd < 0 {
        return -EINVAL;
    }

    if use_dev_node() {
        return sys::ioctl(fd, cmd, arg);
    }

    let cmd32 = cmd as u32;
    let arg_u8 = arg as *const u8;

    match cmd32 {
        DIAG_IOCTL_COMMAND_REG => {
            if send_ioctl_fire_and_forget(fd, WIRE_OP_COMMAND_REG, arg_u8, arg_len) {
                0
            } else {
                -1
            }
        }
        DIAG_IOCTL_COMMAND_DEREG => {
            if send_ioctl_fire_and_forget(fd, WIRE_OP_COMMAND_DEREG, ptr::null(), 0) {
                0
            } else {
                -1
            }
        }
        DIAG_IOCTL_SWITCH_LOGGING => {
            let mut frame = [0u8; 32];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_SWITCH_LOGGING.to_le_bytes());
            let copy_n = arg_len.min(24);
            if copy_n > 0 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(4), copy_n);
            }
            let pid = sys::getpid() as u32;
            frame[28..32].copy_from_slice(&pid.to_le_bytes());
            let mut rsp = [0u8; 8];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                SWITCH_LOGGING_RSP_TYPE,
                0,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if n >= 4 {
                    return i32::from_le_bytes([rsp[0], rsp[1], rsp[2], rsp[3]]);
                }
            }
            0
        }
        DIAG_IOCTL_GET_DELAYED_RSP_ID => {
            let frame = DIAG_IOCTL_GET_DELAYED_RSP_ID.to_le_bytes();
            let mut rsp = [0u8; 8];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                DELAYED_RSP_ID_RSP_TYPE,
                0,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if n >= 2 && !arg.is_null() {
                    let id = u16::from_le_bytes([rsp[0], rsp[1]]);
                    ptr::write_unaligned(arg as *mut u16, id);
                    return 0;
                }
            }
            -1
        }
        DIAG_IOCTL_LSM_DEINIT => {
            let frame = DIAG_IOCTL_LSM_DEINIT.to_le_bytes();
            let _ = sys::sendto(fd, frame.as_ptr().cast(), 4, MSG_NOSIGNAL, ptr::null(), 0);
            0
        }
        DIAG_IOCTL_DCI_DEINIT
        | DIAG_IOCTL_DCI_CLEAR_LOGS
        | DIAG_IOCTL_DCI_CLEAR_EVENTS
        | DIAG_IOCTL_VOTE_DCI_BUFFERING_MODE
        | DIAG_IOCTL_DCI_DRAIN_IMMEDIATE => {
            if send_ioctl_fire_and_forget(fd, cmd32, arg_u8, arg_len) {
                DIAG_DCI_NO_ERROR
            } else {
                -1
            }
        }
        DIAG_IOCTL_DCI_SUPPORT => {
            let mut frame = [0u8; 10];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_DCI_SUPPORT.to_le_bytes());
            let copy_n = arg_len.min(6);
            if copy_n > 0 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(4), copy_n);
            }
            let mut rsp = [0u8; 8];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                DCI_SUPPORT_RSP_TYPE,
                SILENT_BIT_DCI_SUPPORT,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if n >= 2 && !arg.is_null() && arg_len >= 6 {
                    ptr::copy_nonoverlapping(rsp.as_ptr(), (arg as *mut u8).add(4), 2);
                }
                return DIAG_DCI_NO_ERROR;
            }
            // Silent daemon fallback -> 0 support mask, no deadlock.
            if !arg.is_null() && arg_len >= 6 {
                ptr::write_bytes((arg as *mut u8).add(4), 0, 2);
            }
            DIAG_DCI_NO_ERROR
        }
        DIAG_IOCTL_DCI_REG => {
            let mut frame = [0u8; 24];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_DCI_REG.to_le_bytes());
            let pid = sys::getpid();
            frame[4..8].copy_from_slice(&pid.to_le_bytes());
            let copy_n = arg_len.min(16);
            if copy_n > 0 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(8), copy_n);
            }
            let mut rsp = [0u8; 8];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                DCI_REG_CLIENT_RSP_TYPE,
                SILENT_BIT_DCI_REG,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if n >= 4 {
                    return i32::from_le_bytes([rsp[0], rsp[1], rsp[2], rsp[3]]);
                }
            }
            // Negative sentinel notifies `dci.rs` that daemon was silent -> clean local handle.
            -ETIMEDOUT_SENTINEL
        }
        DIAG_IOCTL_DCI_HEALTH_STATS => {
            let mut frame = [0u8; 32];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_DCI_HEALTH_STATS.to_le_bytes());
            let copy_n = arg_len.min(28);
            if copy_n > 0 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(4), copy_n);
            }
            let mut rsp = [0u8; 32];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                DCI_HEALTH_STATS_RSP_TYPE,
                SILENT_BIT_DCI_HEALTH,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if !arg.is_null() {
                    ptr::copy_nonoverlapping(rsp.as_ptr(), arg as *mut u8, n.min(arg_len));
                }
                return DIAG_DCI_NO_ERROR;
            }
            -ETIMEDOUT_SENTINEL
        }
        DIAG_IOCTL_DCI_LOG_STATUS => {
            let mut frame = [0u8; 14];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_DCI_LOG_STATUS.to_le_bytes());
            let copy_n = arg_len.min(10);
            if copy_n > 0 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(4), copy_n);
            }
            let mut rsp = [0u8; 8];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                DCI_LOG_STATUS_RSP_TYPE,
                SILENT_BIT_DCI_LOG_STATUS,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if n >= 4 && !arg.is_null() {
                    ptr::copy_nonoverlapping(rsp.as_ptr(), arg as *mut u8, 4.min(arg_len));
                }
                return DIAG_DCI_NO_ERROR;
            }
            -ETIMEDOUT_SENTINEL
        }
        DIAG_IOCTL_DCI_EVENT_STATUS => {
            let mut frame = [0u8; 14];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_DCI_EVENT_STATUS.to_le_bytes());
            let copy_n = arg_len.min(10);
            if copy_n > 0 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(4), copy_n);
            }
            let mut rsp = [0u8; 8];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                DCI_EVENT_STATUS_RSP_TYPE,
                SILENT_BIT_DCI_EVENT_STATUS,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if n >= 4 && !arg.is_null() {
                    ptr::copy_nonoverlapping(rsp.as_ptr(), arg as *mut u8, 4.min(arg_len));
                }
                return DIAG_DCI_NO_ERROR;
            }
            -ETIMEDOUT_SENTINEL
        }
        DIAG_IOCTL_REMOTE_DEV => {
            // Wire opcode remapped to 0x33!
            let frame = WIRE_OP_REMOTE_DEV.to_le_bytes();
            let mut rsp = [0u8; 8];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                REMOTE_DEV_RSP_TYPE,
                SILENT_BIT_REMOTE_DEV,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if n >= 2 && !arg.is_null() {
                    let mask = u16::from_le_bytes([rsp[0], rsp[1]]);
                    ptr::write_unaligned(arg as *mut u16, mask);
                }
                return 0;
            }
            // Silent daemon fallback -> remote_mask = 0 (no MDM), zero hang!
            if !arg.is_null() {
                ptr::write_unaligned(arg as *mut u16, 0u16);
            }
            0
        }
        DIAG_IOCTL_GET_REAL_TIME => {
            let mut frame = [0u8; 12];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_GET_REAL_TIME.to_le_bytes());
            let copy_n = arg_len.min(8);
            if copy_n > 0 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(4), copy_n);
            }
            let mut rsp = [0u8; 8];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                REAL_TIME_STATUS_RSP_TYPE,
                SILENT_BIT_REAL_TIME,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if n >= 4 && !arg.is_null() {
                    let rt = i32::from_le_bytes([rsp[0], rsp[1], rsp[2], rsp[3]]);
                    ptr::write_unaligned(arg as *mut i32, rt);
                }
                return 0;
            }
            if !arg.is_null() {
                ptr::write_unaligned(arg as *mut i32, 0i32);
            }
            0
        }
        DIAG_IOCTL_REGISTER_CALLBACK => {
            let mut frame = [0u8; 8];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_REGISTER_CALLBACK.to_le_bytes());
            if arg_len >= 4 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(4), 4);
            }
            let mut rsp = [0u8; 12];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                REGISTER_CB_RSP_TYPE,
                SILENT_BIT_REG_CB,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if n >= 8 {
                    return i32::from_le_bytes([rsp[4], rsp[5], rsp[6], rsp[7]]);
                }
            }
            0
        }
        DIAG_IOCTL_QUERY_CON_ALL => {
            let mut frame = [0u8; 16];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_QUERY_CON_ALL.to_le_bytes());
            let copy_n = arg_len.min(12);
            if copy_n > 0 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(4), copy_n);
            }
            let mut rsp = [0u8; 16];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                QUERY_CON_ALL_RSP_TYPE,
                SILENT_BIT_CON_ALL,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if !arg.is_null() {
                    ptr::copy_nonoverlapping(rsp.as_ptr(), arg as *mut u8, n.min(arg_len));
                }
                return 0;
            }
            // Fallback matches stock 1s timeout fallback (`diag_con_all = 0x7f`).
            if !arg.is_null() && arg_len >= 12 {
                let out = arg as *mut u32;
                ptr::write_unaligned(out, 0x7fu32);
                ptr::write_unaligned(out.add(1), 7u32);
                ptr::write_unaligned(out.add(2), 0u32);
            }
            0
        }
        DIAG_IOCTL_QUERY_MD_PID => {
            let mut frame = [0u8; 28];
            frame[0..4].copy_from_slice(&DIAG_IOCTL_QUERY_MD_PID.to_le_bytes());
            let copy_n = arg_len.min(24);
            if copy_n > 0 && !arg_u8.is_null() {
                ptr::copy_nonoverlapping(arg_u8, frame.as_mut_ptr().add(4), copy_n);
            }
            let mut rsp = [0u8; 28];
            if let Some(n) = send_ioctl_and_wait(
                fd,
                &frame,
                QUERY_MD_PID_RSP_TYPE,
                SILENT_BIT_MD_PID,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            ) {
                if !arg.is_null() {
                    ptr::copy_nonoverlapping(rsp.as_ptr(), arg as *mut u8, n.min(arg_len));
                }
                return 0;
            }
            -1
        }
        DIAG_IOCTL_VOTE_REAL_TIME
        | DIAG_IOCTL_CONFIG_BUFFERING_TX_MODE
        | DIAG_IOCTL_BUFFERING_DRAIN_IMMEDIATE
        | DIAG_IOCTL_HDLC_TOGGLE
        | DIAG_IOCTL_HDLC_TOGGLE_MDM
        | DIAG_IOCTL_SET_OVERRIDE_PID
        | DIAG_IOCTL_UPDATE_QDSS_ETR1_SUP
        | DIAG_IOCTL_SET_DBG_MASK => {
            if send_ioctl_fire_and_forget(fd, cmd32, arg_u8, arg_len) {
                0
            } else {
                -1
            }
        }
        DIAG_IOCTL_QUERY_REG_TABLE => {
            let frame = DIAG_IOCTL_QUERY_REG_TABLE.to_le_bytes();
            let mut rsp = [0u8; 16];
            let _ = send_ioctl_and_wait(
                fd,
                &frame,
                REG_TABLE_RSP_TYPE,
                0,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            );
            0
        }
        DIAG_IOCTL_QUERY_DEBUG_ALL => {
            let frame = DIAG_IOCTL_QUERY_DEBUG_ALL.to_le_bytes();
            let mut rsp = [0u8; 64];
            let _ = send_ioctl_and_wait(
                fd,
                &frame,
                DEBUG_ALL_RSP_TYPE,
                0,
                IOCTL_REPLY_TIMEOUT_MS,
                &mut rsp,
            );
            0
        }
        _ => -EINVAL,
    }
}

pub const ETIMEDOUT_SENTINEL: c_int = sys::ETIMEDOUT;

// ============================================================================
// Refcounted Lifecycle (`Diag_LSM_Init` / `Diag_LSM_DeInit`)
// ============================================================================

/// Initializes Diag LSM (refcounted; returns `1` on success, `0` on failure).
pub fn lsm_init(_p_iface: *mut u8) -> Boolean {
    unsafe {
        INIT_LOCK.lock();
    }

    let cur = INIT_COUNT.load(Ordering::Acquire);
    if cur > 0 && is_connected() {
        INIT_COUNT.store(cur.saturating_add(1), Ordering::Release);
        unsafe { INIT_LOCK.unlock() };
        return TRUE;
    }

    mask_sync_initialize();
    SILENT_OPCODES.store(0, Ordering::Release);
    time_ts::set_timestamp_switch(0);

    let fd = diag_lsm_comm_open();
    if fd < 0 {
        unsafe { INIT_LOCK.unlock() };
        return FALSE;
    }

    pool::init();
    masks::log_init();
    masks::msg_init();
    masks::event_init();
    pkt::init();

    // Drain initial handshake frames (`[1]`, `[2]`, `[4]`, `[0x320000, 0]`) synchronously.
    if !use_dev_node() {
        drain_initial_handshake(fd);
    }

    // Only spawn the RX thread if active masks exist or handlers/callbacks were already registered.
    if masks::any_mask_active() || pkt::has_tables() || hdlc_buf::has_callbacks() {
        let _ = ensure_rx_thread();
    }

    INIT_COUNT.store(1, Ordering::Release);
    unsafe { INIT_LOCK.unlock() };
    TRUE
}

/// Decrements refcount and cleanly tears down Diag LSM when count reaches 0.
pub fn lsm_deinit() -> Boolean {
    unsafe {
        INIT_LOCK.lock();
    }

    let cur = INIT_COUNT.load(Ordering::Acquire);
    if cur > 1 {
        INIT_COUNT.store(cur - 1, Ordering::Release);
        unsafe { INIT_LOCK.unlock() };
        return TRUE;
    }

    let fd = current_fd();
    if fd >= 0 {
        unsafe {
            // Deregister command tables (`0x06`) and notify daemon (`0x09`).
            let _ = diag_lsm_comm_ioctl(fd, DIAG_IOCTL_COMMAND_DEREG as c_ulong, ptr::null_mut(), 0);
            let _ = diag_lsm_comm_ioctl(fd, DIAG_IOCTL_LSM_DEINIT as c_ulong, ptr::null_mut(), 0);
        }
    }

    stop_rx_thread();

    if fd >= 0 {
        unsafe {
            let _ = sys::close(fd);
        }
    }
    set_fd_state(-1, false);

    pkt::deinit();
    dci::deinit();
    hdlc_buf::reset();
    masks::log_deinit();
    masks::msg_deinit();
    masks::event_deinit();
    pool::exit();

    SILENT_OPCODES.store(0, Ordering::Release);
    mask_sync_initialize();
    INIT_COUNT.store(0, Ordering::Release);

    unsafe { INIT_LOCK.unlock() };
    TRUE
}

#[cfg(test)]
pub fn debug_refcount() -> u32 {
    INIT_COUNT.load(Ordering::Acquire)
}

#[cfg(test)]
pub fn debug_rx_running() -> bool {
    RX_RUNNING.load(Ordering::Acquire)
}
