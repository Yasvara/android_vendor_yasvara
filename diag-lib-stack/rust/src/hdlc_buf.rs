// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Peripheral buffering (`sensors.qti`), HDLC control, callbacks, logging mode switch,
//! remote device queries, wakelock stubs, and auxiliary public Diag LSM APIs.

use alloc::vec;
use core::ffi::{c_char, c_int, c_ulong, c_void};
use core::ptr;
use core::slice;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use crate::abi::{
    DiagUserCallback, DIAG_IOCTL_BUFFERING_DRAIN_IMMEDIATE, DIAG_IOCTL_CONFIG_BUFFERING_TX_MODE,
    DIAG_IOCTL_GET_REAL_TIME, DIAG_IOCTL_HDLC_TOGGLE, DIAG_IOCTL_HDLC_TOGGLE_MDM,
    DIAG_IOCTL_QUERY_CON_ALL, DIAG_IOCTL_REGISTER_CALLBACK, DIAG_IOCTL_REMOTE_DEV,
    DIAG_IOCTL_SET_OVERRIDE_PID, DIAG_IOCTL_SWITCH_LOGGING, DIAG_IOCTL_VOTE_REAL_TIME,
    USER_SPACE_DATA_TYPE, USER_SPACE_RAW_DATA_TYPE,
};
use crate::sys::{RawMutexCell, EINVAL};
use crate::{comm, neon};

const MAX_PROC_CALLBACKS: usize = 10;

#[derive(Clone, Copy)]
struct CallbackEntry {
    cb: DiagUserCallback,
    ctx: *mut c_void,
}

impl CallbackEntry {
    const fn empty() -> Self {
        Self {
            cb: None,
            ctx: ptr::null_mut(),
        }
    }
}

static CB_LOCK: RawMutexCell = RawMutexCell::new();
static mut USER_CALLBACKS: [CallbackEntry; MAX_PROC_CALLBACKS] =
    [CallbackEntry::empty(); MAX_PROC_CALLBACKS];
static CB_REGISTERED_COUNT: AtomicU32 = AtomicU32::new(0);

static HDLC_DISABLED: AtomicBool = AtomicBool::new(false);
static SOCKET_FD: AtomicI32 = AtomicI32::new(-1);
static LOGGING_MODE: AtomicI32 = AtomicI32::new(1);
static PERIPH_MASK: AtomicU32 = AtomicU32::new(0);
static UPD_MASK: AtomicU32 = AtomicU32::new(0);
static DEVICE_MASK: AtomicU32 = AtomicU32::new(0);
static WAKELOCK_INIT: AtomicBool = AtomicBool::new(false);

pub fn reset() {
    unsafe {
        CB_LOCK.lock();
        let cbs = &mut *ptr::addr_of_mut!(USER_CALLBACKS);
        for slot in cbs.iter_mut() {
            *slot = CallbackEntry::empty();
        }
        CB_REGISTERED_COUNT.store(0, Ordering::Release);
        CB_LOCK.unlock();
    }
    HDLC_DISABLED.store(false, Ordering::Release);
    SOCKET_FD.store(-1, Ordering::Release);
    LOGGING_MODE.store(1, Ordering::Release);
}

#[inline]
pub fn has_callbacks() -> bool {
    CB_REGISTERED_COUNT.load(Ordering::Acquire) > 0
}

#[inline]
pub fn set_hdlc_disabled(disabled: bool) {
    HDLC_DISABLED.store(disabled, Ordering::Release);
}

#[inline]
pub fn is_hdlc_disabled() -> bool {
    HDLC_DISABLED.load(Ordering::Acquire)
}

pub fn dispatch_user_space_data(payload: &[u8]) {
    if payload.is_empty() {
        return;
    }
    unsafe {
        CB_LOCK.lock();
        let entry = (*ptr::addr_of!(USER_CALLBACKS))[0];
        CB_LOCK.unlock();
        if let Some(cb) = entry.cb {
            let _ = cb(payload.as_ptr() as *mut u8, payload.len() as c_int, entry.ctx);
        }
    }
}

// ============================================================================
// Peripheral Buffering (`sensors.qti` ABI)
// ============================================================================

#[inline]
pub fn get_periph_id_from_buf_periph_id(peripheral: u8) -> u8 {
    peripheral
}

/// Configures peripheral buffering TX mode (`tx_mode` in `0..=2`, valid watermarks `0..=100`).
/// Returns `1` on success, `-EINVAL` (`-22`) on invalid parameters, or ioctl error.
pub fn configure_peripheral_buffering_tx_mode(
    peripheral: u8,
    tx_mode: u8,
    low_wm_val: u8,
    high_wm_val: u8,
) -> c_int {
    if tx_mode >= 3 {
        return -EINVAL;
    }
    if low_wm_val > high_wm_val
        || low_wm_val > 100
        || high_wm_val > 100
        || (low_wm_val != 0 && high_wm_val != 0 && low_wm_val == high_wm_val)
    {
        return -EINVAL;
    }

    let fd = comm::current_fd();
    if fd < 0 {
        return -EINVAL;
    }

    let periph_id = get_periph_id_from_buf_periph_id(peripheral);
    // Exact stock byte order verified in `dec_libdiag.c`: [periph_id, tx_mode, high_wm, low_wm].
    let mut cfg = [periph_id, tx_mode, high_wm_val, low_wm_val];
    let rc = unsafe {
        comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_CONFIG_BUFFERING_TX_MODE as c_ulong,
            cfg.as_mut_ptr().cast(),
            cfg.len(),
        )
    };
    if rc == 0 {
        1
    } else {
        rc
    }
}

/// Drains peripheral buffer immediately. Returns `1` on success, `-EINVAL` (`-22`) if `peripheral > 22`.
pub fn peripheral_buffering_drain_immediate(peripheral: u8) -> c_int {
    if peripheral > 22 {
        return -EINVAL;
    }
    let fd = comm::current_fd();
    if fd < 0 {
        return -EINVAL;
    }
    let mut periph_id = get_periph_id_from_buf_periph_id(peripheral);
    let rc = unsafe {
        comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_BUFFERING_DRAIN_IMMEDIATE as c_ulong,
            (&mut periph_id as *mut u8).cast(),
            1,
        )
    };
    if rc == 0 {
        1
    } else {
        rc
    }
}

// ============================================================================
// Remote Device, Real-Time Status, Callbacks, Logging Mode Switch & HDLC
// ============================================================================

/// Queries remote device mask (`ioctl 0x20` -> wire `0x33`). Returns `1` on success, `0` on failure.
pub unsafe fn has_remote_device(remote_mask: *mut u16) -> c_int {
    if remote_mask.is_null() {
        return 0;
    }
    let fd = comm::current_fd();
    if fd < 0 {
        *remote_mask = 0;
        return 0;
    }
    let rc = comm::diag_lsm_comm_ioctl(
        fd,
        DIAG_IOCTL_REMOTE_DEV as c_ulong,
        remote_mask.cast(),
        2,
    );
    if rc == 0 {
        1
    } else {
        *remote_mask = 0;
        0
    }
}

#[inline]
pub const fn get_max_channels() -> c_int {
    MAX_PROC_CALLBACKS as c_int
}

pub unsafe fn get_real_time_status_proc(proc_id: c_int, real_time: *mut c_int) -> c_int {
    if real_time.is_null() || !(0..MAX_PROC_CALLBACKS as c_int).contains(&proc_id) {
        return -EINVAL;
    }
    let fd = comm::current_fd();
    if fd < 0 {
        *real_time = 0;
        return -EINVAL;
    }
    let mut req: u64 = (proc_id as u64) << 32;
    let rc = comm::diag_lsm_comm_ioctl(
        fd,
        DIAG_IOCTL_GET_REAL_TIME as c_ulong,
        (&mut req as *mut u64).cast(),
        8,
    );
    *real_time = (req & 0xffff_ffff) as i32;
    if rc == 0 {
        1
    } else {
        0
    }
}

#[inline]
pub unsafe fn get_real_time_status(real_time: *mut c_int) -> c_int {
    get_real_time_status_proc(0, real_time)
}

pub fn vote_md_real_time_proc(proc_id: c_int, real_time: c_int) -> c_int {
    if !(0..=1).contains(&real_time) || !(0..MAX_PROC_CALLBACKS as c_int).contains(&proc_id) {
        return -EINVAL;
    }
    let fd = comm::current_fd();
    if fd < 0 {
        return -EINVAL;
    }
    let mut vote = [0u8; 8];
    vote[2..4].copy_from_slice(&(proc_id as u16).to_le_bytes());
    vote[4..8].copy_from_slice(&real_time.to_le_bytes());
    let rc = unsafe {
        comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_VOTE_REAL_TIME as c_ulong,
            vote.as_mut_ptr().cast(),
            vote.len(),
        )
    };
    if rc == 0 {
        0
    } else {
        -1
    }
}

#[inline]
pub fn vote_md_real_time(real_time: c_int) -> c_int {
    vote_md_real_time_proc(0, real_time)
}

pub unsafe fn register_remote_callback(
    cb: DiagUserCallback,
    proc_id: c_int,
    ctx: *mut c_void,
) -> c_int {
    if !(0..MAX_PROC_CALLBACKS as c_int).contains(&proc_id) {
        return -EINVAL;
    }
    CB_LOCK.lock();
    let slots = &mut *ptr::addr_of_mut!(USER_CALLBACKS);
    let was_empty = slots[proc_id as usize].cb.is_none();
    slots[proc_id as usize] = CallbackEntry { cb, ctx };
    if was_empty && cb.is_some() {
        CB_REGISTERED_COUNT.fetch_add(1, Ordering::AcqRel);
    }
    CB_LOCK.unlock();

    let fd = comm::current_fd();
    if fd >= 0 {
        let _ = comm::ensure_rx_thread();
        let mut p = proc_id;
        return comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_REGISTER_CALLBACK as c_ulong,
            (&mut p as *mut c_int).cast(),
            4,
        );
    }
    0
}

#[inline]
pub unsafe fn register_callback(cb: DiagUserCallback, ctx: *mut c_void) -> c_int {
    register_remote_callback(cb, 0, ctx)
}

pub unsafe fn callback_send_data(proc_id: c_int, buf: *const u8, len: c_int) -> c_int {
    if buf.is_null() || len <= 0 || !comm::is_connected() {
        return -EINVAL;
    }
    let data = slice::from_raw_parts(buf, len as usize);
    let mut frame = vec![0u8; 8 + data.len()];
    frame[0..4].copy_from_slice(&USER_SPACE_DATA_TYPE.to_le_bytes());
    frame[4..8].copy_from_slice(&proc_id.to_le_bytes());
    neon::bulk_copy(frame.as_mut_ptr().add(8), data.as_ptr(), data.len());
    comm::write_blocking(&frame)
}

pub unsafe fn callback_send_data_hdlc(proc_id: c_int, buf: *const u8, len: c_int) -> c_int {
    if buf.is_null() || len <= 0 || !comm::is_connected() {
        return -EINVAL;
    }
    let data = slice::from_raw_parts(buf, len as usize);
    if is_hdlc_disabled() {
        let mut frame = vec![0u8; 8 + data.len()];
        frame[0..4].copy_from_slice(&USER_SPACE_RAW_DATA_TYPE.to_le_bytes());
        frame[4..8].copy_from_slice(&proc_id.to_le_bytes());
        neon::bulk_copy(frame.as_mut_ptr().add(8), data.as_ptr(), data.len());
        return comm::write_blocking(&frame);
    }
    let max_enc = data.len() * 2 + 8;
    let mut frame = vec![0u8; 8 + max_enc];
    frame[0..4].copy_from_slice(&USER_SPACE_RAW_DATA_TYPE.to_le_bytes());
    frame[4..8].copy_from_slice(&proc_id.to_le_bytes());
    if let Some(enc_len) = neon::hdlc_encode(data, &mut frame[8..]) {
        comm::write_blocking(&frame[..8 + enc_len])
    } else {
        -EINVAL
    }
}

pub unsafe fn send_data(buf: *const c_void, len: c_int) -> c_int {
    if buf.is_null() || len <= 0 || !comm::is_connected() {
        return -EINVAL;
    }
    let data = slice::from_raw_parts(buf as *const u8, len as usize);
    comm::write_blocking(data)
}

pub unsafe fn switch_logging(mode: c_int, _dir_location: *const c_char) {
    LOGGING_MODE.store(mode, Ordering::Release);
    let fd = comm::current_fd();
    if fd < 0 {
        return;
    }
    let mut con_params = [0u32; 3];
    let _ = comm::diag_lsm_comm_ioctl(
        fd,
        DIAG_IOCTL_QUERY_CON_ALL as c_ulong,
        con_params.as_mut_ptr().cast(),
        12,
    );
    let mut remote_mask: u16 = 0;
    let _ = comm::diag_lsm_comm_ioctl(
        fd,
        DIAG_IOCTL_REMOTE_DEV as c_ulong,
        (&mut remote_mask as *mut u16).cast(),
        2,
    );
    let mut sw = [0u8; 24];
    sw[0..4].copy_from_slice(&mode.to_le_bytes());
    let _ = comm::diag_lsm_comm_ioctl(
        fd,
        DIAG_IOCTL_SWITCH_LOGGING as c_ulong,
        sw.as_mut_ptr().cast(),
        sw.len(),
    );
}

pub fn set_override_pid(mut pid: c_int) -> c_int {
    let fd = comm::current_fd();
    if fd < 0 {
        return -EINVAL;
    }
    unsafe {
        comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_SET_OVERRIDE_PID as c_ulong,
            (&mut pid as *mut c_int).cast(),
            4,
        )
    }
}

pub fn hdlc_toggle(mut mode: u8) -> c_int {
    set_hdlc_disabled(mode != 0);
    let fd = comm::current_fd();
    if fd < 0 {
        return -EINVAL;
    }
    unsafe {
        comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_HDLC_TOGGLE as c_ulong,
            (&mut mode as *mut u8).cast(),
            1,
        )
    }
}

pub fn hdlc_toggle_mdm(mut mode: u8) -> c_int {
    let fd = comm::current_fd();
    if fd < 0 {
        return -EINVAL;
    }
    unsafe {
        comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_HDLC_TOGGLE_MDM as c_ulong,
            (&mut mode as *mut u8).cast(),
            1,
        )
    }
}

pub fn set_socket_fd(fd: c_int) {
    SOCKET_FD.store(fd, Ordering::Release);
}

pub unsafe fn send_socket_data(buf: *const u8, len: c_int) -> c_int {
    if buf.is_null() || len <= 0 || !comm::is_connected() {
        return -EINVAL;
    }
    let data = slice::from_raw_parts(buf, len as usize);
    let mut frame = vec![0u8; 4 + data.len()];
    frame[0..4].copy_from_slice(&USER_SPACE_RAW_DATA_TYPE.to_le_bytes());
    neon::bulk_copy(frame.as_mut_ptr().add(4), data.as_ptr(), data.len());
    comm::write_blocking(&frame)
}

pub fn set_peripheral_mask(mask: u32) {
    PERIPH_MASK.store(mask, Ordering::Release);
}

pub fn set_upd_mask(mask: u32) {
    UPD_MASK.store(mask, Ordering::Release);
}

pub fn get_upd_mask() -> u32 {
    UPD_MASK.load(Ordering::Acquire)
}

pub fn set_device_mask(mask: u32) {
    DEVICE_MASK.store(mask, Ordering::Release);
}

pub fn wakelock_init(_name: *const c_char) {
    WAKELOCK_INIT.store(true, Ordering::Release);
}

pub fn wakelock_destroy() {
    WAKELOCK_INIT.store(false, Ordering::Release);
}

pub fn is_wakelock_init() -> c_int {
    if WAKELOCK_INIT.load(Ordering::Acquire) {
        1
    } else {
        0
    }
}

pub fn valid_token(token: c_int) -> c_int {
    if (-9..=0).contains(&token) {
        1
    } else {
        0
    }
}

pub unsafe fn to_integer(s: *const c_char) -> c_int {
    if s.is_null() {
        return 0;
    }
    let mut p = s.cast::<u8>();
    while *p == b' ' || *p == b'\t' {
        p = p.add(1);
    }
    let neg = if *p == b'-' {
        p = p.add(1);
        true
    } else {
        if *p == b'+' {
            p = p.add(1);
        }
        false
    };
    let mut acc: i64 = 0;
    while *p >= b'0' && *p <= b'9' {
        acc = acc.saturating_mul(10).saturating_add((*p - b'0') as i64);
        p = p.add(1);
    }
    if neg {
        (-acc) as c_int
    } else {
        acc as c_int
    }
}
