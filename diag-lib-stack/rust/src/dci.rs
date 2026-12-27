// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Complete DCI (Diag Consumer Interface) subsystem — all 18 APIs imported by `libdiagjni.so`
//! plus convenience single-proc wrappers and buffering mode control.
//!
//! Designed so DCI NEVER deadlocks against `yasvara-diagd` (all daemon queries use bounded
//! monotonic waits with silent-daemon caching and clean local state fallback).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::{c_int, c_ulong, c_void};
use core::ptr;
use core::slice;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use crate::abi::{
    Boolean, DciBufferingModeCb, DciEventCb, DciLogCb, DciRspCb, DiagDciBufferingTxMode,
    DiagDciHealthStats, DCI_DATA_TYPE, DCI_EVENT_MASK_SIZE, DCI_LOG_MASK_ENTRY_STRIDE,
    DCI_MAX_REQ_LEN, DIAG_DCI_DUP_CLIENT, DIAG_DCI_HUGE_PACKET, DIAG_DCI_NOT_SUPPORTED,
    DIAG_DCI_NO_ERROR, DIAG_DCI_NO_MEM, DIAG_DCI_NO_REG, DIAG_DCI_PARAM_FAIL,
    DIAG_DCI_SEND_DATA_FAIL, DIAG_DCI_VERSION, DIAG_IOCTL_DCI_CLEAR_EVENTS,
    DIAG_IOCTL_DCI_CLEAR_LOGS, DIAG_IOCTL_DCI_DEINIT, DIAG_IOCTL_DCI_DRAIN_IMMEDIATE,
    DIAG_IOCTL_DCI_EVENT_STATUS, DIAG_IOCTL_DCI_HEALTH_STATS, DIAG_IOCTL_DCI_LOG_STATUS,
    DIAG_IOCTL_DCI_REG, DIAG_IOCTL_DCI_SUPPORT, DIAG_IOCTL_GET_REAL_TIME, DIAG_IOCTL_REMOTE_DEV,
    DIAG_IOCTL_VOTE_DCI_BUFFERING_MODE, DIAG_IOCTL_VOTE_REAL_TIME, LOG_EQUIP_NUM,
};
use crate::sys::RawMutexCell;
use crate::{comm, neon};

const MAX_DCI_PROCS: usize = 10;

struct DciTxn {
    uid: i32,
    rsp_buf: *mut u8,
    rsp_len: usize,
    rsp_cb: DciRspCb,
    data_ptr: *mut c_void,
}

struct DciClientSlot {
    active: bool,
    daemon_id: i32,
    proc_handle: i32,
    periph_list: u16,
    signal_enabled: bool,
    signal_num: i32,
    version: i32,
    real_time_vote: i32,
    log_cb: DciLogCb,
    event_cb: DciEventCb,
    buf_cb: DciBufferingModeCb,
    txns: Vec<DciTxn>,
    log_mask: Option<Box<[u8; LOG_EQUIP_NUM * DCI_LOG_MASK_ENTRY_STRIDE]>>,
    event_mask: Option<Box<[u8; DCI_EVENT_MASK_SIZE]>>,
}

impl DciClientSlot {
    fn new() -> Self {
        Self {
            active: false,
            daemon_id: -1,
            proc_handle: -1,
            periph_list: 0,
            signal_enabled: false,
            signal_num: 0,
            version: DIAG_DCI_VERSION,
            real_time_vote: 1,
            log_cb: None,
            event_cb: None,
            buf_cb: None,
            txns: Vec::new(),
            log_mask: None,
            event_mask: None,
        }
    }

    fn reset(&mut self) {
        self.active = false;
        self.daemon_id = -1;
        self.proc_handle = -1;
        self.periph_list = 0;
        self.signal_enabled = false;
        self.signal_num = 0;
        self.version = DIAG_DCI_VERSION;
        self.real_time_vote = 1;
        self.log_cb = None;
        self.event_cb = None;
        self.buf_cb = None;
        self.txns.clear();
        self.log_mask = None;
        self.event_mask = None;
    }
}

static DCI_LOCK: RawMutexCell = RawMutexCell::new();
static DCI_NUM_PROCS: AtomicI32 = AtomicI32::new(0);
static DCI_NEXT_TXN_ID: AtomicU32 = AtomicU32::new(1);
static mut DCI_SLOTS: Option<Vec<DciClientSlot>> = None;

/// Lazily initializes the DCI processor table (queries remote mask with bounded wait; never hangs).
pub fn init() -> c_int {
    unsafe {
        DCI_LOCK.lock();
        if (*ptr::addr_of!(DCI_SLOTS)).is_some() {
            DCI_LOCK.unlock();
            return DIAG_DCI_NO_ERROR;
        }
        DCI_LOCK.unlock();
    }

    // Query remote device mask outside DCI_LOCK (bounded timeout, falls back to 0 cleanly).
    let mut remote_mask: u16 = 0;
    let fd = comm::current_fd();
    if fd >= 0 {
        unsafe {
            let _ = comm::diag_lsm_comm_ioctl(
                fd,
                DIAG_IOCTL_REMOTE_DEV as c_ulong,
                (&mut remote_mask as *mut u16).cast(),
                2,
            );
        }
    }
    let num_procs = (1 + remote_mask.count_ones() as usize).min(MAX_DCI_PROCS);

    unsafe {
        DCI_LOCK.lock();
        if (*ptr::addr_of!(DCI_SLOTS)).is_none() {
            let mut v = Vec::with_capacity(num_procs);
            for _ in 0..num_procs {
                v.push(DciClientSlot::new());
            }
            *ptr::addr_of_mut!(DCI_SLOTS) = Some(v);
            DCI_NUM_PROCS.store(num_procs as i32, Ordering::Release);
        }
        DCI_LOCK.unlock();
    }
    DIAG_DCI_NO_ERROR
}

pub fn deinit() -> c_int {
    unsafe {
        DCI_LOCK.lock();
        *ptr::addr_of_mut!(DCI_SLOTS) = None;
        DCI_NUM_PROCS.store(0, Ordering::Release);
        DCI_LOCK.unlock();
    }
    DIAG_DCI_NO_ERROR
}

pub fn reinit() -> c_int {
    deinit();
    init()
}

#[inline]
fn find_slot_by_handle(slots: &mut [DciClientSlot], client_id: c_int) -> Option<usize> {
    slots
        .iter()
        .position(|s| s.active && s.proc_handle == client_id)
}

#[inline]
pub const fn get_version() -> c_int {
    DIAG_DCI_VERSION
}

pub fn set_version(client_id: c_int, version: c_int) -> c_int {
    unsafe {
        DCI_LOCK.lock();
        let rc = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
            if let Some(idx) = find_slot_by_handle(slots, client_id) {
                if (0..=1).contains(&version) {
                    slots[idx].version = version;
                    DIAG_DCI_NO_ERROR
                } else {
                    DIAG_DCI_NOT_SUPPORTED
                }
            } else {
                DIAG_DCI_PARAM_FAIL
            }
        } else {
            DIAG_DCI_PARAM_FAIL
        };
        DCI_LOCK.unlock();
        rc
    }
}

pub unsafe fn register_dci_client(
    client_id: *mut c_int,
    list: *const u16,
    channel: c_int,
    os_params: *const c_void,
) -> c_int {
    let rc = init();
    if rc != DIAG_DCI_NO_ERROR {
        return rc;
    }
    if client_id.is_null() || list.is_null() || channel < 0 {
        return DIAG_DCI_PARAM_FAIL;
    }
    let num_procs = DCI_NUM_PROCS.load(Ordering::Acquire);
    if channel >= num_procs {
        return DIAG_DCI_NOT_SUPPORTED;
    }

    let ch = channel as usize;
    let periph_list = *list;
    let sig_param: i32 = if os_params.is_null() {
        0
    } else {
        ptr::read_unaligned(os_params as *const i32)
    };

    // Check slot availability under lock before querying daemon.
    DCI_LOCK.lock();
    let already_used = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
        ch >= slots.len() || slots[ch].active
    } else {
        true
    };
    DCI_LOCK.unlock();

    if already_used {
        return DIAG_DCI_DUP_CLIENT;
    }

    // Attempt bounded daemon registration (`0x17`); fall back to clean local handle if silent.
    let mut daemon_id: i32 = channel + 1;
    let fd = comm::current_fd();
    if fd >= 0 {
        let mut entry = [0u8; 16];
        entry[0..4].copy_from_slice(&(-1i32).to_le_bytes());
        entry[4..6].copy_from_slice(&periph_list.to_le_bytes());
        entry[6..10].copy_from_slice(&sig_param.to_le_bytes());
        entry[10..14].copy_from_slice(&channel.to_le_bytes());

        let ioctl_rc = comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_DCI_REG as c_ulong,
            entry.as_mut_ptr().cast(),
            entry.len(),
        );
        if ioctl_rc >= 0 && ioctl_rc != DIAG_DCI_NO_REG {
            daemon_id = ioctl_rc;
        } else if ioctl_rc == DIAG_DCI_NO_REG {
            return DIAG_DCI_NO_REG;
        }
        // On `-ETIMEDOUT_SENTINEL` (silent `yasvara-diagd`), keep clean local `daemon_id = channel + 1`.
    }

    let handle = channel + 1;
    DCI_LOCK.lock();
    if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
        if ch < slots.len() && !slots[ch].active {
            let slot = &mut slots[ch];
            slot.active = true;
            slot.daemon_id = daemon_id;
            slot.proc_handle = handle;
            slot.periph_list = periph_list;
            slot.signal_enabled = false;
            slot.signal_num = 0;
            slot.version = DIAG_DCI_VERSION;
            *client_id = handle;
            DCI_LOCK.unlock();
            return DIAG_DCI_NO_ERROR;
        }
    }
    DCI_LOCK.unlock();
    DIAG_DCI_DUP_CLIENT
}

pub unsafe fn release_dci_client(client_id: *mut c_int) -> c_int {
    if client_id.is_null() {
        return DIAG_DCI_NO_REG;
    }
    let handle = *client_id;

    DCI_LOCK.lock();
    let daemon_id = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
        if let Some(idx) = find_slot_by_handle(slots, handle) {
            let did = slots[idx].daemon_id;
            slots[idx].reset();
            Some(did)
        } else {
            None
        }
    } else {
        None
    };
    DCI_LOCK.unlock();

    let Some(mut did) = daemon_id else {
        return DIAG_DCI_NO_REG;
    };

    let fd = comm::current_fd();
    if fd >= 0 {
        let _ = comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_DCI_DEINIT as c_ulong,
            (&mut did as *mut i32).cast(),
            4,
        );
    }
    *client_id = 0;
    DIAG_DCI_NO_ERROR
}

pub fn register_dci_stream_proc(
    client_id: c_int,
    log_cb: DciLogCb,
    event_cb: DciEventCb,
) -> c_int {
    unsafe {
        DCI_LOCK.lock();
        let rc = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
            if let Some(idx) = find_slot_by_handle(slots, client_id) {
                slots[idx].log_cb = log_cb;
                slots[idx].event_cb = event_cb;
                DIAG_DCI_NO_ERROR
            } else {
                DIAG_DCI_NOT_SUPPORTED
            }
        } else {
            DIAG_DCI_NOT_SUPPORTED
        };
        DCI_LOCK.unlock();
        rc
    }
}

pub fn register_dci_stream(log_cb: DciLogCb, event_cb: DciEventCb) -> c_int {
    unsafe {
        DCI_LOCK.lock();
        let handle = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
            slots.first().filter(|s| s.active).map(|s| s.proc_handle)
        } else {
            None
        };
        DCI_LOCK.unlock();
        match handle {
            Some(h) => register_dci_stream_proc(h, log_cb, event_cb),
            None => DIAG_DCI_NO_REG,
        }
    }
}

pub unsafe fn send_dci_async_req(
    client_id: c_int,
    req_buf: *const u8,
    req_len: c_int,
    rsp_buf: *mut u8,
    rsp_len: c_int,
    rsp_cb: DciRspCb,
    data_ptr: *mut c_void,
) -> c_int {
    if req_buf.is_null() || req_len <= 0 || rsp_len < 0 {
        return DIAG_DCI_PARAM_FAIL;
    }
    let req_usize = req_len as usize;
    if req_usize > DCI_MAX_REQ_LEN {
        return DIAG_DCI_HUGE_PACKET;
    }

    let uid = DCI_NEXT_TXN_ID.fetch_add(1, Ordering::AcqRel) as i32;

    DCI_LOCK.lock();
    let found = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
        if let Some(idx) = find_slot_by_handle(slots, client_id) {
            slots[idx].txns.push(DciTxn {
                uid,
                rsp_buf,
                rsp_len: rsp_len as usize,
                rsp_cb,
                data_ptr,
            });
            true
        } else {
            false
        }
    } else {
        false
    };
    DCI_LOCK.unlock();

    if !found {
        return DIAG_DCI_NOT_SUPPORTED;
    }

    if !comm::is_connected() {
        return DIAG_DCI_SEND_DATA_FAIL;
    }

    // Wire DCI async request: `[u32: 0x40][i32: uid][req_buf[..req_len]]`
    let mut frame = Vec::with_capacity(8 + req_usize);
    frame.extend_from_slice(&DCI_DATA_TYPE.to_le_bytes());
    frame.extend_from_slice(&uid.to_le_bytes());
    frame.extend_from_slice(slice::from_raw_parts(req_buf, req_usize));

    if comm::write_blocking(&frame) == DIAG_DCI_NO_ERROR {
        DIAG_DCI_NO_ERROR
    } else {
        DIAG_DCI_SEND_DATA_FAIL
    }
}

pub unsafe fn log_stream_config(
    client_id: c_int,
    set_mask: c_int,
    log_codes: *const u16,
    num_codes: c_int,
) -> c_int {
    if num_codes <= 0 || log_codes.is_null() {
        return DIAG_DCI_PARAM_FAIL;
    }
    let byte_len = (num_codes as usize).saturating_mul(2);
    if byte_len > DCI_MAX_REQ_LEN {
        return DIAG_DCI_HUGE_PACKET;
    }

    DCI_LOCK.lock();
    let daemon_id = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
        slots
            .iter()
            .find(|s| s.active && s.proc_handle == client_id)
            .map(|s| s.daemon_id)
    } else {
        None
    };
    DCI_LOCK.unlock();

    let Some(did) = daemon_id else {
        return DIAG_DCI_NOT_SUPPORTED;
    };

    let codes = slice::from_raw_parts(log_codes, num_codes as usize);

    // Send wire frame `[u32: 0x40][i32: -1][i32: daemon_id][i32: set_mask][u32: num_codes][codes...]`
    if comm::is_connected() {
        let mut frame = Vec::with_capacity(20 + byte_len);
        frame.extend_from_slice(&DCI_DATA_TYPE.to_le_bytes());
        frame.extend_from_slice(&(-1i32).to_le_bytes());
        frame.extend_from_slice(&did.to_le_bytes());
        frame.extend_from_slice(&set_mask.to_le_bytes());
        frame.extend_from_slice(&(num_codes as u32).to_le_bytes());
        for &c in codes {
            frame.extend_from_slice(&c.to_le_bytes());
        }
        if comm::write_blocking(&frame) != DIAG_DCI_NO_ERROR {
            return DIAG_DCI_SEND_DATA_FAIL;
        }
    }

    // Update local per-client DCI log mask bits.
    DCI_LOCK.lock();
    if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
        if let Some(idx) = find_slot_by_handle(slots, client_id) {
            let mask = slots[idx]
                .log_mask
                .get_or_insert_with(|| Box::new([0u8; LOG_EQUIP_NUM * DCI_LOG_MASK_ENTRY_STRIDE]));
            for &code in codes {
                let eq = ((code >> 12) & 0x0f) as usize;
                let item = (code & 0x0fff) as usize;
                let off = eq * DCI_LOG_MASK_ENTRY_STRIDE + 2 + (item >> 3);
                let bit = 1u8 << (item & 7);
                if set_mask != 0 {
                    mask[off] |= bit;
                } else {
                    mask[off] &= !bit;
                }
            }
        }
    }
    DCI_LOCK.unlock();
    DIAG_DCI_NO_ERROR
}

pub unsafe fn event_stream_config(
    client_id: c_int,
    set_mask: c_int,
    event_ids: *const c_int,
    num_codes: c_int,
) -> c_int {
    if num_codes <= 0 || event_ids.is_null() {
        return DIAG_DCI_PARAM_FAIL;
    }
    let byte_len = (num_codes as usize).saturating_mul(4);
    if byte_len > DCI_MAX_REQ_LEN {
        return DIAG_DCI_HUGE_PACKET;
    }

    DCI_LOCK.lock();
    let daemon_id = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
        slots
            .iter()
            .find(|s| s.active && s.proc_handle == client_id)
            .map(|s| s.daemon_id)
    } else {
        None
    };
    DCI_LOCK.unlock();

    let Some(did) = daemon_id else {
        return DIAG_DCI_NOT_SUPPORTED;
    };

    let ids = slice::from_raw_parts(event_ids, num_codes as usize);

    // Send wire frame `[u32: 0x40][i32: -2][i32: daemon_id][i32: set_mask][u32: num_codes][ids...]`
    if comm::is_connected() {
        let mut frame = Vec::with_capacity(20 + byte_len);
        frame.extend_from_slice(&DCI_DATA_TYPE.to_le_bytes());
        frame.extend_from_slice(&(-2i32).to_le_bytes());
        frame.extend_from_slice(&did.to_le_bytes());
        frame.extend_from_slice(&set_mask.to_le_bytes());
        frame.extend_from_slice(&(num_codes as u32).to_le_bytes());
        for &id in ids {
            frame.extend_from_slice(&id.to_le_bytes());
        }
        if comm::write_blocking(&frame) != DIAG_DCI_NO_ERROR {
            return DIAG_DCI_SEND_DATA_FAIL;
        }
    }

    // Update local per-client DCI event mask bits.
    DCI_LOCK.lock();
    if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
        if let Some(idx) = find_slot_by_handle(slots, client_id) {
            let mask = slots[idx]
                .event_mask
                .get_or_insert_with(|| Box::new([0u8; DCI_EVENT_MASK_SIZE]));
            for &id in ids {
                if id >= 0 {
                    let byte_idx = (id as usize) >> 3;
                    if byte_idx < DCI_EVENT_MASK_SIZE {
                        let bit = 1u8 << ((id as usize) & 7);
                        if set_mask != 0 {
                            mask[byte_idx] |= bit;
                        } else {
                            mask[byte_idx] &= !bit;
                        }
                    }
                }
            }
        }
    }
    DCI_LOCK.unlock();
    DIAG_DCI_NO_ERROR
}

pub unsafe fn get_log_status(client_id: c_int, log_code: u16, value: *mut Boolean) -> c_int {
    if value.is_null() {
        return DIAG_DCI_PARAM_FAIL;
    }

    DCI_LOCK.lock();
    let info = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
        slots
            .iter()
            .find(|s| s.active && s.proc_handle == client_id)
            .map(|s| {
                let eq = ((log_code >> 12) & 0x0f) as usize;
                let item = (log_code & 0x0fff) as usize;
                let local_bit = s
                    .log_mask
                    .as_ref()
                    .map(|m| {
                        ((m[eq * DCI_LOG_MASK_ENTRY_STRIDE + 2 + (item >> 3)] >> (item & 7)) & 1)
                            as Boolean
                    })
                    .unwrap_or(0);
                (s.daemon_id, local_bit)
            })
    } else {
        None
    };
    DCI_LOCK.unlock();

    let Some((did, local_bit)) = info else {
        return DIAG_DCI_NOT_SUPPORTED;
    };

    let fd = comm::current_fd();
    if fd >= 0 {
        let mut req = [0u8; 10];
        req[0..4].copy_from_slice(&did.to_le_bytes());
        req[4..6].copy_from_slice(&log_code.to_le_bytes());
        let rc = comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_DCI_LOG_STATUS as c_ulong,
            req.as_mut_ptr().cast(),
            req.len(),
        );
        if rc == DIAG_DCI_NO_ERROR {
            let status = i32::from_le_bytes([req[0], req[1], req[2], req[3]]);
            *value = if status != 0 { 1 } else { 0 };
            return DIAG_DCI_NO_ERROR;
        }
    }

    *value = local_bit;
    DIAG_DCI_NO_ERROR
}

pub unsafe fn get_event_status(client_id: c_int, event_id: u16, value: *mut Boolean) -> c_int {
    if value.is_null() {
        return DIAG_DCI_PARAM_FAIL;
    }

    DCI_LOCK.lock();
    let info = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
        slots
            .iter()
            .find(|s| s.active && s.proc_handle == client_id)
            .map(|s| {
                let byte_idx = (event_id as usize) >> 3;
                let local_bit = s
                    .event_mask
                    .as_ref()
                    .filter(|_| byte_idx < DCI_EVENT_MASK_SIZE)
                    .map(|m| ((m[byte_idx] >> (event_id & 7)) & 1) as Boolean)
                    .unwrap_or(0);
                (s.daemon_id, local_bit)
            })
    } else {
        None
    };
    DCI_LOCK.unlock();

    let Some((did, local_bit)) = info else {
        return DIAG_DCI_NOT_SUPPORTED;
    };

    let fd = comm::current_fd();
    if fd >= 0 {
        let mut req = [0u8; 10];
        req[0..4].copy_from_slice(&did.to_le_bytes());
        req[4..8].copy_from_slice(&(event_id as u32).to_le_bytes());
        let rc = comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_DCI_EVENT_STATUS as c_ulong,
            req.as_mut_ptr().cast(),
            req.len(),
        );
        if rc == DIAG_DCI_NO_ERROR {
            let status = i32::from_le_bytes([req[0], req[1], req[2], req[3]]);
            *value = if status != 0 { 1 } else { 0 };
            return DIAG_DCI_NO_ERROR;
        }
    }

    *value = local_bit;
    DIAG_DCI_NO_ERROR
}

pub fn disable_all_logs(client_id: c_int) -> c_int {
    unsafe {
        DCI_LOCK.lock();
        let did = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
            if let Some(idx) = find_slot_by_handle(slots, client_id) {
                if let Some(ref mut mask) = slots[idx].log_mask {
                    neon::bulk_zero(mask.as_mut_ptr(), mask.len());
                }
                Some(slots[idx].daemon_id)
            } else {
                None
            }
        } else {
            None
        };
        DCI_LOCK.unlock();

        let Some(mut daemon_id) = did else {
            return DIAG_DCI_NOT_SUPPORTED;
        };
        let fd = comm::current_fd();
        if fd >= 0 {
            let _ = comm::diag_lsm_comm_ioctl(
                fd,
                DIAG_IOCTL_DCI_CLEAR_LOGS as c_ulong,
                (&mut daemon_id as *mut i32).cast(),
                4,
            );
        }
        DIAG_DCI_NO_ERROR
    }
}

pub fn disable_all_events(client_id: c_int) -> c_int {
    unsafe {
        DCI_LOCK.lock();
        let did = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
            if let Some(idx) = find_slot_by_handle(slots, client_id) {
                if let Some(ref mut mask) = slots[idx].event_mask {
                    neon::bulk_zero(mask.as_mut_ptr(), mask.len());
                }
                Some(slots[idx].daemon_id)
            } else {
                None
            }
        } else {
            None
        };
        DCI_LOCK.unlock();

        let Some(mut daemon_id) = did else {
            return DIAG_DCI_NOT_SUPPORTED;
        };
        let fd = comm::current_fd();
        if fd >= 0 {
            let _ = comm::diag_lsm_comm_ioctl(
                fd,
                DIAG_IOCTL_DCI_CLEAR_EVENTS as c_ulong,
                (&mut daemon_id as *mut i32).cast(),
                4,
            );
        }
        DIAG_DCI_NO_ERROR
    }
}

pub fn vote_real_time(client_id: c_int, real_time: c_int) -> c_int {
    if !(0..=1).contains(&real_time) {
        return DIAG_DCI_PARAM_FAIL;
    }
    unsafe {
        DCI_LOCK.lock();
        let found = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
            if let Some(idx) = find_slot_by_handle(slots, client_id) {
                slots[idx].real_time_vote = real_time;
                Some((slots[idx].daemon_id, idx as i32))
            } else {
                None
            }
        } else {
            None
        };
        DCI_LOCK.unlock();

        let Some((did, proc_id)) = found else {
            return DIAG_DCI_NOT_SUPPORTED;
        };
        let fd = comm::current_fd();
        if fd >= 0 {
            let mut vote = [0u8; 8];
            vote[0..2].copy_from_slice(&(did as u16).to_le_bytes());
            vote[2..4].copy_from_slice(&(proc_id as u16).to_le_bytes());
            vote[4..8].copy_from_slice(&real_time.to_le_bytes());
            let _ = comm::diag_lsm_comm_ioctl(
                fd,
                DIAG_IOCTL_VOTE_REAL_TIME as c_ulong,
                vote.as_mut_ptr().cast(),
                vote.len(),
            );
        }
        DIAG_DCI_NO_ERROR
    }
}

pub unsafe fn get_real_time_status_proc(proc_id: c_int, real_time: *mut c_int) -> c_int {
    if real_time.is_null() {
        return DIAG_DCI_PARAM_FAIL;
    }
    let _ = init();
    let num_procs = DCI_NUM_PROCS.load(Ordering::Acquire);
    if proc_id < 0 || proc_id >= num_procs {
        return DIAG_DCI_NOT_SUPPORTED;
    }

    let mut req: u64 = (proc_id as u64) << 32;
    let fd = comm::current_fd();
    if fd >= 0 {
        let _ = comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_GET_REAL_TIME as c_ulong,
            (&mut req as *mut u64).cast(),
            8,
        );
    }
    *real_time = (req & 0xffff_ffff) as i32;
    DIAG_DCI_NO_ERROR
}

#[inline]
pub unsafe fn get_real_time_status(real_time: *mut c_int) -> c_int {
    get_real_time_status_proc(0, real_time)
}

pub fn register_dci_signal_data(client_id: c_int, signal_type: c_int) -> c_int {
    if signal_type < 1 {
        return DIAG_DCI_PARAM_FAIL;
    }
    unsafe {
        DCI_LOCK.lock();
        let rc = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
            if let Some(idx) = find_slot_by_handle(slots, client_id) {
                slots[idx].signal_enabled = true;
                slots[idx].signal_num = signal_type;
                DIAG_DCI_NO_ERROR
            } else {
                DIAG_DCI_NOT_SUPPORTED
            }
        } else {
            DIAG_DCI_NOT_SUPPORTED
        };
        DCI_LOCK.unlock();
        rc
    }
}

pub fn deregister_dci_signal_data(client_id: c_int) -> c_int {
    unsafe {
        DCI_LOCK.lock();
        let rc = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
            if let Some(idx) = find_slot_by_handle(slots, client_id) {
                if slots[idx].signal_num == 0 {
                    DIAG_DCI_NO_REG
                } else {
                    slots[idx].signal_enabled = false;
                    slots[idx].signal_num = 0;
                    DIAG_DCI_NO_ERROR
                }
            } else {
                DIAG_DCI_NOT_SUPPORTED
            }
        } else {
            DIAG_DCI_NOT_SUPPORTED
        };
        DCI_LOCK.unlock();
        rc
    }
}

pub unsafe fn get_health_stats_proc(
    client_id: c_int,
    stats: *mut DiagDciHealthStats,
    proc_id: c_int,
) -> c_int {
    if stats.is_null() {
        return DIAG_DCI_NO_MEM;
    }
    // Stock validation: proc_id must be -1 (ALL) or 0..=16.
    if !(-1..=16).contains(&proc_id) {
        return DIAG_DCI_PARAM_FAIL;
    }

    DCI_LOCK.lock();
    let did = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
        slots
            .iter()
            .find(|s| s.active && s.proc_handle == client_id)
            .map(|s| s.daemon_id)
    } else {
        None
    };
    DCI_LOCK.unlock();

    let Some(daemon_id) = did else {
        return DIAG_DCI_NOT_SUPPORTED;
    };

    let fd = comm::current_fd();
    if fd >= 0 {
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&daemon_id.to_le_bytes());
        req[20..24].copy_from_slice(&(*stats).reset_status.to_le_bytes());
        req[24..28].copy_from_slice(&proc_id.to_le_bytes());

        let rc = comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_DCI_HEALTH_STATS as c_ulong,
            req.as_mut_ptr().cast(),
            req.len(),
        );
        if rc == DIAG_DCI_NO_ERROR {
            (*stats).dropped_logs = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
            (*stats).dropped_events = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
            (*stats).received_logs = u32::from_le_bytes([req[12], req[13], req[14], req[15]]);
            (*stats).received_events = u32::from_le_bytes([req[16], req[17], req[18], req[19]]);
            return DIAG_DCI_NO_ERROR;
        }
    }

    // Clean zeroed stats on silent daemon (never deadlocks).
    (*stats).dropped_logs = 0;
    (*stats).dropped_events = 0;
    (*stats).received_logs = 0;
    (*stats).received_events = 0;
    DIAG_DCI_NO_ERROR
}

pub unsafe fn get_health_stats(stats: *mut DiagDciHealthStats) -> c_int {
    DCI_LOCK.lock();
    let handle = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
        slots.first().filter(|s| s.active).map(|s| s.proc_handle)
    } else {
        None
    };
    DCI_LOCK.unlock();
    match handle {
        Some(h) => get_health_stats_proc(h, stats, -1),
        None => DIAG_DCI_NO_REG,
    }
}

pub unsafe fn get_dci_support_list_proc(proc_id: c_int, list: *mut u16) -> c_int {
    let _ = init();
    let num_procs = DCI_NUM_PROCS.load(Ordering::Acquire);
    if proc_id < 0 || proc_id >= num_procs {
        return DIAG_DCI_PARAM_FAIL;
    }
    if list.is_null() {
        return DIAG_DCI_NO_MEM;
    }

    let fd = comm::current_fd();
    if fd >= 0 {
        let mut req = [0u8; 6];
        req[0..4].copy_from_slice(&proc_id.to_le_bytes());
        let rc = comm::diag_lsm_comm_ioctl(
            fd,
            DIAG_IOCTL_DCI_SUPPORT as c_ulong,
            req.as_mut_ptr().cast(),
            req.len(),
        );
        if rc == DIAG_DCI_NO_ERROR {
            *list = u16::from_le_bytes([req[4], req[5]]);
            return DIAG_DCI_NO_ERROR;
        }
    }
    *list = 0;
    DIAG_DCI_NO_ERROR
}

#[inline]
pub unsafe fn get_dci_support_list(list: *mut u16) -> c_int {
    get_dci_support_list_proc(0, list)
}

pub fn configure_buffering_mode(
    client_id: c_int,
    mode: u8,
    low_wm_val: u8,
    high_wm_val: u8,
) -> c_int {
    if mode > 2
        || low_wm_val > high_wm_val
        || low_wm_val > 100
        || high_wm_val > 100
        || (low_wm_val != 0 && high_wm_val != 0 && low_wm_val == high_wm_val)
    {
        return DIAG_DCI_PARAM_FAIL;
    }

    unsafe {
        DCI_LOCK.lock();
        let did = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
            slots
                .iter()
                .find(|s| s.active && s.proc_handle == client_id)
                .map(|s| s.daemon_id)
        } else {
            None
        };
        DCI_LOCK.unlock();

        let Some(daemon_id) = did else {
            return DIAG_DCI_NOT_SUPPORTED;
        };

        let fd = comm::current_fd();
        if fd >= 0 {
            let cfg = DiagDciBufferingTxMode {
                peripheral: 0,
                mode,
                low_wm_val,
                high_wm_val,
            };
            let mut arg = [0u8; 12];
            arg[0..4].copy_from_slice(&daemon_id.to_le_bytes());
            arg[4] = cfg.peripheral;
            arg[5] = cfg.mode;
            arg[6] = cfg.low_wm_val;
            arg[7] = cfg.high_wm_val;
            let _ = comm::diag_lsm_comm_ioctl(
                fd,
                DIAG_IOCTL_VOTE_DCI_BUFFERING_MODE as c_ulong,
                arg.as_mut_ptr().cast(),
                arg.len(),
            );
        }
        DIAG_DCI_NO_ERROR
    }
}

pub fn drain_buffer(client_id: c_int) -> c_int {
    unsafe {
        DCI_LOCK.lock();
        let did = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
            slots
                .iter()
                .find(|s| s.active && s.proc_handle == client_id)
                .map(|s| s.daemon_id)
        } else {
            None
        };
        DCI_LOCK.unlock();

        let Some(daemon_id) = did else {
            return DIAG_DCI_NOT_SUPPORTED;
        };
        let fd = comm::current_fd();
        if fd >= 0 {
            let mut arg = [0u8; 8];
            arg[0..4].copy_from_slice(&daemon_id.to_le_bytes());
            let _ = comm::diag_lsm_comm_ioctl(
                fd,
                DIAG_IOCTL_DCI_DRAIN_IMMEDIATE as c_ulong,
                arg.as_mut_ptr().cast(),
                arg.len(),
            );
        }
        DIAG_DCI_NO_ERROR
    }
}

pub fn register_for_buffering_mode_status(client_id: c_int, cb: DciBufferingModeCb) -> c_int {
    unsafe {
        DCI_LOCK.lock();
        let rc = if let Some(ref mut slots) = *ptr::addr_of_mut!(DCI_SLOTS) {
            if let Some(idx) = find_slot_by_handle(slots, client_id) {
                slots[idx].buf_cb = cb;
                DIAG_DCI_NO_ERROR
            } else {
                DIAG_DCI_NOT_SUPPORTED
            }
        } else {
            DIAG_DCI_NOT_SUPPORTED
        };
        DCI_LOCK.unlock();
        rc
    }
}

// ============================================================================
// Incoming DCI RX Frame Dispatch (`DCI_RX_DATA_TYPE = 0x40`, `DCI_BUFFERING_STATUS = 0x2000`)
// ============================================================================

pub fn notify_buffering_status(proc_id: i32, status: u32) {
    unsafe {
        DCI_LOCK.lock();
        let cb = if let Some(ref slots) = *ptr::addr_of!(DCI_SLOTS) {
            if proc_id >= 0 && (proc_id as usize) < slots.len() {
                slots[proc_id as usize].buf_cb
            } else {
                None
            }
        } else {
            None
        };
        DCI_LOCK.unlock();
        if let Some(f) = cb {
            f(status);
        }
    }
}

/// Processes incoming `DCI_DATA_TYPE` (`0x40`) payload: `[i32 proc][i32 len][items...]`.
pub fn process_rx_data(payload: &[u8]) {
    if payload.len() < 12 {
        return;
    }
    let proc_id = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let total_len = i32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    if proc_id < 0 || total_len <= 0 {
        return;
    }
    let items = &payload[8..payload.len().min(8 + total_len as usize)];
    if items.len() < 4 {
        return;
    }
    let item_type = i32::from_le_bytes([items[0], items[1], items[2], items[3]]);
    let body = &items[4..];

    unsafe {
        DCI_LOCK.lock();
        let p = proc_id as usize;
        match item_type {
            -1 => {
                // DCI Log item
                let cb = (*ptr::addr_of!(DCI_SLOTS))
                    .as_ref()
                    .and_then(|s| s.get(p))
                    .and_then(|s| s.log_cb);
                DCI_LOCK.unlock();
                if let Some(f) = cb {
                    f(body.as_ptr() as *mut u8, body.len() as c_int);
                }
            }
            -2 => {
                // DCI Event item
                let cb = (*ptr::addr_of!(DCI_SLOTS))
                    .as_ref()
                    .and_then(|s| s.get(p))
                    .and_then(|s| s.event_cb);
                DCI_LOCK.unlock();
                if let Some(f) = cb {
                    f(body.as_ptr() as *mut u8, body.len() as c_int);
                }
            }
            0 => {
                // DCI Command Response item: `[i32 uid][rsp_bytes...]`
                if body.len() < 4 {
                    DCI_LOCK.unlock();
                    return;
                }
                let uid = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                let rsp_data = &body[4..];
                let txn = (*ptr::addr_of_mut!(DCI_SLOTS))
                    .as_mut()
                    .and_then(|s| s.get_mut(p))
                    .and_then(|slot| {
                        slot.txns
                            .iter()
                            .position(|t| t.uid == uid)
                            .map(|idx| slot.txns.remove(idx))
                    });
                DCI_LOCK.unlock();

                if let Some(t) = txn {
                    let copy_n = rsp_data.len().min(t.rsp_len);
                    if !t.rsp_buf.is_null() && copy_n > 0 {
                        neon::bulk_copy(t.rsp_buf, rsp_data.as_ptr(), copy_n);
                    }
                    if let Some(cb) = t.rsp_cb {
                        cb(t.rsp_buf, copy_n as c_int, t.data_ptr);
                    }
                }
            }
            _ => {
                DCI_LOCK.unlock();
            }
        }
    }
}
