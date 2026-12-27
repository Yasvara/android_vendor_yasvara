// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Command & Subsystem Packet Dispatch (`diagpkt_*`).
//!
//! Bit-exact ARM64 buffer layouts:
//! - `diagpkt_alloc` / `diagpkt_subsys_alloc` / `diagpkt_subsys_alloc_v2` / `diagpkt_err_rsp`:
//!   Pool 2 (`len + 0x22`, max `16384 B` — `libats.so` requests `15332 B`!), returns `base + 0x20`
//!   with `pattern = 0xDEADD00D` at `-0x0c`, `allocated_size` at `-0x08`, `cur_length` at `-0x04`,
//!   and `0xADDE` tail canary at `+cur_length`.
//! - `diagpkt_subsys_alloc_v2_delay`:
//!   Pool 1 (`len + 8`), returns `base + 8` with `length` at `-0x08` and `data_type = 4` at `-0x04`.

use alloc::vec::Vec;
use core::ffi::{c_int, c_ulong, c_void};
use core::ptr;
use core::slice;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::abi::{
    DiagPktDelayPrefix, DiagPktPrefix, DiagPktUserTableType, DCI_PKT_RSP_TYPE, DCI_PKT_TYPE,
    DELAYED_RSP_TYPE, DIAGPKT_NO_SUBSYS_ID, DIAGPKT_PATTERN, DIAGPKT_TAIL_CANARY,
    DIAG_DCI_CMD_RSP_CODE, DIAG_DCI_DELAYED_RSP_CODE, DIAG_IOCTL_COMMAND_DEREG,
    DIAG_IOCTL_COMMAND_REG, DIAG_IOCTL_GET_DELAYED_RSP_ID, DIAG_SUBSYS_CMD_F,
    DIAG_SUBSYS_CMD_VER_2_F, MAX_CMD_REQ_SIZE, MAX_CMD_RSP_SIZE, MAX_DIAGPKT_ALLOC_LEN, PKT_REQ_TYPE,
    PKT_TYPE,
};
use crate::sys::RawMutexCell;
use crate::{comm, neon, pool};

const MAX_MASTER_TABLES: usize = 128;

static TBL_LOCK: RawMutexCell = RawMutexCell::new();
static TABLE_COUNT: AtomicU32 = AtomicU32::new(0);
static mut MASTER_TABLES: [*const DiagPktUserTableType; MAX_MASTER_TABLES] =
    [ptr::null(); MAX_MASTER_TABLES];

/// Active request context (matches stock `DAT_002da5a0` / `DAT_002da5a4`).
static CURRENT_PKT_TYPE: AtomicU32 = AtomicU32::new(PKT_TYPE);
static CURRENT_DCI_UID: AtomicU32 = AtomicU32::new(0);

/// Tracks DCI delayed response `(delayed_rsp_id, uid)` mappings.
static DCI_DELAY_LOCK: RawMutexCell = RawMutexCell::new();
static mut DCI_DELAY_ENTRIES: Option<Vec<(u16, u32)>> = None;

pub fn init() -> bool {
    CURRENT_PKT_TYPE.store(PKT_TYPE, Ordering::Release);
    CURRENT_DCI_UID.store(0, Ordering::Release);
    true
}

pub fn deinit() -> bool {
    unsafe {
        TBL_LOCK.lock();
        let tbls = &mut *ptr::addr_of_mut!(MASTER_TABLES);
        for slot in tbls.iter_mut() {
            *slot = ptr::null();
        }
        TABLE_COUNT.store(0, Ordering::Release);
        TBL_LOCK.unlock();

        DCI_DELAY_LOCK.lock();
        *ptr::addr_of_mut!(DCI_DELAY_ENTRIES) = None;
        DCI_DELAY_LOCK.unlock();
    }
    CURRENT_PKT_TYPE.store(PKT_TYPE, Ordering::Release);
    CURRENT_DCI_UID.store(0, Ordering::Release);
    true
}

#[inline]
pub fn has_tables() -> bool {
    TABLE_COUNT.load(Ordering::Acquire) > 0
}

// ============================================================================
// Registration (`diagpkt_tbl_reg`, `__diagpkt_tbl_reg`, `diagpkt_reinit`)
// ============================================================================

/// Registers a user command dispatch table (`diagpkt_user_table_type`), sends wire `[u32: 5]`
/// registration frame to daemon, and lazily starts the RX thread if connected.
pub unsafe fn tbl_reg(tbl_ptr: *const DiagPktUserTableType) {
    if tbl_ptr.is_null() {
        return;
    }
    let tbl = &*tbl_ptr;
    if tbl.count == 0 || tbl.user_table.is_null() {
        return;
    }

    let mut inserted = false;
    TBL_LOCK.lock();
    let tbls = &mut *ptr::addr_of_mut!(MASTER_TABLES);
    for slot in tbls.iter_mut() {
        if *slot == tbl_ptr {
            inserted = true;
            break;
        }
    }
    if !inserted {
        for slot in tbls.iter_mut() {
            if slot.is_null() {
                *slot = tbl_ptr;
                TABLE_COUNT.fetch_add(1, Ordering::AcqRel);
                inserted = true;
                break;
            }
        }
    }
    TBL_LOCK.unlock();

    if !inserted {
        return;
    }

    send_table_reg_to_daemon(tbl);
    if comm::is_connected() {
        let _ = comm::ensure_rx_thread();
    }
}

unsafe fn send_table_reg_to_daemon(tbl: &DiagPktUserTableType) {
    let fd = comm::current_fd();
    if fd < 0 {
        return;
    }
    let count = tbl.count as usize;
    let payload_len = 4 + count * 8;
    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(&(count as u32).to_le_bytes());

    let entries = slice::from_raw_parts(tbl.user_table, count);
    for entry in entries {
        payload.extend_from_slice(&tbl.cmd_code.to_le_bytes());
        payload.extend_from_slice(&tbl.subsysid.to_le_bytes());
        payload.extend_from_slice(&entry.cmd_code_lo.to_le_bytes());
        payload.extend_from_slice(&entry.cmd_code_hi.to_le_bytes());
    }

    let _ = comm::diag_lsm_comm_ioctl(
        fd,
        DIAG_IOCTL_COMMAND_REG as c_ulong,
        payload.as_mut_ptr().cast(),
        payload.len(),
    );
}

/// Re-registers all stored tables with the daemon (e.g. after reconnect).
pub unsafe fn reinit() {
    let fd = comm::current_fd();
    if fd < 0 {
        return;
    }
    let _ = comm::diag_lsm_comm_ioctl(fd, DIAG_IOCTL_COMMAND_DEREG as c_ulong, ptr::null_mut(), 0);
    TBL_LOCK.lock();
    let tbls = *ptr::addr_of!(MASTER_TABLES);
    TBL_LOCK.unlock();

    for &t in &tbls {
        if !t.is_null() {
            send_table_reg_to_daemon(&*t);
        }
    }
}

// ============================================================================
// Incoming Request Dispatch (`diagpkt_LSM_process_request`)
// ============================================================================

pub unsafe fn process_request(req_ptr: *const u8, req_len: u32, pkt_type: c_int) {
    if req_ptr.is_null() || req_len == 0 {
        return;
    }
    if pkt_type != PKT_REQ_TYPE as c_int && pkt_type != DCI_PKT_TYPE as c_int {
        return;
    }

    let (payload_ptr, payload_len) = if pkt_type == DCI_PKT_TYPE as c_int {
        if req_len < 10 {
            return;
        }
        let uid = ptr::read_unaligned(req_ptr.add(5) as *const u32);
        CURRENT_PKT_TYPE.store(DCI_PKT_RSP_TYPE, Ordering::Release);
        CURRENT_DCI_UID.store(uid, Ordering::Release);
        (req_ptr.add(9), (req_len - 10) as u16)
    } else {
        CURRENT_PKT_TYPE.store(PKT_TYPE, Ordering::Release);
        CURRENT_DCI_UID.store(0, Ordering::Release);
        (req_ptr, req_len as u16)
    };

    if payload_len == 0 {
        return;
    }

    let b0 = *payload_ptr;
    let (subsys_id, subsys_cmd, expected_cmd_code): (u16, u16, u16) =
        if b0 == DIAG_SUBSYS_CMD_F || b0 == DIAG_SUBSYS_CMD_VER_2_F {
            if payload_len < 4 {
                return;
            }
            let sid = *payload_ptr.add(1) as u16;
            let scmd = ptr::read_unaligned(payload_ptr.add(2) as *const u16);
            let tbl_cmd = if b0 == DIAG_SUBSYS_CMD_VER_2_F {
                DIAG_SUBSYS_CMD_VER_2_F as u16
            } else {
                DIAGPKT_NO_SUBSYS_ID
            };
            (sid, scmd, tbl_cmd)
        } else {
            (DIAGPKT_NO_SUBSYS_ID, b0 as u16, DIAGPKT_NO_SUBSYS_ID)
        };

    // Copy table pointers under lock, then invoke callback outside lock to prevent deadlocks.
    TBL_LOCK.lock();
    let tbls = *ptr::addr_of!(MASTER_TABLES);
    TBL_LOCK.unlock();

    for &t_ptr in &tbls {
        if t_ptr.is_null() {
            continue;
        }
        let tbl = &*t_ptr;
        let cmd_match = tbl.cmd_code == expected_cmd_code
            || (b0 == DIAG_SUBSYS_CMD_F && tbl.cmd_code == DIAG_SUBSYS_CMD_F as u16);
        if tbl.subsysid != subsys_id || !cmd_match || tbl.user_table.is_null() || tbl.count == 0 {
            continue;
        }
        let entries = slice::from_raw_parts(tbl.user_table, tbl.count as usize);
        for entry in entries {
            if subsys_cmd >= entry.cmd_code_lo && subsys_cmd <= entry.cmd_code_hi {
                if let Some(func) = entry.func_ptr {
                    let rsp = func(payload_ptr as *mut c_void, payload_len);
                    if !rsp.is_null() {
                        commit(rsp);
                    }
                }
                return;
            }
        }
    }
}

// ============================================================================
// Allocation & Prefix / Canary Management
// ============================================================================

/// Allocates `length + 0x22` bytes from Pool 2 (max `16384 B`), returning `base + 0x20`.
/// Embeds `0xDEADD00D` at `ptr - 0x0c`, `allocated_size` at `ptr - 0x08`, `cur_length` at
/// `ptr - 0x04`, and `0xADDE` tail canary at `ptr + length`.
pub fn alloc(code: u8, length: u32) -> *mut c_void {
    if !comm::is_connected() || length == 0 || length > MAX_DIAGPKT_ALLOC_LEN {
        return ptr::null_mut();
    }

    let total_len = (length as usize) + 0x22;
    let base = pool::alloc(total_len, pool::POOL_TYPE_PKT);
    if base.is_null() {
        return ptr::null_mut();
    }

    let prefix = DiagPktPrefix {
        data_type: CURRENT_PKT_TYPE.load(Ordering::Acquire),
        reserved: [0u8; 16],
        pattern: DIAGPKT_PATTERN,
        allocated_size: length,
        cur_length: length,
    };

    unsafe {
        ptr::write_unaligned(base.cast::<DiagPktPrefix>(), prefix);
        let user_ptr = base.add(0x20);
        *user_ptr = code;
        ptr::write_unaligned(user_ptr.add(length as usize) as *mut u16, DIAGPKT_TAIL_CANARY);
        user_ptr.cast::<c_void>()
    }
}

/// Allocates a Subsystem V1 response (`cmd_code = 0x4b`).
pub fn subsys_alloc(id: u8, code: u16, length: u32) -> *mut c_void {
    let p = alloc(DIAG_SUBSYS_CMD_F, length);
    if !p.is_null() && length >= 4 {
        unsafe {
            let b = p as *mut u8;
            *b.add(1) = id;
            ptr::write_unaligned(b.add(2) as *mut u16, code);
        }
    }
    p
}

/// Checks whether `(subsys_id, subsys_cmd)` is registered with `delay_flag != 0`.
unsafe fn lookup_delay_flag(id: u8, code: u16) -> bool {
    TBL_LOCK.lock();
    let tbls = *ptr::addr_of!(MASTER_TABLES);
    TBL_LOCK.unlock();

    for &t_ptr in &tbls {
        if t_ptr.is_null() {
            continue;
        }
        let tbl = &*t_ptr;
        if tbl.subsysid != id as u16 || tbl.user_table.is_null() || tbl.count == 0 {
            continue;
        }
        let entries = slice::from_raw_parts(tbl.user_table, tbl.count as usize);
        for entry in entries {
            if code >= entry.cmd_code_lo && code <= entry.cmd_code_hi {
                return tbl.delay_flag != 0;
            }
        }
    }
    false
}

/// Allocates a Subsystem V2 response (`cmd_code = 0x80`).
pub fn subsys_alloc_v2(id: u8, code: u16, length: u32) -> *mut c_void {
    if !comm::is_connected() {
        return ptr::null_mut();
    }
    let p = alloc(DIAG_SUBSYS_CMD_VER_2_F, length);
    if p.is_null() {
        return ptr::null_mut();
    }
    if length >= 12 {
        unsafe {
            let b = p as *mut u8;
            *b.add(1) = id;
            ptr::write_unaligned(b.add(2) as *mut u16, code);
            ptr::write_unaligned(b.add(4) as *mut u32, 0u32); // status = 0
            let mut delayed_id: u16 = 0;
            if lookup_delay_flag(id, code) {
                let fd = comm::current_fd();
                if comm::diag_lsm_comm_ioctl(
                    fd,
                    DIAG_IOCTL_GET_DELAYED_RSP_ID as c_ulong,
                    (&mut delayed_id as *mut u16).cast(),
                    2,
                ) != 0
                {
                    delayed_id = 0;
                }
            }
            ptr::write_unaligned(b.add(8) as *mut u16, delayed_id);
            ptr::write_unaligned(b.add(10) as *mut u16, 0u16); // rsp_cnt = 0
        }
    }
    p
}

/// Allocates a Subsystem V2 delayed response (`length + 8`, Pool 1, returns `base + 8`).
/// Prefix: `ptr - 8 = u32 length`, `ptr - 4 = u32 4 (DELAYED_RSP_TYPE)`.
pub fn subsys_alloc_v2_delay(
    id: u8,
    code: u16,
    delayed_rsp_id: u16,
    length: u32,
) -> *mut c_void {
    if !comm::is_connected() || length == 0 || length > MAX_DIAGPKT_ALLOC_LEN {
        return ptr::null_mut();
    }
    let total_len = (length as usize) + 8;
    let base = pool::alloc(total_len, pool::POOL_TYPE_GENERIC);
    if base.is_null() {
        return ptr::null_mut();
    }

    let prefix = DiagPktDelayPrefix {
        length,
        data_type: DELAYED_RSP_TYPE,
    };
    unsafe {
        ptr::write_unaligned(base.cast::<DiagPktDelayPrefix>(), prefix);
        let user_ptr = base.add(8);
        if length >= 12 {
            *user_ptr = DIAG_SUBSYS_CMD_VER_2_F;
            *user_ptr.add(1) = id;
            ptr::write_unaligned(user_ptr.add(2) as *mut u16, code);
            ptr::write_unaligned(user_ptr.add(4) as *mut u32, 0u32); // status
            ptr::write_unaligned(user_ptr.add(8) as *mut u16, delayed_rsp_id);
            ptr::write_unaligned(user_ptr.add(10) as *mut u16, 1u16); // rsp_cnt = 1
        }
        user_ptr.cast::<c_void>()
    }
}

/// Allocates an error response copying `min(req_len, 16)` bytes at `rsp + 1`.
pub unsafe fn err_rsp(code: u8, req_pkt: *const c_void, req_len: u16) -> *mut c_void {
    let copy_len = (req_len as usize).min(16);
    let rsp_len = (copy_len + 1) as u32;
    let rsp = alloc(code, rsp_len);
    if !rsp.is_null() && !req_pkt.is_null() && copy_len > 0 {
        neon::bulk_copy((rsp as *mut u8).add(1), req_pkt as *const u8, copy_len);
    }
    rsp
}

/// Shortens an allocated packet and moves the `0xADDE` tail canary to `ptr + length`.
pub unsafe fn shorten(ptr_arg: *mut c_void, length: u32) {
    if ptr_arg.is_null() {
        return;
    }
    let user_ptr = ptr_arg as *mut u8;
    let alloc_size = ptr::read_unaligned(user_ptr.sub(8) as *const u32);
    if length < alloc_size {
        ptr::write_unaligned(user_ptr.sub(4) as *mut u32, length);
        ptr::write_unaligned(user_ptr.add(length as usize) as *mut u16, DIAGPKT_TAIL_CANARY);
    }
}

/// Frees a packet allocated by `diagpkt_alloc`/`diagpkt_subsys_alloc` (`base = ptr - 0x20`).
pub unsafe fn free(ptr_arg: *mut c_void) {
    if ptr_arg.is_null() {
        return;
    }
    let base = (ptr_arg as *mut u8).sub(0x20);
    pool::free(base, pool::POOL_TYPE_PKT);
}

// ============================================================================
// Commit & Delay Commit
// ============================================================================

/// Commits an immediate packet allocated by `diagpkt_alloc`/`diagpkt_subsys_alloc*` and frees it.
pub unsafe fn commit(ptr_arg: *mut c_void) {
    if ptr_arg.is_null() {
        return;
    }
    let user_ptr = ptr_arg as *mut u8;
    let base = user_ptr.sub(0x20);
    let cur_len = ptr::read_unaligned(user_ptr.sub(4) as *const u32) as usize;
    // Match stock: zero the 16 reserved bytes at `ptr - 0x1c .. ptr - 0x0c`.
    ptr::write_bytes(user_ptr.sub(0x1c), 0, 16);

    if cur_len > 0 && cur_len <= MAX_DIAGPKT_ALLOC_LEN as usize && comm::is_connected() {
        let pkt_type = CURRENT_PKT_TYPE.load(Ordering::Acquire);
        if pkt_type == DCI_PKT_RSP_TYPE {
            let uid = CURRENT_DCI_UID.load(Ordering::Acquire);
            let is_v2 = *user_ptr == DIAG_SUBSYS_CMD_VER_2_F && cur_len >= 12;
            let (hdr_len, dci_code) = if is_v2 {
                let delayed_id = ptr::read_unaligned(user_ptr.add(8) as *const u16);
                DCI_DELAY_LOCK.lock();
                let list = (*ptr::addr_of_mut!(DCI_DELAY_ENTRIES)).get_or_insert_with(Vec::new);
                list.push((delayed_id, uid));
                DCI_DELAY_LOCK.unlock();
                (12usize, DIAG_DCI_DELAYED_RSP_CODE)
            } else {
                (9usize, DIAG_DCI_CMD_RSP_CODE)
            };
            let wire_len = hdr_len + cur_len;
            let tx = pool::alloc(wire_len, pool::POOL_TYPE_PKT);
            if !tx.is_null() {
                ptr::write_unaligned(tx as *mut u32, DCI_PKT_RSP_TYPE);
                *tx.add(4) = dci_code;
                if is_v2 {
                    *tx.add(5) = 0;
                    *tx.add(6) = 0;
                    *tx.add(7) = 0;
                    ptr::write_unaligned(tx.add(8) as *mut u32, uid);
                } else {
                    ptr::write_unaligned(tx.add(5) as *mut u32, uid);
                }
                neon::bulk_copy(tx.add(hdr_len), user_ptr, cur_len);
                let _ = comm::write_blocking(slice::from_raw_parts(tx, wire_len));
                pool::free(tx, pool::POOL_TYPE_PKT);
            }
        } else {
            let wire_len = 4 + cur_len;
            let tx = pool::alloc(wire_len, pool::POOL_TYPE_PKT);
            if !tx.is_null() {
                ptr::write_unaligned(tx as *mut u32, PKT_TYPE);
                neon::bulk_copy(tx.add(4), user_ptr, cur_len);
                let _ = comm::write_blocking(slice::from_raw_parts(tx, wire_len));
                pool::free(tx, pool::POOL_TYPE_PKT);
            }
        }
    }

    pool::free(base, pool::POOL_TYPE_PKT);
}

/// Commits a delayed V2 packet allocated by `diagpkt_subsys_alloc_v2_delay` (`base = ptr - 8`).
pub unsafe fn delay_commit(ptr_arg: *mut c_void) {
    if ptr_arg.is_null() {
        return;
    }
    let user_ptr = ptr_arg as *mut u8;
    let base = user_ptr.sub(8);
    let len = ptr::read_unaligned(base as *const u32) as usize;

    if len > 0 && len <= MAX_DIAGPKT_ALLOC_LEN as usize && comm::is_connected() {
        let mut dci_uid: Option<u32> = None;
        if len >= 12 {
            let delayed_id = ptr::read_unaligned(user_ptr.add(8) as *const u16);
            let rsp_cnt = ptr::read_unaligned(user_ptr.add(10) as *const u16);
            DCI_DELAY_LOCK.lock();
            if let Some(ref mut list) = *ptr::addr_of_mut!(DCI_DELAY_ENTRIES) {
                if let Some(pos) = list.iter().position(|&(id, _)| id == delayed_id) {
                    dci_uid = Some(list[pos].1);
                    if (rsp_cnt & 0x8000) == 0 {
                        list.swap_remove(pos);
                    }
                }
            }
            DCI_DELAY_LOCK.unlock();
        }

        if let Some(uid) = dci_uid {
            let wire_len = 12 + len;
            let tx = pool::alloc(wire_len, pool::POOL_TYPE_PKT);
            if !tx.is_null() {
                ptr::write_unaligned(tx as *mut u32, DCI_PKT_RSP_TYPE);
                ptr::write_unaligned(tx.add(4) as *mut u32, DIAG_DCI_DELAYED_RSP_CODE as u32);
                ptr::write_unaligned(tx.add(8) as *mut u32, uid);
                neon::bulk_copy(tx.add(12), user_ptr, len);
                let _ = comm::write_blocking(slice::from_raw_parts(tx, wire_len));
                pool::free(tx, pool::POOL_TYPE_PKT);
            }
        } else {
            // `ptr - 4` already holds `u32 DELAYED_RSP_TYPE (4)` directly before `user_ptr`!
            let wire = slice::from_raw_parts(user_ptr.sub(4), len + 4);
            let _ = comm::write_blocking(wire);
        }
    }

    pool::free(base, pool::POOL_TYPE_GENERIC);
}

// ============================================================================
// Header Accessors & Max Size Queries
// ============================================================================

#[inline]
pub unsafe fn get_cmd_code(ptr_arg: *const c_void) -> u8 {
    if ptr_arg.is_null() {
        0
    } else {
        *(ptr_arg as *const u8)
    }
}

#[inline]
pub unsafe fn set_cmd_code(ptr_arg: *mut c_void, code: u8) {
    if !ptr_arg.is_null() {
        *(ptr_arg as *mut u8) = code;
    }
}

#[inline]
pub unsafe fn subsys_get_id(ptr_arg: *const c_void) -> u8 {
    if ptr_arg.is_null() {
        return 0;
    }
    let b = ptr_arg as *const u8;
    let cmd = *b;
    if cmd != DIAG_SUBSYS_CMD_F && cmd != DIAG_SUBSYS_CMD_VER_2_F {
        return 0xff;
    }
    *b.add(1)
}

#[inline]
pub unsafe fn subsys_get_cmd_code(ptr_arg: *const c_void) -> u16 {
    if ptr_arg.is_null() {
        return 0;
    }
    let b = ptr_arg as *const u8;
    let cmd = *b;
    if cmd != DIAG_SUBSYS_CMD_F && cmd != DIAG_SUBSYS_CMD_VER_2_F {
        return 0xffff;
    }
    ptr::read_unaligned(b.add(2) as *const u16)
}

#[inline]
pub unsafe fn subsys_get_status(ptr_arg: *const c_void) -> u32 {
    if ptr_arg.is_null() {
        0
    } else {
        ptr::read_unaligned((ptr_arg as *const u8).add(4) as *const u32)
    }
}

#[inline]
pub unsafe fn subsys_set_status(ptr_arg: *mut c_void, status: u32) {
    if !ptr_arg.is_null() {
        ptr::write_unaligned((ptr_arg as *mut u8).add(4) as *mut u32, status);
    }
}

#[inline]
pub unsafe fn subsys_get_delayed_rsp_id(ptr_arg: *const c_void) -> u16 {
    if ptr_arg.is_null() {
        0
    } else {
        ptr::read_unaligned((ptr_arg as *const u8).add(8) as *const u16)
    }
}

#[inline]
pub unsafe fn subsys_reset_delayed_rsp_id(ptr_arg: *mut c_void) {
    if !ptr_arg.is_null() {
        ptr::write_unaligned((ptr_arg as *mut u8).add(8) as *mut u16, 0u16);
    }
}

#[inline]
pub unsafe fn subsys_set_rsp_cnt(ptr_arg: *mut c_void, cnt: u16) {
    if !ptr_arg.is_null() {
        ptr::write_unaligned((ptr_arg as *mut u8).add(10) as *mut u16, cnt);
    }
}

#[inline]
pub const fn query_max_cmd_req_size() -> u32 {
    MAX_CMD_REQ_SIZE
}

#[inline]
pub const fn query_max_cmd_rsp_size() -> u32 {
    MAX_CMD_RSP_SIZE
}
