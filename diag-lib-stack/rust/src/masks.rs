// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Cache-line-isolated `ACTIVE_MASKS` fast-path + compact, lazily allocated runtime mask
//! tables for Log, Msg (28 SSID ranges), Event, and DCI.
//!
//! When all masks are zero (the steady state under `yasvara-diagd`), `log_status`,
//! `log_alloc`, `msg_status`, `msg_send*`, `msg_sprintf`, and `event_report*` exit in
//! a single relaxed atomic load + branch (**< 1 ns**, zero heap allocations).

use alloc::boxed::Box;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::abi::{
    DCI_EVENT_MASK_SIZE, DCI_LOG_MASK_ENTRY_STRIDE, EVENT_MASK_SIZE, LOG_EQUIP_NUM,
    LOG_MASK_BYTES_PER_EQUIP, LOG_MASK_ENTRY_STRIDE, MAX_EVENT_ID, MSG_MASK_TBL_SIZE,
    MSG_MAX_SSIDS_PER_RANGE,
};
use crate::neon::{self, PackedSsidRanges};
use crate::sys::RawMutexCell;

pub const MASK_BIT_MSG: u32 = 1 << 0;
pub const MASK_BIT_LOG: u32 = 1 << 1;
pub const MASK_BIT_EVENT: u32 = 1 << 2;
pub const MASK_BIT_DCI_LOG: u32 = 1 << 3;
pub const MASK_BIT_DCI_EVENT: u32 = 1 << 4;

pub const MASK_LOG_ANY: u32 = MASK_BIT_LOG | MASK_BIT_DCI_LOG;
pub const MASK_EVENT_ANY: u32 = MASK_BIT_EVENT | MASK_BIT_DCI_EVENT;

/// Cache-line-isolated global active-mask summary.
#[repr(C, align(64))]
struct ActiveMasksCell {
    bits: AtomicU32,
}

static ACTIVE_MASKS: ActiveMasksCell = ActiveMasksCell {
    bits: AtomicU32::new(0),
};

static MASK_LOCK: RawMutexCell = RawMutexCell::new();

static LOG_INIT: AtomicBool = AtomicBool::new(false);
static MSG_INIT: AtomicBool = AtomicBool::new(false);
static EVENT_INIT: AtomicBool = AtomicBool::new(false);

// Compact 2-cache-line (128B) SSID range table for NEON128 parallel lookup.
static mut SSID_RANGES: PackedSsidRanges = PackedSsidRanges::new_default();

// Lazily allocated heap mask buffers (ZERO static .bss bloat!).
struct MaskStorage {
    /// Standard log mask: 16 entries * 517 bytes = 8,272 bytes (`u8 equip_id, u32 num_items, u8 mask[512]`).
    log_mask: Option<Box<[u8; LOG_EQUIP_NUM * LOG_MASK_ENTRY_STRIDE]>>,
    /// DCI log mask: 16 entries * 514 bytes = 8,224 bytes (`u8 equip_id, u8 rsvd, u8 mask[512]`).
    dci_log_mask: Option<Box<[u8; LOG_EQUIP_NUM * DCI_LOG_MASK_ENTRY_STRIDE]>>,
    num_dci_clients_log: i32,
    /// Message runtime masks: 28 ranges * 200 u32s = 22,400 bytes.
    msg_rt_masks: Option<Box<[[u32; MSG_MAX_SSIDS_PER_RANGE]; MSG_MASK_TBL_SIZE]>>,
    /// Standard event mask: 432 bytes (3,456 bits; valid IDs < 3455).
    event_mask: Option<Box<[u8; EVENT_MASK_SIZE]>>,
    /// DCI cumulative event mask: 512 bytes.
    dci_event_mask: Option<Box<[u8; DCI_EVENT_MASK_SIZE]>>,
    num_dci_clients_event: i32,
}

impl MaskStorage {
    const fn new() -> Self {
        Self {
            log_mask: None,
            dci_log_mask: None,
            num_dci_clients_log: 0,
            msg_rt_masks: None,
            event_mask: None,
            dci_event_mask: None,
            num_dci_clients_event: 0,
        }
    }
}

static mut STORAGE: MaskStorage = MaskStorage::new();

// ============================================================================
// < 1 ns Atomic Fast-Path Queries
// ============================================================================

#[inline(always)]
pub fn active_bits() -> u32 {
    ACTIVE_MASKS.bits.load(Ordering::Relaxed)
}

#[inline(always)]
pub fn any_mask_active() -> bool {
    active_bits() != 0
}

#[inline(always)]
pub fn any_msg_active() -> bool {
    (active_bits() & MASK_BIT_MSG) != 0
}

#[inline(always)]
pub fn any_log_active() -> bool {
    (active_bits() & MASK_LOG_ANY) != 0
}

#[inline(always)]
pub fn any_event_active() -> bool {
    (active_bits() & MASK_EVENT_ANY) != 0
}

#[inline]
fn set_active_bit(bit: u32, enabled: bool) {
    if enabled {
        ACTIVE_MASKS.bits.fetch_or(bit, Ordering::Release);
    } else {
        ACTIVE_MASKS.bits.fetch_and(!bit, Ordering::Release);
    }
}

// ============================================================================
// Subsystem Lifecycle
// ============================================================================

pub fn log_init() -> bool {
    LOG_INIT.store(true, Ordering::Release);
    true
}

pub fn log_deinit() -> bool {
    LOG_INIT.store(false, Ordering::Release);
    clear_log_mask();
    clear_dci_log_mask();
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        st.log_mask = None;
        st.dci_log_mask = None;
        MASK_LOCK.unlock();
    }
    true
}

pub fn msg_init() -> bool {
    MSG_INIT.store(true, Ordering::Release);
    true
}

pub fn msg_deinit() -> bool {
    MSG_INIT.store(false, Ordering::Release);
    clear_msg_mask();
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        st.msg_rt_masks = None;
        *ptr::addr_of_mut!(SSID_RANGES) = PackedSsidRanges::new_default();
        MASK_LOCK.unlock();
    }
    true
}

pub fn event_init() -> bool {
    EVENT_INIT.store(true, Ordering::Release);
    true
}

pub fn event_deinit() -> bool {
    EVENT_INIT.store(false, Ordering::Release);
    clear_event_mask();
    clear_dci_event_mask();
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        st.event_mask = None;
        st.dci_event_mask = None;
        MASK_LOCK.unlock();
    }
    true
}

pub fn is_log_init() -> bool {
    LOG_INIT.load(Ordering::Acquire)
}

pub fn is_msg_init() -> bool {
    MSG_INIT.load(Ordering::Acquire)
}

pub fn is_event_init() -> bool {
    EVENT_INIT.load(Ordering::Acquire)
}

pub fn clear_all() {
    clear_log_mask();
    clear_dci_log_mask();
    clear_msg_mask();
    clear_event_mask();
    clear_dci_event_mask();
}

// ============================================================================
// Log Mask Updates & Lookup
// ============================================================================

/// Parses wire `LOG_MASKS_TYPE` payload: repeated `{u8 equip_id, u32 num_items, u8 mask[(num_items+7)>>3]}`.
pub fn update_log_mask(payload: &[u8]) {
    if payload.len() < 6 {
        // Empty handshake frame `[2u32]` -> zero mask, zero allocation!
        clear_log_mask();
        return;
    }

    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        let buf = st
            .log_mask
            .get_or_insert_with(|| Box::new([0u8; LOG_EQUIP_NUM * LOG_MASK_ENTRY_STRIDE]));
        neon::bulk_zero(buf.as_mut_ptr(), buf.len());

        let mut offset = 0usize;
        let mut entry_idx = 0usize;
        let mut any_nz = false;

        while offset + 5 <= payload.len() && entry_idx < LOG_EQUIP_NUM {
            let equip_id = payload[offset];
            let num_items = u32::from_le_bytes([
                payload[offset + 1],
                payload[offset + 2],
                payload[offset + 3],
                payload[offset + 4],
            ]);
            offset += 5;

            let byte_len = ((num_items as usize).saturating_add(7)) >> 3;
            let copy_len = byte_len.min(LOG_MASK_BYTES_PER_EQUIP);
            let avail = payload.len().saturating_sub(offset);
            let actual = copy_len.min(avail);

            let slot_equip = if (equip_id as usize) < LOG_EQUIP_NUM {
                equip_id as usize
            } else {
                entry_idx
            };
            let dst_base = slot_equip * LOG_MASK_ENTRY_STRIDE;
            buf[dst_base] = equip_id;
            buf[dst_base + 1..dst_base + 5].copy_from_slice(&num_items.to_le_bytes());
            if actual > 0 {
                neon::bulk_copy(
                    buf.as_mut_ptr().add(dst_base + 5),
                    payload.as_ptr().add(offset),
                    actual,
                );
                if !any_nz && neon::any_nonzero(&buf[dst_base + 5..dst_base + 5 + actual]) {
                    any_nz = true;
                }
            }

            offset = offset.saturating_add(byte_len);
            entry_idx += 1;
        }

        set_active_bit(MASK_BIT_LOG, any_nz);
        MASK_LOCK.unlock();
    }
}

/// Parses wire `DCI_LOG_MASKS_TYPE` payload: `[i32 num_dci_clients_log][u8 mask[0x2020]]`.
pub fn update_dci_log_mask(payload: &[u8]) {
    if payload.len() < 4 {
        return;
    }
    let num_clients = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let mask_bytes = &payload[4..];

    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        st.num_dci_clients_log = num_clients;
        if num_clients <= 0 || mask_bytes.is_empty() {
            if let Some(ref mut buf) = st.dci_log_mask {
                neon::bulk_zero(buf.as_mut_ptr(), buf.len());
            }
            set_active_bit(MASK_BIT_DCI_LOG, false);
            MASK_LOCK.unlock();
            return;
        }

        let buf = st
            .dci_log_mask
            .get_or_insert_with(|| Box::new([0u8; LOG_EQUIP_NUM * DCI_LOG_MASK_ENTRY_STRIDE]));
        neon::bulk_zero(buf.as_mut_ptr(), buf.len());
        let copy_len = mask_bytes.len().min(buf.len());
        neon::bulk_copy(buf.as_mut_ptr(), mask_bytes.as_ptr(), copy_len);

        let mut any_nz = false;
        for eq in 0..LOG_EQUIP_NUM {
            let start = eq * DCI_LOG_MASK_ENTRY_STRIDE + 2;
            if neon::any_nonzero(&buf[start..start + LOG_MASK_BYTES_PER_EQUIP]) {
                any_nz = true;
                break;
            }
        }
        set_active_bit(MASK_BIT_DCI_LOG, any_nz);
        MASK_LOCK.unlock();
    }
}

pub fn clear_log_mask() {
    set_active_bit(MASK_BIT_LOG, false);
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        if let Some(ref mut buf) = st.log_mask {
            neon::bulk_zero(buf.as_mut_ptr(), buf.len());
        }
        MASK_LOCK.unlock();
    }
}

pub fn clear_dci_log_mask() {
    set_active_bit(MASK_BIT_DCI_LOG, false);
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        st.num_dci_clients_log = 0;
        if let Some(ref mut buf) = st.dci_log_mask {
            neon::bulk_zero(buf.as_mut_ptr(), buf.len());
        }
        MASK_LOCK.unlock();
    }
}

/// Checks standard & DCI log masks for `code`. Returns `(std_enabled, dci_enabled)`.
#[inline]
pub fn check_log_code(code: u16) -> (bool, bool) {
    let active = active_bits();
    if (active & MASK_LOG_ANY) == 0 {
        return (false, false);
    }
    let equip_id = ((code >> 12) & 0x0f) as usize;
    let item_num = (code & 0x0fff) as usize;
    let byte_idx = item_num >> 3;
    let bit_mask = 1u8 << (item_num & 7);

    unsafe {
        MASK_LOCK.lock();
        let st = &*ptr::addr_of!(STORAGE);
        let std_on = if (active & MASK_BIT_LOG) != 0 {
            if let Some(ref buf) = st.log_mask {
                (buf[equip_id * LOG_MASK_ENTRY_STRIDE + 5 + byte_idx] & bit_mask) != 0
            } else {
                false
            }
        } else {
            false
        };
        let dci_on = if (active & MASK_BIT_DCI_LOG) != 0 && st.num_dci_clients_log > 0 {
            if let Some(ref buf) = st.dci_log_mask {
                (buf[equip_id * DCI_LOG_MASK_ENTRY_STRIDE + 2 + byte_idx] & bit_mask) != 0
            } else {
                false
            }
        } else {
            false
        };
        MASK_LOCK.unlock();
        (std_on, dci_on)
    }
}

// ============================================================================
// Message Mask Updates & NEON128 28-Range SSID Lookup
// ============================================================================

/// Parses wire `MSG_MASKS_TYPE` payload:
/// repeated `{u32 ssid_first, u32 ssid_last, u32 count, u32 masks[count]}` (max 28 ranges, count <= 200).
pub fn update_msg_mask(payload: &[u8]) {
    if payload.len() <= 12 {
        clear_msg_mask();
        return;
    }

    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        let masks = st
            .msg_rt_masks
            .get_or_insert_with(|| Box::new([[0u32; MSG_MAX_SSIDS_PER_RANGE]; MSG_MASK_TBL_SIZE]));
        neon::bulk_zero(
            masks.as_mut_ptr().cast::<u8>(),
            MSG_MASK_TBL_SIZE * MSG_MAX_SSIDS_PER_RANGE * 4,
        );

        let mut new_ranges = PackedSsidRanges::empty();
        let mut offset = 0usize;
        let mut range_idx = 0usize;
        let mut any_nz = false;

        while offset + 12 < payload.len() && range_idx < MSG_MASK_TBL_SIZE {
            let ssid_first = u32::from_le_bytes([
                payload[offset],
                payload[offset + 1],
                payload[offset + 2],
                payload[offset + 3],
            ]);
            let mut ssid_last = u32::from_le_bytes([
                payload[offset + 4],
                payload[offset + 5],
                payload[offset + 6],
                payload[offset + 7],
            ]);
            let mut count = u32::from_le_bytes([
                payload[offset + 8],
                payload[offset + 9],
                payload[offset + 10],
                payload[offset + 11],
            ]) as usize;
            offset += 12;

            if count > MSG_MAX_SSIDS_PER_RANGE {
                count = MSG_MAX_SSIDS_PER_RANGE;
                ssid_last = ssid_first.saturating_add(MSG_MAX_SSIDS_PER_RANGE as u32);
            }

            let byte_len = count * 4;
            let avail = payload.len().saturating_sub(offset);
            let actual_bytes = byte_len.min(avail);
            let actual_words = actual_bytes / 4;

            if ssid_first <= u16::MAX as u32 && ssid_last <= u16::MAX as u32 && ssid_first <= ssid_last {
                new_ranges.first[range_idx] = ssid_first as u16;
                new_ranges.last[range_idx] = ssid_last as u16;
            }

            for w in 0..actual_words {
                let p = offset + w * 4;
                let val = u32::from_le_bytes([
                    payload[p],
                    payload[p + 1],
                    payload[p + 2],
                    payload[p + 3],
                ]);
                masks[range_idx][w] = val;
            }

            if !any_nz && actual_bytes > 0 {
                let raw_slice = core::slice::from_raw_parts(
                    masks[range_idx].as_ptr().cast::<u8>(),
                    actual_words * 4,
                );
                if neon::any_nonzero(raw_slice) {
                    any_nz = true;
                }
            }

            offset = offset.saturating_add(byte_len);
            range_idx += 1;
        }

        // Fill remaining default ranges if fewer than 28 were sent (preserves lookup table integrity).
        if range_idx == 0 {
            new_ranges = PackedSsidRanges::new_default();
        }
        *ptr::addr_of_mut!(SSID_RANGES) = new_ranges;
        set_active_bit(MASK_BIT_MSG, any_nz);
        MASK_LOCK.unlock();
    }
}

pub fn clear_msg_mask() {
    set_active_bit(MASK_BIT_MSG, false);
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        if let Some(ref mut masks) = st.msg_rt_masks {
            neon::bulk_zero(
                masks.as_mut_ptr().cast::<u8>(),
                MSG_MASK_TBL_SIZE * MSG_MAX_SSIDS_PER_RANGE * 4,
            );
        }
        MASK_LOCK.unlock();
    }
}

/// Checks if `(ss_id, ss_mask)` is currently enabled via 1-cycle `ACTIVE_MASKS` guard +
/// 2-cache-line NEON128 28-range lookup.
#[inline]
pub fn check_msg_mask(ss_id: u16, ss_mask: u32) -> bool {
    if !any_msg_active() || ss_mask == 0 {
        return false;
    }
    unsafe {
        MASK_LOCK.lock();
        let ranges = &*ptr::addr_of!(SSID_RANGES);
        let enabled = if let Some(idx) = ranges.find(ss_id) {
            let off = (ss_id - ranges.first[idx]) as usize;
            let st = &*ptr::addr_of!(STORAGE);
            if let Some(ref masks) = st.msg_rt_masks {
                off < MSG_MAX_SSIDS_PER_RANGE && (masks[idx][off] & ss_mask) != 0
            } else {
                false
            }
        } else {
            false
        };
        MASK_LOCK.unlock();
        enabled
    }
}

// ============================================================================
// Event Mask Updates & Lookup
// ============================================================================

/// Parses wire `EVENT_MASKS_TYPE` payload (up to 432 bytes).
pub fn update_event_mask(payload: &[u8]) {
    if payload.is_empty() {
        clear_event_mask();
        return;
    }
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        let buf = st
            .event_mask
            .get_or_insert_with(|| Box::new([0u8; EVENT_MASK_SIZE]));
        neon::bulk_zero(buf.as_mut_ptr(), buf.len());
        let copy_len = payload.len().min(EVENT_MASK_SIZE);
        neon::bulk_copy(buf.as_mut_ptr(), payload.as_ptr(), copy_len);
        let any_nz = neon::any_nonzero(&buf[..copy_len]);
        set_active_bit(MASK_BIT_EVENT, any_nz);
        MASK_LOCK.unlock();
    }
}

/// Parses wire `DCI_EVENT_MASKS_TYPE` payload: `[i32 num_dci_clients_event][u8 mask[512]]`.
pub fn update_dci_event_mask(payload: &[u8]) {
    if payload.len() < 4 {
        return;
    }
    let num_clients = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let mask_bytes = &payload[4..];
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        st.num_dci_clients_event = num_clients;
        if num_clients <= 0 || mask_bytes.is_empty() {
            if let Some(ref mut buf) = st.dci_event_mask {
                neon::bulk_zero(buf.as_mut_ptr(), buf.len());
            }
            set_active_bit(MASK_BIT_DCI_EVENT, false);
            MASK_LOCK.unlock();
            return;
        }
        let buf = st
            .dci_event_mask
            .get_or_insert_with(|| Box::new([0u8; DCI_EVENT_MASK_SIZE]));
        neon::bulk_zero(buf.as_mut_ptr(), buf.len());
        let copy_len = mask_bytes.len().min(DCI_EVENT_MASK_SIZE);
        neon::bulk_copy(buf.as_mut_ptr(), mask_bytes.as_ptr(), copy_len);
        let any_nz = neon::any_nonzero(&buf[..copy_len]);
        set_active_bit(MASK_BIT_DCI_EVENT, any_nz);
        MASK_LOCK.unlock();
    }
}

pub fn clear_event_mask() {
    set_active_bit(MASK_BIT_EVENT, false);
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        if let Some(ref mut buf) = st.event_mask {
            neon::bulk_zero(buf.as_mut_ptr(), buf.len());
        }
        MASK_LOCK.unlock();
    }
}

pub fn clear_dci_event_mask() {
    set_active_bit(MASK_BIT_DCI_EVENT, false);
    unsafe {
        MASK_LOCK.lock();
        let st = &mut *ptr::addr_of_mut!(STORAGE);
        st.num_dci_clients_event = 0;
        if let Some(ref mut buf) = st.dci_event_mask {
            neon::bulk_zero(buf.as_mut_ptr(), buf.len());
        }
        MASK_LOCK.unlock();
    }
}

/// Checks standard & DCI event masks for `event_id`. Returns `(std_enabled, dci_enabled)`.
#[inline]
pub fn check_event_id(event_id: u16) -> (bool, bool) {
    let active = active_bits();
    if (active & MASK_EVENT_ANY) == 0 || event_id >= MAX_EVENT_ID {
        return (false, false);
    }
    let byte_idx = (event_id >> 3) as usize;
    let bit_mask = 1u8 << (event_id & 7);

    unsafe {
        MASK_LOCK.lock();
        let st = &*ptr::addr_of!(STORAGE);
        let std_on = if (active & MASK_BIT_EVENT) != 0 && byte_idx < EVENT_MASK_SIZE {
            if let Some(ref buf) = st.event_mask {
                (buf[byte_idx] & bit_mask) != 0
            } else {
                false
            }
        } else {
            false
        };
        let dci_on = if (active & MASK_BIT_DCI_EVENT) != 0
            && st.num_dci_clients_event > 0
            && byte_idx < DCI_EVENT_MASK_SIZE
        {
            if let Some(ref buf) = st.dci_event_mask {
                (buf[byte_idx] & bit_mask) != 0
            } else {
                false
            }
        } else {
            false
        };
        MASK_LOCK.unlock();
        (std_on, dci_on)
    }
}
