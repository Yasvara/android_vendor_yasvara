// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation sharded SnapAlloc Core handle registry & hotpath validators.
//!
//! Designed for SM8735 / Snapdragon 8s Gen 4 (ARMv9.2-A, Cortex-A720/X4):
//! - 32 cache-line-aligned (`align(64)`) shards eliminate single-mutex contention between
//!   SurfaceFlinger, FrameFX, and game render threads.
//! - Dual-lane ARM64 HW CRC32C (`__crc32cd`) handle hashing with SplitMix64 scalar fallback
//!   on host targets (0 runtime `getauxval`, 0 SVE/SVE2).
//! - SwissTable-style 16-way parallel byte-tag probing using ARM64 NEON (`vceqq_u8` / `vcgeq_s8`)
//!   with exact bit-identical scalar fallback on host targets.
//! - Zero heap allocation: 8,192-slot static `.bss` table with in-place tombstone compaction
//!   and explicit `OVERFLOW` signaling so C++ falls back safely if capacity is exceeded.

#![cfg_attr(not(test), no_std)]

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

pub const NUM_SHARDS: usize = 32;
pub const GROUP_WIDTH: usize = 16;
pub const GROUPS_PER_SHARD: usize = 16;
pub const SLOTS_PER_SHARD: usize = GROUP_WIDTH * GROUPS_PER_SHARD; // 256
pub const MAX_LOAD_PER_SHARD: usize = 224; // 87.5% load factor
pub const TOTAL_CAPACITY: usize = NUM_SHARDS * SLOTS_PER_SHARD; // 8192

// SwissTable control byte states:
//   0x00        = EMPTY (never used since last clear/compaction)
//   0x7E        = DELETED (tombstone)
//   0x80..=0xFF = OCCUPIED (MSB=1, low 7 bits = H2 tag)
const CTRL_EMPTY: u8 = 0x00;
const CTRL_DELETED: u8 = 0x7E;

pub const STATUS_OK: i32 = 0;
pub const STATUS_NOT_FOUND: i32 = 1;
pub const STATUS_OVERFLOW: i32 = 2;
pub const STATUS_RELEASE_FREE: i32 = 3;
pub const STATUS_RELEASE_KEEP: i32 = 4;
pub const STATUS_BAD_ARG: i32 = -1;
pub const STATUS_BAD_STATE: i32 = -2;

pub const FLAG_FLUSH_PENDING: u32 = 0x1;

pub const CACHE_OP_NONE: i32 = 0;
pub const CACHE_OP_CLEAN: i32 = 1;
pub const CACHE_OP_READ_DONE: i32 = 2;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasvaraSnapCoreEntry {
    pub internal_handle: u64,
    pub ref_count: i32,
    pub lock_count: i32,
    pub flags: u32,
    pub _reserved: u32,
}

#[derive(Copy, Clone)]
struct SlotData {
    key: u64,
    internal_handle: u64,
    ref_count: i32,
    lock_count: i32,
    flags: u32,
}

impl SlotData {
    const EMPTY: Self = Self {
        key: 0,
        internal_handle: 0,
        ref_count: 0,
        lock_count: 0,
        flags: 0,
    };

    #[inline(always)]
    fn to_entry(self) -> YasvaraSnapCoreEntry {
        YasvaraSnapCoreEntry {
            internal_handle: self.internal_handle,
            ref_count: self.ref_count,
            lock_count: self.lock_count,
            flags: self.flags,
            _reserved: 0,
        }
    }
}

/// Dual-lane ARM64 HW CRC32C hash for 64-bit handle pointers (SplitMix64 fallback on host).
#[inline(always)]
pub fn hash_handle(key: u64) -> u64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `target_feature = "crc"` is statically enabled on ARMv9.2-A targets;
        // `__crc32cd` is pure register arithmetic with no memory access.
        unsafe {
            let lo = core::arch::aarch64::__crc32cd(0x9e37_79b9u32, key) as u64;
            let hi = core::arch::aarch64::__crc32cd(0x85eb_ca6bu32, key.rotate_right(32)) as u64;
            lo | (hi << 32)
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        let mut x = key.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
}

#[inline(always)]
pub fn shard_index(hash: u64) -> usize {
    ((hash >> 59) as usize) & (NUM_SHARDS - 1)
}

#[inline(always)]
fn h2_tag(hash: u64) -> u8 {
    ((hash & 0x7F) as u8) | 0x80
}

#[inline(always)]
fn start_group(hash: u64) -> usize {
    ((hash >> 7) as usize) & (GROUPS_PER_SHARD - 1)
}

/// 16-way parallel control-byte exact match returning a 16-bit lane bitmask.
/// Uses ARM64 NEON `vceqq_u8` on aarch64+neon, and a bit-identical scalar loop on host.
#[inline(always)]
pub fn match_byte_16(group: &[u8; GROUP_WIDTH], needle: u8) -> u16 {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `group` is a 16-byte array and `target_feature = "neon"` is guaranteed.
        unsafe {
            use core::arch::aarch64::*;
            const BIT_MASK: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
            let v = vld1q_u8(group.as_ptr());
            let n = vdupq_n_u8(needle);
            let eq = vceqq_u8(v, n);
            let bits = vandq_u8(eq, vld1q_u8(BIT_MASK.as_ptr()));
            let lo = vaddv_u8(vget_low_u8(bits)) as u16;
            let hi = vaddv_u8(vget_high_u8(bits)) as u16;
            lo | (hi << 8)
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        match_byte_16_scalar(group, needle)
    }
}

#[inline(always)]
pub fn match_byte_16_scalar(group: &[u8; GROUP_WIDTH], needle: u8) -> u16 {
    let mut mask: u16 = 0;
    let mut i = 0;
    while i < GROUP_WIDTH {
        if group[i] == needle {
            mask |= 1u16 << i;
        }
        i += 1;
    }
    mask
}

/// 16-way parallel check for EMPTY (`0x00`) or DELETED (`0x7E`) slots (i.e. MSB == 0).
#[inline(always)]
pub fn match_empty_or_deleted_16(group: &[u8; GROUP_WIDTH]) -> u16 {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `group` is a 16-byte array and `target_feature = "neon"` is guaranteed.
        unsafe {
            use core::arch::aarch64::*;
            const BIT_MASK: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
            let v = vreinterpretq_s8_u8(vld1q_u8(group.as_ptr()));
            let avail = vcgeq_s8(v, vdupq_n_s8(0));
            let bits = vandq_u8(avail, vld1q_u8(BIT_MASK.as_ptr()));
            let lo = vaddv_u8(vget_low_u8(bits)) as u16;
            let hi = vaddv_u8(vget_high_u8(bits)) as u16;
            lo | (hi << 8)
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        match_empty_or_deleted_16_scalar(group)
    }
}

#[inline(always)]
pub fn match_empty_or_deleted_16_scalar(group: &[u8; GROUP_WIDTH]) -> u16 {
    let mut mask: u16 = 0;
    let mut i = 0;
    while i < GROUP_WIDTH {
        if (group[i] & 0x80) == 0 {
            mask |= 1u16 << i;
        }
        i += 1;
    }
    mask
}

#[repr(C, align(16))]
struct ShardInner {
    ctrl: [u8; SLOTS_PER_SHARD],
    slots: [SlotData; SLOTS_PER_SHARD],
    len: u16,
    tombstones: u16,
}

impl ShardInner {
    const fn new() -> Self {
        Self {
            ctrl: [CTRL_EMPTY; SLOTS_PER_SHARD],
            slots: [SlotData::EMPTY; SLOTS_PER_SHARD],
            len: 0,
            tombstones: 0,
        }
    }

    fn reset(&mut self) {
        self.ctrl = [CTRL_EMPTY; SLOTS_PER_SHARD];
        self.len = 0;
        self.tombstones = 0;
    }

    #[inline(always)]
    fn group_ctrl(&self, group_idx: usize) -> &[u8; GROUP_WIDTH] {
        let base = group_idx * GROUP_WIDTH;
        // SAFETY: `group_idx < GROUPS_PER_SHARD`, so `base + 16 <= SLOTS_PER_SHARD`.
        unsafe { &*(self.ctrl.as_ptr().add(base) as *const [u8; GROUP_WIDTH]) }
    }

    /// O(1) SwissTable probe: finds slot index for `key` using 16-way parallel tag matching.
    #[inline]
    fn find_slot(&self, key: u64, hash: u64) -> Option<usize> {
        let tag = h2_tag(hash);
        let mut g = start_group(hash);

        for _ in 0..GROUPS_PER_SHARD {
            let group = self.group_ctrl(g);
            let mut matches = match_byte_16(group, tag);
            let base = g * GROUP_WIDTH;
            while matches != 0 {
                let lane = matches.trailing_zeros() as usize;
                let idx = base + lane;
                if self.slots[idx].key == key {
                    return Some(idx);
                }
                matches &= matches - 1;
            }
            if match_byte_16(group, CTRL_EMPTY) != 0 {
                return None;
            }
            g = (g + 1) & (GROUPS_PER_SHARD - 1);
        }
        None
    }

    /// Rebuilds the shard in-place on the stack to purge tombstones (zero heap allocation).
    fn compact_in_place(&mut self) {
        let mut saved = [SlotData::EMPTY; SLOTS_PER_SHARD];
        let mut count = 0usize;
        for i in 0..SLOTS_PER_SHARD {
            if (self.ctrl[i] & 0x80) != 0 {
                saved[count] = self.slots[i];
                count += 1;
            }
        }

        self.ctrl = [CTRL_EMPTY; SLOTS_PER_SHARD];
        self.len = 0;
        self.tombstones = 0;

        for item in saved.iter().take(count) {
            let h = hash_handle(item.key);
            let tag = h2_tag(h);
            let mut g = start_group(h);
            for _ in 0..GROUPS_PER_SHARD {
                let empty_mask = match_byte_16(self.group_ctrl(g), CTRL_EMPTY);
                if empty_mask != 0 {
                    let idx = g * GROUP_WIDTH + (empty_mask.trailing_zeros() as usize);
                    self.ctrl[idx] = tag;
                    self.slots[idx] = *item;
                    self.len += 1;
                    break;
                }
                g = (g + 1) & (GROUPS_PER_SHARD - 1);
            }
        }
    }

    /// Inserts or updates `(key -> internal_handle, initial_ref_count)`.
    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if updated existing, `Err(())` on overflow.
    fn insert_or_update(
        &mut self,
        key: u64,
        hash: u64,
        internal_handle: u64,
        initial_ref_count: i32,
    ) -> Result<bool, ()> {
        // Fast check if key already exists.
        if let Some(idx) = self.find_slot(key, hash) {
            self.slots[idx].internal_handle = internal_handle;
            self.slots[idx].ref_count = initial_ref_count;
            self.slots[idx].lock_count = 0;
            self.slots[idx].flags = 0;
            return Ok(false);
        }

        if (self.len as usize) >= MAX_LOAD_PER_SHARD {
            return Err(());
        }

        if ((self.len as usize) + (self.tombstones as usize)) >= MAX_LOAD_PER_SHARD {
            self.compact_in_place();
        }

        let tag = h2_tag(hash);
        let mut g = start_group(hash);
        for _ in 0..GROUPS_PER_SHARD {
            let avail = match_empty_or_deleted_16(self.group_ctrl(g));
            if avail != 0 {
                let idx = g * GROUP_WIDTH + (avail.trailing_zeros() as usize);
                if self.ctrl[idx] == CTRL_DELETED {
                    self.tombstones = self.tombstones.saturating_sub(1);
                }
                self.ctrl[idx] = tag;
                self.slots[idx] = SlotData {
                    key,
                    internal_handle,
                    ref_count: initial_ref_count,
                    lock_count: 0,
                    flags: 0,
                };
                self.len += 1;
                return Ok(true);
            }
            g = (g + 1) & (GROUPS_PER_SHARD - 1);
        }
        Err(())
    }

    /// Evicts `key` if present. Uses SwissTable empty-preservation optimization when the group
    /// already has an EMPTY slot so low-load shards avoid accumulating tombstones.
    fn evict(&mut self, key: u64, hash: u64) -> bool {
        let Some(idx) = self.find_slot(key, hash) else {
            return false;
        };
        let group_idx = idx / GROUP_WIDTH;
        let has_empty = match_byte_16(self.group_ctrl(group_idx), CTRL_EMPTY) != 0;
        if has_empty {
            self.ctrl[idx] = CTRL_EMPTY;
        } else {
            self.ctrl[idx] = CTRL_DELETED;
            self.tombstones += 1;
        }
        self.slots[idx] = SlotData::EMPTY;
        self.len = self.len.saturating_sub(1);
        true
    }
}

#[repr(C, align(64))]
struct Shard {
    lock: AtomicBool,
    len_atomic: AtomicU32,
    inner: UnsafeCell<ShardInner>,
}

// SAFETY: All access to `inner` is strictly serialized by the TTAS spinlock `lock`.
unsafe impl Sync for Shard {}

impl Shard {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            len_atomic: AtomicU32::new(0),
            inner: UnsafeCell::new(ShardInner::new()),
        }
    }

    #[inline(always)]
    fn with_lock<R>(&self, f: impl FnOnce(&mut ShardInner) -> R) -> R {
        // Test-and-test-and-set spinlock to minimize cache-line bouncing under contention.
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.lock.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        // SAFETY: We exclusively own `lock`.
        let inner = unsafe { &mut *self.inner.get() };
        let res = f(inner);
        self.len_atomic.store(inner.len as u32, Ordering::Relaxed);
        self.lock.store(false, Ordering::Release);
        res
    }
}

pub struct ShardedRegistry {
    shards: [Shard; NUM_SHARDS],
}

impl ShardedRegistry {
    const EMPTY_SHARD: Shard = Shard::new();

    pub const fn new() -> Self {
        Self {
            shards: [Self::EMPTY_SHARD; NUM_SHARDS],
        }
    }

    pub fn reset(&self) {
        for shard in &self.shards {
            shard.with_lock(|inner| inner.reset());
        }
    }

    pub fn len(&self) -> u32 {
        let mut total = 0u32;
        for shard in &self.shards {
            total = total.wrapping_add(shard.len_atomic.load(Ordering::Relaxed));
        }
        total
    }

    #[inline]
    pub fn lookup(&self, public_handle: u64) -> Option<YasvaraSnapCoreEntry> {
        if public_handle == 0 {
            return None;
        }
        let h = hash_handle(public_handle);
        self.shards[shard_index(h)].with_lock(|inner| {
            inner
                .find_slot(public_handle, h)
                .map(|idx| inner.slots[idx].to_entry())
        })
    }

    #[inline]
    pub fn register(
        &self,
        public_handle: u64,
        internal_handle: u64,
        initial_ref_count: i32,
    ) -> i32 {
        if public_handle == 0 || internal_handle == 0 {
            return STATUS_BAD_ARG;
        }
        let h = hash_handle(public_handle);
        self.shards[shard_index(h)].with_lock(|inner| {
            match inner.insert_or_update(public_handle, h, internal_handle, initial_ref_count) {
                Ok(_) => STATUS_OK,
                Err(()) => STATUS_OVERFLOW,
            }
        })
    }

    #[inline]
    pub fn retain_existing(&self, public_handle: u64) -> Option<YasvaraSnapCoreEntry> {
        if public_handle == 0 {
            return None;
        }
        let h = hash_handle(public_handle);
        self.shards[shard_index(h)].with_lock(|inner| {
            let idx = inner.find_slot(public_handle, h)?;
            inner.slots[idx].ref_count = inner.slots[idx].ref_count.saturating_add(1);
            Some(inner.slots[idx].to_entry())
        })
    }

    #[inline]
    pub fn release_dec(&self, public_handle: u64) -> (i32, YasvaraSnapCoreEntry) {
        if public_handle == 0 {
            return (STATUS_BAD_ARG, YasvaraSnapCoreEntry::default());
        }
        let h = hash_handle(public_handle);
        self.shards[shard_index(h)].with_lock(|inner| {
            let Some(idx) = inner.find_slot(public_handle, h) else {
                return (STATUS_NOT_FOUND, YasvaraSnapCoreEntry::default());
            };
            inner.slots[idx].ref_count = inner.slots[idx].ref_count.saturating_sub(1);
            let entry = inner.slots[idx].to_entry();
            if entry.ref_count <= 0 {
                (STATUS_RELEASE_FREE, entry)
            } else {
                (STATUS_RELEASE_KEEP, entry)
            }
        })
    }

    #[inline]
    pub fn evict(&self, public_handle: u64) -> i32 {
        if public_handle == 0 {
            return STATUS_BAD_ARG;
        }
        let h = hash_handle(public_handle);
        self.shards[shard_index(h)].with_lock(|inner| {
            if inner.evict(public_handle, h) {
                STATUS_OK
            } else {
                STATUS_NOT_FOUND
            }
        })
    }

    #[inline]
    pub fn lock_commit(&self, public_handle: u64, mark_flush: bool) -> (i32, i32) {
        if public_handle == 0 {
            return (STATUS_BAD_ARG, 0);
        }
        let h = hash_handle(public_handle);
        self.shards[shard_index(h)].with_lock(|inner| {
            let Some(idx) = inner.find_slot(public_handle, h) else {
                return (STATUS_NOT_FOUND, 0);
            };
            if mark_flush {
                inner.slots[idx].flags |= FLAG_FLUSH_PENDING;
            }
            inner.slots[idx].lock_count = inner.slots[idx].lock_count.saturating_add(1);
            (STATUS_OK, inner.slots[idx].lock_count)
        })
    }

    #[inline]
    pub fn unlock_check(&self, public_handle: u64) -> (i32, YasvaraSnapCoreEntry, i32) {
        if public_handle == 0 {
            return (STATUS_BAD_ARG, YasvaraSnapCoreEntry::default(), CACHE_OP_NONE);
        }
        let h = hash_handle(public_handle);
        self.shards[shard_index(h)].with_lock(|inner| {
            let Some(idx) = inner.find_slot(public_handle, h) else {
                return (STATUS_NOT_FOUND, YasvaraSnapCoreEntry::default(), CACHE_OP_NONE);
            };
            let entry = inner.slots[idx].to_entry();
            if entry.lock_count <= 0 {
                return (STATUS_BAD_STATE, entry, CACHE_OP_NONE);
            }
            let cache_op = if entry.lock_count == 1 {
                if (entry.flags & FLAG_FLUSH_PENDING) != 0 {
                    CACHE_OP_CLEAN
                } else {
                    CACHE_OP_READ_DONE
                }
            } else {
                CACHE_OP_NONE
            };
            (STATUS_OK, entry, cache_op)
        })
    }

    #[inline]
    pub fn unlock_commit(
        &self,
        public_handle: u64,
        clear_flush: bool,
        decrement_lock: bool,
    ) -> i32 {
        if public_handle == 0 {
            return STATUS_BAD_ARG;
        }
        let h = hash_handle(public_handle);
        self.shards[shard_index(h)].with_lock(|inner| {
            let Some(idx) = inner.find_slot(public_handle, h) else {
                return STATUS_NOT_FOUND;
            };
            if clear_flush {
                inner.slots[idx].flags &= !FLAG_FLUSH_PENDING;
            }
            if decrement_lock && inner.slots[idx].lock_count > 0 {
                inner.slots[idx].lock_count -= 1;
            }
            STATUS_OK
        })
    }

    #[inline]
    pub fn check_locked(&self, public_handle: u64) -> (i32, YasvaraSnapCoreEntry) {
        if public_handle == 0 {
            return (STATUS_BAD_ARG, YasvaraSnapCoreEntry::default());
        }
        let h = hash_handle(public_handle);
        self.shards[shard_index(h)].with_lock(|inner| {
            let Some(idx) = inner.find_slot(public_handle, h) else {
                return (STATUS_NOT_FOUND, YasvaraSnapCoreEntry::default());
            };
            let entry = inner.slots[idx].to_entry();
            if entry.lock_count <= 0 {
                (STATUS_BAD_STATE, entry)
            } else {
                (STATUS_OK, entry)
            }
        })
    }
}

static GLOBAL_REGISTRY: ShardedRegistry = ShardedRegistry::new();

// ---------------------------------------------------------------------------
// Fast pure-logic validation helpers
// ---------------------------------------------------------------------------

#[inline(always)]
pub fn is_handle_valid(num_fds: i32, num_ints: i32) -> bool {
    num_fds > 0 && num_ints > 0
}

#[inline(always)]
pub fn validate_access_region(
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    aligned_width_px: i32,
    aligned_height: i32,
) -> bool {
    let any_neg = (left | top | right | bottom) < 0;
    !any_neg && left <= right && top <= bottom && right <= aligned_width_px && bottom <= aligned_height
}

#[inline(always)]
pub fn validate_buffer_size(
    aligned_width_px: i32,
    aligned_height: i32,
    fd_size: i64,
    expected_size: u64,
) -> i32 {
    if aligned_width_px < 0 || aligned_height < 0 {
        return STATUS_BAD_STATE;
    }
    if aligned_width_px.checked_mul(aligned_height).is_none() {
        return STATUS_BAD_STATE;
    }
    if fd_size < 0 || (fd_size as u64) != expected_size {
        return STATUS_BAD_ARG;
    }
    STATUS_OK
}

// ---------------------------------------------------------------------------
// C FFI exports
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn yasvara_snap_core_hash_handle(public_handle: u64) -> u64 {
    hash_handle(public_handle)
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_shard_for_handle(public_handle: u64) -> u32 {
    shard_index(hash_handle(public_handle)) as u32
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_registry_reset() {
    GLOBAL_REGISTRY.reset();
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_registry_len() -> u32 {
    GLOBAL_REGISTRY.len()
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_lookup(
    public_handle: u64,
    out_entry: *mut YasvaraSnapCoreEntry,
) -> i32 {
    match GLOBAL_REGISTRY.lookup(public_handle) {
        Some(entry) => {
            if !out_entry.is_null() {
                // SAFETY: Caller provides a valid writable pointer when non-null.
                unsafe { *out_entry = entry };
            }
            STATUS_OK
        }
        None => STATUS_NOT_FOUND,
    }
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_register(
    public_handle: u64,
    internal_handle: u64,
    initial_ref_count: i32,
) -> i32 {
    GLOBAL_REGISTRY.register(public_handle, internal_handle, initial_ref_count)
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_retain_existing(
    public_handle: u64,
    out_entry: *mut YasvaraSnapCoreEntry,
) -> i32 {
    match GLOBAL_REGISTRY.retain_existing(public_handle) {
        Some(entry) => {
            if !out_entry.is_null() {
                // SAFETY: Caller provides a valid writable pointer when non-null.
                unsafe { *out_entry = entry };
            }
            STATUS_OK
        }
        None => STATUS_NOT_FOUND,
    }
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_release_dec(
    public_handle: u64,
    out_entry: *mut YasvaraSnapCoreEntry,
) -> i32 {
    let (status, entry) = GLOBAL_REGISTRY.release_dec(public_handle);
    if !out_entry.is_null() && (status == STATUS_RELEASE_FREE || status == STATUS_RELEASE_KEEP) {
        // SAFETY: Caller provides a valid writable pointer when non-null.
        unsafe { *out_entry = entry };
    }
    status
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_evict(public_handle: u64) -> i32 {
    GLOBAL_REGISTRY.evict(public_handle)
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_lock_commit(
    public_handle: u64,
    mark_flush: i32,
    out_lock_count: *mut i32,
) -> i32 {
    let (status, lock_count) = GLOBAL_REGISTRY.lock_commit(public_handle, mark_flush != 0);
    if status == STATUS_OK && !out_lock_count.is_null() {
        // SAFETY: Caller provides a valid writable pointer when non-null.
        unsafe { *out_lock_count = lock_count };
    }
    status
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_unlock_check(
    public_handle: u64,
    out_entry: *mut YasvaraSnapCoreEntry,
    out_cache_op: *mut i32,
) -> i32 {
    let (status, entry, cache_op) = GLOBAL_REGISTRY.unlock_check(public_handle);
    if !out_entry.is_null() && (status == STATUS_OK || status == STATUS_BAD_STATE) {
        // SAFETY: Caller provides a valid writable pointer when non-null.
        unsafe { *out_entry = entry };
    }
    if !out_cache_op.is_null() {
        // SAFETY: Caller provides a valid writable pointer when non-null.
        unsafe { *out_cache_op = cache_op };
    }
    status
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_unlock_commit(
    public_handle: u64,
    clear_flush: i32,
    decrement_lock: i32,
) -> i32 {
    GLOBAL_REGISTRY.unlock_commit(public_handle, clear_flush != 0, decrement_lock != 0)
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_check_locked(
    public_handle: u64,
    out_entry: *mut YasvaraSnapCoreEntry,
) -> i32 {
    let (status, entry) = GLOBAL_REGISTRY.check_locked(public_handle);
    if !out_entry.is_null() && (status == STATUS_OK || status == STATUS_BAD_STATE) {
        // SAFETY: Caller provides a valid writable pointer when non-null.
        unsafe { *out_entry = entry };
    }
    status
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_is_handle_valid(num_fds: i32, num_ints: i32) -> i32 {
    i32::from(is_handle_valid(num_fds, num_ints))
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_validate_access_region(
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    aligned_width_px: i32,
    aligned_height: i32,
) -> i32 {
    i32::from(validate_access_region(
        left,
        top,
        right,
        bottom,
        aligned_width_px,
        aligned_height,
    ))
}

#[no_mangle]
pub extern "C" fn yasvara_snap_core_validate_buffer_size(
    aligned_width_px: i32,
    aligned_height: i32,
    fd_size: i64,
    expected_size: u64,
) -> i32 {
    validate_buffer_size(aligned_width_px, aligned_height, fd_size, expected_size)
}

// ---------------------------------------------------------------------------
// Host unit tests (NEON/scalar tag probing, sharding, collisions, concurrency)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn test_tag_probing_16way_all_lanes() {
        let mut group = [CTRL_EMPTY; GROUP_WIDTH];
        assert_eq!(match_byte_16(&group, CTRL_EMPTY), 0xFFFF);
        assert_eq!(match_empty_or_deleted_16(&group), 0xFFFF);
        assert_eq!(match_byte_16(&group, 0x85), 0x0000);

        for lane in 0..GROUP_WIDTH {
            group = [CTRL_EMPTY; GROUP_WIDTH];
            group[lane] = 0xA5;
            assert_eq!(match_byte_16(&group, 0xA5), 1u16 << lane);
            assert_eq!(match_byte_16(&group, 0xA5), match_byte_16_scalar(&group, 0xA5));
            assert_eq!(match_empty_or_deleted_16(&group), 0xFFFF ^ (1u16 << lane));
            assert_eq!(
                match_empty_or_deleted_16(&group),
                match_empty_or_deleted_16_scalar(&group)
            );
        }

        // Mixed occupied, empty, and deleted lanes.
        let mixed: [u8; GROUP_WIDTH] = [
            0x81, CTRL_EMPTY, CTRL_DELETED, 0x81, 0xFF, CTRL_EMPTY, 0x81, 0x90,
            CTRL_DELETED, 0x80, 0x81, CTRL_EMPTY, 0xFE, CTRL_DELETED, 0x81, 0x82,
        ];
        let expected_81 = (1 << 0) | (1 << 3) | (1 << 6) | (1 << 10) | (1 << 14);
        let expected_empty = (1 << 1) | (1 << 5) | (1 << 11);
        let expected_avail = expected_empty | (1 << 2) | (1 << 8) | (1 << 13);
        assert_eq!(match_byte_16(&mixed, 0x81), expected_81);
        assert_eq!(match_byte_16(&mixed, CTRL_EMPTY), expected_empty);
        assert_eq!(match_empty_or_deleted_16(&mixed), expected_avail);
    }

    #[test]
    fn test_sharded_insert_retain_release_evict_lifecycle() {
        let reg = ShardedRegistry::new();
        assert_eq!(reg.len(), 0);

        let hnd = 0x7a00_1234_0010u64;
        let internal = 0x7a00_9999_0010u64;
        assert_eq!(reg.register(hnd, internal, 1), STATUS_OK);
        assert_eq!(reg.len(), 1);

        let entry = reg.lookup(hnd).expect("registered handle must be found");
        assert_eq!(entry.internal_handle, internal);
        assert_eq!(entry.ref_count, 1);
        assert_eq!(entry.lock_count, 0);

        // Retain increments ref_count -> 2 -> 3.
        assert_eq!(reg.retain_existing(hnd).unwrap().ref_count, 2);
        assert_eq!(reg.retain_existing(hnd).unwrap().ref_count, 3);

        // Release decrements: 3 -> 2 (KEEP), 2 -> 1 (KEEP), 1 -> 0 (FREE).
        let (st, e) = reg.release_dec(hnd);
        assert_eq!(st, STATUS_RELEASE_KEEP);
        assert_eq!(e.ref_count, 2);

        let (st, e) = reg.release_dec(hnd);
        assert_eq!(st, STATUS_RELEASE_KEEP);
        assert_eq!(e.ref_count, 1);

        let (st, e) = reg.release_dec(hnd);
        assert_eq!(st, STATUS_RELEASE_FREE);
        assert_eq!(e.ref_count, 0);

        // Evict after FreeBuffer succeeds.
        assert_eq!(reg.evict(hnd), STATUS_OK);
        assert_eq!(reg.len(), 0);
        assert!(reg.lookup(hnd).is_none());
        assert_eq!(reg.evict(hnd), STATUS_NOT_FOUND);
    }

    #[test]
    fn test_lock_unlock_nested_and_flush_reread_state() {
        let reg = ShardedRegistry::new();
        let hnd = 0xdead_beef_0040u64;
        let internal = 0xfeed_face_0040u64;
        assert_eq!(reg.register(hnd, internal, 1), STATUS_OK);

        // Unlocked buffer cannot be unlocked or flushed.
        assert_eq!(reg.unlock_check(hnd).0, STATUS_BAD_STATE);
        assert_eq!(reg.check_locked(hnd).0, STATUS_BAD_STATE);

        // Lock #1 with write (mark_flush = true).
        let (st, lc) = reg.lock_commit(hnd, true);
        assert_eq!((st, lc), (STATUS_OK, 1));
        assert_eq!(reg.check_locked(hnd).0, STATUS_OK);

        // Nested Lock #2 (read-only) must preserve FLUSH_PENDING.
        let (st, lc) = reg.lock_commit(hnd, false);
        assert_eq!((st, lc), (STATUS_OK, 2));

        // Unlock #1 (lock_count == 2 -> CACHE_OP_NONE).
        let (st, entry, op) = reg.unlock_check(hnd);
        assert_eq!((st, entry.lock_count, op), (STATUS_OK, 2, CACHE_OP_NONE));
        assert_eq!(reg.unlock_commit(hnd, false, true), STATUS_OK);

        // Unlock #2 (lock_count == 1 && FLUSH_PENDING -> CACHE_OP_CLEAN).
        let (st, entry, op) = reg.unlock_check(hnd);
        assert_eq!((st, entry.lock_count, op), (STATUS_OK, 1, CACHE_OP_CLEAN));
        assert_eq!(reg.unlock_commit(hnd, true, true), STATUS_OK);

        // Read-only lock -> unlock should select CACHE_OP_READ_DONE.
        assert_eq!(reg.lock_commit(hnd, false), (STATUS_OK, 1));
        let (st, _, op) = reg.unlock_check(hnd);
        assert_eq!((st, op), (STATUS_OK, CACHE_OP_READ_DONE));
        assert_eq!(reg.unlock_commit(hnd, false, true), STATUS_OK);
        assert_eq!(reg.unlock_check(hnd).0, STATUS_BAD_STATE);
    }

    #[test]
    fn test_collision_tombstone_compaction_and_overflow_fallback() {
        let reg = ShardedRegistry::new();
        let target_shard = 7usize;

        // Collect 240 distinct keys that all map to `target_shard`.
        let mut keys = Vec::new();
        let mut candidate = 0x1000_0000u64;
        while keys.len() < 240 {
            if shard_index(hash_handle(candidate)) == target_shard {
                keys.push(candidate);
            }
            candidate += 8;
        }

        // Fill up to MAX_LOAD_PER_SHARD (224).
        for (i, &k) in keys.iter().take(MAX_LOAD_PER_SHARD).enumerate() {
            assert_eq!(
                reg.register(k, k ^ 0x5555, 1),
                STATUS_OK,
                "insert failed at index {i}"
            );
        }
        assert_eq!(reg.len() as usize, MAX_LOAD_PER_SHARD);

        // 225th key in the same shard must cleanly return STATUS_OVERFLOW.
        assert_eq!(
            reg.register(keys[MAX_LOAD_PER_SHARD], 0x9999, 1),
            STATUS_OVERFLOW
        );

        // Evict half the keys to create tombstones, then insert fresh keys to trigger compaction.
        for &k in keys.iter().take(100) {
            assert_eq!(reg.evict(k), STATUS_OK);
        }
        assert_eq!(reg.len() as usize, MAX_LOAD_PER_SHARD - 100);

        for &k in keys.iter().skip(MAX_LOAD_PER_SHARD) {
            assert_eq!(reg.register(k, k ^ 0xAAAA, 1), STATUS_OK);
        }

        // Verify surviving original keys and newly inserted keys all resolve cleanly.
        for &k in keys.iter().skip(100).take(MAX_LOAD_PER_SHARD - 100) {
            let e = reg.lookup(k).expect("surviving key missing after compaction");
            assert_eq!(e.internal_handle, k ^ 0x5555);
        }
        for &k in keys.iter().skip(MAX_LOAD_PER_SHARD) {
            let e = reg.lookup(k).expect("new key missing after compaction");
            assert_eq!(e.internal_handle, k ^ 0xAAAA);
        }
    }

    #[test]
    fn test_validation_helpers() {
        assert!(is_handle_valid(2, 16));
        assert!(!is_handle_valid(0, 16));
        assert!(!is_handle_valid(2, 0));
        assert!(!is_handle_valid(-1, 16));

        assert!(validate_access_region(0, 0, 1080, 2400, 1088, 2400));
        assert!(!validate_access_region(-1, 0, 100, 100, 1088, 2400));
        assert!(!validate_access_region(0, 0, 1089, 2400, 1088, 2400));
        assert!(!validate_access_region(0, 0, 1080, 2401, 1088, 2400));

        assert_eq!(validate_buffer_size(1088, 2400, 10_444_800, 10_444_800), STATUS_OK);
        assert_eq!(validate_buffer_size(1088, 2400, 4096, 10_444_800), STATUS_BAD_ARG);
        assert_eq!(validate_buffer_size(i32::MAX, 2, 4096, 4096), STATUS_BAD_STATE);
        assert_eq!(validate_buffer_size(-1, 100, 4096, 4096), STATUS_BAD_STATE);
    }

    #[test]
    fn test_multithreaded_sharded_concurrency_safety() {
        let reg = Arc::new(ShardedRegistry::new());
        let num_threads = 8usize;
        let ops_per_thread = 128usize;

        let mut handles = Vec::with_capacity(num_threads);
        for tid in 0..num_threads {
            let reg_clone = Arc::clone(&reg);
            handles.push(thread::spawn(move || {
                let base = ((tid as u64) + 1) << 24;
                for i in 0..ops_per_thread {
                    let hnd = base + ((i as u64) * 64) + 16;
                    let internal = hnd | 0x8000_0000_0000u64;
                    assert_eq!(reg_clone.register(hnd, internal, 1), STATUS_OK);
                    assert_eq!(reg_clone.retain_existing(hnd).unwrap().ref_count, 2);

                    let (st, lc) = reg_clone.lock_commit(hnd, (i & 1) == 0);
                    assert_eq!((st, lc), (STATUS_OK, 1));
                    assert_eq!(reg_clone.check_locked(hnd).0, STATUS_OK);

                    let (st, _, op) = reg_clone.unlock_check(hnd);
                    assert_eq!(st, STATUS_OK);
                    assert_eq!(
                        op,
                        if (i & 1) == 0 {
                            CACHE_OP_CLEAN
                        } else {
                            CACHE_OP_READ_DONE
                        }
                    );
                    assert_eq!(reg_clone.unlock_commit(hnd, true, true), STATUS_OK);

                    let (st, _) = reg_clone.release_dec(hnd);
                    assert_eq!(st, STATUS_RELEASE_KEEP);
                    let (st, _) = reg_clone.release_dec(hnd);
                    assert_eq!(st, STATUS_RELEASE_FREE);
                    assert_eq!(reg_clone.evict(hnd), STATUS_OK);
                }
            }));
        }

        for h in handles {
            h.join().expect("worker thread panicked");
        }
        assert_eq!(reg.len(), 0);
    }
}
