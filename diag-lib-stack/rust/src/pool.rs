// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Lock-free `AtomicU64` bitmask freelist buffer pools with lazy slab allocation.
//!
//! Eliminates stock `libdiag.so`'s eager ~185 KiB heap allocation in `Diag_LSM_Init()`
//! and replaces the mutex-locked 10-way linear pointer chain with O(1) LSE atomics
//! (`compare_exchange_weak` / `fetch_or`) and O(1) pointer range release.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::sys;

/// Pool 1: small packets (`log_alloc` <= 2040 B, `event_alloc`, `msg_send*`, `v2_delay`).
pub const POOL1_SLOT_SIZE: usize = 2048;
pub const POOL1_SLOTS: usize = 16;
const POOL1_FULL_MASK: u64 = (1u64 << POOL1_SLOTS) - 1;

/// Pool 2: large packets (`diagpkt_alloc`/`diagpkt_subsys_alloc` up to `16384 + 0x22 = 16418 B`).
/// 64-byte aligned stride (`16448 B`) for optimal ARM64 cache-line / NEON alignment.
pub const POOL2_SLOT_SIZE: usize = 16448;
pub const POOL2_SLOTS: usize = 12;
const POOL2_FULL_MASK: u64 = (1u64 << POOL2_SLOTS) - 1;

pub const POOL_TYPE_GENERIC: i32 = 0; // Pool 1 (2048 B)
pub const POOL_TYPE_PKT: i32 = 1; // Pool 2 (16448 B)

/// Lock-free fixed-slot slab pool backed by a single 64-byte-aligned lazy allocation.
struct LockFreePool<const SLOT_SIZE: usize, const SLOTS: usize, const FULL_MASK: u64> {
    slab_base: AtomicUsize,
    free_mask: AtomicU64,
}

impl<const SLOT_SIZE: usize, const SLOTS: usize, const FULL_MASK: u64>
    LockFreePool<SLOT_SIZE, SLOTS, FULL_MASK>
{
    const fn new() -> Self {
        Self {
            slab_base: AtomicUsize::new(0),
            free_mask: AtomicU64::new(FULL_MASK),
        }
    }

    #[inline]
    fn ensure_slab(&self) -> usize {
        let existing = self.slab_base.load(Ordering::Acquire);
        if existing != 0 {
            return existing;
        }
        let total = SLOT_SIZE * SLOTS;
        let mut raw: *mut c_void = ptr::null_mut();
        let rc = unsafe { sys::posix_memalign(&mut raw, 64, total) };
        if rc != 0 || raw.is_null() {
            return 0;
        }
        let addr = raw as usize;
        match self
            .slab_base
            .compare_exchange(0, addr, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => addr,
            Err(winner) => {
                unsafe { sys::free(raw) };
                winner
            }
        }
    }

    /// Acquires one slot in O(1) via `trailing_zeros` + CAS. Returns `None` if full or OOM.
    #[inline]
    fn try_alloc(&self) -> Option<*mut u8> {
        let base = self.ensure_slab();
        if base == 0 {
            return None;
        }
        loop {
            let mask = self.free_mask.load(Ordering::Acquire);
            if mask == 0 {
                return None;
            }
            let idx = mask.trailing_zeros() as usize;
            if idx >= SLOTS {
                return None;
            }
            let bit = 1u64 << idx;
            if self
                .free_mask
                .compare_exchange_weak(mask, mask & !bit, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Some((base + idx * SLOT_SIZE) as *mut u8);
            }
        }
    }

    /// Releases a pointer in O(1) if it belongs to this slab. Returns `true` if owned by pool.
    #[inline]
    fn try_free(&self, ptr: *mut u8) -> bool {
        let base = self.slab_base.load(Ordering::Acquire);
        if base == 0 {
            return false;
        }
        let addr = ptr as usize;
        let end = base + SLOT_SIZE * SLOTS;
        if addr < base || addr >= end {
            return false;
        }
        let offset = addr - base;
        let idx = offset / SLOT_SIZE;
        if idx * SLOT_SIZE != offset {
            return false;
        }
        self.free_mask.fetch_or(1u64 << idx, Ordering::Release);
        true
    }

    /// Frees the backing slab ONLY if all slots are returned (prevents UAF on late caller free).
    fn release_slab_if_idle(&self) {
        let base = self.slab_base.load(Ordering::Acquire);
        if base == 0 {
            return;
        }
        // Atomically claim all slots (FULL_MASK -> 0) so no concurrent alloc can grab a slot.
        if self
            .free_mask
            .compare_exchange(FULL_MASK, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            if self
                .slab_base
                .compare_exchange(base, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                unsafe { sys::free(base as *mut c_void) };
            }
            self.free_mask.store(FULL_MASK, Ordering::Release);
        }
    }

    #[cfg(test)]
    fn free_count(&self) -> u32 {
        self.free_mask.load(Ordering::Acquire).count_ones()
    }

    #[cfg(test)]
    fn is_allocated(&self) -> bool {
        self.slab_base.load(Ordering::Acquire) != 0
    }
}

static POOL1: LockFreePool<POOL1_SLOT_SIZE, POOL1_SLOTS, POOL1_FULL_MASK> = LockFreePool::new();
static POOL2: LockFreePool<POOL2_SLOT_SIZE, POOL2_SLOTS, POOL2_FULL_MASK> = LockFreePool::new();
static POOL_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Marks the buffer pools initialized without eagerly allocating heap slabs.
#[inline]
pub fn init() -> bool {
    POOL_INITIALIZED.store(true, Ordering::Release);
    true
}

/// Tears down idle slabs on `Diag_LSM_DeInit()`.
#[inline]
pub fn exit() {
    POOL_INITIALIZED.store(false, Ordering::Release);
    POOL1.release_slab_if_idle();
    POOL2.release_slab_if_idle();
}

/// Allocates `size` bytes from the appropriate lock-free pool (with heap fallback).
#[inline]
pub fn alloc(size: usize, pool_type: i32) -> *mut u8 {
    if size == 0 {
        return ptr::null_mut();
    }
    if pool_type == POOL_TYPE_GENERIC && size <= POOL1_SLOT_SIZE {
        if let Some(p) = POOL1.try_alloc() {
            return p;
        }
    } else if pool_type == POOL_TYPE_PKT && size <= POOL2_SLOT_SIZE {
        if let Some(p) = POOL2.try_alloc() {
            return p;
        }
    }
    // Heap fallback for oversized or burst allocations.
    unsafe { sys::malloc(size) as *mut u8 }
}

/// Frees a buffer previously allocated by `alloc()` back to its pool or heap.
#[inline]
pub fn free(ptr: *mut u8, pool_type: i32) {
    if ptr.is_null() {
        return;
    }
    if pool_type == POOL_TYPE_GENERIC {
        if POOL1.try_free(ptr) {
            return;
        }
        if POOL2.try_free(ptr) {
            return;
        }
    } else {
        if POOL2.try_free(ptr) {
            return;
        }
        if POOL1.try_free(ptr) {
            return;
        }
    }
    unsafe { sys::free(ptr as *mut c_void) };
}

#[cfg(test)]
pub fn debug_stats() -> (bool, u32, bool, u32) {
    (
        POOL1.is_allocated(),
        POOL1.free_count(),
        POOL2.is_allocated(),
        POOL2.free_count(),
    )
}
