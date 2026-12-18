// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation DRM Atomic Property Batcher & Dirty-Bitset Diff Engine.
//!
//! Coalesces duplicate `(obj_id, prop_id)` writes within a single 120 Hz frame (8.3 ms budget)
//! and skips unchanged properties against the last committed snapshot using a 256-slot
//! open-addressed table + 4x64-bit `dirty_mask` iterated via hardware `trailing_zeros()`.

pub const YAS_ATOMIC_BATCH_CAP: usize = 256;
const MASK_WORDS: usize = YAS_ATOMIC_BATCH_CAP / 64;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasAtomicEntry {
    pub obj_id: u32,
    pub prop_id: u32,
    pub value: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct YasAtomicBatch {
    pub obj_ids: [u32; YAS_ATOMIC_BATCH_CAP],
    pub prop_ids: [u32; YAS_ATOMIC_BATCH_CAP],
    pub staging_vals: [u64; YAS_ATOMIC_BATCH_CAP],
    pub committed_vals: [u64; YAS_ATOMIC_BATCH_CAP],
    pub occupied_mask: [u64; MASK_WORDS],
    pub committed_mask: [u64; MASK_WORDS],
    pub dirty_mask: [u64; MASK_WORDS],
}

impl Default for YasAtomicBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl YasAtomicBatch {
    pub const fn new() -> Self {
        Self {
            obj_ids: [0; YAS_ATOMIC_BATCH_CAP],
            prop_ids: [0; YAS_ATOMIC_BATCH_CAP],
            staging_vals: [0; YAS_ATOMIC_BATCH_CAP],
            committed_vals: [0; YAS_ATOMIC_BATCH_CAP],
            occupied_mask: [0; MASK_WORDS],
            committed_mask: [0; MASK_WORDS],
            dirty_mask: [0; MASK_WORDS],
        }
    }

    #[inline]
    fn hash_slot(obj_id: u32, prop_id: u32) -> usize {
        let key = ((obj_id as u64) << 32) | (prop_id as u64);
        #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
        {
            // SAFETY: `+crc` target feature is enabled on ARM64 builds; `__crc32cd` is pure register arithmetic.
            let h = unsafe { core::arch::aarch64::__crc32cd(0x9E37_79B9, key) };
            (h as usize) & (YAS_ATOMIC_BATCH_CAP - 1)
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
        {
            ((key.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 56) as usize
        }
    }

    #[inline]
    fn is_set(mask: &[u64; MASK_WORDS], idx: usize) -> bool {
        (mask[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn set_bit(mask: &mut [u64; MASK_WORDS], idx: usize) {
        mask[idx >> 6] |= 1u64 << (idx & 63);
    }

    #[inline]
    fn clear_bit(mask: &mut [u64; MASK_WORDS], idx: usize) {
        mask[idx >> 6] &= !(1u64 << (idx & 63));
    }

    #[inline]
    pub fn has_dirty(&self) -> bool {
        (self.dirty_mask[0] | self.dirty_mask[1] | self.dirty_mask[2] | self.dirty_mask[3]) != 0
    }

    /// Stages `(obj_id, prop_id) = value` into the batch.
    /// Returns:
    /// - `0` if unchanged vs last committed value (dedup hit, dirty bit cleared)
    /// - `1` if staged/coalesced into dirty bitset
    /// - `2` if batch table is full (caller should emit directly)
    pub fn stage(&mut self, obj_id: u32, prop_id: u32, value: u64, dedup_committed: bool) -> u8 {
        if obj_id == 0 || prop_id == 0 {
            return 2;
        }
        let start = Self::hash_slot(obj_id, prop_id);
        let mut step = 0usize;
        while step < YAS_ATOMIC_BATCH_CAP {
            let idx = (start + step) & (YAS_ATOMIC_BATCH_CAP - 1);
            if !Self::is_set(&self.occupied_mask, idx) {
                Self::set_bit(&mut self.occupied_mask, idx);
                self.obj_ids[idx] = obj_id;
                self.prop_ids[idx] = prop_id;
                self.staging_vals[idx] = value;
                Self::set_bit(&mut self.dirty_mask, idx);
                return 1;
            }
            if self.obj_ids[idx] == obj_id && self.prop_ids[idx] == prop_id {
                self.staging_vals[idx] = value;
                if dedup_committed
                    && Self::is_set(&self.committed_mask, idx)
                    && self.committed_vals[idx] == value
                {
                    Self::clear_bit(&mut self.dirty_mask, idx);
                    return 0;
                }
                Self::set_bit(&mut self.dirty_mask, idx);
                return 1;
            }
            step += 1;
        }
        2
    }

    /// Flushes only dirty entries into `out` in O(dirty_count) using hardware `trailing_zeros()`.
    pub fn flush_dirty(&self, out: &mut [YasAtomicEntry]) -> usize {
        if !self.has_dirty() {
            return 0;
        }
        let cap = out.len();
        let mut count = 0usize;
        let mut w = 0usize;
        while w < MASK_WORDS {
            let mut bits = self.dirty_mask[w];
            while bits != 0 {
                if count >= cap {
                    return count;
                }
                let tz = bits.trailing_zeros() as usize;
                let idx = (w << 6) | tz;
                out[count] = YasAtomicEntry {
                    obj_id: self.obj_ids[idx],
                    prop_id: self.prop_ids[idx],
                    value: self.staging_vals[idx],
                };
                count += 1;
                bits &= bits - 1;
            }
            w += 1;
        }
        count
    }

    /// Promotes all dirty staged values to committed snapshot in O(dirty_count).
    pub fn commit(&mut self) {
        let mut w = 0usize;
        while w < MASK_WORDS {
            let mut bits = self.dirty_mask[w];
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                let idx = (w << 6) | tz;
                self.committed_vals[idx] = self.staging_vals[idx];
                bits &= bits - 1;
            }
            self.committed_mask[w] |= self.dirty_mask[w];
            self.dirty_mask[w] = 0;
            w += 1;
        }
    }

    /// Discards uncommitted staged values (e.g. after Validate or failed Commit) in O(1).
    #[inline]
    pub fn rollback(&mut self) {
        self.dirty_mask = [0; MASK_WORDS];
    }

    /// Clears entire cache (e.g. on `PLANES_RESET_CACHE` or modeset) in O(1).
    #[inline]
    pub fn reset(&mut self) {
        self.occupied_mask = [0; MASK_WORDS];
        self.committed_mask = [0; MASK_WORDS];
        self.dirty_mask = [0; MASK_WORDS];
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_atomic_batch_init(batch: *mut YasAtomicBatch) {
    if !batch.is_null() {
        (*batch).reset();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_atomic_batch_stage(
    batch: *mut YasAtomicBatch,
    obj_id: u32,
    prop_id: u32,
    value: u64,
    dedup_committed: u8,
) -> u8 {
    if batch.is_null() {
        return 2;
    }
    (*batch).stage(obj_id, prop_id, value, dedup_committed != 0)
}

#[no_mangle]
pub unsafe extern "C" fn yas_atomic_batch_flush(
    batch: *const YasAtomicBatch,
    out: *mut YasAtomicEntry,
    cap: u32,
) -> u32 {
    if batch.is_null() || out.is_null() || cap == 0 {
        return 0;
    }
    let slice = core::slice::from_raw_parts_mut(out, cap as usize);
    (*batch).flush_dirty(slice) as u32
}

#[no_mangle]
pub unsafe extern "C" fn yas_atomic_batch_commit(batch: *mut YasAtomicBatch) {
    if !batch.is_null() {
        (*batch).commit();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_atomic_batch_rollback(batch: *mut YasAtomicBatch) {
    if !batch.is_null() {
        (*batch).rollback();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_atomic_batch_reset(batch: *mut YasAtomicBatch) {
    if !batch.is_null() {
        (*batch).reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_batch_coalesces_dedups_and_rolls_back() {
        let mut b = YasAtomicBatch::new();
        assert!(!b.has_dirty());

        // Stage duplicate writes to same (plane=137, prop=10) -> coalesced to last value
        assert_eq!(b.stage(137, 10, 100, true), 1);
        assert_eq!(b.stage(137, 10, 200, true), 1);
        assert_eq!(b.stage(137, 11, 50, true), 1);

        let mut out = [YasAtomicEntry::default(); 16];
        let n = b.flush_dirty(&mut out);
        assert_eq!(n, 2);

        b.commit();
        assert!(!b.has_dirty());

        // Re-staging identical values with dedup=true -> skipped (0)
        assert_eq!(b.stage(137, 10, 200, true), 0);
        assert_eq!(b.stage(137, 11, 50, true), 0);
        assert!(!b.has_dirty());

        // Non-dedup write (e.g. fence/blob) still emits
        assert_eq!(b.stage(137, 10, 200, false), 1);
        assert!(b.has_dirty());
        b.rollback();
        assert!(!b.has_dirty());
    }
}
