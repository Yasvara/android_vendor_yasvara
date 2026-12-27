// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Fixed-capacity, zero-allocation, dirty-bitmask atomic property cache.
//!
//! Replaces `tmp_prop_val_map_` + `committed_prop_val_map_` (`std::unordered_map`)
//! in `DRMPlane` and `DRMCrtc`. Commit and rollback iterate only over set bits in
//! `dirty_mask` (`O(changed)` instead of deep-copying hash tables every Validate/Commit).

pub const PROP_CACHE_CAP: usize = 128;
const PROP_CACHE_MASK: usize = PROP_CACHE_CAP - 1;
const RECLAIM_THRESHOLD: u32 = 96;

#[repr(C)]
pub struct YasPropCache {
    pub keys: [u32; PROP_CACHE_CAP],
    pub staging_vals: [u64; PROP_CACHE_CAP],
    pub committed_vals: [u64; PROP_CACHE_CAP],
    pub occupied_mask: [u64; 2],
    pub staging_mask: [u64; 2],
    pub committed_mask: [u64; 2],
    pub dirty_mask: [u64; 2],
}

#[inline(always)]
fn hash_prop_id(prop_id: u32) -> usize {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `+crc` target feature is enabled on ARM64 builds; `__crc32cw` is pure register arithmetic.
        let h = unsafe { core::arch::aarch64::__crc32cw(0x9E37_79B1, prop_id) };
        (h as usize) & PROP_CACHE_MASK
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        // Knuth multiplicative hash; maps small dense DRM prop IDs with minimal clustering.
        ((prop_id.wrapping_mul(0x9E37_79B1)) >> 25) as usize & PROP_CACHE_MASK
    }
}

#[inline(always)]
fn mask_test(mask: &[u64; 2], idx: usize) -> bool {
    (mask[idx >> 6] & (1u64 << (idx & 63))) != 0
}

#[inline(always)]
fn mask_set(mask: &mut [u64; 2], idx: usize) {
    mask[idx >> 6] |= 1u64 << (idx & 63);
}

#[inline(always)]
fn mask_clear(mask: &mut [u64; 2], idx: usize) {
    mask[idx >> 6] &= !(1u64 << (idx & 63));
}

impl YasPropCache {
    pub const fn new() -> Self {
        Self {
            keys: [0; PROP_CACHE_CAP],
            staging_vals: [0; PROP_CACHE_CAP],
            committed_vals: [0; PROP_CACHE_CAP],
            occupied_mask: [0; 2],
            staging_mask: [0; 2],
            committed_mask: [0; 2],
            dirty_mask: [0; 2],
        }
    }

    #[inline(always)]
    fn find_slot(&self, prop_id: u32) -> Option<usize> {
        let mut idx = hash_prop_id(prop_id);
        for _ in 0..PROP_CACHE_CAP {
            if !mask_test(&self.occupied_mask, idx) {
                return None;
            }
            if self.keys[idx] == prop_id {
                return Some(idx);
            }
            idx = (idx + 1) & PROP_CACHE_MASK;
        }
        None
    }

    #[inline(always)]
    fn find_or_insert_slot(&mut self, prop_id: u32) -> Option<usize> {
        let mut idx = hash_prop_id(prop_id);
        for _ in 0..PROP_CACHE_CAP {
            if !mask_test(&self.occupied_mask, idx) {
                self.keys[idx] = prop_id;
                mask_set(&mut self.occupied_mask, idx);
                return Some(idx);
            }
            if self.keys[idx] == prop_id {
                return Some(idx);
            }
            idx = (idx + 1) & PROP_CACHE_MASK;
        }
        None
    }

    /// Checks staging cache and updates it if `do_cache` is true.
    /// Returns `true` if the caller must call `drmModeAtomicAddProperty`.
    #[inline(always)]
    pub fn check_and_set(&mut self, prop_id: u32, val: u64, do_cache: bool) -> bool {
        if prop_id == 0 {
            return true;
        }
        if !do_cache {
            if let Some(idx) = self.find_slot(prop_id) {
                if mask_test(&self.staging_mask, idx) && self.staging_vals[idx] == val {
                    return false;
                }
            }
            return true;
        }

        let Some(idx) = self.find_or_insert_slot(prop_id) else {
            return true;
        };
        if mask_test(&self.staging_mask, idx) && self.staging_vals[idx] == val {
            return false;
        }
        self.staging_vals[idx] = val;
        mask_set(&mut self.staging_mask, idx);
        mask_set(&mut self.dirty_mask, idx);
        true
    }

    /// Commits staging changes into committed state (`committed = staging`).
    #[inline(always)]
    pub fn commit(&mut self) {
        if (self.dirty_mask[0] | self.dirty_mask[1]) == 0 {
            return;
        }
        for w in 0..2 {
            let mut bits = self.dirty_mask[w];
            let staged_w = self.staging_mask[w];
            let base = w << 6;
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if (staged_w & (1u64 << bit)) != 0 {
                    let idx = base | bit;
                    self.committed_vals[idx] = self.staging_vals[idx];
                }
            }
        }
        self.committed_mask = self.staging_mask;
        self.dirty_mask = [0, 0];
    }

    /// Rolls back staging changes from committed state (`staging = committed`).
    #[inline(always)]
    pub fn rollback(&mut self) {
        if (self.dirty_mask[0] | self.dirty_mask[1]) == 0 {
            return;
        }
        for w in 0..2 {
            let mut bits = self.dirty_mask[w];
            let committed_w = self.committed_mask[w];
            let base = w << 6;
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if (committed_w & (1u64 << bit)) != 0 {
                    let idx = base | bit;
                    self.staging_vals[idx] = self.committed_vals[idx];
                }
            }
        }
        self.staging_mask = self.committed_mask;
        self.dirty_mask = [0, 0];
    }

    /// Erases a single property from staging only (matches `tmp_prop_val_map_.erase(id)`).
    #[inline(always)]
    pub fn erase_staging(&mut self, prop_id: u32) {
        if prop_id == 0 {
            return;
        }
        if let Some(idx) = self.find_slot(prop_id) {
            if mask_test(&self.staging_mask, idx) {
                mask_clear(&mut self.staging_mask, idx);
                mask_set(&mut self.dirty_mask, idx);
            }
        }
    }

    /// Clears both staging and committed maps. Keeps `keys`/`occupied_mask` warm
    /// unless occupancy is high so subsequent lookups remain 1-probe hits.
    #[inline(always)]
    pub fn clear(&mut self) {
        self.staging_mask = [0, 0];
        self.committed_mask = [0, 0];
        self.dirty_mask = [0, 0];
        let occ = self.occupied_mask[0].count_ones() + self.occupied_mask[1].count_ones();
        if occ >= RECLAIM_THRESHOLD {
            self.occupied_mask = [0, 0];
            self.keys = [0; PROP_CACHE_CAP];
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_prop_cache_init(cache: *mut YasPropCache) {
    if cache.is_null() {
        return;
    }
    core::ptr::write_bytes(cache, 0, 1);
}

#[no_mangle]
pub unsafe extern "C" fn yas_prop_cache_check_and_set(
    cache: *mut YasPropCache,
    prop_id: u32,
    val: u64,
    do_cache: u8,
) -> u8 {
    if cache.is_null() {
        return 1;
    }
    u8::from((*cache).check_and_set(prop_id, val, do_cache != 0))
}

#[no_mangle]
pub unsafe extern "C" fn yas_prop_cache_batch_rect(
    cache: *mut YasPropCache,
    prop_ids: *const u32,
    vals: *const u64,
) -> u8 {
    if cache.is_null() || prop_ids.is_null() || vals.is_null() {
        return 0x0F;
    }
    let c = &mut *cache;
    let mut mask = 0u8;
    for i in 0..4usize {
        let pid = *prop_ids.add(i);
        let v = *vals.add(i);
        if c.check_and_set(pid, v, true) {
            mask |= 1u8 << i;
        }
    }
    mask
}

#[no_mangle]
pub unsafe extern "C" fn yas_prop_cache_commit(cache: *mut YasPropCache) {
    if !cache.is_null() {
        (*cache).commit();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_prop_cache_rollback(cache: *mut YasPropCache) {
    if !cache.is_null() {
        (*cache).rollback();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_prop_cache_erase_staging(cache: *mut YasPropCache, prop_id: u32) {
    if !cache.is_null() {
        (*cache).erase_staging(prop_id);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_prop_cache_clear(cache: *mut YasPropCache) {
    if !cache.is_null() {
        (*cache).clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rollback_commit_cycle() {
        let mut c = YasPropCache::new();
        // Frame 1 Validate: sets prop 10=100, 11=200
        assert!(c.check_and_set(10, 100, true));
        assert!(!c.check_and_set(10, 100, true));
        assert!(c.check_and_set(11, 200, true));
        // PostValidate: rolls back staging to empty committed
        c.rollback();
        // Frame 1 Commit: must re-emit 10=100, 11=200
        assert!(c.check_and_set(10, 100, true));
        assert!(c.check_and_set(11, 200, true));
        c.commit();

        // Frame 2 Validate: unchanged 10=100 skipped, changed 11=201 emitted
        assert!(!c.check_and_set(10, 100, true));
        assert!(c.check_and_set(11, 201, true));
        c.rollback();
        // Frame 2 Commit: 10=100 still cached, 11=201 must emit because rollback restored 200
        assert!(!c.check_and_set(10, 100, true));
        assert!(c.check_and_set(11, 201, true));
        c.commit();
        // Frame 3: both 10=100 and 11=201 cached
        assert!(!c.check_and_set(10, 100, true));
        assert!(!c.check_and_set(11, 201, true));
    }

    #[test]
    fn erase_staging_matches_clear_votes_cache() {
        let mut c = YasPropCache::new();
        assert!(c.check_and_set(42, 999, true));
        c.commit();
        assert!(!c.check_and_set(42, 999, true));

        // ClearVotesCache during Validate -> rollback restores committed value
        c.erase_staging(42);
        c.rollback();
        assert!(!c.check_and_set(42, 999, true));

        // ClearVotesCache during Commit -> commit removes it from committed too
        c.erase_staging(42);
        c.commit();
        assert!(c.check_and_set(42, 999, true));
    }

    #[test]
    fn uncached_respects_existing_staging_without_inserting() {
        let mut c = YasPropCache::new();
        assert!(c.check_and_set(55, 7, false));
        assert!(c.check_and_set(55, 7, false));
        assert!(c.check_and_set(55, 7, true));
        assert!(!c.check_and_set(55, 7, false));
        assert!(c.check_and_set(55, 8, false));
        // Uncached write did not overwrite cached 7
        assert!(!c.check_and_set(55, 7, true));
    }

    #[test]
    fn clear_and_batch_rect() {
        let mut c = YasPropCache::new();
        let pids = [1u32, 2, 3, 4];
        let v1 = [10u64, 20, 1080, 2400];
        let v2 = [10u64, 25, 1080, 2400];
        unsafe {
            assert_eq!(yas_prop_cache_batch_rect(&mut c, pids.as_ptr(), v1.as_ptr()), 0x0F);
            assert_eq!(yas_prop_cache_batch_rect(&mut c, pids.as_ptr(), v1.as_ptr()), 0x00);
            assert_eq!(yas_prop_cache_batch_rect(&mut c, pids.as_ptr(), v2.as_ptr()), 0x02);
        }
        c.commit();
        c.clear();
        unsafe {
            assert_eq!(yas_prop_cache_batch_rect(&mut c, pids.as_ptr(), v2.as_ptr()), 0x0F);
        }
    }

    #[test]
    fn deferred_unset_rollback_preserves_committed_on_ebusy() {
        let mut c = YasPropCache::new();
        // Committed active plane properties: FB_ID=77, CRTC_ID=90, ZPOS=3, BG_ALPHA=32768, SRC_CFG=1
        assert!(c.check_and_set(1, 77, true));
        assert!(c.check_and_set(2, 90, true));
        assert!(c.check_and_set(3, 3, true));
        assert!(c.check_and_set(4, 32768, true));
        assert!(c.check_and_set(5, 1, true));
        c.commit();

        // Simulate DRMPlane::Unset(is_commit=true) staging teardown without pre-commit clear
        assert!(c.check_and_set(1, 0, true));
        assert!(c.check_and_set(2, 0, true));
        assert!(c.check_and_set(3, 0, true));
        assert!(c.check_and_set(4, 65535, true));
        assert!(c.check_and_set(5, 0, true));

        // Commit fails with EBUSY -> PostCommit(false) rolls back staging to committed
        c.rollback();

        // Kernel still holds active values; setting the old values again must be cache hits,
        // and re-attempting Unset(0/65535) must re-emit every teardown property!
        assert!(!c.check_and_set(1, 77, true));
        assert!(!c.check_and_set(2, 90, true));
        assert!(!c.check_and_set(3, 3, true));
        assert!(!c.check_and_set(4, 32768, true));
        assert!(!c.check_and_set(5, 1, true));

        assert!(c.check_and_set(1, 0, true));
        assert!(c.check_and_set(2, 0, true));
        assert!(c.check_and_set(3, 0, true));
        assert!(c.check_and_set(4, 65535, true));
        assert!(c.check_and_set(5, 0, true));

        // Retry commit succeeds -> deferred clear in PostCommit(true)
        c.clear();
        assert!(c.check_and_set(1, 0, true));
        assert!(c.check_and_set(3, 0, true));
    }
}
