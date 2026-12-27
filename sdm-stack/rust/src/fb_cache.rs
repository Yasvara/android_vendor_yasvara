// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` open-addressed SoA FB-ID cache, EMV packer, and QoS helper for `libsdmdal`.

pub const YAS_FB_CACHE_CAP: usize = 64;
const MASK: usize = YAS_FB_CACHE_CAP - 1;
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
const GROUP_COUNT: usize = YAS_FB_CACHE_CAP / 4;

#[repr(C)]
pub struct YasFbIdCache {
    pub keys: [u64; YAS_FB_CACHE_CAP],
    pub fb_ids: [u32; YAS_FB_CACHE_CAP],
    pub epochs: [u32; YAS_FB_CACHE_CAP],
    pub clock: u32,
    pub count: u32,
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
#[inline(always)]
fn hash_u64_scalar(k: u64) -> usize {
    (k.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize
}

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline(always)]
fn hash_u64_crc(k: u64) -> usize {
    // SAFETY: guarded by target_arch = "aarch64" and target_feature = "crc".
    let h = unsafe { core::arch::aarch64::__crc32cd(0x5252_6F6F, k) };
    (h as usize) & MASK
}

#[inline(always)]
fn hash_u64(k: u64) -> usize {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        return hash_u64_crc(k);
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        hash_u64_scalar(k)
    }
}

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "neon"))))]
#[inline]
fn find_active_scalar(c: &YasFbIdCache, key: u64, start: usize) -> Option<usize> {
    for probe in 0..YAS_FB_CACHE_CAP {
        let idx = (start + probe) & MASK;
        let k = c.keys[idx];
        if k == key && c.fb_ids[idx] != 0 {
            return Some(idx);
        }
        if k == 0 && c.epochs[idx] == 0 {
            return None;
        }
    }
    None
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(always)]
unsafe fn eq_pair_mask4(
    lo: core::arch::aarch64::uint64x2_t,
    hi: core::arch::aarch64::uint64x2_t,
) -> u32 {
    use core::arch::aarch64::vgetq_lane_u64;
    let b0 = (vgetq_lane_u64(lo, 0) != 0) as u32;
    let b1 = ((vgetq_lane_u64(lo, 1) != 0) as u32) << 1;
    let b2 = ((vgetq_lane_u64(hi, 0) != 0) as u32) << 2;
    let b3 = ((vgetq_lane_u64(hi, 1) != 0) as u32) << 3;
    b0 | b1 | b2 | b3
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn find_active_neon(c: &YasFbIdCache, key: u64, start: usize) -> Option<usize> {
    use core::arch::aarch64::{vceqq_u64, vdupq_n_u64, vld1q_u64};

    let target = vdupq_n_u64(key);
    let zero = vdupq_n_u64(0);
    let base0 = start & !3;
    let lane0 = (start & 3) as u32;
    let head_mask = (0xFu32 << lane0) & 0xFu32;
    let tail_mask = (1u32 << lane0) - 1;

    for step in 0..=GROUP_COUNT {
        let group_base = (base0 + (step & (GROUP_COUNT - 1)) * 4) & MASK;
        let lane_mask = if step == 0 {
            head_mask
        } else if step == GROUP_COUNT {
            tail_mask
        } else {
            0xFu32
        };
        if lane_mask == 0 {
            continue;
        }
        let ptr = c.keys.as_ptr().add(group_base);
        let k_lo = vld1q_u64(ptr);
        let k_hi = vld1q_u64(ptr.add(2));

        let eq_key = eq_pair_mask4(vceqq_u64(k_lo, target), vceqq_u64(k_hi, target)) & lane_mask;
        let eq_zero = eq_pair_mask4(vceqq_u64(k_lo, zero), vceqq_u64(k_hi, zero)) & lane_mask;

        let mut bits = eq_key | eq_zero;
        while bits != 0 {
            let lane = bits.trailing_zeros() as usize;
            let idx = group_base + lane;
            if (eq_key & (1u32 << lane)) != 0 {
                if c.fb_ids[idx] != 0 {
                    return Some(idx);
                }
            } else if c.epochs[idx] == 0 {
                return None;
            }
            bits &= bits - 1;
        }
    }
    None
}

#[inline(always)]
fn find_active(c: &YasFbIdCache, key: u64, start: usize) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        return unsafe { find_active_neon(c, key, start) };
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        find_active_scalar(c, key, start)
    }
}

/// Constructs a collision-resistant, non-zero FB-ID cache key from
/// `(handle_id, generation_id, core_id)` where `generation_id` is monotonic per
/// `LayerBufferMap` instance (eliminating heap-address reuse aliasing).
#[no_mangle]
pub extern "C" fn yas_fb_cache_make_key(handle_id: u64, generation_id: u64, core_id: u32) -> u64 {
    let mut x = handle_id ^ generation_id.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= (core_id as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    if x == 0 {
        1
    } else {
        x
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_fb_cache_init(c: *mut YasFbIdCache) {
    if c.is_null() {
        return;
    }
    yas_fb_cache_clear(c);
}

#[no_mangle]
pub unsafe extern "C" fn yas_fb_cache_clear(c: *mut YasFbIdCache) {
    if c.is_null() {
        return;
    }
    let c = &mut *c;
    c.keys = [0; YAS_FB_CACHE_CAP];
    c.fb_ids = [0; YAS_FB_CACHE_CAP];
    c.epochs = [0; YAS_FB_CACHE_CAP];
    c.clock = 0;
    c.count = 0;
}

#[no_mangle]
pub unsafe extern "C" fn yas_fb_cache_get(c: *mut YasFbIdCache, key: u64) -> u32 {
    if c.is_null() || key == 0 {
        return 0;
    }
    let c = &mut *c;
    let start = hash_u64(key);
    if let Some(idx) = find_active(c, key, start) {
        c.clock = c.clock.wrapping_add(1);
        c.epochs[idx] = c.clock;
        return c.fb_ids[idx];
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn yas_fb_cache_put(c: *mut YasFbIdCache, key: u64, fb_id: u32) {
    if c.is_null() || key == 0 || fb_id == 0 {
        return;
    }
    let c = &mut *c;
    c.clock = c.clock.wrapping_add(1);
    let now = c.clock;
    let start = hash_u64(key);

    if let Some(idx) = find_active(c, key, start) {
        c.fb_ids[idx] = fb_id;
        c.epochs[idx] = now;
        return;
    }

    let mut oldest_idx = start;
    let mut oldest_epoch = u32::MAX;
    let mut empty_idx: Option<usize> = None;

    for probe in 0..YAS_FB_CACHE_CAP {
        let idx = (start + probe) & MASK;
        if c.fb_ids[idx] == 0 {
            if empty_idx.is_none() {
                empty_idx = Some(idx);
            }
            if c.keys[idx] == 0 && c.epochs[idx] == 0 {
                break;
            }
        } else if c.epochs[idx] < oldest_epoch {
            oldest_epoch = c.epochs[idx];
            oldest_idx = idx;
        }
    }

    let target = match empty_idx {
        Some(i) => {
            c.count += 1;
            i
        }
        None => oldest_idx,
    };
    c.keys[target] = key;
    c.fb_ids[target] = fb_id;
    c.epochs[target] = now;
}

#[no_mangle]
pub unsafe extern "C" fn yas_fb_cache_evict(c: *mut YasFbIdCache, key: u64) {
    if c.is_null() || key == 0 {
        return;
    }
    let c = &mut *c;
    let start = hash_u64(key);
    if let Some(idx) = find_active(c, key, start) {
        c.fb_ids[idx] = 0;
        c.keys[idx] = 0;
        c.epochs[idx] = 1; // tombstone so probe chain stays intact
        c.count = c.count.saturating_sub(1);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_dal_pack_emv_f32_to_i32(
    src: *const f32,
    dst: *mut i32,
    count: usize,
) {
    if src.is_null() || dst.is_null() || count == 0 {
        return;
    }
    let s = core::slice::from_raw_parts(src, count);
    let d = core::slice::from_raw_parts_mut(dst, count);
    for i in 0..count {
        d[i] = s[i] as i32;
    }
}

#[no_mangle]
pub extern "C" fn yas_qos_should_update(cached_core_ab: u64, candidate_core_ab: u64) -> bool {
    candidate_core_ab > cached_core_ab
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_cache() -> YasFbIdCache {
        YasFbIdCache {
            keys: [0; YAS_FB_CACHE_CAP],
            fb_ids: [0; YAS_FB_CACHE_CAP],
            epochs: [0; YAS_FB_CACHE_CAP],
            clock: 0,
            count: 0,
        }
    }

    #[test]
    fn test_layout_size_and_align() {
        assert_eq!(core::mem::size_of::<YasFbIdCache>(), 1032);
        assert_eq!(core::mem::align_of::<YasFbIdCache>(), 8);
    }

    #[test]
    fn test_fb_cache_lru_and_evict() {
        let mut c = empty_cache();
        unsafe {
            yas_fb_cache_init(&mut c);
            yas_fb_cache_put(&mut c, 0x1001, 42);
            yas_fb_cache_put(&mut c, 0x1002, 43);
            assert_eq!(yas_fb_cache_get(&mut c, 0x1001), 42);
            assert_eq!(yas_fb_cache_get(&mut c, 0x9999), 0);
            yas_fb_cache_evict(&mut c, 0x1001);
            assert_eq!(yas_fb_cache_get(&mut c, 0x1001), 0);
            assert_eq!(yas_fb_cache_get(&mut c, 0x1002), 43);
        }
    }

    #[test]
    fn test_fb_cache_generation_isolation_and_evict_epoch() {
        let mut c = empty_cache();
        unsafe {
            yas_fb_cache_init(&mut c);

            // Same handle_id & core_id across consecutive LayerBufferMap generations must never alias
            let k_gen1 = yas_fb_cache_make_key(0xDEAD_BEEF, 1, 0);
            let k_gen2 = yas_fb_cache_make_key(0xDEAD_BEEF, 2, 0);
            let k_core1 = yas_fb_cache_make_key(0xDEAD_BEEF, 1, 1);
            assert_ne!(k_gen1, 0);
            assert_ne!(k_gen2, 0);
            assert_ne!(k_gen1, k_gen2);
            assert_ne!(k_gen1, k_core1);
            assert_ne!(yas_fb_cache_make_key(0, 0, 0), 0);

            // Destroyed layer's generation 1 FB must never be hit by recreated layer's generation 2
            yas_fb_cache_put(&mut c, k_gen1, 101);
            assert_eq!(yas_fb_cache_get(&mut c, k_gen1), 101);
            assert_eq!(yas_fb_cache_get(&mut c, k_gen2), 0);

            // Simulate tombstone probe-chain preservation when evicting one of multiple colliding keys
            let mut keys = [0u64; 16];
            for i in 0..16 {
                keys[i] = yas_fb_cache_make_key(100 + i as u64, 5, 0);
                yas_fb_cache_put(&mut c, keys[i], 200 + i as u32);
            }
            // Evict even keys (simulating fd < 0 / format mismatch) and verify odd keys survive
            for i in (0..16).step_by(2) {
                yas_fb_cache_evict(&mut c, keys[i]);
                assert_eq!(yas_fb_cache_get(&mut c, keys[i]), 0);
            }
            for i in (1..16).step_by(2) {
                assert_eq!(yas_fb_cache_get(&mut c, keys[i]), 200 + i as u32);
            }

            // Simulate ~FrameBufferObject() bumping fb_destroy_seq_ -> SyncFastCache() clear
            yas_fb_cache_clear(&mut c);
            assert_eq!(c.count, 0);
            assert_eq!(yas_fb_cache_get(&mut c, k_gen1), 0);
            for i in (1..16).step_by(2) {
                assert_eq!(yas_fb_cache_get(&mut c, keys[i]), 0);
            }
        }
    }

    #[test]
    fn test_emv_pack() {
        let src = [1.5f32, -2.9, 100.0, 0.0];
        let mut dst = [0i32; 4];
        unsafe { yas_dal_pack_emv_f32_to_i32(src.as_ptr(), dst.as_mut_ptr(), 4) };
        assert_eq!(dst, [1, -2, 100, 0]);
    }
}
