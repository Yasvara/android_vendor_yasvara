// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` open-addressed FB-ID cache, EMV packer, and QoS helper for `libsdmdal`.

pub const YAS_FB_CACHE_CAP: usize = 64;
const MASK: usize = YAS_FB_CACHE_CAP - 1;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct YasFbCacheEntry {
    pub key: u64,
    pub fb_id: u32,
    pub epoch: u32,
}

#[repr(C)]
pub struct YasFbIdCache {
    pub slots: [YasFbCacheEntry; YAS_FB_CACHE_CAP],
    pub clock: u32,
    pub count: u32,
}

#[inline(always)]
fn hash_u64(k: u64) -> usize {
    (k.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize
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
    for s in c.slots.iter_mut() {
        *s = YasFbCacheEntry::default();
    }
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
    for probe in 0..YAS_FB_CACHE_CAP {
        let idx = (start + probe) & MASK;
        let slot = &mut c.slots[idx];
        if slot.key == key && slot.fb_id != 0 {
            c.clock = c.clock.wrapping_add(1);
            slot.epoch = c.clock;
            return slot.fb_id;
        }
        if slot.key == 0 && slot.epoch == 0 {
            return 0;
        }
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
    let mut oldest_idx = start;
    let mut oldest_epoch = u32::MAX;
    let mut empty_idx: Option<usize> = None;

    for probe in 0..YAS_FB_CACHE_CAP {
        let idx = (start + probe) & MASK;
        let slot = &mut c.slots[idx];
        if slot.key == key {
            slot.fb_id = fb_id;
            slot.epoch = now;
            return;
        }
        if slot.fb_id == 0 {
            if empty_idx.is_none() {
                empty_idx = Some(idx);
            }
            if slot.key == 0 && slot.epoch == 0 {
                break;
            }
        } else if slot.epoch < oldest_epoch {
            oldest_epoch = slot.epoch;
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
    c.slots[target] = YasFbCacheEntry {
        key,
        fb_id,
        epoch: now,
    };
}

#[no_mangle]
pub unsafe extern "C" fn yas_fb_cache_evict(c: *mut YasFbIdCache, key: u64) {
    if c.is_null() || key == 0 {
        return;
    }
    let c = &mut *c;
    let start = hash_u64(key);
    for probe in 0..YAS_FB_CACHE_CAP {
        let idx = (start + probe) & MASK;
        let slot = &mut c.slots[idx];
        if slot.key == key && slot.fb_id != 0 {
            slot.fb_id = 0;
            slot.key = 0;
            slot.epoch = 1; // tombstone so probe chain stays intact
            c.count = c.count.saturating_sub(1);
            return;
        }
        if slot.key == 0 && slot.epoch == 0 {
            return;
        }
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

    #[test]
    fn test_fb_cache_lru_and_evict() {
        let mut c = YasFbIdCache {
            slots: [YasFbCacheEntry::default(); YAS_FB_CACHE_CAP],
            clock: 0,
            count: 0,
        };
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
    fn test_emv_pack() {
        let src = [1.5f32, -2.9, 100.0, 0.0];
        let mut dst = [0i32; 4];
        unsafe { yas_dal_pack_emv_f32_to_i32(src.as_ptr(), dst.as_mut_ptr(), 4) };
        assert_eq!(dst, [1, -2, 100, 0]);
    }
}
