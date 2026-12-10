// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` 4-slot FIFO ring cache for immutable SnapAlloc buffer metadata per `SDMLayer`.

pub const YAS_SNAP_META_CACHE_CAP: usize = 4;
pub const YAS_SNAP_META_NAME_CAP: usize = 256;
pub const YAS_SNAP_META_UBWC_TILES: usize = 7;

pub const YAS_SNAP_META_FLAG_VIDEO: u32 = 1 << 0;
pub const YAS_SNAP_META_FLAG_SECURE: u32 = 1 << 1;
pub const YAS_SNAP_META_FLAG_SECURE_CAMERA: u32 = 1 << 2;
pub const YAS_SNAP_META_FLAG_SECURE_DISPLAY: u32 = 1 << 3;
pub const YAS_SNAP_META_FLAG_INTERLACE: u32 = 1 << 4;
pub const YAS_SNAP_META_FLAG_SINGLE_BUFFER: u32 = 1 << 5;
pub const YAS_SNAP_META_FLAG_HAS_REFRESH_RATE: u32 = 1 << 6;
pub const YAS_SNAP_META_FLAG_UBWC_VALID: u32 = 1 << 7;
pub const YAS_SNAP_META_FLAG_NAME_OVERFLOW: u32 = 1 << 8;
pub const YAS_SNAP_META_FLAG_FD_IS_DATA0: u32 = 1 << 9;

pub const YAS_SNAP_META_MISS: u8 = 0;
pub const YAS_SNAP_META_HIT: u8 = 1;
pub const YAS_SNAP_META_DYNAMIC: u8 = 2;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct YasSnapMetaSlot {
    pub handle_ptr: usize,
    pub buffer_id: u64,
    pub usage: u64,
    pub base_format: i32,
    pub format: i32,
    pub aligned_width: u32,
    pub aligned_height: u32,
    pub unaligned_width: u32,
    pub unaligned_height: u32,
    pub stride: u32,
    pub size: u32,
    pub frame_rate: u32,
    pub flags: u32,
    pub ubwc_tiles: [u32; YAS_SNAP_META_UBWC_TILES],
    pub name_len: u16,
    pub dynamic_md: u8,
    pub valid: u8,
    pub name: [u8; YAS_SNAP_META_NAME_CAP],
}

impl Default for YasSnapMetaSlot {
    fn default() -> Self {
        Self {
            handle_ptr: 0,
            buffer_id: 0,
            usage: 0,
            base_format: 0,
            format: 0,
            aligned_width: 0,
            aligned_height: 0,
            unaligned_width: 0,
            unaligned_height: 0,
            stride: 0,
            size: 0,
            frame_rate: 0,
            flags: 0,
            ubwc_tiles: [0; YAS_SNAP_META_UBWC_TILES],
            name_len: 0,
            dynamic_md: 0,
            valid: 0,
            name: [0; YAS_SNAP_META_NAME_CAP],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct YasSnapMetaLookup {
    pub slot: *const YasSnapMetaSlot,
    pub index: u32,
    pub status: u8,
    pub _pad: [u8; 3],
}

impl YasSnapMetaLookup {
    #[inline]
    const fn miss() -> Self {
        Self {
            slot: core::ptr::null(),
            index: 0,
            status: YAS_SNAP_META_MISS,
            _pad: [0; 3],
        }
    }

    #[inline]
    const fn hit(slot: *const YasSnapMetaSlot, index: u32) -> Self {
        Self {
            slot,
            index,
            status: YAS_SNAP_META_HIT,
            _pad: [0; 3],
        }
    }

    #[inline]
    const fn dynamic(index: u32) -> Self {
        Self {
            slot: core::ptr::null(),
            index,
            status: YAS_SNAP_META_DYNAMIC,
            _pad: [0; 3],
        }
    }
}

#[repr(C)]
pub struct YasSnapMetaCache {
    pub slots: [YasSnapMetaSlot; YAS_SNAP_META_CACHE_CAP],
    pub next_slot: u32,
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_meta_cache_init(c: *mut YasSnapMetaCache) {
    if c.is_null() {
        return;
    }
    let c = &mut *c;
    for s in c.slots.iter_mut() {
        *s = YasSnapMetaSlot::default();
    }
    c.next_slot = 0;
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_meta_cache_lookup_ptr(
    c: *const YasSnapMetaCache,
    handle_ptr: usize,
) -> YasSnapMetaLookup {
    if c.is_null() || handle_ptr == 0 {
        return YasSnapMetaLookup::miss();
    }
    let c = &*c;
    for i in 0..YAS_SNAP_META_CACHE_CAP {
        let slot = &c.slots[i];
        if slot.valid != 0 && slot.handle_ptr == handle_ptr {
            if slot.dynamic_md != 0 {
                return YasSnapMetaLookup::dynamic(i as u32);
            }
            return YasSnapMetaLookup::hit(slot as *const YasSnapMetaSlot, i as u32);
        }
    }
    YasSnapMetaLookup::miss()
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_meta_cache_lookup_id(
    c: *mut YasSnapMetaCache,
    buffer_id: u64,
    new_handle_ptr: usize,
) -> YasSnapMetaLookup {
    if c.is_null() || buffer_id == 0 {
        return YasSnapMetaLookup::miss();
    }
    let c = &mut *c;
    for i in 0..YAS_SNAP_META_CACHE_CAP {
        let slot = &mut c.slots[i];
        if slot.valid != 0 && slot.buffer_id == buffer_id {
            if new_handle_ptr != 0 {
                slot.handle_ptr = new_handle_ptr;
            }
            if slot.dynamic_md != 0 {
                return YasSnapMetaLookup::dynamic(i as u32);
            }
            return YasSnapMetaLookup::hit(slot as *const YasSnapMetaSlot, i as u32);
        }
    }
    YasSnapMetaLookup::miss()
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_meta_cache_put(
    c: *mut YasSnapMetaCache,
    entry: *const YasSnapMetaSlot,
) -> u32 {
    if c.is_null() || entry.is_null() {
        return u32::MAX;
    }
    let c = &mut *c;
    let mut item = *entry;
    item.valid = 1;
    if (item.name_len as usize) > YAS_SNAP_META_NAME_CAP {
        item.flags |= YAS_SNAP_META_FLAG_NAME_OVERFLOW;
        item.name_len = 0;
    }

    for i in 0..YAS_SNAP_META_CACHE_CAP {
        let slot = &mut c.slots[i];
        if slot.valid != 0
            && ((item.handle_ptr != 0 && slot.handle_ptr == item.handle_ptr)
                || (item.buffer_id != 0 && slot.buffer_id == item.buffer_id))
        {
            *slot = item;
            return i as u32;
        }
    }

    let idx = (c.next_slot as usize) % YAS_SNAP_META_CACHE_CAP;
    c.slots[idx] = item;
    c.next_slot = ((idx + 1) % YAS_SNAP_META_CACHE_CAP) as u32;
    idx as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_slot(ptr: usize, id: u64, dynamic_md: u8, width: u32) -> YasSnapMetaSlot {
        let mut s = YasSnapMetaSlot::default();
        s.handle_ptr = ptr;
        s.buffer_id = id;
        s.dynamic_md = dynamic_md;
        s.aligned_width = width;
        s.aligned_height = 2772;
        s.stride = width;
        s.size = width * 2772 * 4;
        s
    }

    #[test]
    fn test_snap_meta_ptr_hit() {
        let mut c = YasSnapMetaCache {
            slots: [YasSnapMetaSlot::default(); YAS_SNAP_META_CACHE_CAP],
            next_slot: 0,
        };
        unsafe {
            yas_snap_meta_cache_init(&mut c);
            let s = make_slot(0x1000, 42, 0, 1280);
            let idx = yas_snap_meta_cache_put(&mut c, &s);
            assert_eq!(idx, 0);
            let res = yas_snap_meta_cache_lookup_ptr(&c, 0x1000);
            assert_eq!(res.status, YAS_SNAP_META_HIT);
            assert_eq!(res.index, 0);
            assert!(!res.slot.is_null());
            assert_eq!((*res.slot).buffer_id, 42);
            assert_eq!((*res.slot).aligned_width, 1280);
        }
    }

    #[test]
    fn test_snap_meta_id_hit_updates_ptr() {
        let mut c = YasSnapMetaCache {
            slots: [YasSnapMetaSlot::default(); YAS_SNAP_META_CACHE_CAP],
            next_slot: 0,
        };
        unsafe {
            yas_snap_meta_cache_init(&mut c);
            let s = make_slot(0x1000, 99, 0, 1280);
            let idx = yas_snap_meta_cache_put(&mut c, &s);
            assert_eq!(idx, 0);
            let miss = yas_snap_meta_cache_lookup_ptr(&c, 0x2000);
            assert_eq!(miss.status, YAS_SNAP_META_MISS);
            assert!(miss.slot.is_null());

            let res = yas_snap_meta_cache_lookup_id(&mut c, 99, 0x2000);
            assert_eq!(res.status, YAS_SNAP_META_HIT);
            assert_eq!(res.index, 0);
            assert!(!res.slot.is_null());
            assert_eq!((*res.slot).buffer_id, 99);
            assert_eq!((*res.slot).handle_ptr, 0x2000);

            let ptr_hit = yas_snap_meta_cache_lookup_ptr(&c, 0x2000);
            assert_eq!(ptr_hit.status, YAS_SNAP_META_HIT);
            assert_eq!(ptr_hit.index, 0);
            assert!(!ptr_hit.slot.is_null());
        }
    }

    #[test]
    fn test_reused_handle_ptr_is_not_a_buffer_identity() {
        let mut c = YasSnapMetaCache {
            slots: [YasSnapMetaSlot::default(); YAS_SNAP_META_CACHE_CAP],
            next_slot: 0,
        };
        unsafe {
            yas_snap_meta_cache_init(&mut c);
            let s = make_slot(0x1000, 42, 0, 1280);
            yas_snap_meta_cache_put(&mut c, &s);

            // The allocator hands the same address to a different buffer: the pointer still
            // "hits" the old entry...
            let stale = yas_snap_meta_cache_lookup_ptr(&c, 0x1000);
            assert_eq!(stale.status, YAS_SNAP_META_HIT);
            assert_eq!((*stale.slot).buffer_id, 42);

            // ...so callers must key by the immutable buffer id, which misses.
            let safe = yas_snap_meta_cache_lookup_id(&mut c, 99, 0x1000);
            assert_eq!(safe.status, YAS_SNAP_META_MISS);
        }
    }

    #[test]
    fn test_snap_meta_dynamic_md_returns_dynamic_without_hit() {
        let mut c = YasSnapMetaCache {
            slots: [YasSnapMetaSlot::default(); YAS_SNAP_META_CACHE_CAP],
            next_slot: 0,
        };
        unsafe {
            yas_snap_meta_cache_init(&mut c);
            let s = make_slot(0x3000, 777, 1, 1920);
            let idx = yas_snap_meta_cache_put(&mut c, &s);
            assert_eq!(idx, 0);

            let dyn_ptr = yas_snap_meta_cache_lookup_ptr(&c, 0x3000);
            assert_eq!(dyn_ptr.status, YAS_SNAP_META_DYNAMIC);
            assert_eq!(dyn_ptr.index, 0);
            assert!(dyn_ptr.slot.is_null());

            // Different pointer with same buffer_id returns DYNAMIC and updates handle_ptr
            let dyn_id = yas_snap_meta_cache_lookup_id(&mut c, 777, 0x3001);
            assert_eq!(dyn_id.status, YAS_SNAP_META_DYNAMIC);
            assert_eq!(dyn_id.index, 0);
            assert!(dyn_id.slot.is_null());

            // Subsequent lookup_ptr on the updated pointer immediately sees DYNAMIC
            let dyn_ptr2 = yas_snap_meta_cache_lookup_ptr(&c, 0x3001);
            assert_eq!(dyn_ptr2.status, YAS_SNAP_META_DYNAMIC);
            assert!(dyn_ptr2.slot.is_null());
        }
    }

    #[test]
    fn test_snap_meta_fifth_slot_evicts_slot_zero_fifo() {
        let mut c = YasSnapMetaCache {
            slots: [YasSnapMetaSlot::default(); YAS_SNAP_META_CACHE_CAP],
            next_slot: 0,
        };
        unsafe {
            yas_snap_meta_cache_init(&mut c);
            for i in 0..4usize {
                let s = make_slot(0x1000 + i * 0x100, 100 + i as u64, 0, 1000 + i as u32);
                assert_eq!(yas_snap_meta_cache_put(&mut c, &s), i as u32);
            }
            let s5 = make_slot(0x5000, 500, 0, 1500);
            assert_eq!(yas_snap_meta_cache_put(&mut c, &s5), 0);

            // Slot 0 (ptr 0x1000, id 100) was evicted
            assert_eq!(yas_snap_meta_cache_lookup_ptr(&c, 0x1000).status, YAS_SNAP_META_MISS);
            assert_eq!(yas_snap_meta_cache_lookup_id(&mut c, 100, 0x1000).status, YAS_SNAP_META_MISS);
            // Slots 1..3 and new slot 0 (s5) remain
            assert_eq!(yas_snap_meta_cache_lookup_ptr(&c, 0x1100).status, YAS_SNAP_META_HIT);
            assert_eq!(yas_snap_meta_cache_lookup_ptr(&c, 0x1200).status, YAS_SNAP_META_HIT);
            assert_eq!(yas_snap_meta_cache_lookup_ptr(&c, 0x1300).status, YAS_SNAP_META_HIT);
            let hit5 = yas_snap_meta_cache_lookup_ptr(&c, 0x5000);
            assert_eq!(hit5.status, YAS_SNAP_META_HIT);
            assert_eq!(hit5.index, 0);
            assert_eq!((*hit5.slot).buffer_id, 500);
        }
    }

    #[test]
    fn test_snap_meta_missing_id_is_miss() {
        let mut c = YasSnapMetaCache {
            slots: [YasSnapMetaSlot::default(); YAS_SNAP_META_CACHE_CAP],
            next_slot: 0,
        };
        unsafe {
            yas_snap_meta_cache_init(&mut c);
            let s = make_slot(0x1000, 42, 0, 1280);
            yas_snap_meta_cache_put(&mut c, &s);
            assert_eq!(yas_snap_meta_cache_lookup_id(&mut c, 9999, 0x9000).status, YAS_SNAP_META_MISS);
            assert_eq!(yas_snap_meta_cache_lookup_id(&mut c, 0, 0x9000).status, YAS_SNAP_META_MISS);
        }
    }

    #[test]
    fn test_snap_meta_name_overflow_never_truncates() {
        let mut c = YasSnapMetaCache {
            slots: [YasSnapMetaSlot::default(); YAS_SNAP_META_CACHE_CAP],
            next_slot: 0,
        };
        unsafe {
            yas_snap_meta_cache_init(&mut c);
            // Exact cap (256 bytes) is stored without overflow
            let mut s_exact = make_slot(0x1000, 1, 0, 1280);
            s_exact.name_len = YAS_SNAP_META_NAME_CAP as u16;
            s_exact.name.fill(b'a');
            yas_snap_meta_cache_put(&mut c, &s_exact);
            let hit_exact = yas_snap_meta_cache_lookup_ptr(&c, 0x1000);
            assert_eq!(hit_exact.status, YAS_SNAP_META_HIT);
            assert_eq!((*hit_exact.slot).name_len, 256);
            assert_eq!((*hit_exact.slot).flags & YAS_SNAP_META_FLAG_NAME_OVERFLOW, 0);

            // Exceeding cap marks overflow and sets name_len=0 instead of truncating
            let mut s_over = make_slot(0x2000, 2, 0, 1280);
            s_over.name_len = (YAS_SNAP_META_NAME_CAP + 1) as u16;
            yas_snap_meta_cache_put(&mut c, &s_over);
            let hit_over = yas_snap_meta_cache_lookup_ptr(&c, 0x2000);
            assert_eq!(hit_over.status, YAS_SNAP_META_HIT);
            assert_eq!((*hit_over.slot).name_len, 0);
            assert_ne!((*hit_over.slot).flags & YAS_SNAP_META_FLAG_NAME_OVERFLOW, 0);
        }
    }
}
