// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` cache-line flat LayerId lookup table and O(N) nearly-sorted Z-order sorter for `libsdmclient`.

pub const YAS_LAYER_TABLE_CAP: usize = 64;

#[repr(C)]
pub struct YasLayerIndexTable {
    pub ids: [u64; YAS_LAYER_TABLE_CAP],
    pub ptrs: [usize; YAS_LAYER_TABLE_CAP],
    pub count: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct YasLayerZPair {
    pub z: u32,
    pub idx: u16,
    pub pad: u16,
}

#[no_mangle]
pub unsafe extern "C" fn yas_layer_table_init(t: *mut YasLayerIndexTable) {
    if !t.is_null() {
        (*t).count = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_layer_table_clear(t: *mut YasLayerIndexTable) {
    if !t.is_null() {
        (*t).count = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_layer_table_insert(
    t: *mut YasLayerIndexTable,
    id: u64,
    ptr: usize,
) -> bool {
    if t.is_null() {
        return false;
    }
    let t = &mut *t;
    let n = t.count as usize;
    for i in 0..n {
        if t.ids[i] == id {
            t.ptrs[i] = ptr;
            return true;
        }
    }
    if n >= YAS_LAYER_TABLE_CAP {
        return false;
    }
    t.ids[n] = id;
    t.ptrs[n] = ptr;
    t.count = (n + 1) as u32;
    true
}

#[no_mangle]
pub unsafe extern "C" fn yas_layer_table_find(t: *const YasLayerIndexTable, id: u64) -> usize {
    if t.is_null() {
        return 0;
    }
    let t = &*t;
    let n = (t.count as usize).min(YAS_LAYER_TABLE_CAP);
    for i in 0..n {
        if t.ids[i] == id {
            return t.ptrs[i];
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn yas_layer_table_remove(t: *mut YasLayerIndexTable, id: u64) -> bool {
    if t.is_null() {
        return false;
    }
    let t = &mut *t;
    let n = (t.count as usize).min(YAS_LAYER_TABLE_CAP);
    for i in 0..n {
        if t.ids[i] == id {
            let last = n - 1;
            t.ids[i] = t.ids[last];
            t.ptrs[i] = t.ptrs[last];
            t.count = last as u32;
            return true;
        }
    }
    false
}

/// Stable insertion sort on `(z, idx)` pairs — O(N) on already-sorted frames, 0 allocations.
#[no_mangle]
pub unsafe extern "C" fn yas_sort_z_pairs(pairs: *mut YasLayerZPair, len: usize) {
    if pairs.is_null() || len <= 1 {
        return;
    }
    let s = core::slice::from_raw_parts_mut(pairs, len);
    for i in 1..len {
        let key = s[i];
        let mut j = i;
        while j > 0 && s[j - 1].z > key.z {
            s[j] = s[j - 1];
            j -= 1;
        }
        s[j] = key;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_layer_table_and_zsort() {
        let mut t = YasLayerIndexTable {
            ids: [0; YAS_LAYER_TABLE_CAP],
            ptrs: [0; YAS_LAYER_TABLE_CAP],
            count: 0,
        };
        unsafe {
            yas_layer_table_init(&mut t);
            assert!(yas_layer_table_insert(&mut t, 10, 0xaaa));
            assert!(yas_layer_table_insert(&mut t, 20, 0xbbb));
            assert_eq!(yas_layer_table_find(&t, 10), 0xaaa);
            assert!(yas_layer_table_remove(&mut t, 10));
            assert_eq!(yas_layer_table_find(&t, 10), 0);
            assert_eq!(yas_layer_table_find(&t, 20), 0xbbb);
        }
        let mut pairs = [
            YasLayerZPair { z: 30, idx: 0, pad: 0 },
            YasLayerZPair { z: 10, idx: 1, pad: 0 },
            YasLayerZPair { z: 20, idx: 2, pad: 0 },
        ];
        unsafe { yas_sort_z_pairs(pairs.as_mut_ptr(), pairs.len()) };
        assert_eq!([pairs[0].idx, pairs[1].idx, pairs[2].idx], [1, 2, 0]);
    }
}
