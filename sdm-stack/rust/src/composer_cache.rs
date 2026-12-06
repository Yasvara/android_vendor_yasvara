// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` flat 2D buffer slot cache + MiHwcExtension brightness/Qsync helpers for `composer-service`.

pub const YAS_BUF_CACHE_DISPLAYS: usize = 4;
pub const YAS_BUF_CACHE_LAYERS: usize = 64;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct YasBufferSlotKey {
    pub layer_id: u64,
    pub entry_ptr: usize,
}

#[repr(C)]
pub struct YasBufferSlotCache {
    pub table: [[YasBufferSlotKey; YAS_BUF_CACHE_LAYERS]; YAS_BUF_CACHE_DISPLAYS],
    pub counts: [u32; YAS_BUF_CACHE_DISPLAYS],
}

#[no_mangle]
pub unsafe extern "C" fn yas_buf_cache_init(c: *mut YasBufferSlotCache) {
    if c.is_null() {
        return;
    }
    (*c).counts = [0; YAS_BUF_CACHE_DISPLAYS];
}

#[no_mangle]
pub unsafe extern "C" fn yas_buf_cache_clear_display(c: *mut YasBufferSlotCache, disp_idx: u32) {
    if !c.is_null() && (disp_idx as usize) < YAS_BUF_CACHE_DISPLAYS {
        (*c).counts[disp_idx as usize] = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_buf_cache_find(
    c: *const YasBufferSlotCache,
    disp_idx: u32,
    layer_id: u64,
) -> usize {
    if c.is_null() || (disp_idx as usize) >= YAS_BUF_CACHE_DISPLAYS {
        return 0;
    }
    let c = &*c;
    let d = disp_idx as usize;
    let n = (c.counts[d] as usize).min(YAS_BUF_CACHE_LAYERS);
    for i in 0..n {
        if c.table[d][i].layer_id == layer_id {
            return c.table[d][i].entry_ptr;
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn yas_buf_cache_put(
    c: *mut YasBufferSlotCache,
    disp_idx: u32,
    layer_id: u64,
    entry_ptr: usize,
) -> bool {
    if c.is_null() || (disp_idx as usize) >= YAS_BUF_CACHE_DISPLAYS {
        return false;
    }
    let c = &mut *c;
    let d = disp_idx as usize;
    let n = (c.counts[d] as usize).min(YAS_BUF_CACHE_LAYERS);
    for i in 0..n {
        if c.table[d][i].layer_id == layer_id {
            c.table[d][i].entry_ptr = entry_ptr;
            return true;
        }
    }
    if n >= YAS_BUF_CACHE_LAYERS {
        return false;
    }
    c.table[d][n] = YasBufferSlotKey {
        layer_id,
        entry_ptr,
    };
    c.counts[d] = (n + 1) as u32;
    true
}

#[no_mangle]
pub unsafe extern "C" fn yas_buf_cache_remove(
    c: *mut YasBufferSlotCache,
    disp_idx: u32,
    layer_id: u64,
) {
    if c.is_null() || (disp_idx as usize) >= YAS_BUF_CACHE_DISPLAYS {
        return;
    }
    let c = &mut *c;
    let d = disp_idx as usize;
    let n = (c.counts[d] as usize).min(YAS_BUF_CACHE_LAYERS);
    for i in 0..n {
        if c.table[d][i].layer_id == layer_id {
            let last = n - 1;
            c.table[d][i] = c.table[d][last];
            c.counts[d] = last as u32;
            return;
        }
    }
}

/// Exact Ghidra match for `MiHwcExtensionAIDL::setPanelBrightness`:
/// level 0 -> -1.0f, 1..=255 -> (level - 1) / 254.0f, else invalid (returns false).
#[no_mangle]
pub unsafe extern "C" fn yas_mi_brightness_to_float(level: i32, out_f: *mut f32) -> bool {
    if level < 0 || level > 255 || out_f.is_null() {
        return false;
    }
    *out_f = if level == 0 {
        -1.0
    } else {
        ((level - 1) as f32) / 254.0
    };
    true
}

/// Exact Ghidra match for `MiHwcExtensionAIDL::getPanelBrightness`:
/// -1.0f -> 0, else (int)(val * 254.0f + 1.0f).
#[no_mangle]
pub extern "C" fn yas_mi_float_to_brightness(val: f32) -> i32 {
    if val == -1.0 {
        0
    } else {
        (val * 254.0 + 1.0) as i32
    }
}

/// Exact Ghidra match for `MiHwcExtensionAIDL::setQsyncMode` lookup table.
#[no_mangle]
pub extern "C" fn yas_mi_qsync_to_sdm(mi_qsync_mode: i32) -> u32 {
    match mi_qsync_mode {
        1 => 1, // kQSyncModeContinuous
        2 => 2, // kQSyncModeOneShot
        3 => 3, // kQSyncModeOneShotContinuous
        _ => 0, // kQSyncModeNone
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_buf_cache_and_brightness() {
        let mut c = YasBufferSlotCache {
            table: [[YasBufferSlotKey::default(); YAS_BUF_CACHE_LAYERS]; YAS_BUF_CACHE_DISPLAYS],
            counts: [0; YAS_BUF_CACHE_DISPLAYS],
        };
        unsafe {
            yas_buf_cache_init(&mut c);
            assert!(yas_buf_cache_put(&mut c, 0, 77, 0xdeadbeef));
            assert_eq!(yas_buf_cache_find(&c, 0, 77), 0xdeadbeef);
            yas_buf_cache_remove(&mut c, 0, 77);
            assert_eq!(yas_buf_cache_find(&c, 0, 77), 0);
        }
        let mut f = 0.0f32;
        assert!(unsafe { yas_mi_brightness_to_float(0, &mut f) });
        assert_eq!(f, -1.0);
        assert_eq!(yas_mi_float_to_brightness(-1.0), 0);
        assert!(unsafe { yas_mi_brightness_to_float(255, &mut f) });
        assert_eq!(f, 1.0);
        assert_eq!(yas_mi_float_to_brightness(1.0), 255);
        assert!(!unsafe { yas_mi_brightness_to_float(256, &mut f) });
    }
}
