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

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
fn buf_cache_find_slice(entries: &[YasBufferSlotKey], layer_id: u64) -> usize {
    use core::arch::aarch64::{vceqq_u64, vdupq_n_u64, vgetq_lane_u64, vld2q_u64, vorrq_u64};

    const _: () = assert!(
        core::mem::size_of::<YasBufferSlotKey>() == 16
            && core::mem::align_of::<YasBufferSlotKey>() == 8
    );

    let n = entries.len();
    let base = entries.as_ptr() as *const u64;
    let mut i = 0usize;

    // SAFETY: `target_feature = "neon"` is guaranteed by `#[cfg]`, `YasBufferSlotKey` is
    // `#[repr(C)]` `{ u64, usize }` (16 bytes on aarch64), and each `vld2q_u64` reads 4 `u64`s
    // (2 entries) strictly within `0..n`.
    unsafe {
        let target = vdupq_n_u64(layer_id);

        // 4× unrolled 2-wide NEON loop: 8 entries (128 bytes) per iteration.
        while i + 8 <= n {
            let p0 = vld2q_u64(base.add(i * 2));
            let p1 = vld2q_u64(base.add((i + 2) * 2));
            let p2 = vld2q_u64(base.add((i + 4) * 2));
            let p3 = vld2q_u64(base.add((i + 6) * 2));

            let eq0 = vceqq_u64(p0.0, target);
            let eq1 = vceqq_u64(p1.0, target);
            let eq2 = vceqq_u64(p2.0, target);
            let eq3 = vceqq_u64(p3.0, target);

            let any = vorrq_u64(vorrq_u64(eq0, eq1), vorrq_u64(eq2, eq3));
            if (vgetq_lane_u64::<0>(any) | vgetq_lane_u64::<1>(any)) != 0 {
                if vgetq_lane_u64::<0>(eq0) != 0 {
                    return vgetq_lane_u64::<0>(p0.1) as usize;
                }
                if vgetq_lane_u64::<1>(eq0) != 0 {
                    return vgetq_lane_u64::<1>(p0.1) as usize;
                }
                if vgetq_lane_u64::<0>(eq1) != 0 {
                    return vgetq_lane_u64::<0>(p1.1) as usize;
                }
                if vgetq_lane_u64::<1>(eq1) != 0 {
                    return vgetq_lane_u64::<1>(p1.1) as usize;
                }
                if vgetq_lane_u64::<0>(eq2) != 0 {
                    return vgetq_lane_u64::<0>(p2.1) as usize;
                }
                if vgetq_lane_u64::<1>(eq2) != 0 {
                    return vgetq_lane_u64::<1>(p2.1) as usize;
                }
                if vgetq_lane_u64::<0>(eq3) != 0 {
                    return vgetq_lane_u64::<0>(p3.1) as usize;
                }
                return vgetq_lane_u64::<1>(p3.1) as usize;
            }
            i += 8;
        }

        while i + 2 <= n {
            let p = vld2q_u64(base.add(i * 2));
            let eq = vceqq_u64(p.0, target);
            if vgetq_lane_u64::<0>(eq) != 0 {
                return vgetq_lane_u64::<0>(p.1) as usize;
            }
            if vgetq_lane_u64::<1>(eq) != 0 {
                return vgetq_lane_u64::<1>(p.1) as usize;
            }
            i += 2;
        }
    }

    if i < n && entries[i].layer_id == layer_id {
        return entries[i].entry_ptr;
    }
    0
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
#[inline]
fn buf_cache_find_slice(entries: &[YasBufferSlotKey], layer_id: u64) -> usize {
    for entry in entries {
        if entry.layer_id == layer_id {
            return entry.entry_ptr;
        }
    }
    0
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
    buf_cache_find_slice(&c.table[d][..n], layer_id)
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

        // Full 64-entry scan across 8-wide unrolled blocks, 2-wide tail, and odd tail
        unsafe {
            yas_buf_cache_clear_display(&mut c, 0);
            for i in 0..YAS_BUF_CACHE_LAYERS {
                assert!(yas_buf_cache_put(&mut c, 0, (i as u64) + 1000, i + 0x1000));
            }
            for &idx in &[0usize, 1, 7, 8, 9, 31, 62, 63] {
                assert_eq!(
                    yas_buf_cache_find(&c, 0, (idx as u64) + 1000),
                    idx + 0x1000
                );
            }
            assert_eq!(yas_buf_cache_find(&c, 0, 999_999), 0);
            yas_buf_cache_remove(&mut c, 0, 1000 + 63);
            assert_eq!(yas_buf_cache_find(&c, 0, 1000 + 63), 0);
            assert_eq!(yas_buf_cache_find(&c, 0, 1000 + 62), 62 + 0x1000);
        }
    }
}
