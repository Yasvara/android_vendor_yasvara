// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` single-pass Xiaomi layer scanner + direct-indexed display context table for `libsdmcore`.

pub const YAS_MI_LAYER_GXZW_ANIM: u32 = 1 << 0;
pub const YAS_MI_LAYER_COLOR_FADE: u32 = 1 << 1;
pub const YAS_COMP_DISPLAY_CAP: usize = 16;

const PAT_GXZW: &[u8] = b"[gxzw_anim]";
const PAT_CFADE: &[u8] = b"ColorFade";

/// Scans a layer name in a single pass for Xiaomi `[gxzw_anim]` and `ColorFade`.
#[no_mangle]
pub unsafe extern "C" fn yas_scan_mi_layer_name(name: *const u8, len: usize) -> u32 {
    if name.is_null() || len < PAT_CFADE.len() {
        return 0;
    }
    let s = core::slice::from_raw_parts(name, len);
    let mut flags = 0u32;
    let mut i = 0usize;
    while i < len {
        let b = s[i];
        if b == b'[' && (flags & YAS_MI_LAYER_GXZW_ANIM) == 0 && i + PAT_GXZW.len() <= len {
            if &s[i..i + PAT_GXZW.len()] == PAT_GXZW {
                flags |= YAS_MI_LAYER_GXZW_ANIM;
                if flags == (YAS_MI_LAYER_GXZW_ANIM | YAS_MI_LAYER_COLOR_FADE) {
                    return flags;
                }
            }
        } else if b == b'C' && (flags & YAS_MI_LAYER_COLOR_FADE) == 0 && i + PAT_CFADE.len() <= len
        {
            if &s[i..i + PAT_CFADE.len()] == PAT_CFADE {
                flags |= YAS_MI_LAYER_COLOR_FADE;
                if flags == (YAS_MI_LAYER_GXZW_ANIM | YAS_MI_LAYER_COLOR_FADE) {
                    return flags;
                }
            }
        }
        i += 1;
    }
    flags
}

#[repr(C)]
pub struct YasCompDisplayTable {
    pub ptrs: [usize; YAS_COMP_DISPLAY_CAP],
}

#[no_mangle]
pub unsafe extern "C" fn yas_comp_table_init(t: *mut YasCompDisplayTable) {
    if !t.is_null() {
        (*t).ptrs = [0; YAS_COMP_DISPLAY_CAP];
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_comp_table_set(
    t: *mut YasCompDisplayTable,
    display_id: u32,
    ctx: usize,
) {
    if !t.is_null() && (display_id as usize) < YAS_COMP_DISPLAY_CAP {
        (*t).ptrs[display_id as usize] = ctx;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_comp_table_get(
    t: *const YasCompDisplayTable,
    display_id: u32,
) -> usize {
    if !t.is_null() && (display_id as usize) < YAS_COMP_DISPLAY_CAP {
        (*t).ptrs[display_id as usize]
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_comp_table_remove(t: *mut YasCompDisplayTable, display_id: u32) {
    if !t.is_null() && (display_id as usize) < YAS_COMP_DISPLAY_CAP {
        (*t).ptrs[display_id as usize] = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_layer_scan() {
        let a = b"SurfaceView[gxzw_anim]#0";
        assert_eq!(
            unsafe { yas_scan_mi_layer_name(a.as_ptr(), a.len()) },
            YAS_MI_LAYER_GXZW_ANIM
        );
        let b = b"ColorFade#12";
        assert_eq!(
            unsafe { yas_scan_mi_layer_name(b.as_ptr(), b.len()) },
            YAS_MI_LAYER_COLOR_FADE
        );
        let c = b"StatusBar#0";
        assert_eq!(unsafe { yas_scan_mi_layer_name(c.as_ptr(), c.len()) }, 0);
    }
}
