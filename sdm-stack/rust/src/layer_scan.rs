// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` single-pass Xiaomi layer scanner + direct-indexed display context table for `libsdmcore`.

pub const YAS_MI_LAYER_GXZW_ANIM: u32 = 1 << 0;
pub const YAS_MI_LAYER_COLOR_FADE: u32 = 1 << 1;
pub const YAS_COMP_DISPLAY_CAP: usize = 16;

const PAT_GXZW: &[u8] = b"[gxzw_anim]";
const PAT_CFADE: &[u8] = b"ColorFade";

#[inline(always)]
fn check_match_at(s: &[u8], i: usize, flags: &mut u32) -> bool {
    let len = s.len();
    let b = s[i];
    if b == b'['
        && (*flags & YAS_MI_LAYER_GXZW_ANIM) == 0
        && i + PAT_GXZW.len() <= len
        && &s[i..i + PAT_GXZW.len()] == PAT_GXZW
    {
        *flags |= YAS_MI_LAYER_GXZW_ANIM;
        if *flags == (YAS_MI_LAYER_GXZW_ANIM | YAS_MI_LAYER_COLOR_FADE) {
            return true;
        }
    } else if b == b'C'
        && (*flags & YAS_MI_LAYER_COLOR_FADE) == 0
        && i + PAT_CFADE.len() <= len
        && &s[i..i + PAT_CFADE.len()] == PAT_CFADE
    {
        *flags |= YAS_MI_LAYER_COLOR_FADE;
        if *flags == (YAS_MI_LAYER_GXZW_ANIM | YAS_MI_LAYER_COLOR_FADE) {
            return true;
        }
    }
    false
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
fn scan_mi_layer_bytes(s: &[u8]) -> u32 {
    use core::arch::aarch64::{
        vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vorrq_u8, vreinterpret_u64_u8,
        vreinterpretq_u16_u8, vshrn_n_u16,
    };

    let len = s.len();
    let mut flags = 0u32;
    let mut i = 0usize;

    // SAFETY: `target_feature = "neon"` is guaranteed by the enclosing `#[cfg]`,
    // and `i + 16 <= len` guarantees 16 readable bytes at `s.as_ptr().add(i)`.
    unsafe {
        let v_lbrack = vdupq_n_u8(b'[');
        let v_cap_c = vdupq_n_u8(b'C');

        while i + 16 <= len {
            let chunk = vld1q_u8(s.as_ptr().add(i));
            let m_brack = vceqq_u8(chunk, v_lbrack);
            let m_c = vceqq_u8(chunk, v_cap_c);
            let both = vorrq_u8(m_brack, m_c);

            if vmaxvq_u8(both) != 0 {
                // Pack 16 byte-masks (0x00/0xFF) into 16 4-bit nibbles in a u64.
                let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(both));
                let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
                while mask != 0 {
                    let lane = (mask.trailing_zeros() >> 2) as usize;
                    if check_match_at(s, i + lane, &mut flags) {
                        return flags;
                    }
                    mask &= !(0xFu64 << (lane << 2));
                }
            }
            i += 16;
        }
    }

    while i < len {
        if check_match_at(s, i, &mut flags) {
            return flags;
        }
        i += 1;
    }
    flags
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
#[inline]
fn scan_mi_layer_bytes(s: &[u8]) -> u32 {
    let mut flags = 0u32;
    let mut i = 0usize;
    while i < s.len() {
        if check_match_at(s, i, &mut flags) {
            return flags;
        }
        i += 1;
    }
    flags
}

/// Scans a layer name in a single pass for Xiaomi `[gxzw_anim]` and `ColorFade`.
#[no_mangle]
pub unsafe extern "C" fn yas_scan_mi_layer_name(name: *const u8, len: usize) -> u32 {
    if name.is_null() || len < PAT_CFADE.len() {
        return 0;
    }
    let s = core::slice::from_raw_parts(name, len);
    scan_mi_layer_bytes(s)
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

        // Cross-16B boundary, false-positive '[' / 'C', and combined match
        let both = b"com.miui.home/Container[fake]ColorFade_tail_[gxzw_anim]#99";
        assert_eq!(
            unsafe { yas_scan_mi_layer_name(both.as_ptr(), both.len()) },
            YAS_MI_LAYER_GXZW_ANIM | YAS_MI_LAYER_COLOR_FADE
        );
        let null_res = unsafe { yas_scan_mi_layer_name(core::ptr::null(), 32) };
        assert_eq!(null_res, 0);
    }
}
