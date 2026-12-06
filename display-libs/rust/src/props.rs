// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation property string parsers, SoC ID classification, and fence name formatter.

use core::ffi::c_char;

fn parse_u32_prefix(s: &[u8]) -> Option<(u32, usize)> {
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t') {
        i += 1;
    }
    let start = i;
    let mut val = 0u32;
    while i < s.len() && s[i].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add((s[i] - b'0') as u32);
        i += 1;
    }
    if i == start {
        None
    } else {
        Some((val, i))
    }
}

fn parse_f32_prefix(s: &[u8]) -> Option<(f32, usize)> {
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t') {
        i += 1;
    }
    let neg = if i < s.len() && s[i] == b'-' {
        i += 1;
        true
    } else {
        if i < s.len() && s[i] == b'+' {
            i += 1;
        }
        false
    };
    let start = i;
    let mut int_part = 0.0f64;
    while i < s.len() && s[i].is_ascii_digit() {
        int_part = int_part * 10.0 + (s[i] - b'0') as f64;
        i += 1;
    }
    let mut frac = 0.0f64;
    let mut scale = 0.1f64;
    if i < s.len() && s[i] == b'.' {
        i += 1;
        while i < s.len() && s[i].is_ascii_digit() {
            frac += (s[i] - b'0') as f64 * scale;
            scale *= 0.1;
            i += 1;
        }
    }
    if i == start {
        return None;
    }
    let v = (int_part + frac) as f32;
    Some((if neg { -v } else { v }, i))
}

/// Parses `"1280x2772"` or `"1280,2772"` (accepts both CAF `'x'` and Xiaomi `','`).
#[no_mangle]
pub unsafe extern "C" fn yas_parse_u32_pair(
    buf: *const u8,
    len: usize,
    out_a: *mut u32,
    out_b: *mut u32,
) -> bool {
    if buf.is_null() || out_a.is_null() || out_b.is_null() || len == 0 {
        return false;
    }
    let s = core::slice::from_raw_parts(buf, len);
    let Some((a, consumed)) = parse_u32_prefix(s) else {
        return false;
    };
    let rest = &s[consumed..];
    let sep = rest.iter().position(|&c| c == b'x' || c == b'X' || c == b',');
    let Some(pos) = sep else {
        return false;
    };
    let Some((b, _)) = parse_u32_prefix(&rest[pos + 1..]) else {
        return false;
    };
    *out_a = a;
    *out_b = b;
    true
}

/// Parses `"l,t,r,b"` float quad without `std::string::substr` heap allocations.
#[no_mangle]
pub unsafe extern "C" fn yas_parse_f32_quad(
    buf: *const u8,
    len: usize,
    a: *mut f32,
    b: *mut f32,
    c: *mut f32,
    d: *mut f32,
) -> bool {
    if buf.is_null() || a.is_null() || b.is_null() || c.is_null() || d.is_null() || len == 0 {
        return false;
    }
    let mut s = core::slice::from_raw_parts(buf, len);
    let mut vals = [0.0f32; 4];
    for idx in 0..4 {
        let Some((v, used)) = parse_f32_prefix(s) else {
            return false;
        };
        vals[idx] = v;
        if idx < 3 {
            let rest = &s[used..];
            let Some(comma) = rest.iter().position(|&ch| ch == b',') else {
                return false;
            };
            s = &rest[comma + 1..];
        }
    }
    if vals[0] < 0.0 || vals[1] < 0.0 || vals[2] < 0.0 || vals[3] < 0.0 {
        vals = [0.0; 4];
    }
    *a = vals[0];
    *b = vals[1];
    *c = vals[2];
    *d = vals[3];
    true
}

#[no_mangle]
pub unsafe extern "C" fn yas_is_str_true(buf: *const u8, len: usize) -> bool {
    if buf.is_null() || len != 4 {
        return false;
    }
    core::slice::from_raw_parts(buf, 4) == b"true"
}

#[no_mangle]
pub unsafe extern "C" fn yas_is_str_false(buf: *const u8, len: usize) -> bool {
    if buf.is_null() || len != 5 {
        return false;
    }
    core::slice::from_raw_parts(buf, 5) == b"false"
}

#[no_mangle]
pub extern "C" fn yas_classify_soc_id(soc_id: i32) -> *const c_char {
    // Matches CAF soc_info.h + Ghidra prebuilt libsdmutils.so bitmask 100%:
    // 549 (0x225) = anorak; 629, 652 = niobe; 618, 639, 655, 659, 681, 686, 694 = sun
    let s: &'static [u8] = match soc_id {
        549 => b"anorak\0",
        629 | 652 => b"niobe\0",
        618 | 639 | 655 | 659 | 681 | 686 | 694 => b"sun\0",
        _ => b"\0",
    };
    s.as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn yas_is_xr_soc_id(soc_id: i32) -> bool {
    matches!(soc_id, 549 | 629 | 652)
}

#[no_mangle]
pub unsafe extern "C" fn yas_format_merged_fence(
    fd1: i32,
    fd2: i32,
    out_buf: *mut u8,
    cap: usize,
) -> usize {
    if out_buf.is_null() || cap == 0 {
        return 0;
    }
    let out = core::slice::from_raw_parts_mut(out_buf, cap);
    let mut pos = 0usize;
    let push_slice = |out: &mut [u8], pos: &mut usize, src: &[u8]| {
        let avail = out.len().saturating_sub(*pos + 1);
        let n = src.len().min(avail);
        if n > 0 {
            out[*pos..*pos + n].copy_from_slice(&src[..n]);
            *pos += n;
        }
    };
    let push_i32 = |out: &mut [u8], pos: &mut usize, v: i32| {
        let mut tmp = [0u8; 16];
        let mut i = tmp.len();
        let neg = v < 0;
        let mut u = if neg { (v as i64).unsigned_abs() } else { v as u64 };
        if u == 0 {
            i -= 1;
            tmp[i] = b'0';
        } else {
            while u > 0 {
                i -= 1;
                tmp[i] = b'0' + (u % 10) as u8;
                u /= 10;
            }
        }
        if neg {
            i -= 1;
            tmp[i] = b'-';
        }
        push_slice(out, pos, &tmp[i..]);
    };

    push_slice(out, &mut pos, b"merged[");
    push_i32(out, &mut pos, fd1);
    push_slice(out, &mut pos, b", ");
    push_i32(out, &mut pos, fd2);
    push_slice(out, &mut pos, b"]");
    out[pos] = 0;
    pos
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parsers_and_soc() {
        let (mut a, mut b) = (0u32, 0u32);
        assert!(unsafe { yas_parse_u32_pair(b"1280x2772".as_ptr(), 9, &mut a, &mut b) });
        assert_eq!((a, b), (1280, 2772));
        assert!(unsafe { yas_parse_u32_pair(b"1080,2400".as_ptr(), 9, &mut a, &mut b) });
        assert_eq!((a, b), (1080, 2400));

        let (mut l, mut t, mut r, mut bot) = (0.0, 0.0, 0.0, 0.0);
        assert!(unsafe {
            yas_parse_f32_quad(b"10.5,20,1280,2772".as_ptr(), 17, &mut l, &mut t, &mut r, &mut bot)
        });
        assert_eq!((l, t, r, bot), (10.5, 20.0, 1280.0, 2772.0));

        let soc = unsafe { core::ffi::CStr::from_ptr(yas_classify_soc_id(655)) };
        assert_eq!(soc.to_str().unwrap(), "sun");
        assert!(!yas_is_xr_soc_id(655));
        assert!(yas_is_xr_soc_id(549));

        let mut buf = [0u8; 32];
        let n = unsafe { yas_format_merged_fence(12, -1, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(&buf[..n], b"merged[12, -1]");
    }
}
