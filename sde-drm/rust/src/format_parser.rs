// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation DRM format string parser (replaces `std::regex`
//! in `sde_drm::ParseFormats`) and exception-free numeric token parsers.

const DRM_FORMAT_MOD_VENDOR_QCOM: u64 = 0x05;

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct YasDrmFormat {
    pub fourcc: u32,
    pub modifier: u64,
}

#[inline(always)]
fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[inline(always)]
fn is_digit(b: u8) -> bool {
    b.is_ascii_digit()
}

#[inline(always)]
fn is_trim_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline(always)]
fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if is_trim_ws(first) {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if is_trim_ws(last) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[inline(always)]
fn fourcc_code(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

#[inline(always)]
fn parse_hex_digits(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for &b in bytes {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0,
        } as u64;
        val = (val << 4) | d;
    }
    val
}

/// Parses DRM format capability strings matching `[[:alnum:]]{4}(/[[:digit:]]/[[:xdigit:]]{1,3})?`
/// with exact parity to CAF `sde_drm::ParseFormats`.
pub fn parse_formats(line: &[u8], out: &mut [YasDrmFormat]) -> usize {
    let n = line.len();
    let mut i = 0usize;
    let mut count = 0usize;

    while i + 4 <= n && count < out.len() {
        if is_alnum(line[i]) && is_alnum(line[i + 1]) && is_alnum(line[i + 2]) && is_alnum(line[i + 3]) {
            let fourcc = fourcc_code(line[i], line[i + 1], line[i + 2], line[i + 3]);
            let mut modifier = 0u64;
            let mut next = i + 4;

            if next + 4 <= n
                && line[next] == b'/'
                && is_digit(line[next + 1])
                && line[next + 2] == b'/'
                && line[next + 3].is_ascii_hexdigit()
            {
                let vendor = (line[next + 1] - b'0') as u64;
                let mod_start = next + 3;
                let mut mod_end = mod_start + 1;
                while mod_end < n && mod_end < mod_start + 3 && line[mod_end].is_ascii_hexdigit() {
                    mod_end += 1;
                }
                let fmt_mod = parse_hex_digits(&line[mod_start..mod_end]);
                if vendor == DRM_FORMAT_MOD_VENDOR_QCOM {
                    modifier = (DRM_FORMAT_MOD_VENDOR_QCOM << 56) | (fmt_mod & 0x00FF_FFFF_FFFF_FFFF);
                }
                next = mod_end;
            }

            out[count] = YasDrmFormat { fourcc, modifier };
            count += 1;
            i = next;
        } else {
            i += 1;
        }
    }

    count
}

pub fn parse_i32(input: &[u8]) -> Option<i32> {
    let s = trim_ascii(input);
    if s.is_empty() {
        return None;
    }
    let (neg, digits) = match s[0] {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() {
        return None;
    }
    let limit: u32 = if neg { (i32::MAX as u32) + 1 } else { i32::MAX as u32 };
    let mut acc: u32 = 0;
    for &b in digits {
        if !is_digit(b) {
            return None;
        }
        let d = (b - b'0') as u32;
        acc = acc.checked_mul(10)?.checked_add(d)?;
        if acc > limit {
            return None;
        }
    }
    if neg {
        if acc == (i32::MAX as u32) + 1 {
            Some(i32::MIN)
        } else {
            Some(-(acc as i32))
        }
    } else {
        Some(acc as i32)
    }
}

pub fn parse_u64(input: &[u8]) -> Option<u64> {
    let s = trim_ascii(input);
    if s.is_empty() {
        return None;
    }
    let digits = match s[0] {
        b'-' => return None,
        b'+' => &s[1..],
        _ => s,
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in digits {
        if !is_digit(b) {
            return None;
        }
        let d = (b - b'0') as u64;
        acc = acc.checked_mul(10)?.checked_add(d)?;
    }
    Some(acc)
}

pub fn parse_f32(input: &[u8]) -> Option<f32> {
    let s = trim_ascii(input);
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if s[0] == b'-' {
        (true, &s[1..])
    } else {
        (false, s)
    };
    if rest.is_empty() || !is_digit(rest[0]) {
        return None;
    }

    let mut i = 0usize;
    let mut val = 0.0f64;
    while i < rest.len() && is_digit(rest[i]) {
        val = val * 10.0 + ((rest[i] - b'0') as f64);
        i += 1;
    }

    if i < rest.len() {
        if rest[i] != b'.' {
            return None;
        }
        i += 1;
        if i >= rest.len() || !is_digit(rest[i]) {
            return None;
        }
        let mut frac = 0.0f64;
        let mut scale = 0.1f64;
        while i < rest.len() {
            if !is_digit(rest[i]) {
                return None;
            }
            frac += ((rest[i] - b'0') as f64) * scale;
            scale *= 0.1;
            i += 1;
        }
        val += frac;
    }

    if neg {
        val = -val;
    }
    let out = val as f32;
    if !out.is_finite() {
        return None;
    }
    Some(out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_parse_formats(
    line: *const u8,
    len: usize,
    out: *mut YasDrmFormat,
    cap: usize,
) -> usize {
    if line.is_null() || out.is_null() || len == 0 || cap == 0 {
        return 0;
    }
    let slice = core::slice::from_raw_parts(line, len);
    let out_slice = core::slice::from_raw_parts_mut(out, cap);
    parse_formats(slice, out_slice)
}

#[no_mangle]
pub unsafe extern "C" fn yas_parse_i32(s: *const u8, len: usize, out: *mut i32) -> bool {
    if s.is_null() || out.is_null() || len == 0 {
        return false;
    }
    let slice = core::slice::from_raw_parts(s, len);
    match parse_i32(slice) {
        Some(v) => {
            *out = v;
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_parse_u64(s: *const u8, len: usize, out: *mut u64) -> bool {
    if s.is_null() || out.is_null() || len == 0 {
        return false;
    }
    let slice = core::slice::from_raw_parts(s, len);
    match parse_u64(slice) {
        Some(v) => {
            *out = v;
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_parse_f32(s: *const u8, len: usize, out: *mut f32) -> bool {
    if s.is_null() || out.is_null() || len == 0 {
        return false;
    }
    let slice = core::slice::from_raw_parts(s, len);
    match parse_f32(slice) {
        Some(v) => {
            *out = v;
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_plain_and_ubwc_formats() {
        let s = b"AR24 AB24/5/1 NV12/5/10 P010/5/20";
        let mut out = [YasDrmFormat { fourcc: 0, modifier: 0 }; 8];
        let n = parse_formats(s, &mut out);
        assert_eq!(n, 4);
        assert_eq!(out[0], YasDrmFormat { fourcc: fourcc_code(b'A', b'R', b'2', b'4'), modifier: 0 });
        assert_eq!(
            out[1],
            YasDrmFormat {
                fourcc: fourcc_code(b'A', b'B', b'2', b'4'),
                modifier: (5u64 << 56) | 0x1,
            }
        );
        // CAF parses modifier via std::stoi(..., 0, 16) -> "10" == 0x10, "20" == 0x20
        assert_eq!(
            out[2],
            YasDrmFormat {
                fourcc: fourcc_code(b'N', b'V', b'1', b'2'),
                modifier: (5u64 << 56) | 0x10,
            }
        );
        assert_eq!(
            out[3],
            YasDrmFormat {
                fourcc: fourcc_code(b'P', b'0', b'1', b'0'),
                modifier: (5u64 << 56) | 0x20,
            }
        );
    }

    #[test]
    fn parse_numbers_valid_and_invalid() {
        assert_eq!(parse_i32(b" 120 "), Some(120));
        assert_eq!(parse_i32(b"120abc"), None);
        assert_eq!(parse_i32(b""), None);
        assert_eq!(parse_i32(b"   "), None);
        assert_eq!(parse_i32(b"-1"), Some(-1));
        assert_eq!(parse_i32(b"2147483648"), None);
        assert_eq!(parse_i32(b"-2147483648"), Some(i32::MIN));

        assert_eq!(parse_u64(b"18446744073709551616"), None);
        assert_eq!(parse_u64(b"18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_u64(b"-1"), None);
        assert_eq!(parse_u64(b""), None);
        assert_eq!(parse_u64(b"   "), None);

        assert_eq!(parse_f32(b"1.5"), Some(1.5f32));
        assert_eq!(parse_f32(b"1.5x"), None);
        assert_eq!(parse_f32(b"-0.25"), Some(-0.25f32));
        assert_eq!(parse_f32(b""), None);
        assert_eq!(parse_f32(b"   "), None);
    }

    #[test]
    fn parse_numbers_ffi() {
        let mut vi = 99i32;
        let mut vu = 99u64;
        let mut vf = 99.0f32;
        unsafe {
            assert!(yas_parse_i32(b" 120 ".as_ptr(), 5, &mut vi));
            assert_eq!(vi, 120);
            assert!(!yas_parse_i32(b"120abc".as_ptr(), 6, &mut vi));
            assert_eq!(vi, 120);

            assert!(!yas_parse_u64(b"-1".as_ptr(), 2, &mut vu));
            assert_eq!(vu, 99);
            assert!(yas_parse_u64(b"12345".as_ptr(), 5, &mut vu));
            assert_eq!(vu, 12345);

            assert!(yas_parse_f32(b"-0.25".as_ptr(), 5, &mut vf));
            assert_eq!(vf, -0.25f32);
            assert!(!yas_parse_f32(b"1.5x".as_ptr(), 4, &mut vf));
            assert_eq!(vf, -0.25f32);
        }
    }
}
