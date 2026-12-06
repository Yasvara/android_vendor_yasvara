// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation DRM format string parser (replaces `std::regex`
//! in `sde_drm::ParseFormats`) and Xiaomi `mi_mode_info` line parser.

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
fn fourcc_code(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

#[inline(always)]
fn parse_hex_digits(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for &b in bytes {
        let d = (b - b'0') as u64;
        val = (val << 4) | d;
    }
    val
}

/// Parses DRM format capability strings matching `[[:alnum:]]{4}(/[[:digit:]]/[[:digit:]]{1,3})?`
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
                && is_digit(line[next + 3])
            {
                let vendor = (line[next + 1] - b'0') as u64;
                let mod_start = next + 3;
                let mut mod_end = mod_start + 1;
                while mod_end < n && mod_end < mod_start + 3 && is_digit(line[mod_end]) {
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
}
