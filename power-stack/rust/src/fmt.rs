// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation stack ASCII integer & sysfs payload formatting.

/// Formats a `u32` as decimal ASCII into `buf`, returning bytes written.
#[inline]
pub fn fmt_u32(mut val: u32, buf: &mut [u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    if val == 0 {
        buf[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    while val > 0 {
        tmp[n] = b'0' + (val % 10) as u8;
        val /= 10;
        n += 1;
    }
    let out_len = if n < buf.len() { n } else { buf.len() };
    let mut i = 0;
    while i < out_len {
        buf[i] = tmp[n - 1 - i];
        i += 1;
    }
    out_len
}

/// Formats an `i32` as decimal ASCII into `buf`, returning bytes written.
#[inline]
pub fn fmt_i32(val: i32, buf: &mut [u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    if val < 0 {
        buf[0] = b'-';
        let mag = val.wrapping_neg() as u32;
        1 + fmt_u32(mag, &mut buf[1..])
    } else {
        fmt_u32(val as u32, buf)
    }
}

/// Parses an unsigned decimal integer from ASCII bytes (stopping at non-digit).
#[inline]
pub fn parse_u32(bytes: &[u8]) -> Option<u32> {
    let mut i = 0;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'\n') {
        i += 1;
    }
    let start = i;
    let mut acc: u32 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < b'0' || b > b'9' {
            break;
        }
        acc = acc.saturating_mul(10).saturating_add((b - b'0') as u32);
        i += 1;
    }
    if i == start {
        None
    } else {
        Some(acc)
    }
}

/// Formats an 8-core `msm_performance` string: `"0:f0 1:f1 2:f2 ... 7:f7"`.
/// Only emits cores where `core_mask & (1 << cpu) != 0`.
pub fn fmt_msm_perf_freqs(freqs_khz: &[u32; 8], core_mask: u8, buf: &mut [u8]) -> usize {
    let mut pos = 0usize;
    let mut cpu = 0usize;
    while cpu < 8 {
        if (core_mask & (1u8 << cpu)) != 0 {
            if pos > 0 {
                if pos >= buf.len() {
                    break;
                }
                buf[pos] = b' ';
                pos += 1;
            }
            if pos + 2 >= buf.len() {
                break;
            }
            buf[pos] = b'0' + cpu as u8;
            buf[pos + 1] = b':';
            pos += 2;
            pos += fmt_u32(freqs_khz[cpu], &mut buf[pos..]);
        }
        cpu += 1;
    }
    pos
}
