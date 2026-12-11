// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#![cfg_attr(feature = "standalone", no_std)]

pub const YAS_XS_KIND_TAP: u8 = 0;
pub const YAS_XS_KIND_UDFPS: u8 = 1;

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct YasXsParsedEvent {
    pub triggered: u8,
    pub reserved: [u8; 3],
    pub x: f32,
    pub y: f32,
}

impl YasXsParsedEvent {
    #[inline]
    const fn none() -> Self {
        Self {
            triggered: 0,
            reserved: [0; 3],
            x: 0.0,
            y: 0.0,
        }
    }
}

#[inline]
fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// Parses a signed base-10 integer matching `sscanf("%d")`.
/// Returns `(value, next_index)` on success, or `None` if no digits are found.
#[inline]
fn parse_i32(bytes: &[u8], start: usize) -> Option<(i32, usize)> {
    let mut i = start;
    while i < bytes.len() && is_ascii_ws(bytes[i]) {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let mut neg = false;
    match bytes[i] {
        b'-' => {
            neg = true;
            i += 1;
        }
        b'+' => {
            i += 1;
        }
        _ => {}
    }
    let digit_start = i;
    let mut acc: i64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        acc = acc.saturating_mul(10).saturating_add((bytes[i] - b'0') as i64);
        i += 1;
    }
    if i == digit_start {
        return None;
    }
    let val = if neg { -acc } else { acc };
    let clamped = val.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    Some((clamped, i))
}

#[inline]
fn parse_tap_slice(bytes: &[u8]) -> YasXsParsedEvent {
    if !bytes.is_empty() && bytes[0] != b'0' && bytes[0] != 0 {
        YasXsParsedEvent {
            triggered: 1,
            reserved: [0; 3],
            x: 0.0,
            y: 0.0,
        }
    } else {
        YasXsParsedEvent::none()
    }
}

/// Matches stock `UdfpsSensor::readFd`:
/// `sscanf(buf, "%d,%d,%d", &x, &y, &pressed)`:
/// - 1 field parsed  => x=0, y=0, triggered = (v0 > 0)
/// - 3 fields parsed => x=v0, y=v1, triggered = (v2 > 0)
/// - otherwise       => triggered = 0
#[inline]
fn parse_udfps_slice(bytes: &[u8]) -> YasXsParsedEvent {
    let (v0, pos0) = match parse_i32(bytes, 0) {
        Some(v) => v,
        None => return YasXsParsedEvent::none(),
    };

    if pos0 >= bytes.len() || bytes[pos0] != b',' {
        return YasXsParsedEvent {
            triggered: if v0 > 0 { 1 } else { 0 },
            reserved: [0; 3],
            x: 0.0,
            y: 0.0,
        };
    }

    let (v1, pos1) = match parse_i32(bytes, pos0 + 1) {
        Some(v) => v,
        None => {
            // sscanf("%d,%d,%d") returned 1 when ',' is not followed by a number
            return YasXsParsedEvent {
                triggered: if v0 > 0 { 1 } else { 0 },
                reserved: [0; 3],
                x: 0.0,
                y: 0.0,
            };
        }
    };

    if pos1 >= bytes.len() || bytes[pos1] != b',' {
        // Only 2 fields parsed (< 3) => error / not triggered
        return YasXsParsedEvent::none();
    }

    let (v2, _) = match parse_i32(bytes, pos1 + 1) {
        Some(v) => v,
        None => return YasXsParsedEvent::none(),
    };

    YasXsParsedEvent {
        triggered: if v2 > 0 { 1 } else { 0 },
        reserved: [0; 3],
        x: v0 as f32,
        y: v1 as f32,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_xs_parse_tap(buf: *const u8, len: usize) -> YasXsParsedEvent {
    if buf.is_null() || len == 0 {
        return YasXsParsedEvent::none();
    }
    let slice = core::slice::from_raw_parts(buf, len);
    parse_tap_slice(slice)
}

#[no_mangle]
pub unsafe extern "C" fn yas_xs_parse_udfps(buf: *const u8, len: usize) -> YasXsParsedEvent {
    if buf.is_null() || len == 0 {
        return YasXsParsedEvent::none();
    }
    let slice = core::slice::from_raw_parts(buf, len);
    parse_udfps_slice(slice)
}

/// Exact match to stock `SysfsPollingOneShotSensor::writeEnable` vs `UdfpsSensor::writeEnable`:
/// - Tap sensors write both `'1'` and `'0'`.
/// - UDFPS sensor ONLY writes `'1'` on enable and leaves sysfs untouched on disable.
#[no_mangle]
pub extern "C" fn yas_xs_should_write_enable(kind: u8, enable: u8) -> u8 {
    if kind == YAS_XS_KIND_UDFPS {
        if enable != 0 {
            1
        } else {
            0
        }
    } else {
        1
    }
}

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tap_parser_matches_stock_read_fd() {
        assert_eq!(parse_tap_slice(b"0\n").triggered, 0);
        assert_eq!(parse_tap_slice(b"").triggered, 0);
        assert_eq!(parse_tap_slice(b"\0").triggered, 0);
        let ev = parse_tap_slice(b"1\n");
        assert_eq!(ev.triggered, 1);
        assert_eq!(ev.x, 0.0);
        assert_eq!(ev.y, 0.0);
    }

    #[test]
    fn udfps_parser_matches_stock_sscanf() {
        // Single-value format
        let ev0 = parse_udfps_slice(b"0\n");
        assert_eq!(ev0.triggered, 0);
        let ev1 = parse_udfps_slice(b"1\n");
        assert_eq!(ev1.triggered, 1);
        assert_eq!(ev1.x, 0.0);
        assert_eq!(ev1.y, 0.0);

        // 3-field coordinate format
        let pressed = parse_udfps_slice(b"540,2100,1\n");
        assert_eq!(pressed.triggered, 1);
        assert_eq!(pressed.x, 540.0);
        assert_eq!(pressed.y, 2100.0);

        let released = parse_udfps_slice(b"540,2100,0\n");
        assert_eq!(released.triggered, 0);
        assert_eq!(released.x, 540.0);
        assert_eq!(released.y, 2100.0);

        // Incomplete 2-field format must fail (stock iVar1 < 3)
        assert_eq!(parse_udfps_slice(b"540,2100\n").triggered, 0);
        assert_eq!(parse_udfps_slice(b"abc").triggered, 0);
    }

    #[test]
    fn write_enable_policy_matches_stock() {
        assert_eq!(yas_xs_should_write_enable(YAS_XS_KIND_TAP, 1), 1);
        assert_eq!(yas_xs_should_write_enable(YAS_XS_KIND_TAP, 0), 1);
        assert_eq!(yas_xs_should_write_enable(YAS_XS_KIND_UDFPS, 1), 1);
        assert_eq!(yas_xs_should_write_enable(YAS_XS_KIND_UDFPS, 0), 0);
    }
}
