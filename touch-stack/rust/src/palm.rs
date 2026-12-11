// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation `#![no_std]` parser and on-change filter for
//! `/sys/class/touch/touch_dev/palm_sensor` (`xiaomi.sensor.large_area_detect`).

pub struct PalmSensorEngine {
    has_emitted: bool,
    last_value: i32,
}

impl PalmSensorEngine {
    pub const fn new() -> Self {
        Self {
            has_emitted: false,
            last_value: -1,
        }
    }

    pub fn reset(&mut self) {
        self.has_emitted = false;
        self.last_value = -1;
    }

    /// Parse ASCII integer from sysfs buffer and return `Some(val as f32)`
    /// only when the value changed (or is the first sample after enable).
    pub fn parse_and_filter(&mut self, buf: &[u8]) -> Option<f32> {
        let parsed = parse_ascii_i32(buf)?;
        if !self.has_emitted || parsed != self.last_value {
            self.has_emitted = true;
            self.last_value = parsed;
            Some(parsed as f32)
        } else {
            None
        }
    }
}

fn parse_ascii_i32(buf: &[u8]) -> Option<i32> {
    let mut i = 0;
    while i < buf.len() && (buf[i] == b' ' || buf[i] == b'\t' || buf[i] == b'\r' || buf[i] == b'\n')
    {
        i += 1;
    }
    if i >= buf.len() {
        return None;
    }

    let neg = if buf[i] == b'-' {
        i += 1;
        true
    } else if buf[i] == b'+' {
        i += 1;
        false
    } else {
        false
    };

    let mut acc: i32 = 0;
    let mut saw_digit = false;
    while i < buf.len() && buf[i].is_ascii_digit() {
        saw_digit = true;
        acc = acc.saturating_mul(10).saturating_add((buf[i] - b'0') as i32);
        i += 1;
    }

    if !saw_digit {
        return None;
    }
    Some(if neg { acc.saturating_neg() } else { acc })
}
