// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation `#![no_std]` state machine for `ITouchFeature`.
//! Tracks shadow mode values, active GameTurbo package name, whitelist JSON,
//! and abnormal event sanitization.

const CACHE_SLOTS: usize = 64;
const PKG_BUF_CAP: usize = 128;

#[derive(Copy, Clone)]
struct ModeSlot {
    used: bool,
    touch_id: i8,
    mode: u16,
    value: i32,
}

impl ModeSlot {
    const fn empty() -> Self {
        Self {
            used: false,
            touch_id: 0,
            mode: 0,
            value: 0,
        }
    }
}

pub struct TouchFeatureEngine {
    slots: [ModeSlot; CACHE_SLOTS],
    next_evict: usize,
    pkg_buf: [u8; PKG_BUF_CAP],
    pkg_len: usize,
}

impl TouchFeatureEngine {
    pub const fn new() -> Self {
        Self {
            slots: [ModeSlot::empty(); CACHE_SLOTS],
            next_evict: 0,
            pkg_buf: [0; PKG_BUF_CAP],
            pkg_len: 0,
        }
    }

    pub fn reset(&mut self) {
        self.slots = [ModeSlot::empty(); CACHE_SLOTS];
        self.next_evict = 0;
        self.pkg_buf = [0; PKG_BUF_CAP];
        self.pkg_len = 0;
    }

    pub fn record_mode(&mut self, touch_id: i32, mode: i32, value: i32) {
        if !(0..=127).contains(&touch_id) || !(0..=u16::MAX as i32).contains(&mode) {
            return;
        }
        let tid = touch_id as i8;
        let m = mode as u16;

        // Update existing entry if present.
        let mut free_idx: Option<usize> = None;
        let mut i = 0;
        while i < CACHE_SLOTS {
            if self.slots[i].used {
                if self.slots[i].touch_id == tid && self.slots[i].mode == m {
                    self.slots[i].value = value;
                    return;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }

        let idx = match free_idx {
            Some(free) => free,
            None => {
                let ev = self.next_evict;
                self.next_evict = (self.next_evict + 1) % CACHE_SLOTS;
                ev
            }
        };
        self.slots[idx] = ModeSlot {
            used: true,
            touch_id: tid,
            mode: m,
            value,
        };
    }

    pub fn lookup_mode(&self, touch_id: i32, mode: i32) -> Option<i32> {
        if !(0..=127).contains(&touch_id) || !(0..=u16::MAX as i32).contains(&mode) {
            return None;
        }
        let tid = touch_id as i8;
        let m = mode as u16;
        let mut i = 0;
        while i < CACHE_SLOTS {
            if self.slots[i].used && self.slots[i].touch_id == tid && self.slots[i].mode == m {
                return Some(self.slots[i].value);
            }
            i += 1;
        }
        None
    }

    pub fn set_package(&mut self, _touch_id: i32, _mode: i32, pkg: &[u8], out: &mut [u8]) -> usize {
        self.pkg_len = 0;
        for &b in pkg {
            if self.pkg_len >= PKG_BUF_CAP {
                break;
            }
            // Accept standard Android package name chars plus `:`, `-`, `/`.
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/') {
                self.pkg_buf[self.pkg_len] = b;
                self.pkg_len += 1;
            }
        }
        copy_bytes(&self.pkg_buf[..self.pkg_len], out)
    }

    pub fn get_package(&self, out: &mut [u8]) -> usize {
        copy_bytes(&self.pkg_buf[..self.pkg_len], out)
    }
}

/// Format a minimal valid JSON whitelist object: `{"modes":[...]}`
/// Zero-alloc, safe against small output buffers.
pub fn format_whitelist(modes: &[i32], out: &mut [u8]) -> usize {
    let mut pos = 0;
    pos += write_slice(out, pos, b"{\"modes\":[");
    let mut i = 0;
    while i < modes.len() {
        if i > 0 {
            pos += write_slice(out, pos, b",");
        }
        pos += write_i32(out, pos, modes[i]);
        i += 1;
    }
    pos += write_slice(out, pos, b"]}");
    pos
}

/// Trim leading/trailing ASCII whitespace and control bytes from sysfs event reads.
pub fn sanitize_event(raw: &[u8], out: &mut [u8]) -> usize {
    let mut start = 0;
    let mut end = raw.len();
    while start < end && (raw[start] <= b' ' || raw[start] == 0) {
        start += 1;
    }
    while end > start && (raw[end - 1] <= b' ' || raw[end - 1] == 0) {
        end -= 1;
    }
    copy_bytes(&raw[start..end], out)
}

fn copy_bytes(src: &[u8], dst: &mut [u8]) -> usize {
    let n = src.len().min(dst.len());
    let mut i = 0;
    while i < n {
        dst[i] = src[i];
        i += 1;
    }
    n
}

fn write_slice(dst: &mut [u8], pos: usize, src: &[u8]) -> usize {
    if pos >= dst.len() {
        return 0;
    }
    let avail = dst.len() - pos;
    let n = src.len().min(avail);
    let mut i = 0;
    while i < n {
        dst[pos + i] = src[i];
        i += 1;
    }
    n
}

fn write_i32(dst: &mut [u8], pos: usize, val: i32) -> usize {
    let mut tmp = [0u8; 12];
    let mut len = 0usize;
    let neg = val < 0;
    let mut mag: u32 = if neg {
        val.wrapping_neg() as u32
    } else {
        val as u32
    };

    if mag == 0 {
        tmp[0] = b'0';
        len = 1;
    } else {
        while mag > 0 {
            tmp[len] = b'0' + (mag % 10) as u8;
            mag /= 10;
            len += 1;
        }
        if neg {
            tmp[len] = b'-';
            len += 1;
        }
        // Reverse in place.
        let mut l = 0;
        let mut r = len - 1;
        while l < r {
            let t = tmp[l];
            tmp[l] = tmp[r];
            tmp[r] = t;
            l += 1;
            r -= 1;
        }
    }
    write_slice(dst, pos, &tmp[..len])
}
