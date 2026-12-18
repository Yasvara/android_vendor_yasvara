// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation `#![no_std]` state machine for `ITouchFeature`.
//! Tracks shadow mode values, active GameTurbo package name, whitelist JSON,
//! and abnormal event sanitization.

const CACHE_SLOTS: usize = 64;
const STR_SLOTS: usize = 8;
const STR_BUF_CAP: usize = 1024;

const DEFAULT_WHITELIST_MODES: &[i32] = &[
    crate::uapi::MODE_GAME,
    crate::uapi::MODE_PANEL_ORIENTATION,
    crate::uapi::MODE_GAMETURBO_BASE,
    crate::uapi::MODE_GAMETURBO_PACKAGE,
    crate::uapi::MODE_GAMETURBO_GAME_START,
    crate::uapi::MODE_YASVARA_INTERP_HZ,
    crate::uapi::MODE_YASVARA_PRED_DAMPING,
    crate::uapi::MODE_YASVARA_PROFILE,
];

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

#[derive(Copy, Clone)]
struct StringSlot {
    used: bool,
    touch_id: i8,
    mode: u16,
    len: usize,
    buf: [u8; STR_BUF_CAP],
}

impl StringSlot {
    const fn empty() -> Self {
        Self {
            used: false,
            touch_id: 0,
            mode: 0,
            len: 0,
            buf: [0; STR_BUF_CAP],
        }
    }
}

pub struct TouchFeatureEngine {
    slots: [ModeSlot; CACHE_SLOTS],
    next_evict: usize,
    str_slots: [StringSlot; STR_SLOTS],
    next_str_evict: usize,
}

impl TouchFeatureEngine {
    pub const fn new() -> Self {
        Self {
            slots: [ModeSlot::empty(); CACHE_SLOTS],
            next_evict: 0,
            str_slots: [StringSlot::empty(); STR_SLOTS],
            next_str_evict: 0,
        }
    }

    pub fn reset(&mut self) {
        self.slots = [ModeSlot::empty(); CACHE_SLOTS];
        self.next_evict = 0;
        self.str_slots = [StringSlot::empty(); STR_SLOTS];
        self.next_str_evict = 0;
    }

    pub fn invalidate_mode(&mut self, touch_id: i32, mode: i32) {
        if !(0..=127).contains(&touch_id) || !(0..=u16::MAX as i32).contains(&mode) {
            return;
        }
        let tid = touch_id as i8;
        let m = mode as u16;

        let mut i = 0;
        while i < CACHE_SLOTS {
            if self.slots[i].used && self.slots[i].touch_id == tid && self.slots[i].mode == m {
                self.slots[i] = ModeSlot::empty();
            }
            i += 1;
        }

        let mut j = 0;
        while j < STR_SLOTS {
            if self.str_slots[j].used
                && self.str_slots[j].touch_id == tid
                && self.str_slots[j].mode == m
            {
                self.str_slots[j].used = false;
                self.str_slots[j].len = 0;
            }
            j += 1;
        }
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

    pub fn set_package(&mut self, touch_id: i32, mode: i32, payload: &[u8], out: &mut [u8]) -> usize {
        if !(0..=127).contains(&touch_id) || !(0..=u16::MAX as i32).contains(&mode) {
            return 0;
        }
        let tid = touch_id as i8;
        let m = mode as u16;

        let mut target_idx: Option<usize> = None;
        let mut free_idx: Option<usize> = None;
        let mut i = 0;
        while i < STR_SLOTS {
            if self.str_slots[i].used {
                if self.str_slots[i].touch_id == tid && self.str_slots[i].mode == m {
                    target_idx = Some(i);
                    break;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }

        let idx = match target_idx.or(free_idx) {
            Some(slot) => slot,
            None => {
                let ev = self.next_str_evict;
                self.next_str_evict = (self.next_str_evict + 1) % STR_SLOTS;
                ev
            }
        };

        let slot = &mut self.str_slots[idx];
        slot.used = true;
        slot.touch_id = tid;
        slot.mode = m;
        slot.len = 0;

        let sanitize_as_package = mode == crate::uapi::MODE_GAMETURBO_PACKAGE;
        for &b in payload {
            if slot.len >= STR_BUF_CAP {
                break;
            }
            if sanitize_as_package {
                // Accept standard Android package name chars plus `:`, `-`, `/`.
                if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/') {
                    slot.buf[slot.len] = b;
                    slot.len += 1;
                }
            } else if b != 0 {
                // Preserve non-package structured payloads (e.g. mode 1097 APP_AREA_INFO)
                // verbatim, stripping only embedded NUL bytes for C-string safety.
                slot.buf[slot.len] = b;
                slot.len += 1;
            }
        }
        copy_bytes(&slot.buf[..slot.len], out)
    }

    pub fn get_mode_string(&self, touch_id: i32, mode: i32, out: &mut [u8]) -> usize {
        if !(0..=127).contains(&touch_id) || !(0..=u16::MAX as i32).contains(&mode) {
            return 0;
        }
        let tid = touch_id as i8;
        let m = mode as u16;
        let mut i = 0;
        while i < STR_SLOTS {
            if self.str_slots[i].used
                && self.str_slots[i].touch_id == tid
                && self.str_slots[i].mode == m
            {
                return copy_bytes(&self.str_slots[i].buf[..self.str_slots[i].len], out);
            }
            i += 1;
        }
        0
    }

    pub fn get_package(&self, out: &mut [u8]) -> usize {
        self.get_mode_string(0, crate::uapi::MODE_GAMETURBO_PACKAGE, out)
    }
}

/// Format a minimal valid JSON whitelist object: `{"modes":[...]}`
/// Zero-alloc, safe against small output buffers. Filters invalid modes,
/// deduplicates entries, and emits default supported modes when `modes` is empty.
pub fn format_whitelist(modes: &[i32], out: &mut [u8]) -> usize {
    let source = if modes.is_empty() {
        DEFAULT_WHITELIST_MODES
    } else {
        modes
    };
    let mut pos = 0;
    pos += write_slice(out, pos, b"{\"modes\":[");
    let mut emitted = 0usize;
    let mut i = 0;
    while i < source.len() {
        let m = source[i];
        if (0..=u16::MAX as i32).contains(&m) {
            let mut dup = false;
            let mut j = 0;
            while j < i {
                if source[j] == m {
                    dup = true;
                    break;
                }
                j += 1;
            }
            if !dup {
                if emitted > 0 {
                    pos += write_slice(out, pos, b",");
                }
                pos += write_i32(out, pos, m);
                emitted += 1;
            }
        }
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
            tmp.swap(l, r);
            l += 1;
            r -= 1;
        }
    }
    write_slice(dst, pos, &tmp[..len])
}
