// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Wait-free, zero-alloc HWC function timer ring buffer + FPS threshold LUT + MiEvent name map.
//! Replaces Xiaomi's mutex-locked `std::vector<HwcFunctionMessage>` (which allocated
//! 4x `std::string`s and did O(N) `erase(begin())` per HWC call).

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};

const RING_CAP: usize = 64;
const RING_MASK: usize = RING_CAP - 1;
const NAME_WORDS: usize = 6;
const NAME_MAX: usize = NAME_WORDS * 8; // 48 bytes
const MAX_DISPLAYS: usize = 8;
const INVALID_TOKEN: u32 = u32::MAX;
const TAG_MASK: u32 = 0x7FFF_FFFF;

static ENABLED: AtomicBool = AtomicBool::new(false);
static POWER_MODE: AtomicI32 = AtomicI32::new(2);
static RING_HEAD: AtomicU64 = AtomicU64::new(0);

struct FpsSlot {
    fps: AtomicU32,
    threshold_ns: AtomicU64,
}

impl FpsSlot {
    const fn new() -> Self {
        Self {
            fps: AtomicU32::new(60),
            threshold_ns: AtomicU64::new(20_000_000),
        }
    }
}

static FPS_TABLE: [FpsSlot; MAX_DISPLAYS] = [
    FpsSlot::new(),
    FpsSlot::new(),
    FpsSlot::new(),
    FpsSlot::new(),
    FpsSlot::new(),
    FpsSlot::new(),
    FpsSlot::new(),
    FpsSlot::new(),
];

struct RingSlot {
    tag: AtomicU32,
    display_id: AtomicI32,
    fps: AtomicU32,
    name_len: AtomicU32,
    duration_ns: AtomicI64,
    name_words: [AtomicU64; NAME_WORDS],
}

impl RingSlot {
    const fn empty() -> Self {
        Self {
            tag: AtomicU32::new(INVALID_TOKEN),
            display_id: AtomicI32::new(0),
            fps: AtomicU32::new(60),
            name_len: AtomicU32::new(0),
            duration_ns: AtomicI64::new(-1),
            name_words: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
        }
    }
}

static SLOTS: [RingSlot; RING_CAP] = [const { RingSlot::empty() }; RING_CAP];

#[inline]
fn pack_name_words(src: &[u8]) -> ([u64; NAME_WORDS], usize) {
    let mut buf = [0u8; NAME_MAX];
    let n = src.len().min(NAME_MAX);
    buf[..n].copy_from_slice(&src[..n]);
    let mut words = [0u64; NAME_WORDS];
    let n_words = (n + 7) >> 3;
    let mut i = 0;
    while i < n_words {
        let base = i * 8;
        words[i] = u64::from_ne_bytes([
            buf[base],
            buf[base + 1],
            buf[base + 2],
            buf[base + 3],
            buf[base + 4],
            buf[base + 5],
            buf[base + 6],
            buf[base + 7],
        ]);
        i += 1;
    }
    (words, n_words)
}

#[inline]
fn unpack_name_words(slot: &RingSlot, len: usize) -> [u8; NAME_MAX] {
    let mut buf = [0u8; NAME_MAX];
    let n_words = (len.min(NAME_MAX) + 7) >> 3;
    let mut i = 0;
    while i < n_words {
        let bytes = slot.name_words[i].load(Ordering::Relaxed).to_ne_bytes();
        let base = i * 8;
        buf[base..base + 8].copy_from_slice(&bytes);
        i += 1;
    }
    buf
}

#[no_mangle]
pub extern "C" fn yas_hwc_timer_set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Release);
}

#[no_mangle]
pub extern "C" fn yas_hwc_timer_is_enabled() -> bool {
    ENABLED.load(Ordering::Acquire)
}

#[no_mangle]
pub extern "C" fn yas_hwc_timer_set_power_mode(mode: i32) {
    POWER_MODE.store(mode, Ordering::Release);
}

#[no_mangle]
pub extern "C" fn yas_hwc_timer_get_power_mode() -> i32 {
    POWER_MODE.load(Ordering::Acquire)
}

#[no_mangle]
pub extern "C" fn yas_hwc_timer_set_fps(display_id: i32, fps: i32) {
    let idx = display_id as usize;
    if idx >= MAX_DISPLAYS {
        return;
    }
    let (eff_fps, thresh_ns) = if fps < 1 {
        (60u32, 0x16409d5u64) // matches Xiaomi prebuilt default (~23.33ms)
    } else {
        let num: u64 = if (fps as u32) < 61 {
            1_400_000_000
        } else {
            1_600_000_000
        };
        (fps as u32, num / (fps as u64))
    };
    FPS_TABLE[idx].fps.store(eff_fps, Ordering::Relaxed);
    FPS_TABLE[idx]
        .threshold_ns
        .store(thresh_ns, Ordering::Release);
}

#[no_mangle]
pub unsafe extern "C" fn yas_hwc_timer_get_fps_info(
    display_id: i32,
    out_fps: *mut u32,
    out_threshold_ns: *mut u64,
) {
    let idx = display_id as usize;
    let (fps, thresh) = if idx < MAX_DISPLAYS {
        (
            FPS_TABLE[idx].fps.load(Ordering::Relaxed),
            FPS_TABLE[idx].threshold_ns.load(Ordering::Acquire),
        )
    } else {
        (60u32, 20_000_000u64)
    };
    if !out_fps.is_null() {
        *out_fps = fps;
    }
    if !out_threshold_ns.is_null() {
        *out_threshold_ns = thresh;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_hwc_timer_record_enter(
    display_id: i32,
    fps: u32,
    name_ptr: *const u8,
    name_len: usize,
    _start_ns: i64,
    _threshold_ns: u64,
) -> u32 {
    if !ENABLED.load(Ordering::Relaxed) {
        return INVALID_TOKEN;
    }
    let ticket = RING_HEAD.fetch_add(1, Ordering::Relaxed);
    let idx = (ticket as usize) & RING_MASK;
    let tag = (ticket as u32) & TAG_MASK;
    let slot = &SLOTS[idx];

    // Invalidate slot tag while updating fields (readers skip INVALID_TOKEN or mismatched tag).
    slot.tag.store(INVALID_TOKEN, Ordering::Relaxed);
    slot.display_id.store(display_id, Ordering::Relaxed);
    slot.fps.store(fps, Ordering::Relaxed);
    slot.duration_ns.store(-1, Ordering::Relaxed);

    if !name_ptr.is_null() && name_len > 0 {
        let copy_len = name_len.min(NAME_MAX);
        let src = core::slice::from_raw_parts(name_ptr, copy_len);
        let (words, n_words) = pack_name_words(src);
        let mut i = 0;
        while i < n_words {
            slot.name_words[i].store(words[i], Ordering::Relaxed);
            i += 1;
        }
        slot.name_len.store(copy_len as u32, Ordering::Relaxed);
    } else {
        slot.name_len.store(0, Ordering::Relaxed);
    }

    slot.tag.store(tag, Ordering::Release);
    tag
}

#[no_mangle]
pub extern "C" fn yas_hwc_timer_record_exit_slot(token: u32, duration_ns: i64) {
    if token == INVALID_TOKEN {
        return;
    }
    let idx = (token as usize) & RING_MASK;
    let slot = &SLOTS[idx];
    if slot.tag.load(Ordering::Acquire) == token {
        slot.duration_ns.store(duration_ns, Ordering::Relaxed);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_hwc_timer_record_exit(
    display_id: i32,
    name_ptr: *const u8,
    name_len: usize,
    duration_ns: i64,
) {
    if !ENABLED.load(Ordering::Relaxed) || name_ptr.is_null() {
        return;
    }
    let target_len = name_len.min(NAME_MAX);
    let target = core::slice::from_raw_parts(name_ptr, target_len);

    let head = RING_HEAD.load(Ordering::Acquire);
    let count = (head as usize).min(RING_CAP);
    for back in 1..=count {
        let ticket = head.wrapping_sub(back as u64);
        let expected_tag = (ticket as u32) & TAG_MASK;
        let slot = &SLOTS[(ticket as usize) & RING_MASK];
        if slot.tag.load(Ordering::Acquire) != expected_tag {
            continue;
        }
        if slot.display_id.load(Ordering::Relaxed) != display_id {
            continue;
        }
        let len = slot.name_len.load(Ordering::Relaxed) as usize;
        if len != target_len {
            continue;
        }
        let name_buf = unpack_name_words(slot, len);
        if &name_buf[..len] == target && slot.tag.load(Ordering::Acquire) == expected_tag {
            slot.duration_ns.store(duration_ns, Ordering::Relaxed);
            break;
        }
    }
}

fn push_bytes(out: &mut [u8], pos: &mut usize, s: &[u8]) {
    let avail = out.len().saturating_sub(*pos + 1);
    let n = s.len().min(avail);
    if n > 0 {
        out[*pos..*pos + n].copy_from_slice(&s[..n]);
        *pos += n;
    }
}

fn push_i64(out: &mut [u8], pos: &mut usize, v: i64) {
    let mut tmp = [0u8; 24];
    let mut i = tmp.len();
    let neg = v < 0;
    let mut u = if neg { v.wrapping_neg() as u64 } else { v as u64 };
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
    push_bytes(out, pos, &tmp[i..]);
}

#[no_mangle]
pub unsafe extern "C" fn yas_hwc_timer_drain_formatted(out_buf: *mut u8, cap: usize) -> usize {
    if out_buf.is_null() || cap == 0 {
        return 0;
    }
    let out = core::slice::from_raw_parts_mut(out_buf, cap);
    let mut pos = 0usize;

    let head = RING_HEAD.load(Ordering::Acquire);
    let count = (head as usize).min(RING_CAP);
    for back in 1..=count {
        let ticket = head.wrapping_sub(back as u64);
        let expected_tag = (ticket as u32) & TAG_MASK;
        let slot = &SLOTS[(ticket as usize) & RING_MASK];
        if slot.tag.load(Ordering::Acquire) != expected_tag {
            continue;
        }
        let display_id = slot.display_id.load(Ordering::Relaxed);
        let fps = slot.fps.load(Ordering::Relaxed);
        let duration_ns = slot.duration_ns.load(Ordering::Relaxed);
        let len = (slot.name_len.load(Ordering::Relaxed) as usize).min(NAME_MAX);
        let name_buf = unpack_name_words(slot, len);
        if slot.tag.load(Ordering::Acquire) != expected_tag {
            continue;
        }
        push_bytes(out, &mut pos, b"\tID:");
        push_i64(out, &mut pos, display_id as i64);
        push_bytes(out, &mut pos, b", ");
        push_bytes(out, &mut pos, &name_buf[..len]);
        push_bytes(out, &mut pos, b": dur: ");
        push_i64(out, &mut pos, duration_ns / 1000);
        push_bytes(out, &mut pos, b"us, fps:");
        push_i64(out, &mut pos, fps as i64);
        push_bytes(out, &mut pos, b"\n");
    }

    out[pos] = 0;
    pos
}

#[no_mangle]
pub extern "C" fn yas_hwc_event_name(event_id: i32) -> *const core::ffi::c_char {
    // Matches Xiaomi libdisplaydebug.so sdm::GetEventNameString(int) byte-for-byte.
    let s: &'static [u8] = match event_id {
        0x364cc5ba => b"sde_allocate_buffer_failed\0",
        0x364cc5bc => b"cell_id_mismatch\0",
        0x364cc995 => b"sde_fence_release_err\0",
        0x364cc996 => b"dpu_commitorprepare_failed\0",
        _ => b"unknow\0",
    };
    s.as_ptr() as *const core::ffi::c_char
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fps_and_event_names() {
        yas_hwc_timer_set_fps(0, 120);
        let mut fps = 0u32;
        let mut thresh = 0u64;
        unsafe { yas_hwc_timer_get_fps_info(0, &mut fps, &mut thresh) };
        assert_eq!(fps, 120);
        assert_eq!(thresh, 1_600_000_000 / 120);

        yas_hwc_timer_set_fps(1, 60);
        unsafe { yas_hwc_timer_get_fps_info(1, &mut fps, &mut thresh) };
        assert_eq!(fps, 60);
        assert_eq!(thresh, 1_400_000_000 / 60);

        let name = unsafe { core::ffi::CStr::from_ptr(yas_hwc_event_name(0x364cc996)) };
        assert_eq!(name.to_str().unwrap(), "dpu_commitorprepare_failed");
        let unk = unsafe { core::ffi::CStr::from_ptr(yas_hwc_event_name(0)) };
        assert_eq!(unk.to_str().unwrap(), "unknow");
    }

    #[test]
    fn test_ring_disabled_and_enabled() {
        yas_hwc_timer_set_enabled(false);
        let tok = unsafe {
            yas_hwc_timer_record_enter(0, 120, b"Commit".as_ptr(), 6, 1000, 13_000_000)
        };
        assert_eq!(tok, INVALID_TOKEN);

        yas_hwc_timer_set_enabled(true);
        let tok = unsafe {
            yas_hwc_timer_record_enter(0, 120, b"Commit".as_ptr(), 6, 1000, 13_000_000)
        };
        assert_ne!(tok, INVALID_TOKEN);
        yas_hwc_timer_record_exit_slot(tok, 250_000);
        let mut buf = [0u8; 512];
        let n = unsafe { yas_hwc_timer_drain_formatted(buf.as_mut_ptr(), buf.len()) };
        let s = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(s.contains("Commit: dur: 250us, fps:120"));

        let tok2 = unsafe {
            yas_hwc_timer_record_enter(0, 120, b"Prepare".as_ptr(), 7, 2000, 13_000_000)
        };
        assert_ne!(tok2, INVALID_TOKEN);
        unsafe { yas_hwc_timer_record_exit(0, b"Prepare".as_ptr(), 7, 120_000) };
        let n2 = unsafe { yas_hwc_timer_drain_formatted(buf.as_mut_ptr(), buf.len()) };
        let s2 = core::str::from_utf8(&buf[..n2]).unwrap();
        assert!(s2.contains("Prepare: dur: 120us, fps:120"));
        yas_hwc_timer_set_enabled(false);
    }
}
