// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Pure Rust vendor.dolby.dvs.IDvs/default AIDL HAL daemon (/odm/bin/hw/dvs-aidl-service)
// with handwritten ARM64 NEON SIMD + hardware CRC32C parameter dispatch,
// zero C++ / proprietary dependencies, and zero SVE/SVE2 (SPEC-0000 Wave E).

use std::ffi::c_void;
use std::os::raw::{c_char, c_int};
use std::ptr;
use std::sync::Mutex;

// ---------------------------------------------------------------------------
// libbinder_ndk + liblog C ABI bindings
// ---------------------------------------------------------------------------

#[repr(C)]
struct AIBinder {
    _private: [u8; 0],
}

#[repr(C)]
struct AIBinder_Class {
    _private: [u8; 0],
}

#[repr(C)]
struct AIBinder_DeathRecipient {
    _private: [u8; 0],
}

#[repr(C)]
struct AParcel {
    _private: [u8; 0],
}

type BinderStatus = i32;
type TransactionCode = u32;

const STATUS_OK: BinderStatus = 0;
const STATUS_UNKNOWN_TRANSACTION: BinderStatus = -2;

const FIRST_CALL_TRANSACTION: TransactionCode = 1;
const INTERFACE_VERSION_TRANSACTION: TransactionCode = 0x00ff_ffff;
const INTERFACE_HASH_TRANSACTION: TransactionCode = 0x00ff_fffe;
const FLAG_ONEWAY: u32 = 1;

const DVS_INTERFACE_VERSION: i32 = 1;
const DVS_INTERFACE_HASH: &[u8] = b"8531c2009e64a4bcabdd3fd3210e44ea073500b6\0";
const DVS_SERVICE_DESC: &[u8] = b"vendor.dolby.dvs.IDvs\0";
const DVS_SERVICE_INSTANCE: &[u8] = b"vendor.dolby.dvs.IDvs/default\0";

type OnCreateFn = unsafe extern "C" fn(args: *mut c_void) -> *mut c_void;
type OnDestroyFn = unsafe extern "C" fn(user_data: *mut c_void);
type OnTransactFn = unsafe extern "C" fn(
    binder: *mut AIBinder,
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus;
type DeathCbFn = unsafe extern "C" fn(cookie: *mut c_void);

type StringAllocatorFn =
    unsafe extern "C" fn(string_data: *mut c_void, length: i32, buffer: *mut *mut c_char) -> bool;
type Int32ArrayAllocatorFn =
    unsafe extern "C" fn(array_data: *mut c_void, length: i32, out_buffer: *mut *mut i32) -> bool;

extern "C" {
    fn AIBinder_Class_define(
        interface_descriptor: *const c_char,
        on_create: OnCreateFn,
        on_destroy: OnDestroyFn,
        on_transact: OnTransactFn,
    ) -> *mut AIBinder_Class;
    fn AIBinder_new(clazz: *const AIBinder_Class, args: *mut c_void) -> *mut AIBinder;
    fn AIBinder_markVintfStability(binder: *mut AIBinder);
    fn AIBinder_incStrong(binder: *mut AIBinder);
    fn AIBinder_decStrong(binder: *mut AIBinder);
    fn AIBinder_prepareTransaction(binder: *mut AIBinder, in_parcel: *mut *mut AParcel) -> BinderStatus;
    fn AIBinder_transact(
        binder: *mut AIBinder,
        code: TransactionCode,
        in_parcel: *mut *mut AParcel,
        out_parcel: *mut *mut AParcel,
        flags: u32,
    ) -> BinderStatus;
    fn AIBinder_DeathRecipient_new(on_died: DeathCbFn) -> *mut AIBinder_DeathRecipient;
    fn AIBinder_linkToDeath(
        binder: *mut AIBinder,
        recipient: *mut AIBinder_DeathRecipient,
        cookie: *mut c_void,
    ) -> BinderStatus;

    fn AServiceManager_addService(binder: *mut AIBinder, instance: *const c_char) -> BinderStatus;
    fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32) -> bool;
    fn ABinderProcess_startThreadPool();
    fn ABinderProcess_joinThreadPool();

    fn AParcel_delete(parcel: *mut AParcel);
    fn AParcel_readBool(parcel: *const AParcel, value: *mut bool) -> BinderStatus;
    fn AParcel_readInt64(parcel: *const AParcel, value: *mut i64) -> BinderStatus;
    fn AParcel_readString(
        parcel: *const AParcel,
        string_data: *mut c_void,
        allocator: StringAllocatorFn,
    ) -> BinderStatus;
    fn AParcel_readInt32Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: Int32ArrayAllocatorFn,
    ) -> BinderStatus;
    fn AParcel_readStrongBinder(parcel: *const AParcel, binder: *mut *mut AIBinder) -> BinderStatus;

    fn AParcel_writeInt32(parcel: *mut AParcel, value: i32) -> BinderStatus;
    fn AParcel_writeBool(parcel: *mut AParcel, value: bool) -> BinderStatus;
    fn AParcel_writeString(parcel: *mut AParcel, string: *const c_char, length: i32) -> BinderStatus;
    fn AParcel_writeFloatArray(
        parcel: *mut AParcel,
        array_data: *const f32,
        length: i32,
    ) -> BinderStatus;
    fn AParcel_writeInt32Array(
        parcel: *mut AParcel,
        array_data: *const i32,
        length: i32,
    ) -> BinderStatus;

    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

const LOG_INFO: c_int = 4;
const LOG_ERROR: c_int = 6;
const LOG_TAG: &[u8] = b"yasvara_dvs\0";

#[inline]
fn log_msg(prio: c_int, msg: &str) {
    let mut buf = [0u8; 256];
    let n = msg.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&msg.as_bytes()[..n]);
    buf[n] = 0;
    unsafe {
        __android_log_write(prio, LOG_TAG.as_ptr().cast(), buf.as_ptr().cast());
    }
}

// ---------------------------------------------------------------------------
// Handwritten ARM64 NEON SIMD + HW CRC32C helpers (strictly zero SVE/SVE2)
// ---------------------------------------------------------------------------

const MAX_CALLBACKS: usize = 16;

/// NEON 16-lane byte scan for slot bitmaps or delimiters.
#[inline]
fn neon_find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        let len = haystack.len();
        let ptr = haystack.as_ptr();
        let vneedle = vdupq_n_u8(needle);
        let mut i = 0usize;
        while i + 16 <= len {
            let v = vld1q_u8(ptr.add(i));
            let eq = vceqq_u8(v, vneedle);
            if vmaxvq_u8(eq) != 0 {
                let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
                let mask: u64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
                if mask != 0 {
                    return Some(i + (mask.trailing_zeros() >> 2) as usize);
                }
            }
            i += 16;
        }
        while i < len {
            if *ptr.add(i) == needle {
                return Some(i);
            }
            i += 1;
        }
        None
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        haystack.iter().position(|&b| b == needle)
    }
}

/// NEON 16-byte-per-cycle ASCII lowercasing copy (`'A'..='Z'` -> `'a'..='z'`).
#[inline]
fn neon_ascii_lower_copy(dst: &mut [u8], src: &[u8]) -> usize {
    let n = src.len().min(dst.len());
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        let lo = vdupq_n_u8(b'A');
        let hi = vdupq_n_u8(b'Z');
        let bit = vdupq_n_u8(0x20);
        let mut i = 0usize;
        while i + 16 <= n {
            let v = vld1q_u8(src.as_ptr().add(i));
            let mask = vandq_u8(vcgeq_u8(v, lo), vcleq_u8(v, hi));
            let out = vaddq_u8(v, vandq_u8(mask, bit));
            vst1q_u8(dst.as_mut_ptr().add(i), out);
            i += 16;
        }
        while i < n {
            dst[i] = src[i].to_ascii_lowercase();
            i += 1;
        }
        n
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..n {
            dst[i] = src[i].to_ascii_lowercase();
        }
        n
    }
}

/// ARMv9.2 hardware CRC32C (`crc32cx` / `crc32cb`) over ASCII-lowercased bytes.
#[inline]
fn crc32c_lower_hw(input: &[u8]) -> u32 {
    let mut lower = [0u8; 64];
    let n = neon_ascii_lower_copy(&mut lower, input);
    let data = &lower[..n];
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        let mut crc: u32 = 0xFFFF_FFFF;
        let mut i = 0usize;
        while i + 8 <= n {
            let chunk = u64::from_le_bytes([
                data[i], data[i + 1], data[i + 2], data[i + 3],
                data[i + 4], data[i + 5], data[i + 6], data[i + 7],
            ]);
            crc = __crc32cd(crc, chunk);
            i += 8;
        }
        while i < n {
            crc = __crc32cb(crc, data[i]);
            i += 1;
        }
        !crc
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            }
        }
        !crc
    }
}

const fn crc32c_const(s: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0usize;
    while i < s.len() {
        let mut b = s[i];
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        crc ^= b as u32;
        let mut j = 0;
        while j < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            j += 1;
        }
        i += 1;
    }
    !crc
}

// Precomputed CRC32C hashes for O(1) Dolby Vision parameter dispatch
const H_BRIGHTNESS: u32 = crc32c_const(b"brightness");
const H_ADJ_BRIGHTNESS: u32 = crc32c_const(b"adjustedbrightness");
const H_AMBIENT_LUX: u32 = crc32c_const(b"ambientlux");
const H_DISPLAY_WIDTH: u32 = crc32c_const(b"displaywidth");
const H_DISPLAY_HEIGHT: u32 = crc32c_const(b"displayheight");
const H_DISPLAY_SIZE: u32 = crc32c_const(b"displaysize");
const H_DISPLAY_ID: u32 = crc32c_const(b"displayid");
const H_REG_DVC2: u32 = crc32c_const(b"register_dvc2processor");
const H_UNREG_DVC2: u32 = crc32c_const(b"unregister_dvc2processor");
const H_REG_DVDPU: u32 = crc32c_const(b"register_dvdpuprocessor");
const H_UNREG_DVDPU: u32 = crc32c_const(b"unregister_dvdpuprocessor");
const H_REG_DVPREV: u32 = crc32c_const(b"register_dvpreviewprocessor");
const H_UNREG_DVPREV: u32 = crc32c_const(b"unregister_dvpreviewprocessor");
const H_REG_SDRC2: u32 = crc32c_const(b"register_sdrc2processor");
const H_UNREG_SDRC2: u32 = crc32c_const(b"unregister_sdrc2processor");
const H_REG_SDRDPU: u32 = crc32c_const(b"register_sdrdpuprocessor");
const H_UNREG_SDRDPU: u32 = crc32c_const(b"unregister_sdrdpuprocessor");
const H_ENABLE_SENSOR: u32 = crc32c_const(b"enablesensorreader");

// ---------------------------------------------------------------------------
// Backlight sysfs reader (zero allocation)
// ---------------------------------------------------------------------------

fn read_sysfs_i32(path: &str) -> Option<i32> {
    let mut cpath = [0u8; 96];
    if path.len() >= cpath.len() {
        return None;
    }
    cpath[..path.len()].copy_from_slice(path.as_bytes());
    cpath[path.len()] = 0;

    let fd = unsafe { libc::open(cpath.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 32];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    unsafe { libc::close(fd) };
    if n <= 0 {
        return None;
    }
    let s = core::str::from_utf8(&buf[..n as usize]).ok()?.trim();
    s.parse::<i32>().ok()
}

fn read_panel_brightness() -> (i32, i32) {
    let cur = read_sysfs_i32("/sys/class/backlight/panel0-backlight/brightness")
        .or_else(|| read_sysfs_i32("/sys/class/leds/lcd-backlight/brightness"))
        .unwrap_or(1024);
    let max = read_sysfs_i32("/sys/class/backlight/panel0-backlight/max_brightness")
        .or_else(|| read_sysfs_i32("/sys/class/leds/lcd-backlight/max_brightness"))
        .unwrap_or(4095)
        .max(1);
    (cur, max)
}

// ---------------------------------------------------------------------------
// DVS Global State (cache-line aligned, zero hot-path allocations)
// ---------------------------------------------------------------------------

#[repr(align(64))]
struct DvsState {
    cb_used: [u8; MAX_CALLBACKS],
    callbacks: [*mut AIBinder; MAX_CALLBACKS],
    render_processor_count: i32,
    sensor_processor_count: i32,
    is_render_playing: bool,
    is_sensor_playing: bool,
    ambient_lux: f32,
    display_id: i32,
    display_width: i64,
    display_height: i64,
}

unsafe impl Send for DvsState {}

impl DvsState {
    const fn new() -> Self {
        Self {
            cb_used: [0u8; MAX_CALLBACKS],
            callbacks: [ptr::null_mut(); MAX_CALLBACKS],
            render_processor_count: 0,
            sensor_processor_count: 0,
            is_render_playing: false,
            is_sensor_playing: false,
            ambient_lux: 100.0,
            display_id: 0,
            display_width: 1280,
            display_height: 2772,
        }
    }

    fn add_callback(&mut self, cb: *mut AIBinder) -> Option<usize> {
        if cb.is_null() {
            return None;
        }
        // Check duplicate
        for i in 0..MAX_CALLBACKS {
            if self.cb_used[i] != 0 && self.callbacks[i] == cb {
                return Some(i);
            }
        }
        let slot = neon_find_byte(&self.cb_used, 0)?;
        unsafe { AIBinder_incStrong(cb) };
        self.cb_used[slot] = 1;
        self.callbacks[slot] = cb;
        Some(slot)
    }

    fn remove_callback_slot(&mut self, slot: usize) {
        if slot < MAX_CALLBACKS && self.cb_used[slot] != 0 {
            let cb = self.callbacks[slot];
            self.cb_used[slot] = 0;
            self.callbacks[slot] = ptr::null_mut();
            if !cb.is_null() {
                unsafe { AIBinder_decStrong(cb) };
            }
        }
    }

    fn clear_callbacks(&mut self) {
        for i in 0..MAX_CALLBACKS {
            self.remove_callback_slot(i);
        }
    }

    fn snapshot_callbacks(&self) -> ([*mut AIBinder; MAX_CALLBACKS], usize) {
        let mut out = [ptr::null_mut(); MAX_CALLBACKS];
        let mut count = 0usize;
        for i in 0..MAX_CALLBACKS {
            if self.cb_used[i] != 0 && !self.callbacks[i].is_null() {
                unsafe { AIBinder_incStrong(self.callbacks[i]) };
                out[count] = self.callbacks[i];
                count += 1;
            }
        }
        (out, count)
    }
}

static STATE: Mutex<DvsState> = Mutex::new(DvsState::new());
static mut DEATH_RECIPIENT: *mut AIBinder_DeathRecipient = ptr::null_mut();

unsafe extern "C" fn on_callback_died(cookie: *mut c_void) {
    let slot = cookie as usize;
    if let Ok(mut st) = STATE.lock() {
        st.remove_callback_slot(slot);
    }
}

/// Notify registered `IDvsCallback` clients (oneway transaction 1: onDolbyVisionPlayback).
fn notify_callbacks_bool(tx_code: TransactionCode, active: bool) {
    let (cbs, count) = match STATE.lock() {
        Ok(st) => st.snapshot_callbacks(),
        Err(_) => return,
    };
    for &cb in &cbs[..count] {
        unsafe {
            let mut in_p: *mut AParcel = ptr::null_mut();
            let mut out_p: *mut AParcel = ptr::null_mut();
            if AIBinder_prepareTransaction(cb, &mut in_p) == STATUS_OK && !in_p.is_null() {
                let _ = AParcel_writeBool(in_p, active);
                let _ = AIBinder_transact(cb, tx_code, &mut in_p, &mut out_p, FLAG_ONEWAY);
                if !out_p.is_null() {
                    AParcel_delete(out_p);
                }
            }
            AIBinder_decStrong(cb);
        }
    }
}

// ---------------------------------------------------------------------------
// Parcel allocators for AParcel_readString & AParcel_readInt32Array
// ---------------------------------------------------------------------------

unsafe extern "C" fn string_allocator(
    string_data: *mut c_void,
    length: i32,
    buffer: *mut *mut c_char,
) -> bool {
    if length < 0 || string_data.is_null() || buffer.is_null() {
        return false;
    }
    let vec = &mut *(string_data as *mut Vec<u8>);
    vec.resize(length as usize, 0);
    *buffer = vec.as_mut_ptr().cast();
    true
}

unsafe extern "C" fn int32_array_allocator(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i32,
) -> bool {
    if length < 0 || array_data.is_null() || out_buffer.is_null() {
        return false;
    }
    let vec = &mut *(array_data as *mut Vec<i32>);
    vec.resize(length as usize, 0);
    *out_buffer = vec.as_mut_ptr();
    true
}

unsafe fn read_parcel_string(parcel: *const AParcel) -> Result<String, BinderStatus> {
    let mut raw: Vec<u8> = Vec::new();
    let st = AParcel_readString(
        parcel,
        (&mut raw as *mut Vec<u8>).cast(),
        string_allocator,
    );
    if st != STATUS_OK {
        return Err(st);
    }
    // Strip trailing NUL written by AParcel_readString
    if raw.last() == Some(&0) {
        raw.pop();
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

// ---------------------------------------------------------------------------
// Parameter handlers (NEON + HW CRC32C dispatch)
// ---------------------------------------------------------------------------

fn handle_set_parameters(params: &str) {
    let mut render_started = false;
    let mut render_stopped = false;

    if let Ok(mut st) = STATE.lock() {
        let bytes = params.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let rel = neon_find_byte(&bytes[pos..], b';').unwrap_or(bytes.len() - pos);
            let item = &bytes[pos..pos + rel];
            pos += rel + 1;
            if item.is_empty() {
                continue;
            }
            let (key, val) = match neon_find_byte(item, b'=') {
                Some(eq) => (&item[..eq], &item[eq + 1..]),
                None => (item, &b""[..]),
            };
            match crc32c_lower_hw(key) {
                H_REG_DVC2 | H_REG_DVDPU | H_REG_DVPREV | H_REG_SDRC2 | H_REG_SDRDPU => {
                    st.render_processor_count = st.render_processor_count.saturating_add(1);
                    if !st.is_render_playing && st.render_processor_count > 0 {
                        st.is_render_playing = true;
                        render_started = true;
                    }
                }
                H_UNREG_DVC2 | H_UNREG_DVDPU | H_UNREG_DVPREV | H_UNREG_SDRC2 | H_UNREG_SDRDPU => {
                    st.render_processor_count = (st.render_processor_count - 1).max(0);
                    if st.is_render_playing && st.render_processor_count == 0 {
                        st.is_render_playing = false;
                        render_stopped = true;
                    }
                }
                H_ENABLE_SENSOR => {
                    let en = val == b"1" || val.eq_ignore_ascii_case(b"true");
                    st.is_sensor_playing = en;
                }
                H_DISPLAY_ID => {
                    if let Ok(s) = core::str::from_utf8(val) {
                        if let Ok(id) = s.trim().parse::<i32>() {
                            st.display_id = id;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if render_started {
        notify_callbacks_bool(FIRST_CALL_TRANSACTION, true);
    } else if render_stopped {
        notify_callbacks_bool(FIRST_CALL_TRANSACTION, false);
    }
}

fn handle_get_parameters(key: &str) -> String {
    let (cur, max) = read_panel_brightness();
    let st = STATE.lock().unwrap();
    match crc32c_lower_hw(key.trim().as_bytes()) {
        H_BRIGHTNESS => {
            let norm = (cur as f32 * 255.0) / (max as f32);
            format!("{norm:.2}")
        }
        H_ADJ_BRIGHTNESS => format!("{cur}"),
        H_AMBIENT_LUX => format!("{:.2}", st.ambient_lux),
        H_DISPLAY_WIDTH => format!("{}", st.display_width),
        H_DISPLAY_HEIGHT => format!("{}", st.display_height),
        H_DISPLAY_SIZE => format!("{}x{}", st.display_width, st.display_height),
        H_DISPLAY_ID => format!("{}", st.display_id),
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// IDvs binder callbacks
// ---------------------------------------------------------------------------

unsafe extern "C" fn dvs_on_create(_args: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}

unsafe extern "C" fn dvs_on_destroy(_user_data: *mut c_void) {}

unsafe fn write_ok(out_parcel: *mut AParcel) -> BinderStatus {
    AParcel_writeInt32(out_parcel, 0)
}

unsafe extern "C" fn dvs_on_transact(
    _binder: *mut AIBinder,
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus {
    match code {
        // Tx 1: getSensorData() -> float[]
        1 => {
            let lux = STATE.lock().map(|s| s.ambient_lux).unwrap_or(100.0);
            let data = [lux];
            let st = write_ok(out_parcel);
            if st != STATUS_OK {
                return st;
            }
            AParcel_writeFloatArray(out_parcel, data.as_ptr(), data.len() as i32)
        }
        // Tx 2: registerCallback(in IDvsCallback cb) -> void
        2 => {
            let mut cb: *mut AIBinder = ptr::null_mut();
            let st = AParcel_readStrongBinder(in_parcel, &mut cb);
            if st != STATUS_OK {
                return st;
            }
            if !cb.is_null() {
                if let Ok(mut guard) = STATE.lock() {
                    if let Some(slot) = guard.add_callback(cb) {
                        if !DEATH_RECIPIENT.is_null() {
                            let _ = AIBinder_linkToDeath(cb, DEATH_RECIPIENT, slot as *mut c_void);
                        }
                    }
                }
                AIBinder_decStrong(cb);
            }
            write_ok(out_parcel)
        }
        // Tx 3: enableSensor(in bool enable) -> void
        3 => {
            let mut enable = false;
            let st = AParcel_readBool(in_parcel, &mut enable);
            if st != STATUS_OK {
                return st;
            }
            if let Ok(mut guard) = STATE.lock() {
                guard.is_sensor_playing = enable;
                if enable {
                    guard.sensor_processor_count = guard.sensor_processor_count.saturating_add(1);
                } else {
                    guard.sensor_processor_count = (guard.sensor_processor_count - 1).max(0);
                }
            }
            write_ok(out_parcel)
        }
        // Tx 4: clearCallbacks() -> void
        4 => {
            if let Ok(mut guard) = STATE.lock() {
                guard.clear_callbacks();
            }
            write_ok(out_parcel)
        }
        // Tx 5: setDisplayInfo(in long w, in long h) -> void
        5 => {
            let mut w: i64 = 0;
            let mut h: i64 = 0;
            let st = AParcel_readInt64(in_parcel, &mut w);
            if st != STATUS_OK {
                return st;
            }
            let st = AParcel_readInt64(in_parcel, &mut h);
            if st != STATUS_OK {
                return st;
            }
            if let Ok(mut guard) = STATE.lock() {
                if w > 0 {
                    guard.display_width = w;
                }
                if h > 0 {
                    guard.display_height = h;
                }
            }
            write_ok(out_parcel)
        }
        // Tx 6: setConfig(in int[] params) -> void
        6 => {
            let mut vals: Vec<i32> = Vec::new();
            let st = AParcel_readInt32Array(
                in_parcel,
                (&mut vals as *mut Vec<i32>).cast(),
                int32_array_allocator,
            );
            if st != STATUS_OK {
                return st;
            }
            write_ok(out_parcel)
        }
        // Tx 7: getBrightness() -> int[]
        7 => {
            let (cur, max) = read_panel_brightness();
            let data = [cur, max];
            let st = write_ok(out_parcel);
            if st != STATUS_OK {
                return st;
            }
            AParcel_writeInt32Array(out_parcel, data.as_ptr(), data.len() as i32)
        }
        // Tx 8: setParameters(in String params) -> void
        8 => {
            let params = match read_parcel_string(in_parcel) {
                Ok(s) => s,
                Err(st) => return st,
            };
            handle_set_parameters(&params);
            write_ok(out_parcel)
        }
        // Tx 9: getParameters(in String key) -> String
        9 => {
            let key = match read_parcel_string(in_parcel) {
                Ok(s) => s,
                Err(st) => return st,
            };
            let val = handle_get_parameters(&key);
            let st = write_ok(out_parcel);
            if st != STATUS_OK {
                return st;
            }
            AParcel_writeString(out_parcel, val.as_ptr().cast(), val.len() as i32)
        }
        INTERFACE_VERSION_TRANSACTION => {
            let st = write_ok(out_parcel);
            if st != STATUS_OK {
                return st;
            }
            AParcel_writeInt32(out_parcel, DVS_INTERFACE_VERSION)
        }
        INTERFACE_HASH_TRANSACTION => {
            let st = write_ok(out_parcel);
            if st != STATUS_OK {
                return st;
            }
            AParcel_writeString(
                out_parcel,
                DVS_INTERFACE_HASH.as_ptr().cast(),
                (DVS_INTERFACE_HASH.len() - 1) as i32,
            )
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

fn main() {
    unsafe {
        ABinderProcess_setThreadPoolMaxThreadCount(4);
        DEATH_RECIPIENT = AIBinder_DeathRecipient_new(on_callback_died);

        let cls = AIBinder_Class_define(
            DVS_SERVICE_DESC.as_ptr().cast(),
            dvs_on_create,
            dvs_on_destroy,
            dvs_on_transact,
        );
        if cls.is_null() {
            log_msg(LOG_ERROR, "Failed to define vendor.dolby.dvs.IDvs binder class");
            std::process::exit(1);
        }

        let binder = AIBinder_new(cls, ptr::null_mut());
        if binder.is_null() {
            log_msg(LOG_ERROR, "Failed to allocate IDvs binder");
            std::process::exit(1);
        }
        AIBinder_markVintfStability(binder);

        let st = AServiceManager_addService(binder, DVS_SERVICE_INSTANCE.as_ptr().cast());
        AIBinder_decStrong(binder);
        if st != STATUS_OK {
            log_msg(LOG_ERROR, "Failed to register vendor.dolby.dvs.IDvs/default");
            std::process::exit(1);
        }

        log_msg(
            LOG_INFO,
            "Yasvara Rust dvs-aidl-service registered vendor.dolby.dvs.IDvs/default",
        );
        ABinderProcess_startThreadPool();
        ABinderProcess_joinThreadPool();
    }
}
