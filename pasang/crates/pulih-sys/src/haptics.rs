// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust hardware haptics driver (`EV_FF` force-feedback + sysfs vibrator fallback).
//!
//! Zero external crate dependencies: declares minimal POSIX/Linux libc FFI
//! symbols directly and encodes Linux `linux/input.h` `ff_effect` UAPI structs
//! and ioctls for `si_haptic`, QTI/Qualcomm HV haptics, Awinic, and TI DRV26xx
//! controllers, with clean fallback to `/sys/class/leds/vibrator`.
//!
//! Designed for zero-jank 120Hz UI threads:
//! - Caches discovered `EV_FF` fd, uploaded effect ID/duration, and sysfs vibrator
//!   fds in `OnceLock<Mutex<HapticState>>` (zero repeated path/directory probing).
//! - Opens device and sysfs descriptors with `O_NONBLOCK | O_CLOEXEC`.
//! - Never runs `thread::sleep` on the caller thread.
//! - Provides fire-and-forget [`trigger_haptic_click`] backed by a single-slot
//!   non-blocking worker channel so UI taps return in O(1) without blocking.

use std::ffi::{c_char, c_int, c_long, c_void, CString};
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Mutex, OnceLock};
use std::thread;

#[cfg(target_env = "gnu")]
type IoctlReq = std::ffi::c_ulong;
#[cfg(not(target_env = "gnu"))]
type IoctlReq = c_int;

const O_WRONLY: c_int = 1;
const O_RDWR: c_int = 2;
const O_NONBLOCK: c_int = 0o4000;
const O_CLOEXEC: c_int = 0o200_0000;

const EIO: i32 = 5;
const ENODEV: i32 = 19;

// Linux `linux/input-event-codes.h` & `linux/input.h` force-feedback constants.
pub const EV_FF: u16 = 0x15;
pub const FF_RUMBLE: u16 = 0x50;
pub const FF_PERIODIC: u16 = 0x51;
pub const FF_CONSTANT: u16 = 0x52;
pub const FF_CUSTOM: u16 = 0x5d;
pub const FF_GAIN: u16 = 0x60;
pub const FF_CNT: usize = 0x80;

// Linux generic `_IOC` encoding (`asm-generic/ioctl.h`).
const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;

const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u32, size: u32) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT)
        | (size << IOC_SIZESHIFT)
}

/// `EVIOCGNAME(len)` = `_IOC(_IOC_READ, 'E', 0x06, len)`.
pub const fn eviocgname(len: u32) -> u32 {
    ioc(IOC_READ, b'E', 0x06, len)
}

/// `EVIOCGBIT(ev, len)` = `_IOC(_IOC_READ, 'E', 0x20 + ev, len)`.
pub const fn eviocgbit(ev: u32, len: u32) -> u32 {
    ioc(IOC_READ, b'E', 0x20 + ev, len)
}

/// `EVIOCSFF` = `_IOW('E', 0x80, struct ff_effect)`.
pub const EVIOCSFF: u32 = ioc(IOC_WRITE, b'E', 0x80, size_of::<FfEffect>() as u32);

/// `EVIOCRMFF` = `_IOW('E', 0x81, int)`.
pub const EVIOCRMFF: u32 = ioc(IOC_WRITE, b'E', 0x81, size_of::<c_int>() as u32);

/// Linux `struct input_event` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputEvent {
    pub tv_sec: c_long,
    pub tv_usec: c_long,
    pub type_: u16,
    pub code: u16,
    pub value: i32,
}

/// Linux `struct ff_replay` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FfReplay {
    pub length: u16,
    pub delay: u16,
}

/// Linux `struct ff_trigger` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FfTrigger {
    pub button: u16,
    pub interval: u16,
}

/// Linux `struct ff_envelope` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FfEnvelope {
    pub attack_length: u16,
    pub attack_level: u16,
    pub fade_length: u16,
    pub fade_level: u16,
}

/// Linux `struct ff_constant_effect` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FfConstantEffect {
    pub level: i16,
    pub envelope: FfEnvelope,
}

/// Linux `struct ff_ramp_effect` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FfRampEffect {
    pub start_level: i16,
    pub end_level: i16,
    pub envelope: FfEnvelope,
}

/// Linux `struct ff_condition_effect` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FfConditionEffect {
    pub right_saturation: u16,
    pub left_saturation: u16,
    pub right_coeff: i16,
    pub left_coeff: i16,
    pub deadband: u16,
    pub center: i16,
}

/// Linux `struct ff_periodic_effect` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FfPeriodicEffect {
    pub waveform: u16,
    pub period: u16,
    pub magnitude: i16,
    pub offset: i16,
    pub phase: u16,
    pub envelope: FfEnvelope,
    pub custom_len: u32,
    pub custom_data: *mut i16,
}

/// Linux `struct ff_rumble_effect` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FfRumbleEffect {
    pub strong_magnitude: u16,
    pub weak_magnitude: u16,
}

/// Union payload of Linux `struct ff_effect`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union FfEffectUnion {
    pub constant: FfConstantEffect,
    pub ramp: FfRampEffect,
    pub periodic: FfPeriodicEffect,
    pub condition: [FfConditionEffect; 2],
    pub rumble: FfRumbleEffect,
}

/// Linux `struct ff_effect` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FfEffect {
    pub type_: u16,
    pub id: i16,
    pub direction: u16,
    pub trigger: FfTrigger,
    pub replay: FfReplay,
    pub u: FfEffectUnion,
}

extern "C" {
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn ioctl(fd: c_int, request: IoctlReq, ...) -> c_int;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn pwrite(fd: c_int, buf: *const c_void, count: usize, offset: c_long) -> isize;
}

const HAPTIC_DEVICE_NAMES: &[&str] = &[
    "si_haptic",
    "qcom-hv-haptics",
    "qti-haptics",
    "aw-haptic-hv",
    "aw8624_haptic",
    "aw8695_haptic",
    "aw8697_haptic",
    "awinic_haptic",
    "drv260x:haptics",
    "drv2624:haptics",
    "haptic_rt",
];

const SYSFS_DURATION_PATH: &str = "/sys/class/leds/vibrator/duration";
const SYSFS_ACTIVATE_PATH: &str = "/sys/class/leds/vibrator/activate";
const SYSFS_BRIGHTNESS_PATH: &str = "/sys/class/leds/vibrator/brightness";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SysfsBackend {
    Unprobed,
    DurationActivate {
        duration_fd: c_int,
        activate_fd: c_int,
    },
    Brightness {
        brightness_fd: c_int,
    },
    Unavailable,
}

struct HapticState {
    fd: Option<c_int>,
    effect_id: i16,
    effect_duration_ms: u32,
    probed: bool,
    has_const: bool,
    has_periodic: bool,
    has_rumble: bool,
    sysfs: SysfsBackend,
}

impl HapticState {
    const fn new() -> Self {
        Self {
            fd: None,
            effect_id: -1,
            effect_duration_ms: 0,
            probed: false,
            has_const: false,
            has_periodic: false,
            has_rumble: false,
            sysfs: SysfsBackend::Unprobed,
        }
    }
}

static HAPTIC_STATE: OnceLock<Mutex<HapticState>> = OnceLock::new();
static HAPTIC_WORKER: OnceLock<Option<SyncSender<u32>>> = OnceLock::new();

fn ff_test_bit(bit: usize, arr: &[u8]) -> bool {
    let idx = bit / 8;
    if idx >= arr.len() {
        return false;
    }
    (arr[idx] & (1u8 << (bit % 8))) != 0
}

fn is_haptic_device_name(name: &str) -> bool {
    HAPTIC_DEVICE_NAMES.contains(&name)
}

/// Formats `ms` (clamped to `8..=200`) into a stack buffer with zero heap
/// allocations, returning the valid ASCII slice.
#[inline]
fn format_ms_stack(ms: u32, buf: &mut [u8; 4]) -> &[u8] {
    let v = ms.clamp(8, 200);
    if v >= 100 {
        buf[0] = b'0' + (v / 100) as u8;
        buf[1] = b'0' + ((v / 10) % 10) as u8;
        buf[2] = b'0' + (v % 10) as u8;
        &buf[..3]
    } else if v >= 10 {
        buf[0] = b'0' + (v / 10) as u8;
        buf[1] = b'0' + (v % 10) as u8;
        &buf[..2]
    } else {
        buf[0] = b'0' + v as u8;
        &buf[..1]
    }
}

fn open_sysfs_wronly(path: &str) -> Option<c_int> {
    let c_path = CString::new(path).ok()?;
    let fd = unsafe { open(c_path.as_ptr(), O_WRONLY | O_NONBLOCK | O_CLOEXEC) };
    if fd >= 0 {
        Some(fd)
    } else {
        None
    }
}

fn ensure_sysfs_backend(state: &mut HapticState) -> SysfsBackend {
    if state.sysfs != SysfsBackend::Unprobed {
        return state.sysfs;
    }

    // QTI / modern Android LED vibrator sysfs interface: duration + activate.
    if let Some(duration_fd) = open_sysfs_wronly(SYSFS_DURATION_PATH) {
        if let Some(activate_fd) = open_sysfs_wronly(SYSFS_ACTIVATE_PATH) {
            state.sysfs = SysfsBackend::DurationActivate {
                duration_fd,
                activate_fd,
            };
            return state.sysfs;
        }
        unsafe {
            let _ = close(duration_fd);
        }
    }

    // Legacy LED brightness fallback under /sys/class/leds/vibrator.
    if let Some(brightness_fd) = open_sysfs_wronly(SYSFS_BRIGHTNESS_PATH) {
        state.sysfs = SysfsBackend::Brightness { brightness_fd };
        return state.sysfs;
    }

    state.sysfs = SysfsBackend::Unavailable;
    state.sysfs
}

#[inline]
fn pwrite_all_zero_offset(fd: c_int, data: &[u8]) -> bool {
    let n = unsafe { pwrite(fd, data.as_ptr() as *const c_void, data.len(), 0) };
    n == data.len() as isize
}

fn trigger_cached_sysfs_vibrator(state: &mut HapticState, ms: u32) -> bool {
    let backend = ensure_sysfs_backend(state);
    let mut stack_buf = [0u8; 4];
    let ms_bytes = format_ms_stack(ms, &mut stack_buf);

    match backend {
        SysfsBackend::DurationActivate {
            duration_fd,
            activate_fd,
        } => {
            pwrite_all_zero_offset(duration_fd, ms_bytes)
                && pwrite_all_zero_offset(activate_fd, b"1")
        }
        SysfsBackend::Brightness { brightness_fd } => {
            pwrite_all_zero_offset(brightness_fd, ms_bytes)
        }
        SysfsBackend::Unprobed | SysfsBackend::Unavailable => false,
    }
}

fn ensure_haptic_open(state: &mut HapticState) -> Option<c_int> {
    if let Some(fd) = state.fd {
        return Some(fd);
    }
    if state.probed {
        return None;
    }
    state.probed = true;

    let Ok(read_dir) = fs::read_dir("/dev/input") else {
        return None;
    };

    for dir_entry in read_dir.flatten() {
        let file_name = dir_entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if !name_str.starts_with("event") {
            continue;
        }

        let full_path = format!("/dev/input/{name_str}");
        let Ok(c_path) = CString::new(full_path) else {
            continue;
        };

        let fd = unsafe { open(c_path.as_ptr(), O_RDWR | O_NONBLOCK | O_CLOEXEC) };
        if fd < 0 {
            continue;
        }

        let mut name_buf = [0u8; 64];
        let name_ret = unsafe {
            ioctl(
                fd,
                eviocgname((name_buf.len() - 1) as u32) as IoctlReq,
                name_buf.as_mut_ptr(),
            )
        };
        if name_ret < 0 {
            unsafe {
                let _ = close(fd);
            }
            continue;
        }
        let nul_pos = name_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_buf.len());
        let dev_name = String::from_utf8_lossy(&name_buf[..nul_pos]);
        if !is_haptic_device_name(&dev_name) {
            unsafe {
                let _ = close(fd);
            }
            continue;
        }

        let mut ff_bits = [0u8; (FF_CNT + 7) / 8];
        let bits_ret = unsafe {
            ioctl(
                fd,
                eviocgbit(EV_FF as u32, ff_bits.len() as u32) as IoctlReq,
                ff_bits.as_mut_ptr(),
            )
        };
        if bits_ret < 0 {
            unsafe {
                let _ = close(fd);
            }
            continue;
        }

        let has_const = ff_test_bit(FF_CONSTANT as usize, &ff_bits);
        let has_periodic = ff_test_bit(FF_PERIODIC as usize, &ff_bits)
            && ff_test_bit(FF_CUSTOM as usize, &ff_bits);
        let has_rumble = ff_test_bit(FF_RUMBLE as usize, &ff_bits);
        let has_gain = ff_test_bit(FF_GAIN as usize, &ff_bits);

        if !has_const && !has_periodic && !has_rumble {
            unsafe {
                let _ = close(fd);
            }
            continue;
        }

        state.fd = Some(fd);
        state.has_const = has_const;
        state.has_periodic = has_periodic;
        state.has_rumble = has_rumble;

        if has_gain {
            let gain = InputEvent {
                tv_sec: 0,
                tv_usec: 0,
                type_: EV_FF,
                code: FF_GAIN,
                value: 0xFFFF,
            };
            unsafe {
                let _ = write(
                    fd,
                    &gain as *const InputEvent as *const c_void,
                    size_of::<InputEvent>(),
                );
            }
        }

        break;
    }

    state.fd
}

fn upload_ff_effect(state: &HapticState, fd: c_int, effect_id: i16, ms: u32) -> Result<i16, i32> {
    let mut effect: FfEffect = unsafe { zeroed() };
    let mut custom_data: [i16; 3] = [0, 0, 0]; // RAM wave 0 = CLICK on si_haptic
    let mut ret: c_int = -1;

    if state.has_const {
        effect = unsafe { zeroed() };
        effect.type_ = FF_CONSTANT;
        effect.id = effect_id;
        effect.u.constant.level = 0x7FFF;
        effect.replay.length = ms as u16;
        effect.replay.delay = 0;
        ret = unsafe { ioctl(fd, EVIOCSFF as IoctlReq, &mut effect as *mut FfEffect) };
    }

    if ret < 0 && state.has_periodic {
        effect = unsafe { zeroed() };
        effect.type_ = FF_PERIODIC;
        effect.id = effect_id;
        effect.u.periodic.waveform = FF_CUSTOM;
        effect.u.periodic.magnitude = 0x7FFF;
        effect.u.periodic.custom_data = custom_data.as_mut_ptr();
        effect.u.periodic.custom_len = custom_data.len() as u32;
        effect.replay.length = ms as u16;
        effect.replay.delay = 0;
        ret = unsafe { ioctl(fd, EVIOCSFF as IoctlReq, &mut effect as *mut FfEffect) };
    }

    if ret < 0 && state.has_rumble {
        effect = unsafe { zeroed() };
        effect.type_ = FF_RUMBLE;
        effect.id = effect_id;
        effect.u.rumble.strong_magnitude = 0x7FFF;
        effect.u.rumble.weak_magnitude = 0x4000;
        effect.replay.length = ms as u16;
        effect.replay.delay = 0;
        ret = unsafe { ioctl(fd, EVIOCSFF as IoctlReq, &mut effect as *mut FfEffect) };
    }

    if ret < 0 {
        Err(last_neg_errno())
    } else {
        Ok(effect.id)
    }
}

fn last_neg_errno() -> i32 {
    match io::Error::last_os_error().raw_os_error() {
        Some(err) if err > 0 => -err,
        _ => -EIO,
    }
}

/// Triggers a short hardware haptic click of `duration_ms` (clamped to `8..=200` ms).
///
/// Uses a cached non-blocking `/dev/input/event*` `EV_FF` force-feedback device
/// when available (`FF_CONSTANT` -> `FF_PERIODIC`/`FF_CUSTOM` -> `FF_RUMBLE`),
/// reusing the uploaded effect slot when `duration_ms` is unchanged to avoid
/// redundant `EVIOCRMFF`/`EVIOCSFF` ioctls, and falls back to cached
/// `/sys/class/leds/vibrator` file descriptors without repeated path probing.
/// Never sleeps on the caller thread. Returns `0` on success or a negative
/// errno (e.g. `-ENODEV`) on failure.
pub fn haptic_click(duration_ms: u32) -> i32 {
    let ms = duration_ms.clamp(8, 200);
    let mutex = HAPTIC_STATE.get_or_init(|| Mutex::new(HapticState::new()));
    let Ok(mut state) = mutex.lock() else {
        return -EIO;
    };

    let Some(fd) = ensure_haptic_open(&mut state) else {
        return if trigger_cached_sysfs_vibrator(&mut state, ms) {
            0
        } else {
            -ENODEV
        };
    };

    // Fast path: reuse already-uploaded effect if duration is unchanged.
    if state.effect_id < 0 || state.effect_duration_ms != ms {
        // Attempt in-place update first when an effect slot already exists.
        let upload_res = if state.effect_id >= 0 {
            match upload_ff_effect(&state, fd, state.effect_id, ms) {
                Ok(id) => Ok(id),
                Err(_) => {
                    unsafe {
                        let _ = ioctl(fd, EVIOCRMFF as IoctlReq, state.effect_id as c_int);
                    }
                    state.effect_id = -1;
                    state.effect_duration_ms = 0;
                    upload_ff_effect(&state, fd, -1, ms)
                }
            }
        } else {
            upload_ff_effect(&state, fd, -1, ms)
        };

        match upload_res {
            Ok(id) => {
                state.effect_id = id;
                state.effect_duration_ms = ms;
            }
            Err(err) => {
                return if trigger_cached_sysfs_vibrator(&mut state, ms) {
                    0
                } else {
                    err
                };
            }
        }
    }

    let play = InputEvent {
        tv_sec: 0,
        tv_usec: 0,
        type_: EV_FF,
        code: state.effect_id as u16,
        value: 1,
    };

    let written = unsafe {
        write(
            fd,
            &play as *const InputEvent as *const c_void,
            size_of::<InputEvent>(),
        )
    };
    if written < 0 {
        let err = last_neg_errno();
        return if trigger_cached_sysfs_vibrator(&mut state, ms) {
            0
        } else {
            err
        };
    }

    0
}

fn haptic_worker_sender() -> Option<&'static SyncSender<u32>> {
    HAPTIC_WORKER
        .get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<u32>(1);
            let spawn_res = thread::Builder::new()
                .name("pulih-haptics".to_owned())
                .spawn(move || {
                    while let Ok(ms) = rx.recv() {
                        let _ = haptic_click(ms);
                    }
                });
            match spawn_res {
                Ok(_) => Some(tx),
                Err(_) => None,
            }
        })
        .as_ref()
}

/// Non-blocking, fire-and-forget haptic click tailored for the 120Hz UI thread.
///
/// Dispatches `duration_ms` (clamped to `8..=200` ms) to a dedicated lazy
/// background worker via a bounded single-slot `try_send` channel so the UI
/// thread never blocks on `/dev/input` discovery, sysfs opens, kernel I2C
/// ioctls, or `thread::sleep`. Rapid overlapping taps coalesce cleanly.
pub fn trigger_haptic_click(duration_ms: u32) {
    let ms = duration_ms.clamp(8, 200);
    if let Some(tx) = haptic_worker_sender() {
        let _ = tx.try_send(ms);
    } else {
        let _ = haptic_click(ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of};
    use std::time::{Duration, Instant};

    #[test]
    fn input_event_size_64bit() {
        assert_eq!(size_of::<InputEvent>(), 24);
        assert_eq!(offset_of!(InputEvent, type_), 16);
        assert_eq!(offset_of!(InputEvent, code), 18);
        assert_eq!(offset_of!(InputEvent, value), 20);
    }

    #[test]
    fn ff_effect_layout_64bit() {
        assert_eq!(size_of::<FfEffect>(), 48);
        assert_eq!(align_of::<FfEffect>(), 8);
        assert_eq!(offset_of!(FfEffect, type_), 0);
        assert_eq!(offset_of!(FfEffect, id), 2);
        assert_eq!(offset_of!(FfEffect, direction), 4);
        assert_eq!(offset_of!(FfEffect, trigger), 6);
        assert_eq!(offset_of!(FfEffect, replay), 10);
        assert_eq!(offset_of!(FfEffect, u), 16);

        assert_eq!(size_of::<FfConstantEffect>(), 10);
        assert_eq!(size_of::<FfPeriodicEffect>(), 32);
        assert_eq!(offset_of!(FfPeriodicEffect, custom_len), 20);
        assert_eq!(offset_of!(FfPeriodicEffect, custom_data), 24);
        assert_eq!(size_of::<FfRumbleEffect>(), 4);
        assert_eq!(size_of::<FfConditionEffect>(), 12);
        assert_eq!(size_of::<FfRampEffect>(), 12);
    }

    #[test]
    fn haptics_ioctl_numbers_match_linux_uapi() {
        assert_eq!(eviocgname(63), 0x803f_4506);
        assert_eq!(eviocgbit(EV_FF as u32, 16), 0x8010_4535);
        assert_eq!(EVIOCSFF, 0x4030_4580);
        assert_eq!(EVIOCRMFF, 0x4004_4581);
    }

    #[test]
    fn ff_bit_and_name_helpers() {
        let mut bits = [0u8; (FF_CNT + 7) / 8];
        bits[(FF_RUMBLE as usize) / 8] |= 1 << ((FF_RUMBLE as usize) % 8);
        bits[(FF_CONSTANT as usize) / 8] |= 1 << ((FF_CONSTANT as usize) % 8);

        assert!(ff_test_bit(FF_RUMBLE as usize, &bits));
        assert!(ff_test_bit(FF_CONSTANT as usize, &bits));
        assert!(!ff_test_bit(FF_PERIODIC as usize, &bits));
        assert!(!ff_test_bit(FF_CNT + 8, &bits));

        assert!(is_haptic_device_name("si_haptic"));
        assert!(is_haptic_device_name("qcom-hv-haptics"));
        assert!(is_haptic_device_name("qti-haptics"));
        assert!(!is_haptic_device_name("gpio-keys"));
    }

    #[test]
    fn format_ms_stack_clamps_without_allocation() {
        let mut buf = [0u8; 4];
        assert_eq!(format_ms_stack(0, &mut buf), b"8");
        assert_eq!(format_ms_stack(8, &mut buf), b"8");
        assert_eq!(format_ms_stack(14, &mut buf), b"14");
        assert_eq!(format_ms_stack(200, &mut buf), b"200");
        assert_eq!(format_ms_stack(999, &mut buf), b"200");
    }

    #[test]
    fn trigger_haptic_click_is_non_blocking_on_ui_thread() {
        // Warm up the lazy worker once, then verify repeated taps complete
        // well under a 120Hz frame budget (8.33ms) with zero sleeping.
        trigger_haptic_click(12);
        let start = Instant::now();
        for _ in 0..32 {
            trigger_haptic_click(12);
        }
        assert!(start.elapsed() < Duration::from_millis(5));
    }

    #[test]
    fn cached_sysfs_probe_writes_at_offset_zero() {
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let dur_path = tmp_dir.join(format!("pulih_haptic_dur_{pid}.tmp"));
        let act_path = tmp_dir.join(format!("pulih_haptic_act_{pid}.tmp"));
        fs::write(&dur_path, "").expect("create temp dur file");
        fs::write(&act_path, "").expect("create temp act file");

        let dfd = open_sysfs_wronly(dur_path.to_str().unwrap()).expect("open dur fd");
        let afd = open_sysfs_wronly(act_path.to_str().unwrap()).expect("open act fd");

        let mut state = HapticState::new();
        state.sysfs = SysfsBackend::DurationActivate {
            duration_fd: dfd,
            activate_fd: afd,
        };

        assert!(trigger_cached_sysfs_vibrator(&mut state, 14));
        assert!(trigger_cached_sysfs_vibrator(&mut state, 18));

        assert_eq!(fs::read_to_string(&dur_path).unwrap(), "18");
        assert_eq!(fs::read_to_string(&act_path).unwrap(), "1");

        unsafe {
            let _ = close(dfd);
            let _ = close(afd);
        }
        let _ = fs::remove_file(&dur_path);
        let _ = fs::remove_file(&act_path);
    }
}
