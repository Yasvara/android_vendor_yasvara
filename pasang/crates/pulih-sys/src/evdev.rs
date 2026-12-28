// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Linux/Android evdev (`/dev/input/event*`) input scanner and poller.
//!
//! Zero external crate dependencies: declares the minimal POSIX/Linux libc FFI
//! symbols directly and encodes Linux `linux/input.h` UAPI structs and ioctls.
//! Optimized for 240Hz touchpanels feeding a 120Hz UI loop: drains all queued
//! `input_event` structs cleanly until `EAGAIN` without splitting `SYN_REPORT`
//! frames, coalesces redundant intermediate motion frames, deduplicates
//! identical `TouchMove` coordinates, and provides `f64`-precision coordinate
//! scaling from raw `ABS_MT_POSITION_X/Y` bounds to display `(width, height)`.

use std::ffi::{c_char, c_int, c_long, c_short, c_void, CString};
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_env = "gnu")]
type IoctlReq = std::ffi::c_ulong;
#[cfg(not(target_env = "gnu"))]
type IoctlReq = c_int;

#[cfg(target_os = "android")]
type NfdsT = std::ffi::c_uint;
#[cfg(not(target_os = "android"))]
type NfdsT = std::ffi::c_ulong;

const MAX_EVDEV_FDS: usize = 32;
/// Soft cap on emitted events per `poll` call; draining never stops mid-frame
/// (it always finishes the active `SYN_REPORT` frame) and never discards events
/// already read from the kernel ring buffer.
const MAX_POLL_EVENTS_PER_CALL: usize = 1024;
/// Hard safety cap on raw `read()` iterations per fd per `poll` call to guard
/// against a malfunctioning kernel driver flooding the ring buffer.
const MAX_READ_BATCHES_PER_FD: usize = 64;
const READ_BATCH_LEN: usize = 64;

const O_RDONLY: c_int = 0;
const O_NONBLOCK: c_int = 0o4000;
const O_CLOEXEC: c_int = 0o200_0000;
const POLLIN: c_short = 0x0001;
const POLLERR: c_short = 0x0008;
const POLLHUP: c_short = 0x0010;
const POLLNVAL: c_short = 0x0020;

const EINTR: i32 = 4;
const EAGAIN: i32 = 11;

// Linux `linux/input-event-codes.h` event types and sync/MT codes.
const EV_SYN: u16 = 0x00;
const EV_ABS: u16 = 0x03;

const SYN_REPORT: u16 = 0x00;
const SYN_DROPPED: u16 = 0x03;

const ABS_X_U16: u16 = 0x00;
const ABS_Y_U16: u16 = 0x01;
const ABS_MT_SLOT_U16: u16 = 0x2f;
const ABS_MT_POSITION_X_U16: u16 = 0x35;
const ABS_MT_POSITION_Y_U16: u16 = 0x36;
const ABS_MT_TRACKING_ID_U16: u16 = 0x39;

// Linux `linux/input-event-codes.h` absolute axis codes.
pub const ABS_X: u32 = 0x00;
pub const ABS_Y: u32 = 0x01;
pub const ABS_MT_POSITION_X: u32 = 0x35;
pub const ABS_MT_POSITION_Y: u32 = 0x36;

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

/// Linux `CLOCK_MONOTONIC` clock ID (`linux/time.h`).
pub const CLOCK_MONOTONIC: i32 = 1;

/// `EVIOCSCLOCKID` = `_IOW('E', 0xa0, i32)` (`0x4004_45a0` on Linux).
/// Configures an evdev fd to stamp kernel `input_event` structs using a
/// specific POSIX clock (e.g. [`CLOCK_MONOTONIC`]).
pub const EVIOCSCLOCKID: u32 = ioc(IOC_WRITE, b'E', 0xa0, size_of::<i32>() as u32);

/// `EVIOCGNAME(len)` = `_IOC(_IOC_READ, 'E', 0x06, len)`.
pub const fn eviocgname(len: u32) -> u32 {
    ioc(IOC_READ, b'E', 0x06, len)
}

/// `EVIOCGABS(abs)` = `_IOR('E', 0x40 + abs, struct input_absinfo)`.
pub const fn eviocgabs(abs: u32) -> u32 {
    ioc(IOC_READ, b'E', 0x40 + abs, size_of::<InputAbsInfo>() as u32)
}

/// Scales a raw evdev absolute axis coordinate (`ABS_MT_POSITION_X/Y` or
/// `ABS_X/Y`) from `[min, max]` into display pixel space `[0.0, display_extent - 1]`
/// using `f64` precision to avoid coarse integer-division jitter.
#[inline]
pub fn scale_abs_axis(raw: i32, min: i32, max: i32, display_extent: u32) -> f32 {
    if display_extent <= 1 {
        return 0.0;
    }
    let target_max = (display_extent - 1) as f64;
    let span = (max as i64) - (min as i64);
    if span <= 0 {
        return (raw as f64).clamp(0.0, target_max) as f32;
    }
    let norm = ((raw as i64 - min as i64) as f64 / span as f64).clamp(0.0, 1.0);
    (norm * target_max) as f32
}

/// Scales a raw evdev absolute axis coordinate from `[min, max]` to an integer
/// display pixel index `[0, display_extent - 1]` using `f64` precision and
/// round-to-nearest (eliminating truncating integer-division bias/jitter).
#[inline]
pub fn scale_abs_axis_i32(raw: i32, min: i32, max: i32, display_extent: u32) -> i32 {
    if display_extent <= 1 {
        return 0;
    }
    let target_max = (display_extent - 1) as f64;
    let span = (max as i64) - (min as i64);
    if span <= 0 {
        return (raw as f64).clamp(0.0, target_max).round() as i32;
    }
    let norm = ((raw as i64 - min as i64) as f64 / span as f64).clamp(0.0, 1.0);
    (norm * target_max).round() as i32
}

/// Scales raw `(raw_x, raw_y)` touchpanel coordinates (`ABS_MT_POSITION_X/Y`)
/// into floating-point display `(width, height)` coordinates.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn scale_touch_to_display(
    raw_x: i32,
    raw_y: i32,
    min_x: i32,
    max_x: i32,
    min_y: i32,
    max_y: i32,
    width: u32,
    height: u32,
) -> (f32, f32) {
    (
        scale_abs_axis(raw_x, min_x, max_x, width),
        scale_abs_axis(raw_y, min_y, max_y, height),
    )
}

/// Converts a Linux `input_event` `(tv_sec, tv_usec)` timestamp pair into
/// nanoseconds (`tv_sec * 1_000_000_000 + tv_usec * 1_000`).
/// Negative values are clamped to `0` to prevent wrap-around on malformed data.
#[inline]
pub const fn input_event_timestamp_ns(tv_sec: i64, tv_usec: i64) -> u64 {
    let sec = if tv_sec > 0 { tv_sec as u64 } else { 0 };
    let usec = if tv_usec > 0 { tv_usec as u64 } else { 0 };
    sec.saturating_mul(1_000_000_000)
        .saturating_add(usec.saturating_mul(1_000))
}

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

impl InputEvent {
    /// Returns this kernel event's timestamp in nanoseconds
    /// (`tv_sec * 1_000_000_000 + tv_usec * 1_000`).
    #[inline]
    pub const fn timestamp_ns(&self) -> u64 {
        input_event_timestamp_ns(self.tv_sec as i64, self.tv_usec as i64)
    }
}

/// Linux `struct input_absinfo` (`linux/input.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputAbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

/// POSIX `struct pollfd` (`poll.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollFd {
    pub fd: c_int,
    pub events: c_short,
    pub revents: c_short,
}

extern "C" {
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn ioctl(fd: c_int, request: IoctlReq, ...) -> c_int;
    fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
}

/// Raw evdev event enriched with the originating device's touch/ABS bounds.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawInputEvent {
    pub type_: u16,
    pub code: u16,
    pub value: i32,
    pub min_x: i32,
    pub max_x: i32,
    pub min_y: i32,
    pub max_y: i32,
    pub has_abs: u8,
}

/// Raw evdev event paired with its exact kernel `CLOCK_MONOTONIC` timestamp in
/// nanoseconds, emitted without motion coalescing so high-rate (e.g. 240Hz)
/// touch resamplers observe every raw sample and its true inter-sample delta.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimestampedEvent {
    pub event: RawInputEvent,
    pub timestamp_ns: u64,
}

impl RawInputEvent {
    /// Scales a raw X coordinate using this event's `min_x..=max_x` bounds
    /// into floating-point display space `[0.0, width - 1]`.
    #[inline]
    pub fn scale_x_f32(&self, raw_x: i32, width: u32) -> f32 {
        if self.has_abs == 0 {
            return (raw_x as f64).clamp(0.0, width.saturating_sub(1) as f64) as f32;
        }
        scale_abs_axis(raw_x, self.min_x, self.max_x, width)
    }

    /// Scales a raw Y coordinate using this event's `min_y..=max_y` bounds
    /// into floating-point display space `[0.0, height - 1]`.
    #[inline]
    pub fn scale_y_f32(&self, raw_y: i32, height: u32) -> f32 {
        if self.has_abs == 0 {
            return (raw_y as f64).clamp(0.0, height.saturating_sub(1) as f64) as f32;
        }
        scale_abs_axis(raw_y, self.min_y, self.max_y, height)
    }

    /// Scales a raw X coordinate using this event's `min_x..=max_x` bounds
    /// into rounded integer display pixel space `[0, width - 1]`.
    #[inline]
    pub fn scale_x_i32(&self, raw_x: i32, width: u32) -> i32 {
        if self.has_abs == 0 {
            return raw_x.clamp(0, width.saturating_sub(1) as i32);
        }
        scale_abs_axis_i32(raw_x, self.min_x, self.max_x, width)
    }

    /// Scales a raw Y coordinate using this event's `min_y..=max_y` bounds
    /// into rounded integer display pixel space `[0, height - 1]`.
    #[inline]
    pub fn scale_y_i32(&self, raw_y: i32, height: u32) -> i32 {
        if self.has_abs == 0 {
            return raw_y.clamp(0, height.saturating_sub(1) as i32);
        }
        scale_abs_axis_i32(raw_y, self.min_y, self.max_y, height)
    }
}

#[derive(Debug)]
struct EvdevEntry {
    fd: c_int,
    dev_name: String,
    friendly: String,
    min_x: i32,
    max_x: i32,
    min_y: i32,
    max_y: i32,
    has_abs: bool,
    active_slot: i32,
    last_x: Option<i32>,
    last_y: Option<i32>,
}

impl EvdevEntry {
    #[inline]
    fn wrap_event(&self, type_: u16, code: u16, value: i32) -> RawInputEvent {
        RawInputEvent {
            type_,
            code,
            value,
            min_x: self.min_x,
            max_x: self.max_x,
            min_y: self.min_y,
            max_y: self.max_y,
            has_abs: u8::from(self.has_abs),
        }
    }
}

/// Per-drain coalescer that merges consecutive pure-motion `SYN_REPORT` frames
/// on slot 0 into a single latest-coordinate frame and suppresses duplicate
/// `TouchMove` coordinates while preserving every control/key/down/up frame.
struct MotionCoalescer {
    pending_x: Option<(u16, i32)>,
    pending_y: Option<(u16, i32)>,
}

impl MotionCoalescer {
    #[inline]
    fn new() -> Self {
        Self {
            pending_x: None,
            pending_y: None,
        }
    }

    /// Flushes any coalesced motion frame into `out` if at least one axis
    /// changed relative to `entry.last_x` / `entry.last_y`.
    fn flush(&mut self, entry: &mut EvdevEntry, out: &mut Vec<RawInputEvent>) -> usize {
        let px = self.pending_x.take();
        let py = self.pending_y.take();
        if px.is_none() && py.is_none() {
            return 0;
        }

        let x_changed = matches!(px, Some((_, x)) if entry.last_x != Some(x));
        let y_changed = matches!(py, Some((_, y)) if entry.last_y != Some(y));
        if !x_changed && !y_changed {
            return 0;
        }

        let mut pushed = 0usize;
        if let Some((code, x)) = px {
            entry.last_x = Some(x);
            out.push(entry.wrap_event(EV_ABS, code, x));
            pushed += 1;
        }
        if let Some((code, y)) = py {
            entry.last_y = Some(y);
            out.push(entry.wrap_event(EV_ABS, code, y));
            pushed += 1;
        }
        out.push(entry.wrap_event(EV_SYN, SYN_REPORT, 0));
        pushed + 1
    }
}

/// Returns true if a completed `SYN_REPORT` frame consists exclusively of
/// slot-0 `EV_ABS` motion/contact-geometry events (no keys, slot switches,
/// tracking ID lifecycle changes, or `SYN_DROPPED`).
fn is_pure_slot0_motion_frame(active_slot: i32, frame: &[InputEvent]) -> bool {
    if active_slot != 0 || frame.is_empty() {
        return false;
    }
    for ev in frame {
        if ev.type_ != EV_ABS {
            return false;
        }
        if ev.code == ABS_MT_SLOT_U16 || ev.code == ABS_MT_TRACKING_ID_U16 {
            return false;
        }
    }
    true
}

/// Commits one complete `SYN_REPORT`-terminated frame for `entry`, coalescing
/// pure-motion frames and emitting control frames verbatim.
fn commit_frame(
    entry: &mut EvdevEntry,
    frame: &[InputEvent],
    coalescer: &mut MotionCoalescer,
    out: &mut Vec<RawInputEvent>,
) -> usize {
    if entry.has_abs && is_pure_slot0_motion_frame(entry.active_slot, frame) {
        for ev in frame {
            match ev.code {
                ABS_MT_POSITION_X_U16 | ABS_X_U16 => {
                    coalescer.pending_x = Some((ev.code, ev.value));
                }
                ABS_MT_POSITION_Y_U16 | ABS_Y_U16 => {
                    coalescer.pending_y = Some((ev.code, ev.value));
                }
                _ => {}
            }
        }
        return 0;
    }

    let mut pushed = coalescer.flush(entry, out);
    for ev in frame {
        if ev.type_ == EV_ABS {
            match ev.code {
                ABS_MT_SLOT_U16 => entry.active_slot = ev.value,
                ABS_MT_TRACKING_ID_U16 if entry.active_slot == 0 => {
                    if ev.value < 0 {
                        entry.last_x = None;
                        entry.last_y = None;
                    }
                }
                ABS_MT_POSITION_X_U16 | ABS_X_U16 if entry.active_slot == 0 => {
                    entry.last_x = Some(ev.value);
                }
                ABS_MT_POSITION_Y_U16 | ABS_Y_U16 if entry.active_slot == 0 => {
                    entry.last_y = Some(ev.value);
                }
                _ => {}
            }
        } else if ev.type_ == EV_SYN && ev.code == SYN_DROPPED {
            entry.last_x = None;
            entry.last_y = None;
        }
        out.push(entry.wrap_event(ev.type_, ev.code, ev.value));
        pushed += 1;
    }
    out.push(entry.wrap_event(EV_SYN, SYN_REPORT, 0));
    pushed + 1
}

/// Drains all queued `InputEvent`s from `entry.fd` cleanly until `EAGAIN`,
/// retrying on `EINTR` and never splitting a `SYN_REPORT` frame.
fn drain_entry_fd(entry: &mut EvdevEntry, out: &mut Vec<RawInputEvent>) -> usize {
    let mut written = 0usize;
    let mut evs = [InputEvent::default(); READ_BATCH_LEN];
    let ev_size = size_of::<InputEvent>();
    let mut frame_buf: Vec<InputEvent> = Vec::with_capacity(16);
    let mut coalescer = MotionCoalescer::new();

    for _ in 0..MAX_READ_BATCHES_PER_FD {
        let n = unsafe {
            read(
                entry.fd,
                evs.as_mut_ptr() as *mut c_void,
                size_of::<[InputEvent; READ_BATCH_LEN]>(),
            )
        };
        if n < 0 {
            match io::Error::last_os_error().raw_os_error() {
                Some(EINTR) => continue,
                Some(EAGAIN) => break,
                _ => break,
            }
        }
        if n < ev_size as isize {
            break;
        }

        let cnt = (n as usize) / ev_size;
        for ev in evs.iter().take(cnt) {
            if ev.type_ == EV_SYN && ev.code == SYN_REPORT {
                written += commit_frame(entry, &frame_buf, &mut coalescer, out);
                frame_buf.clear();
            } else if ev.type_ == EV_SYN && ev.code == SYN_DROPPED {
                written += coalescer.flush(entry, out);
                for pending in frame_buf.drain(..) {
                    out.push(entry.wrap_event(pending.type_, pending.code, pending.value));
                    written += 1;
                }
                entry.last_x = None;
                entry.last_y = None;
                out.push(entry.wrap_event(ev.type_, ev.code, ev.value));
                written += 1;
            } else {
                frame_buf.push(*ev);
            }
        }

        // Only honor the soft cap on a clean SYN_REPORT boundary so we never
        // split a frame or drop events already read from the kernel buffer.
        if written >= MAX_POLL_EVENTS_PER_CALL && frame_buf.is_empty() {
            break;
        }
    }

    written += coalescer.flush(entry, out);
    // If the fd ended at EAGAIN with trailing non-SYN_REPORT events (e.g., a
    // synthetic stream without SYN_REPORT), emit them without dropping.
    for trailing in frame_buf.drain(..) {
        out.push(entry.wrap_event(trailing.type_, trailing.code, trailing.value));
        written += 1;
    }

    written
}

/// Drains all queued `InputEvent`s from `entry.fd` cleanly until `EAGAIN`
/// WITHOUT motion coalescing or duplicate suppression, preserving every raw MT
/// sample alongside its exact kernel `CLOCK_MONOTONIC` timestamp in nanoseconds.
fn drain_entry_fd_timestamped(entry: &mut EvdevEntry, out: &mut Vec<TimestampedEvent>) -> usize {
    if entry.fd < 0 {
        return 0;
    }

    let mut written = 0usize;
    let mut evs = [InputEvent::default(); READ_BATCH_LEN];
    let ev_size = size_of::<InputEvent>();
    let mut in_frame = false;

    for _ in 0..MAX_READ_BATCHES_PER_FD {
        let n = unsafe {
            read(
                entry.fd,
                evs.as_mut_ptr() as *mut c_void,
                size_of::<[InputEvent; READ_BATCH_LEN]>(),
            )
        };
        if n < 0 {
            match io::Error::last_os_error().raw_os_error() {
                Some(EINTR) => continue,
                Some(EAGAIN) => break,
                _ => break,
            }
        }
        if n < ev_size as isize {
            break;
        }

        let cnt = (n as usize) / ev_size;
        for ev in evs.iter().take(cnt) {
            if ev.type_ == EV_ABS {
                match ev.code {
                    ABS_MT_SLOT_U16 => entry.active_slot = ev.value,
                    ABS_MT_TRACKING_ID_U16 if entry.active_slot == 0 => {
                        if ev.value < 0 {
                            entry.last_x = None;
                            entry.last_y = None;
                        }
                    }
                    ABS_MT_POSITION_X_U16 | ABS_X_U16 if entry.active_slot == 0 => {
                        entry.last_x = Some(ev.value);
                    }
                    ABS_MT_POSITION_Y_U16 | ABS_Y_U16 if entry.active_slot == 0 => {
                        entry.last_y = Some(ev.value);
                    }
                    _ => {}
                }
                in_frame = true;
            } else if ev.type_ == EV_SYN && ev.code == SYN_REPORT {
                in_frame = false;
            } else if ev.type_ == EV_SYN && ev.code == SYN_DROPPED {
                entry.last_x = None;
                entry.last_y = None;
                in_frame = false;
            } else {
                in_frame = true;
            }

            out.push(TimestampedEvent {
                event: entry.wrap_event(ev.type_, ev.code, ev.value),
                timestamp_ns: ev.timestamp_ns(),
            });
            written += 1;
        }

        // Only honor the soft cap on a clean SYN_REPORT boundary so we never
        // split a frame or drop events already read from the kernel buffer.
        if written >= MAX_POLL_EVENTS_PER_CALL && !in_frame {
            break;
        }
    }

    written
}

/// Collection of open non-blocking `/dev/input/event*` file descriptors.
#[derive(Debug, Default)]
pub struct EvdevDevices {
    entries: Vec<EvdevEntry>,
}

impl EvdevDevices {
    /// Opens all currently available `/dev/input/event*` devices.
    pub fn open_all() -> Self {
        let mut devs = Self {
            entries: Vec::new(),
        };
        devs.rescan();
        devs
    }

    /// Scans `/dev/input` for newly attached `event*` nodes up to `MAX_EVDEV_FDS`.
    /// Returns the total number of open evdev descriptors.
    pub fn rescan(&mut self) -> usize {
        let Ok(read_dir) = fs::read_dir("/dev/input") else {
            return self.entries.len();
        };

        for dir_entry in read_dir.flatten() {
            if self.entries.len() >= MAX_EVDEV_FDS {
                break;
            }
            let file_name = dir_entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if !name_str.starts_with("event") {
                continue;
            }
            if self.already_open(name_str) {
                continue;
            }

            let full_path = format!("/dev/input/{name_str}");
            let Ok(c_path) = CString::new(full_path) else {
                continue;
            };

            let fd = unsafe { open(c_path.as_ptr(), O_RDONLY | O_NONBLOCK | O_CLOEXEC) };
            if fd < 0 {
                continue;
            }

            // Switch kernel event timestamps to CLOCK_MONOTONIC for sub-ms VSync
            // resampling; virtual/legacy devices that don't support EVIOCSCLOCKID
            // fail gracefully and are ignored.
            set_clock_monotonic(fd);

            let friendly = query_device_name(fd).unwrap_or_else(|| name_str.to_owned());
            let (min_x, max_x, min_y, max_y, has_abs) = query_abs_bounds(fd);

            self.entries.push(EvdevEntry {
                fd,
                dev_name: name_str.to_owned(),
                friendly,
                min_x,
                max_x,
                min_y,
                max_y,
                has_abs,
                active_slot: 0,
                last_x: None,
                last_y: None,
            });
        }

        self.entries.len()
    }

    /// Returns `(device_count, touch_max_x, touch_max_y)`, preferring devices
    /// whose friendly name contains `"Touch"`, `"touch"`, or `"NVT"`.
    pub fn diagnostics(&self) -> (usize, i32, i32) {
        let mut touch_max_x = 0;
        let mut touch_max_y = 0;
        for entry in &self.entries {
            if entry.has_abs {
                touch_max_x = entry.max_x;
                touch_max_y = entry.max_y;
                if entry.friendly.contains("Touch")
                    || entry.friendly.contains("touch")
                    || entry.friendly.contains("NVT")
                {
                    break;
                }
            }
        }
        (self.entries.len(), touch_max_x, touch_max_y)
    }

    /// Waits up to `timeout_ms` for any open evdev fd to become readable,
    /// populating `pfds[..count]` and returning `(count, poll_rc)`.
    fn wait_ready(&self, timeout_ms: i32, pfds: &mut [PollFd; MAX_EVDEV_FDS]) -> (usize, c_int) {
        if self.entries.is_empty() {
            if timeout_ms > 0 {
                let capped = timeout_ms.min(250) as u64;
                thread::sleep(Duration::from_millis(capped));
            }
            return (0, 0);
        }

        let count = self.entries.len().min(MAX_EVDEV_FDS);
        for (slot, entry) in pfds.iter_mut().zip(self.entries.iter()).take(count) {
            slot.fd = entry.fd;
            slot.events = POLLIN;
            slot.revents = 0;
        }

        let deadline = if timeout_ms > 0 {
            Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
        } else {
            None
        };

        let ready = loop {
            let rem_ms = match deadline {
                Some(end) => {
                    let now = Instant::now();
                    if now >= end {
                        0
                    } else {
                        end.duration_since(now).as_millis().min(i32::MAX as u128) as i32
                    }
                }
                None => timeout_ms,
            };
            let rc = unsafe { poll(pfds.as_mut_ptr(), count as NfdsT, rem_ms) };
            if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                if deadline.is_some() && rem_ms == 0 {
                    break 0;
                }
                continue;
            }
            break rc;
        };

        (count, ready)
    }

    /// Polls all open evdev fds for up to `timeout_ms` milliseconds, draining
    /// all queued `input_event` structs cleanly on `EAGAIN` without dropping
    /// `SYN_REPORT` frames or emitting duplicate/stale `TouchMove` coordinates.
    pub fn poll(&mut self, timeout_ms: i32, out: &mut Vec<RawInputEvent>) -> usize {
        let mut pfds = [PollFd::default(); MAX_EVDEV_FDS];
        let (count, ready) = self.wait_ready(timeout_ms, &mut pfds);
        if ready <= 0 {
            return 0;
        }

        let mut written = 0usize;
        let mut any_closed = false;
        for (pfd, entry) in pfds.iter().zip(self.entries.iter_mut()).take(count) {
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
                if entry.fd >= 0 {
                    unsafe {
                        let _ = close(entry.fd);
                    }
                    entry.fd = -1;
                    any_closed = true;
                }
                continue;
            }
            if (pfd.revents & POLLIN) == 0 {
                continue;
            }
            written += drain_entry_fd(entry, out);
        }
        if any_closed {
            self.entries.retain(|e| e.fd >= 0);
        }

        written
    }

    /// Alias for [`EvdevDevices::poll`] that drains all queued `input_event`
    /// structs cleanly on `EAGAIN` without dropping `SYN_REPORT` frames.
    #[inline]
    pub fn poll_events(&mut self, timeout_ms: i32, out: &mut Vec<RawInputEvent>) -> usize {
        self.poll(timeout_ms, out)
    }

    /// Polls all open evdev fds for up to `timeout_ms` milliseconds and returns
    /// every raw, non-coalesced `input_event` paired with its exact kernel
    /// `CLOCK_MONOTONIC` timestamp in nanoseconds.
    pub fn poll_timestamped(&mut self, timeout_ms: i32) -> Vec<TimestampedEvent> {
        let mut pfds = [PollFd::default(); MAX_EVDEV_FDS];
        let (count, ready) = self.wait_ready(timeout_ms, &mut pfds);
        if ready <= 0 {
            return Vec::new();
        }

        let mut out = Vec::with_capacity(64);
        let mut any_closed = false;
        for (pfd, entry) in pfds.iter().zip(self.entries.iter_mut()).take(count) {
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 {
                if entry.fd >= 0 {
                    unsafe {
                        let _ = close(entry.fd);
                    }
                    entry.fd = -1;
                    any_closed = true;
                }
                continue;
            }
            if (pfd.revents & POLLIN) == 0 {
                continue;
            }
            let _ = drain_entry_fd_timestamped(entry, &mut out);
        }
        if any_closed {
            self.entries.retain(|e| e.fd >= 0);
        }
        out
    }

    /// Immediately drains all currently queued `input_event` structs from every
    /// open evdev fd without blocking and without motion coalescing, returning
    /// every raw MT sample with its exact kernel `CLOCK_MONOTONIC` timestamp.
    pub fn drain_timestamped(&mut self) -> Vec<TimestampedEvent> {
        let mut out = Vec::with_capacity(64);
        for entry in &mut self.entries {
            let _ = drain_entry_fd_timestamped(entry, &mut out);
        }
        out
    }

    fn already_open(&self, dev_name: &str) -> bool {
        self.entries.iter().any(|e| e.dev_name == dev_name)
    }
}

impl Drop for EvdevDevices {
    fn drop(&mut self) {
        for entry in &mut self.entries {
            if entry.fd >= 0 {
                unsafe {
                    let _ = close(entry.fd);
                }
                entry.fd = -1;
            }
        }
    }
}

fn set_clock_monotonic(fd: c_int) {
    let clock_id: c_int = CLOCK_MONOTONIC as c_int;
    unsafe {
        let _ = ioctl(fd, EVIOCSCLOCKID as IoctlReq, &clock_id as *const c_int);
    }
}

fn query_device_name(fd: c_int) -> Option<String> {
    let mut buf = [0u8; 64];
    let req = eviocgname((buf.len() - 1) as u32) as IoctlReq;
    let ret = unsafe { ioctl(fd, req, buf.as_mut_ptr()) };
    if ret < 0 {
        return None;
    }
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..nul_pos]).into_owned())
}

fn query_abs_bounds(fd: c_int) -> (i32, i32, i32, i32, bool) {
    let mut ax: InputAbsInfo = unsafe { zeroed() };
    let mut ay: InputAbsInfo = unsafe { zeroed() };

    let mt_x_ok = unsafe {
        ioctl(
            fd,
            eviocgabs(ABS_MT_POSITION_X) as IoctlReq,
            &mut ax as *mut InputAbsInfo,
        )
    } == 0;
    let mt_y_ok = unsafe {
        ioctl(
            fd,
            eviocgabs(ABS_MT_POSITION_Y) as IoctlReq,
            &mut ay as *mut InputAbsInfo,
        )
    } == 0;

    if mt_x_ok && ax.maximum > ax.minimum && mt_y_ok && ay.maximum > ay.minimum {
        return (ax.minimum, ax.maximum, ay.minimum, ay.maximum, true);
    }

    let abs_x_ok = unsafe {
        ioctl(
            fd,
            eviocgabs(ABS_X) as IoctlReq,
            &mut ax as *mut InputAbsInfo,
        )
    } == 0;
    let abs_y_ok = unsafe {
        ioctl(
            fd,
            eviocgabs(ABS_Y) as IoctlReq,
            &mut ay as *mut InputAbsInfo,
        )
    } == 0;

    if abs_x_ok && ax.maximum > ax.minimum && abs_y_ok && ay.maximum > ay.minimum {
        return (ax.minimum, ax.maximum, ay.minimum, ay.maximum, true);
    }

    (0, 0, 0, 0, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of};

    const F_SETFL: c_int = 4;

    extern "C" {
        fn pipe(fds: *mut c_int) -> c_int;
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    }

    fn make_ev(type_: u16, code: u16, value: i32) -> InputEvent {
        InputEvent {
            tv_sec: 0,
            tv_usec: 0,
            type_,
            code,
            value,
        }
    }

    fn write_events(fd: c_int, evs: &[InputEvent]) {
        let bytes = evs.len() * size_of::<InputEvent>();
        let n = unsafe { write(fd, evs.as_ptr() as *const c_void, bytes) };
        assert_eq!(n as usize, bytes);
    }

    fn create_nonblock_pipe() -> (c_int, c_int) {
        let mut fds = [0 as c_int; 2];
        assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { fcntl(fds[0], F_SETFL, O_NONBLOCK) }, 0);
        (fds[0], fds[1])
    }

    #[test]
    fn input_event_layout_64bit() {
        assert_eq!(size_of::<InputEvent>(), 24);
        assert_eq!(align_of::<InputEvent>(), 8);
        assert_eq!(offset_of!(InputEvent, tv_sec), 0);
        assert_eq!(offset_of!(InputEvent, tv_usec), 8);
        assert_eq!(offset_of!(InputEvent, type_), 16);
        assert_eq!(offset_of!(InputEvent, code), 18);
        assert_eq!(offset_of!(InputEvent, value), 20);
    }

    #[test]
    fn input_absinfo_and_pollfd_sizes() {
        assert_eq!(size_of::<InputAbsInfo>(), 24);
        assert_eq!(align_of::<InputAbsInfo>(), 4);
        assert_eq!(size_of::<PollFd>(), 8);
        assert_eq!(align_of::<PollFd>(), 4);
    }

    #[test]
    fn evdev_ioctl_numbers_match_linux_uapi() {
        assert_eq!(eviocgname(63), 0x803f_4506);
        assert_eq!(eviocgabs(ABS_X), 0x8018_4540);
        assert_eq!(eviocgabs(ABS_Y), 0x8018_4541);
        assert_eq!(eviocgabs(ABS_MT_POSITION_X), 0x8018_4575);
        assert_eq!(eviocgabs(ABS_MT_POSITION_Y), 0x8018_4576);
    }

    #[test]
    fn raw_input_event_default_and_size() {
        let ev = RawInputEvent::default();
        assert_eq!(ev.type_, 0);
        assert_eq!(ev.code, 0);
        assert_eq!(ev.value, 0);
        assert_eq!(ev.has_abs, 0);
        assert_eq!(size_of::<RawInputEvent>(), 28);
    }

    #[test]
    fn diagnostics_prefers_touch_device() {
        let devs = EvdevDevices {
            entries: vec![
                EvdevEntry {
                    fd: -1,
                    dev_name: "event0".into(),
                    friendly: "gpio-keys".into(),
                    min_x: 0,
                    max_x: 0,
                    min_y: 0,
                    max_y: 0,
                    has_abs: false,
                    active_slot: 0,
                    last_x: None,
                    last_y: None,
                },
                EvdevEntry {
                    fd: -1,
                    dev_name: "event1".into(),
                    friendly: "NVTCapacitiveTouchScreen".into(),
                    min_x: 0,
                    max_x: 1279,
                    min_y: 0,
                    max_y: 2771,
                    has_abs: true,
                    active_slot: 0,
                    last_x: None,
                    last_y: None,
                },
                EvdevEntry {
                    fd: -1,
                    dev_name: "event2".into(),
                    friendly: "generic-abs".into(),
                    min_x: 0,
                    max_x: 500,
                    min_y: 0,
                    max_y: 500,
                    has_abs: true,
                    active_slot: 0,
                    last_x: None,
                    last_y: None,
                },
            ],
        };
        assert_eq!(devs.diagnostics(), (3, 1279, 2771));
    }

    #[test]
    fn poll_events_drains_eagain_coalesces_stale_moves_and_keeps_syn_report() {
        let (rfd, wfd) = create_nonblock_pipe();
        let mut devs = EvdevDevices {
            entries: vec![EvdevEntry {
                fd: rfd,
                dev_name: "event1".into(),
                friendly: "NVTCapacitiveTouchScreen".into(),
                min_x: 0,
                max_x: 1279,
                min_y: 0,
                max_y: 2771,
                has_abs: true,
                active_slot: 0,
                last_x: None,
                last_y: None,
            }],
        };

        // Frame 1: TouchDown (100, 200)
        // Frame 2: Duplicate TouchMove (100, 200)
        // Frame 3: Stale TouchMove (110, 215)
        // Frame 4: Latest TouchMove (125, unchanged Y=215)
        // Frame 5: TouchUp
        let stream = [
            make_ev(EV_ABS, ABS_MT_TRACKING_ID_U16, 7),
            make_ev(EV_ABS, ABS_MT_POSITION_X_U16, 100),
            make_ev(EV_ABS, ABS_MT_POSITION_Y_U16, 200),
            make_ev(EV_SYN, SYN_REPORT, 0),
            make_ev(EV_ABS, ABS_MT_POSITION_X_U16, 100),
            make_ev(EV_ABS, ABS_MT_POSITION_Y_U16, 200),
            make_ev(EV_SYN, SYN_REPORT, 0),
            make_ev(EV_ABS, ABS_MT_POSITION_X_U16, 110),
            make_ev(EV_ABS, ABS_MT_POSITION_Y_U16, 215),
            make_ev(EV_SYN, SYN_REPORT, 0),
            make_ev(EV_ABS, ABS_MT_POSITION_X_U16, 125),
            make_ev(EV_SYN, SYN_REPORT, 0),
            make_ev(EV_ABS, ABS_MT_TRACKING_ID_U16, -1),
            make_ev(EV_SYN, SYN_REPORT, 0),
        ];
        write_events(wfd, &stream);

        let mut out = Vec::new();
        let n = devs.poll_events(0, &mut out);
        assert_eq!(n, out.len());

        // Expect exactly 3 SYN_REPORT frames:
        // 1) TouchDown (tracking=7, x=100, y=200, SYN_REPORT)
        // 2) Coalesced TouchMove (x=125, y=215, SYN_REPORT) — no stale 110 or duplicate 100
        // 3) TouchUp (tracking=-1, SYN_REPORT)
        let summary: Vec<(u16, u16, i32)> =
            out.iter().map(|e| (e.type_, e.code, e.value)).collect();
        assert_eq!(
            summary,
            vec![
                (EV_ABS, ABS_MT_TRACKING_ID_U16, 7),
                (EV_ABS, ABS_MT_POSITION_X_U16, 100),
                (EV_ABS, ABS_MT_POSITION_Y_U16, 200),
                (EV_SYN, SYN_REPORT, 0),
                (EV_ABS, ABS_MT_POSITION_X_U16, 125),
                (EV_ABS, ABS_MT_POSITION_Y_U16, 215),
                (EV_SYN, SYN_REPORT, 0),
                (EV_ABS, ABS_MT_TRACKING_ID_U16, -1),
                (EV_SYN, SYN_REPORT, 0),
            ]
        );

        // Pipe is now completely drained; a second poll returns 0 cleanly on EAGAIN.
        out.clear();
        assert_eq!(devs.poll_events(0, &mut out), 0);
        assert!(out.is_empty());

        unsafe {
            let _ = close(wfd);
        }
    }

    #[test]
    fn poll_events_suppresses_duplicate_touchmove_across_polls() {
        let (rfd, wfd) = create_nonblock_pipe();
        let mut devs = EvdevDevices {
            entries: vec![EvdevEntry {
                fd: rfd,
                dev_name: "event1".into(),
                friendly: "Touch".into(),
                min_x: 0,
                max_x: 1000,
                min_y: 0,
                max_y: 2000,
                has_abs: true,
                active_slot: 0,
                last_x: None,
                last_y: None,
            }],
        };

        write_events(
            wfd,
            &[
                make_ev(EV_ABS, ABS_MT_TRACKING_ID_U16, 1),
                make_ev(EV_ABS, ABS_MT_POSITION_X_U16, 400),
                make_ev(EV_ABS, ABS_MT_POSITION_Y_U16, 800),
                make_ev(EV_SYN, SYN_REPORT, 0),
            ],
        );
        let mut out = Vec::new();
        assert_eq!(devs.poll_events(0, &mut out), 4);

        // Next poll sends identical coordinates -> suppressed.
        write_events(
            wfd,
            &[
                make_ev(EV_ABS, ABS_MT_POSITION_X_U16, 400),
                make_ev(EV_ABS, ABS_MT_POSITION_Y_U16, 800),
                make_ev(EV_SYN, SYN_REPORT, 0),
            ],
        );
        out.clear();
        assert_eq!(devs.poll_events(0, &mut out), 0);

        unsafe {
            let _ = close(wfd);
        }
    }

    #[test]
    fn scale_abs_axis_uses_floating_point_precision_without_integer_jitter() {
        // High-res touchpanel (0..=4095) -> 1280x2772 display
        let (x0, y0) = scale_touch_to_display(0, 0, 0, 4095, 0, 4095, 1280, 2772);
        assert_eq!(x0, 0.0);
        assert_eq!(y0, 0.0);

        let (x_max, y_max) = scale_touch_to_display(4095, 4095, 0, 4095, 0, 4095, 1280, 2772);
        assert!((x_max - 1279.0).abs() < 1e-4);
        assert!((y_max - 2771.0).abs() < 1e-4);

        // Midpoint: 2048/4095 * 1279 = 639.656... -> rounds to 640 (integer div would truncate to 639)
        let mid_f = scale_abs_axis(2048, 0, 4095, 1280);
        assert!((mid_f - 639.6562).abs() < 1e-3);
        assert_eq!(scale_abs_axis_i32(2048, 0, 4095, 1280), 640);

        // Non-zero minimum bound and clamping out-of-range values
        assert_eq!(scale_abs_axis_i32(-50, 100, 1100, 1001), 0);
        assert_eq!(scale_abs_axis_i32(1500, 100, 1100, 1001), 1000);
        assert_eq!(scale_abs_axis_i32(600, 100, 1100, 1001), 500);

        // RawInputEvent convenience methods
        let raw = RawInputEvent {
            type_: EV_ABS,
            code: ABS_MT_POSITION_X_U16,
            value: 2048,
            min_x: 0,
            max_x: 4095,
            min_y: 0,
            max_y: 4095,
            has_abs: 1,
        };
        assert_eq!(raw.scale_x_i32(2048, 1280), 640);
        assert!((raw.scale_y_f32(2048, 2772) - 1385.8384).abs() < 1e-2);
    }

    fn make_ev_ts(tv_sec: c_long, tv_usec: c_long, type_: u16, code: u16, value: i32) -> InputEvent {
        InputEvent {
            tv_sec,
            tv_usec,
            type_,
            code,
            value,
        }
    }

    #[test]
    fn eviocsclockid_constant_matches_linux_uapi() {
        assert_eq!(CLOCK_MONOTONIC, 1);
        assert_eq!(EVIOCSCLOCKID, 0x4004_45a0);

        // Calling set_clock_monotonic on a non-evdev fd (pipe) must fail
        // gracefully without panicking.
        let (rfd, wfd) = create_nonblock_pipe();
        set_clock_monotonic(rfd);
        unsafe {
            let _ = close(rfd);
            let _ = close(wfd);
        }
    }

    #[test]
    fn input_event_timestamp_conversion_to_nanoseconds() {
        assert_eq!(input_event_timestamp_ns(0, 0), 0);
        assert_eq!(input_event_timestamp_ns(1, 0), 1_000_000_000);
        assert_eq!(input_event_timestamp_ns(0, 4_167), 4_167_000);
        assert_eq!(
            input_event_timestamp_ns(123_456, 789_012),
            123_456_789_012_000
        );
        // Negative timestamps clamp cleanly to 0 instead of wrapping.
        assert_eq!(input_event_timestamp_ns(-5, 500), 500_000);
        assert_eq!(input_event_timestamp_ns(2, -100), 2_000_000_000);

        let ev = make_ev_ts(42, 123_456, EV_ABS, ABS_MT_POSITION_X_U16, 512);
        assert_eq!(ev.timestamp_ns(), 42_123_456_000);
    }

    #[test]
    fn drain_timestamped_preserves_every_raw_240hz_sample_without_coalescing() {
        let (rfd, wfd) = create_nonblock_pipe();
        let mut devs = EvdevDevices {
            entries: vec![EvdevEntry {
                fd: rfd,
                dev_name: "event1".into(),
                friendly: "NVTCapacitiveTouchScreen".into(),
                min_x: 0,
                max_x: 1279,
                min_y: 0,
                max_y: 2771,
                has_abs: true,
                active_slot: 0,
                last_x: None,
                last_y: None,
            }],
        };

        // Four consecutive 240Hz (~4.167ms) MT frames including a duplicate
        // coordinate and intermediate motion points that poll_events would coalesce.
        let t0_us = 100_000;
        let t1_us = 104_167;
        let t2_us = 108_333;
        let t3_us = 112_500;
        let stream = [
            make_ev_ts(10, t0_us, EV_ABS, ABS_MT_TRACKING_ID_U16, 1),
            make_ev_ts(10, t0_us, EV_ABS, ABS_MT_POSITION_X_U16, 100),
            make_ev_ts(10, t0_us, EV_ABS, ABS_MT_POSITION_Y_U16, 200),
            make_ev_ts(10, t0_us, EV_SYN, SYN_REPORT, 0),
            // Duplicate coordinate sample — must still be preserved for velocity/dwell!
            make_ev_ts(10, t1_us, EV_ABS, ABS_MT_POSITION_X_U16, 100),
            make_ev_ts(10, t1_us, EV_ABS, ABS_MT_POSITION_Y_U16, 200),
            make_ev_ts(10, t1_us, EV_SYN, SYN_REPORT, 0),
            // Intermediate motion sample — must NOT be coalesced away!
            make_ev_ts(10, t2_us, EV_ABS, ABS_MT_POSITION_X_U16, 120),
            make_ev_ts(10, t2_us, EV_ABS, ABS_MT_POSITION_Y_U16, 230),
            make_ev_ts(10, t2_us, EV_SYN, SYN_REPORT, 0),
            // Latest motion sample
            make_ev_ts(10, t3_us, EV_ABS, ABS_MT_POSITION_X_U16, 145),
            make_ev_ts(10, t3_us, EV_ABS, ABS_MT_POSITION_Y_U16, 265),
            make_ev_ts(10, t3_us, EV_SYN, SYN_REPORT, 0),
        ];
        write_events(wfd, &stream);

        let drained = devs.drain_timestamped();
        assert_eq!(drained.len(), stream.len());

        let expected: Vec<(u16, u16, i32, u64)> = stream
            .iter()
            .map(|e| (e.type_, e.code, e.value, e.timestamp_ns()))
            .collect();
        let actual: Vec<(u16, u16, i32, u64)> = drained
            .iter()
            .map(|e| (e.event.type_, e.event.code, e.event.value, e.timestamp_ns))
            .collect();
        assert_eq!(actual, expected);

        // Verify per-frame timestamps and device ABS bounds propagation.
        assert_eq!(drained[0].timestamp_ns, 10_100_000_000);
        assert_eq!(drained[4].timestamp_ns, 10_104_167_000);
        assert_eq!(drained[7].timestamp_ns, 10_108_333_000);
        assert_eq!(drained[10].timestamp_ns, 10_112_500_000);
        assert_eq!(drained[7].event.max_x, 1279);
        assert_eq!(drained[7].event.max_y, 2771);
        assert_eq!(drained[7].event.has_abs, 1);

        // Pipe is now completely drained; subsequent drain returns empty cleanly.
        assert!(devs.drain_timestamped().is_empty());

        unsafe {
            let _ = close(wfd);
        }
    }

    #[test]
    fn poll_timestamped_preserves_uncoalesced_samples_and_timestamps() {
        let (rfd, wfd) = create_nonblock_pipe();
        let mut devs = EvdevDevices {
            entries: vec![EvdevEntry {
                fd: rfd,
                dev_name: "event1".into(),
                friendly: "Touch".into(),
                min_x: 0,
                max_x: 1000,
                min_y: 0,
                max_y: 2000,
                has_abs: true,
                active_slot: 0,
                last_x: None,
                last_y: None,
            }],
        };

        let stream = [
            make_ev_ts(5, 1_000, EV_ABS, ABS_MT_POSITION_X_U16, 300),
            make_ev_ts(5, 1_000, EV_SYN, SYN_REPORT, 0),
            make_ev_ts(5, 5_167, EV_ABS, ABS_MT_POSITION_X_U16, 350),
            make_ev_ts(5, 5_167, EV_SYN, SYN_REPORT, 0),
        ];
        write_events(wfd, &stream);

        let polled = devs.poll_timestamped(10);
        assert_eq!(polled.len(), 4);
        assert_eq!(polled[0].event.value, 300);
        assert_eq!(polled[0].timestamp_ns, 5_001_000_000);
        assert_eq!(polled[2].event.value, 350);
        assert_eq!(polled[2].timestamp_ns, 5_005_167_000);

        // Next non-blocking poll returns empty.
        assert!(devs.poll_timestamped(0).is_empty());

        unsafe {
            let _ = close(wfd);
        }
    }
}
