// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-crate POSIX/Linux/Android syscall primitives for Yasvara QSH Sensors Stack.
//!
//! Uses direct `extern "C"` libc bindings so host `cargo test --offline` and Soong
//! `rust_ffi_static` require zero third-party crates.

#![allow(dead_code, non_camel_case_types)]

#[cfg(target_os = "android")]
use std::ffi::c_char;
use std::ffi::{c_int, c_long, c_ulong, c_void};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};

pub const AF_UNIX: c_int = 1;
pub const AF_QIPCRTR: c_int = 42;

pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_NONBLOCK: c_int = 0o0004000;
pub const SOCK_CLOEXEC: c_int = 0o2000000;

pub const SOL_SOCKET: c_int = 1;
pub const SO_RCVBUF: c_int = 8;
pub const SO_RCVTIMEO: c_int = 20;

pub const MSG_DONTWAIT: c_int = 0x40;
pub const MSG_NOSIGNAL: c_int = 0x4000;

pub const EPOLL_CLOEXEC: c_int = 0o2000000;
pub const EPOLL_CTL_ADD: c_int = 1;
pub const EPOLL_CTL_DEL: c_int = 2;
pub const EPOLL_CTL_MOD: c_int = 3;
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;

pub const POLLIN: i16 = 0x001;
pub const POLLOUT: i16 = 0x004;
pub const POLLERR: i16 = 0x008;
pub const POLLHUP: i16 = 0x010;

pub const EFD_NONBLOCK: c_int = 0o0004000;
pub const EFD_CLOEXEC: c_int = 0o2000000;

pub const EINTR: c_int = 4;
pub const EAGAIN: c_int = 11;
pub const ENODEV: c_int = 19;
pub const EINVAL: c_int = 22;
pub const ETIMEDOUT: c_int = 110;

pub const CLOCK_MONOTONIC: c_int = 1;
pub const CLOCK_BOOTTIME: c_int = 7;

#[cfg(target_os = "android")]
const ANDROID_LOG_DEBUG: c_int = 3;
#[cfg(target_os = "android")]
const ANDROID_LOG_INFO: c_int = 4;
#[cfg(target_os = "android")]
const ANDROID_LOG_WARN: c_int = 5;
#[cfg(target_os = "android")]
const ANDROID_LOG_ERROR: c_int = 6;

static VERBOSE_LOG: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn set_verbose_logging(enabled: bool) {
    VERBOSE_LOG.store(enabled, Ordering::Release);
}

#[inline]
pub fn is_verbose_logging() -> bool {
    VERBOSE_LOG.load(Ordering::Acquire)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TimeVal {
    pub tv_sec: c_long,
    pub tv_usec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Timespec {
    pub tv_sec: c_long,
    pub tv_nsec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[cfg(not(target_arch = "x86_64"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrUn {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

extern "C" {
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    pub fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    pub fn getsockname(fd: c_int, addr: *mut c_void, len: *mut u32) -> c_int;
    pub fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    pub fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    pub fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;
    pub fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn close(fd: c_int) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn epoll_create1(flags: c_int) -> c_int;
    pub fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
    pub fn epoll_wait(
        epfd: c_int,
        events: *mut EpollEvent,
        maxevents: c_int,
        timeout: c_int,
    ) -> c_int;
    pub fn eventfd(initval: u32, flags: c_int) -> c_int;
    pub fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;

    #[cfg(target_os = "android")]
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;

    #[cfg(target_os = "android")]
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

#[inline]
pub fn last_errno() -> c_int {
    #[cfg(target_os = "android")]
    // SAFETY: `__errno` returns a valid thread-local pointer on Bionic.
    unsafe {
        *__errno()
    }
    #[cfg(not(target_os = "android"))]
    // SAFETY: `__errno_location` returns a valid thread-local pointer on glibc/musl.
    unsafe {
        *__errno_location()
    }
}

/// Returns `CLOCK_BOOTTIME` in nanoseconds (same timebase as `android::elapsedRealtimeNano()`).
#[inline]
pub fn clock_boottime_ns() -> i64 {
    let mut ts = Timespec::default();
    // SAFETY: `ts` is a valid stack `Timespec`.
    unsafe {
        let _ = clock_gettime(CLOCK_BOOTTIME, &mut ts);
    }
    ts.tv_sec
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec)
}

/// Reads an Android system property (`__system_property_get`), or falls back to
/// `YASVARA_PROP_<name>` on host builds.
pub fn get_property(name: &str) -> Option<String> {
    #[cfg(target_os = "android")]
    {
        use std::ffi::{CStr, CString};
        let c_name = CString::new(name).ok()?;
        let mut buf = [0u8; 92];
        // SAFETY: `c_name` is NUL-terminated and `buf` holds `PROP_VALUE_MAX` (92) bytes.
        let len = unsafe { __system_property_get(c_name.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
        if len > 0 {
            let s = CStr::from_bytes_until_nul(&buf).ok()?.to_str().ok()?;
            return Some(s.to_owned());
        }
        None
    }
    #[cfg(not(target_os = "android"))]
    {
        let key = format!("YASVARA_PROP_{}", name.replace('.', "_"));
        std::env::var(key).ok()
    }
}

pub fn get_property_bool(name: &str, default_val: bool) -> bool {
    match get_property(name).as_deref() {
        Some("1" | "true" | "TRUE" | "y" | "yes" | "on") => true,
        Some("0" | "false" | "FALSE" | "n" | "no" | "off") => false,
        _ => default_val,
    }
}

/// Returns true if `ro.vendor.qc_aon_presence` is set to a non-zero value.
/// On `onyx` this returns `false`.
pub fn is_qsh_glink_supported() -> bool {
    match get_property("ro.vendor.qc_aon_presence") {
        Some(v) => v.trim().parse::<i32>().map(|n| n != 0).unwrap_or(false),
        None => false,
    }
}

/// RAII file descriptor wrapper.
#[derive(Debug)]
pub struct OwnedFd(RawFd);

impl OwnedFd {
    #[inline]
    pub fn from_raw(fd: RawFd) -> Option<Self> {
        if fd >= 0 {
            Some(Self(fd))
        } else {
            None
        }
    }

    #[inline]
    pub fn as_raw(&self) -> RawFd {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an owned valid file descriptor.
            unsafe {
                let _ = close(self.0);
            }
            self.0 = -1;
        }
    }
}

/// RAII non-blocking Linux `eventfd` wakeup primitive.
#[derive(Debug)]
pub struct EventFd(OwnedFd);

impl EventFd {
    pub fn new() -> Result<Self, i32> {
        // SAFETY: `eventfd` creates a new non-blocking CLOEXEC eventfd.
        let raw = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
        OwnedFd::from_raw(raw).map(Self).ok_or_else(last_errno)
    }

    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw()
    }

    #[inline]
    pub fn signal(&self) {
        let one: u64 = 1;
        // SAFETY: writing 8 bytes to a valid eventfd.
        unsafe {
            let _ = write(self.0.as_raw(), (&one as *const u64).cast(), 8);
        }
    }

    #[inline]
    pub fn drain(&self) {
        let mut val: u64 = 0;
        // SAFETY: reading 8 bytes from a valid non-blocking eventfd.
        unsafe {
            while read(self.0.as_raw(), (&mut val as *mut u64).cast(), 8) > 0 {}
        }
    }
}

/// Best-effort non-blocking notification to `/dev/socket/audio_holder_socket_0`
/// for Xiaomi `holder` sensor parity; silently ignored if absent or denied.
pub fn notify_audio_holder_socket(state: f32) {
    let path = b"/dev/socket/audio_holder_socket_0";
    // SAFETY: standard POSIX Unix datagram/stream connect attempt with O_NONBLOCK.
    let raw = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    let Some(fd) = OwnedFd::from_raw(raw) else {
        return;
    };
    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    addr.sun_path[..path.len()].copy_from_slice(path);
    let addr_len = (2 + path.len() + 1) as u32;
    // SAFETY: `addr` is properly populated with NUL-terminated path.
    let rc = unsafe { connect(fd.as_raw(), (&addr as *const SockAddrUn).cast(), addr_len) };
    if rc == 0 {
        let val = state as i32;
        let payload = val.to_le_bytes();
        // SAFETY: `fd` is connected; `MSG_DONTWAIT | MSG_NOSIGNAL` avoids blocking/SIGPIPE.
        unsafe {
            let _ = send(
                fd.as_raw(),
                payload.as_ptr().cast(),
                payload.len(),
                MSG_DONTWAIT | MSG_NOSIGNAL,
            );
        }
    }
}

#[cfg(target_os = "android")]
fn write_android_log(prio: c_int, msg: &str) {
    let mut buf = [0u8; 512];
    let n = msg.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&msg.as_bytes()[..n]);
    buf[n] = 0;
    // SAFETY: both tag and message buffer are NUL-terminated valid C strings.
    unsafe {
        let _ = __android_log_write(
            prio,
            b"yasvara-qsh\0".as_ptr() as *const c_char,
            buf.as_ptr() as *const c_char,
        );
    }
}

#[inline]
pub fn log_info(msg: &str) {
    #[cfg(target_os = "android")]
    write_android_log(ANDROID_LOG_INFO, msg);
    #[cfg(not(target_os = "android"))]
    let _ = msg;
}

#[inline]
pub fn log_warn(msg: &str) {
    #[cfg(target_os = "android")]
    write_android_log(ANDROID_LOG_WARN, msg);
    #[cfg(not(target_os = "android"))]
    let _ = msg;
}

#[inline]
pub fn log_err(msg: &str) {
    #[cfg(target_os = "android")]
    write_android_log(ANDROID_LOG_ERROR, msg);
    #[cfg(not(target_os = "android"))]
    let _ = msg;
}

#[inline]
pub fn log_debug(msg: &str) {
    if is_verbose_logging() {
        #[cfg(target_os = "android")]
        write_android_log(ANDROID_LOG_DEBUG, msg);
        #[cfg(not(target_os = "android"))]
        let _ = msg;
    }
}

#[macro_export]
macro_rules! qlog_i {
    ($($arg:tt)*) => {{
        $crate::sys::log_info(&format!($($arg)*));
    }};
}

#[macro_export]
macro_rules! qlog_w {
    ($($arg:tt)*) => {{
        $crate::sys::log_warn(&format!($($arg)*));
    }};
}

#[macro_export]
macro_rules! qlog_e {
    ($($arg:tt)*) => {{
        $crate::sys::log_err(&format!($($arg)*));
    }};
}

#[macro_export]
macro_rules! qlog_d {
    ($($arg:tt)*) => {{
        if $crate::sys::is_verbose_logging() {
            $crate::sys::log_debug(&format!($($arg)*));
        }
    }};
}
