// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Low-level POSIX/Linux/Android syscall primitives shared by Yasvara vendor daemons.

#![allow(dead_code, non_camel_case_types)]

#[cfg(target_os = "android")]
use std::ffi::{c_char, CStr, CString};
use std::ffi::{c_int, c_long, c_ulong, c_void};
use std::os::unix::io::RawFd;

pub const AF_UNIX: c_int = 1;
pub const AF_INET: c_int = 2;
pub const AF_INET6: c_int = 10;
pub const AF_NETLINK: c_int = 16;
pub const AF_QIPCRTR: c_int = 42;

pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_NONBLOCK: c_int = 0o0004000;
pub const SOCK_CLOEXEC: c_int = 0o2000000;

pub const NETLINK_ROUTE: c_int = 0;
pub const NETLINK_GENERIC: c_int = 16;

pub const SOL_SOCKET: c_int = 1;
pub const SO_RCVBUF: c_int = 8;
pub const SO_RCVTIMEO: c_int = 20;
pub const SO_SNDTIMEO: c_int = 21;
pub const SO_RCVBUFFORCE: c_int = 33;

pub const MSG_DONTWAIT: c_int = 0x40;
pub const MSG_NOSIGNAL: c_int = 0x4000;

pub const EPOLL_CLOEXEC: c_int = 0o2000000;
pub const EPOLL_CTL_ADD: c_int = 1;
pub const EPOLL_CTL_DEL: c_int = 2;
pub const EPOLL_CTL_MOD: c_int = 3;
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;

pub const POLLIN: i16 = 0x001;
pub const POLLOUT: i16 = 0x004;
pub const POLLERR: i16 = 0x008;
pub const POLLHUP: i16 = 0x010;

pub const SFD_NONBLOCK: c_int = 0o0004000;
pub const SFD_CLOEXEC: c_int = 0o2000000;
pub const SIG_BLOCK: c_int = 0;
pub const SIGINT: c_int = 2;
pub const SIGPIPE: c_int = 13;
pub const SIGTERM: c_int = 15;

pub const EINTR: c_int = 4;
pub const EAGAIN: c_int = 11;
pub const EWOULDBLOCK: c_int = 11;
pub const EPROTO: c_int = 71;
pub const ENETUNREACH: c_int = 101;
pub const EHOSTUNREACH: c_int = 113;

pub const CLOCK_REALTIME: c_int = 0;
pub const CLOCK_MONOTONIC: c_int = 1;
pub const CLOCK_BOOTTIME: c_int = 7;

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
pub struct SigSet {
    pub val: [c_ulong; 16],
}

impl Default for SigSet {
    fn default() -> Self {
        Self { val: [0; 16] }
    }
}

extern "C" {
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    pub fn listen(fd: c_int, backlog: c_int) -> c_int;
    pub fn accept4(fd: c_int, addr: *mut c_void, len: *mut u32, flags: c_int) -> c_int;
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
    pub fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn close(fd: c_int) -> c_int;
    pub fn fsync(fd: c_int) -> c_int;
    pub fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
    pub fn epoll_create1(flags: c_int) -> c_int;
    pub fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
    pub fn epoll_wait(
        epfd: c_int,
        events: *mut EpollEvent,
        maxevents: c_int,
        timeout: c_int,
    ) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn sigemptyset(set: *mut SigSet) -> c_int;
    pub fn sigaddset(set: *mut SigSet, signum: c_int) -> c_int;
    pub fn sigprocmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    pub fn signalfd(fd: c_int, mask: *const SigSet, flags: c_int) -> c_int;
    pub fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    pub fn clock_settime(clk_id: c_int, tp: *const Timespec) -> c_int;
    pub fn getpid() -> c_int;
    #[cfg(target_os = "android")]
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;
}

#[inline]
pub fn last_errno() -> c_int {
    #[cfg(target_os = "android")]
    unsafe {
        *__errno()
    }
    #[cfg(not(target_os = "android"))]
    unsafe {
        *__errno_location()
    }
}

#[inline]
pub fn monotonic_ms() -> u64 {
    let mut ts = Timespec::default();
    unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
}

#[inline]
pub fn realtime_ms() -> i64 {
    let mut ts = Timespec::default();
    unsafe { clock_gettime(CLOCK_REALTIME, &mut ts) };
    (ts.tv_sec as i64) * 1000 + (ts.tv_nsec as i64) / 1_000_000
}

/// Blocks `SIGTERM` and `SIGINT` and returns a non-blocking `signalfd` for `epoll`.
pub fn create_shutdown_signalfd() -> Option<RawFd> {
    let mut mask = SigSet::default();
    unsafe {
        sigemptyset(&mut mask);
        sigaddset(&mut mask, SIGTERM);
        sigaddset(&mut mask, SIGINT);
        if sigprocmask(SIG_BLOCK, &mask, std::ptr::null_mut()) != 0 {
            return None;
        }
        let fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
        if fd >= 0 { Some(fd) } else { None }
    }
}

pub fn get_property(name: &str) -> Option<String> {
    #[cfg(target_os = "android")]
    {
        let c_name = CString::new(name).ok()?;
        let mut buf = [0u8; 92];
        let len = unsafe { __system_property_get(c_name.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
        if len > 0 {
            let s = CStr::from_bytes_until_nul(&buf).ok()?.to_str().ok()?;
            return Some(s.to_owned());
        }
        None
    }
    #[cfg(not(target_os = "android"))]
    {
        let env_key = format!("YASVARA_PROP_{}", name.replace('.', "_"));
        std::env::var(env_key).ok()
    }
}

/// Hardware-accelerated CRC32C (delegates to `yasvara_hw` on Soong builds).
#[inline]
pub fn crc32c(seed: u32, data: &[u8]) -> u32 {
    #[cfg(feature = "yasvara_hw")]
    {
        yasvara_hw::simd::crc32c_hw(seed, data)
    }
    #[cfg(not(feature = "yasvara_hw"))]
    {
        let mut crc = !seed;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0x82F6_3B78u32 & 0u32.wrapping_sub(crc & 1));
            }
        }
        !crc
    }
}

/// Convenience raw CRC32C step over a single `u64` (matches `__crc32cd`).
#[inline]
pub fn crc32c_u64(seed: u32, val: u64) -> u32 {
    crc32c(seed, &val.to_le_bytes())
}

/// RAII file descriptor wrapper.
#[derive(Debug)]
pub struct OwnedFd(RawFd);

impl OwnedFd {
    #[inline]
    pub fn from_raw(fd: RawFd) -> Option<Self> {
        if fd >= 0 { Some(Self(fd)) } else { None }
    }

    #[inline]
    pub fn as_raw(&self) -> RawFd {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { close(self.0) };
            self.0 = -1;
        }
    }
}
