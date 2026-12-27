// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Raw Linux / Bionic POSIX syscalls and synchronization primitives (`no_std`-compatible).

use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use core::mem::size_of;
use core::ptr;

use crate::abi::PosixTm;

pub const AF_UNIX: c_int = 1;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_SEQPACKET: c_int = 5;
pub const SOCK_NONBLOCK: c_int = 0o4000; // 0x800
pub const SOCK_CLOEXEC: c_int = 0o2000000; // 0x80000

pub const O_RDWR: c_int = 2;
pub const O_CLOEXEC: c_int = 0o2000000; // 0x80000

pub const MSG_DONTWAIT: c_int = 0x40;
pub const MSG_NOSIGNAL: c_int = 0x4000;

pub const SOL_SOCKET: c_int = 1;
pub const SO_RCVTIMEO: c_int = 20;
pub const SO_SNDTIMEO: c_int = 21;

pub const EFD_NONBLOCK: c_int = 0o4000;
pub const EFD_CLOEXEC: c_int = 0o2000000;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

pub const CLOCK_MONOTONIC: c_int = 1;

pub const ENOENT: c_int = 2;
pub const EINTR: c_int = 4;
pub const EAGAIN: c_int = 11;
pub const EINVAL: c_int = 22;
pub const ETIMEDOUT: c_int = 110;

pub const ANDROID_LOG_ERROR: c_int = 6;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrUn {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

const _: () = assert!(size_of::<SockAddrUn>() == 110);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Timeval {
    pub tv_sec: c_long,
    pub tv_usec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Timespec {
    pub tv_sec: c_long,
    pub tv_nsec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

/// Opaque storage large enough for `pthread_mutex_t` on both AArch64 Bionic (40 B) and x86_64 glibc (40 B).
#[repr(C, align(8))]
pub struct RawMutex {
    storage: [u8; 48],
}

/// Opaque storage large enough for `pthread_cond_t` on both AArch64 Bionic (48 B) and x86_64 glibc (48 B).
#[repr(C, align(8))]
pub struct RawCond {
    storage: [u8; 56],
}

#[repr(C, align(8))]
struct RawCondAttr {
    _storage: [u8; 16],
}

#[repr(C, align(8))]
pub struct RawMutexCell {
    inner: core::cell::UnsafeCell<RawMutex>,
}

unsafe impl Sync for RawMutexCell {}

impl Default for RawMutexCell {
    fn default() -> Self {
        Self::new()
    }
}

impl RawMutexCell {
    pub const fn new() -> Self {
        Self {
            inner: core::cell::UnsafeCell::new(RawMutex { storage: [0u8; 48] }),
        }
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut c_void {
        self.inner.get().cast::<c_void>()
    }

    #[inline]
    pub unsafe fn lock(&self) {
        let _ = pthread_mutex_lock(self.as_ptr());
    }

    #[inline]
    pub unsafe fn unlock(&self) {
        let _ = pthread_mutex_unlock(self.as_ptr());
    }
}

#[repr(C, align(8))]
pub struct RawCondCell {
    inner: core::cell::UnsafeCell<RawCond>,
    initialized: core::sync::atomic::AtomicBool,
}

unsafe impl Sync for RawCondCell {}

impl Default for RawCondCell {
    fn default() -> Self {
        Self::new()
    }
}

impl RawCondCell {
    pub const fn new() -> Self {
        Self {
            inner: core::cell::UnsafeCell::new(RawCond { storage: [0u8; 56] }),
            initialized: core::sync::atomic::AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut c_void {
        self.inner.get().cast::<c_void>()
    }

    /// Initializes the condition variable with `CLOCK_MONOTONIC` (idempotent; call under mutex).
    pub unsafe fn ensure_init_monotonic(&self) {
        if self.initialized.load(core::sync::atomic::Ordering::Acquire) {
            return;
        }
        let mut attr = RawCondAttr { _storage: [0u8; 16] };
        let attr_ptr = (&mut attr as *mut RawCondAttr).cast::<c_void>();
        if pthread_condattr_init(attr_ptr) == 0 {
            let _ = pthread_condattr_setclock(attr_ptr, CLOCK_MONOTONIC);
            let _ = pthread_cond_init(self.as_ptr(), attr_ptr);
            let _ = pthread_condattr_destroy(attr_ptr);
        } else {
            let _ = pthread_cond_init(self.as_ptr(), ptr::null());
        }
        self.initialized
            .store(true, core::sync::atomic::Ordering::Release);
    }

    #[inline]
    pub unsafe fn broadcast(&self) {
        if self.initialized.load(core::sync::atomic::Ordering::Acquire) {
            let _ = pthread_cond_broadcast(self.as_ptr());
        }
    }

    /// Waits on the condition variable for up to `timeout_ms` using `CLOCK_MONOTONIC`.
    /// Returns `true` if woken before timeout, `false` if timed out.
    pub unsafe fn timedwait_ms(&self, mutex: &RawMutexCell, timeout_ms: u32) -> bool {
        self.ensure_init_monotonic();
        let mut ts = Timespec::default();
        if clock_gettime(CLOCK_MONOTONIC, &mut ts) != 0 {
            return false;
        }
        let add_sec = (timeout_ms / 1000) as c_long;
        let add_nsec = ((timeout_ms % 1000) as c_long) * 1_000_000;
        ts.tv_sec = ts.tv_sec.saturating_add(add_sec);
        ts.tv_nsec += add_nsec;
        if ts.tv_nsec >= 1_000_000_000 {
            ts.tv_sec = ts.tv_sec.saturating_add(1);
            ts.tv_nsec -= 1_000_000_000;
        }
        pthread_cond_timedwait(self.as_ptr(), mutex.as_ptr(), &ts) != ETIMEDOUT
    }
}

pub type PthreadT = c_ulong;

extern "C" {
    pub fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;

    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn connect(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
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
        dest_addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    pub fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    pub fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        src_addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;

    pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn eventfd(initval: c_uint, flags: c_int) -> c_int;
    pub fn getpid() -> c_int;

    pub fn malloc(size: usize) -> *mut c_void;
    pub fn free(ptr: *mut c_void);
    pub fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> c_int;

    pub fn gettimeofday(tv: *mut Timeval, tz: *mut c_void) -> c_int;
    pub fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    pub fn mktime(tm: *mut PosixTm) -> c_long;
    pub fn gmtime_r(timep: *const c_long, result: *mut PosixTm) -> *mut PosixTm;

    pub fn pthread_create(
        thread: *mut PthreadT,
        attr: *const c_void,
        start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    pub fn pthread_join(thread: PthreadT, retval: *mut *mut c_void) -> c_int;

    pub fn pthread_mutex_lock(mutex: *mut c_void) -> c_int;
    pub fn pthread_mutex_unlock(mutex: *mut c_void) -> c_int;
    pub fn pthread_condattr_init(attr: *mut c_void) -> c_int;
    pub fn pthread_condattr_destroy(attr: *mut c_void) -> c_int;
    pub fn pthread_condattr_setclock(attr: *mut c_void, clock_id: c_int) -> c_int;
    pub fn pthread_cond_init(cond: *mut c_void, attr: *const c_void) -> c_int;
    pub fn pthread_cond_broadcast(cond: *mut c_void) -> c_int;
    pub fn pthread_cond_timedwait(
        cond: *mut c_void,
        mutex: *mut c_void,
        abstime: *const Timespec,
    ) -> c_int;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;

    #[cfg(target_os = "android")]
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

#[inline]
pub fn last_errno() -> c_int {
    unsafe {
        #[cfg(target_os = "android")]
        {
            *__errno()
        }
        #[cfg(not(target_os = "android"))]
        {
            *__errno_location()
        }
    }
}

/// Logs an error message to Android `liblog` only (zero stdout pollution!).
#[inline]
pub fn log_error(msg_nul: &[u8]) {
    #[cfg(target_os = "android")]
    unsafe {
        const TAG: &[u8] = b"Diag_Lib\0";
        let _ = __android_log_write(
            ANDROID_LOG_ERROR,
            TAG.as_ptr() as *const c_char,
            msg_nul.as_ptr() as *const c_char,
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = msg_nul;
    }
}

/// Safe C-string length helper (`no_std`).
#[inline]
pub unsafe fn c_strlen(mut p: *const c_char) -> usize {
    if p.is_null() {
        return 0;
    }
    let start = p;
    while *p != 0 {
        p = p.add(1);
    }
    p as usize - start as usize
}
