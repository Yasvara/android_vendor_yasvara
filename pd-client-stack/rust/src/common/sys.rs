// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Raw Linux / Android Bionic POSIX syscalls for `#![no_std]` operation.

use core::ffi::c_void;
use core::mem;

pub const AF_UNIX: i32 = 1;
pub const AF_QIPCRTR: i32 = 42;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_NONBLOCK: i32 = 0x800;
pub const SOCK_CLOEXEC: i32 = 0x80000;
pub const SOL_SOCKET: i32 = 1;
pub const SO_RCVBUF: i32 = 8;
pub const MSG_DONTWAIT: i32 = 0x40;

pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const O_NONBLOCK: i32 = 0x800;

pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

pub const EPOLL_CLOEXEC: i32 = 0x80000;
pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;
pub const EPOLLIN: u32 = 0x0001;
pub const EPOLLERR: u32 = 0x0008;
pub const EPOLLHUP: u32 = 0x0010;

pub const EFD_NONBLOCK: i32 = 0x800;
pub const EFD_CLOEXEC: i32 = 0x80000;

pub const CLOCK_MONOTONIC: i32 = 1;

pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const ENODEV: i32 = 19;
pub const EAFNOSUPPORT: i32 = 97;
pub const EHOSTUNREACH: i32 = 113;

pub type PthreadT = usize;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

const _: () = assert!(mem::size_of::<PollFd>() == 8);

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[cfg(not(target_arch = "x86_64"))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[cfg(target_arch = "x86_64")]
const _: () = assert!(mem::size_of::<EpollEvent>() == 12);

#[cfg(target_arch = "aarch64")]
const _: () = assert!(mem::size_of::<EpollEvent>() == 16);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// Oversized 64-byte aligned storage compatible with both Bionic LP64 (40B) and glibc LP64 (40B).
#[repr(C, align(8))]
pub struct PthreadMutex {
    _storage: [u64; 8],
}

impl PthreadMutex {
    pub const fn new_uninit() -> Self {
        Self { _storage: [0u64; 8] }
    }

    #[inline]
    pub unsafe fn init(&mut self) -> i32 {
        pthread_mutex_init(self._storage.as_mut_ptr().cast::<c_void>(), core::ptr::null())
    }

    #[inline]
    pub unsafe fn destroy(&mut self) -> i32 {
        pthread_mutex_destroy(self._storage.as_mut_ptr().cast::<c_void>())
    }

    #[inline]
    pub unsafe fn lock(&self) -> i32 {
        pthread_mutex_lock(self._storage.as_ptr() as *mut c_void)
    }

    #[inline]
    pub unsafe fn unlock(&self) -> i32 {
        pthread_mutex_unlock(self._storage.as_ptr() as *mut c_void)
    }
}

extern "C" {
    pub fn malloc(size: usize) -> *mut c_void;
    pub fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    pub fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    pub fn free(ptr: *mut c_void);
    pub fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> i32;
    pub fn abort() -> !;

    pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    pub fn socketpair(domain: i32, ty: i32, protocol: i32, sv: *mut i32) -> i32;
    pub fn setsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *const c_void,
        optlen: u32,
    ) -> i32;
    pub fn getsockname(sockfd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
    pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    pub fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    pub fn epoll_create1(flags: i32) -> i32;
    pub fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
    pub fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    pub fn eventfd(initval: u32, flags: i32) -> i32;
    pub fn sendto(
        sockfd: i32,
        buf: *const c_void,
        len: usize,
        flags: i32,
        dest_addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    pub fn recvfrom(
        sockfd: i32,
        buf: *mut c_void,
        len: usize,
        flags: i32,
        src_addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;
    pub fn send(sockfd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
    pub fn recv(sockfd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
    pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    pub fn close(fd: i32) -> i32;

    pub fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;

    pub fn pthread_create(
        thread: *mut PthreadT,
        attr: *const c_void,
        start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> i32;
    pub fn pthread_join(thread: PthreadT, retval: *mut *mut c_void) -> i32;
    pub fn pthread_detach(thread: PthreadT) -> i32;
    pub fn pthread_self() -> PthreadT;
    pub fn pthread_equal(t1: PthreadT, t2: PthreadT) -> i32;

    pub fn pthread_mutex_init(mutex: *mut c_void, attr: *const c_void) -> i32;
    pub fn pthread_mutex_destroy(mutex: *mut c_void) -> i32;
    pub fn pthread_mutex_lock(mutex: *mut c_void) -> i32;
    pub fn pthread_mutex_unlock(mutex: *mut c_void) -> i32;

    #[cfg(target_os = "android")]
    pub fn __errno() -> *mut i32;

    #[cfg(not(target_os = "android"))]
    pub fn __errno_location() -> *mut i32;
}

#[inline]
pub fn last_errno() -> i32 {
    #[cfg(target_os = "android")]
    unsafe {
        let p = __errno();
        if p.is_null() { 0 } else { *p }
    }

    #[cfg(not(target_os = "android"))]
    unsafe {
        let p = __errno_location();
        if p.is_null() { 0 } else { *p }
    }
}

/// Returns monotonic timestamp in milliseconds (saturating).
#[inline]
pub fn monotonic_now_ms() -> u64 {
    let mut ts = Timespec::default();
    if unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) } != 0 {
        return 0;
    }
    let sec = if ts.tv_sec < 0 { 0u64 } else { ts.tv_sec as u64 };
    let nsec = if ts.tv_nsec < 0 { 0u64 } else { ts.tv_nsec as u64 };
    sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
}

/// RAII wrapper around a raw POSIX file descriptor.
pub struct OwnedFd(i32);

impl OwnedFd {
    #[inline]
    pub fn from_raw(fd: i32) -> Option<Self> {
        if fd >= 0 { Some(Self(fd)) } else { None }
    }

    #[inline]
    pub fn raw(&self) -> i32 {
        self.0
    }

    #[inline]
    pub fn into_raw(mut self) -> i32 {
        let fd = self.0;
        self.0 = -1;
        fd
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                close(self.0);
            }
            self.0 = -1;
        }
    }
}
