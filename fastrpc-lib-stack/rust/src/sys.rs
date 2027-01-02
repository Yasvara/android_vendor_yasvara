// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Minimal zero-dependency POSIX / Android Bionic syscall & pthread bindings.
//!
//! Works both on `aarch64-linux-android` (`#![no_std]` + `alloc` via Bionic)
//! and on Linux `x86_64` host (`cargo test` via glibc) without any `libc` crate.

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use core::ops::{Deref, DerefMut};
use core::ptr;

// File open flags (identical on Linux aarch64 & x86_64).
pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_CREAT: c_int = 0o100;
pub const O_TRUNC: c_int = 0o1000;
pub const O_APPEND: c_int = 0o2000;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2000000;

// mmap flags & prot.
pub const PROT_NONE: c_int = 0;
pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const MAP_SHARED: c_int = 0x01;
pub const MAP_PRIVATE: c_int = 0x02;
pub const MAP_ANONYMOUS: c_int = 0x20;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

// lseek whence.
pub const SEEK_SET: c_int = 0;
pub const SEEK_CUR: c_int = 1;
pub const SEEK_END: c_int = 2;

// poll & inotify.
pub const POLLIN: i16 = 0x0001;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_CLOEXEC: c_int = 0o2000000;
pub const EFD_CLOEXEC: c_int = 0o2000000;

// stat mode bits.
pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;

// dlopen flags (identical on Linux aarch64 Bionic & x86_64 glibc).
pub const RTLD_NOW: c_int = 2;

// Android log priorities.
pub const LOG_DEBUG: c_int = 3;
pub const LOG_INFO: c_int = 4;
pub const LOG_WARN: c_int = 5;
pub const LOG_ERROR: c_int = 6;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct InotifyEventHeader {
    pub wd: c_int,
    pub mask: u32,
    pub cookie: u32,
    pub len: u32,
}

/// Architecture-exact Linux `struct stat` (128B on aarch64, 144B on x86_64).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct RawStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub __pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    pub __pad2: i32,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub __unused: [i32; 2],
}

#[cfg(target_arch = "aarch64")]
const _: [(); 128] = [(); core::mem::size_of::<RawStat>()];

#[cfg(not(target_arch = "aarch64"))]
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct RawStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub __pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub __unused: [i64; 3],
}

#[cfg(target_arch = "x86_64")]
const _: [(); 144] = [(); core::mem::size_of::<RawStat>()];

/// Linux `struct dirent` (identical header layout on LP64 Android Bionic & glibc).
#[repr(C)]
pub struct RawDirent {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
    pub d_type: u8,
    pub d_name: [u8; 256],
}

#[repr(C)]
pub struct RawDir {
    _opaque: [u8; 0],
}

pub type PthreadT = usize;
pub type PthreadKeyT = u32;

/// Generous 64-byte aligned buffer covering `pthread_mutex_t` on both
/// LP64 Bionic (40B) and x86_64 glibc (40B).
#[repr(C, align(8))]
pub struct RawPthreadMutex {
    _storage: [u64; 8],
}

impl RawPthreadMutex {
    pub const fn new() -> Self {
        Self { _storage: [0; 8] }
    }
}

extern "C" {
    pub fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    pub fn lseek(fd: c_int, offset: i64, whence: c_int) -> i64;
    pub fn ftruncate(fd: c_int, length: i64) -> c_int;
    pub fn fsync(fd: c_int) -> c_int;
    pub fn stat(path: *const c_char, buf: *mut RawStat) -> c_int;
    pub fn fstat(fd: c_int, buf: *mut RawStat) -> c_int;
    pub fn unlink(path: *const c_char) -> c_int;
    pub fn rename(oldpath: *const c_char, newpath: *const c_char) -> c_int;
    pub fn mkdir(path: *const c_char, mode: u32) -> c_int;
    pub fn rmdir(path: *const c_char) -> c_int;
    pub fn opendir(name: *const c_char) -> *mut RawDir;
    pub fn readdir(dirp: *mut RawDir) -> *mut RawDirent;
    pub fn closedir(dirp: *mut RawDir) -> c_int;
    pub fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    pub fn munmap(addr: *mut c_void, length: usize) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn eventfd(initval: c_uint, flags: c_int) -> c_int;
    pub fn inotify_init1(flags: c_int) -> c_int;
    pub fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
    pub fn inotify_rm_watch(fd: c_int, wd: c_int) -> c_int;
    pub fn getenv(name: *const c_char) -> *const c_char;
    pub fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    pub fn unsetenv(name: *const c_char) -> c_int;
    pub fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    pub fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    pub fn dlclose(handle: *mut c_void) -> c_int;
    pub fn dlerror() -> *const c_char;
    pub fn pthread_mutex_lock(mutex: *mut RawPthreadMutex) -> c_int;
    pub fn pthread_mutex_unlock(mutex: *mut RawPthreadMutex) -> c_int;
    pub fn pthread_create(
        thread: *mut PthreadT,
        attr: *const c_void,
        start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    pub fn pthread_join(thread: PthreadT, retval: *mut *mut c_void) -> c_int;
    pub fn pthread_key_create(
        key: *mut PthreadKeyT,
        destructor: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> c_int;
    pub fn pthread_getspecific(key: PthreadKeyT) -> *mut c_void;
    pub fn pthread_setspecific(key: PthreadKeyT, value: *const c_void) -> c_int;
    pub fn pthread_key_delete(key: PthreadKeyT) -> c_int;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;

    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;

    #[cfg(target_os = "android")]
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

/// Read the current thread's `errno`.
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

/// Perform an `ioctl` with one pointer/word argument, returning `Ok(ret)` or `Err(errno)`.
#[inline]
pub unsafe fn ioctl_ptr<T>(fd: c_int, req: u32, arg: *mut T) -> Result<c_int, i32> {
    let rc = ioctl(fd, req as c_ulong, arg as *mut c_void);
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok(rc)
    }
}

/// Perform an `_IO(...)` ioctl with no data argument.
#[inline]
pub unsafe fn ioctl_none(fd: c_int, req: u32) -> Result<c_int, i32> {
    let rc = ioctl(fd, req as c_ulong, 0 as c_long);
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok(rc)
    }
}

/// Write a short log line to logcat on Android (no-op on host tests).
#[inline]
pub fn log_line(prio: c_int, msg: &str) {
    #[cfg(target_os = "android")]
    {
        const TAG: &[u8] = b"yasvara_fastrpc\0";
        let mut buf = [0u8; 256];
        let n = msg.len().min(buf.len() - 1);
        buf[..n].copy_from_slice(&msg.as_bytes()[..n]);
        buf[n] = 0;
        unsafe {
            let _ = __android_log_write(prio, TAG.as_ptr().cast(), buf.as_ptr().cast());
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (prio, msg);
    }
}

/// Compute length of a NUL-terminated C string safely up to `max_len`.
///
/// # Safety
/// `ptr` must be valid for reads up to the first NUL byte or `max_len` bytes.
#[inline]
pub unsafe fn cstr_slice<'a>(ptr: *const c_char, max_len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let bytes = ptr as *const u8;
    let mut i = 0usize;
    while i < max_len {
        if *bytes.add(i) == 0 {
            return Some(core::slice::from_raw_parts(bytes, i));
        }
        i += 1;
    }
    None
}

/// Zero-init safe `#![no_std]` Mutex backed directly by `pthread_mutex_t`
/// (`PTHREAD_MUTEX_INITIALIZER` is all-zeroes on both Bionic LP64 and Linux glibc).
pub struct Mutex<T> {
    raw: UnsafeCell<RawPthreadMutex>,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for Mutex<T> {}
unsafe impl<T: Send> Sync for Mutex<T> {}

pub struct MutexGuard<'a, T> {
    lock: &'a Mutex<T>,
}

impl<T> Mutex<T> {
    pub const fn new(val: T) -> Self {
        Self {
            raw: UnsafeCell::new(RawPthreadMutex::new()),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    pub fn lock(&self) -> MutexGuard<'_, T> {
        unsafe {
            let _ = pthread_mutex_lock(self.raw.get());
        }
        MutexGuard { lock: self }
    }
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            let _ = pthread_mutex_unlock(self.lock.raw.get());
        }
    }
}

/// Helper to read an 8-byte `eventfd` counter.
pub fn eventfd_read_u64(fd: c_int) -> Result<u64, i32> {
    let mut val: u64 = 0;
    let n = unsafe { read(fd, (&mut val as *mut u64).cast(), core::mem::size_of::<u64>()) };
    if n == core::mem::size_of::<u64>() as isize {
        Ok(val)
    } else {
        Err(last_errno())
    }
}

/// Helper to write an 8-byte `eventfd` counter.
pub fn eventfd_write_u64(fd: c_int, val: u64) -> Result<(), i32> {
    let n = unsafe { write(fd, (&val as *const u64).cast(), core::mem::size_of::<u64>()) };
    if n == core::mem::size_of::<u64>() as isize {
        Ok(())
    } else {
        Err(last_errno())
    }
}

/// Helper to check whether a filesystem path exists via `stat()`.
pub fn path_exists_nul(path_nul: &[u8]) -> bool {
    if path_nul.is_empty() || path_nul[path_nul.len() - 1] != 0 {
        return false;
    }
    let mut st = RawStat::default();
    unsafe { stat(path_nul.as_ptr().cast(), &mut st) == 0 }
}

/// Helper to open a file from a NUL-terminated path slice.
#[inline]
pub fn open_nul(path_nul: &[u8], flags: c_int, mode: u32) -> Result<c_int, i32> {
    if path_nul.is_empty() || path_nul[path_nul.len() - 1] != 0 {
        return Err(crate::error::EINVAL);
    }
    let fd = unsafe { open(path_nul.as_ptr().cast(), flags, mode as c_uint) };
    if fd < 0 {
        Err(last_errno())
    } else {
        Ok(fd)
    }
}

/// Null-safe pointer check helper for C `size_t` slices.
#[inline]
pub fn is_valid_slice_ptr<T>(ptr: *const T, len: usize) -> bool {
    len == 0 || !ptr.is_null()
}

/// Null-safe check helper for `MAP_FAILED`.
#[inline]
pub fn is_valid_mmap(p: *mut c_void) -> bool {
    !p.is_null() && p != MAP_FAILED && p != ptr::null_mut()
}
