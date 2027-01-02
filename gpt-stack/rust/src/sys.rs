// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Minimal POSIX/Bionic syscall & Android logging wrappers for `#![no_std]` `libgpt`.

use core::ffi::{c_char, c_int, c_long, c_ulong, c_void};

pub const O_RDONLY: c_int = 0;
pub const O_RDWR: c_int = 2;
pub const O_SYNC: c_int = 0x10_1000;
pub const O_CLOEXEC: c_int = 0x8_0000;

pub const EPERM: i32 = 1;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;

pub const SG_IO: c_ulong = 0x2285;

pub const ANDROID_LOG_DEBUG: c_int = 3;
pub const ANDROID_LOG_ERROR: c_int = 6;

#[cfg(target_os = "android")]
const LOG_TAG: &[u8] = b"DrmLibGPT\0";

/// Opaque POSIX `DIR` stream.
#[repr(C)]
pub struct Dir {
    _private: [u8; 0],
}

/// Linux LP64 `struct dirent` (verified via `_Static_assert(offsetof(d_name) == 19)`).
#[repr(C)]
pub struct Dirent {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
    pub d_type: u8,
    pub d_name: [u8; 256],
}

extern "C" {
    pub fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn pread(fd: c_int, buf: *mut c_void, count: usize, offset: i64) -> isize;
    pub fn pwrite(fd: c_int, buf: *const c_void, count: usize, offset: i64) -> isize;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn readlink(path: *const c_char, buf: *mut c_char, bufsiz: usize) -> isize;
    pub fn opendir(name: *const c_char) -> *mut Dir;
    pub fn readdir(dirp: *mut Dir) -> *mut Dirent;
    pub fn closedir(dirp: *mut Dir) -> c_int;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;

    #[cfg(target_os = "android")]
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

/// Returns the current thread's `errno` value.
#[inline]
pub fn last_errno() -> i32 {
    unsafe {
        #[cfg(target_os = "android")]
        let ptr = __errno();
        #[cfg(not(target_os = "android"))]
        let ptr = __errno_location();
        if ptr.is_null() {
            EIO
        } else {
            *ptr
        }
    }
}

/// RAII file descriptor guard.
pub struct OwnedFd(c_int);

impl OwnedFd {
    #[inline]
    pub fn open(path_nul: &[u8], flags: c_int) -> Result<Self, i32> {
        let fd = unsafe { open(path_nul.as_ptr() as *const c_char, flags) };
        if fd < 0 {
            Err(last_errno())
        } else {
            Ok(Self(fd))
        }
    }

    #[inline]
    pub fn raw(&self) -> c_int {
        self.0
    }
}

impl Drop for OwnedFd {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            close(self.0);
        }
    }
}

/// Reads exactly `buf.len()` bytes from `fd` starting at `offset`, retrying `EINTR`.
pub fn pread_exact(fd: c_int, buf: &mut [u8], offset: u64) -> Result<(), i32> {
    let mut done = 0usize;
    while done < buf.len() {
        let cur_off = match offset.checked_add(done as u64).and_then(|v| i64::try_from(v).ok()) {
            Some(v) => v,
            None => return Err(EINVAL),
        };
        let n = unsafe {
            pread(
                fd,
                buf.as_mut_ptr().add(done) as *mut c_void,
                buf.len() - done,
                cur_off,
            )
        };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(EIO);
        }
        done += n as usize;
    }
    Ok(())
}

/// Writes exactly `buf.len()` bytes to `fd` starting at `offset`, retrying `EINTR`.
pub fn pwrite_exact(fd: c_int, buf: &[u8], offset: u64) -> Result<(), i32> {
    let mut done = 0usize;
    while done < buf.len() {
        let cur_off = match offset.checked_add(done as u64).and_then(|v| i64::try_from(v).ok()) {
            Some(v) => v,
            None => return Err(EINVAL),
        };
        let n = unsafe {
            pwrite(
                fd,
                buf.as_ptr().add(done) as *const c_void,
                buf.len() - done,
                cur_off,
            )
        };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(EIO);
        }
        done += n as usize;
    }
    Ok(())
}

/// Invokes `ioctl(fd, SG_IO, arg)` returning `Ok(())` or `Err(errno)`.
#[inline]
pub fn ioctl_ptr(fd: c_int, request: c_ulong, arg: *mut c_void) -> Result<(), i32> {
    let rc = unsafe { ioctl(fd, request, arg as c_long) };
    if rc == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

/// Writes a NUL-terminated message to Android logcat (`DrmLibGPT`).
#[inline]
pub fn log_msg(prio: c_int, msg_nul: &[u8]) {
    #[cfg(target_os = "android")]
    unsafe {
        __android_log_write(
            prio,
            LOG_TAG.as_ptr() as *const c_char,
            msg_nul.as_ptr() as *const c_char,
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (prio, msg_nul);
    }
}

/// Formats a short stack-only NUL-terminated path `prefix + name + suffix`.
pub fn format_path<'a>(
    out: &'a mut [u8],
    prefix: &[u8],
    name: &[u8],
    suffix: &[u8],
) -> Option<&'a [u8]> {
    let total = prefix.len().checked_add(name.len())?.checked_add(suffix.len())?.checked_add(1)?;
    if total > out.len() {
        return None;
    }
    let mut pos = 0;
    out[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    out[pos..pos + name.len()].copy_from_slice(name);
    pos += name.len();
    out[pos..pos + suffix.len()].copy_from_slice(suffix);
    pos += suffix.len();
    out[pos] = 0;
    Some(&out[..=pos])
}

/// Reads a C string slice (up to `max_len`, excluding NUL) from a raw pointer.
///
/// # Safety
/// `ptr` must point to a readable NUL-terminated C string.
pub unsafe fn cstr_bytes<'a>(ptr: *const c_char, max_len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0;
    while len < max_len && *ptr.add(len) != 0 {
        len += 1;
    }
    Some(core::slice::from_raw_parts(ptr as *const u8, len))
}
