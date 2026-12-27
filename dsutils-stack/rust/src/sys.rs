// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Raw POSIX / Android Bionic FFI bindings (ZERO external crate dependencies).

use core::ffi::{c_char, c_int, c_long, c_uint, c_void};

pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_CREAT: c_int = 0o100;
pub const O_APPEND: c_int = 0o2000;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2000000;

pub const EINTR: c_int = 4;
pub const EAGAIN: c_int = 11;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

pub const SIGKILL: c_int = 9;
pub const WNOHANG: c_int = 1;

pub const PR_SET_KEEPCAPS: c_int = 8;
pub const PR_CAPBSET_DROP: c_int = 24;
pub const PR_CAP_AMBIENT: c_int = 47;
pub const PR_CAP_AMBIENT_LOWER: usize = 3;

pub const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[cfg(target_arch = "aarch64")]
pub const SYS_CAPGET: c_long = 90;
#[cfg(target_arch = "aarch64")]
pub const SYS_CAPSET: c_long = 91;

#[cfg(target_arch = "x86_64")]
pub const SYS_CAPGET: c_long = 125;
#[cfg(target_arch = "x86_64")]
pub const SYS_CAPSET: c_long = 126;

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub const SYS_CAPGET: c_long = 90;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub const SYS_CAPSET: c_long = 91;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
pub struct UtsName {
    pub sysname: [c_char; 65],
    pub nodename: [c_char; 65],
    pub release: [c_char; 65],
    pub version: [c_char; 65],
    pub machine: [c_char; 65],
    pub domainname: [c_char; 65],
}

const _: () = assert!(core::mem::size_of::<UtsName>() == 390);
const _: () = assert!(core::mem::offset_of!(UtsName, release) == 130);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

// Exported global objects: linked to `cpp/dsutils_shim.c` in production builds,
// and provided in-crate during standalone `cargo test` runs.
#[cfg(not(test))]
extern "C" {
    pub static mut global_imtype: i32;
    pub static mut ds_log_mask: u32;
    pub static mut ds_logFp: *mut c_void;
}

#[cfg(test)]
#[no_mangle]
pub static mut global_imtype: i32 = -1;

#[cfg(test)]
#[no_mangle]
pub static mut ds_log_mask: u32 = 1;

#[cfg(test)]
#[no_mangle]
pub static mut ds_logFp: *mut c_void = core::ptr::null_mut();

extern "C" {
    pub static mut stdin: *mut c_void;
    pub static mut stdout: *mut c_void;
    pub static mut stderr: *mut c_void;

    pub fn malloc(size: usize) -> *mut c_void;
    pub fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    pub fn free(ptr: *mut c_void);
    pub fn abort() -> !;
    pub fn _exit(status: c_int) -> !;
    pub fn exit(status: c_int) -> !;

    pub fn strlen(s: *const c_char) -> usize;
    pub fn strnlen(s: *const c_char, maxlen: usize) -> usize;
    pub fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
    pub fn atoi(nptr: *const c_char) -> c_int;

    pub fn pthread_mutex_init(mutex: *mut c_void, attr: *const c_void) -> c_int;
    pub fn pthread_mutex_destroy(mutex: *mut c_void) -> c_int;
    pub fn pthread_mutex_lock(mutex: *mut c_void) -> c_int;
    pub fn pthread_mutex_unlock(mutex: *mut c_void) -> c_int;

    pub fn pthread_cond_init(cond: *mut c_void, attr: *const c_void) -> c_int;
    pub fn pthread_cond_destroy(cond: *mut c_void) -> c_int;
    pub fn pthread_cond_wait(cond: *mut c_void, mutex: *mut c_void) -> c_int;
    pub fn pthread_cond_signal(cond: *mut c_void) -> c_int;
    pub fn pthread_cond_broadcast(cond: *mut c_void) -> c_int;

    pub fn pthread_create(
        thread: *mut usize,
        attr: *const c_void,
        start_routine: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    pub fn pthread_join(thread: usize, retval: *mut *mut c_void) -> c_int;

    pub fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn close(fd: c_int) -> c_int;
    pub fn pipe2(pipefd: *mut c_int, flags: c_int) -> c_int;
    pub fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: usize, timeout_ms: c_int) -> c_int;

    pub fn fork() -> c_int;
    pub fn setsid() -> c_int;
    pub fn umask(mask: c_uint) -> c_uint;
    pub fn chdir(path: *const c_char) -> c_int;
    pub fn freopen(path: *const c_char, mode: *const c_char, stream: *mut c_void) -> *mut c_void;
    pub fn execv(path: *const c_char, argv: *const *const c_char) -> c_int;
    pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    pub fn kill(pid: c_int, sig: c_int) -> c_int;
    pub fn popen(command: *const c_char, mode: *const c_char) -> *mut c_void;
    pub fn pclose(stream: *mut c_void) -> c_int;

    pub fn uname(buf: *mut UtsName) -> c_int;
    pub fn opendir(name: *const c_char) -> *mut c_void;
    pub fn readdir(dirp: *mut c_void) -> *mut c_void;
    pub fn closedir(dirp: *mut c_void) -> c_int;

    pub fn getuid() -> c_uint;
    pub fn setuid(uid: c_uint) -> c_int;
    pub fn setgid(gid: c_uint) -> c_int;
    pub fn prctl(option: c_int, ...) -> c_int;
    pub fn syscall(num: c_long, ...) -> c_long;

    pub fn clock_gettime(clk_id: c_int, tp: *mut crate::abi::Timespec) -> c_int;

    #[cfg(target_os = "android")]
    pub fn __errno() -> *mut c_int;
    #[cfg(not(target_os = "android"))]
    pub fn __errno_location() -> *mut c_int;

    #[cfg(target_os = "android")]
    pub fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;

    #[cfg(target_os = "android")]
    pub fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

pub const CLOCK_MONOTONIC: c_int = 1;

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

/// Read an Android system property directly from Bionic `libc.so` (zero `libcutils` dependency).
pub fn get_system_property(name_nul: &[u8], out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    out[0] = 0;
    #[cfg(target_os = "android")]
    unsafe {
        if out.len() < 92 {
            let mut tmp = [0u8; 92];
            let n = __system_property_get(
                name_nul.as_ptr() as *const c_char,
                tmp.as_mut_ptr() as *mut c_char,
            );
            if n > 0 {
                let copy_len = (n as usize).min(out.len() - 1);
                out[..copy_len].copy_from_slice(&tmp[..copy_len]);
                out[copy_len] = 0;
                return copy_len;
            }
            return 0;
        }
        let n = __system_property_get(
            name_nul.as_ptr() as *const c_char,
            out.as_mut_ptr() as *mut c_char,
        );
        if n > 0 {
            let len = (n as usize).min(out.len() - 1);
            out[len] = 0;
            len
        } else {
            0
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = name_nul;
        0
    }
}

#[inline]
pub fn log_err(msg_nul: &'static [u8]) {
    #[cfg(target_os = "android")]
    unsafe {
        const ANDROID_LOG_ERROR: c_int = 6;
        const TAG: &[u8] = b"QC-DS-LIB\0";
        if (core::ptr::read_volatile(&raw const ds_log_mask) & 2) != 0 {
            let _ = __android_log_write(
                ANDROID_LOG_ERROR,
                TAG.as_ptr() as *const c_char,
                msg_nul.as_ptr() as *const c_char,
            );
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = msg_nul;
    }
}
