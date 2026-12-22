// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` (`core` + `alloc`) OS abstraction over Bionic/POSIX `libc`.
//! Compatible with both Android ARM64 (Bionic, `no_stdlibs: true`) and Linux x86_64 host tests.

#![allow(non_camel_case_types, dead_code)]

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::slice;

pub const AF_UNIX: i32 = 1;
pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 10;

pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;

pub const SOL_SOCKET: i32 = 1;
pub const SO_REUSEADDR: i32 = 2;
pub const SO_ERROR: i32 = 4;
pub const SO_SNDBUF: i32 = 7;
pub const SO_RCVBUF: i32 = 8;
pub const SO_RCVTIMEO: i32 = 20;
pub const SO_SNDTIMEO: i32 = 21;

pub const IPPROTO_TCP: i32 = 6;
pub const TCP_NODELAY: i32 = 1;
pub const TCP_QUICKACK: i32 = 12;

pub const SEEK_END: i32 = 2;

pub const O_RDONLY: i32 = 0;
pub const O_WRONLY: i32 = 1;
pub const O_RDWR: i32 = 2;
pub const O_CREAT: i32 = 64;
pub const O_TRUNC: i32 = 512;
pub const O_NONBLOCK: i32 = 2048;

pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;

pub const CLOCK_MONOTONIC: i32 = 1;

pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EWOULDBLOCK: i32 = EAGAIN;
pub const EEXIST: i32 = 17;
pub const EINPROGRESS: i32 = 115;

pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

const STDOUT_FD: i32 = 1;
const STDERR_FD: i32 = 2;

pub type socklen_t = u32;
pub type mode_t = u32;
pub type pthread_t = usize;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SockAddrIn {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SockAddrIn6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrUn {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TimeVal {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TimeSpec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

/// Android Bionic `struct addrinfo` (`ai_canonname` precedes `ai_addr`).
#[cfg(target_os = "android")]
#[repr(C)]
pub struct AddrInfo {
    pub ai_flags: i32,
    pub ai_family: i32,
    pub ai_socktype: i32,
    pub ai_protocol: i32,
    pub ai_addrlen: socklen_t,
    pub ai_canonname: *mut u8,
    pub ai_addr: *mut c_void,
    pub ai_next: *mut AddrInfo,
}

/// Linux glibc `struct addrinfo` (`ai_addr` precedes `ai_canonname`).
#[cfg(not(target_os = "android"))]
#[repr(C)]
pub struct AddrInfo {
    pub ai_flags: i32,
    pub ai_family: i32,
    pub ai_socktype: i32,
    pub ai_protocol: i32,
    pub ai_addrlen: socklen_t,
    pub ai_addr: *mut c_void,
    pub ai_canonname: *mut u8,
    pub ai_next: *mut AddrInfo,
}

/// LP64 `pthread_mutex_t` (40 bytes on both Bionic ARM64 and glibc x86_64).
#[repr(C, align(8))]
struct PthreadMutexT {
    _opaque: [u64; 5],
}

impl PthreadMutexT {
    const fn zeroed() -> Self {
        Self { _opaque: [0; 5] }
    }
}

extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> i32;
    pub fn abort() -> !;

    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn connect(fd: i32, addr: *const c_void, addrlen: socklen_t) -> i32;
    fn bind(fd: i32, addr: *const c_void, addrlen: socklen_t) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn accept(fd: i32, addr: *mut c_void, addrlen: *mut socklen_t) -> i32;
    fn sendto(
        fd: i32,
        buf: *const c_void,
        len: usize,
        flags: i32,
        dest_addr: *const c_void,
        addrlen: socklen_t,
    ) -> isize;
    fn recvfrom(
        fd: i32,
        buf: *mut c_void,
        len: usize,
        flags: i32,
        src_addr: *mut c_void,
        addrlen: *mut socklen_t,
    ) -> isize;
    fn setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const c_void,
        optlen: socklen_t,
    ) -> i32;
    fn getsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *mut c_void,
        optlen: *mut socklen_t,
    ) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;

    fn open(pathname: *const u8, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    fn pread(fd: i32, buf: *mut c_void, count: usize, offset: i64) -> isize;
    fn pwrite(fd: i32, buf: *const c_void, count: usize, offset: i64) -> isize;
    fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
    fn fsync(fd: i32) -> i32;
    fn ftruncate(fd: i32, length: i64) -> i32;
    fn unlink(pathname: *const u8) -> i32;
    fn rename(oldpath: *const u8, newpath: *const u8) -> i32;
    fn mkdir(pathname: *const u8, mode: mode_t) -> i32;
    fn chmod(pathname: *const u8, mode: mode_t) -> i32;
    fn fchmod(fd: i32, mode: mode_t) -> i32;
    fn access(pathname: *const u8, mode: i32) -> i32;

    fn clock_gettime(clk_id: i32, tp: *mut TimeSpec) -> i32;
    fn nanosleep(req: *const TimeSpec, rem: *mut TimeSpec) -> i32;

    fn getaddrinfo(
        node: *const u8,
        service: *const u8,
        hints: *const AddrInfo,
        res: *mut *mut AddrInfo,
    ) -> i32;
    fn freeaddrinfo(res: *mut AddrInfo);

    #[link_name = "getenv"]
    fn c_getenv(name: *const u8) -> *const u8;

    fn pthread_mutex_lock(mutex: *mut PthreadMutexT) -> i32;
    fn pthread_mutex_unlock(mutex: *mut PthreadMutexT) -> i32;
    fn pthread_mutex_destroy(mutex: *mut PthreadMutexT) -> i32;
    fn pthread_create(
        thread: *mut pthread_t,
        attr: *const c_void,
        start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> i32;
    fn pthread_join(thread: pthread_t, retval: *mut *mut c_void) -> i32;
    fn pthread_detach(thread: pthread_t) -> i32;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut i32;
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut i32;
}

#[cfg(feature = "standalone")]
pub struct BionicAlloc;

#[cfg(feature = "standalone")]
unsafe impl core::alloc::GlobalAlloc for BionicAlloc {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let size = layout.size();
        let align = layout.align();
        if size == 0 {
            return align as *mut u8;
        }
        if align <= 16 {
            malloc(size) as *mut u8
        } else {
            let mut ptr: *mut c_void = ptr::null_mut();
            let eff_align = align.max(core::mem::size_of::<*mut c_void>());
            if posix_memalign(&mut ptr, eff_align, size) == 0 {
                ptr as *mut u8
            } else {
                ptr::null_mut()
            }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        if layout.size() != 0 && !ptr.is_null() {
            free(ptr as *mut c_void);
        }
    }

    unsafe fn realloc(
        &self,
        ptr: *mut u8,
        layout: core::alloc::Layout,
        new_size: usize,
    ) -> *mut u8 {
        if new_size == 0 {
            self.dealloc(ptr, layout);
            return layout.align() as *mut u8;
        }
        if layout.size() == 0 {
            let nl = core::alloc::Layout::from_size_align_unchecked(new_size, layout.align());
            return self.alloc(nl);
        }
        if layout.align() <= 16 {
            realloc(ptr as *mut c_void, new_size) as *mut u8
        } else {
            let nl = core::alloc::Layout::from_size_align_unchecked(new_size, layout.align());
            let new_ptr = self.alloc(nl);
            if !new_ptr.is_null() {
                ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
            new_ptr
        }
    }
}

#[cfg(feature = "standalone")]
#[global_allocator]
static GLOBAL_ALLOC: BionicAlloc = BionicAlloc;

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}

#[inline]
pub fn last_errno() -> i32 {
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

pub fn c_string(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

fn ms_to_timeval(ms: u64) -> TimeVal {
    TimeVal {
        tv_sec: (ms / 1000) as i64,
        tv_usec: ((ms % 1000) * 1000) as i64,
    }
}

fn set_fd_nonblocking(fd: i32, nonblocking: bool) -> Result<(), String> {
    unsafe {
        let flags = fcntl(fd, F_GETFL);
        if flags < 0 {
            return Err(format!("fcntl(F_GETFL) errno={}", last_errno()));
        }
        let new_flags = if nonblocking {
            flags | O_NONBLOCK
        } else {
            flags & !O_NONBLOCK
        };
        if fcntl(fd, F_SETFL, new_flags) < 0 {
            return Err(format!("fcntl(F_SETFL) errno={}", last_errno()));
        }
    }
    Ok(())
}

pub fn monotonic_ms() -> u64 {
    let mut ts = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        if clock_gettime(CLOCK_MONOTONIC, &mut ts) != 0 {
            return 0;
        }
    }
    (ts.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec as u64) / 1_000_000)
}

pub fn sleep_ms(ms: u64) {
    let mut req = TimeSpec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    let mut rem = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        while nanosleep(&req, &mut rem) == -1 && last_errno() == EINTR {
            req = rem;
        }
    }
}

pub fn getenv(name: &str) -> Option<String> {
    let cname = c_string(name);
    unsafe {
        let p = c_getenv(cname.as_ptr());
        if p.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        Some(String::from_utf8_lossy(slice::from_raw_parts(p, len)).into_owned())
    }
}

fn write_all_fd(fd: i32, s: &str) {
    let bytes = s.as_bytes();
    let mut off = 0usize;
    while off < bytes.len() {
        let n = unsafe {
            write(
                fd,
                bytes.as_ptr().add(off) as *const c_void,
                bytes.len() - off,
            )
        };
        if n > 0 {
            off += n as usize;
        } else if n < 0 && last_errno() == EINTR {
            continue;
        } else {
            break;
        }
    }
}

pub fn print_str(s: &str) {
    write_all_fd(STDOUT_FD, s);
}

pub fn eprint_str(s: &str) {
    write_all_fd(STDERR_FD, s);
}

pub fn parse_ipv4_literal(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut it = s.split('.');
    for slot in &mut octets {
        *slot = it.next()?.parse::<u8>().ok()?;
    }
    if it.next().is_some() {
        return None;
    }
    Some(octets)
}

pub fn resolve_ipv4(host: &str) -> Result<[u8; 4], String> {
    if let Some(ip) = parse_ipv4_literal(host) {
        return Ok(ip);
    }
    let c_host = c_string(host);
    let hints = AddrInfo {
        ai_flags: 0,
        ai_family: AF_INET,
        ai_socktype: SOCK_STREAM,
        ai_protocol: 0,
        ai_addrlen: 0,
        #[cfg(target_os = "android")]
        ai_canonname: ptr::null_mut(),
        ai_addr: ptr::null_mut(),
        #[cfg(not(target_os = "android"))]
        ai_canonname: ptr::null_mut(),
        ai_next: ptr::null_mut(),
    };
    let mut res: *mut AddrInfo = ptr::null_mut();
    let rc = unsafe { getaddrinfo(c_host.as_ptr(), ptr::null(), &hints, &mut res) };
    if rc != 0 {
        return Err(format!("getaddrinfo({host}) failed: {rc}"));
    }
    let mut out = None;
    let mut cur = res;
    unsafe {
        while !cur.is_null() {
            let info = &*cur;
            if info.ai_family == AF_INET
                && !info.ai_addr.is_null()
                && (info.ai_addrlen as usize) >= core::mem::size_of::<SockAddrIn>()
            {
                let sa = &*(info.ai_addr as *const SockAddrIn);
                out = Some(sa.sin_addr);
                break;
            }
            cur = info.ai_next;
        }
        freeaddrinfo(res);
    }
    out.ok_or_else(|| format!("no IPv4 address for {host}"))
}

pub fn resolve_ipv6(host: &str) -> Result<[u8; 16], String> {
    let c_host = c_string(host);
    let hints = AddrInfo {
        ai_flags: 0,
        ai_family: AF_INET6,
        ai_socktype: SOCK_STREAM,
        ai_protocol: 0,
        ai_addrlen: 0,
        #[cfg(target_os = "android")]
        ai_canonname: ptr::null_mut(),
        ai_addr: ptr::null_mut(),
        #[cfg(not(target_os = "android"))]
        ai_canonname: ptr::null_mut(),
        ai_next: ptr::null_mut(),
    };
    let mut res: *mut AddrInfo = ptr::null_mut();
    let rc = unsafe { getaddrinfo(c_host.as_ptr(), ptr::null(), &hints, &mut res) };
    if rc != 0 {
        return Err(format!("getaddrinfo6({host}) failed: {rc}"));
    }
    let mut out = None;
    let mut cur = res;
    unsafe {
        while !cur.is_null() {
            let info = &*cur;
            if info.ai_family == AF_INET6
                && !info.ai_addr.is_null()
                && (info.ai_addrlen as usize) >= core::mem::size_of::<SockAddrIn6>()
            {
                let sa = &*(info.ai_addr as *const SockAddrIn6);
                out = Some(sa.sin6_addr);
                break;
            }
            cur = info.ai_next;
        }
        freeaddrinfo(res);
    }
    out.ok_or_else(|| format!("no IPv6 address for {host}"))
}

pub fn path_exists(path: &str) -> bool {
    let c = c_string(path);
    unsafe { access(c.as_ptr(), 0) == 0 }
}

pub fn remove_file(path: &str) {
    let c = c_string(path);
    unsafe {
        unlink(c.as_ptr());
    }
}

pub fn rename_file(old_path: &str, new_path: &str) -> Result<(), String> {
    let c_old = c_string(old_path);
    let c_new = c_string(new_path);
    if unsafe { rename(c_old.as_ptr(), c_new.as_ptr()) } != 0 {
        return Err(format!(
            "rename({old_path} -> {new_path}) errno={}",
            last_errno()
        ));
    }
    Ok(())
}

pub fn file_size(path: &str) -> Option<u64> {
    let c = c_string(path);
    let fd = unsafe { open(c.as_ptr(), O_RDONLY, 0) };
    if fd < 0 {
        return None;
    }
    let sz = unsafe { lseek(fd, 0, SEEK_END) };
    unsafe {
        close(fd);
    }
    if sz < 0 {
        None
    } else {
        Some(sz as u64)
    }
}

pub fn write_atomic(path: &str, data: &[u8]) -> Result<(), String> {
    let tmp = format!("{path}.tmp");
    {
        let f = RawFile::create_rw_prealloc(&tmp, 0)?;
        f.pwrite_all(0, data)?;
        f.sync_all();
    }
    rename_file(&tmp, path)
}

pub fn mkdir_p(path: &str) -> Result<(), String> {
    if path.is_empty() || path == "/" || path == "." {
        return Ok(());
    }
    let mut cur = String::new();
    let abs = path.starts_with('/');
    if abs {
        cur.push('/');
    }
    for part in path.split('/').filter(|p| !p.is_empty()) {
        if !cur.is_empty() && !cur.ends_with('/') {
            cur.push('/');
        }
        cur.push_str(part);
        let c = c_string(&cur);
        let rc = unsafe { mkdir(c.as_ptr(), 0o2775) };
        if rc == 0 {
            // Bypass daemon umask so Android MediaProvider / Files app (media_rw group) can delete/rename.
            unsafe {
                chmod(c.as_ptr(), 0o2775);
            }
        } else if last_errno() != EEXIST {
            return Err(format!("mkdir({cur}) errno={}", last_errno()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TcpSocket
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollEvents {
    pub readable: bool,
    pub writable: bool,
    pub err: bool,
    pub hup: bool,
    pub nval: bool,
}

pub struct TcpSocket {
    fd: i32,
}

impl TcpSocket {
    pub fn connect_ipv4(ip: [u8; 4], port: u16, timeout_ms: u64) -> Result<Self, String> {
        let fd = unsafe { socket(AF_INET, SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(format!("socket(TCP) errno={}", last_errno()));
        }
        let sock = Self { fd };
        let addr = SockAddrIn {
            sin_family: AF_INET as u16,
            sin_port: port.to_be(),
            sin_addr: ip,
            sin_zero: [0; 8],
        };

        if timeout_ms > 0 {
            set_fd_nonblocking(fd, true)?;
            let rc = unsafe {
                connect(
                    fd,
                    &addr as *const SockAddrIn as *const c_void,
                    core::mem::size_of::<SockAddrIn>() as socklen_t,
                )
            };
            if rc < 0 {
                let err = last_errno();
                if err != EINPROGRESS {
                    return Err(format!("connect errno={err}"));
                }
                let mut pfd = PollFd {
                    fd,
                    events: POLLOUT,
                    revents: 0,
                };
                let tmo = timeout_ms.min(i32::MAX as u64) as i32;
                let prc = loop {
                    let r = unsafe { poll(&mut pfd, 1, tmo) };
                    if r < 0 && last_errno() == EINTR {
                        continue;
                    }
                    break r;
                };
                if prc == 0 {
                    return Err(format!("connect timed out ({timeout_ms}ms)"));
                }
                if prc < 0 {
                    return Err(format!("poll errno={}", last_errno()));
                }
                let mut so_err: i32 = 0;
                let mut so_len = core::mem::size_of::<i32>() as socklen_t;
                unsafe {
                    getsockopt(
                        fd,
                        SOL_SOCKET,
                        SO_ERROR,
                        &mut so_err as *mut i32 as *mut c_void,
                        &mut so_len,
                    );
                }
                if so_err != 0 {
                    return Err(format!("connect SO_ERROR={so_err}"));
                }
            }
            set_fd_nonblocking(fd, false)?;
            sock.set_timeouts(timeout_ms, timeout_ms);
        } else {
            let rc = unsafe {
                connect(
                    fd,
                    &addr as *const SockAddrIn as *const c_void,
                    core::mem::size_of::<SockAddrIn>() as socklen_t,
                )
            };
            if rc < 0 {
                return Err(format!("connect errno={}", last_errno()));
            }
        }

        let nodelay: i32 = 1;
        let quickack: i32 = 1;
        let buf_sz: i32 = 2 * 1024 * 1024; // 2 MiB TCP RCVBUF for 5G / Wi-Fi 7 BDP
        unsafe {
            setsockopt(
                fd,
                IPPROTO_TCP,
                TCP_NODELAY,
                &nodelay as *const i32 as *const c_void,
                core::mem::size_of::<i32>() as socklen_t,
            );
            setsockopt(
                fd,
                IPPROTO_TCP,
                TCP_QUICKACK,
                &quickack as *const i32 as *const c_void,
                core::mem::size_of::<i32>() as socklen_t,
            );
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVBUF,
                &buf_sz as *const i32 as *const c_void,
                core::mem::size_of::<i32>() as socklen_t,
            );
        }
        Ok(sock)
    }

    pub fn connect_ipv6(ip: [u8; 16], port: u16, timeout_ms: u64) -> Result<Self, String> {
        let fd = unsafe { socket(AF_INET6, SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(format!("socket(TCP6) errno={}", last_errno()));
        }
        let sock = Self { fd };
        let addr = SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: ip,
            sin6_scope_id: 0,
        };

        if timeout_ms > 0 {
            set_fd_nonblocking(fd, true)?;
            let rc = unsafe {
                connect(
                    fd,
                    &addr as *const SockAddrIn6 as *const c_void,
                    core::mem::size_of::<SockAddrIn6>() as socklen_t,
                )
            };
            if rc < 0 {
                let err = last_errno();
                if err != EINPROGRESS {
                    return Err(format!("connect6 errno={err}"));
                }
                let mut pfd = PollFd {
                    fd,
                    events: POLLOUT,
                    revents: 0,
                };
                let tmo = timeout_ms.min(i32::MAX as u64) as i32;
                let prc = loop {
                    let r = unsafe { poll(&mut pfd, 1, tmo) };
                    if r < 0 && last_errno() == EINTR {
                        continue;
                    }
                    break r;
                };
                if prc == 0 {
                    return Err(format!("connect6 timed out ({timeout_ms}ms)"));
                }
                if prc < 0 {
                    return Err(format!("poll6 errno={}", last_errno()));
                }
                let mut so_err: i32 = 0;
                let mut so_len = core::mem::size_of::<i32>() as socklen_t;
                unsafe {
                    getsockopt(
                        fd,
                        SOL_SOCKET,
                        SO_ERROR,
                        &mut so_err as *mut i32 as *mut c_void,
                        &mut so_len,
                    );
                }
                if so_err != 0 {
                    return Err(format!("connect6 SO_ERROR={so_err}"));
                }
            }
            set_fd_nonblocking(fd, false)?;
            sock.set_timeouts(timeout_ms, timeout_ms);
        } else {
            let rc = unsafe {
                connect(
                    fd,
                    &addr as *const SockAddrIn6 as *const c_void,
                    core::mem::size_of::<SockAddrIn6>() as socklen_t,
                )
            };
            if rc < 0 {
                return Err(format!("connect6 errno={}", last_errno()));
            }
        }

        let nodelay: i32 = 1;
        let quickack: i32 = 1;
        let buf_sz: i32 = 2 * 1024 * 1024;
        unsafe {
            setsockopt(
                fd,
                IPPROTO_TCP,
                TCP_NODELAY,
                &nodelay as *const i32 as *const c_void,
                core::mem::size_of::<i32>() as socklen_t,
            );
            setsockopt(
                fd,
                IPPROTO_TCP,
                TCP_QUICKACK,
                &quickack as *const i32 as *const c_void,
                core::mem::size_of::<i32>() as socklen_t,
            );
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVBUF,
                &buf_sz as *const i32 as *const c_void,
                core::mem::size_of::<i32>() as socklen_t,
            );
        }
        Ok(sock)
    }

    pub fn connect_host(host: &str, port: u16, timeout_ms: u64) -> Result<Self, String> {
        let ip = resolve_ipv4(host)?;
        Self::connect_ipv4(ip, port, timeout_ms)
    }

    pub fn set_timeouts(&self, read_ms: u64, write_ms: u64) {
        let rtv = ms_to_timeval(read_ms);
        let wtv = ms_to_timeval(write_ms);
        unsafe {
            setsockopt(
                self.fd,
                SOL_SOCKET,
                SO_RCVTIMEO,
                &rtv as *const TimeVal as *const c_void,
                core::mem::size_of::<TimeVal>() as socklen_t,
            );
            setsockopt(
                self.fd,
                SOL_SOCKET,
                SO_SNDTIMEO,
                &wtv as *const TimeVal as *const c_void,
                core::mem::size_of::<TimeVal>() as socklen_t,
            );
        }
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        loop {
            let n = unsafe { read(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(format!("tcp read errno={err}"));
        }
    }

    pub fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<(), String> {
        while !buf.is_empty() {
            let n = self.read(buf)?;
            if n == 0 {
                return Err(String::from("tcp EOF"));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    pub fn write_all(&mut self, mut buf: &[u8]) -> Result<(), String> {
        while !buf.is_empty() {
            let n = unsafe { write(self.fd, buf.as_ptr() as *const c_void, buf.len()) };
            if n > 0 {
                buf = &buf[n as usize..];
            } else if n < 0 && last_errno() == EINTR {
                continue;
            } else {
                return Err(format!("tcp write errno={}", last_errno()));
            }
        }
        Ok(())
    }

    #[inline]
    pub fn as_raw_fd(&self) -> i32 {
        self.fd
    }

    /// Toggle `O_NONBLOCK` on the underlying TCP file descriptor.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), String> {
        set_fd_nonblocking(self.fd, nonblocking)
    }

    /// Nonblocking `read(2)`:
    /// - `Ok(Some(n))` with `n > 0`: `n` bytes read into `buf[..n]`.
    /// - `Ok(Some(0))`: clean EOF from peer.
    /// - `Ok(None)`: `EAGAIN` / `EWOULDBLOCK` (no bytes currently available).
    /// - `Err(_)`: fatal socket error (`EINTR` is retried transparently).
    pub fn read_nonblocking(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        if buf.is_empty() {
            return Ok(Some(0));
        }
        loop {
            let n = unsafe { read(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n >= 0 {
                return Ok(Some(n as usize));
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN || err == EWOULDBLOCK {
                return Ok(None);
            }
            return Err(format!("tcp nonblocking read errno={err}"));
        }
    }

    /// Nonblocking `write(2)`:
    /// - `Ok(Some(n))`: `n` bytes written from `buf[..n]`.
    /// - `Ok(None)`: `EAGAIN` / `EWOULDBLOCK` (send buffer full).
    /// - `Err(_)`: fatal socket error (`EINTR` is retried transparently).
    pub fn write_nonblocking(&mut self, buf: &[u8]) -> Result<Option<usize>, String> {
        if buf.is_empty() {
            return Ok(Some(0));
        }
        loop {
            let n = unsafe { write(self.fd, buf.as_ptr() as *const c_void, buf.len()) };
            if n >= 0 {
                return Ok(Some(n as usize));
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN || err == EWOULDBLOCK {
                return Ok(None);
            }
            return Err(format!("tcp nonblocking write errno={err}"));
        }
    }

    /// Wait up to `timeout_ms` for `POLLIN` and/or `POLLOUT` (plus kernel error/hangup flags).
    pub fn poll_events(
        &self,
        want_read: bool,
        want_write: bool,
        timeout_ms: u64,
    ) -> Result<PollEvents, String> {
        let mut events: i16 = 0;
        if want_read {
            events |= POLLIN;
        }
        if want_write {
            events |= POLLOUT;
        }
        let mut pfd = PollFd {
            fd: self.fd,
            events,
            revents: 0,
        };
        let tmo = timeout_ms.min(i32::MAX as u64) as i32;
        loop {
            let r = unsafe { poll(&mut pfd, 1, tmo) };
            if r < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                return Err(format!("poll errno={err}"));
            }
            if r == 0 {
                return Ok(PollEvents::default());
            }
            return Ok(PollEvents {
                readable: (pfd.revents & POLLIN) != 0,
                writable: (pfd.revents & POLLOUT) != 0,
                err: (pfd.revents & POLLERR) != 0,
                hup: (pfd.revents & POLLHUP) != 0,
                nval: (pfd.revents & POLLNVAL) != 0,
            });
        }
    }

    /// Wait up to `timeout_ms` for the socket to become readable (or hangup/error).
    /// Returns `Ok(true)` if an event is ready, `Ok(false)` on timeout.
    pub fn poll_readable(&self, timeout_ms: u64) -> Result<bool, String> {
        let ev = self.poll_events(true, false, timeout_ms)?;
        Ok(ev.readable || ev.err || ev.hup || ev.nval)
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// UdpSocket
// ---------------------------------------------------------------------------

pub struct UdpSocket {
    fd: i32,
}

impl UdpSocket {
    pub fn bind_ephemeral() -> Result<Self, String> {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(format!("socket(UDP) errno={}", last_errno()));
        }
        let sock = Self { fd };
        let addr = SockAddrIn {
            sin_family: AF_INET as u16,
            sin_port: 0,
            sin_addr: [0, 0, 0, 0],
            sin_zero: [0; 8],
        };
        let rc = unsafe {
            bind(
                fd,
                &addr as *const SockAddrIn as *const c_void,
                core::mem::size_of::<SockAddrIn>() as socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!("udp bind errno={}", last_errno()));
        }
        set_fd_nonblocking(fd, true)?;
        Ok(sock)
    }

    pub fn send_to(&self, buf: &[u8], ip: [u8; 4], port: u16) -> Result<usize, String> {
        let addr = SockAddrIn {
            sin_family: AF_INET as u16,
            sin_port: port.to_be(),
            sin_addr: ip,
            sin_zero: [0; 8],
        };
        loop {
            let n = unsafe {
                sendto(
                    self.fd,
                    buf.as_ptr() as *const c_void,
                    buf.len(),
                    0,
                    &addr as *const SockAddrIn as *const c_void,
                    core::mem::size_of::<SockAddrIn>() as socklen_t,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(format!("udp sendto errno={err}"));
        }
    }

    pub fn try_recv_from(&self, buf: &mut [u8]) -> Result<Option<(usize, [u8; 4], u16)>, String> {
        let mut addr = SockAddrIn {
            sin_family: 0,
            sin_port: 0,
            sin_addr: [0; 4],
            sin_zero: [0; 8],
        };
        let mut addrlen = core::mem::size_of::<SockAddrIn>() as socklen_t;
        loop {
            let n = unsafe {
                recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    &mut addr as *mut SockAddrIn as *mut c_void,
                    &mut addrlen,
                )
            };
            if n >= 0 {
                return Ok(Some((
                    n as usize,
                    addr.sin_addr,
                    u16::from_be(addr.sin_port),
                )));
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN {
                return Ok(None);
            }
            return Err(format!("udp recvfrom errno={err}"));
        }
    }

    pub fn bind_ephemeral_v6() -> Result<Self, String> {
        let fd = unsafe { socket(AF_INET6, SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(format!("socket(UDP6) errno={}", last_errno()));
        }
        let sock = Self { fd };
        let addr = SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: [0; 16],
            sin6_scope_id: 0,
        };
        let rc = unsafe {
            bind(
                fd,
                &addr as *const SockAddrIn6 as *const c_void,
                core::mem::size_of::<SockAddrIn6>() as socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!("udp6 bind errno={}", last_errno()));
        }
        set_fd_nonblocking(fd, true)?;
        Ok(sock)
    }

    pub fn send_to_v6(&self, buf: &[u8], ip: [u8; 16], port: u16) -> Result<usize, String> {
        let addr = SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: ip,
            sin6_scope_id: 0,
        };
        loop {
            let n = unsafe {
                sendto(
                    self.fd,
                    buf.as_ptr() as *const c_void,
                    buf.len(),
                    0,
                    &addr as *const SockAddrIn6 as *const c_void,
                    core::mem::size_of::<SockAddrIn6>() as socklen_t,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(format!("udp6 sendto errno={err}"));
        }
    }

    pub fn try_recv_from_v6(
        &self,
        buf: &mut [u8],
    ) -> Result<Option<(usize, [u8; 16], u16)>, String> {
        let mut addr = SockAddrIn6 {
            sin6_family: 0,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: [0; 16],
            sin6_scope_id: 0,
        };
        let mut addrlen = core::mem::size_of::<SockAddrIn6>() as socklen_t;
        loop {
            let n = unsafe {
                recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    &mut addr as *mut SockAddrIn6 as *mut c_void,
                    &mut addrlen,
                )
            };
            if n >= 0 {
                return Ok(Some((
                    n as usize,
                    addr.sin6_addr,
                    u16::from_be(addr.sin6_port),
                )));
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN {
                return Ok(None);
            }
            return Err(format!("udp6 recvfrom errno={err}"));
        }
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// UnixListener & UnixStream
// ---------------------------------------------------------------------------

pub struct UnixListener {
    fd: i32,
}

impl UnixListener {
    pub fn from_raw_fd(fd: i32) -> Self {
        // Android `init` creates and binds `ANDROID_SOCKET_*` stream sockets
        // without calling `listen()`. Ensure the socket is listening before
        // `accept()` is invoked.
        unsafe {
            let _ = listen(fd, 64);
        }
        Self { fd }
    }

    pub fn bind(path: &str) -> Result<Self, String> {
        let bytes = path.as_bytes();
        if bytes.len() >= 108 {
            return Err(String::from("unix socket path too long"));
        }
        let c = c_string(path);
        unsafe {
            unlink(c.as_ptr());
        }
        let fd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(format!("socket(AF_UNIX) errno={}", last_errno()));
        }
        let listener = Self { fd };
        let mut addr = SockAddrUn {
            sun_family: AF_UNIX as u16,
            sun_path: [0; 108],
        };
        addr.sun_path[..bytes.len()].copy_from_slice(bytes);
        let addrlen = (2 + bytes.len() + 1) as socklen_t;
        let rc = unsafe { bind(fd, &addr as *const SockAddrUn as *const c_void, addrlen) };
        if rc < 0 {
            return Err(format!("unix bind({path}) errno={}", last_errno()));
        }
        if unsafe { listen(fd, 16) } < 0 {
            return Err(format!("unix listen errno={}", last_errno()));
        }
        Ok(listener)
    }

    pub fn set_nonblocking(&self, nb: bool) -> Result<(), String> {
        set_fd_nonblocking(self.fd, nb)
    }

    pub fn accept(&self) -> Result<Option<UnixStream>, String> {
        loop {
            let cfd = unsafe { accept(self.fd, ptr::null_mut(), ptr::null_mut()) };
            if cfd >= 0 {
                return Ok(Some(UnixStream { fd: cfd }));
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN {
                return Ok(None);
            }
            return Err(format!("unix accept errno={err}"));
        }
    }
}

impl Drop for UnixListener {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
        }
    }
}

pub struct UnixStream {
    fd: i32,
}

impl UnixStream {
    pub fn connect(path: &str) -> Result<Self, String> {
        let bytes = path.as_bytes();
        if bytes.len() >= 108 {
            return Err(String::from("unix socket path too long"));
        }
        let fd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(format!("socket(AF_UNIX) errno={}", last_errno()));
        }
        let stream = Self { fd };
        let mut addr = SockAddrUn {
            sun_family: AF_UNIX as u16,
            sun_path: [0; 108],
        };
        addr.sun_path[..bytes.len()].copy_from_slice(bytes);
        let addrlen = (2 + bytes.len() + 1) as socklen_t;
        let rc = unsafe { connect(fd, &addr as *const SockAddrUn as *const c_void, addrlen) };
        if rc < 0 {
            return Err(format!("unix connect({path}) errno={}", last_errno()));
        }
        Ok(stream)
    }

    pub fn set_read_timeout_ms(&self, ms: u64) {
        let tv = ms_to_timeval(ms);
        unsafe {
            setsockopt(
                self.fd,
                SOL_SOCKET,
                SO_RCVTIMEO,
                &tv as *const TimeVal as *const c_void,
                core::mem::size_of::<TimeVal>() as socklen_t,
            );
        }
    }

    pub fn read_line(&mut self, out: &mut String, max_len: usize) -> Result<usize, String> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while buf.len() < max_len {
            let n = unsafe { read(self.fd, byte.as_mut_ptr() as *mut c_void, 1) };
            if n == 1 {
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            } else if n == 0 {
                break;
            } else {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN {
                    return Ok(0);
                }
                return Err(format!("unix read errno={err}"));
            }
        }
        let count = buf.len();
        out.push_str(&String::from_utf8_lossy(&buf));
        Ok(count)
    }

    pub fn write_all(&mut self, mut buf: &[u8]) -> Result<(), String> {
        while !buf.is_empty() {
            let n = unsafe { write(self.fd, buf.as_ptr() as *const c_void, buf.len()) };
            if n > 0 {
                buf = &buf[n as usize..];
            } else if n < 0 && last_errno() == EINTR {
                continue;
            } else {
                return Err(format!("unix write errno={}", last_errno()));
            }
        }
        Ok(())
    }
}

impl Drop for UnixStream {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RawFile (Lock-free pwrite64 / pread64)
// ---------------------------------------------------------------------------

pub struct RawFile {
    fd: i32,
}

unsafe impl Send for RawFile {}
unsafe impl Sync for RawFile {}

impl RawFile {
    pub fn open_read(path: &str) -> Result<Self, String> {
        let c = c_string(path);
        let fd = unsafe { open(c.as_ptr(), O_RDONLY, 0) };
        if fd < 0 {
            return Err(format!("open({path}) errno={}", last_errno()));
        }
        Ok(Self { fd })
    }

    pub fn create_rw_prealloc(path: &str, len: u64) -> Result<Self, String> {
        if let Some(idx) = path.rfind('/') {
            if idx > 0 {
                let _ = mkdir_p(&path[..idx]);
            }
        }
        let c = c_string(path);
        let fd = unsafe { open(c.as_ptr(), O_CREAT | O_RDWR | O_TRUNC, 0o664) };
        if fd < 0 {
            return Err(format!("open({path}) errno={}", last_errno()));
        }
        // Ensure group-writable (media_rw) regardless of daemon umask.
        unsafe {
            fchmod(fd, 0o664);
        }
        let file = Self { fd };
        if len > 0 && unsafe { ftruncate(fd, len as i64) } != 0 {
            return Err(format!("ftruncate({path}, {len}) errno={}", last_errno()));
        }
        Ok(file)
    }

    pub fn open_rw_no_trunc(path: &str, len: u64) -> Result<Self, String> {
        if let Some(idx) = path.rfind('/') {
            if idx > 0 {
                let _ = mkdir_p(&path[..idx]);
            }
        }
        let c = c_string(path);
        let fd = unsafe { open(c.as_ptr(), O_CREAT | O_RDWR, 0o664) };
        if fd < 0 {
            return Err(format!("open({path}) errno={}", last_errno()));
        }
        unsafe {
            fchmod(fd, 0o664);
        }
        let file = Self { fd };
        if len > 0 && unsafe { ftruncate(fd, len as i64) } != 0 {
            return Err(format!("ftruncate({path}, {len}) errno={}", last_errno()));
        }
        Ok(file)
    }

    pub fn pwrite_all(&self, mut offset: u64, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            let n = unsafe {
                pwrite(
                    self.fd,
                    data.as_ptr() as *const c_void,
                    data.len(),
                    offset as i64,
                )
            };
            if n > 0 {
                data = &data[n as usize..];
                offset += n as u64;
            } else if n < 0 && last_errno() == EINTR {
                continue;
            } else {
                return Err(format!("pwrite errno={}", last_errno()));
            }
        }
        Ok(())
    }

    pub fn pread_all(&self, mut offset: u64, mut buf: &mut [u8]) -> Result<(), String> {
        while !buf.is_empty() {
            let n = unsafe {
                pread(
                    self.fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    offset as i64,
                )
            };
            if n > 0 {
                buf = &mut buf[n as usize..];
                offset += n as u64;
            } else if n == 0 {
                return Err(String::from("pread unexpected EOF"));
            } else if last_errno() == EINTR {
                continue;
            } else {
                return Err(format!("pread errno={}", last_errno()));
            }
        }
        Ok(())
    }

    pub fn sync_all(&self) {
        unsafe {
            fsync(self.fd);
        }
    }

    pub fn read_to_end(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = unsafe { read(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n > 0 {
                out.extend_from_slice(&buf[..n as usize]);
            } else if n == 0 {
                return Ok(out);
            } else if last_errno() == EINTR {
                continue;
            } else {
                return Err(format!("read_to_end errno={}", last_errno()));
            }
        }
    }
}

impl Drop for RawFile {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Mutex & pthread_create
// ---------------------------------------------------------------------------

pub struct Mutex<T> {
    raw: UnsafeCell<PthreadMutexT>,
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
            raw: UnsafeCell::new(PthreadMutexT::zeroed()),
            data: UnsafeCell::new(val),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        unsafe {
            pthread_mutex_lock(self.raw.get());
        }
        MutexGuard { lock: self }
    }
}

impl<T> Drop for Mutex<T> {
    fn drop(&mut self) {
        unsafe {
            pthread_mutex_destroy(self.raw.get());
        }
    }
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        unsafe {
            pthread_mutex_unlock(self.lock.raw.get());
        }
    }
}

pub struct ThreadHandle {
    tid: pthread_t,
    joined: bool,
}

impl ThreadHandle {
    pub fn join(mut self) {
        if !self.joined {
            self.joined = true;
            unsafe {
                pthread_join(self.tid, ptr::null_mut());
            }
        }
    }
}

impl Drop for ThreadHandle {
    fn drop(&mut self) {
        if !self.joined {
            self.joined = true;
            unsafe {
                pthread_detach(self.tid);
            }
        }
    }
}

extern "C" fn thread_trampoline(arg: *mut c_void) -> *mut c_void {
    let boxed: Box<Box<dyn FnOnce() + Send>> = unsafe { Box::from_raw(arg as *mut _) };
    boxed();
    ptr::null_mut()
}

pub fn spawn_thread<F: FnOnce() + Send + 'static>(f: F) -> Result<ThreadHandle, String> {
    let inner: Box<dyn FnOnce() + Send> = Box::new(f);
    let outer: Box<Box<dyn FnOnce() + Send>> = Box::new(inner);
    let arg = Box::into_raw(outer) as *mut c_void;
    let mut tid: pthread_t = 0;
    let rc = unsafe { pthread_create(&mut tid, ptr::null(), thread_trampoline, arg) };
    if rc != 0 {
        unsafe {
            let _ = Box::from_raw(arg as *mut Box<dyn FnOnce() + Send>);
        }
        return Err(format!("pthread_create failed: {rc}"));
    }
    Ok(ThreadHandle { tid, joined: false })
}
