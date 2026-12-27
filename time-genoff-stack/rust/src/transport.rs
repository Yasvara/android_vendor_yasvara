// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Abstract Unix domain socket transport for `"\0time_genoff"` (`addrlen = 14`).

use core::ffi::{c_char, c_int, c_long, c_void};

use crate::abi::{GenoffWirePacket, NEG_EINVAL};

pub const DEFAULT_ABSTRACT_NAME: &[u8] = b"time_genoff";

const AF_UNIX: c_int = 1;
const SOCK_STREAM: c_int = 1;
const SOCK_CLOEXEC: c_int = 0o2000000;
const SOL_SOCKET: c_int = 1;
const SO_RCVTIMEO: c_int = 20;
const SO_SNDTIMEO: c_int = 21;
const MSG_NOSIGNAL: c_int = 0x4000;
const EINTR: c_int = 4;

const IO_TIMEOUT_SECS: c_long = 10;

#[repr(C)]
struct Timeval {
    tv_sec: c_long,
    tv_usec: c_long,
}

#[repr(C)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn close(fd: c_int) -> c_int;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;

    #[cfg(target_os = "android")]
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

#[inline]
fn last_errno() -> c_int {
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

#[inline]
pub fn log_error(msg_nul: &'static [u8]) {
    #[cfg(target_os = "android")]
    unsafe {
        const ANDROID_LOG_ERROR: c_int = 6;
        const TAG: &[u8] = b"QC-time-services\0";
        let _ = __android_log_write(
            ANDROID_LOG_ERROR,
            TAG.as_ptr() as *const c_char,
            msg_nul.as_ptr() as *const c_char,
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = msg_nul;
        let _ = core::mem::size_of::<c_char>();
    }
}

/// RAII socket descriptor guard (guarantees single `close`, preventing stock double-close bug).
struct FdGuard(c_int);

impl Drop for FdGuard {
    #[inline]
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                let _ = close(self.0);
            }
            self.0 = -1;
        }
    }
}

fn send_exact(fd: c_int, data: &[u8]) -> Result<(), c_int> {
    let mut sent = 0usize;
    while sent < data.len() {
        let rc = unsafe {
            send(
                fd,
                data[sent..].as_ptr() as *const c_void,
                data.len() - sent,
                MSG_NOSIGNAL,
            )
        };
        if rc < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(NEG_EINVAL);
        }
        if rc == 0 {
            return Err(NEG_EINVAL);
        }
        sent += rc as usize;
    }
    Ok(())
}

fn recv_exact(fd: c_int, buf: &mut [u8]) -> Result<(), c_int> {
    let mut got = 0usize;
    while got < buf.len() {
        let rc = unsafe {
            recv(
                fd,
                buf[got..].as_mut_ptr() as *mut c_void,
                buf.len() - got,
                0,
            )
        };
        if rc < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(NEG_EINVAL);
        }
        if rc == 0 {
            return Err(NEG_EINVAL);
        }
        got += rc as usize;
    }
    Ok(())
}

/// Perform a single 32-byte request/response transaction over the abstract Unix socket
/// `"\0<socket_name>"` (with 10-second `SO_RCVTIMEO` & `SO_SNDTIMEO`).
pub fn exchange_packet(
    socket_name: &[u8],
    pkt: &mut GenoffWirePacket,
) -> Result<(), c_int> {
    if socket_name.is_empty() || socket_name.len() > 107 {
        return Err(NEG_EINVAL);
    }

    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        log_error(b"Lib:time_genoff: Unable to create socket\0");
        return Err(NEG_EINVAL);
    }
    let guard = FdGuard(fd);

    let tv = Timeval {
        tv_sec: IO_TIMEOUT_SECS,
        tv_usec: 0,
    };
    let tv_len = core::mem::size_of::<Timeval>() as u32;
    unsafe {
        let _ = setsockopt(
            guard.0,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&tv as *const Timeval).cast(),
            tv_len,
        );
        let _ = setsockopt(
            guard.0,
            SOL_SOCKET,
            SO_SNDTIMEO,
            (&tv as *const Timeval).cast(),
            tv_len,
        );
    }

    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    addr.sun_path[0] = 0;
    addr.sun_path[1..1 + socket_name.len()].copy_from_slice(socket_name);
    // Exact addrlen = offsetof(sockaddr_un, sun_path) (2) + 1 ('\0') + name.len() (14 for "time_genoff").
    let addrlen = (2 + 1 + socket_name.len()) as u32;

    loop {
        let rc = unsafe { connect(guard.0, (&addr as *const SockAddrUn).cast(), addrlen) };
        if rc == 0 {
            break;
        }
        if last_errno() == EINTR {
            continue;
        }
        log_error(b"Lib:time_genoff: Connection failed\0");
        return Err(NEG_EINVAL);
    }

    if send_exact(guard.0, pkt.as_bytes()).is_err() {
        log_error(b"Lib:time_genoff: Send to server failed\0");
        return Err(NEG_EINVAL);
    }

    if recv_exact(guard.0, pkt.as_bytes_mut()).is_err() {
        log_error(b"Lib:time_genoff: Unable to recv data\0");
        return Err(NEG_EINVAL);
    }

    Ok(())
}
