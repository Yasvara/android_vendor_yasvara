// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `libadsp_default_listener.so` / `libcdsp_default_listener.so` implementation.
//!
//! Verified against stock `/vendor/lib64/libadsp_default_listener.so` (`0x61f0`):
//! - Parses `argc/argv`:
//!   - `argc >= 3`: `argv[1]` = `"rootpd"` | `"sensorspd"` | `"audiopd"` | staticpd,
//!     `argv[2]` = `"adsp"` | `"cdsp"` | `"mdsp"` | `"sdsp"` | `"cdsp1"`
//!   - `argc == 2`: explicit URI or staticpd name (`"audiopd"`, `"sensorspd"`, `"oispd"`)
//!   - `argc == 1`: default `attachguestos` on library's `DEFAULT_DOMAIN_ID`
//! - Waits for `/dev/fastrpc-<dom>-secure` via `stat()` + `inotify` (`IN_CREATE`)
//! - Sets `ADSP_LISTENER_MEM_CACHE_SIZE=1048576` if unset
//! - Opens `adsp_default_listener1` skel URI + calls `adsp_default_listener1_register` (`mid=2`)
//!   (falls back to legacy `"adsp_default_listener"` + `mid=0`)
//! - Opens `ITRANSPORT_PREFIX "geteventfd&_dom=<dom>"` and blocks in `poll()` until DSP exit/SSR!

use alloc::vec::Vec;
use core::ffi::{c_char, c_int};
use core::ptr;

use crate::error::*;
use crate::scalars::{
    domain_uri_suffix, parse_domain_from_uri, parse_standalone_domain, remote_scalars_make,
    secure_device_basename, RemoteArg, RemoteHandle, RemoteHandle64, ADSP_DOMAIN_ID,
    INVALID_HANDLE32, INVALID_HANDLE64, ITRANSPORT_PREFIX,
};
use crate::sys::{
    self, InotifyEventHeader, PollFd, RawStat, IN_CLOEXEC, IN_CREATE, POLLIN,
};

/// `adsp_default_listener1` DSP skeleton URI base (verified at `libadsp_default_listener.so` `0x1600`).
pub const LISTENER1_SKEL_URI: &[u8] =
    b"file:///libadsp_default_listener1_skel.so?adsp_default_listener1_skel_handle_invoke&_modver=1.0";

/// `adsp_default_listener1_register` method scalar (`mid=2`, `in=0`, `out=0`, verified at `0x6c48`).
pub const LISTENER1_REGISTER_SCALAR: u32 = remote_scalars_make(2, 0, 0);

/// Legacy `adsp_default_listener_register` method scalar (`mid=0`, `in=0`, `out=0`).
pub const LISTENER_LEGACY_REGISTER_SCALAR: u32 = remote_scalars_make(0, 0, 0);

/// Parsed daemon startup target (pure function, testable on host).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerLaunchSpec {
    pub domain: i32,
    pub attach_uri: Vec<u8>,
    pub listener1_uri: Vec<u8>,
    pub eventfd_uri: Vec<u8>,
}

/// Build the exact FastRPC attach URI, listener1 URI, and eventfd URI from `argc`/`argv`.
pub fn build_launch_spec(args: &[&[u8]], default_domain: i32) -> Result<ListenerLaunchSpec, i32> {
    let mut domain = default_domain;
    let mut attach_cmd: Vec<u8> = Vec::new();

    if args.len() >= 3 {
        let pd_arg = args[1];
        let dom_arg = args[2];
        domain = parse_standalone_domain(dom_arg)
            .or_else(|| parse_domain_from_uri(dom_arg))
            .ok_or(AEE_EBADDOMAIN)?;
        if pd_arg == b"rootpd" || pd_arg == b"guestos" {
            attach_cmd.extend_from_slice(ITRANSPORT_PREFIX);
            attach_cmd.extend_from_slice(b"attachguestos");
        } else if pd_arg == b"sensorspd" {
            attach_cmd.extend_from_slice(ITRANSPORT_PREFIX);
            attach_cmd.extend_from_slice(b"attachsensorspd");
        } else {
            attach_cmd.extend_from_slice(ITRANSPORT_PREFIX);
            attach_cmd.extend_from_slice(b"createstaticpd:");
            attach_cmd.extend_from_slice(pd_arg);
        }
    } else if args.len() == 2 {
        let arg1 = args[1];
        if let Some(parsed) = parse_domain_from_uri(arg1) {
            domain = parsed;
            attach_cmd.extend_from_slice(arg1);
        } else if arg1 == b"rootpd" || arg1 == b"guestos" {
            attach_cmd.extend_from_slice(ITRANSPORT_PREFIX);
            attach_cmd.extend_from_slice(b"attachguestos");
        } else if arg1 == b"sensorspd" {
            attach_cmd.extend_from_slice(ITRANSPORT_PREFIX);
            attach_cmd.extend_from_slice(b"attachsensorspd");
        } else if let Some(d) = parse_standalone_domain(arg1) {
            domain = d;
            attach_cmd.extend_from_slice(ITRANSPORT_PREFIX);
            attach_cmd.extend_from_slice(b"attachguestos");
        } else {
            attach_cmd.extend_from_slice(ITRANSPORT_PREFIX);
            attach_cmd.extend_from_slice(b"createstaticpd:");
            attach_cmd.extend_from_slice(arg1);
        }
    } else {
        attach_cmd.extend_from_slice(ITRANSPORT_PREFIX);
        attach_cmd.extend_from_slice(b"attachguestos");
    }

    let suffix = domain_uri_suffix(domain).unwrap_or(b"&_dom=adsp");
    let mut attach_uri = attach_cmd;
    if parse_domain_from_uri(&attach_uri).is_none() {
        attach_uri.extend_from_slice(suffix);
    }
    attach_uri.push(0);

    let mut listener1_uri = Vec::with_capacity(LISTENER1_SKEL_URI.len() + suffix.len() + 1);
    listener1_uri.extend_from_slice(LISTENER1_SKEL_URI);
    listener1_uri.extend_from_slice(suffix);
    listener1_uri.push(0);

    let mut eventfd_uri = Vec::with_capacity(ITRANSPORT_PREFIX.len() + 12 + suffix.len() + 1);
    eventfd_uri.extend_from_slice(ITRANSPORT_PREFIX);
    eventfd_uri.extend_from_slice(b"geteventfd");
    eventfd_uri.extend_from_slice(suffix);
    eventfd_uri.push(0);

    Ok(ListenerLaunchSpec {
        domain,
        attach_uri,
        listener1_uri,
        eventfd_uri,
    })
}

/// Wait for `/dev/<basename>` to appear using `stat()` + `inotify` (`IN_CREATE`).
pub fn wait_for_device_node(basename_nul: &[u8]) -> i32 {
    if basename_nul.is_empty() || basename_nul[basename_nul.len() - 1] != 0 {
        return AEE_EBADPARM;
    }
    let basename = &basename_nul[..basename_nul.len() - 1];
    let mut full = Vec::with_capacity(5 + basename_nul.len());
    full.extend_from_slice(b"/dev/");
    full.extend_from_slice(basename_nul);

    let mut st = RawStat::default();
    if unsafe { sys::stat(full.as_ptr().cast(), &mut st) } == 0 {
        return AEE_SUCCESS;
    }

    let ifd = unsafe { sys::inotify_init1(IN_CLOEXEC) };
    if ifd < 0 {
        return aee_from_errno(sys::last_errno());
    }
    let wd = unsafe { sys::inotify_add_watch(ifd, b"/dev\0".as_ptr().cast(), IN_CREATE) };
    if wd < 0 {
        let e = sys::last_errno();
        unsafe {
            let _ = sys::close(ifd);
        }
        return aee_from_errno(e);
    }

    // Re-check after watch registration to avoid TOCTOU race.
    if unsafe { sys::stat(full.as_ptr().cast(), &mut st) } == 0 {
        unsafe {
            let _ = sys::inotify_rm_watch(ifd, wd);
            let _ = sys::close(ifd);
        }
        return AEE_SUCCESS;
    }

    let mut ev_buf = [0u8; 4096];
    let rc = loop {
        let n = unsafe { sys::read(ifd, ev_buf.as_mut_ptr().cast(), ev_buf.len()) };
        if n < 0 {
            let e = sys::last_errno();
            if e == EINTR {
                continue;
            }
            break aee_from_errno(e);
        }
        let n = n as usize;
        let mut off = 0usize;
        let mut found = false;
        while off + core::mem::size_of::<InotifyEventHeader>() <= n {
            let hdr = unsafe { ptr::read_unaligned(ev_buf.as_ptr().add(off) as *const InotifyEventHeader) };
            off += core::mem::size_of::<InotifyEventHeader>();
            let name_len = (hdr.len as usize).min(n.saturating_sub(off));
            let name_field = &ev_buf[off..off + name_len];
            let actual = match name_field.iter().position(|&b| b == 0) {
                Some(p) => &name_field[..p],
                None => name_field,
            };
            if actual == basename {
                found = true;
                break;
            }
            off += name_len;
        }
        if found || unsafe { sys::stat(full.as_ptr().cast(), &mut st) } == 0 {
            break AEE_SUCCESS;
        }
    };

    unsafe {
        let _ = sys::inotify_rm_watch(ifd, wd);
        let _ = sys::close(ifd);
    }
    rc
}

/// Abstract transport hooks so `default_listener.rs` works BOTH inside the
/// standalone `lib*dsp_default_listener.so` (calling `extern "C" remote_handle*`
/// from `lib*dsprpc.so`) AND in unit tests!
pub trait RemoteTransportOps {
    unsafe fn handle_open(&self, name: *const c_char, ph: *mut RemoteHandle) -> i32;
    unsafe fn handle_invoke(&self, h: RemoteHandle, sc: u32, pra: *mut RemoteArg) -> i32;
    unsafe fn handle_close(&self, h: RemoteHandle) -> i32;
    unsafe fn handle64_open(&self, name: *const c_char, ph: *mut RemoteHandle64) -> i32;
    unsafe fn handle64_invoke(&self, h: RemoteHandle64, sc: u32, pra: *mut RemoteArg) -> i32;
    unsafe fn handle64_close(&self, h: RemoteHandle64) -> i32;
}

/// Core `adsp_default_listener_start` logic shared by ADSP and CDSP listener shims.
///
/// # Safety
/// When `argc > 0`, `argv` must point to `argc` valid NUL-terminated C string pointers.
pub unsafe fn start_default_listener<T: RemoteTransportOps>(
    ops: &T,
    default_domain: i32,
    argc: c_int,
    argv: *mut *mut c_char,
) -> i32 {
    let mut arg_slices: Vec<&[u8]> = Vec::new();
    if argc > 0 && !argv.is_null() {
        for i in 0..(argc as usize) {
            let p = *argv.add(i);
            if let Some(s) = sys::cstr_slice(p, 512) {
                arg_slices.push(s);
            }
        }
    }

    let spec = match build_launch_spec(&arg_slices, default_domain) {
        Ok(s) => s,
        Err(e) => return e,
    };

    // Wait for `/dev/fastrpc-<dom>-secure` (or fallback `/dev/fastrpc-cdsp` for CDSP).
    let dev_name = secure_device_basename(spec.domain);
    let _ = wait_for_device_node(dev_name);

    // Match stock `libadsp_default_listener.so`: default 1 MiB listener cache when unset.
    let _ = sys::setenv(
        b"ADSP_LISTENER_MEM_CACHE_SIZE\0".as_ptr().cast(),
        b"1048576\0".as_ptr().cast(),
        0,
    );

    // 1. Attach to the target Protection Domain (`rootpd` / `sensorspd` / `audiopd` / etc.).
    let mut attach_h: RemoteHandle64 = INVALID_HANDLE64;
    let attach_rc = ops.handle64_open(spec.attach_uri.as_ptr().cast(), &mut attach_h);
    if attach_rc != AEE_SUCCESS {
        return attach_rc;
    }

    // 2. Register `adsp_default_listener1` (multi-domain) with fallback to legacy handle.
    let mut reg_h64: RemoteHandle64 = INVALID_HANDLE64;
    let mut reg_h32: RemoteHandle = INVALID_HANDLE32;
    let mut reg_rc = ops.handle64_open(spec.listener1_uri.as_ptr().cast(), &mut reg_h64);
    if reg_rc == AEE_SUCCESS {
        reg_rc = ops.handle64_invoke(reg_h64, LISTENER1_REGISTER_SCALAR, ptr::null_mut());
    }
    if reg_rc != AEE_SUCCESS && spec.domain == ADSP_DOMAIN_ID {
        let open32 = ops.handle_open(b"adsp_default_listener\0".as_ptr().cast(), &mut reg_h32);
        if open32 == AEE_SUCCESS {
            reg_rc = ops.handle_invoke(reg_h32, LISTENER_LEGACY_REGISTER_SCALAR, ptr::null_mut());
        }
    }

    if reg_rc != AEE_SUCCESS {
        if reg_h64 != INVALID_HANDLE64 {
            let _ = ops.handle64_close(reg_h64);
        }
        if reg_h32 != INVALID_HANDLE32 {
            let _ = ops.handle_close(reg_h32);
        }
        let _ = ops.handle64_close(attach_h);
        return reg_rc;
    }

    // 3. Acquire listener `eventfd` and block in `poll()` until SSR / PD exit.
    let mut efd_h: RemoteHandle = INVALID_HANDLE32;
    let efd_rc = ops.handle_open(spec.eventfd_uri.as_ptr().cast(), &mut efd_h);
    let final_rc = if efd_rc == AEE_SUCCESS && (efd_h as c_int) >= 0 {
        let efd = efd_h as c_int;
        let mut pfd = PollFd {
            fd: efd,
            events: POLLIN,
            revents: 0,
        };
        loop {
            let prc = sys::poll(&mut pfd, 1, -1);
            if prc < 0 {
                let e = sys::last_errno();
                if e == EINTR {
                    continue;
                }
                break AEE_EPOLL;
            }
            if prc > 0 && (pfd.revents & POLLIN) != 0 {
                match sys::eventfd_read_u64(efd) {
                    Ok(v) if v != 0 => break AEE_SUCCESS,
                    Ok(_) => continue,
                    Err(_) => break AEE_EEVENTREAD,
                }
            }
        }
    } else {
        efd_rc
    };

    if reg_h64 != INVALID_HANDLE64 {
        let _ = ops.handle64_close(reg_h64);
    }
    if reg_h32 != INVALID_HANDLE32 {
        let _ = ops.handle_close(reg_h32);
    }
    let _ = ops.handle64_close(attach_h);
    final_rc
}

/// Pure helper forwarding `adsp_default_listener1_open`.
///
/// # Safety
/// `uri` and `ph` must be valid pointers.
pub unsafe fn listener1_open<T: RemoteTransportOps>(
    ops: &T,
    uri: *const c_char,
    ph: *mut RemoteHandle64,
) -> i32 {
    if uri.is_null() || ph.is_null() {
        return AEE_EBADPARM;
    }
    ops.handle64_open(uri, ph)
}

/// Pure helper forwarding `adsp_default_listener1_close`.
pub unsafe fn listener1_close<T: RemoteTransportOps>(ops: &T, h: RemoteHandle64) -> i32 {
    if h == INVALID_HANDLE64 {
        return AEE_EBADHANDLE;
    }
    ops.handle64_close(h)
}

/// Pure helper forwarding `adsp_default_listener1_register` (`mid = 2`, `sc = 0x0200_0000`).
pub unsafe fn listener1_register<T: RemoteTransportOps>(ops: &T, h: RemoteHandle64) -> i32 {
    if h == INVALID_HANDLE64 {
        return AEE_EBADHANDLE;
    }
    ops.handle64_invoke(h, LISTENER1_REGISTER_SCALAR, ptr::null_mut())
}
