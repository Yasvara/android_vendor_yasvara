// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` (`core` + `alloc`) BoringSSL / OpenSSL FFI wrapper for TLS 1.3,
//! hardware-accelerated SHA-1 / SHA-256, and CSPRNG (`RAND_bytes`).

use alloc::format;
use alloc::string::String;
use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use crate::sys::{c_string, path_exists, TcpSocket};

#[repr(C)]
struct SSL_METHOD {
    _unused: [u8; 0],
}
#[repr(C)]
struct SSL_CTX {
    _unused: [u8; 0],
}
#[repr(C)]
struct SSL {
    _unused: [u8; 0],
}

const SSL_VERIFY_NONE: c_int = 0;
const SSL_VERIFY_PEER: c_int = 1;

extern "C" {
    fn TLS_client_method() -> *const SSL_METHOD;
    fn SSL_CTX_new(method: *const SSL_METHOD) -> *mut SSL_CTX;
    fn SSL_CTX_free(ctx: *mut SSL_CTX);
    fn SSL_CTX_set_default_verify_paths(ctx: *mut SSL_CTX) -> c_int;
    fn SSL_CTX_load_verify_locations(
        ctx: *mut SSL_CTX,
        ca_file: *const c_char,
        ca_path: *const c_char,
    ) -> c_int;
    fn SSL_CTX_set_verify(ctx: *mut SSL_CTX, mode: c_int, cb: *const c_void);
    fn SSL_new(ctx: *mut SSL_CTX) -> *mut SSL;
    fn SSL_free(ssl: *mut SSL);
    fn SSL_set_fd(ssl: *mut SSL, fd: c_int) -> c_int;
    fn SSL_connect(ssl: *mut SSL) -> c_int;
    fn SSL_read(ssl: *mut SSL, buf: *mut c_void, num: c_int) -> c_int;
    fn SSL_write(ssl: *mut SSL, buf: *const c_void, num: c_int) -> c_int;
    fn SSL_shutdown(ssl: *mut SSL) -> c_int;
    fn SSL_get_error(ssl: *mut SSL, ret: c_int) -> c_int;
    fn SSL_set1_host(ssl: *mut SSL, hostname: *const c_char) -> c_int;

    #[cfg(any(target_os = "android", soong))]
    fn SSL_set_tlsext_host_name(ssl: *mut SSL, name: *const c_char) -> c_int;
    #[cfg(not(any(target_os = "android", soong)))]
    fn SSL_ctrl(
        ssl: *mut SSL,
        cmd: c_int,
        larg: core::ffi::c_long,
        parg: *mut c_void,
    ) -> core::ffi::c_long;

    fn SHA1(data: *const u8, len: usize, md: *mut u8) -> *mut u8;
    fn SHA256(data: *const u8, len: usize, md: *mut u8) -> *mut u8;

    #[cfg(any(target_os = "android", soong))]
    fn RAND_bytes(buf: *mut u8, len: usize) -> c_int;
    #[cfg(not(any(target_os = "android", soong)))]
    fn RAND_bytes(buf: *mut u8, num: c_int) -> c_int;
}

/// Hardware-accelerated SHA-1 digest via BoringSSL/libcrypto.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    unsafe {
        SHA1(data.as_ptr(), data.len(), out.as_mut_ptr());
    }
    out
}

/// Hardware-accelerated SHA-256 digest via BoringSSL/libcrypto.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe {
        SHA256(data.as_ptr(), data.len(), out.as_mut_ptr());
    }
    out
}

/// Cryptographically secure random bytes via BoringSSL/libcrypto.
pub fn rand_bytes(out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    unsafe {
        #[cfg(any(target_os = "android", soong))]
        {
            RAND_bytes(out.as_mut_ptr(), out.len());
        }
        #[cfg(not(any(target_os = "android", soong)))]
        {
            for chunk in out.chunks_mut(i32::MAX as usize) {
                RAND_bytes(chunk.as_mut_ptr(), chunk.len() as c_int);
            }
        }
    }
}

pub enum NetStream {
    Plain(TcpSocket),
    Tls(TlsStream),
}

impl NetStream {
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        match self {
            NetStream::Plain(s) => s.read(buf),
            NetStream::Tls(s) => s.read(buf),
        }
    }

    pub fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<(), String> {
        while !buf.is_empty() {
            let n = self.read(buf)?;
            if n == 0 {
                return Err(String::from("stream unexpected EOF"));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    pub fn write_all(&mut self, buf: &[u8]) -> Result<(), String> {
        match self {
            NetStream::Plain(s) => s.write_all(buf),
            NetStream::Tls(s) => s.write_all(buf),
        }
    }

    pub fn set_timeouts(&self, read_ms: u64, write_ms: u64) {
        match self {
            NetStream::Plain(s) => s.set_timeouts(read_ms, write_ms),
            NetStream::Tls(s) => s.tcp.set_timeouts(read_ms, write_ms),
        }
    }
}

pub struct TlsStream {
    tcp: TcpSocket,
    ctx: *mut SSL_CTX,
    ssl: *mut SSL,
}

unsafe impl Send for TlsStream {}

impl TlsStream {
    pub fn connect(tcp: TcpSocket, host: &str, verify_peer: bool) -> Result<Self, String> {
        unsafe {
            let method = TLS_client_method();
            if method.is_null() {
                return Err(String::from("TLS_client_method failed"));
            }
            let ctx = SSL_CTX_new(method);
            if ctx.is_null() {
                return Err(String::from("SSL_CTX_new failed"));
            }

            if verify_peer {
                let mut loaded = SSL_CTX_set_default_verify_paths(ctx) == 1;
                for ca_dir in [
                    "/apex/com.android.conscrypt/cacerts",
                    "/system/etc/security/cacerts",
                    "/etc/ssl/certs",
                ] {
                    if path_exists(ca_dir) {
                        let c_dir = c_string(ca_dir);
                        if SSL_CTX_load_verify_locations(
                            ctx,
                            ptr::null(),
                            c_dir.as_ptr() as *const c_char,
                        ) == 1
                        {
                            loaded = true;
                        }
                    }
                }
                if loaded {
                    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, ptr::null());
                } else {
                    SSL_CTX_free(ctx);
                    return Err(String::from("TLS CA store unavailable"));
                }
            } else {
                SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, ptr::null());
            }

            let ssl = SSL_new(ctx);
            if ssl.is_null() {
                SSL_CTX_free(ctx);
                return Err(String::from("SSL_new failed"));
            }

            if SSL_set_fd(ssl, tcp.as_raw_fd()) != 1 {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err(String::from("SSL_set_fd failed"));
            }

            let c_host = c_string(host);
            if verify_peer && SSL_set1_host(ssl, c_host.as_ptr() as *const c_char) != 1 {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err(format!("SSL_set1_host failed for {host}"));
            }
            #[cfg(any(target_os = "android", soong))]
            {
                SSL_set_tlsext_host_name(ssl, c_host.as_ptr() as *const c_char);
            }
            #[cfg(not(any(target_os = "android", soong)))]
            {
                SSL_ctrl(ssl, 55, 0, c_host.as_ptr() as *mut c_void);
            }

            let rc = SSL_connect(ssl);
            if rc != 1 {
                let err = SSL_get_error(ssl, rc);
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err(format!("TLS handshake failed for {host} (ssl_err={err})"));
            }

            Ok(Self { tcp, ctx, ssl })
        }
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = buf.len().min(i32::MAX as usize) as c_int;
        let rc = unsafe { SSL_read(self.ssl, buf.as_mut_ptr() as *mut c_void, max_len) };
        if rc > 0 {
            Ok(rc as usize)
        } else if rc == 0 {
            Ok(0)
        } else {
            let err = unsafe { SSL_get_error(self.ssl, rc) };
            if err == 6 {
                Ok(0)
            } else {
                Err(format!("SSL_read error {err}"))
            }
        }
    }

    pub fn write_all(&mut self, mut buf: &[u8]) -> Result<(), String> {
        while !buf.is_empty() {
            let max_len = buf.len().min(i32::MAX as usize) as c_int;
            let rc = unsafe { SSL_write(self.ssl, buf.as_ptr() as *const c_void, max_len) };
            if rc > 0 {
                buf = &buf[rc as usize..];
            } else {
                let err = unsafe { SSL_get_error(self.ssl, rc) };
                return Err(format!("SSL_write error {err}"));
            }
        }
        Ok(())
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        unsafe {
            SSL_shutdown(self.ssl);
            SSL_free(self.ssl);
            SSL_CTX_free(self.ctx);
        }
    }
}
