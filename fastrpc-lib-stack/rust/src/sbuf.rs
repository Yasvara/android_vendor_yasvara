// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! 8-byte aligned FastRPC listener wire serializer (`sbuf.h` / `listener_buf.h`).
//!
//! Bit-exact compatible with Hexagon DSP `adsp_listener_next2` / `listener2`
//! reverse-RPC buffer packing and unpacking.

use core::ffi::c_void;
use core::ptr;

use crate::error::{AEE_EBADSIZE, AEE_SUCCESS};
use crate::scalars::RemoteArg;
use crate::simd::fast_copy;

/// Align `val` up to power-of-two `align`.
#[inline]
pub const fn sbuf_align_up(val: usize, align: usize) -> usize {
    (val + (align - 1)) & !(align - 1)
}

/// Lightweight two-pass serialize/deserialize cursor matching `struct sbuf`.
pub struct Sbuf {
    buf: usize,
    buf_end: usize,
    buf_start: usize,
    buf_cur: usize,
}

impl Sbuf {
    /// Create a cursor over `data[0..data_len]` with logical start `data - offset`.
    #[inline]
    pub fn new(offset: usize, data: *mut u8, data_len: usize) -> Self {
        let base = data as usize;
        Self {
            buf: base,
            buf_start: base.wrapping_sub(offset),
            buf_cur: base.wrapping_sub(offset),
            buf_end: base.wrapping_add(data_len),
        }
    }

    /// Create a measurement-only cursor (writes advance `needed()` without touching memory).
    #[inline]
    pub fn measuring() -> Self {
        Self::new(0, ptr::null_mut(), 0)
    }

    /// Advance the cursor by `len` bytes.
    #[inline]
    pub fn advance(&mut self, len: usize) {
        self.buf_cur = self.buf_cur.wrapping_add(len);
    }

    /// Bytes consumed from logical start to current position.
    #[inline]
    pub fn needed(&self) -> usize {
        self.buf_cur.wrapping_sub(self.buf_start)
    }

    /// Bytes remaining in valid backing memory (negative on overflow).
    #[inline]
    pub fn left(&self) -> isize {
        (self.buf_end as isize).wrapping_sub(self.buf_cur as isize)
    }

    /// Raw pointer to current cursor position.
    #[inline]
    pub fn head(&self) -> *mut u8 {
        self.buf_cur as *mut u8
    }

    /// Advance cursor so `needed()` is aligned to power-of-two `align`.
    #[inline]
    pub fn align(&mut self, align: usize) {
        let cur = self.needed();
        let aligned = sbuf_align_up(cur, align);
        self.advance(aligned - cur);
    }

    /// Write `src` bytes into valid region of buffer and advance cursor.
    pub fn write(&mut self, src: &[u8]) {
        let mut src_slice = src;
        if self.buf != 0 && self.buf_cur.wrapping_add(src_slice.len()) > self.buf {
            if self.buf_cur < self.buf {
                let skip = self.buf - self.buf_cur;
                if skip < src_slice.len() {
                    src_slice = &src_slice[skip..];
                    self.advance(skip);
                } else {
                    self.advance(src_slice.len());
                    return;
                }
            }
            let avail = self.left();
            if avail > 0 {
                let n = src_slice.len().min(avail as usize);
                // SAFETY: `self.buf_cur..self.buf_cur + n` lies strictly inside `[buf, buf_end)`.
                let dst = unsafe { core::slice::from_raw_parts_mut(self.buf_cur as *mut u8, n) };
                fast_copy(dst, &src_slice[..n]);
            }
        }
        self.advance(src_slice.len());
    }

    /// Read bytes from valid region into `dst` and advance cursor.
    pub fn read(&mut self, dst: &mut [u8]) {
        let mut dst_slice = dst;
        if self.buf != 0 && self.buf_cur.wrapping_add(dst_slice.len()) > self.buf {
            if self.buf_cur < self.buf {
                let skip = self.buf - self.buf_cur;
                if skip < dst_slice.len() {
                    dst_slice = &mut dst_slice[skip..];
                    self.advance(skip);
                } else {
                    self.advance(dst_slice.len());
                    return;
                }
            }
            let avail = self.left();
            if avail > 0 {
                let n = dst_slice.len().min(avail as usize);
                // SAFETY: `self.buf_cur..self.buf_cur + n` lies strictly inside `[buf, buf_end)`.
                let src = unsafe { core::slice::from_raw_parts(self.buf_cur as *const u8, n) };
                fast_copy(&mut dst_slice[..n], src);
            }
        }
        self.advance(dst_slice.len());
    }
}

/// Serialize `in_args` (each `[u32 len][pad8][bytes]`) into `sbuf` (`listener_buf.h::pack_in_bufs`).
///
/// # Safety
/// Each `arg.buf.pv` with non-zero `arg.buf.len` must point to at least `arg.buf.len` readable bytes.
pub unsafe fn pack_in_bufs(sbuf: &mut Sbuf, in_args: &[RemoteArg]) {
    for arg in in_args {
        let len = arg.buf.len as u32;
        sbuf.write(&len.to_le_bytes());
        if len != 0 {
            sbuf.align(8);
            if !arg.buf.pv.is_null() {
                let bytes = core::slice::from_raw_parts(arg.buf.pv as *const u8, len as usize);
                sbuf.write(bytes);
            } else {
                sbuf.advance(len as usize);
            }
        }
    }
}

/// Serialize requested output buffer lengths (`listener_buf.h::pack_out_lens`).
///
/// # Safety
/// `out_args` elements must contain initialized `buf` variants.
pub unsafe fn pack_out_lens(sbuf: &mut Sbuf, out_args: &[RemoteArg]) {
    for arg in out_args {
        let len = arg.buf.len as u32;
        sbuf.write(&len.to_le_bytes());
    }
}

/// Deserialize `in_args` in-place from `sbuf` (`listener_buf.h::unpack_in_bufs`).
///
/// Sets `arg.buf.pv` directly into the `sbuf` memory without copying.
pub fn unpack_in_bufs(sbuf: &mut Sbuf, in_args: &mut [RemoteArg]) {
    for arg in in_args {
        let mut len_bytes = [0u8; 4];
        sbuf.read(&mut len_bytes);
        let len = u32::from_le_bytes(len_bytes) as usize;
        arg.buf.len = len;
        arg.buf.pv = ptr::null_mut();
        if len != 0 {
            sbuf.align(8);
            if (len as isize) <= sbuf.left() {
                arg.buf.pv = sbuf.head() as *mut c_void;
            }
            sbuf.advance(len);
        }
    }
}

/// Deserialize requested output buffer lengths (`listener_buf.h::unpack_out_lens`).
pub fn unpack_out_lens(sbuf: &mut Sbuf, out_args: &mut [RemoteArg]) {
    for arg in out_args {
        let mut len_bytes = [0u8; 4];
        sbuf.read(&mut len_bytes);
        arg.buf.len = u32::from_le_bytes(len_bytes) as usize;
        arg.buf.pv = ptr::null_mut();
    }
}

/// Lay out output buffers inside `sbuf` and bind `out_args[i].buf.pv` to each slot
/// (`listener_buf.h::pack_out_bufs`).
pub fn pack_out_bufs(sbuf: &mut Sbuf, out_args: &mut [RemoteArg]) {
    for arg in out_args {
        // SAFETY: `buf` variant was initialized by `unpack_out_lens` or caller.
        let len = unsafe { arg.buf.len };
        sbuf.write(&(len as u32).to_le_bytes());
        if len != 0 {
            sbuf.align(8);
            if (len as isize) <= sbuf.left() {
                arg.buf.pv = sbuf.head() as *mut c_void;
            }
            sbuf.advance(len);
        }
    }
}

/// Copy output payloads from `sbuf` into caller's `out_args` (`listener_buf.h::unpack_out_bufs`).
///
/// # Safety
/// Each `out_args[i].buf.pv` with non-zero `len` must point to at least `len` writable bytes.
pub unsafe fn unpack_out_bufs(sbuf: &mut Sbuf, out_args: &mut [RemoteArg]) -> i32 {
    for arg in out_args {
        let mut len_bytes = [0u8; 4];
        sbuf.read(&mut len_bytes);
        let wire_len = u32::from_le_bytes(len_bytes) as usize;
        if wire_len != arg.buf.len {
            return AEE_EBADSIZE;
        }
        if wire_len != 0 {
            sbuf.align(8);
            if arg.buf.pv.is_null() {
                return AEE_EBADSIZE;
            }
            let dst = core::slice::from_raw_parts_mut(arg.buf.pv as *mut u8, wire_len);
            sbuf.read(dst);
        }
    }
    AEE_SUCCESS
}
