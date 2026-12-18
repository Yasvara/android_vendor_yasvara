// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-copy `mmap`-backed shared pixel framebuffer (`ShmFramebuffer`) shared
//! between `pulih-host` and `pulih-worker` via `memfd` + `SCM_RIGHTS` FD passing.

use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::ptr;
use std::slice;

use pulih_sys::proc_exec::{create_memfd, mmap_rw, munmap_raw};

/// A zero-copy shared-memory pixel buffer (32-bit `u32` pixels, e.g. XRGB8888/ARGB8888)
/// backed by an anonymous `memfd` and mapped read-write into the process address space.
pub struct ShmFramebuffer {
    width: u32,
    height: u32,
    stride_px: u32,
    fd: OwnedFd,
    ptr: *mut u8,
    byte_len: usize,
}

// SAFETY: `ShmFramebuffer` exclusively owns its `OwnedFd` and `mmap` mapping;
// pixel mutations require `&mut self`, so transferring ownership across threads is safe.
unsafe impl Send for ShmFramebuffer {}

impl ShmFramebuffer {
    /// Allocate a new tightly-packed (`stride_px == width`) shared-memory framebuffer
    /// of `width x height` 32-bit pixels backed by an anonymous `memfd`.
    pub fn create(width: u32, height: u32) -> Result<Self, String> {
        let byte_len = compute_byte_len(width, height, width)?;
        let fd = create_memfd("pulih-fb", byte_len)
            .map_err(|e| format!("create_memfd failed ({byte_len} bytes): {e}"))?;
        Self::from_fd(fd, width, height, width)
    }

    /// Map an existing shared-memory file descriptor (for example, received over
    /// a Unix domain socket via `SCM_RIGHTS` or duplicated via `OwnedFd::try_clone`)
    /// as a `width x height` framebuffer with row stride `stride_px` pixels.
    pub fn from_fd(
        fd: OwnedFd,
        width: u32,
        height: u32,
        stride_px: u32,
    ) -> Result<Self, String> {
        let byte_len = compute_byte_len(width, height, stride_px)?;

        let ptr = mmap_rw(fd.as_raw_fd(), byte_len)
            .map_err(|e| format!("mmap_rw failed ({byte_len} bytes): {e}"))?;

        if ptr.is_null() {
            return Err("mmap_rw returned null pointer".to_string());
        }
        if (ptr as usize) % std::mem::align_of::<u32>() != 0 {
            // SAFETY: `ptr` was returned by `mmap_rw` with length `byte_len` and has no live refs.
            unsafe {
                munmap_raw(ptr, byte_len);
            }
            return Err(format!(
                "mmap_rw pointer {:p} is not aligned for u32 pixels",
                ptr
            ));
        }

        Ok(Self {
            width,
            height,
            stride_px,
            fd,
            ptr,
            byte_len,
        })
    }

    /// Borrow the underlying raw file descriptor (e.g. for `SCM_RIGHTS` FD passing).
    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Immutable view over the mapped `u32` pixel buffer (`stride_px * height` elements).
    #[inline]
    pub fn pixels(&self) -> &[u32] {
        let count = self.byte_len / std::mem::size_of::<u32>();
        // SAFETY: `self.ptr` is non-null, page/u32-aligned, valid for `self.byte_len` bytes
        // for the lifetime of `&self`, and backed by read-write shared memory.
        unsafe { slice::from_raw_parts(self.ptr as *const u32, count) }
    }

    /// Mutable view over the mapped `u32` pixel buffer (`stride_px * height` elements).
    #[inline]
    pub fn pixels_mut(&mut self) -> &mut [u32] {
        let count = self.byte_len / std::mem::size_of::<u32>();
        // SAFETY: `self.ptr` is non-null, page/u32-aligned, valid for `self.byte_len` bytes,
        // and `&mut self` guarantees exclusive Rust-side aliasing within this process.
        unsafe { slice::from_raw_parts_mut(self.ptr as *mut u32, count) }
    }

    /// Visible framebuffer width in pixels.
    #[inline]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Visible framebuffer height in pixels.
    #[inline]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Row stride in pixels (`>= width`).
    #[inline]
    pub fn stride_px(&self) -> u32 {
        self.stride_px
    }

    /// Total mapped size in bytes (`stride_px * height * 4`).
    #[inline]
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }
}

impl Drop for ShmFramebuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.byte_len > 0 {
            // SAFETY: `self.ptr` and `self.byte_len` come from `mmap_rw` and no references
            // into the mapping can outlive `self`.
            unsafe {
                munmap_raw(self.ptr, self.byte_len);
            }
            self.ptr = ptr::null_mut();
        }
        // `self.fd` (OwnedFd) closes automatically after the mapping is released.
    }
}

fn compute_byte_len(width: u32, height: u32, stride_px: u32) -> Result<usize, String> {
    if width == 0 || height == 0 {
        return Err(format!(
            "framebuffer dimensions must be non-zero (got {width}x{height})"
        ));
    }
    if stride_px < width {
        return Err(format!(
            "framebuffer stride_px ({stride_px}) must be >= width ({width})"
        ));
    }
    let pixel_count = (stride_px as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| "framebuffer pixel count overflow".to_string())?;
    pixel_count
        .checked_mul(std::mem::size_of::<u32>())
        .ok_or_else(|| "framebuffer byte length overflow".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_write_and_dup_from_fd_readback() {
        let mut fb_writer = ShmFramebuffer::create(64, 32).expect("create failed");
        assert_eq!(fb_writer.width(), 64);
        assert_eq!(fb_writer.height(), 32);
        assert_eq!(fb_writer.stride_px(), 64);
        assert_eq!(fb_writer.byte_len(), 64 * 32 * 4);
        assert!(fb_writer.raw_fd() >= 0);

        // Fill with a deterministic ARGB pattern
        for (i, px) in fb_writer.pixels_mut().iter_mut().enumerate() {
            *px = 0xFF00_0000 | ((i as u32).wrapping_mul(2654435761) & 0x00FF_FFFF);
        }

        // Duplicate the underlying memfd and map it via `from_fd`
        let dup_fd = fb_writer.fd.try_clone().expect("OwnedFd::try_clone failed");
        let mut fb_reader =
            ShmFramebuffer::from_fd(dup_fd, 64, 32, 64).expect("from_fd failed");

        assert_eq!(fb_reader.width(), 64);
        assert_eq!(fb_reader.height(), 32);
        assert_eq!(fb_reader.stride_px(), 64);
        assert_eq!(fb_reader.pixels(), fb_writer.pixels());

        // Mutate through the second mapping and confirm zero-copy visibility in the first
        fb_reader.pixels_mut()[0] = 0xDEAD_BEEF;
        fb_reader.pixels_mut()[64 * 32 - 1] = 0xCAFE_BABE;
        assert_eq!(fb_writer.pixels()[0], 0xDEAD_BEEF);
        assert_eq!(fb_writer.pixels()[64 * 32 - 1], 0xCAFE_BABE);

        // Drop reader first; writer's mapping must remain valid
        drop(fb_reader);
        assert_eq!(fb_writer.pixels()[0], 0xDEAD_BEEF);
        assert_eq!(fb_writer.pixels()[64 * 32 - 1], 0xCAFE_BABE);
    }

    #[test]
    fn rejects_invalid_dimensions_and_stride() {
        assert!(ShmFramebuffer::create(0, 32).is_err());
        assert!(ShmFramebuffer::create(32, 0).is_err());

        let fb = ShmFramebuffer::create(64, 32).expect("create failed");
        let dup_fd = fb.fd.try_clone().expect("try_clone failed");
        assert!(ShmFramebuffer::from_fd(dup_fd, 64, 32, 32).is_err());
    }
}
