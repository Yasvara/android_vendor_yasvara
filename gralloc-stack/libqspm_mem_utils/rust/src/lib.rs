// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` core for `libqspm-mem-utils-vendor.so` on POCO F7 (onyx / SM8735).
//! Implements ashmem/mmap lifecycle with strict bounds & error-code parity
//! (`0` = OK, `2` = alloc fail, `3` = unmap fail, `12` = free fail).

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::{c_char, c_int, c_void};

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

pub const YAS_QSPM_OK: c_int = 0;
pub const YAS_QSPM_ERR_ALLOC: c_int = 2;
pub const YAS_QSPM_ERR_UNMAP: c_int = 3;
pub const YAS_QSPM_ERR_FREE: c_int = 12;

const MAP_SHARED: c_int = 1;
const MAP_FAILED_ADDR: usize = usize::MAX;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasQspmMemView {
    pub size: u64,
    pub prot: i32,
    pub fd: i32,
    pub offset: u64,
}

#[cfg(not(test))]
extern "C" {
    fn ashmem_create_region(name: *const c_char, size: usize) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
}

#[cfg(test)]
extern "C" {
    fn close(fd: c_int) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
}

/// Validates and updates `view` with a newly created ashmem fd.
/// Returns `YAS_QSPM_OK` (0) on success, `YAS_QSPM_ERR_ALLOC` (2) on failure.
/// If `out_old_close_failed` is non-null, sets it to 1 when closing the previous fd failed.
#[no_mangle]
pub unsafe extern "C" fn yas_qspm_alloc_mem(
    view: *mut YasQspmMemView,
    name: *const c_char,
    size: u32,
    out_old_fd: *mut c_int,
    out_old_close_failed: *mut u8,
) -> c_int {
    if !out_old_close_failed.is_null() {
        *out_old_close_failed = 0;
    }
    if view.is_null() {
        return YAS_QSPM_ERR_ALLOC;
    }
    let v = &mut *view;
    let new_fd: c_int = {
        #[cfg(not(test))]
        {
            ashmem_create_region(name, size as usize)
        }
        #[cfg(test)]
        {
            let _ = (name, size);
            -1
        }
    };

    let old_fd = v.fd;
    if !out_old_fd.is_null() {
        *out_old_fd = old_fd;
    }
    if old_fd != -1 {
        if close(old_fd) != 0 && !out_old_close_failed.is_null() {
            *out_old_close_failed = 1;
        }
    }

    v.fd = new_fd;
    if new_fd == -1 {
        return YAS_QSPM_ERR_ALLOC;
    }

    v.size = size as u64;
    YAS_QSPM_OK
}

/// Pure-logic helper used by tests & FFI: closes `fd` and returns `0` or `12`.
#[no_mangle]
pub unsafe extern "C" fn yas_qspm_free_mem(fd: c_int) -> c_int {
    if close(fd) == 0 {
        YAS_QSPM_OK
    } else {
        YAS_QSPM_ERR_FREE
    }
}

/// Maps `view` using `mmap(NULL, size, prot, MAP_SHARED, fd, offset)`.
/// Returns mapped pointer on success or NULL on failure.
#[no_mangle]
pub unsafe extern "C" fn yas_qspm_map_mem(view: *const YasQspmMemView) -> *mut c_void {
    if view.is_null() {
        return core::ptr::null_mut();
    }
    let v = &*view;
    let ptr = mmap(
        core::ptr::null_mut(),
        v.size as usize,
        v.prot,
        MAP_SHARED,
        v.fd,
        v.offset as i64,
    );
    if ptr.is_null() || (ptr as usize) == MAP_FAILED_ADDR {
        return core::ptr::null_mut();
    }
    ptr
}

/// Unmaps `ptr` of length `size`. Returns `0` on success or `3` on failure.
#[no_mangle]
pub unsafe extern "C" fn yas_qspm_unmap_mem(ptr: *mut c_void, size: u64) -> c_int {
    if munmap(ptr, size as usize) == 0 {
        YAS_QSPM_OK
    } else {
        YAS_QSPM_ERR_UNMAP
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::io::IntoRawFd;

    #[test]
    fn null_view_fails_cleanly() {
        unsafe {
            assert_eq!(
                yas_qspm_alloc_mem(core::ptr::null_mut(), core::ptr::null(), 4096, core::ptr::null_mut(), core::ptr::null_mut()),
                YAS_QSPM_ERR_ALLOC
            );
            assert!(yas_qspm_map_mem(core::ptr::null()).is_null());
        }
    }

    #[test]
    fn free_invalid_fd_returns_12() {
        unsafe {
            assert_eq!(yas_qspm_free_mem(-1), YAS_QSPM_ERR_FREE);
        }
    }

    #[test]
    fn mmap_unmap_free_roundtrip() {
        let path = std::env::temp_dir().join(format!("yas_qspm_test_{}", std::process::id()));
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("open temp file");
        f.set_len(4096).expect("set_len");
        let fd = f.into_raw_fd();
        let _ = std::fs::remove_file(&path);

        let view = YasQspmMemView {
            size: 4096,
            prot: 3, // PROT_READ | PROT_WRITE
            fd,
            offset: 0,
        };
        unsafe {
            let ptr = yas_qspm_map_mem(&view);
            assert!(!ptr.is_null());
            core::ptr::write_bytes(ptr as *mut u8, 0x5A, 64);
            assert_eq!(core::ptr::read(ptr as *const u8), 0x5A);
            assert_eq!(yas_qspm_unmap_mem(ptr, view.size), YAS_QSPM_OK);
            assert_eq!(yas_qspm_free_mem(fd), YAS_QSPM_OK);
        }
    }
}
