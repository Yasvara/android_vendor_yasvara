// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bionic `#![no_std]` runtime (`GlobalAlloc`, `#[panic_handler]`),
//! direct `liblog` logging, and zero-`libcutils` Android property reading.

#[cfg(target_os = "android")]
use core::ffi::c_char;
use core::ffi::c_int;

use crate::common::neon;

pub const ANDROID_LOG_DEBUG: c_int = 3;
pub const ANDROID_LOG_INFO: c_int = 4;
pub const ANDROID_LOG_WARN: c_int = 5;
pub const ANDROID_LOG_ERROR: c_int = 6;
pub const ANDROID_LOG_FATAL: c_int = 7;

/// Exact Qualcomm property name (note historical `'e'` in `pd_locater_debug`).
pub const PROP_PD_LOCATER_DEBUG: &[u8] = b"persist.vendor.pd_locater_debug\0";

#[cfg(target_os = "android")]
extern "C" {
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
}

/// Logs a NUL-terminated message directly to `liblog` on Android (no-op on host).
#[inline]
pub fn log_write(prio: c_int, tag_nul: &'static [u8], msg_nul: &[u8]) {
    #[cfg(target_os = "android")]
    unsafe {
        let _ = __android_log_write(
            prio,
            tag_nul.as_ptr() as *const c_char,
            msg_nul.as_ptr() as *const c_char,
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (prio, tag_nul, msg_nul);
    }
}

/// Reads `"persist.vendor.pd_locater_debug"` directly via Bionic `__system_property_get`
/// (zero `libcutils.so` dependency) and checks exact match `"true\0"`.
#[inline]
pub fn read_pd_debug_property() -> bool {
    #[cfg(target_os = "android")]
    {
        let mut buf = [0u8; 96];
        let len = unsafe {
            __system_property_get(
                PROP_PD_LOCATER_DEBUG.as_ptr() as *const c_char,
                buf.as_mut_ptr() as *mut c_char,
            )
        };
        if len <= 0 {
            return false;
        }
        neon::cstr_eq_true(&buf)
    }
    #[cfg(not(target_os = "android"))]
    {
        // On non-Android hosts, evaluate helper against default "false\0" so it stays exercised.
        neon::cstr_eq_true(b"false\0")
    }
}

#[cfg(all(not(test), feature = "standalone"))]
mod bionic_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ffi::{c_char, c_void};
    use core::panic::PanicInfo;
    use core::ptr;

    use crate::common::runtime::ANDROID_LOG_FATAL;
    use crate::common::sys;

    const BIONIC_MALLOC_ALIGN: usize = 16;

    pub struct BionicAllocator;

    unsafe impl GlobalAlloc for BionicAllocator {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let size = layout.size().max(1);
            if layout.align() <= BIONIC_MALLOC_ALIGN {
                sys::malloc(size) as *mut u8
            } else {
                let mut out: *mut c_void = ptr::null_mut();
                let align = layout.align().max(core::mem::size_of::<*mut c_void>());
                if sys::posix_memalign(&mut out, align, size) == 0 {
                    out as *mut u8
                } else {
                    ptr::null_mut()
                }
            }
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            if !ptr.is_null() {
                sys::free(ptr as *mut c_void);
            }
        }

        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let size = new_size.max(1);
            if layout.align() <= BIONIC_MALLOC_ALIGN {
                sys::realloc(ptr as *mut c_void, size) as *mut u8
            } else {
                let new_layout = match Layout::from_size_align(size, layout.align()) {
                    Ok(l) => l,
                    Err(_) => return ptr::null_mut(),
                };
                let new_ptr = self.alloc(new_layout);
                if !new_ptr.is_null() {
                    let copy_len = layout.size().min(size);
                    ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
                    self.dealloc(ptr, layout);
                }
                new_ptr
            }
        }
    }

    #[global_allocator]
    static GLOBAL_ALLOCATOR: BionicAllocator = BionicAllocator;

    #[panic_handler]
    fn panic_handler(_info: &PanicInfo) -> ! {
        const TAG: &[u8] = b"yasvara_pd\0";
        const MSG: &[u8] = b"fatal Rust panic inside pd client library\0";
        unsafe {
            #[cfg(target_os = "android")]
            {
                let _ = super::__android_log_write(
                    ANDROID_LOG_FATAL,
                    TAG.as_ptr() as *const c_char,
                    MSG.as_ptr() as *const c_char,
                );
            }
            #[cfg(not(target_os = "android"))]
            {
                let _ = (ANDROID_LOG_FATAL, TAG.as_ptr() as *const c_char, MSG.as_ptr() as *const c_char);
            }
            sys::abort();
        }
    }
}
