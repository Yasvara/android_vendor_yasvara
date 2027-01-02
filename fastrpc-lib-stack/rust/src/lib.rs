// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Clean-room Spec 0 `#![no_std]` + `alloc` Rust + ARMv9-a (Cortex-A720 128-bit NEON
//! + ARMv8 CRC, NO SVE) replacement for Qualcomm's proprietary `/vendor/lib64/libadsprpc.so`,
//! `libcdsprpc.so`, `libadsp_default_listener.so`, and `libcdsp_default_listener.so`.

#![cfg_attr(all(not(test), feature = "standalone"), no_std)]

extern crate alloc;

pub mod default_listener;
pub mod error;
pub mod ffi;
pub mod ioctl;
pub mod listener;
pub mod rpcmem;
pub mod sandbox;
pub mod sbuf;
pub mod scalars;
pub mod simd;
pub mod sys;
pub mod transport;

#[cfg(test)]
mod tests;

#[cfg(all(not(test), feature = "standalone"))]
mod bionic_runtime {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ffi::{c_char, c_int, c_void};
    use core::panic::PanicInfo;
    use core::ptr;

    const ANDROID_LOG_FATAL: c_int = 7;
    const BIONIC_MALLOC_ALIGN: usize = 16;

    extern "C" {
        fn malloc(size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
        fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> c_int;
        fn abort() -> !;
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    pub struct BionicAllocator;

    unsafe impl GlobalAlloc for BionicAllocator {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let size = layout.size().max(1);
            if layout.align() <= BIONIC_MALLOC_ALIGN {
                malloc(size) as *mut u8
            } else {
                let mut ptr_out: *mut c_void = ptr::null_mut();
                let align = layout.align().max(core::mem::size_of::<*mut c_void>());
                if posix_memalign(&mut ptr_out, align, size) == 0 {
                    ptr_out as *mut u8
                } else {
                    ptr::null_mut()
                }
            }
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            if !ptr.is_null() {
                free(ptr as *mut c_void);
            }
        }

        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let size = new_size.max(1);
            if layout.align() <= BIONIC_MALLOC_ALIGN {
                realloc(ptr as *mut c_void, size) as *mut u8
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
        const TAG: &[u8] = b"yasvara_fastrpc\0";
        const MSG: &[u8] = b"fatal Rust panic inside yasvara_fastrpc\0";
        unsafe {
            __android_log_write(
                ANDROID_LOG_FATAL,
                TAG.as_ptr().cast(),
                MSG.as_ptr().cast(),
            );
            abort();
        }
    }
}
