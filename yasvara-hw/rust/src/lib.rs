// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! SoC-agnostic hardware optimization crate (`yasvara_hw`) for Yasvara.
//!
//! Provides:
//! - [`caps`]: Compile-time fast-path + runtime ARMv8/ARMv9 ISA capability detection via `getauxval`.
//! - [`gpu`]: SoC-agnostic GPU vendor, Vulkan extension, and AHardwareBuffer capability probing.
//! - [`sched`]: Dynamic cpufreq sysfs topology discovery + `sched_setaffinity` / `uclamp` wrappers.
//! - [`simd`]: AArch64 NEON + HW CRC32 (IEEE & Castagnoli) + PMULL folding primitives with parity-tested scalar fallbacks.
//! - [`neon_ops`]: AArch64 NEON XOR blocks, Adler-32, and RFC 4648 Base64 encode/decode primitives.
//! - [`pixel`]: AArch64 NEON RGBA↔BGRA swizzle and exact 8-bit alpha premultiplication primitives.
//! - [`hw_crypto`]: AArch64 HW AES-128-CTR (`vaeseq`/`vaesmcq`) and SHA-256 (`vsha256*`) primitives.
//! - [`mem`]: Cache prefetch, `dc zva` aligned zeroing, and Linux/Android zero-copy helpers.
//! - [`backends`]: Pluggable network offload, NPU, and GPU compute backend traits + Qualcomm impl.

#![cfg_attr(all(not(test), not(feature = "std")), no_std)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

pub mod backends;
pub mod caps;
#[cfg(any(feature = "ffi", test))]
pub mod ffi;
pub mod gpu;
pub mod hw_blake3;
pub mod hw_crypto;
pub mod hw_sha512;
pub mod mem;
pub mod neon_ops;
pub mod pixel;
pub mod sched;
pub mod simd;

/// Minimal Bionic allocator + abort panic handler enabled ONLY when building
/// the standalone C/C++ FFI staticlib (`libyasvara_hw_ffi`) with `no_stdlibs: true`.
#[cfg(all(not(test), not(feature = "std"), feature = "standalone"))]
mod standalone_runtime {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ffi::{c_int, c_void};
    use core::panic::PanicInfo;
    use core::ptr;

    const MALLOC_ALIGN: usize = 16;

    extern "C" {
        fn malloc(size: usize) -> *mut c_void;
        fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> c_int;
        fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
        fn abort() -> !;
    }

    struct LibcAllocator;

    unsafe impl GlobalAlloc for LibcAllocator {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let size = layout.size().max(1);
            if layout.align() <= MALLOC_ALIGN {
                malloc(size).cast::<u8>()
            } else {
                let mut out: *mut c_void = ptr::null_mut();
                let align = layout.align().max(core::mem::size_of::<*mut c_void>());
                if posix_memalign(&mut out, align, size) == 0 {
                    out.cast::<u8>()
                } else {
                    ptr::null_mut()
                }
            }
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            if !ptr.is_null() {
                free(ptr.cast::<c_void>());
            }
        }

        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let size = new_size.max(1);
            if layout.align() <= MALLOC_ALIGN {
                realloc(ptr.cast::<c_void>(), size).cast::<u8>()
            } else {
                let Ok(new_layout) = Layout::from_size_align(size, layout.align()) else {
                    return ptr::null_mut();
                };
                let new_ptr = self.alloc(new_layout);
                if !new_ptr.is_null() {
                    ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(size));
                    self.dealloc(ptr, layout);
                }
                new_ptr
            }
        }
    }

    #[global_allocator]
    static GLOBAL_ALLOC: LibcAllocator = LibcAllocator;

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        // SAFETY: `abort()` terminates the process immediately without unwinding.
        unsafe { abort() }
    }
}
