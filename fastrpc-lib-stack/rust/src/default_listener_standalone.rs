// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Standalone `#![no_std]` + `alloc` crate root for `libyasvara_fastrpc_listener_rs`.
//!
//! Linked into `libadsp_default_listener_yasvara` and `libcdsp_default_listener_yasvara`.
//! Calls ONLY the public C ABI symbols (`remote_handle*` / `remote_handle64*`) from
//! `DT_NEEDED` `libadsprpc.so` / `libcdsprpc.so`, ensuring full ABI interoperability
//! and minimal RSS (~20 KB).

#![cfg_attr(all(not(test), feature = "standalone"), no_std)]

extern crate alloc;

#[path = "error.rs"]
pub mod error;
#[path = "scalars.rs"]
pub mod scalars;
#[path = "sys.rs"]
pub mod sys;
#[path = "default_listener.rs"]
pub mod default_listener;

use core::ffi::{c_char, c_int};

use crate::default_listener::{
    listener1_close, listener1_open, listener1_register, start_default_listener,
    RemoteTransportOps,
};
use crate::scalars::{RemoteArg, RemoteHandle, RemoteHandle64};

extern "C" {
    fn remote_handle_open(name: *const c_char, ph: *mut RemoteHandle) -> c_int;
    fn remote_handle_invoke(h: RemoteHandle, sc: u32, pra: *mut RemoteArg) -> c_int;
    fn remote_handle_close(h: RemoteHandle) -> c_int;
    fn remote_handle64_open(name: *const c_char, ph: *mut RemoteHandle64) -> c_int;
    fn remote_handle64_invoke(h: RemoteHandle64, sc: u32, pra: *mut RemoteArg) -> c_int;
    fn remote_handle64_close(h: RemoteHandle64) -> c_int;
}

struct DynamicRpcTransport;

impl RemoteTransportOps for DynamicRpcTransport {
    unsafe fn handle_open(&self, name: *const c_char, ph: *mut RemoteHandle) -> i32 {
        remote_handle_open(name, ph)
    }
    unsafe fn handle_invoke(&self, h: RemoteHandle, sc: u32, pra: *mut RemoteArg) -> i32 {
        remote_handle_invoke(h, sc, pra)
    }
    unsafe fn handle_close(&self, h: RemoteHandle) -> i32 {
        remote_handle_close(h)
    }
    unsafe fn handle64_open(&self, name: *const c_char, ph: *mut RemoteHandle64) -> i32 {
        remote_handle64_open(name, ph)
    }
    unsafe fn handle64_invoke(&self, h: RemoteHandle64, sc: u32, pra: *mut RemoteArg) -> i32 {
        remote_handle64_invoke(h, sc, pra)
    }
    unsafe fn handle64_close(&self, h: RemoteHandle64) -> i32 {
        remote_handle64_close(h)
    }
}

/// Entry point called by `cpp/default_listener_shim.c::adsp_default_listener_start`.
///
/// # Safety
/// When `argc > 0`, `argv` must point to `argc` valid NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn yasvara_default_listener_start(
    default_domain: c_int,
    argc: c_int,
    argv: *mut *mut c_char,
) -> c_int {
    // SAFETY: Caller supplies standard `main(argc, argv)` arguments.
    start_default_listener(&DynamicRpcTransport, default_domain, argc, argv)
}

/// Entry point called by `cpp/default_listener_shim.c::adsp_default_listener1_open`.
///
/// # Safety
/// `uri` must be a valid NUL-terminated C string; `ph` must be writable.
#[no_mangle]
pub unsafe extern "C" fn yasvara_default_listener1_open(
    uri: *const c_char,
    ph: *mut RemoteHandle64,
) -> c_int {
    // SAFETY: Null pointers checked inside `listener1_open`.
    listener1_open(&DynamicRpcTransport, uri, ph)
}

/// Entry point called by `cpp/default_listener_shim.c::adsp_default_listener1_close`.
///
/// # Safety
/// `h` must be a handle obtained from `adsp_default_listener1_open`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_default_listener1_close(h: RemoteHandle64) -> c_int {
    // SAFETY: Handle validity checked inside `listener1_close`.
    listener1_close(&DynamicRpcTransport, h)
}

/// Entry point called by `cpp/default_listener_shim.c::adsp_default_listener1_register`.
///
/// # Safety
/// `h` must be a handle obtained from `adsp_default_listener1_open`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_default_listener1_register(h: RemoteHandle64) -> c_int {
    // SAFETY: Handle validity checked inside `listener1_register`.
    listener1_register(&DynamicRpcTransport, h)
}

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
        const MSG: &[u8] = b"fatal Rust panic inside default_listener\0";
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
