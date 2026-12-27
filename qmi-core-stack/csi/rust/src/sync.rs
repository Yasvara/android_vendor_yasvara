// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Recursive POSIX `pthread_mutex_t` (`PTHREAD_MUTEX_RECURSIVE = 1`) and OS helpers.
//!
//! Stock `libqmi_csi.so` uses recursive mutexes for `client_list_lock`,
//! `txn_list_lock`, `service_list_lock`, and per-xport `tx_q_lock` because
//! `disconnect_cb` executes while holding `client_list_lock` and user callbacks
//! may re-enter CSI APIs.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU8, Ordering};

const PTHREAD_MUTEX_RECURSIVE: i32 = 1;

const STATE_UNINIT: u8 = 0;
const STATE_INITING: u8 = 1;
const STATE_READY: u8 = 2;

mod sys {
    use core::ffi::c_void;

    extern "C" {
        pub fn pthread_mutexattr_init(attr: *mut c_void) -> i32;
        pub fn pthread_mutexattr_settype(attr: *mut c_void, kind: i32) -> i32;
        pub fn pthread_mutexattr_destroy(attr: *mut c_void) -> i32;
        pub fn pthread_mutex_init(mutex: *mut c_void, attr: *const c_void) -> i32;
        pub fn pthread_mutex_destroy(mutex: *mut c_void) -> i32;
        pub fn pthread_mutex_lock(mutex: *mut c_void) -> i32;
        pub fn pthread_mutex_unlock(mutex: *mut c_void) -> i32;

        #[cfg(target_os = "android")]
        pub fn __errno() -> *mut i32;

        #[cfg(not(target_os = "android"))]
        pub fn __errno_location() -> *mut i32;
    }
}

/// Reads thread-local POSIX `errno`.
#[inline]
pub fn get_errno() -> i32 {
    #[cfg(target_os = "android")]
    unsafe {
        let p = sys::__errno();
        if p.is_null() {
            0
        } else {
            *p
        }
    }

    #[cfg(not(target_os = "android"))]
    unsafe {
        let p = sys::__errno_location();
        if p.is_null() {
            0
        } else {
            *p
        }
    }
}

/// Static- or heap-allocatable recursive POSIX mutex (64-byte aligned backing
/// storage covers both 40B AArch64 Bionic and 40B x86_64 glibc `pthread_mutex_t`).
#[repr(C, align(8))]
pub struct RecursiveMutex {
    state: AtomicU8,
    raw: UnsafeCell<[u64; 8]>,
}

unsafe impl Send for RecursiveMutex {}
unsafe impl Sync for RecursiveMutex {}

impl RecursiveMutex {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_UNINIT),
            raw: UnsafeCell::new([0u64; 8]),
        }
    }

    /// Idempotently initializes the underlying recursive `pthread_mutex_t`.
    #[inline]
    pub fn ensure_init(&self) {
        if self.state.load(Ordering::Acquire) == STATE_READY {
            return;
        }
        self.init_slow();
    }

    #[cold]
    fn init_slow(&self) {
        loop {
            match self.state.compare_exchange(
                STATE_UNINIT,
                STATE_INITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    unsafe {
                        let mut attr = [0u64; 4];
                        let attr_ptr = attr.as_mut_ptr().cast::<c_void>();
                        let _ = sys::pthread_mutexattr_init(attr_ptr);
                        let _ = sys::pthread_mutexattr_settype(attr_ptr, PTHREAD_MUTEX_RECURSIVE);
                        let _ = sys::pthread_mutex_init(
                            self.raw.get().cast::<c_void>(),
                            attr_ptr as *const c_void,
                        );
                        let _ = sys::pthread_mutexattr_destroy(attr_ptr);
                    }
                    self.state.store(STATE_READY, Ordering::Release);
                    return;
                }
                Err(STATE_READY) => return,
                Err(_) => core::hint::spin_loop(),
            }
        }
    }

    #[inline]
    pub fn lock(&self) -> RecursiveMutexGuard<'_> {
        self.ensure_init();
        unsafe {
            let _ = sys::pthread_mutex_lock(self.raw.get().cast::<c_void>());
        }
        RecursiveMutexGuard { mutex: self }
    }

    /// Destroys the mutex (only for heap-owned instances on teardown).
    #[inline]
    pub unsafe fn destroy(&self) {
        if self.state.swap(STATE_UNINIT, Ordering::AcqRel) == STATE_READY {
            let _ = sys::pthread_mutex_destroy(self.raw.get().cast::<c_void>());
        }
    }
}

pub struct RecursiveMutexGuard<'a> {
    mutex: &'a RecursiveMutex,
}

impl Drop for RecursiveMutexGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            let _ = sys::pthread_mutex_unlock(self.mutex.raw.get().cast::<c_void>());
        }
    }
}
