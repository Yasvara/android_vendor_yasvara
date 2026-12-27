// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` POSIX pthread synchronization, thread lifecycle, and `eventfd`
//! primitives (portable across Bionic AArch64 LP64 and glibc x86_64 LP64).

use core::cell::UnsafeCell;
use core::ffi::{c_int, c_void};
use core::mem;
use core::ops::{Deref, DerefMut};
use core::ptr;

pub const EFD_NONBLOCK: c_int = 0x800;
pub const EFD_CLOEXEC: c_int = 0x80000;

pub type PthreadT = usize;

// Both Android Bionic AArch64 LP64 and Linux glibc x86_64 LP64 have:
//   sizeof(pthread_mutex_t) == 40, sizeof(pthread_cond_t) == 48,
//   and all-zeros == PTHREAD_MUTEX_INITIALIZER / PTHREAD_COND_INITIALIZER.
const PTHREAD_MUTEX_BYTES: usize = 40;
const PTHREAD_COND_BYTES: usize = 48;

mod sys {
    use super::PthreadT;
    use core::ffi::{c_int, c_void};

    extern "C" {
        pub fn pthread_mutex_init(mutex: *mut c_void, attr: *const c_void) -> c_int;
        pub fn pthread_mutex_destroy(mutex: *mut c_void) -> c_int;
        pub fn pthread_mutex_lock(mutex: *mut c_void) -> c_int;
        pub fn pthread_mutex_unlock(mutex: *mut c_void) -> c_int;

        pub fn pthread_cond_init(cond: *mut c_void, attr: *const c_void) -> c_int;
        pub fn pthread_cond_destroy(cond: *mut c_void) -> c_int;
        pub fn pthread_cond_wait(cond: *mut c_void, mutex: *mut c_void) -> c_int;
        pub fn pthread_cond_broadcast(cond: *mut c_void) -> c_int;

        pub fn pthread_create(
            thread: *mut PthreadT,
            attr: *const c_void,
            start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
            arg: *mut c_void,
        ) -> c_int;
        pub fn pthread_join(thread: PthreadT, retval: *mut *mut c_void) -> c_int;
        pub fn pthread_detach(thread: PthreadT) -> c_int;
        pub fn pthread_self() -> PthreadT;
        pub fn pthread_equal(t1: PthreadT, t2: PthreadT) -> c_int;

        pub fn eventfd(initval: u32, flags: c_int) -> c_int;
        pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        pub fn close(fd: c_int) -> c_int;

        #[cfg(target_os = "android")]
        pub fn __errno() -> *mut c_int;

        #[cfg(not(target_os = "android"))]
        pub fn __errno_location() -> *mut c_int;
    }
}

#[inline]
pub fn get_errno() -> c_int {
    #[cfg(target_os = "android")]
    unsafe {
        let ptr = sys::__errno();
        if ptr.is_null() {
            0
        } else {
            *ptr
        }
    }

    #[cfg(not(target_os = "android"))]
    unsafe {
        let ptr = sys::__errno_location();
        if ptr.is_null() {
            0
        } else {
            *ptr
        }
    }
}

/// Low-level POSIX mutex backed by `pthread_mutex_t` (const-initializable for statics).
#[repr(C, align(8))]
pub struct RawMutex {
    storage: UnsafeCell<[u8; PTHREAD_MUTEX_BYTES]>,
}

unsafe impl Send for RawMutex {}
unsafe impl Sync for RawMutex {}

impl RawMutex {
    /// Const-compatible `PTHREAD_MUTEX_INITIALIZER` (all-zeros on Bionic & glibc LP64).
    #[inline]
    pub const fn new_static() -> Self {
        Self {
            storage: UnsafeCell::new([0u8; PTHREAD_MUTEX_BYTES]),
        }
    }

    /// Explicitly initializes a heap/stack mutex via `pthread_mutex_init`.
    #[inline]
    pub fn init(&self) {
        unsafe {
            let _ = sys::pthread_mutex_init(self.as_ptr(), ptr::null());
        }
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut c_void {
        self.storage.get().cast::<c_void>()
    }

    #[inline]
    pub fn lock(&self) {
        unsafe {
            let _ = sys::pthread_mutex_lock(self.as_ptr());
        }
    }

    #[inline]
    pub fn unlock(&self) {
        unsafe {
            let _ = sys::pthread_mutex_unlock(self.as_ptr());
        }
    }

    #[inline]
    pub fn destroy(&self) {
        unsafe {
            let _ = sys::pthread_mutex_destroy(self.as_ptr());
        }
    }
}

/// Low-level POSIX condition variable backed by `pthread_cond_t`.
#[repr(C, align(8))]
pub struct RawCond {
    storage: UnsafeCell<[u8; PTHREAD_COND_BYTES]>,
}

unsafe impl Send for RawCond {}
unsafe impl Sync for RawCond {}

impl RawCond {
    #[inline]
    pub fn new() -> Self {
        let cond = Self {
            storage: UnsafeCell::new([0u8; PTHREAD_COND_BYTES]),
        };
        unsafe {
            let _ = sys::pthread_cond_init(cond.as_ptr(), ptr::null());
        }
        cond
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut c_void {
        self.storage.get().cast::<c_void>()
    }

    #[inline]
    pub fn wait(&self, mutex: &RawMutex) {
        unsafe {
            let _ = sys::pthread_cond_wait(self.as_ptr(), mutex.as_ptr());
        }
    }

    #[inline]
    pub fn broadcast(&self) {
        unsafe {
            let _ = sys::pthread_cond_broadcast(self.as_ptr());
        }
    }
}

impl Default for RawCond {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RawCond {
    fn drop(&mut self) {
        unsafe {
            let _ = sys::pthread_cond_destroy(self.as_ptr());
        }
    }
}

/// RAII-guarded POSIX mutex (structurally prevents double-unlock bugs).
pub struct Mutex<T> {
    raw: RawMutex,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for Mutex<T> {}
unsafe impl<T: Send> Sync for Mutex<T> {}

impl<T> Mutex<T> {
    #[inline]
    pub fn new(value: T) -> Self {
        let m = Self {
            raw: RawMutex::new_static(),
            data: UnsafeCell::new(value),
        };
        m.raw.init();
        m
    }

    #[inline]
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.raw.lock();
        MutexGuard { mutex: self }
    }
}

impl<T> Drop for Mutex<T> {
    fn drop(&mut self) {
        self.raw.destroy();
    }
}

pub struct MutexGuard<'a, T> {
    mutex: &'a Mutex<T>,
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.mutex.raw.unlock();
    }
}

/// Const-initializable static mutex (never destroyed, zero `.init_array`/`__cxa_atexit` overhead).
pub struct StaticMutex<T> {
    raw: RawMutex,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for StaticMutex<T> {}
unsafe impl<T: Send> Sync for StaticMutex<T> {}

impl<T> StaticMutex<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            raw: RawMutex::new_static(),
            data: UnsafeCell::new(value),
        }
    }

    #[inline]
    pub fn lock(&self) -> StaticMutexGuard<'_, T> {
        self.raw.lock();
        StaticMutexGuard { mutex: self }
    }
}

pub struct StaticMutexGuard<'a, T> {
    mutex: &'a StaticMutex<T>,
}

impl<T> Deref for StaticMutexGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for StaticMutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for StaticMutexGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.mutex.raw.unlock();
    }
}

/// RAII-guarded raw mutex scope for condvar wait loops.
pub struct RawMutexGuard<'a> {
    raw: &'a RawMutex,
}

impl<'a> RawMutexGuard<'a> {
    #[inline]
    pub fn lock(raw: &'a RawMutex) -> Self {
        raw.lock();
        Self { raw }
    }

    #[inline]
    pub fn wait(&mut self, cond: &RawCond) {
        cond.wait(self.raw);
    }
}

impl Drop for RawMutexGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.raw.unlock();
    }
}

/// Spawns a joinable POSIX thread (NEVER detached, fixing stock detach-then-join abort).
#[inline]
pub unsafe fn spawn_joinable_thread(
    entry: extern "C" fn(*mut c_void) -> *mut c_void,
    arg: *mut c_void,
) -> Option<PthreadT> {
    let mut tid: PthreadT = 0;
    if sys::pthread_create(&mut tid, ptr::null(), entry, arg) == 0 {
        Some(tid)
    } else {
        None
    }
}

/// Properly joins `tid` (or detaches only if invoked from inside `tid` itself to prevent self-deadlock).
#[inline]
pub fn join_thread_cleanly(tid: PthreadT) {
    unsafe {
        if sys::pthread_equal(sys::pthread_self(), tid) != 0 {
            let _ = sys::pthread_detach(tid);
        } else {
            let _ = sys::pthread_join(tid, ptr::null_mut());
        }
    }
}

/// Linux `eventfd` wrapper for lock-free wakeup of the `poll()` event loop.
pub struct EventFd {
    fd: c_int,
}

impl EventFd {
    pub fn new() -> Option<Self> {
        let fd = unsafe { sys::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd < 0 {
            None
        } else {
            Some(Self { fd })
        }
    }

    #[inline]
    pub fn raw_fd(&self) -> c_int {
        self.fd
    }

    pub fn signal(&self) {
        if self.fd < 0 {
            return;
        }
        let val: u64 = 1;
        unsafe {
            let _ = sys::write(
                self.fd,
                (&val as *const u64).cast::<c_void>(),
                mem::size_of::<u64>(),
            );
        }
    }

    pub fn drain(&self) {
        if self.fd < 0 {
            return;
        }
        let mut val: u64 = 0;
        unsafe {
            let _ = sys::read(
                self.fd,
                (&mut val as *mut u64).cast::<c_void>(),
                mem::size_of::<u64>(),
            );
        }
    }
}

impl Drop for EventFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                let _ = sys::close(self.fd);
            }
            self.fd = -1;
        }
    }
}
