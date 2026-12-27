#![cfg_attr(all(not(test), feature = "standalone"), no_std)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

pub mod ffi;
pub mod indications;
pub mod modem_sim;
pub mod network_data;
pub mod pdc;
pub mod qmi_codecs;
pub mod qmi_ims;
pub mod qrtr;
pub mod rmnet;
pub mod sim_ext;
pub mod voice_sms;

/// Zero-overhead, `#![no_std]`-compatible 3-state Linux futex mutex with RAII guard.
///
/// - **Uncontended fast path**: single atomic CAS (`0 -> 1`) on lock and single atomic
///   swap (`1 -> 0`) on unlock — **zero syscalls, zero heap allocation**.
/// - **Contended slow path**: spins briefly (`32` iterations) for sub-microsecond critical
///   sections, then parks via `FUTEX_WAIT_PRIVATE` (zero 100%-CPU spin starvation) and
///   wakes via `FUTEX_WAKE_PRIVATE(1)` on unlock.
pub(crate) mod fast_mutex {
    use core::cell::UnsafeCell;
    use core::hint::spin_loop;
    use core::ops::{Deref, DerefMut};
    use core::sync::atomic::{AtomicU32, Ordering};

    const UNLOCKED: u32 = 0;
    const LOCKED_UNCONTENDED: u32 = 1;
    const LOCKED_CONTENDED: u32 = 2;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod futex_sys {
        use core::sync::atomic::AtomicU32;

        #[cfg(target_arch = "aarch64")]
        const SYS_FUTEX: isize = 98;
        #[cfg(target_arch = "x86_64")]
        const SYS_FUTEX: isize = 202;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        const SYS_FUTEX: isize = 98;

        const FUTEX_WAIT_PRIVATE: i32 = 128;
        const FUTEX_WAKE_PRIVATE: i32 = 129;

        extern "C" {
            fn syscall(num: isize, ...) -> isize;
        }

        #[inline]
        pub fn wait(addr: &AtomicU32, expected: u32) {
            unsafe {
                let _ = syscall(
                    SYS_FUTEX,
                    addr as *const AtomicU32,
                    FUTEX_WAIT_PRIVATE,
                    expected,
                    0usize,
                    0usize,
                    0usize,
                );
            }
        }

        #[inline]
        pub fn wake_one(addr: &AtomicU32) {
            unsafe {
                let _ = syscall(
                    SYS_FUTEX,
                    addr as *const AtomicU32,
                    FUTEX_WAKE_PRIVATE,
                    1i32,
                    0usize,
                    0usize,
                    0usize,
                );
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    mod futex_sys {
        use core::hint::spin_loop;
        use core::sync::atomic::AtomicU32;

        #[inline]
        pub fn wait(_addr: &AtomicU32, _expected: u32) {
            spin_loop();
        }

        #[inline]
        pub fn wake_one(_addr: &AtomicU32) {}
    }

    pub(crate) struct FastMutex<T> {
        state: AtomicU32,
        data: UnsafeCell<T>,
    }

    unsafe impl<T: Send> Send for FastMutex<T> {}
    unsafe impl<T: Send> Sync for FastMutex<T> {}

    pub(crate) struct FastMutexGuard<'a, T> {
        mutex: &'a FastMutex<T>,
    }

    impl<T> FastMutex<T> {
        pub(crate) const fn new(value: T) -> Self {
            Self {
                state: AtomicU32::new(UNLOCKED),
                data: UnsafeCell::new(value),
            }
        }

        #[inline]
        pub(crate) fn lock(&self) -> FastMutexGuard<'_, T> {
            if self
                .state
                .compare_exchange(
                    UNLOCKED,
                    LOCKED_UNCONTENDED,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_err()
            {
                self.lock_contended();
            }
            FastMutexGuard { mutex: self }
        }

        #[inline]
        pub(crate) fn try_lock(&self) -> Option<FastMutexGuard<'_, T>> {
            if self
                .state
                .compare_exchange(
                    UNLOCKED,
                    LOCKED_UNCONTENDED,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                Some(FastMutexGuard { mutex: self })
            } else {
                None
            }
        }

        #[inline]
        pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            let mut guard = self.lock();
            f(&mut *guard)
        }

        #[cold]
        fn lock_contended(&self) {
            let mut state = self.spin();
            if state == UNLOCKED {
                match self.state.compare_exchange(
                    UNLOCKED,
                    LOCKED_UNCONTENDED,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return,
                    Err(s) => state = s,
                }
            }
            loop {
                if state != LOCKED_CONTENDED {
                    state = self.state.swap(LOCKED_CONTENDED, Ordering::Acquire);
                    if state == UNLOCKED {
                        return;
                    }
                }
                futex_sys::wait(&self.state, LOCKED_CONTENDED);
                state = self.spin();
            }
        }

        #[inline]
        fn spin(&self) -> u32 {
            let mut spin = 32u32;
            loop {
                let s = self.state.load(Ordering::Relaxed);
                if s != LOCKED_UNCONTENDED || spin == 0 {
                    return s;
                }
                spin -= 1;
                spin_loop();
            }
        }
    }

    impl<T> Deref for FastMutexGuard<'_, T> {
        type Target = T;

        #[inline]
        fn deref(&self) -> &Self::Target {
            unsafe { &*self.mutex.data.get() }
        }
    }

    impl<T> DerefMut for FastMutexGuard<'_, T> {
        #[inline]
        fn deref_mut(&mut self) -> &mut Self::Target {
            unsafe { &mut *self.mutex.data.get() }
        }
    }

    impl<T> Drop for FastMutexGuard<'_, T> {
        #[inline]
        fn drop(&mut self) {
            if self.mutex.state.swap(UNLOCKED, Ordering::Release) == LOCKED_CONTENDED {
                futex_sys::wake_one(&self.mutex.state);
            }
        }
    }
}

/// Thin `alloc`-backed adapters delegating NEON SIMD hex, 3GPP BCD, and ASCII
/// sanitization primitives to `yasvara_hw::simd`.
pub(crate) mod hw_simd {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    /// Decode an even-length ASCII hex PDU string via `yasvara_hw::simd::hex_decode_neon`.
    #[inline]
    pub(crate) fn hex_decode_pdu(hex: &str) -> Option<Vec<u8>> {
        let bytes = hex.as_bytes();
        if (bytes.len() & 1) != 0 {
            return None;
        }
        if bytes.is_empty() {
            return Some(Vec::new());
        }
        let mut out = vec![0u8; bytes.len() / 2];
        let n = yasvara_hw::simd::hex_decode_neon(bytes, &mut out)?;
        out.truncate(n);
        Some(out)
    }

    /// Encode raw PDU bytes into uppercase ASCII hex via `yasvara_hw::simd::hex_encode_neon`.
    #[inline]
    pub(crate) fn hex_encode_pdu_upper(bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        let mut out = vec![0u8; bytes.len() * 2];
        let n = yasvara_hw::simd::hex_encode_neon(bytes, &mut out).unwrap_or(0);
        out.truncate(n);
        out.make_ascii_uppercase();
        // SAFETY: `yasvara_hw::simd::hex_encode_neon` emits only ASCII hex digits (`0-9`, `a-f`),
        // and `make_ascii_uppercase` preserves valid UTF-8.
        unsafe { String::from_utf8_unchecked(out) }
    }

    /// Decode a 3GPP TS 31.102 `EF_IMSI` BCD buffer via `yasvara_hw::simd::bcd_decode_imsi_neon`.
    #[inline]
    pub(crate) fn bcd_decode_imsi(ef_imsi: &[u8]) -> Option<String> {
        // 3GPP TS 24.008 / TS 31.102: Type of Identity bits [2:0] must be 0b001 (IMSI).
        if ef_imsi.len() < 2 || (ef_imsi[1] & 0x07) != 0x01 {
            return None;
        }
        let mut buf = [0u8; 16];
        let n = yasvara_hw::simd::bcd_decode_imsi_neon(ef_imsi, &mut buf)?;
        // SAFETY: `yasvara_hw::simd::bcd_decode_imsi_neon` emits only ASCII digits `'0'..='9'`.
        let s = unsafe { core::str::from_utf8_unchecked(&buf[..n]) };
        Some(String::from(s))
    }

    /// Sanitize and trim a raw QMI IMEI/serial/PLMN buffer via `yasvara_hw::simd::trim_ascii_label`.
    ///
    /// Fast-paths clean ASCII buffers directly through `yasvara_hw::simd::trim_ascii_label`.
    /// If the modem NV/QMI TLV contains NUL (`0x00`), control bytes (`< 0x20`), DEL (`0x7F`),
    /// or `0xFF` padding, strips non-printable bytes first and trims via `trim_ascii_label`.
    #[inline]
    pub(crate) fn trim_ascii_modem_str(raw: &[u8]) -> String {
        if raw.is_empty() {
            return String::new();
        }
        if let Some(trimmed) = yasvara_hw::simd::trim_ascii_label(raw) {
            // SAFETY: `trim_ascii_label` guarantees bytes in `0x20..0x7F` (valid UTF-8).
            let s = unsafe { core::str::from_utf8_unchecked(trimmed) };
            return String::from(s);
        }
        let cleaned: Vec<u8> = raw
            .iter()
            .copied()
            .filter(|&b| (0x20..0x7F).contains(&b))
            .collect();
        let trimmed = yasvara_hw::simd::trim_ascii_label(&cleaned).unwrap_or(&[]);
        // SAFETY: `trimmed` contains only printable ASCII (`0x20..0x7F`).
        let s = unsafe { core::str::from_utf8_unchecked(trimmed) };
        String::from(s)
    }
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
        fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> c_int;
        fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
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
    static GLOBAL_ALLOCATOR: BionicAllocator = BionicAllocator;

    #[cfg(feature = "rustup_eh")]
    #[no_mangle]
    pub extern "C" fn rust_eh_personality() {}

    #[panic_handler]
    fn panic_handler(_info: &PanicInfo) -> ! {
        const TAG: &[u8] = b"yasvara_rild\0";
        const MSG: &[u8] = b"fatal Rust panic inside yasvara_rild_rs\0";
        unsafe {
            __android_log_write(
                ANDROID_LOG_FATAL,
                TAG.as_ptr() as *const c_char,
                MSG.as_ptr() as *const c_char,
            );
            abort();
        }
    }
}
