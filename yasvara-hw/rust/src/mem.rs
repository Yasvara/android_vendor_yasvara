// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Cache prefetch, cache-line zeroing, and Linux/Android zero-copy memory helpers.

/// Architectural cache-line size (64 bytes on modern ARM64 / x86_64 SoCs).
pub const CACHE_LINE_SIZE: usize = 64;

/// `memfd_create` flags (`<linux/memfd.h>`).
pub const MFD_CLOEXEC: u32 = 0x0001;
pub const MFD_ALLOW_SEALING: u32 = 0x0002;

/// Issues a non-faulting read prefetch into L1 data cache (`prfm pldl1keep` on AArch64).
#[inline(always)]
pub fn prefetch_read_l1(ptr: *const u8) {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `prfm` is a non-faulting architectural prefetch hint.
    unsafe {
        core::arch::asm!(
            "prfm pldl1keep, [{p}]",
            p = in(reg) ptr,
            options(nostack, preserves_flags, readonly)
        );
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `_mm_prefetch` is a non-faulting architectural prefetch hint.
    unsafe {
        core::arch::x86_64::_mm_prefetch(ptr.cast::<i8>(), core::arch::x86_64::_MM_HINT_T0);
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = ptr;
    }
}

/// Issues a non-faulting write prefetch into L1 data cache (`prfm pstl1keep` on AArch64).
#[inline(always)]
pub fn prefetch_write_l1(ptr: *mut u8) {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `prfm` is a non-faulting architectural prefetch hint.
    unsafe {
        core::arch::asm!(
            "prfm pstl1keep, [{p}]",
            p = in(reg) ptr,
            options(nostack, preserves_flags, readonly)
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = ptr;
    }
}

/// Returns the `DC ZVA` block size in bytes on AArch64 if enabled for EL0, else `None`.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn dc_zva_block_size() -> Option<usize> {
    let dczid: u64;
    // SAFETY: `dczid_el0` is an EL0-readable system register describing DC ZVA support.
    unsafe {
        core::arch::asm!("mrs {v}, dczid_el0", v = out(reg) dczid, options(nomem, nostack, preserves_flags));
    }
    // Bit 4 (DZP): 1 means DC ZVA is prohibited at EL0.
    if (dczid & (1 << 4)) != 0 {
        return None;
    }
    let bs = (dczid & 0xF) as u32;
    // Architectural limit: block size = 4 << bs bytes (capped at 2048 bytes).
    if bs > 9 {
        return None;
    }
    Some(4usize << bs)
}

/// Zeroes `buf`, using `dc zva` for aligned cache-line interior blocks on AArch64 when permitted.
pub fn zero_cache_aligned(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if let Some(block_size) = dc_zva_block_size() {
            if buf.len() >= block_size * 2 && block_size.is_power_of_two() {
                let start = buf.as_mut_ptr() as usize;
                let end = start + buf.len();
                let aligned_start = (start + block_size - 1) & !(block_size - 1);
                let aligned_end = end & !(block_size - 1);
                if aligned_start < aligned_end {
                    let prefix_len = aligned_start - start;
                    if prefix_len > 0 {
                        buf[..prefix_len].fill(0);
                    }
                    let mut p = aligned_start;
                    while p < aligned_end {
                        // SAFETY: `p` is aligned to `block_size` and `[p, p + block_size)` lies inside `buf`.
                        unsafe {
                            core::arch::asm!(
                                "dc zva, {ptr}",
                                ptr = in(reg) p,
                                options(nostack, preserves_flags)
                            );
                        }
                        p += block_size;
                    }
                    let suffix_start = aligned_end - start;
                    if suffix_start < buf.len() {
                        buf[suffix_start..].fill(0);
                    }
                    return;
                }
            }
        }
    }
    buf.fill(0);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_syscalls {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    use core::ffi::{c_int, c_long, CStr};

    #[cfg(target_arch = "aarch64")]
    const SYS_COPY_FILE_RANGE: c_long = 285;
    #[cfg(target_arch = "x86_64")]
    const SYS_COPY_FILE_RANGE: c_long = 326;

    #[cfg(target_arch = "aarch64")]
    const SYS_MEMFD_CREATE: c_long = 279;
    #[cfg(target_arch = "x86_64")]
    const SYS_MEMFD_CREATE: c_long = 319;

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
        #[cfg(target_os = "android")]
        fn __errno() -> *mut c_int;
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        fn __errno_location() -> *mut c_int;
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    #[inline]
    fn last_errno() -> i32 {
        // SAFETY: Standard thread-local errno accessor on Linux/Bionic.
        unsafe {
            #[cfg(target_os = "android")]
            {
                *__errno()
            }
            #[cfg(all(target_os = "linux", not(target_os = "android")))]
            {
                *__errno_location()
            }
        }
    }

    /// Zero-copy kernel-side copy between file descriptors via `copy_file_range(2)`.
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    pub fn copy_file_range(
        fd_in: i32,
        off_in: Option<&mut i64>,
        fd_out: i32,
        off_out: Option<&mut i64>,
        len: usize,
    ) -> Result<usize, i32> {
        let p_in = match off_in {
            Some(v) => v as *mut i64,
            None => core::ptr::null_mut(),
        };
        let p_out = match off_out {
            Some(v) => v as *mut i64,
            None => core::ptr::null_mut(),
        };
        // SAFETY: Invoking Linux `copy_file_range(2)` with valid pointers or NULL.
        let rc = unsafe {
            syscall(
                SYS_COPY_FILE_RANGE,
                fd_in as c_long,
                p_in,
                fd_out as c_long,
                p_out,
                len,
                0u32 as c_long,
            )
        };
        if rc < 0 {
            Err(last_errno())
        } else {
            Ok(rc as usize)
        }
    }

    /// Creates an anonymous in-memory file descriptor via `memfd_create(2)`.
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    pub fn memfd_create(name: &CStr, flags: u32) -> Result<i32, i32> {
        // SAFETY: `name.as_ptr()` is a valid NUL-terminated C string.
        let fd = unsafe { syscall(SYS_MEMFD_CREATE, name.as_ptr(), flags as c_long) };
        if fd < 0 {
            Err(last_errno())
        } else {
            Ok(fd as i32)
        }
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
pub use linux_syscalls::{copy_file_range, memfd_create};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_and_zero_cache_aligned_work() {
        let mut buf = [0xAAu8; 512];
        prefetch_read_l1(buf.as_ptr());
        prefetch_write_l1(buf.as_mut_ptr());
        zero_cache_aligned(&mut buf[7..503]);
        assert!(buf[..7].iter().all(|&b| b == 0xAA));
        assert!(buf[7..503].iter().all(|&b| b == 0));
        assert!(buf[503..].iter().all(|&b| b == 0xAA));
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    #[test]
    fn memfd_create_and_close_roundtrip() {
        use core::ffi::CStr;
        extern "C" {
            fn close(fd: i32) -> i32;
        }
        let name = CStr::from_bytes_with_nul(b"yasvara_hw_test\0").unwrap();
        let fd = memfd_create(name, MFD_CLOEXEC).expect("memfd_create should succeed on Linux");
        assert!(fd >= 0);
        unsafe {
            assert_eq!(close(fd), 0);
        }
    }
}
