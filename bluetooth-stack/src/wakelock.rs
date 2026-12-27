// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pre-opened zero-allocation Android kernel sysfs wakelock (`/sys/power/wake_lock`
//! & `/sys/power/wake_unlock`) using the exact stock QTI lock name `"hal_bluetooth_lock"`.

use core::sync::atomic::{AtomicBool, Ordering};
use std::ffi::CStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const WAKE_LOCK_PATH: &CStr = c"/sys/power/wake_lock";
const WAKE_UNLOCK_PATH: &CStr = c"/sys/power/wake_unlock";

/// Exact 18-byte wakelock identifier from `Wakelock::wakelock_name`.
pub const WAKELOCK_NAME: &[u8] = b"hal_bluetooth_lock";

/// Pre-opened kernel wakelock handle (zero heap allocations, automatic release on drop).
pub struct WakeLock {
    lock_fd: Option<OwnedFd>,
    unlock_fd: Option<OwnedFd>,
    held: AtomicBool,
}

impl WakeLock {
    /// Opens `/sys/power/wake_lock` and `/sys/power/wake_unlock` once at init.
    /// Gracefully degrades to no-op if unavailable (e.g., host unit tests).
    pub fn open() -> Self {
        let lock_fd = open_append(WAKE_LOCK_PATH);
        let unlock_fd = open_append(WAKE_UNLOCK_PATH);
        if lock_fd.is_none() || unlock_fd.is_none() {
            return Self { lock_fd: None, unlock_fd: None, held: AtomicBool::new(false) };
        }
        Self { lock_fd, unlock_fd, held: AtomicBool::new(false) }
    }

    /// Acquires `"hal_bluetooth_lock"` if not already held (zero allocations).
    #[inline]
    pub fn acquire(&self) {
        if self.held.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(ref fd) = self.lock_fd {
            // SAFETY: `WAKELOCK_NAME` is a valid static 18-byte slice.
            let rc = unsafe {
                libc::write(
                    fd.as_raw_fd(),
                    WAKELOCK_NAME.as_ptr().cast::<libc::c_void>(),
                    WAKELOCK_NAME.len(),
                )
            };
            if rc != WAKELOCK_NAME.len() as isize {
                self.held.store(false, Ordering::Release);
            }
        }
    }

    /// Releases `"hal_bluetooth_lock"` if currently held (zero allocations).
    #[inline]
    pub fn release(&self) {
        if !self.held.swap(false, Ordering::AcqRel) {
            return;
        }
        if let Some(ref fd) = self.unlock_fd {
            // SAFETY: `WAKELOCK_NAME` is a valid static 18-byte slice.
            let rc = unsafe {
                libc::write(
                    fd.as_raw_fd(),
                    WAKELOCK_NAME.as_ptr().cast::<libc::c_void>(),
                    WAKELOCK_NAME.len(),
                )
            };
            if rc != WAKELOCK_NAME.len() as isize {
                self.held.store(true, Ordering::Release);
            }
        }
    }

    #[inline(always)]
    pub fn is_held(&self) -> bool {
        self.held.load(Ordering::Acquire)
    }
}

impl Drop for WakeLock {
    fn drop(&mut self) {
        self.release();
    }
}

fn open_append(path: &CStr) -> Option<OwnedFd> {
    // SAFETY: `path` is a valid static NUL-terminated CStr.
    let raw = unsafe {
        libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC)
    };
    if raw < 0 {
        None
    } else {
        // SAFETY: `raw` is a newly opened valid descriptor.
        Some(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}
