// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#![cfg_attr(feature = "standalone", no_std)]

pub mod drm_fb;
pub mod formats;
pub mod histogram;
pub mod hwc_timer;
pub mod props;
pub mod rect;

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `brk #1` is an intentional unrecoverable hardware trap to abort
    // immediately on panic instead of spinning forever.
    unsafe {
        core::arch::asm!("brk #1", options(noreturn, nomem, nostack));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        extern "C" {
            fn abort() -> !;
        }
        // SAFETY: `abort` is a standard C runtime function that never returns.
        unsafe {
            abort();
        }
    }
}
