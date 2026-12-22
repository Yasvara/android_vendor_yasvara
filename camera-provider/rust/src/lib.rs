// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` AArch64 NEON + ARMv8 CRC32C + LSE Atomic Camera Core (`libyasvara_micam_core`).
//!
//! Target: POCO F7 (`onyx` / Qualcomm SM8735, Cortex-A720/X4, ARMv9.2, 64-bit).
//! ISA Policy: Hand-written AArch64 NEON + CRC32C + LSE atomics. Strictly 0 SVE/SVE2.

#![cfg_attr(feature = "standalone", no_std)]

pub mod eeprom_cache;
pub mod fps_checker;
pub mod lazy_hal;
pub mod neon;

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `brk #1` triggers an immediate hardware trap instead of spinning.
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
