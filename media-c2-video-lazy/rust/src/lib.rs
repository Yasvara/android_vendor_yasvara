// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` Spec 0 core for Yasvara's lazy AIDL `vendor.qti.media.c2@1.0-service`
//! replacement (`libyasvara_c2video_lazy_rs`).
//!
//! Target: POCO F7 (`onyx` / Qualcomm SM8735, Cortex-A720/X4, ARMv9-A, 64-bit).
//! ISA Policy: AArch64 NEON 128-bit + ARMv8 HW CRC32C + ARMv8.1 LSE atomics.
//! Strictly ZERO SVE / SVE2 instructions. Zero external crates.
//!
//! Modules:
//! - [`neon`]: AArch64 NEON 128-bit byte matching, ASCII normalization/validation, and HW CRC32C
//!   primitives with bit-exact host scalar fallbacks.
//! - [`codec_policy`]: Single-source-of-truth QTI vs Yasvara video codec classifier and optional
//!   overlap filter (never touches secure/DRM, Dolby Vision, low-latency, HEVC/VP9/AV1, or
//!   hardware encoders).
//! - [`seccomp_policy`]: Strict minijail seccomp policy path & service bootstrap validator.
//! - [`lazy_watchdog`]: Lock-free single-word LSE atomic lazy service + live C2 component/interface
//!   refcount watchdog state machine and grace-period property parser.
//! - [`ffi`]: Flat `#[repr(C)]` POD C ABI exports consumed by the thin C++ AIDL shim.

#![cfg_attr(all(not(test), feature = "standalone"), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod codec_policy;
pub mod ffi;
pub mod lazy_watchdog;
pub mod neon;
pub mod seccomp_policy;

#[cfg(all(not(test), feature = "standalone"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `brk #1` triggers an immediate hardware trap without unwinding or spinning.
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
