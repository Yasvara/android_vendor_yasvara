//! Yasvara Compositor Rust Core (`SPEC-0059`, governed by `SPEC-0000 v2`).
//!
//! Pure `#![no_std]`, zero-allocation hot-path planners linked directly into `librenderengine`
//! and `surfaceflinger` via ThinLTO `rust_ffi_static`:
//! - `backdrop_cache`: Kaca-RT static-backdrop zero-pass blur fingerprint & 2-slot cache planner.
//! - `layer_dirty`: `O(active)` dirty-inactive gate for `LayerHistory::partitionLayers`.
//! - `fastflip`: Topology-invariant buffer-only commit detector.
//! - `pace`: Velocity-driven mid-scroll LTPO refresh-rate governor (`120 -> 90 -> 60 -> 30 Hz`).

#![cfg_attr(not(test), no_std)]

pub mod backdrop_cache;
pub mod fastflip;
pub mod ffi;
pub mod layer_dirty;
pub mod pace;
pub mod vk_blur;

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Fast non-cryptographic 64-bit avalanche mixer (splitmix64 finalizer).
#[inline(always)]
pub(crate) fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline(always)]
pub(crate) fn fold64(acc: u64, word: u64) -> u64 {
    mix64(acc ^ word.wrapping_add(0x9e37_79b9_7f4a_7c15))
}
