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
pub mod renderengine_kernels;
pub mod vk_blur;

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Fast non-cryptographic 64-bit avalanche mixer (splitmix64 finalizer, scalar fallback).
#[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
#[inline(always)]
pub(crate) fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Folds a 64-bit word into a 64-bit accumulator using dual-lane ARM64 hardware CRC32C
/// (`__crc32cd`) when available, falling back to scalar splitmix64 on other targets.
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn fold64(acc: u64, word: u64) -> u64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `target_feature = "crc"` is statically guaranteed by the `cfg` gate;
        // `__crc32cd` is pure register arithmetic with no memory access.
        unsafe {
            let lo = core::arch::aarch64::__crc32cd(acc as u32, word) as u64;
            let hi = core::arch::aarch64::__crc32cd(
                (acc >> 32) as u32,
                word.rotate_right(32),
            ) as u64;
            lo | (hi << 32)
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        mix64(acc ^ word.wrapping_add(0x9e37_79b9_7f4a_7c15))
    }
}

/// Zero-pack streaming 64-bit hasher backed by dual-lane ARM64 `__crc32cd` (keeping
/// `lo`/`hi` in separate 32-bit registers across loop iterations) with scalar fallback.
#[derive(Copy, Clone)]
pub(crate) struct FastHasher64 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    lo: u32,
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    hi: u32,
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    state: u64,
}

impl FastHasher64 {
    #[inline(always)]
    pub(crate) fn new(seed: u64) -> Self {
        #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
        {
            Self {
                lo: seed as u32,
                hi: (seed >> 32) as u32,
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
        {
            Self { state: seed }
        }
    }

    #[inline(always)]
    pub(crate) fn fold(&mut self, word: u64) {
        #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
        {
            // SAFETY: `target_feature = "crc"` is statically guaranteed by the `cfg` gate;
            // `__crc32cd` is pure register arithmetic with no memory access.
            unsafe {
                self.lo = core::arch::aarch64::__crc32cd(self.lo, word);
                self.hi = core::arch::aarch64::__crc32cd(self.hi, word.rotate_right(32));
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
        {
            self.state = fold64(self.state, word);
        }
    }

    #[inline(always)]
    pub(crate) fn finish(self) -> u64 {
        #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
        {
            (self.lo as u64) | ((self.hi as u64) << 32)
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
        {
            self.state
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_hasher64_matches_fold64_and_distinguishes_inputs() {
        let seed = 0x5941_5356_4b41_4341u64;
        let words = [0x1122_3344_5566_7788u64, 0x99aa_bbcc_ddee_ff00u64, 42u64];

        let mut h_fold = seed;
        let mut hasher = FastHasher64::new(seed);
        for &w in &words {
            h_fold = fold64(h_fold, w);
            hasher.fold(w);
        }
        assert_eq!(hasher.finish(), h_fold);

        let mut hasher2 = FastHasher64::new(seed);
        hasher2.fold(words[0]);
        hasher2.fold(words[1] ^ 1);
        hasher2.fold(words[2]);
        assert_ne!(hasher2.finish(), h_fold);
    }
}
