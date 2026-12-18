// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Runtime ARMv8/ARMv9 ISA capability detection via Linux/Android `getauxval`.

use core::sync::atomic::{AtomicU32, Ordering};

/// Linux auxiliary vector keys (`<linux/auxvec.h>`).
pub const AT_HWCAP: usize = 16;
pub const AT_HWCAP2: usize = 26;

/// ARM64 `AT_HWCAP` bit definitions (`<asm/hwcap.h>`).
pub const HWCAP_ASIMD: u64 = 1 << 1;
pub const HWCAP_AES: u64 = 1 << 3;
pub const HWCAP_PMULL: u64 = 1 << 4;
pub const HWCAP_SHA2: u64 = 1 << 6;
pub const HWCAP_CRC32: u64 = 1 << 7;
pub const HWCAP_ATOMICS: u64 = 1 << 8;
pub const HWCAP_FPHP: u64 = 1 << 9;
pub const HWCAP_ASIMDHP: u64 = 1 << 10;
pub const HWCAP_SHA3: u64 = 1 << 17;
pub const HWCAP_ASIMDDP: u64 = 1 << 20;
pub const HWCAP_SVE: u64 = 1 << 22;

/// ARM64 `AT_HWCAP2` bit definitions (`<asm/hwcap.h>`).
pub const HWCAP2_SVE2: u64 = 1 << 1;
pub const HWCAP2_I8MM: u64 = 1 << 13;
pub const HWCAP2_BF16: u64 = 1 << 14;

/// Cached bitmask sentinel (bit 31 = initialized).
const CACHE_INITIALIZED: u32 = 1 << 31;
static CACHED_CAPS: AtomicU32 = AtomicU32::new(0);

/// Runtime CPU ISA capabilities (C ABI compatible with `yasvara_hw_caps_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuCaps {
    pub neon: bool,
    pub crc32: bool,
    pub lse: bool,
    pub dotprod: bool,
    pub fp16: bool,
    pub i8mm: bool,
    pub bf16: bool,
    pub aes: bool,
    pub sha2: bool,
    pub sha3: bool,
    pub pmull: bool,
    pub sve: bool,
    pub sve2: bool,
}

impl CpuCaps {
    /// Decodes ARM64 `AT_HWCAP` and `AT_HWCAP2` bitmasks into structured capabilities.
    #[inline]
    pub const fn from_hwcap(hwcap: u64, hwcap2: u64) -> Self {
        Self {
            neon: (hwcap & HWCAP_ASIMD) != 0,
            crc32: (hwcap & HWCAP_CRC32) != 0,
            lse: (hwcap & HWCAP_ATOMICS) != 0,
            dotprod: (hwcap & HWCAP_ASIMDDP) != 0,
            fp16: (hwcap & (HWCAP_FPHP | HWCAP_ASIMDHP)) == (HWCAP_FPHP | HWCAP_ASIMDHP),
            i8mm: (hwcap2 & HWCAP2_I8MM) != 0,
            bf16: (hwcap2 & HWCAP2_BF16) != 0,
            aes: (hwcap & HWCAP_AES) != 0,
            sha2: (hwcap & HWCAP_SHA2) != 0,
            sha3: (hwcap & HWCAP_SHA3) != 0,
            pmull: (hwcap & HWCAP_PMULL) != 0,
            sve: (hwcap & HWCAP_SVE) != 0,
            sve2: (hwcap2 & HWCAP2_SVE2) != 0,
        }
    }

    /// Packs capability flags into a compact bitmask for atomic caching.
    #[inline]
    pub const fn to_bitmask(self) -> u32 {
        let mut bits = 0u32;
        if self.neon { bits |= 1 << 0; }
        if self.crc32 { bits |= 1 << 1; }
        if self.lse { bits |= 1 << 2; }
        if self.dotprod { bits |= 1 << 3; }
        if self.fp16 { bits |= 1 << 4; }
        if self.i8mm { bits |= 1 << 5; }
        if self.bf16 { bits |= 1 << 6; }
        if self.aes { bits |= 1 << 7; }
        if self.sha2 { bits |= 1 << 8; }
        if self.sha3 { bits |= 1 << 9; }
        if self.pmull { bits |= 1 << 10; }
        if self.sve { bits |= 1 << 11; }
        if self.sve2 { bits |= 1 << 12; }
        bits
    }

    /// Unpacks capability flags from a bitmask produced by [`Self::to_bitmask`].
    #[inline]
    pub const fn from_bitmask(bits: u32) -> Self {
        Self {
            neon: (bits & (1 << 0)) != 0,
            crc32: (bits & (1 << 1)) != 0,
            lse: (bits & (1 << 2)) != 0,
            dotprod: (bits & (1 << 3)) != 0,
            fp16: (bits & (1 << 4)) != 0,
            i8mm: (bits & (1 << 5)) != 0,
            bf16: (bits & (1 << 6)) != 0,
            aes: (bits & (1 << 7)) != 0,
            sha2: (bits & (1 << 8)) != 0,
            sha3: (bits & (1 << 9)) != 0,
            pmull: (bits & (1 << 10)) != 0,
            sve: (bits & (1 << 11)) != 0,
            sve2: (bits & (1 << 12)) != 0,
        }
    }

    /// Detects runtime CPU ISA capabilities (cached after first call).
    #[inline]
    pub fn detect() -> Self {
        let cached = CACHED_CAPS.load(Ordering::Relaxed);
        if (cached & CACHE_INITIALIZED) != 0 {
            return Self::from_bitmask(cached);
        }
        let caps = Self::detect_uncached();
        CACHED_CAPS.store(caps.to_bitmask() | CACHE_INITIALIZED, Ordering::Relaxed);
        caps
    }

    #[cfg(all(target_arch = "aarch64", any(target_os = "linux", target_os = "android")))]
    fn detect_uncached() -> Self {
        extern "C" {
            fn getauxval(type_: usize) -> usize;
        }
        // SAFETY: `getauxval` is a standard thread-safe libc/Bionic call taking an auxv key.
        let (hwcap, hwcap2) = unsafe { (getauxval(AT_HWCAP) as u64, getauxval(AT_HWCAP2) as u64) };
        Self::from_hwcap(hwcap, hwcap2)
    }

    #[cfg(not(all(target_arch = "aarch64", any(target_os = "linux", target_os = "android"))))]
    fn detect_uncached() -> Self {
        Self::default()
    }
}

/// Compile-time fast-path for NEON (ASIMD) availability; falls back to cached `getauxval` detection.
#[inline(always)]
pub fn has_neon() -> bool {
    #[cfg(target_feature = "neon")]
    {
        true
    }
    #[cfg(not(target_feature = "neon"))]
    {
        CpuCaps::detect().neon
    }
}

/// Compile-time fast-path for ARMv8 CRC32 availability; falls back to cached `getauxval` detection.
#[inline(always)]
pub fn has_crc32() -> bool {
    #[cfg(target_feature = "crc")]
    {
        true
    }
    #[cfg(not(target_feature = "crc"))]
    {
        CpuCaps::detect().crc32
    }
}

/// Compile-time fast-path for AES availability; falls back to cached `getauxval` detection.
#[inline(always)]
pub fn has_aes() -> bool {
    #[cfg(target_feature = "aes")]
    {
        true
    }
    #[cfg(not(target_feature = "aes"))]
    {
        CpuCaps::detect().aes
    }
}

/// Compile-time fast-path for AArch64 PMULL (64-bit polynomial multiply, tied to `aes` in LLVM/rustc);
/// falls back to cached `getauxval` `HWCAP_PMULL` detection on generic targets.
#[inline(always)]
pub fn has_pmull() -> bool {
    #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
    {
        true
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
    {
        CpuCaps::detect().pmull
    }
}

/// Compile-time fast-path for SHA-2 availability; falls back to cached `getauxval` detection.
#[inline(always)]
pub fn has_sha2() -> bool {
    #[cfg(target_feature = "sha2")]
    {
        true
    }
    #[cfg(not(target_feature = "sha2"))]
    {
        CpuCaps::detect().sha2
    }
}

/// Compile-time fast-path for SHA-3 (`eor3`/`bcax`/`rax1`/`xar`) availability.
#[inline(always)]
pub fn has_sha3() -> bool {
    #[cfg(all(target_arch = "aarch64", target_feature = "sha3"))]
    {
        true
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha3")))]
    {
        CpuCaps::detect().sha3
    }
}

/// Compile-time fast-path for ARMv8.2 DotProd (`udot`/`sdot`) availability.
#[inline(always)]
pub fn has_dotprod() -> bool {
    #[cfg(all(target_arch = "aarch64", target_feature = "dotprod"))]
    {
        true
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "dotprod")))]
    {
        CpuCaps::detect().dotprod
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hwcap_decodes_armv9_non_sve_profile() {
        let hwcap = HWCAP_ASIMD
            | HWCAP_AES
            | HWCAP_PMULL
            | HWCAP_SHA2
            | HWCAP_CRC32
            | HWCAP_ATOMICS
            | HWCAP_FPHP
            | HWCAP_ASIMDHP
            | HWCAP_SHA3
            | HWCAP_ASIMDDP;
        let hwcap2 = HWCAP2_I8MM | HWCAP2_BF16;

        let caps = CpuCaps::from_hwcap(hwcap, hwcap2);
        assert!(caps.neon);
        assert!(caps.crc32);
        assert!(caps.lse);
        assert!(caps.dotprod);
        assert!(caps.fp16);
        assert!(caps.i8mm);
        assert!(caps.bf16);
        assert!(caps.aes);
        assert!(caps.sha2);
        assert!(caps.sha3);
        assert!(caps.pmull);
        assert!(!caps.sve);
        assert!(!caps.sve2);

        let roundtrip = CpuCaps::from_bitmask(caps.to_bitmask());
        assert_eq!(caps, roundtrip);
    }

    #[test]
    fn hwcap_decodes_sve_and_sve2() {
        let caps = CpuCaps::from_hwcap(HWCAP_SVE, HWCAP2_SVE2);
        assert!(caps.sve);
        assert!(caps.sve2);
        assert!(!caps.neon);
        assert!(!caps.fp16);
        assert_eq!(CpuCaps::from_bitmask(caps.to_bitmask()), caps);
    }

    #[test]
    fn fp16_requires_both_fphp_and_asimdhp() {
        assert!(!CpuCaps::from_hwcap(HWCAP_FPHP, 0).fp16);
        assert!(!CpuCaps::from_hwcap(HWCAP_ASIMDHP, 0).fp16);
        assert!(CpuCaps::from_hwcap(HWCAP_FPHP | HWCAP_ASIMDHP, 0).fp16);
    }

    #[test]
    fn detect_is_repeatable() {
        let a = CpuCaps::detect();
        let b = CpuCaps::detect();
        assert_eq!(a, b);
    }
}
