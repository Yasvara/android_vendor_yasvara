// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Handwritten ARM64 NEON (`core::arch::aarch64`) BitTorrent bitfield & availability-delta
//! kernels with portable scalar reference implementations (`#![no_std]`, zero allocations).
//!
//! Target guarantee: On `android_arm64`, `yasvara_hw_rust_defaults` (`vendor/yasvara/yasvara-hw/Android.bp`)
//! statically enables `-C target-cpu=cortex-a720` and `-C target-feature=+neon,...` (and AdvSIMD/NEON
//! is architecturally mandatory in ARMv8-A). Non-AArch64 builds and host tests dispatch cleanly
//! to the scalar reference implementations.
//!
//! Note: This module contains ONLY AdvSIMD (NEON) data-parallel kernels. Cryptographic SHA-1/SHA-256
//! hashing remains separately delegated to BoringSSL hardware-accelerated FFI in `tls.rs`.

/// Portable scalar reference: count pieces present in `peer_bf` that are NOT set in `completed_bf`.
/// Equivalent to `popcount(peer_bf & !completed_bf)` across all bytes of `peer_bf`.
pub fn bitfield_count_needed_scalar(peer_bf: &[u8], completed_bf: &[u8]) -> usize {
    let common = peer_bf.len().min(completed_bf.len());
    let mut total = 0usize;
    let mut i = 0usize;
    while i < common {
        total += (peer_bf[i] & !completed_bf[i]).count_ones() as usize;
        i += 1;
    }
    while i < peer_bf.len() {
        total += peer_bf[i].count_ones() as usize;
        i += 1;
    }
    total
}

/// Portable scalar reference: returns `true` iff `peer_bf` has at least one bit set that is
/// cleared in `completed_bf`.
pub fn bitfield_has_any_needed_scalar(peer_bf: &[u8], completed_bf: &[u8]) -> bool {
    let common = peer_bf.len().min(completed_bf.len());
    let mut i = 0usize;
    while i < common {
        if (peer_bf[i] & !completed_bf[i]) != 0 {
            return true;
        }
        i += 1;
    }
    while i < peer_bf.len() {
        if peer_bf[i] != 0 {
            return true;
        }
        i += 1;
    }
    false
}

/// Apply bit-level availability delta for a single byte at `byte_idx` (`added` bits increment,
/// `removed` bits decrement), clamped strictly to `limit = num_pieces.min(availability.len())`.
#[inline(always)]
fn apply_byte_delta(
    byte_idx: usize,
    added: u8,
    removed: u8,
    limit: usize,
    availability: &mut [u32],
) {
    let base = byte_idx.saturating_mul(8);
    if base >= limit {
        return;
    }
    let mut add_bits = added;
    while add_bits != 0 {
        let bit = add_bits.leading_zeros() as usize; // MSB-first BitTorrent bitfield ordering
        let idx = base + bit;
        if idx < limit {
            availability[idx] = availability[idx].saturating_add(1);
        }
        add_bits &= !(0x80u8 >> bit);
    }
    let mut rem_bits = removed;
    while rem_bits != 0 {
        let bit = rem_bits.leading_zeros() as usize;
        let idx = base + bit;
        if idx < limit {
            availability[idx] = availability[idx].saturating_sub(1);
        }
        rem_bits &= !(0x80u8 >> bit);
    }
}

/// Portable scalar reference: update `availability[0..num_pieces]` by applying the exact diff
/// from `old_bf` to `new_bf` (incrementing newly set bits, decrementing newly cleared bits).
pub fn bitfield_apply_availability_delta_scalar(
    old_bf: &[u8],
    new_bf: &[u8],
    num_pieces: usize,
    availability: &mut [u32],
) {
    let limit = num_pieces.min(availability.len());
    if limit == 0 {
        return;
    }
    let max_bytes = ((limit + 7) / 8).min(old_bf.len().max(new_bf.len()));
    let mut i = 0usize;
    while i < max_bytes {
        let o = if i < old_bf.len() { old_bf[i] } else { 0 };
        let n = if i < new_bf.len() { new_bf[i] } else { 0 };
        if o != n {
            apply_byte_delta(i, n & !o, o & !n, limit, availability);
        }
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
mod neon {
    use super::apply_byte_delta;
    use core::arch::aarch64::{
        vaddlvq_u8, vbicq_u8, vcntq_u8, veorq_u8, vld1q_u8, vmaxvq_u8, vst1q_u8,
    };

    /// Handwritten ARM64 NEON kernel: `popcount(peer_bf & !completed_bf)` processing
    /// 16 bytes (128 pieces) per iteration using `vld1q_u8` + `vbicq_u8` + `vcntq_u8` + `vaddlvq_u8`.
    ///
    /// # Safety
    /// Caller must guarantee AArch64 NEON (`target_feature = "neon"`).
    /// `vld1q_u8` safely handles arbitrary byte alignment; loop bounds strictly stay within `common`.
    #[inline(never)]
    #[target_feature(enable = "neon")]
    pub unsafe fn bitfield_count_needed_neon(peer_bf: &[u8], completed_bf: &[u8]) -> usize {
        let common = peer_bf.len().min(completed_bf.len());
        let mut total = 0usize;
        let mut i = 0usize;
        let p_ptr = peer_bf.as_ptr();
        let c_ptr = completed_bf.as_ptr();

        while i + 16 <= common {
            let vp = vld1q_u8(p_ptr.add(i));
            let vc = vld1q_u8(c_ptr.add(i));
            let needed = vbicq_u8(vp, vc);
            let counts = vcntq_u8(needed);
            total += vaddlvq_u8(counts) as usize;
            i += 16;
        }
        while i < common {
            total += (peer_bf[i] & !completed_bf[i]).count_ones() as usize;
            i += 1;
        }
        while i + 16 <= peer_bf.len() {
            let vp = vld1q_u8(p_ptr.add(i));
            let counts = vcntq_u8(vp);
            total += vaddlvq_u8(counts) as usize;
            i += 16;
        }
        while i < peer_bf.len() {
            total += peer_bf[i].count_ones() as usize;
            i += 1;
        }
        total
    }

    /// Handwritten ARM64 NEON kernel: checks whether `peer_bf & !completed_bf != 0`
    /// processing 16 bytes (128 pieces) per iteration via `vld1q_u8` + `vbicq_u8` + `vmaxvq_u8`.
    ///
    /// # Safety
    /// Caller must guarantee AArch64 NEON (`target_feature = "neon"`).
    #[inline(never)]
    #[target_feature(enable = "neon")]
    pub unsafe fn bitfield_has_any_needed_neon(peer_bf: &[u8], completed_bf: &[u8]) -> bool {
        let common = peer_bf.len().min(completed_bf.len());
        let mut i = 0usize;
        let p_ptr = peer_bf.as_ptr();
        let c_ptr = completed_bf.as_ptr();

        while i + 16 <= common {
            let vp = vld1q_u8(p_ptr.add(i));
            let vc = vld1q_u8(c_ptr.add(i));
            let needed = vbicq_u8(vp, vc);
            if vmaxvq_u8(needed) != 0 {
                return true;
            }
            i += 16;
        }
        while i < common {
            if (peer_bf[i] & !completed_bf[i]) != 0 {
                return true;
            }
            i += 1;
        }
        while i + 16 <= peer_bf.len() {
            let vp = vld1q_u8(p_ptr.add(i));
            if vmaxvq_u8(vp) != 0 {
                return true;
            }
            i += 16;
        }
        while i < peer_bf.len() {
            if peer_bf[i] != 0 {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Handwritten ARM64 NEON kernel: applies exact availability histogram delta from `old_bf` to `new_bf`.
    /// Uses `vld1q_u8` + `veorq_u8` + `vmaxvq_u8` to skip unchanged 128-piece blocks in 3 vector ops,
    /// and `vbicq_u8` + `vst1q_u8` to isolate added/removed bitmasks without out-of-bounds reads.
    ///
    /// # Safety
    /// Caller must guarantee AArch64 NEON (`target_feature = "neon"`).
    #[inline(never)]
    #[target_feature(enable = "neon")]
    pub unsafe fn bitfield_apply_availability_delta_neon(
        old_bf: &[u8],
        new_bf: &[u8],
        num_pieces: usize,
        availability: &mut [u32],
    ) {
        let limit = num_pieces.min(availability.len());
        if limit == 0 {
            return;
        }
        let max_bytes = ((limit + 7) / 8).min(old_bf.len().max(new_bf.len()));
        let common = max_bytes.min(old_bf.len()).min(new_bf.len());
        let mut i = 0usize;
        let o_ptr = old_bf.as_ptr();
        let n_ptr = new_bf.as_ptr();

        while i + 16 <= common {
            let vo = vld1q_u8(o_ptr.add(i));
            let vn = vld1q_u8(n_ptr.add(i));
            let vdiff = veorq_u8(vo, vn);
            if vmaxvq_u8(vdiff) != 0 {
                let vadd = vbicq_u8(vn, vo);
                let vrem = vbicq_u8(vo, vn);
                let mut add_arr = [0u8; 16];
                let mut rem_arr = [0u8; 16];
                vst1q_u8(add_arr.as_mut_ptr(), vadd);
                vst1q_u8(rem_arr.as_mut_ptr(), vrem);
                let mut lane = 0usize;
                while lane < 16 {
                    let a = add_arr[lane];
                    let r = rem_arr[lane];
                    if (a | r) != 0 {
                        apply_byte_delta(i + lane, a, r, limit, availability);
                    }
                    lane += 1;
                }
            }
            i += 16;
        }

        // Scalar tail for remaining bytes (< 16 or mismatched slice lengths).
        while i < max_bytes {
            let o = if i < old_bf.len() { old_bf[i] } else { 0 };
            let n = if i < new_bf.len() { new_bf[i] } else { 0 };
            if o != n {
                apply_byte_delta(i, n & !o, o & !n, limit, availability);
            }
            i += 1;
        }
    }
}

/// Dispatch: count pieces present in `peer_bf` that are not set in `completed_bf`.
#[inline]
pub fn bitfield_count_needed(peer_bf: &[u8], completed_bf: &[u8]) -> usize {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: Compile-time `target_feature = "neon"` is guaranteed by AArch64 baseline
        // and `yasvara_hw_rust_defaults`.
        unsafe { neon::bitfield_count_needed_neon(peer_bf, completed_bf) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        bitfield_count_needed_scalar(peer_bf, completed_bf)
    }
}

/// Dispatch: check if `peer_bf` has any piece not set in `completed_bf`.
#[inline]
pub fn bitfield_has_any_needed(peer_bf: &[u8], completed_bf: &[u8]) -> bool {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: Compile-time `target_feature = "neon"` is guaranteed by AArch64 baseline
        // and `yasvara_hw_rust_defaults`.
        unsafe { neon::bitfield_has_any_needed_neon(peer_bf, completed_bf) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        bitfield_has_any_needed_scalar(peer_bf, completed_bf)
    }
}

/// Dispatch: apply bit-level availability delta from `old_bf` to `new_bf`.
#[inline]
pub fn bitfield_apply_availability_delta(
    old_bf: &[u8],
    new_bf: &[u8],
    num_pieces: usize,
    availability: &mut [u32],
) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: Compile-time `target_feature = "neon"` is guaranteed by AArch64 baseline
        // and `yasvara_hw_rust_defaults`.
        unsafe {
            neon::bitfield_apply_availability_delta_neon(old_bf, new_bf, num_pieces, availability)
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        bitfield_apply_availability_delta_scalar(old_bf, new_bf, num_pieces, availability)
    }
}
