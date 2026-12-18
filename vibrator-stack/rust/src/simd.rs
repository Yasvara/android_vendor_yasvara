// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! SM8735 (ARMv9.2-A, Cortex-X4 / A720) NEON SIMD & Hardware CRC32C primitives.
//!
//! Strictly 0 SVE/SVE2, 0 runtime `getauxval`: all AArch64 fast paths are
//! gated on compile-time `target_feature = "neon"` / `target_feature = "crc"`
//! provided by `yasvara_hw_rust_defaults`. Scalar fallbacks are parity-tested
//! on host x86_64.

use crate::math::clamp_f32;

/// Reflected Castagnoli CRC32C polynomial (`0x82F63B78`).
const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

// ---------------------------------------------------------------------------
// Hardware CRC32C (Castagnoli)
// ---------------------------------------------------------------------------

/// Scalar CRC32C (used for host tests and non-CRC targets).
#[inline]
pub fn crc32c_scalar(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Computes Castagnoli CRC32C using ARMv8 hardware `__crc32c*` instructions on
/// AArch64 (`+crc`), with exact scalar fallback on host.
#[inline]
pub fn crc32c(init: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `crc` target feature is enabled at compile time.
        unsafe { crc32c_aarch64(init, data) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_scalar(init, data)
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline]
unsafe fn crc32c_aarch64(init: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

    let mut crc = !init;
    let mut ptr = data.as_ptr();
    let mut rem = data.len();

    while rem >= 8 {
        let v = core::ptr::read_unaligned(ptr.cast::<u64>());
        crc = __crc32cd(crc, v);
        ptr = ptr.add(8);
        rem -= 8;
    }
    if rem >= 4 {
        let v = core::ptr::read_unaligned(ptr.cast::<u32>());
        crc = __crc32cw(crc, v);
        ptr = ptr.add(4);
        rem -= 4;
    }
    if rem >= 2 {
        let v = core::ptr::read_unaligned(ptr.cast::<u16>());
        crc = __crc32ch(crc, v);
        ptr = ptr.add(2);
        rem -= 2;
    }
    if rem == 1 {
        crc = __crc32cb(crc, *ptr);
    }
    !crc
}

// ---------------------------------------------------------------------------
// NEON: Quantize f32 -> i8 with gain & [-127, 127] saturation
// ---------------------------------------------------------------------------

/// Scalar reference: `clamp(round(src[i] * gain * 127.0), -127, 127) as i8`.
#[inline]
pub fn quantize_f32_to_i8_scalar(src: &[f32], gain: f32, dst: &mut [i8]) {
    let n = src.len().min(dst.len());
    let scale = gain * 127.0;
    for i in 0..n {
        let v = clamp_f32(src[i] * scale, -127.0, 127.0);
        // Round to nearest, ties to even (matches ARM `fcvtns` / `vcvtnq_s32_f32`)
        let r = if v >= 0.0 {
            let f = (v + 0.5) as i32;
            if (v + 0.5) == (f as f32) && (f & 1) != 0 {
                f - 1
            } else {
                f
            }
        } else {
            let f = (v - 0.5) as i32;
            if (v - 0.5) == (f as f32) && (f & 1) != 0 {
                f + 1
            } else {
                f
            }
        };
        dst[i] = r.clamp(-127, 127) as i8;
    }
}

/// Quantizes `f32` waveform samples to `i8` PCM (`[-127, 127]`) with gain
/// scaling using AArch64 NEON (16 samples per iteration).
#[inline]
pub fn quantize_f32_to_i8(src: &[f32], gain: f32, dst: &mut [i8]) {
    let n = src.len().min(dst.len());
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `neon` is enabled at compile time; bounds checked via `n`.
        unsafe { quantize_f32_to_i8_neon(&src[..n], gain, &mut dst[..n]) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        quantize_f32_to_i8_scalar(&src[..n], gain, &mut dst[..n]);
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn quantize_f32_to_i8_neon(src: &[f32], gain: f32, dst: &mut [i8]) {
    use core::arch::aarch64::*;

    let n = src.len();
    let v_scale = vdupq_n_f32(gain * 127.0);
    let v_max = vdupq_n_f32(127.0);
    let v_min = vdupq_n_f32(-127.0);

    let mut i = 0usize;
    while i + 16 <= n {
        let p = src.as_ptr().add(i);
        let a0 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(p), v_scale), v_min), v_max);
        let a1 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(p.add(4)), v_scale), v_min), v_max);
        let a2 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(p.add(8)), v_scale), v_min), v_max);
        let a3 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(p.add(12)), v_scale), v_min), v_max);

        let s0 = vcvtnq_s32_f32(a0);
        let s1 = vcvtnq_s32_f32(a1);
        let s2 = vcvtnq_s32_f32(a2);
        let s3 = vcvtnq_s32_f32(a3);

        let h01 = vcombine_s16(vqmovn_s32(s0), vqmovn_s32(s1));
        let h23 = vcombine_s16(vqmovn_s32(s2), vqmovn_s32(s3));

        let b = vcombine_s8(vqmovn_s16(h01), vqmovn_s16(h23));
        vst1q_s8(dst.as_mut_ptr().add(i), b);
        i += 16;
    }

    if i < n {
        quantize_f32_to_i8_scalar(&src[i..], gain, &mut dst[i..]);
    }
}

// ---------------------------------------------------------------------------
// NEON: Sum of squares (f32) for real-time coil thermal integration
// ---------------------------------------------------------------------------

/// Scalar reference: computes `sum(x[i]^2)` as `f64` for coil thermal model.
#[inline]
pub fn sum_squares_f32_scalar(src: &[f32]) -> f32 {
    let mut acc = 0.0f32;
    for &x in src {
        acc += x * x;
    }
    acc
}

/// Computes `sum(x[i]^2)` using 4-wide NEON FMA accumulators (16 floats/iter).
#[inline]
pub fn sum_squares_f32(src: &[f32]) -> f32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `neon` is enabled at compile time.
        unsafe { sum_squares_f32_neon(src) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        sum_squares_f32_scalar(src)
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn sum_squares_f32_neon(src: &[f32]) -> f32 {
    use core::arch::aarch64::*;

    let n = src.len();
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    let mut acc2 = vdupq_n_f32(0.0);
    let mut acc3 = vdupq_n_f32(0.0);

    let mut i = 0usize;
    while i + 16 <= n {
        let p = src.as_ptr().add(i);
        let v0 = vld1q_f32(p);
        let v1 = vld1q_f32(p.add(4));
        let v2 = vld1q_f32(p.add(8));
        let v3 = vld1q_f32(p.add(12));
        acc0 = vfmaq_f32(acc0, v0, v0);
        acc1 = vfmaq_f32(acc1, v1, v1);
        acc2 = vfmaq_f32(acc2, v2, v2);
        acc3 = vfmaq_f32(acc3, v3, v3);
        i += 16;
    }

    let sum01 = vaddq_f32(acc0, acc1);
    let sum23 = vaddq_f32(acc2, acc3);
    let mut total = vaddvq_f32(vaddq_f32(sum01, sum23));

    while i < n {
        let x = *src.get_unchecked(i);
        total += x * x;
        i += 1;
    }
    total
}

// ---------------------------------------------------------------------------
// NEON: Dequantize s8 TextureBank PCM -> scaled f32
// ---------------------------------------------------------------------------

/// Scalar reference: `dst[i] = (src[i] as f32) * (scale / 127.0)`.
#[inline]
pub fn dequantize_i8_to_f32_scalar(src: &[i8], scale: f32, dst: &mut [f32]) {
    let n = src.len().min(dst.len());
    let k = scale / 127.0;
    for i in 0..n {
        dst[i] = (src[i] as f32) * k;
    }
}

/// Dequantizes `i8` TextureBank PCM to scaled `f32` using AArch64 NEON
/// (16 samples per iteration).
#[inline]
pub fn dequantize_i8_to_f32(src: &[i8], scale: f32, dst: &mut [f32]) {
    let n = src.len().min(dst.len());
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `neon` is enabled at compile time.
        unsafe { dequantize_i8_to_f32_neon(&src[..n], scale, &mut dst[..n]) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        dequantize_i8_to_f32_scalar(&src[..n], scale, &mut dst[..n]);
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn dequantize_i8_to_f32_neon(src: &[i8], scale: f32, dst: &mut [f32]) {
    use core::arch::aarch64::*;

    let n = src.len();
    let v_k = vdupq_n_f32(scale / 127.0);

    let mut i = 0usize;
    while i + 16 <= n {
        let b = vld1q_s8(src.as_ptr().add(i));
        let lo16 = vmovl_s8(vget_low_s8(b));
        let hi16 = vmovl_s8(vget_high_s8(b));

        let f0 = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo16))), v_k);
        let f1 = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo16))), v_k);
        let f2 = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi16))), v_k);
        let f3 = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi16))), v_k);

        let out = dst.as_mut_ptr().add(i);
        vst1q_f32(out, f0);
        vst1q_f32(out.add(4), f1);
        vst1q_f32(out.add(8), f2);
        vst1q_f32(out.add(12), f3);
        i += 16;
    }

    if i < n {
        dequantize_i8_to_f32_scalar(&src[i..], scale, &mut dst[i..]);
    }
}

// ---------------------------------------------------------------------------
// NEON: In-place gain scaling & [-1.0, 1.0] clamping
// ---------------------------------------------------------------------------

/// Scalar reference: scales and clamps `buf` in-place to `[-1.0, 1.0]`.
#[inline]
pub fn scale_clamp_f32_scalar(buf: &mut [f32], gain: f32) {
    for x in buf.iter_mut() {
        *x = clamp_f32(*x * gain, -1.0, 1.0);
    }
}

/// Scales and clamps `buf` in-place to `[-1.0, 1.0]` using AArch64 NEON.
#[inline]
pub fn scale_clamp_f32(buf: &mut [f32], gain: f32) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `neon` is enabled at compile time.
        unsafe { scale_clamp_f32_neon(buf, gain) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        scale_clamp_f32_scalar(buf, gain);
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn scale_clamp_f32_neon(buf: &mut [f32], gain: f32) {
    use core::arch::aarch64::*;

    let n = buf.len();
    let v_gain = vdupq_n_f32(gain);
    let v_hi = vdupq_n_f32(1.0);
    let v_lo = vdupq_n_f32(-1.0);

    let mut i = 0usize;
    while i + 16 <= n {
        let p = buf.as_mut_ptr().add(i);
        let v0 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(p), v_gain), v_lo), v_hi);
        let v1 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(p.add(4)), v_gain), v_lo), v_hi);
        let v2 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(p.add(8)), v_gain), v_lo), v_hi);
        let v3 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(p.add(12)), v_gain), v_lo), v_hi);
        vst1q_f32(p, v0);
        vst1q_f32(p.add(4), v1);
        vst1q_f32(p.add(8), v2);
        vst1q_f32(p.add(12), v3);
        i += 16;
    }

    if i < n {
        scale_clamp_f32_scalar(&mut buf[i..], gain);
    }
}
