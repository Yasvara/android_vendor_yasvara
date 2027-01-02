// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARMv9-a / Snapdragon 8s Gen 4 (`cortex-a720`) NEON 128-bit hot-path primitives.
//!
//! Strictly 128-bit AdvSIMD (`core::arch::aarch64::*`) with **ZERO SVE/SVE2** instructions
//! and bit-exact scalar fallbacks for host testing and cross-platform parity verification.

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;

// ============================================================================
// 1. Vectorized 3-axis IMU calibration bias subtraction (`vsubq_f32`)
// ============================================================================

/// Scalar reference for 3-axis IMU calibration bias subtraction (`raw - bias`).
#[inline(always)]
pub fn sub_bias_3axis_scalar(raw: [f32; 3], bias: [f32; 3]) -> [f32; 3] {
    [raw[0] - bias[0], raw[1] - bias[1], raw[2] - bias[2]]
}

/// Subtracts 3-axis calibration bias (`gyro_cal` / `mag_cal` / `accel_cal`) using a single
/// 128-bit NEON `vsubq_f32` vector instruction on AArch64 (3-axis + zero pad lane).
#[inline(always)]
pub fn sub_bias_3axis(raw: [f32; 3], bias: [f32; 3]) -> [f32; 3] {
    #[cfg(target_arch = "aarch64")]
    {
        let r = [raw[0], raw[1], raw[2], 0.0f32];
        let b = [bias[0], bias[1], bias[2], 0.0f32];
        let mut out = [0.0f32; 4];
        // SAFETY: NEON (AdvSIMD) is mandatory on all AArch64 targets; arrays are 16 bytes.
        unsafe {
            let vr = vld1q_f32(r.as_ptr());
            let vb = vld1q_f32(b.as_ptr());
            let vd = vsubq_f32(vr, vb);
            vst1q_f32(out.as_mut_ptr(), vd);
        }
        [out[0], out[1], out[2]]
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        sub_bias_3axis_scalar(raw, bias)
    }
}

/// Batch bias subtraction over a slice of 3-axis IMU samples (e.g. jumbo report burst).
pub fn sub_bias_batch_3axis(raws: &[[f32; 3]], bias: [f32; 3], out: &mut [[f32; 3]]) {
    let n = raws.len().min(out.len());
    #[cfg(target_arch = "aarch64")]
    {
        let b = [bias[0], bias[1], bias[2], 0.0f32];
        // SAFETY: NEON is mandatory on AArch64; `b` is 4 floats.
        let vb = unsafe { vld1q_f32(b.as_ptr()) };
        for i in 0..n {
            let r = [raws[i][0], raws[i][1], raws[i][2], 0.0f32];
            let mut tmp = [0.0f32; 4];
            // SAFETY: `r` and `tmp` are valid 4-element arrays.
            unsafe {
                let vr = vld1q_f32(r.as_ptr());
                let vd = vsubq_f32(vr, vb);
                vst1q_f32(tmp.as_mut_ptr(), vd);
            }
            out[i] = [tmp[0], tmp[1], tmp[2]];
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..n {
            out[i] = sub_bias_3axis_scalar(raws[i], bias);
        }
    }
}

// ============================================================================
// 2. Vectorized 64-byte ON_CHANGE payload deduplication (`vceqq_u8` + `vminvq_u8`)
// ============================================================================

/// Scalar reference for 64-byte ON_CHANGE sensor event payload equality.
#[inline(always)]
pub fn payload_eq_64_scalar(a: &[u8; 64], b: &[u8; 64]) -> bool {
    let mut i = 0;
    while i < 64 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Branchless 64-byte payload equality across 4×16B NEON lanes (`vceqq_u8` + `vandq_u8` + `vminvq_u8`).
#[inline(always)]
pub fn payload_eq_64(a: &[u8; 64], b: &[u8; 64]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64; `a` and `b` are exactly 64 readable bytes.
        unsafe {
            let ap = a.as_ptr();
            let bp = b.as_ptr();
            let c0 = vceqq_u8(vld1q_u8(ap), vld1q_u8(bp));
            let c1 = vceqq_u8(vld1q_u8(ap.add(16)), vld1q_u8(bp.add(16)));
            let c2 = vceqq_u8(vld1q_u8(ap.add(32)), vld1q_u8(bp.add(32)));
            let c3 = vceqq_u8(vld1q_u8(ap.add(48)), vld1q_u8(bp.add(48)));
            let all = vandq_u8(vandq_u8(c0, c1), vandq_u8(c2, c3));
            vminvq_u8(all) == 0xFF
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        payload_eq_64_scalar(a, b)
    }
}

/// Convenience helper comparing two 16-float sensor payload arrays bit-for-bit (64 bytes).
#[inline(always)]
pub fn float16_payload_eq(a: &[f32; 16], b: &[f32; 16]) -> bool {
    let mut ba = [0u8; 64];
    let mut bb = [0u8; 64];
    let mut i = 0;
    while i < 16 {
        let off = i * 4;
        ba[off..off + 4].copy_from_slice(&a[i].to_bits().to_ne_bytes());
        bb[off..off + 4].copy_from_slice(&b[i].to_bits().to_ne_bytes());
        i += 1;
    }
    payload_eq_64(&ba, &bb)
}

// ============================================================================
// 3. Vectorized protobuf varint & string NUL-trimming / byte scanning (`vceqq_u8`)
// ============================================================================

/// Scalar reference for finding the first NUL byte in `bytes` (returns `bytes.len()` if none).
#[inline(always)]
pub fn find_first_nul_scalar(bytes: &[u8]) -> usize {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0 {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

/// Finds the index of the first `0x00` byte in `bytes` using 16-byte NEON `vceqq_u8` chunks.
#[inline]
pub fn find_first_nul(bytes: &[u8]) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        let mut i = 0usize;
        let len = bytes.len();
        // SAFETY: NEON is mandatory on AArch64; `i + 16 <= len` bounds every load.
        unsafe {
            let zero = vdupq_n_u8(0);
            while i + 16 <= len {
                let chunk = vld1q_u8(bytes.as_ptr().add(i));
                let eq = vceqq_u8(chunk, zero);
                if vmaxvq_u8(eq) != 0 {
                    // Locate exact lane within the matching 16-byte block.
                    let mut j = 0;
                    while j < 16 {
                        if bytes[i + j] == 0 {
                            return i + j;
                        }
                        j += 1;
                    }
                }
                i += 16;
            }
        }
        while i < len {
            if bytes[i] == 0 {
                return i;
            }
            i += 1;
        }
        len
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        find_first_nul_scalar(bytes)
    }
}

/// Scalar reference for trimming trailing `\0` bytes from ADSP protobuf strings.
#[inline(always)]
pub fn trim_trailing_nul_len_scalar(bytes: &[u8]) -> usize {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    end
}

/// Trims trailing `\0` bytes appended by Qualcomm ADSP nanopb strings.
/// Uses 16-byte NEON `vceqq_u8` + `vminvq_u8` to skip full trailing NUL blocks in 1 cycle.
#[inline]
pub fn trim_trailing_nul_len(bytes: &[u8]) -> usize {
    let mut end = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64; `end >= 16` bounds every load.
        unsafe {
            let zero = vdupq_n_u8(0);
            while end >= 16 {
                let chunk = vld1q_u8(bytes.as_ptr().add(end - 16));
                let eq = vceqq_u8(chunk, zero);
                if vminvq_u8(eq) == 0xFF {
                    end -= 16;
                } else {
                    break;
                }
            }
        }
    }
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    end
}

/// Scalar reference for locating the terminating byte (MSB == 0) of a protobuf varint.
/// Returns `Some(byte_len)` in `1..=10`, or `None` if truncated/malformed.
#[inline(always)]
pub fn scan_varint_len_scalar(bytes: &[u8]) -> Option<usize> {
    let max = bytes.len().min(10);
    let mut i = 0;
    while i < max {
        if (bytes[i] & 0x80) == 0 {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Locates the terminating byte (MSB == 0) of a protobuf varint in `bytes`.
/// Fast-paths 1-byte varints (the dominant case for field tags & small lengths), and uses
/// NEON `vceqq_u8(vandq_u8(chunk, 0x80), 0)` when scanning >= 16 remaining bytes.
#[inline(always)]
pub fn scan_varint_len(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    if (bytes[0] & 0x80) == 0 {
        return Some(1);
    }
    #[cfg(target_arch = "aarch64")]
    {
        if bytes.len() >= 16 {
            // SAFETY: NEON is mandatory on AArch64; `bytes.len() >= 16` bounds the load.
            let has_term = unsafe {
                let chunk = vld1q_u8(bytes.as_ptr());
                let msb = vandq_u8(chunk, vdupq_n_u8(0x80));
                let term = vceqq_u8(msb, vdupq_n_u8(0));
                vmaxvq_u8(term) != 0
            };
            if !has_term {
                return None;
            }
        }
    }
    scan_varint_len_scalar(bytes)
}

// ============================================================================
// 4. Vectorized float4 scaling, clamping, norm & 8-sample mag FIR (`vfmaq_f32`)
// ============================================================================

/// Scalar reference for fused scale + offset + clamp on 4 floats.
#[inline(always)]
pub fn scale_clamp_f32x4_scalar(
    v: [f32; 4],
    scale: [f32; 4],
    offset: [f32; 4],
    min_v: [f32; 4],
    max_v: [f32; 4],
) -> [f32; 4] {
    let mut out = [0.0f32; 4];
    let mut i = 0;
    while i < 4 {
        let fma = v[i].mul_add(scale[i], offset[i]);
        let lo = if fma < min_v[i] { min_v[i] } else { fma };
        out[i] = if lo > max_v[i] { max_v[i] } else { lo };
        i += 1;
    }
    out
}

/// Vectorized float4 sensor payload scaling & clamping (`vfmaq_f32`, `vmaxq_f32`, `vminq_f32`).
#[inline(always)]
pub fn scale_clamp_f32x4(
    v: [f32; 4],
    scale: [f32; 4],
    offset: [f32; 4],
    min_v: [f32; 4],
    max_v: [f32; 4],
) -> [f32; 4] {
    #[cfg(target_arch = "aarch64")]
    {
        let mut out = [0.0f32; 4];
        // SAFETY: NEON is mandatory on AArch64; all arrays have 4 floats.
        unsafe {
            let vv = vld1q_f32(v.as_ptr());
            let vs = vld1q_f32(scale.as_ptr());
            let vo = vld1q_f32(offset.as_ptr());
            let vmin = vld1q_f32(min_v.as_ptr());
            let vmax = vld1q_f32(max_v.as_ptr());
            let fma = vfmaq_f32(vo, vv, vs);
            let clamped = vminq_f32(vmaxq_f32(fma, vmin), vmax);
            vst1q_f32(out.as_mut_ptr(), clamped);
        }
        out
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        scale_clamp_f32x4_scalar(v, scale, offset, min_v, max_v)
    }
}

/// Scalar reference for 3D squared Euclidean norm (`x^2 + y^2 + z^2`).
#[inline(always)]
pub fn vec3_norm_sq_scalar(v: [f32; 3]) -> f32 {
    v[0] * v[0] + v[1] * v[1] + v[2] * v[2]
}

/// Vectorized 3D squared norm via NEON `vmulq_f32` + `vaddvq_f32`.
#[inline(always)]
pub fn vec3_norm_sq(v: [f32; 3]) -> f32 {
    #[cfg(target_arch = "aarch64")]
    {
        let padded = [v[0], v[1], v[2], 0.0f32];
        // SAFETY: NEON is mandatory on AArch64; `padded` is 4 floats.
        unsafe {
            let vv = vld1q_f32(padded.as_ptr());
            vaddvq_f32(vmulq_f32(vv, vv))
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        vec3_norm_sq_scalar(v)
    }
}

/// Scalar reference for 8-sample magnetometer moving average (`persist.vendor.sensors.enable.mag_filter`).
#[inline(always)]
pub fn mag_moving_avg_8_scalar(ring: &[[f32; 3]; 8]) -> [f32; 3] {
    let mut sum = [0.0f32; 3];
    let mut i = 0;
    while i < 8 {
        sum[0] += ring[i][0];
        sum[1] += ring[i][1];
        sum[2] += ring[i][2];
        i += 1;
    }
    [sum[0] * 0.125, sum[1] * 0.125, sum[2] * 0.125]
}

/// Vectorized 8-sample magnetometer moving average using NEON `vaddq_f32` + `vmulq_n_f32`.
#[inline(always)]
pub fn mag_moving_avg_8(ring: &[[f32; 3]; 8]) -> [f32; 3] {
    #[cfg(target_arch = "aarch64")]
    {
        let mut out = [0.0f32; 4];
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            let mut acc = vdupq_n_f32(0.0);
            let mut i = 0;
            while i < 8 {
                let s = [ring[i][0], ring[i][1], ring[i][2], 0.0f32];
                acc = vaddq_f32(acc, vld1q_f32(s.as_ptr()));
                i += 1;
            }
            let avg = vmulq_n_f32(acc, 0.125f32);
            vst1q_f32(out.as_mut_ptr(), avg);
        }
        [out[0], out[1], out[2]]
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        mag_moving_avg_8_scalar(ring)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sub_bias_parity() {
        let cases = [
            ([0.125, -3.5, 9.81], [0.025, 0.5, -0.19]),
            ([-100.25, 0.0, 42.75], [0.25, -0.125, 2.75]),
            ([0.0, 0.0, 0.0], [0.0, 0.0, 0.0]),
        ];
        for (r, b) in cases {
            let fast = sub_bias_3axis(r, b);
            let refv = sub_bias_3axis_scalar(r, b);
            assert_eq!(fast[0].to_bits(), refv[0].to_bits());
            assert_eq!(fast[1].to_bits(), refv[1].to_bits());
            assert_eq!(fast[2].to_bits(), refv[2].to_bits());
        }

        let raws = [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0], [-1.5, 2.5, -3.5]];
        let bias = [0.5, -0.5, 1.0];
        let mut out = [[0.0f32; 3]; 3];
        sub_bias_batch_3axis(&raws, bias, &mut out);
        for i in 0..3 {
            assert_eq!(out[i], sub_bias_3axis_scalar(raws[i], bias));
        }
    }

    #[test]
    fn test_payload_eq_64_every_byte_position() {
        let mut a = [0u8; 64];
        for (i, b) in a.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let mut b = a;
        assert!(payload_eq_64(&a, &b));
        assert_eq!(payload_eq_64(&a, &b), payload_eq_64_scalar(&a, &b));

        for idx in 0..64 {
            b[idx] ^= 0x01;
            assert!(!payload_eq_64(&a, &b), "missed diff at byte {idx}");
            assert_eq!(payload_eq_64(&a, &b), payload_eq_64_scalar(&a, &b));
            b[idx] ^= 0x01;
        }
    }

    #[test]
    fn test_nul_and_varint_scanning_parity() {
        let s1 = b"ambient_light_back_strm\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        assert_eq!(trim_trailing_nul_len(s1), 23);
        assert_eq!(trim_trailing_nul_len(s1), trim_trailing_nul_len_scalar(s1));
        assert_eq!(find_first_nul(s1), 23);
        assert_eq!(find_first_nul(s1), find_first_nul_scalar(s1));

        let s2 = b"no_nul_bytes_anywhere_in_this_long_string_buffer_64bytes";
        assert_eq!(trim_trailing_nul_len(s2), s2.len());
        assert_eq!(find_first_nul(s2), s2.len());

        let all_nul = [0u8; 35];
        assert_eq!(trim_trailing_nul_len(&all_nul), 0);
        assert_eq!(find_first_nul(&all_nul), 0);

        // Varint lengths 1..10 and malformed >10
        assert_eq!(scan_varint_len(&[0x0A, 0x10]), Some(1));
        assert_eq!(scan_varint_len(&[0x80, 0x01]), Some(2));
        let mut long_ok = [0x81u8; 20];
        long_ok[9] = 0x01;
        assert_eq!(scan_varint_len(&long_ok), Some(10));
        assert_eq!(scan_varint_len(&long_ok), scan_varint_len_scalar(&long_ok));
        let all_cont = [0xFFu8; 20];
        assert_eq!(scan_varint_len(&all_cont), None);
        assert_eq!(scan_varint_len(&[]), None);
    }

    #[test]
    fn test_scale_clamp_and_mag_avg_parity() {
        let v = [2.0, -5.0, 10.0, 0.5];
        let s = [1.5, 2.0, 0.5, 4.0];
        let o = [0.25, 1.0, -1.0, 0.0];
        let lo = [-5.0, -5.0, 0.0, 0.0];
        let hi = [5.0, 5.0, 3.5, 1.5];
        assert_eq!(
            scale_clamp_f32x4(v, s, o, lo, hi),
            scale_clamp_f32x4_scalar(v, s, o, lo, hi)
        );
        assert_eq!(scale_clamp_f32x4(v, s, o, lo, hi), [3.25, -5.0, 3.5, 1.5]);

        assert!((vec3_norm_sq([3.0, 4.0, 12.0]) - 169.0).abs() < 1e-6);

        let ring = [
            [1.0, 2.0, 3.0],
            [2.0, 3.0, 4.0],
            [3.0, 4.0, 5.0],
            [4.0, 5.0, 6.0],
            [5.0, 6.0, 7.0],
            [6.0, 7.0, 8.0],
            [7.0, 8.0, 9.0],
            [8.0, 9.0, 10.0],
        ];
        assert_eq!(mag_moving_avg_8(&ring), [4.5, 5.5, 6.5]);
        assert_eq!(mag_moving_avg_8(&ring), mag_moving_avg_8_scalar(&ring));
    }
}
