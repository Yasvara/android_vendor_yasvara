// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARMv9.2 NEON128 (zero SVE) software PCM DSP hot paths for Bluetooth SW audio streams.
//!
//! Provides zero-allocation format conversion, stereo interleave/deinterleave, smooth
//! linear gain ramps, and high-throughput bulk copies, with exact scalar equivalents
//! for host unit testing and tail handling.

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;

/// Convert signed 16-bit PCM samples to left-justified signed 32-bit PCM (`<< 16`).
#[inline]
pub fn pcm_s16_to_s32(src: &[i16], dst: &mut [i32]) {
    let n = src.len().min(dst.len());
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64; slice bounds are checked by `n`.
        unsafe { pcm_s16_to_s32_neon(&src[..n], &mut dst[..n]) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pcm_s16_to_s32_scalar(&src[..n], &mut dst[..n]);
    }
}

/// Scalar reference for `pcm_s16_to_s32`.
#[inline]
pub fn pcm_s16_to_s32_scalar(src: &[i16], dst: &mut [i32]) {
    for (s, d) in src.iter().zip(dst.iter_mut()) {
        *d = (*s as i32) << 16;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn pcm_s16_to_s32_neon(src: &[i16], dst: &mut [i32]) {
    let n = src.len().min(dst.len());
    let mut i = 0;
    let sp = src.as_ptr();
    let dp = dst.as_mut_ptr();
    while i + 8 <= n {
        let v = vld1q_s16(sp.add(i));
        let lo = vshlq_n_s32::<16>(vmovl_s16(vget_low_s16(v)));
        let hi = vshlq_n_s32::<16>(vmovl_s16(vget_high_s16(v)));
        vst1q_s32(dp.add(i), lo);
        vst1q_s32(dp.add(i + 4), hi);
        i += 8;
    }
    if i < n {
        pcm_s16_to_s32_scalar(&src[i..n], &mut dst[i..n]);
    }
}

/// Convert signed 32-bit PCM samples to signed 16-bit PCM with saturating rounding shift (`>> 16`).
#[inline]
pub fn pcm_s32_to_s16(src: &[i32], dst: &mut [i16]) {
    let n = src.len().min(dst.len());
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { pcm_s32_to_s16_neon(&src[..n], &mut dst[..n]) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pcm_s32_to_s16_scalar(&src[..n], &mut dst[..n]);
    }
}

/// Scalar reference for `pcm_s32_to_s16` matching NEON `vqrshrn_n_s32::<16>`.
#[inline]
pub fn pcm_s32_to_s16_scalar(src: &[i32], dst: &mut [i16]) {
    for (s, d) in src.iter().zip(dst.iter_mut()) {
        let rounded = (i64::from(*s) + 0x8000) >> 16;
        *d = rounded.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn pcm_s32_to_s16_neon(src: &[i32], dst: &mut [i16]) {
    let n = src.len().min(dst.len());
    let mut i = 0;
    let sp = src.as_ptr();
    let dp = dst.as_mut_ptr();
    while i + 8 <= n {
        let lo = vqrshrn_n_s32::<16>(vld1q_s32(sp.add(i)));
        let hi = vqrshrn_n_s32::<16>(vld1q_s32(sp.add(i + 4)));
        vst1q_s16(dp.add(i), vcombine_s16(lo, hi));
        i += 8;
    }
    if i < n {
        pcm_s32_to_s16_scalar(&src[i..n], &mut dst[i..n]);
    }
}

/// Convert packed 24-bit little-endian signed PCM (`3 * N` bytes) to signed 16-bit PCM.
#[inline]
pub fn pcm_s24_packed_to_s16(src: &[u8], dst: &mut [i16]) {
    let n = (src.len() / 3).min(dst.len());
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { pcm_s24_packed_to_s16_neon(&src[..n * 3], &mut dst[..n]) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pcm_s24_packed_to_s16_scalar(&src[..n * 3], &mut dst[..n]);
    }
}

/// Scalar reference for `pcm_s24_packed_to_s16` (top 16 bits of each 24-bit LE sample).
#[inline]
pub fn pcm_s24_packed_to_s16_scalar(src: &[u8], dst: &mut [i16]) {
    let n = (src.len() / 3).min(dst.len());
    for i in 0..n {
        let base = i * 3;
        dst[i] = i16::from_le_bytes([src[base + 1], src[base + 2]]);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn pcm_s24_packed_to_s16_neon(src: &[u8], dst: &mut [i16]) {
    let n = (src.len() / 3).min(dst.len());
    let mut i = 0;
    let sp = src.as_ptr();
    let dp = dst.as_mut_ptr();
    while i + 16 <= n {
        // vld3q_u8 deinterleaves 16 packed 24-bit samples: .0 = LSB, .1 = mid, .2 = MSB
        let rgb = vld3q_u8(sp.add(i * 3));
        let lo = vreinterpretq_s16_u8(vzip1q_u8(rgb.1, rgb.2));
        let hi = vreinterpretq_s16_u8(vzip2q_u8(rgb.1, rgb.2));
        vst1q_s16(dp.add(i), lo);
        vst1q_s16(dp.add(i + 8), hi);
        i += 16;
    }
    if i < n {
        pcm_s24_packed_to_s16_scalar(&src[i * 3..n * 3], &mut dst[i..n]);
    }
}

/// Convert signed 16-bit PCM to normalized `f32` (`[-1.0, 1.0)`).
#[inline]
pub fn pcm_s16_to_f32(src: &[i16], dst: &mut [f32]) {
    let n = src.len().min(dst.len());
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { pcm_s16_to_f32_neon(&src[..n], &mut dst[..n]) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pcm_s16_to_f32_scalar(&src[..n], &mut dst[..n]);
    }
}

/// Scalar reference for `pcm_s16_to_f32`.
#[inline]
pub fn pcm_s16_to_f32_scalar(src: &[i16], dst: &mut [f32]) {
    const SCALE: f32 = 1.0 / 32768.0;
    for (s, d) in src.iter().zip(dst.iter_mut()) {
        *d = (*s as f32) * SCALE;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn pcm_s16_to_f32_neon(src: &[i16], dst: &mut [f32]) {
    let n = src.len().min(dst.len());
    let scale = vdupq_n_f32(1.0 / 32768.0);
    let mut i = 0;
    let sp = src.as_ptr();
    let dp = dst.as_mut_ptr();
    while i + 8 <= n {
        let v = vld1q_s16(sp.add(i));
        let lo = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(v))), scale);
        let hi = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(v))), scale);
        vst1q_f32(dp.add(i), lo);
        vst1q_f32(dp.add(i + 4), hi);
        i += 8;
    }
    if i < n {
        pcm_s16_to_f32_scalar(&src[i..n], &mut dst[i..n]);
    }
}

/// Convert normalized `f32` PCM (`[-1.0, 1.0]`) to saturating signed 16-bit PCM.
#[inline]
pub fn pcm_f32_to_s16(src: &[f32], dst: &mut [i16]) {
    let n = src.len().min(dst.len());
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { pcm_f32_to_s16_neon(&src[..n], &mut dst[..n]) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pcm_f32_to_s16_scalar(&src[..n], &mut dst[..n]);
    }
}

/// Scalar reference for `pcm_f32_to_s16`.
#[inline]
pub fn pcm_f32_to_s16_scalar(src: &[f32], dst: &mut [i16]) {
    for (s, d) in src.iter().zip(dst.iter_mut()) {
        let scaled = (*s * 32768.0).clamp(-32768.0, 32767.0);
        *d = scaled.round_ties_even() as i16;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn pcm_f32_to_s16_neon(src: &[f32], dst: &mut [i16]) {
    let n = src.len().min(dst.len());
    let scale = vdupq_n_f32(32768.0);
    let vmin = vdupq_n_f32(-32768.0);
    let vmax = vdupq_n_f32(32767.0);
    let mut i = 0;
    let sp = src.as_ptr();
    let dp = dst.as_mut_ptr();
    while i + 8 <= n {
        let f0 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(sp.add(i)), scale), vmin), vmax);
        let f1 = vminq_f32(vmaxq_f32(vmulq_f32(vld1q_f32(sp.add(i + 4)), scale), vmin), vmax);
        let lo = vqmovn_s32(vcvtnq_s32_f32(f0));
        let hi = vqmovn_s32(vcvtnq_s32_f32(f1));
        vst1q_s16(dp.add(i), vcombine_s16(lo, hi));
        i += 8;
    }
    if i < n {
        pcm_f32_to_s16_scalar(&src[i..n], &mut dst[i..n]);
    }
}

/// Deinterleave stereo `i16` frames (`[L0, R0, L1, R1, ...]`) into separate `left`/`right` buffers.
#[inline]
pub fn stereo_deinterleave_s16(interleaved: &[i16], left: &mut [i16], right: &mut [i16]) {
    let frames = (interleaved.len() / 2).min(left.len()).min(right.len());
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { stereo_deinterleave_s16_neon(&interleaved[..frames * 2], &mut left[..frames], &mut right[..frames]) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        stereo_deinterleave_s16_scalar(&interleaved[..frames * 2], &mut left[..frames], &mut right[..frames]);
    }
}

/// Scalar reference for `stereo_deinterleave_s16`.
#[inline]
pub fn stereo_deinterleave_s16_scalar(interleaved: &[i16], left: &mut [i16], right: &mut [i16]) {
    let frames = (interleaved.len() / 2).min(left.len()).min(right.len());
    for i in 0..frames {
        left[i] = interleaved[i * 2];
        right[i] = interleaved[i * 2 + 1];
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn stereo_deinterleave_s16_neon(interleaved: &[i16], left: &mut [i16], right: &mut [i16]) {
    let frames = (interleaved.len() / 2).min(left.len()).min(right.len());
    let mut i = 0;
    let sp = interleaved.as_ptr();
    let lp = left.as_mut_ptr();
    let rp = right.as_mut_ptr();
    while i + 8 <= frames {
        let lr = vld2q_s16(sp.add(i * 2));
        vst1q_s16(lp.add(i), lr.0);
        vst1q_s16(rp.add(i), lr.1);
        i += 8;
    }
    if i < frames {
        stereo_deinterleave_s16_scalar(&interleaved[i * 2..frames * 2], &mut left[i..frames], &mut right[i..frames]);
    }
}

/// Interleave separate `left`/`right` `i16` buffers into stereo `[L0, R0, L1, R1, ...]`.
#[inline]
pub fn stereo_interleave_s16(left: &[i16], right: &[i16], interleaved: &mut [i16]) {
    let frames = left.len().min(right.len()).min(interleaved.len() / 2);
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { stereo_interleave_s16_neon(&left[..frames], &right[..frames], &mut interleaved[..frames * 2]) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        stereo_interleave_s16_scalar(&left[..frames], &right[..frames], &mut interleaved[..frames * 2]);
    }
}

/// Scalar reference for `stereo_interleave_s16`.
#[inline]
pub fn stereo_interleave_s16_scalar(left: &[i16], right: &[i16], interleaved: &mut [i16]) {
    let frames = left.len().min(right.len()).min(interleaved.len() / 2);
    for i in 0..frames {
        interleaved[i * 2] = left[i];
        interleaved[i * 2 + 1] = right[i];
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn stereo_interleave_s16_neon(left: &[i16], right: &[i16], interleaved: &mut [i16]) {
    let frames = left.len().min(right.len()).min(interleaved.len() / 2);
    let mut i = 0;
    let lp = left.as_ptr();
    let rp = right.as_ptr();
    let dp = interleaved.as_mut_ptr();
    while i + 8 <= frames {
        let pair = int16x8x2_t(vld1q_s16(lp.add(i)), vld1q_s16(rp.add(i)));
        vst2q_s16(dp.add(i * 2), pair);
        i += 8;
    }
    if i < frames {
        stereo_interleave_s16_scalar(&left[i..frames], &right[i..frames], &mut interleaved[i * 2..frames * 2]);
    }
}

/// Apply a smooth in-place linear gain ramp to signed 16-bit PCM samples (`start_gain` -> `end_gain`).
#[inline]
pub fn apply_gain_ramp_s16(samples: &mut [i16], start_gain: f32, end_gain: f32) {
    if samples.is_empty() {
        return;
    }
    if (start_gain - 1.0).abs() < 1e-6 && (end_gain - 1.0).abs() < 1e-6 {
        return;
    }
    if start_gain == 0.0 && end_gain == 0.0 {
        samples.fill(0);
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { apply_gain_ramp_s16_neon(samples, start_gain, end_gain) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        apply_gain_ramp_s16_scalar(samples, start_gain, end_gain);
    }
}

/// Scalar reference for `apply_gain_ramp_s16`.
#[inline]
pub fn apply_gain_ramp_s16_scalar(samples: &mut [i16], start_gain: f32, end_gain: f32) {
    let n = samples.len();
    if n == 0 {
        return;
    }
    let step = if n > 1 { (end_gain - start_gain) / ((n - 1) as f32) } else { 0.0 };
    for (idx, sample) in samples.iter_mut().enumerate() {
        let g = start_gain + step * (idx as f32);
        let v = (f32::from(*sample) * g).clamp(-32768.0, 32767.0);
        *sample = v.round_ties_even() as i16;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn apply_gain_ramp_s16_neon(samples: &mut [i16], start_gain: f32, end_gain: f32) {
    let n = samples.len();
    let step = if n > 1 { (end_gain - start_gain) / ((n - 1) as f32) } else { 0.0 };
    let vstep4 = vdupq_n_f32(step * 4.0);
    let vmin = vdupq_n_f32(-32768.0);
    let vmax = vdupq_n_f32(32767.0);
    let lane_offsets: [f32; 4] = [0.0, step, step * 2.0, step * 3.0];
    let mut g_lo = vaddq_f32(vdupq_n_f32(start_gain), vld1q_f32(lane_offsets.as_ptr()));
    let mut g_hi = vaddq_f32(g_lo, vstep4);
    let vstep8 = vdupq_n_f32(step * 8.0);

    let mut i = 0;
    let ptr = samples.as_mut_ptr();
    while i + 8 <= n {
        let v = vld1q_s16(ptr.add(i));
        let f0 = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(v))), g_lo);
        let f1 = vmulq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(v))), g_hi);
        let c0 = vqmovn_s32(vcvtnq_s32_f32(vminq_f32(vmaxq_f32(f0, vmin), vmax)));
        let c1 = vqmovn_s32(vcvtnq_s32_f32(vminq_f32(vmaxq_f32(f1, vmin), vmax)));
        vst1q_s16(ptr.add(i), vcombine_s16(c0, c1));
        g_lo = vaddq_f32(g_lo, vstep8);
        g_hi = vaddq_f32(g_hi, vstep8);
        i += 8;
    }
    while i < n {
        let g = start_gain + step * (i as f32);
        let v = (f32::from(samples[i]) * g).clamp(-32768.0, 32767.0);
        samples[i] = v.round_ties_even() as i16;
        i += 1;
    }
}

/// Apply a smooth in-place linear gain ramp to `f32` PCM samples.
#[inline]
pub fn apply_gain_ramp_f32(samples: &mut [f32], start_gain: f32, end_gain: f32) {
    if samples.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { apply_gain_ramp_f32_neon(samples, start_gain, end_gain) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        apply_gain_ramp_f32_scalar(samples, start_gain, end_gain);
    }
}

/// Scalar reference for `apply_gain_ramp_f32`.
#[inline]
pub fn apply_gain_ramp_f32_scalar(samples: &mut [f32], start_gain: f32, end_gain: f32) {
    let n = samples.len();
    if n == 0 {
        return;
    }
    let step = if n > 1 { (end_gain - start_gain) / ((n - 1) as f32) } else { 0.0 };
    for (idx, s) in samples.iter_mut().enumerate() {
        *s *= start_gain + step * (idx as f32);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn apply_gain_ramp_f32_neon(samples: &mut [f32], start_gain: f32, end_gain: f32) {
    let n = samples.len();
    let step = if n > 1 { (end_gain - start_gain) / ((n - 1) as f32) } else { 0.0 };
    let offsets: [f32; 4] = [0.0, step, step * 2.0, step * 3.0];
    let mut g = vaddq_f32(vdupq_n_f32(start_gain), vld1q_f32(offsets.as_ptr()));
    let vstep4 = vdupq_n_f32(step * 4.0);
    let mut i = 0;
    let ptr = samples.as_mut_ptr();
    while i + 4 <= n {
        let v = vmulq_f32(vld1q_f32(ptr.add(i)), g);
        vst1q_f32(ptr.add(i), v);
        g = vaddq_f32(g, vstep4);
        i += 4;
    }
    while i < n {
        samples[i] *= start_gain + step * (i as f32);
        i += 1;
    }
}

/// High-throughput NEON128 bulk byte copy (64 B/iter) for SW FMQ ring transfers.
#[inline]
pub fn copy_pcm_bytes(src: &[u8], dst: &mut [u8]) {
    let n = src.len().min(dst.len());
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { copy_pcm_bytes_neon(&src[..n], &mut dst[..n]) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        dst[..n].copy_from_slice(&src[..n]);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn copy_pcm_bytes_neon(src: &[u8], dst: &mut [u8]) {
    let n = src.len().min(dst.len());
    let mut i = 0;
    let sp = src.as_ptr();
    let dp = dst.as_mut_ptr();
    while i + 64 <= n {
        let v0 = vld1q_u8(sp.add(i));
        let v1 = vld1q_u8(sp.add(i + 16));
        let v2 = vld1q_u8(sp.add(i + 32));
        let v3 = vld1q_u8(sp.add(i + 48));
        vst1q_u8(dp.add(i), v0);
        vst1q_u8(dp.add(i + 16), v1);
        vst1q_u8(dp.add(i + 32), v2);
        vst1q_u8(dp.add(i + 48), v3);
        i += 64;
    }
    if i < n {
        dst[i..n].copy_from_slice(&src[i..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_s16_s32_roundtrip() {
        let input: Vec<i16> = vec![i16::MIN, -12345, -1, 0, 1, 12345, i16::MAX, -42, 777];
        let mut s32 = vec![0i32; input.len()];
        let mut back = vec![0i16; input.len()];
        pcm_s16_to_s32(&input, &mut s32);
        pcm_s32_to_s16(&s32, &mut back);
        assert_eq!(back, input);
    }

    #[test]
    fn test_s16_f32_roundtrip() {
        let input: Vec<i16> = (-32..=32).map(|x| (x * 511) as i16).collect();
        let mut f32_buf = vec![0.0f32; input.len()];
        let mut back = vec![0i16; input.len()];
        pcm_s16_to_f32(&input, &mut f32_buf);
        pcm_f32_to_s16(&f32_buf, &mut back);
        assert_eq!(back, input);
    }

    #[test]
    fn test_s24_packed_to_s16() {
        let mut packed = Vec::new();
        let expected: Vec<i16> = (0..19).map(|i| (i * 1500 - 14000) as i16).collect();
        for &s in &expected {
            let b = s.to_le_bytes();
            packed.push(0x5A); // LSB discarded
            packed.push(b[0]);
            packed.push(b[1]);
        }
        let mut out = vec![0i16; expected.len()];
        pcm_s24_packed_to_s16(&packed, &mut out);
        assert_eq!(out, expected);
    }

    #[test]
    fn test_stereo_deinterleave_and_interleave() {
        let interleaved: Vec<i16> = (0..38).map(|i| i as i16 - 19).collect();
        let mut left = vec![0i16; 19];
        let mut right = vec![0i16; 19];
        let mut rebuilt = vec![0i16; 38];
        stereo_deinterleave_s16(&interleaved, &mut left, &mut right);
        for i in 0..19 {
            assert_eq!(left[i], interleaved[i * 2]);
            assert_eq!(right[i], interleaved[i * 2 + 1]);
        }
        stereo_interleave_s16(&left, &right, &mut rebuilt);
        assert_eq!(rebuilt, interleaved);
    }

    #[test]
    fn test_gain_ramp_s16_and_f32() {
        let mut s16_buf = vec![10_000i16; 17];
        apply_gain_ramp_s16(&mut s16_buf, 0.0, 1.0);
        assert_eq!(s16_buf[0], 0);
        assert_eq!(s16_buf[8], 5000);
        assert_eq!(s16_buf[16], 10_000);

        let mut f32_buf = vec![1.0f32; 9];
        apply_gain_ramp_f32(&mut f32_buf, 1.0, 0.0);
        assert!((f32_buf[0] - 1.0).abs() < 1e-5);
        assert!((f32_buf[4] - 0.5).abs() < 1e-5);
        assert!(f32_buf[8].abs() < 1e-5);
    }

    #[test]
    fn test_copy_pcm_bytes() {
        let src: Vec<u8> = (0..199).map(|i| (i * 7) as u8).collect();
        let mut dst = vec![0u8; src.len()];
        copy_pcm_bytes(&src, &mut dst);
        assert_eq!(dst, src);
    }
}
