//! AArch64 NEON (`-sve,-sve2`) media DSP & byte-swap fast-paths with portable scalar fallbacks.
//!
//! All NEON routines strictly use baseline AArch64 AdvSIMD (`neon`) intrinsics without
//! SVE/SVE2, matching Qualcomm SM8735 (Snapdragon 8s Gen 4) compilation targets.
//! Portable scalar implementations are always compiled and tested on all hosts.

/// Q12 fixed-point unity gain (`1.0x = 4096`).
///
/// Using Q12 allows both attenuation (`0..4095`) and boost (`4097..32767`, up to ~8x)
/// with exact saturating 16-bit PCM output.
pub const GAIN_Q12_UNITY: i16 = 4096;

/// Applies a Q12 fixed-point gain (`4096 == 1.0x`) to 16-bit signed PCM samples in-place,
/// with rounding and saturation to `[i16::MIN, i16::MAX]`.
#[inline]
pub fn pcm16_apply_gain(samples: &mut [i16], gain_q12: i16) {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: Baseline AArch64 always supports NEON (AdvSIMD).
        unsafe { pcm16_apply_gain_neon(samples, gain_q12) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pcm16_apply_gain_scalar(samples, gain_q12);
    }
}

/// Portable scalar implementation of [`pcm16_apply_gain`].
#[inline]
pub fn pcm16_apply_gain_scalar(samples: &mut [i16], gain_q12: i16) {
    let g = i32::from(gain_q12);
    for s in samples.iter_mut() {
        let prod = i32::from(*s) * g;
        // Round-to-nearest-even / half-up shift by 12 matching NEON vqrshrn_n_s32
        let shifted = (prod + (1 << 11)) >> 12;
        *s = shifted.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn pcm16_apply_gain_neon(samples: &mut [i16], gain_q12: i16) {
    use core::arch::aarch64::*;

    let len = samples.len();
    let mut i = 0usize;
    let ptr = samples.as_mut_ptr();
    let vgain = vdup_n_s16(gain_q12);

    while i + 8 <= len {
        // SAFETY: `i + 8 <= len` guarantees 8 valid `i16` elements.
        unsafe {
            let v = vld1q_s16(ptr.add(i));
            let lo = vmull_s16(vget_low_s16(v), vgain);
            let hi = vmull_s16(vget_high_s16(v), vgain);
            let lo_out = vqrshrn_n_s32::<12>(lo);
            let hi_out = vqrshrn_n_s32::<12>(hi);
            let res = vcombine_s16(lo_out, hi_out);
            vst1q_s16(ptr.add(i), res);
        }
        i += 8;
    }

    if i < len {
        pcm16_apply_gain_scalar(&mut samples[i..], gain_q12);
    }
}

/// Saturating element-wise mix: `dst[i] = dst[i].saturating_add(src[i])`.
///
/// Processes `min(dst.len(), src.len())` samples.
#[inline]
pub fn pcm16_mix_add(dst: &mut [i16], src: &[i16]) {
    let len = dst.len().min(src.len());
    let dst = &mut dst[..len];
    let src = &src[..len];

    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: Baseline AArch64 always supports NEON (AdvSIMD).
        unsafe { pcm16_mix_add_neon(dst, src) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pcm16_mix_add_scalar(dst, src);
    }
}

/// Portable scalar implementation of [`pcm16_mix_add`].
#[inline]
pub fn pcm16_mix_add_scalar(dst: &mut [i16], src: &[i16]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = d.saturating_add(s);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn pcm16_mix_add_neon(dst: &mut [i16], src: &[i16]) {
    use core::arch::aarch64::*;

    let len = dst.len();
    let mut i = 0usize;
    let dptr = dst.as_mut_ptr();
    let sptr = src.as_ptr();

    while i + 8 <= len {
        // SAFETY: `i + 8 <= len` guarantees 8 valid `i16` elements in both slices.
        unsafe {
            let vd = vld1q_s16(dptr.add(i));
            let vs = vld1q_s16(sptr.add(i));
            let vsum = vqaddq_s16(vd, vs);
            vst1q_s16(dptr.add(i), vsum);
        }
        i += 8;
    }

    if i < len {
        pcm16_mix_add_scalar(&mut dst[i..], &src[i..]);
    }
}

/// Byte-swaps a slice of 32-bit words in-place (network <-> host order for RTP/RTCP words).
#[inline]
pub fn bswap_u32_slice(words: &mut [u32]) {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: Baseline AArch64 always supports NEON (AdvSIMD).
        unsafe { bswap_u32_slice_neon(words) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        bswap_u32_slice_scalar(words);
    }
}

/// Portable scalar implementation of [`bswap_u32_slice`].
#[inline]
pub fn bswap_u32_slice_scalar(words: &mut [u32]) {
    for w in words.iter_mut() {
        *w = w.swap_bytes();
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn bswap_u32_slice_neon(words: &mut [u32]) {
    use core::arch::aarch64::*;

    let len = words.len();
    let mut i = 0usize;
    let ptr = words.as_mut_ptr() as *mut u8;

    while i + 4 <= len {
        // SAFETY: `i + 4 <= len` means 16 bytes are valid for read/write.
        unsafe {
            let p = ptr.add(i * 4);
            let v = vld1q_u8(p);
            let swapped = vrev32q_u8(v);
            vst1q_u8(p, swapped);
        }
        i += 4;
    }

    if i < len {
        bswap_u32_slice_scalar(&mut words[i..]);
    }
}

/// Decodes the three 32-bit big-endian words of a fixed 12-byte RTP header into host order.
///
/// Returns `[word0 (V|P|X|CC|M|PT|seq), timestamp, ssrc]`.
#[inline]
pub fn rtp_header_bytes_to_host_words(header: &[u8; 12]) -> [u32; 3] {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        // SAFETY: Baseline AArch64 always supports NEON (AdvSIMD).
        unsafe { rtp_header_bytes_to_host_words_neon(header) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        rtp_header_bytes_to_host_words_scalar(header)
    }
}

/// Portable scalar implementation of [`rtp_header_bytes_to_host_words`].
#[inline]
pub fn rtp_header_bytes_to_host_words_scalar(header: &[u8; 12]) -> [u32; 3] {
    [
        u32::from_be_bytes([header[0], header[1], header[2], header[3]]),
        u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
        u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
    ]
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn rtp_header_bytes_to_host_words_neon(header: &[u8; 12]) -> [u32; 3] {
    use core::arch::aarch64::*;

    let mut padded = [0u8; 16];
    padded[..12].copy_from_slice(header);
    // SAFETY: `padded` is 16 bytes on the stack.
    let words = unsafe {
        let v = vld1q_u8(padded.as_ptr());
        let rev = vrev32q_u8(v);
        let u32v = vreinterpretq_u32_u8(rev);
        let mut out = [0u32; 4];
        vst1q_u32(out.as_mut_ptr(), u32v);
        out
    };
    [words[0], words[1], words[2]]
}

/// Encodes three host-order 32-bit RTP header words into a 12-byte big-endian buffer.
#[inline]
pub fn host_words_to_rtp_header_bytes(words: [u32; 3]) -> [u8; 12] {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        // SAFETY: Baseline AArch64 always supports NEON (AdvSIMD).
        unsafe { host_words_to_rtp_header_bytes_neon(words) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        host_words_to_rtp_header_bytes_scalar(words)
    }
}

/// Portable scalar implementation of [`host_words_to_rtp_header_bytes`].
#[inline]
pub fn host_words_to_rtp_header_bytes_scalar(words: [u32; 3]) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&words[0].to_be_bytes());
    out[4..8].copy_from_slice(&words[1].to_be_bytes());
    out[8..12].copy_from_slice(&words[2].to_be_bytes());
    out
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn host_words_to_rtp_header_bytes_neon(words: [u32; 3]) -> [u8; 12] {
    use core::arch::aarch64::*;

    let padded = [words[0], words[1], words[2], 0u32];
    let mut tmp = [0u8; 16];
    // SAFETY: `padded` and `tmp` are both 16-byte stack buffers.
    unsafe {
        let v = vld1q_u32(padded.as_ptr());
        let rev = vrev32q_u8(vreinterpretq_u8_u32(v));
        vst1q_u8(tmp.as_mut_ptr(), rev);
    }
    let mut out = [0u8; 12];
    out.copy_from_slice(&tmp[..12]);
    out
}

/// Computes the exact sum of squared 16-bit PCM samples (`sum(s[i]^2)`).
#[inline]
pub fn pcm16_energy_sum_sq(samples: &[i16]) -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: Baseline AArch64 always supports NEON (AdvSIMD).
        unsafe { pcm16_energy_sum_sq_neon(samples) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pcm16_energy_sum_sq_scalar(samples)
    }
}

/// Portable scalar implementation of [`pcm16_energy_sum_sq`].
#[inline]
pub fn pcm16_energy_sum_sq_scalar(samples: &[i16]) -> u64 {
    let mut acc = 0u64;
    for &s in samples {
        let v = i64::from(s);
        acc += (v * v) as u64;
    }
    acc
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn pcm16_energy_sum_sq_neon(samples: &[i16]) -> u64 {
    use core::arch::aarch64::*;

    let len = samples.len();
    let ptr = samples.as_ptr();
    let mut i = 0usize;
    let mut total_u64 = vdupq_n_u64(0);

    // Flush int32x4 accumulators every 2 iterations (16 samples -> at most 2 * 2^30 < u32::MAX,
    // wait: (-32768)^2 = 2^30, so 1 accumulation fits safely in u32 as 2^30, 3 accumulations = 3*2^30 < 2^32.
    // Using u64 pairwise add after each 8-sample step is both overflow-proof and super fast.)
    while i + 8 <= len {
        // SAFETY: `i + 8 <= len` guarantees 8 valid `i16` elements.
        unsafe {
            let v = vld1q_s16(ptr.add(i));
            let lo = vget_low_s16(v);
            let hi = vget_high_s16(v);
            let sq_lo = vreinterpretq_u32_s32(vmull_s16(lo, lo));
            let sq_hi = vreinterpretq_u32_s32(vmull_s16(hi, hi));
            total_u64 = vpadalq_u32(total_u64, sq_lo);
            total_u64 = vpadalq_u32(total_u64, sq_hi);
        }
        i += 8;
    }

    let mut acc = vgetq_lane_u64::<0>(total_u64) + vgetq_lane_u64::<1>(total_u64);
    if i < len {
        acc += pcm16_energy_sum_sq_scalar(&samples[i..]);
    }
    acc
}

/// Computes the Root-Mean-Square (RMS) amplitude of a 16-bit PCM buffer.
///
/// Returns `0.0` for an empty buffer.
#[inline]
pub fn pcm16_rms(samples: &[i16]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum_sq = pcm16_energy_sum_sq(samples);
    ((sum_sq as f64) / (samples.len() as f64)).sqrt() as f32
}

/// Computes the RMS level in dBFS (`20 * log10(rms / 32768.0)`), clamped at `-96.0` dBFS.
#[inline]
pub fn pcm16_rms_dbfs(samples: &[i16]) -> f32 {
    let rms = pcm16_rms(samples);
    if rms <= 1e-6 {
        return -96.0;
    }
    (20.0 * (rms / 32768.0).log10()).max(-96.0)
}

/// Generates deterministic comfort noise (CNG) at the target RMS amplitude using
/// a fast xorshift64* PRNG with triangular PDF dithering, then applies NEON-accelerated
/// gain scaling when needed.
pub fn pcm16_generate_comfort_noise(out: &mut [i16], target_rms: f32, prng_state: &mut u64) {
    if out.is_empty() {
        return;
    }
    if *prng_state == 0 {
        *prng_state = 0x9E37_79B9_7F4A_7C15;
    }
    let clamped_rms = target_rms.clamp(0.0, 16384.0);
    if clamped_rms <= 0.0 {
        out.fill(0);
        return;
    }

    // Uniform U(-1, 1) has std = 1/sqrt(3). Sum of two independent uniforms (triangular PDF)
    // in (-2, 2) has std = sqrt(2/3) ~= 0.81649658.
    let scale = clamped_rms / 0.816_496_6_f32;
    let mut state = *prng_state;
    for s in out.iter_mut() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let r = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        // Extract two 16-bit signed uniform values in [-1.0, 1.0)
        let u1 = ((r as i16) as f32) / 32768.0;
        let u2 = (((r >> 16) as i16) as f32) / 32768.0;
        let sample = (u1 + u2) * scale;
        *s = sample.round().clamp(i16::MIN as f32, i16::MAX as f32) as i16;
    }
    *prng_state = state;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pcm16_gain_unity_attenuate_boost_saturate() {
        let mut buf = [0i16, 1000, -1000, 16384, -16384, 32767, -32768, 500, -500, 123];
        let orig = buf;

        // Unity gain (4096 = 1.0x)
        pcm16_apply_gain(&mut buf, GAIN_Q12_UNITY);
        assert_eq!(buf, orig);

        // Half gain (2048 = 0.5x)
        pcm16_apply_gain(&mut buf, 2048);
        assert_eq!(buf[1], 500);
        assert_eq!(buf[2], -500);
        assert_eq!(buf[3], 8192);
        assert_eq!(buf[4], -8192);

        // 4x boost with saturation
        let mut loud = [10000i16, -10000, 20000, -20000, 100, -100, 0, 1, 32000];
        pcm16_apply_gain(&mut loud, 4 * GAIN_Q12_UNITY);
        assert_eq!(loud[0], i16::MAX);
        assert_eq!(loud[1], i16::MIN);
        assert_eq!(loud[2], i16::MAX);
        assert_eq!(loud[3], i16::MIN);
        assert_eq!(loud[4], 400);
        assert_eq!(loud[5], -400);
        assert_eq!(loud[8], i16::MAX);
    }

    #[test]
    fn test_pcm16_mix_add_saturation() {
        let mut dst = [30000i16, -30000, 1000, -1000, 0, 12345, -12345, 32767, -32768, 42];
        let src = [10000i16, -10000, 500, 500, -42, 100, -100, 1, -1, 58];
        pcm16_mix_add(&mut dst, &src);
        assert_eq!(
            dst,
            [i16::MAX, i16::MIN, 1500, -500, -42, 12445, -12445, i16::MAX, i16::MIN, 100]
        );
    }

    #[test]
    fn test_bswap_u32_and_rtp_header_words() {
        let mut words = [0x1234_5678u32, 0xAABB_CCDD, 0x0102_0304, 0xDEAF_BEEF, 0xCAFE_BABE];
        bswap_u32_slice(&mut words);
        assert_eq!(
            words,
            [0x7856_3412, 0xDDCC_BBAA, 0x0403_0201, 0xEFBE_AFDE, 0xBEBA_FECA]
        );

        let hdr_words = [0x8060_1234u32, 0x0000_0140, 0xDEAD_BEEF];
        let bytes = host_words_to_rtp_header_bytes(hdr_words);
        assert_eq!(
            bytes,
            [0x80, 0x60, 0x12, 0x34, 0x00, 0x00, 0x01, 0x40, 0xDE, 0xAD, 0xBE, 0xEF]
        );
        let decoded = rtp_header_bytes_to_host_words(&bytes);
        assert_eq!(decoded, hdr_words);
    }

    #[test]
    fn test_pcm16_rms_and_comfort_noise() {
        // Constant amplitude 1000 -> RMS == 1000.0
        let dc = [1000i16; 320];
        assert!((pcm16_rms(&dc) - 1000.0).abs() < 1e-3);

        // Edge case: i16::MIN squared should not overflow u64
        let min_buf = [i16::MIN; 64];
        assert_eq!(pcm16_energy_sum_sq(&min_buf), 64u64 * (32768u64 * 32768u64));
        assert!((pcm16_rms(&min_buf) - 32768.0).abs() < 1e-2);
        assert!((pcm16_rms_dbfs(&min_buf) - 0.0).abs() < 1e-2);

        // Comfort noise generation should approximate target RMS
        let mut cng = [0i16; 3200];
        let mut seed = 0x1234_5678_9ABC_DEF0;
        pcm16_generate_comfort_noise(&mut cng, 250.0, &mut seed);
        let measured = pcm16_rms(&cng);
        assert!(
            (measured - 250.0).abs() < 30.0,
            "expected CNG RMS near 250.0, got {measured}"
        );
    }
}
