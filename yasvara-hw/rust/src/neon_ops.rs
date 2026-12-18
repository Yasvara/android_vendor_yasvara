// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! AArch64 NEON block XOR, Adler-32 checksum, and RFC 4648 Base64 codec
//! with parity-tested scalar fallbacks.

/// Standard RFC 4648 Base64 encoding alphabet.
const BASE64_ENC_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 decoding table: maps ASCII byte -> 6-bit value (`0..=63`), or `0xFF` for invalid.
const BASE64_DEC_TABLE: [u8; 256] = {
    let mut table = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 64 {
        table[BASE64_ENC_TABLE[i] as usize] = i as u8;
        i += 1;
    }
    table
};

/// Largest prime smaller than 65536 (RFC 1950 Adler-32 modulus).
const MOD_ADLER: u32 = 65_521;

/// Maximum bytes processed before modulo reduction in scalar Adler-32 without `u32` overflow.
const ADLER_NMAX: usize = 5_552;

// ---------------------------------------------------------------------------
// Block XOR (`dst[i] ^= src[i]`)
// ---------------------------------------------------------------------------

/// Scalar in-place block XOR (`dst[i] ^= src[i]` over `min(dst.len(), src.len())`).
pub fn xor_blocks_scalar(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    let mut i = 0usize;
    while i + 8 <= len {
        let a = u64::from_ne_bytes([
            dst[i],
            dst[i + 1],
            dst[i + 2],
            dst[i + 3],
            dst[i + 4],
            dst[i + 5],
            dst[i + 6],
            dst[i + 7],
        ]);
        let b = u64::from_ne_bytes([
            src[i],
            src[i + 1],
            src[i + 2],
            src[i + 3],
            src[i + 4],
            src[i + 5],
            src[i + 6],
            src[i + 7],
        ]);
        dst[i..i + 8].copy_from_slice(&(a ^ b).to_ne_bytes());
        i += 8;
    }
    while i < len {
        dst[i] ^= src[i];
        i += 1;
    }
}

/// NEON-accelerated in-place block XOR (64-byte / 16-byte unrolled `veorq_u8` + scalar tail).
pub fn xor_blocks(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON (ASIMD) is baseline on all AArch64 targets; slice bounds are verified.
        unsafe {
            xor_blocks_aarch64(&mut dst[..len], &src[..len]);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        xor_blocks_scalar(&mut dst[..len], &src[..len]);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn xor_blocks_aarch64(dst: &mut [u8], src: &[u8]) {
    use core::arch::aarch64::{veorq_u8, vld1q_u8, vst1q_u8};

    let len = dst.len();
    let d_ptr = dst.as_mut_ptr();
    let s_ptr = src.as_ptr();
    let mut i = 0usize;

    while i + 64 <= len {
        let d0 = vld1q_u8(d_ptr.add(i));
        let d1 = vld1q_u8(d_ptr.add(i + 16));
        let d2 = vld1q_u8(d_ptr.add(i + 32));
        let d3 = vld1q_u8(d_ptr.add(i + 48));

        let s0 = vld1q_u8(s_ptr.add(i));
        let s1 = vld1q_u8(s_ptr.add(i + 16));
        let s2 = vld1q_u8(s_ptr.add(i + 32));
        let s3 = vld1q_u8(s_ptr.add(i + 48));

        vst1q_u8(d_ptr.add(i), veorq_u8(d0, s0));
        vst1q_u8(d_ptr.add(i + 16), veorq_u8(d1, s1));
        vst1q_u8(d_ptr.add(i + 32), veorq_u8(d2, s2));
        vst1q_u8(d_ptr.add(i + 48), veorq_u8(d3, s3));
        i += 64;
    }

    while i + 16 <= len {
        let d = vld1q_u8(d_ptr.add(i));
        let s = vld1q_u8(s_ptr.add(i));
        vst1q_u8(d_ptr.add(i), veorq_u8(d, s));
        i += 16;
    }

    if i < len {
        xor_blocks_scalar(&mut dst[i..], &src[i..]);
    }
}

// ---------------------------------------------------------------------------
// Adler-32 (RFC 1950)
// ---------------------------------------------------------------------------

/// Scalar RFC 1950 Adler-32 checksum.
///
/// Pass `init = 1` for a fresh stream, or the previous return value to chain chunks.
pub fn adler32_scalar(init: u32, data: &[u8]) -> u32 {
    let mut s1 = (init & 0xFFFF) % MOD_ADLER;
    let mut s2 = ((init >> 16) & 0xFFFF) % MOD_ADLER;

    for chunk in data.chunks(ADLER_NMAX) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }

    (s2 << 16) | s1
}

/// NEON-vectorized RFC 1950 Adler-32 checksum (ARMv8.2 `udot` 64B/iter fast-path + NEON 16B/iter).
///
/// Pass `init = 1` for a fresh stream, or the previous return value to chain chunks.
pub fn adler32(init: u32, data: &[u8]) -> u32 {
    if data.is_empty() {
        let s1 = (init & 0xFFFF) % MOD_ADLER;
        let s2 = ((init >> 16) & 0xFFFF) % MOD_ADLER;
        return (s2 << 16) | s1;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "dotprod"))]
    {
        // SAFETY: `dotprod` (`udot`) is statically enabled at compile time.
        unsafe { adler32_aarch64_dotprod(init, data) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "dotprod")))]
    {
        if crate::caps::has_dotprod() {
            // SAFETY: Runtime `HWCAP_ASIMDDP` verified via `getauxval`.
            return unsafe { adler32_aarch64_dotprod(init, data) };
        }
        // SAFETY: NEON (ASIMD) is baseline on all AArch64 targets.
        unsafe { adler32_aarch64(init, data) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        adler32_scalar(init, data)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "dotprod")]
#[inline]
unsafe fn udotq_u32(
    mut acc: core::arch::aarch64::uint32x4_t,
    a: core::arch::aarch64::uint8x16_t,
    b: core::arch::aarch64::uint8x16_t,
) -> core::arch::aarch64::uint32x4_t {
    core::arch::asm!(
        "udot {acc:v}.4s, {a:v}.16b, {b:v}.16b",
        acc = inout(vreg) acc,
        a = in(vreg) a,
        b = in(vreg) b,
        options(pure, nomem, nostack),
    );
    acc
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "dotprod")]
unsafe fn adler32_aarch64_dotprod(init: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{vaddq_u32, vaddvq_u32, vdupq_n_u32, vdupq_n_u8, vld1q_u8};

    const W0: [u8; 16] = [64, 63, 62, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49];
    const W1: [u8; 16] = [48, 47, 46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33];
    const W2: [u8; 16] = [32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17];
    const W3: [u8; 16] = [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];
    // 64 * 64 = 4096 B/chunk: max s2 total = 2.41e9 << u32::MAX (4.29e9), zero overflow.
    const MAX_BLOCKS_64: usize = 64;

    let mut s1 = (init & 0xFFFF) % MOD_ADLER;
    let mut s2 = ((init >> 16) & 0xFFFF) % MOD_ADLER;

    let ones = vdupq_n_u8(1);
    let w0 = vld1q_u8(W0.as_ptr());
    let w1 = vld1q_u8(W1.as_ptr());
    let w2 = vld1q_u8(W2.as_ptr());
    let w3 = vld1q_u8(W3.as_ptr());

    let mut offset = 0usize;
    let len = data.len();

    while offset + 64 <= len {
        let blocks = ((len - offset) / 64).min(MAX_BLOCKS_64);
        let chunk_bytes = blocks * 64;
        s2 += s1 * (chunk_bytes as u32);

        let mut v_ps = vdupq_n_u32(0);
        let mut v_s1 = vdupq_n_u32(0);
        let mut v_s2 = vdupq_n_u32(0);

        let mut ptr = data.as_ptr().add(offset);
        for _ in 0..blocks {
            let d0 = vld1q_u8(ptr);
            let d1 = vld1q_u8(ptr.add(16));
            let d2 = vld1q_u8(ptr.add(32));
            let d3 = vld1q_u8(ptr.add(48));
            ptr = ptr.add(64);

            v_ps = vaddq_u32(v_ps, v_s1);
            v_s1 = udotq_u32(v_s1, d0, ones);
            v_s1 = udotq_u32(v_s1, d1, ones);
            v_s1 = udotq_u32(v_s1, d2, ones);
            v_s1 = udotq_u32(v_s1, d3, ones);

            v_s2 = udotq_u32(v_s2, d0, w0);
            v_s2 = udotq_u32(v_s2, d1, w1);
            v_s2 = udotq_u32(v_s2, d2, w2);
            v_s2 = udotq_u32(v_s2, d3, w3);
        }

        s1 = (s1 + vaddvq_u32(v_s1)) % MOD_ADLER;
        s2 = (s2 + (vaddvq_u32(v_ps) << 6) + vaddvq_u32(v_s2)) % MOD_ADLER;
        offset += chunk_bytes;
    }

    if offset < len {
        return adler32_aarch64((s2 << 16) | s1, &data[offset..]);
    }
    (s2 << 16) | s1
}

#[cfg(target_arch = "aarch64")]
unsafe fn adler32_aarch64(init: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{
        vaddq_u32, vaddvq_u32, vaddw_high_u8, vaddw_u8, vdupq_n_u16, vdupq_n_u32, vget_high_u16,
        vget_low_u16, vget_low_u8, vld1q_u16, vld1q_u8, vmlal_u16, vmull_u16, vpadalq_u16,
        vpaddlq_u8,
    };

    const WEIGHTS_LO: [u16; 8] = [16, 15, 14, 13, 12, 11, 10, 9];
    const WEIGHTS_HI: [u16; 8] = [8, 7, 6, 5, 4, 3, 2, 1];
    // 255 blocks * 16 bytes = 4080 bytes: keeps u16 column accumulators <= 255 * 255 = 65025
    // and keeps total s2 contribution well below u32::MAX.
    const MAX_BLOCKS_PER_CHUNK: usize = 255;

    let mut s1 = (init & 0xFFFF) % MOD_ADLER;
    let mut s2 = ((init >> 16) & 0xFFFF) % MOD_ADLER;

    let w_lo = vld1q_u16(WEIGHTS_LO.as_ptr());
    let w_hi = vld1q_u16(WEIGHTS_HI.as_ptr());

    let mut offset = 0usize;
    let len = data.len();

    while offset + 16 <= len {
        let blocks = ((len - offset) / 16).min(MAX_BLOCKS_PER_CHUNK);
        let chunk_bytes = blocks * 16;

        s2 += s1 * (chunk_bytes as u32);

        let mut v_ps = vdupq_n_u32(0);
        let mut v_s1 = vdupq_n_u32(0);
        let mut v_col_lo = vdupq_n_u16(0);
        let mut v_col_hi = vdupq_n_u16(0);

        let mut ptr = data.as_ptr().add(offset);
        for _ in 0..blocks {
            let v = vld1q_u8(ptr);
            ptr = ptr.add(16);

            v_ps = vaddq_u32(v_ps, v_s1);
            v_s1 = vpadalq_u16(v_s1, vpaddlq_u8(v));
            v_col_lo = vaddw_u8(v_col_lo, vget_low_u8(v));
            v_col_hi = vaddw_high_u8(v_col_hi, v);
        }

        let mut weighted = vmull_u16(vget_low_u16(v_col_lo), vget_low_u16(w_lo));
        weighted = vmlal_u16(weighted, vget_high_u16(v_col_lo), vget_high_u16(w_lo));
        weighted = vmlal_u16(weighted, vget_low_u16(v_col_hi), vget_low_u16(w_hi));
        weighted = vmlal_u16(weighted, vget_high_u16(v_col_hi), vget_high_u16(w_hi));

        s1 = (s1 + vaddvq_u32(v_s1)) % MOD_ADLER;
        s2 = (s2 + (vaddvq_u32(v_ps) << 4) + vaddvq_u32(weighted)) % MOD_ADLER;
        offset += chunk_bytes;
    }

    if offset < len {
        for &b in &data[offset..] {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }

    (s2 << 16) | s1
}

// ---------------------------------------------------------------------------
// RFC 4648 Base64 encode / decode
// ---------------------------------------------------------------------------

/// Computes the exact encoded byte length for standard padded RFC 4648 Base64.
#[inline]
pub const fn base64_encoded_len(input_len: usize) -> Option<usize> {
    let groups = input_len / 3 + if input_len % 3 != 0 { 1 } else { 0 };
    groups.checked_mul(4)
}

/// Scalar RFC 4648 Base64 encoder.
///
/// Writes standard padded Base64 into `out` and returns the number of bytes written.
/// Returns `0` if `input` is empty or `out` is too small.
pub fn base64_encode_scalar(input: &[u8], out: &mut [u8]) -> usize {
    if input.is_empty() {
        return 0;
    }
    let Some(needed) = base64_encoded_len(input.len()) else {
        return 0;
    };
    if out.len() < needed {
        return 0;
    }

    let mut i = 0usize;
    let mut o = 0usize;
    while i + 3 <= input.len() {
        let b0 = input[i];
        let b1 = input[i + 1];
        let b2 = input[i + 2];

        out[o] = BASE64_ENC_TABLE[(b0 >> 2) as usize];
        out[o + 1] = BASE64_ENC_TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize];
        out[o + 2] = BASE64_ENC_TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize];
        out[o + 3] = BASE64_ENC_TABLE[(b2 & 0x3F) as usize];

        i += 3;
        o += 4;
    }

    let rem = input.len() - i;
    if rem == 1 {
        let b0 = input[i];
        out[o] = BASE64_ENC_TABLE[(b0 >> 2) as usize];
        out[o + 1] = BASE64_ENC_TABLE[((b0 & 0x03) << 4) as usize];
        out[o + 2] = b'=';
        out[o + 3] = b'=';
        o += 4;
    } else if rem == 2 {
        let b0 = input[i];
        let b1 = input[i + 1];
        out[o] = BASE64_ENC_TABLE[(b0 >> 2) as usize];
        out[o + 1] = BASE64_ENC_TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize];
        out[o + 2] = BASE64_ENC_TABLE[((b1 & 0x0F) << 2) as usize];
        out[o + 3] = b'=';
        o += 4;
    }

    o
}

/// NEON-accelerated RFC 4648 Base64 encoder (`vqtbl1q_u8` 16-byte block path + scalar tail).
///
/// Writes standard padded Base64 into `out` and returns the number of bytes written.
/// Returns `0` if `input` is empty or `out` is too small.
pub fn base64_encode(input: &[u8], out: &mut [u8]) -> usize {
    if input.is_empty() {
        return 0;
    }
    let Some(needed) = base64_encoded_len(input.len()) else {
        return 0;
    };
    if out.len() < needed {
        return 0;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON (ASIMD) is baseline on all AArch64 targets; output capacity verified.
        unsafe { base64_encode_aarch64(input, &mut out[..needed]) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        base64_encode_scalar(input, out)
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn base64_encode_aarch64(input: &[u8], out: &mut [u8]) -> usize {
    use core::arch::aarch64::{
        uint8x16x4_t, vandq_u32, vandq_u8, vdupq_n_u32, vdupq_n_u8, vld1q_s16, vld1q_u8, vld3q_u8,
        vorrq_u16, vorrq_u8, vqtbl1q_u8, vqtbl4q_u8, vreinterpretq_u16_u32, vreinterpretq_u32_u8,
        vreinterpretq_u8_u16, vshlq_n_u8, vshlq_u16, vshrq_n_u8, vst1q_u8, vst4q_u8,
    };

    const SHUF: [u8; 16] = [1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10];
    const SHIFT_T0: [i16; 8] = [-10, -6, -10, -6, -10, -6, -10, -6];
    const SHIFT_T1: [i16; 8] = [4, 8, 4, 8, 4, 8, 4, 8];

    let b64_tbl = uint8x16x4_t(
        vld1q_u8(BASE64_ENC_TABLE.as_ptr()),
        vld1q_u8(BASE64_ENC_TABLE.as_ptr().add(16)),
        vld1q_u8(BASE64_ENC_TABLE.as_ptr().add(32)),
        vld1q_u8(BASE64_ENC_TABLE.as_ptr().add(48)),
    );

    let mut i = 0usize;
    let mut o = 0usize;

    // Primary 48B -> 64B de-interleaved NEON path (`vld3q_u8` + `vst4q_u8`, zero over-read).
    let mask63 = vdupq_n_u8(0x3F);
    while i + 48 <= input.len() {
        let raw = vld3q_u8(input.as_ptr().add(i));
        let i0 = vshrq_n_u8::<2>(raw.0);
        let i1 = vandq_u8(vorrq_u8(vshlq_n_u8::<4>(raw.0), vshrq_n_u8::<4>(raw.1)), mask63);
        let i2 = vandq_u8(vorrq_u8(vshlq_n_u8::<2>(raw.1), vshrq_n_u8::<6>(raw.2)), mask63);
        let i3 = vandq_u8(raw.2, mask63);

        let encoded = uint8x16x4_t(
            vqtbl4q_u8(b64_tbl, i0),
            vqtbl4q_u8(b64_tbl, i1),
            vqtbl4q_u8(b64_tbl, i2),
            vqtbl4q_u8(b64_tbl, i3),
        );
        vst4q_u8(out.as_mut_ptr().add(o), encoded);

        i += 48;
        o += 64;
    }

    // 12B -> 16B NEON tail (require 16 readable input bytes so `vld1q_u8` never reads past `input`).
    if i + 16 <= input.len() {
        let v_shuf = vld1q_u8(SHUF.as_ptr());
        let v_shift_t0 = vld1q_s16(SHIFT_T0.as_ptr());
        let v_shift_t1 = vld1q_s16(SHIFT_T1.as_ptr());
        let mask_t0 = vdupq_n_u32(0x0FC0_FC00);
        let mask_t1 = vdupq_n_u32(0x003F_03F0);

        while i + 16 <= input.len() {
            let raw = vld1q_u8(input.as_ptr().add(i));
            let shuf = vreinterpretq_u32_u8(vqtbl1q_u8(raw, v_shuf));

            let t0 = vreinterpretq_u16_u32(vandq_u32(shuf, mask_t0));
            let t1 = vreinterpretq_u16_u32(vandq_u32(shuf, mask_t1));

            let r0 = vshlq_u16(t0, v_shift_t0);
            let r1 = vshlq_u16(t1, v_shift_t1);

            let indices = vreinterpretq_u8_u16(vorrq_u16(r0, r1));
            let encoded = vqtbl4q_u8(b64_tbl, indices);
            vst1q_u8(out.as_mut_ptr().add(o), encoded);

            i += 12;
            o += 16;
        }
    }

    if i < input.len() {
        o += base64_encode_scalar(&input[i..], &mut out[o..]);
    }
    o
}

/// Scalar RFC 4648 Base64 decoder.
///
/// Rejects non-multiple-of-4 lengths, invalid alphabet bytes, malformed padding,
/// or insufficient `out` capacity with `Err(())`.
pub fn base64_decode_scalar(input: &[u8], out: &mut [u8]) -> Result<usize, ()> {
    if input.is_empty() {
        return Ok(0);
    }
    if (input.len() & 3) != 0 {
        return Err(());
    }

    let pad = if input[input.len() - 1] == b'=' {
        if input[input.len() - 2] == b'=' {
            2usize
        } else {
            1usize
        }
    } else {
        0usize
    };

    let decoded_len = (input.len() / 4) * 3 - pad;
    if out.len() < decoded_len {
        return Err(());
    }

    let full_quads = if pad == 0 {
        input.len()
    } else {
        input.len() - 4
    };

    let mut i = 0usize;
    let mut o = 0usize;
    while i < full_quads {
        let v0 = BASE64_DEC_TABLE[input[i] as usize];
        let v1 = BASE64_DEC_TABLE[input[i + 1] as usize];
        let v2 = BASE64_DEC_TABLE[input[i + 2] as usize];
        let v3 = BASE64_DEC_TABLE[input[i + 3] as usize];
        if (v0 | v1 | v2 | v3) & 0xC0 != 0 {
            return Err(());
        }
        out[o] = (v0 << 2) | (v1 >> 4);
        out[o + 1] = (v1 << 4) | (v2 >> 2);
        out[o + 2] = (v2 << 6) | v3;
        i += 4;
        o += 3;
    }

    if pad == 1 {
        let v0 = BASE64_DEC_TABLE[input[i] as usize];
        let v1 = BASE64_DEC_TABLE[input[i + 1] as usize];
        let v2 = BASE64_DEC_TABLE[input[i + 2] as usize];
        if ((v0 | v1 | v2) & 0xC0 != 0) || (v2 & 0x03) != 0 {
            return Err(());
        }
        out[o] = (v0 << 2) | (v1 >> 4);
        out[o + 1] = (v1 << 4) | (v2 >> 2);
        o += 2;
    } else if pad == 2 {
        let v0 = BASE64_DEC_TABLE[input[i] as usize];
        let v1 = BASE64_DEC_TABLE[input[i + 1] as usize];
        if ((v0 | v1) & 0xC0 != 0) || (v1 & 0x0F) != 0 {
            return Err(());
        }
        out[o] = (v0 << 2) | (v1 >> 4);
        o += 1;
    }

    Ok(o)
}

/// NEON-accelerated RFC 4648 Base64 decoder (`vld4q_u8`/`vst3q_u8` 64B->48B path + scalar tail).
///
/// Rejects non-multiple-of-4 lengths, invalid alphabet bytes, malformed or non-canonical padding,
/// or insufficient `out` capacity with `Err(())`.
pub fn base64_decode(input: &[u8], out: &mut [u8]) -> Result<usize, ()> {
    if input.is_empty() {
        return Ok(0);
    }
    if (input.len() & 3) != 0 {
        return Err(());
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON (ASIMD) is baseline on all AArch64 targets.
        unsafe { base64_decode_aarch64(input, out) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        base64_decode_scalar(input, out)
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn base64_decode_aarch64(input: &[u8], out: &mut [u8]) -> Result<usize, ()> {
    use core::arch::aarch64::{
        uint8x16x3_t, vaddq_u8, vandq_u8, vceqq_u8, vdupq_n_u8, vld1q_u8, vld4q_u8, vminq_u8, vminvq_u8,
        vorrq_u8, vqtbl1q_u8, vshlq_n_u8, vshrq_n_u8, vst3q_u8, vsubq_u8,
    };

    let pad = if input[input.len() - 1] == b'=' {
        if input[input.len() - 2] == b'=' {
            2usize
        } else {
            1usize
        }
    } else {
        0usize
    };
    let decoded_len = (input.len() / 4) * 3 - pad;
    if out.len() < decoded_len {
        return Err(());
    }

    // Never include the final padded quad in the NEON fast loop.
    let fast_end = if pad == 0 {
        input.len()
    } else {
        input.len() - 4
    };

    // Exact 256-entry classification LUTs (valid iff `(lo_lut[lo] & hi_lut[hi]) != 0`).
    const LO_LUT: [u8; 16] = [
        0x14, 0x1C, 0x1C, 0x1C, 0x1C, 0x1C, 0x1C, 0x1C, 0x1C, 0x1C, 0x18, 0x0A, 0x08, 0x08, 0x08,
        0x09,
    ];
    const HI_LUT: [u8; 16] = [
        0x00, 0x00, 0x03, 0x04, 0x08, 0x10, 0x08, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    const OFFSET_LUT: [u8; 16] = [
        0, 0, 19, 4, 0xBF, 0xBF, 0xB9, 0xB9, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    let v_lo_lut = vld1q_u8(LO_LUT.as_ptr());
    let v_hi_lut = vld1q_u8(HI_LUT.as_ptr());
    let v_off_lut = vld1q_u8(OFFSET_LUT.as_ptr());
    let v_0f = vdupq_n_u8(0x0F);
    let v_slash = vdupq_n_u8(b'/');
    let v_three = vdupq_n_u8(3);

    let mut i = 0usize;
    let mut o = 0usize;

    // 64B -> 48B exact-width de-interleaved NEON loop (zero overwrite past `decoded_len`).
    while i + 64 <= fast_end {
        let q = vld4q_u8(input.as_ptr().add(i));

        let lo0 = vandq_u8(q.0, v_0f);
        let hi0 = vshrq_n_u8::<4>(q.0);
        let lo1 = vandq_u8(q.1, v_0f);
        let hi1 = vshrq_n_u8::<4>(q.1);
        let lo2 = vandq_u8(q.2, v_0f);
        let hi2 = vshrq_n_u8::<4>(q.2);
        let lo3 = vandq_u8(q.3, v_0f);
        let hi3 = vshrq_n_u8::<4>(q.3);

        let val0 = vandq_u8(vqtbl1q_u8(v_lo_lut, lo0), vqtbl1q_u8(v_hi_lut, hi0));
        let val1 = vandq_u8(vqtbl1q_u8(v_lo_lut, lo1), vqtbl1q_u8(v_hi_lut, hi1));
        let val2 = vandq_u8(vqtbl1q_u8(v_lo_lut, lo2), vqtbl1q_u8(v_hi_lut, hi2));
        let val3 = vandq_u8(vqtbl1q_u8(v_lo_lut, lo3), vqtbl1q_u8(v_hi_lut, hi3));
        let valid = vminq_u8(vminq_u8(val0, val1), vminq_u8(val2, val3));
        if vminvq_u8(valid) == 0 {
            return Err(());
        }

        let v0 = vsubq_u8(
            vaddq_u8(q.0, vqtbl1q_u8(v_off_lut, hi0)),
            vandq_u8(vceqq_u8(q.0, v_slash), v_three),
        );
        let v1 = vsubq_u8(
            vaddq_u8(q.1, vqtbl1q_u8(v_off_lut, hi1)),
            vandq_u8(vceqq_u8(q.1, v_slash), v_three),
        );
        let v2 = vsubq_u8(
            vaddq_u8(q.2, vqtbl1q_u8(v_off_lut, hi2)),
            vandq_u8(vceqq_u8(q.2, v_slash), v_three),
        );
        let v3 = vsubq_u8(
            vaddq_u8(q.3, vqtbl1q_u8(v_off_lut, hi3)),
            vandq_u8(vceqq_u8(q.3, v_slash), v_three),
        );

        let b0 = vorrq_u8(vshlq_n_u8::<2>(v0), vshrq_n_u8::<4>(v1));
        let b1 = vorrq_u8(vshlq_n_u8::<4>(v1), vshrq_n_u8::<2>(v2));
        let b2 = vorrq_u8(vshlq_n_u8::<6>(v2), v3);

        vst3q_u8(out.as_mut_ptr().add(o), uint8x16x3_t(b0, b1, b2));
        i += 64;
        o += 48;
    }

    if i < input.len() {
        let tail = base64_decode_scalar(&input[i..], &mut out[o..])?;
        o += tail;
    }

    Ok(o)
}

// ---------------------------------------------------------------------------
// Optional C FFI wrappers (`feature = "ffi"`)
// ---------------------------------------------------------------------------

/// C ABI wrapper for [`xor_blocks`]. Safe no-op if `dst` or `src` is NULL or `len == 0`.
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_xor_blocks(dst: *mut u8, src: *const u8, len: usize) {
    if dst.is_null() || src.is_null() || len == 0 || len > isize::MAX as usize {
        return;
    }
    if dst as *const u8 == src {
        core::ptr::write_bytes(dst, 0, len);
        return;
    }
    let dst_s = core::slice::from_raw_parts_mut(dst, len);
    let src_s = core::slice::from_raw_parts(src, len);
    xor_blocks(dst_s, src_s);
}

/// C ABI wrapper for [`adler32`].
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_adler32(init: u32, data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        let s1 = (init & 0xFFFF) % MOD_ADLER;
        let s2 = ((init >> 16) & 0xFFFF) % MOD_ADLER;
        return (s2 << 16) | s1;
    }
    let slice_in = core::slice::from_raw_parts(data, len);
    adler32(init, slice_in)
}

/// C ABI wrapper for [`base64_encode`]. Returns bytes written, or `-1` on error.
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_base64_encode(
    input: *const u8,
    in_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if in_len == 0 {
        return 0;
    }
    if input.is_null() || out.is_null() {
        return -1;
    }
    let src = core::slice::from_raw_parts(input, in_len);
    let dst = core::slice::from_raw_parts_mut(out, out_cap);
    let n = base64_encode(src, dst);
    if n == 0 || n > i32::MAX as usize {
        -1
    } else {
        n as i32
    }
}

/// C ABI wrapper for [`base64_decode`]. Returns bytes written, or `-1` on error.
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_base64_decode(
    input: *const u8,
    in_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if in_len == 0 {
        return 0;
    }
    if input.is_null() || out.is_null() {
        return -1;
    }
    let src = core::slice::from_raw_parts(input, in_len);
    let dst = core::slice::from_raw_parts_mut(out, out_cap);
    match base64_decode(src, dst) {
        Ok(n) if n <= i32::MAX as usize => n as i32,
        _ => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn xor_blocks_parity_across_lengths() {
        for len in [0usize, 1, 7, 15, 16, 17, 31, 63, 64, 65, 137, 256] {
            let mut a = vec![0u8; len];
            let mut b = vec![0u8; len];
            let mut src = vec![0u8; len];
            for i in 0..len {
                a[i] = (i.wrapping_mul(31) ^ 0x5A) as u8;
                b[i] = a[i];
                src[i] = (i.wrapping_mul(17).wrapping_add(0xA3)) as u8;
            }
            xor_blocks(&mut a, &src);
            xor_blocks_scalar(&mut b, &src);
            assert_eq!(a, b);
        }
    }

    #[test]
    fn adler32_known_vectors_and_large_parity() {
        assert_eq!(adler32(1, b""), 1);
        assert_eq!(adler32(1, b"Wikipedia"), 0x11E6_0398);
        assert_eq!(adler32(1, b"123456789"), 0x091E_01DE);

        let mut data = vec![0u8; 10_000];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(73).wrapping_add(19)) as u8;
        }
        assert_eq!(adler32(1, &data), adler32_scalar(1, &data));

        // Streaming chunk parity
        let mid = 4_099;
        let part1 = adler32(1, &data[..mid]);
        let streamed = adler32(part1, &data[mid..]);
        assert_eq!(streamed, adler32_scalar(1, &data));
    }

    #[test]
    fn base64_rfc4648_vectors_and_roundtrip() {
        let vectors: &[(&[u8], &[u8])] = &[
            (b"", b""),
            (b"f", b"Zg=="),
            (b"fo", b"Zm8="),
            (b"foo", b"Zm9v"),
            (b"foob", b"Zm9vYg=="),
            (b"fooba", b"Zm9vYmE="),
            (b"foobar", b"Zm9vYmFy"),
        ];
        for &(plain, expected) in vectors {
            let mut enc = vec![0u8; expected.len().max(4)];
            let n = base64_encode(plain, &mut enc);
            assert_eq!(&enc[..n], expected);

            let mut dec = vec![0u8; plain.len().max(4)];
            let m = base64_decode(expected, &mut dec).expect("valid base64");
            assert_eq!(&dec[..m], plain);
        }

        // Multi-block roundtrip covering all 256 byte values
        let mut payload = vec![0u8; 259];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        let enc_len = base64_encoded_len(payload.len()).unwrap();
        let mut enc_fast = vec![0u8; enc_len];
        let mut enc_ref = vec![0u8; enc_len];
        assert_eq!(base64_encode(&payload, &mut enc_fast), enc_len);
        assert_eq!(base64_encode_scalar(&payload, &mut enc_ref), enc_len);
        assert_eq!(enc_fast, enc_ref);

        let mut dec_fast = vec![0u8; payload.len()];
        assert_eq!(base64_decode(&enc_fast, &mut dec_fast), Ok(payload.len()));
        assert_eq!(dec_fast, payload);
    }

    #[test]
    fn base64_decode_rejects_invalid_inputs() {
        let mut out = [0u8; 64];
        assert_eq!(base64_decode(b"abc", &mut out), Err(()));
        assert_eq!(base64_decode(b"!!!!", &mut out), Err(()));
        assert_eq!(base64_decode(b"Zm9vYmFyZm9vYmF!", &mut out), Err(()));
        assert_eq!(base64_decode(b"Zm=v", &mut out), Err(()));
    }
}
