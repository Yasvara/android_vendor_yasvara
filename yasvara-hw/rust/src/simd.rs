// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! AArch64 NEON + HW CRC32 (IEEE & Castagnoli) + PMULL folding primitives with
//! parity-tested scalar fallbacks, 3GPP SIM BCD decoders, ASCII trimming, and
//! zero-`core::fmt` IP formatters.

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Reflected IEEE 802.3 CRC32 polynomial (`0xEDB88320`).
const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;
/// Reflected Castagnoli CRC32C polynomial (`0x82F63B78`).
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Generates a 256-entry reflected CRC-32 lookup table at compile time.
const fn make_crc32_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ poly;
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

/// Compile-time IEEE 802.3 CRC32 lookup table (polynomial `0xEDB88320`).
const CRC32_IEEE_TABLE: [u32; 256] = make_crc32_table(CRC32_IEEE_POLY);

/// Compile-time Castagnoli CRC32C lookup table (polynomial `0x82F63B78`).
const CRC32C_TABLE: [u32; 256] = make_crc32_table(CRC32C_POLY);

// ---------------------------------------------------------------------------
// Hex encode / decode
// ---------------------------------------------------------------------------

/// Scalar lowercase hex encoder.
pub fn hex_encode_scalar(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let needed = input.len().checked_mul(2)?;
    if out.len() < needed {
        return None;
    }
    for (i, &b) in input.iter().enumerate() {
        out[i * 2] = HEX_LOWER[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_LOWER[(b & 0x0F) as usize];
    }
    Some(needed)
}

/// NEON-accelerated lowercase hex encoder (falls back to scalar for tails / non-AArch64).
#[inline]
pub fn hex_encode_neon(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let needed = input.len().checked_mul(2)?;
    if out.len() < needed {
        return None;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `neon` is enabled at compile time — zero runtime capability load.
        unsafe {
            hex_encode_aarch64(input, &mut out[..needed]);
        }
        Some(needed)
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if crate::caps::has_neon() {
            // SAFETY: Runtime `HWCAP_ASIMD` verified above.
            unsafe {
                hex_encode_aarch64(input, &mut out[..needed]);
            }
            return Some(needed);
        }
        hex_encode_scalar(input, out)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        hex_encode_scalar(input, out)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn hex_encode_aarch64(input: &[u8], out: &mut [u8]) {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    let v_mask = vdupq_n_u8(0x0F);
    let v_nine = vdupq_n_u8(9);
    let v_zero = vdupq_n_u8(b'0');
    let v_alpha_delta = vdupq_n_u8(b'a' - b'0' - 10);

    while i + 16 <= input.len() {
        let v = vld1q_u8(input.as_ptr().add(i));
        let hi = vshrq_n_u8::<4>(v);
        let lo = vandq_u8(v, v_mask);

        let hi_adj = vandq_u8(vcgtq_u8(hi, v_nine), v_alpha_delta);
        let lo_adj = vandq_u8(vcgtq_u8(lo, v_nine), v_alpha_delta);

        let hi_ascii = vaddq_u8(vaddq_u8(hi, v_zero), hi_adj);
        let lo_ascii = vaddq_u8(vaddq_u8(lo, v_zero), lo_adj);

        vst2q_u8(out.as_mut_ptr().add(i * 2), uint8x16x2_t(hi_ascii, lo_ascii));
        i += 16;
    }

    if i < input.len() {
        let _ = hex_encode_scalar(&input[i..], &mut out[i * 2..]);
    }
}

#[inline(always)]
const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Scalar hex decoder (case-insensitive). Returns `None` on odd length, invalid hex, or small `out`.
pub fn hex_decode_scalar(input: &[u8], out: &mut [u8]) -> Option<usize> {
    if (input.len() & 1) != 0 {
        return None;
    }
    let out_len = input.len() / 2;
    if out.len() < out_len {
        return None;
    }
    for i in 0..out_len {
        let hi = decode_hex_nibble(input[i * 2])?;
        let lo = decode_hex_nibble(input[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out_len)
}

/// NEON-accelerated hex decoder using `vsubq_u8`/`vcleq_u8` + `vsliq_n_u8`, with scalar tail/fallback.
#[inline]
pub fn hex_decode_neon(input: &[u8], out: &mut [u8]) -> Option<usize> {
    if (input.len() & 1) != 0 {
        return None;
    }
    let out_len = input.len() / 2;
    if out.len() < out_len {
        return None;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `neon` is enabled at compile time — zero runtime capability load.
        let ok = unsafe { hex_decode_aarch64(input, &mut out[..out_len]) };
        if ok {
            Some(out_len)
        } else {
            None
        }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if crate::caps::has_neon() {
            // SAFETY: Runtime `HWCAP_ASIMD` verified above.
            let ok = unsafe { hex_decode_aarch64(input, &mut out[..out_len]) };
            return if ok { Some(out_len) } else { None };
        }
        hex_decode_scalar(input, out)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        hex_decode_scalar(input, out)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn decode_hex_vec_aarch64(
    v: core::arch::aarch64::uint8x16_t,
) -> (core::arch::aarch64::uint8x16_t, core::arch::aarch64::uint8x16_t) {
    use core::arch::aarch64::*;

    let d = vsubq_u8(v, vdupq_n_u8(b'0'));
    let m_digit = vcleq_u8(d, vdupq_n_u8(9));

    let u = vsubq_u8(v, vdupq_n_u8(b'A'));
    let m_upper = vcleq_u8(u, vdupq_n_u8(5));

    let l = vsubq_u8(v, vdupq_n_u8(b'a'));
    let m_lower = vcleq_u8(l, vdupq_n_u8(5));

    let valid = vorrq_u8(m_digit, vorrq_u8(m_upper, m_lower));
    let alpha_nib = vaddq_u8(vbslq_u8(m_upper, u, l), vdupq_n_u8(10));
    let nib = vbslq_u8(m_digit, d, alpha_nib);
    (nib, valid)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn hex_decode_aarch64(input: &[u8], out: &mut [u8]) -> bool {
    use core::arch::aarch64::*;

    let mut i = 0usize;
    let mut o = 0usize;

    while i + 32 <= input.len() {
        let pair = vld2q_u8(input.as_ptr().add(i));
        let (hi_nib, hi_valid) = decode_hex_vec_aarch64(pair.0);
        let (lo_nib, lo_valid) = decode_hex_vec_aarch64(pair.1);

        let all_valid = vandq_u8(hi_valid, lo_valid);
        if vminvq_u8(all_valid) != 0xFF {
            return false;
        }

        // Shift `hi_nib` left by 4 and insert into the upper nibble of `lo_nib`.
        let packed = vsliq_n_u8::<4>(lo_nib, hi_nib);
        vst1q_u8(out.as_mut_ptr().add(o), packed);

        i += 32;
        o += 16;
    }

    if i < input.len() {
        return hex_decode_scalar(&input[i..], &mut out[o..]).is_some();
    }
    true
}

// ---------------------------------------------------------------------------
// 3GPP TS 31.102 EF_IMSI & EF_ICCID BCD decoders
// ---------------------------------------------------------------------------

/// Scalar 3GPP TS 31.102 EF_IMSI BCD decoder.
///
/// Format:
/// - `ef_imsi[0]`: BCD length `bcd_len` (`1..=8` bytes following)
/// - `ef_imsi[1]`: low nibble contains parity bit (`0x08` = odd number of digits) and identity type;
///   high nibble is the first IMSI digit (`0..=9`).
/// - Rejects `bcd_len == 1 && !odd_digits` cleanly so scalar and NEON match 100%.
pub fn bcd_decode_imsi_scalar(ef_imsi: &[u8], out: &mut [u8]) -> Option<usize> {
    if ef_imsi.len() < 2 {
        return None;
    }
    let bcd_len = ef_imsi[0] as usize;
    if bcd_len == 0 || bcd_len > 8 || ef_imsi.len() < 1 + bcd_len {
        return None;
    }
    let odd_digits = (ef_imsi[1] & 0x08) != 0;
    if bcd_len == 1 && !odd_digits {
        return None;
    }
    let total_digits = if odd_digits {
        bcd_len * 2 - 1
    } else {
        bcd_len * 2 - 2
    };
    if out.len() < total_digits {
        return None;
    }

    let first = ef_imsi[1] >> 4;
    if first > 9 {
        return None;
    }
    out[0] = b'0' + first;
    let mut pos = 1usize;

    for idx in 2..=bcd_len {
        let byte = ef_imsi[idx];
        let lo = byte & 0x0F;
        let hi = byte >> 4;
        if lo > 9 {
            return None;
        }
        out[pos] = b'0' + lo;
        pos += 1;

        let is_last = idx == bcd_len;
        if is_last && !odd_digits {
            if hi != 0x0F {
                return None;
            }
        } else {
            if hi > 9 {
                return None;
            }
            out[pos] = b'0' + hi;
            pos += 1;
        }
    }

    debug_assert_eq!(pos, total_digits);
    Some(total_digits)
}

/// NEON-accelerated 3GPP TS 31.102 EF_IMSI BCD decoder (100% parity with scalar).
#[inline]
pub fn bcd_decode_imsi_neon(ef_imsi: &[u8], out: &mut [u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `neon` is enabled at compile time — zero runtime capability load.
        unsafe { bcd_decode_imsi_aarch64(ef_imsi, out) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if crate::caps::has_neon() {
            // SAFETY: Runtime `HWCAP_ASIMD` verified above.
            return unsafe { bcd_decode_imsi_aarch64(ef_imsi, out) };
        }
        bcd_decode_imsi_scalar(ef_imsi, out)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        bcd_decode_imsi_scalar(ef_imsi, out)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn bcd_decode_imsi_aarch64(ef_imsi: &[u8], out: &mut [u8]) -> Option<usize> {
    use core::arch::aarch64::*;

    if ef_imsi.len() < 2 {
        return None;
    }
    let bcd_len = ef_imsi[0] as usize;
    if bcd_len == 0 || bcd_len > 8 || ef_imsi.len() < 1 + bcd_len {
        return None;
    }
    let odd_digits = (ef_imsi[1] & 0x08) != 0;
    if bcd_len == 1 && !odd_digits {
        return None;
    }
    let total_digits = if odd_digits {
        bcd_len * 2 - 1
    } else {
        bcd_len * 2 - 2
    };
    if out.len() < total_digits {
        return None;
    }
    if !odd_digits && (ef_imsi[bcd_len] >> 4) != 0x0F {
        return None;
    }

    // Pad up to 8 BCD bytes with 0x00 so inactive lanes stay <= 9.
    let mut padded = [0u8; 8];
    padded[..bcd_len].copy_from_slice(&ef_imsi[1..1 + bcd_len]);
    // Clear byte 0's low nibble (parity/type) so lane 0 validates as <= 9.
    padded[0] &= 0xF0;
    // Clear trailing 0xF filler on the last byte if even digits (already verified == 0xF).
    if !odd_digits {
        padded[bcd_len - 1] &= 0x0F;
    }

    let v = vld1_u8(padded.as_ptr());
    let lo = vand_u8(v, vdup_n_u8(0x0F));
    let hi = vshr_n_u8::<4>(v);
    let nibbles = vcombine_u8(vzip1_u8(lo, hi), vzip2_u8(lo, hi));

    // All 16 lanes must now be in 0..=9.
    if vminvq_u8(vcleq_u8(nibbles, vdupq_n_u8(9))) != 0xFF {
        return None;
    }

    let ascii = vaddq_u8(nibbles, vdupq_n_u8(b'0'));
    let mut tmp = [0u8; 16];
    vst1q_u8(tmp.as_mut_ptr(), ascii);
    out[..total_digits].copy_from_slice(&tmp[1..1 + total_digits]);
    Some(total_digits)
}

/// Scalar 3GPP TS 31.102 EF_ICCID swapped-nibble BCD decoder (1..=10 bytes, strips trailing `0xF`).
pub fn bcd_decode_iccid_scalar(ef_iccid: &[u8], out: &mut [u8]) -> Option<usize> {
    if ef_iccid.is_empty() || ef_iccid.len() > 10 {
        return None;
    }
    let mut pos = 0usize;
    let mut seen_filler = false;

    for &byte in ef_iccid {
        let nibbles = [byte & 0x0F, byte >> 4];
        for n in nibbles {
            if n == 0x0F {
                seen_filler = true;
            } else if n <= 9 {
                if seen_filler {
                    // Non-trailing filler is malformed.
                    return None;
                }
                if pos >= out.len() {
                    return None;
                }
                out[pos] = b'0' + n;
                pos += 1;
            } else {
                // 0xA..=0xE invalid in ICCID BCD.
                return None;
            }
        }
    }
    Some(pos)
}

/// NEON-accelerated 3GPP TS 31.102 EF_ICCID swapped-nibble BCD decoder (100% parity with scalar).
#[inline]
pub fn bcd_decode_iccid_neon(ef_iccid: &[u8], out: &mut [u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `neon` is enabled at compile time — zero runtime capability load.
        unsafe { bcd_decode_iccid_aarch64(ef_iccid, out) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if crate::caps::has_neon() {
            // SAFETY: Runtime `HWCAP_ASIMD` verified above.
            return unsafe { bcd_decode_iccid_aarch64(ef_iccid, out) };
        }
        bcd_decode_iccid_scalar(ef_iccid, out)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        bcd_decode_iccid_scalar(ef_iccid, out)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn bcd_decode_iccid_aarch64(ef_iccid: &[u8], out: &mut [u8]) -> Option<usize> {
    use core::arch::aarch64::*;

    if ef_iccid.is_empty() || ef_iccid.len() > 10 {
        return None;
    }

    let mut padded = [0xFFu8; 16];
    padded[..ef_iccid.len()].copy_from_slice(ef_iccid);

    let v = vld1q_u8(padded.as_ptr());
    let lo = vandq_u8(v, vdupq_n_u8(0x0F));
    let hi = vshrq_n_u8::<4>(v);
    let nib_lo = vzip1q_u8(lo, hi);
    let nib_hi = vzip2q_u8(lo, hi);

    let nine = vdupq_n_u8(9);
    let filler = vdupq_n_u8(0x0F);

    let ok_lo = vorrq_u8(vcleq_u8(nib_lo, nine), vceqq_u8(nib_lo, filler));
    let ok_hi = vorrq_u8(vcleq_u8(nib_hi, nine), vceqq_u8(nib_hi, filler));
    if vminvq_u8(vandq_u8(ok_lo, ok_hi)) != 0xFF {
        return None;
    }

    let mut nibs = [0u8; 32];
    vst1q_u8(nibs.as_mut_ptr(), nib_lo);
    vst1q_u8(nibs.as_mut_ptr().add(16), nib_hi);

    let total_nibs = ef_iccid.len() * 2;
    let mut digit_count = total_nibs;
    for (idx, &n) in nibs[..total_nibs].iter().enumerate() {
        if n == 0x0F {
            digit_count = idx;
            break;
        }
    }
    // Verify all remaining nibbles after the first 0xF are also 0xF.
    if nibs[digit_count..total_nibs].iter().any(|&n| n != 0x0F) {
        return None;
    }
    if out.len() < digit_count {
        return None;
    }

    let ascii_lo = vaddq_u8(nib_lo, vdupq_n_u8(b'0'));
    let ascii_hi = vaddq_u8(nib_hi, vdupq_n_u8(b'0'));
    let mut ascii = [0u8; 32];
    vst1q_u8(ascii.as_mut_ptr(), ascii_lo);
    vst1q_u8(ascii.as_mut_ptr().add(16), ascii_hi);
    out[..digit_count].copy_from_slice(&ascii[..digit_count]);
    Some(digit_count)
}

// ---------------------------------------------------------------------------
// ASCII trimming: ID vs Label
// ---------------------------------------------------------------------------

#[inline(always)]
const fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn strip_ascii_ws(input: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = input.len();
    while start < end && is_ascii_ws(input[start]) {
        start += 1;
    }
    while end > start && is_ascii_ws(input[end - 1]) {
        end -= 1;
    }
    &input[start..end]
}

/// Trims leading/trailing ASCII whitespace from an identifier (e.g. IMEI, IMSI, APN token).
/// Rejects internal spaces (`0x20`), control chars (`< 0x20`), `0x7F` DEL, and non-ASCII (`>= 0x80`).
pub fn trim_ascii_id(input: &[u8]) -> Option<&[u8]> {
    let trimmed = strip_ascii_ws(input);
    for &b in trimmed {
        if b < 0x21 || b >= 0x7F {
            return None;
        }
    }
    Some(trimmed)
}

/// Trims leading/trailing ASCII whitespace from a display label (e.g. operator name `"Telkomsel 5G"`).
/// Preserves internal `0x20` spaces while rejecting control chars (`< 0x20`), `0x7F` DEL, and non-ASCII.
pub fn trim_ascii_label(input: &[u8]) -> Option<&[u8]> {
    let trimmed = strip_ascii_ws(input);
    for &b in trimmed {
        if b < 0x20 || b >= 0x7F {
            return None;
        }
    }
    Some(trimmed)
}

// ---------------------------------------------------------------------------
// CRC32 IEEE (0xEDB88320) & CRC32C Castagnoli (0x82F63B78):
// ARMv8 HW instructions + PMULL 64-bit folding (>64 B) + scalar fallback
// ---------------------------------------------------------------------------

/// Minimum buffer size (in bytes) to engage 4-way 128-bit PMULL folding (`data.len() > 64`).
#[cfg(any(target_arch = "aarch64", test))]
const PMULL_FOLD_THRESHOLD: usize = 128;

/// Reflected GF(2) folding constants for 64-byte (512-bit) and 16-byte (128-bit) strides:
/// `k = bit_reflect(x^shift mod P(x), 32) << 1`.
#[cfg(any(target_arch = "aarch64", test))]
#[derive(Clone, Copy)]
struct FoldConstants {
    /// Fold low 64-bit lane across 64 bytes (`x^544 mod P`).
    k512_lo: u64,
    /// Fold high 64-bit lane across 64 bytes (`x^480 mod P`).
    k512_hi: u64,
    /// Fold low 64-bit lane across 16 bytes (`x^160 mod P`).
    k128_lo: u64,
    /// Fold high 64-bit lane across 16 bytes (`x^96 mod P`).
    k128_hi: u64,
}

/// Verified PMULL folding constants for IEEE 802.3 CRC32 (`0xEDB88320`).
#[cfg(any(target_arch = "aarch64", test))]
const CRC32_IEEE_FOLD: FoldConstants = FoldConstants {
    k512_lo: 0x0000_0001_5444_2BD4,
    k512_hi: 0x0000_0001_C6E4_1596,
    k128_lo: 0x0000_0001_7519_97D0,
    k128_hi: 0x0000_0000_CCAA_009E,
};

/// Verified PMULL folding constants for Castagnoli CRC32C (`0x82F63B78`).
#[cfg(any(target_arch = "aarch64", test))]
const CRC32C_FOLD: FoldConstants = FoldConstants {
    k512_lo: 0x0000_0000_740E_EF02,
    k512_hi: 0x0000_0000_9E4A_DDF8,
    k128_lo: 0x0000_0000_F20C_0DFE,
    k128_hi: 0x0000_0001_4CD0_0BD6,
};

#[inline]
fn crc32_scalar_with_table(seed: u32, data: &[u8], table: &[u32; 256]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ table[idx];
    }
    !crc
}

/// Scalar CRC32 IEEE (`0xEDB88320`) implementation.
#[inline]
pub fn crc32_scalar(seed: u32, data: &[u8]) -> u32 {
    crc32_scalar_with_table(seed, data, &CRC32_IEEE_TABLE)
}

/// Scalar CRC32C (Castagnoli, `0x82F63B78`) implementation.
#[inline]
pub fn crc32c_scalar(seed: u32, data: &[u8]) -> u32 {
    crc32_scalar_with_table(seed, data, &CRC32C_TABLE)
}

/// Hardware-accelerated CRC32 IEEE (`0xEDB88320`): ARMv8 `__crc32d`/`w`/`h`/`b` +
/// PMULL 64-bit folding (`vmull_p64`) for buffers `> 64` bytes, with automatic scalar fallback.
#[inline]
pub fn crc32_hw(seed: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc", target_feature = "aes"))]
    {
        // SAFETY: Both `crc` and `aes` (PMULL) are enabled at compile time — zero AtomicU32 load.
        unsafe {
            if data.len() > PMULL_FOLD_THRESHOLD {
                crc32_aarch64_pmull(seed, data)
            } else {
                crc32_aarch64_hw(seed, data)
            }
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "crc", not(target_feature = "aes")))]
    {
        if data.len() > PMULL_FOLD_THRESHOLD && crate::caps::has_pmull() {
            // SAFETY: `crc` is enabled at compile time and `HWCAP_PMULL` verified via `getauxval`.
            return unsafe { crc32_aarch64_pmull(seed, data) };
        }
        // SAFETY: `crc` is enabled at compile time — zero AtomicU32 load for `<= 64` B.
        unsafe { crc32_aarch64_hw(seed, data) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "crc")))]
    {
        if crate::caps::has_crc32() {
            if data.len() > PMULL_FOLD_THRESHOLD && crate::caps::has_pmull() {
                // SAFETY: Runtime `HWCAP_CRC32` and `HWCAP_PMULL` verified via `getauxval`.
                return unsafe { crc32_aarch64_pmull(seed, data) };
            }
            // SAFETY: Runtime `HWCAP_CRC32` verified via `getauxval`.
            return unsafe { crc32_aarch64_hw(seed, data) };
        }
        crc32_scalar(seed, data)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        crc32_scalar(seed, data)
    }
}

/// Hardware-accelerated CRC32C (Castagnoli, `0x82F63B78`): ARMv8 `__crc32cd`/`w`/`h`/`b` +
/// PMULL 64-bit folding (`vmull_p64`) for buffers `> 64` bytes, with automatic scalar fallback.
#[inline]
pub fn crc32c_hw(seed: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc", target_feature = "aes"))]
    {
        // SAFETY: Both `crc` and `aes` (PMULL) are enabled at compile time — zero AtomicU32 load.
        unsafe {
            if data.len() > PMULL_FOLD_THRESHOLD {
                crc32c_aarch64_pmull(seed, data)
            } else {
                crc32c_aarch64_hw(seed, data)
            }
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "crc", not(target_feature = "aes")))]
    {
        if data.len() > PMULL_FOLD_THRESHOLD && crate::caps::has_pmull() {
            // SAFETY: `crc` is enabled at compile time and `HWCAP_PMULL` verified via `getauxval`.
            return unsafe { crc32c_aarch64_pmull(seed, data) };
        }
        // SAFETY: `crc` is enabled at compile time — zero AtomicU32 load for `<= 64` B.
        unsafe { crc32c_aarch64_hw(seed, data) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "crc")))]
    {
        if crate::caps::has_crc32() {
            if data.len() > PMULL_FOLD_THRESHOLD && crate::caps::has_pmull() {
                // SAFETY: Runtime `HWCAP_CRC32` and `HWCAP_PMULL` verified via `getauxval`.
                return unsafe { crc32c_aarch64_pmull(seed, data) };
            }
            // SAFETY: Runtime `HWCAP_CRC32` verified via `getauxval`.
            return unsafe { crc32c_aarch64_hw(seed, data) };
        }
        crc32c_scalar(seed, data)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        crc32c_scalar(seed, data)
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn eor3_u64x2(
    a: core::arch::aarch64::uint64x2_t,
    b: core::arch::aarch64::uint64x2_t,
    c: core::arch::aarch64::uint64x2_t,
) -> core::arch::aarch64::uint64x2_t {
    #[cfg(target_feature = "sha3")]
    {
        let out: core::arch::aarch64::uint64x2_t;
        core::arch::asm!(
            "eor3 {0:v}.16b, {1:v}.16b, {2:v}.16b, {3:v}.16b",
            lateout(vreg) out,
            in(vreg) a,
            in(vreg) b,
            in(vreg) c,
            options(pure, nomem, nostack),
        );
        out
    }
    #[cfg(not(target_feature = "sha3"))]
    {
        use core::arch::aarch64::veorq_u64;
        veorq_u64(veorq_u64(a, b), c)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
#[inline]
unsafe fn fold_128_pmull_vec(
    x: core::arch::aarch64::uint64x2_t,
    y: core::arch::aarch64::uint64x2_t,
    k_lo: u64,
    k_hi: u64,
) -> core::arch::aarch64::uint64x2_t {
    use core::arch::aarch64::{uint64x2_t, vgetq_lane_u64, vmull_p64};
    let p_lo: uint64x2_t = core::mem::transmute(vmull_p64(vgetq_lane_u64::<0>(x), k_lo));
    let p_hi: uint64x2_t = core::mem::transmute(vmull_p64(vgetq_lane_u64::<1>(x), k_hi));
    eor3_u64x2(p_lo, p_hi, y)
}

/// Folds `data` (`data.len() > 128`) via 4-way parallel 64-byte NEON-resident PMULL folding
/// (`pmull`/`pmull2` + SHA3 `eor3`), crossing to GPR only once at the end for `__crc32{,c}d`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn fold_blocks_pmull<'a>(seed: u32, data: &'a [u8], k: FoldConstants) -> (u64, u64, &'a [u8]) {
    use core::arch::aarch64::{veorq_u64, vgetq_lane_u64, vld1q_u8, vreinterpretq_u64_u8};

    let ptr = data.as_ptr();
    let len = data.len();

    let mut x0 = vreinterpretq_u64_u8(vld1q_u8(ptr));
    let mut x1 = vreinterpretq_u64_u8(vld1q_u8(ptr.add(16)));
    let mut x2 = vreinterpretq_u64_u8(vld1q_u8(ptr.add(32)));
    let mut x3 = vreinterpretq_u64_u8(vld1q_u8(ptr.add(48)));

    let seed_lanes: [u64; 2] = [(!seed) as u64, 0];
    let seed_vec = vreinterpretq_u64_u8(vld1q_u8(seed_lanes.as_ptr().cast::<u8>()));
    x0 = veorq_u64(x0, seed_vec);

    let mut off = 64usize;
    while off + 64 <= len {
        let y0 = vreinterpretq_u64_u8(vld1q_u8(ptr.add(off)));
        let y1 = vreinterpretq_u64_u8(vld1q_u8(ptr.add(off + 16)));
        let y2 = vreinterpretq_u64_u8(vld1q_u8(ptr.add(off + 32)));
        let y3 = vreinterpretq_u64_u8(vld1q_u8(ptr.add(off + 48)));

        x0 = fold_128_pmull_vec(x0, y0, k.k512_lo, k.k512_hi);
        x1 = fold_128_pmull_vec(x1, y1, k.k512_lo, k.k512_hi);
        x2 = fold_128_pmull_vec(x2, y2, k.k512_lo, k.k512_hi);
        x3 = fold_128_pmull_vec(x3, y3, k.k512_lo, k.k512_hi);
        off += 64;
    }

    // Fold 4x128-bit NEON lanes down to 1x128-bit accumulator.
    x1 = fold_128_pmull_vec(x0, x1, k.k128_lo, k.k128_hi);
    x2 = fold_128_pmull_vec(x1, x2, k.k128_lo, k.k128_hi);
    let mut acc = fold_128_pmull_vec(x2, x3, k.k128_lo, k.k128_hi);

    // Fold remaining 16-byte chunks.
    while off + 16 <= len {
        let y = vreinterpretq_u64_u8(vld1q_u8(ptr.add(off)));
        acc = fold_128_pmull_vec(acc, y, k.k128_lo, k.k128_hi);
        off += 16;
    }

    (vgetq_lane_u64::<0>(acc), vgetq_lane_u64::<1>(acc), &data[off..])
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn load_le_u64(ptr: *const u8) -> u64 {
    core::ptr::read_unaligned(ptr.cast::<u64>()).to_le()
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
#[inline]
unsafe fn crc32_ieee_aarch64_tail(mut crc: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32b, __crc32d, __crc32h, __crc32w};

    let ptr = data.as_ptr();
    let len = data.len();
    let mut i = 0usize;

    while i + 8 <= len {
        crc = __crc32d(crc, load_le_u64(ptr.add(i)));
        i += 8;
    }
    if i + 4 <= len {
        let chunk = core::ptr::read_unaligned(ptr.add(i).cast::<u32>()).to_le();
        crc = __crc32w(crc, chunk);
        i += 4;
    }
    if i + 2 <= len {
        let chunk = core::ptr::read_unaligned(ptr.add(i).cast::<u16>()).to_le();
        crc = __crc32h(crc, chunk);
        i += 2;
    }
    if i < len {
        crc = __crc32b(crc, *ptr.add(i));
    }
    crc
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
#[inline]
unsafe fn crc32c_aarch64_tail(mut crc: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

    let ptr = data.as_ptr();
    let len = data.len();
    let mut i = 0usize;

    while i + 8 <= len {
        crc = __crc32cd(crc, load_le_u64(ptr.add(i)));
        i += 8;
    }
    if i + 4 <= len {
        let chunk = core::ptr::read_unaligned(ptr.add(i).cast::<u32>()).to_le();
        crc = __crc32cw(crc, chunk);
        i += 4;
    }
    if i + 2 <= len {
        let chunk = core::ptr::read_unaligned(ptr.add(i).cast::<u16>()).to_le();
        crc = __crc32ch(crc, chunk);
        i += 2;
    }
    if i < len {
        crc = __crc32cb(crc, *ptr.add(i));
    }
    crc
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc32_aarch64_hw(seed: u32, data: &[u8]) -> u32 {
    !crc32_ieee_aarch64_tail(!seed, data)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc32c_aarch64_hw(seed: u32, data: &[u8]) -> u32 {
    !crc32c_aarch64_tail(!seed, data)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc", enable = "aes")]
unsafe fn crc32_aarch64_pmull(seed: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::__crc32d;
    let (acc_lo, acc_hi, tail) = fold_blocks_pmull(seed, data, CRC32_IEEE_FOLD);
    let mut crc = __crc32d(0, acc_lo);
    crc = __crc32d(crc, acc_hi);
    !crc32_ieee_aarch64_tail(crc, tail)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc", enable = "aes")]
unsafe fn crc32c_aarch64_pmull(seed: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::__crc32cd;
    let (acc_lo, acc_hi, tail) = fold_blocks_pmull(seed, data, CRC32C_FOLD);
    let mut crc = __crc32cd(0, acc_lo);
    crc = __crc32cd(crc, acc_hi);
    !crc32c_aarch64_tail(crc, tail)
}

// ---------------------------------------------------------------------------
// Zero-`core::fmt` stack IPv4 / IPv6 formatters
// ---------------------------------------------------------------------------

#[inline]
fn write_u8_dec(mut v: u8, out: &mut [u8], pos: &mut usize) {
    if v >= 100 {
        out[*pos] = b'0' + (v / 100);
        *pos += 1;
        v %= 100;
        out[*pos] = b'0' + (v / 10);
        *pos += 1;
        out[*pos] = b'0' + (v % 10);
        *pos += 1;
    } else if v >= 10 {
        out[*pos] = b'0' + (v / 10);
        *pos += 1;
        out[*pos] = b'0' + (v % 10);
        *pos += 1;
    } else {
        out[*pos] = b'0' + v;
        *pos += 1;
    }
}

/// Formats an IPv4 address into a 15-byte stack buffer with zero `core::fmt` overhead.
pub fn format_ipv4_stack(octets: [u8; 4], out: &mut [u8; 15]) -> &str {
    let mut pos = 0usize;
    for (i, &octet) in octets.iter().enumerate() {
        if i > 0 {
            out[pos] = b'.';
            pos += 1;
        }
        write_u8_dec(octet, out, &mut pos);
    }
    // SAFETY: Only ASCII digits and '.' were written into `out[..pos]`.
    unsafe { core::str::from_utf8_unchecked(&out[..pos]) }
}

#[inline]
fn write_u16_hex_minimal(v: u16, out: &mut [u8], pos: &mut usize) {
    if v == 0 {
        out[*pos] = b'0';
        *pos += 1;
        return;
    }
    let mut started = false;
    for shift in [12u32, 8, 4, 0] {
        let nib = ((v >> shift) & 0xF) as usize;
        if nib != 0 || started {
            out[*pos] = HEX_LOWER[nib];
            *pos += 1;
            started = true;
        }
    }
}

/// Formats an IPv6 address (8 big-endian 16-bit segments) into a 39-byte stack buffer
/// following RFC 5952 canonical zero-compression, with zero `core::fmt` overhead.
pub fn format_ipv6_stack(segments: [u16; 8], out: &mut [u8; 39]) -> &str {
    // Find longest run of >= 2 consecutive zeros (tie-break: leftmost).
    let mut best_start = 8usize;
    let mut best_len = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;

    for (i, &seg) in segments.iter().enumerate() {
        if seg == 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
            if cur_len > best_len && cur_len >= 2 {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }

    let mut pos = 0usize;
    let mut i = 0usize;
    while i < 8 {
        if best_len >= 2 && i == best_start {
            out[pos] = b':';
            out[pos + 1] = b':';
            pos += 2;
            i += best_len;
            continue;
        }
        if i > 0 && !(best_len >= 2 && i == best_start + best_len) {
            out[pos] = b':';
            pos += 1;
        }
        write_u16_hex_minimal(segments[i], out, &mut pos);
        i += 1;
    }

    // SAFETY: Only ASCII lowercase hex digits and ':' were written into `out[..pos]`.
    unsafe { core::str::from_utf8_unchecked(&out[..pos]) }
}

/// Convenience wrapper formatting a 16-byte network-order IPv6 address into a 39-byte stack buffer.
pub fn format_ipv6_bytes(bytes: [u8; 16], out: &mut [u8; 39]) -> &str {
    let mut segs = [0u16; 8];
    for i in 0..8 {
        segs[i] = u16::from_be_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
    }
    format_ipv6_stack(segs, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encode_decode_parity_and_validation() {
        let mut raw = [0u8; 67];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let mut hex_n = [0u8; 134];
        let mut hex_s = [0u8; 134];
        assert_eq!(hex_encode_neon(&raw, &mut hex_n), Some(134));
        assert_eq!(hex_encode_scalar(&raw, &mut hex_s), Some(134));
        assert_eq!(hex_n, hex_s);

        let mut dec_n = [0u8; 67];
        let mut dec_s = [0u8; 67];
        assert_eq!(hex_decode_neon(&hex_n, &mut dec_n), Some(67));
        assert_eq!(hex_decode_scalar(&hex_s, &mut dec_s), Some(67));
        assert_eq!(dec_n, raw);
        assert_eq!(dec_s, raw);

        // Mixed case
        let mut out4 = [0u8; 4];
        assert_eq!(hex_decode_neon(b"DeAdBeEf", &mut out4), Some(4));
        assert_eq!(out4, [0xDE, 0xAD, 0xBE, 0xEF]);

        // Odd length and invalid hex rejected
        assert_eq!(hex_decode_neon(b"abc", &mut out4), None);
        assert_eq!(hex_decode_neon(b"0g", &mut out4), None);
        assert_eq!(hex_decode_neon(b"00ZZ", &mut out4), None);
    }

    #[test]
    fn bcd_imsi_parity_and_edge_cases() {
        // 15-digit IMSI "510101234567890" (odd: bcd_len=8, byte1=(5<<4)|0x09=0x59)
        let ef_imsi_15 = [0x08, 0x59, 0x01, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09];
        let mut out_n = [0u8; 16];
        let mut out_s = [0u8; 16];
        let n = bcd_decode_imsi_neon(&ef_imsi_15, &mut out_n).unwrap();
        let s = bcd_decode_imsi_scalar(&ef_imsi_15, &mut out_s).unwrap();
        assert_eq!(n, 15);
        assert_eq!(s, 15);
        assert_eq!(&out_n[..n], b"510101234567890");
        assert_eq!(&out_s[..s], b"510101234567890");

        // 14-digit IMSI "51010123456789" (even: bcd_len=8, byte1=(5<<4)|0x01=0x51, last hi=0xF)
        let ef_imsi_14 = [0x08, 0x51, 0x01, 0x01, 0x21, 0x43, 0x65, 0x87, 0xF9];
        let n14 = bcd_decode_imsi_neon(&ef_imsi_14, &mut out_n).unwrap();
        let s14 = bcd_decode_imsi_scalar(&ef_imsi_14, &mut out_s).unwrap();
        assert_eq!(n14, 14);
        assert_eq!(s14, 14);
        assert_eq!(&out_n[..n14], b"51010123456789");
        assert_eq!(&out_s[..s14], b"51010123456789");

        // Reject bcd_len == 1 && !odd_digits cleanly in both scalar and NEON
        let bad_even_len1 = [0x01, 0x51];
        assert_eq!(bcd_decode_imsi_scalar(&bad_even_len1, &mut out_s), None);
        assert_eq!(bcd_decode_imsi_neon(&bad_even_len1, &mut out_n), None);

        // Valid bcd_len == 1 && odd_digits -> 1 digit
        let ok_odd_len1 = [0x01, 0x79];
        assert_eq!(bcd_decode_imsi_scalar(&ok_odd_len1, &mut out_s), Some(1));
        assert_eq!(bcd_decode_imsi_neon(&ok_odd_len1, &mut out_n), Some(1));
        assert_eq!(out_n[0], b'7');
        assert_eq!(out_s[0], b'7');

        // Reject missing 0xF filler on even-length IMSI
        let bad_no_filler = [0x02, 0x51, 0x12];
        assert_eq!(bcd_decode_imsi_scalar(&bad_no_filler, &mut out_s), None);
        assert_eq!(bcd_decode_imsi_neon(&bad_no_filler, &mut out_n), None);
    }

    #[test]
    fn bcd_iccid_parity_and_filler_strip() {
        // 19-digit ICCID "8962101234567890123" + trailing 0xF filler
        let ef_iccid = [0x98, 0x26, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3];
        let mut out_n = [0u8; 20];
        let mut out_s = [0u8; 20];
        let n = bcd_decode_iccid_neon(&ef_iccid, &mut out_n).unwrap();
        let s = bcd_decode_iccid_scalar(&ef_iccid, &mut out_s).unwrap();
        assert_eq!(n, 19);
        assert_eq!(s, 19);
        assert_eq!(&out_n[..n], b"8962101234567890123");
        assert_eq!(&out_s[..s], b"8962101234567890123");

        // Reject embedded 0xF before trailing digits
        let bad_mid_f = [0x98, 0xF6, 0x01];
        assert_eq!(bcd_decode_iccid_scalar(&bad_mid_f, &mut out_s), None);
        assert_eq!(bcd_decode_iccid_neon(&bad_mid_f, &mut out_n), None);

        // Reject invalid nibble 0xA
        let bad_hex = [0x98, 0xA6];
        assert_eq!(bcd_decode_iccid_scalar(&bad_hex, &mut out_s), None);
        assert_eq!(bcd_decode_iccid_neon(&bad_hex, &mut out_n), None);
    }

    #[test]
    fn trim_ascii_label_preserves_spaces_while_trim_id_rejects_them() {
        assert_eq!(trim_ascii_label(b"  Telkomsel 5G \r\n"), Some(b"Telkomsel 5G".as_slice()));
        assert_eq!(trim_ascii_id(b"  Telkomsel 5G \r\n"), None);
        assert_eq!(trim_ascii_id(b"\t 51010 \n"), Some(b"51010".as_slice()));

        // Both reject 0x7F DEL and internal control chars
        assert_eq!(trim_ascii_id(b"abc\x7fdef"), None);
        assert_eq!(trim_ascii_label(b"abc\x7fdef"), None);
        assert_eq!(trim_ascii_id(b"abc\x01def"), None);
        assert_eq!(trim_ascii_label(b"abc\x01def"), None);
        assert_eq!(trim_ascii_label(b"abc\tdef"), None);
    }

    #[test]
    fn crc32_ieee_matches_standard_vector_and_chaining() {
        assert_eq!(crc32_scalar(0, b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_hw(0, b"123456789"), 0xCBF4_3926);

        let part1 = crc32_hw(0, b"1234");
        let combined = crc32_hw(part1, b"56789");
        assert_eq!(combined, 0xCBF4_3926);

        assert_eq!(crc32_hw(0x1234_5678, b""), 0x1234_5678);
    }

    #[test]
    fn crc32c_matches_standard_castagnoli_vector() {
        assert_eq!(crc32c_scalar(0, b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_hw(0, b"123456789"), 0xE306_9283);

        // Chained incremental CRC32C matches single-shot
        let part1 = crc32c_hw(0, b"1234");
        let combined = crc32c_hw(part1, b"56789");
        assert_eq!(combined, 0xE306_9283);

        // Empty input preserves seed
        assert_eq!(crc32c_hw(0x1234_5678, b""), 0x1234_5678);
    }

    #[test]
    fn crc32_and_crc32c_pmull_folding_parity_across_lengths() {
        fn clmul64(a: u64, b: u64) -> u128 {
            let mut res = 0u128;
            let a128 = a as u128;
            for i in 0..64 {
                if ((b >> i) & 1) != 0 {
                    res ^= a128 << i;
                }
            }
            res
        }

        fn fold_128_sw(lo: u64, hi: u64, k_lo: u64, k_hi: u64) -> (u64, u64) {
            let p = clmul64(lo, k_lo) ^ clmul64(hi, k_hi);
            (p as u64, (p >> 64) as u64)
        }

        fn load128(slice: &[u8]) -> (u64, u64) {
            let lo = u64::from_le_bytes(slice[0..8].try_into().unwrap());
            let hi = u64::from_le_bytes(slice[8..16].try_into().unwrap());
            (lo, hi)
        }

        fn crc_pmull_sw(seed: u32, data: &[u8], k: FoldConstants, table: &[u32; 256]) -> u32 {
            assert!(data.len() > PMULL_FOLD_THRESHOLD);
            let (mut x0_lo, mut x0_hi) = load128(&data[0..16]);
            let (mut x1_lo, mut x1_hi) = load128(&data[16..32]);
            let (mut x2_lo, mut x2_hi) = load128(&data[32..48]);
            let (mut x3_lo, mut x3_hi) = load128(&data[48..64]);
            x0_lo ^= (!seed) as u64;

            let mut off = 64usize;
            while off + 64 <= data.len() {
                let (y0_lo, y0_hi) = load128(&data[off..off + 16]);
                let (y1_lo, y1_hi) = load128(&data[off + 16..off + 32]);
                let (y2_lo, y2_hi) = load128(&data[off + 32..off + 48]);
                let (y3_lo, y3_hi) = load128(&data[off + 48..off + 64]);
                let (f0_lo, f0_hi) = fold_128_sw(x0_lo, x0_hi, k.k512_lo, k.k512_hi);
                let (f1_lo, f1_hi) = fold_128_sw(x1_lo, x1_hi, k.k512_lo, k.k512_hi);
                let (f2_lo, f2_hi) = fold_128_sw(x2_lo, x2_hi, k.k512_lo, k.k512_hi);
                let (f3_lo, f3_hi) = fold_128_sw(x3_lo, x3_hi, k.k512_lo, k.k512_hi);
                x0_lo = f0_lo ^ y0_lo;
                x0_hi = f0_hi ^ y0_hi;
                x1_lo = f1_lo ^ y1_lo;
                x1_hi = f1_hi ^ y1_hi;
                x2_lo = f2_lo ^ y2_lo;
                x2_hi = f2_hi ^ y2_hi;
                x3_lo = f3_lo ^ y3_lo;
                x3_hi = f3_hi ^ y3_hi;
                off += 64;
            }

            let (f_lo, f_hi) = fold_128_sw(x0_lo, x0_hi, k.k128_lo, k.k128_hi);
            x1_lo ^= f_lo;
            x1_hi ^= f_hi;
            let (f_lo, f_hi) = fold_128_sw(x1_lo, x1_hi, k.k128_lo, k.k128_hi);
            x2_lo ^= f_lo;
            x2_hi ^= f_hi;
            let (f_lo, f_hi) = fold_128_sw(x2_lo, x2_hi, k.k128_lo, k.k128_hi);
            let mut acc_lo = x3_lo ^ f_lo;
            let mut acc_hi = x3_hi ^ f_hi;

            while off + 16 <= data.len() {
                let (y_lo, y_hi) = load128(&data[off..off + 16]);
                let (f_lo, f_hi) = fold_128_sw(acc_lo, acc_hi, k.k128_lo, k.k128_hi);
                acc_lo = f_lo ^ y_lo;
                acc_hi = f_hi ^ y_hi;
                off += 16;
            }

            let mut reduced = [0u8; 16];
            reduced[0..8].copy_from_slice(&acc_lo.to_le_bytes());
            reduced[8..16].copy_from_slice(&acc_hi.to_le_bytes());
            // Equivalent to `__crc32d(0, acc_lo)` then `__crc32d(crc, acc_hi)` then tail.
            let mid = crc32_scalar_with_table(!0, &reduced, table);
            crc32_scalar_with_table(mid, &data[off..], table)
        }

        let mut buf = [0u8; 1025];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(53).wrapping_add(17);
        }

        for &len in &[0usize, 1, 7, 15, 16, 63, 64, 65, 79, 80, 96, 127, 128, 129, 255, 256, 513, 1025] {
            let slice = &buf[..len];
            for &seed in &[0u32, 0x1234_5678, 0xFFFF_FFFF] {
                let ieee_s = crc32_scalar(seed, slice);
                assert_eq!(crc32_hw(seed, slice), ieee_s);

                let c_s = crc32c_scalar(seed, slice);
                assert_eq!(crc32c_hw(seed, slice), c_s);

                if len > PMULL_FOLD_THRESHOLD {
                    assert_eq!(crc_pmull_sw(seed, slice, CRC32_IEEE_FOLD, &CRC32_IEEE_TABLE), ieee_s);
                    assert_eq!(crc_pmull_sw(seed, slice, CRC32C_FOLD, &CRC32C_TABLE), c_s);
                }
            }
        }

        // Chained large buffer split across PMULL threshold.
        let p1 = crc32_hw(0, &buf[..333]);
        assert_eq!(crc32_hw(p1, &buf[333..]), crc32_scalar(0, &buf));
        let c1 = crc32c_hw(0, &buf[..333]);
        assert_eq!(crc32c_hw(c1, &buf[333..]), crc32c_scalar(0, &buf));
    }

    #[test]
    fn format_ipv4_and_ipv6_stack_rfc5952() {
        let mut v4 = [0u8; 15];
        assert_eq!(format_ipv4_stack([0, 0, 0, 0], &mut v4), "0.0.0.0");
        assert_eq!(format_ipv4_stack([192, 168, 1, 42], &mut v4), "192.168.1.42");
        assert_eq!(format_ipv4_stack([255, 255, 255, 255], &mut v4), "255.255.255.255");

        let mut v6 = [0u8; 39];
        assert_eq!(format_ipv6_stack([0; 8], &mut v6), "::");
        assert_eq!(format_ipv6_stack([0, 0, 0, 0, 0, 0, 0, 1], &mut v6), "::1");
        assert_eq!(
            format_ipv6_stack([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1], &mut v6),
            "2001:db8::1"
        );
        assert_eq!(
            format_ipv6_stack([0x2001, 0x0db8, 0, 1, 0, 0, 0, 1], &mut v6),
            "2001:db8:0:1::1"
        );
        assert_eq!(
            format_ipv6_stack([0xfe80, 0, 0, 0, 0x0202, 0xb3ff, 0xfe1e, 0x8329], &mut v6),
            "fe80::202:b3ff:fe1e:8329"
        );
        assert_eq!(
            format_ipv6_stack([0xffff; 8], &mut v6),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        );

        let bytes = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        ];
        assert_eq!(format_ipv6_bytes(bytes, &mut v6), "2001:db8::2");
    }
}
