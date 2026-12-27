// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARM64 NEON128 + scalar parity-tested hot kernels for `libdsutils_yasvara`:
//! - `ds_memset`: NEON128 64B/16B unrolled fill/zero
//! - `mac_addr_pton`: NEON128 `vld1q_u8` vectorized hex/delimiter validation & nibble pack
//! - `mac_addr_ntop`: NEON128 `vqtbl1q_u8` branchless hex formatter + `vst1q_u8`
//! - `popcount_u32`: single-instruction ARM64 `cnt` popcount via `u32::count_ones()`

/// Single-instruction ARM64 `cnt` popcount (`fmov` + `cnt` + `addv` + `umov`).
#[inline]
pub const fn popcount_u32(val: u32) -> i32 {
    val.count_ones() as i32
}

/// Branchless ASCII hex digit to nibble (`0..15`), or `-1` on invalid byte.
#[inline]
pub const fn hex_to_dec_scalar(b: u8) -> i32 {
    let d = b.wrapping_sub(b'0');
    if d < 10 {
        return d as i32;
    }
    let lo = (b | 0x20).wrapping_sub(b'a');
    if lo < 6 {
        return (lo + 10) as i32;
    }
    -1
}

/// Scalar reference implementation of `ds_memset` (fill `len` bytes at `dst` with `val`).
#[inline]
pub unsafe fn ds_memset_scalar(dst: *mut u8, val: u8, len: usize) {
    let mut i = 0usize;
    let word = u64::from_ne_bytes([val; 8]);
    while i + 8 <= len {
        core::ptr::write_unaligned(dst.add(i) as *mut u64, word);
        i += 8;
    }
    while i < len {
        *dst.add(i) = val;
        i += 1;
    }
}

/// ARM64 NEON128 unrolled 64B/16B `ds_memset` fill/zero.
#[cfg(target_arch = "aarch64")]
#[inline]
pub unsafe fn ds_memset_neon(dst: *mut u8, val: u8, len: usize) {
    use core::arch::aarch64::{vdupq_n_u8, vst1q_u8};

    let v = vdupq_n_u8(val);
    let mut offset = 0usize;
    while offset + 64 <= len {
        vst1q_u8(dst.add(offset), v);
        vst1q_u8(dst.add(offset + 16), v);
        vst1q_u8(dst.add(offset + 32), v);
        vst1q_u8(dst.add(offset + 48), v);
        offset += 64;
    }
    while offset + 16 <= len {
        vst1q_u8(dst.add(offset), v);
        offset += 16;
    }
    if offset < len {
        ds_memset_scalar(dst.add(offset), val, len - offset);
    }
}

/// Architecture-dispatched `ds_memset` (NEON128 on AArch64, 64-bit scalar fallback elsewhere).
#[inline]
pub unsafe fn ds_memset(dst: *mut u8, val: u8, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        ds_memset_neon(dst, val, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        ds_memset_scalar(dst, val, len);
    }
}

/// Scalar reference implementation of 17-byte MAC address parser.
/// Rejects invalid hex digits, delimiters other than `':'`/`'-'`, and all-zero MAC.
#[inline]
pub fn mac_addr_pton_scalar(bytes: &[u8; 17]) -> Option<[u8; 6]> {
    for &sep_idx in &[2usize, 5, 8, 11, 14] {
        let s = bytes[sep_idx];
        if s != b':' && s != b'-' {
            return None;
        }
    }

    let mut mac = [0u8; 6];
    let mut or_acc = 0u8;
    let mut i = 0usize;
    while i < 6 {
        let hi = hex_to_dec_scalar(bytes[i * 3]);
        let lo = hex_to_dec_scalar(bytes[i * 3 + 1]);
        if hi < 0 || lo < 0 {
            return None;
        }
        let b = ((hi as u8) << 4) | (lo as u8);
        mac[i] = b;
        or_acc |= b;
        i += 1;
    }

    // Ghidra-verified quirk: reject all-zero MAC (`00:00:00:00:00:00`).
    if or_acc == 0 {
        return None;
    }
    Some(mac)
}

/// ARM64 NEON128 branchless 16-byte vectorized MAC address parser (`vld1q_u8` + `vqtbl1q_u8`).
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn mac_addr_pton_neon(bytes: &[u8; 17]) -> Option<[u8; 6]> {
    use core::arch::aarch64::{
        vaddq_u8, vbslq_u8, vceqq_u8, vcltq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8, vorrq_u8,
        vqtbl1q_u8, vshlq_n_u8, vst1q_u8, vsubq_u8,
    };

    const SEP_POS: [u8; 16] = [
        0x00, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00, 0xFF,
        0x00,
    ];
    const HI_IDX: [u8; 16] = [0, 3, 6, 9, 12, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16];
    const LO_IDX: [u8; 16] = [1, 4, 7, 10, 13, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16];

    let n16 = hex_to_dec_scalar(bytes[16]);
    if n16 < 0 {
        return None;
    }

    unsafe {
        let v = vld1q_u8(bytes.as_ptr());

        // Delimiter validation across lanes {2, 5, 8, 11, 14}: ':' or '-'
        let is_colon = vceqq_u8(v, vdupq_n_u8(b':'));
        let is_dash = vceqq_u8(v, vdupq_n_u8(b'-'));
        let is_sep = vorrq_u8(is_colon, is_dash);

        // Vectorized hex validation & nibble decode across all 16 lanes simultaneously:
        let dec = vsubq_u8(v, vdupq_n_u8(b'0'));
        let is_dec = vcltq_u8(dec, vdupq_n_u8(10));

        let lower = vorrq_u8(v, vdupq_n_u8(0x20));
        let alpha = vsubq_u8(lower, vdupq_n_u8(b'a'));
        let is_alpha = vcltq_u8(alpha, vdupq_n_u8(6));

        let is_hex = vorrq_u8(is_dec, is_alpha);
        let sep_mask = vld1q_u8(SEP_POS.as_ptr());
        let lane_ok = vbslq_u8(sep_mask, is_sep, is_hex);

        // Every lane 0..15 must be 0xFF.
        if vminvq_u8(lane_ok) != 0xFF {
            return None;
        }

        // Branchless nibble value selection per lane.
        let alpha_val = vaddq_u8(alpha, vdupq_n_u8(10));
        let nibbles = vbslq_u8(is_dec, dec, alpha_val);

        // Pack 6 high nibbles and 5 low nibbles via vqtbl1q_u8.
        let hi = vqtbl1q_u8(nibbles, vld1q_u8(HI_IDX.as_ptr()));
        let lo = vqtbl1q_u8(nibbles, vld1q_u8(LO_IDX.as_ptr()));
        let packed = vorrq_u8(vshlq_n_u8::<4>(hi), lo);

        let mut tmp = [0u8; 16];
        vst1q_u8(tmp.as_mut_ptr(), packed);
        tmp[5] |= n16 as u8;

        let mac = [tmp[0], tmp[1], tmp[2], tmp[3], tmp[4], tmp[5]];
        if (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0 {
            return None;
        }
        Some(mac)
    }
}

/// Architecture-dispatched 17-byte MAC address parser.
#[inline]
pub fn mac_addr_pton(bytes: &[u8; 17]) -> Option<[u8; 6]> {
    #[cfg(target_arch = "aarch64")]
    {
        mac_addr_pton_neon(bytes)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        mac_addr_pton_scalar(bytes)
    }
}

/// Scalar reference implementation of `ds_mac_addr_ntop` (`"%02x:%02x:%02x:%02x:%02x:%02x"`).
#[inline]
pub fn mac_addr_ntop_scalar(mac: &[u8; 6], out: &mut [u8; 18]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0usize;
    while i < 6 {
        let b = mac[i];
        out[i * 3] = HEX[(b >> 4) as usize];
        out[i * 3 + 1] = HEX[(b & 0x0F) as usize];
        if i < 5 {
            out[i * 3 + 2] = b':';
        }
        i += 1;
    }
    out[17] = 0;
}

/// ARM64 NEON128 branchless `vqtbl1q_u8` MAC address formatter (`vst1q_u8` 16B store).
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn mac_addr_ntop_neon(mac: &[u8; 6], out: &mut [u8; 18]) {
    use core::arch::aarch64::{
        vand_u8, vcombine_u8, vdup_n_u8, vgetq_lane_u8, vld1_u8, vld1q_u8, vorrq_u8, vqtbl1q_u8,
        vshr_n_u8, vst1q_u8, vzip1q_u8,
    };

    const HEX_LUT: [u8; 16] = *b"0123456789abcdef";
    const PERM: [u8; 16] = [
        0, 1, 0xFF, 2, 3, 0xFF, 4, 5, 0xFF, 6, 7, 0xFF, 8, 9, 0xFF, 10,
    ];
    const COLONS: [u8; 16] = [
        0, 0, b':', 0, 0, b':', 0, 0, b':', 0, 0, b':', 0, 0, b':', 0,
    ];

    let raw_bytes = [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0];
    unsafe {
        let raw8 = vld1_u8(raw_bytes.as_ptr());
        let hi = vshr_n_u8::<4>(raw8);
        let lo = vand_u8(raw8, vdup_n_u8(0x0F));
        let interleaved = vzip1q_u8(vcombine_u8(hi, hi), vcombine_u8(lo, lo));
        let ascii = vqtbl1q_u8(vld1q_u8(HEX_LUT.as_ptr()), interleaved);
        let formatted = vorrq_u8(
            vqtbl1q_u8(ascii, vld1q_u8(PERM.as_ptr())),
            vld1q_u8(COLONS.as_ptr()),
        );
        vst1q_u8(out.as_mut_ptr(), formatted);
        out[16] = vgetq_lane_u8::<11>(ascii);
        out[17] = 0;
    }
}

/// Architecture-dispatched MAC formatter (`"%02x:%02x:%02x:%02x:%02x:%02x"`).
#[inline]
pub fn mac_addr_ntop(mac: &[u8; 6], out: &mut [u8; 18]) {
    #[cfg(target_arch = "aarch64")]
    {
        mac_addr_ntop_neon(mac, out);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        mac_addr_ntop_scalar(mac, out);
    }
}
