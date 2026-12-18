// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Tempel NFC engine.
//!
//! Zero external crates (`core`/`std` only), deterministic, zero-allocation hot paths for
//! NCI 2.0 Listen-A/B/F encoding, hardware `2F 45` 40-key MIFARE batching, Type-4A NDEF /
//! scripted APDU HCE responding, card classification, `.mct`/`.nfc`/`.bin` dump codecs,
//! Indonesian e-Money read-only decoding, multi-tech physical card writing (Gen2/CUID/FUID,
//! Gen3 APDU, Gen4 Ultimate Magic, NTAG/Ultralight, NFC-V, FeliCa Lite-S), and binary vault
//! persistence with auto-revert policy.

pub mod apdu;
pub mod nci;
pub mod tag;
pub mod vault;

/// IEEE 802.3 CRC-32 (polynomial `0xEDB88320`, reflected), delegated to `yasvara_hw::simd::crc32_hw`.
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    yasvara_hw::simd::crc32_hw(0, data)
}

/// ISO 14443-3A 4-byte UID Block Check Character (XOR of all 4 UID bytes).
#[inline]
pub const fn bcc_uid4(uid: [u8; 4]) -> u8 {
    uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
}

/// Decodes hex string (ignoring ASCII whitespace, `:`, and `-`) directly into `out`.
/// Returns number of bytes written, or `None` on invalid nibble, odd nibble count, or overflow.
pub fn hex_decode_into(input: &str, out: &mut [u8]) -> Option<usize> {
    let mut n = 0usize;
    let mut hi: Option<u8> = None;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b':' || b == b'-' {
            continue;
        }
        let nib = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        if let Some(h) = hi.take() {
            if n >= out.len() {
                return None;
            }
            out[n] = (h << 4) | nib;
            n += 1;
        } else {
            hi = Some(nib);
        }
    }
    if hi.is_some() {
        return None;
    }
    Some(n)
}

/// Allocates and decodes a hex string (tolerates spaces, colons, hyphens).
pub fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; input.len() / 2 + 1];
    let len = hex_decode_into(input, &mut buf)?;
    buf.truncate(len);
    Some(buf)
}

/// Encodes `bytes` as uppercase hex into `out` (needs `bytes.len() * 2` bytes).
pub fn hex_encode_into(bytes: &[u8], out: &mut [u8]) -> usize {
    const LUT: &[u8; 16] = b"0123456789ABCDEF";
    let count = bytes.len().min(out.len() / 2);
    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    {
        // Safety: NEON is mandatory on AArch64; `i + 16 <= count` guarantees
        // `bytes[i..i+16]` and `out[i*2..i*2+32]` are strictly in bounds.
        unsafe {
            use core::arch::aarch64::{
                vandq_u8, vdupq_n_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8, vzip1q_u8,
                vzip2q_u8,
            };
            let lut = vld1q_u8(LUT.as_ptr());
            let mask = vdupq_n_u8(0x0F);
            while i + 16 <= count {
                let v = vld1q_u8(bytes.as_ptr().add(i));
                let hi = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v));
                let lo = vqtbl1q_u8(lut, vandq_u8(v, mask));
                let out_ptr = out.as_mut_ptr().add(i * 2);
                vst1q_u8(out_ptr, vzip1q_u8(hi, lo));
                vst1q_u8(out_ptr.add(16), vzip2q_u8(hi, lo));
                i += 16;
            }
        }
    }

    while i < count {
        let b = bytes[i];
        out[i * 2] = LUT[(b >> 4) as usize];
        out[i * 2 + 1] = LUT[(b & 0x0F) as usize];
        i += 1;
    }
    count * 2
}

/// Uppercase hex string helper.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut buf = vec![0u8; bytes.len() * 2];
    hex_encode_into(bytes, &mut buf);
    // Safety: LUT contains strictly ASCII bytes.
    unsafe { String::from_utf8_unchecked(buf) }
}

/// Uppercase colon-separated hex string (e.g. `DE:AD:BE:EF`) for UI display.
pub fn hex_encode_colon(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    const LUT: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(bytes.len() * 3 - 1);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(b':');
        }
        out.push(LUT[(b >> 4) as usize]);
        out.push(LUT[(b & 0x0F) as usize]);
    }
    unsafe { String::from_utf8_unchecked(out) }
}
