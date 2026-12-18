// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! AArch64 hardware-accelerated AES-128-CTR (`vaeseq_u8`/`vaesmcq_u8`) and SHA-256
//! (`vsha256hq_u32`/`vsha256h2q_u32`/`vsha256su0q_u32`/`vsha256su1q_u32`) primitives
//! with runtime capability dispatch and parity-tested scalar fallbacks.

// ---------------------------------------------------------------------------
// AES-128-CTR (FIPS-197 / NIST SP 800-38A / RFC 3711 SRTP)
// ---------------------------------------------------------------------------

/// FIPS-197 AES forward S-box.
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Constant-time AArch64 HW AES-128 key expansion using `vaeseq_u8` (zero S-box table lookups).
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn expand_aes128_key_aarch64_hw(key: &[u8; 16]) -> [[u8; 16]; 11] {
    use core::arch::aarch64::{
        vaeseq_u8, vdupq_n_u32, vdupq_n_u8, vgetq_lane_u32, vreinterpretq_u32_u8,
        vreinterpretq_u8_u32,
    };

    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    let zero = vdupq_n_u8(0);

    let mut w0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
    let mut w1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
    let mut w2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
    let mut w3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);

    for r in 1..=10 {
        // Replicating `w3` across all 4 columns makes ShiftRows inside `vaeseq_u8` a no-op,
        // yielding pure constant-time HW `SubWord(w3)` in every 32-bit lane.
        let sub_vec = vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w3)), zero);
        let sub_w3 = vgetq_lane_u32::<0>(vreinterpretq_u32_u8(sub_vec));
        let temp = sub_w3.rotate_right(8) ^ (AES_RCON[r - 1] as u32);

        w0 ^= temp;
        w1 ^= w0;
        w2 ^= w1;
        w3 ^= w2;

        let mut next = [0u8; 16];
        next[0..4].copy_from_slice(&w0.to_le_bytes());
        next[4..8].copy_from_slice(&w1.to_le_bytes());
        next[8..12].copy_from_slice(&w2.to_le_bytes());
        next[12..16].copy_from_slice(&w3.to_le_bytes());
        rk[r] = next;
    }
    rk
}

/// Expands a 128-bit AES key into 11 round keys.
/// Uses constant-time HW `vaeseq_u8` on AArch64 when AES CE is available.
fn expand_aes128_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
    {
        // SAFETY: `aes` target feature is enabled at compile time.
        unsafe { expand_aes128_key_aarch64_hw(key) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
    {
        #[cfg(target_arch = "aarch64")]
        if crate::caps::has_aes() {
            // SAFETY: Runtime `HWCAP_AES` verified via `getauxval`.
            return unsafe { expand_aes128_key_aarch64_hw(key) };
        }
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;

        for r in 1..=10 {
            let prev = rk[r - 1];
            let mut next = [0u8; 16];

            // RotWord + SubWord + Rcon on the last 4 bytes of previous round key.
            next[0] = prev[0] ^ AES_SBOX[prev[13] as usize] ^ AES_RCON[r - 1];
            next[1] = prev[1] ^ AES_SBOX[prev[14] as usize];
            next[2] = prev[2] ^ AES_SBOX[prev[15] as usize];
            next[3] = prev[3] ^ AES_SBOX[prev[12] as usize];

            for i in 4..16 {
                next[i] = prev[i] ^ next[i - 4];
            }
            rk[r] = next;
        }
        rk
    }
}

#[inline(always)]
const fn xtime(b: u8) -> u8 {
    let hi = (b >> 7) & 1;
    (b << 1) ^ (hi.wrapping_neg() & 0x1b)
}

/// Scalar FIPS-197 AES-128 single-block encryption.
fn aes128_encrypt_block_scalar(rk: &[[u8; 16]; 11], input: [u8; 16]) -> [u8; 16] {
    let mut s = input;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }

    for round in 1..=10 {
        // SubBytes
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }

        // ShiftRows (column-major 4x4 state)
        let t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;

        s.swap(2, 10);
        s.swap(6, 14);

        let t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;

        // MixColumns (rounds 1..=9)
        if round < 10 {
            for col in 0..4 {
                let idx = col * 4;
                let a0 = s[idx];
                let a1 = s[idx + 1];
                let a2 = s[idx + 2];
                let a3 = s[idx + 3];
                let xor_all = a0 ^ a1 ^ a2 ^ a3;
                s[idx] = a0 ^ xor_all ^ xtime(a0 ^ a1);
                s[idx + 1] = a1 ^ xor_all ^ xtime(a1 ^ a2);
                s[idx + 2] = a2 ^ xor_all ^ xtime(a2 ^ a3);
                s[idx + 3] = a3 ^ xor_all ^ xtime(a3 ^ a0);
            }
        }

        // AddRoundKey
        for i in 0..16 {
            s[i] ^= rk[round][i];
        }
    }

    s
}

/// Scalar AES-128-CTR in-place XOR using a 128-bit big-endian counter initialized to `iv`.
pub fn aes128_ctr_xor_scalar(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    let rk = expand_aes128_key(key);
    let mut ctr = u128::from_be_bytes(*iv);

    for chunk in data.chunks_mut(16) {
        let ks = aes128_encrypt_block_scalar(&rk, ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        for (d, &k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
    }
}

/// Hardware-accelerated AES-128-CTR in-place XOR (`vaeseq_u8`/`vaesmcq_u8`) with runtime
/// capability dispatch and scalar fallback.
///
/// Counter increments as a 128-bit big-endian integer starting from `iv`.
pub fn aes128_ctr_xor(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
    {
        // SAFETY: `aes` target feature is statically enabled at compile time.
        unsafe {
            aes128_ctr_xor_aarch64_hw(key, iv, data);
        }
        return;
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "aes")))]
    {
        if crate::caps::CpuCaps::detect().aes {
            // SAFETY: Runtime auxv `HWCAP_AES` verified above.
            unsafe {
                aes128_ctr_xor_aarch64_hw(key, iv, data);
            }
            return;
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "aes")))]
    {
        aes128_ctr_xor_scalar(key, iv, data);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn aes128_ctr_xor_aarch64_hw(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    use core::arch::aarch64::{vaeseq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8};

    let rk_bytes = expand_aes128_key(key);
    let rk = [
        vld1q_u8(rk_bytes[0].as_ptr()),
        vld1q_u8(rk_bytes[1].as_ptr()),
        vld1q_u8(rk_bytes[2].as_ptr()),
        vld1q_u8(rk_bytes[3].as_ptr()),
        vld1q_u8(rk_bytes[4].as_ptr()),
        vld1q_u8(rk_bytes[5].as_ptr()),
        vld1q_u8(rk_bytes[6].as_ptr()),
        vld1q_u8(rk_bytes[7].as_ptr()),
        vld1q_u8(rk_bytes[8].as_ptr()),
        vld1q_u8(rk_bytes[9].as_ptr()),
        vld1q_u8(rk_bytes[10].as_ptr()),
    ];

    let mut ctr = u128::from_be_bytes(*iv);
    let len = data.len();
    let ptr = data.as_mut_ptr();
    let mut i = 0usize;

    // 8-block (128-byte) pipelined AES-CTR loop to saturate Cortex-X4 & Cortex-A720 crypto pipes.
    while i + 128 <= len {
        let c0 = ctr.to_be_bytes();
        let c1 = ctr.wrapping_add(1).to_be_bytes();
        let c2 = ctr.wrapping_add(2).to_be_bytes();
        let c3 = ctr.wrapping_add(3).to_be_bytes();
        let c4 = ctr.wrapping_add(4).to_be_bytes();
        let c5 = ctr.wrapping_add(5).to_be_bytes();
        let c6 = ctr.wrapping_add(6).to_be_bytes();
        let c7 = ctr.wrapping_add(7).to_be_bytes();
        ctr = ctr.wrapping_add(8);

        let mut b0 = vld1q_u8(c0.as_ptr());
        let mut b1 = vld1q_u8(c1.as_ptr());
        let mut b2 = vld1q_u8(c2.as_ptr());
        let mut b3 = vld1q_u8(c3.as_ptr());
        let mut b4 = vld1q_u8(c4.as_ptr());
        let mut b5 = vld1q_u8(c5.as_ptr());
        let mut b6 = vld1q_u8(c6.as_ptr());
        let mut b7 = vld1q_u8(c7.as_ptr());

        for &k in &rk[..9] {
            b0 = vaesmcq_u8(vaeseq_u8(b0, k));
            b1 = vaesmcq_u8(vaeseq_u8(b1, k));
            b2 = vaesmcq_u8(vaeseq_u8(b2, k));
            b3 = vaesmcq_u8(vaeseq_u8(b3, k));
            b4 = vaesmcq_u8(vaeseq_u8(b4, k));
            b5 = vaesmcq_u8(vaeseq_u8(b5, k));
            b6 = vaesmcq_u8(vaeseq_u8(b6, k));
            b7 = vaesmcq_u8(vaeseq_u8(b7, k));
        }
        b0 = veorq_u8(vaeseq_u8(b0, rk[9]), rk[10]);
        b1 = veorq_u8(vaeseq_u8(b1, rk[9]), rk[10]);
        b2 = veorq_u8(vaeseq_u8(b2, rk[9]), rk[10]);
        b3 = veorq_u8(vaeseq_u8(b3, rk[9]), rk[10]);
        b4 = veorq_u8(vaeseq_u8(b4, rk[9]), rk[10]);
        b5 = veorq_u8(vaeseq_u8(b5, rk[9]), rk[10]);
        b6 = veorq_u8(vaeseq_u8(b6, rk[9]), rk[10]);
        b7 = veorq_u8(vaeseq_u8(b7, rk[9]), rk[10]);

        vst1q_u8(ptr.add(i), veorq_u8(vld1q_u8(ptr.add(i)), b0));
        vst1q_u8(ptr.add(i + 16), veorq_u8(vld1q_u8(ptr.add(i + 16)), b1));
        vst1q_u8(ptr.add(i + 32), veorq_u8(vld1q_u8(ptr.add(i + 32)), b2));
        vst1q_u8(ptr.add(i + 48), veorq_u8(vld1q_u8(ptr.add(i + 48)), b3));
        vst1q_u8(ptr.add(i + 64), veorq_u8(vld1q_u8(ptr.add(i + 64)), b4));
        vst1q_u8(ptr.add(i + 80), veorq_u8(vld1q_u8(ptr.add(i + 80)), b5));
        vst1q_u8(ptr.add(i + 96), veorq_u8(vld1q_u8(ptr.add(i + 96)), b6));
        vst1q_u8(ptr.add(i + 112), veorq_u8(vld1q_u8(ptr.add(i + 112)), b7));

        i += 128;
    }

    // 4-block (64-byte) pipelined AES-CTR tail.
    while i + 64 <= len {
        let c0 = ctr.to_be_bytes();
        let c1 = ctr.wrapping_add(1).to_be_bytes();
        let c2 = ctr.wrapping_add(2).to_be_bytes();
        let c3 = ctr.wrapping_add(3).to_be_bytes();
        ctr = ctr.wrapping_add(4);

        let mut b0 = vld1q_u8(c0.as_ptr());
        let mut b1 = vld1q_u8(c1.as_ptr());
        let mut b2 = vld1q_u8(c2.as_ptr());
        let mut b3 = vld1q_u8(c3.as_ptr());

        for &k in &rk[..9] {
            b0 = vaesmcq_u8(vaeseq_u8(b0, k));
            b1 = vaesmcq_u8(vaeseq_u8(b1, k));
            b2 = vaesmcq_u8(vaeseq_u8(b2, k));
            b3 = vaesmcq_u8(vaeseq_u8(b3, k));
        }
        b0 = veorq_u8(vaeseq_u8(b0, rk[9]), rk[10]);
        b1 = veorq_u8(vaeseq_u8(b1, rk[9]), rk[10]);
        b2 = veorq_u8(vaeseq_u8(b2, rk[9]), rk[10]);
        b3 = veorq_u8(vaeseq_u8(b3, rk[9]), rk[10]);

        let p0 = vld1q_u8(ptr.add(i));
        let p1 = vld1q_u8(ptr.add(i + 16));
        let p2 = vld1q_u8(ptr.add(i + 32));
        let p3 = vld1q_u8(ptr.add(i + 48));

        vst1q_u8(ptr.add(i), veorq_u8(p0, b0));
        vst1q_u8(ptr.add(i + 16), veorq_u8(p1, b1));
        vst1q_u8(ptr.add(i + 32), veorq_u8(p2, b2));
        vst1q_u8(ptr.add(i + 48), veorq_u8(p3, b3));

        i += 64;
    }

    while i + 16 <= len {
        let c = ctr.to_be_bytes();
        ctr = ctr.wrapping_add(1);
        let mut b = vld1q_u8(c.as_ptr());
        for &k in &rk[..9] {
            b = vaesmcq_u8(vaeseq_u8(b, k));
        }
        b = veorq_u8(vaeseq_u8(b, rk[9]), rk[10]);

        let p = vld1q_u8(ptr.add(i));
        vst1q_u8(ptr.add(i), veorq_u8(p, b));
        i += 16;
    }

    if i < len {
        let c = ctr.to_be_bytes();
        let mut b = vld1q_u8(c.as_ptr());
        for &k in &rk[..9] {
            b = vaesmcq_u8(vaeseq_u8(b, k));
        }
        b = veorq_u8(vaeseq_u8(b, rk[9]), rk[10]);

        let mut ks = [0u8; 16];
        vst1q_u8(ks.as_mut_ptr(), b);
        for (d, &k) in data[i..].iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
    }
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_compress_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        let j = i * 4;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha2")]
unsafe fn sha256_compress_aarch64_hw(state: &mut [u32; 8], block: &[u8; 64]) {
    use core::arch::aarch64::{
        vaddq_u32, vld1q_u32, vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
        vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
    };

    let abcd_orig = vld1q_u32(state.as_ptr());
    let efgh_orig = vld1q_u32(state.as_ptr().add(4));
    let mut abcd = abcd_orig;
    let mut efgh = efgh_orig;

    let mut msg0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr())));
    let mut msg1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(16))));
    let mut msg2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(32))));
    let mut msg3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(48))));

    let k_ptr = SHA256_K.as_ptr();

    // Rounds 0..48 (each 16-round iteration updates all 4 message schedule vectors)
    let mut r = 0usize;
    while r < 48 {
        // +0..3
        let wk = vaddq_u32(msg0, vld1q_u32(k_ptr.add(r)));
        let prev = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, prev, wk);
        msg0 = vsha256su0q_u32(msg0, msg1);
        msg0 = vsha256su1q_u32(msg0, msg2, msg3);

        // +4..7
        let wk = vaddq_u32(msg1, vld1q_u32(k_ptr.add(r + 4)));
        let prev = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, prev, wk);
        msg1 = vsha256su0q_u32(msg1, msg2);
        msg1 = vsha256su1q_u32(msg1, msg3, msg0);

        // +8..11
        let wk = vaddq_u32(msg2, vld1q_u32(k_ptr.add(r + 8)));
        let prev = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, prev, wk);
        msg2 = vsha256su0q_u32(msg2, msg3);
        msg2 = vsha256su1q_u32(msg2, msg0, msg1);

        // +12..15
        let wk = vaddq_u32(msg3, vld1q_u32(k_ptr.add(r + 12)));
        let prev = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, prev, wk);
        msg3 = vsha256su0q_u32(msg3, msg0);
        msg3 = vsha256su1q_u32(msg3, msg1, msg2);

        r += 16;
    }

    // Final 16 rounds (48..64), no further message schedule expansion needed
    for &(msg, off) in &[(msg0, 48usize), (msg1, 52), (msg2, 56), (msg3, 60)] {
        let wk = vaddq_u32(msg, vld1q_u32(k_ptr.add(off)));
        let prev = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, prev, wk);
    }

    abcd = vaddq_u32(abcd, abcd_orig);
    efgh = vaddq_u32(efgh, efgh_orig);

    vst1q_u32(state.as_mut_ptr(), abcd);
    vst1q_u32(state.as_mut_ptr().add(4), efgh);
}

fn sha256_finalize(data: &[u8], compress: fn(&mut [u32; 8], &[u8; 64])) -> [u8; 32] {
    let mut state = SHA256_H0;

    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        let block: &[u8; 64] = chunk.try_into().unwrap();
        compress(&mut state, block);
    }

    let rem = chunks.remainder();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut pad = [0u8; 64];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    if rem.len() >= 56 {
        compress(&mut state, &pad);
        pad = [0u8; 64];
    }
    pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut state, &pad);

    let mut out = [0u8; 32];
    for (i, &word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Scalar FIPS 180-4 SHA-256 digest.
pub fn sha256_scalar(data: &[u8]) -> [u8; 32] {
    sha256_finalize(data, sha256_compress_scalar)
}

/// Hardware-accelerated single-block FIPS 180-4 SHA-256 compression (`vsha256*`)
/// with automatic scalar fallback. Useful for streaming hashers (`pasang-core`, `aka_auth`).
#[inline]
pub fn sha256_compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
    {
        // SAFETY: `sha2` target feature is statically enabled at compile time.
        unsafe { sha256_compress_aarch64_hw(state, block) };
        return;
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "sha2")))]
    {
        if crate::caps::has_sha2() {
            // SAFETY: Runtime auxv `HWCAP_SHA2` verified above.
            unsafe { sha256_compress_aarch64_hw(state, block) };
            return;
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
    {
        sha256_compress_scalar(state, block);
    }
}

/// Streaming FIPS 180-4 SHA-256 hasher backed by ARMv8 `vsha256*` hardware instructions.
pub struct Sha256Hasher {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256Hasher {
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let blk = self.buf;
            sha256_compress_block(&mut self.state, &blk);
            self.buf_len = 0;
            data = &data[need..];
        }
        let mut chunks = data.chunks_exact(64);
        for chunk in &mut chunks {
            let blk: &[u8; 64] = chunk.try_into().unwrap();
            sha256_compress_block(&mut self.state, blk);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut pad = [0u8; 64];
        pad[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        pad[self.buf_len] = 0x80;
        if self.buf_len >= 56 {
            sha256_compress_block(&mut self.state, &pad);
            pad = [0u8; 64];
        }
        pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress_block(&mut self.state, &pad);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Hardware-accelerated FIPS 180-4 SHA-256 digest (`vsha256*`) with runtime capability
/// dispatch and scalar fallback.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
    {
        return sha256_finalize(data, |st, blk| {
            // SAFETY: `sha2` target feature is statically enabled at compile time.
            unsafe { sha256_compress_aarch64_hw(st, blk) }
        });
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "sha2")))]
    {
        if crate::caps::has_sha2() {
            return sha256_finalize(data, |st, blk| {
                // SAFETY: Runtime auxv `HWCAP_SHA2` verified above.
                unsafe { sha256_compress_aarch64_hw(st, blk) }
            });
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
    {
        sha256_scalar(data)
    }
}

// ---------------------------------------------------------------------------
// Optional C FFI wrappers (`feature = "ffi"`)
// ---------------------------------------------------------------------------

/// C ABI wrapper for [`aes128_ctr_xor`].
/// Safe no-op if `key`, `iv`, or `data` is NULL or `len == 0`.
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_aes128_ctr_xor(
    key: *const u8,
    iv: *const u8,
    data: *mut u8,
    len: usize,
) {
    if key.is_null() || iv.is_null() || data.is_null() || len == 0 || len > isize::MAX as usize {
        return;
    }
    let key_arr: [u8; 16] = core::ptr::read_unaligned(key.cast::<[u8; 16]>());
    let iv_arr: [u8; 16] = core::ptr::read_unaligned(iv.cast::<[u8; 16]>());
    let buf = core::slice::from_raw_parts_mut(data, len);
    aes128_ctr_xor(&key_arr, &iv_arr, buf);
}

/// C ABI wrapper for [`sha256`]. Writes 32-byte digest into `out32`.
/// Safe no-op if `out32` is NULL or (`data` is NULL and `len > 0`).
#[cfg(feature = "ffi")]
#[no_mangle]
pub unsafe extern "C" fn yasvara_hw_sha256(data: *const u8, len: usize, out32: *mut u8) {
    if out32.is_null() || len > isize::MAX as usize {
        return;
    }
    if data.is_null() && len > 0 {
        return;
    }
    let slice_in = if len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(data, len)
    };
    let digest = sha256(slice_in);
    core::ptr::copy_nonoverlapping(digest.as_ptr(), out32, 32);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn aes128_nist_sp800_38a_ctr_vector() {
        // NIST SP 800-38A F.5.1 CTR-AES128.Encrypt
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv: [u8; 16] = [
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
            0xfe, 0xff,
        ];
        let plaintext: [u8; 64] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb,
            0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
            0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
        ];
        let expected: [u8; 64] = [
            0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d,
            0xb6, 0xce, 0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff, 0x86, 0x17, 0x18, 0x7b,
            0xb9, 0xff, 0xfd, 0xff, 0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3, 0x5e, 0x5b, 0x4f,
            0x09, 0x02, 0x0d, 0xb0, 0x3e, 0xab, 0x1e, 0x03, 0x1d, 0xda, 0x2f, 0xbe, 0x03, 0xd1,
            0x79, 0x21, 0x70, 0xa0, 0xf3, 0x00, 0x9c, 0xee,
        ];

        let mut buf = plaintext;
        aes128_ctr_xor(&key, &iv, &mut buf);
        assert_eq!(buf, expected);

        // Decryption is symmetric XOR
        aes128_ctr_xor(&key, &iv, &mut buf);
        assert_eq!(buf, plaintext);

        // Tail + multi-block parity vs scalar
        let mut a = vec![0x42u8; 103];
        let mut b = a.clone();
        aes128_ctr_xor(&key, &iv, &mut a);
        aes128_ctr_xor_scalar(&key, &iv, &mut b);
        assert_eq!(a, b);
    }

    #[test]
    fn sha256_fips_180_4_vectors() {
        assert_eq!(
            sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
        // 56-byte boundary (forces 2-block padding)
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            [
                0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e,
                0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4,
                0x19, 0xdb, 0x06, 0xc1,
            ]
        );

        let large = vec![b'a'; 1000];
        assert_eq!(sha256(&large), sha256_scalar(&large));
    }
}
