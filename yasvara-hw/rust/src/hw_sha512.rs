// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! AArch64 ARMv8.2 SHA-512 Crypto Extension (`+sha3`: `sha512h`, `sha512h2`,
//! `sha512su0`, `sha512su1`) with runtime capability dispatch and FIPS 180-4
//! scalar fallback.

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

/// Scalar FIPS 180-4 SHA-512 block compression.
fn sha512_compress_scalar(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for i in 0..16 {
        let o = i * 8;
        w[i] = u64::from_be_bytes([
            block[o],
            block[o + 1],
            block[o + 2],
            block[o + 3],
            block[o + 4],
            block[o + 5],
            block[o + 6],
            block[o + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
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
#[inline(always)]
unsafe fn vsha512hq_u64(
    mut hash_ed: core::arch::aarch64::uint64x2_t,
    hash_gf: core::arch::aarch64::uint64x2_t,
    kwh_kwh2: core::arch::aarch64::uint64x2_t,
) -> core::arch::aarch64::uint64x2_t {
    core::arch::asm!(
        "sha512h {:q}, {:q}, {:v}.2d",
        inout(vreg) hash_ed,
        in(vreg) hash_gf,
        in(vreg) kwh_kwh2,
        options(pure, nomem, nostack, preserves_flags)
    );
    hash_ed
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn vsha512h2q_u64(
    mut sum_ab: core::arch::aarch64::uint64x2_t,
    hash_c_: core::arch::aarch64::uint64x2_t,
    hash_ab: core::arch::aarch64::uint64x2_t,
) -> core::arch::aarch64::uint64x2_t {
    core::arch::asm!(
        "sha512h2 {:q}, {:q}, {:v}.2d",
        inout(vreg) sum_ab,
        in(vreg) hash_c_,
        in(vreg) hash_ab,
        options(pure, nomem, nostack, preserves_flags)
    );
    sum_ab
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn vsha512su0q_u64(
    mut w0_1: core::arch::aarch64::uint64x2_t,
    w2_: core::arch::aarch64::uint64x2_t,
) -> core::arch::aarch64::uint64x2_t {
    core::arch::asm!(
        "sha512su0 {:v}.2d, {:v}.2d",
        inout(vreg) w0_1,
        in(vreg) w2_,
        options(pure, nomem, nostack, preserves_flags)
    );
    w0_1
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn vsha512su1q_u64(
    mut s01_s02: core::arch::aarch64::uint64x2_t,
    w14_15: core::arch::aarch64::uint64x2_t,
    w9_10: core::arch::aarch64::uint64x2_t,
) -> core::arch::aarch64::uint64x2_t {
    core::arch::asm!(
        "sha512su1 {:v}.2d, {:v}.2d, {:v}.2d",
        inout(vreg) s01_s02,
        in(vreg) w14_15,
        in(vreg) w9_10,
        options(pure, nomem, nostack, preserves_flags)
    );
    s01_s02
}

/// Hardware-accelerated AArch64 ARMv8.2 SHA-512 multi-block compression (`+sha3`).
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha3")]
unsafe fn sha512_compress_aarch64_hw(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    use core::arch::aarch64::{
        vaddq_u64, vextq_u64, vld1q_u64, vld1q_u8, vreinterpretq_u64_u8, vrev64q_u8, vst1q_u64,
    };

    let mut ab = vld1q_u64(state.as_ptr());
    let mut cd = vld1q_u64(state.as_ptr().add(2));
    let mut ef = vld1q_u64(state.as_ptr().add(4));
    let mut gh = vld1q_u64(state.as_ptr().add(6));

    macro_rules! round_pair {
        ($s:expr, $k_idx:expr, $a:ident, $b:ident, $c:ident, $d:ident) => {{
            let initial_sum = vaddq_u64($s, vld1q_u64(SHA512_K.as_ptr().add($k_idx)));
            let sum = vaddq_u64(vextq_u64::<1>(initial_sum, initial_sum), $d);
            let intermed = vsha512hq_u64(sum, vextq_u64::<1>($c, $d), vextq_u64::<1>($b, $c));
            $d = vsha512h2q_u64(intermed, $b, $a);
            $b = vaddq_u64($b, intermed);
        }};
    }

    for block in blocks {
        let ab_orig = ab;
        let cd_orig = cd;
        let ef_orig = ef;
        let gh_orig = gh;

        let bp = block.as_ptr();
        let mut s0 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(bp)));
        let mut s1 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(bp.add(16))));
        let mut s2 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(bp.add(32))));
        let mut s3 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(bp.add(48))));
        let mut s4 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(bp.add(64))));
        let mut s5 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(bp.add(80))));
        let mut s6 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(bp.add(96))));
        let mut s7 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(bp.add(112))));

        // Rounds 0..15
        round_pair!(s0, 0, ab, cd, ef, gh);
        round_pair!(s1, 2, gh, ab, cd, ef);
        round_pair!(s2, 4, ef, gh, ab, cd);
        round_pair!(s3, 6, cd, ef, gh, ab);
        round_pair!(s4, 8, ab, cd, ef, gh);
        round_pair!(s5, 10, gh, ab, cd, ef);
        round_pair!(s6, 12, ef, gh, ab, cd);
        round_pair!(s7, 14, cd, ef, gh, ab);

        // Rounds 16..79
        let mut t = 16;
        while t < 80 {
            s0 = vsha512su1q_u64(vsha512su0q_u64(s0, s1), s7, vextq_u64::<1>(s4, s5));
            round_pair!(s0, t, ab, cd, ef, gh);

            s1 = vsha512su1q_u64(vsha512su0q_u64(s1, s2), s0, vextq_u64::<1>(s5, s6));
            round_pair!(s1, t + 2, gh, ab, cd, ef);

            s2 = vsha512su1q_u64(vsha512su0q_u64(s2, s3), s1, vextq_u64::<1>(s6, s7));
            round_pair!(s2, t + 4, ef, gh, ab, cd);

            s3 = vsha512su1q_u64(vsha512su0q_u64(s3, s4), s2, vextq_u64::<1>(s7, s0));
            round_pair!(s3, t + 6, cd, ef, gh, ab);

            s4 = vsha512su1q_u64(vsha512su0q_u64(s4, s5), s3, vextq_u64::<1>(s0, s1));
            round_pair!(s4, t + 8, ab, cd, ef, gh);

            s5 = vsha512su1q_u64(vsha512su0q_u64(s5, s6), s4, vextq_u64::<1>(s1, s2));
            round_pair!(s5, t + 10, gh, ab, cd, ef);

            s6 = vsha512su1q_u64(vsha512su0q_u64(s6, s7), s5, vextq_u64::<1>(s2, s3));
            round_pair!(s6, t + 12, ef, gh, ab, cd);

            s7 = vsha512su1q_u64(vsha512su0q_u64(s7, s0), s6, vextq_u64::<1>(s3, s4));
            round_pair!(s7, t + 14, cd, ef, gh, ab);

            t += 16;
        }

        ab = vaddq_u64(ab, ab_orig);
        cd = vaddq_u64(cd, cd_orig);
        ef = vaddq_u64(ef, ef_orig);
        gh = vaddq_u64(gh, gh_orig);
    }

    vst1q_u64(state.as_mut_ptr(), ab);
    vst1q_u64(state.as_mut_ptr().add(2), cd);
    vst1q_u64(state.as_mut_ptr().add(4), ef);
    vst1q_u64(state.as_mut_ptr().add(6), gh);
}

#[inline]
fn sha512_compress_blocks(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    #[cfg(target_arch = "aarch64")]
    if crate::caps::has_sha3() {
        // SAFETY: ARMv8.2 SHA-512 (`+sha3`) availability verified via `caps::has_sha3()`.
        unsafe {
            sha512_compress_aarch64_hw(state, blocks);
        }
        return;
    }
    for block in blocks {
        sha512_compress_scalar(state, block);
    }
}

/// Streaming FIPS 180-4 SHA-512 hasher using ARMv8.2 SHA-512 CE when available.
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: SHA512_IV,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);

        if self.buf_len > 0 {
            let need = 128 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..128].copy_from_slice(&data[..need]);
            let blk = self.buf;
            sha512_compress_blocks(&mut self.state, core::slice::from_ref(&blk));
            self.buf_len = 0;
            data = &data[need..];
        }

        let n_blocks = data.len() / 128;
        if n_blocks > 0 {
            // SAFETY: `n_blocks * 128 <= data.len()` and `[u8; 128]` has alignment 1.
            let blocks = unsafe {
                core::slice::from_raw_parts(data.as_ptr().cast::<[u8; 128]>(), n_blocks)
            };
            sha512_compress_blocks(&mut self.state, blocks);
            data = &data[n_blocks * 128..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            let blk = self.buf;
            sha512_compress_blocks(&mut self.state, core::slice::from_ref(&blk));
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..112].fill(0);
        }

        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        sha512_compress_blocks(&mut self.state, core::slice::from_ref(&blk));

        let mut out = [0u8; 64];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

/// Computes the FIPS 180-4 SHA-512 digest of `data` using ARMv8.2 SHA-512 CE when available.
#[inline]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

/// Pure scalar FIPS 180-4 SHA-512 reference implementation (for parity testing and benchmarking).
pub fn sha512_scalar(data: &[u8]) -> [u8; 64] {
    let mut state = SHA512_IV;
    let mut chunks = data.chunks_exact(128);
    for chunk in &mut chunks {
        let mut blk = [0u8; 128];
        blk.copy_from_slice(chunk);
        sha512_compress_scalar(&mut state, &blk);
    }

    let rem = chunks.remainder();
    let mut buf = [0u8; 128];
    buf[..rem.len()].copy_from_slice(rem);
    buf[rem.len()] = 0x80;
    if rem.len() + 1 > 112 {
        sha512_compress_scalar(&mut state, &buf);
        buf.fill(0);
    }
    let bit_len = (data.len() as u128).wrapping_mul(8);
    buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
    sha512_compress_scalar(&mut state, &buf);

    let mut out = [0u8; 64];
    for (i, &w) in state.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn hex(bytes: &[u8]) -> alloc::string::String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(LUT[(b >> 4) as usize] as char);
            s.push(LUT[(b & 0xf) as usize] as char);
        }
        s
    }

    #[test]
    fn sha512_nist_vectors() {
        assert_eq!(
            hex(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        let msg = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                    ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            hex(&sha512(msg)),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    #[test]
    fn sha512_streaming_and_scalar_parity() {
        let data: Vec<u8> = (0..65536).map(|i| ((i * 131 + 17) & 0xff) as u8).collect();
        let expected = sha512_scalar(&data);
        assert_eq!(sha512(&data), expected);

        let mut h = Sha512::new();
        h.update(&data[..13]);
        h.update(&data[13..128]);
        h.update(&data[128..1000]);
        h.update(&data[1000..]);
        assert_eq!(h.finalize(), expected);
    }
}
