// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: H0,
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
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            let mut i = self.buf_len;
            while i < 64 {
                self.buf[i] = 0;
                i += 1;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }

        let mut i = self.buf_len;
        while i < 56 {
            self.buf[i] = 0;
            i += 1;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        let mut idx = 0usize;
        while idx < 8 {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&self.state[idx].to_be_bytes());
            idx += 1;
        }
        out
    }

    #[inline(always)]
    fn compress(&mut self, block: &[u8; 64]) {
        #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
        {
            // SAFETY: `sha2` (and NEON) target features are enabled at compile time.
            unsafe {
                self.compress_aarch64_sha2(block);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
        {
            self.compress_scalar(block);
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "sha2")]
    unsafe fn compress_aarch64_sha2(&mut self, block: &[u8; 64]) {
        use core::arch::aarch64::{
            vaddq_u32, vld1q_u32, vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
            vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
        };

        macro_rules! round4 {
            ($abcd:ident, $efgh:ident, $m:expr, $k_idx:expr) => {{
                let k = vld1q_u32(K.as_ptr().add($k_idx));
                let wk = vaddq_u32($m, k);
                let prev_abcd = $abcd;
                $abcd = vsha256hq_u32($abcd, $efgh, wk);
                $efgh = vsha256h2q_u32($efgh, prev_abcd, wk);
            }};
        }

        macro_rules! schedule4 {
            ($m0:ident, $m1:ident, $m2:ident, $m3:ident) => {{
                $m0 = vsha256su0q_u32($m0, $m1);
                $m0 = vsha256su1q_u32($m0, $m2, $m3);
            }};
        }

        let mut abcd = vld1q_u32(self.state.as_ptr());
        let mut efgh = vld1q_u32(self.state.as_ptr().add(4));
        let abcd_orig = abcd;
        let efgh_orig = efgh;

        let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr())));
        let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(16))));
        let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(32))));
        let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(48))));

        // Rounds 0..15
        round4!(abcd, efgh, m0, 0);
        schedule4!(m0, m1, m2, m3);
        round4!(abcd, efgh, m1, 4);
        schedule4!(m1, m2, m3, m0);
        round4!(abcd, efgh, m2, 8);
        schedule4!(m2, m3, m0, m1);
        round4!(abcd, efgh, m3, 12);
        schedule4!(m3, m0, m1, m2);

        // Rounds 16..31
        round4!(abcd, efgh, m0, 16);
        schedule4!(m0, m1, m2, m3);
        round4!(abcd, efgh, m1, 20);
        schedule4!(m1, m2, m3, m0);
        round4!(abcd, efgh, m2, 24);
        schedule4!(m2, m3, m0, m1);
        round4!(abcd, efgh, m3, 28);
        schedule4!(m3, m0, m1, m2);

        // Rounds 32..47
        round4!(abcd, efgh, m0, 32);
        schedule4!(m0, m1, m2, m3);
        round4!(abcd, efgh, m1, 36);
        schedule4!(m1, m2, m3, m0);
        round4!(abcd, efgh, m2, 40);
        schedule4!(m2, m3, m0, m1);
        round4!(abcd, efgh, m3, 44);
        schedule4!(m3, m0, m1, m2);

        // Rounds 48..63
        round4!(abcd, efgh, m0, 48);
        round4!(abcd, efgh, m1, 52);
        round4!(abcd, efgh, m2, 56);
        round4!(abcd, efgh, m3, 60);

        abcd = vaddq_u32(abcd, abcd_orig);
        efgh = vaddq_u32(efgh, efgh_orig);
        vst1q_u32(self.state.as_mut_ptr(), abcd);
        vst1q_u32(self.state.as_mut_ptr().add(4), efgh);
    }

    #[cfg(any(not(all(target_arch = "aarch64", target_feature = "sha2")), test))]
    #[inline(always)]
    fn compress_scalar(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0usize;
        while i < 16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        let mut r = 0usize;
        while r < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[r])
                .wrapping_add(w[r]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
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
            r += 1;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    let mut i = 0usize;
    while i < 64 {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5c;
        i += 1;
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// Constant-time equality comparison for digests.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}
