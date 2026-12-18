// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full-spec BLAKE3 cryptographic hash with AArch64 4-way NEON parallel chunk
//! hashing (`hash4_chunks_neon`) and zero-allocation Merkle tree chaining.

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline(always)]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline(always)]
fn permute(m: &mut [u32; 16]) {
    let mut p = [0u32; 16];
    for i in 0..16 {
        p[i] = m[MSG_PERMUTATION[i]];
    }
    *m = p;
}

#[inline]
fn compress_scalar(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

#[inline(always)]
fn first_8_words(out: [u32; 16]) -> [u32; 8] {
    [out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]]
}

#[inline(always)]
fn words_from_le_bytes(bytes: &[u8; 64]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for i in 0..16 {
        let o = i * 4;
        words[i] = u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
    }
    words
}

#[inline(always)]
fn words_to_le_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
    }
    out
}

#[derive(Clone, Copy)]
struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    #[inline]
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress_scalar(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    #[inline]
    fn root_hash(&self) -> [u8; 32] {
        let words = first_8_words(compress_scalar(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        ));
        words_to_le_bytes(&words)
    }
}

#[inline]
fn parent_output(left_cv: [u32; 8], right_cv: [u32; 8]) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Output {
        input_cv: IV,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT,
    }
}

#[inline]
fn parent_cv(left_cv: [u32; 8], right_cv: [u32; 8]) -> [u32; 8] {
    parent_output(left_cv, right_cv).chaining_value()
}

#[derive(Clone)]
struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
}

impl ChunkState {
    #[inline]
    const fn new(chunk_counter: u64) -> Self {
        Self {
            cv: IV,
            chunk_counter,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    #[inline]
    const fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.block_len as usize == BLOCK_LEN {
                let words = words_from_le_bytes(&self.block);
                self.cv = first_8_words(compress_scalar(
                    &self.cv,
                    &words,
                    self.chunk_counter,
                    BLOCK_LEN as u32,
                    self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0u8; BLOCK_LEN];
                self.block_len = 0;
            }
            let want = BLOCK_LEN - self.block_len as usize;
            let take = want.min(input.len());
            self.block[self.block_len as usize..self.block_len as usize + take]
                .copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    #[inline]
    fn output(&self) -> Output {
        Output {
            input_cv: self.cv,
            block_words: words_from_le_bytes(&self.block),
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.start_flag() | CHUNK_END,
        }
    }
}

/// Hashes 4 consecutive 1024-byte chunks (4096 bytes) in parallel using AArch64 NEON 4-way SIMD.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn hash4_chunks_neon(input: &[u8; 4 * CHUNK_LEN], counter: u64) -> [[u32; 8]; 4] {
    use core::arch::aarch64::{
        uint32x4_t, uint8x16_t, vaddq_u32, vcombine_u32, vdupq_n_u32, veorq_u32, vget_high_u32,
        vget_low_u32, vld1q_u32, vld1q_u8, vqtbl1q_u8, vreinterpretq_u16_u32, vreinterpretq_u32_u16,
        vreinterpretq_u32_u8, vreinterpretq_u8_u32, vrev32q_u16, vshlq_n_u32, vsriq_n_u32,
        vst1q_u32, vtrn1q_u32, vtrn2q_u32, vzip1q_u64, vzip2q_u64, vreinterpretq_u64_u32,
        vreinterpretq_u32_u64,
    };

    const ROT8_TBL: [u8; 16] = [1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12];
    let rot8 = vld1q_u8(ROT8_TBL.as_ptr());

    #[inline(always)]
    unsafe fn rotr16(x: uint32x4_t) -> uint32x4_t {
        vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x)))
    }
    #[inline(always)]
    unsafe fn rotr12(x: uint32x4_t) -> uint32x4_t {
        vsriq_n_u32::<12>(vshlq_n_u32::<20>(x), x)
    }
    #[inline(always)]
    unsafe fn rotr8(x: uint32x4_t, tbl: uint8x16_t) -> uint32x4_t {
        vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(x), tbl))
    }
    #[inline(always)]
    unsafe fn rotr7(x: uint32x4_t) -> uint32x4_t {
        vsriq_n_u32::<7>(vshlq_n_u32::<25>(x), x)
    }

    #[inline(always)]
    unsafe fn transpose4x4(
        r0: uint32x4_t,
        r1: uint32x4_t,
        r2: uint32x4_t,
        r3: uint32x4_t,
    ) -> [uint32x4_t; 4] {
        let t0 = vreinterpretq_u64_u32(vtrn1q_u32(r0, r1));
        let t1 = vreinterpretq_u64_u32(vtrn2q_u32(r0, r1));
        let t2 = vreinterpretq_u64_u32(vtrn1q_u32(r2, r3));
        let t3 = vreinterpretq_u64_u32(vtrn2q_u32(r2, r3));
        [
            vreinterpretq_u32_u64(vzip1q_u64(t0, t2)),
            vreinterpretq_u32_u64(vzip1q_u64(t1, t3)),
            vreinterpretq_u32_u64(vzip2q_u64(t0, t2)),
            vreinterpretq_u32_u64(vzip2q_u64(t1, t3)),
        ]
    }

    macro_rules! g4 {
        ($v:ident, $a:expr, $b:expr, $c:expr, $d:expr, $mx:expr, $my:expr) => {{
            $v[$a] = vaddq_u32(vaddq_u32($v[$a], $v[$b]), $mx);
            $v[$d] = rotr16(veorq_u32($v[$d], $v[$a]));
            $v[$c] = vaddq_u32($v[$c], $v[$d]);
            $v[$b] = rotr12(veorq_u32($v[$b], $v[$c]));
            $v[$a] = vaddq_u32(vaddq_u32($v[$a], $v[$b]), $my);
            $v[$d] = rotr8(veorq_u32($v[$d], $v[$a]), rot8);
            $v[$c] = vaddq_u32($v[$c], $v[$d]);
            $v[$b] = rotr7(veorq_u32($v[$b], $v[$c]));
        }};
    }

    macro_rules! round4 {
        ($v:ident, $m:ident, [$i0:expr,$i1:expr,$i2:expr,$i3:expr,$i4:expr,$i5:expr,$i6:expr,$i7:expr,$i8:expr,$i9:expr,$i10:expr,$i11:expr,$i12:expr,$i13:expr,$i14:expr,$i15:expr]) => {{
            g4!($v, 0, 4, 8, 12, $m[$i0], $m[$i1]);
            g4!($v, 1, 5, 9, 13, $m[$i2], $m[$i3]);
            g4!($v, 2, 6, 10, 14, $m[$i4], $m[$i5]);
            g4!($v, 3, 7, 11, 15, $m[$i6], $m[$i7]);
            g4!($v, 0, 5, 10, 15, $m[$i8], $m[$i9]);
            g4!($v, 1, 6, 11, 12, $m[$i10], $m[$i11]);
            g4!($v, 2, 7, 8, 13, $m[$i12], $m[$i13]);
            g4!($v, 3, 4, 9, 14, $m[$i14], $m[$i15]);
        }};
    }

    let iv0 = vdupq_n_u32(IV[0]);
    let iv1 = vdupq_n_u32(IV[1]);
    let iv2 = vdupq_n_u32(IV[2]);
    let iv3 = vdupq_n_u32(IV[3]);

    let mut cv = [
        iv0,
        iv1,
        iv2,
        iv3,
        vdupq_n_u32(IV[4]),
        vdupq_n_u32(IV[5]),
        vdupq_n_u32(IV[6]),
        vdupq_n_u32(IV[7]),
    ];

    let c_lo_arr = [
        counter as u32,
        counter.wrapping_add(1) as u32,
        counter.wrapping_add(2) as u32,
        counter.wrapping_add(3) as u32,
    ];
    let c_hi_arr = [
        (counter >> 32) as u32,
        (counter.wrapping_add(1) >> 32) as u32,
        (counter.wrapping_add(2) >> 32) as u32,
        (counter.wrapping_add(3) >> 32) as u32,
    ];
    let c_lo = vld1q_u32(c_lo_arr.as_ptr());
    let c_hi = vld1q_u32(c_hi_arr.as_ptr());
    let blk_len = vdupq_n_u32(BLOCK_LEN as u32);

    let p0 = input.as_ptr();
    let p1 = p0.add(CHUNK_LEN);
    let p2 = p0.add(2 * CHUNK_LEN);
    let p3 = p0.add(3 * CHUNK_LEN);

    for blk in 0..16usize {
        let off = blk * BLOCK_LEN;
        let flags = if blk == 0 {
            CHUNK_START
        } else if blk == 15 {
            CHUNK_END
        } else {
            0
        };

        // Load and transpose 16 words across 4 chunks (4 groups of 4 words).
        let mut m = [iv0; 16];
        for g_idx in 0..4usize {
            let bo = off + g_idx * 16;
            let r0 = vreinterpretq_u32_u8(vld1q_u8(p0.add(bo)));
            let r1 = vreinterpretq_u32_u8(vld1q_u8(p1.add(bo)));
            let r2 = vreinterpretq_u32_u8(vld1q_u8(p2.add(bo)));
            let r3 = vreinterpretq_u32_u8(vld1q_u8(p3.add(bo)));
            let tr = transpose4x4(r0, r1, r2, r3);
            m[g_idx * 4] = tr[0];
            m[g_idx * 4 + 1] = tr[1];
            m[g_idx * 4 + 2] = tr[2];
            m[g_idx * 4 + 3] = tr[3];
        }

        let mut v = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            iv0,
            iv1,
            iv2,
            iv3,
            c_lo,
            c_hi,
            blk_len,
            vdupq_n_u32(flags),
        ];

        // 7 rounds with precomputed BLAKE3 message schedule permutations.
        round4!(v, m, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        round4!(v, m, [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]);
        round4!(v, m, [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1]);
        round4!(v, m, [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6]);
        round4!(v, m, [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4]);
        round4!(v, m, [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7]);
        round4!(v, m, [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13]);

        for i in 0..8 {
            cv[i] = veorq_u32(v[i], v[i + 8]);
        }
    }

    // Transpose 8x4 CV words back to 4 independent `[u32; 8]` chunk CVs.
    let lo = transpose4x4(cv[0], cv[1], cv[2], cv[3]);
    let hi = transpose4x4(cv[4], cv[5], cv[6], cv[7]);
    let mut out = [[0u32; 8]; 4];
    for c in 0..4 {
        let mut tmp = [0u32; 4];
        vst1q_u32(tmp.as_mut_ptr(), vcombine_u32(vget_low_u32(lo[c]), vget_high_u32(lo[c])));
        out[c][0..4].copy_from_slice(&tmp);
        vst1q_u32(tmp.as_mut_ptr(), vcombine_u32(vget_low_u32(hi[c]), vget_high_u32(hi[c])));
        out[c][4..8].copy_from_slice(&tmp);
    }
    out
}

/// Streaming zero-allocation BLAKE3 hasher with AArch64 4-way NEON chunk parallelism.
#[derive(Clone)]
pub struct Blake3 {
    chunk_state: ChunkState,
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
}

impl Default for Blake3 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3 {
    #[inline]
    pub const fn new() -> Self {
        Self {
            chunk_state: ChunkState::new(0),
            cv_stack: [[0u32; 8]; 54],
            cv_stack_len: 0,
        }
    }

    #[inline]
    fn push_stack(&mut self, cv: [u32; 8]) {
        self.cv_stack[self.cv_stack_len as usize] = cv;
        self.cv_stack_len += 1;
    }

    #[inline]
    fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        self.cv_stack[self.cv_stack_len as usize]
    }

    #[inline]
    fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            new_cv = parent_cv(self.pop_stack(), new_cv);
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_state = ChunkState::new(total_chunks);
            }

            // Fast path: 4-way NEON parallel chunk hashing whenever aligned on chunk boundary
            // and strictly more than 4 chunks remain (preserving the final chunk for `finalize`).
            #[cfg(target_arch = "aarch64")]
            if self.chunk_state.len() == 0
                && input.len() > 4 * CHUNK_LEN
                && crate::caps::has_neon()
            {
                while input.len() > 4 * CHUNK_LEN {
                    let counter = self.chunk_state.chunk_counter;
                    // SAFETY: `input.len() > 4 * CHUNK_LEN`, `[u8; 4096]` has alignment 1,
                    // and NEON availability is verified via `caps::has_neon()`.
                    let cvs = unsafe {
                        let arr = &*(input.as_ptr().cast::<[u8; 4 * CHUNK_LEN]>());
                        hash4_chunks_neon(arr, counter)
                    };
                    for i in 0..4usize {
                        self.add_chunk_chaining_value(cvs[i], counter + (i as u64) + 1);
                    }
                    self.chunk_state = ChunkState::new(counter + 4);
                    input = &input[4 * CHUNK_LEN..];
                }
                continue;
            }

            let want = CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }

    pub fn finalize(&self) -> [u8; 32] {
        let mut output = self.chunk_state.output();
        let mut remaining = self.cv_stack_len as usize;
        while remaining > 0 {
            remaining -= 1;
            output = parent_output(self.cv_stack[remaining], output.chaining_value());
        }
        output.root_hash()
    }
}

/// Computes the 32-byte BLAKE3 hash of `input` using AArch64 4-way NEON when available.
pub fn blake3(input: &[u8]) -> [u8; 32] {
    #[cfg(target_arch = "aarch64")]
    if input.len() >= 4 * CHUNK_LEN && crate::caps::has_neon() {
        let mut hasher = Blake3::new();
        let mut rem = input;
        let mut counter = 0u64;
        // Process all full 4-chunk groups in parallel; when `rem.len() == 4 * CHUNK_LEN`
        // we know `input.len() >= 4096` so none of the 4 chunks is a single-chunk root.
        while rem.len() >= 4 * CHUNK_LEN {
            // SAFETY: `rem.len() >= 4 * CHUNK_LEN`, alignment 1, NEON verified.
            let cvs = unsafe {
                let arr = &*(rem.as_ptr().cast::<[u8; 4 * CHUNK_LEN]>());
                hash4_chunks_neon(arr, counter)
            };
            rem = &rem[4 * CHUNK_LEN..];
            if rem.is_empty() {
                // Push first 3 leaf CVs, then fold the 4th as the final subtree against the stack.
                for i in 0..3usize {
                    hasher.add_chunk_chaining_value(cvs[i], counter + (i as u64) + 1);
                }
                let mut right_cv = cvs[3];
                let mut idx = hasher.cv_stack_len as usize;
                while idx > 1 {
                    idx -= 1;
                    right_cv = parent_cv(hasher.cv_stack[idx], right_cv);
                }
                return parent_output(hasher.cv_stack[0], right_cv).root_hash();
            }
            for i in 0..4usize {
                hasher.add_chunk_chaining_value(cvs[i], counter + (i as u64) + 1);
            }
            counter += 4;
        }
        hasher.chunk_state = ChunkState::new(counter);
        hasher.update(rem);
        return hasher.finalize();
    }

    let mut hasher = Blake3::new();
    hasher.update(input);
    hasher.finalize()
}

/// Pure scalar BLAKE3 reference implementation (for parity testing and benchmarking).
pub fn blake3_scalar(mut input: &[u8]) -> [u8; 32] {
    let mut chunk_state = ChunkState::new(0);
    let mut cv_stack = [[0u32; 8]; 54];
    let mut cv_stack_len = 0usize;

    while !input.is_empty() {
        if chunk_state.len() == CHUNK_LEN {
            let mut new_cv = chunk_state.output().chaining_value();
            let total_chunks = chunk_state.chunk_counter + 1;
            let mut tc = total_chunks;
            while tc & 1 == 0 {
                cv_stack_len -= 1;
                new_cv = parent_cv(cv_stack[cv_stack_len], new_cv);
                tc >>= 1;
            }
            cv_stack[cv_stack_len] = new_cv;
            cv_stack_len += 1;
            chunk_state = ChunkState::new(total_chunks);
        }
        let want = CHUNK_LEN - chunk_state.len();
        let take = want.min(input.len());
        chunk_state.update(&input[..take]);
        input = &input[take..];
    }

    let mut output = chunk_state.output();
    while cv_stack_len > 0 {
        cv_stack_len -= 1;
        output = parent_output(cv_stack[cv_stack_len], output.chaining_value());
    }
    output.root_hash()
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

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn blake3_official_vectors() {
        assert_eq!(
            hex(&blake3(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex(&blake3(&pattern(1))),
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"
        );
        assert_eq!(
            hex(&blake3(&pattern(64))),
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"
        );
        assert_eq!(
            hex(&blake3(&pattern(1024))),
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        );
        assert_eq!(
            hex(&blake3(&pattern(1025))),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
        assert_eq!(
            hex(&blake3(&pattern(2048))),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );
        assert_eq!(
            hex(&blake3(&pattern(4096))),
            "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"
        );
        assert_eq!(
            hex(&blake3(&pattern(65536))),
            "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe"
        );
    }

    #[test]
    fn blake3_streaming_and_scalar_parity() {
        for &len in &[0usize, 1, 63, 64, 1024, 1025, 4095, 4096, 4097, 8192, 12288, 65536] {
            let data = pattern(len);
            let expected = blake3_scalar(&data);
            assert_eq!(blake3(&data), expected, "one-shot mismatch at len={len}");

            let mut h = Blake3::new();
            let mid = len / 3;
            h.update(&data[..mid]);
            h.update(&data[mid..]);
            assert_eq!(h.finalize(), expected, "streaming mismatch at len={len}");
        }
    }
}
