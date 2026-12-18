// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-heap fixed-capacity `TextureBank` parser for `aw8697_haptic.bin`.
//!
//! Layout:
//! - `[0..2]`: file checksum (big-endian u16)
//! - `[2..4]`: chip RAM base address (big-endian u16)
//! - `[4]`:    `0x55` base marker
//! - `[5..]`:  contiguous `(start_addr, end_addr)` big-endian u16 pairs
//! - RAM address `A` maps to file offset `4 + (A - base)` as signed 8-bit PCM at 24 kHz.

use crate::math::{clamp_f32, floor_f32, round_f32, sin_f32, TAU};
use crate::simd::{crc32c, dequantize_i8_to_f32};

pub const BANK_SAMPLE_RATE: usize = 24_000;
pub const BANK_MAX_FILE: usize = 1 << 16; // 64 KiB
pub const BANK_MAX_WAVES: usize = 32;
pub const BANK_MAX_WAVE_LEN: usize = BANK_SAMPLE_RATE / 5; // 4800 samples (200 ms)
const BANK_TABLE_OFFSET: usize = 5;
const BANK_BASE_MARK: u8 = 0x55;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct WaveDesc {
    pub offset: u32,
    pub len: u32,
    pub splice: u32, // last positive-going zero crossing for boost append
}

/// Zero-heap parsed RAM texture bank with hardware CRC32C fingerprint.
pub struct TextureBank {
    pub wave_count: usize,
    pub crc32c_digest: u32,
    pub waves: [WaveDesc; BANK_MAX_WAVES],
    pub pcm: [i8; BANK_MAX_FILE],
    pub pcm_used: usize,
}

impl TextureBank {
    pub const fn empty() -> Self {
        Self {
            wave_count: 0,
            crc32c_digest: 0,
            waves: [WaveDesc {
                offset: 0,
                len: 0,
                splice: 0,
            }; BANK_MAX_WAVES],
            pcm: [0i8; BANK_MAX_FILE],
            pcm_used: 0,
        }
    }

    #[inline]
    pub fn count(&self) -> usize {
        self.wave_count
    }

    /// Waves are 1-indexed (matching chip RAM convention).
    #[inline]
    pub fn has(&self, wave: i32) -> bool {
        wave >= 1 && (wave as usize) <= self.wave_count
    }

    #[inline]
    pub fn wave_desc(&self, wave: i32) -> Option<WaveDesc> {
        if self.has(wave) {
            Some(self.waves[(wave - 1) as usize])
        } else {
            None
        }
    }

    #[inline]
    pub fn wave_pcm(&self, wave: i32) -> &[i8] {
        if let Some(d) = self.wave_desc(wave) {
            let start = d.offset as usize;
            let end = start + (d.len as usize);
            if end <= self.pcm_used {
                return &self.pcm[start..end];
            }
        }
        &[]
    }

    #[inline]
    pub fn duration_ms(&self, wave: i32) -> i32 {
        let len = self.wave_pcm(wave).len();
        if len == 0 {
            0
        } else {
            ((len * 1000 + BANK_SAMPLE_RATE - 1) / BANK_SAMPLE_RATE) as i32
        }
    }

    /// Computes total sample count of a wave when rendered with `boost` and `f0`.
    pub fn boosted_len(&self, wave: i32, boost: f32, f0: f32) -> usize {
        let Some(desc) = self.wave_desc(wave) else {
            return 0;
        };
        let b = clamp_f32(boost, 0.0, 1.0);
        let cycles = floor_f32(3.0 * b + 0.5) as usize;
        if cycles == 0 || desc.splice == 0 || f0 <= 0.0 {
            return desc.len as usize;
        }
        let extra = round_f32(((cycles + 1) as f32) * (BANK_SAMPLE_RATE as f32) / f0) as usize;
        (desc.splice as usize) + extra
    }

    /// Renders a slice `[cursor .. cursor + out.len()]` of `wave` (optionally
    /// boosted at `f0`) scaled by `scale` directly into `out`.
    /// Returns the number of samples written.
    pub fn render_chunk(
        &self,
        wave: i32,
        scale: f32,
        boost: f32,
        f0: f32,
        cursor: usize,
        out: &mut [f32],
    ) -> usize {
        let Some(desc) = self.wave_desc(wave) else {
            return 0;
        };
        let pcm = self.wave_pcm(wave);
        let b = clamp_f32(boost, 0.0, 1.0);
        let cycles = floor_f32(3.0 * b + 0.5) as usize;

        if cycles == 0 || desc.splice == 0 || f0 <= 0.0 {
            if cursor >= pcm.len() {
                return 0;
            }
            let n = (pcm.len() - cursor).min(out.len());
            dequantize_i8_to_f32(&pcm[cursor..cursor + n], scale, &mut out[..n]);
            return n;
        }

        let splice = desc.splice as usize;
        let body = round_f32((cycles as f32) * (BANK_SAMPLE_RATE as f32) / f0) as usize;
        let extra = round_f32(((cycles + 1) as f32) * (BANK_SAMPLE_RATE as f32) / f0) as usize;
        let total = splice + extra;
        if cursor >= total {
            return 0;
        }

        let mut written = 0usize;
        // Part 1: original texture samples up to `splice` (NEON dequantized)
        if cursor < splice {
            let n = (splice - cursor).min(out.len());
            dequantize_i8_to_f32(&pcm[cursor..cursor + n], scale, &mut out[..n]);
            written += n;
        }

        // Part 2: appended f0 boost cycles + 1 antiphase braking cycle
        if written < out.len() {
            let level = (0.6 + 0.4 * b) * scale;
            let w = TAU * f0 / (BANK_SAMPLE_RATE as f32);
            let mut pos = cursor + written;
            while written < out.len() && pos < total {
                let k = pos - splice;
                let amp = if k < body { level } else { -level };
                out[written] = amp * sin_f32(w * (k as f32));
                written += 1;
                pos += 1;
            }
        }

        written
    }

    /// Parses raw `aw8697_haptic.bin` bytes into `self` with zero heap allocation
    /// and computes a hardware CRC32C digest of the valid file.
    /// Returns the number of parsed waves (`0` on invalid input).
    pub fn parse_into(&mut self, data: &[u8]) -> usize {
        self.wave_count = 0;
        self.pcm_used = 0;
        self.crc32c_digest = 0;

        if data.len() < BANK_TABLE_OFFSET + 4
            || data.len() > BANK_MAX_FILE
            || data[4] != BANK_BASE_MARK
        {
            return 0;
        }

        let base = u16::from_be_bytes([data[2], data[3]]) as usize;
        let end = base + data.len() - 4;
        let mut first = 0usize;
        let mut last = 0usize;

        let mut i = BANK_TABLE_OFFSET;
        while i + 4 <= data.len() && self.wave_count < BANK_MAX_WAVES {
            let s = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
            let e = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
            if s <= base || e < s || e >= end {
                break;
            }
            if last != 0 && s != last + 1 {
                break;
            }
            let wlen = e - s + 1;
            if wlen > BANK_MAX_WAVE_LEN || self.pcm_used + wlen > BANK_MAX_FILE {
                break;
            }

            let file_off = 4 + (s - base);
            let dst_off = self.pcm_used;
            let mut splice = 0u32;
            for k in 0..wlen {
                let sample = data[file_off + k] as i8;
                self.pcm[dst_off + k] = sample;
                if k > 0 && self.pcm[dst_off + k - 1] < 0 && sample >= 0 {
                    splice = k as u32;
                }
            }

            self.waves[self.wave_count] = WaveDesc {
                offset: dst_off as u32,
                len: wlen as u32,
                splice,
            };
            self.pcm_used += wlen;
            self.wave_count += 1;

            if first == 0 {
                first = s;
            }
            last = e;
            i += 4;
        }

        // Table ends where the first wave starts; entries read past that are wave data.
        if first > base {
            let max_entries = (first - base - 1) / 4;
            if self.wave_count > max_entries {
                self.wave_count = max_entries;
            }
        }

        if self.wave_count > 0 {
            self.crc32c_digest = crc32c(0, data);
        }
        self.wave_count
    }
}
