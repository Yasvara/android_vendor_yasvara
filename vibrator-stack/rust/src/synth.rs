// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-heap streaming waveform synthesizer, Hentak follower, and RingWatch.
//!
//! Renders 24 kHz f32 haptic waveforms directly into caller-provided stack
//! chunks (`<= 1000` samples), integrates coil heat via NEON, and quantizes
//! directly into `sih688x` `MmapBuf::data` (`i8`) via NEON.

use crate::bank::{TextureBank, BANK_SAMPLE_RATE};
use crate::coil::CoilModel;
use crate::math::{clamp_f32, exp_neg_f32, round_f32, sin_f32, PI, TAU};
use crate::sih688x::{
    PRIM_CLICK, PRIM_LIGHT_TICK, PRIM_LOW_TICK, PRIM_NOOP, PRIM_QUICK_FALL, PRIM_QUICK_RISE,
    PRIM_RESKIN_COUNT, PRIM_SLOW_RISE, PRIM_SPIN, PRIM_THUD, TEXTURE_BASE_ID,
};
use crate::simd::quantize_f32_to_i8;

pub const SAMPLE_RATE_I32: i32 = 24_000;
pub const MAX_COMPOSE_STEPS: usize = 256;
pub const FOLLOW_CHUNK_SAMPLES: usize = 120; // 5 ms at 24 kHz

// Drive knees (bench calibrated for SM8735 / onyx LRA)
pub const KNEE_NORMAL: f32 = 0.28;
pub const KNEE_FIRM: f32 = 0.40;
pub const KNEE_STRONG: f32 = 0.55;

// Hentak follow kick / brake constants
pub const KICK_RISE: f32 = 0.25;
pub const KICK_CYCLES: i32 = 2;
pub const HIT_GAP_NS: i64 = 30_000_000;

// ---------------------------------------------------------------------------
// RingWatch: kernel FIFO stall detector
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct RingWatch {
    pub stall_ns: i64,
    pub since_ns: i64,
    pub queued: i32,
}

impl RingWatch {
    pub const fn new(stall_ns: i64) -> Self {
        Self {
            stall_ns,
            since_ns: 0,
            queued: 0,
        }
    }

    #[inline]
    pub fn reset(&mut self, now_ns: i64) {
        self.queued = 0;
        self.since_ns = now_ns;
    }

    #[inline]
    pub fn is_stalled(&mut self, pending: i32, now_ns: i64) -> bool {
        if pending == 0 || pending < self.queued {
            self.since_ns = now_ns;
        }
        self.queued = pending;
        pending > 0 && now_ns.saturating_sub(self.since_ns) > self.stall_ns
    }

    #[inline]
    pub fn on_queued(&mut self) {
        self.queued += 1;
    }
}

// ---------------------------------------------------------------------------
// Hentak RAM A/B hit detector (IVibrator/hentak when externalControl == true)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct HentakHitDetector {
    pub last_level: f32,
    pub last_hit_ns: i64,
}

impl HentakHitDetector {
    pub const fn new() -> Self {
        Self {
            last_level: 0.0,
            last_hit_ns: 0,
        }
    }

    #[inline]
    pub fn reset(&mut self) {
        self.last_level = 0.0;
    }

    /// Returns `true` when `level` represents a new rising hit past `KICK_RISE`
    /// and outside the 30 ms refractory window.
    #[inline]
    pub fn update(&mut self, level: f32, now_ns: i64) -> bool {
        let lvl = clamp_f32(level, 0.0, 1.0);
        let fire = (lvl - self.last_level) > KICK_RISE
            && now_ns.saturating_sub(self.last_hit_ns) > HIT_GAP_NS;
        if fire {
            self.last_hit_ns = now_ns;
        }
        self.last_level = lvl;
        fire
    }
}

// ---------------------------------------------------------------------------
// Primitive synthesis helpers (zero-heap, exact sample-index evaluation)
// ---------------------------------------------------------------------------

#[inline]
fn cycle_samples(f0: f32) -> usize {
    let f = if f0 > 10.0 { f0 } else { 170.0 };
    round_f32((BANK_SAMPLE_RATE as f32) / f) as usize
}

/// Returns the synthesized sample count for a standard `CompositePrimitive`
/// (excluding reskin / texture overrides).
pub fn synth_primitive_len(primitive: i32, f0: f32) -> usize {
    let c = cycle_samples(f0);
    let half = c / 2;
    match primitive {
        PRIM_NOOP => 0,
        PRIM_CLICK => c * 3,
        PRIM_LIGHT_TICK => c + half,
        PRIM_LOW_TICK => c * 2 + half,
        PRIM_THUD => c * 9,
        PRIM_SPIN => c * 14,
        PRIM_QUICK_RISE => c * 6,
        PRIM_SLOW_RISE => c * 21,
        PRIM_QUICK_FALL => c * 7,
        _ => 0,
    }
}

/// Evaluates sample `k` of a synthesized standard primitive at `(f0, scale, knee)`.
#[inline]
fn eval_synth_primitive(primitive: i32, k: usize, scale: f32, knee: f32, f0: f32) -> f32 {
    let c = cycle_samples(f0);
    let half = c / 2;
    let w = TAU * f0 / (BANK_SAMPLE_RATE as f32);
    let carrier = sin_f32(w * (k as f32));

    let amp = match primitive {
        PRIM_CLICK => {
            if k < c {
                scale
            } else if k < 2 * c {
                knee * scale
            } else {
                -0.8 * scale
            }
        }
        PRIM_LIGHT_TICK => {
            if k < c {
                0.6 * scale
            } else {
                -0.5 * scale
            }
        }
        PRIM_LOW_TICK => {
            let body = 2 * c;
            if k < body {
                let t = (k as f32) / (body as f32);
                0.5 * scale * sin_f32(PI * t)
            } else {
                -0.4 * scale
            }
        }
        PRIM_THUD => {
            if k < c {
                scale
            } else if k < 8 * c {
                let t = ((k - c) as f32) / ((7 * c) as f32);
                knee * scale * exp_neg_f32(-2.3 * t)
            } else {
                -0.6 * scale
            }
        }
        PRIM_SPIN => {
            if k < c {
                0.7 * scale
            } else {
                let t = ((k - c) as f32) / ((13 * c) as f32);
                knee * scale * sin_f32(PI * t)
            }
        }
        PRIM_QUICK_RISE => {
            let body = 5 * c;
            if k < body {
                let t = (k as f32) / (body as f32);
                let a = 1.2 * knee * scale * (0.2 + t * t);
                if a > 1.0 { 1.0 } else { a }
            } else {
                -0.8 * scale
            }
        }
        PRIM_SLOW_RISE => {
            let body = 20 * c;
            if k < body {
                let t = (k as f32) / (body as f32);
                knee * scale * t
            } else {
                -0.6 * scale
            }
        }
        PRIM_QUICK_FALL => {
            if k < c {
                scale
            } else {
                let t = ((k - c) as f32) / ((6 * c) as f32);
                knee * scale * (1.0 - t)
            }
        }
        _ => 0.0,
    };

    let _ = half;
    amp * carrier
}

/// Computes duration in milliseconds of any primitive (standard, reskinned, or
/// private texture `0x100 + wave`).
pub fn primitive_duration_ms(
    primitive: i32,
    bank: &TextureBank,
    reskin: &[i32; PRIM_RESKIN_COUNT],
    effective_boost: f32,
    f0: f32,
) -> i32 {
    let samples = if primitive > TEXTURE_BASE_ID {
        bank.boosted_len(primitive - TEXTURE_BASE_ID, effective_boost, f0)
    } else if primitive > 0 && (primitive as usize) < PRIM_RESKIN_COUNT && reskin[primitive as usize] > 0
    {
        bank.boosted_len(reskin[primitive as usize], effective_boost, f0)
    } else {
        synth_primitive_len(primitive, f0)
    };
    if samples == 0 {
        0
    } else {
        ((samples * 1000 + BANK_SAMPLE_RATE - 1) / BANK_SAMPLE_RATE) as i32
    }
}

// ---------------------------------------------------------------------------
// Zero-heap Composition Streamer (up to 256 steps inline)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct ComposeStep {
    pub delay_ms: i32,
    pub primitive: i32,
    pub scale: f32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct CompositionCursor {
    pub steps: [ComposeStep; MAX_COMPOSE_STEPS],
    pub step_count: usize,
    pub step_idx: usize,
    pub delay_rem: usize,
    pub wave_pos: usize,
    pub knee: f32,
    pub effective_boost: f32,
    pub stock_only: u8,
}

impl CompositionCursor {
    pub const fn empty() -> Self {
        Self {
            steps: [ComposeStep {
                delay_ms: 0,
                primitive: 0,
                scale: 0.0,
            }; MAX_COMPOSE_STEPS],
            step_count: 0,
            step_idx: 0,
            delay_rem: 0,
            wave_pos: 0,
            knee: KNEE_NORMAL,
            effective_boost: 0.0,
            stock_only: 1,
        }
    }

    pub fn init(
        &mut self,
        steps: &[ComposeStep],
        knee: f32,
        effective_boost: f32,
        bank: &TextureBank,
        reskin: &[i32; PRIM_RESKIN_COUNT],
    ) {
        let count = steps.len().min(MAX_COMPOSE_STEPS);
        self.step_count = count;
        self.step_idx = 0;
        self.wave_pos = 0;
        self.knee = knee;
        self.effective_boost = clamp_f32(effective_boost, 0.0, 1.0);

        let mut stock = true;
        for i in 0..count {
            let mut s = steps[i];
            s.scale = clamp_f32(s.scale, 0.0, 1.0);
            if s.delay_ms < 0 {
                s.delay_ms = 0;
            }
            self.steps[i] = s;

            let is_bank = if s.primitive > TEXTURE_BASE_ID {
                bank.has(s.primitive - TEXTURE_BASE_ID)
            } else if s.primitive > 0 && (s.primitive as usize) < PRIM_RESKIN_COUNT {
                reskin[s.primitive as usize] > 0
            } else {
                false
            };
            stock &= is_bank;
        }
        self.stock_only = if stock { 1 } else { 0 };
        self.delay_rem = if count > 0 {
            (self.steps[0].delay_ms as usize) * BANK_SAMPLE_RATE / 1000
        } else {
            0
        };
    }

    /// Streams up to `out.len()` f32 samples into `out`. Returns `0` when finished.
    pub fn render_chunk(
        &mut self,
        bank: &TextureBank,
        reskin: &[i32; PRIM_RESKIN_COUNT],
        f0: f32,
        out: &mut [f32],
    ) -> usize {
        let mut written = 0usize;

        while written < out.len() && self.step_idx < self.step_count {
            // 1. Emit leading delay silence
            if self.delay_rem > 0 {
                let n = self.delay_rem.min(out.len() - written);
                for x in &mut out[written..written + n] {
                    *x = 0.0;
                }
                self.delay_rem -= n;
                written += n;
                continue;
            }

            let step = self.steps[self.step_idx];
            // Resolve texture wave if private texture or reskinned primitive
            let tex_wave = if step.primitive > TEXTURE_BASE_ID {
                step.primitive - TEXTURE_BASE_ID
            } else if step.primitive > 0 && (step.primitive as usize) < PRIM_RESKIN_COUNT {
                reskin[step.primitive as usize]
            } else {
                0
            };

            if tex_wave > 0 {
                let n = bank.render_chunk(
                    tex_wave,
                    step.scale,
                    self.effective_boost,
                    f0,
                    self.wave_pos,
                    &mut out[written..],
                );
                if n > 0 {
                    self.wave_pos += n;
                    written += n;
                    continue;
                }
            } else {
                let total = synth_primitive_len(step.primitive, f0);
                if self.wave_pos < total {
                    let n = (total - self.wave_pos).min(out.len() - written);
                    for i in 0..n {
                        out[written + i] = eval_synth_primitive(
                            step.primitive,
                            self.wave_pos + i,
                            step.scale,
                            self.knee,
                            f0,
                        );
                    }
                    self.wave_pos += n;
                    written += n;
                    continue;
                }
            }

            // Advance to next step
            self.step_idx += 1;
            self.wave_pos = 0;
            if self.step_idx < self.step_count {
                self.delay_rem =
                    (self.steps[self.step_idx].delay_ms as usize) * BANK_SAMPLE_RATE / 1000;
            }
        }

        written
    }
}

// ---------------------------------------------------------------------------
// Live Hentak Follow Synthesizer (5 ms / 120-sample chunks)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct FollowState {
    pub phase: f32,
    pub wanted: f32,
    pub kick_left: i32,
    pub brake_left: i32,
    pub kick_amp: f32,
    pub brake_amp: f32,
    pub silent_ns: i64,
}

impl FollowState {
    pub const fn new() -> Self {
        Self {
            phase: 0.0,
            wanted: 0.0,
            kick_left: 0,
            brake_left: 0,
            kick_amp: 0.0,
            brake_amp: 0.0,
            silent_ns: 0,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Renders one 5 ms (`FOLLOW_CHUNK_SAMPLES`) chunk for live game haptics,
    /// updates coil heat via NEON, and quantizes directly into `dst_i8` via NEON.
    /// Returns `true` if the stream has been silent long enough to go idle (>= 40 ms).
    pub fn render_and_quantize(
        &mut self,
        level: f32,
        knee: f32,
        f0: f32,
        now_ns: i64,
        coil: &mut CoilModel,
        dst_i8: &mut [i8; FOLLOW_CHUNK_SAMPLES],
    ) -> bool {
        let mut scratch = [0.0f32; FOLLOW_CHUNK_SAMPLES];
        let cycle = cycle_samples(f0) as i32;
        let w = TAU * f0 / (BANK_SAMPLE_RATE as f32);
        let target = clamp_f32(level, 0.0, 1.0) * knee;

        if target - self.wanted > KICK_RISE * knee {
            self.kick_left = KICK_CYCLES * cycle;
            self.kick_amp = clamp_f32(0.4 + 0.6 * (target - self.wanted) / knee, 0.4, 1.0);
        }
        if target <= 0.0 && self.wanted > 0.05 * knee {
            self.brake_left = cycle;
            self.brake_amp = self.wanted;
        }

        let from = if target > self.wanted {
            target
        } else {
            self.wanted
        };
        let inv_n = 1.0 / (FOLLOW_CHUNK_SAMPLES as f32);
        for i in 0..FOLLOW_CHUNK_SAMPLES {
            let l = from + (target - from) * ((i + 1) as f32) * inv_n;
            let d = if self.kick_left > 0 {
                self.kick_left -= 1;
                self.kick_amp
            } else if self.brake_left > 0 {
                self.brake_left -= 1;
                -self.brake_amp
            } else {
                l
            };
            scratch[i] = d * sin_f32(self.phase);
            self.phase += w;
            if self.phase >= TAU {
                self.phase -= TAU;
            }
        }

        self.wanted = target;
        if target <= 0.0 && self.kick_left == 0 && self.brake_left == 0 {
            self.silent_ns += (FOLLOW_CHUNK_SAMPLES as i64) * 1_000_000_000 / (BANK_SAMPLE_RATE as i64);
        } else {
            self.silent_ns = 0;
        }

        if self.silent_ns >= 40_000_000 {
            return true;
        }

        let gain = coil.integrate(&scratch, now_ns);
        quantize_f32_to_i8(&scratch, gain, dst_i8);
        false
    }
}
