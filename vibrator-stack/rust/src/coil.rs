// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! LRA voice-coil thermal model matching onyx's sih688x bench calibration.
//!
//! Bench measurements (2026-11-03): 6 x 150 ms of full-scale f0 at 9.2 V raised
//! coil resistance by 10.8% (~+28 C), cooling with time constant ~15 s.

use crate::math::{clamp_f32, exp_neg_f32};
use crate::simd::sum_squares_f32;

pub const SAMPLE_RATE_HZ: f32 = 24_000.0;
pub const COIL_OHM: f32 = 10.4;
pub const COIL_JOULE_PER_C: f32 = 0.13;
pub const COIL_TAU_S: f32 = 15.0;
pub const COIL_SOFT_C: f32 = 25.0;
pub const COIL_HARD_C: f32 = 45.0;
pub const COIL_FLOOR: f32 = 0.35;
pub const BOOST_SHED_C: f32 = 10.0;

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct CoilModel {
    pub coil_c: f32,
    pub boost_volts: f32,
    pub stamp_ns: i64,
}

impl CoilModel {
    pub const fn new(boost_volts: f32, now_ns: i64) -> Self {
        Self {
            coil_c: 0.0,
            boost_volts,
            stamp_ns: now_ns,
        }
    }

    /// Estimates current coil rise above ambient (deg C) without mutating state.
    #[inline]
    pub fn rise_c(&self, now_ns: i64) -> f32 {
        let dt = (now_ns.saturating_sub(self.stamp_ns)) as f32 * 1e-9;
        if dt > 0.0 {
            self.coil_c * exp_neg_f32(-dt / COIL_TAU_S)
        } else {
            self.coil_c
        }
    }

    /// Computes texture boost retention factor in `[0.0, 1.0]` as coil rises
    /// between `BOOST_SHED_C` (10 C) and `COIL_SOFT_C` (25 C).
    #[inline]
    pub fn boost_keep(&self, now_ns: i64) -> f32 {
        let rise = self.rise_c(now_ns);
        clamp_f32(
            (COIL_SOFT_C - rise) / (COIL_SOFT_C - BOOST_SHED_C),
            0.0,
            1.0,
        )
    }

    /// Integrates energy of `samples` into the coil model using NEON sum-of-squares
    /// and returns the allowed output gain in `[COIL_FLOOR, 1.0]`.
    #[inline]
    pub fn integrate(&mut self, samples: &[f32], now_ns: i64) -> f32 {
        let sq = sum_squares_f32(samples);
        let dt = (now_ns.saturating_sub(self.stamp_ns)) as f32 * 1e-9;
        if dt > 0.0 {
            self.coil_c *= exp_neg_f32(-dt / COIL_TAU_S);
        }
        self.stamp_ns = now_ns;

        let joules = (sq / SAMPLE_RATE_HZ) * (self.boost_volts * self.boost_volts) / COIL_OHM;
        self.coil_c += joules / COIL_JOULE_PER_C;

        if self.coil_c <= COIL_SOFT_C {
            1.0
        } else {
            let t = (self.coil_c - COIL_SOFT_C) / (COIL_HARD_C - COIL_SOFT_C);
            let gain = 1.0 - t * (1.0 - COIL_FLOOR);
            if gain < COIL_FLOOR {
                COIL_FLOOR
            } else {
                gain
            }
        }
    }
}
