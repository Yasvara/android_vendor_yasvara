// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-overshoot Fritsch–Carlson Monotone Cubic Hermite (PCHIP) +
//! velocity/acceleration-damped adaptive interpolator supporting
//! `1× (240 Hz)`, `2× (480 Hz)`, `3× (720 Hz)`, `4× (960 Hz)`, and
//! `8× (1920 Hz)` with immediate zero-latency `DOWN`/`UP`/`FOD` bypass.

use crate::types::{
    HalReportPoint, ACTION_DOWN, ACTION_MOVE, ACTION_UP, MAX_FINGERS, MAX_X, MAX_Y,
};

#[inline]
fn abs_f32(x: f32) -> f32 {
    if x < 0.0 {
        -x
    } else {
        x
    }
}

#[inline]
fn copysign_f32(mag: f32, sign: f32) -> f32 {
    let m = abs_f32(mag);
    if sign < 0.0 {
        -m
    } else {
        m
    }
}

#[inline]
fn round_i32(x: f32) -> i32 {
    if x >= 0.0 {
        (x + 0.5) as i32
    } else {
        (x - 0.5) as i32
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SlotHistory {
    active: bool,
    sample_count: u8,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    cur_point: HalReportPoint,
}

/// Evaluates the Fritsch–Carlson Monotone Cubic Hermite (PCHIP) interpolator
/// with quadratic deceleration damping (`pred_damping ∈ [0..=100]`),
/// automatic zero-tangent clamping on direction reversal (`v0 * v1 <= 0`),
/// and a hard `[min(p1, p2), max(p1, p2)]` envelope clamp.
#[inline]
pub fn eval_monotone_hermite_1d(
    p0: i32,
    p1: i32,
    p2: i32,
    sample_count: u8,
    t: f32,
    pred_damping: u8,
) -> i32 {
    if sample_count < 2 || p1 == p2 {
        return p2;
    }
    let t_clamped = t.clamp(0.0, 1.0);
    if sample_count == 2 {
        let lin = p1 as f32 + t_clamped * (p2 - p1) as f32;
        let lo = p1.min(p2);
        let hi = p1.max(p2);
        return round_i32(lin).clamp(lo, hi);
    }

    let v0 = (p1 - p0) as f32;
    let v1 = (p2 - p1) as f32;
    let a = v1 - v0;
    let abs_v0 = abs_f32(v0);
    let abs_v1 = abs_f32(v1);

    let damp_factor = (pred_damping.min(100) as f32) * 0.01; // 0.0 .. 1.0

    let (m1, m2) = if v0 * v1 > 0.0 {
        // Same direction: Fritsch-Carlson harmonic mean tangent
        let pchip = (2.0 * v0 * v1) / (v0 + v1);

        // Quadratic deceleration damping scaled by `pred_damping`
        let decel_damp = if abs_v1 < abs_v0 && abs_v0 > 1e-3 {
            let rho = abs_v1 / abs_v0;
            // Higher `pred_damping` increases damping strength on deceleration
            let quad = rho * rho;
            quad * (1.0 - 0.5 * damp_factor)
        } else {
            1.0
        };
        let mut t1 = decel_damp * pchip;

        // Acceleration-aware exit tangent (zero acceleration contribution when slowing down)
        let lambda_a = if abs_v1 >= abs_v0 {
            0.35 * (1.0 - 0.6 * damp_factor)
        } else {
            0.0
        };
        let mut t2 = v1 + 0.5 * lambda_a * a;

        // Strict Fritsch-Carlson monotonicity bound: |m| <= 2.5 * |v1|
        // (Guarantees alpha^2 + beta^2 <= 12.5? Better: 2.0^2 + 2.0^2 = 8 < 9!)
        let max_slope = 2.0 * abs_v1;
        t1 = copysign_f32(abs_f32(t1).min(max_slope), v1);
        t2 = copysign_f32(abs_f32(t2).min(max_slope), v1);
        (t1, t2)
    } else {
        // Direction reversal or dead-stop: zero entry tangent, strictly damped exit
        (0.0, v1)
    };

    let t2 = t_clamped * t_clamped;
    let t3 = t2 * t_clamped;
    let h00 = 2.0 * t3 - 3.0 * t2 + 1.0;
    let h10 = t3 - 2.0 * t2 + t_clamped;
    let h01 = -2.0 * t3 + 3.0 * t2;
    let h11 = t3 - t2;

    let val = h00 * (p1 as f32) + h10 * m1 + h01 * (p2 as f32) + h11 * m2;
    let lo = p1.min(p2);
    let hi = p1.max(p2);
    round_i32(val).clamp(lo, hi)
}

/// Multi-slot zero-overshoot adaptive interpolator (`1×` to `64×`, 240 Hz .. 15360 Hz)
/// with 3+-finger auto-downshift safety (`>= 7680 Hz` capped to `16× / 3840 Hz`).
#[derive(Clone, Copy, Debug)]
pub struct AdaptiveInterpolator {
    target_hz: u32,
    ic_rate_hz: u32,
    multiplier: u32,
    effective_multiplier: u32,
    pred_damping: u8,
    slots: [SlotHistory; MAX_FINGERS],
    last_count: usize,
    bypass_active: bool,
}

impl Default for AdaptiveInterpolator {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveInterpolator {
    pub const fn new() -> Self {
        Self {
            target_hz: 240,
            ic_rate_hz: 240,
            multiplier: 1,
            effective_multiplier: 1,
            pred_damping: 50,
            slots: [SlotHistory {
                active: false,
                sample_count: 0,
                x0: 0,
                y0: 0,
                x1: 0,
                y1: 0,
                x2: 0,
                y2: 0,
                cur_point: HalReportPoint::empty(),
            }; MAX_FINGERS],
            last_count: 0,
            bypass_active: false,
        }
    }

    pub fn reset(&mut self) {
        self.slots = [SlotHistory::default(); MAX_FINGERS];
        self.last_count = 0;
        self.effective_multiplier = self.multiplier;
        self.bypass_active = false;
    }

    pub fn set_target_hz(&mut self, hz: u32) {
        let norm_hz = match hz {
            0 | 240 => 240,
            480 | 720 | 960 | 1000 | 1920 | 3840 | 7680 | 15360 => hz,
            _ => 240,
        };
        self.target_hz = norm_hz;
        self.recompute_multiplier();
    }

    pub fn set_ic_rate_hz(&mut self, ic_hz: u32) {
        let clamped = ic_hz.clamp(60, 480);
        if self.ic_rate_hz != clamped {
            self.ic_rate_hz = clamped;
            self.recompute_multiplier();
        }
    }

    #[inline]
    fn recompute_multiplier(&mut self) {
        let base = self.ic_rate_hz.max(60);
        self.multiplier = if self.target_hz <= base || self.target_hz <= 240 {
            1
        } else {
            (self.target_hz / base).clamp(1, 64)
        };
        self.effective_multiplier = self.effective_multiplier_for(self.last_count);
    }

    pub fn set_damping(&mut self, pred_damping: u8) {
        self.pred_damping = pred_damping.min(100);
    }

    #[inline]
    pub const fn target_hz(&self) -> u32 {
        self.target_hz
    }

    #[inline]
    pub const fn multiplier(&self) -> u32 {
        self.multiplier
    }

    /// Auto-downshift safety: when `target_hz >= 7680` and `active_fingers >= 3`,
    /// cap effective sub-step multiplier to `16×` (`3840 Hz`) so multi-touch frames
    /// never overflow Android's 64 KiB `InputChannel` socket or trigger `SYN_DROPPED`.
    #[inline]
    pub const fn effective_multiplier_for(&self, active_fingers: usize) -> u32 {
        if self.target_hz >= 7680 && active_fingers >= 3 {
            16
        } else {
            self.multiplier
        }
    }

    /// Effective sub-step multiplier for the most recently pushed frame.
    #[inline]
    pub const fn effective_multiplier(&self) -> u32 {
        self.effective_multiplier
    }

    #[inline]
    pub const fn damping(&self) -> u8 {
        self.pred_damping
    }

    /// Returns the configured sub-tick timer period in nanoseconds based on actual `ic_rate_hz`.
    #[inline]
    pub const fn sub_tick_ns(&self) -> u64 {
        if self.target_hz == 1000 && self.ic_rate_hz == 240 {
            return 1_000_000;
        }
        let ic = if self.ic_rate_hz < 60 { 60 } else { self.ic_rate_hz } as u64;
        let mult = if self.multiplier == 0 { 1 } else { self.multiplier } as u64;
        let eff_hz = ic * mult;
        (1_000_000_000u64 + eff_hz / 2) / eff_hz
    }

    /// Returns the effective sub-tick timer period in nanoseconds (honoring 3+-finger auto-downshift).
    #[inline]
    pub const fn effective_sub_tick_ns(&self) -> u64 {
        if self.target_hz == 1000 && self.ic_rate_hz == 240 && self.effective_multiplier == 4 {
            return 1_000_000;
        }
        let ic = if self.ic_rate_hz < 60 { 60 } else { self.ic_rate_hz } as u64;
        let mult = if self.effective_multiplier == 0 {
            1
        } else {
            self.effective_multiplier
        } as u64;
        let eff_hz = ic * mult;
        (1_000_000_000u64 + eff_hz / 2) / eff_hz
    }

    /// Returns the configured sub-tick timer period in microseconds.
    #[inline]
    pub const fn sub_tick_us(&self) -> u32 {
        ((self.sub_tick_ns() + 500) / 1_000) as u32
    }

    /// Pushes a newly computed IC frame (`count <= MAX_FINGERS`) into per-slot history.
    /// Returns `true` if any slot has `DOWN`, `UP`, or `FOD` active (requiring immediate
    /// zero-latency bypass flush).
    pub fn push_frame(&mut self, points: &[HalReportPoint; MAX_FINGERS], count: usize) -> bool {
        let n = count.min(MAX_FINGERS);
        let mut seen = [false; MAX_FINGERS];
        let mut bypass = self.multiplier <= 1;

        for i in 0..n {
            let pt = points[i];
            if !pt.is_valid() {
                continue;
            }
            let sid = pt.slot_id();
            if sid >= MAX_FINGERS {
                continue;
            }
            seen[sid] = true;
            let h = &mut self.slots[sid];

            if pt.fod_active() || pt.point_action == ACTION_DOWN || pt.point_action == ACTION_UP {
                bypass = true;
            }

            match pt.point_action {
                ACTION_DOWN => {
                    h.active = true;
                    h.sample_count = 1;
                    h.x0 = pt.x;
                    h.y0 = pt.y;
                    h.x1 = pt.x;
                    h.y1 = pt.y;
                    h.x2 = pt.x;
                    h.y2 = pt.y;
                    h.cur_point = pt;
                }
                ACTION_MOVE => {
                    if !h.active || h.sample_count == 0 {
                        h.active = true;
                        h.sample_count = 1;
                        h.x0 = pt.x;
                        h.y0 = pt.y;
                        h.x1 = pt.x;
                        h.y1 = pt.y;
                        h.x2 = pt.x;
                        h.y2 = pt.y;
                    } else {
                        h.x0 = h.x1;
                        h.y0 = h.y1;
                        h.x1 = h.x2;
                        h.y1 = h.y2;
                        h.x2 = pt.x;
                        h.y2 = pt.y;
                        if h.sample_count < 3 {
                            h.sample_count += 1;
                        }
                    }
                    h.cur_point = pt;
                }
                ACTION_UP => {
                    h.active = true;
                    h.sample_count = 1;
                    h.x2 = pt.x;
                    h.y2 = pt.y;
                    h.cur_point = pt;
                }
                _ => {}
            }
        }

        // Clear slots not present in this frame
        let mut active_fingers = 0usize;
        for sid in 0..MAX_FINGERS {
            if !seen[sid] {
                self.slots[sid].active = false;
                self.slots[sid].sample_count = 0;
            } else {
                active_fingers += 1;
            }
        }

        self.last_count = active_fingers;
        self.effective_multiplier = self.effective_multiplier_for(active_fingers);
        self.bypass_active = bypass;
        bypass
    }

    /// Evaluates interpolated coordinates at `sub_step ∈ 1..=effective_multiplier`.
    /// `DOWN`, `UP`, and `FOD` slots pass through verbatim with zero delay.
    pub fn eval_step(
        &self,
        sub_step: u32,
        out: &mut [HalReportPoint; MAX_FINGERS],
    ) -> usize {
        let m = self.effective_multiplier.max(1);
        let step = sub_step.clamp(1, m);
        let t = (step as f32) / (m as f32);
        let mut written = 0usize;

        for sid in 0..MAX_FINGERS {
            let h = &self.slots[sid];
            if !h.active || !h.cur_point.is_valid() {
                continue;
            }
            let mut pt = h.cur_point;
            if pt.point_action == ACTION_MOVE && !pt.fod_active() && m > 1 && step < m {
                pt.x = eval_monotone_hermite_1d(
                    h.x0,
                    h.x1,
                    h.x2,
                    h.sample_count,
                    t,
                    self.pred_damping,
                )
                .clamp(0, MAX_X);
                pt.y = eval_monotone_hermite_1d(
                    h.y0,
                    h.y1,
                    h.y2,
                    h.sample_count,
                    t,
                    self.pred_damping,
                )
                .clamp(0, MAX_Y);
            }
            out[written] = pt;
            written += 1;
        }
        written
    }

    /// Forward-extrapolates sub-step `sub_step ∈ 1..effective_multiplier` ahead of the real
    /// current frame `p2` (zero-lag mode: `p2` is already emitted immediately on the RT thread).
    /// Applies deceleration damping and clamps `|Δ| <= |p2 - p1|`, returning exact `p2` on
    /// direction reversal or stationary hold.
    #[allow(dead_code)]
    pub fn eval_predict(
        &self,
        sub_step: u32,
        out: &mut [HalReportPoint; MAX_FINGERS],
    ) -> usize {
        let m = self.effective_multiplier.max(1);
        let step = sub_step.clamp(1, m);
        let t = (step as f32) / (m as f32);
        let damp_factor = (self.pred_damping.min(100) as f32) * 0.01;
        let mut written = 0usize;

        for sid in 0..MAX_FINGERS {
            let h = &self.slots[sid];
            if !h.active || !h.cur_point.is_valid() {
                continue;
            }
            let mut pt = h.cur_point;
            if pt.point_action == ACTION_MOVE && !pt.fod_active() && m > 1 && h.sample_count >= 2 {
                pt.x = eval_forward_predict_1d(
                    h.x0,
                    h.x1,
                    h.x2,
                    h.sample_count,
                    t,
                    damp_factor,
                )
                .clamp(0, MAX_X);
                pt.y = eval_forward_predict_1d(
                    h.y0,
                    h.y1,
                    h.y2,
                    h.sample_count,
                    t,
                    damp_factor,
                )
                .clamp(0, MAX_Y);
            }
            out[written] = pt;
            written += 1;
        }
        written
    }
}

#[inline]
fn eval_forward_predict_1d(
    p0: i32,
    p1: i32,
    p2: i32,
    sample_count: u8,
    t: f32,
    damp_factor: f32,
) -> i32 {
    if sample_count < 2 || p1 == p2 {
        return p2;
    }
    let v1 = (p2 - p1) as f32;
    let abs_v1 = abs_f32(v1);
    let gain = if sample_count >= 3 {
        let v0 = (p1 - p0) as f32;
        if v0 * v1 <= 0.0 {
            // Direction reversal: never overshoot past `p2`.
            return p2;
        }
        let abs_v0 = abs_f32(v0);
        if abs_v1 < abs_v0 && abs_v0 > 1e-3 {
            let rho = abs_v1 / abs_v0;
            rho * rho * (1.0 - 0.5 * damp_factor)
        } else {
            1.0 - 0.25 * damp_factor
        }
    } else {
        0.5 * (1.0 - 0.25 * damp_factor)
    };
    let raw_delta = v1 * t * gain;
    let clamped = copysign_f32(abs_f32(raw_delta).min(abs_v1), v1);
    p2 + round_i32(clamped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PROP_FOD_FLAG, PROP_SLOT_ID};

    fn pt(slot: i32, action: i32, x: i32, y: i32, fod: bool) -> HalReportPoint {
        let mut p = HalReportPoint::empty();
        p.x = x;
        p.y = y;
        p.point_action = action;
        p.prop[PROP_SLOT_ID] = slot;
        p.prop[PROP_FOD_FLAG] = i32::from(fod);
        p
    }

    #[test]
    fn zero_overshoot_on_flick_stop_all_rates() {
        let rates = [480u32, 720, 960, 1000, 1920, 3840, 7680, 15360];
        let traj = [0, 5000, 10000, 10000, 10000];

        for &hz in &rates {
            let mut interp = AdaptiveInterpolator::new();
            interp.set_target_hz(hz);
            interp.set_damping(50);

            let mut prev_x = traj[0];
            for (idx, &x) in traj.iter().enumerate() {
                let mut frame = [HalReportPoint::empty(); MAX_FINGERS];
                let action = if idx == 0 { ACTION_DOWN } else { ACTION_MOVE };
                frame[0] = pt(0, action, x, 50000, false);
                interp.push_frame(&frame, 1);

                let lo = prev_x.min(x);
                let hi = prev_x.max(x);
                let mut out = [HalReportPoint::empty(); MAX_FINGERS];
                let mut last_sub = prev_x;
                for s in 1..=interp.multiplier() {
                    let n = interp.eval_step(s, &mut out);
                    assert_eq!(n, 1);
                    let sx = out[0].x;
                    assert!(
                        sx >= lo && sx <= hi,
                        "hz={hz} step={s}: overshoot sx={sx} outside [{lo}, {hi}]"
                    );
                    assert!(
                        sx >= last_sub,
                        "hz={hz} step={s}: non-monotone flick sx={sx} < {last_sub}"
                    );
                    last_sub = sx;
                }
                prev_x = x;
            }
        }
    }

    #[test]
    fn zero_overshoot_on_sharp_zigzag_reversal_all_rates() {
        let rates = [480u32, 720, 960, 1000, 1920, 3840, 7680, 15360];
        // Sharp 180° reversals (stock Lagrange overshoots 10000 -> 10500 here!)
        let traj = [0, 10000, 8000, 12000, 6000, 9000];

        for &hz in &rates {
            let mut interp = AdaptiveInterpolator::new();
            interp.set_target_hz(hz);
            interp.set_damping(50);

            let mut prev_x = traj[0];
            for (idx, &x) in traj.iter().enumerate() {
                let mut frame = [HalReportPoint::empty(); MAX_FINGERS];
                let action = if idx == 0 { ACTION_DOWN } else { ACTION_MOVE };
                frame[0] = pt(0, action, x, 40000, false);
                interp.push_frame(&frame, 1);

                let lo = prev_x.min(x);
                let hi = prev_x.max(x);
                let mut out = [HalReportPoint::empty(); MAX_FINGERS];
                for s in 1..=interp.multiplier() {
                    let n = interp.eval_step(s, &mut out);
                    assert_eq!(n, 1);
                    let sx = out[0].x;
                    assert!(
                        sx >= lo && sx <= hi,
                        "hz={hz} idx={idx} step={s}: reversal overshoot sx={sx} outside [{lo}, {hi}]"
                    );
                }
                prev_x = x;
            }
        }
    }

    #[test]
    fn immediate_zero_latency_bypass_on_down_up_and_fod() {
        let mut interp = AdaptiveInterpolator::new();
        interp.set_target_hz(1920);
        assert_eq!(interp.multiplier(), 8);

        let mut frame = [HalReportPoint::empty(); MAX_FINGERS];
        frame[0] = pt(0, ACTION_DOWN, 64000, 251800, false);
        assert!(interp.push_frame(&frame, 1), "DOWN must trigger bypass");

        frame[0] = pt(0, ACTION_MOVE, 64100, 251800, false);
        assert!(!interp.push_frame(&frame, 1), "normal MOVE does not bypass");

        frame[0] = pt(0, ACTION_MOVE, 64200, 251800, true);
        assert!(interp.push_frame(&frame, 1), "FOD active must trigger bypass");
        let mut out = [HalReportPoint::empty(); MAX_FINGERS];
        interp.eval_step(1, &mut out);
        assert_eq!(out[0].x, 64200, "FOD must pass through without interpolation delay");

        frame[0] = pt(0, ACTION_UP, 64200, 251800, false);
        assert!(interp.push_frame(&frame, 1), "UP must trigger bypass");
    }

    #[test]
    fn test_high_rate_3_finger_auto_downshift_safety() {
        for &(hz, base_mult, base_ns) in &[(7680u32, 32u32, 130_208u64), (15360, 64, 65_104)] {
            let mut interp = AdaptiveInterpolator::new();
            interp.set_target_hz(hz);
            assert_eq!(interp.multiplier(), base_mult);
            assert_eq!(interp.sub_tick_ns(), base_ns);

            // 2 fingers: full configured rate
            let mut frame2 = [HalReportPoint::empty(); MAX_FINGERS];
            frame2[0] = pt(0, ACTION_MOVE, 20_000, 50_000, false);
            frame2[1] = pt(1, ACTION_MOVE, 80_000, 50_000, false);
            interp.push_frame(&frame2, 2);
            assert_eq!(interp.effective_multiplier(), base_mult);
            assert_eq!(interp.effective_sub_tick_ns(), base_ns);

            // 3 fingers: auto-downshift to 16x (3840 Hz / 260_417 ns)
            let mut frame3 = frame2;
            frame3[2] = pt(2, ACTION_MOVE, 50_000, 120_000, false);
            interp.push_frame(&frame3, 3);
            assert_eq!(
                interp.effective_multiplier(),
                16,
                "hz={hz} with 3 fingers must auto-downshift to 16x"
            );
            assert_eq!(interp.effective_sub_tick_ns(), 260_417);

            // 5 fingers: still safely capped at 16x (3840 Hz)
            let mut frame5 = frame3;
            frame5[3] = pt(3, ACTION_MOVE, 30_000, 180_000, false);
            frame5[4] = pt(4, ACTION_MOVE, 90_000, 180_000, false);
            interp.push_frame(&frame5, 5);
            assert_eq!(interp.effective_multiplier(), 16);
            assert_eq!(interp.effective_sub_tick_ns(), 260_417);
        }
    }
}
