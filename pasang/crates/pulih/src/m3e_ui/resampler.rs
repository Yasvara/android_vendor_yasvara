// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Android-grade 240Hz touch resampler and VSync phase choreographer.
//!
//! 100% pure Rust `std`-only with zero heap allocations and zero external crates.
//! Implements Android `InputTransport`-style linear interpolation and bounded
//! frame-ahead extrapolation (`<= 4.0 ms` and `<= 50%` of the final segment),
//! ordinary least-squares velocity estimation over a 55 ms kernel-timestamped
//! window, and phase-locked VSync cadence tracking with `RESAMPLE_LATENCY`
//! (`2.0 ms` pre-scanout) prediction.

/// Fixed capacity of the zero-allocation touch sample ring buffer.
pub const TOUCH_RING_CAPACITY: usize = 16;

/// Maximum forward extrapolation horizon (4.0 ms, matching Android `InputTransport`).
pub const MAX_EXTRAPOLATION_NS: u64 = 4_000_000;

/// Maximum fraction of the last segment's travel allowed during extrapolation (50%).
pub const MAX_EXTRAPOLATION_RATIO: f64 = 0.5;

/// Time window (55 ms, within Android's 40–60 ms fling window) for least-squares velocity.
pub const VELOCITY_WINDOW_NS: u64 = 55_000_000;

/// Lead time before next VSync scanout at which touch coordinates are resampled (2.0 ms).
pub const RESAMPLE_LATENCY_NS: u64 = 2_000_000;

/// Minimum physics timestep returned by [`VsyncChoreographer::on_vblank`] (1 ms).
pub const MIN_DT_S: f32 = 0.001;

/// Maximum physics timestep returned by [`VsyncChoreographer::on_vblank`] (33 ms).
pub const MAX_DT_S: f32 = 0.033;

/// Rolling window length for VSync frame interval and jitter statistics.
const STATS_WINDOW: usize = 64;

/// Single kernel-timestamped touch coordinate sample.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TouchSample {
    pub x: f32,
    pub y: f32,
    pub t_ns: u64,
}

/// Zero-allocation fixed-size ring-buffer touch resampler and velocity estimator.
#[derive(Clone, Copy, Debug)]
pub struct TouchResampler {
    buf: [TouchSample; TOUCH_RING_CAPACITY],
    head: usize,
    len: usize,
}

impl Default for TouchResampler {
    fn default() -> Self {
        Self::new()
    }
}

impl TouchResampler {
    /// Creates an empty `TouchResampler`.
    pub const fn new() -> Self {
        Self {
            buf: [TouchSample {
                x: 0.0,
                y: 0.0,
                t_ns: 0,
            }; TOUCH_RING_CAPACITY],
            head: 0,
            len: 0,
        }
    }

    /// Clears all buffered samples (call on `TouchDown` / `TouchUp`).
    pub fn reset(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// Returns the number of valid samples currently stored in the ring buffer.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no samples are currently buffered.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the most recent touch sample, if any.
    pub fn latest(&self) -> Option<TouchSample> {
        if self.len == 0 {
            None
        } else {
            Some(self.sample_at(self.len - 1))
        }
    }

    /// Appends a kernel-timestamped touch sample.
    ///
    /// Duplicate or backwards timestamps (`t_ns <= latest.t_ns`) and non-finite
    /// coordinates are ignored cleanly.
    pub fn push(&mut self, x: f32, y: f32, t_ns: u64) {
        if !x.is_finite() || !y.is_finite() {
            return;
        }
        if self.len > 0 {
            let last = self.sample_at(self.len - 1);
            if t_ns <= last.t_ns {
                return;
            }
        }
        self.buf[self.head] = TouchSample { x, y, t_ns };
        self.head = (self.head + 1) % TOUCH_RING_CAPACITY;
        if self.len < TOUCH_RING_CAPACITY {
            self.len += 1;
        }
    }

    /// Resamples the touch trajectory at `target_ns`.
    ///
    /// - When `target_ns` lies between two buffered samples `s0` and `s1`, performs
    ///   exact linear interpolation.
    /// - When `target_ns` is ahead of the newest sample, extrapolates along the last
    ///   segment with the prediction horizon capped at `+4_000_000 ns` (`4.0 ms`) and
    ///   clamped to at most 50% of the last segment's travel.
    /// - When `target_ns` precedes the oldest buffered sample, returns the oldest sample.
    pub fn resample(&self, target_ns: u64) -> Option<(f32, f32)> {
        if self.len == 0 {
            return None;
        }
        let oldest = self.sample_at(0);
        if self.len == 1 || target_ns <= oldest.t_ns {
            return Some((oldest.x, oldest.y));
        }

        let newest = self.sample_at(self.len - 1);
        if target_ns == newest.t_ns {
            return Some((newest.x, newest.y));
        }

        if target_ns < newest.t_ns {
            // Walk backwards from newest to oldest to find the bracketing segment.
            for idx in (1..self.len).rev() {
                let s0 = self.sample_at(idx - 1);
                let s1 = self.sample_at(idx);
                if target_ns >= s0.t_ns && target_ns <= s1.t_ns {
                    let span = s1.t_ns - s0.t_ns;
                    if span == 0 {
                        return Some((s1.x, s1.y));
                    }
                    let alpha = (target_ns - s0.t_ns) as f64 / span as f64;
                    let x = (s0.x as f64 + (s1.x as f64 - s0.x as f64) * alpha) as f32;
                    let y = (s0.y as f64 + (s1.y as f64 - s0.y as f64) * alpha) as f32;
                    return Some((x, y));
                }
            }
            return Some((newest.x, newest.y));
        }

        // Frame-ahead extrapolation along the final segment, bounded by both
        // MAX_EXTRAPOLATION_NS (4.0 ms) and MAX_EXTRAPOLATION_RATIO (50% of last segment).
        let prev = self.sample_at(self.len - 2);
        let seg_dt_ns = newest.t_ns - prev.t_ns;
        if seg_dt_ns == 0 {
            return Some((newest.x, newest.y));
        }
        let pred_dt_ns = (target_ns - newest.t_ns).min(MAX_EXTRAPOLATION_NS);
        let alpha = (pred_dt_ns as f64 / seg_dt_ns as f64).min(MAX_EXTRAPOLATION_RATIO);
        let x = (newest.x as f64 + (newest.x as f64 - prev.x as f64) * alpha) as f32;
        let y = (newest.y as f64 + (newest.y as f64 - prev.y as f64) * alpha) as f32;
        Some((x, y))
    }

    /// Estimates instantaneous touch velocity `(vx, vy)` in pixels per second
    /// using ordinary least-squares linear regression over the most recent
    /// 55 ms of kernel-timestamped samples.
    pub fn velocity_px_per_sec(&self) -> (f32, f32) {
        if self.len < 2 {
            return (0.0, 0.0);
        }

        let newest = self.sample_at(self.len - 1);
        let cutoff_ns = newest.t_ns.saturating_sub(VELOCITY_WINDOW_NS);

        // Locate the first sample within the velocity regression window.
        let mut start_idx = self.len - 1;
        for idx in (0..self.len).rev() {
            if self.sample_at(idx).t_ns >= cutoff_ns {
                start_idx = idx;
            } else {
                break;
            }
        }

        let count = self.len - start_idx;
        if count < 2 {
            return (0.0, 0.0);
        }

        let t0_ns = self.sample_at(start_idx).t_ns;
        let inv_n = 1.0_f64 / count as f64;

        // Pass 1: compute means in seconds / pixels (relative to t0_ns).
        let mut t_sum = 0.0_f64;
        let mut x_sum = 0.0_f64;
        let mut y_sum = 0.0_f64;
        for idx in start_idx..self.len {
            let s = self.sample_at(idx);
            t_sum += (s.t_ns - t0_ns) as f64 * 1e-9;
            x_sum += s.x as f64;
            y_sum += s.y as f64;
        }
        let t_mean = t_sum * inv_n;
        let x_mean = x_sum * inv_n;
        let y_mean = y_sum * inv_n;

        // Pass 2: centered covariance / variance for numerical stability.
        let mut s_tt = 0.0_f64;
        let mut s_tx = 0.0_f64;
        let mut s_ty = 0.0_f64;
        for idx in start_idx..self.len {
            let s = self.sample_at(idx);
            let dt = (s.t_ns - t0_ns) as f64 * 1e-9 - t_mean;
            s_tt += dt * dt;
            s_tx += dt * (s.x as f64 - x_mean);
            s_ty += dt * (s.y as f64 - y_mean);
        }

        if s_tt <= 1e-12 {
            return (0.0, 0.0);
        }

        ((s_tx / s_tt) as f32, (s_ty / s_tt) as f32)
    }

    #[inline]
    fn sample_at(&self, logical_idx: usize) -> TouchSample {
        let start = (self.head + TOUCH_RING_CAPACITY - self.len) % TOUCH_RING_CAPACITY;
        self.buf[(start + logical_idx) % TOUCH_RING_CAPACITY]
    }
}

/// Phase-locked VSync choreographer tracking frame cadence, missed VSyncs,
/// rolling jitter statistics, and pre-scanout touch resampling timestamps.
#[derive(Clone, Copy, Debug)]
pub struct VsyncChoreographer {
    pub refresh_hz: u32,
    pub period_ns: u64,
    pub last_vblank_ns: u64,
    pub frame_count: u64,
    pub missed_vsyncs: u64,
    delta_ns_buf: [u64; STATS_WINDOW],
    jitter_us_buf: [u32; STATS_WINDOW],
    stats_head: usize,
    stats_len: usize,
}

impl Default for VsyncChoreographer {
    fn default() -> Self {
        Self::new(120)
    }
}

impl VsyncChoreographer {
    /// Creates a new `VsyncChoreographer` locked to `refresh_hz` (e.g. 120Hz -> `8_333_333 ns`).
    pub fn new(refresh_hz: u32) -> Self {
        let hz = refresh_hz.max(1);
        let period_ns = 1_000_000_000u64 / hz as u64;
        Self {
            refresh_hz: hz,
            period_ns,
            last_vblank_ns: 0,
            frame_count: 0,
            missed_vsyncs: 0,
            delta_ns_buf: [0; STATS_WINDOW],
            jitter_us_buf: [0; STATS_WINDOW],
            stats_head: 0,
            stats_len: 0,
        }
    }

    /// Updates the target display refresh rate and period.
    pub fn set_refresh_hz(&mut self, refresh_hz: u32) {
        let hz = refresh_hz.max(1);
        self.refresh_hz = hz;
        self.period_ns = 1_000_000_000u64 / hz as u64;
    }

    /// Resets phase lock and rolling statistics while preserving `refresh_hz`.
    pub fn reset(&mut self) {
        self.last_vblank_ns = 0;
        self.frame_count = 0;
        self.missed_vsyncs = 0;
        self.stats_head = 0;
        self.stats_len = 0;
    }

    /// Records a hardware VBlank timestamp, updates phase lock and missed-VSync
    /// counters, and returns a clamped physics timestep `dt_s` in `0.001..=0.033`.
    pub fn on_vblank(&mut self, vblank_ns: u64) -> f32 {
        let nominal_dt =
            (self.period_ns as f64 * 1e-9).clamp(MIN_DT_S as f64, MAX_DT_S as f64) as f32;

        if self.frame_count == 0 {
            self.last_vblank_ns = vblank_ns;
            self.frame_count = 1;
            return nominal_dt;
        }

        if vblank_ns <= self.last_vblank_ns {
            return nominal_dt;
        }

        let delta_ns = vblank_ns - self.last_vblank_ns;
        self.last_vblank_ns = vblank_ns;
        self.frame_count += 1;

        // Count missed VSyncs whenever delta exceeds 1.5x the nominal period.
        let miss_threshold_ns = self.period_ns + self.period_ns / 2;
        if delta_ns > miss_threshold_ns {
            let intervals = ((delta_ns + self.period_ns / 2) / self.period_ns).max(2);
            self.missed_vsyncs += intervals - 1;
        }

        let jitter_us = (delta_ns.abs_diff(self.period_ns) / 1_000).min(u32::MAX as u64) as u32;
        self.delta_ns_buf[self.stats_head] = delta_ns;
        self.jitter_us_buf[self.stats_head] = jitter_us;
        self.stats_head = (self.stats_head + 1) % STATS_WINDOW;
        if self.stats_len < STATS_WINDOW {
            self.stats_len += 1;
        }

        (delta_ns as f64 * 1e-9).clamp(MIN_DT_S as f64, MAX_DT_S as f64) as f32
    }

    /// Returns the optimal touch resampling timestamp for the next frame:
    /// `next_vsync_ns - 2_000_000` (2.0 ms before scanout, matching Android's
    /// `RESAMPLE_LATENCY`).
    pub fn sample_time_for_next_frame(&self, now_ns: u64) -> u64 {
        let next_vsync_ns = if self.frame_count == 0 {
            now_ns.saturating_add(self.period_ns)
        } else if now_ns < self.last_vblank_ns {
            self.last_vblank_ns
        } else {
            let elapsed = now_ns - self.last_vblank_ns;
            let steps = (elapsed / self.period_ns) + 1;
            self.last_vblank_ns
                .saturating_add(steps.saturating_mul(self.period_ns))
        };

        next_vsync_ns.saturating_sub(RESAMPLE_LATENCY_NS)
    }

    /// Returns `(effective_fps, missed_vsyncs, avg_jitter_us)` over the rolling window.
    pub fn summary(&self) -> (f32, u64, u32) {
        if self.stats_len == 0 {
            return (self.refresh_hz as f32, self.missed_vsyncs, 0);
        }

        let mut total_delta_ns: u128 = 0;
        let mut total_jitter_us: u64 = 0;
        for idx in 0..self.stats_len {
            total_delta_ns += self.delta_ns_buf[idx] as u128;
            total_jitter_us += self.jitter_us_buf[idx] as u64;
        }

        let effective_fps = if total_delta_ns > 0 {
            (self.stats_len as f64 * 1_000_000_000.0 / total_delta_ns as f64) as f32
        } else {
            self.refresh_hz as f32
        };
        let avg_jitter_us = (total_jitter_us / self.stats_len as u64) as u32;

        (effective_fps, self.missed_vsyncs, avg_jitter_us)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jittery_240hz_touch_resampled_at_120hz_has_sub_half_percent_variance() {
        let mut resampler = TouchResampler::new();
        let vx_px_per_sec = 1200.0_f64;
        let vy_px_per_sec = -600.0_f64;

        // Irregular 240Hz arrival intervals: 3ms, 5ms, 2ms, 6ms (avg 4.0ms).
        let jitter_pattern_ns: [u64; 4] = [3_000_000, 5_000_000, 2_000_000, 6_000_000];
        let period_120hz_ns: u64 = 8_333_333;

        let mut t_touch_ns: u64 = 1_000_000_000;
        let t_start_ns = t_touch_ns;
        resampler.push(100.0, 500.0, t_touch_ns);

        // Drive 12 frames (100 ms) of interleaved jittery touch arrivals and exact 8.333ms reads.
        let mut step_idx = 0usize;
        let mut frame_deltas_x = Vec::new();
        let mut frame_deltas_y = Vec::new();
        let mut prev_pos: Option<(f32, f32)> = None;

        for frame in 1..=12u64 {
            let target_ns = t_start_ns + frame * period_120hz_ns;
            while t_touch_ns < target_ns {
                t_touch_ns += jitter_pattern_ns[step_idx % jitter_pattern_ns.len()];
                step_idx += 1;
                let elapsed_s = (t_touch_ns - t_start_ns) as f64 * 1e-9;
                let x = (100.0 + vx_px_per_sec * elapsed_s) as f32;
                let y = (500.0 + vy_px_per_sec * elapsed_s) as f32;
                resampler.push(x, y, t_touch_ns);
            }

            let pos = resampler
                .resample(target_ns)
                .expect("resampler must yield a point");
            if let Some(prev) = prev_pos {
                frame_deltas_x.push(pos.0 - prev.0);
                frame_deltas_y.push(pos.1 - prev.1);
            }
            prev_pos = Some(pos);
        }

        let expected_dx = (vx_px_per_sec * period_120hz_ns as f64 * 1e-9) as f32;
        let expected_dy = (vy_px_per_sec * period_120hz_ns as f64 * 1e-9) as f32;

        for (&dx, &dy) in frame_deltas_x.iter().zip(frame_deltas_y.iter()) {
            let err_x = ((dx - expected_dx) / expected_dx).abs();
            let err_y = ((dy - expected_dy) / expected_dy).abs();
            assert!(
                err_x < 0.005,
                "dx variance {:.6} exceeded 0.5% (got {}, expected {})",
                err_x,
                dx,
                expected_dx
            );
            assert!(
                err_y < 0.005,
                "dy variance {:.6} exceeded 0.5% (got {}, expected {})",
                err_y,
                dy,
                expected_dy
            );
        }
    }

    #[test]
    fn extrapolation_never_overshoots_4ms_or_half_segment_travel() {
        // Case 1: 10ms segment -> 4ms cap gives 0.4x travel, even when querying +20ms ahead.
        let mut r1 = TouchResampler::new();
        r1.push(0.0, 0.0, 10_000_000);
        r1.push(100.0, 200.0, 20_000_000);

        let (x_4ms, y_4ms) = r1.resample(24_000_000).unwrap();
        let (x_20ms, y_20ms) = r1.resample(40_000_000).unwrap();
        assert!((x_4ms - 140.0).abs() < 1e-4, "expected 140.0, got {}", x_4ms);
        assert!((y_4ms - 280.0).abs() < 1e-4, "expected 280.0, got {}", y_4ms);
        assert!(
            (x_20ms - x_4ms).abs() < 1e-4 && (y_20ms - y_4ms).abs() < 1e-4,
            "extrapolation overshot past 4ms cap: ({}, {}) vs ({}, {})",
            x_20ms,
            y_20ms,
            x_4ms,
            y_4ms
        );

        // Case 2: 4ms segment -> 50% travel clamp limits +4ms prediction to +2ms (50% of segment).
        let mut r2 = TouchResampler::new();
        r2.push(0.0, 0.0, 10_000_000);
        r2.push(40.0, -80.0, 14_000_000);

        let (x_clamped, y_clamped) = r2.resample(18_000_000).unwrap();
        assert!(
            (x_clamped - 60.0).abs() < 1e-4,
            "expected 50% segment clamp at 60.0, got {}",
            x_clamped
        );
        assert!(
            (y_clamped - (-120.0)).abs() < 1e-4,
            "expected 50% segment clamp at -120.0, got {}",
            y_clamped
        );
    }

    #[test]
    fn least_squares_velocity_recovers_2400_px_per_sec_within_2_percent() {
        let mut resampler = TouchResampler::new();
        let true_vx = 2400.0_f64;
        let true_vy = -1200.0_f64;

        // Irregular 240Hz arrival intervals + deterministic sub-pixel touch digitizer noise.
        let dt_pattern_ns: [u64; 4] = [3_000_000, 5_000_000, 2_000_000, 6_000_000];
        let noise_px: [f64; 8] = [0.35, -0.4, 0.25, -0.3, 0.45, -0.2, 0.15, -0.35];

        let mut t_ns: u64 = 500_000_000;
        let t0_ns = t_ns;
        resampler.push(50.0, 900.0, t_ns);

        for i in 0..14usize {
            t_ns += dt_pattern_ns[i % dt_pattern_ns.len()];
            let elapsed_s = (t_ns - t0_ns) as f64 * 1e-9;
            let x = (50.0 + true_vx * elapsed_s + noise_px[i % noise_px.len()]) as f32;
            let y = (900.0 + true_vy * elapsed_s - noise_px[(i + 3) % noise_px.len()]) as f32;
            resampler.push(x, y, t_ns);
        }

        let (vx, vy) = resampler.velocity_px_per_sec();
        let rel_err_x = ((vx as f64 - true_vx) / true_vx).abs();
        let rel_err_y = ((vy as f64 - true_vy) / true_vy).abs();

        assert!(
            rel_err_x < 0.02,
            "vx error {:.3}% exceeded 2% (got {}, expected {})",
            rel_err_x * 100.0,
            vx,
            true_vx
        );
        assert!(
            rel_err_y < 0.02,
            "vy error {:.3}% exceeded 2% (got {}, expected {})",
            rel_err_y * 100.0,
            vy,
            true_vy
        );
    }

    #[test]
    fn ring_buffer_wrap_duplicate_timestamps_and_reset() {
        let mut r = TouchResampler::new();
        assert!(r.is_empty());
        assert_eq!(r.resample(1_000), None);
        assert_eq!(r.velocity_px_per_sec(), (0.0, 0.0));

        for i in 0..32u64 {
            r.push(i as f32 * 10.0, 0.0, 1_000_000 + i * 4_000_000);
        }
        assert_eq!(r.len(), TOUCH_RING_CAPACITY);
        let latest = r.latest().unwrap();
        assert_eq!(latest.t_ns, 1_000_000 + 31 * 4_000_000);

        // Duplicate and backwards timestamps must be ignored cleanly.
        r.push(9999.0, 9999.0, latest.t_ns);
        r.push(9999.0, 9999.0, latest.t_ns - 1);
        assert_eq!(r.latest().unwrap(), latest);

        // Non-finite inputs must be ignored cleanly.
        r.push(f32::NAN, 0.0, latest.t_ns + 4_000_000);
        assert_eq!(r.latest().unwrap(), latest);

        r.reset();
        assert!(r.is_empty());
        assert_eq!(r.resample(latest.t_ns), None);
    }

    #[test]
    fn vsync_choreographer_phase_lock_missed_vsyncs_and_dt_clamping() {
        let mut vc = VsyncChoreographer::new(120);
        assert_eq!(vc.refresh_hz, 120);
        assert_eq!(vc.period_ns, 8_333_333);

        let mut t = 1_000_000_000u64;
        let dt0 = vc.on_vblank(t);
        assert!((dt0 - 0.008333333).abs() < 1e-5);

        // 10 steady 120Hz vblanks.
        for _ in 0..10 {
            t += 8_333_333;
            let dt = vc.on_vblank(t);
            assert!((dt - 0.008333333).abs() < 1e-5);
        }

        // Next frame sample time should be exactly next_vsync_ns - 2_000_000.
        let sample_t = vc.sample_time_for_next_frame(t + 500_000);
        assert_eq!(sample_t, t + 8_333_333 - 2_000_000);

        let (fps, missed, avg_jitter) = vc.summary();
        assert!((fps - 120.0).abs() < 0.1, "expected ~120 fps, got {}", fps);
        assert_eq!(missed, 0);
        assert_eq!(avg_jitter, 0);

        // Simulate a dropped VSync (2x period = 16.666 ms -> 1 missed VSync).
        t += 2 * 8_333_333;
        let dt_drop = vc.on_vblank(t);
        assert!((dt_drop - 0.016666666).abs() < 1e-4);
        assert_eq!(vc.missed_vsyncs, 1);

        // Huge stall (100 ms) must clamp dt_s to 0.033.
        t += 100_000_000;
        let dt_stall = vc.on_vblank(t);
        assert!((dt_stall - MAX_DT_S).abs() < 1e-6);

        // Ultra-short interval (100 us) must clamp dt_s to 0.001.
        t += 100_000;
        let dt_tiny = vc.on_vblank(t);
        assert!((dt_tiny - MIN_DT_S).abs() < 1e-6);
    }
}
