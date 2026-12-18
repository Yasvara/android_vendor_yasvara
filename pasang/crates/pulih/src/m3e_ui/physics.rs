// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust 120 Hz M3 Expressive spring physics, kinetic touch scrolling, and
//! high-speed fixed-point (`16.16`) RGBA8888 -> `DRM_FORMAT_XBGR8888` blitter.
//!
//! 100% `std`-only, zero external crates, zero `unsafe`, and warning-free under
//! `RUSTFLAGS="-D warnings"` and Android Soong `lints: "vendor"`.

/// Position settling threshold for [`Spring1D`].
const SPRING_POS_EPSILON: f32 = 0.001;
/// Velocity settling threshold for [`Spring1D`].
const SPRING_VEL_EPSILON: f32 = 0.01;
/// Damping ratio tolerance band treated as critically damped.
const CRITICAL_DAMPING_EPSILON: f32 = 1.0e-5;

/// Exponential friction decay rate (`s^-1`) for [`KineticScroll`].
const KINETIC_FRICTION_RATE: f32 = 6.5;
/// Velocity threshold (`px/s`) below which [`KineticScroll`] settles to rest.
const KINETIC_STOP_VELOCITY: f32 = 8.0;
/// Maximum rubber-band overscroll excursion (`px`).
const KINETIC_MAX_OVERSCROLL: f32 = 160.0;
/// Position threshold (`px`) for overscroll snap-back settling.
const KINETIC_OVERSCROLL_EPSILON: f32 = 0.25;
/// Critically-damped snap-back spring stiffness for overscroll return.
const KINETIC_SNAPBACK_STIFFNESS: f32 = 420.0;
/// Clamp for incoming fling velocity (`px/s`) to prevent runaway jumps.
const KINETIC_MAX_VELOCITY: f32 = 12_000.0;

/// Stack-allocated X-LUT and scanline row-buffer capacity (covers up to 2048 px
/// wide panels with zero heap allocation per frame, fitting comfortably in L1).
const STACK_XLUT_CAP: usize = 2048;
/// Minimum destination height (rows) to engage 4-thread scoped parallel blitting.
const BLIT_MT_MIN_HEIGHT: usize = 512;
/// Number of horizontal bands / threads used for large DRM framebuffers.
const BLIT_THREADS: usize = 4;

/// Ring-buffer capacity for [`VelocityTracker`] (8 recent touch samples).
const VELOCITY_TRACKER_CAPACITY: usize = 8;
/// Sliding time window (`s`) considered for fling velocity estimation (65 ms).
const VELOCITY_TRACKER_WINDOW_SECS: f64 = 0.065;
/// Minimum sample delta (`s`) to avoid dividing by burst/duplicate timestamps.
const VELOCITY_TRACKER_MIN_DT_SECS: f64 = 0.0005;
/// Sub-pixel threshold (`px`) treated as lift-off jitter on the final sample.
const VELOCITY_TRACKER_LIFT_JITTER_PX: f32 = 0.5;
/// Pause duration (`s`) with no movement that indicates an intentional stop.
const VELOCITY_TRACKER_STOP_GAP_SECS: f64 = 0.045;
/// Exponential moving average smoothing factor for [`VelocityTracker`].
const VELOCITY_TRACKER_EMA_ALPHA: f32 = 0.55;

/// Critically- or under-damped 1D Material 3 Expressive spring integrator.
///
/// Uses the exact closed-form analytical solution for a unit-mass damped
/// harmonic oscillator, guaranteeing unconditional stability at any refresh
/// rate (60/90/120/144 Hz) or variable frame delta `dt`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Spring1D {
    pub pos: f32,
    pub vel: f32,
    pub target: f32,
    pub stiffness: f32,
    pub damping_ratio: f32,
}

impl Spring1D {
    /// Creates a spring at rest at `initial` with custom `stiffness` and
    /// `damping_ratio`.
    #[must_use]
    pub const fn new(initial: f32, stiffness: f32, damping_ratio: f32) -> Self {
        Self {
            pos: initial,
            vel: 0.0,
            target: initial,
            stiffness,
            damping_ratio,
        }
    }

    /// M3 Expressive fast spatial spring (`stiffness = 800`, `damping_ratio = 0.9`).
    #[must_use]
    pub const fn spatial_fast() -> Self {
        Self::new(0.0, 800.0, 0.9)
    }

    /// M3 Expressive default spatial spring (`stiffness = 380`, `damping_ratio = 0.88`).
    #[must_use]
    pub const fn spatial_default() -> Self {
        Self::new(0.0, 380.0, 0.88)
    }

    /// M3 Expressive fast effects spring (`stiffness = 1600`, `damping_ratio = 1.0`).
    #[must_use]
    pub const fn effects_fast() -> Self {
        Self::new(0.0, 1600.0, 1.0)
    }

    /// Returns `true` when the spring is settled at its target with negligible
    /// velocity.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        (self.pos - self.target).abs() <= SPRING_POS_EPSILON
            && self.vel.abs() <= SPRING_VEL_EPSILON
    }

    /// Sets a new target without altering current position or velocity.
    pub fn set_target(&mut self, target: f32) {
        if target.is_finite() {
            self.target = target;
        }
    }

    /// Immediately snaps position and target to `value` and zeroes velocity.
    pub fn snap(&mut self, value: f32) {
        if value.is_finite() {
            self.pos = value;
            self.target = value;
            self.vel = 0.0;
        }
    }

    /// Advances the spring by `dt` seconds.
    ///
    /// Returns `true` while still moving, or snaps cleanly to `target` with
    /// zero velocity and returns `false` once settled (enabling 0% idle CPU).
    pub fn step(&mut self, dt: f32) -> bool {
        if self.pos == self.target && self.vel == 0.0 {
            return false;
        }
        if !self.stiffness.is_finite() || self.stiffness <= 0.0 {
            self.pos = self.target;
            self.vel = 0.0;
            return false;
        }
        if !dt.is_finite() || dt <= 0.0 {
            if self.is_settled() {
                self.pos = self.target;
                self.vel = 0.0;
                return false;
            }
            return true;
        }

        let x0 = self.pos - self.target;
        let v0 = self.vel;
        let omega_n = self.stiffness.sqrt();
        let zeta = if self.damping_ratio.is_finite() {
            self.damping_ratio.max(0.05)
        } else {
            1.0
        };

        let (x_next, v_next) = if zeta < 1.0 - CRITICAL_DAMPING_EPSILON {
            // Under-damped: x(t) = e^(-zeta*wn*t) * (A*cos(wd*t) + B*sin(wd*t))
            let omega_d = omega_n * (1.0 - zeta * zeta).sqrt();
            let decay = (-zeta * omega_n * dt).exp();
            let a = x0;
            let b = (v0 + zeta * omega_n * x0) / omega_d;
            let (sin_wt, cos_wt) = (omega_d * dt).sin_cos();
            let x = decay * (a * cos_wt + b * sin_wt);
            let v = decay
                * ((-zeta * omega_n * a + omega_d * b) * cos_wt
                    + (-zeta * omega_n * b - omega_d * a) * sin_wt);
            (x, v)
        } else if zeta <= 1.0 + CRITICAL_DAMPING_EPSILON {
            // Critically damped: x(t) = e^(-wn*t) * (A + B*t)
            let decay = (-omega_n * dt).exp();
            let a = x0;
            let b = v0 + omega_n * x0;
            let x = decay * (a + b * dt);
            let v = decay * (b - omega_n * (a + b * dt));
            (x, v)
        } else {
            // Over-damped: x(t) = C1*e^(r1*t) + C2*e^(r2*t)
            let gamma = omega_n * (zeta * zeta - 1.0).sqrt();
            let r1 = -zeta * omega_n + gamma;
            let r2 = -zeta * omega_n - gamma;
            let inv_2g = 0.5 / gamma;
            let c1 = (v0 - r2 * x0) * inv_2g;
            let c2 = (r1 * x0 - v0) * inv_2g;
            let e1 = (r1 * dt).exp();
            let e2 = (r2 * dt).exp();
            let x = c1 * e1 + c2 * e2;
            let v = c1 * r1 * e1 + c2 * r2 * e2;
            (x, v)
        };

        self.pos = self.target + x_next;
        self.vel = v_next;

        if !self.pos.is_finite() || !self.vel.is_finite() || self.is_settled() {
            self.pos = self.target;
            self.vel = 0.0;
            false
        } else {
            true
        }
    }
}

impl Default for Spring1D {
    fn default() -> Self {
        Self::spatial_default()
    }
}

/// Pure touch-drag kinetic/momentum scroller with rubber-band overscroll and
/// critically-damped snap-back.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KineticScroll {
    pub offset: f32,
    pub velocity: f32,
    pub max_offset: f32,
    pub dragging: bool,
}

impl KineticScroll {
    /// Creates a new scroller at offset `0.0` with the given `max_offset`.
    #[must_use]
    pub const fn new(max_offset: f32) -> Self {
        let clamped_max = if max_offset > 0.0 { max_offset } else { 0.0 };
        Self {
            offset: 0.0,
            velocity: 0.0,
            max_offset: clamped_max,
            dragging: false,
        }
    }

    /// Applies an incremental drag delta `dy` (pixels) with subtle progressive
    /// rubber-band resistance when pulling past `[0.0, max_offset]`.
    pub fn on_drag_delta(&mut self, dy: f32) {
        self.dragging = true;
        self.velocity = 0.0;
        if !dy.is_finite() || dy == 0.0 {
            return;
        }

        let max_off = self.max_offset.max(0.0);
        let pulling_past_top = self.offset <= 0.0 && dy < 0.0;
        let pulling_past_bottom = self.offset >= max_off && dy > 0.0;

        if pulling_past_top {
            let overscroll = (-self.offset).max(0.0);
            let resistance = Self::rubber_band_factor(overscroll);
            self.offset = (self.offset + dy * resistance).max(-KINETIC_MAX_OVERSCROLL);
        } else if pulling_past_bottom {
            let overscroll = (self.offset - max_off).max(0.0);
            let resistance = Self::rubber_band_factor(overscroll);
            self.offset = (self.offset + dy * resistance).min(max_off + KINETIC_MAX_OVERSCROLL);
        } else {
            let candidate = self.offset + dy;
            if candidate < 0.0 {
                // Crossed top bound mid-delta: apply resistance only to overshoot.
                let overshoot = candidate; // negative
                let resistance = Self::rubber_band_factor(0.0);
                self.offset = (overshoot * resistance).max(-KINETIC_MAX_OVERSCROLL);
            } else if candidate > max_off {
                // Crossed bottom bound mid-delta: apply resistance only to overshoot.
                let overshoot = candidate - max_off;
                let resistance = Self::rubber_band_factor(0.0);
                self.offset = (max_off + overshoot * resistance).min(max_off + KINETIC_MAX_OVERSCROLL);
            } else {
                self.offset = candidate;
            }
        }
    }

    /// Releases the touch drag and imparts `release_vel_px_per_sec` momentum.
    pub fn on_release(&mut self, release_vel_px_per_sec: f32) {
        self.dragging = false;
        self.velocity = if release_vel_px_per_sec.is_finite() {
            release_vel_px_per_sec.clamp(-KINETIC_MAX_VELOCITY, KINETIC_MAX_VELOCITY)
        } else {
            0.0
        };
    }

    /// Advances kinetic momentum or overscroll snap-back by `dt` seconds.
    ///
    /// Uses exponential friction `(-dt * 6.5).exp()` inside bounds and a
    /// critically-damped spring snap-back when overscrolled. Returns `false`
    /// once inside `[0.0, max_offset]` with `|velocity| < 8.0`.
    pub fn step(&mut self, dt: f32) -> bool {
        if self.dragging {
            return false;
        }
        let max_off = self.max_offset.max(0.0);
        let in_bounds = self.offset >= 0.0 && self.offset <= max_off;
        if in_bounds && self.velocity.abs() < KINETIC_STOP_VELOCITY {
            self.velocity = 0.0;
            return false;
        }
        if !dt.is_finite() || dt <= 0.0 {
            return true;
        }

        let dt = dt.min(0.1);

        if !in_bounds {
            // Critically-damped spring snap-back toward the nearest bound.
            let bound = self.offset.clamp(0.0, max_off);
            let mut spring = Spring1D {
                pos: self.offset,
                vel: self.velocity,
                target: bound,
                stiffness: KINETIC_SNAPBACK_STIFFNESS,
                damping_ratio: 1.0,
            };
            let _ = spring.step(dt);
            self.offset = spring
                .pos
                .clamp(-KINETIC_MAX_OVERSCROLL, max_off + KINETIC_MAX_OVERSCROLL);
            self.velocity = spring.vel;
            if (self.offset <= -KINETIC_MAX_OVERSCROLL && self.velocity < 0.0)
                || (self.offset >= max_off + KINETIC_MAX_OVERSCROLL && self.velocity > 0.0)
            {
                self.velocity = 0.0;
            }

            if (self.offset - bound).abs() <= KINETIC_OVERSCROLL_EPSILON
                && self.velocity.abs() < KINETIC_STOP_VELOCITY
            {
                self.offset = bound;
                self.velocity = 0.0;
                return false;
            }
            return true;
        }

        // Exact analytical integration of exponential velocity decay v(t) = v0 * e^(-6.5 * t).
        let decay = (-dt * KINETIC_FRICTION_RATE).exp();
        self.offset += self.velocity * ((1.0 - decay) / KINETIC_FRICTION_RATE);
        self.velocity *= decay;

        if self.offset < 0.0 || self.offset > max_off {
            // Momentum carried into overscroll: cushion velocity and let snap-back engage.
            self.offset = self
                .offset
                .clamp(-KINETIC_MAX_OVERSCROLL, max_off + KINETIC_MAX_OVERSCROLL);
            self.velocity *= 0.35;
            return true;
        }

        if self.velocity.abs() < KINETIC_STOP_VELOCITY {
            self.velocity = 0.0;
            self.offset = self.offset.clamp(0.0, max_off);
            false
        } else {
            true
        }
    }

    /// Updates `max_offset` and clamps the current `offset` cleanly into
    /// `[0.0, max_offset]`.
    pub fn clamp(&mut self, max_offset: f32) {
        self.max_offset = if max_offset.is_finite() && max_offset > 0.0 {
            max_offset
        } else {
            0.0
        };
        self.offset = self.offset.clamp(0.0, self.max_offset);
        if (self.offset <= 0.0 && self.velocity < 0.0)
            || (self.offset >= self.max_offset && self.velocity > 0.0)
        {
            self.velocity = 0.0;
        }
    }

    #[inline]
    fn rubber_band_factor(overscroll: f32) -> f32 {
        0.35 / (1.0 + overscroll * 0.008)
    }
}

impl Default for KineticScroll {
    fn default() -> Self {
        Self::new(0.0)
    }
}

/// Single timestamped 1D pointer sample stored in [`VelocityTracker`].
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct VelocitySample {
    pos: f32,
    time_secs: f64,
}

/// AOSP-inspired 8-sample ring-buffer velocity tracker over a 65 ms sliding
/// window with EMA smoothing and immunity to final 0-px touch-lift jitter.
///
/// Designed to feed clean fling velocities (`px/s`) into [`KineticScroll::on_release`].
#[derive(Clone, Copy, Debug)]
pub struct VelocityTracker {
    samples: [VelocitySample; VELOCITY_TRACKER_CAPACITY],
    head: usize,
    len: usize,
    origin: Option<std::time::Instant>,
}

impl VelocityTracker {
    /// Creates an empty velocity tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: [VelocitySample {
                pos: 0.0,
                time_secs: 0.0,
            }; VELOCITY_TRACKER_CAPACITY],
            head: 0,
            len: 0,
            origin: None,
        }
    }

    /// Resets all stored samples and clears the monotonic `Instant` origin.
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.origin = None;
    }

    /// Records a pointer position (`px`) at monotonic timestamp `time_secs` (`s`).
    pub fn add_sample(&mut self, pos_px: f32, time_secs: f64) {
        if !pos_px.is_finite() || !time_secs.is_finite() {
            return;
        }

        if self.len > 0 {
            let last_idx = (self.head + self.len - 1) % VELOCITY_TRACKER_CAPACITY;
            let last = self.samples[last_idx];
            if time_secs < last.time_secs {
                // Non-monotonic timestamp: start a fresh gesture window.
                self.head = 0;
                self.len = 0;
            } else if time_secs - last.time_secs < VELOCITY_TRACKER_MIN_DT_SECS {
                // Coalesce same-frame evdev bursts without creating ~0 dt spikes.
                self.samples[last_idx] = VelocitySample {
                    pos: pos_px,
                    time_secs,
                };
                return;
            }
        }

        let sample = VelocitySample {
            pos: pos_px,
            time_secs,
        };
        if self.len < VELOCITY_TRACKER_CAPACITY {
            let idx = (self.head + self.len) % VELOCITY_TRACKER_CAPACITY;
            self.samples[idx] = sample;
            self.len += 1;
        } else {
            self.samples[self.head] = sample;
            self.head = (self.head + 1) % VELOCITY_TRACKER_CAPACITY;
        }
    }

    /// Records a pointer position (`px`) using a [`std::time::Instant`] timestamp.
    pub fn add_sample_instant(&mut self, pos_px: f32, now: std::time::Instant) {
        let origin = *self.origin.get_or_insert(now);
        let time_secs = now.saturating_duration_since(origin).as_secs_f64();
        self.add_sample(pos_px, time_secs);
    }

    /// Records a pointer position (`px`) at [`std::time::Instant::now`].
    pub fn add_sample_now(&mut self, pos_px: f32) {
        self.add_sample_instant(pos_px, std::time::Instant::now());
    }

    /// Computes the EMA-smoothed fling velocity in `px/s` over the last 65 ms,
    /// ignoring trailing 0-px touch-lift jitter unless the pointer genuinely paused.
    #[must_use]
    pub fn velocity(&self) -> f32 {
        if self.len < 2 {
            return 0.0;
        }

        // Copy chronological samples inside the 65 ms sliding window onto the stack.
        let latest_idx = (self.head + self.len - 1) % VELOCITY_TRACKER_CAPACITY;
        let t_latest = self.samples[latest_idx].time_secs;
        let t_cutoff = t_latest - VELOCITY_TRACKER_WINDOW_SECS;

        let mut window = [VelocitySample::default(); VELOCITY_TRACKER_CAPACITY];
        let mut count = 0usize;
        for i in 0..self.len {
            let s = self.samples[(self.head + i) % VELOCITY_TRACKER_CAPACITY];
            if s.time_secs >= t_cutoff {
                window[count] = s;
                count += 1;
            }
        }
        if count < 2 {
            return 0.0;
        }

        // Guard against final 0-px lift-off jitter: if the finger barely moved on
        // the release packet, drop that packet unless the user paused >= 45 ms.
        let last = window[count - 1];
        let prev = window[count - 2];
        let last_dp = (last.pos - prev.pos).abs();
        let last_dt = last.time_secs - prev.time_secs;
        if last_dp <= VELOCITY_TRACKER_LIFT_JITTER_PX {
            if last_dt >= VELOCITY_TRACKER_STOP_GAP_SECS {
                return 0.0;
            }
            if count >= 3 {
                count -= 1;
            }
        }

        // Compute EMA-weighted velocity across consecutive chronological segments.
        let mut ema_vel: Option<f32> = None;
        for pair in window[..count].windows(2) {
            let dt = pair[1].time_secs - pair[0].time_secs;
            if dt < VELOCITY_TRACKER_MIN_DT_SECS {
                continue;
            }
            let inst_vel = (pair[1].pos - pair[0].pos) / (dt as f32);
            if !inst_vel.is_finite() {
                continue;
            }
            ema_vel = Some(match ema_vel {
                Some(prev_ema) => {
                    VELOCITY_TRACKER_EMA_ALPHA * inst_vel
                        + (1.0 - VELOCITY_TRACKER_EMA_ALPHA) * prev_ema
                }
                None => inst_vel,
            });
        }

        match ema_vel {
            Some(v) if v.is_finite() => v.clamp(-KINETIC_MAX_VELOCITY, KINETIC_MAX_VELOCITY),
            _ => 0.0,
        }
    }
}

impl Default for VelocityTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Blits a contiguous horizontal destination band `[y_start, y_end)` using a
/// per-thread L1-cached stack row buffer and pure sequential writes into `band_dst`.
#[allow(clippy::too_many_arguments)]
fn blit_band(
    src_rgba: &[u8],
    src_row_bytes: usize,
    max_sy: usize,
    step_y_fp: u64,
    x_lut: &[u32],
    dst_w: usize,
    stride: usize,
    y_start: usize,
    y_end: usize,
    band_dst: &mut [u32],
) {
    // Per-thread L1-cached scanline buffer so `band_dst` (ARM64 Write-Combined
    // DRM memory) is strictly write-only via sequential `copy_from_slice` stores.
    let mut stack_row = [0u32; STACK_XLUT_CAP];
    let mut heap_row = Vec::new();
    let row_buf: &mut [u32] = if dst_w <= STACK_XLUT_CAP {
        &mut stack_row[..dst_w]
    } else {
        heap_row.resize(dst_w, 0u32);
        heap_row.as_mut_slice()
    };

    let mut acc_y: u64 = (y_start as u64).wrapping_mul(step_y_fp);
    let mut prev_sy: Option<usize> = None;

    for local_y in 0..(y_end - y_start) {
        let sy = ((acc_y >> 16) as usize).min(max_sy);
        acc_y += step_y_fp;
        let dst_row_start = local_y * stride;

        if prev_sy != Some(sy) {
            let src_row_start = sy * src_row_bytes;
            let src_row = &src_rgba[src_row_start..src_row_start + src_row_bytes];

            for (buf_px, &src_off) in row_buf.iter_mut().zip(x_lut.iter()) {
                let off = src_off as usize;
                let px = &src_row[off..off + 4];
                // DRM_FORMAT_XBGR8888: 0xFF_BB_GG_RR (R in bits 0..8, G in 8..16, B in 16..24, X=0xFF).
                *buf_px = u32::from_le_bytes([px[0], px[1], px[2], 0xFF]);
            }
            prev_sy = Some(sy);
        }

        // Pure sequential streaming store to WC memory (zero WC reads!).
        band_dst[dst_row_start..dst_row_start + dst_w].copy_from_slice(row_buf);
    }
}

/// Ultra-fast multi-threaded fixed-point (`16.16`) upscaler from RGBA8888
/// (`[R, G, B, A]`) to `DRM_FORMAT_XBGR8888` (`0xFF_BB_GG_RR`).
///
/// Optimized for 120 FPS mobile recovery blitting on ARM64 Write-Combined (WC)
/// DRM dumb buffers (e.g. `540x1200` -> `1280x2772`):
/// - Precomputes a horizontal source-byte-offset lookup table once per call
///   (stack-allocated for `dst_w <= 2048`, fitting in L1 cache).
/// - When `dst_h >= 512`, splits `dst` into 4 horizontal bands via
///   `std::thread::scope` (`chunks_mut(band_rows * stride)`), giving each thread
///   its own L1-cached `[u32; 2048]` scanline buffer and writing strictly
///   sequential `copy_from_slice` stores with **ZERO reads from `dst`**.
/// - When `dst_h < 512`, executes single-threaded to avoid thread-spawn overhead.
pub fn fast_blit_rgba_to_xbgr8888_scaled(
    src_rgba: &[u8],
    src_w: u32,
    src_h: u32,
    dst: &mut [u32],
    dst_w: u32,
    dst_h: u32,
    stride_px: u32,
) {
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 || stride_px < dst_w {
        return;
    }

    let src_w_usize = src_w as usize;
    let src_h_usize = src_h as usize;
    let dst_w_usize = dst_w as usize;
    let dst_h_usize = dst_h as usize;
    let stride_usize = stride_px as usize;

    let Some(src_row_bytes) = src_w_usize.checked_mul(4) else {
        return;
    };
    let Some(src_needed) = src_row_bytes.checked_mul(src_h_usize) else {
        return;
    };
    let Some(dst_needed) = (dst_h_usize - 1)
        .checked_mul(stride_usize)
        .and_then(|base| base.checked_add(dst_w_usize))
    else {
        return;
    };
    if src_rgba.len() < src_needed || dst.len() < dst_needed {
        return;
    }

    // 16.16 fixed-point source step per destination pixel.
    let step_x_fp = ((src_w as u64) << 16) / (dst_w as u64);
    let step_y_fp = ((src_h as u64) << 16) / (dst_h as u64);
    let max_sx = src_w_usize - 1;
    let max_sy = src_h_usize - 1;

    // Precompute source byte offsets (`sx * 4`) once per call for every X column.
    let mut stack_lut = [0u32; STACK_XLUT_CAP];
    let mut heap_lut = Vec::new();
    let x_lut: &mut [u32] = if dst_w_usize <= STACK_XLUT_CAP {
        &mut stack_lut[..dst_w_usize]
    } else {
        heap_lut.resize(dst_w_usize, 0u32);
        heap_lut.as_mut_slice()
    };

    let mut acc_x: u64 = 0;
    for slot in x_lut.iter_mut() {
        let sx = ((acc_x >> 16) as usize).min(max_sx);
        *slot = (sx * 4) as u32;
        acc_x += step_x_fp;
    }
    let x_lut_ref: &[u32] = x_lut;
    let dst_slice = &mut dst[..dst_needed];

    if dst_h_usize >= BLIT_MT_MIN_HEIGHT {
        let band_rows = dst_h_usize.div_ceil(BLIT_THREADS);
        let Some(band_elems) = band_rows.checked_mul(stride_usize) else {
            return;
        };

        std::thread::scope(|scope| {
            let mut chunks = dst_slice.chunks_mut(band_elems).enumerate();
            let first_band = chunks.next();

            for (band_idx, band_dst) in chunks {
                let y_start = band_idx * band_rows;
                let y_end = (y_start + band_rows).min(dst_h_usize);
                scope.spawn(move || {
                    blit_band(
                        src_rgba,
                        src_row_bytes,
                        max_sy,
                        step_y_fp,
                        x_lut_ref,
                        dst_w_usize,
                        stride_usize,
                        y_start,
                        y_end,
                        band_dst,
                    );
                });
            }

            if let Some((band_idx, band_dst)) = first_band {
                let y_start = band_idx * band_rows;
                let y_end = (y_start + band_rows).min(dst_h_usize);
                blit_band(
                    src_rgba,
                    src_row_bytes,
                    max_sy,
                    step_y_fp,
                    x_lut_ref,
                    dst_w_usize,
                    stride_usize,
                    y_start,
                    y_end,
                    band_dst,
                );
            }
        });
    } else {
        blit_band(
            src_rgba,
            src_row_bytes,
            max_sy,
            step_y_fp,
            x_lut_ref,
            dst_w_usize,
            stride_usize,
            0,
            dst_h_usize,
            dst_slice,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_presets_converge_and_settle_to_zero_idle() {
        let presets = [
            Spring1D::spatial_fast(),
            Spring1D::spatial_default(),
            Spring1D::effects_fast(),
        ];

        for mut spring in presets {
            assert!(!spring.step(1.0 / 120.0), "already at rest should return false");

            spring.target = 100.0;
            let mut steps = 0usize;
            let mut active = true;
            while active && steps < 600 {
                active = spring.step(1.0 / 120.0);
                steps += 1;
            }

            assert!(!active, "spring must settle cleanly within 5s at 120 Hz");
            assert_eq!(spring.pos, 100.0, "settled spring must snap exactly to target");
            assert_eq!(spring.vel, 0.0, "settled spring must zero velocity");
            assert!(!spring.step(1.0 / 120.0), "subsequent idle steps must return false");
        }
    }

    #[test]
    fn spring_effects_fast_is_critically_damped_without_overshoot() {
        let mut spring = Spring1D::effects_fast();
        spring.target = 1.0;

        for _ in 0..240 {
            let moving = spring.step(1.0 / 120.0);
            assert!(
                spring.pos <= 1.0 + 1.0e-5,
                "critically damped effects_fast should not overshoot: {}",
                spring.pos
            );
            if !moving {
                break;
            }
        }
        assert_eq!(spring.pos, 1.0);
    }

    #[test]
    fn kinetic_scroll_decays_and_settles_inside_bounds() {
        let mut scroll = KineticScroll::new(1000.0);
        scroll.on_drag_delta(100.0);
        assert!(scroll.dragging);
        assert!((scroll.offset - 100.0).abs() < 1.0e-4);

        scroll.on_release(1200.0);
        assert!(!scroll.dragging);

        let mut steps = 0usize;
        let mut active = true;
        while active && steps < 360 {
            active = scroll.step(1.0 / 120.0);
            steps += 1;
        }

        assert!(!active, "kinetic scroll must settle when |vel| < 8.0");
        assert_eq!(scroll.velocity, 0.0);
        assert!(scroll.offset > 200.0 && scroll.offset <= 1000.0);
        // Analytical travel for v0=1200, k=6.5 is ~1200/6.5 = 184.6 px -> offset ~284.6
        assert!((scroll.offset - 284.6).abs() < 3.0, "offset was {}", scroll.offset);
    }

    #[test]
    fn kinetic_scroll_overscroll_rubber_band_and_snapback() {
        let mut scroll = KineticScroll::new(500.0);
        // Pull past top bound (0.0) by -100 px; rubber-band must reduce excursion.
        scroll.on_drag_delta(-100.0);
        assert!(scroll.offset < 0.0 && scroll.offset > -50.0);

        scroll.on_release(0.0);
        let mut steps = 0usize;
        let mut active = true;
        while active && steps < 360 {
            active = scroll.step(1.0 / 120.0);
            steps += 1;
        }

        assert!(!active, "overscroll snap-back must settle cleanly");
        assert_eq!(scroll.offset, 0.0);
        assert_eq!(scroll.velocity, 0.0);

        // Clamp shrinks max_offset and clamps current position.
        scroll.offset = 450.0;
        scroll.clamp(200.0);
        assert_eq!(scroll.max_offset, 200.0);
        assert_eq!(scroll.offset, 200.0);
    }

    #[test]
    fn fast_blit_packs_xbgr8888_without_rb_swap_and_scales_540x1200_to_1280x2772() {
        // 2x2 RGBA8888 test pattern with distinct R, G, B, A bytes.
        let src: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, // (0, 0): R=0x11, G=0x22, B=0x33 -> 0xFF33_2211
            0xAA, 0xBB, 0xCC, 0x00, // (1, 0): R=0xAA, G=0xBB, B=0xCC -> 0xFFCC_BBAA
            0xFE, 0x01, 0x02, 0x80, // (0, 1): R=0xFE, G=0x01, B=0x02 -> 0xFF02_01FE
            0x00, 0xFF, 0x10, 0xFF, // (1, 1): R=0x00, G=0xFF, B=0x10 -> 0xFF10_FF00
        ];

        // Scale 2x2 -> 4x4 with stride 6 (tests stride padding and row-repeat copy_from_slice).
        let stride = 6usize;
        let mut dst = vec![0xDEAD_BEEFu32; stride * 4];
        fast_blit_rgba_to_xbgr8888_scaled(&src, 2, 2, &mut dst, 4, 4, stride as u32);

        let tl = 0xFF33_2211u32;
        let tr = 0xFFCC_BBAAu32;
        let bl = 0xFF02_01FEu32;
        let br = 0xFF10_FF00u32;

        // Rows 0 and 1 map to source row 0 (row 1 exercises row-repeat copy_from_slice).
        for row in 0..2 {
            let base = row * stride;
            assert_eq!(dst[base..base + 4], [tl, tl, tr, tr]);
            assert_eq!(dst[base + 4], 0xDEAD_BEEF, "stride padding must remain untouched");
            assert_eq!(dst[base + 5], 0xDEAD_BEEF, "stride padding must remain untouched");
        }
        // Rows 2 and 3 map to source row 1.
        for row in 2..4 {
            let base = row * stride;
            assert_eq!(dst[base..base + 4], [bl, bl, br, br]);
            assert_eq!(dst[base + 4], 0xDEAD_BEEF);
            assert_eq!(dst[base + 5], 0xDEAD_BEEF);
        }

        // Full target resolution smoke test: 540x1200 -> 1280x2772.
        let mut full_src = vec![0u8; 540 * 1200 * 4];
        // Paint top-left red (R=0xE0, G=0x10, B=0x20) and bottom-right blue (R=0x05, G=0x40, B=0xF0).
        full_src[0..4].copy_from_slice(&[0xE0, 0x10, 0x20, 0xFF]);
        let last_off = (540 * 1200 - 1) * 4;
        full_src[last_off..last_off + 4].copy_from_slice(&[0x05, 0x40, 0xF0, 0xFF]);

        let mut full_dst = vec![0u32; 1280 * 2772];
        fast_blit_rgba_to_xbgr8888_scaled(&full_src, 540, 1200, &mut full_dst, 1280, 2772, 1280);

        assert_eq!(full_dst[0], 0xFF20_10E0);
        assert_eq!(full_dst[1280 * 2772 - 1], 0xFFF0_4005);
    }

    /// Reference single-threaded fixed-point blitter used to verify bit-exact
    /// equivalence of the 4-thread scoped parallel path.
    fn reference_blit_single_threaded(
        src_rgba: &[u8],
        src_w: u32,
        src_h: u32,
        dst: &mut [u32],
        dst_w: u32,
        dst_h: u32,
        stride_px: u32,
    ) {
        let src_w_usize = src_w as usize;
        let src_h_usize = src_h as usize;
        let dst_w_usize = dst_w as usize;
        let dst_h_usize = dst_h as usize;
        let stride_usize = stride_px as usize;
        let step_x_fp = ((src_w as u64) << 16) / (dst_w as u64);
        let step_y_fp = ((src_h as u64) << 16) / (dst_h as u64);
        let max_sx = src_w_usize - 1;
        let max_sy = src_h_usize - 1;

        let mut acc_y: u64 = 0;
        for dy in 0..dst_h_usize {
            let sy = ((acc_y >> 16) as usize).min(max_sy);
            acc_y += step_y_fp;
            let mut acc_x: u64 = 0;
            for dx in 0..dst_w_usize {
                let sx = ((acc_x >> 16) as usize).min(max_sx);
                acc_x += step_x_fp;
                let off = (sy * src_w_usize + sx) * 4;
                dst[dy * stride_usize + dx] = u32::from_le_bytes([
                    src_rgba[off],
                    src_rgba[off + 1],
                    src_rgba[off + 2],
                    0xFF,
                ]);
            }
        }
    }

    #[test]
    fn fast_blit_multithreaded_1280x2772_is_bit_exact_and_fast() {
        let src_w = 540u32;
        let src_h = 1200u32;
        let dst_w = 1280u32;
        let dst_h = 2772u32;

        // Deterministic gradient + hash pattern covering every pixel in 540x1200.
        let mut src = vec![0u8; (src_w as usize) * (src_h as usize) * 4];
        for y in 0..src_h as usize {
            for x in 0..src_w as usize {
                let off = (y * src_w as usize + x) * 4;
                src[off] = ((x * 7 + y * 3) & 0xFF) as u8;
                src[off + 1] = ((x * 13 + y * 5) & 0xFF) as u8;
                src[off + 2] = ((x ^ y) & 0xFF) as u8;
                src[off + 3] = ((x + y) & 0xFF) as u8;
            }
        }

        // Test 1: Tight stride (1280) at full 1280x2772 resolution.
        let mut mt_dst = vec![0xCAFE_BABEu32; (dst_w as usize) * (dst_h as usize)];
        let mut ref_dst = vec![0xCAFE_BABEu32; (dst_w as usize) * (dst_h as usize)];

        let t0 = std::time::Instant::now();
        fast_blit_rgba_to_xbgr8888_scaled(&src, src_w, src_h, &mut mt_dst, dst_w, dst_h, dst_w);
        let elapsed = t0.elapsed();

        reference_blit_single_threaded(&src, src_w, src_h, &mut ref_dst, dst_w, dst_h, dst_w);
        assert_eq!(
            mt_dst, ref_dst,
            "4-thread blit must be bit-exact vs single-threaded reference"
        );
        assert!(
            elapsed.as_millis() < 250,
            "1280x2772 4-thread blit unexpectedly slow even in debug: {:?}",
            elapsed
        );

        // Test 2: Non-divisible-by-4 height (513) with padded stride (1344) and
        // exact tight trailing slice length `(dst_h - 1) * stride + dst_w`.
        let odd_h = 513u32;
        let padded_stride = 1344u32;
        let tight_len = (odd_h as usize - 1) * (padded_stride as usize) + (dst_w as usize);
        let mut mt_padded = vec![0xDEAD_BEEFu32; tight_len];
        let mut ref_padded = vec![0xDEAD_BEEFu32; tight_len];

        fast_blit_rgba_to_xbgr8888_scaled(
            &src,
            src_w,
            src_h,
            &mut mt_padded,
            dst_w,
            odd_h,
            padded_stride,
        );
        reference_blit_single_threaded(
            &src,
            src_w,
            src_h,
            &mut ref_padded,
            dst_w,
            odd_h,
            padded_stride,
        );
        assert_eq!(
            mt_padded, ref_padded,
            "4-thread blit with odd height and stride padding must be bit-exact"
        );
    }

    #[test]
    fn velocity_tracker_ema_window_and_lift_jitter_immunity() {
        let mut tracker = VelocityTracker::new();
        assert_eq!(tracker.velocity(), 0.0);

        // Constant 2000 px/s downward swipe sampled at 120 Hz (~8.33 ms).
        let dt = 1.0 / 120.0;
        for i in 0..6 {
            let t = i as f64 * dt;
            let pos = (2000.0 * t) as f32;
            tracker.add_sample(pos, t);
        }
        let v_clean = tracker.velocity();
        assert!(
            (v_clean - 2000.0).abs() < 5.0,
            "constant swipe velocity should be ~2000 px/s, got {v_clean}"
        );

        // Trailing 0-px lift-off jitter 4 ms later must NOT kill the fling velocity.
        let t_last = 5.0 * dt;
        let pos_last = (2000.0 * t_last) as f32;
        tracker.add_sample(pos_last, t_last + 0.004);
        let v_after_jitter = tracker.velocity();
        assert!(
            (v_after_jitter - 2000.0).abs() < 5.0,
            "0-px lift jitter must be ignored, got {v_after_jitter}"
        );

        // Genuine pause (>= 45 ms) with 0 movement before lift must settle to 0.
        tracker.add_sample(pos_last, t_last + 0.055);
        assert_eq!(
            tracker.velocity(),
            0.0,
            "genuine hold before lift must return 0"
        );

        // Instant-based helper works cleanly after clear().
        tracker.clear();
        let base = std::time::Instant::now();
        tracker.add_sample_instant(0.0, base);
        tracker.add_sample_instant(100.0, base + std::time::Duration::from_millis(20));
        let v_inst = tracker.velocity();
        assert!(
            (v_inst - 5000.0).abs() < 25.0,
            "instant-based velocity should be ~5000 px/s, got {v_inst}"
        );
    }
}
