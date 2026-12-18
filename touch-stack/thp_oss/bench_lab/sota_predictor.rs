//! Standalone `#![no_std]` ARM64-NEON-ready SOTA Touch Trajectory Filter &
//! Zero-Overshoot 1920/3840/7680 Hz Predictor Prototype.
//!
//! Zero heap allocations (`no_std`, no `alloc`), zero `libm`.
//!
//! Pipeline components:
//! 1. 2D Isotropic Asymmetric 1€ Filter (`f_cd_dec = 6.0 Hz`, `f_cd_acc = 1.5 Hz`,
//!    `f_c_min = 1.2 Hz`, `beta = 0.007`).
//! 2. Decoupled 3-State Singer Acceleration Kalman Filter (`tau_m = 30 ms`,
//!    compile-time `F_02, F_12, F_22` for 240 Hz, optional 1st-order innovation
//!    EMI LPF / Nyquist notch).
//! 3. Jerk-Bounded Braking-Vertex Forward Predictor (`dt_max = 3.5 ms`,
//!    speed smoothstep `[150, 1200] px/s`, `j_scale = 8e5 px/s^3`, hard reversal
//!    gate `v_k . v_{k-1} <= 0 -> 0`, stopping-vertex clamp `min(dt_raw, ||v|| / |a_par|)`).
//! 4. Monotone Fritsch-Carlson PCHIP Sub-Frame Emitter (8x / 1920 Hz, 16x / 3840 Hz,
//!    32x / 7680 Hz) with 16-byte aligned SoA NEON batch output and `0.0 ms`
//!    zero-latency bypass on `ACTION_DOWN` and `ACTION_UP`.

#![cfg_attr(not(test), no_std)]
#![allow(dead_code)]

#[cfg(test)]
extern crate core;

use core::f32::consts::TAU;

// ============================================================================
// Pure-`core` Math & ARM64-NEON / SIMD Primitives (Zero `libm`)
// ============================================================================

/// Fast branchless `|x|` for `f32` without `libm`.
#[inline(always)]
pub const fn abs_f32(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7FFF_FFFF)
}

/// Branchless `min` for finite `f32`.
#[inline(always)]
pub const fn min_f32(a: f32, b: f32) -> f32 {
    if a < b { a } else { b }
}

/// Branchless `max` for finite `f32`.
#[inline(always)]
pub const fn max_f32(a: f32, b: f32) -> f32 {
    if a > b { a } else { b }
}

/// Clamp `x` into `[lo, hi]`.
#[inline(always)]
pub const fn clamp_f32(x: f32, lo: f32, hi: f32) -> f32 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

/// Pure-`core` hardware-accelerated `1 / sqrt(x)` (zero `libm`).
/// Single-step Newton-Raphson after hardware reciprocal-sqrt gives ~23-bit `f32` precision.
#[inline(always)]
pub fn rsqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe {
            let v = core::arch::aarch64::vdup_n_f32(x);
            let mut e = core::arch::aarch64::vrsqrte_f32(v);
            let step = core::arch::aarch64::vrsqrts_f32(
                core::arch::aarch64::vmul_f32(v, e),
                e,
            );
            e = core::arch::aarch64::vmul_f32(e, step);
            return core::arch::aarch64::vget_lane_f32(e, 0);
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        unsafe {
            let v = core::arch::x86_64::_mm_set_ss(x);
            let r = core::arch::x86_64::_mm_rsqrt_ss(v);
            let y = core::arch::x86_64::_mm_cvtss_f32(r);
            return y * (1.5 - 0.5 * x * y * y);
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let half = 0.5 * x;
        let i = 0x5f37_5a86_u32.wrapping_sub(x.to_bits() >> 1);
        let mut y = f32::from_bits(i);
        y = y * (1.5 - half * y * y);
        y * (1.5 - half * y * y)
    }
}

/// Pure-`core` hardware-accelerated IEEE-754 `sqrt(x)` (zero `libm`).
#[inline(always)]
pub fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe {
            let v = core::arch::aarch64::vdup_n_f32(x);
            let r = core::arch::aarch64::vsqrt_f32(v);
            return core::arch::aarch64::vget_lane_f32(r, 0);
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        unsafe {
            let v = core::arch::x86_64::_mm_set_ss(x);
            let r = core::arch::x86_64::_mm_sqrt_ss(v);
            return core::arch::x86_64::_mm_cvtss_f32(r);
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let half = 0.5 * x;
        let i = 0x5f37_5a86_u32.wrapping_sub(x.to_bits() >> 1);
        let mut y = f32::from_bits(i);
        y = y * (1.5 - half * y * y);
        y = y * (1.5 - half * y * y);
        x * y
    }
}

/// Compile-time `exp(-x)` for `x >= 0` using 14-term Taylor series.
/// For `x = dt / tau_m = (1/240) / 0.030 = 0.138889`, truncation error is `< 1e-22`.
pub const fn exp_neg_f64_const(x: f64) -> f64 {
    let mut term = 1.0_f64;
    let mut sum = 1.0_f64;
    let mut k = 1_u32;
    while k <= 14 {
        term = -term * x / (k as f64);
        sum += term;
        k += 1;
    }
    sum
}

/// Fast runtime `exp(-x)` for small `x in [0, 2.0]` (zero `libm`, 5-term Horner).
#[inline(always)]
pub fn exp_neg_f32_fast(x: f32) -> f32 {
    if x <= 0.0 {
        return 1.0;
    }
    let s = 0.25 * x;
    let e = 1.0 - s * (1.0 - s * (0.5 - s * (0.166_666_67 - s * 0.041_666_668)));
    let e2 = e * e;
    e2 * e2
}

/// Smoothstep on `[edge0, edge1]`: `t^2 * (3 - 2t)`.
#[inline(always)]
pub const fn smoothstep_f32(edge0: f32, edge1: f32, x: f32) -> f32 {
    let t = clamp_f32((x - edge0) / (edge1 - edge0), 0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// 8-byte aligned 2D vector (NEON `float32x2_t` friendly).
#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct Vec2 {
    pub x: f32,
    pub y: f32,
}

impl Vec2 {
    pub const ZERO: Self = Self { x: 0.0, y: 0.0 };

    #[inline(always)]
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }

    #[inline(always)]
    pub const fn add(self, rhs: Self) -> Self {
        Self {
            x: self.x + rhs.x,
            y: self.y + rhs.y,
        }
    }

    #[inline(always)]
    pub const fn sub(self, rhs: Self) -> Self {
        Self {
            x: self.x - rhs.x,
            y: self.y - rhs.y,
        }
    }

    #[inline(always)]
    pub const fn scale(self, s: f32) -> Self {
        Self {
            x: self.x * s,
            y: self.y * s,
        }
    }

    #[inline(always)]
    pub const fn dot(self, rhs: Self) -> f32 {
        self.x * rhs.x + self.y * rhs.y
    }

    #[inline(always)]
    pub const fn norm_sq(self) -> f32 {
        self.x * self.x + self.y * self.y
    }

    #[inline(always)]
    pub fn norm(self) -> f32 {
        sqrt_f32(self.norm_sq())
    }

    #[inline(always)]
    pub const fn lerp(self, rhs: Self, t: f32) -> Self {
        Self {
            x: self.x + t * (rhs.x - self.x),
            y: self.y + t * (rhs.y - self.y),
        }
    }
}

// ============================================================================
// 1. 2D Isotropic Asymmetric 1€ Filter
// ============================================================================

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct OneEuroConfig {
    /// Minimum position cutoff frequency (Hz). Default: `1.2 Hz`.
    pub f_c_min: f32,
    /// Speed coefficient (`Hz / (px/s)`). Default: `0.007`.
    pub beta: f32,
    /// Derivative cutoff frequency when accelerating/steady (Hz). Default: `1.5 Hz`.
    pub f_cd_acc: f32,
    /// Fast-braking derivative cutoff frequency when decelerating (Hz). Default: `6.0 Hz`.
    pub f_cd_dec: f32,
}

impl OneEuroConfig {
    pub const SOTA_DEFAULT: Self = Self {
        f_c_min: 1.2,
        beta: 0.007,
        f_cd_acc: 1.5,
        f_cd_dec: 6.0,
    };
}

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct OneEuro2D {
    pub cfg: OneEuroConfig,
    pub pos: Vec2,
    pub raw_prev: Vec2,
    pub vel: Vec2,
    pub speed_filt: f32,
    pub last_fc: f32,
    pub initialized: bool,
}

impl OneEuro2D {
    #[inline(always)]
    pub const fn new(cfg: OneEuroConfig) -> Self {
        Self {
            cfg,
            pos: Vec2::ZERO,
            raw_prev: Vec2::ZERO,
            vel: Vec2::ZERO,
            speed_filt: 0.0,
            last_fc: cfg.f_c_min,
            initialized: false,
        }
    }

    #[inline(always)]
    pub fn reset(&mut self, pos: Vec2) {
        self.pos = pos;
        self.raw_prev = pos;
        self.vel = Vec2::ZERO;
        self.speed_filt = 0.0;
        self.last_fc = self.cfg.f_c_min;
        self.initialized = true;
    }

    /// Standard 1€ smoothing factor `alpha = (2*pi*fc*dt) / (1 + 2*pi*fc*dt)`.
    #[inline(always)]
    pub const fn smoothing_alpha(fc: f32, dt: f32) -> f32 {
        let r = TAU * fc * dt;
        r / (1.0 + r)
    }

    /// Updates using precomputed `v_raw` and `speed_raw` to avoid redundant division/sqrt.
    #[inline(always)]
    pub fn update_with_vel(
        &mut self,
        raw: Vec2,
        v_raw: Vec2,
        speed_raw: f32,
        dt: f32,
        is_nom_240: bool,
    ) -> Vec2 {
        if !self.initialized || dt <= 1e-6 {
            self.reset(raw);
            return raw;
        }
        self.raw_prev = raw;

        // Asymmetric derivative cutoff: fast braking (6.0 Hz) vs accelerating (1.5 Hz).
        let alpha_d = if is_nom_240
            && self.cfg.f_cd_acc == OneEuroConfig::SOTA_DEFAULT.f_cd_acc
            && self.cfg.f_cd_dec == OneEuroConfig::SOTA_DEFAULT.f_cd_dec
        {
            const ALPHA_D_ACC_240: f32 =
                OneEuro2D::smoothing_alpha(OneEuroConfig::SOTA_DEFAULT.f_cd_acc, DT_240HZ);
            const ALPHA_D_DEC_240: f32 =
                OneEuro2D::smoothing_alpha(OneEuroConfig::SOTA_DEFAULT.f_cd_dec, DT_240HZ);
            if speed_raw < self.speed_filt {
                ALPHA_D_DEC_240
            } else {
                ALPHA_D_ACC_240
            }
        } else {
            let f_cd = if speed_raw < self.speed_filt {
                self.cfg.f_cd_dec
            } else {
                self.cfg.f_cd_acc
            };
            Self::smoothing_alpha(f_cd, dt)
        };

        // Isotropic velocity filter.
        self.vel = self.vel.lerp(v_raw, alpha_d);
        self.speed_filt = self.vel.norm();

        // Isotropic position cutoff from shared Euclidean speed ||v||.
        let f_c = self.cfg.f_c_min + self.cfg.beta * self.speed_filt;
        self.last_fc = f_c;
        let alpha_p = Self::smoothing_alpha(f_c, dt);

        self.pos = self.pos.lerp(raw, alpha_p);
        self.pos
    }

    /// Standalone convenience wrapper computing `v_raw` internally.
    #[inline(always)]
    pub fn update(&mut self, raw: Vec2, dt: f32) -> Vec2 {
        if !self.initialized || dt <= 1e-6 {
            self.reset(raw);
            return raw;
        }
        let v_raw = raw.sub(self.raw_prev).scale(1.0 / dt);
        let speed_raw = v_raw.norm();
        self.update_with_vel(raw, v_raw, speed_raw, dt, abs_f32(dt - DT_240HZ) < 1e-5)
    }
}

// ============================================================================
// 2. Decoupled 3-State Singer Acceleration Kalman Filter (240 Hz Compile-Time)
// ============================================================================

/// Nominal 240 Hz sampling interval (seconds).
pub const DT_240HZ: f32 = 1.0 / 240.0;
/// Singer maneuver acceleration correlation time constant `tau_m = 30 ms`.
pub const SINGER_TAU_M: f32 = 0.030;

// Compile-time Singer state transition coefficients for 240 Hz, `tau_m = 30 ms`:
//   F_22 = exp(-dt / tau_m)
//   F_12 = tau_m * (1 - F_22)
//   F_02 = tau_m * (dt - F_12)
const DT_240HZ_F64: f64 = 1.0 / 240.0;
const TAU_M_F64: f64 = 0.030;
pub const SINGER_F22_240HZ: f32 = exp_neg_f64_const(DT_240HZ_F64 / TAU_M_F64) as f32;
pub const SINGER_F12_240HZ: f32 =
    (TAU_M_F64 * (1.0 - exp_neg_f64_const(DT_240HZ_F64 / TAU_M_F64))) as f32;
pub const SINGER_F02_240HZ: f32 = (TAU_M_F64
    * (DT_240HZ_F64 - TAU_M_F64 * (1.0 - exp_neg_f64_const(DT_240HZ_F64 / TAU_M_F64))))
    as f32;

/// Optional 1st-order innovation EMI filter mode.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum EmiInnovationFilter {
    /// Disabled (raw innovation).
    Off,
    /// Unconditionally stable 1st-order EMI pre-innovation LPF (`z_f = z_f + alpha*(z - z_f)`).
    FirstOrderLpf { alpha: f32 },
    /// 1st-order 2-tap Nyquist/EMI innovation notch (`y_n = (1-s)*y + s*0.5*(y + y_prev)`).
    NyquistNotch { strength: f32 },
}

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct SingerConfig {
    /// Acceleration correlation time constant `tau_m` (s). Default: `0.030` (30 ms).
    pub tau_m: f32,
    /// Acceleration maneuver variance `sigma_a^2` (`(px/s^2)^2`).
    pub sigma_a_sq: f32,
    /// Measurement noise variance `R` (`px^2`).
    pub meas_var_r: f32,
    /// Optional 1st-order innovation EMI LPF / notch.
    pub emi_filter: EmiInnovationFilter,
}

impl SingerConfig {
    pub const SOTA_DEFAULT: Self = Self {
        tau_m: SINGER_TAU_M,
        sigma_a_sq: 1.5e10,
        meas_var_r: 0.25,
        emi_filter: EmiInnovationFilter::Off,
    };
}

/// Decoupled 3-State Singer Acceleration Kalman Filter for 2D touch `(x, y)`.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct SingerKalman2D {
    pub cfg: SingerConfig,
    pub pos: Vec2,
    pub vel: Vec2,
    pub acc: Vec2,
    pub acc_prev: Vec2,
    p00: f32,
    p01: f32,
    p02: f32,
    p11: f32,
    p12: f32,
    p22: f32,
    k0_cached: f32,
    k1_cached: f32,
    k2_cached: f32,
    steady_240hz: bool,
    innov_prev: Vec2,
    pub initialized: bool,
}

impl SingerKalman2D {
    #[inline(always)]
    pub const fn new(cfg: SingerConfig) -> Self {
        Self {
            cfg,
            pos: Vec2::ZERO,
            vel: Vec2::ZERO,
            acc: Vec2::ZERO,
            acc_prev: Vec2::ZERO,
            p00: 1.0,
            p01: 0.0,
            p02: 0.0,
            p11: 1e4,
            p12: 0.0,
            p22: 1e7,
            k0_cached: 0.0,
            k1_cached: 0.0,
            k2_cached: 0.0,
            steady_240hz: false,
            innov_prev: Vec2::ZERO,
            initialized: false,
        }
    }

    #[inline(always)]
    pub fn reset(&mut self, pos: Vec2) {
        self.pos = pos;
        self.vel = Vec2::ZERO;
        self.acc = Vec2::ZERO;
        self.acc_prev = Vec2::ZERO;
        self.p00 = self.cfg.meas_var_r;
        self.p01 = 0.0;
        self.p02 = 0.0;
        self.p11 = 1e4;
        self.p12 = 0.0;
        self.p22 = 1e7;
        self.steady_240hz = false;
        self.innov_prev = match self.cfg.emi_filter {
            EmiInnovationFilter::FirstOrderLpf { .. } => pos,
            _ => Vec2::ZERO,
        };
        self.initialized = true;
    }

    #[inline(always)]
    pub fn snap_stop(&mut self, pos: Vec2) {
        self.pos = pos;
        self.vel = Vec2::ZERO;
        self.acc = Vec2::ZERO;
        self.acc_prev = Vec2::ZERO;
        self.innov_prev = match self.cfg.emi_filter {
            EmiInnovationFilter::FirstOrderLpf { .. } => pos,
            _ => Vec2::ZERO,
        };
    }

    /// Runs one predict + update cycle on measurement `z` with time step `dt`.
    #[inline(always)]
    pub fn update(&mut self, z: Vec2, dt: f32) -> Vec2 {
        if !self.initialized || dt <= 1e-6 {
            self.reset(z);
            return z;
        }

        let is_nom_240 =
            abs_f32(dt - DT_240HZ) < 1e-5 && abs_f32(self.cfg.tau_m - SINGER_TAU_M) < 1e-6;
        let (f02, f12, f22) = if is_nom_240 {
            (SINGER_F02_240HZ, SINGER_F12_240HZ, SINGER_F22_240HZ)
        } else {
            self.steady_240hz = false;
            let tau = self.cfg.tau_m;
            let f22 = exp_neg_f32_fast(dt / tau);
            let f12 = tau * (1.0 - f22);
            let f02 = tau * (dt - f12);
            (f02, f12, f22)
        };
        self.acc_prev = self.acc;

        // 1. State prediction: x_prior = F * x
        let px = self.pos.x + dt * self.vel.x + f02 * self.acc.x;
        let vx = self.vel.x + f12 * self.acc.x;
        let ax = f22 * self.acc.x;

        let py = self.pos.y + dt * self.vel.y + f02 * self.acc.y;
        let vy = self.vel.y + f12 * self.acc.y;
        let ay = f22 * self.acc.y;

        // 2. Kalman gain K (cached steady-state Riccati gain once converged at 240 Hz)
        let (k0, k1, k2) = if is_nom_240 && self.steady_240hz {
            (self.k0_cached, self.k1_cached, self.k2_cached)
        } else {
            let fp00 = self.p00 + dt * self.p01 + f02 * self.p02;
            let fp01 = self.p01 + dt * self.p11 + f02 * self.p12;
            let fp02 = self.p02 + dt * self.p12 + f02 * self.p22;
            let fp11 = self.p11 + f12 * self.p12;
            let fp12 = self.p12 + f12 * self.p22;
            let fp22 = f22 * self.p22;

            let q_a = self.cfg.sigma_a_sq * (1.0 - f22 * f22);
            let q00 = q_a * f02 * f02;
            let q01 = q_a * f02 * f12;
            let q02 = q_a * f02;
            let q11 = q_a * f12 * f12;
            let q12 = q_a * f12;
            let q22 = q_a;

            let pp00 = fp00 + dt * fp01 + f02 * fp02 + q00;
            let pp01 = fp01 + f12 * fp02 + q01;
            let pp02 = f22 * fp02 + q02;
            let pp11 = fp11 + f12 * fp12 + q11;
            let pp12 = f22 * fp12 + q12;
            let pp22 = f22 * fp22 + q22;

            let inv_s = 1.0 / (pp00 + self.cfg.meas_var_r);
            let k0 = pp00 * inv_s;
            let k1 = pp01 * inv_s;
            let k2 = pp02 * inv_s;

            self.p00 = (1.0 - k0) * pp00;
            self.p01 = (1.0 - k0) * pp01;
            self.p02 = (1.0 - k0) * pp02;
            self.p11 = pp11 - k1 * pp01;
            self.p12 = pp12 - k1 * pp02;
            self.p22 = pp22 - k2 * pp02;

            if is_nom_240
                && abs_f32(k0 - self.k0_cached) < 1e-6
                && abs_f32(k1 - self.k1_cached) < 1e-3
            {
                self.steady_240hz = true;
            }
            self.k0_cached = k0;
            self.k1_cached = k1;
            self.k2_cached = k2;
            (k0, k1, k2)
        };

        // 3. Innovation + optional 1st-order EMI LPF / Nyquist notch
        let (innov, deriv_scale) = match self.cfg.emi_filter {
            EmiInnovationFilter::Off => (Vec2::new(z.x - px, z.y - py), 1.0),
            EmiInnovationFilter::FirstOrderLpf { alpha } => {
                let z_filt = self.innov_prev.lerp(z, alpha);
                self.innov_prev = z_filt;
                (Vec2::new(z_filt.x - px, z_filt.y - py), 1.0)
            }
            EmiInnovationFilter::NyquistNotch { strength } => {
                let raw_innov = Vec2::new(z.x - px, z.y - py);
                let avg = Vec2::new(
                    0.5 * (raw_innov.x + self.innov_prev.x),
                    0.5 * (raw_innov.y + self.innov_prev.y),
                );
                self.innov_prev = raw_innov;
                (raw_innov.lerp(avg, strength), 1.0 - 0.75 * strength)
            }
        };

        // 4. State update: x = x_prior + K * innov
        let k1_eff = k1 * deriv_scale;
        let k2_eff = k2 * deriv_scale;
        self.pos = Vec2::new(px + k0 * innov.x, py + k0 * innov.y);
        self.vel = Vec2::new(vx + k1_eff * innov.x, vy + k1_eff * innov.y);
        self.acc = Vec2::new(ax + k2_eff * innov.x, ay + k2_eff * innov.y);

        self.pos
    }
}

// ============================================================================
// 3. Jerk-Bounded Braking-Vertex Forward Predictor
// ============================================================================

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct PredictorConfig {
    /// Maximum forward prediction horizon (s). Default: `3.5 ms` (`0.0035`).
    pub dt_max: f32,
    /// Lower speed smoothstep threshold (`px/s`). Default: `150.0`.
    pub v_low: f32,
    /// Upper speed smoothstep threshold (`px/s`). Default: `1200.0`.
    pub v_high: f32,
    /// Jerk damping scale (`px/s^3`). Default: `8e5`.
    pub j_scale: f32,
}

impl PredictorConfig {
    pub const SOTA_DEFAULT: Self = Self {
        dt_max: 0.0035,
        v_low: 150.0,
        v_high: 1200.0,
        j_scale: 8.0e5,
    };
}

#[derive(Copy, Clone, Debug, Default)]
pub struct PredictionOutput {
    pub pos: Vec2,
    pub dt_eff: f32,
    pub reversal_gated: bool,
    pub braking_clamped: bool,
}

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct BrakingVertexPredictor {
    pub cfg: PredictorConfig,
    inv_j_scale: f32,
    inv_v_span: f32,
    pub v_prev: Vec2,
    pub v_raw_prev: Vec2,
    pub initialized: bool,
}

impl BrakingVertexPredictor {
    #[inline(always)]
    pub const fn new(cfg: PredictorConfig) -> Self {
        Self {
            cfg,
            inv_j_scale: 1.0 / cfg.j_scale,
            inv_v_span: 1.0 / (cfg.v_high - cfg.v_low),
            v_prev: Vec2::ZERO,
            v_raw_prev: Vec2::ZERO,
            initialized: false,
        }
    }

    #[inline(always)]
    pub fn reset(&mut self) {
        self.v_prev = Vec2::ZERO;
        self.v_raw_prev = Vec2::ZERO;
        self.initialized = false;
    }

    /// Computes jerk-bounded, braking-vertex-clamped forward prediction.
    #[inline(always)]
    pub fn predict(
        &mut self,
        pos: Vec2,
        vel: Vec2,
        acc: Vec2,
        acc_prev: Vec2,
        v_raw: Vec2,
        speed_raw: f32,
        inv_dt: f32,
    ) -> PredictionOutput {
        if !self.initialized {
            self.v_prev = vel;
            self.v_raw_prev = v_raw;
            self.initialized = true;
            return PredictionOutput {
                pos,
                dt_eff: 0.0,
                reversal_gated: false,
                braking_clamped: false,
            };
        }

        // 1. Hard reversal / stop gate: `v_k . v_{k-1} <= 0 -> 0`
        let dot_kf = vel.dot(self.v_prev);
        let dot_raw = v_raw.dot(self.v_raw_prev);
        let a_raw = v_raw.sub(self.v_raw_prev).scale(inv_dt);

        self.v_prev = vel;
        self.v_raw_prev = v_raw;

        if dot_kf <= 0.0 || dot_raw <= 0.0 || speed_raw < 1e-3 {
            return PredictionOutput {
                pos,
                dt_eff: 0.0,
                reversal_gated: true,
                braking_clamped: false,
            };
        }

        let speed_sq = vel.norm_sq();
        if speed_sq < 1e-6 {
            return PredictionOutput {
                pos,
                dt_eff: 0.0,
                reversal_gated: true,
                braking_clamped: false,
            };
        }
        let inv_speed = rsqrt_f32(speed_sq);
        let speed = speed_sq * inv_speed;

        // 2. Speed smoothstep in `[150, 1200] px/s`
        let t = clamp_f32((speed - self.cfg.v_low) * self.inv_v_span, 0.0, 1.0);
        let speed_weight = t * t * (3.0 - 2.0 * t);

        // 3. Jerk damping: `1 / (1 + ||j|| / j_scale)`
        let j_kf_sq = acc.sub(acc_prev).norm_sq();
        let j_onset_sq = a_raw.sub(acc_prev).norm_sq() * 0.25;
        let j_max_sq = max_f32(j_kf_sq, j_onset_sq);
        let jerk_damp = if j_max_sq <= 1e-4 {
            1.0
        } else {
            let jerk_mag = sqrt_f32(j_max_sq) * inv_dt;
            1.0 / (1.0 + jerk_mag * self.inv_j_scale)
        };

        let dt_raw = self.cfg.dt_max * speed_weight * jerk_damp;

        // 4. Exact stopping-vertex clamp: `dt_eff = min(dt_raw, ||v|| / |a_par|)`
        let u_hat = vel.scale(inv_speed);
        let a_par_kf = acc.dot(u_hat);
        let a_par_raw = a_raw.dot(u_hat);
        let a_par = min_f32(a_par_kf, a_par_raw);

        let (dt_eff, braking_clamped) = if a_par < -1e-3 {
            let dt_vertex = speed / abs_f32(a_par);
            if dt_vertex < dt_raw {
                (dt_vertex, true)
            } else {
                (dt_raw, false)
            }
        } else {
            (dt_raw, false)
        };

        // 5. Kinematic forward projection bounded by stopping vertex.
        let acc_eff = if a_par < -1e-3 {
            let a_perp = acc.sub(u_hat.scale(a_par_kf));
            a_perp.add(u_hat.scale(a_par))
        } else {
            acc
        };

        let half_dt2 = 0.5 * dt_eff * dt_eff;
        let pred_pos = Vec2::new(
            pos.x + vel.x * dt_eff + acc_eff.x * half_dt2,
            pos.y + vel.y * dt_eff + acc_eff.y * half_dt2,
        );

        PredictionOutput {
            pos: pred_pos,
            dt_eff,
            reversal_gated: false,
            braking_clamped,
        }
    }
}

// ============================================================================
// 4. Monotone PCHIP Sub-Frame Emitter (8x / 16x / 32x, NEON SoA, Zero-Lag DOWN/UP)
// ============================================================================

/// Touch event action.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TouchAction {
    Down,
    Move,
    Up,
}

/// Output sub-frame rate multiplier relative to 240 Hz input.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum SubFrameMultiplier {
    /// 8x -> 1920 Hz
    Rate8x = 8,
    /// 16x -> 3840 Hz
    Rate16x = 16,
    /// 32x -> 7680 Hz
    Rate32x = 32,
}

/// 16-byte aligned Structure-of-Arrays (SoA) batch for NEON/SSE vector emission.
/// Zero heap allocations; stores up to 32 sub-frames (`7680 Hz`).
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct SubFrameBatch {
    pub x: [f32; 32],
    pub y: [f32; 32],
    pub timestamp_ns: [u64; 32],
    pub action: TouchAction,
    pub count: usize,
}

impl SubFrameBatch {
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            x: [0.0; 32],
            y: [0.0; 32],
            timestamp_ns: [0; 32],
            action: TouchAction::Move,
            count: 0,
        }
    }
}

impl Default for SubFrameBatch {
    fn default() -> Self {
        Self::new()
    }
}

/// 16-byte aligned SoA compile-time Hermite basis tables for SIMD vectorization.
#[repr(C, align(16))]
struct HermiteTable<const N: usize> {
    h00: [f32; N],
    h10: [f32; N],
    h01: [f32; N],
    h11: [f32; N],
}

const fn build_hermite_table<const N: usize>() -> HermiteTable<N> {
    let mut h00 = [0.0_f32; N];
    let mut h10 = [0.0_f32; N];
    let mut h01 = [0.0_f32; N];
    let mut h11 = [0.0_f32; N];
    let mut i = 0;
    while i < N {
        let u = ((i + 1) as f64) / (N as f64);
        let u2 = u * u;
        let u3 = u2 * u;
        h00[i] = (2.0 * u3 - 3.0 * u2 + 1.0) as f32;
        h10[i] = (u3 - 2.0 * u2 + u) as f32;
        h01[i] = (-2.0 * u3 + 3.0 * u2) as f32;
        h11[i] = (u3 - u2) as f32;
        i += 1;
    }
    HermiteTable { h00, h10, h01, h11 }
}

static HERMITE_8X: HermiteTable<8> = build_hermite_table::<8>();
static HERMITE_16X: HermiteTable<16> = build_hermite_table::<16>();
static HERMITE_32X: HermiteTable<32> = build_hermite_table::<32>();

/// Fritsch-Carlson monotone slope clamping for 1D interval `[p0, p1]`.
/// Guarantees the cubic Hermite curve never overshoots `[min(p0, p1), max(p0, p1)]`.
#[inline(always)]
fn pchip_monotone_tangents_1d(
    p0: f32,
    p1: f32,
    delta_prev: f32,
    v_end_hint: f32,
    inv_dt: f32,
) -> (f32, f32) {
    let delta = (p1 - p0) * inv_dt;
    if abs_f32(delta) < 1e-6 {
        return (0.0, 0.0);
    }

    let mut m0 = if delta_prev * delta > 0.0 {
        (2.0 * delta_prev * delta) / (delta_prev + delta)
    } else {
        0.0
    };

    let mut m1 = if v_end_hint * delta > 0.0 {
        v_end_hint
    } else {
        0.0
    };

    // Fritsch-Carlson sufficient monotonicity condition: alpha^2 + beta^2 <= 9.
    let mag_sq = m0 * m0 + m1 * m1;
    let limit_sq = 9.0 * delta * delta;
    if mag_sq > limit_sq {
        let tau = (3.0 * abs_f32(delta)) * rsqrt_f32(mag_sq);
        m0 *= tau;
        m1 *= tau;
    }

    (m0, m1)
}

/// Evaluates `N` (`8`, `16`, or `32`) cubic Hermite points in 4-wide SIMD/NEON chunks.
#[inline(always)]
fn eval_hermite_soa<const N: usize>(
    t: &HermiteTable<N>,
    p0: Vec2,
    p1: Vec2,
    d_m0: Vec2,
    d_m1: Vec2,
    prev_ts_ns: u64,
    step_ns: u64,
    ts_ns: u64,
    out: &mut SubFrameBatch,
) {
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::*;
        unsafe {
            let vp0x = vdupq_n_f32(p0.x);
            let vp1x = vdupq_n_f32(p1.x);
            let vm0x = vdupq_n_f32(d_m0.x);
            let vm1x = vdupq_n_f32(d_m1.x);

            let vp0y = vdupq_n_f32(p0.y);
            let vp1y = vdupq_n_f32(p1.y);
            let vm0y = vdupq_n_f32(d_m0.y);
            let vm1y = vdupq_n_f32(d_m1.y);

            let mut i = 0;
            while i < N {
                let b00 = vld1q_f32(t.h00.as_ptr().add(i));
                let b10 = vld1q_f32(t.h10.as_ptr().add(i));
                let b01 = vld1q_f32(t.h01.as_ptr().add(i));
                let b11 = vld1q_f32(t.h11.as_ptr().add(i));

                let mut rx = vmulq_f32(b00, vp0x);
                rx = vfmaq_f32(rx, b10, vm0x);
                rx = vfmaq_f32(rx, b01, vp1x);
                rx = vfmaq_f32(rx, b11, vm1x);
                vst1q_f32(out.x.as_mut_ptr().add(i), rx);

                let mut ry = vmulq_f32(b00, vp0y);
                ry = vfmaq_f32(ry, b10, vm0y);
                ry = vfmaq_f32(ry, b01, vp1y);
                ry = vfmaq_f32(ry, b11, vm1y);
                vst1q_f32(out.y.as_mut_ptr().add(i), ry);
                i += 4;
            }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut i = 0;
        while i < N {
            out.x[i] =
                t.h00[i] * p0.x + t.h10[i] * d_m0.x + t.h01[i] * p1.x + t.h11[i] * d_m1.x;
            out.y[i] =
                t.h00[i] * p0.y + t.h10[i] * d_m0.y + t.h01[i] * p1.y + t.h11[i] * d_m1.y;
            i += 1;
        }
    }

    let mut sample_ts = prev_ts_ns;
    let mut i = 0;
    while i < N {
        sample_ts += step_ns;
        out.timestamp_ns[i] = sample_ts;
        i += 1;
    }
    out.timestamp_ns[N - 1] = ts_ns;
    out.action = TouchAction::Move;
    out.count = N;
}

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct PchipSubFrameEmitter {
    pub prev_pos: Vec2,
    pub prev_secant: Vec2,
    pub prev_ts_ns: u64,
    pub initialized: bool,
}

impl PchipSubFrameEmitter {
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            prev_pos: Vec2::ZERO,
            prev_secant: Vec2::ZERO,
            prev_ts_ns: 0,
            initialized: false,
        }
    }

    #[inline(always)]
    pub fn reset(&mut self, pos: Vec2, ts_ns: u64) {
        self.prev_pos = pos;
        self.prev_secant = Vec2::ZERO;
        self.prev_ts_ns = ts_ns;
        self.initialized = true;
    }

    /// Emits `8`, `16`, or `32` monotone PCHIP sub-frames into `out`, returning `count`.
    #[inline(always)]
    pub fn emit_move_with_dt(
        &mut self,
        target: Vec2,
        vel_hint: Vec2,
        ts_ns: u64,
        dt: f32,
        inv_dt: f32,
        mult: SubFrameMultiplier,
        out: &mut SubFrameBatch,
    ) -> usize {
        if !self.initialized || ts_ns <= self.prev_ts_ns {
            self.reset(target, ts_ns);
            out.x[0] = target.x;
            out.y[0] = target.y;
            out.timestamp_ns[0] = ts_ns;
            out.action = TouchAction::Move;
            out.count = 1;
            return 1;
        }

        let dt_ns = ts_ns - self.prev_ts_ns;
        let p0 = self.prev_pos;
        let p1 = target;

        let (m0x, m1x) =
            pchip_monotone_tangents_1d(p0.x, p1.x, self.prev_secant.x, vel_hint.x, inv_dt);
        let (m0y, m1y) =
            pchip_monotone_tangents_1d(p0.y, p1.y, self.prev_secant.y, vel_hint.y, inv_dt);

        let d_m0 = Vec2::new(dt * m0x, dt * m0y);
        let d_m1 = Vec2::new(dt * m1x, dt * m1y);

        match mult {
            SubFrameMultiplier::Rate8x => eval_hermite_soa(
                &HERMITE_8X,
                p0,
                p1,
                d_m0,
                d_m1,
                self.prev_ts_ns,
                dt_ns >> 3,
                ts_ns,
                out,
            ),
            SubFrameMultiplier::Rate16x => eval_hermite_soa(
                &HERMITE_16X,
                p0,
                p1,
                d_m0,
                d_m1,
                self.prev_ts_ns,
                dt_ns >> 4,
                ts_ns,
                out,
            ),
            SubFrameMultiplier::Rate32x => eval_hermite_soa(
                &HERMITE_32X,
                p0,
                p1,
                d_m0,
                d_m1,
                self.prev_ts_ns,
                dt_ns >> 5,
                ts_ns,
                out,
            ),
        }

        self.prev_secant = p1.sub(p0).scale(inv_dt);
        self.prev_pos = p1;
        self.prev_ts_ns = ts_ns;
        out.count
    }

    #[inline(always)]
    pub fn emit_move(
        &mut self,
        target: Vec2,
        vel_hint: Vec2,
        ts_ns: u64,
        mult: SubFrameMultiplier,
        out: &mut SubFrameBatch,
    ) -> usize {
        let dt_ns = ts_ns.saturating_sub(self.prev_ts_ns);
        let dt = if dt_ns == 0 {
            DT_240HZ
        } else {
            (dt_ns as f32) * 1e-9
        };
        self.emit_move_with_dt(target, vel_hint, ts_ns, dt, 1.0 / dt, mult, out)
    }
}

// ============================================================================
// Unified Finger Pipeline & 10-Finger Zero-Allocation Engine
// ============================================================================

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct TouchPipeline {
    pub one_euro: OneEuro2D,
    pub singer_kf: SingerKalman2D,
    pub predictor: BrakingVertexPredictor,
    pub emitter: PchipSubFrameEmitter,
    pub last_raw: Vec2,
    pub last_ts_ns: u64,
    pub last_pred: PredictionOutput,
    pub active: bool,
}

impl TouchPipeline {
    #[inline(always)]
    pub const fn new(
        one_euro_cfg: OneEuroConfig,
        singer_cfg: SingerConfig,
        pred_cfg: PredictorConfig,
    ) -> Self {
        Self {
            one_euro: OneEuro2D::new(one_euro_cfg),
            singer_kf: SingerKalman2D::new(singer_cfg),
            predictor: BrakingVertexPredictor::new(pred_cfg),
            emitter: PchipSubFrameEmitter::new(),
            last_raw: Vec2::ZERO,
            last_ts_ns: 0,
            last_pred: PredictionOutput {
                pos: Vec2::ZERO,
                dt_eff: 0.0,
                reversal_gated: false,
                braking_clamped: false,
            },
            active: false,
        }
    }

    #[inline(always)]
    pub const fn sota_default() -> Self {
        Self::new(
            OneEuroConfig::SOTA_DEFAULT,
            SingerConfig::SOTA_DEFAULT,
            PredictorConfig::SOTA_DEFAULT,
        )
    }

    /// Processes a single touch event (`Down`, `Move`, `Up`) and emits
    /// `1` (bypass on Down/Up) or `8/16/32` sub-frames into `out`.
    #[inline(always)]
    pub fn process_event(
        &mut self,
        raw: Vec2,
        ts_ns: u64,
        action: TouchAction,
        mult: SubFrameMultiplier,
        out: &mut SubFrameBatch,
    ) -> usize {
        match action {
            // Zero-latency bypass on ACTION_DOWN (0.0 ms lag, exact raw coordinates).
            TouchAction::Down => {
                self.one_euro.reset(raw);
                self.singer_kf.reset(raw);
                self.predictor.reset();
                self.emitter.reset(raw, ts_ns);
                self.last_raw = raw;
                self.last_ts_ns = ts_ns;
                self.last_pred = PredictionOutput {
                    pos: raw,
                    dt_eff: 0.0,
                    reversal_gated: false,
                    braking_clamped: false,
                };
                self.active = true;
                out.x[0] = raw.x;
                out.y[0] = raw.y;
                out.timestamp_ns[0] = ts_ns;
                out.action = TouchAction::Down;
                out.count = 1;
                1
            }
            // Zero-latency bypass on ACTION_UP (0.0 ms lag, exact lift coordinates).
            TouchAction::Up => {
                self.active = false;
                self.last_raw = raw;
                self.last_ts_ns = ts_ns;
                self.last_pred = PredictionOutput {
                    pos: raw,
                    dt_eff: 0.0,
                    reversal_gated: true,
                    braking_clamped: false,
                };
                out.x[0] = raw.x;
                out.y[0] = raw.y;
                out.timestamp_ns[0] = ts_ns;
                out.action = TouchAction::Up;
                out.count = 1;
                1
            }
            TouchAction::Move => {
                if !self.active {
                    return self.process_event(raw, ts_ns, TouchAction::Down, mult, out);
                }
                let dt_ns = ts_ns.saturating_sub(self.last_ts_ns);
                let is_nom_240 = dt_ns == 0 || dt_ns.abs_diff(4_166_667) <= 10_000;
                let (dt, inv_dt) = if is_nom_240 {
                    (DT_240HZ, 240.0_f32)
                } else {
                    let dt = (dt_ns as f32) * 1e-9;
                    (dt, 1.0 / dt)
                };
                let disp_raw = raw.sub(self.last_raw);
                let v_raw = disp_raw.scale(inv_dt);
                let speed_raw = v_raw.norm();

                // Stage 1: 2D Isotropic Asymmetric 1€ Filter
                let p_1e = self
                    .one_euro
                    .update_with_vel(raw, v_raw, speed_raw, dt, is_nom_240);

                // Stage 2: Decoupled 3-State Singer Acceleration Kalman Filter
                let p_kf = self.singer_kf.update(raw, dt);

                // Zero-overshoot stop/reversal guard on KF posterior
                let v_raw_prev = self.predictor.v_raw_prev;
                let hard_stop = self.predictor.initialized
                    && (v_raw.dot(v_raw_prev) <= 0.0 || speed_raw < 1e-2);
                let base_pos = if hard_stop {
                    self.singer_kf.snap_stop(raw);
                    p_1e.lerp(raw, 0.5)
                } else {
                    let t = clamp_f32(
                        (self.one_euro.speed_filt - self.predictor.cfg.v_low)
                            * self.predictor.inv_v_span,
                        0.0,
                        1.0,
                    );
                    let w = t * t * (3.0 - 2.0 * t);
                    let blended = p_1e.lerp(p_kf, w);
                    let disp_base = blended.sub(self.last_raw);
                    let raw_len_sq = disp_raw.norm_sq();
                    if raw_len_sq > 1e-6 && disp_base.dot(disp_raw) > raw_len_sq {
                        raw
                    } else {
                        blended
                    }
                };

                // Stage 3: Jerk-Bounded Braking-Vertex Forward Predictor
                let pred = self.predictor.predict(
                    base_pos,
                    self.singer_kf.vel,
                    self.singer_kf.acc,
                    self.singer_kf.acc_prev,
                    v_raw,
                    speed_raw,
                    inv_dt,
                );
                self.last_pred = pred;
                self.last_raw = raw;
                self.last_ts_ns = ts_ns;

                // Stage 4: Monotone PCHIP Sub-Frame Emitter
                self.emitter.emit_move_with_dt(
                    pred.pos,
                    self.singer_kf.vel,
                    ts_ns,
                    dt,
                    inv_dt,
                    mult,
                    out,
                )
            }
        }
    }
}

/// 10-Finger fixed-capacity zero-allocation touch engine.
#[repr(C, align(16))]
pub struct MultiTouchEngine<const MAX_FINGERS: usize = 10> {
    pub fingers: [TouchPipeline; MAX_FINGERS],
}

impl<const MAX_FINGERS: usize> MultiTouchEngine<MAX_FINGERS> {
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            fingers: [TouchPipeline::sota_default(); MAX_FINGERS],
        }
    }

    #[inline(always)]
    pub fn process_slot(
        &mut self,
        slot: usize,
        raw: Vec2,
        ts_ns: u64,
        action: TouchAction,
        mult: SubFrameMultiplier,
        out: &mut SubFrameBatch,
    ) -> usize {
        if slot >= MAX_FINGERS {
            return 0;
        }
        self.fingers[slot].process_event(raw, ts_ns, action, mult, out)
    }
}

// ============================================================================
// Self-Contained Unit Tests & 10-Finger Microbenchmark
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    const DT_NS: u64 = 4_166_667; // 240 Hz (~4.1667 ms)

    #[test]
    fn test_compile_time_singer_constants() {
        let dt = 1.0_f64 / 240.0;
        let tau = 0.030_f64;
        let f22_ref = (-dt / tau).exp() as f32;
        let f12_ref = (tau * (1.0 - (-dt / tau).exp())) as f32;
        let f02_ref = (tau * (dt - tau * (1.0 - (-dt / tau).exp()))) as f32;

        assert!((SINGER_F22_240HZ - f22_ref).abs() < 1e-6);
        assert!((SINGER_F12_240HZ - f12_ref).abs() < 1e-7);
        assert!((SINGER_F02_240HZ - f02_ref).abs() < 1e-9);
        println!(
            "[Singer 240Hz tau=30ms] F_02={:.8e}, F_12={:.8e}, F_22={:.8}",
            SINGER_F02_240HZ, SINGER_F12_240HZ, SINGER_F22_240HZ
        );
    }

    #[test]
    fn test_one_euro_isotropic_and_asymmetric_braking() {
        let dt = DT_240HZ;
        let mut f_axis = OneEuro2D::new(OneEuroConfig::SOTA_DEFAULT);
        let mut f_diag = OneEuro2D::new(OneEuroConfig::SOTA_DEFAULT);
        f_axis.reset(Vec2::ZERO);
        f_diag.reset(Vec2::ZERO);

        let inv_sqrt2 = 1.0 / 2.0_f32.sqrt();
        for k in 1..=20 {
            let s = 1000.0 * (k as f32) * dt;
            f_axis.update(Vec2::new(s, 0.0), dt);
            f_diag.update(Vec2::new(s * inv_sqrt2, s * inv_sqrt2), dt);
        }
        assert!(
            (f_axis.last_fc - f_diag.last_fc).abs() < 1e-4,
            "Isotropic cutoff mismatch: axis={} diag={}",
            f_axis.last_fc,
            f_diag.last_fc
        );

        let mut f_asym = OneEuro2D::new(OneEuroConfig::SOTA_DEFAULT);
        let mut f_sym = OneEuro2D::new(OneEuroConfig {
            f_cd_dec: 1.5,
            ..OneEuroConfig::SOTA_DEFAULT
        });
        f_asym.reset(Vec2::ZERO);
        f_sym.reset(Vec2::ZERO);
        let mut x = 0.0_f32;
        for _ in 0..30 {
            x += 3000.0 * dt;
            f_asym.update(Vec2::new(x, 0.0), dt);
            f_sym.update(Vec2::new(x, 0.0), dt);
        }
        for _ in 0..5 {
            f_asym.update(Vec2::new(x, 0.0), dt);
            f_sym.update(Vec2::new(x, 0.0), dt);
        }
        assert!(
            f_asym.speed_filt < f_sym.speed_filt * 0.7,
            "Asymmetric braking should decay faster: asym={} sym={}",
            f_asym.speed_filt,
            f_sym.speed_filt
        );
    }

    #[test]
    fn test_emi_innovation_filter_attenuation() {
        let mut kf_off = SingerKalman2D::new(SingerConfig::SOTA_DEFAULT);
        let mut kf_lpf = SingerKalman2D::new(SingerConfig {
            emi_filter: EmiInnovationFilter::FirstOrderLpf { alpha: 0.25 },
            ..SingerConfig::SOTA_DEFAULT
        });
        let mut kf_notch = SingerKalman2D::new(SingerConfig {
            emi_filter: EmiInnovationFilter::NyquistNotch { strength: 1.0 },
            ..SingerConfig::SOTA_DEFAULT
        });
        kf_off.reset(Vec2::ZERO);
        kf_lpf.reset(Vec2::ZERO);
        kf_notch.reset(Vec2::ZERO);

        let mut rms_off = 0.0_f32;
        let mut rms_lpf = 0.0_f32;
        let mut rms_notch = 0.0_f32;
        for k in 1..=60 {
            let emi = if k % 2 == 0 { 2.0 } else { -2.0 };
            let z = Vec2::new(emi, 0.0);
            let p_off = kf_off.update(z, DT_240HZ);
            let p_lpf = kf_lpf.update(z, DT_240HZ);
            let p_notch = kf_notch.update(z, DT_240HZ);
            if k > 20 {
                rms_off += p_off.x * p_off.x;
                rms_lpf += p_lpf.x * p_lpf.x;
                rms_notch += p_notch.x * p_notch.x;
            }
        }
        rms_off = (rms_off / 40.0).sqrt();
        rms_lpf = (rms_lpf / 40.0).sqrt();
        rms_notch = (rms_notch / 40.0).sqrt();
        println!(
            "[EMI 120Hz Filter] RMS off={:.4} px | LPF(0.25)={:.4} px ({:.1}% cut) | Notch(1.0)={:.4} px ({:.1}% cut)",
            rms_off,
            rms_lpf,
            (1.0 - rms_lpf / rms_off) * 100.0,
            rms_notch,
            (1.0 - rms_notch / rms_off) * 100.0
        );
        assert!(
            rms_lpf < rms_off * 0.35,
            "EMI LPF should attenuate 120 Hz EMI: off={} lpf={}",
            rms_off,
            rms_lpf
        );
        assert!(
            rms_notch < rms_off * 0.35,
            "EMI notch should attenuate 120 Hz EMI: off={} notch={}",
            rms_off,
            rms_notch
        );
    }

    #[test]
    fn test_zero_overshoot_flick_stop_3000px() {
        let mut pipe = TouchPipeline::sota_default();
        let mut out = SubFrameBatch::new();
        let mut ts = 0_u64;
        let dt = DT_240HZ;

        let mut x = 0.0_f32;
        let v0 = 3000.0_f32;
        pipe.process_event(
            Vec2::new(x, 100.0),
            ts,
            TouchAction::Down,
            SubFrameMultiplier::Rate16x,
            &mut out,
        );

        for _ in 0..24 {
            ts += DT_NS;
            x += v0 * dt;
            pipe.process_event(
                Vec2::new(x, 100.0),
                ts,
                TouchAction::Move,
                SubFrameMultiplier::Rate16x,
                &mut out,
            );
        }

        let brake_frames = 8_usize;
        let t_brake = (brake_frames as f32) * dt;
        let decel = v0 / t_brake;
        let x_brake_start = x;
        let x_stop = x_brake_start + 0.5 * v0 * t_brake;

        let mut max_overshoot_ramp = 0.0_f32;
        for k in 1..=brake_frames {
            ts += DT_NS;
            let t = (k as f32) * dt;
            x = x_brake_start + v0 * t - 0.5 * decel * t * t;
            let n = pipe.process_event(
                Vec2::new(x, 100.0),
                ts,
                TouchAction::Move,
                SubFrameMultiplier::Rate16x,
                &mut out,
            );
            for &sx in &out.x[..n] {
                if sx > x_stop {
                    max_overshoot_ramp = max_overshoot_ramp.max(sx - x_stop);
                }
            }
        }
        for _ in 0..15 {
            ts += DT_NS;
            let n = pipe.process_event(
                Vec2::new(x_stop, 100.0),
                ts,
                TouchAction::Move,
                SubFrameMultiplier::Rate16x,
                &mut out,
            );
            for &sx in &out.x[..n] {
                if sx > x_stop {
                    max_overshoot_ramp = max_overshoot_ramp.max(sx - x_stop);
                }
            }
        }

        let mut pipe_hard = TouchPipeline::sota_default();
        ts = 0;
        x = 0.0;
        pipe_hard.process_event(
            Vec2::new(x, 200.0),
            ts,
            TouchAction::Down,
            SubFrameMultiplier::Rate32x,
            &mut out,
        );
        for _ in 0..24 {
            ts += DT_NS;
            x += v0 * dt;
            pipe_hard.process_event(
                Vec2::new(x, 200.0),
                ts,
                TouchAction::Move,
                SubFrameMultiplier::Rate32x,
                &mut out,
            );
        }
        let x_wall = x;
        let mut max_overshoot_wall = 0.0_f32;
        for _ in 0..15 {
            ts += DT_NS;
            let n = pipe_hard.process_event(
                Vec2::new(x_wall, 200.0),
                ts,
                TouchAction::Move,
                SubFrameMultiplier::Rate32x,
                &mut out,
            );
            let last_x = out.x[n - 1];
            if last_x > x_wall {
                max_overshoot_wall = max_overshoot_wall.max(last_x - x_wall);
            }
            if pipe_hard.last_pred.pos.x > x_wall {
                max_overshoot_wall = max_overshoot_wall.max(pipe_hard.last_pred.pos.x - x_wall);
            }
        }

        println!(
            "[Flick-Stop 3000->0 px/s] ramp_overshoot={:.6} px, hard_stop_overshoot={:.6} px",
            max_overshoot_ramp, max_overshoot_wall
        );
        assert!(
            max_overshoot_ramp <= 1e-4,
            "Ramp flick-stop overshoot must be 0.000 px, got {:.6} px",
            max_overshoot_ramp
        );
        assert!(
            max_overshoot_wall <= 1e-4,
            "Hard-stop overshoot must be 0.000 px, got {:.6} px",
            max_overshoot_wall
        );
    }

    #[test]
    fn test_latency_cut_constant_and_accelerating() {
        let dt = DT_240HZ;
        let mut out = SubFrameBatch::new();

        // 1. Constant-speed swipe (1800 px/s)
        let mut pipe_const = TouchPipeline::sota_default();
        let v_const = 1800.0_f32;
        let mut ts = 0_u64;
        pipe_const.process_event(
            Vec2::ZERO,
            ts,
            TouchAction::Down,
            SubFrameMultiplier::Rate8x,
            &mut out,
        );
        let mut sum_cut_const_ms = 0.0_f32;
        let mut count_const = 0_u32;
        for k in 1..=60 {
            ts += DT_NS;
            let x_true = v_const * (k as f32) * dt;
            let n = pipe_const.process_event(
                Vec2::new(x_true, 0.0),
                ts,
                TouchAction::Move,
                SubFrameMultiplier::Rate8x,
                &mut out,
            );
            if k >= 30 {
                let x_emit = out.x[n - 1];
                let lead_ms = ((x_emit - x_true) / v_const) * 1000.0;
                sum_cut_const_ms += lead_ms;
                count_const += 1;
            }
        }
        let avg_cut_const_ms = sum_cut_const_ms / (count_const as f32);

        // 2. Accelerating swipe (v0 = 900 px/s, a = 6000 px/s^2)
        let mut pipe_acc = TouchPipeline::sota_default();
        let v0 = 900.0_f32;
        let a_const = 6000.0_f32;
        ts = 0;
        pipe_acc.process_event(
            Vec2::ZERO,
            ts,
            TouchAction::Down,
            SubFrameMultiplier::Rate16x,
            &mut out,
        );
        let mut sum_cut_acc_ms = 0.0_f32;
        let mut count_acc = 0_u32;
        for k in 1..=60 {
            ts += DT_NS;
            let t = (k as f32) * dt;
            let x_true = v0 * t + 0.5 * a_const * t * t;
            let v_true = v0 + a_const * t;
            let n = pipe_acc.process_event(
                Vec2::new(x_true, 0.0),
                ts,
                TouchAction::Move,
                SubFrameMultiplier::Rate16x,
                &mut out,
            );
            if k >= 30 {
                let x_emit = out.x[n - 1];
                let dx = x_emit - x_true;
                let disc = (v_true * v_true + 2.0 * a_const * dx).max(0.0).sqrt();
                let lead_ms = ((disc - v_true) / a_const) * 1000.0;
                sum_cut_acc_ms += lead_ms;
                count_acc += 1;
            }
        }
        let avg_cut_acc_ms = sum_cut_acc_ms / (count_acc as f32);

        println!(
            "[Latency Cut] constant_speed={:.3} ms, accelerating={:.3} ms",
            avg_cut_const_ms, avg_cut_acc_ms
        );
        assert!(
            (2.5..=3.55).contains(&avg_cut_const_ms),
            "Constant-speed latency cut out of [2.5, 3.5] ms: {:.3} ms",
            avg_cut_const_ms
        );
        assert!(
            (2.5..=3.55).contains(&avg_cut_acc_ms),
            "Accelerating latency cut out of [2.5, 3.5] ms: {:.3} ms",
            avg_cut_acc_ms
        );
    }

    #[test]
    fn test_action_down_up_zero_latency() {
        let mut pipe = TouchPipeline::sota_default();
        let mut out = SubFrameBatch::new();

        let down_ts = 1_000_000_u64;
        let down_pos = Vec2::new(412.75, 889.25);
        let n_down = pipe.process_event(
            down_pos,
            down_ts,
            TouchAction::Down,
            SubFrameMultiplier::Rate32x,
            &mut out,
        );
        assert_eq!(n_down, 1);
        assert_eq!(out.x[0], down_pos.x);
        assert_eq!(out.y[0], down_pos.y);
        assert_eq!(out.timestamp_ns[0], down_ts);
        assert_eq!(out.action, TouchAction::Down);

        for k in 1..=10 {
            pipe.process_event(
                Vec2::new(down_pos.x + (k as f32) * 10.0, down_pos.y),
                down_ts + (k as u64) * DT_NS,
                TouchAction::Move,
                SubFrameMultiplier::Rate32x,
                &mut out,
            );
        }

        let up_ts = down_ts + 11 * DT_NS;
        let up_pos = Vec2::new(down_pos.x + 102.5, down_pos.y + 1.0);
        let n_up = pipe.process_event(
            up_pos,
            up_ts,
            TouchAction::Up,
            SubFrameMultiplier::Rate32x,
            &mut out,
        );
        assert_eq!(n_up, 1);
        assert_eq!(out.x[0], up_pos.x);
        assert_eq!(out.y[0], up_pos.y);
        assert_eq!(out.timestamp_ns[0], up_ts);
        assert_eq!(out.action, TouchAction::Up);
        println!(
            "[DOWN/UP Bypass] DOWN latency=0.000 ms (err=0.000 px), UP latency=0.000 ms (err=0.000 px)"
        );
    }

    #[test]
    fn test_pchip_monotonicity_8x_16x_32x() {
        for mult in [
            SubFrameMultiplier::Rate8x,
            SubFrameMultiplier::Rate16x,
            SubFrameMultiplier::Rate32x,
        ] {
            let mut emitter = PchipSubFrameEmitter::new();
            let mut out = SubFrameBatch::new();
            emitter.reset(Vec2::new(0.0, 0.0), 0);

            let waypoints = [
                (Vec2::new(10.0, 5.0), Vec2::new(5000.0, 2500.0)),
                (Vec2::new(12.0, 5.5), Vec2::new(100.0, 0.0)),
                (Vec2::new(12.0, 5.5), Vec2::new(0.0, 0.0)),
                (Vec2::new(8.0, 9.0), Vec2::new(-3000.0, 4000.0)),
            ];
            let mut ts = 0_u64;
            for (target, vel) in waypoints {
                let p0 = emitter.prev_pos;
                ts += DT_NS;
                let n = emitter.emit_move(target, vel, ts, mult, &mut out);
                assert_eq!(n, mult as usize);

                let min_x = p0.x.min(target.x) - 1e-4;
                let max_x = p0.x.max(target.x) + 1e-4;
                let min_y = p0.y.min(target.y) - 1e-4;
                let max_y = p0.y.max(target.y) + 1e-4;

                let mut prev_t = ts - DT_NS;
                for i in 0..n {
                    assert!(
                        out.x[i] >= min_x && out.x[i] <= max_x,
                        "X overshoot in {:?}",
                        mult
                    );
                    assert!(
                        out.y[i] >= min_y && out.y[i] <= max_y,
                        "Y overshoot in {:?}",
                        mult
                    );
                    assert!(out.timestamp_ns[i] > prev_t);
                    prev_t = out.timestamp_ns[i];
                }
                assert!((out.x[n - 1] - target.x).abs() < 1e-4);
                assert!((out.y[n - 1] - target.y).abs() < 1e-4);
                assert_eq!(out.timestamp_ns[n - 1], ts);
            }
        }
    }

    #[test]
    fn test_benchmark_10_fingers_sub_microsecond() {
        let mut engine: MultiTouchEngine<10> = MultiTouchEngine::new();
        let mut out = SubFrameBatch::new();
        let mut ts = 0_u64;

        for slot in 0..10 {
            engine.process_slot(
                slot,
                Vec2::new(100.0 * (slot as f32), 200.0),
                ts,
                TouchAction::Down,
                SubFrameMultiplier::Rate8x,
                &mut out,
            );
        }

        for (label, mult) in [
            ("8x/1920Hz", SubFrameMultiplier::Rate8x),
            ("16x/3840Hz", SubFrameMultiplier::Rate16x),
            ("32x/7680Hz", SubFrameMultiplier::Rate32x),
        ] {
            for _ in 0..2_000 {
                ts += DT_NS;
                for slot in 0..10 {
                    let x = 100.0 * (slot as f32) + ((ts as f32) * 1e-6);
                    let y = 200.0 + ((slot as f32) * 3.0);
                    black_box(engine.process_slot(
                        slot,
                        Vec2::new(x, y),
                        ts,
                        TouchAction::Move,
                        mult,
                        &mut out,
                    ));
                }
            }

            let iters = 50_000_u64;
            let start = Instant::now();
            for i in 0..iters {
                ts += DT_NS;
                let base_x = (i as f32) * 5.0;
                for slot in 0..10 {
                    let raw =
                        Vec2::new(base_x + (slot as f32) * 40.0, 200.0 + (slot as f32) * 10.0);
                    let n = engine.process_slot(slot, raw, ts, TouchAction::Move, mult, &mut out);
                    black_box((out.x[n - 1], out.y[n - 1], out.timestamp_ns[n - 1]));
                }
            }
            let elapsed_ns = start.elapsed().as_nanos() as f64;
            let ns_per_10_fingers = elapsed_ns / (iters as f64);
            let ns_per_finger = ns_per_10_fingers / 10.0;
            println!(
                "[Bench 10 Fingers | {:>10}] {:.1} ns / 10-finger frame ({:.1} ns / finger)",
                label, ns_per_10_fingers, ns_per_finger
            );
            assert!(
                ns_per_10_fingers < 1000.0,
                "10-finger frame exceeded 1 us ({}): {:.1} ns",
                label,
                ns_per_10_fingers
            );
        }
    }
}
