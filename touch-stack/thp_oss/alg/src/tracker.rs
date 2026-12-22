//! Multi-touch ID tracking (12-slot Kuhn-Munkres / Hungarian optimal assignment),
//! touch-down / touch-up debounce filters, and 12-lane SoA ARM64 NEON coordinate
//! filtering & prediction stack (2D Isotropic Asymmetric 1€ -> Decoupled 3-State
//! Singer Acceleration KF -> Direction-Aware Anti-Overshoot Braking-Vertex
//! Predictor -> multi-state circular deadzone `jitter_filter`).
//!
//! Clean-room `#![no_std]` implementation for POCO F7 (`onyx`, SM8735).

use core::f32::consts::TAU;

use crate::peak_cluster::{abs_f32, sqrt_f32, HoldHysteresisState};
use crate::types::*;

/// Internal `TrackedFinger::status` constants matching `crate::types::TrackedFinger`.
pub const STATUS_UP: u8 = 0;
pub const STATUS_DOWN: u8 = 1;
pub const STATUS_MOVE: u8 = 2;
pub const STATUS_NONE: u8 = 3;

// Hungarian & flying-line gating constants (scaled by `SUPER_RES = 100`).
const SENTINEL_WEIGHT: i64 = -400_000;
const FLYING_LINE_TH: f32 = 2_000.0; // 20 px * 100
const MAX_FLY_MIN: f32 = 18_000.0; // 180 px * 100
const MAX_FLY_MAX: f32 = 48_000.0; // 480 px * 100
const EXTRAP_DISP_TH: f32 = 5_000.0; // 50 px * 100

// Down-debounce fast-path thresholds (`skip_first_frame` / `remedy`).
const CENTER_FAST_PEAK: i32 = 400;
const CENTER_FAST_AREA: i32 = 7;
const CENTER_FAST_CHANNEL: u8 = 10;
const EDGE_FAST_PEAK: i32 = 360;

// Jitter deadzone timing & big-thumb area threshold.
const JITTER_STABLE_FRAMES: u32 = 18;
const BIG_THUMB_AREA_THD: i32 = 23;

#[inline(always)]
fn round_i32(v: f32) -> i32 {
    if v >= 0.0 {
        (v + 0.5) as i32
    } else {
        (v - 0.5) as i32
    }
}

// ============================================================================
// 12-Lane SoA ARM64 NEON 1-Euro + Singer KF + Direction-Aware Anti-Overshoot
// Predictor & Balanced / FPS / MOBA DSP Profile Tables (zero `libm`, `#![no_std]`)
// ============================================================================

/// Nominal 240 Hz sampling interval (seconds).
pub const DT_240HZ: f32 = 1.0 / 240.0;
/// Singer maneuver acceleration correlation time constant `tau_m = 30 ms`.
pub const SINGER_TAU_M: f32 = 0.030;
/// Singer maneuver acceleration variance `sigma_a^2` (`px^2 / s^4`).
pub const SINGER_SIGMA_A_SQ: f32 = 1.5e10;
/// Singer measurement variance `R` (`px^2`).
pub const SINGER_MEAS_VAR_R: f32 = 0.25;

#[inline(always)]
const fn clamp_f32(x: f32, lo: f32, hi: f32) -> f32 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

/// Compile-time `exp(-x)` for `x >= 0` using 14-term Taylor series.
const fn exp_neg_f64_const(x: f64) -> f64 {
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
fn exp_neg_f32_fast(x: f32) -> f32 {
    if x <= 0.0 {
        return 1.0;
    }
    let s = 0.25 * x;
    let e = 1.0 - s * (1.0 - s * (0.5 - s * (0.166_666_67 - s * 0.041_666_668)));
    let e2 = e * e;
    e2 * e2
}

const DT_240HZ_F64: f64 = 1.0 / 240.0;
const TAU_M_F64: f64 = 0.030;
pub const SINGER_F22_240HZ: f32 = exp_neg_f64_const(DT_240HZ_F64 / TAU_M_F64) as f32;
pub const SINGER_F12_240HZ: f32 =
    (TAU_M_F64 * (1.0 - exp_neg_f64_const(DT_240HZ_F64 / TAU_M_F64))) as f32;
pub const SINGER_F02_240HZ: f32 = (TAU_M_F64
    * (DT_240HZ_F64 - TAU_M_F64 * (1.0 - exp_neg_f64_const(DT_240HZ_F64 / TAU_M_F64))))
    as f32;

/// Touch DSP profile selector (`MODE_YAS_TOUCH_PROFILE = 20002`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum TouchProfile {
    /// Balanced (0): general daily + mixed gaming.
    #[default]
    Balanced = 0,
    /// FPS (1): micro-aim precision + zero flick-stop overshoot.
    Fps = 1,
    /// MOBA (2): smooth joystick circular drag + snappy skillshot release.
    Moba = 2,
}

impl TouchProfile {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Fps,
            2 => Self::Moba,
            _ => Self::Balanced,
        }
    }

    #[inline(always)]
    pub const fn params(self) -> &'static DspProfileParams {
        &DSP_PROFILES[self as usize]
    }
}

/// Complete 1-Euro + Direction-Aware Anti-Overshoot Predictor parameter set.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct DspProfileParams {
    pub f_c_min: f32,
    pub beta: f32,
    pub f_cd_acc: f32,
    pub f_cd_dec: f32,
    pub dt_max: f32,
    pub v_low: f32,
    pub v_high: f32,
    pub inv_v_span: f32,
    pub j_scale: f32,
    pub inv_j_scale: f32,
    pub rev_cos: f32,
}

impl DspProfileParams {
    #[inline(always)]
    const fn new(
        f_c_min: f32,
        beta: f32,
        f_cd_acc: f32,
        f_cd_dec: f32,
        dt_max: f32,
        v_low: f32,
        v_high: f32,
        j_scale: f32,
        rev_cos: f32,
    ) -> Self {
        Self {
            f_c_min,
            beta,
            f_cd_acc,
            f_cd_dec,
            dt_max,
            v_low,
            v_high,
            inv_v_span: 1.0 / (v_high - v_low),
            j_scale,
            inv_j_scale: 1.0 / j_scale,
            rev_cos,
        }
    }
}

/// Compile-time DSP profile tables indexed by `TouchProfile as usize`:
/// - `0 = Balanced`
/// - `1 = FPS` (micro-aim precision + zero flick-stop overshoot)
/// - `2 = MOBA` (smooth joystick circular drag + snappy skillshot release)
pub const DSP_PROFILES: [DspProfileParams; 3] = [
    // Balanced (0)
    DspProfileParams::new(1.2, 0.007, 1.5, 6.0, 0.0035, 150.0, 1200.0, 8.0e5, 0.0),
    // FPS (1)
    DspProfileParams::new(1.8, 0.014, 2.5, 10.0, 0.0028, 120.0, 900.0, 5.0e5, 0.15),
    // MOBA (2)
    DspProfileParams::new(0.9, 0.009, 1.8, 8.0, 0.0032, 180.0, 1100.0, 6.5e5, 0.05),
];

/// Daily non-game UI profile (`!cfg.game_mode`): 1:1 hardware-matched tracking
/// (`<= 1.4 px` / `~2.1 ms` lag at 600 px/s, zero prediction overshoot, light
/// sub-pixel stationary denoising).
pub const UI_DAILY_PROFILE: DspProfileParams =
    DspProfileParams::new(9.0, 0.12, 20.0, 25.0, 0.0, 150.0, 1200.0, 8.0e5, 0.0);

/// 16-byte aligned 12-lane (`3 × float32x4_t`) SoA state for the 10-finger
/// 1-Euro + 3-State Singer KF + Direction-Aware Anti-Overshoot Predictor.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct FilterPredictorSoA {
    // 2D Isotropic Asymmetric 1-Euro state (physical px and px/s)
    pub oe_pos_x: [f32; MAX_SLOTS],
    pub oe_pos_y: [f32; MAX_SLOTS],
    pub raw_prev_x: [f32; MAX_SLOTS],
    pub raw_prev_y: [f32; MAX_SLOTS],
    pub oe_vel_x: [f32; MAX_SLOTS],
    pub oe_vel_y: [f32; MAX_SLOTS],
    pub oe_speed_filt: [f32; MAX_SLOTS],

    // Decoupled 3-State Singer Acceleration KF state (`tau_m = 30 ms`)
    pub kf_pos_x: [f32; MAX_SLOTS],
    pub kf_pos_y: [f32; MAX_SLOTS],
    pub kf_vel_x: [f32; MAX_SLOTS],
    pub kf_vel_y: [f32; MAX_SLOTS],
    pub kf_acc_x: [f32; MAX_SLOTS],
    pub kf_acc_y: [f32; MAX_SLOTS],
    pub kf_acc_prev_x: [f32; MAX_SLOTS],
    pub kf_acc_prev_y: [f32; MAX_SLOTS],

    // Per-slot symmetric 3×3 Singer covariance
    pub p00: [f32; MAX_SLOTS],
    pub p01: [f32; MAX_SLOTS],
    pub p02: [f32; MAX_SLOTS],
    pub p11: [f32; MAX_SLOTS],
    pub p12: [f32; MAX_SLOTS],
    pub p22: [f32; MAX_SLOTS],

    // Direction-Aware Anti-Overshoot Predictor history
    pub pred_v_prev_x: [f32; MAX_SLOTS],
    pub pred_v_prev_y: [f32; MAX_SLOTS],
    pub pred_vraw_prev_x: [f32; MAX_SLOTS],
    pub pred_vraw_prev_y: [f32; MAX_SLOTS],
    /// `1.0` after first MOVE frame has populated velocity history, `0.0` right after DOWN/reset.
    pub pred_init: [f32; MAX_SLOTS],
}

const _: () = assert!(MAX_SLOTS == 12);
const _: () = assert!(core::mem::align_of::<FilterPredictorSoA>() >= 16);

impl Default for FilterPredictorSoA {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl FilterPredictorSoA {
    #[inline]
    pub const fn new() -> Self {
        Self {
            oe_pos_x: [0.0; MAX_SLOTS],
            oe_pos_y: [0.0; MAX_SLOTS],
            raw_prev_x: [0.0; MAX_SLOTS],
            raw_prev_y: [0.0; MAX_SLOTS],
            oe_vel_x: [0.0; MAX_SLOTS],
            oe_vel_y: [0.0; MAX_SLOTS],
            oe_speed_filt: [0.0; MAX_SLOTS],
            kf_pos_x: [0.0; MAX_SLOTS],
            kf_pos_y: [0.0; MAX_SLOTS],
            kf_vel_x: [0.0; MAX_SLOTS],
            kf_vel_y: [0.0; MAX_SLOTS],
            kf_acc_x: [0.0; MAX_SLOTS],
            kf_acc_y: [0.0; MAX_SLOTS],
            kf_acc_prev_x: [0.0; MAX_SLOTS],
            kf_acc_prev_y: [0.0; MAX_SLOTS],
            p00: [SINGER_MEAS_VAR_R; MAX_SLOTS],
            p01: [0.0; MAX_SLOTS],
            p02: [0.0; MAX_SLOTS],
            p11: [1.0e4; MAX_SLOTS],
            p12: [0.0; MAX_SLOTS],
            p22: [1.0e7; MAX_SLOTS],
            pred_v_prev_x: [0.0; MAX_SLOTS],
            pred_v_prev_y: [0.0; MAX_SLOTS],
            pred_vraw_prev_x: [0.0; MAX_SLOTS],
            pred_vraw_prev_y: [0.0; MAX_SLOTS],
            pred_init: [0.0; MAX_SLOTS],
        }
    }

    #[inline]
    pub fn reset_all(&mut self) {
        *self = Self::new();
    }

    /// Raw zero-latency state reset for slot `si` on `STATUS_DOWN`.
    #[inline(always)]
    pub fn reset_slot(&mut self, si: usize, x_px: f32, y_px: f32) {
        if si >= MAX_SLOTS {
            return;
        }
        self.oe_pos_x[si] = x_px;
        self.oe_pos_y[si] = y_px;
        self.raw_prev_x[si] = x_px;
        self.raw_prev_y[si] = y_px;
        self.oe_vel_x[si] = 0.0;
        self.oe_vel_y[si] = 0.0;
        self.oe_speed_filt[si] = 0.0;

        self.kf_pos_x[si] = x_px;
        self.kf_pos_y[si] = y_px;
        self.kf_vel_x[si] = 0.0;
        self.kf_vel_y[si] = 0.0;
        self.kf_acc_x[si] = 0.0;
        self.kf_acc_y[si] = 0.0;
        self.kf_acc_prev_x[si] = 0.0;
        self.kf_acc_prev_y[si] = 0.0;

        self.p00[si] = SINGER_MEAS_VAR_R;
        self.p01[si] = 0.0;
        self.p02[si] = 0.0;
        self.p11[si] = 1.0e4;
        self.p12[si] = 0.0;
        self.p22[si] = 1.0e7;

        self.pred_v_prev_x[si] = 0.0;
        self.pred_v_prev_y[si] = 0.0;
        self.pred_vraw_prev_x[si] = 0.0;
        self.pred_vraw_prev_y[si] = 0.0;
        self.pred_init[si] = 0.0;
    }
}

/// Precomputed per-frame scalar coefficients shared across all 12 SIMD lanes.
struct SoaStepScalars {
    dt: f32,
    inv_dt: f32,
    tau_dt: f32,
    alpha_d_acc: f32,
    alpha_d_dec: f32,
    f02: f32,
    f12: f32,
    f22: f32,
    q00: f32,
    q01: f32,
    q02: f32,
    q11: f32,
    q12: f32,
    q22: f32,
}

#[inline(always)]
fn prepare_soa_scalars(dt_s: f32, profile: &DspProfileParams) -> SoaStepScalars {
    let dt = clamp_f32(dt_s, 1e-4, 0.1);
    let inv_dt = 1.0 / dt;
    let tau_dt = TAU * dt;

    let r_acc = tau_dt * profile.f_cd_acc;
    let alpha_d_acc = r_acc / (1.0 + r_acc);
    let r_dec = tau_dt * profile.f_cd_dec;
    let alpha_d_dec = r_dec / (1.0 + r_dec);

    let (f02, f12, f22) = if abs_f32(dt - DT_240HZ) < 1e-5 {
        (SINGER_F02_240HZ, SINGER_F12_240HZ, SINGER_F22_240HZ)
    } else {
        let f22 = exp_neg_f32_fast(dt / SINGER_TAU_M);
        let f12 = SINGER_TAU_M * (1.0 - f22);
        let f02 = SINGER_TAU_M * (dt - f12);
        (f02, f12, f22)
    };

    let q_a = SINGER_SIGMA_A_SQ * (1.0 - f22 * f22);
    SoaStepScalars {
        dt,
        inv_dt,
        tau_dt,
        alpha_d_acc,
        alpha_d_dec,
        f02,
        f12,
        f22,
        q00: q_a * f02 * f02,
        q01: q_a * f02 * f12,
        q02: q_a * f02,
        q11: q_a * f12 * f12,
        q12: q_a * f12,
        q22: q_a,
    }
}

/// ARM64 NEON 12-lane (`3 × float32x4_t`) kernel for `step_filter_predict_soa`.
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn step_filter_predict_soa_neon(
    soa: &mut FilterPredictorSoA,
    raw_x: &[f32; MAX_SLOTS],
    raw_y: &[f32; MAX_SLOTS],
    move_mask: &[u32; MAX_SLOTS],
    sc: &SoaStepScalars,
    profile: &DspProfileParams,
    out_x: &mut [f32; MAX_SLOTS],
    out_y: &mut [f32; MAX_SLOTS],
) {
    use core::arch::aarch64::*;

    #[inline(always)]
    unsafe fn neon_rsqrt_pos(x: float32x4_t, eps: float32x4_t, zero: float32x4_t) -> float32x4_t {
        let valid = vcgtq_f32(x, eps);
        let safe_x = vbslq_f32(valid, x, vdupq_n_f32(1.0));
        let mut e = vrsqrteq_f32(safe_x);
        let s1 = vrsqrtsq_f32(vmulq_f32(safe_x, e), e);
        e = vmulq_f32(e, s1);
        let s2 = vrsqrtsq_f32(vmulq_f32(safe_x, e), e);
        e = vmulq_f32(e, s2);
        vbslq_f32(valid, e, zero)
    }

    #[inline(always)]
    unsafe fn neon_sqrt_pos(x: float32x4_t, eps: float32x4_t, zero: float32x4_t) -> float32x4_t {
        let inv = neon_rsqrt_pos(x, eps, zero);
        vmulq_f32(x, inv)
    }

    let v_zero = vdupq_n_f32(0.0);
    let v_half = vdupq_n_f32(0.5);
    let v_one = vdupq_n_f32(1.0);
    let v_two = vdupq_n_f32(2.0);
    let v_three = vdupq_n_f32(3.0);
    let v_quarter = vdupq_n_f32(0.25);
    let v_eps_sq = vdupq_n_f32(1e-12);
    let v_1e_6 = vdupq_n_f32(1e-6);
    let v_1e_4 = vdupq_n_f32(1e-4);
    let v_1e_3 = vdupq_n_f32(1e-3);
    let v_neg_1e_3 = vdupq_n_f32(-1e-3);

    let v_dt = vdupq_n_f32(sc.dt);
    let v_inv_dt = vdupq_n_f32(sc.inv_dt);
    let v_tau_dt = vdupq_n_f32(sc.tau_dt);
    let v_alpha_d_acc = vdupq_n_f32(sc.alpha_d_acc);
    let v_alpha_d_dec = vdupq_n_f32(sc.alpha_d_dec);
    let v_f_c_min = vdupq_n_f32(profile.f_c_min);
    let v_beta = vdupq_n_f32(profile.beta);

    let v_f02 = vdupq_n_f32(sc.f02);
    let v_f12 = vdupq_n_f32(sc.f12);
    let v_f22 = vdupq_n_f32(sc.f22);
    let v_q00 = vdupq_n_f32(sc.q00);
    let v_q01 = vdupq_n_f32(sc.q01);
    let v_q02 = vdupq_n_f32(sc.q02);
    let v_q11 = vdupq_n_f32(sc.q11);
    let v_q12 = vdupq_n_f32(sc.q12);
    let v_q22 = vdupq_n_f32(sc.q22);
    let v_meas_r = vdupq_n_f32(SINGER_MEAS_VAR_R);

    let v_dt_max = vdupq_n_f32(profile.dt_max);
    let v_v_low = vdupq_n_f32(profile.v_low);
    let v_inv_v_span = vdupq_n_f32(profile.inv_v_span);
    let v_inv_j_scale = vdupq_n_f32(profile.inv_j_scale);
    let v_rev_cos = vdupq_n_f32(profile.rev_cos);

    let mut chunk = 0usize;
    while chunk < MAX_SLOTS {
        let m_move = vld1q_u32(move_mask.as_ptr().add(chunk));
        let rx = vld1q_f32(raw_x.as_ptr().add(chunk));
        let ry = vld1q_f32(raw_y.as_ptr().add(chunk));

        // --- Stage 1: 2D Isotropic Asymmetric 1-Euro Filter ---
        let raw_prev_x = vld1q_f32(soa.raw_prev_x.as_ptr().add(chunk));
        let raw_prev_y = vld1q_f32(soa.raw_prev_y.as_ptr().add(chunk));
        let oe_pos_x = vld1q_f32(soa.oe_pos_x.as_ptr().add(chunk));
        let oe_pos_y = vld1q_f32(soa.oe_pos_y.as_ptr().add(chunk));
        let oe_vel_x = vld1q_f32(soa.oe_vel_x.as_ptr().add(chunk));
        let oe_vel_y = vld1q_f32(soa.oe_vel_y.as_ptr().add(chunk));
        let oe_speed_filt = vld1q_f32(soa.oe_speed_filt.as_ptr().add(chunk));

        let pred_init = vld1q_f32(soa.pred_init.as_ptr().add(chunk));
        let m_init = vcgtq_f32(pred_init, v_half);

        let v_raw_x = vmulq_f32(vsubq_f32(rx, raw_prev_x), v_inv_dt);
        let v_raw_y = vmulq_f32(vsubq_f32(ry, raw_prev_y), v_inv_dt);
        let speed_raw_sq = vfmaq_f32(vmulq_f32(v_raw_x, v_raw_x), v_raw_y, v_raw_y);
        let speed_raw = neon_sqrt_pos(speed_raw_sq, v_eps_sq, v_zero);

        let decel_mask = vcltq_f32(speed_raw, oe_speed_filt);
        let alpha_d = vbslq_f32(decel_mask, v_alpha_d_dec, v_alpha_d_acc);

        // Seed 1-Euro velocity from v_raw on the first MOVE frame (`pred_init == 0`)
        // to eliminate first-frame velocity cold-start attenuation.
        let new_oe_vx = vbslq_f32(
            m_init,
            vfmaq_f32(oe_vel_x, alpha_d, vsubq_f32(v_raw_x, oe_vel_x)),
            v_raw_x,
        );
        let new_oe_vy = vbslq_f32(
            m_init,
            vfmaq_f32(oe_vel_y, alpha_d, vsubq_f32(v_raw_y, oe_vel_y)),
            v_raw_y,
        );
        let oe_spd_sq = vfmaq_f32(vmulq_f32(new_oe_vx, new_oe_vx), new_oe_vy, new_oe_vy);
        let new_oe_spd = neon_sqrt_pos(oe_spd_sq, v_eps_sq, v_zero);

        let f_c = vfmaq_f32(v_f_c_min, v_beta, new_oe_spd);
        let r_p = vmulq_f32(v_tau_dt, f_c);
        let alpha_p = vdivq_f32(r_p, vaddq_f32(v_one, r_p));

        let new_oe_px = vfmaq_f32(oe_pos_x, alpha_p, vsubq_f32(rx, oe_pos_x));
        let new_oe_py = vfmaq_f32(oe_pos_y, alpha_p, vsubq_f32(ry, oe_pos_y));

        // --- Stage 2: Decoupled 3-State Singer Acceleration KF ---
        let kf_pos_x = vld1q_f32(soa.kf_pos_x.as_ptr().add(chunk));
        let kf_pos_y = vld1q_f32(soa.kf_pos_y.as_ptr().add(chunk));
        let kf_vel_x = vld1q_f32(soa.kf_vel_x.as_ptr().add(chunk));
        let kf_vel_y = vld1q_f32(soa.kf_vel_y.as_ptr().add(chunk));
        let kf_acc_x = vld1q_f32(soa.kf_acc_x.as_ptr().add(chunk));
        let kf_acc_y = vld1q_f32(soa.kf_acc_y.as_ptr().add(chunk));
        let acc_prev_x = kf_acc_x;
        let acc_prev_y = kf_acc_y;

        let px = vfmaq_f32(vfmaq_f32(kf_pos_x, v_dt, kf_vel_x), v_f02, kf_acc_x);
        let vx = vfmaq_f32(kf_vel_x, v_f12, kf_acc_x);
        let ax = vmulq_f32(v_f22, kf_acc_x);

        let py = vfmaq_f32(vfmaq_f32(kf_pos_y, v_dt, kf_vel_y), v_f02, kf_acc_y);
        let vy = vfmaq_f32(kf_vel_y, v_f12, kf_acc_y);
        let ay = vmulq_f32(v_f22, kf_acc_y);

        let p00 = vld1q_f32(soa.p00.as_ptr().add(chunk));
        let p01 = vld1q_f32(soa.p01.as_ptr().add(chunk));
        let p02 = vld1q_f32(soa.p02.as_ptr().add(chunk));
        let p11 = vld1q_f32(soa.p11.as_ptr().add(chunk));
        let p12 = vld1q_f32(soa.p12.as_ptr().add(chunk));
        let p22 = vld1q_f32(soa.p22.as_ptr().add(chunk));

        let fp00 = vfmaq_f32(vfmaq_f32(p00, v_dt, p01), v_f02, p02);
        let fp01 = vfmaq_f32(vfmaq_f32(p01, v_dt, p11), v_f02, p12);
        let fp02 = vfmaq_f32(vfmaq_f32(p02, v_dt, p12), v_f02, p22);
        let fp11 = vfmaq_f32(p11, v_f12, p12);
        let fp12 = vfmaq_f32(p12, v_f12, p22);
        let fp22 = vmulq_f32(v_f22, p22);

        let pp00 = vaddq_f32(vfmaq_f32(vfmaq_f32(fp00, v_dt, fp01), v_f02, fp02), v_q00);
        let pp01 = vaddq_f32(vfmaq_f32(fp01, v_f12, fp02), v_q01);
        let pp02 = vfmaq_f32(v_q02, v_f22, fp02);
        let pp11 = vaddq_f32(vfmaq_f32(fp11, v_f12, fp12), v_q11);
        let pp12 = vfmaq_f32(v_q12, v_f22, fp12);
        let pp22 = vfmaq_f32(v_q22, v_f22, fp22);

        let s = vaddq_f32(pp00, v_meas_r);
        let k0 = vdivq_f32(pp00, s);
        let k1 = vdivq_f32(pp01, s);
        let k2 = vdivq_f32(pp02, s);

        let one_m_k0 = vsubq_f32(v_one, k0);
        let new_p00 = vmulq_f32(one_m_k0, pp00);
        let new_p01 = vmulq_f32(one_m_k0, pp01);
        let new_p02 = vmulq_f32(one_m_k0, pp02);
        let new_p11 = vsubq_f32(pp11, vmulq_f32(k1, pp01));
        let new_p12 = vsubq_f32(pp12, vmulq_f32(k1, pp02));
        let new_p22 = vsubq_f32(pp22, vmulq_f32(k2, pp02));

        let innov_x = vsubq_f32(new_oe_px, px);
        let innov_y = vsubq_f32(new_oe_py, py);
        let new_kf_px = vfmaq_f32(px, k0, innov_x);
        let new_kf_py = vfmaq_f32(py, k0, innov_y);
        let new_kf_vx = vfmaq_f32(vx, k1, innov_x);
        let new_kf_vy = vfmaq_f32(vy, k1, innov_y);
        let new_kf_ax = vfmaq_f32(ax, k2, innov_x);
        let new_kf_ay = vfmaq_f32(ay, k2, innov_y);

        // --- Stage 3: Direction-Aware Anti-Overshoot Braking-Vertex Predictor ---
        let v_prev_x = vld1q_f32(soa.pred_v_prev_x.as_ptr().add(chunk));
        let v_prev_y = vld1q_f32(soa.pred_v_prev_y.as_ptr().add(chunk));
        let vraw_prev_x = vld1q_f32(soa.pred_vraw_prev_x.as_ptr().add(chunk));
        let vraw_prev_y = vld1q_f32(soa.pred_vraw_prev_y.as_ptr().add(chunk));

        let dot_kf = vfmaq_f32(vmulq_f32(new_kf_vx, v_prev_x), new_kf_vy, v_prev_y);
        let dot_raw = vfmaq_f32(vmulq_f32(v_raw_x, vraw_prev_x), v_raw_y, vraw_prev_y);
        let a_raw_x = vmulq_f32(vsubq_f32(v_raw_x, vraw_prev_x), v_inv_dt);
        let a_raw_y = vmulq_f32(vsubq_f32(v_raw_y, vraw_prev_y), v_inv_dt);

        let kf_spd_sq = vfmaq_f32(vmulq_f32(new_kf_vx, new_kf_vx), new_kf_vy, new_kf_vy);
        let inv_kf_spd = neon_rsqrt_pos(kf_spd_sq, v_1e_6, v_zero);
        let kf_spd = vmulq_f32(kf_spd_sq, inv_kf_spd);

        let v_prev_spd_sq = vfmaq_f32(vmulq_f32(v_prev_x, v_prev_x), v_prev_y, v_prev_y);
        let v_prev_spd = neon_sqrt_pos(v_prev_spd_sq, v_eps_sq, v_zero);
        let vraw_prev_spd_sq =
            vfmaq_f32(vmulq_f32(vraw_prev_x, vraw_prev_x), vraw_prev_y, vraw_prev_y);
        let vraw_prev_spd = neon_sqrt_pos(vraw_prev_spd_sq, v_eps_sq, v_zero);

        let kf_dir_thresh = vmulq_f32(v_rev_cos, vmulq_f32(kf_spd, v_prev_spd));
        let raw_dir_thresh = vmulq_f32(v_rev_cos, vmulq_f32(speed_raw, vraw_prev_spd));

        let m_kf_dir = vcgtq_f32(dot_kf, kf_dir_thresh);
        let m_raw_dir = vcgtq_f32(dot_raw, raw_dir_thresh);
        let m_spd_raw = vcgtq_f32(speed_raw, v_1e_3);
        let m_spd_kf = vcgtq_f32(kf_spd_sq, v_1e_6);
        let m_allow = vandq_u32(
            vandq_u32(vandq_u32(m_init, m_kf_dir), vandq_u32(m_raw_dir, m_spd_raw)),
            m_spd_kf,
        );

        // Speed smoothstep in `[v_low, v_high]`
        let t_raw = vmulq_f32(vsubq_f32(kf_spd, v_v_low), v_inv_v_span);
        let t = vminq_f32(vmaxq_f32(t_raw, v_zero), v_one);
        let speed_weight = vmulq_f32(vmulq_f32(t, t), vsubq_f32(v_three, vmulq_f32(v_two, t)));

        // Jerk damping: `1 / (1 + ||j|| / j_scale)`
        let j_kf_x = vsubq_f32(new_kf_ax, acc_prev_x);
        let j_kf_y = vsubq_f32(new_kf_ay, acc_prev_y);
        let j_kf_sq = vfmaq_f32(vmulq_f32(j_kf_x, j_kf_x), j_kf_y, j_kf_y);

        let j_on_x = vsubq_f32(a_raw_x, acc_prev_x);
        let j_on_y = vsubq_f32(a_raw_y, acc_prev_y);
        let j_on_sq = vmulq_f32(
            vfmaq_f32(vmulq_f32(j_on_x, j_on_x), j_on_y, j_on_y),
            v_quarter,
        );
        let j_max_sq = vmaxq_f32(j_kf_sq, j_on_sq);
        let m_jerk = vcgtq_f32(j_max_sq, v_1e_4);
        let jerk_mag = vmulq_f32(neon_sqrt_pos(j_max_sq, v_1e_4, v_zero), v_inv_dt);
        let jerk_damp = vbslq_f32(
            m_jerk,
            vdivq_f32(v_one, vfmaq_f32(v_one, jerk_mag, v_inv_j_scale)),
            v_one,
        );

        let dt_raw = vmulq_f32(vmulq_f32(v_dt_max, speed_weight), jerk_damp);

        // Exact stopping-vertex clamp: `dt_eff = min(dt_raw, ||v|| / |a_par|)`
        let u_hat_x = vmulq_f32(new_kf_vx, inv_kf_spd);
        let u_hat_y = vmulq_f32(new_kf_vy, inv_kf_spd);
        let a_par_kf = vfmaq_f32(vmulq_f32(new_kf_ax, u_hat_x), new_kf_ay, u_hat_y);
        let a_par_raw = vfmaq_f32(vmulq_f32(a_raw_x, u_hat_x), a_raw_y, u_hat_y);
        let a_par = vminq_f32(a_par_kf, a_par_raw);

        let m_braking = vcltq_f32(a_par, v_neg_1e_3);
        let dt_vertex = vdivq_f32(kf_spd, vmaxq_f32(vabsq_f32(a_par), v_1e_3));
        let dt_clamped = vbslq_f32(m_braking, vminq_f32(dt_raw, dt_vertex), dt_raw);
        let dt_eff = vbslq_f32(m_allow, dt_clamped, v_zero);

        let delta_a_par = vbslq_f32(m_braking, vsubq_f32(a_par, a_par_kf), v_zero);
        let acc_eff_x = vfmaq_f32(new_kf_ax, delta_a_par, u_hat_x);
        let acc_eff_y = vfmaq_f32(new_kf_ay, delta_a_par, u_hat_y);

        let half_dt2 = vmulq_f32(v_half, vmulq_f32(dt_eff, dt_eff));
        let pred_x = vfmaq_f32(vfmaq_f32(new_kf_px, new_kf_vx, dt_eff), acc_eff_x, half_dt2);
        let pred_y = vfmaq_f32(vfmaq_f32(new_kf_py, new_kf_vy, dt_eff), acc_eff_y, half_dt2);

        // Masked SoA state commit (only STATUS_MOVE lanes update state)
        vst1q_f32(
            soa.raw_prev_x.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, rx, raw_prev_x),
        );
        vst1q_f32(
            soa.raw_prev_y.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, ry, raw_prev_y),
        );
        vst1q_f32(
            soa.oe_pos_x.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_oe_px, oe_pos_x),
        );
        vst1q_f32(
            soa.oe_pos_y.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_oe_py, oe_pos_y),
        );
        vst1q_f32(
            soa.oe_vel_x.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_oe_vx, oe_vel_x),
        );
        vst1q_f32(
            soa.oe_vel_y.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_oe_vy, oe_vel_y),
        );
        vst1q_f32(
            soa.oe_speed_filt.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_oe_spd, oe_speed_filt),
        );

        vst1q_f32(
            soa.kf_pos_x.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_kf_px, kf_pos_x),
        );
        vst1q_f32(
            soa.kf_pos_y.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_kf_py, kf_pos_y),
        );
        vst1q_f32(
            soa.kf_vel_x.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_kf_vx, kf_vel_x),
        );
        vst1q_f32(
            soa.kf_vel_y.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_kf_vy, kf_vel_y),
        );
        vst1q_f32(
            soa.kf_acc_x.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_kf_ax, kf_acc_x),
        );
        vst1q_f32(
            soa.kf_acc_y.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_kf_ay, kf_acc_y),
        );
        vst1q_f32(
            soa.kf_acc_prev_x.as_mut_ptr().add(chunk),
            vbslq_f32(
                m_move,
                acc_prev_x,
                vld1q_f32(soa.kf_acc_prev_x.as_ptr().add(chunk)),
            ),
        );
        vst1q_f32(
            soa.kf_acc_prev_y.as_mut_ptr().add(chunk),
            vbslq_f32(
                m_move,
                acc_prev_y,
                vld1q_f32(soa.kf_acc_prev_y.as_ptr().add(chunk)),
            ),
        );

        vst1q_f32(
            soa.p00.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_p00, p00),
        );
        vst1q_f32(
            soa.p01.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_p01, p01),
        );
        vst1q_f32(
            soa.p02.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_p02, p02),
        );
        vst1q_f32(
            soa.p11.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_p11, p11),
        );
        vst1q_f32(
            soa.p12.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_p12, p12),
        );
        vst1q_f32(
            soa.p22.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_p22, p22),
        );

        vst1q_f32(
            soa.pred_v_prev_x.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_kf_vx, v_prev_x),
        );
        vst1q_f32(
            soa.pred_v_prev_y.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, new_kf_vy, v_prev_y),
        );
        vst1q_f32(
            soa.pred_vraw_prev_x.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, v_raw_x, vraw_prev_x),
        );
        vst1q_f32(
            soa.pred_vraw_prev_y.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, v_raw_y, vraw_prev_y),
        );
        vst1q_f32(
            soa.pred_init.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, v_one, pred_init),
        );

        // 100% raw zero-latency bypass on STATUS_DOWN and STATUS_UP:
        // `vbslq_f32(move_mask, out, raw)`
        vst1q_f32(out_x.as_mut_ptr().add(chunk), vbslq_f32(m_move, pred_x, rx));
        vst1q_f32(out_y.as_mut_ptr().add(chunk), vbslq_f32(m_move, pred_y, ry));

        chunk += 4;
    }
}

/// Bit-equivalent scalar fallback for x86_64 host unit tests and non-aarch64 targets.
#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn step_filter_predict_soa_scalar(
    soa: &mut FilterPredictorSoA,
    raw_x: &[f32; MAX_SLOTS],
    raw_y: &[f32; MAX_SLOTS],
    move_mask: &[u32; MAX_SLOTS],
    sc: &SoaStepScalars,
    profile: &DspProfileParams,
    out_x: &mut [f32; MAX_SLOTS],
    out_y: &mut [f32; MAX_SLOTS],
) {
    #[inline(always)]
    fn scalar_rsqrt_pos(x: f32, eps: f32) -> f32 {
        if x > eps {
            1.0 / sqrt_f32(x)
        } else {
            0.0
        }
    }

    #[inline(always)]
    fn scalar_sqrt_pos(x: f32, eps: f32) -> f32 {
        if x > eps {
            x * (1.0 / sqrt_f32(x))
        } else {
            0.0
        }
    }

    for i in 0..MAX_SLOTS {
        let rx = raw_x[i];
        let ry = raw_y[i];
        if move_mask[i] == 0 {
            // 100% raw zero-latency bypass on STATUS_DOWN and STATUS_UP.
            out_x[i] = rx;
            out_y[i] = ry;
            continue;
        }

        // --- Stage 1: 2D Isotropic Asymmetric 1-Euro Filter ---
        let is_init = soa.pred_init[i] > 0.5;
        let v_raw_x = (rx - soa.raw_prev_x[i]) * sc.inv_dt;
        let v_raw_y = (ry - soa.raw_prev_y[i]) * sc.inv_dt;
        let speed_raw_sq = v_raw_x * v_raw_x + v_raw_y * v_raw_y;
        let speed_raw = scalar_sqrt_pos(speed_raw_sq, 1e-12);

        let alpha_d = if speed_raw < soa.oe_speed_filt[i] {
            sc.alpha_d_dec
        } else {
            sc.alpha_d_acc
        };

        // Seed 1-Euro velocity from v_raw on the first MOVE frame (`pred_init == 0`)
        // to eliminate first-frame velocity cold-start attenuation.
        let new_oe_vx = if is_init {
            soa.oe_vel_x[i] + alpha_d * (v_raw_x - soa.oe_vel_x[i])
        } else {
            v_raw_x
        };
        let new_oe_vy = if is_init {
            soa.oe_vel_y[i] + alpha_d * (v_raw_y - soa.oe_vel_y[i])
        } else {
            v_raw_y
        };
        let oe_spd_sq = new_oe_vx * new_oe_vx + new_oe_vy * new_oe_vy;
        let new_oe_spd = scalar_sqrt_pos(oe_spd_sq, 1e-12);

        let f_c = profile.f_c_min + profile.beta * new_oe_spd;
        let r_p = sc.tau_dt * f_c;
        let alpha_p = r_p / (1.0 + r_p);

        let new_oe_px = soa.oe_pos_x[i] + alpha_p * (rx - soa.oe_pos_x[i]);
        let new_oe_py = soa.oe_pos_y[i] + alpha_p * (ry - soa.oe_pos_y[i]);

        // --- Stage 2: Decoupled 3-State Singer Acceleration KF ---
        let acc_prev_x = soa.kf_acc_x[i];
        let acc_prev_y = soa.kf_acc_y[i];

        let px = soa.kf_pos_x[i] + sc.dt * soa.kf_vel_x[i] + sc.f02 * soa.kf_acc_x[i];
        let vx = soa.kf_vel_x[i] + sc.f12 * soa.kf_acc_x[i];
        let ax = sc.f22 * soa.kf_acc_x[i];

        let py = soa.kf_pos_y[i] + sc.dt * soa.kf_vel_y[i] + sc.f02 * soa.kf_acc_y[i];
        let vy = soa.kf_vel_y[i] + sc.f12 * soa.kf_acc_y[i];
        let ay = sc.f22 * soa.kf_acc_y[i];

        let p00 = soa.p00[i];
        let p01 = soa.p01[i];
        let p02 = soa.p02[i];
        let p11 = soa.p11[i];
        let p12 = soa.p12[i];
        let p22 = soa.p22[i];

        let fp00 = p00 + sc.dt * p01 + sc.f02 * p02;
        let fp01 = p01 + sc.dt * p11 + sc.f02 * p12;
        let fp02 = p02 + sc.dt * p12 + sc.f02 * p22;
        let fp11 = p11 + sc.f12 * p12;
        let fp12 = p12 + sc.f12 * p22;
        let fp22 = sc.f22 * p22;

        let pp00 = fp00 + sc.dt * fp01 + sc.f02 * fp02 + sc.q00;
        let pp01 = fp01 + sc.f12 * fp02 + sc.q01;
        let pp02 = sc.f22 * fp02 + sc.q02;
        let pp11 = fp11 + sc.f12 * fp12 + sc.q11;
        let pp12 = sc.f22 * fp12 + sc.q12;
        let pp22 = sc.f22 * fp22 + sc.q22;

        let s = pp00 + SINGER_MEAS_VAR_R;
        let k0 = pp00 / s;
        let k1 = pp01 / s;
        let k2 = pp02 / s;

        let one_m_k0 = 1.0 - k0;
        let new_p00 = one_m_k0 * pp00;
        let new_p01 = one_m_k0 * pp01;
        let new_p02 = one_m_k0 * pp02;
        let new_p11 = pp11 - k1 * pp01;
        let new_p12 = pp12 - k1 * pp02;
        let new_p22 = pp22 - k2 * pp02;

        let innov_x = new_oe_px - px;
        let innov_y = new_oe_py - py;
        let new_kf_px = px + k0 * innov_x;
        let new_kf_py = py + k0 * innov_y;
        let new_kf_vx = vx + k1 * innov_x;
        let new_kf_vy = vy + k1 * innov_y;
        let new_kf_ax = ax + k2 * innov_x;
        let new_kf_ay = ay + k2 * innov_y;

        // --- Stage 3: Direction-Aware Anti-Overshoot Braking-Vertex Predictor ---
        let v_prev_x = soa.pred_v_prev_x[i];
        let v_prev_y = soa.pred_v_prev_y[i];
        let vraw_prev_x = soa.pred_vraw_prev_x[i];
        let vraw_prev_y = soa.pred_vraw_prev_y[i];

        let dot_kf = new_kf_vx * v_prev_x + new_kf_vy * v_prev_y;
        let dot_raw = v_raw_x * vraw_prev_x + v_raw_y * vraw_prev_y;
        let a_raw_x = (v_raw_x - vraw_prev_x) * sc.inv_dt;
        let a_raw_y = (v_raw_y - vraw_prev_y) * sc.inv_dt;

        let kf_spd_sq = new_kf_vx * new_kf_vx + new_kf_vy * new_kf_vy;
        let inv_kf_spd = scalar_rsqrt_pos(kf_spd_sq, 1e-6);
        let kf_spd = kf_spd_sq * inv_kf_spd;

        let v_prev_spd = scalar_sqrt_pos(v_prev_x * v_prev_x + v_prev_y * v_prev_y, 1e-12);
        let vraw_prev_spd =
            scalar_sqrt_pos(vraw_prev_x * vraw_prev_x + vraw_prev_y * vraw_prev_y, 1e-12);

        let kf_dir_thresh = profile.rev_cos * (kf_spd * v_prev_spd);
        let raw_dir_thresh = profile.rev_cos * (speed_raw * vraw_prev_spd);

        let allow = soa.pred_init[i] > 0.5
            && dot_kf > kf_dir_thresh
            && dot_raw > raw_dir_thresh
            && speed_raw > 1e-3
            && kf_spd_sq > 1e-6;

        let t = clamp_f32((kf_spd - profile.v_low) * profile.inv_v_span, 0.0, 1.0);
        let speed_weight = t * t * (3.0 - 2.0 * t);

        let j_kf_x = new_kf_ax - acc_prev_x;
        let j_kf_y = new_kf_ay - acc_prev_y;
        let j_kf_sq = j_kf_x * j_kf_x + j_kf_y * j_kf_y;

        let j_on_x = a_raw_x - acc_prev_x;
        let j_on_y = a_raw_y - acc_prev_y;
        let j_on_sq = (j_on_x * j_on_x + j_on_y * j_on_y) * 0.25;

        let j_max_sq = if j_kf_sq > j_on_sq { j_kf_sq } else { j_on_sq };
        let jerk_damp = if j_max_sq > 1e-4 {
            let jerk_mag = scalar_sqrt_pos(j_max_sq, 1e-4) * sc.inv_dt;
            1.0 / (1.0 + jerk_mag * profile.inv_j_scale)
        } else {
            1.0
        };

        let dt_raw = profile.dt_max * speed_weight * jerk_damp;

        let u_hat_x = new_kf_vx * inv_kf_spd;
        let u_hat_y = new_kf_vy * inv_kf_spd;
        let a_par_kf = new_kf_ax * u_hat_x + new_kf_ay * u_hat_y;
        let a_par_raw = a_raw_x * u_hat_x + a_raw_y * u_hat_y;
        let a_par = if a_par_kf < a_par_raw {
            a_par_kf
        } else {
            a_par_raw
        };

        let is_braking = a_par < -1e-3;
        let dt_clamped = if is_braking {
            let abs_a = abs_f32(a_par);
            let dt_vertex = kf_spd / if abs_a > 1e-3 { abs_a } else { 1e-3 };
            if dt_vertex < dt_raw {
                dt_vertex
            } else {
                dt_raw
            }
        } else {
            dt_raw
        };
        let dt_eff = if allow { dt_clamped } else { 0.0 };

        let delta_a_par = if is_braking { a_par - a_par_kf } else { 0.0 };
        let acc_eff_x = new_kf_ax + delta_a_par * u_hat_x;
        let acc_eff_y = new_kf_ay + delta_a_par * u_hat_y;

        let half_dt2 = 0.5 * dt_eff * dt_eff;
        let pred_x = new_kf_px + new_kf_vx * dt_eff + acc_eff_x * half_dt2;
        let pred_y = new_kf_py + new_kf_vy * dt_eff + acc_eff_y * half_dt2;

        // Commit updated SoA state
        soa.raw_prev_x[i] = rx;
        soa.raw_prev_y[i] = ry;
        soa.oe_pos_x[i] = new_oe_px;
        soa.oe_pos_y[i] = new_oe_py;
        soa.oe_vel_x[i] = new_oe_vx;
        soa.oe_vel_y[i] = new_oe_vy;
        soa.oe_speed_filt[i] = new_oe_spd;

        soa.kf_pos_x[i] = new_kf_px;
        soa.kf_pos_y[i] = new_kf_py;
        soa.kf_vel_x[i] = new_kf_vx;
        soa.kf_vel_y[i] = new_kf_vy;
        soa.kf_acc_x[i] = new_kf_ax;
        soa.kf_acc_y[i] = new_kf_ay;
        soa.kf_acc_prev_x[i] = acc_prev_x;
        soa.kf_acc_prev_y[i] = acc_prev_y;

        soa.p00[i] = new_p00;
        soa.p01[i] = new_p01;
        soa.p02[i] = new_p02;
        soa.p11[i] = new_p11;
        soa.p12[i] = new_p12;
        soa.p22[i] = new_p22;

        soa.pred_v_prev_x[i] = new_kf_vx;
        soa.pred_v_prev_y[i] = new_kf_vy;
        soa.pred_vraw_prev_x[i] = v_raw_x;
        soa.pred_vraw_prev_y[i] = v_raw_y;
        soa.pred_init[i] = 1.0;

        out_x[i] = pred_x;
        out_y[i] = pred_y;
    }
}

/// Vectorized 12-lane (`3 × float32x4_t`) 1-Euro + Singer KF + Direction-Aware
/// Anti-Overshoot Predictor step.
///
/// - Lanes with `move_mask[i] == u32::MAX` (`STATUS_MOVE`) run the full 3-stage DSP pipeline.
/// - Lanes with `move_mask[i] == 0` (`STATUS_DOWN`, `STATUS_UP`, `STATUS_NONE`) are 100%
///   raw zero-latency bypassed (`out = raw`) without mutating SoA state.
#[inline]
pub fn step_filter_predict_soa(
    soa: &mut FilterPredictorSoA,
    raw_x: &[f32; MAX_SLOTS],
    raw_y: &[f32; MAX_SLOTS],
    move_mask: &[u32; MAX_SLOTS],
    dt_s: f32,
    profile: &DspProfileParams,
    out_x: &mut [f32; MAX_SLOTS],
    out_y: &mut [f32; MAX_SLOTS],
) {
    let sc = prepare_soa_scalars(dt_s, profile);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        step_filter_predict_soa_neon(soa, raw_x, raw_y, move_mask, &sc, profile, out_x, out_y);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        step_filter_predict_soa_scalar(soa, raw_x, raw_y, move_mask, &sc, profile, out_x, out_y);
    }
}

/// Multi-state circular deadzone jitter filter (`jitter_filter`, `get_lock_dis`, `jitter_filter_move`).
#[derive(Clone, Copy, Debug, Default)]
pub struct JitterState {
    pub is_first_locked: bool,
    pub last_x: i32,
    pub last_y: i32,
    pub offset_x: i32,
    pub offset_y: i32,
    pub initialized: bool,
}

impl JitterState {
    #[inline]
    pub fn reset(&mut self, x: i32, y: i32) {
        self.is_first_locked = true;
        self.last_x = x;
        self.last_y = y;
        self.offset_x = 0;
        self.offset_y = 0;
        self.initialized = true;
    }

    /// Compute dynamic circular deadzone radius `lock_dis` (in super-res units).
    #[inline]
    pub fn get_lock_dis(&self, area: i32, hold_frames: u32, slow_up: bool, cfg: &AlgConfig) -> i32 {
        let s = cfg.super_res.max(1);
        if slow_up {
            return cfg.up_jitter_lock_dis * s;
        }
        if area >= BIG_THUMB_AREA_THD && self.is_first_locked {
            let big = cfg.big_thumb_lock_dis * s;
            return if hold_frames >= JITTER_STABLE_FRAMES {
                big / 2
            } else {
                big
            };
        }

        if self.is_first_locked {
            if hold_frames < JITTER_STABLE_FRAMES {
                if cfg.game_mode {
                    // CSOT game default 15 px (capped by cfg.first_jitter_lock_dis_game)
                    cfg.first_jitter_lock_dis_game.min(15) * s
                } else {
                    cfg.first_jitter_lock_dis * s
                }
            } else if cfg.game_mode {
                cfg.stable_jitter_lock_dis_game.min(5) * s
            } else {
                cfg.stable_jitter_lock_dis * s
            }
        } else if cfg.game_mode {
            cfg.move_jitter_min * s
        } else {
            cfg.move_jitter_lock_dis.min(3) * s
        }
    }

    /// Apply circular deadzone with continuous pull-out and breakout offset compensation.
    pub fn filter(
        &mut self,
        in_x: i32,
        in_y: i32,
        area: i32,
        hold_frames: u32,
        slow_up: bool,
        cfg: &AlgConfig,
    ) -> (i32, i32) {
        if !self.initialized {
            self.reset(in_x, in_y);
            return (in_x, in_y);
        }

        let lock_dis = self.get_lock_dis(area, hold_frames, slow_up, cfg);
        let adj_x = in_x - self.offset_x;
        let adj_y = in_y - self.offset_y;
        let dx = adj_x - self.last_x;
        let dy = adj_y - self.last_y;
        let dist = sqrt_f32((dx as f32) * (dx as f32) + (dy as f32) * (dy as f32));

        if dist <= lock_dis as f32 {
            return (self.last_x, self.last_y);
        }

        let r = ((100.0 * lock_dis as f32) / dist) as i32;
        let out_x = adj_x - (r * dx) / 100;
        let out_y = adj_y - (r * dy) / 100;

        if self.is_first_locked {
            self.is_first_locked = false;
            self.offset_x = in_x - out_x;
            self.offset_y = in_y - out_y;
        } else {
            self.offset_x = (self.offset_x * 7) / 8;
            self.offset_y = (self.offset_y * 7) / 8;
        }

        self.last_x = out_x.clamp(0, MAX_X);
        self.last_y = out_y.clamp(0, MAX_Y);
        (self.last_x, self.last_y)
    }
}

/// Internal per-slot tracking state (12 slots: `0..MAX_SLOTS`).
/// Filter & prediction state lives in `TrackerState::filter_soa` (`FilterPredictorSoA`).
#[derive(Clone, Copy, Debug)]
pub struct TrackSlot {
    pub active: bool,
    pub reported_down: bool,
    pub down_frames: u8,
    pub up_pending_frames: u8,
    pub raw_x: i32,
    pub raw_y: i32,
    pub prev_x: i32,
    pub prev_y: i32,
    pub prev2_x: i32,
    pub prev2_y: i32,
    pub filt_x: i32,
    pub filt_y: i32,
    pub vx: f32,
    pub vy: f32,
    pub min_rx: u8,
    pub max_rx: u8,
    pub min_tx: u8,
    pub max_tx: u8,
    pub peak_val: i32,
    pub prev_peak_val: i32,
    pub area: i32,
    pub prev_area: i32,
    pub border_node_count: u16,
    pub major: i32,
    pub minor: i32,
    pub orientation: i32,
    pub cov_kappa_milli: u16,
    pub cov_cos2_phi_milli: u16,
    pub is_edge: bool,
    pub is_palm: bool,
    pub hold_frames: u32,
    pub still_frames: u16,
    pub down_ts_us: u64,
    pub jitter: JitterState,
}

impl Default for TrackSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl TrackSlot {
    pub const fn new() -> Self {
        Self {
            active: false,
            reported_down: false,
            down_frames: 0,
            up_pending_frames: 0,
            raw_x: 0,
            raw_y: 0,
            prev_x: 0,
            prev_y: 0,
            prev2_x: 0,
            prev2_y: 0,
            filt_x: 0,
            filt_y: 0,
            vx: 0.0,
            vy: 0.0,
            min_rx: 0,
            max_rx: 0,
            min_tx: 0,
            max_tx: 0,
            peak_val: 0,
            prev_peak_val: 0,
            area: 0,
            prev_area: 0,
            border_node_count: 0,
            major: 0,
            minor: 0,
            orientation: 0,
            cov_kappa_milli: 0,
            cov_cos2_phi_milli: 0,
            is_edge: false,
            is_palm: false,
            hold_frames: 0,
            still_frames: 0,
            down_ts_us: 0,
            jitter: JitterState {
                is_first_locked: true,
                last_x: 0,
                last_y: 0,
                offset_x: 0,
                offset_y: 0,
                initialized: false,
            },
        }
    }

    /// Initialize a slot for a newly landed touch candidate.
    #[inline]
    pub fn start_touch(&mut self, cand: &TouchCandidate, now_us: u64) {
        self.active = true;
        self.reported_down = false;
        self.down_frames = 1;
        self.up_pending_frames = 0;
        self.raw_x = cand.x;
        self.raw_y = cand.y;
        self.prev_x = cand.x;
        self.prev_y = cand.y;
        self.prev2_x = cand.x;
        self.prev2_y = cand.y;
        self.filt_x = cand.x;
        self.filt_y = cand.y;
        self.vx = 0.0;
        self.vy = 0.0;
        self.min_rx = cand.min_rx;
        self.max_rx = cand.max_rx;
        self.min_tx = cand.min_tx;
        self.max_tx = cand.max_tx;
        self.peak_val = cand.peak_val;
        self.prev_peak_val = cand.peak_val;
        self.area = cand.area;
        self.prev_area = cand.area;
        self.border_node_count = cand.border_node_count;
        self.major = cand.major;
        self.minor = cand.minor;
        self.orientation = cand.orientation;
        self.cov_kappa_milli = cand.cov_kappa_milli;
        self.cov_cos2_phi_milli = cand.cov_cos2_phi_milli;
        self.is_edge = cand.is_edge;
        self.is_palm = cand.is_palm;
        self.hold_frames = 1;
        self.still_frames = 0;
        self.down_ts_us = now_us;
        self.jitter.reset(cand.x, cand.y);
    }

    #[inline]
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

/// Exact $O(N^3)$ Kuhn-Munkres (Hungarian) maximum-weight bipartite matching solver
/// for $N \le \text{MAX\_SLOTS} (12)$, zero heap allocation.
///
/// Writes the matched column index (`0..n`) for each row `i` into `match_row[i]`
/// (or `-1` if unassigned).
pub fn hungarian_match(
    weight: &[[i64; MAX_SLOTS]; MAX_SLOTS],
    n: usize,
    match_row: &mut [i8; MAX_SLOTS],
) {
    for m in match_row.iter_mut() {
        *m = -1;
    }
    if n == 0 {
        return;
    }
    let n = n.min(MAX_SLOTS);

    let mut u = [0i64; MAX_SLOTS + 1];
    let mut v = [0i64; MAX_SLOTS + 1];
    let mut p = [0usize; MAX_SLOTS + 1];
    let mut way = [0usize; MAX_SLOTS + 1];

    for i in 1..=n {
        p[0] = i;
        let mut j0 = 0usize;
        let mut minv = [i64::MAX / 4; MAX_SLOTS + 1];
        let mut used = [false; MAX_SLOTS + 1];

        loop {
            used[j0] = true;
            let i0 = p[j0];
            let mut delta = i64::MAX / 4;
            let mut j1 = 0usize;

            for j in 1..=n {
                if !used[j] {
                    let cur = -weight[i0 - 1][j - 1] - u[i0] - v[j];
                    if cur < minv[j] {
                        minv[j] = cur;
                        way[j] = j0;
                    }
                    if minv[j] < delta {
                        delta = minv[j];
                        j1 = j;
                    }
                }
            }

            for j in 0..=n {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }

            j0 = j1;
            if p[j0] == 0 {
                break;
            }
        }

        loop {
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
            if j0 == 0 {
                break;
            }
        }
    }

    for j in 1..=n {
        if p[j] >= 1 && p[j] <= n {
            match_row[p[j] - 1] = (j - 1) as i8;
        }
    }
}

/// Touch-down debounce filter (`get_down_confirm_count` + `down_delay_filter_process`).
///
/// Base delay is `cfg.skip_first_frame_num` frames (`1` by default), bypassed to `0` frames
/// on strong interior touches (`peak_val > 400 && area > 7 && Δtx < 10`) or single-finger
/// edge gestures (`is_edge && peak_val >= 360`).
#[inline]
pub fn down_delay_filter_process(
    slot: &mut TrackSlot,
    cand: &TouchCandidate,
    cfg: &AlgConfig,
    single_finger: bool,
) -> bool {
    if slot.reported_down {
        return true;
    }

    let dr = cand.max_rx.saturating_sub(cand.min_rx) + 1;
    let dc = cand.max_tx.saturating_sub(cand.min_tx) + 1;

    let strong_interior = cand.peak_val > CENTER_FAST_PEAK
        && cand.area > CENTER_FAST_AREA
        && dc < CENTER_FAST_CHANNEL
        && ((dr >= 3 && dc >= 2) || (dr >= 2 && dc >= 3));
    let edge_gesture = single_finger && cand.is_edge && cand.peak_val >= EDGE_FAST_PEAK;
    // Require `cand.area >= 4` so a 1-2 node grazing rim waits 1 frame for the finger core
    // to land before anchoring ACTION_DOWN (prevents 5-18 px initial landing drift).
    let approaching = single_finger
        && cand.area >= 4
        && cand.peak_val > cfg.touch_down_threshold
        && cand.prev_peak_diff > cand.peak_val / 3;

    let confirm_needed: u8 = if approaching {
        0
    } else if strong_interior || edge_gesture {
        1
    } else {
        cfg.skip_first_frame_num.saturating_add(1)
    };

    slot.down_frames >= confirm_needed
}

/// Touch-up debounce filter (`up_filter_process`).
///
/// Holds last reported coordinates as MOVE for `up_confirm_count` frames before emitting UP.
#[inline]
pub fn up_filter_process(slot: &mut TrackSlot, up_confirm_count: u8) -> bool {
    if up_confirm_count == 0 {
        return true;
    }
    slot.up_pending_frames = slot.up_pending_frames.saturating_add(1);
    slot.up_pending_frames > up_confirm_count
}

#[inline]
fn bbox_overlaps(slot: &TrackSlot, cand: &TouchCandidate, margin: u8) -> bool {
    let sr0 = slot.min_rx.saturating_sub(margin);
    let sr1 = slot.max_rx.saturating_add(margin);
    let sc0 = slot.min_tx.saturating_sub(margin);
    let sc1 = slot.max_tx.saturating_add(margin);
    cand.min_rx <= sr1 && cand.max_rx >= sr0 && cand.min_tx <= sc1 && cand.max_tx >= sc0
}

/// Top-level 12-slot multi-touch tracker, debounce controller, and SoA NEON smoother.
pub struct TrackerState {
    pub slots: [TrackSlot; MAX_SLOTS],
    pub filter_soa: FilterPredictorSoA,
    pub profile: TouchProfile,
    pub active_mask: u16,
    pub last_finger_cnt: usize,
    pub has_pending_delay_finger: bool,
    pub hold_hysteresis: HoldHysteresisState,
    pub up_confirm_count: u8,
}

impl Default for TrackerState {
    fn default() -> Self {
        Self::new()
    }
}

impl TrackerState {
    pub const fn new() -> Self {
        Self {
            slots: [TrackSlot::new(); MAX_SLOTS],
            filter_soa: FilterPredictorSoA::new(),
            profile: TouchProfile::Balanced,
            active_mask: 0,
            last_finger_cnt: 0,
            has_pending_delay_finger: false,
            hold_hysteresis: HoldHysteresisState::new(),
            up_confirm_count: 0,
        }
    }

    pub fn reset(&mut self) {
        for s in self.slots.iter_mut() {
            s.clear();
        }
        self.filter_soa.reset_all();
        self.active_mask = 0;
        self.last_finger_cnt = 0;
        self.has_pending_delay_finger = false;
        self.hold_hysteresis = HoldHysteresisState::new();
    }

    /// Sets the active touch DSP profile (`0 = Balanced`, `1 = FPS`, `2 = MOBA`).
    #[inline]
    pub fn set_profile(&mut self, profile: u8) {
        self.profile = TouchProfile::from_u8(profile);
    }

    /// Returns the active touch DSP profile.
    #[inline]
    pub const fn profile(&self) -> TouchProfile {
        self.profile
    }

    #[inline]
    fn alloc_free_slot(&self) -> Option<usize> {
        for i in 0..MAX_SLOTS {
            if (self.active_mask & (1u16 << i)) == 0 {
                return Some(i);
            }
        }
        None
    }

    /// Process one frame of `TouchCandidate` detections through Hungarian matching,
    /// down/up debounce, and 12-lane SoA NEON filter/prediction, emitting up to
    /// `MAX_FINGERS` (`10`) `TrackedFinger` records. Returns the number of populated
    /// output records.
    pub fn process_frame(
        &mut self,
        candidates: &[TouchCandidate],
        cand_cnt: usize,
        cfg: &AlgConfig,
        dt_ms: f32,
        now_us: u64,
        out_fingers: &mut [TrackedFinger; MAX_FINGERS],
    ) -> usize {
        let dt = dt_ms.max(1.0);
        let dt_scale = (dt / 4.167).clamp(0.5, 4.0);

        let mut valid_cands = [TouchCandidate::default(); MAX_SLOTS];
        let mut vc_cnt = 0usize;
        let mut frame_max_diff = 0i16;
        for c in candidates.iter().take(cand_cnt) {
            if c.valid && vc_cnt < MAX_SLOTS {
                valid_cands[vc_cnt] = *c;
                let pv = c.peak_val.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                if pv > frame_max_diff {
                    frame_max_diff = pv;
                }
                vc_cnt += 1;
            }
        }

        let mut active_slots = [0usize; MAX_SLOTS];
        let mut act_cnt = 0usize;
        for i in 0..MAX_SLOTS {
            if (self.active_mask & (1u16 << i)) != 0 {
                active_slots[act_cnt] = i;
                act_cnt += 1;
            }
        }

        let mut matched_cand = [-1i8; MAX_SLOTS];
        let mut cand_used = [false; MAX_SLOTS];

        if act_cnt > 0 && vc_cnt > 0 {
            let n = act_cnt.max(vc_cnt);
            let mut weights = [[SENTINEL_WEIGHT; MAX_SLOTS]; MAX_SLOTS];

            for r_idx in 0..act_cnt {
                let si = active_slots[r_idx];
                let slot = &self.slots[si];

                let prev_dx = (slot.prev_x - slot.prev2_x) as f32;
                let prev_dy = (slot.prev_y - slot.prev2_y) as f32;
                let prev_disp = sqrt_f32(prev_dx * prev_dx + prev_dy * prev_dy);

                let (pred_x, pred_y) = if slot.hold_frames >= 4
                    && prev_disp >= EXTRAP_DISP_TH
                    && self.last_finger_cnt <= 3
                {
                    (
                        slot.prev_x as f32 + (2.0 / 3.0) * prev_dx,
                        slot.prev_y as f32 + (2.0 / 3.0) * prev_dy,
                    )
                } else {
                    (slot.prev_x as f32, slot.prev_y as f32)
                };

                let max_dis = if prev_disp >= FLYING_LINE_TH {
                    (12.0 * prev_disp).min(MAX_FLY_MAX * dt_scale)
                } else {
                    ((MAX_FLY_MIN + MAX_FLY_MAX) * 0.5).min(MAX_FLY_MIN * dt_scale)
                };
                let margin: u8 = if prev_disp > 8_000.0 {
                    3
                } else if prev_disp > 3_000.0 {
                    2
                } else {
                    1
                };

                for c_idx in 0..vc_cnt {
                    let cand = &valid_cands[c_idx];
                    let dx = cand.x as f32 - pred_x;
                    let dy = cand.y as f32 - pred_y;
                    let dist = sqrt_f32(dx * dx + dy * dy);
                    let dir_pen = if prev_disp > 100.0 {
                        sqrt_f32(abs_f32(
                            (pred_x - cand.x as f32) * prev_dy
                                + (cand.y as f32 - pred_y) * prev_dx,
                        ))
                    } else {
                        0.0
                    };
                    let total_cost = dist + dir_pen;
                    let overlap = bbox_overlaps(slot, cand, margin);

                    if total_cost <= max_dis || overlap {
                        weights[r_idx][c_idx] = -(round_i32(total_cost) as i64);
                    }
                }
            }

            let mut assignment = [-1i8; MAX_SLOTS];
            hungarian_match(&weights, n, &mut assignment);

            for r_idx in 0..act_cnt {
                let c_idx = assignment[r_idx];
                if c_idx >= 0 && (c_idx as usize) < vc_cnt {
                    let ci = c_idx as usize;
                    if weights[r_idx][ci] > SENTINEL_WEIGHT {
                        matched_cand[active_slots[r_idx]] = ci as i8;
                        cand_used[ci] = true;
                    }
                }
            }
        }

        let mut slot_status = [STATUS_NONE; MAX_SLOTS];
        let single_finger = act_cnt <= 1 && vc_cnt <= 1;

        for r_idx in 0..act_cnt {
            let si = active_slots[r_idx];
            let mc = matched_cand[si];
            if mc >= 0 {
                let cand = &valid_cands[mc as usize];
                let mut up_thd = self
                    .hold_hysteresis
                    .effective_up_threshold(cfg, cand.is_edge);
                if cand.area >= 6 && cand.diff_sum >= 1_000 {
                    // Wide flat finger/thumb spreads capacitance across many nodes; prevent
                    // mid-hold lift-off stalls when per-node peak dips into 150..220.
                    up_thd = up_thd.min(cfg.touch_up_threshold_min.max(150));
                }
                if cand.peak_val > up_thd {
                    let slot = &mut self.slots[si];
                    slot.prev2_x = slot.prev_x;
                    slot.prev2_y = slot.prev_y;
                    slot.prev_x = slot.raw_x;
                    slot.prev_y = slot.raw_y;
                    slot.raw_x = cand.x;
                    slot.raw_y = cand.y;
                    slot.vx = (cand.x - slot.prev_x) as f32 / dt;
                    slot.vy = (cand.y - slot.prev_y) as f32 / dt;
                    slot.min_rx = cand.min_rx;
                    slot.max_rx = cand.max_rx;
                    slot.min_tx = cand.min_tx;
                    slot.max_tx = cand.max_tx;
                    slot.prev_peak_val = slot.peak_val;
                    slot.peak_val = cand.peak_val;
                    slot.prev_area = slot.area;
                    slot.area = cand.area;
                    slot.border_node_count = cand.border_node_count;
                    slot.major = cand.major;
                    slot.minor = cand.minor;
                    slot.orientation = cand.orientation;
                    slot.cov_kappa_milli = cand.cov_kappa_milli;
                    slot.cov_cos2_phi_milli = cand.cov_cos2_phi_milli;
                    slot.is_edge = cand.is_edge;
                    slot.is_palm = cand.is_palm;
                    slot.hold_frames = slot.hold_frames.saturating_add(1);
                    slot.down_frames = slot.down_frames.saturating_add(1);
                    slot.up_pending_frames = 0;

                    if !slot.reported_down {
                        if down_delay_filter_process(slot, cand, cfg, single_finger) {
                            slot.reported_down = true;
                            slot_status[si] = STATUS_DOWN;
                        }
                    } else {
                        slot_status[si] = STATUS_MOVE;
                    }
                } else {
                    let slot = &mut self.slots[si];
                    if !slot.reported_down {
                        slot.clear();
                        self.active_mask &= !(1u16 << si);
                    } else if up_filter_process(slot, self.up_confirm_count) {
                        slot_status[si] = STATUS_UP;
                    } else {
                        slot_status[si] = STATUS_MOVE;
                    }
                }
            } else {
                let slot = &mut self.slots[si];
                if !slot.reported_down {
                    slot.clear();
                    self.active_mask &= !(1u16 << si);
                } else if up_filter_process(slot, self.up_confirm_count) {
                    slot_status[si] = STATUS_UP;
                } else {
                    slot_status[si] = STATUS_MOVE;
                }
            }
        }

        for ci in 0..vc_cnt {
            if cand_used[ci] {
                continue;
            }
            let cand = &valid_cands[ci];
            let down_thd = if cand.is_edge {
                (cfg.touch_down_threshold * 4 / 5).max(220)
            } else if cand.area >= 8 && cand.diff_sum >= 1_400 {
                // Wide flat finger/thumb distributes capacitance over >= 8 nodes with lower
                // per-node peak; allow reliable ACTION_DOWN without relaxing noise immunity.
                (cfg.touch_down_threshold * 2 / 3).min(200)
            } else if cand.area >= 6 && cand.diff_sum >= 1_100 {
                (cfg.touch_down_threshold * 5 / 6).min(250)
            } else {
                cfg.touch_down_threshold
            };
            if cand.peak_val > down_thd {
                if let Some(si) = self.alloc_free_slot() {
                    self.active_mask |= 1u16 << si;
                    let slot = &mut self.slots[si];
                    slot.start_touch(cand, now_us);
                    if down_delay_filter_process(slot, cand, cfg, single_finger) {
                        slot.reported_down = true;
                        slot_status[si] = STATUS_DOWN;
                    }
                }
            }
        }

        // Pack active slots into 16-byte aligned 12-lane SoA inputs and run one
        // vectorized 3×float32x4_t pass over all slots.
        let mut raw_x_px = [0.0f32; MAX_SLOTS];
        let mut raw_y_px = [0.0f32; MAX_SLOTS];
        let mut move_mask = [0u32; MAX_SLOTS];
        let mut any_move = false;

        for si in 0..MAX_SLOTS {
            if (self.active_mask & (1u16 << si)) == 0 || !self.slots[si].reported_down {
                continue;
            }
            let st = slot_status[si];
            let rx_px = self.slots[si].raw_x as f32 * 0.01;
            let ry_px = self.slots[si].raw_y as f32 * 0.01;
            raw_x_px[si] = rx_px;
            raw_y_px[si] = ry_px;

            if st == STATUS_DOWN {
                self.filter_soa.reset_slot(si, rx_px, ry_px);
                self.slots[si]
                    .jitter
                    .reset(self.slots[si].raw_x, self.slots[si].raw_y);
            } else if st == STATUS_MOVE {
                move_mask[si] = u32::MAX;
                any_move = true;
            }
        }

        let mut pred_x_px = raw_x_px;
        let mut pred_y_px = raw_y_px;
        if any_move {
            let active_profile = if cfg.game_mode {
                self.profile.params()
            } else {
                &UI_DAILY_PROFILE
            };
            step_filter_predict_soa(
                &mut self.filter_soa,
                &raw_x_px,
                &raw_y_px,
                &move_mask,
                dt * 0.001,
                active_profile,
                &mut pred_x_px,
                &mut pred_y_px,
            );
        }

        let mut out_cnt = 0usize;
        let mut active_reported = 0usize;
        let mut pending_delay = false;
        let mut min_active_peak = i32::MAX;
        let mut any_long_hold_in_band = false;
        let mut any_edge_in_band = false;

        for si in 0..MAX_SLOTS {
            if (self.active_mask & (1u16 << si)) == 0 {
                continue;
            }
            let st = slot_status[si];
            if !self.slots[si].reported_down {
                pending_delay = true;
                continue;
            }

            let (fx, fy) = if st == STATUS_DOWN {
                // 100% raw zero-latency bypass on ACTION_DOWN.
                let rx = self.slots[si].raw_x;
                let ry = self.slots[si].raw_y;
                self.slots[si].filt_x = rx;
                self.slots[si].filt_y = ry;
                (rx, ry)
            } else if st == STATUS_UP {
                // Freeze ACTION_UP at the last filtered position when still tap-locked or
                // within `up_jitter_lock_dis` (30 px) so finger peel-off never teleports
                // ACTION_UP across touchSlop or injects phantom fling velocity.
                let rx = self.slots[si].raw_x;
                let ry = self.slots[si].raw_y;
                let lx = self.slots[si].filt_x;
                let ly = self.slots[si].filt_y;
                let udx = (rx - lx) as i64;
                let udy = (ry - ly) as i64;
                let up_lock = (cfg.up_jitter_lock_dis.max(30) as i64) * 100;
                if self.slots[si].jitter.is_first_locked || (udx * udx + udy * udy) <= up_lock * up_lock {
                    (lx, ly)
                } else {
                    self.slots[si].filt_x = rx;
                    self.slots[si].filt_y = ry;
                    (rx, ry)
                }
            } else if st == STATUS_MOVE {
                let px = round_i32(pred_x_px[si] * 100.0).clamp(0, MAX_X);
                let py = round_i32(pred_y_px[si] * 100.0).clamp(0, MAX_Y);
                let peeling_up = self.slots[si].hold_frames >= 2
                    && self.slots[si].prev_peak_val > 0
                    && self.slots[si].peak_val * 4 < self.slots[si].prev_peak_val * 3
                    && self.slots[si].area < self.slots[si].prev_area;
                let slow_up = self.slots[si].up_pending_frames > 0 || peeling_up;
                let area = self.slots[si].area;
                let hold_frames = self.slots[si].hold_frames;
                // In daily non-game UI mode, apply a stationary deadband lock for ALL finger
                // sizes (14 px normal / 18 px medium / full big-thumb lock) so holding or
                // tapping never leaks as a drag, while intentional multi-frame directional
                // movement unlocks smoothly well below Android touchSlop (~22-28 px).
                let (jx, jy) = if !cfg.game_mode && !slow_up {
                    let s = &self.slots[si];
                    let d1x = s.prev_x - s.prev2_x;
                    let d1y = s.prev_y - s.prev2_y;
                    let d2x = s.raw_x - s.prev_x;
                    let d2y = s.raw_y - s.prev_y;
                    let ax = s.raw_x - s.jitter.last_x;
                    let ay = s.raw_y - s.jitter.last_y;
                    let away_from_anchor = (ax as i64 * d2x as i64 + ay as i64 * d2y as i64) > 0;
                    let d2_sq = d2x as i64 * d2x as i64 + d2y as i64 * d2y as i64;
                    let a_sq = ax as i64 * ax as i64 + ay as i64 * ay as i64;
                    let d1_sq = d1x as i64 * d1x as i64 + d1y as i64 * d1y as i64;
                    let dot12 = d1x as i64 * d2x as i64 + d1y as i64 * d2y as i64;
                    let is_big = area >= 16;
                    // Require `hold_frames >= 3` and non-zero `d1_sq` so `dot12 > 0` proves
                    // real 2-frame directional intent (prevents frame-2 tap landing unlock).
                    let fast_swipe = away_from_anchor
                        && (d1_sq == 0 || dot12 > 0)
                        && if is_big {
                            (160_000..=2_250_000).contains(&d2_sq) && a_sq >= 160_000
                        } else {
                            (90_000..=2_250_000).contains(&d2_sq) && a_sq >= 90_000
                        };
                    let aligned_drag = fast_swipe
                        || (hold_frames >= 2
                            && away_from_anchor
                            && dot12 > 0
                            && if is_big {
                                d1_sq >= 40_000
                                    && d2_sq >= 40_000
                                    && a_sq >= 200_000
                                    && self.filter_soa.oe_speed_filt[si] >= 80.0
                            } else {
                                d1_sq >= 22_500
                                    && d2_sq >= 22_500
                                    && a_sq >= 160_000
                                    && self.filter_soa.oe_speed_filt[si] >= 80.0
                            });

                    let apply_daily_lock = |jitter: &mut JitterState, px: i32, py: i32| -> (i32, i32) {
                        if is_big {
                            jitter.filter(
                                px,
                                py,
                                area.max(BIG_THUMB_AREA_THD),
                                hold_frames,
                                slow_up,
                                cfg,
                            )
                        } else {
                            // Responsive stationary deadband for normal/medium fingers:
                            // 5.0 px for small fingertips (`area < 12`), 10.0 px for medium (`12..16`).
                            let lock_px = if area >= 12 { 1_000 } else { 500 };
                            let adj_x = px - jitter.offset_x;
                            let adj_y = py - jitter.offset_y;
                            let dx = adj_x - jitter.last_x;
                            let dy = adj_y - jitter.last_y;
                            let dist = sqrt_f32((dx as f32) * (dx as f32) + (dy as f32) * (dy as f32));
                            if dist <= lock_px as f32 {
                                (jitter.last_x, jitter.last_y)
                            } else {
                                let r = ((100.0 * lock_px as f32) / dist) as i32;
                                let out_x = (adj_x - (r * dx) / 100).clamp(0, MAX_X);
                                let out_y = (adj_y - (r * dy) / 100).clamp(0, MAX_Y);
                                if jitter.is_first_locked {
                                    jitter.is_first_locked = false;
                                    jitter.offset_x = px - out_x;
                                    jitter.offset_y = py - out_y;
                                } else {
                                    jitter.offset_x = (jitter.offset_x * 7) / 8;
                                    jitter.offset_y = (jitter.offset_y * 7) / 8;
                                }
                                jitter.last_x = out_x;
                                jitter.last_y = out_y;
                                (out_x, out_y)
                            }
                        }
                    };

                    let pdx = (px - self.slots[si].jitter.last_x) as i64;
                    let pdy = (py - self.slots[si].jitter.last_y) as i64;
                    let oscillating_still = dot12 <= 0 && (pdx * pdx + pdy * pdy) <= 90_000;
                    if self.filter_soa.oe_speed_filt[si] < 40.0 || oscillating_still {
                        self.slots[si].still_frames = self.slots[si].still_frames.saturating_add(1);
                    } else {
                        self.slots[si].still_frames = 0;
                    }

                    if aligned_drag || !self.slots[si].jitter.is_first_locked {
                        if aligned_drag && self.slots[si].jitter.is_first_locked {
                            self.slots[si].jitter.is_first_locked = false;
                            // Smooth handoff: cap initial residual offset to <= 2.0 px so fast
                            // swipes stay 1:1 immediately without a 14 px teleport snap.
                            let dx_off = (px - self.slots[si].jitter.last_x) / 3;
                            let dy_off = (py - self.slots[si].jitter.last_y) / 3;
                            self.slots[si].jitter.offset_x = dx_off.clamp(-200, 200);
                            self.slots[si].jitter.offset_y = dy_off.clamp(-200, 200);
                        }
                        let still_need = ((cfg.ic_report_rate_hz.max(60) / 20) as u16).max(4);
                        let genuinely_stopped = (self.filter_soa.oe_speed_filt[si] < 40.0
                            || oscillating_still)
                            && self.slots[si].still_frames >= still_need;
                        if !aligned_drag && genuinely_stopped {
                            // Re-arm stationary lock only after the finger has been genuinely
                            // still for >= ~50-80 ms (never mid-drag on slow scrolling).
                            let lx = self.slots[si].jitter.last_x;
                            let ly = self.slots[si].jitter.last_y;
                            self.slots[si].jitter.reset(lx, ly);
                            apply_daily_lock(&mut self.slots[si].jitter, px, py)
                        } else {
                            // Smoothly decay any residual unlock offset instead of teleporting.
                            let ox = (self.slots[si].jitter.offset_x * 3) / 4;
                            let oy = (self.slots[si].jitter.offset_y * 3) / 4;
                            self.slots[si].jitter.offset_x = ox;
                            self.slots[si].jitter.offset_y = oy;
                            let out_x = (px - ox).clamp(0, MAX_X);
                            let out_y = (py - oy).clamp(0, MAX_Y);
                            self.slots[si].jitter.last_x = out_x;
                            self.slots[si].jitter.last_y = out_y;
                            (out_x, out_y)
                        }
                    } else {
                        apply_daily_lock(&mut self.slots[si].jitter, px, py)
                    }
                } else {
                    self.slots[si]
                        .jitter
                        .filter(px, py, area, hold_frames, slow_up, cfg)
                };
                self.slots[si].filt_x = jx;
                self.slots[si].filt_y = jy;
                (jx, jy)
            } else {
                (self.slots[si].filt_x, self.slots[si].filt_y)
            };

            let slot = &self.slots[si];
            if st == STATUS_DOWN || st == STATUS_MOVE {
                active_reported += 1;
                if slot.peak_val < min_active_peak {
                    min_active_peak = slot.peak_val;
                }
                let hold_min_frames: u32 = if cfg.game_mode {
                    (cfg.ic_report_rate_hz.max(60) / 4) as u32
                } else {
                    (cfg.ic_report_rate_hz.max(60) / 2) as u32
                };
                if slot.hold_frames >= hold_min_frames
                    && slot.peak_val > cfg.touch_up_threshold_min
                    && slot.peak_val < cfg.touch_up_threshold_max
                {
                    any_long_hold_in_band = true;
                    if slot.is_edge {
                        any_edge_in_band = true;
                    }
                }
            }

            if si < MAX_FINGERS && out_cnt < MAX_FINGERS && st != STATUS_NONE {
                out_fingers[out_cnt] = TrackedFinger {
                    id: si as u8,
                    active: st != STATUS_UP,
                    status: st,
                    x: fx,
                    y: fy,
                    raw_x: slot.raw_x,
                    raw_y: slot.raw_y,
                    peak_val: slot.peak_val,
                    area: slot.area,
                    border_node_count: slot.border_node_count,
                    major: slot.major,
                    minor: slot.minor,
                    orientation: slot.orientation,
                    cov_kappa_milli: slot.cov_kappa_milli,
                    cov_cos2_phi_milli: slot.cov_cos2_phi_milli,
                    min_rx: slot.min_rx,
                    max_rx: slot.max_rx,
                    min_tx: slot.min_tx,
                    max_tx: slot.max_tx,
                    hold_frames: slot.hold_frames,
                    down_ts_us: slot.down_ts_us,
                    is_palm: slot.is_palm,
                    is_edge: slot.is_edge,
                    fod_flag: false,
                    suppressed: false,
                };
                out_cnt += 1;
            }

            if st == STATUS_UP {
                self.slots[si].clear();
                self.active_mask &= !(1u16 << si);
            }
        }

        self.last_finger_cnt = active_reported;
        self.has_pending_delay_finger = pending_delay;
        self.hold_hysteresis.update(
            active_reported,
            frame_max_diff,
            if min_active_peak == i32::MAX {
                0
            } else {
                min_active_peak
            },
            any_long_hold_in_band,
            any_edge_in_band,
            cfg,
        );

        out_cnt
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cand(x: i32, y: i32, peak_val: i32, area: i32, r: u8, c: u8) -> TouchCandidate {
        TouchCandidate {
            x,
            y,
            peak_val,
            prev_peak_diff: 0,
            diff_sum: peak_val * area,
            area,
            border_node_count: 0,
            major: 150,
            minor: 140,
            orientation: 0,
            cov_kappa_milli: 0,
            cov_cos2_phi_milli: 0,
            peak_rx: r,
            peak_tx: c,
            min_rx: r.saturating_sub(1),
            max_rx: (r + 1).min((ROWS - 1) as u8),
            min_tx: c.saturating_sub(1),
            max_tx: (c + 1).min((COLS - 1) as u8),
            domain_id: 1,
            is_edge: false,
            is_corner: false,
            is_palm: false,
            valid: true,
        }
    }

    #[test]
    fn test_ten_finger_id_stability_without_swaps() {
        let cfg = AlgConfig::for_csot();
        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];

        let mut base_x = [0i32; 10];
        let mut base_y = [0i32; 10];
        for i in 0..10 {
            base_x[i] = 15_000 + (i as i32 % 2) * 80_000;
            base_y[i] = 25_000 + (i as i32 / 2) * 50_000;
        }

        let mut initial_id = [255u8; 10];

        for frame in 0..30 {
            let mut cands = [TouchCandidate::default(); MAX_SLOTS];
            for i in 0..10 {
                let x = base_x[i] + frame * 400;
                let y = base_y[i] + frame * 300;
                let r = ((x / 7_100).clamp(1, (ROWS - 2) as i32)) as u8;
                let c = ((y / 7_100).clamp(1, (COLS - 2) as i32)) as u8;
                let dst = if frame % 2 == 1 { 9 - i } else { i };
                cands[dst] = make_cand(x, y, 550, 9, r, c);
            }

            let cnt = tracker.process_frame(&cands, 10, &cfg, 4.167, (frame as u64) * 4167, &mut out);
            assert_eq!(cnt, 10, "frame {} expected 10 tracked fingers", frame);

            for i in 0..10 {
                let expected_x = base_x[i] + frame * 400;
                let expected_y = base_y[i] + frame * 300;
                let found = out[..cnt]
                    .iter()
                    .find(|f| f.raw_x == expected_x && f.raw_y == expected_y)
                    .expect("finger must be present");
                if frame == 0 {
                    assert_eq!(found.status, STATUS_DOWN);
                    initial_id[i] = found.id;
                } else {
                    assert_eq!(found.status, STATUS_MOVE);
                    assert_eq!(
                        found.id, initial_id[i],
                        "slot swap detected for finger {} on frame {}",
                        i, frame
                    );
                }
            }
        }
    }

    #[test]
    fn test_debounce_rejects_one_frame_noise_spike() {
        let cfg = AlgConfig::for_csot();
        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];

        // Frame 0: Weak 1-frame noise spike (peak=340 > touch_down=300, area=3 <= 7).
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];
        cands[0] = make_cand(60_000, 130_000, 340, 3, 8, 18);
        let cnt0 = tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out);
        assert_eq!(cnt0, 0, "weak 1-frame spike must be held by down-debounce");
        assert!(tracker.has_pending_delay_finger);

        // Frame 1: Noise disappears -> silently discarded with zero DOWN/UP emitted.
        let cnt1 = tracker.process_frame(&cands, 0, &cfg, 4.167, 4167, &mut out);
        assert_eq!(cnt1, 0, "discarded 1-frame noise spike must emit zero events");
        assert!(!tracker.has_pending_delay_finger);
        assert_eq!(tracker.active_mask, 0);

        // Frame 2: Strong genuine touch (peak=550 > 400, area=9 > 7) -> zero-delay fast path.
        cands[0] = make_cand(60_000, 130_000, 550, 9, 8, 18);
        let cnt2 = tracker.process_frame(&cands, 1, &cfg, 4.167, 8334, &mut out);
        assert_eq!(cnt2, 1, "strong touch should bypass down-debounce immediately");
        assert_eq!(out[0].status, STATUS_DOWN);

        // Reset and verify approaching-finger fast path: light single finger (peak=360 > 300, area=3)
        // with prev_peak_diff=140 (> 360/3 = 120) must emit immediate ACTION_DOWN on frame 1.
        tracker.reset();
        cands[0] = make_cand(60_000, 130_000, 360, 3, 8, 18);
        cands[0].prev_peak_diff = 140;
        let cnt3 = tracker.process_frame(&cands, 1, &cfg, 4.167, 12500, &mut out);
        assert_eq!(cnt3, 1, "approaching finger must emit immediate DOWN on frame 1");
        assert_eq!(out[0].status, STATUS_DOWN);
    }

    #[test]
    fn test_jitter_lock_and_kalman_smoothing() {
        let mut cfg = AlgConfig::for_csot();
        cfg.game_mode = true;
        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];

        cands[0] = make_cand(60_000, 130_000, 550, 9, 8, 18);
        let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out);
        assert_eq!(cnt, 1);
        let anchor_x = out[0].x;
        let anchor_y = out[0].y;

        for f in 1..10u64 {
            let jitter = if f % 2 == 0 { 400 } else { -400 };
            cands[0] = make_cand(60_000 + jitter, 130_000 - jitter, 550, 9, 8, 18);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4167, &mut out);
            assert_eq!(cnt, 1);
            assert_eq!(out[0].x, anchor_x, "game-mode initial deadzone must lock small X tremor");
            assert_eq!(out[0].y, anchor_y, "game-mode initial deadzone must lock small Y tremor");
        }

        for step in 1..=10 {
            cands[0] = make_cand(60_000 + step * 1_000, 130_000, 550, 9, 8, 18);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, (10 + step as u64) * 4167, &mut out);
            assert_eq!(cnt, 1);
        }
        assert!(out[0].x > anchor_x + 3_000, "drag must break out of deadzone");
    }

    #[test]
    fn test_daily_ui_mode_one_to_one_tracking_no_deadzone_lag() {
        // Daily non-game UI mode at 120 Hz (dt = 8.333 ms): verify immediate frame-1
        // movement (zero 32 px deadzone freeze) and <= 2.5 px steady tracking error
        // at both 300 px/s and 600 px/s scroll velocities.
        let cfg = AlgConfig::for_tianma();
        assert!(!cfg.game_mode);

        for speed_px_per_s in [300.0f32, 600.0f32] {
            let mut tracker = TrackerState::new();
            let mut out = [TrackedFinger::default(); MAX_FINGERS];
            let mut cands = [TouchCandidate::default(); MAX_SLOTS];

            let start_y = 100_000;
            let step_sr = round_i32((speed_px_per_s / 120.0) * 100.0);

            cands[0] = make_cand(60_000, start_y, 600, 26, 8, 18); // big thumb area >= 23
            let cnt0 = tracker.process_frame(&cands, 1, &cfg, 8.333, 0, &mut out);
            assert_eq!(cnt0, 1);
            assert_eq!(out[0].status, STATUS_DOWN);
            assert_eq!(out[0].y, start_y);

            for frame in 1..=30i32 {
                let raw_y = start_y + frame * step_sr;
                cands[0] = make_cand(60_000, raw_y, 600, 26, 8, 18);
                let cnt = tracker.process_frame(
                    &cands,
                    1,
                    &cfg,
                    8.333,
                    (frame as u64) * 8_333,
                    &mut out,
                );
                assert_eq!(cnt, 1);
                assert_eq!(out[0].status, STATUS_MOVE);
                let err_px = ((raw_y - out[0].y).abs() as f32) * 0.01;
                assert!(
                    err_px <= 2.5,
                    "daily UI {speed_px_per_s} px/s frame {frame}: expected <= 2.5 px lag, got {err_px:.2} px"
                );
                assert!(
                    out[0].y <= raw_y + 10,
                    "daily UI {speed_px_per_s} px/s frame {frame}: unexpected overshoot raw={raw_y} out={}",
                    out[0].y
                );
            }
        }
    }

    #[test]
    fn test_daily_ui_mode_static_big_thumb_stays_locked() {
        let cfg = AlgConfig::for_tianma();
        assert!(!cfg.game_mode);

        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];

        let anchor_x = 53_800;
        let anchor_y = 162_000;
        // peak_val = 600 so STATUS_DOWN fires immediately; area = 27 >= BIG_THUMB_AREA_THD.
        cands[0] = make_cand(anchor_x, anchor_y, 600, 27, 8, 18);
        let cnt0 = tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out);
        assert_eq!(cnt0, 1);
        assert_eq!(out[0].status, STATUS_DOWN);

        // Simulate 40 frames of oscillating flat-thumb capacitive tremor (±15 px)
        // in daily UI mode: big-thumb lock must keep coordinates rock-solid.
        for f in 1..=40u64 {
            let jx = match f % 4 {
                0 => 1_200,
                1 => -900,
                2 => 1_500,
                _ => -1_100,
            };
            let jy = if f % 2 == 0 { 1_300 } else { -1_400 };
            cands[0] = make_cand(anchor_x + jx, anchor_y + jy, 208, 27, 8, 18);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4_167, &mut out);
            assert_eq!(cnt, 1);
            assert_eq!(out[0].x, anchor_x, "frame {f}: static big thumb X drifted");
            assert_eq!(out[0].y, anchor_y, "frame {f}: static big thumb Y drifted");
        }
    }

    #[test]
    fn test_daily_ui_mode_normal_finger_post_drag_hold_stays_locked() {
        let cfg = AlgConfig::for_tianma();
        assert!(!cfg.game_mode);

        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];

        // Normal fingertip (`area = 12 < BIG_THUMB_AREA_THD`): drag a UI component 100 px,
        // then stop and hold steady with ±1.5 px sensor tremor.
        let mut x = 50_000;
        let y = 120_000;
        cands[0] = make_cand(x, y, 600, 12, 7, 16);
        let cnt0 = tracker.process_frame(&cands, 1, &cfg, 8.333, 0, &mut out);
        assert_eq!(cnt0, 1);
        assert_eq!(out[0].status, STATUS_DOWN);

        // Drag right at 600 px/s (+5 px/frame at 120 Hz) for 20 frames.
        for f in 1..=20u64 {
            x += 500;
            cands[0] = make_cand(x, y, 600, 12, 7, 16);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 8.333, f * 8_333, &mut out);
            assert_eq!(cnt, 1);
        }

        // Stop and hold for 30 frames with ±1.5 px capacitive tremor.
        let hold_x = x;
        let mut settled_x = 0;
        let mut settled_y = 0;
        for f in 21..=50u64 {
            let tx = if f % 2 == 0 { 150 } else { -150 };
            let ty = if f % 3 == 0 { 120 } else { -120 };
            cands[0] = make_cand(hold_x + tx, y + ty, 580, 12, 7, 16);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 8.333, f * 8_333, &mut out);
            assert_eq!(cnt, 1);
            if f == 30 {
                settled_x = out[0].x;
                settled_y = out[0].y;
            } else if f > 30 {
                assert_eq!(
                    out[0].x, settled_x,
                    "frame {f}: post-drag held fingertip X jittered"
                );
                assert_eq!(
                    out[0].y, settled_y,
                    "frame {f}: post-drag held fingertip Y jittered"
                );
            }
        }
    }

    #[test]
    fn test_sota_singer_braking_vertex_zero_overshoot_and_raw_down_up_bypass() {
        // 1. Direct FilterPredictorSoA flick-stop overshoot test across all 3 profiles
        let stop_x = 600.0f32;
        let y = 1200.0f32;
        for profile in [TouchProfile::Balanced, TouchProfile::Fps, TouchProfile::Moba] {
            let mut soa = FilterPredictorSoA::new();
            soa.reset_slot(0, 100.0, y);

            let mut rx = [0.0f32; MAX_SLOTS];
            let mut ry = [0.0f32; MAX_SLOTS];
            let mut ox = [0.0f32; MAX_SLOTS];
            let mut oy = [0.0f32; MAX_SLOTS];
            let mut mask = [0u32; MAX_SLOTS];
            mask[0] = u32::MAX;
            ry[0] = y;

            // 50 frames at 2400 px/s (+10 px per 240 Hz frame: 100 -> 600 px)
            for i in 1..=50 {
                rx[0] = 100.0 + (i as f32) * 10.0;
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    profile.params(),
                    &mut ox,
                    &mut oy,
                );
            }

            // Instant dead-stop at 600.0 px for 15 frames: must NEVER overshoot stop_x!
            let mut max_overshoot = 0.0f32;
            rx[0] = stop_x;
            for _ in 0..15 {
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    profile.params(),
                    &mut ox,
                    &mut oy,
                );
                let over = ox[0] - stop_x;
                if over > max_overshoot {
                    max_overshoot = over;
                }
            }
            assert!(
                max_overshoot <= 0.001,
                "profile {profile:?} flick-stop overshoot must be <= 0.001 px, got {max_overshoot}"
            );
        }

        // 2. 100% raw zero-latency bypass on ACTION_DOWN and ACTION_UP through TrackerState
        let cfg = AlgConfig::for_csot();
        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];

        cands[0] = make_cand(42_345, 111_222, 600, 9, 6, 15);
        let cnt_down = tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out);
        assert_eq!(cnt_down, 1);
        assert_eq!(out[0].status, STATUS_DOWN);
        assert_eq!(out[0].x, 42_345, "ACTION_DOWN must be 100% raw bypass");
        assert_eq!(out[0].y, 111_222, "ACTION_DOWN must be 100% raw bypass");

        // Move to a new raw position, then lift immediately
        cands[0] = make_cand(48_765, 115_432, 600, 9, 7, 16);
        let _ = tracker.process_frame(&cands, 1, &cfg, 4.167, 4_167, &mut out);

        let cnt_up = tracker.process_frame(&cands, 0, &cfg, 4.167, 8_334, &mut out);
        assert_eq!(cnt_up, 1);
        assert_eq!(out[0].status, STATUS_UP);
        assert_eq!(out[0].x, 48_765, "ACTION_UP must be 100% raw bypass");
        assert_eq!(out[0].y, 115_432, "ACTION_UP must be 100% raw bypass");
    }

    #[test]
    fn test_dsp_profiles_balanced_fps_moba_and_reversal_anti_overshoot() {
        // Verify exact profile parameter table values
        let bal = TouchProfile::Balanced.params();
        let fps = TouchProfile::Fps.params();
        let moba = TouchProfile::Moba.params();
        assert!((bal.f_c_min - 1.2).abs() < 1e-6 && (bal.dt_max - 0.0035).abs() < 1e-6 && bal.rev_cos == 0.0);
        assert!((fps.f_c_min - 1.8).abs() < 1e-6 && (fps.dt_max - 0.0028).abs() < 1e-6 && (fps.rev_cos - 0.15).abs() < 1e-6);
        assert!((moba.f_c_min - 0.9).abs() < 1e-6 && (moba.dt_max - 0.0032).abs() < 1e-6 && (moba.rev_cos - 0.05).abs() < 1e-6);

        // 1. Steady-state fast drag (1920 px/s):
        //    - Predictor forward lead (`out - kf_pos`): Balanced (dt_max=3.5ms) > MOBA (3.2ms) > FPS (2.8ms)
        //    - Total lag vs raw (`raw - out`): FPS (beta=0.014) < MOBA (0.009) < Balanced (0.007)
        let mut pred_lead = [0.0f32; 3];
        let mut total_lag = [0.0f32; 3];
        for (idx, profile) in [TouchProfile::Balanced, TouchProfile::Fps, TouchProfile::Moba]
            .iter()
            .enumerate()
        {
            let mut soa = FilterPredictorSoA::new();
            soa.reset_slot(0, 100.0, 500.0);
            let mut rx = [0.0f32; MAX_SLOTS];
            let mut ry = [0.0f32; MAX_SLOTS];
            let mut ox = [0.0f32; MAX_SLOTS];
            let mut oy = [0.0f32; MAX_SLOTS];
            let mut mask = [0u32; MAX_SLOTS];
            mask[0] = u32::MAX;
            ry[0] = 500.0;

            for step in 1..=60 {
                rx[0] = 100.0 + (step as f32) * 8.0; // 1920 px/s
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    profile.params(),
                    &mut ox,
                    &mut oy,
                );
            }
            pred_lead[idx] = ox[0] - soa.kf_pos_x[0];
            total_lag[idx] = rx[0] - ox[0];
        }
        assert!(
            pred_lead[0] > pred_lead[2] && pred_lead[2] > pred_lead[1] && pred_lead[1] > 4.0,
            "expected predictor lead Balanced ({:.3}) > MOBA ({:.3}) > FPS ({:.3}) > 4.0 px",
            pred_lead[0],
            pred_lead[2],
            pred_lead[1]
        );
        assert!(
            total_lag[1] < total_lag[2] && total_lag[2] < total_lag[0],
            "expected total lag FPS ({:.3}) < MOBA ({:.3}) < Balanced ({:.3})",
            total_lag[1],
            total_lag[2],
            total_lag[0]
        );

        // 2. Sharp ~84 deg turn (cos ~= 0.104): FPS (rev_cos=0.15) gates prediction to 0 while
        //    Balanced (rev_cos=0.0) & MOBA (rev_cos=0.05) remain ungated on the turn frame.
        let mut turn_pred_delta = [0.0f32; 3];
        for (idx, profile) in [TouchProfile::Balanced, TouchProfile::Fps, TouchProfile::Moba]
            .iter()
            .enumerate()
        {
            let mut soa = FilterPredictorSoA::new();
            soa.reset_slot(0, 200.0, 500.0);
            let mut rx = [0.0f32; MAX_SLOTS];
            let mut ry = [0.0f32; MAX_SLOTS];
            let mut ox = [0.0f32; MAX_SLOTS];
            let mut oy = [0.0f32; MAX_SLOTS];
            let mut mask = [0u32; MAX_SLOTS];
            mask[0] = u32::MAX;
            ry[0] = 500.0;

            for step in 1..=40 {
                rx[0] = 200.0 + (step as f32) * 6.0;
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    profile.params(),
                    &mut ox,
                    &mut oy,
                );
            }
            // Sharp turn: +0.625 px in X, +6.0 px in Y -> cos(theta) ~= 0.104 (< 0.15 FPS threshold)
            rx[0] += 0.625;
            ry[0] += 6.0;
            step_filter_predict_soa(
                &mut soa,
                &rx,
                &ry,
                &mask,
                DT_240HZ,
                profile.params(),
                &mut ox,
                &mut oy,
            );
            let dx = ox[0] - soa.kf_pos_x[0];
            let dy = oy[0] - soa.kf_pos_y[0];
            turn_pred_delta[idx] = sqrt_f32(dx * dx + dy * dy);
        }
        assert!(
            turn_pred_delta[1] < 1e-4,
            "FPS (rev_cos=0.15) must gate ~84 deg turn prediction to 0, got {}",
            turn_pred_delta[1]
        );
        assert!(
            turn_pred_delta[0] > 0.01 && turn_pred_delta[2] > 0.01,
            "Balanced (rev_cos=0.0, {:.4}) and MOBA (rev_cos=0.05, {:.4}) should remain ungated on ~84 deg turn",
            turn_pred_delta[0],
            turn_pred_delta[2]
        );

        // 3. 180-degree reversal anti-overshoot: must never overshoot the reversal apex
        for profile in [TouchProfile::Balanced, TouchProfile::Fps, TouchProfile::Moba] {
            let mut soa = FilterPredictorSoA::new();
            soa.reset_slot(0, 100.0, 500.0);
            let mut rx = [0.0f32; MAX_SLOTS];
            let mut ry = [0.0f32; MAX_SLOTS];
            let mut ox = [0.0f32; MAX_SLOTS];
            let mut oy = [0.0f32; MAX_SLOTS];
            let mut mask = [0u32; MAX_SLOTS];
            mask[0] = u32::MAX;
            ry[0] = 500.0;

            let apex_x = 500.0f32;
            for step in 1..=40 {
                rx[0] = 100.0 + (step as f32) * 10.0; // reaches 500.0 at step 40
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    profile.params(),
                    &mut ox,
                    &mut oy,
                );
            }
            // Immediate 180-degree reversal back towards 100.0
            for step in 1..=10 {
                rx[0] = apex_x - (step as f32) * 10.0;
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    profile.params(),
                    &mut ox,
                    &mut oy,
                );
                assert!(
                    ox[0] <= apex_x + 0.001,
                    "profile {profile:?} overshot reversal apex {apex_x} on step {step}: got {}",
                    ox[0]
                );
            }
        }
    }
}
