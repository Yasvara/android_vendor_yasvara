//! Multi-touch ID tracking (12-slot Kuhn-Munkres / Hungarian optimal assignment),
//! touch-down / touch-up debounce filters, and 12-lane SoA ARM64 NEON Unified
//! Pure-Hardware 1:1 coordinate denoising stack (2D Isotropic Asymmetric
//! Noise-Floor-Gated 1€ stationary denoiser -> unified stationary circular
//! deadzone `jitter_filter`, zero Singer KF, zero synthetic prediction,
//! mathematically `0.0000 px` overshoot).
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
// Mature core landings (`area >= 8 && peak_val > 420` or compact high-pressure core
// `area >= 7 && peak_val >= 520`) emit zero-delay ACTION_DOWN; grazing/angled rims
// wait 1 frame (4.17 ms @ 240 Hz) so ACTION_DOWN anchors on the true finger core.
const CENTER_FAST_PEAK: i32 = 420;
const CENTER_FAST_AREA: i32 = 7;
const CENTER_SHARP_CORE_PEAK: i32 = 520;
const CENTER_FAST_CHANNEL: u8 = 10;
const EDGE_FAST_PEAK: i32 = 360;

// Unified Pure-Hardware 1:1 noise-floor gate & area/tilt-aware deadzone constants.
// Note: `slot.area` is strictly `dom.node_cnt` (core nodes >= `domain_noise`), NOT halo count.
const UNIFIED_V_NOISE_FLOOR: f32 = 120.0; // px/s capacitive stationary tremor floor
const UNIFIED_MEDIUM_AREA_THD: i32 = 12; // medium / broad fingertip core node count
const UNIFIED_THUMB_AREA_THD: i32 = 18; // full flat thumb core node count
const UNIFIED_TILT_KAPPA_MILLI: u16 = 2_500; // tilted / side-of-finger eccentricity threshold
const UNIFIED_STILL_MS: f32 = 80.0; // genuine stillness duration (~19 frames @ 240 Hz)
const UNIFIED_STILL_MAX_RADIUS_SR: i64 = 600; // cap stillness anchor radius at 6.0 px

// Deformation-gated directional-coherence early breakout thresholds.
const COH_MIN_COS: f32 = 0.80; // <= 36.9 deg cone alignment
const COH_MIN_STRAIGHTNESS: f32 = 0.88; // net / path_len straightness floor
const COH_MIN_DECEL_RATIO: f32 = 0.65; // reject decelerating landing/thumb roll
const COH_TIP_STEPS: u8 = 3; // ~12.5 ms @ 240 Hz
const COH_MED_STEPS: u8 = 4; // ~16.7 ms @ 240 Hz
const COH_THUMB_STEPS: u8 = 6; // ~25.0 ms @ 240 Hz
const COH_TIP_SPEED_PX_S: f32 = 240.0;
const COH_MED_SPEED_PX_S: f32 = 280.0;
const COH_THUMB_SPEED_PX_S: f32 = 380.0;

// Multi-frame 240 Hz peel-off freeze guard constants.
const PEEL_FLICK_SPEED_PX_S: f32 = 700.0; // preserve active high-speed flick momentum
const PEEL_TENTATIVE_LOCK_PX: i32 = 12; // 1-frame pre-peel guard on >= 12% drop
const PEEL_UNLATCH_STEADY_FRAMES: u8 = 3; // release latch if finger holds steady at lighter force

#[inline(always)]
fn round_i32(v: f32) -> i32 {
    if v >= 0.0 {
        (v + 0.5) as i32
    } else {
        (v - 0.5) as i32
    }
}

// ============================================================================
// 12-Lane SoA ARM64 NEON Unified Pure-Hardware 1:1 Noise-Floor-Gated 1-Euro
// Stationary Denoiser (zero `libm`, `#![no_std]`, zero Singer KF, zero prediction)
// ============================================================================

/// Nominal 240 Hz sampling interval (seconds).
pub const DT_240HZ: f32 = 1.0 / 240.0;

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

/// Touch DSP profile selector (`MODE_YAS_TOUCH_PROFILE = 20002`, ABI-preserved;
/// all variants map deterministically to `UNIFIED_1TO1_PROFILE`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum TouchProfile {
    #[default]
    Balanced = 0,
    Fps = 1,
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

/// Unified 1st-order noise-floor-gated 2D isotropic 1-Euro parameter set.
/// Strictly zero forward prediction (`dt_max == 0.0`) so overshoot is mathematically `0.0000 px`.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct DspProfileParams {
    pub f_c_min: f32,
    pub beta: f32,
    pub f_cd_acc: f32,
    pub f_cd_dec: f32,
    pub dt_max: f32,
    pub v_noise_floor: f32,
}

impl DspProfileParams {
    #[inline(always)]
    const fn new(
        f_c_min: f32,
        beta: f32,
        f_cd_acc: f32,
        f_cd_dec: f32,
        dt_max: f32,
        v_noise_floor: f32,
    ) -> Self {
        Self {
            f_c_min,
            beta,
            f_cd_acc,
            f_cd_dec,
            dt_max,
            v_noise_floor,
        }
    }
}

/// Unified Pure-Hardware 1:1 DSP profile used identically across all daily apps and games:
/// - Stationary (`<= 120 px/s`): `f_c = 4.5 Hz` (`alpha = 0.105 @ 240 Hz`, ~75% RMS noise attenuation)
/// - Normal scroll (`300 px/s`): `1.68 ms` (`0.50 px`) group delay
/// - Fast scroll (`600 px/s`): `0.65 ms` (`0.39 px`) group delay
/// - Flick (`3000 px/s`): `0.11 ms` (`0.33 px`) group delay
/// - Forward prediction: `0.0 ms` (`0.0000 px` overshoot across every trajectory)
pub const UNIFIED_1TO1_PROFILE: DspProfileParams =
    DspProfileParams::new(4.5, 0.50, 6.0, 18.0, 0.0, UNIFIED_V_NOISE_FLOOR);

/// Compile-time DSP profile table (all slots unified to `UNIFIED_1TO1_PROFILE`).
pub const DSP_PROFILES: [DspProfileParams; 3] = [
    UNIFIED_1TO1_PROFILE,
    UNIFIED_1TO1_PROFILE,
    UNIFIED_1TO1_PROFILE,
];

/// Alias retained for compatibility; identical to `UNIFIED_1TO1_PROFILE`.
pub const UI_DAILY_PROFILE: DspProfileParams = UNIFIED_1TO1_PROFILE;

/// 16-byte aligned 12-lane (`3 × float32x4_t`) SoA state for the 10-finger
/// Unified Noise-Floor-Gated 2D Isotropic 1-Euro stationary denoiser.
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
    /// `1.0` after first MOVE frame has populated velocity history, `0.0` right after DOWN/reset.
    pub init_mask: [f32; MAX_SLOTS],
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
            init_mask: [0.0; MAX_SLOTS],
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
        self.init_mask[si] = 0.0;
    }
}

/// Precomputed per-frame scalar coefficients shared across all 12 SIMD lanes.
struct SoaStepScalars {
    inv_dt: f32,
    tau_dt: f32,
    alpha_d_acc: f32,
    alpha_d_dec: f32,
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

    SoaStepScalars {
        inv_dt,
        tau_dt,
        alpha_d_acc,
        alpha_d_dec,
    }
}

/// ARM64 NEON 12-lane (`3 × float32x4_t`) kernel for Unified Pure-Hardware 1:1
/// Noise-Floor-Gated 1-Euro stationary denoising (zero Singer KF, zero prediction,
/// strictly NEON — zero SVE/SVE2).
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
    unsafe fn neon_sqrt_pos(x: float32x4_t, eps: float32x4_t, zero: float32x4_t) -> float32x4_t {
        let valid = vcgtq_f32(x, eps);
        let safe_x = vbslq_f32(valid, x, vdupq_n_f32(1.0));
        let mut e = vrsqrteq_f32(safe_x);
        let s1 = vrsqrtsq_f32(vmulq_f32(safe_x, e), e);
        e = vmulq_f32(e, s1);
        let s2 = vrsqrtsq_f32(vmulq_f32(safe_x, e), e);
        e = vmulq_f32(e, s2);
        let inv = vbslq_f32(valid, e, zero);
        vmulq_f32(x, inv)
    }

    let v_zero = vdupq_n_f32(0.0);
    let v_half = vdupq_n_f32(0.5);
    let v_one = vdupq_n_f32(1.0);
    let v_eps_sq = vdupq_n_f32(1e-12);

    let v_inv_dt = vdupq_n_f32(sc.inv_dt);
    let v_tau_dt = vdupq_n_f32(sc.tau_dt);
    let v_alpha_d_acc = vdupq_n_f32(sc.alpha_d_acc);
    let v_alpha_d_dec = vdupq_n_f32(sc.alpha_d_dec);
    let v_f_c_min = vdupq_n_f32(profile.f_c_min);
    let v_beta = vdupq_n_f32(profile.beta);
    let v_noise_floor = vdupq_n_f32(profile.v_noise_floor);

    let mut chunk = 0usize;
    while chunk < MAX_SLOTS {
        let m_move = vld1q_u32(move_mask.as_ptr().add(chunk));
        let rx = vld1q_f32(raw_x.as_ptr().add(chunk));
        let ry = vld1q_f32(raw_y.as_ptr().add(chunk));

        // 2D Isotropic Asymmetric Noise-Floor-Gated 1-Euro Filter (strictly 1st-order)
        let raw_prev_x = vld1q_f32(soa.raw_prev_x.as_ptr().add(chunk));
        let raw_prev_y = vld1q_f32(soa.raw_prev_y.as_ptr().add(chunk));
        let oe_pos_x = vld1q_f32(soa.oe_pos_x.as_ptr().add(chunk));
        let oe_pos_y = vld1q_f32(soa.oe_pos_y.as_ptr().add(chunk));
        let oe_vel_x = vld1q_f32(soa.oe_vel_x.as_ptr().add(chunk));
        let oe_vel_y = vld1q_f32(soa.oe_vel_y.as_ptr().add(chunk));
        let oe_speed_filt = vld1q_f32(soa.oe_speed_filt.as_ptr().add(chunk));

        let init_mask = vld1q_f32(soa.init_mask.as_ptr().add(chunk));
        let m_init = vcgtq_f32(init_mask, v_half);

        let v_raw_x = vmulq_f32(vsubq_f32(rx, raw_prev_x), v_inv_dt);
        let v_raw_y = vmulq_f32(vsubq_f32(ry, raw_prev_y), v_inv_dt);
        let speed_raw_sq = vfmaq_f32(vmulq_f32(v_raw_x, v_raw_x), v_raw_y, v_raw_y);
        let speed_raw = neon_sqrt_pos(speed_raw_sq, v_eps_sq, v_zero);

        let decel_mask = vcltq_f32(speed_raw, oe_speed_filt);
        let alpha_d = vbslq_f32(decel_mask, v_alpha_d_dec, v_alpha_d_acc);

        // Seed 1-Euro velocity from v_raw on the first MOVE frame (`init_mask == 0`)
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

        // Noise-floor gate: clamp below capacitive tremor floor so stationary noise
        // stays at `f_c_min`, then ramp linearly (`beta = 2.2`) to near-raw 1:1 tracking.
        let speed_eff = vmaxq_f32(vsubq_f32(new_oe_spd, v_noise_floor), v_zero);
        let f_c = vfmaq_f32(v_f_c_min, v_beta, speed_eff);
        let r_p = vmulq_f32(v_tau_dt, f_c);
        let alpha_p = vdivq_f32(r_p, vaddq_f32(v_one, r_p));

        let new_oe_px = vfmaq_f32(oe_pos_x, alpha_p, vsubq_f32(rx, oe_pos_x));
        let new_oe_py = vfmaq_f32(oe_pos_y, alpha_p, vsubq_f32(ry, oe_pos_y));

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
            soa.init_mask.as_mut_ptr().add(chunk),
            vbslq_f32(m_move, v_one, init_mask),
        );

        // 100% raw zero-latency bypass on STATUS_DOWN and STATUS_UP:
        // `vbslq_f32(move_mask, out, raw)`
        vst1q_f32(out_x.as_mut_ptr().add(chunk), vbslq_f32(m_move, new_oe_px, rx));
        vst1q_f32(out_y.as_mut_ptr().add(chunk), vbslq_f32(m_move, new_oe_py, ry));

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
    fn scalar_sqrt_pos(x: f32, eps: f32) -> f32 {
        if x > eps {
            sqrt_f32(x)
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

        // 2D Isotropic Asymmetric Noise-Floor-Gated 1-Euro Filter (strictly 1st-order)
        let is_init = soa.init_mask[i] > 0.5;
        let v_raw_x = (rx - soa.raw_prev_x[i]) * sc.inv_dt;
        let v_raw_y = (ry - soa.raw_prev_y[i]) * sc.inv_dt;
        let speed_raw_sq = v_raw_x * v_raw_x + v_raw_y * v_raw_y;
        let speed_raw = scalar_sqrt_pos(speed_raw_sq, 1e-12);

        let alpha_d = if speed_raw < soa.oe_speed_filt[i] {
            sc.alpha_d_dec
        } else {
            sc.alpha_d_acc
        };

        // Seed 1-Euro velocity from v_raw on the first MOVE frame (`init_mask == 0`)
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

        let speed_eff = (new_oe_spd - profile.v_noise_floor).max(0.0);
        let f_c = profile.f_c_min + profile.beta * speed_eff;
        let r_p = sc.tau_dt * f_c;
        let alpha_p = r_p / (1.0 + r_p);

        let new_oe_px = soa.oe_pos_x[i] + alpha_p * (rx - soa.oe_pos_x[i]);
        let new_oe_py = soa.oe_pos_y[i] + alpha_p * (ry - soa.oe_pos_y[i]);

        // Commit updated SoA state
        soa.raw_prev_x[i] = rx;
        soa.raw_prev_y[i] = ry;
        soa.oe_pos_x[i] = new_oe_px;
        soa.oe_pos_y[i] = new_oe_py;
        soa.oe_vel_x[i] = new_oe_vx;
        soa.oe_vel_y[i] = new_oe_vy;
        soa.oe_speed_filt[i] = new_oe_spd;
        soa.init_mask[i] = 1.0;

        out_x[i] = new_oe_px;
        out_y[i] = new_oe_py;
    }
}

/// Vectorized 12-lane (`3 × float32x4_t`) Unified Pure-Hardware 1:1 Noise-Floor-Gated
/// 1-Euro stationary denoiser step.
///
/// - Lanes with `move_mask[i] == u32::MAX` (`STATUS_MOVE`) run the strictly 1st-order
///   noise-floor-gated 1-Euro denoiser (zero Singer KF, zero prediction, `0.0000 px` overshoot).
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
    pub prev_in_x: i32,
    pub prev_in_y: i32,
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
        self.prev_in_x = x;
        self.prev_in_y = y;
        self.offset_x = 0;
        self.offset_y = 0;
        self.initialized = true;
    }

    /// Compute area-, tilt-, hold-phase-, and mode-aware stationary deadzone radius
    /// in super-res units (`px * 100`), strictly keyed to `area` (`dom.node_cnt`):
    /// - Daily UI (`!cfg.game_mode`):
    ///   - Initial landing (`hold_frames < 14`, ~58 ms): `18 px` (tip) / `22 px` (med/tilted) / `34 px` (flat thumb)
    ///   - Post-stable (`hold_frames >= 14`): `8 px` (tip) / `10 px` (med/tilted) / `12 px` (flat thumb)
    /// - Game Mode (`cfg.game_mode == true`):
    ///   - Initial landing (`hold_frames < 8`, ~33 ms): `12 px` (tip) / `15 px` (med/tilted) / `22 px` (flat thumb)
    ///   - Post-stable (`hold_frames >= 8`): `5 px` (tip) / `6 px` (med/tilted) / `8 px` (flat thumb)
    #[inline]
    pub fn stationary_lock_dis(
        &self,
        area: i32,
        major: i32,
        minor: i32,
        cov_kappa_milli: u16,
        hold_frames: u32,
        cfg: &AlgConfig,
    ) -> i32 {
        let s = cfg.super_res.max(1);
        let tilted = cov_kappa_milli >= UNIFIED_TILT_KAPPA_MILLI
            || (minor > 0 && major * 10 >= minor * 16);

        let (tip_px, med_px, thumb_px) = if cfg.game_mode {
            let stable_frames = cfg.first_jitter_stable_frame_game.max(1);
            if hold_frames < stable_frames {
                let tip = cfg.first_jitter_lock_dis_game.clamp(4, 30);
                let thumb = ((cfg.big_thumb_lock_dis.clamp(8, 60) * 2) / 3).max(tip);
                let med = (tip + ((thumb - tip) * 3 + 5) / 10).clamp(tip, thumb);
                (tip, med, thumb)
            } else {
                let tip = cfg.stable_jitter_lock_dis_game.clamp(2, 16);
                let thumb = ((tip * 8 + 2) / 5).max(tip + 2).min(12);
                let med = ((tip + thumb) / 2).clamp(tip, thumb);
                (tip, med, thumb)
            }
        } else {
            let stable_frames = cfg.first_jitter_stable_frame.max(1);
            if hold_frames < stable_frames {
                let tip = cfg.first_jitter_lock_dis.clamp(4, 40);
                let thumb = cfg.big_thumb_lock_dis.clamp(8, 60).max(tip);
                let med = (tip + ((thumb - tip) + 2) / 4).clamp(tip, thumb);
                (tip, med, thumb)
            } else {
                let tip = cfg.stable_jitter_lock_dis.clamp(2, 20);
                let thumb = ((tip * 3) / 2).max(tip + 2).min(16);
                let med = ((tip + thumb) / 2).clamp(tip, thumb);
                (tip, med, thumb)
            }
        };

        if area >= UNIFIED_THUMB_AREA_THD {
            thumb_px * s
        } else if area >= UNIFIED_MEDIUM_AREA_THD || tilted {
            med_px * s
        } else {
            tip_px * s
        }
    }

    /// Tighter early-breakout lock radius unlocked ONLY when contact is non-deforming
    /// (`!deforming_land && !peeling_up`) and exhibits high directional coherence
    /// (straight, non-decelerating intentional swipe/scroll/micro-drag).
    #[inline]
    pub fn early_breakout_lock_dis(
        area: i32,
        major: i32,
        minor: i32,
        cov_kappa_milli: u16,
        base_lock_sr: i32,
        cfg: &AlgConfig,
    ) -> i32 {
        let s = cfg.super_res.max(1);
        let tilted = cov_kappa_milli >= UNIFIED_TILT_KAPPA_MILLI
            || (minor > 0 && major * 10 >= minor * 16);
        let early_px = if cfg.game_mode {
            if area >= UNIFIED_THUMB_AREA_THD {
                15
            } else if area >= UNIFIED_MEDIUM_AREA_THD || tilted {
                9
            } else {
                7
            }
        } else if area >= UNIFIED_THUMB_AREA_THD {
            22
        } else if area >= UNIFIED_MEDIUM_AREA_THD || tilted {
            13
        } else {
            10
        };
        (early_px * s).min(base_lock_sr)
    }

    /// Compute active deadzone radius `lock_dis` (in super-res units):
    /// - `slow_up` (confirmed peel-off / up-pending): `up_jitter_lock_dis` (`30 px`)
    /// - `tentative_peel` (1-frame >= 12% pre-peel drop): `12 px` (or full lock if still tap-locked)
    /// - Stationary locked (`is_first_locked`): kinetic initial/post-stable lock, tightened on
    ///   non-deforming coherent swipe (`early_breakout`)
    /// - Moving (`!is_first_locked`): `0 px` (strict 1:1 pure hardware tracking)
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn get_lock_dis(
        &self,
        area: i32,
        major: i32,
        minor: i32,
        cov_kappa_milli: u16,
        hold_frames: u32,
        slow_up: bool,
        tentative_peel: bool,
        early_breakout: bool,
        cfg: &AlgConfig,
    ) -> i32 {
        let s = cfg.super_res.max(1);
        if slow_up {
            return cfg.up_jitter_lock_dis.max(30) * s;
        }
        if self.is_first_locked {
            let base = self.stationary_lock_dis(
                area,
                major,
                minor,
                cov_kappa_milli,
                hold_frames,
                cfg,
            );
            if tentative_peel {
                base.max(PEEL_TENTATIVE_LOCK_PX * s)
            } else if early_breakout {
                Self::early_breakout_lock_dis(area, major, minor, cov_kappa_milli, base, cfg)
            } else {
                base
            }
        } else if tentative_peel {
            PEEL_TENTATIVE_LOCK_PX * s
        } else {
            0
        }
    }

    /// Apply deformation-gated circular tap lock (`0 px` once moving) with smooth
    /// radial spatial + rate-limited breakout catch-up and convex-hull clamping
    /// (zero teleport jump, zero diagonal hook, mathematically `0.0000 px` overshoot).
    #[allow(clippy::too_many_arguments)]
    pub fn filter(
        &mut self,
        in_x: i32,
        in_y: i32,
        area: i32,
        major: i32,
        minor: i32,
        cov_kappa_milli: u16,
        hold_frames: u32,
        slow_up: bool,
        tentative_peel: bool,
        early_breakout: bool,
        cfg: &AlgConfig,
    ) -> (i32, i32) {
        if !self.initialized {
            self.reset(in_x, in_y);
            return (in_x, in_y);
        }

        let step_dx = (in_x - self.prev_in_x) as f32;
        let step_dy = (in_y - self.prev_in_y) as f32;
        let step_sr = sqrt_f32(step_dx * step_dx + step_dy * step_dy);
        self.prev_in_x = in_x;
        self.prev_in_y = in_y;

        let lock_dis = self.get_lock_dis(
            area,
            major,
            minor,
            cov_kappa_milli,
            hold_frames,
            slow_up,
            tentative_peel,
            early_breakout,
            cfg,
        );
        if lock_dis == 0 {
            if self.offset_x != 0 || self.offset_y != 0 {
                let ox = self.offset_x as f32;
                let oy = self.offset_y as f32;
                let off_mag = sqrt_f32(ox * ox + oy * oy);
                if off_mag > 1.0 {
                    // Spatial + rate-limited radial catch-up: eliminates the 9-17 px single-frame
                    // jump of naive `offset /= 2` on 18-34 px locks while converging cleanly to
                    // exact 1:1 in ~4-12 frames depending on swipe speed.
                    let decay = if step_sr >= 20.0 {
                        (0.45 * step_sr)
                            .max((off_mag * 0.18).min(220.0))
                            .min(off_mag)
                    } else {
                        (off_mag * 0.06).min(40.0).min(off_mag)
                    };
                    let scale = ((off_mag - decay) / off_mag).max(0.0);
                    let mut new_ox = round_i32(ox * scale);
                    let mut new_oy = round_i32(oy * scale);
                    if new_ox.abs() <= 2 && new_oy.abs() <= 2 {
                        new_ox = 0;
                        new_oy = 0;
                    }
                    // Convex-hull zero-overshoot clamp: `out` stays inside `[min(last, in), max(last, in)]`.
                    let raw_out_x = in_x - new_ox;
                    let raw_out_y = in_y - new_oy;
                    let lo_x = self.last_x.min(in_x);
                    let hi_x = self.last_x.max(in_x);
                    let lo_y = self.last_y.min(in_y);
                    let hi_y = self.last_y.max(in_y);
                    let clamped_x = raw_out_x.clamp(lo_x, hi_x).clamp(0, MAX_X);
                    let clamped_y = raw_out_y.clamp(lo_y, hi_y).clamp(0, MAX_Y);
                    self.offset_x = in_x - clamped_x;
                    self.offset_y = in_y - clamped_y;
                    self.last_x = clamped_x;
                    self.last_y = clamped_y;
                    return (self.last_x, self.last_y);
                }
                self.offset_x = 0;
                self.offset_y = 0;
            }
            self.last_x = in_x.clamp(0, MAX_X);
            self.last_y = in_y.clamp(0, MAX_Y);
            return (self.last_x, self.last_y);
        }

        let adj_x = in_x - self.offset_x;
        let adj_y = in_y - self.offset_y;
        let dx = adj_x - self.last_x;
        let dy = adj_y - self.last_y;
        let dist = sqrt_f32((dx as f32) * (dx as f32) + (dy as f32) * (dy as f32));

        if dist <= lock_dis as f32 {
            return (self.last_x, self.last_y);
        }

        let (out_x, out_y) = if self.is_first_locked {
            // Cap initial breakout advance to actual single-frame travel `step_sr` so
            // tightening `lock_dis` (initial -> post-stable or early-breakout) never
            // produces a step-jump spike; any residual folds into `offset` for smooth catch-up.
            let raw_excess = (dist - lock_dis as f32).max(0.0);
            let advance = raw_excess.min(step_sr.max(50.0));
            let frac = (advance / dist).clamp(0.0, 1.0);
            let ox = self.last_x + round_i32(frac * dx as f32);
            let oy = self.last_y + round_i32(frac * dy as f32);
            self.is_first_locked = false;
            self.offset_x = in_x - ox;
            self.offset_y = in_y - oy;
            (ox, oy)
        } else {
            let r = (lock_dis as f32) / dist;
            let ox = adj_x - round_i32(r * dx as f32);
            let oy = adj_y - round_i32(r * dy as f32);
            self.offset_x = (self.offset_x * 3) / 4;
            self.offset_y = (self.offset_y * 3) / 4;
            (ox, oy)
        };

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
    pub peak_max: i32,
    pub peak_drop_streak: u8,
    pub peel_latched: bool,
    pub peel_steady_frames: u8,
    pub pre_peel_speed: f32,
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
    pub still_anchor_x: i32,
    pub still_anchor_y: i32,
    pub lock_anchor_x: i32,
    pub lock_anchor_y: i32,
    pub coh_start_x: i32,
    pub coh_start_y: i32,
    pub coh_path_sr: f32,
    pub prev_step_dx: f32,
    pub prev_step_dy: f32,
    pub prev_step_len: f32,
    pub coherent_steps: u8,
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
            peak_max: 0,
            peak_drop_streak: 0,
            peel_latched: false,
            peel_steady_frames: 0,
            pre_peel_speed: 0.0,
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
            still_anchor_x: 0,
            still_anchor_y: 0,
            lock_anchor_x: 0,
            lock_anchor_y: 0,
            coh_start_x: 0,
            coh_start_y: 0,
            coh_path_sr: 0.0,
            prev_step_dx: 0.0,
            prev_step_dy: 0.0,
            prev_step_len: 0.0,
            coherent_steps: 0,
            down_ts_us: 0,
            jitter: JitterState {
                is_first_locked: true,
                last_x: 0,
                last_y: 0,
                prev_in_x: 0,
                prev_in_y: 0,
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
        self.peak_max = cand.peak_val;
        self.peak_drop_streak = 0;
        self.peel_latched = false;
        self.peel_steady_frames = 0;
        self.pre_peel_speed = 0.0;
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
        self.still_anchor_x = cand.x;
        self.still_anchor_y = cand.y;
        self.lock_anchor_x = cand.x;
        self.lock_anchor_y = cand.y;
        self.coh_start_x = cand.x;
        self.coh_start_y = cand.y;
        self.coh_path_sr = 0.0;
        self.prev_step_dx = 0.0;
        self.prev_step_dy = 0.0;
        self.prev_step_len = 0.0;
        self.coherent_steps = 0;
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
/// Base delay is `cfg.skip_first_frame_num` frames (`1` by default = `4.17 ms` @ 240 Hz),
/// bypassed to `0` frames on mature interior core landings (`area >= 8 && peak_val > 420`,
/// or compact high-pressure core `area >= 7 && peak_val >= 520`), mature approaching cores
/// (`area >= 8 && peak_val > 420 && prev_peak_diff > peak_val/3`), or single-finger edge
/// gestures (`is_edge && peak_val >= 360`). Thin/angled grazing landings hold 1 frame
/// (`4.17 ms`) so `ACTION_DOWN` anchors on the settled finger core.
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

    let mature_core = cand.area > CENTER_FAST_AREA && cand.peak_val > CENTER_FAST_PEAK;
    let sharp_core = cand.area >= CENTER_FAST_AREA && cand.peak_val >= CENTER_SHARP_CORE_PEAK;
    let strong_interior = (mature_core || sharp_core)
        && dc < CENTER_FAST_CHANNEL
        && dr >= 2
        && dc >= 2;
    let edge_gesture = single_finger && cand.is_edge && cand.peak_val >= EDGE_FAST_PEAK;
    let approaching = single_finger
        && cand.area > CENTER_FAST_AREA
        && cand.peak_val > CENTER_FAST_PEAK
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
                let slot = &mut self.slots[si];
                slot.jitter.reset(slot.raw_x, slot.raw_y);
                slot.peak_max = slot.peak_val;
                slot.peak_drop_streak = 0;
                slot.peel_latched = false;
                slot.peel_steady_frames = 0;
                slot.pre_peel_speed = 0.0;
                slot.still_anchor_x = slot.raw_x;
                slot.still_anchor_y = slot.raw_y;
                slot.still_frames = 0;
                slot.lock_anchor_x = slot.raw_x;
                slot.lock_anchor_y = slot.raw_y;
                slot.coh_start_x = slot.raw_x;
                slot.coh_start_y = slot.raw_y;
                slot.coh_path_sr = 0.0;
                slot.prev_step_dx = 0.0;
                slot.prev_step_dy = 0.0;
                slot.prev_step_len = 0.0;
                slot.coherent_steps = 0;
            } else if st == STATUS_MOVE {
                move_mask[si] = u32::MAX;
                any_move = true;
            }
        }

        let mut pred_x_px = raw_x_px;
        let mut pred_y_px = raw_y_px;
        if any_move {
            // Unified Pure-Hardware 1:1 DSP across all apps and games (zero game/daily split).
            step_filter_predict_soa(
                &mut self.filter_soa,
                &raw_x_px,
                &raw_y_px,
                &move_mask,
                dt * 0.001,
                &UNIFIED_1TO1_PROFILE,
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
        let still_need = round_i32(UNIFIED_STILL_MS / dt).clamp(6, 24) as u16;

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
                // Freeze ACTION_UP at the last filtered position when still tap-locked,
                // peeling off from stationary/slow motion, or within `up_jitter_lock_dis`
                // (30 px) so finger peel-off never teleports ACTION_UP across touchSlop
                // or injects phantom fling velocity.
                let rx = self.slots[si].raw_x;
                let ry = self.slots[si].raw_y;
                let lx = self.slots[si].filt_x;
                let ly = self.slots[si].filt_y;
                let udx = (rx - lx) as i64;
                let udy = (ry - ly) as i64;
                let up_lock = (cfg.up_jitter_lock_dis.max(30) as i64) * 100;
                let peel_freeze_up = self.slots[si].peel_latched
                    && self.slots[si].pre_peel_speed < PEEL_FLICK_SPEED_PX_S;
                if self.slots[si].jitter.is_first_locked
                    || peel_freeze_up
                    || (udx * udx + udy * udy) <= up_lock * up_lock
                {
                    (lx, ly)
                } else {
                    self.slots[si].filt_x = rx;
                    self.slots[si].filt_y = ry;
                    (rx, ry)
                }
            } else if st == STATUS_MOVE {
                let px = round_i32(pred_x_px[si] * 100.0).clamp(0, MAX_X);
                let py = round_i32(pred_y_px[si] * 100.0).clamp(0, MAX_Y);
                let oe_speed = self.filter_soa.oe_speed_filt[si];

                // Multi-frame 240 Hz peel-off detector with sliding peak envelope.
                let mut tentative_peel = false;
                if self.slots[si].hold_frames >= 2 && self.slots[si].prev_peak_val > 0 {
                    let s = &mut self.slots[si];
                    let single_frame_drop_25 =
                        s.peak_val * 4 < s.prev_peak_val * 3 && s.area <= s.prev_area;
                    let dropping_4pct =
                        s.peak_val * 100 <= s.prev_peak_val * 96 && s.area <= s.prev_area;
                    let dropping_12pct =
                        s.peak_val * 100 <= s.prev_peak_val * 88 && s.area <= s.prev_area;
                    let pressing_back_down =
                        s.peak_val * 100 > s.prev_peak_val * 104 || s.area > s.prev_area;

                    if dropping_4pct {
                        if s.peak_drop_streak == 0 {
                            s.pre_peel_speed = oe_speed;
                        }
                        s.peak_drop_streak = s.peak_drop_streak.saturating_add(1);
                        s.peel_steady_frames = 0;
                    } else if pressing_back_down {
                        s.peak_drop_streak = 0;
                        s.peel_latched = false;
                        s.peel_steady_frames = 0;
                        if s.peak_val > s.peak_max {
                            s.peak_max = s.peak_val;
                        }
                    } else if s.peel_latched {
                        s.peel_steady_frames = s.peel_steady_frames.saturating_add(1);
                        if s.peel_steady_frames >= PEEL_UNLATCH_STEADY_FRAMES {
                            s.peel_latched = false;
                            s.peak_drop_streak = 0;
                            s.peel_steady_frames = 0;
                            s.peak_max = s.peak_val;
                        }
                    } else {
                        s.peak_drop_streak = 0;
                        if s.peak_val >= s.peak_max {
                            s.peak_max = s.peak_val;
                        } else {
                            // Gently relax peak_max during steady lighter pressure so long
                            // drags never arm a false peel-off.
                            let diff = s.peak_max - s.peak_val;
                            s.peak_max -= (diff / 12).max(1);
                        }
                    }

                    let multi_frame_peel = s.peak_drop_streak >= 2
                        && s.peak_max > 0
                        && s.peak_val * 100 <= s.peak_max * 82
                        && s.area <= s.prev_area;

                    if single_frame_drop_25 || multi_frame_peel {
                        if !s.peel_latched && s.peak_drop_streak <= 1 {
                            s.pre_peel_speed = oe_speed;
                        }
                        s.peel_latched = true;
                        s.peel_steady_frames = 0;
                    } else if s.peak_drop_streak == 1
                        && dropping_12pct
                        && s.pre_peel_speed < PEEL_FLICK_SPEED_PX_S
                    {
                        tentative_peel = true;
                    }
                }

                let is_locked = self.slots[si].jitter.is_first_locked;
                let peel_freeze = self.slots[si].peel_latched
                    && (is_locked || self.slots[si].pre_peel_speed < PEEL_FLICK_SPEED_PX_S);
                let slow_up = self.slots[si].up_pending_frames > 0 || peel_freeze;

                let area = self.slots[si].area;
                let major = self.slots[si].major;
                let minor = self.slots[si].minor;
                let cov_kappa = self.slots[si].cov_kappa_milli;
                let hold_frames = self.slots[si].hold_frames;

                // Deformation-gated directional-coherence tracker while tap-locked:
                // distinguishes Z-axis pad flattening/roll (deforming or decelerating) from
                // intentional straight swipe/scroll/micro-drag (steady contact + aligned steps).
                let mut early_breakout = false;
                if is_locked {
                    let s = &mut self.slots[si];
                    let tilted = cov_kappa >= UNIFIED_TILT_KAPPA_MILLI
                        || (minor > 0 && major * 10 >= minor * 16);
                    // Electrostatic flux conservation distinguishes Z-axis pad flattening
                    // from steady lateral glide across discrete 18x39 electrodes:
                    // sliding onto an inter-electrode saddle can tick `area` +1..+2 on
                    // symmetric leading nodes while `peak_val` dips, whereas true landing
                    // compression increases `area` with non-decreasing/surging `peak_val`.
                    let deforming_land = (s.prev_peak_val > 0
                        && s.peak_val * 100 > s.prev_peak_val * 108)
                        || (s.area >= s.prev_area + 2 && s.peak_val >= s.prev_peak_val)
                        || (s.area > s.prev_area && s.peak_val > s.prev_peak_val + 20);
                    let (coh_req, speed_req) = if area >= UNIFIED_THUMB_AREA_THD {
                        (COH_THUMB_STEPS, COH_THUMB_SPEED_PX_S)
                    } else if area >= UNIFIED_MEDIUM_AREA_THD || tilted {
                        (COH_MED_STEPS, COH_MED_SPEED_PX_S)
                    } else {
                        (COH_TIP_STEPS, COH_TIP_SPEED_PX_S)
                    };

                    let step_dx = (s.raw_x - s.prev_x) as f32;
                    let step_dy = (s.raw_y - s.prev_y) as f32;
                    let step_len = sqrt_f32(step_dx * step_dx + step_dy * step_dy);
                    let inst_speed_px_s = (step_len * 0.01) / (dt * 0.001);

                    if deforming_land || slow_up || tentative_peel {
                        s.coherent_steps = 0;
                        s.coh_path_sr = 0.0;
                        s.prev_step_len = 0.0;
                    } else if inst_speed_px_s >= speed_req && step_len > 1.0 {
                        let not_decel = s.prev_step_len <= 1.0
                            || step_len >= s.prev_step_len * COH_MIN_DECEL_RATIO;
                        let aligned_prev = if s.coherent_steps == 0 || s.prev_step_len <= 1.0 {
                            true
                        } else {
                            (step_dx * s.prev_step_dx + step_dy * s.prev_step_dy)
                                >= COH_MIN_COS * step_len * s.prev_step_len
                        };
                        let net_dx = (s.raw_x - s.lock_anchor_x) as f32;
                        let net_dy = (s.raw_y - s.lock_anchor_y) as f32;
                        let net_dist = sqrt_f32(net_dx * net_dx + net_dy * net_dy);
                        let aligned_net = if net_dist <= 100.0 {
                            true
                        } else {
                            (step_dx * net_dx + step_dy * net_dy)
                                >= COH_MIN_COS * step_len * net_dist
                        };

                        if not_decel && aligned_prev && aligned_net {
                            if s.coherent_steps == 0 {
                                s.coh_start_x = s.prev_x;
                                s.coh_start_y = s.prev_y;
                                s.coh_path_sr = step_len;
                            } else {
                                s.coh_path_sr += step_len;
                            }
                            s.coherent_steps = s.coherent_steps.saturating_add(1);
                        } else {
                            s.coherent_steps = 0;
                            s.coh_path_sr = 0.0;
                        }
                        s.prev_step_dx = step_dx;
                        s.prev_step_dy = step_dy;
                        s.prev_step_len = step_len;

                        if s.coherent_steps >= coh_req && s.coh_path_sr > 1.0 {
                            let cdx = (s.raw_x - s.coh_start_x) as f32;
                            let cdy = (s.raw_y - s.coh_start_y) as f32;
                            let coh_net = sqrt_f32(cdx * cdx + cdy * cdy);
                            if coh_net >= s.coh_path_sr * COH_MIN_STRAIGHTNESS {
                                early_breakout = true;
                            }
                        }
                    } else {
                        s.coherent_steps = 0;
                        s.coh_path_sr = 0.0;
                        s.prev_step_len = 0.0;
                    }
                }

                // Windowed-anchor stillness detector (~80 ms strictly inside min(0.75 * lock_dis, 6 px)):
                // bounds true net drift velocity while remaining 100% immune to zero-mean 240 Hz
                // alternating noise spikes. Never fires mid-drag during slow micro-drags, and
                // reliably re-arms the post-stable deadzone < 0.1 s after stopping.
                if !slow_up && !tentative_peel && !self.slots[si].jitter.is_first_locked {
                    let lock_sr = self.slots[si].jitter.stationary_lock_dis(
                        area,
                        major,
                        minor,
                        cov_kappa,
                        hold_frames,
                        cfg,
                    );
                    let r_still = (((lock_sr as i64) * 3) / 4).min(UNIFIED_STILL_MAX_RADIUS_SR);
                    let adx = (px - self.slots[si].still_anchor_x) as i64;
                    let ady = (py - self.slots[si].still_anchor_y) as i64;
                    if (adx * adx + ady * ady) <= r_still * r_still {
                        self.slots[si].still_frames =
                            self.slots[si].still_frames.saturating_add(1);
                        if self.slots[si].still_frames >= still_need {
                            let lx = self.slots[si].jitter.last_x;
                            let ly = self.slots[si].jitter.last_y;
                            let s = &mut self.slots[si];
                            s.jitter.reset(lx, ly);
                            s.still_anchor_x = lx;
                            s.still_anchor_y = ly;
                            s.still_frames = 0;
                            s.lock_anchor_x = lx;
                            s.lock_anchor_y = ly;
                            s.coh_start_x = lx;
                            s.coh_start_y = ly;
                            s.coh_path_sr = 0.0;
                            s.prev_step_len = 0.0;
                            s.coherent_steps = 0;
                        }
                    } else {
                        self.slots[si].still_anchor_x = px;
                        self.slots[si].still_anchor_y = py;
                        self.slots[si].still_frames = 0;
                    }
                } else {
                    self.slots[si].still_anchor_x = px;
                    self.slots[si].still_anchor_y = py;
                    self.slots[si].still_frames = 0;
                }

                let (jx, jy) = self.slots[si].jitter.filter(
                    px,
                    py,
                    area,
                    major,
                    minor,
                    cov_kappa,
                    hold_frames,
                    slow_up,
                    tentative_peel,
                    early_breakout,
                    cfg,
                );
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
                let hold_min_frames: u32 = (cfg.ic_report_rate_hz.max(60) / 3) as u32;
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

        // Frame 0: Weak 1-frame noise spike (peak=340 > touch_down=300, area=3 <= 4).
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

        // Frame 2: Strong genuine touch (peak=550 > 420, area=7 > 6) -> zero-delay fast path.
        cands[0] = make_cand(60_000, 130_000, 550, 7, 8, 18);
        let cnt2 = tracker.process_frame(&cands, 1, &cfg, 4.167, 8334, &mut out);
        assert_eq!(cnt2, 1, "strong touch should bypass down-debounce immediately");
        assert_eq!(out[0].status, STATUS_DOWN);

        // Soft grazing rim (`area = 4..7`, `peak <= 420`) waits 1 frame (4.17 ms @ 240 Hz)
        // even with `prev_peak_diff` so angled landings anchor ACTION_DOWN on the finger core.
        tracker.reset();
        cands[0] = make_cand(60_000, 130_000, 360, 4, 8, 18);
        cands[0].prev_peak_diff = 140;
        let cnt_rim = tracker.process_frame(&cands, 1, &cfg, 4.167, 10000, &mut out);
        assert_eq!(cnt_rim, 0, "4-node grazing rim must wait 1 frame");

        tracker.reset();
        cands[0] = make_cand(60_000, 130_000, 360, 5, 8, 18);
        cands[0].prev_peak_diff = 140;
        let cnt_graze = tracker.process_frame(&cands, 1, &cfg, 4.167, 12500, &mut out);
        assert_eq!(cnt_graze, 0, "5-node grazing landing (peak=360 <= 420) must wait 1 frame");

        // Mature approaching finger core (`area >= 8`, `peak > 420`, `prev_peak_diff > peak_val/3`)
        // emits immediate 0-frame ACTION_DOWN.
        tracker.reset();
        cands[0] = make_cand(60_000, 130_000, 450, 8, 8, 18);
        cands[0].prev_peak_diff = 180;
        let cnt3 = tracker.process_frame(&cands, 1, &cfg, 4.167, 16667, &mut out);
        assert_eq!(cnt3, 1, "mature approaching finger core must emit immediate DOWN on frame 0");
        assert_eq!(out[0].status, STATUS_DOWN);
    }

    #[test]
    fn test_unified_stationary_jitter_lock_and_immediate_breakout() {
        for game_mode in [false, true] {
            let mut cfg = AlgConfig::for_csot();
            cfg.game_mode = game_mode;
            let mut tracker = TrackerState::new();
            let mut out = [TrackedFinger::default(); MAX_FINGERS];
            let mut cands = [TouchCandidate::default(); MAX_SLOTS];

            // Sharp fingertip (`area = 9 < 12`, non-tilted): 4.0 px stationary lock.
            cands[0] = make_cand(60_000, 130_000, 550, 9, 8, 18);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out);
            assert_eq!(cnt, 1);
            let anchor_x = out[0].x;
            let anchor_y = out[0].y;

            // Capacitive tremor (±2.5 px = ±250 sr, radial 3.54 px <= 4.0 px) stays 100% locked.
            for f in 1..15u64 {
                let jitter = if f % 2 == 0 { 250 } else { -250 };
                cands[0] = make_cand(60_000 + jitter, 130_000 - jitter, 550, 9, 8, 18);
                let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4167, &mut out);
                assert_eq!(cnt, 1);
                assert_eq!(out[0].x, anchor_x, "game_mode={game_mode}: stationary X tremor must stay locked");
                assert_eq!(out[0].y, anchor_y, "game_mode={game_mode}: stationary Y tremor must stay locked");
            }

            // Moving > lock radius breaks out cleanly and converges smoothly to 1:1 (zero overshoot).
            for step in 1..=20 {
                cands[0] = make_cand(60_000 + step * 500, 130_000, 550, 9, 8, 18);
                let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, (15 + step as u64) * 4167, &mut out);
                assert_eq!(cnt, 1);
                assert!(out[0].x <= 60_000 + step * 500, "game_mode={game_mode}: zero overshoot violated");
            }
            assert!(
                out[0].x >= 60_000 + 9_900 && out[0].x <= 60_000 + 10_000,
                "game_mode={game_mode}: expected near-raw 1:1 tracking (<= 1.0 px lag, 0 overshoot), got {}",
                out[0].x
            );
        }

        // Verify Daily UI vs Game Mode initial & post-stable deadzone tiers directly on JitterState:
        // Daily UI initial (< 14): 18 / 22 / 34 px; post-stable (>= 14): 8 / 10 / 12 px.
        let mut cfg = AlgConfig::for_tianma();
        let mut js = JitterState::default();
        js.reset(50_000, 100_000);
        assert_eq!(js.stationary_lock_dis(9, 95, 70, 1_500, 2, &cfg), 1_800); // UI initial sharp tip
        assert_eq!(js.stationary_lock_dis(9, 155, 85, 1_800, 2, &cfg), 2_200); // UI initial tilted
        assert_eq!(js.stationary_lock_dis(14, 110, 90, 1_500, 2, &cfg), 2_200); // UI initial medium
        assert_eq!(js.stationary_lock_dis(22, 145, 100, 2_000, 2, &cfg), 3_400); // UI initial flat thumb
        assert_eq!(js.stationary_lock_dis(9, 95, 70, 1_500, 14, &cfg), 800); // UI post-stable tip
        assert_eq!(js.stationary_lock_dis(14, 110, 90, 1_500, 14, &cfg), 1_000); // UI post-stable med
        assert_eq!(js.stationary_lock_dis(22, 145, 100, 2_000, 14, &cfg), 1_200); // UI post-stable thumb

        // Game Mode initial (< 8): 12 / 15 / 22 px; post-stable (>= 8): 5 / 6 / 8 px.
        cfg.game_mode = true;
        assert_eq!(js.stationary_lock_dis(9, 95, 70, 1_500, 2, &cfg), 1_200); // Game initial tip
        assert_eq!(js.stationary_lock_dis(9, 155, 85, 1_800, 2, &cfg), 1_500); // Game initial tilted
        assert_eq!(js.stationary_lock_dis(14, 110, 90, 1_500, 2, &cfg), 1_500); // Game initial med
        assert_eq!(js.stationary_lock_dis(22, 145, 100, 2_000, 2, &cfg), 2_200); // Game initial thumb
        assert_eq!(js.stationary_lock_dis(9, 95, 70, 1_500, 8, &cfg), 500); // Game post-stable tip
        assert_eq!(js.stationary_lock_dis(14, 110, 90, 1_500, 8, &cfg), 600); // Game post-stable med
        assert_eq!(js.stationary_lock_dis(22, 145, 100, 2_000, 8, &cfg), 800); // Game post-stable thumb
    }

    #[test]
    fn test_unified_one_to_one_tracking_identical_across_daily_and_game() {
        // Daily UI vs Game Mode separation at breakout, converging to identical pure-hardware
        // 240 Hz 1:1 tracking (<= 0.65 px steady lag, exact 0.0000 px overshoot) once moving.
        for speed_px_per_s in [300.0f32, 600.0f32, 3000.0f32] {
            let mut cfg_daily = AlgConfig::for_tianma();
            cfg_daily.game_mode = false;
            let mut cfg_game = AlgConfig::for_tianma();
            cfg_game.game_mode = true;

            let mut t_daily = TrackerState::new();
            let mut t_game = TrackerState::new();
            let mut out_daily = [TrackedFinger::default(); MAX_FINGERS];
            let mut out_game = [TrackedFinger::default(); MAX_FINGERS];
            let mut cands = [TouchCandidate::default(); MAX_SLOTS];

            let start_y = 100_000;
            let step_sr = round_i32((speed_px_per_s / 240.0) * 100.0);

            cands[0] = make_cand(60_000, start_y, 600, 26, 8, 18); // flat thumb area >= 18
            let cnt0 = t_daily.process_frame(&cands, 1, &cfg_daily, 4.167, 0, &mut out_daily);
            let cnt0_g = t_game.process_frame(&cands, 1, &cfg_game, 4.167, 0, &mut out_game);
            assert_eq!(cnt0, 1);
            assert_eq!(cnt0_g, 1);
            assert_eq!(out_daily[0].y, start_y);
            assert_eq!(out_game[0].y, start_y);

            for frame in 1..=45i32 {
                let raw_y = start_y + frame * step_sr;
                cands[0] = make_cand(60_000, raw_y, 600, 26, 8, 18);
                let cnt = t_daily.process_frame(
                    &cands,
                    1,
                    &cfg_daily,
                    4.167,
                    (frame as u64) * 4_167,
                    &mut out_daily,
                );
                let cnt_g = t_game.process_frame(
                    &cands,
                    1,
                    &cfg_game,
                    4.167,
                    (frame as u64) * 4_167,
                    &mut out_game,
                );
                assert_eq!(cnt, 1);
                assert_eq!(cnt_g, 1);
                // Game mode breaks out sooner than or equal to daily UI.
                assert!(
                    out_game[0].y >= out_daily[0].y,
                    "speed {speed_px_per_s} frame {frame}: game mode must be >= daily UI responsiveness"
                );
                assert!(
                    out_daily[0].y <= raw_y && out_game[0].y <= raw_y,
                    "speed {speed_px_per_s} frame {frame}: zero overshoot violated raw={raw_y} daily={} game={}",
                    out_daily[0].y,
                    out_game[0].y
                );
                if frame >= 30 {
                    assert_eq!(
                        out_daily[0].y, out_game[0].y,
                        "speed {speed_px_per_s} frame {frame}: once moving, daily & game must track bit-identically 1:1"
                    );
                    let err_px = ((raw_y - out_daily[0].y).abs() as f32) * 0.01;
                    assert!(
                        err_px <= 0.65,
                        "speed {speed_px_per_s} frame {frame}: expected <= 0.65 px steady lag, got {err_px:.3} px"
                    );
                }
            }
        }
    }

    #[test]
    fn test_static_flat_thumb_stays_locked_within_noise_floor() {
        let cfg = AlgConfig::for_tianma();
        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];

        let anchor_x = 53_800;
        let anchor_y = 162_000;
        // Flat thumb (`area = 24 >= UNIFIED_THUMB_AREA_THD`): 8.0 px stationary lock.
        cands[0] = make_cand(anchor_x, anchor_y, 600, 24, 8, 18);
        let cnt0 = tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out);
        assert_eq!(cnt0, 1);
        assert_eq!(out[0].status, STATUS_DOWN);

        // Flat-thumb pad settling + capacitive tremor (±5.0 px in X/Y -> radial <= 7.07 px <= 8.0 px)
        // must remain 100% locked.
        for f in 1..=60u64 {
            let jx = match f % 4 {
                0 => 480,
                1 => -450,
                2 => 500,
                _ => -470,
            };
            let jy = if f % 2 == 0 { 490 } else { -460 };
            cands[0] = make_cand(anchor_x + jx, anchor_y + jy, 220, 24, 8, 18);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4_167, &mut out);
            assert_eq!(cnt, 1);
            assert_eq!(out[0].x, anchor_x, "frame {f}: static flat thumb X drifted");
            assert_eq!(out[0].y, anchor_y, "frame {f}: static flat thumb Y drifted");
        }
    }

    #[test]
    fn test_post_drag_hold_rearms_stationary_lock() {
        let cfg = AlgConfig::for_tianma();
        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];

        // Full thumb (`area = 20 >= 18`): hold -> slow micro-drag (~180 px/s) -> stop & hold still
        // with ±2.5 px sensor tremor; windowed stillness re-lock must NEVER fire mid-drag and MUST
        // re-arm within ~100 ms of stopping!
        let mut x = 50_000;
        let y = 120_000;
        cands[0] = make_cand(x, y, 600, 20, 7, 16);
        let cnt0 = tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out);
        assert_eq!(cnt0, 1);
        assert_eq!(out[0].status, STATUS_DOWN);

        // Slow micro-drag right at ~240 px/s (+1.0 px/frame @ 240 Hz) for 100 frames (100 px = ~5.6 mm).
        let mut prev_out_x = out[0].x;
        for f in 1..=100u64 {
            x += 100;
            cands[0] = make_cand(x, y, 600, 20, 7, 16);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4_167, &mut out);
            assert_eq!(cnt, 1);
            if f > 25 {
                assert!(
                    out[0].x >= prev_out_x,
                    "frame {f}: slow micro-drag must advance smoothly without mid-drag re-lock"
                );
            }
            prev_out_x = out[0].x;
        }
        assert!(
            out[0].x >= x - 200,
            "slow micro-drag must arrive within 2 px of target: raw={x} out={}",
            out[0].x
        );

        // Stop and hold for 80 frames (~333 ms) with ±2.5 px realistic thumb tremor.
        // Windowed anchor stillness re-arms by ~frame 135 (< 150 ms after stop).
        let hold_x = x;
        let mut settled_x = 0;
        let mut settled_y = 0;
        for f in 101..=180u64 {
            let tx = if f % 2 == 0 { 250 } else { -250 };
            let ty = if f % 3 == 0 { 220 } else { -220 };
            cands[0] = make_cand(hold_x + tx, y + ty, 580, 20, 7, 16);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4_167, &mut out);
            assert_eq!(cnt, 1);
            if f == 145 {
                settled_x = out[0].x;
                settled_y = out[0].y;
            } else if f > 145 {
                assert_eq!(
                    out[0].x, settled_x,
                    "frame {f}: post-drag held thumb X jittered after re-lock"
                );
                assert_eq!(
                    out[0].y, settled_y,
                    "frame {f}: post-drag held thumb Y jittered after re-lock"
                );
            }
        }
    }

    #[test]
    fn test_unified_1to1_zero_overshoot_flick_stop_reversal_and_raw_bypass() {
        // 1. All TouchProfile variants map to UNIFIED_1TO1_PROFILE with dt_max == 0.0
        for profile in [TouchProfile::Balanced, TouchProfile::Fps, TouchProfile::Moba] {
            assert_eq!(*profile.params(), UNIFIED_1TO1_PROFILE);
            assert_eq!(profile.params().dt_max, 0.0);
        }

        // 2. 3000 px/s flick -> instant dead-stop at 240 Hz: mathematically 0.0000 px overshoot
        let stop_x = 725.0f32;
        let y = 1200.0f32;
        {
            let mut soa = FilterPredictorSoA::new();
            soa.reset_slot(0, 100.0, y);

            let mut rx = [0.0f32; MAX_SLOTS];
            let mut ry = [0.0f32; MAX_SLOTS];
            let mut ox = [0.0f32; MAX_SLOTS];
            let mut oy = [0.0f32; MAX_SLOTS];
            let mut mask = [0u32; MAX_SLOTS];
            mask[0] = u32::MAX;
            ry[0] = y;

            // 50 frames at 3000 px/s (+12.5 px per 240 Hz frame: 100 -> 725 px)
            for i in 1..=50 {
                rx[0] = 100.0 + (i as f32) * 12.5;
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    &UNIFIED_1TO1_PROFILE,
                    &mut ox,
                    &mut oy,
                );
                assert!(ox[0] <= rx[0], "step {i}: filtered output must never exceed raw ramp");
            }
            // Verify ultra-low tracking lag at 3000 px/s (<= 0.45 px / 0.15 ms)
            assert!(
                (stop_x - ox[0]) <= 0.45,
                "3000 px/s lag must be <= 0.45 px, got {}",
                stop_x - ox[0]
            );

            // Instant dead-stop at 725.0 px for 15 frames: EXACT 0.0000 px overshoot!
            rx[0] = stop_x;
            for f in 0..15 {
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    &UNIFIED_1TO1_PROFILE,
                    &mut ox,
                    &mut oy,
                );
                assert!(
                    ox[0] <= stop_x,
                    "dead-stop frame {f}: overshoot must be 0.0 px, got {}",
                    ox[0] - stop_x
                );
            }

            // 100% raw bypass when move_mask[0] == 0 (STATUS_DOWN / STATUS_UP)
            mask[0] = 0;
            rx[0] = 733.75;
            ry[0] = 1211.25;
            step_filter_predict_soa(
                &mut soa,
                &rx,
                &ry,
                &mask,
                DT_240HZ,
                &UNIFIED_1TO1_PROFILE,
                &mut ox,
                &mut oy,
            );
            assert_eq!(ox[0], 733.75, "STATUS_DOWN/UP raw bypass X");
            assert_eq!(oy[0], 1211.25, "STATUS_DOWN/UP raw bypass Y");
        }

        // 3. 3000 px/s immediate 180-degree reversal: exact 0.0000 px apex overshoot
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

            let apex_x = 600.0f32;
            for step in 1..=40 {
                rx[0] = 100.0 + (step as f32) * 12.5; // reaches 600.0 at step 40
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    &UNIFIED_1TO1_PROFILE,
                    &mut ox,
                    &mut oy,
                );
            }
            for step in 1..=10 {
                rx[0] = apex_x - (step as f32) * 12.5;
                step_filter_predict_soa(
                    &mut soa,
                    &rx,
                    &ry,
                    &mask,
                    DT_240HZ,
                    &UNIFIED_1TO1_PROFILE,
                    &mut ox,
                    &mut oy,
                );
                assert!(
                    ox[0] <= apex_x,
                    "180-deg reversal step {step}: apex overshoot must be 0.0 px, got {}",
                    ox[0] - apex_x
                );
            }
        }

        // 4. TrackerState ACTION_DOWN raw bypass + tap peel-off ACTION_UP stability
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

        // Stationary tap lift-off must stay locked at exact anchor (zero peel-off drift)
        let cnt_up = tracker.process_frame(&cands, 0, &cfg, 4.167, 4_167, &mut out);
        assert_eq!(cnt_up, 1);
        assert_eq!(out[0].status, STATUS_UP);
        assert_eq!(out[0].x, 42_345, "tap ACTION_UP must stay anchored");
        assert_eq!(out[0].y, 111_222, "tap ACTION_UP must stay anchored");
    }

    #[test]
    fn test_angled_fingertip_landing_zero_net_output() {
        let cfg = AlgConfig::for_tianma();
        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];

        // Part A: Grazing angled edge on frame 0 (area=5, peak=360, prev_peak_diff=150)
        // followed by core impact 18 px away on frame 1 -> frame 0 is held 1 frame (4.17 ms)
        // so ACTION_DOWN anchors directly on the core with 0 px landing drift.
        cands[0] = make_cand(60_000, 130_000, 360, 5, 8, 18);
        cands[0].prev_peak_diff = 150;
        let cnt0 = tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out);
        assert_eq!(cnt0, 0, "grazing rim must wait 1 frame before anchoring ACTION_DOWN");

        cands[0] = make_cand(61_800, 130_000, 540, 10, 8, 18);
        let cnt1 = tracker.process_frame(&cands, 1, &cfg, 4.167, 4_167, &mut out);
        assert_eq!(cnt1, 1);
        assert_eq!(out[0].status, STATUS_DOWN);
        assert_eq!(out[0].x, 61_800, "ACTION_DOWN must anchor on settled finger core");

        // Subsequent pad flattening (+15 px while area/peak expand) must produce 0 px net movement.
        let expand_seq: &[(i32, i32, i32)] = &[
            (62_300, 580, 11),
            (62_800, 620, 13),
            (63_100, 650, 14),
            (63_300, 660, 14),
            (63_300, 660, 14),
        ];
        for (i, &(x, peak, area)) in expand_seq.iter().enumerate() {
            cands[0] = make_cand(x, 130_000, peak, area, 8, 18);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, (i as u64 + 2) * 4_167, &mut out);
            assert_eq!(cnt, 1);
            assert_eq!(out[0].x, 61_800, "pad expansion frame {i} must stay 0 px drift");
            assert_eq!(out[0].y, 130_000);
        }
        let cnt_up = tracker.process_frame(&cands, 0, &cfg, 4.167, 40_000, &mut out);
        assert_eq!(cnt_up, 1);
        assert_eq!(out[0].status, STATUS_UP);
        assert_eq!(out[0].x, 61_800, "angled tap ACTION_UP must report 0 px net drift");

        // Part B: Mature angled landing (`area=8, peak=450`) that immediately expands
        // +21 px across frames 1..5 (`deforming_land` blocks early breakout, full 22 px lock holds).
        tracker.reset();
        cands[0] = make_cand(50_000, 120_000, 450, 8, 7, 16);
        cands[0].cov_kappa_milli = 2_600;
        let c0 = tracker.process_frame(&cands, 1, &cfg, 4.167, 100_000, &mut out);
        assert_eq!(c0, 1);
        assert_eq!(out[0].status, STATUS_DOWN);
        let anchor_x = out[0].x;
        let land_jump: &[(i32, i32, i32)] = &[
            (50_500, 510, 10),
            (51_100, 570, 12),
            (51_600, 620, 14),
            (52_000, 660, 15),
            (52_100, 670, 15), // +21.0 px total flattening shift
        ];
        for (i, &(x, peak, area)) in land_jump.iter().enumerate() {
            cands[0] = make_cand(x, 120_000, peak, area, 7, 16);
            cands[0].cov_kappa_milli = 2_600;
            let c = tracker.process_frame(&cands, 1, &cfg, 4.167, 100_000 + (i as u64 + 1) * 4_167, &mut out);
            assert_eq!(c, 1);
            assert_eq!(out[0].x, anchor_x, "angled 21 px pad-expansion frame {i} drifted");
        }
        let cup = tracker.process_frame(&cands, 0, &cfg, 4.167, 130_000, &mut out);
        assert_eq!(cup, 1);
        assert_eq!(out[0].status, STATUS_UP);
        assert_eq!(out[0].x, anchor_x, "angled 21 px tap must yield 0 px net movement");
    }

    #[test]
    fn test_flat_thumb_tap_roll_stays_under_touch_slop_zero_drift() {
        let cfg = AlgConfig::for_tianma();
        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];

        // Flat thumb (`area >= 18`) lands and rolls 29.0 px (exceeding Android touchSlop 25.2 px
        // in raw space) during pad compression + decelerating thumb settling, then lifts cleanly.
        let anchor_x = 64_000;
        let anchor_y = 180_000;
        cands[0] = make_cand(anchor_x, anchor_y, 480, 18, 9, 25);
        let c0 = tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out);
        assert_eq!(c0, 1);
        assert_eq!(out[0].status, STATUS_DOWN);

        // 8-frame realistic 29 px flat-thumb landing roll (pad expands 18->24, peak rises, settles).
        let thumb_roll: &[(i32, i32, i32)] = &[
            (600, 540, 20),
            (1_250, 600, 22),
            (1_850, 640, 24),
            (2_300, 660, 24),
            (2_600, 665, 24),
            (2_800, 660, 24),
            (2_880, 655, 24),
            (2_900, 650, 24), // +29.0 px raw roll!
        ];
        for (i, &(dy, peak, area)) in thumb_roll.iter().enumerate() {
            cands[0] = make_cand(anchor_x, anchor_y + dy, peak, area, 9, 25);
            let cnt = tracker.process_frame(&cands, 1, &cfg, 4.167, (i as u64 + 1) * 4_167, &mut out);
            assert_eq!(cnt, 1);
            assert_eq!(
                out[0].y, anchor_y,
                "flat-thumb 29 px tap roll frame {i} must stay locked at 0 px drift"
            );
        }

        // Lift cleanly -> 0 px net movement (strictly < 25.2 px touchSlop).
        let cup = tracker.process_frame(&cands, 0, &cfg, 4.167, 45_000, &mut out);
        assert_eq!(cup, 1);
        assert_eq!(out[0].status, STATUS_UP);
        assert_eq!(out[0].x, anchor_x);
        assert_eq!(out[0].y, anchor_y);
    }

    #[test]
    fn test_gradual_240hz_peel_off_lift_zero_drift_and_fast_flick_preserved() {
        let cfg = AlgConfig::for_tianma();
        let mut tracker = TrackerState::new();
        let mut out = [TrackedFinger::default(); MAX_FINGERS];
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];

        // Case 1: Clean tap held for 16 frames (past initial window so post-stable lock is 8 px),
        // followed by a 6-frame gradual 240 Hz peel-off (14-16% peak drop/frame + 25 px raw slide).
        let anchor_x = 60_000;
        let anchor_y = 140_000;
        cands[0] = make_cand(anchor_x, anchor_y, 650, 10, 8, 19);
        assert_eq!(tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out), 1);
        for f in 1..=16u64 {
            cands[0] = make_cand(anchor_x, anchor_y, 650, 10, 8, 19);
            assert_eq!(tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4_167, &mut out), 1);
            assert_eq!(out[0].x, anchor_x);
        }

        // 6-frame gradual peel-off: ~15%/frame peak decay + 25.0 px raw X centroid slide
        // (would cross 8 px post-stable lock on frame 2 without multi-frame `slow_up`!).
        let peel_frames: &[(i32, i32, i32)] = &[
            (420, 552, 10),   // -15.1%, +4.2 px
            (840, 469, 9),    // -15.0% (72.2% of peak_max), +8.4 px -> peel_latched!
            (1_260, 398, 8),  // -15.1%, +12.6 px
            (1_680, 338, 7),  // -15.1%, +16.8 px
            (2_100, 287, 6),  // -15.1%, +21.0 px
            (2_500, 244, 5),  // -15.0%, +25.0 px
        ];
        for (i, &(dx, peak, area)) in peel_frames.iter().enumerate() {
            cands[0] = make_cand(anchor_x + dx, anchor_y, peak, area, 8, 19);
            let cnt = tracker.process_frame(
                &cands,
                1,
                &cfg,
                4.167,
                (17 + i as u64) * 4_167,
                &mut out,
            );
            assert_eq!(cnt, 1);
            assert_eq!(
                out[0].x, anchor_x,
                "tap gradual peel-off frame {i} (dx={dx}, peak={peak}) leaked drift"
            );
        }
        let cup = tracker.process_frame(&cands, 0, &cfg, 4.167, 24 * 4_167, &mut out);
        assert_eq!(cup, 1);
        assert_eq!(out[0].status, STATUS_UP);
        assert_eq!(out[0].x, anchor_x, "tap peel-off ACTION_UP must report 0 px drift");

        // Case 2: Unlocked slow drag stops briefly (not long enough for 80 ms stillness re-lock)
        // and immediately peels off over 6 frames with +25 px slide -> 0 px lift-off drift!
        tracker.reset();
        let mut x = 40_000;
        cands[0] = make_cand(x, anchor_y, 650, 10, 5, 19);
        assert_eq!(tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out), 1);
        // Drag 40 px at ~360 px/s (+1.5 px/frame) to unlock, then settle 6 frames.
        for f in 1..=28u64 {
            x += 150;
            cands[0] = make_cand(x, anchor_y, 650, 10, 6, 19);
            assert_eq!(tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4_167, &mut out), 1);
        }
        for f in 29..=34u64 {
            cands[0] = make_cand(x, anchor_y, 650, 10, 6, 19);
            assert_eq!(tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4_167, &mut out), 1);
        }
        let pre_lift_x = out[0].x;
        for (i, &(dx, peak, area)) in peel_frames.iter().enumerate() {
            cands[0] = make_cand(x + dx, anchor_y, peak, area, 6, 19);
            assert_eq!(
                tracker.process_frame(&cands, 1, &cfg, 4.167, (35 + i as u64) * 4_167, &mut out),
                1
            );
            assert_eq!(
                out[0].x, pre_lift_x,
                "post-drag peel-off frame {i} must stay frozen at 0 px lift-off drift"
            );
        }
        assert_eq!(tracker.process_frame(&cands, 0, &cfg, 4.167, 42 * 4_167, &mut out), 1);
        assert_eq!(out[0].status, STATUS_UP);
        assert_eq!(out[0].x, pre_lift_x);

        // Case 3: Active high-speed 1500 px/s flick lifting off over 3 frames must NOT stall!
        tracker.reset();
        let mut fx = 30_000;
        cands[0] = make_cand(fx, anchor_y, 650, 10, 4, 19);
        assert_eq!(tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out), 1);
        for f in 1..=20u64 {
            fx += 625; // 1500 px/s @ 240 Hz
            cands[0] = make_cand(fx, anchor_y, 650, 10, 6, 19);
            assert_eq!(tracker.process_frame(&cands, 1, &cfg, 4.167, f * 4_167, &mut out), 1);
        }
        let before_flick_lift = out[0].x;
        for (i, &(peak, area)) in [(540, 9), (440, 8), (350, 7)].iter().enumerate() {
            fx += 625;
            cands[0] = make_cand(fx, anchor_y, peak, area, 7, 19);
            assert_eq!(
                tracker.process_frame(&cands, 1, &cfg, 4.167, (21 + i as u64) * 4_167, &mut out),
                1
            );
        }
        assert!(
            out[0].x >= before_flick_lift + 1_500,
            "1500 px/s intentional flick must preserve fling velocity during lift-off: before={before_flick_lift} after={}",
            out[0].x
        );
    }

    #[test]
    fn test_deliberate_swipe_crisp_breakout_smooth_pullout_and_zero_overshoot() {
        for game_mode in [false, true] {
            for speed_px_s in [300.0f32, 600.0f32, 1200.0f32] {
                let mut cfg = AlgConfig::for_tianma();
                cfg.game_mode = game_mode;
                let mut tracker = TrackerState::new();
                let mut out = [TrackedFinger::default(); MAX_FINGERS];
                let mut cands = [TouchCandidate::default(); MAX_SLOTS];

                let start_x = 40_000;
                let y = 140_000;
                let step_sr = round_i32((speed_px_s / 240.0) * 100.0);

                // Steady fingertip core (`area = 9`, `peak = 600`).
                cands[0] = make_cand(start_x, y, 600, 9, 6, 19);
                assert_eq!(tracker.process_frame(&cands, 1, &cfg, 4.167, 0, &mut out), 1);
                assert_eq!(out[0].x, start_x);

                let mut prev_out_x = start_x;
                let mut breakout_raw_dx_px: Option<f32> = None;
                let mut max_frame_step_sr = 0i32;

                for f in 1..=35i32 {
                    let raw_x = start_x + f * step_sr;
                    cands[0] = make_cand(raw_x, y, 600, 9, 6, 19);
                    assert_eq!(
                        tracker.process_frame(&cands, 1, &cfg, 4.167, (f as u64) * 4_167, &mut out),
                        1
                    );
                    let ox = out[0].x;
                    assert!(
                        ox >= prev_out_x && ox <= raw_x,
                        "game={game_mode} v={speed_px_s} f={f}: monotonic/zero-overshoot violated prev={prev_out_x} out={ox} raw={raw_x}"
                    );
                    let frame_delta = ox - prev_out_x;
                    if frame_delta > max_frame_step_sr {
                        max_frame_step_sr = frame_delta;
                    }
                    if breakout_raw_dx_px.is_none() && ox > start_x {
                        breakout_raw_dx_px = Some(((raw_x - start_x) as f32) * 0.01);
                    }
                    prev_out_x = ox;
                }

                // 1. Early directional-coherence breakout must be far snappier than stock 32 px:
                //    <= max(early_lock + 1 step, COH_TIP_STEPS * step) (12.5 ms @ 1200 px/s).
                let bo = breakout_raw_dx_px.expect("deliberate swipe must break out");
                let step_px = (step_sr as f32) * 0.01;
                let max_bo_px =
                    (if game_mode { 9.5 } else { 12.5 } + step_px).max((COH_TIP_STEPS as f32) * step_px + 0.1);
                assert!(
                    bo <= max_bo_px,
                    "game={game_mode} v={speed_px_s}: breakout at {bo:.2} px exceeded {max_bo_px:.2} px"
                );

                // 2. Smooth pull-out: max single-frame step must NEVER exhibit a harsh teleport jump
                //    (capped well below naive `offset/2` jump).
                let max_allowed_step_sr = step_sr + (step_sr / 2).max(260);
                assert!(
                    max_frame_step_sr <= max_allowed_step_sr,
                    "game={game_mode} v={speed_px_s}: pull-out jump {max_frame_step_sr} sr exceeded smooth bound {max_allowed_step_sr} sr"
                );

                // 3. Steady 1:1 tracking (<= 0.65 px lag) by frame 35.
                let final_raw = start_x + 35 * step_sr;
                let final_err_px = ((final_raw - prev_out_x) as f32) * 0.01;
                assert!(
                    final_err_px <= 0.65,
                    "game={game_mode} v={speed_px_s}: final 1:1 lag {final_err_px:.3} px > 0.65 px"
                );

                // 4. Instant 180-degree reversal right after steady swipe: exact 0.0000 px apex overshoot!
                let apex_x = final_raw;
                for r in 1..=8i32 {
                    let raw_x = apex_x - r * step_sr;
                    cands[0] = make_cand(raw_x, y, 600, 9, 6, 19);
                    assert_eq!(
                        tracker.process_frame(
                            &cands,
                            1,
                            &cfg,
                            4.167,
                            (35 + r as u64) * 4_167,
                            &mut out
                        ),
                        1
                    );
                    assert!(
                        out[0].x <= apex_x,
                        "game={game_mode} v={speed_px_s} rev={r}: apex overshoot violated out={} apex={apex_x}",
                        out[0].x
                    );
                }
            }
        }
    }
}
