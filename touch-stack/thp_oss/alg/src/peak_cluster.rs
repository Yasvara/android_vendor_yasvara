//! Peak detection, 8-connected BFS domain clustering, 4-axis two-finger blob
//! splitting, small-domain noise rejection, weighted centroid accumulation
//! (ARM64 NEON + bit-identical scalar fallback), border bias compensation,
//! and 2nd-moment PCA ellipse geometry.
//!
//! Clean-room `#![no_std]` implementation for POCO F7 (`onyx`, SM8735 / Novatek
//! `18 × 39` mutual-cap panel, `1280 × 2772` display, `super_resolution = 100`).

use crate::types::*;

/// Padded row stride for the `(ROWS + 2) × 48` NEON 3×3 peak scan buffer.
pub const PADDED_STRIDE: usize = 48;

/// Default X-axis display coordinate LUT (in display pixels) per RX row (`0..18`).
/// From `o10u_nova_csot_thp_config.ini` `mapping.default_mapping_x`.
pub const DEFAULT_MAP_X_ROW: [i32; ROWS] = [
    34, 106, 177, 248, 319, 390, 461, 532, 603, 674, 745, 816, 887, 958, 1029, 1100, 1171, 1246,
];

/// Default Y-axis display coordinate LUT (in display pixels) per TX col (`0..39`),
/// padded to `STRIDE = 40` for 4-wide NEON loads.
/// From `o10u_nova_csot_thp_config.ini` `mapping.default_mapping_y`.
pub const DEFAULT_MAP_Y_COL: [i32; STRIDE] = [
    35, 106, 177, 248, 319, 390, 461, 532, 603, 674, 745, 816, 887, 958, 1029, 1100, 1171, 1242,
    1313, 1384, 1455, 1526, 1597, 1668, 1739, 1810, 1881, 1952, 2023, 2094, 2165, 2236, 2307, 2378,
    2449, 2520, 2591, 2662, 2738, 0,
];

// `edge_limit` constants pre-multiplied by `SUPER_RES = 100`.
const EDGE_BASE: i32 = 25_600;
const EDGE_X_L: i32 = 7_000;
const EDGE_X_R: i32 = 7_000;
const EDGE_K_XL: i32 = 51_000;
const EDGE_K_XR: i32 = 51_000;
const EDGE_Y_U: i32 = 7_200;
const EDGE_Y_D: i32 = 7_200;

// `shape_check` two-finger split valley-to-peak ratios.
const SEP_THD_MIN: f32 = 0.39;
const SEP_COX_SUM: f32 = 0.60;
const SEP_COX_MAX: f32 = 0.72;
const SEP_RXTX_SUM: f32 = 0.52;
const SEP_RXTX_MAX: f32 = 0.59;
const SEP_DIAG_SUM: f32 = 0.40;
const SEP_DIAG_MAX: f32 = 0.45;

// `point_filter` constants.
const POINT_FILTER_COEF: i32 = 4;
const ABNORMAL_VALUE: i16 = -100;

// Wide flat-finger / thumb plateau fallback thresholds (`adapt_mc_peak_thd_min = 180` in INI).
// A flat thumb distributes capacitance across 8..28 nodes (`diff_sum >= 1400`) with a lower
// per-node peak (`170..219`) than a sharp fingertip.
const FLAT_THUMB_PEAK_MIN: i16 = 170;
const FLAT_THUMB_AREA_MIN: u16 = 8;
const FLAT_THUMB_DIFF_SUM_MIN: i32 = 1_400;

/// Active-touch hold hysteresis state machine (`search_mc_peak_point` / `process_finger`).
///
/// Drops the effective peak and lift thresholds by
/// `step = (touch_up_threshold_max - touch_up_threshold_min) >> 2`
/// (`37` on default config: `220 -> 183` interior, `150 -> 113` edge) while a finger
/// is held lightly in the hysteresis band.
#[derive(Clone, Copy, Debug, Default)]
pub struct HoldHysteresisState {
    pub active: bool,
    pub edge_hold: bool,
    pub confirm_cnt: u16,
    pub hold_timer: u16,
}

impl HoldHysteresisState {
    /// Create a cleared hold-hysteresis state.
    pub const fn new() -> Self {
        Self {
            active: false,
            edge_hold: false,
            confirm_cnt: 0,
            hold_timer: 0,
        }
    }

    /// Compute the effective `(interior_peak_thd, edge_peak_thd)` for the current frame.
    #[inline]
    pub fn effective_thresholds(&self, cfg: &AlgConfig) -> (i16, i16) {
        let up_max = cfg.touch_up_threshold_max.max(cfg.touch_up_threshold);
        let up_min = cfg.touch_up_threshold_min;
        let step = ((up_max - up_min) >> 2).max(0);
        if self.active {
            let interior = ((cfg.mc_peak_thd as i32) - step).max(100) as i16;
            let edge = if self.edge_hold {
                (up_min - step).max(80) as i16
            } else {
                interior
            };
            (interior, edge)
        } else {
            (cfg.mc_peak_thd, cfg.mc_peak_thd)
        }
    }

    /// Effective touch-up threshold for an active tracked finger.
    #[inline]
    pub fn effective_up_threshold(&self, cfg: &AlgConfig, is_edge: bool) -> i32 {
        let up_max = cfg.touch_up_threshold_max.max(cfg.touch_up_threshold);
        let up_min = cfg.touch_up_threshold_min;
        let step = ((up_max - up_min) >> 2).max(0);
        if self.active {
            if self.edge_hold && is_edge {
                (up_min - step).max(80)
            } else {
                (cfg.touch_up_threshold - step).max(100)
            }
        } else {
            cfg.touch_up_threshold
        }
    }

    /// Update hold hysteresis state from the active finger population.
    pub fn update(
        &mut self,
        active_finger_cnt: usize,
        frame_max_diff: i16,
        min_active_peak: i32,
        any_long_hold_in_band: bool,
        any_edge_in_band: bool,
        cfg: &AlgConfig,
    ) {
        if active_finger_cnt == 0 || frame_max_diff > 700 {
            self.active = false;
            self.edge_hold = false;
            self.confirm_cnt = 0;
            self.hold_timer = 0;
            return;
        }

        let confirm_target: u16 = if any_edge_in_band { 3 } else { 6 };
        let in_band = any_long_hold_in_band
            && min_active_peak > cfg.touch_up_threshold_min
            && min_active_peak < cfg.touch_up_threshold_max;

        if in_band {
            let inc = if self.active { 2 } else { 1 };
            self.confirm_cnt = (self.confirm_cnt + inc).min(confirm_target);
            if self.confirm_cnt >= confirm_target {
                self.active = true;
                self.edge_hold = any_edge_in_band;
                self.hold_timer = 5 * confirm_target;
            }
        } else if self.hold_timer > 0 {
            self.hold_timer -= 1;
            if self.hold_timer == 0 {
                self.active = false;
                self.edge_hold = false;
                self.confirm_cnt = 0;
            }
        } else {
            self.active = false;
            self.edge_hold = false;
            self.confirm_cnt = 0;
        }
    }
}

/// 8-connected BFS domain descriptor (`search_connected_domain`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ConnectedDomain {
    pub id: u8,
    pub min_rx: u8,
    pub max_rx: u8,
    pub min_tx: u8,
    pub max_tx: u8,
    pub node_cnt: u16,
    pub diff_sum: i32,
    pub peak_cnt: u8,
    pub peak_indices: [u8; 8],
    pub is_edge: bool,
    pub is_corner: bool,
}

/// Split axis chosen by `check_domain_shape`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitAxis {
    None,
    Tx,
    Rx,
    PosDiag,
    NegDiag,
}

/// Raw weighted centroid accumulation output (`neon_accumulate_centroid`).
#[derive(Clone, Copy, Debug, Default)]
pub struct CentroidResult {
    pub x_raw: f32,
    pub y_raw: f32,
    pub weight_sum: i32,
    pub node_cnt: i32,
}

/// 2nd-moment PCA ellipse geometry (`compute_ellipse_geometry`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EllipseGeometry {
    pub major: i32,
    pub minor: i32,
    pub orientation: i32,
}

/// Combined output of the fused single-pass centroid, 2×2 covariance, and PCA ellipse
/// kernel (`compute_centroid_and_cov`).
#[derive(Clone, Copy, Debug, Default)]
pub struct FusedCentroidCov {
    pub centroid: CentroidResult,
    pub cov: crate::water_palm::ContactCovariance,
    pub ellipse: EllipseGeometry,
}

#[cfg(target_arch = "aarch64")]
const COL_IDX_F32: [f32; STRIDE] = [
    0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0,
    17.0, 18.0, 19.0, 20.0, 21.0, 22.0, 23.0, 24.0, 25.0, 26.0, 27.0, 28.0, 29.0, 30.0, 31.0, 32.0,
    33.0, 34.0, 35.0, 36.0, 37.0, 38.0, 0.0,
];

#[cfg(target_arch = "aarch64")]
const COL_IDX_SQ_F32: [f32; STRIDE] = [
    0.0, 1.0, 4.0, 9.0, 16.0, 25.0, 36.0, 49.0, 64.0, 81.0, 100.0, 121.0, 144.0, 169.0, 196.0,
    225.0, 256.0, 289.0, 324.0, 361.0, 400.0, 441.0, 484.0, 529.0, 576.0, 625.0, 676.0, 729.0,
    784.0, 841.0, 900.0, 961.0, 1024.0, 1089.0, 1156.0, 1225.0, 1296.0, 1369.0, 1444.0, 0.0,
];

#[cfg(target_arch = "aarch64")]
const MAP_Y_SR_F32: [f32; STRIDE] = [
    3_500.0, 10_600.0, 17_700.0, 24_800.0, 31_900.0, 39_000.0, 46_100.0, 53_200.0, 60_300.0,
    67_400.0, 74_500.0, 81_600.0, 88_700.0, 95_800.0, 102_900.0, 110_000.0, 117_100.0, 124_200.0,
    131_300.0, 138_400.0, 145_500.0, 152_600.0, 159_700.0, 166_800.0, 173_900.0, 181_000.0,
    188_100.0, 195_200.0, 202_300.0, 209_400.0, 216_500.0, 223_600.0, 230_700.0, 237_800.0,
    244_900.0, 252_000.0, 259_100.0, 266_200.0, 273_800.0, 0.0,
];

/// Calibrated Gaussian PSF standard deviation in node units for Half-Gaussian edge projection.
pub const SOTA_SIGMA0: f32 = 0.72;
/// Precomputed `SOTA_SIGMA0^2` (`0.5184`).
pub const SOTA_SIGMA0_SQ: f32 = SOTA_SIGMA0 * SOTA_SIGMA0;

/// Fast natural logarithm `ln(x)` using IEEE-754 range reduction onto `[sqrt(0.5), sqrt(2)]`
/// and an odd minimax cubic in `t = (m - 1) / (m + 1)`.
/// Max absolute error `< 4.5e-6` over all normal positive `f32`; zero `libm`, `#![no_std]`.
#[inline(always)]
pub fn fast_ln(x: f32) -> f32 {
    const SQRT_HALF_BITS: u32 = 0x3f35_04f3;
    const LN_2: f32 = 0.693_147_2;
    const C1: f32 = 1.999_890_7;
    const C3: f32 = 0.681_692_5;

    let bits = x.to_bits();
    let exp = (bits.wrapping_sub(SQRT_HALF_BITS) as i32) >> 23;
    let m_bits = bits.wrapping_sub((exp as u32) << 23);
    let m = f32::from_bits(m_bits);

    let t = (m - 1.0) / (m + 1.0);
    let t2 = t * t;
    let poly = t * (C1 + C3 * t2);

    (exp as f32) * LN_2 + poly
}

/// 3-Point Log-Gaussian interior sub-pixel peak offset `delta in [-0.5, 0.5]` from `(ym, y0, yp)`,
/// with 3-point quadratic fallback when either skirt `<= 0.0`.
/// Requires strict concavity (`denom < -1e-6`) so flat/saddle finger plateaus never invert or slam
/// to `±0.5`.
#[inline(always)]
pub fn subpixel_1d_interior(ym: f32, y0: f32, yp: f32) -> f32 {
    if y0 <= 0.0 {
        return 0.0;
    }
    if ym > 0.0 && yp > 0.0 {
        let lm = fast_ln(ym);
        let l0 = fast_ln(y0);
        let lp = fast_ln(yp);
        let denom = 2.0 * (lm - 2.0 * l0 + lp);
        if denom < -1e-6 {
            return ((lm - lp) / denom).clamp(-0.5, 0.5);
        }
        return 0.0;
    }

    let ym_c = if ym > 0.0 { ym } else { 0.0 };
    let yp_c = if yp > 0.0 { yp } else { 0.0 };
    let denom = 2.0 * (ym_c - 2.0 * y0 + yp_c);
    if denom < -1e-6 {
        ((ym_c - yp_c) / denom).clamp(-0.5, 0.5)
    } else {
        0.0
    }
}

/// Log-concavity measure `2*ln(y0) - ln(ym) - ln(yp)` (equals `1/sigma^2` for an ideal Gaussian).
/// Returns `0.0` for flat/convex plateaus or non-positive samples.
#[inline(always)]
fn log_concavity_1d(ym: f32, y0: f32, yp: f32) -> f32 {
    if ym > 0.0 && y0 > 0.0 && yp > 0.0 {
        (2.0 * fast_ln(y0) - fast_ln(ym) - fast_ln(yp)).max(0.0)
    } else if y0 > 0.0 {
        // One skirt is zero (sharp drop-off): treat as strongly concave.
        1.0
    } else {
        0.0
    }
}

/// Half-Gaussian Virtual-Node projection for a touch peak on the low bezel (`idx == 0`):
/// `pos = 0.5 + sigma0^2 * ln(s1 / s0)`, eliminating systematic inward pull.
#[inline(always)]
pub fn edge_project_low(s0: f32, s1: f32, sigma0_sq: f32) -> f32 {
    if s0 <= 0.0 || s1 <= 0.0 {
        return 0.0;
    }
    let pos = 0.5 + sigma0_sq * fast_ln(s1 / s0);
    pos.clamp(0.0, 1.0)
}

/// Symmetric Half-Gaussian Virtual-Node projection for a peak on the high bezel (`idx == N - 1`):
/// `pos = (last_idx - 0.5) - sigma0^2 * ln(s_in / s_edge)`.
#[inline(always)]
pub fn edge_project_high(s_edge: f32, s_in: f32, last_idx: f32, sigma0_sq: f32) -> f32 {
    if s_edge <= 0.0 || s_in <= 0.0 {
        return last_idx;
    }
    let pos = (last_idx - 0.5) - sigma0_sq * fast_ln(s_in / s_edge);
    pos.clamp(last_idx - 1.0, last_idx)
}

/// Piecewise-linearly maps fractional node coordinate `pos in [0, last_idx]` onto the
/// `DEFAULT_MAP_*` pixel LUT scaled by `SUPER_RES = 100`.
#[inline(always)]
fn map_node_to_super_res(pos: f32, lut: &[i32], last_idx: usize) -> f32 {
    let clamped = pos.clamp(0.0, last_idx as f32);
    let i0 = (clamped as usize).min(last_idx);
    let i1 = (i0 + 1).min(last_idx);
    let frac = clamped - (i0 as f32);
    let p0 = (lut[i0] * SUPER_RES) as f32;
    let p1 = (lut[i1] * SUPER_RES) as f32;
    p0 + frac * (p1 - p0)
}

/// Pure-`core` `f32` absolute value.
#[inline(always)]
pub(crate) fn abs_f32(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7fff_ffff)
}

/// Pure-`core` `f32` square root (IEEE-754 initial guess + 4 Newton-Raphson steps, < 1 ULP).
#[inline]
pub(crate) fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    let mut y = f32::from_bits((x.to_bits() >> 1) + 0x1fc0_0000);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y
}

/// Pure-`core` `atan2(y, x)` in radians (`max error < 0.0002 rad`).
#[inline]
pub(crate) fn atan2_f32(y: f32, x: f32) -> f32 {
    const PI: f32 = core::f32::consts::PI;
    const FRAC_PI_2: f32 = core::f32::consts::FRAC_PI_2;

    if x == 0.0 {
        if y > 0.0 {
            return FRAC_PI_2;
        } else if y < 0.0 {
            return -FRAC_PI_2;
        } else {
            return 0.0;
        }
    }

    let ay = abs_f32(y);
    let ax = abs_f32(x);
    let swap = ay > ax;
    let z = if swap { ax / ay } else { ay / ax };
    let z2 = z * z;
    // Degree-9 minimax polynomial for atan(z) on [0, 1].
    let mut r = z * (0.9998660
        + z2 * (-0.3302995 + z2 * (0.1801410 + z2 * (-0.0851330 + z2 * 0.0208351))));
    if swap {
        r = FRAC_PI_2 - r;
    }
    if x < 0.0 {
        r = PI - r;
    }
    if y < 0.0 {
        r = -r;
    }
    r
}

#[inline(always)]
fn round_i32(v: f32) -> i32 {
    if v >= 0.0 {
        (v + 0.5) as i32
    } else {
        (v - 0.5) as i32
    }
}

/// Build the `(ROWS + 2) × PADDED_STRIDE` sentinel-padded matrix for branch-free 3×3 scans.
#[inline]
fn build_padded_matrix(diff_filt: &Matrix18x40, padded: &mut [i16; (ROWS + 2) * PADDED_STRIDE]) {
    for v in padded.iter_mut() {
        *v = i16::MIN;
    }
    for r in 0..ROWS {
        let dst_row = (r + 1) * PADDED_STRIDE + 1;
        let src_row = r * STRIDE;
        padded[dst_row..dst_row + COLS].copy_from_slice(&diff_filt.data[src_row..src_row + COLS]);
    }
}

/// Scalar 3×3 8-neighbor local maxima scan over the sentinel-padded `(ROWS + 2) × 48` matrix.
/// Bit-identical to `find_peaks_3x3_neon`.
pub fn find_peaks_3x3_scalar(
    padded: &[i16; (ROWS + 2) * PADDED_STRIDE],
    interior_thd: i16,
    edge_thd: i16,
    out_peaks: &mut [Peak; MAX_PEAKS],
) -> (usize, i16) {
    let min_thd = interior_thd.min(edge_thd);
    let mut gmax = i16::MIN;
    let mut cnt = 0usize;

    for r in 0..ROWS {
        let top = r * PADDED_STRIDE + 1;
        let mid = (r + 1) * PADDED_STRIDE + 1;
        let bot = (r + 2) * PADDED_STRIDE + 1;
        let row_is_edge = r == 0 || r == ROWS - 1;

        for c in 0..COLS {
            let v = padded[mid + c];
            if v > gmax {
                gmax = v;
            }
            if v < min_thd {
                continue;
            }
            let is_edge = row_is_edge || c == 0 || c == COLS - 1;
            let thd = if is_edge { edge_thd } else { interior_thd };
            if v < thd {
                continue;
            }
            let m_top = padded[top + c - 1]
                .max(padded[top + c])
                .max(padded[top + c + 1]);
            let m_bot = padded[bot + c - 1]
                .max(padded[bot + c])
                .max(padded[bot + c + 1]);
            let m_lr = padded[mid + c - 1].max(padded[mid + c + 1]);
            let m_8n = m_top.max(m_bot).max(m_lr);

            if v >= m_8n && cnt < MAX_PEAKS {
                out_peaks[cnt] = Peak {
                    rx: r as u8,
                    tx: c as u8,
                    val: v,
                    orig_val: v,
                    domain_id: 0,
                    is_edge,
                    active: true,
                    valid: true,
                };
                cnt += 1;
            }
        }
    }

    (cnt, gmax)
}

/// ARM64 NEON 3×3 8-neighbor local maxima scan using a 3-row sliding `int16x8_t` window
/// (`vmaxq_s16`, `vcgeq_s16`, `vaddvq_u16`). Bit-identical to `find_peaks_3x3_scalar`.
#[cfg(target_arch = "aarch64")]
pub unsafe fn find_peaks_3x3_neon(
    padded: &[i16; (ROWS + 2) * PADDED_STRIDE],
    interior_thd: i16,
    edge_thd: i16,
    out_peaks: &mut [Peak; MAX_PEAKS],
) -> (usize, i16) {
    use core::arch::aarch64::*;

    const BIT_WEIGHTS: [u16; 8] = [1, 2, 4, 8, 16, 32, 64, 128];
    let min_thd = interior_thd.min(edge_thd);
    let v_thd = vdupq_n_s16(min_thd);
    let mut v_gmax = vdupq_n_s16(i16::MIN);
    let v_bits = vld1q_u16(BIT_WEIGHTS.as_ptr());
    let mut cnt = 0usize;

    let base = padded.as_ptr();
    for r in 0..ROWS {
        let p_top = base.add(r * PADDED_STRIDE + 1);
        let p_mid = base.add((r + 1) * PADDED_STRIDE + 1);
        let p_bot = base.add((r + 2) * PADDED_STRIDE + 1);
        let row_is_edge = r == 0 || r == ROWS - 1;

        let mut c = 0usize;
        while c < COLS {
            let tl = vld1q_s16(p_top.add(c).sub(1));
            let tc = vld1q_s16(p_top.add(c));
            let tr = vld1q_s16(p_top.add(c + 1));

            let ml = vld1q_s16(p_mid.add(c).sub(1));
            let mc = vld1q_s16(p_mid.add(c));
            let mr = vld1q_s16(p_mid.add(c + 1));

            let bl = vld1q_s16(p_bot.add(c).sub(1));
            let bc = vld1q_s16(p_bot.add(c));
            let br = vld1q_s16(p_bot.add(c + 1));

            v_gmax = vmaxq_s16(v_gmax, mc);

            let m_top = vmaxq_s16(vmaxq_s16(tl, tc), tr);
            let m_bot = vmaxq_s16(vmaxq_s16(bl, bc), br);
            let m_lr = vmaxq_s16(ml, mr);
            let m_8n = vmaxq_s16(vmaxq_s16(m_top, m_bot), m_lr);

            let cmp = vandq_u16(vcgeq_s16(mc, v_thd), vcgeq_s16(mc, m_8n));
            let mut mask = vaddvq_u16(vandq_u16(cmp, v_bits));

            if c + 8 > COLS {
                mask &= ((1u32 << (COLS - c)) - 1) as u16;
            }

            while mask != 0 && cnt < MAX_PEAKS {
                let lane = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let col = c + lane;
                let val = *p_mid.add(col);
                let is_edge = row_is_edge || col == 0 || col == COLS - 1;
                let thd = if is_edge { edge_thd } else { interior_thd };
                if val >= thd {
                    out_peaks[cnt] = Peak {
                        rx: r as u8,
                        tx: col as u8,
                        val,
                        orig_val: val,
                        domain_id: 0,
                        is_edge,
                        active: true,
                        valid: true,
                    };
                    cnt += 1;
                }
            }
            c += 8;
        }
    }

    (cnt, vmaxvq_s16(v_gmax))
}

/// 4-neighbor positive mean used for equal-value adjacent peak tie-breaking.
#[inline]
fn mean_pos_4n(diff_filt: &Matrix18x40, r: usize, c: usize) -> i32 {
    let mut sum = diff_filt.get(r, c).max(0) as i32;
    let mut n = 1i32;
    if r > 0 {
        let v = diff_filt.get(r - 1, c);
        if v > 0 {
            sum += v as i32;
            n += 1;
        }
    }
    if r + 1 < ROWS {
        let v = diff_filt.get(r + 1, c);
        if v > 0 {
            sum += v as i32;
            n += 1;
        }
    }
    if c > 0 {
        let v = diff_filt.get(r, c - 1);
        if v > 0 {
            sum += v as i32;
            n += 1;
        }
    }
    if c + 1 < COLS {
        let v = diff_filt.get(r, c + 1);
        if v > 0 {
            sum += v as i32;
            n += 1;
        }
    }
    sum / n
}

/// Sort peaks descending by `val` and suppress equal-value adjacent plateau duplicates
/// (`|Δrx| + |Δtx| < 2`) via 4-neighbor positive mean tie-breaking (`filter_peak_by_touchthd`).
pub fn filter_peaks_sort_and_tiebreak(
    diff_filt: &Matrix18x40,
    peaks: &mut [Peak; MAX_PEAKS],
    peak_cnt: usize,
) -> usize {
    if peak_cnt <= 1 {
        return peak_cnt;
    }

    // Insertion sort descending by val (N <= 32).
    for i in 1..peak_cnt {
        let key = peaks[i];
        let mut j = i;
        while j > 0 && peaks[j - 1].val < key.val {
            peaks[j] = peaks[j - 1];
            j -= 1;
        }
        peaks[j] = key;
    }

    for i in 0..peak_cnt {
        if !peaks[i].active {
            continue;
        }
        for j in (i + 1)..peak_cnt {
            if !peaks[j].active || peaks[j].val != peaks[i].val {
                continue;
            }
            let dr = (peaks[i].rx as i32 - peaks[j].rx as i32).abs();
            let dc = (peaks[i].tx as i32 - peaks[j].tx as i32).abs();
            if dr + dc < 2 {
                let ma = mean_pos_4n(diff_filt, peaks[i].rx as usize, peaks[i].tx as usize);
                let mb = mean_pos_4n(diff_filt, peaks[j].rx as usize, peaks[j].tx as usize);
                if ma >= mb {
                    peaks[j].active = false;
                } else {
                    peaks[i].active = false;
                    break;
                }
            }
        }
    }

    let mut out = 0usize;
    for i in 0..peak_cnt {
        if peaks[i].active {
            peaks[out] = peaks[i];
            out += 1;
        }
    }
    out
}

/// Top-level 3×3 local maxima peak detector with active-touch hold hysteresis
/// (`183` interior / `113` edge when active) and adjacent tie-breaking.
///
/// Dispatches to NEON on `aarch64` and bit-identical scalar fallback elsewhere.
/// Returns `(peak_count, frame_max_val)`.
pub fn find_peaks_3x3(
    diff_filt: &Matrix18x40,
    cfg: &AlgConfig,
    hold: &HoldHysteresisState,
    out_peaks: &mut [Peak; MAX_PEAKS],
) -> (usize, i16) {
    let (interior_thd, edge_thd) = hold.effective_thresholds(cfg);
    let mut padded = [i16::MIN; (ROWS + 2) * PADDED_STRIDE];
    build_padded_matrix(diff_filt, &mut padded);

    #[cfg(target_arch = "aarch64")]
    let (raw_cnt, gmax) =
        unsafe { find_peaks_3x3_neon(&padded, interior_thd, edge_thd, out_peaks) };
    #[cfg(not(target_arch = "aarch64"))]
    let (raw_cnt, gmax) = find_peaks_3x3_scalar(&padded, interior_thd, edge_thd, out_peaks);

    let final_cnt = filter_peaks_sort_and_tiebreak(diff_filt, out_peaks, raw_cnt);
    (final_cnt, gmax)
}

/// 8-connected BFS flood-fill over `diff_filt > domain_noise` (`search_connected_domain`).
///
/// Labels connected regions `1..=domain_cnt` in `label_map` (0 = background).
pub fn search_connected_domain(
    diff_filt: &Matrix18x40,
    domain_noise: i16,
    label_map: &mut [u8; ROWS * STRIDE],
    out_domains: &mut [ConnectedDomain; MAX_DOMAINS],
) -> usize {
    const D8: [(i32, i32); 8] = [
        (-1, -1),
        (-1, 0),
        (-1, 1),
        (0, -1),
        (0, 1),
        (1, -1),
        (1, 0),
        (1, 1),
    ];

    for v in label_map.iter_mut() {
        *v = 0;
    }

    let mut queue = [(0u8, 0u8); ROWS * COLS];
    let mut domain_cnt = 0usize;

    for r in 0..ROWS {
        for c in 0..COLS {
            if domain_cnt >= MAX_DOMAINS {
                return domain_cnt;
            }
            let idx = r * STRIDE + c;
            if label_map[idx] != 0 || diff_filt.data[idx] <= domain_noise {
                continue;
            }

            let dom_id = (domain_cnt + 1) as u8;
            let mut head = 0usize;
            let mut tail = 0usize;
            queue[tail] = (r as u8, c as u8);
            tail += 1;
            label_map[idx] = dom_id;

            let mut min_rx = r as u8;
            let mut max_rx = r as u8;
            let mut min_tx = c as u8;
            let mut max_tx = c as u8;
            let mut node_cnt = 0u16;
            let mut diff_sum = 0i32;
            let mut row_counts = [0u8; ROWS];
            let mut col_counts = [0u8; COLS];

            while head < tail {
                let (cr, cc) = queue[head];
                head += 1;
                let ur = cr as usize;
                let uc = cc as usize;
                node_cnt += 1;
                diff_sum += diff_filt.data[ur * STRIDE + uc].max(0) as i32;
                row_counts[ur] += 1;
                col_counts[uc] += 1;
                if cr < min_rx {
                    min_rx = cr;
                }
                if cr > max_rx {
                    max_rx = cr;
                }
                if cc < min_tx {
                    min_tx = cc;
                }
                if cc > max_tx {
                    max_tx = cc;
                }

                for &(dr, dc) in &D8 {
                    let nr = ur as i32 + dr;
                    let nc = uc as i32 + dc;
                    if nr < 0 || nr >= ROWS as i32 || nc < 0 || nc >= COLS as i32 {
                        continue;
                    }
                    let nidx = (nr as usize) * STRIDE + (nc as usize);
                    if label_map[nidx] == 0 && diff_filt.data[nidx] > domain_noise {
                        label_map[nidx] = dom_id;
                        if tail < queue.len() {
                            queue[tail] = (nr as u8, nc as u8);
                            tail += 1;
                        }
                    }
                }
            }

            let is_edge = min_rx == 0
                || max_rx == (ROWS - 1) as u8
                || min_tx == 0
                || max_tx == (COLS - 1) as u8;
            let row_edge = (min_rx == 0 || max_rx == (ROWS - 1) as u8)
                && (row_counts[0] > 0 || row_counts[ROWS - 1] > 0);
            let col_edge = (min_tx == 0 || max_tx == (COLS - 1) as u8)
                && (col_counts[0] > 0 || col_counts[COLS - 1] > 0);
            let is_corner = row_edge && col_edge;

            out_domains[domain_cnt] = ConnectedDomain {
                id: dom_id,
                min_rx,
                max_rx,
                min_tx,
                max_tx,
                node_cnt,
                diff_sum,
                peak_cnt: 0,
                peak_indices: [0; 8],
                is_edge,
                is_corner,
            };
            domain_cnt += 1;
        }
    }

    domain_cnt
}

/// Associate detected peaks with their enclosing BFS domains (`match_peak_with_domain`).
pub fn match_peaks_with_domains(
    peaks: &mut [Peak; MAX_PEAKS],
    peak_cnt: usize,
    label_map: &[u8; ROWS * STRIDE],
    domains: &mut [ConnectedDomain; MAX_DOMAINS],
    domain_cnt: usize,
) {
    for d in domains.iter_mut().take(domain_cnt) {
        d.peak_cnt = 0;
    }
    for (pi, p) in peaks.iter_mut().take(peak_cnt).enumerate() {
        let lbl = label_map[(p.rx as usize) * STRIDE + (p.tx as usize)];
        p.domain_id = lbl;
        if lbl >= 1 && (lbl as usize) <= domain_cnt {
            let d = &mut domains[(lbl - 1) as usize];
            if (d.peak_cnt as usize) < d.peak_indices.len() {
                d.peak_indices[d.peak_cnt as usize] = pi as u8;
                d.peak_cnt += 1;
            }
        }
    }
}

/// Evaluate a candidate split along `axis` at coordinate `cut` for domain `dom`.
/// Returns `(sum_ratio, max_ratio, sum_v, min_half_max)`.
fn eval_axis_cut(
    diff_filt: &Matrix18x40,
    label_map: &[u8; ROWS * STRIDE],
    dom: &ConnectedDomain,
    axis: SplitAxis,
    cut: i32,
) -> Option<(f32, f32, i32, i32)> {
    let mut sum_a = 0i32;
    let mut sum_b = 0i32;
    let mut sum_v = 0i32;
    let mut max_a = 0i32;
    let mut max_b = 0i32;
    let mut max_v = 0i32;

    for r in (dom.min_rx as usize)..=(dom.max_rx as usize) {
        for c in (dom.min_tx as usize)..=(dom.max_tx as usize) {
            let idx = r * STRIDE + c;
            if label_map[idx] != dom.id {
                continue;
            }
            let val = diff_filt.data[idx].max(0) as i32;
            let coord = match axis {
                SplitAxis::Tx => c as i32,
                SplitAxis::Rx => r as i32,
                SplitAxis::PosDiag => r as i32 + c as i32,
                SplitAxis::NegDiag => r as i32 - c as i32,
                SplitAxis::None => return None,
            };
            if coord < cut {
                sum_a += val;
                if val > max_a {
                    max_a = val;
                }
            } else if coord > cut {
                sum_b += val;
                if val > max_b {
                    max_b = val;
                }
            } else {
                sum_v += val;
                if val > max_v {
                    max_v = val;
                }
            }
        }
    }

    if sum_a == 0 || sum_b == 0 || max_a == 0 || max_b == 0 {
        return None;
    }

    let min_sum = sum_a.min(sum_b) as f32;
    let min_max_i = max_a.min(max_b);
    let min_max = min_max_i as f32;
    Some(((sum_v as f32) / min_sum, (max_v as f32) / min_max, sum_v, min_max_i))
}

/// 4-axis two-finger blob splitting (`check_domain_shape`).
///
/// Evaluates `Tx`, `Rx`, `PosDiag` (`+45°`), and `NegDiag` (`-45°`) cuts on any
/// domain with >= 2 peaks or a genuinely elongated footprint (`span_max >= 6`,
/// `span_max >= span_min + 2`, and `node_cnt >= 8`), splitting `label_map` along
/// the minimum-energy valley whenever `shape_check` ratios or `island_th` dip
/// criteria are met without falsely splitting a single wide flat finger/thumb.
pub fn check_domain_shape(
    diff_filt: &Matrix18x40,
    island_th: i16,
    label_map: &mut [u8; ROWS * STRIDE],
    domains: &mut [ConnectedDomain; MAX_DOMAINS],
    domain_cnt: &mut usize,
    peaks: &mut [Peak; MAX_PEAKS],
    peak_cnt: &mut usize,
) -> usize {
    let mut splits = 0usize;
    let initial_cnt = *domain_cnt;

    for di in 0..initial_cnt {
        if *domain_cnt >= MAX_DOMAINS {
            break;
        }
        let dom = domains[di];
        let span_r = (dom.max_rx - dom.min_rx + 1) as usize;
        let span_c = (dom.max_tx - dom.min_tx + 1) as usize;
        let multi_peak = dom.peak_cnt >= 2;
        let span_max = span_r.max(span_c);
        let span_min = span_r.min(span_c);
        let elongated = dom.node_cnt >= 8 && span_max >= 6 && span_max >= span_min + 2;
        if !multi_peak && !elongated {
            continue;
        }

        // Two local maxima within <= 2 grid nodes (~8 mm) — or 3+ clustered plateau maxima
        // on a wide flat thumb (`node_cnt >= 22`, `dr <= 3 && dc <= 3`) — belong to a
        // single finger unless separated by a deep <= SEP_THD_MIN valley.
        let close_plateau_peaks = if multi_peak {
            let mut min_pr = i32::MAX;
            let mut max_pr = i32::MIN;
            let mut min_pc = i32::MAX;
            let mut max_pc = i32::MIN;
            for k in 0..(dom.peak_cnt as usize) {
                let pk = peaks[dom.peak_indices[k] as usize];
                min_pr = min_pr.min(pk.rx as i32);
                max_pr = max_pr.max(pk.rx as i32);
                min_pc = min_pc.min(pk.tx as i32);
                max_pc = max_pc.max(pk.tx as i32);
            }
            let dr = max_pr - min_pr;
            let dc = max_pc - min_pc;
            (dr <= 2 && dc <= 2) || (dom.peak_cnt >= 3 && dom.node_cnt >= 22 && dr <= 3 && dc <= 3)
        } else {
            false
        };

        let mut best_axis = SplitAxis::None;
        let mut best_cut = 0i32;
        let mut best_score = f32::MAX;

        let axes = [
            SplitAxis::Tx,
            SplitAxis::Rx,
            SplitAxis::PosDiag,
            SplitAxis::NegDiag,
        ];

        for &axis in &axes {
            let (lo, hi) = match axis {
                SplitAxis::Tx => (dom.min_tx as i32 + 1, dom.max_tx as i32 - 1),
                SplitAxis::Rx => (dom.min_rx as i32 + 1, dom.max_rx as i32 - 1),
                SplitAxis::PosDiag => (
                    dom.min_rx as i32 + dom.min_tx as i32 + 1,
                    dom.max_rx as i32 + dom.max_tx as i32 - 1,
                ),
                SplitAxis::NegDiag => (
                    dom.min_rx as i32 - dom.max_tx as i32 + 1,
                    dom.max_rx as i32 - dom.min_tx as i32 - 1,
                ),
                SplitAxis::None => continue,
            };
            if lo > hi {
                continue;
            }

            let (sum_lim, max_lim) = match axis {
                SplitAxis::Tx | SplitAxis::Rx => {
                    if multi_peak {
                        let p0 = peaks[dom.peak_indices[0] as usize];
                        let p1 = peaks[dom.peak_indices[1] as usize];
                        if p0.rx == p1.rx || p0.tx == p1.tx {
                            (SEP_COX_SUM, SEP_COX_MAX)
                        } else {
                            (SEP_RXTX_SUM, SEP_RXTX_MAX)
                        }
                    } else {
                        (SEP_RXTX_SUM, SEP_RXTX_MAX)
                    }
                }
                SplitAxis::PosDiag | SplitAxis::NegDiag => (SEP_DIAG_SUM, SEP_DIAG_MAX),
                SplitAxis::None => continue,
            };

            for cut in lo..=hi {
                if multi_peak {
                    let p0 = peaks[dom.peak_indices[0] as usize];
                    let p1 = peaks[dom.peak_indices[1] as usize];
                    let c0 = match axis {
                        SplitAxis::Tx => p0.tx as i32,
                        SplitAxis::Rx => p0.rx as i32,
                        SplitAxis::PosDiag => p0.rx as i32 + p0.tx as i32,
                        SplitAxis::NegDiag => p0.rx as i32 - p0.tx as i32,
                        SplitAxis::None => 0,
                    };
                    let c1 = match axis {
                        SplitAxis::Tx => p1.tx as i32,
                        SplitAxis::Rx => p1.rx as i32,
                        SplitAxis::PosDiag => p1.rx as i32 + p1.tx as i32,
                        SplitAxis::NegDiag => p1.rx as i32 - p1.tx as i32,
                        SplitAxis::None => 0,
                    };
                    if !((c0 < cut && c1 > cut) || (c1 < cut && c0 > cut)) {
                        continue;
                    }
                }

                if let Some((sr, mr, _sv, min_half_max)) =
                    eval_axis_cut(diff_filt, label_map, &dom, axis, cut)
                {
                    if !multi_peak && min_half_max < 220 {
                        continue;
                    }
                    let strong_valley = !close_plateau_peaks && sr <= sum_lim && mr <= max_lim;
                    let deep_dip = mr <= SEP_THD_MIN
                        || (multi_peak && !close_plateau_peaks && mr <= max_lim && mr <= 0.65 && {
                            let p1_val = peaks[dom.peak_indices[1] as usize].val as f32;
                            p1_val * (1.0 - mr) >= island_th as f32
                        });
                    if strong_valley || deep_dip {
                        let score = sr + mr;
                        if score < best_score {
                            best_score = score;
                            best_axis = axis;
                            best_cut = cut;
                        }
                    }
                }
            }
        }

        if best_axis == SplitAxis::None {
            continue;
        }

        let new_id = (*domain_cnt + 1) as u8;
        let mut d_a = ConnectedDomain {
            id: dom.id,
            min_rx: u8::MAX,
            max_rx: 0,
            min_tx: u8::MAX,
            max_tx: 0,
            ..ConnectedDomain::default()
        };
        let mut d_b = ConnectedDomain {
            id: new_id,
            min_rx: u8::MAX,
            max_rx: 0,
            min_tx: u8::MAX,
            max_tx: 0,
            ..ConnectedDomain::default()
        };
        let mut peak_b = Peak::default();

        for r in (dom.min_rx as usize)..=(dom.max_rx as usize) {
            for c in (dom.min_tx as usize)..=(dom.max_tx as usize) {
                let idx = r * STRIDE + c;
                if label_map[idx] != dom.id {
                    continue;
                }
                let coord = match best_axis {
                    SplitAxis::Tx => c as i32,
                    SplitAxis::Rx => r as i32,
                    SplitAxis::PosDiag => r as i32 + c as i32,
                    SplitAxis::NegDiag => r as i32 - c as i32,
                    SplitAxis::None => 0,
                };
                let to_b = coord > best_cut || (coord == best_cut && (r + c) & 1 == 1);
                let v = diff_filt.data[idx];
                let target = if to_b {
                    label_map[idx] = new_id;
                    if v > peak_b.val {
                        peak_b = Peak {
                            rx: r as u8,
                            tx: c as u8,
                            val: v,
                            orig_val: v,
                            domain_id: new_id,
                            is_edge: r == 0 || r == ROWS - 1 || c == 0 || c == COLS - 1,
                            active: true,
                            valid: true,
                        };
                    }
                    &mut d_b
                } else {
                    &mut d_a
                };

                target.node_cnt += 1;
                target.diff_sum += v.max(0) as i32;
                if (r as u8) < target.min_rx {
                    target.min_rx = r as u8;
                }
                if (r as u8) > target.max_rx {
                    target.max_rx = r as u8;
                }
                if (c as u8) < target.min_tx {
                    target.min_tx = c as u8;
                }
                if (c as u8) > target.max_tx {
                    target.max_tx = c as u8;
                }
            }
        }

        if d_a.node_cnt == 0 || d_b.node_cnt == 0 {
            for r in (dom.min_rx as usize)..=(dom.max_rx as usize) {
                for c in (dom.min_tx as usize)..=(dom.max_tx as usize) {
                    let idx = r * STRIDE + c;
                    if label_map[idx] == new_id {
                        label_map[idx] = dom.id;
                    }
                }
            }
            continue;
        }

        d_a.is_edge = d_a.min_rx == 0
            || d_a.max_rx == (ROWS - 1) as u8
            || d_a.min_tx == 0
            || d_a.max_tx == (COLS - 1) as u8;
        d_b.is_edge = d_b.min_rx == 0
            || d_b.max_rx == (ROWS - 1) as u8
            || d_b.min_tx == 0
            || d_b.max_tx == (COLS - 1) as u8;

        domains[di] = d_a;
        domains[*domain_cnt] = d_b;
        *domain_cnt += 1;
        splits += 1;

        if !multi_peak && peak_b.val > 0 && *peak_cnt < MAX_PEAKS {
            peaks[*peak_cnt] = peak_b;
            *peak_cnt += 1;
        }
    }

    if splits > 0 {
        match_peaks_with_domains(peaks, *peak_cnt, label_map, domains, *domain_cnt);
    }
    splits
}

/// Reject thin, noisy, or small newly landed domains (`point_filter_defer`).
///
/// Returns `true` if the candidate should be deferred/rejected.
pub fn point_filter_defer(
    diff_raw: &Matrix18x40,
    cand: &TouchCandidate,
    cfg: &AlgConfig,
    frame_max_diff: i16,
) -> bool {
    // Never permanently starve an edge touch (`is_edge`).
    if cand.is_edge {
        return false;
    }

    let small_thd = cfg.point_filter_small_thd; // 450 TM / 400 CSOT
    let pf_thd = cfg.point_filter_thd; // 500
    let area_max = cfg.point_filter_area_max; // 7
    let dr = cand.max_rx.saturating_sub(cand.min_rx);
    let dc = cand.max_tx.saturating_sub(cand.min_tx);

    // Match stock `decompiled_libtouchreport_alg.c:40863, 41031`:
    // Novatek (`ic_vendor_id == 5`, bitmask `0x34`) bypasses small/big/thin-strip
    // defer blocks and keeps only the negative-dip check.
    let bypass_vendor = ((1u32 << (cfg.ic_vendor_id & 0x1f)) & 0x34) != 0;

    if !bypass_vendor {
        // 1. Single-column or 1-node weak interior spike rejection.
        if dc == 0 && cand.area < 4 && cand.peak_val < small_thd {
            return true;
        }
        if cand.area <= 1 && cand.peak_val < pf_thd {
            return true;
        }

        // 2. Dynamic shoulder/tail threshold check.
        let dyn_thd = pf_thd.min((POINT_FILTER_COEF * frame_max_diff as i32) / 10);
        if cand.area <= 4 && cand.peak_val < small_thd {
            return true;
        }
        if cand.area >= area_max && cand.peak_val < dyn_thd && cand.peak_val < pf_thd {
            return true;
        }
    }

    // 3. Negative-dip 4-neighbor noise floor check around peak/center.
    let cr = cand.peak_rx as usize;
    let cc = cand.peak_tx as usize;
    let has_neg_dip = (cr > 0 && diff_raw.get(cr - 1, cc) < ABNORMAL_VALUE)
        || (cr + 1 < ROWS && diff_raw.get(cr + 1, cc) < ABNORMAL_VALUE)
        || (cc > 0 && diff_raw.get(cr, cc - 1) < ABNORMAL_VALUE)
        || (cc + 1 < COLS && diff_raw.get(cr, cc + 1) < ABNORMAL_VALUE);
    if has_neg_dip && cand.peak_val < pf_thd {
        return true;
    }

    if !bypass_vendor {
        // 4. Thin elongated strip guard.
        if dc >= 5 && dr < 3 && cand.peak_val < pf_thd {
            return true;
        }
    }

    false
}

/// Scalar weighted centroid accumulation over `diff_raw` inside `[min_r..=max_r] × [min_c..=max_c]`.
pub fn accumulate_centroid_scalar(
    diff_raw: &Matrix18x40,
    block_mask: &[u8; ROWS * STRIDE],
    min_r: usize,
    max_r: usize,
    min_c: usize,
    max_c: usize,
    reduce_level: i16,
) -> CentroidResult {
    let mut sum_x = 0.0f32;
    let mut sum_y = 0.0f32;
    let mut wsum = 0i32;
    let mut cnt = 0i32;

    for r in min_r..=max_r {
        let mx = DEFAULT_MAP_X_ROW[r];
        let base = r * STRIDE;
        for c in min_c..=max_c {
            let idx = base + c;
            if block_mask[idx] == 0 {
                continue;
            }
            let w = (diff_raw.data[idx] as i32 - reduce_level as i32).max(0);
            if w > 0 {
                let ws = w * SUPER_RES;
                sum_x += (ws * mx) as f32;
                sum_y += (ws * DEFAULT_MAP_Y_COL[c]) as f32;
                wsum += w;
                cnt += 1;
            }
        }
    }

    if wsum > 0 {
        let inv = 1.0f32 / (wsum as f32);
        CentroidResult {
            x_raw: sum_x * inv,
            y_raw: sum_y * inv,
            weight_sum: wsum,
            node_cnt: cnt,
        }
    } else {
        CentroidResult::default()
    }
}

/// ARM64 NEON 4-wide (`int32x4_t` / `float32x4_t`) weighted centroid accumulation.
#[cfg(target_arch = "aarch64")]
pub unsafe fn accumulate_centroid_neon(
    diff_raw: &Matrix18x40,
    block_mask: &[u8; ROWS * STRIDE],
    min_r: usize,
    max_r: usize,
    min_c: usize,
    max_c: usize,
    reduce_level: i16,
) -> CentroidResult {
    use core::arch::aarch64::*;

    let v_red = vdupq_n_s32(reduce_level as i32);
    let v_zero = vdupq_n_s32(0);
    let v_rf = vdupq_n_s32(SUPER_RES);

    let mut acc_x = vdupq_n_f32(0.0);
    let mut acc_y = vdupq_n_f32(0.0);
    let mut acc_w = vdupq_n_s32(0);
    let mut acc_n = vdupq_n_s32(0);

    for r in min_r..=max_r {
        let base = r * STRIDE;
        let v_mx = vdupq_n_s32(DEFAULT_MAP_X_ROW[r]);
        let mut c = min_c;

        while c + 4 <= max_c + 1 {
            let idx = base + c;
            let d16 = vld1_s16(diff_raw.data.as_ptr().add(idx));
            let d32 = vmovl_s16(d16);

            let m_arr: [u32; 4] = [
                if block_mask[idx] != 0 { u32::MAX } else { 0 },
                if block_mask[idx + 1] != 0 { u32::MAX } else { 0 },
                if block_mask[idx + 2] != 0 { u32::MAX } else { 0 },
                if block_mask[idx + 3] != 0 { u32::MAX } else { 0 },
            ];
            let active = vld1q_u32(m_arr.as_ptr());

            let w = vandq_s32(
                vmaxq_s32(vsubq_s32(d32, v_red), v_zero),
                vreinterpretq_s32_u32(active),
            );
            let pos = vcgtq_s32(w, v_zero);
            let ws = vmulq_s32(w, v_rf);
            let v_my = vld1q_s32(DEFAULT_MAP_Y_COL.as_ptr().add(c));

            acc_x = vaddq_f32(acc_x, vcvtq_f32_s32(vmulq_s32(ws, v_mx)));
            acc_y = vaddq_f32(acc_y, vcvtq_f32_s32(vmulq_s32(ws, v_my)));
            acc_w = vaddq_s32(acc_w, w);
            acc_n = vsubq_s32(acc_n, vreinterpretq_s32_u32(pos));
            c += 4;
        }

        let mut tail_x = 0.0f32;
        let mut tail_y = 0.0f32;
        let mut tail_w = 0i32;
        let mut tail_n = 0i32;
        while c <= max_c {
            let idx = base + c;
            if block_mask[idx] != 0 {
                let w = (diff_raw.data[idx] as i32 - reduce_level as i32).max(0);
                if w > 0 {
                    let ws = w * SUPER_RES;
                    tail_x += (ws * DEFAULT_MAP_X_ROW[r]) as f32;
                    tail_y += (ws * DEFAULT_MAP_Y_COL[c]) as f32;
                    tail_w += w;
                    tail_n += 1;
                }
            }
            c += 1;
        }
        if tail_w > 0 {
            acc_x = vsetq_lane_f32(vgetq_lane_f32(acc_x, 0) + tail_x, acc_x, 0);
            acc_y = vsetq_lane_f32(vgetq_lane_f32(acc_y, 0) + tail_y, acc_y, 0);
            acc_w = vsetq_lane_s32(vgetq_lane_s32(acc_w, 0) + tail_w, acc_w, 0);
            acc_n = vsetq_lane_s32(vgetq_lane_s32(acc_n, 0) + tail_n, acc_n, 0);
        }
    }

    let wsum = vaddvq_s32(acc_w);
    let cnt = vaddvq_s32(acc_n);
    if wsum > 0 {
        let inv = 1.0f32 / (wsum as f32);
        CentroidResult {
            x_raw: vaddvq_f32(acc_x) * inv,
            y_raw: vaddvq_f32(acc_y) * inv,
            weight_sum: wsum,
            node_cnt: cnt,
        }
    } else {
        CentroidResult::default()
    }
}

/// Top-level weighted centroid accumulator (`caculate_coordinates`), dispatching to NEON
/// on `aarch64` and scalar fallback elsewhere.
pub fn neon_accumulate_centroid(
    diff_raw: &Matrix18x40,
    block_mask: &[u8; ROWS * STRIDE],
    min_r: usize,
    max_r: usize,
    min_c: usize,
    max_c: usize,
    reduce_level: i16,
) -> CentroidResult {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        accumulate_centroid_neon(diff_raw, block_mask, min_r, max_r, min_c, max_c, reduce_level)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        accumulate_centroid_scalar(diff_raw, block_mask, min_r, max_r, min_c, max_c, reduce_level)
    }
}

/// Edge/border bias compensation (`mapping_axis`).
///
/// Linear stretch on X (`default_mapping_x` `34..1246` -> `0..127999`) and quadratic stretch
/// on Y (`default_mapping_y` `35..2738` -> `0..277199`).
#[inline]
pub fn mapping_axis(x_raw: i32, y_raw: i32) -> (i32, i32) {
    let w_scaled = SCREEN_W * SUPER_RES; // 128000
    let h_scaled = SCREEN_H * SUPER_RES; // 277200

    let x = if x_raw < EDGE_X_L {
        let dx = ((EDGE_K_XL as i64 * (EDGE_X_L - x_raw) as i64) / EDGE_BASE as i64) as i32;
        let dx = dx.min(EDGE_X_L - 1);
        EDGE_X_L - dx - 1
    } else if x_raw > w_scaled - EDGE_X_R {
        let dx = ((EDGE_K_XR as i64 * (x_raw - (w_scaled - EDGE_X_R)) as i64) / EDGE_BASE as i64)
            as i32;
        let dx = dx.min(EDGE_X_R - 1);
        (w_scaled - EDGE_X_R) + dx
    } else {
        x_raw
    };

    let y = if y_raw < EDGE_Y_U {
        let d = (EDGE_Y_U - y_raw) as i64;
        let dy = (((EDGE_BASE as i64 + 8 * d) * d) / EDGE_BASE as i64) as i32;
        let dy = dy.min(EDGE_Y_U - 1);
        EDGE_Y_U - dy - 1
    } else if y_raw > h_scaled - EDGE_Y_D {
        let d = (y_raw - (h_scaled - EDGE_Y_D)) as i64;
        let dy = (((EDGE_BASE as i64 + 8 * d) * d) / EDGE_BASE as i64) as i32;
        let dy = dy.min(EDGE_Y_D - 1);
        (h_scaled - EDGE_Y_D) + dy
    } else {
        y_raw
    };

    (x.clamp(0, MAX_X), y.clamp(0, MAX_Y))
}

/// 2nd-moment PCA ellipse fit (`caculate_angle` / `fitting_ellipse`).
pub fn compute_ellipse_geometry(
    diff_filt: &Matrix18x40,
    block_mask: &[u8; ROWS * STRIDE],
    min_r: usize,
    max_r: usize,
    min_c: usize,
    max_c: usize,
    peak_val: i16,
) -> EllipseGeometry {
    if peak_val <= 0 {
        return EllipseGeometry::default();
    }
    let inv_peak = 1.0f32 / (peak_val as f32);

    let mut wsum = 0.0f32;
    let mut mean_u = 0.0f32;
    let mut mean_v = 0.0f32;
    for r in min_r..=max_r {
        let base = r * STRIDE;
        for c in min_c..=max_c {
            let idx = base + c;
            if block_mask[idx] == 0 {
                continue;
            }
            let w = (diff_filt.data[idx].max(0) as f32) * inv_peak;
            if w > 0.0 {
                wsum += w;
                mean_u += w * (r as f32);
                mean_v += w * (c as f32);
            }
        }
    }
    if wsum <= 1e-6 {
        return EllipseGeometry::default();
    }
    mean_u /= wsum;
    mean_v /= wsum;

    let mut muu = 0.0f32;
    let mut mvv = 0.0f32;
    let mut muv = 0.0f32;
    for r in min_r..=max_r {
        let base = r * STRIDE;
        let du = (r as f32) - mean_u;
        for c in min_c..=max_c {
            let idx = base + c;
            if block_mask[idx] == 0 {
                continue;
            }
            let w = (diff_filt.data[idx].max(0) as f32) * inv_peak;
            if w > 0.0 {
                let dv = (c as f32) - mean_v;
                muu += w * du * du;
                mvv += w * dv * dv;
                muv += w * du * dv;
            }
        }
    }

    let diff = mvv - muu;
    let disc = sqrt_f32(4.0 * muv * muv + diff * diff);
    let lam_pos = (0.5 * (muu + mvv + disc)).max(0.0);
    let lam_neg = (0.5 * (muu + mvv - disc)).max(0.0);

    let major = round_i32(1.2 * 71.0 * sqrt_f32(lam_pos / wsum)).max(1);
    let minor = round_i32(1.2 * 71.0 * sqrt_f32(lam_neg / wsum)).max(1);

    let theta = 0.5 * atan2_f32(2.0 * muv, diff);
    let deg = round_i32(theta * (180.0 / core::f32::consts::PI)).clamp(-90, 90);

    EllipseGeometry {
        major,
        minor,
        orientation: deg,
    }
}

/// Closed-form 2nd-moment PCA ellipse geometry from pre-accumulated 0th/1st/2nd moments.
#[inline]
fn ellipse_from_moments(
    w_sum: f32,
    sr: f32,
    sc: f32,
    srr: f32,
    scc: f32,
    src: f32,
    peak_val: i16,
) -> EllipseGeometry {
    if peak_val <= 0 || w_sum <= 1e-6 {
        return EllipseGeometry::default();
    }
    let inv_w = 1.0f32 / w_sum;
    let mean_u = sr * inv_w;
    let mean_v = sc * inv_w;
    let var_u = (srr * inv_w - mean_u * mean_u).max(0.0);
    let var_v = (scc * inv_w - mean_v * mean_v).max(0.0);
    let cov_uv = src * inv_w - mean_u * mean_v;

    let diff = var_v - var_u;
    let disc = sqrt_f32(4.0 * cov_uv * cov_uv + diff * diff);
    let lam_pos = (0.5 * (var_u + var_v + disc)).max(0.0);
    let lam_neg = (0.5 * (var_u + var_v - disc)).max(0.0);

    let major = round_i32(1.2 * 71.0 * sqrt_f32(lam_pos)).max(1);
    let minor = round_i32(1.2 * 71.0 * sqrt_f32(lam_neg)).max(1);

    let theta = 0.5 * atan2_f32(2.0 * cov_uv, diff);
    let deg = round_i32(theta * (180.0 / core::f32::consts::PI)).clamp(-90, 90);

    EllipseGeometry {
        major,
        minor,
        orientation: deg,
    }
}

/// Scalar single-pass centroid (`sum_w, sum_x, sum_y`), 1st/2nd node moments
/// (`sr, sc, srr, scc, src`), `ContactCovariance`, and `EllipseGeometry` over
/// `[min_r..=max_r] × [min_c..=max_c]`. Bit-equivalent to `compute_centroid_and_cov_neon`.
pub fn compute_centroid_and_cov_scalar(
    diff_filt: &Matrix18x40,
    block_mask: &[u8; ROWS * STRIDE],
    min_r: usize,
    max_r: usize,
    min_c: usize,
    max_c: usize,
    peak_val: i16,
) -> FusedCentroidCov {
    let r_end = max_r.min(ROWS - 1);
    let c_end = max_c.min(COLS - 1);

    let mut w_sum = 0.0f32;
    let mut sum_x = 0.0f32;
    let mut sum_y = 0.0f32;
    let mut sr = 0.0f32;
    let mut sc = 0.0f32;
    let mut srr = 0.0f32;
    let mut scc = 0.0f32;
    let mut src = 0.0f32;
    let mut max_w = 0.0f32;
    let mut area = 0u16;

    for r in min_r..=r_end {
        let base = r * STRIDE;
        let rf = r as f32;
        let r2f = rf * rf;
        let mx_sr = (DEFAULT_MAP_X_ROW[r] * SUPER_RES) as f32;

        let mut row_w = 0.0f32;
        let mut row_sc = 0.0f32;
        let mut row_scc = 0.0f32;
        let mut row_sy = 0.0f32;

        for c in min_c..=c_end {
            let idx = base + c;
            if block_mask[idx] == 0 {
                continue;
            }
            let v = diff_filt.data[idx];
            if v > 0 {
                let w = v as f32;
                let cf = c as f32;
                row_w += w;
                row_sc += w * cf;
                row_scc += w * cf * cf;
                row_sy += w * ((DEFAULT_MAP_Y_COL[c] * SUPER_RES) as f32);
                if w > max_w {
                    max_w = w;
                }
                area = area.saturating_add(1);
            }
        }

        w_sum += row_w;
        sum_x += row_w * mx_sr;
        sum_y += row_sy;
        sr += row_w * rf;
        srr += row_w * r2f;
        sc += row_sc;
        scc += row_scc;
        src += row_sc * rf;
    }

    let centroid = if w_sum > 0.0 {
        let inv_w = 1.0f32 / w_sum;
        CentroidResult {
            x_raw: sum_x * inv_w,
            y_raw: sum_y * inv_w,
            weight_sum: round_i32(w_sum),
            node_cnt: area as i32,
        }
    } else {
        CentroidResult::default()
    };

    let cov =
        crate::water_palm::covariance_from_moments(area, w_sum, max_w, sr, sc, srr, scc, src);
    let ellipse = ellipse_from_moments(w_sum, sr, sc, srr, scc, src, peak_val);

    FusedCentroidCov {
        centroid,
        cov,
        ellipse,
    }
}

/// Fused single-pass ARM64 NEON (`vfmaq_f32`) kernel computing centroid
/// (`sum_w, sum_x, sum_y`), 1st/2nd node moments (`sr, sc, srr, scc, src`),
/// `ContactCovariance`, and `EllipseGeometry` in ONE pass over `[min_r..=max_r] × [min_c..=max_c]`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn compute_centroid_and_cov_neon(
    diff_filt: &Matrix18x40,
    block_mask: &[u8; ROWS * STRIDE],
    min_r: usize,
    max_r: usize,
    min_c: usize,
    max_c: usize,
    peak_val: i16,
) -> FusedCentroidCov {
    use core::arch::aarch64::*;

    let r_end = max_r.min(ROWS - 1);
    let c_end = max_c.min(COLS - 1);

    let v_zero_i32 = vdupq_n_s32(0);
    let v_zero_f32 = vdupq_n_f32(0.0);

    let mut w_sum = 0.0f32;
    let mut sum_x = 0.0f32;
    let mut sum_y = 0.0f32;
    let mut sr = 0.0f32;
    let mut sc = 0.0f32;
    let mut srr = 0.0f32;
    let mut scc = 0.0f32;
    let mut src = 0.0f32;
    let mut max_w = 0.0f32;
    let mut area = 0u16;

    for r in min_r..=r_end {
        let base = r * STRIDE;
        let rf = r as f32;
        let r2f = rf * rf;
        let mx_sr = (DEFAULT_MAP_X_ROW[r] * SUPER_RES) as f32;

        let mut v_row_w = v_zero_f32;
        let mut v_row_sc = v_zero_f32;
        let mut v_row_scc = v_zero_f32;
        let mut v_row_sy = v_zero_f32;
        let mut v_row_max = v_zero_f32;
        let mut v_row_area = v_zero_i32;

        let mut c = min_c;
        while c + 4 <= c_end + 1 {
            let idx = base + c;
            let d16 = vld1_s16(diff_filt.data.as_ptr().add(idx));
            let d32 = vmovl_s16(d16);

            let m_arr: [u32; 4] = [
                if block_mask[idx] != 0 { u32::MAX } else { 0 },
                if block_mask[idx + 1] != 0 { u32::MAX } else { 0 },
                if block_mask[idx + 2] != 0 { u32::MAX } else { 0 },
                if block_mask[idx + 3] != 0 { u32::MAX } else { 0 },
            ];
            let active = vld1q_u32(m_arr.as_ptr());

            let w_i32 = vandq_s32(
                vmaxq_s32(d32, v_zero_i32),
                vreinterpretq_s32_u32(active),
            );
            let pos = vcgtq_s32(w_i32, v_zero_i32);
            let w_f = vcvtq_f32_s32(w_i32);

            let vc = vld1q_f32(COL_IDX_F32.as_ptr().add(c));
            let vc2 = vld1q_f32(COL_IDX_SQ_F32.as_ptr().add(c));
            let vmy = vld1q_f32(MAP_Y_SR_F32.as_ptr().add(c));

            v_row_w = vaddq_f32(v_row_w, w_f);
            v_row_sc = vfmaq_f32(v_row_sc, w_f, vc);
            v_row_scc = vfmaq_f32(v_row_scc, w_f, vc2);
            v_row_sy = vfmaq_f32(v_row_sy, w_f, vmy);
            v_row_max = vmaxq_f32(v_row_max, w_f);
            v_row_area = vsubq_s32(v_row_area, vreinterpretq_s32_u32(pos));
            c += 4;
        }

        let mut row_w = vaddvq_f32(v_row_w);
        let mut row_sc = vaddvq_f32(v_row_sc);
        let mut row_scc = vaddvq_f32(v_row_scc);
        let mut row_sy = vaddvq_f32(v_row_sy);
        let mut row_max = vmaxvq_f32(v_row_max);
        let mut row_area = vaddvq_s32(v_row_area) as u16;

        while c <= c_end {
            let idx = base + c;
            if block_mask[idx] != 0 {
                let v = diff_filt.data[idx];
                if v > 0 {
                    let w = v as f32;
                    let cf = c as f32;
                    row_w += w;
                    row_sc += w * cf;
                    row_scc += w * cf * cf;
                    row_sy += w * MAP_Y_SR_F32[c];
                    if w > row_max {
                        row_max = w;
                    }
                    row_area = row_area.saturating_add(1);
                }
            }
            c += 1;
        }

        w_sum += row_w;
        sum_x += row_w * mx_sr;
        sum_y += row_sy;
        sr += row_w * rf;
        srr += row_w * r2f;
        sc += row_sc;
        scc += row_scc;
        src += row_sc * rf;
        if row_max > max_w {
            max_w = row_max;
        }
        area = area.saturating_add(row_area);
    }

    let centroid = if w_sum > 0.0 {
        let inv_w = 1.0f32 / w_sum;
        CentroidResult {
            x_raw: sum_x * inv_w,
            y_raw: sum_y * inv_w,
            weight_sum: round_i32(w_sum),
            node_cnt: area as i32,
        }
    } else {
        CentroidResult::default()
    };

    let cov =
        crate::water_palm::covariance_from_moments(area, w_sum, max_w, sr, sc, srr, scc, src);
    let ellipse = ellipse_from_moments(w_sum, sr, sc, srr, scc, src, peak_val);

    FusedCentroidCov {
        centroid,
        cov,
        ellipse,
    }
}

/// Top-level fused single-pass centroid, 2×2 covariance, and PCA ellipse dispatcher
/// (ARM64 NEON `vfmaq_f32` on `aarch64`, bit-equivalent scalar fallback elsewhere).
#[inline]
pub fn compute_centroid_and_cov(
    diff_filt: &Matrix18x40,
    block_mask: &[u8; ROWS * STRIDE],
    min_r: usize,
    max_r: usize,
    min_c: usize,
    max_c: usize,
    peak_val: i16,
) -> FusedCentroidCov {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        compute_centroid_and_cov_neon(diff_filt, block_mask, min_r, max_r, min_c, max_c, peak_val)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        compute_centroid_and_cov_scalar(
            diff_filt, block_mask, min_r, max_r, min_c, max_c, peak_val,
        )
    }
}

/// Build the 2-hop expanded halo mask for `dom.id` over baseline-subtracted
/// `diff_raw > reduce_level`, strictly skipping other domains (`label_map != 0`)
/// and guarding hop-2 against bleeding into any neighboring domain.
///
/// The 2-hop soft skirt ensures perimeter nodes hovering near `domain_noise = 100`
/// keep both themselves and their outer skirt (`diff_raw = 26..99`) continuously
/// inside the halo, eliminating both 1st-ring and 2nd-ring threshold cliffs.
fn build_halo_mask(
    diff_raw: &Matrix18x40,
    label_map: &[u8; ROWS * STRIDE],
    dom: &ConnectedDomain,
    reduce_level: i16,
    out_mask: &mut [u8; ROWS * STRIDE],
) -> (usize, usize, usize, usize) {
    let r0 = (dom.min_rx as usize).saturating_sub(2);
    let r1 = ((dom.max_rx as usize) + 2).min(ROWS - 1);
    let c0 = (dom.min_tx as usize).saturating_sub(2);
    let c1 = ((dom.max_tx as usize) + 2).min(COLS - 1);

    // Pass 1: mark core (`0xFF`), hop-1 unassigned skirt (`0x01`), or clear (`0`).
    for r in r0..=r1 {
        let base = r * STRIDE;
        for c in c0..=c1 {
            let idx = base + c;
            if label_map[idx] == dom.id {
                out_mask[idx] = 0xFF;
            } else if label_map[idx] == 0 && diff_raw.data[idx] > reduce_level {
                let adj = (r > 0 && label_map[(r - 1) * STRIDE + c] == dom.id)
                    || (r + 1 < ROWS && label_map[(r + 1) * STRIDE + c] == dom.id)
                    || (c > 0 && label_map[base + c - 1] == dom.id)
                    || (c + 1 < COLS && label_map[base + c + 1] == dom.id);
                out_mask[idx] = if adj { 0x01 } else { 0 };
            } else {
                out_mask[idx] = 0;
            }
        }
    }

    // Pass 2: mark hop-2 unassigned skirt (`0x02`) adjacent to hop-1 (`0x01`),
    // strictly excluded if adjacent to any other domain so close fingers stay isolated.
    for r in r0..=r1 {
        let base = r * STRIDE;
        for c in c0..=c1 {
            let idx = base + c;
            if out_mask[idx] != 0 || label_map[idx] != 0 || diff_raw.data[idx] <= reduce_level {
                continue;
            }
            let touches_other = (r > 0 && {
                let l = label_map[(r - 1) * STRIDE + c];
                l != 0 && l != dom.id
            }) || (r + 1 < ROWS && {
                let l = label_map[(r + 1) * STRIDE + c];
                l != 0 && l != dom.id
            }) || (c > 0 && {
                let l = label_map[base + c - 1];
                l != 0 && l != dom.id
            }) || (c + 1 < COLS && {
                let l = label_map[base + c + 1];
                l != 0 && l != dom.id
            });
            if touches_other {
                continue;
            }
            let adj_hop1 = (r > r0 && out_mask[(r - 1) * STRIDE + c] == 0x01)
                || (r < r1 && out_mask[(r + 1) * STRIDE + c] == 0x01)
                || (c > c0 && out_mask[base + c - 1] == 0x01)
                || (c < c1 && out_mask[base + c + 1] == 0x01);
            if adj_hop1 {
                out_mask[idx] = 0x02;
            }
        }
    }

    (r0, r1, c0, c1)
}

/// Detect elongated/hollow blocks in game mode (`long_block_judge`), elevating `reduce_level`.
#[inline]
fn select_reduce_level(dom: &ConnectedDomain, cfg: &AlgConfig) -> i16 {
    if cfg.game_mode {
        let w = (dom.max_tx - dom.min_tx + 1) as u32;
        let h = (dom.max_rx - dom.min_rx + 1) as u32;
        let area = dom.node_cnt as u32;
        let elongated = (h >= 3 && 3 * w >= 5 * h)
            || (h >= 2 && 2 * w >= 5 * h)
            || (w >= 3 && 3 * h >= 5 * w)
            || (w >= 2 && 2 * h >= 5 * w)
            || (area >= 10 && 100 * area < 61 * w * h);
        if elongated {
            return cfg.filter_noise;
        }
    }
    cfg.coor_cal_reduce_level as i16
}

/// End-to-end peak detection, BFS domain clustering, 4-axis splitting, centroid
/// accumulation, edge bias compensation, and fused single-pass PCA ellipse + covariance extraction.
///
/// Writes up to `MAX_SLOTS` (`12`) `TouchCandidate` records and returns `(cand_cnt, frame_max_diff)`.
pub fn extract_candidates(
    diff_filt: &Matrix18x40,
    diff_raw: &Matrix18x40,
    cfg: &AlgConfig,
    hold: &HoldHysteresisState,
    out_candidates: &mut [TouchCandidate; MAX_SLOTS],
) -> (usize, i16) {
    extract_candidates_with_peaks(diff_filt, diff_raw, cfg, hold, None, out_candidates)
}

/// End-to-end candidate extraction accepting optional pre-scanned peaks (`pre_peaks`) so callers
/// (e.g. `lib.rs` in dry mode) can reuse the `find_peaks_3x3` output without scanning twice.
///
/// When `pre_peaks` is `Some((peaks_slice, frame_max))`, `find_peaks_3x3` is skipped.
/// When `pre_peaks` is `None`, runs `find_peaks_3x3(diff_filt, cfg, hold, ...)`.
pub fn extract_candidates_with_peaks(
    diff_filt: &Matrix18x40,
    diff_raw: &Matrix18x40,
    cfg: &AlgConfig,
    hold: &HoldHysteresisState,
    pre_peaks: Option<(&[Peak], i16)>,
    out_candidates: &mut [TouchCandidate; MAX_SLOTS],
) -> (usize, i16) {
    let mut peaks = [Peak::default(); MAX_PEAKS];
    let (mut peak_cnt, frame_max) = match pre_peaks {
        Some((slice, gmax)) => {
            let n = slice.len().min(MAX_PEAKS);
            peaks[..n].copy_from_slice(&slice[..n]);
            (n, gmax)
        }
        None => find_peaks_3x3(diff_filt, cfg, hold, &mut peaks),
    };
    if peak_cnt == 0 && frame_max < FLAT_THUMB_PEAK_MIN {
        return (0, frame_max);
    }

    let mut label_map = [0u8; ROWS * STRIDE];
    let mut domains = [ConnectedDomain::default(); MAX_DOMAINS];
    let mut domain_cnt =
        search_connected_domain(diff_filt, cfg.domain_noise, &mut label_map, &mut domains);
    if domain_cnt == 0 {
        return (0, frame_max);
    }

    match_peaks_with_domains(&mut peaks, peak_cnt, &label_map, &mut domains, domain_cnt);

    // Flat-thumb plateau rescue: a wide, flat 1-finger press (e.g. full thumb on the
    // UDFPS zone) spreads capacitance across 8+ nodes (`diff_sum >= 1400`) with a lower
    // per-node peak (`170..219`) than a sharp fingertip (`mc_peak_thd = 220`). Rescue
    // such unpeaked wide domains by seeding their maximum node as a synthetic peak.
    for di in 0..domain_cnt {
        if peak_cnt >= MAX_PEAKS {
            break;
        }
        let dom = &mut domains[di];
        if dom.peak_cnt != 0
            || dom.node_cnt < FLAT_THUMB_AREA_MIN
            || dom.diff_sum < FLAT_THUMB_DIFF_SUM_MIN
        {
            continue;
        }
        let mut best_val = 0i16;
        let mut best_r = dom.min_rx;
        let mut best_c = dom.min_tx;
        for r in (dom.min_rx as usize)..=(dom.max_rx as usize) {
            let base = r * STRIDE;
            for c in (dom.min_tx as usize)..=(dom.max_tx as usize) {
                let idx = base + c;
                if label_map[idx] == dom.id {
                    let v = diff_filt.data[idx];
                    if v > best_val {
                        best_val = v;
                        best_r = r as u8;
                        best_c = c as u8;
                    }
                }
            }
        }
        if best_val >= FLAT_THUMB_PEAK_MIN {
            let is_edge =
                best_r == 0 || best_r == (ROWS - 1) as u8 || best_c == 0 || best_c == (COLS - 1) as u8;
            peaks[peak_cnt] = Peak {
                rx: best_r,
                tx: best_c,
                val: best_val,
                orig_val: best_val,
                domain_id: dom.id,
                is_edge,
                active: true,
                valid: true,
            };
            dom.peak_indices[0] = peak_cnt as u8;
            dom.peak_cnt = 1;
            peak_cnt += 1;
        }
    }

    if peak_cnt == 0 {
        return (0, frame_max);
    }
    check_domain_shape(
        diff_filt,
        cfg.island_th,
        &mut label_map,
        &mut domains,
        &mut domain_cnt,
        &mut peaks,
        &mut peak_cnt,
    );

    let mut cand_cnt = 0usize;
    let mut halo_mask = [0u8; ROWS * STRIDE];

    for di in 0..domain_cnt {
        if cand_cnt >= MAX_SLOTS {
            break;
        }
        let dom = domains[di];
        if dom.node_cnt == 0 || dom.peak_cnt == 0 {
            continue;
        }

        let mut best_peak = peaks[dom.peak_indices[0] as usize];
        for k in 1..(dom.peak_cnt as usize) {
            let p = peaks[dom.peak_indices[k] as usize];
            if p.val > best_peak.val {
                best_peak = p;
            }
        }

        let reduce_level = select_reduce_level(&dom, cfg);
        let (r0, r1, c0, c1) =
            build_halo_mask(diff_raw, &label_map, &dom, reduce_level, &mut halo_mask);

        // SOTA 3-Point Log-Gaussian interior sub-pixel centroid + Half-Gaussian Virtual-Node
        // edge projection (`sigma0 = 0.72`) over the local 5×5 neighborhood around `best_peak`,
        // using continuous soft-thresholded baseline-subtracted `(diff_raw - reduce_level).max(0)`
        // strictly inside `halo_mask` so perimeter nodes near `filter_noise = 100` taper smoothly
        // (`w: 0 <-> 1` instead of hard-clipped `0 <-> 100` step jumps).
        let pr = best_peak.rx as usize;
        let pc = best_peak.tx as usize;
        let mut s_row = [0.0f32; 3]; // [pr - 1, pr, pr + 1]
        let mut s_col = [0.0f32; 3]; // [pc - 1, pc, pc + 1]
        let r_lo = pr.saturating_sub(2).max(r0);
        let r_hi = (pr + 2).min(ROWS - 1).min(r1);
        let c_lo = pc.saturating_sub(2).max(c0);
        let c_hi = (pc + 2).min(COLS - 1).min(c1);

        for rr in r_lo..=r_hi {
            let base = rr * STRIDE;
            let dr_i = (rr as isize) - (pr as isize);
            for cc in c_lo..=c_hi {
                let idx = base + cc;
                if halo_mask[idx] == 0 {
                    continue;
                }
                let w = (diff_raw.data[idx] as i32 - reduce_level as i32).max(0) as f32;
                if w > 0.0 {
                    if (-1..=1).contains(&dr_i) {
                        s_row[(dr_i + 1) as usize] += w;
                    }
                    let dc_i = (cc as isize) - (pc as isize);
                    if (-1..=1).contains(&dc_i) {
                        s_col[(dc_i + 1) as usize] += w;
                    }
                }
            }
        }

        // Preserve `diff_filt` moments for PCA ellipse & water/palm 2x2 covariance parity.
        let fused = compute_centroid_and_cov(
            diff_filt,
            &halo_mask,
            r0,
            r1,
            c0,
            c1,
            best_peak.val,
        );

        // Continuous soft-thresholded centroid strictly over `halo_mask` on baseline-subtracted
        // `diff_raw` (`(diff_raw - reduce_level).max(0)`): eliminates 4-10 px single-frame cliffs
        // when perimeter nodes flicker across `filter_noise = 100`.
        let soft_centroid =
            neon_accumulate_centroid(diff_raw, &halo_mask, r0, r1, c0, c1, reduce_level);
        let dom_centroid = if soft_centroid.weight_sum > 0 {
            soft_centroid
        } else {
            fused.centroid
        };

        let (x_raw_f, y_raw_f, used_edge_x, used_edge_y) = if s_row[1] > 0.0 && s_col[1] > 0.0 {
            let row_on_edge = pr == 0 || pr == ROWS - 1;
            let col_on_edge = pc == 0 || pc == COLS - 1;

            let row_pos = if pr == 0 {
                edge_project_low(s_row[1], s_row[2], SOTA_SIGMA0_SQ)
            } else if pr == ROWS - 1 {
                edge_project_high(s_row[1], s_row[0], (ROWS - 1) as f32, SOTA_SIGMA0_SQ)
            } else {
                (pr as f32) + subpixel_1d_interior(s_row[0], s_row[1], s_row[2])
            };
            let col_pos = if pc == 0 {
                edge_project_low(s_col[1], s_col[2], SOTA_SIGMA0_SQ)
            } else if pc == COLS - 1 {
                edge_project_high(s_col[1], s_col[0], (COLS - 1) as f32, SOTA_SIGMA0_SQ)
            } else {
                (pc as f32) + subpixel_1d_interior(s_col[0], s_col[1], s_col[2])
            };

            let x_lg = map_node_to_super_res(row_pos, &DEFAULT_MAP_X_ROW, ROWS - 1);
            let y_lg = map_node_to_super_res(col_pos, &DEFAULT_MAP_Y_COL, COLS - 1);

            // Smoothly blend from 3-point Log-Gaussian to NEON full-domain soft-threshold centroid
            // (`dom_centroid`) using continuous soft-energy ratio `w_sum / peak_val` (zero discrete
            // `dom.node_cnt` ±0.25 step cliffs, zero peak-hop teleports).
            if dom_centroid.weight_sum > 0 {
                let w_area = if best_peak.val > 0 && dom_centroid.weight_sum > 0 {
                    let energy_ratio = (dom_centroid.weight_sum as f32) / (best_peak.val as f32);
                    ((energy_ratio - 2.6) * 0.45).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let w_multi = if dom.peak_cnt >= 2 { 1.0f32 } else { 0.0f32 };

                let wx = if row_on_edge {
                    0.0
                } else if s_row[1] < s_row[0] || s_row[1] < s_row[2] {
                    1.0
                } else {
                    let c_row = log_concavity_1d(s_row[0], s_row[1], s_row[2]);
                    let w_flat = ((1.0 - c_row) * 2.5).clamp(0.0, 1.0);
                    let ratio = s_row[0].max(s_row[2]) / s_row[1];
                    let w_tie = ((ratio - 0.72) * 10.0).clamp(0.0, 1.0);
                    w_area.max(w_flat).max(w_tie).max(w_multi)
                };
                let wy = if col_on_edge {
                    0.0
                } else if s_col[1] < s_col[0] || s_col[1] < s_col[2] {
                    1.0
                } else {
                    let c_col = log_concavity_1d(s_col[0], s_col[1], s_col[2]);
                    let w_flat = ((1.0 - c_col) * 2.5).clamp(0.0, 1.0);
                    let ratio = s_col[0].max(s_col[2]) / s_col[1];
                    let w_tie = ((ratio - 0.72) * 10.0).clamp(0.0, 1.0);
                    w_area.max(w_flat).max(w_tie).max(w_multi)
                };

                (
                    x_lg + wx * (dom_centroid.x_raw - x_lg),
                    y_lg + wy * (dom_centroid.y_raw - y_lg),
                    row_on_edge,
                    col_on_edge,
                )
            } else {
                (x_lg, y_lg, row_on_edge, col_on_edge)
            }
        } else {
            if dom_centroid.weight_sum <= 0 {
                continue;
            }
            (dom_centroid.x_raw, dom_centroid.y_raw, false, false)
        };

        let x_int = round_i32(x_raw_f).clamp(0, MAX_X);
        let y_int = round_i32(y_raw_f).clamp(0, MAX_Y);
        // Avoid double-stretching bezel coordinates on axes already projected by Half-Gaussian.
        let (x_map_full, y_map_full) = mapping_axis(x_int, y_int);
        let x_mapped = if used_edge_x { x_int } else { x_map_full };
        let y_mapped = if used_edge_y { y_int } else { y_map_full };
        let ell = fused.ellipse;
        let cov = fused.cov;
        let cov_kappa_milli = round_i32((cov.kappa * 1000.0).clamp(0.0, 65_000.0)) as u16;
        let cov_cos2_phi_milli = round_i32((cov.cos2_phi * 1000.0).clamp(0.0, 1000.0)) as u16;

        let mut border_node_count: u16 = 0;
        for r in (dom.min_rx as usize)..=(dom.max_rx as usize) {
            let base = r * STRIDE;
            let on_r_border = r == 0 || r == ROWS - 1;
            for c in (dom.min_tx as usize)..=(dom.max_tx as usize) {
                if !on_r_border && c != 0 && c != COLS - 1 {
                    continue;
                }
                let idx = base + c;
                if label_map[idx] == dom.id && diff_filt.data[idx] > cfg.edge_area_peak_thd {
                    border_node_count = border_node_count.saturating_add(1);
                }
            }
        }

        out_candidates[cand_cnt] = TouchCandidate {
            x: x_mapped,
            y: y_mapped,
            peak_val: best_peak.val as i32,
            prev_peak_diff: 0,
            diff_sum: dom.diff_sum,
            area: dom.node_cnt as i32,
            border_node_count,
            major: ell.major,
            minor: ell.minor,
            orientation: ell.orientation,
            cov_kappa_milli,
            cov_cos2_phi_milli,
            peak_rx: best_peak.rx,
            peak_tx: best_peak.tx,
            min_rx: dom.min_rx,
            max_rx: dom.max_rx,
            min_tx: dom.min_tx,
            max_tx: dom.max_tx,
            domain_id: dom.id,
            is_edge: dom.is_edge || best_peak.is_edge,
            is_corner: dom.is_corner,
            is_palm: false,
            valid: true,
        };
        cand_cnt += 1;
    }

    (cand_cnt, frame_max)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stamp a synthetic 2D Gaussian finger blob into a `Matrix18x40`.
    fn stamp_gaussian(m: &mut Matrix18x40, cr: f32, cc: f32, amp: f32, sigma: f32) {
        let inv2s2 = 1.0 / (2.0 * sigma * sigma);
        for r in 0..ROWS {
            for c in 0..COLS {
                let dr = r as f32 - cr;
                let dc = c as f32 - cc;
                let x = (dr * dr + dc * dc) * inv2s2;
                let g = if x > 12.0 {
                    0.0
                } else {
                    let t = 1.0 + x * 0.0625;
                    let t2 = t * t;
                    let t4 = t2 * t2;
                    let t8 = t4 * t4;
                    1.0 / (t8 * t8)
                };
                let v = (amp * g) as i32;
                let cur = m.get(r, c) as i32;
                m.set(r, c, (cur + v).min(i16::MAX as i32) as i16);
            }
        }
    }

    #[test]
    fn test_one_finger_centroid_center_and_edges() {
        let cfg = AlgConfig::for_csot();
        let hold = HoldHysteresisState::new();

        // 1. Center finger at (r=8, c=19) -> DEFAULT_MAP_X_ROW[8]=603, DEFAULT_MAP_Y_COL[19]=1384.
        let mut mat = Matrix18x40::new();
        stamp_gaussian(&mut mat, 8.0, 19.0, 650.0, 1.1);
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];
        let (cnt, _) = extract_candidates(&mat, &mat, &cfg, &hold, &mut cands);
        assert_eq!(cnt, 1, "expected 1 center candidate");
        assert!(
            (cands[0].x - 60_300).abs() <= 50,
            "center X {} expected ~60300",
            cands[0].x
        );
        assert!(
            (cands[0].y - 138_400).abs() <= 50,
            "center Y {} expected ~138400",
            cands[0].y
        );

        // 2. Top-left corner (r=0, c=0) -> mapping_axis stretches to exact (0, 0).
        let mut mat_tl = Matrix18x40::new();
        mat_tl.set(0, 0, 650);
        let (cnt_tl, _) = extract_candidates(&mat_tl, &mat_tl, &cfg, &hold, &mut cands);
        assert_eq!(cnt_tl, 1);
        assert_eq!(cands[0].x, 0, "top-left X must reach 0");
        assert_eq!(cands[0].y, 0, "top-left Y must reach 0");

        // 3. Bottom-right corner (r=17, c=38) -> mapping_axis stretches to exact (127999, 277199).
        let mut mat_br = Matrix18x40::new();
        mat_br.set(ROWS - 1, COLS - 1, 650);
        let (cnt_br, _) = extract_candidates(&mat_br, &mat_br, &cfg, &hold, &mut cands);
        assert_eq!(cnt_br, 1);
        assert_eq!(cands[0].x, MAX_X);
        assert_eq!(cands[0].y, MAX_Y);
    }

    #[test]
    fn test_two_finger_close_blob_splitting() {
        let cfg = AlgConfig::for_csot();
        let hold = HoldHysteresisState::new();
        let mut mat = Matrix18x40::new();

        // Two close fingers separated by 3.0 nodes along TX (c=15 and c=18, row r=9)
        // with ~3.8 mm fingertip radius (sigma=0.85 nodes) so skirts merge into 1 BFS domain.
        stamp_gaussian(&mut mat, 9.0, 15.0, 620.0, 0.85);
        stamp_gaussian(&mut mat, 9.0, 18.0, 620.0, 0.85);

        assert!(mat.get(9, 16) > cfg.domain_noise);
        assert!(mat.get(9, 17) > cfg.domain_noise);
        let mut lbl = [0u8; ROWS * STRIDE];
        let mut doms = [ConnectedDomain::default(); MAX_DOMAINS];
        assert_eq!(
            search_connected_domain(&mat, cfg.domain_noise, &mut lbl, &mut doms),
            1,
            "two close fingers must initially form 1 merged BFS domain"
        );

        let mut cands = [TouchCandidate::default(); MAX_SLOTS];
        let (cnt, _) = extract_candidates(&mat, &mat, &cfg, &hold, &mut cands);
        assert_eq!(cnt, 2, "merged two-finger blob should split into 2 candidates");

        let y0 = cands[0].y.min(cands[1].y);
        let y1 = cands[0].y.max(cands[1].y);
        assert!((y0 - DEFAULT_MAP_Y_COL[15] * SUPER_RES).abs() < 3_500);
        assert!((y1 - DEFAULT_MAP_Y_COL[18] * SUPER_RES).abs() < 3_500);
    }

    #[test]
    fn test_hold_hysteresis_and_point_filter_defer() {
        let cfg = AlgConfig::for_csot();
        let mut hold = HoldHysteresisState::new();
        assert_eq!(hold.effective_thresholds(&cfg), (220, 220));

        // Drive hold hysteresis into active interior mode.
        for _ in 0..6 {
            hold.update(1, 260, 260, true, false, &cfg);
        }
        assert!(hold.active);
        assert_eq!(hold.effective_thresholds(&cfg), (183, 183));

        // Edge hold drops edge threshold to 113.
        let mut edge_hold = HoldHysteresisState::new();
        for _ in 0..3 {
            edge_hold.update(1, 260, 260, true, true, &cfg);
        }
        assert!(edge_hold.active && edge_hold.edge_hold);
        assert_eq!(edge_hold.effective_thresholds(&cfg), (183, 113));

        // Novatek (`ic_vendor_id == 5`) bypasses small-domain defer when there is no negative dip.
        let mut mat = Matrix18x40::new();
        let noise_cand = TouchCandidate {
            x: 60_000,
            y: 120_000,
            peak_val: 350,
            area: 1,
            peak_rx: 8,
            peak_tx: 18,
            min_rx: 8,
            max_rx: 8,
            min_tx: 18,
            max_tx: 18,
            is_edge: false,
            valid: true,
            ..TouchCandidate::default()
        };
        assert!(
            !point_filter_defer(&mat, &noise_cand, &cfg, 350),
            "Novatek (ic_vendor_id=5) must bypass small-domain defer without negative dip"
        );

        // Edge touches must never be deferred even for non-Novatek vendors.
        let mut non_nova_cfg = cfg;
        non_nova_cfg.ic_vendor_id = 1;
        assert!(
            point_filter_defer(&mat, &noise_cand, &non_nova_cfg, 350),
            "non-Novatek single-node weak spike must still be deferred"
        );
        let mut edge_cand = noise_cand;
        edge_cand.is_edge = true;
        assert!(
            !point_filter_defer(&mat, &edge_cand, &non_nova_cfg, 350),
            "edge candidate must never be starved by point_filter_defer"
        );

        // Negative-dip 4-neighbor check still triggers on Novatek for interior weak peaks.
        mat.set(8, 17, -150);
        assert!(
            point_filter_defer(&mat, &noise_cand, &cfg, 350),
            "Novatek must still defer interior weak peak adjacent to negative dip"
        );
    }

    #[test]
    fn test_sota_fast_ln_log_gaussian_and_half_gaussian_edge_projection() {
        // 1. fast_ln accuracy (< 1e-5 max abs error over [0.01, 10000.0])
        for &x in &[0.01f32, 0.1, 0.5, 0.70710678, 1.0, 1.41421356, 2.7182818, 10.0, 420.5, 10000.0] {
            let err = (fast_ln(x) - x.ln()).abs();
            assert!(err < 1e-5, "fast_ln({x}) error {err} exceeded 1e-5");
        }

        // 2. 3-Point Log-Gaussian interior sub-pixel centroid & quadratic fallback
        let sigma = SOTA_SIGMA0;
        let inv2s2 = 1.0 / (2.0 * sigma * sigma);
        let true_delta = 0.32f32;
        let ym = (-( (-1.0 - true_delta).powi(2) * inv2s2 )).exp();
        let y0 = (-( (0.0 - true_delta).powi(2) * inv2s2 )).exp();
        let yp = (-( (1.0 - true_delta).powi(2) * inv2s2 )).exp();
        let est = subpixel_1d_interior(ym, y0, yp);
        assert!(
            (est - true_delta).abs() < 1e-3,
            "Log-Gaussian interior offset {est} expected {true_delta}"
        );
        // Quadratic fallback when skirt <= 0
        let q_est = subpixel_1d_interior(0.0, 500.0, 250.0);
        assert!(q_est > 0.0 && q_est <= 0.5, "quadratic fallback must stay in (0, 0.5], got {q_est}");

        // 3. Half-Gaussian Virtual-Node edge projection eliminates ~19 px bezel inward-pull
        let true_r = 0.20f32;
        let s0 = (-( (0.0 - true_r).powi(2) * inv2s2 )).exp();
        let s1 = (-( (1.0 - true_r).powi(2) * inv2s2 )).exp();
        let r_sota = edge_project_low(s0, s1, SOTA_SIGMA0_SQ);
        let r_com = s1 / (s0 + s1);
        assert!(
            (r_sota - true_r).abs() < 1e-3,
            "Half-Gaussian low edge {r_sota} expected {true_r} (CoM pulled to {r_com})"
        );
        assert!(
            (r_com - true_r) > 0.10,
            "CoM should exhibit significant inward pull, got {r_com}"
        );

        let true_r_hi = (ROWS as f32 - 1.0) - 0.22;
        let se = (-( ((ROWS as f32 - 1.0) - true_r_hi).powi(2) * inv2s2 )).exp();
        let si = (-( ((ROWS as f32 - 2.0) - true_r_hi).powi(2) * inv2s2 )).exp();
        let r_hi = edge_project_high(se, si, (ROWS - 1) as f32, SOTA_SIGMA0_SQ);
        assert!(
            (r_hi - true_r_hi).abs() < 1e-3,
            "Half-Gaussian high edge {r_hi} expected {true_r_hi}"
        );

        // 4. End-to-end border peak extraction at r=0.20, c=19.0 (sigma=0.72)
        let cfg = AlgConfig::for_csot();
        let hold = HoldHysteresisState::new();
        let mut mat = Matrix18x40::new();
        stamp_gaussian(&mut mat, 0.20, 19.0, 750.0, SOTA_SIGMA0);
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];
        let (cnt, _) = extract_candidates(&mat, &mat, &cfg, &hold, &mut cands);
        assert_eq!(cnt, 1);
        assert!(
            cands[0].x < 3_500,
            "Half-Gaussian border peak at r=0.20 must project near bezel (<35 px), got x={}",
            cands[0].x
        );
    }

    #[test]
    fn test_fused_centroid_and_cov_matches_legacy_and_pre_peaks_reuse() {
        let cfg = AlgConfig::for_csot();
        let hold = HoldHysteresisState::new();
        let mut mat = Matrix18x40::new();
        stamp_gaussian(&mut mat, 6.3, 14.7, 720.0, 1.25);

        let mut mask = [0u8; ROWS * STRIDE];
        for r in 3..=9 {
            for c in 11..=18 {
                if mat.get(r, c) > 0 {
                    mask[r * STRIDE + c] = 0xFF;
                }
            }
        }

        let peak_val = mat.get(6, 15);
        let legacy_ell = compute_ellipse_geometry(&mat, &mask, 3, 9, 11, 18, peak_val);
        let legacy_cov = crate::water_palm::compute_2x2_covariance(&mat, &mask, 3, 9, 11, 18);
        let fused = compute_centroid_and_cov(&mat, &mask, 3, 9, 11, 18, peak_val);

        assert_eq!(fused.ellipse.major, legacy_ell.major);
        assert_eq!(fused.ellipse.minor, legacy_ell.minor);
        assert!((fused.ellipse.orientation - legacy_ell.orientation).abs() <= 1);
        assert_eq!(fused.cov.area, legacy_cov.area);
        assert!((fused.cov.kappa - legacy_cov.kappa).abs() < 1e-4);
        assert!((fused.cov.cos2_phi - legacy_cov.cos2_phi).abs() < 1e-4);
        assert!(fused.centroid.weight_sum > 0 && fused.centroid.node_cnt == legacy_cov.area as i32);

        // Verify extract_candidates_with_peaks matches extract_candidates identically.
        let mut pre_peaks = [Peak::default(); MAX_PEAKS];
        let (pre_cnt, pre_max) = find_peaks_3x3(&mat, &cfg, &hold, &mut pre_peaks);
        let mut cands_a = [TouchCandidate::default(); MAX_SLOTS];
        let mut cands_b = [TouchCandidate::default(); MAX_SLOTS];
        let res_a = extract_candidates(&mat, &mat, &cfg, &hold, &mut cands_a);
        let res_b = extract_candidates_with_peaks(
            &mat,
            &mat,
            &cfg,
            &hold,
            Some((&pre_peaks[..pre_cnt], pre_max)),
            &mut cands_b,
        );
        assert_eq!(res_a, res_b);
        assert_eq!(cands_a[..res_a.0], cands_b[..res_b.0]);
    }

    #[test]
    fn test_flat_thumb_plateau_no_peak_hopping() {
        let cfg = AlgConfig::for_tianma();
        let hold = HoldHysteresisState::new();

        // Real flat-thumb plateau captured from onyx /proc/nvt_diff (2 competing peaks separated
        // by 2 grid nodes, only 2 ADC counts apart).
        let base_patch: [[i16; 4]; 4] = [
            [187, 205, 195, 113],
            [190, 201, 189, 91],
            [195, 207, 144, 28],
            [177, 188, 120, 20],
        ];
        let mut mat_a = Matrix18x40::new();
        let mut mat_b = Matrix18x40::new();
        for dr in 0..4 {
            for dc in 0..4 {
                let v = base_patch[dr][dc] + 40;
                mat_a.set(7 + dr, 32 + dc, v);
                mat_b.set(7 + dr, 32 + dc, v);
            }
        }
        // Frame A: upper peak (7, 33) wins by +4 ADC; Frame B: lower peak (9, 33) wins by +4 ADC.
        mat_a.set(7, 33, 250);
        mat_a.set(9, 33, 246);
        mat_b.set(7, 33, 246);
        mat_b.set(9, 33, 250);

        let mut cands_a = [TouchCandidate::default(); MAX_SLOTS];
        let mut cands_b = [TouchCandidate::default(); MAX_SLOTS];
        let (cnt_a, _) = extract_candidates(&mat_a, &mat_a, &cfg, &hold, &mut cands_a);
        let (cnt_b, _) = extract_candidates(&mat_b, &mat_b, &cfg, &hold, &mut cands_b);
        assert_eq!(cnt_a, 1);
        assert_eq!(cnt_b, 1);

        let dx_px = (cands_a[0].x - cands_b[0].x).abs() as f32 / (SUPER_RES as f32);
        let dy_px = (cands_a[0].y - cands_b[0].y).abs() as f32 / (SUPER_RES as f32);
        assert!(
            dx_px < 3.0 && dy_px < 3.0,
            "Flat thumb peak flip must not jump: dx={dx_px:.2} px, dy={dy_px:.2} px"
        );

        // Convex/flat 1D samples must never invert or slam to ±0.5.
        assert_eq!(subpixel_1d_interior(205.0, 201.0, 207.0), 0.0);
        assert_eq!(subpixel_1d_interior(200.0, 200.0, 200.0), 0.0);
    }

    #[test]
    fn test_wide_flat_thumb_low_peak_rescue_and_no_false_split() {
        let cfg = AlgConfig::for_csot();
        let hold = HoldHysteresisState::new();

        // 1. Exact raw onyx /proc/nvt_diff flat-thumb capture (max peak 207 < mc_peak_thd 220,
        //    12 nodes > 100, diff_sum = 2170). Must be rescued as 1 valid candidate.
        let base_patch: [[i16; 4]; 4] = [
            [187, 205, 195, 113],
            [190, 201, 189, 91],
            [195, 207, 144, 28],
            [177, 188, 120, 20],
        ];
        let mut mat_low = Matrix18x40::new();
        for dr in 0..4 {
            for dc in 0..4 {
                mat_low.set(7 + dr, 30 + dc, base_patch[dr][dc]);
            }
        }
        let mut cands = [TouchCandidate::default(); MAX_SLOTS];
        let (cnt, fmax) = extract_candidates(&mat_low, &mat_low, &cfg, &hold, &mut cands);
        assert_eq!(fmax, 207);
        assert_eq!(cnt, 1, "wide flat thumb with peak 207 and 12 nodes must be rescued");
        assert!(cands[0].area >= 8 && cands[0].diff_sum >= 1_400);

        // 2. Firm 5×5 flat thumb with two close plateau peaks (2 nodes apart, shallow ~32% dip)
        //    must remain 1 single candidate and never false-split into 2 fingers.
        let mut mat_firm = Matrix18x40::new();
        let firm_patch: [[i16; 5]; 5] = [
            [240, 380, 350, 370, 230],
            [390, 680, 460, 660, 380],
            [410, 560, 490, 550, 400],
            [360, 480, 440, 470, 350],
            [210, 310, 290, 300, 200],
        ];
        for dr in 0..5 {
            for dc in 0..5 {
                mat_firm.set(6 + dr, 29 + dc, firm_patch[dr][dc]);
            }
        }
        let mut cands_firm = [TouchCandidate::default(); MAX_SLOTS];
        let (cnt_firm, _) = extract_candidates(&mat_firm, &mat_firm, &cfg, &hold, &mut cands_firm);
        assert_eq!(
            cnt_firm, 1,
            "firm 5x5 flat thumb with close plateau peaks must not false-split into 2 fingers"
        );
    }

    #[test]
    fn test_live_onyx_flat_thumb_peak_hop_zero_teleport() {
        let cfg = AlgConfig::for_csot();
        let hold = HoldHysteresisState::new();

        // Verbatim live /proc/nvt_diff thumb capture on onyx (dom.node_cnt = 10, peak = 211).
        // Previously, +5 ADC noise on (3, 21) flipped best_peak from r=4 to r=3 while w_area=0,
        // w_flat=0, and s_row[1] < s_row[2], causing a 23.1 px single-frame X teleport.
        let mut mat_base = Matrix18x40::new();
        let entries: &[(usize, usize, i16)] = &[
            (3, 20, 114), (4, 20, 165), (5, 20, 106),
            (2, 21, 47),  (3, 21, 207), (4, 21, 211), (5, 21, 194), (6, 21, 31),
            (2, 22, 50),  (3, 22, 200), (4, 22, 208), (5, 22, 169), (6, 22, 21),
            (2, 23, 13),  (3, 23, 84),  (4, 23, 114), (5, 23, 53),
        ];
        for &(r, c, v) in entries {
            mat_base.set(r, c, v);
        }

        let mut mat_hop_left = mat_base;
        mat_hop_left.set(3, 21, 212);

        let mut mat_hop_right = mat_base;
        mat_hop_right.set(5, 21, 212);

        let mut c_base = [TouchCandidate::default(); MAX_SLOTS];
        let mut c_left = [TouchCandidate::default(); MAX_SLOTS];
        let mut c_right = [TouchCandidate::default(); MAX_SLOTS];

        let (n0, _) = extract_candidates(&mat_base, &mat_base, &cfg, &hold, &mut c_base);
        let (n1, _) = extract_candidates(&mat_hop_left, &mat_hop_left, &cfg, &hold, &mut c_left);
        let (n2, _) = extract_candidates(&mat_hop_right, &mat_hop_right, &cfg, &hold, &mut c_right);
        assert_eq!((n0, n1, n2), (1, 1, 1));

        let dx_left = (c_base[0].x - c_left[0].x).abs() as f32 / (SUPER_RES as f32);
        let dy_left = (c_base[0].y - c_left[0].y).abs() as f32 / (SUPER_RES as f32);
        let dx_right = (c_base[0].x - c_right[0].x).abs() as f32 / (SUPER_RES as f32);
        let dy_right = (c_base[0].y - c_right[0].y).abs() as f32 / (SUPER_RES as f32);

        assert!(
            dx_left < 1.0 && dy_left < 1.0,
            "Peak hop r=4->r=3 must not teleport: dx={dx_left:.2} px, dy={dy_left:.2} px"
        );
        assert!(
            dx_right < 1.5 && dy_right < 1.5,
            "Peak hop r=4->r=5 must not teleport: dx={dx_right:.2} px, dy={dy_right:.2} px"
        );
    }

    #[test]
    fn test_soft_threshold_centroid_continuity_across_filter_noise_cliff() {
        // Verify that perimeter nodes flickering 99 <-> 101 across `filter_noise = 100`
        // produce sub-pixel continuous centroid motion (zero 5-8 px hard-clipping cliff)
        // AND that `cand.area` strictly reflects core `dom.node_cnt` (not halo_mask count).
        let cfg = AlgConfig::for_csot();
        let hold = HoldHysteresisState::new();

        let mut raw_a = Matrix18x40::new();
        stamp_gaussian(&mut raw_a, 8.2, 19.3, 620.0, 1.25);
        // Place two perimeter nodes right at the filter_noise = 100 boundary on the +X/+Y side.
        raw_a.set(10, 19, 101);
        raw_a.set(10, 20, 101);
        raw_a.set(8, 21, 101);

        let mut raw_b = raw_a;
        raw_b.set(10, 19, 99);
        raw_b.set(10, 20, 99);
        raw_b.set(8, 21, 99);

        // Apply hard `filter_noise = 100` clipping to produce `diff_filt` (matching preprocess).
        let mut filt_a = raw_a;
        let mut filt_b = raw_b;
        for idx in 0..(ROWS * STRIDE) {
            if filt_a.data[idx] < cfg.filter_noise {
                filt_a.data[idx] = 0;
            }
            if filt_b.data[idx] < cfg.filter_noise {
                filt_b.data[idx] = 0;
            }
        }

        let mut ca = [TouchCandidate::default(); MAX_SLOTS];
        let mut cb = [TouchCandidate::default(); MAX_SLOTS];
        let (na, _) = extract_candidates(&filt_a, &raw_a, &cfg, &hold, &mut ca);
        let (nb, _) = extract_candidates(&filt_b, &raw_b, &cfg, &hold, &mut cb);
        assert_eq!((na, nb), (1, 1));

        let dx_px = (ca[0].x - cb[0].x).abs() as f32 / (SUPER_RES as f32);
        let dy_px = (ca[0].y - cb[0].y).abs() as f32 / (SUPER_RES as f32);
        assert!(
            dx_px < 1.0 && dy_px < 1.0,
            "perimeter 101->99 flicker must not cause hard-clip jump: dx={dx_px:.2} px, dy={dy_px:.2} px"
        );
        // Core `cand.area` must track `dom.node_cnt` (>= 100), so dropping 3 nodes from 101->99
        // lowers `cand.area` by exactly 3 (proving halo_mask count did not leak into cand.area).
        assert_eq!(ca[0].area - cb[0].area, 3, "cand.area must equal core dom.node_cnt");
    }
}
