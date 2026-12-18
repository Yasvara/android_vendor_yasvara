//! Wet-screen detection, palm/cheek large-area suppression, panel-specific ESD
//! ghost-block rejection (CSOT vs Tianma), and 4-frequency noise deferral.

use crate::peak_cluster::sqrt_f32;
use crate::types::*;

/// Small regularization variance (`1/12` = uniform single-node pitch quantization variance)
/// keeping 2×2 covariance eigenvalues strictly positive and calibrated for 1–2 node touches.
const PITCH_VAR_FLOOR: f32 = 1.0 / 12.0;
const COV_EPS: f32 = 1e-6;
/// DropleX-style bipolar fringing ratio threshold (`R_neg`) on 1-node dilated ring.
pub const WATER_R_NEG_THRESH: f32 = 0.14;
/// Hard mutual-only bipolar fringing threshold when self-cap grounding is absent.
pub const WATER_R_NEG_HARD: f32 = 0.30;
/// Self-cap grounding coincidence threshold (`Gamma_gnd >= 0.35` => grounded wet finger).
pub const WATER_GAMMA_GND_MIN: f32 = 0.35;
const SELF_CAP_REF_SCALE: f32 = 220.0;

/// Water retention timer loaded upon entering wet-screen mode (`300` frames).
const WATER_RETAIN_FRAMES: i32 = 300;

/// Heavy-water latch duration (`50` frames).
const HEAVY_WATER_HOLD_FRAMES: u16 = 50;

/// LGM & screen-protector film hysteresis thresholds (Onyx Novatek INI).
const WATER_LGM_LOWER_THD: i32 = 570;
const WATER_LGM_UPPER_THD: i32 = 680;
const WATER_FILM_LOWER_THD: i32 = 320;
const WATER_FILM_UPPER_THD: i32 = 420;
const WATER_FILM_OFFSET: i16 = 70;

/// Self-cap thresholds used for dry-finger fast-exit boost (`2 * 40`, `2 * 35`).
const WATER_SC_TX_THD: i16 = 40;
const WATER_SC_RX_THD: i16 = 35;

/// Default normal vs LGM water thresholds from `o10u_nova_*_thp_config.ini`.
const WATER_PEAK_THD_NORMAL: i16 = 350;
const WATER_PEAK_THD_LGM: i16 = 270;
const WATER_DYN_HIGH_THD_LGM: i16 = 330;
const WATER_DYN_LOW_THD_NORMAL: i16 = 370;
const WATER_DYN_LOW_THD_LGM: i16 = 280;
const FINGER_TOUCH_THD_LGM: i16 = 580;

/// 4-frequency noise tier thresholds (`nf_noise_level{1,2,3}_r{0..3}`).
const NF_TIER1_THD: i16 = 100;
const NF_TIER2_THD: i16 = 300;
const NF_TIER3_THD: i16 = 600;

/// Tianma panel `project_vendor_id` (`0x19` = 25); CSOT is `5`.
pub const VENDOR_ID_CSOT: i32 = 5;
pub const VENDOR_ID_TIANMA: i32 = 25;

/// Lightweight positive peak descriptor shared with water & palm filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeakInfo {
    pub row: u8,
    pub col: u8,
    pub val: i16,
    pub valid: bool,
}

impl PeakInfo {
    pub const fn empty() -> Self {
        Self { row: 0, col: 0, val: 0, valid: false }
    }
}

/// Connected-domain bounding box and node count for palm classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainInfo {
    pub x_min: u8,
    pub x_max: u8,
    pub y_min: u8,
    pub y_max: u8,
    pub area: u16,
    pub valid: bool,
}

impl DomainInfo {
    pub const fn empty() -> Self {
        Self { x_min: 0, x_max: 0, y_min: 0, y_max: 0, area: 0, valid: false }
    }
}

/// Candidate touch block evaluated by `esd_block_filter` and `nf_filter_defer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockCandidate {
    pub peak_x: u8,
    pub peak_y: u8,
    pub peak_val: i16,
    pub raw_node_val: i16,
    pub area: u16,
    pub is_new_down: bool,
    pub active: bool,
    pub defer_frames: u8,
}

impl BlockCandidate {
    pub const fn empty() -> Self {
        Self {
            peak_x: 0,
            peak_y: 0,
            peak_val: 0,
            raw_node_val: 0,
            area: 0,
            is_new_down: false,
            active: false,
            defer_frames: 0,
        }
    }
}

/// Persistent state for water, palm, and multi-frequency noise state machines.
pub struct WaterPalmState {
    // Water state machine
    pub water_mode: bool,
    pub water_entry_cnt: u16,
    pub water_timer: i32,
    pub heavy_water_flag: bool,
    pub heavy_water_cnt: u16,
    pub heavy_water_timer: u16,
    pub water_lgm_active: bool,
    pub water_film_active: bool,
    pub active_water_peak_thd: i16,
    pub active_water_dyn_high_thd: i16,
    pub active_water_dyn_low_thd: i16,
    pub active_finger_touch_thd: i16,

    // Palm state machine
    pub palm_active: bool,
    pub palm_retain_cnt: u32,
    pub palm_status: u8,

    // Multi-frequency noise deferral state
    pub nf_noise_level: u16,
    pub nf_noise_acc: u32,
    pub nf_high_noise_active: bool,
    pub nf_high_noise_timer: u32,
    pub nf_abnormal_event: bool,
}

impl WaterPalmState {
    pub const fn new() -> Self {
        Self {
            water_mode: false,
            water_entry_cnt: 0,
            water_timer: 0,
            heavy_water_flag: false,
            heavy_water_cnt: 0,
            heavy_water_timer: 0,
            water_lgm_active: false,
            water_film_active: false,
            active_water_peak_thd: WATER_PEAK_THD_NORMAL,
            active_water_dyn_high_thd: 480,
            active_water_dyn_low_thd: WATER_DYN_LOW_THD_NORMAL,
            active_finger_touch_thd: 610,
            palm_active: false,
            palm_retain_cnt: 0,
            palm_status: 0,
            nf_noise_level: 0,
            nf_noise_acc: 0,
            nf_high_noise_active: false,
            nf_high_noise_timer: 0,
            nf_abnormal_event: false,
        }
    }
}

/// Compact `18 × 39` node bitmask stored on the stack (`18 × u64 = 144` bytes, zero heap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GridMask {
    pub rows: [u64; ROWS],
}

impl GridMask {
    pub const COL_VALID_MASK: u64 = (1u64 << COLS) - 1;

    #[inline(always)]
    pub const fn empty() -> Self {
        Self { rows: [0u64; ROWS] }
    }

    #[inline(always)]
    pub fn set(&mut self, r: usize, c: usize) {
        if r < ROWS && c < COLS {
            self.rows[r] |= 1u64 << c;
        }
    }

    /// Computes the exact 1-node 8-connected dilated ring (`dilate(mask) & !mask`) in O(ROWS) bit-ops.
    #[inline]
    pub fn dilated_ring_1(&self) -> Self {
        let mut ring = Self::empty();
        let mut r = 0;
        while r < ROWS {
            let prev = if r > 0 { self.rows[r - 1] } else { 0 };
            let curr = self.rows[r];
            let next = if r + 1 < ROWS { self.rows[r + 1] } else { 0 };
            let vert = prev | curr | next;
            let dilated = (vert | (vert << 1) | (vert >> 1)) & Self::COL_VALID_MASK;
            ring.rows[r] = dilated & !curr;
            r += 1;
        }
        ring
    }
}

/// Single-pass 2×2 weighted covariance & closed-form eigenvalue geometry for palm/edge-grip gating.
#[derive(Clone, Copy, Debug)]
pub struct ContactCovariance {
    pub area: u16,
    pub weight_sum: f32,
    pub compactness: f32,
    pub lambda_1: f32,
    pub lambda_2: f32,
    /// Eccentricity ratio `kappa = sqrt(lambda_1 / lambda_2) >= 1.0`.
    pub kappa: f32,
    /// Squared cosine of angle between principal eigenvector and nearest bezel tangent (`[0.0, 1.0]`).
    pub cos2_phi: f32,
}

impl Default for ContactCovariance {
    fn default() -> Self {
        Self {
            area: 0,
            weight_sum: 0.0,
            compactness: 0.0,
            lambda_1: PITCH_VAR_FLOOR,
            lambda_2: PITCH_VAR_FLOOR,
            kappa: 1.0,
            cos2_phi: 0.5,
        }
    }
}

/// Computes closed-form 2×2 weighted covariance eigenvalues `lambda_1 >= lambda_2`,
/// eccentricity `kappa = sqrt(lambda_1 / lambda_2)`, and trig-free bezel-parallel alignment
/// `cos^2(phi)` from pre-accumulated 0th/1st/2nd node moments.
///
/// Shared by both `compute_2x2_covariance` and the fused NEON
/// `peak_cluster::compute_centroid_and_cov` kernel.
#[inline]
pub fn covariance_from_moments(
    area: u16,
    w_sum: f32,
    peak_val: f32,
    sr: f32,
    sc: f32,
    srr: f32,
    scc: f32,
    src: f32,
) -> ContactCovariance {
    if area == 0 || w_sum <= COV_EPS {
        return ContactCovariance::default();
    }

    let inv_w = 1.0 / w_sum;
    let mean_r = sr * inv_w;
    let mean_c = sc * inv_w;
    let mean_val = w_sum / (area as f32);
    let compactness = peak_val / if mean_val > COV_EPS { mean_val } else { COV_EPS };

    let mu_rr = {
        let v = srr * inv_w - mean_r * mean_r;
        (if v > 0.0 { v } else { 0.0 }) + PITCH_VAR_FLOOR
    };
    let mu_cc = {
        let v = scc * inv_w - mean_c * mean_c;
        (if v > 0.0 { v } else { 0.0 }) + PITCH_VAR_FLOOR
    };
    let mu_rc = src * inv_w - mean_r * mean_c;

    let trace = mu_rr + mu_cc;
    let diff_cov = mu_rr - mu_cc;
    let disc = sqrt_f32(diff_cov * diff_cov + 4.0 * mu_rc * mu_rc);
    let lambda_1 = 0.5 * (trace + disc);
    let lambda_2_raw = 0.5 * (trace - disc);
    let lambda_2 = if lambda_2_raw > PITCH_VAR_FLOOR * 0.5 {
        lambda_2_raw
    } else {
        PITCH_VAR_FLOOR * 0.5
    };
    let kappa = sqrt_f32(lambda_1 / lambda_2);

    // Nearest bezel side determines tangent direction: Left/Right run along `c`, Top/Bottom along `r`.
    let d_lr = mean_r.min((ROWS as f32 - 1.0) - mean_r);
    let d_tb = mean_c.min((COLS as f32 - 1.0) - mean_c);
    let cos2_phi = if disc <= COV_EPS {
        0.5
    } else {
        let ratio = diff_cov / disc;
        if d_lr <= d_tb {
            // Left/Right bezel tangent = (0, 1) -> v_c^2 = 0.5 * (1 - diff/disc)
            0.5 * (1.0 - ratio)
        } else {
            // Top/Bottom bezel tangent = (1, 0) -> v_r^2 = 0.5 * (1 + diff/disc)
            0.5 * (1.0 + ratio)
        }
    };

    ContactCovariance {
        area,
        weight_sum: w_sum,
        compactness,
        lambda_1,
        lambda_2,
        kappa,
        cos2_phi,
    }
}

/// Computes single-pass 2×2 weighted covariance, closed-form eigenvalues `lambda_1 >= lambda_2`,
/// eccentricity `kappa = sqrt(lambda_1 / lambda_2)`, and trig-free bezel-parallel alignment
/// `cos^2(phi)` over `block_mask` inside `[min_r..=max_r] × [min_c..=max_c]`.
#[inline]
pub fn compute_2x2_covariance(
    diff: &Matrix18x40,
    block_mask: &[u8; ROWS * STRIDE],
    min_r: usize,
    max_r: usize,
    min_c: usize,
    max_c: usize,
) -> ContactCovariance {
    let mut w_sum = 0.0f32;
    let mut sr = 0.0f32;
    let mut sc = 0.0f32;
    let mut srr = 0.0f32;
    let mut scc = 0.0f32;
    let mut src = 0.0f32;
    let mut peak_val = 0.0f32;
    let mut area = 0u16;

    let r_end = max_r.min(ROWS - 1);
    let c_end = max_c.min(COLS - 1);
    for r in min_r..=r_end {
        let base = r * STRIDE;
        let rf = r as f32;
        let r2f = rf * rf;
        let mut row_w = 0.0f32;
        let mut row_sc = 0.0f32;
        let mut row_scc = 0.0f32;
        for c in min_c..=c_end {
            let idx = base + c;
            if block_mask[idx] == 0 {
                continue;
            }
            let v = diff.data[idx];
            if v > 0 {
                let w = v as f32;
                let cf = c as f32;
                row_w += w;
                row_sc += w * cf;
                row_scc += w * cf * cf;
                if w > peak_val {
                    peak_val = w;
                }
                area = area.saturating_add(1);
            }
        }
        w_sum += row_w;
        sr += row_w * rf;
        srr += row_w * r2f;
        sc += row_sc;
        scc += row_scc;
        src += row_sc * rf;
    }

    covariance_from_moments(area, w_sum, peak_val, sr, sc, srr, scc, src)
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn row_max_i16_40(row: *const i16) -> i16 {
    use core::arch::aarch64::{vld1q_s16, vmaxq_s16, vmaxvq_s16};
    let v0 = vld1q_s16(row);
    let v1 = vld1q_s16(row.add(8));
    let v2 = vld1q_s16(row.add(16));
    let v3 = vld1q_s16(row.add(24));
    let v4 = vld1q_s16(row.add(32));
    let m01 = vmaxq_s16(v0, v1);
    let m23 = vmaxq_s16(v2, v3);
    vmaxvq_s16(vmaxq_s16(vmaxq_s16(m01, m23), v4))
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn row_max_abs_i16_40(row: *const i16) -> i32 {
    use core::arch::aarch64::{vabsq_s16, vld1q_s16, vmaxq_u16, vmaxvq_u16, vreinterpretq_u16_s16};
    // `vabsq_s16` saturates `i16::MIN` to `i16::MIN` (0x8000 as u16 = 32768), which is exact!
    let a0 = vreinterpretq_u16_s16(vabsq_s16(vld1q_s16(row)));
    let a1 = vreinterpretq_u16_s16(vabsq_s16(vld1q_s16(row.add(8))));
    let a2 = vreinterpretq_u16_s16(vabsq_s16(vld1q_s16(row.add(16))));
    let a3 = vreinterpretq_u16_s16(vabsq_s16(vld1q_s16(row.add(24))));
    let a4 = vreinterpretq_u16_s16(vabsq_s16(vld1q_s16(row.add(32))));
    let m01 = vmaxq_u16(a0, a1);
    let m23 = vmaxq_u16(a2, a3);
    vmaxvq_u16(vmaxq_u16(vmaxq_u16(m01, m23), a4)) as i32
}

/// Computes the DropleX-style bipolar fringing ratio `R_neg = E_neg_ring / E_pos_contact`
/// over the 1-node 8-connected dilated ring surrounding positive nodes `> node_threshold`.
#[inline]
pub fn compute_bipolar_fringing_ratio(diff: &Matrix18x40, node_threshold: i16) -> f32 {
    let mut mask = GridMask::empty();
    let mut e_pos = 0.0f32;
    let mut r = 0usize;
    while r < ROWS {
        let base = r * STRIDE;
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: `base + 40 <= diff.data.len()` (`ROWS * STRIDE`, `COLS == 40`).
            if unsafe { row_max_i16_40(diff.data.as_ptr().add(base)) } <= node_threshold {
                r += 1;
                continue;
            }
        }
        let mut c = 0usize;
        while c < COLS {
            let v = diff.data[base + c];
            if v > node_threshold {
                mask.set(r, c);
                e_pos += v as f32;
            }
            c += 1;
        }
        r += 1;
    }
    if e_pos <= COV_EPS {
        return 0.0;
    }

    let ring = mask.dilated_ring_1();
    let mut e_neg = 0.0f32;
    let mut r = 0usize;
    while r < ROWS {
        let mut bits = ring.rows[r] & GridMask::COL_VALID_MASK;
        if bits != 0 {
            let base = r * STRIDE;
            while bits != 0 {
                let c = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let v = diff.data[base + c];
                // Ignore sub-noise negative baseline/common-mode droop (`-24..-1`) around wide
                // dry fingers; real water droplets produce strong localized negative moats.
                if v <= -25 {
                    e_neg += (-v) as f32;
                }
            }
        }
        r += 1;
    }

    e_neg / e_pos
}

/// Diagnostic summary returned by `water_sts_check`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaterCheckResult {
    pub water_mode: bool,
    pub heavy_water: bool,
    pub pos_water_cnt: u16,
    pub neg_water_cnt: u16,
    pub cross_dip_triggered: bool,
    pub grad_triggered: bool,
    pub puddle_triggered: bool,
    /// DropleX-style bipolar fringing ratio `R_neg` in milli-units (`140 = 0.14`).
    pub r_neg_milli: u16,
    pub bipolar_triggered: bool,
}

/// Result returned by `palm_process`, including the 12-slot Touch-Up release bitmask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PalmResult {
    pub palm_active: bool,
    pub release_all_slots: bool,
    /// Bit `i` set means MT slot `i` (`0..MAX_SLOTS`) must emit a clean Touch-Up event.
    pub slot_touch_up_mask: u16,
}

/// Result returned by `nf_filter_defer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NfFilterResult {
    pub noise_level: u16,
    pub high_noise_active: bool,
    pub abnormal_event: bool,
    pub deferred_count: u8,
    pub suppressed_count: u8,
}

// ============================================================================
// 1. water_sts_check (Wet-screen state machine & peak pruning)
// ============================================================================

/// Evaluates wet-screen signatures (8-neighbor dipole/ridge, negative-dip cross-sum,
/// high spatial gradient, elongated puddle morphology), updates entry/exit debounce
/// and LGM/film thresholds, and prunes sub-threshold peaks when wet.
#[allow(clippy::too_many_arguments)]
pub fn water_sts_check(
    state: &mut WaterPalmState,
    cfg: &AlgConfig,
    mc_diff_copy1: &Matrix18x40,
    sc_diff_0: &[i16; SELF_LEN],
    peaks: &mut [PeakInfo],
    mc_frame_max: i32,
    mc_frame_min: i32,
    ic_noise_status: u16,
    stylus_mode: bool,
) -> WaterCheckResult {
    if cfg.water_check_thd == 0
        || (ic_noise_status & 0x0e) != 0
        || state.nf_noise_level == 3
        || stylus_mode
    {
        return WaterCheckResult {
            water_mode: state.water_mode,
            heavy_water: state.heavy_water_flag,
            pos_water_cnt: 0,
            neg_water_cnt: 0,
            cross_dip_triggered: false,
            grad_triggered: false,
            puddle_triggered: false,
            r_neg_milli: 0,
            bipolar_triggered: false,
        };
    }

    let w_thd = cfg.water_check_thd as i32;
    let w_sum_thd = cfg.water_peak_sum_thd;

    // 1. 8-neighbor dipole / narrow-ridge signature + spatial gradient count.
    let mut pos_water_cnt: u16 = 0;
    let mut neg_water_cnt: u16 = 0;
    let mut isolated_pos_cnt: u16 = 0;
    let mut grad_cnt: u32 = 0;
    let mut cross_dip_triggered = false;

    #[cfg(target_arch = "aarch64")]
    let row_skip_thd = w_thd.min(300);
    for r in 1..(ROWS - 1) {
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: `r * STRIDE + 40 <= mc_diff_copy1.data.len()`.
            if unsafe { row_max_abs_i16_40(mc_diff_copy1.data.as_ptr().add(r * STRIDE)) }
                < row_skip_thd
            {
                continue;
            }
        }
        for c in 1..(COLS - 1) {
            let v = mc_diff_copy1.get(r, c) as i32;

            // High spatial gradient check (4-connected).
            if v >= w_thd {
                let up = mc_diff_copy1.get(r - 1, c) as i32;
                let dn = mc_diff_copy1.get(r + 1, c) as i32;
                let lf = mc_diff_copy1.get(r, c - 1) as i32;
                let ri = mc_diff_copy1.get(r, c + 1) as i32;
                if v - up > 500 { grad_cnt += 1; }
                if v - dn > 500 { grad_cnt += 1; }
                if v - lf > 500 { grad_cnt += 1; }
                if v - ri > 500 { grad_cnt += 1; }
            }

            // Negative-dip cross-sum around peaks > 299.
            if v > 299 && !cross_dip_triggered {
                let mut sum_up = 0i32;
                for rr in 0..r {
                    let nv = mc_diff_copy1.get(rr, c) as i32;
                    if nv <= -150 { sum_up += nv; }
                }
                let mut sum_dn = 0i32;
                for rr in (r + 1)..ROWS {
                    let nv = mc_diff_copy1.get(rr, c) as i32;
                    if nv <= -150 { sum_dn += nv; }
                }
                let mut sum_lf = 0i32;
                for cc in 0..c {
                    let nv = mc_diff_copy1.get(r, cc) as i32;
                    if nv <= -150 { sum_lf += nv; }
                }
                let mut sum_ri = 0i32;
                for cc in (c + 1)..COLS {
                    let nv = mc_diff_copy1.get(r, cc) as i32;
                    if nv <= -150 { sum_ri += nv; }
                }
                if sum_up < -1500 || sum_dn < -1500 || sum_lf < -1500 || sum_ri < -1500 {
                    cross_dip_triggered = true;
                }
            }

            if v.abs() < w_thd {
                continue;
            }

            let nbrs = [
                mc_diff_copy1.get(r - 1, c - 1) as i32,
                mc_diff_copy1.get(r - 1, c) as i32,
                mc_diff_copy1.get(r - 1, c + 1) as i32,
                mc_diff_copy1.get(r, c - 1) as i32,
                mc_diff_copy1.get(r, c + 1) as i32,
                mc_diff_copy1.get(r + 1, c - 1) as i32,
                mc_diff_copy1.get(r + 1, c) as i32,
                mc_diff_copy1.get(r + 1, c + 1) as i32,
            ];
            let mut s3x3 = v;
            for &n in &nbrs {
                s3x3 += n;
            }

            if v > w_thd && s3x3 < w_sum_thd {
                let all_below_step = nbrs.iter().all(|&n| v >= n + w_thd);
                let cardinals_low =
                    nbrs[1] <= w_thd && nbrs[3] <= w_thd && nbrs[4] <= w_thd && nbrs[6] <= w_thd;
                let strict_max_moat = nbrs.iter().all(|&n| v > n) && (s3x3 + v / 3 < 0);
                if all_below_step || cardinals_low || strict_max_moat {
                    pos_water_cnt += 1;
                    if cardinals_low {
                        isolated_pos_cnt += 1;
                    }
                }
            } else if v < -w_thd && s3x3 > -w_sum_thd {
                let all_above_step = nbrs.iter().all(|&n| v <= n - w_thd);
                let cardinals_high =
                    nbrs[1] >= -w_thd && nbrs[3] >= -w_thd && nbrs[4] >= -w_thd && nbrs[6] >= -w_thd;
                let strict_min_moat = nbrs.iter().all(|&n| v < n) && (s3x3 + v / 3 > 0);
                if all_above_step || cardinals_high || strict_min_moat {
                    neg_water_cnt += 1;
                }
            }
        }
    }

    let neg_lim = (cfg.mc_neg_peak_thd as i32).max(-mc_frame_max / 2);
    let dipole_triggered = neg_water_cnt >= 1 && pos_water_cnt >= 2 && mc_frame_min < neg_lim;
    let grad_triggered = grad_cnt > 80;

    // 2. Elongated puddle morphology (> 400 span > 8 and sparse) +
    //    DropleX-style bipolar fringing ratio `R_neg = E_neg_ring / E_pos_contact`.
    let puddle_triggered = detect_water_puddle(mc_diff_copy1);
    let r_neg = compute_bipolar_fringing_ratio(mc_diff_copy1, cfg.water_check_thd.max(45));
    let r_neg_milli = ((r_neg * 1000.0).clamp(0.0, 65_000.0) + 0.5) as u16;
    let mut sc_rx_peak = 0i32;
    for &v in sc_diff_0.iter().take(ROWS) {
        if (v as i32) > sc_rx_peak {
            sc_rx_peak = v as i32;
        }
    }
    let mut sc_tx_peak = 0i32;
    for &v in sc_diff_0.iter().skip(ROWS).take(COLS) {
        if (v as i32) > sc_tx_peak {
            sc_tx_peak = v as i32;
        }
    }
    let gamma_gnd = sqrt_f32((sc_rx_peak as f32) * (sc_tx_peak as f32)) / SELF_CAP_REF_SCALE;
    let has_self_cap = sc_rx_peak > 0 || sc_tx_peak > 0;
    let has_water_moat = mc_frame_min <= -60;
    let bipolar_triggered = has_water_moat
        && (r_neg > WATER_R_NEG_HARD
            || (r_neg > WATER_R_NEG_THRESH
                && (!has_self_cap || gamma_gnd < WATER_GAMMA_GND_MIN)));

    let water_detected_this_frame = dipole_triggered
        || cross_dip_triggered
        || grad_triggered
        || puddle_triggered
        || bipolar_triggered;

    // 3. Heavy-water 5-frame latch (holds 50 frames).
    if neg_water_cnt >= 6 && pos_water_cnt >= 6 {
        state.heavy_water_cnt = state.heavy_water_cnt.saturating_add(1);
        if state.heavy_water_cnt >= 5 {
            state.heavy_water_flag = true;
            state.heavy_water_timer = HEAVY_WATER_HOLD_FRAMES;
        }
    } else {
        state.heavy_water_cnt = 0;
        if state.heavy_water_timer > 0 {
            state.heavy_water_timer -= 1;
            if state.heavy_water_timer == 0 {
                state.heavy_water_flag = false;
            }
        }
    }

    // 4. Entry debounce (3 frames; 6 frames if all positive spikes are isolated droplets)
    //    and 300-frame retention timer with dry-finger fast-exit boost.
    if water_detected_this_frame {
        let req_frames: u16 = if pos_water_cnt > 0
            && isolated_pos_cnt == pos_water_cnt
            && !cross_dip_triggered
            && !grad_triggered
            && !puddle_triggered
        {
            6
        } else {
            3
        };
        state.water_entry_cnt = state.water_entry_cnt.saturating_add(1);
        if state.water_mode || state.water_entry_cnt >= req_frames {
            state.water_mode = true;
            state.water_timer = WATER_RETAIN_FRAMES;
        }
    } else {
        state.water_entry_cnt = 0;
        if state.water_mode {
            let mut decay = if mc_frame_max < 50 && mc_frame_min > -50 {
                5
            } else if mc_frame_max < 100 && mc_frame_min > -100 {
                2
            } else if mc_frame_max < 200 && mc_frame_min > -200 && pos_water_cnt == 0 {
                1
            } else {
                0
            };

            // Dry-finger fast-exit boost (+5 extra decay).
            let valid_peaks = peaks.iter().filter(|p| p.valid).count();
            let mut sc_rx_max = i16::MIN;
            for r in 0..ROWS {
                if sc_diff_0[r] > sc_rx_max {
                    sc_rx_max = sc_diff_0[r];
                }
            }
            let mut sc_tx_max = i16::MIN;
            for c in 0..COLS {
                if sc_diff_0[ROWS + c] > sc_tx_max {
                    sc_tx_max = sc_diff_0[ROWS + c];
                }
            }
            if mc_frame_max > 400
                && valid_peaks == 1
                && mc_frame_min > -100
                && sc_tx_max > 2 * WATER_SC_TX_THD
                && sc_rx_max > 2 * WATER_SC_RX_THD
            {
                decay += 5;
            }

            state.water_timer -= decay;
            if state.water_timer <= 0 {
                state.water_mode = false;
                state.water_timer = 0;
                state.heavy_water_flag = false;
                state.heavy_water_timer = 0;
                state.water_lgm_active = false;
                state.water_film_active = false;
            }
        }
    }

    // 5. Update LGM & screen-protector film hysteresis thresholds when wet.
    if state.water_mode {
        if mc_frame_max < WATER_LGM_LOWER_THD {
            state.water_lgm_active = true;
        } else if mc_frame_max > WATER_LGM_UPPER_THD {
            state.water_lgm_active = false;
        }

        if state.heavy_water_flag {
            state.water_film_active = false;
        } else if mc_frame_max < WATER_FILM_LOWER_THD {
            state.water_film_active = true;
        } else if mc_frame_max > WATER_FILM_UPPER_THD {
            state.water_film_active = false;
        }

        let film_sub = if state.water_film_active { WATER_FILM_OFFSET } else { 0 };
        if state.water_lgm_active {
            state.active_water_peak_thd = (WATER_PEAK_THD_LGM - film_sub).max(100);
            state.active_water_dyn_high_thd = (WATER_DYN_HIGH_THD_LGM - film_sub).max(100);
            state.active_water_dyn_low_thd = (WATER_DYN_LOW_THD_LGM - film_sub).max(100);
            state.active_finger_touch_thd = (FINGER_TOUCH_THD_LGM - film_sub).max(200);
        } else {
            state.active_water_peak_thd = WATER_PEAK_THD_NORMAL;
            state.active_water_dyn_high_thd = cfg.water_dynamic_high_thd;
            state.active_water_dyn_low_thd = WATER_DYN_LOW_THD_NORMAL;
            state.active_finger_touch_thd = cfg.finger_touch_thd;
        }

        // 6. Prune weak water peaks below active_water_peak_thd.
        for p in peaks.iter_mut() {
            if p.valid && p.val < state.active_water_peak_thd {
                p.valid = false;
            }
        }
    }

    WaterCheckResult {
        water_mode: state.water_mode,
        heavy_water: state.heavy_water_flag,
        pos_water_cnt,
        neg_water_cnt,
        cross_dip_triggered,
        grad_triggered,
        puddle_triggered,
        r_neg_milli,
        bipolar_triggered,
    }
}

/// Checks for sparse elongated `> 400` water streaks (`width > 8 || height > 8`
/// and `count(<400 inside bbox) > 2 * count(>400)`).
fn detect_water_puddle(mat: &Matrix18x40) -> bool {
    let mut visited = [[false; COLS]; ROWS];
    let mut stack = [(0u8, 0u8); ROWS * COLS];

    for r in 0..ROWS {
        for c in 0..COLS {
            if visited[r][c] || mat.get(r, c) <= 400 {
                continue;
            }
            let mut sp = 0usize;
            stack[sp] = (r as u8, c as u8);
            sp += 1;
            visited[r][c] = true;

            let mut r_min = r;
            let mut r_max = r;
            let mut c_min = c;
            let mut c_max = c;
            let mut gt_cnt = 0usize;

            while sp > 0 {
                sp -= 1;
                let (cr, cc) = (stack[sp].0 as usize, stack[sp].1 as usize);
                gt_cnt += 1;
                if cr < r_min { r_min = cr; }
                if cr > r_max { r_max = cr; }
                if cc < c_min { c_min = cc; }
                if cc > c_max { c_max = cc; }

                if cr > 0 && !visited[cr - 1][cc] && mat.get(cr - 1, cc) > 400 {
                    visited[cr - 1][cc] = true;
                    stack[sp] = ((cr - 1) as u8, cc as u8);
                    sp += 1;
                }
                if cr + 1 < ROWS && !visited[cr + 1][cc] && mat.get(cr + 1, cc) > 400 {
                    visited[cr + 1][cc] = true;
                    stack[sp] = ((cr + 1) as u8, cc as u8);
                    sp += 1;
                }
                if cc > 0 && !visited[cr][cc - 1] && mat.get(cr, cc - 1) > 400 {
                    visited[cr][cc - 1] = true;
                    stack[sp] = (cr as u8, (cc - 1) as u8);
                    sp += 1;
                }
                if cc + 1 < COLS && !visited[cr][cc + 1] && mat.get(cr, cc + 1) > 400 {
                    visited[cr][cc + 1] = true;
                    stack[sp] = (cr as u8, (cc + 1) as u8);
                    sp += 1;
                }
            }

            let width = c_max - c_min + 1;
            let height = r_max - r_min + 1;
            if width > 8 || height > 8 {
                let bbox_area = width * height;
                let lt_cnt = bbox_area.saturating_sub(gt_cnt);
                if lt_cnt > 2 * gt_cnt {
                    return true;
                }
            }
        }
    }
    false
}

// ============================================================================
// 2. palm_process (4-quadrant flood, global area, domain gate & 12-slot release)
// ============================================================================

/// Evaluates palm/cheek/large-area triggers, manages the `bigarea_retaining_timeout`
/// (20-frame) retention counter, and signals a clean Touch-Up release across all 12 MT slots.
#[allow(clippy::too_many_arguments)]
pub fn palm_process(
    state: &mut WaterPalmState,
    cfg: &AlgConfig,
    mc_diff_copy1: &Matrix18x40,
    peaks: &mut [PeakInfo],
    domains: &mut [DomainInfo],
    mc_frame_max: i32,
    mc_pos_area_cnt: i32,
    mc_neg_area_cnt: i32,
    active_slot_mask: u16,
    ic_noise_status: u16,
    proximity_active: bool,
) -> PalmResult {
    // Water-mode mutual exclusion: never lock out touch due to wet-screen diffusion.
    if state.water_mode {
        state.palm_active = false;
        state.palm_retain_cnt = 0;
        state.palm_status = 0;
        return PalmResult {
            palm_active: false,
            release_all_slots: false,
            slot_touch_up_mask: 0,
        };
    }

    let mut triggered = false;

    // Trigger A: 4-quadrant peak-flooded large area.
    let peak_seed_min = (mc_frame_max / 2).max(cfg.palm_peak_thd_min as i32);
    let mut cnt_thd = if mc_frame_max > 700 {
        cfg.palm_info_cnt_filter
    } else {
        cfg.palm_info_cnt_filter + 10
    };
    if proximity_active {
        cnt_thd = (cnt_thd - 8).max(1);
    }

    for p in peaks.iter() {
        if !p.valid || (p.val as i32) < peak_seed_min {
            continue;
        }
        let val = p.val as i32;
        let flood_thr = (cfg.palm_big_area_thd_min as i32)
            .max((cfg.palm_info_coe_filter * val) / 10);
        let (flooded_cnt, x_span) =
            quadrant_flood_count(mc_diff_copy1, p.row as usize, p.col as usize, flood_thr, val);
        if x_span > 3 && flooded_cnt >= cnt_thd {
            triggered = true;
            break;
        }
    }

    // Trigger B: Global positive/negative area balance ((18 * 39 * 3) / 10 = 210).
    if !triggered {
        let ratio_lim = ((ROWS * COLS * 3) / 10) as i32; // 210
        if (mc_pos_area_cnt + mc_neg_area_cnt) > ratio_lim
            || (mc_pos_area_cnt > 110 && mc_neg_area_cnt > 30)
        {
            triggered = true;
        }
    }

    // Trigger C: Connected-domain area & bounding-box gate (`palm_mode == 0` phone profile).
    if !triggered {
        let dom_area_lim: u16 = if ic_noise_status > 1 { 120 } else { 110 };
        for d in domains.iter() {
            if !d.valid {
                continue;
            }
            let width = d.x_max.saturating_sub(d.x_min);
            let height = d.y_max.saturating_sub(d.y_min);
            if d.area > dom_area_lim {
                triggered = true;
                break;
            }
            if cfg.palm_mode == 0
                && mc_frame_max < 750
                && d.area > 95
                && width > 7
                && height > 7
            {
                triggered = true;
                break;
            }
        }
    }

    // Retention timer (`bigarea_retaining_timeout = 20`).
    if triggered {
        state.palm_active = true;
        state.palm_retain_cnt = cfg.bigarea_retaining_timeout.max(1);
    } else if state.palm_retain_cnt > 0 {
        if state.palm_retain_cnt > 6 && mc_frame_max < 200 {
            state.palm_retain_cnt /= 2;
        }
        state.palm_retain_cnt -= 1;
        if state.palm_retain_cnt == 0 {
            state.palm_active = false;
        }
    } else {
        state.palm_active = false;
    }

    if state.palm_active {
        state.palm_status = 1;
        for p in peaks.iter_mut() {
            p.valid = false;
        }
        for d in domains.iter_mut() {
            d.valid = false;
        }
        let valid_slot_bits: u16 = (1u16 << MAX_SLOTS) - 1;
        PalmResult {
            palm_active: true,
            release_all_slots: true,
            slot_touch_up_mask: active_slot_mask & valid_slot_bits,
        }
    } else {
        state.palm_status = 0;
        PalmResult {
            palm_active: false,
            release_all_slots: false,
            slot_touch_up_mask: 0,
        }
    }
}

/// Floods all 4 quadrants around `(pr, pc)` counting connected nodes in `(thr, peak_val]`
/// and returning `(count, x_max - x_min)`.
fn quadrant_flood_count(
    mat: &Matrix18x40,
    pr: usize,
    pc: usize,
    thr: i32,
    peak_val: i32,
) -> (i32, usize) {
    if pr >= ROWS || pc >= COLS {
        return (0, 0);
    }
    let mut visited = [[false; COLS]; ROWS];
    let mut stack = [(0u8, 0u8); ROWS * COLS];
    let mut sp = 0usize;

    visited[pr][pc] = true;
    stack[sp] = (pr as u8, pc as u8);
    sp += 1;

    let mut count = 0i32;
    let mut x_min = pc;
    let mut x_max = pc;

    while sp > 0 {
        sp -= 1;
        let (r, c) = (stack[sp].0 as usize, stack[sp].1 as usize);
        let v = mat.get(r, c) as i32;
        if v <= thr || v > peak_val {
            continue;
        }
        count += 1;
        if c < x_min { x_min = c; }
        if c > x_max { x_max = c; }

        if r > 0 && !visited[r - 1][c] {
            visited[r - 1][c] = true;
            stack[sp] = ((r - 1) as u8, c as u8);
            sp += 1;
        }
        if r + 1 < ROWS && !visited[r + 1][c] {
            visited[r + 1][c] = true;
            stack[sp] = ((r + 1) as u8, c as u8);
            sp += 1;
        }
        if c > 0 && !visited[r][c - 1] {
            visited[r][c - 1] = true;
            stack[sp] = (r as u8, (c - 1) as u8);
            sp += 1;
        }
        if c + 1 < COLS && !visited[r][c + 1] {
            visited[r][c + 1] = true;
            stack[sp] = (r as u8, (c + 1) as u8);
            sp += 1;
        }
    }

    (count, x_max.saturating_sub(x_min))
}

// ============================================================================
// 3. esd_block_filter (Tianma vendor_id == 25 vs CSOT vendor_id == 5)
// ============================================================================

/// Suppresses Tianma (`project_vendor_id == 25`) inter-TX parasitic ESD ghost blocks
/// (`peak_val < point_filter_small_thd` = 450) adjacent to a stronger finger (`|dx| < 3`).
///
/// On CSOT (`project_vendor_id == 5`), this Tianma-specific immediate deletion is bypassed.
/// Returns the number of ghost blocks deleted.
pub fn esd_block_filter(
    cfg: &AlgConfig,
    blocks: &mut [BlockCandidate],
    active_finger_cnt: usize,
) -> usize {
    if cfg.project_vendor_id != VENDOR_ID_TIANMA as u32 || active_finger_cnt >= 3 {
        return 0;
    }

    let n = blocks.len();
    let mut to_delete = [false; MAX_PEAKS];
    let limit = n.min(MAX_PEAKS);

    for i in 0..limit {
        let b = blocks[i];
        if !b.active {
            continue;
        }
        // Interior candidate check: peak_x in [2, 36], peak_y in [1, 16].
        if b.peak_x < 2 || b.peak_x > 36 || b.peak_y < 1 || b.peak_y > 16 {
            continue;
        }
        if b.raw_node_val >= cfg.filter_noise
            || b.area >= 6
            || i32::from(b.peak_val) >= cfg.point_filter_small_thd
        {
            continue;
        }

        for j in 0..limit {
            if i == j || !blocks[j].active {
                continue;
            }
            let other = blocks[j];
            let dx = (b.peak_x as i32 - other.peak_x as i32).abs();
            if dx < 3 && (b.peak_val as i32) < (other.peak_val as i32) / 2 {
                to_delete[i] = true;
                break;
            }
        }
    }

    let mut removed = 0usize;
    for i in 0..limit {
        if to_delete[i] {
            blocks[i].active = false;
            removed += 1;
        }
    }
    removed
}

/// Defers newly-down weak points (`peak_val < point_filter_small_thd`: 400 CSOT / 450 TM)
/// adjacent (`|dx| < 3`) to another active block by 2 frames (`misc_point_filter_defer`).
pub fn misc_point_filter_defer(cfg: &AlgConfig, blocks: &mut [BlockCandidate]) -> usize {
    let limit = blocks.len().min(MAX_PEAKS);
    let mut deferred = 0usize;

    for i in 0..limit {
        let b = blocks[i];
        if !b.active || !b.is_new_down {
            continue;
        }
        let weak_by_small_thd = i32::from(b.peak_val) < cfg.point_filter_small_thd;
        let weak_by_area = b.area < 7 && b.peak_val < 500;
        if !weak_by_small_thd && !weak_by_area {
            continue;
        }
        let mut has_adjacent = false;
        for j in 0..limit {
            if i == j || !blocks[j].active {
                continue;
            }
            if (b.peak_x as i32 - blocks[j].peak_x as i32).abs() < 3 {
                has_adjacent = true;
                break;
            }
        }
        if has_adjacent {
            blocks[i].defer_frames = blocks[i].defer_frames.max(2);
            deferred += 1;
        }
    }
    deferred
}

// ============================================================================
// 4. nf_filter_defer (4-frequency noise tiers 100/300/600 & nf_filter_thd 550)
// ============================================================================

/// Classifies active scan-frequency noise (`r0..r3`) into tiers `0..3` (`100 / 300 / 600`),
/// flags `THP_abnormal_event` on `ic_noise_status` bit 7, latches high-noise hysteresis
/// for `3 * ic_rate_hz` frames, defers newly-down TX-band-sharing touches by `1..3` frames,
/// and suppresses weak small-area noise peaks (`area > 3 && peak < nf_filter_thd`).
pub fn nf_filter_defer(
    state: &mut WaterPalmState,
    cfg: &AlgConfig,
    ic_freq_id: u16,
    ic_noise_status: u16,
    ic_freq_noise: &[i16; 4],
    ic_rate_hz: u32,
    blocks: &mut [BlockCandidate],
) -> NfFilterResult {
    let f = (ic_freq_id as usize).min(3);
    let noise_val = ic_freq_noise[f];

    let tier: u16 = if noise_val >= NF_TIER3_THD {
        3
    } else if noise_val >= NF_TIER2_THD {
        2
    } else if noise_val >= NF_TIER1_THD {
        1
    } else {
        0
    };
    state.nf_noise_level = tier;
    state.nf_abnormal_event = (ic_noise_status & 0x80) != 0;

    if tier > 0 {
        state.nf_noise_acc = state.nf_noise_acc.saturating_add(tier as u32);
        if state.nf_noise_acc > 8 {
            state.nf_high_noise_active = true;
            state.nf_high_noise_timer = 3 * ic_rate_hz.max(60);
        }
    } else if state.nf_high_noise_timer > 0 {
        state.nf_high_noise_timer -= 1;
        if state.nf_high_noise_timer == 0 {
            state.nf_high_noise_active = false;
            state.nf_noise_acc = 0;
        }
    } else {
        state.nf_noise_acc = 0;
    }

    let mut deferred_count = 0u8;
    let mut suppressed_count = 0u8;

    if state.nf_high_noise_active {
        let limit = blocks.len().min(MAX_PEAKS);
        let defer_n = (state.nf_noise_level as u8).clamp(1, 3);

        for i in 0..limit {
            let b = blocks[i];
            if !b.active {
                continue;
            }
            if b.area > 3 && b.peak_val < cfg.nf_filter_thd {
                blocks[i].active = false;
                suppressed_count = suppressed_count.saturating_add(1);
                continue;
            }
            if b.is_new_down {
                let mut shares_tx_band = false;
                for j in 0..limit {
                    if i == j || !blocks[j].active || blocks[j].is_new_down {
                        continue;
                    }
                    if (b.peak_x as i32 - blocks[j].peak_x as i32).abs() <= 2 {
                        shares_tx_band = true;
                        break;
                    }
                }
                if shares_tx_band {
                    blocks[i].defer_frames = blocks[i].defer_frames.max(defer_n);
                    deferred_count = deferred_count.saturating_add(1);
                }
            }
        }
    }

    NfFilterResult {
        noise_level: state.nf_noise_level,
        high_noise_active: state.nf_high_noise_active,
        abnormal_event: state.nf_abnormal_event,
        deferred_count,
        suppressed_count,
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn onyx_cfg(vendor_id: i32, point_filter_small_thd: i16) -> AlgConfig {
        let mut cfg = if vendor_id == VENDOR_ID_TIANMA {
            AlgConfig::for_tianma()
        } else {
            AlgConfig::for_csot()
        };
        cfg.project_vendor_id = vendor_id as u32;
        cfg.point_filter_small_thd = i32::from(point_filter_small_thd);
        cfg.coor_cal_reduce_level = 0;
        cfg.skip_first_frame_num = 0;
        cfg.edge_filter_level = 0;
        cfg.pred_damping = 0;
        cfg
    }

    #[test]
    fn test_wet_screen_entry_debounce_pruning_and_dry_finger_fast_exit() {
        let cfg = onyx_cfg(VENDOR_ID_CSOT, 400);
        let mut state = WaterPalmState::new();
        let mut mc = Matrix18x40 { data: [0; ROWS * STRIDE] };
        let mut sc0 = [0i16; SELF_LEN];

        // Construct dipole water signature: 2 positive spikes (> 100, low 3x3 sum) + 1 negative pit (< -220).
        // Make one spike non-isolated (cardinal neighbor 110) so 3-frame debounce applies.
        mc.set(4, 10, 260);
        mc.set(4, 11, 110);
        mc.set(8, 20, 250);
        mc.set(8, 21, 110);
        mc.set(6, 15, -260);

        let mut peaks = [
            PeakInfo { row: 4, col: 10, val: 260, valid: true },
            PeakInfo { row: 8, col: 20, val: 250, valid: true },
            PeakInfo { row: 12, col: 30, val: 700, valid: true },
        ];

        // Frames 1 & 2: debouncing, not yet in water_mode.
        for _ in 0..2 {
            let res = water_sts_check(&mut state, &cfg, &mc, &sc0, &mut peaks, 700, -260, 0, false);
            assert!(!res.water_mode);
        }
        // Frame 3: enters water_mode (timer = 300) and prunes weak peaks (< 350).
        let res = water_sts_check(&mut state, &cfg, &mc, &sc0, &mut peaks, 700, -260, 0, false);
        assert!(res.water_mode);
        assert_eq!(state.water_timer, 300);
        assert!(!peaks[0].valid, "Weak droplet peak 260 must be pruned in water mode");
        assert!(!peaks[1].valid, "Weak droplet peak 250 must be pruned in water mode");
        assert!(peaks[2].valid, "Strong finger peak 700 must survive");

        // Dry grounded finger frame: fast-exit boost subtracts 5/frame -> exits in 60 frames.
        let clean_mc = Matrix18x40 { data: [0; ROWS * STRIDE] };
        sc0[12] = 100;         // > 2 * 35
        sc0[ROWS + 30] = 120;  // > 2 * 40
        let mut dry_peaks = [PeakInfo { row: 12, col: 30, val: 720, valid: true }];
        for _ in 0..60 {
            water_sts_check(&mut state, &cfg, &clean_mc, &sc0, &mut dry_peaks, 720, 0, 0, false);
        }
        assert!(!state.water_mode, "Grounded dry finger should fast-exit water mode");
    }

    #[test]
    fn test_palm_suppression_20_frame_retention_and_clean_slot_release() {
        let cfg = onyx_cfg(VENDOR_ID_CSOT, 400);
        let mut state = WaterPalmState::new();
        let mc = Matrix18x40 { data: [0; ROWS * STRIDE] };

        let mut peaks = [PeakInfo { row: 8, col: 18, val: 650, valid: true }];
        let mut domains = [DomainInfo {
            x_min: 10,
            x_max: 22,
            y_min: 4,
            y_max: 14,
            area: 130, // > 110 -> triggers palm
            valid: true,
        }];
        let active_slots: u16 = 0b0000_0000_0101; // slots 0 and 2 currently down

        let res = palm_process(
            &mut state,
            &cfg,
            &mc,
            &mut peaks,
            &mut domains,
            650,
            130,
            0,
            active_slots,
            0,
            false,
        );
        assert!(res.palm_active);
        assert!(res.release_all_slots);
        assert_eq!(res.slot_touch_up_mask, active_slots);
        assert_eq!(state.palm_retain_cnt, 20);
        assert!(!peaks[0].valid);
        assert!(!domains[0].valid);

        // Hold for 19 frames with medium signal (>= 200 so fast-decay does not halve),
        // then clear on frame 20.
        let mut empty_peaks = [PeakInfo::empty(); 1];
        let mut empty_domains = [DomainInfo::empty(); 1];
        for _ in 0..19 {
            let r = palm_process(
                &mut state,
                &cfg,
                &mc,
                &mut empty_peaks,
                &mut empty_domains,
                250,
                10,
                0,
                0,
                0,
                false,
            );
            assert!(r.palm_active);
        }
        let final_r = palm_process(
            &mut state,
            &cfg,
            &mc,
            &mut empty_peaks,
            &mut empty_domains,
            250,
            10,
            0,
            0,
            0,
            false,
        );
        assert!(!final_r.palm_active, "Palm must clear after 20-frame retention expires");
    }

    #[test]
    fn test_tianma_vs_csot_esd_ghost_block_rejection() {
        let tm_cfg = onyx_cfg(VENDOR_ID_TIANMA, 450);
        let csot_cfg = onyx_cfg(VENDOR_ID_CSOT, 400);

        let initial_blocks = [
            // Strong real finger at TX 15, RX 8.
            BlockCandidate {
                peak_x: 15,
                peak_y: 8,
                peak_val: 1000,
                raw_node_val: 800,
                area: 12,
                is_new_down: false,
                active: true,
                defer_frames: 0,
            },
            // Parasitic ghost block at TX 16 (|dx| = 1 < 3), peak 430 (< 450 TM, >= 400 CSOT).
            BlockCandidate {
                peak_x: 16,
                peak_y: 8,
                peak_val: 430,
                raw_node_val: 40, // < filter_noise (100)
                area: 4,          // < 6
                is_new_down: true,
                active: true,
                defer_frames: 0,
            },
        ];

        // Tianma (vendor_id = 25, small_thd = 450): ghost block MUST be deleted immediately.
        let mut tm_blocks = initial_blocks;
        let removed_tm = esd_block_filter(&tm_cfg, &mut tm_blocks, 2);
        assert_eq!(removed_tm, 1);
        assert!(tm_blocks[0].active);
        assert!(!tm_blocks[1].active);

        // CSOT (vendor_id = 5, small_thd = 400): TM ESD block deletion does not delete it.
        let mut csot_blocks = initial_blocks;
        let removed_csot = esd_block_filter(&csot_cfg, &mut csot_blocks, 2);
        assert_eq!(removed_csot, 0);
        assert!(csot_blocks[1].active);
    }

    #[test]
    fn test_nf_filter_defer_tiers_and_suppression() {
        let cfg = onyx_cfg(VENDOR_ID_CSOT, 400);
        let mut state = WaterPalmState::new();
        let freq_noise = [620i16, 50, 50, 50]; // freq 0 >= 600 -> Tier 3

        let mut blocks = [
            BlockCandidate {
                peak_x: 10,
                peak_y: 6,
                peak_val: 800,
                raw_node_val: 800,
                area: 10,
                is_new_down: false,
                active: true,
                defer_frames: 0,
            },
            // Weak noise peak (area > 3 && peak < 550) -> suppressed once high-noise latches.
            BlockCandidate {
                peak_x: 25,
                peak_y: 9,
                peak_val: 480,
                raw_node_val: 480,
                area: 5,
                is_new_down: true,
                active: true,
                defer_frames: 0,
            },
            // New down sharing TX band with block 0 -> deferred by 3 frames.
            BlockCandidate {
                peak_x: 11,
                peak_y: 12,
                peak_val: 700,
                raw_node_val: 700,
                area: 8,
                is_new_down: true,
                active: true,
                defer_frames: 0,
            },
        ];

        // 3 frames of Tier 3 -> acc = 9 > 8 -> latches high_noise_active.
        let mut res = NfFilterResult {
            noise_level: 0,
            high_noise_active: false,
            abnormal_event: false,
            deferred_count: 0,
            suppressed_count: 0,
        };
        for _ in 0..3 {
            res = nf_filter_defer(&mut state, &cfg, 0, 0x80, &freq_noise, 120, &mut blocks);
        }
        assert_eq!(res.noise_level, 3);
        assert!(res.high_noise_active);
        assert!(res.abnormal_event);
        assert!(!blocks[1].active, "Weak noise block (< 550, area > 3) must be suppressed");
        assert_eq!(blocks[2].defer_frames, 3, "New down sharing TX band must defer 3 frames");
    }

    #[test]
    fn test_sota_2x2_covariance_and_bipolar_fringing_r_neg() {
        // 1. Elongated bezel-parallel palm along left bezel (r=0..1, c=10..19) -> kappa > 2.2, cos2_phi > 0.70
        let mut palm_mat = Matrix18x40::new();
        let mut palm_mask = [0u8; ROWS * STRIDE];
        for r in 0..=1 {
            for c in 10..=19 {
                palm_mat.set(r, c, 450);
                palm_mask[r * STRIDE + c] = 0xFF;
            }
        }
        let palm_cov = compute_2x2_covariance(&palm_mat, &palm_mask, 0, 1, 10, 19);
        assert!(palm_cov.kappa > 2.2, "bezel-parallel palm kappa {} must be > 2.2", palm_cov.kappa);
        assert!(
            palm_cov.cos2_phi > 0.70,
            "bezel-parallel palm cos2_phi {} must be > 0.70",
            palm_cov.cos2_phi
        );

        // 2. Perpendicular keyboard thumb reaching inward (r=0..3, c=15..16) -> cos2_phi < 0.35
        let mut thumb_mat = Matrix18x40::new();
        let mut thumb_mask = [0u8; ROWS * STRIDE];
        for r in 0..=3 {
            for c in 15..=16 {
                thumb_mat.set(r, c, 500);
                thumb_mask[r * STRIDE + c] = 0xFF;
            }
        }
        let thumb_cov = compute_2x2_covariance(&thumb_mat, &thumb_mask, 0, 3, 15, 16);
        assert!(
            thumb_cov.cos2_phi < 0.35,
            "perpendicular edge thumb cos2_phi {} must be < 0.35",
            thumb_cov.cos2_phi
        );

        // 3. DropleX-style bipolar fringing ratio R_neg:
        //    Dry finger (no negative ring) => R_neg == 0.0
        let mut dry_mat = Matrix18x40::new();
        dry_mat.set(9, 19, 600);
        dry_mat.set(9, 20, 300);
        assert_eq!(compute_bipolar_fringing_ratio(&dry_mat, 100), 0.0);

        //    Floating water droplet (positive core + negative fringing moat) => R_neg > 0.14
        let mut drop_mat = Matrix18x40::new();
        drop_mat.set(9, 19, 320);
        drop_mat.set(8, 19, -90);
        drop_mat.set(10, 19, -90);
        drop_mat.set(9, 18, -80);
        drop_mat.set(9, 20, -80);
        let r_neg = compute_bipolar_fringing_ratio(&drop_mat, 100);
        assert!(
            r_neg > WATER_R_NEG_THRESH,
            "floating droplet R_neg {r_neg} must exceed {WATER_R_NEG_THRESH}"
        );

        let cfg = onyx_cfg(VENDOR_ID_TIANMA, 450);
        let mut state = WaterPalmState::new();
        let sc_zero = [0i16; SELF_LEN];
        let mut peaks = [PeakInfo { row: 9, col: 19, val: 320, valid: true }];
        let res = water_sts_check(
            &mut state, &cfg, &drop_mat, &sc_zero, &mut peaks, 320, -90, 0, false,
        );
        assert!(res.bipolar_triggered, "bipolar fringing R_neg must trigger water detection");
        assert!(res.r_neg_milli > 140);
    }

    #[test]
    fn test_wide_dry_finger_mild_negative_droop_no_water_mode() {
        let cfg = onyx_cfg(VENDOR_ID_CSOT, 450);
        let mut state = WaterPalmState::new();
        let sc_zero = [0i16; SELF_LEN];

        // Wide 5x5 flat dry thumb with mild -15..-22 ADC baseline droop around its perimeter ring.
        let mut mat = Matrix18x40::new();
        for r in 6..=10 {
            for c in 29..=33 {
                mat.set(r, c, 280);
            }
        }
        mat.set(8, 31, 340);
        // Perimeter ring at distance 1..2 with mild negative droop (-18..-22).
        for r in 4..=12 {
            for c in 27..=35 {
                if mat.get(r, c) == 0 {
                    mat.set(r, c, -20);
                }
            }
        }

        let r_neg = compute_bipolar_fringing_ratio(&mat, cfg.water_check_thd.max(45));
        assert_eq!(
            r_neg, 0.0,
            "mild -20 ADC baseline droop around wide dry finger must not contribute to R_neg"
        );

        for _ in 0..8 {
            let mut peaks = [PeakInfo { row: 8, col: 31, val: 340, valid: true }];
            let res = water_sts_check(
                &mut state, &cfg, &mat, &sc_zero, &mut peaks, 340, -20, 0, false,
            );
            assert!(!res.bipolar_triggered);
            assert!(
                !res.water_mode,
                "wide dry finger with mild negative droop must never latch water_mode"
            );
        }
    }
}
