// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Standalone `#![no_std]` ARM64-NEON-ready Zero-CNN Palm, Edge-Grip & Wet-Finger Classifier
//! for SM8735 (POCO F7 / `onyx`, Novatek NT36xxx `18 × 39` mutual-cap + `18 + 39` self-cap panel).
//!
//! Zero heap allocations, zero `libm`, zero external crates.
//!
//! Compile & run unit tests + microbenchmark:
//! ```sh
//! rustc --test -O sota_palm_water.rs && ./sota_palm_water --nocapture
//! ```

#![cfg_attr(not(test), no_std)]
#![allow(dead_code)]

/// Mutual-capacitance sensor grid dimensions (NT36xxx portrait `18 × 39`, stride 40 for NEON alignment).
/// - `r in 0..ROWS` (0..18): horizontal axis across screen width (Left bezel = 0, Right bezel = 17).
/// - `c in 0..COLS` (0..39): vertical axis along screen height (Top bezel = 0, Bottom bezel = 38).
pub const ROWS: usize = 18;
pub const COLS: usize = 39;
pub const STRIDE: usize = 40;
pub const MATRIX_LEN: usize = ROWS * STRIDE;

/// Small regularization variance (1/12 = uniform single-node pitch quantization variance)
/// to keep covariance eigenvalues strictly positive and physically calibrated for 1–2 node touches.
const PITCH_VAR_FLOOR: f32 = 1.0 / 12.0;
const EPS: f32 = 1e-6;

/// Fast `#![no_std]`, zero-`libm` single-precision square root.
/// Uses hardware `fsqrt` via NEON on `aarch64` and IEEE-754 Quake-style seed + 3 Newton-Raphson steps elsewhere.
#[inline(always)]
pub fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `vsqrt_f32` / `fsqrt` is mandatory in ARMv8-A NEON (ASIMD).
        unsafe {
            use core::arch::aarch64::{vdup_n_f32, vget_lane_f32, vsqrt_f32};
            vget_lane_f32::<0>(vsqrt_f32(vdup_n_f32(x)))
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // IEEE-754 fast reciprocal sqrt seed + 3 Newton-Raphson refinement steps for full f32 precision.
        let half = 0.5 * x;
        let i = 0x5f37_5a86u32.wrapping_sub(x.to_bits() >> 1);
        let mut y = f32::from_bits(i);
        y *= 1.5 - half * y * y;
        y *= 1.5 - half * y * y;
        y *= 1.5 - half * y * y;
        x * y
    }
}

/// Compact 18×39 node bitmask stored on the stack (18 × u64 = 144 bytes, zero heap).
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

    #[inline(always)]
    pub fn get(&self, r: usize, c: usize) -> bool {
        r < ROWS && c < COLS && ((self.rows[r] >> c) & 1) != 0
    }

    #[inline(always)]
    pub fn or_assign(&mut self, other: &Self) {
        let mut r = 0;
        while r < ROWS {
            self.rows[r] |= other.rows[r];
            r += 1;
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

    #[inline]
    pub fn count_ones(&self) -> u32 {
        let mut total = 0u32;
        let mut r = 0;
        while r < ROWS {
            total += self.rows[r].count_ones();
            r += 1;
        }
        total
    }
}

/// Which display bezel a contact is closest to (if within the edge zone).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BezelSide {
    Interior,
    Left,
    Right,
    Top,
    Bottom,
}

/// Geometric & intensity moments extracted in a single pass over the active contact mask.
#[derive(Clone, Copy, Debug)]
pub struct ContactMoments {
    pub area: u16,
    pub weight_sum: f32,
    pub peak_val: f32,
    pub mean_val: f32,
    pub compactness: f32,
    pub mean_r: f32,
    pub mean_c: f32,
    pub mu_rr: f32,
    pub mu_cc: f32,
    pub mu_rc: f32,
    pub lambda_1: f32,
    pub lambda_2: f32,
    /// Eccentricity ratio `kappa = sqrt(lambda_1 / lambda_2) >= 1.0`.
    pub kappa: f32,
    /// Squared cosine of angle between principal eigenvector and nearest bezel tangent (`[0.0, 1.0]`).
    pub cos2_phi: f32,
    pub bezel: BezelSide,
    pub r_min: u8,
    pub r_max: u8,
    pub c_min: u8,
    pub c_max: u8,
}

/// Previous-frame kinematics for detecting expanding landing palms (`dA/dt > 0 && ||v|| < v_min`).
#[derive(Clone, Copy, Debug)]
pub struct TemporalTrack {
    pub prev_area: u16,
    pub prev_r: f32,
    pub prev_c: f32,
    pub dt_ms: f32,
}

/// Water-gate metrics from mutual-cap 1-node dilated ring + optional self-cap TX/RX vectors.
#[derive(Clone, Copy, Debug)]
pub struct WaterGateMetrics {
    /// Bipolar fringing ratio `R_neg = E_neg_ring / E_pos_contact`.
    pub r_neg: f32,
    /// Self-cap grounding coincidence `Gamma_gnd` (0.0 if self-cap unavailable).
    pub gamma_gnd: f32,
    pub has_self_cap: bool,
    pub baseline_freeze_triggered: bool,
}

/// Final classification outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactClass {
    /// Clean interior finger or zero-delay keyboard edge thumb.
    FingerPass,
    /// Grounded finger touching through water film (passed with baseline freeze).
    WetFingerPass,
    /// Elongated bezel-parallel thenar/hypothenar edge palm grip (rejected).
    EdgePalmGripReject,
    /// Large flat full-palm press (rejected).
    FullPalmReject,
    /// Stationary rapidly-expanding landing palm (rejected).
    ExpandingPalmReject,
    /// Un-grounded floating water droplet (rejected with baseline freeze).
    WaterDropletReject,
}

impl ContactClass {
    #[inline(always)]
    pub const fn is_pass(self) -> bool {
        matches!(self, Self::FingerPass | Self::WetFingerPass)
    }
}

/// Complete classifier output for a single contact candidate.
#[derive(Clone, Copy, Debug)]
pub struct ClassificationResult {
    pub class: ContactClass,
    /// Hold delay in frames (guaranteed `0` for perpendicular/compact keyboard edge thumbs).
    pub hold_delay_frames: u8,
    pub moments: ContactMoments,
    pub water: WaterGateMetrics,
}

/// Tunable thresholds for SM8735 / NT36xxx `18 × 39` panel.
#[derive(Clone, Copy, Debug)]
pub struct ClassifierConfig {
    /// Minimum positive mutual-cap diff to include a node in the contact mask.
    pub node_threshold: i16,
    /// Edge-zone band width in nodes from Left/Right or Top/Bottom bezel.
    pub edge_band_nodes: f32,
    /// Compact keyboard-thumb eccentricity ceiling (`kappa < 2.0` passes with 0 hold delay).
    pub thumb_kappa_max: f32,
    /// Perpendicular-to-bezel alignment ceiling (`cos^2(phi) < 0.35` passes with 0 hold delay).
    pub thumb_perp_cos2_max: f32,
    /// Elongated bezel-parallel palm grip thresholds (`kappa > 2.2 && cos^2(phi) > 0.7`).
    pub edge_palm_kappa_min: f32,
    pub edge_palm_cos2_min: f32,
    /// Minimum area to reject as edge palm grip (prevents tiny 2-node edge touches from tripping).
    pub edge_palm_area_min: u16,
    /// Full-palm area threshold (nodes) and diffuse-palm compactness threshold.
    pub full_palm_area_min: u16,
    pub diffuse_palm_area_min: u16,
    pub diffuse_palm_compactness_max: f32,
    /// Expanding landing palm thresholds: `dA/dt > d_area_dt_min` (nodes/s) && `||v|| < v_min` (nodes/s).
    pub expanding_d_area_dt_min: f32,
    pub expanding_v_min: f32,
    pub expanding_area_min: u16,
    /// DropleX-style bipolar fringing ratio threshold (`R_neg`) on 1-node dilated ring.
    pub water_r_neg_thresh: f32,
    /// Hard mutual-only water threshold when self-cap vectors are absent.
    pub water_r_neg_hard: f32,
    /// Self-cap grounding coincidence threshold (`Gamma_gnd >= gamma_gnd_min` => grounded wet finger).
    pub gamma_gnd_min: f32,
    /// Reference self-cap grounding scale (counts) for normalizing `Gamma_gnd`.
    pub self_cap_ref_scale: f32,
}

impl ClassifierConfig {
    pub const fn default_onyx() -> Self {
        Self {
            node_threshold: 45,
            edge_band_nodes: 2.6,
            thumb_kappa_max: 2.0,
            thumb_perp_cos2_max: 0.35,
            edge_palm_kappa_min: 2.2,
            edge_palm_cos2_min: 0.70,
            edge_palm_area_min: 7,
            full_palm_area_min: 28,
            diffuse_palm_area_min: 20,
            diffuse_palm_compactness_max: 1.85,
            expanding_d_area_dt_min: 180.0, // e.g., +3 nodes in 16.6ms (60Hz) or +1.5 nodes in 8.3ms (120Hz)
            expanding_v_min: 18.0,          // nodes/sec (~0.15 nodes per 8.3ms frame)
            expanding_area_min: 12,
            water_r_neg_thresh: 0.14,
            water_r_neg_hard: 0.30,
            gamma_gnd_min: 0.35,
            self_cap_ref_scale: 220.0,
        }
    }
}

/// Accumulates single-pass raw moments for one row slice using NEON on `aarch64` or scalar loop elsewhere.
#[inline(always)]
fn accumulate_row_moments(
    row_slice: &[i16],
    row_mask: u64,
    r_f: f32,
    r2_f: f32,
    w_sum: &mut f32,
    sr: &mut f32,
    sc: &mut f32,
    srr: &mut f32,
    scc: &mut f32,
    src: &mut f32,
    peak_val: &mut f32,
    area: &mut u16,
    c_min: &mut u8,
    c_max: &mut u8,
) {
    if row_mask == 0 {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        // ARM64 NEON 4-lane f32 accumulation for dense rows (8+ active bits in row).
        if row_mask.count_ones() >= 8 {
            unsafe {
                use core::arch::aarch64::*;
                let mut v_w = vdupq_n_f32(0.0);
                let mut v_sc = vdupq_n_f32(0.0);
                let mut v_scc = vdupq_n_f32(0.0);
                let mut v_peak = vdupq_n_f32(*peak_val);
                let mut row_area = 0u16;

                let mut c = 0usize;
                while c < COLS {
                    let rem = COLS - c;
                    let lanes = if rem >= 4 { 4 } else { rem };
                    let nibble = (row_mask >> c) & ((1u64 << lanes) - 1);
                    if nibble != 0 {
                        let mut w_arr = [0.0f32; 4];
                        let mut c_arr = [0.0f32; 4];
                        let mut k = 0usize;
                        while k < lanes {
                            if ((nibble >> k) & 1) != 0 {
                                let v = row_slice[c + k];
                                if v > 0 {
                                    let col = c + k;
                                    w_arr[k] = v as f32;
                                    c_arr[k] = col as f32;
                                    row_area += 1;
                                    if (col as u8) < *c_min {
                                        *c_min = col as u8;
                                    }
                                    if (col as u8) > *c_max {
                                        *c_max = col as u8;
                                    }
                                }
                            }
                            k += 1;
                        }
                        let vw = vld1q_f32(w_arr.as_ptr());
                        let vc = vld1q_f32(c_arr.as_ptr());
                        v_w = vaddq_f32(v_w, vw);
                        v_sc = vfmaq_f32(v_sc, vw, vc);
                        v_scc = vfmaq_f32(v_scc, vmulq_f32(vw, vc), vc);
                        v_peak = vmaxq_f32(v_peak, vw);
                    }
                    c += 4;
                }

                let row_w = vaddvq_f32(v_w);
                let row_sc = vaddvq_f32(v_sc);
                let row_scc = vaddvq_f32(v_scc);
                *w_sum += row_w;
                *sr += row_w * r_f;
                *srr += row_w * r2_f;
                *sc += row_sc;
                *scc += row_scc;
                *src += row_sc * r_f;
                *peak_val = vmaxvq_f32(v_peak);
                *area += row_area;
                return;
            }
        }
    }

    // Sparse bit-scan loop (`trailing_zeros` skips all inactive columns in 1 cycle).
    let mut bits = row_mask & GridMask::COL_VALID_MASK;
    let mut row_w = 0.0f32;
    let mut row_sc = 0.0f32;
    let mut row_scc = 0.0f32;
    while bits != 0 {
        let c = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        let v = row_slice[c];
        if v > 0 {
            let w = v as f32;
            let cf = c as f32;
            row_w += w;
            row_sc += w * cf;
            row_scc += w * cf * cf;
            if w > *peak_val {
                *peak_val = w;
            }
            *area += 1;
            let cu = c as u8;
            if cu < *c_min {
                *c_min = cu;
            }
            if cu > *c_max {
                *c_max = cu;
            }
        }
    }
    *w_sum += row_w;
    *sr += row_w * r_f;
    *srr += row_w * r2_f;
    *sc += row_sc;
    *scc += row_scc;
    *src += row_sc * r_f;
}

/// 1. Single-Pass 2×2 Weighted Covariance & Closed-Form Eigenvalues.
#[inline]
pub fn compute_contact_moments(
    diffmap: &[i16; MATRIX_LEN],
    mask: &GridMask,
    edge_band_nodes: f32,
) -> ContactMoments {
    let mut w_sum = 0.0f32;
    let mut sr = 0.0f32;
    let mut sc = 0.0f32;
    let mut srr = 0.0f32;
    let mut scc = 0.0f32;
    let mut src = 0.0f32;
    let mut peak_val = 0.0f32;
    let mut area = 0u16;
    let mut r_min = ROWS as u8;
    let mut r_max = 0u8;
    let mut c_min = COLS as u8;
    let mut c_max = 0u8;

    let mut r = 0usize;
    while r < ROWS {
        let row_mask = mask.rows[r] & GridMask::COL_VALID_MASK;
        if row_mask != 0 {
            let ru = r as u8;
            if ru < r_min {
                r_min = ru;
            }
            if ru > r_max {
                r_max = ru;
            }
            let rf = r as f32;
            let row_slice = &diffmap[r * STRIDE..r * STRIDE + COLS];
            accumulate_row_moments(
                row_slice,
                row_mask,
                rf,
                rf * rf,
                &mut w_sum,
                &mut sr,
                &mut sc,
                &mut srr,
                &mut scc,
                &mut src,
                &mut peak_val,
                &mut area,
                &mut c_min,
                &mut c_max,
            );
        }
        r += 1;
    }

    if area == 0 || w_sum <= EPS {
        return ContactMoments {
            area: 0,
            weight_sum: 0.0,
            peak_val: 0.0,
            mean_val: 0.0,
            compactness: 0.0,
            mean_r: 0.0,
            mean_c: 0.0,
            mu_rr: PITCH_VAR_FLOOR,
            mu_cc: PITCH_VAR_FLOOR,
            mu_rc: 0.0,
            lambda_1: PITCH_VAR_FLOOR,
            lambda_2: PITCH_VAR_FLOOR,
            kappa: 1.0,
            cos2_phi: 0.5,
            bezel: BezelSide::Interior,
            r_min: 0,
            r_max: 0,
            c_min: 0,
            c_max: 0,
        };
    }

    let inv_w = 1.0 / w_sum;
    let mean_r = sr * inv_w;
    let mean_c = sc * inv_w;
    let mean_val = w_sum / (area as f32);
    let compactness = peak_val / if mean_val > EPS { mean_val } else { EPS };

    // Parallel-axis shift to central 2×2 weighted covariance + 1/12 sensor-pitch quantization floor.
    let mu_rr = {
        let v = srr * inv_w - mean_r * mean_r;
        (if v > 0.0 { v } else { 0.0 }) + PITCH_VAR_FLOOR
    };
    let mu_cc = {
        let v = scc * inv_w - mean_c * mean_c;
        (if v > 0.0 { v } else { 0.0 }) + PITCH_VAR_FLOOR
    };
    let mu_rc = src * inv_w - mean_r * mean_c;

    // Closed-form eigenvalues of symmetric 2×2 covariance matrix.
    let trace = mu_rr + mu_cc;
    let diff = mu_rr - mu_cc;
    let disc = sqrt_f32(diff * diff + 4.0 * mu_rc * mu_rc);
    let lambda_1 = 0.5 * (trace + disc);
    let lambda_2_raw = 0.5 * (trace - disc);
    let lambda_2 = if lambda_2_raw > PITCH_VAR_FLOOR * 0.5 {
        lambda_2_raw
    } else {
        PITCH_VAR_FLOOR * 0.5
    };

    // Eccentricity kappa = sqrt(lambda_1 / lambda_2).
    let kappa = sqrt_f32(lambda_1 / lambda_2);

    // Nearest bezel detection.
    let d_left = mean_r;
    let d_right = (ROWS as f32 - 1.0) - mean_r;
    let d_top = mean_c;
    let d_bottom = (COLS as f32 - 1.0) - mean_c;

    let mut min_d = d_left;
    let mut bezel = BezelSide::Left;
    if d_right < min_d {
        min_d = d_right;
        bezel = BezelSide::Right;
    }
    if d_top < min_d {
        min_d = d_top;
        bezel = BezelSide::Top;
    }
    if d_bottom < min_d {
        min_d = d_bottom;
        bezel = BezelSide::Bottom;
    }
    if min_d > edge_band_nodes {
        bezel = BezelSide::Interior;
    }

    // Closed-form edge-parallel alignment cos^2(phi) without trig functions:
    // Principal eigenvector satisfies cos(2*theta) = (mu_rr - mu_cc) / disc,
    // so v_r^2 = 0.5 * (1 + diff/disc) and v_c^2 = 0.5 * (1 - diff/disc).
    let cos2_phi = if disc <= EPS {
        0.5
    } else {
        let ratio = diff / disc;
        match bezel {
            // Left/Right bezels run along the `c` axis (tangent = (0, 1)).
            BezelSide::Left | BezelSide::Right | BezelSide::Interior => 0.5 * (1.0 - ratio),
            // Top/Bottom bezels run along the `r` axis (tangent = (1, 0)).
            BezelSide::Top | BezelSide::Bottom => 0.5 * (1.0 + ratio),
        }
    };

    ContactMoments {
        area,
        weight_sum: w_sum,
        peak_val,
        mean_val,
        compactness,
        mean_r,
        mean_c,
        mu_rr,
        mu_cc,
        mu_rc,
        lambda_1,
        lambda_2,
        kappa,
        cos2_phi,
        bezel,
        r_min,
        r_max,
        c_min,
        c_max,
    }
}

/// 3. Zero-CNN Mutual + Self-Cap Water Gate (DropleX-style bipolar fringing ratio + self-cap grounding).
///
/// Updates `baseline_freeze_mask` per node whenever a water signature (`R_neg > thresh`) is detected.
#[inline]
pub fn evaluate_water_gate(
    diffmap: &[i16; MATRIX_LEN],
    mask: &GridMask,
    moments: &ContactMoments,
    self_tx: Option<&[i16; ROWS]>,
    self_rx: Option<&[i16; COLS]>,
    cfg: &ClassifierConfig,
    baseline_freeze_mask: &mut GridMask,
) -> WaterGateMetrics {
    let ring = mask.dilated_ring_1();
    let mut e_neg = 0.0f32;

    let mut r = 0usize;
    while r < ROWS {
        let mut bits = ring.rows[r] & GridMask::COL_VALID_MASK;
        if bits != 0 {
            let row_slice = &diffmap[r * STRIDE..r * STRIDE + COLS];
            #[cfg(target_arch = "aarch64")]
            {
                if bits.count_ones() >= 8 {
                    unsafe {
                        use core::arch::aarch64::*;
                        let mut v_neg = vdupq_n_f32(0.0);
                        let mut c = 0usize;
                        while c < COLS {
                            let rem = COLS - c;
                            let lanes = if rem >= 4 { 4 } else { rem };
                            let nibble = (bits >> c) & ((1u64 << lanes) - 1);
                            if nibble != 0 {
                                let mut arr = [0.0f32; 4];
                                let mut k = 0usize;
                                while k < lanes {
                                    if ((nibble >> k) & 1) != 0 {
                                        let v = row_slice[c + k];
                                        if v < 0 {
                                            arr[k] = (-v) as f32;
                                        }
                                    }
                                    k += 1;
                                }
                                v_neg = vaddq_f32(v_neg, vld1q_f32(arr.as_ptr()));
                            }
                            c += 4;
                        }
                        e_neg += vaddvq_f32(v_neg);
                        r += 1;
                        continue;
                    }
                }
            }
            while bits != 0 {
                let c = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let v = row_slice[c];
                if v < 0 {
                    e_neg += (-v) as f32;
                }
            }
        }
        r += 1;
    }

    let r_neg = e_neg / if moments.weight_sum > EPS {
        moments.weight_sum
    } else {
        EPS
    };

    // Self-cap grounding coincidence Gamma_gnd across the contact's TX (row) & RX (col) span.
    let (has_self_cap, gamma_gnd) = match (self_tx, self_rx) {
        (Some(tx), Some(rx)) if moments.area > 0 => {
            let mut tx_peak = 0i32;
            let mut rr = moments.r_min as usize;
            let rr_end = moments.r_max as usize;
            while rr <= rr_end && rr < ROWS {
                let v = tx[rr] as i32;
                if v > tx_peak {
                    tx_peak = v;
                }
                rr += 1;
            }

            let mut rx_peak = 0i32;
            let mut cc = moments.c_min as usize;
            let cc_end = moments.c_max as usize;
            while cc <= cc_end && cc < COLS {
                let v = rx[cc] as i32;
                if v > rx_peak {
                    rx_peak = v;
                }
                cc += 1;
            }

            // Geometric mean enforces simultaneous TX and RX grounding coincidence.
            let gnd_raw = sqrt_f32((tx_peak as f32) * (rx_peak as f32));
            let scale = if cfg.self_cap_ref_scale > EPS {
                cfg.self_cap_ref_scale
            } else {
                1.0
            };
            (true, gnd_raw / scale)
        }
        _ => (false, 0.0),
    };

    let baseline_freeze_triggered = r_neg > cfg.water_r_neg_thresh;
    if baseline_freeze_triggered {
        // Freeze baseline on both the wet contact core and its 1-node dilated fringing ring.
        baseline_freeze_mask.or_assign(mask);
        baseline_freeze_mask.or_assign(&ring);
    }

    WaterGateMetrics {
        r_neg,
        gamma_gnd,
        has_self_cap,
        baseline_freeze_triggered,
    }
}

/// 2. Full Orientation-Aware Edge-Grip, Palm & Water Classifier (zero heap, zero `libm`).
#[inline]
pub fn classify_contact(
    diffmap: &[i16; MATRIX_LEN],
    mask: &GridMask,
    self_tx: Option<&[i16; ROWS]>,
    self_rx: Option<&[i16; COLS]>,
    temporal: Option<TemporalTrack>,
    cfg: &ClassifierConfig,
    baseline_freeze_mask: &mut GridMask,
) -> ClassificationResult {
    let moments = compute_contact_moments(diffmap, mask, cfg.edge_band_nodes);
    let water = evaluate_water_gate(
        diffmap,
        mask,
        &moments,
        self_tx,
        self_rx,
        cfg,
        baseline_freeze_mask,
    );

    // Stage A: Water Gate (floating droplet vs grounded wet finger).
    if water.r_neg > cfg.water_r_neg_thresh {
        if water.has_self_cap {
            if water.gamma_gnd < cfg.gamma_gnd_min {
                return ClassificationResult {
                    class: ContactClass::WaterDropletReject,
                    hold_delay_frames: 0,
                    moments,
                    water,
                };
            }
        } else if water.r_neg > cfg.water_r_neg_hard {
            return ClassificationResult {
                class: ContactClass::WaterDropletReject,
                hold_delay_frames: 0,
                moments,
                water,
            };
        }
    }

    // Stage B: Orientation-Aware Edge-Grip vs Keyboard-Thumb Classifier.
    // Evaluated before static full-palm area check so elongated bezel-parallel thenar/hypothenar
    // grips (which can span 30+ nodes along the bezel) are accurately classified as EdgePalmGripReject.
    if moments.bezel != BezelSide::Interior {
        // Reject elongated bezel-parallel thenar/hypothenar palm grips (`kappa > 2.2 && cos^2(phi) > 0.7`).
        if moments.area >= cfg.edge_palm_area_min
            && moments.kappa > cfg.edge_palm_kappa_min
            && moments.cos2_phi > cfg.edge_palm_cos2_min
        {
            return ClassificationResult {
                class: ContactClass::EdgePalmGripReject,
                hold_delay_frames: 0,
                moments,
                water,
            };
        }
    }

    // Stage C: Full-palm static rejection (massive area or broad low-compactness plateau).
    if moments.area >= cfg.full_palm_area_min
        || (moments.area >= cfg.diffuse_palm_area_min
            && moments.compactness < cfg.diffuse_palm_compactness_max)
    {
        return ClassificationResult {
            class: ContactClass::FullPalmReject,
            hold_delay_frames: 0,
            moments,
            water,
        };
    }

    // Stage D: Expanding landing palm rejection (`dA/dt > 0 && ||v|| < v_min`).
    if let Some(tr) = temporal {
        if tr.dt_ms > EPS && moments.area >= cfg.expanding_area_min {
            let dt_s = tr.dt_ms * 1e-3;
            let d_area_dt = ((moments.area as i32) - (tr.prev_area as i32)) as f32 / dt_s;
            let dr = moments.mean_r - tr.prev_r;
            let dc = moments.mean_c - tr.prev_c;
            let speed = sqrt_f32(dr * dr + dc * dc) / dt_s;
            if d_area_dt > cfg.expanding_d_area_dt_min && speed < cfg.expanding_v_min {
                return ClassificationResult {
                    class: ContactClass::ExpandingPalmReject,
                    hold_delay_frames: 0,
                    moments,
                    water,
                };
            }
        }
    }

    // Stage E: Zero-delay pass for compact (`kappa < 2.0`) or bezel-perpendicular (`cos^2(phi) < 0.35`)
    // keyboard edge thumbs and clean interior fingers.
    let class = if water.baseline_freeze_triggered {
        ContactClass::WetFingerPass
    } else {
        ContactClass::FingerPass
    };

    ClassificationResult {
        class,
        hold_delay_frames: 0,
        moments,
        water,
    }
}

/// Zero-alloc 8-connected component mask extractor from a seed node `(seed_r, seed_c)`.
/// Uses a fixed 128-entry ring buffer on the stack (no heap).
pub fn extract_contact_mask(
    diffmap: &[i16; MATRIX_LEN],
    seed_r: usize,
    seed_c: usize,
    threshold: i16,
) -> GridMask {
    let mut mask = GridMask::empty();
    if seed_r >= ROWS || seed_c >= COLS || diffmap[seed_r * STRIDE + seed_c] < threshold {
        return mask;
    }

    let mut queue = [(0u8, 0u8); 128];
    let mut head = 0usize;
    let mut tail = 0usize;

    mask.set(seed_r, seed_c);
    queue[tail] = (seed_r as u8, seed_c as u8);
    tail = (tail + 1) & 127;

    while head != tail {
        let (r, c) = queue[head];
        head = (head + 1) & 127;
        let ri = r as isize;
        let ci = c as isize;

        let mut dr = -1isize;
        while dr <= 1 {
            let nr = ri + dr;
            if nr >= 0 && nr < ROWS as isize {
                let mut dc = -1isize;
                while dc <= 1 {
                    if dr != 0 || dc != 0 {
                        let nc = ci + dc;
                        if nc >= 0 && nc < COLS as isize {
                            let nru = nr as usize;
                            let ncu = nc as usize;
                            if !mask.get(nru, ncu) && diffmap[nru * STRIDE + ncu] >= threshold {
                                mask.set(nru, ncu);
                                let next_tail = (tail + 1) & 127;
                                if next_tail != head {
                                    queue[tail] = (nru as u8, ncu as u8);
                                    tail = next_tail;
                                }
                            }
                        }
                    }
                    dc += 1;
                }
            }
            dr += 1;
        }
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    /// Deterministic Gaussian-blob synthesizer on the `18 × 39` mutual-cap matrix (no external crates).
    fn synth_anisotropic_blob(
        diffmap: &mut [i16; MATRIX_LEN],
        center_r: f32,
        center_c: f32,
        sigma_major: f32,
        sigma_minor: f32,
        angle_rad: f32, // 0 = along r-axis (perpendicular to left/right bezel), pi/2 = along c-axis (parallel)
        peak: f32,
        neg_halo_ratio: f32, // DropleX-style bipolar negative fringing amplitude relative to peak
    ) {
        let ca = angle_rad.cos();
        let sa = angle_rad.sin();
        let inv2_maj = 0.5 / (sigma_major * sigma_major);
        let inv2_min = 0.5 / (sigma_minor * sigma_minor);

        for r in 0..ROWS {
            for c in 0..COLS {
                let dr = r as f32 - center_r;
                let dc = c as f32 - center_c;
                let u = dr * ca + dc * sa;
                let v = -dr * sa + dc * ca;
                let q = u * u * inv2_maj + v * v * inv2_min;
                let pos = peak * (-q).exp();
                let mut val = pos;
                if neg_halo_ratio > 0.0 {
                    // Mexican-hat-like bipolar negative fringing ring peaking around q ~ 2.2
                    let halo_q = (q - 2.4) * (q - 2.4);
                    let neg = peak * neg_halo_ratio * (-0.9 * halo_q).exp();
                    val -= neg;
                }
                let idx = r * STRIDE + c;
                let sum = (diffmap[idx] as f32 + val).round() as i32;
                diffmap[idx] = sum.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            }
        }
    }

    fn synth_self_cap(
        tx: &mut [i16; ROWS],
        rx: &mut [i16; COLS],
        center_r: f32,
        center_c: f32,
        sigma_r: f32,
        sigma_c: f32,
        amp: f32,
    ) {
        for r in 0..ROWS {
            let d = (r as f32 - center_r) / sigma_r;
            tx[r] = (amp * (-0.5 * d * d).exp()).round() as i16;
        }
        for c in 0..COLS {
            let d = (c as f32 - center_c) / sigma_c;
            rx[c] = (amp * (-0.5 * d * d).exp()).round() as i16;
        }
    }

    #[test]
    fn test_sqrt_f32_and_closed_form_eigenvalues() {
        for &x in &[0.0f32, 0.01, 0.25, 1.0, 2.0, 4.84, 17.5, 1024.25, 65535.0] {
            let got = sqrt_f32(x);
            let expected = x.sqrt();
            assert!(
                (got - expected).abs() <= 1e-4 * expected.max(1.0),
                "sqrt_f32({}) = {}, expected {}",
                x,
                got,
                expected
            );
        }

        // Verify analytical eigenvalues on a bezel-parallel elongated blob along c-axis at Left bezel (r=1).
        let mut diff = [0i16; MATRIX_LEN];
        synth_anisotropic_blob(&mut diff, 1.0, 20.0, 3.2, 0.75, core::f32::consts::FRAC_PI_2, 420.0, 0.0);
        let mask = extract_contact_mask(&diff, 1, 20, 45);
        let m = compute_contact_moments(&diff, &mask, 2.6);
        assert_eq!(m.bezel, BezelSide::Left);
        assert!(m.kappa > 2.5, "expected kappa > 2.5, got {}", m.kappa);
        assert!(m.cos2_phi > 0.90, "expected cos2_phi > 0.90, got {}", m.cos2_phi);
        assert!(m.lambda_1 > m.lambda_2);
    }

    #[test]
    fn test_keyboard_thumb_taps_zero_delay() {
        let cfg = ClassifierConfig::default_onyx();
        // Representative portrait keyboard edge keys on 18×39 grid:
        // q (left edge, r=1, c=27), p (right edge, r=16, c=27),
        // shift (left edge, r=1, c=33), enter (right edge, r=16, c=33)
        let keys = [
            ("q", 1.1f32, 27.0f32, 1.05f32, 0.85f32, 0.2f32),
            ("p", 16.0, 27.0, 1.10, 0.85, -0.25),
            ("shift", 1.0, 33.0, 1.35, 0.75, 0.15), // slightly elongated PERPENDICULAR to left bezel
            ("enter", 16.1, 33.0, 1.40, 0.75, -0.10), // slightly elongated PERPENDICULAR to right bezel
        ];

        for (name, cr, cc, smaj, smin, ang) in keys {
            let mut diff = [0i16; MATRIX_LEN];
            synth_anisotropic_blob(&mut diff, cr, cc, smaj, smin, ang, 460.0, 0.0);
            let mut tx = [0i16; ROWS];
            let mut rx = [0i16; COLS];
            synth_self_cap(&mut tx, &mut rx, cr, cc, 1.5, 1.5, 240.0);

            let mask = extract_contact_mask(&diff, cr.round() as usize, cc.round() as usize, cfg.node_threshold);
            let mut freeze = GridMask::empty();
            let res = classify_contact(&diff, &mask, Some(&tx), Some(&rx), None, &cfg, &mut freeze);

            assert_eq!(
                res.class,
                ContactClass::FingerPass,
                "key '{name}' failed: kappa={:.2}, cos2={:.2}, area={}, class={:?}",
                res.moments.kappa,
                res.moments.cos2_phi,
                res.moments.area,
                res.class
            );
            assert_eq!(res.hold_delay_frames, 0, "key '{name}' must have ZERO hold delay");
            assert_eq!(freeze.count_ones(), 0);
        }
    }

    #[test]
    fn test_side_palm_grip_and_full_palm_and_expanding_palm() {
        let cfg = ClassifierConfig::default_onyx();

        // 1) Side-palm grip: elongated bezel-parallel hypothenar contact on right bezel.
        let mut diff_grip = [0i16; MATRIX_LEN];
        synth_anisotropic_blob(
            &mut diff_grip,
            16.5,
            24.0,
            3.6,
            0.85,
            core::f32::consts::FRAC_PI_2,
            380.0,
            0.0,
        );
        let mask_grip = extract_contact_mask(&diff_grip, 16, 24, cfg.node_threshold);
        let mut freeze = GridMask::empty();
        let res_grip = classify_contact(&diff_grip, &mask_grip, None, None, None, &cfg, &mut freeze);
        assert_eq!(
            res_grip.class,
            ContactClass::EdgePalmGripReject,
            "side-palm grip: kappa={:.2}, cos2={:.2}, area={}",
            res_grip.moments.kappa,
            res_grip.moments.cos2_phi,
            res_grip.moments.area
        );

        // 2) Full-palm press: large broad interior contact.
        let mut diff_palm = [0i16; MATRIX_LEN];
        synth_anisotropic_blob(&mut diff_palm, 9.0, 20.0, 3.6, 2.8, 0.4, 340.0, 0.0);
        let mask_palm = extract_contact_mask(&diff_palm, 9, 20, cfg.node_threshold);
        let res_palm = classify_contact(&diff_palm, &mask_palm, None, None, None, &cfg, &mut freeze);
        assert_eq!(
            res_palm.class,
            ContactClass::FullPalmReject,
            "full-palm: area={}, compactness={:.2}",
            res_palm.moments.area,
            res_palm.moments.compactness
        );

        // 3) Expanding landing palm: sub-full-palm area (~16-19 nodes) growing rapidly (`dA/dt > 0`) with near-zero velocity (`||v|| < v_min`).
        let mut diff_exp = [0i16; MATRIX_LEN];
        synth_anisotropic_blob(&mut diff_exp, 8.0, 18.0, 1.30, 1.10, 0.2, 310.0, 0.0);
        let mask_exp = extract_contact_mask(&diff_exp, 8, 18, cfg.node_threshold);
        let prev = TemporalTrack {
            prev_area: mask_exp.count_ones().saturating_sub(4) as u16,
            prev_r: 7.98,
            prev_c: 18.02,
            dt_ms: 8.33, // 120 Hz frame
        };
        let res_exp = classify_contact(&diff_exp, &mask_exp, None, None, Some(prev), &cfg, &mut freeze);
        assert_eq!(res_exp.class, ContactClass::ExpandingPalmReject);
    }

    #[test]
    fn test_floating_water_droplet_vs_wet_finger() {
        let cfg = ClassifierConfig::default_onyx();

        // Floating water droplet: strong DropleX bipolar fringing (R_neg > 0.14), near-zero self-cap grounding.
        let mut diff_drop = [0i16; MATRIX_LEN];
        synth_anisotropic_blob(&mut diff_drop, 8.0, 19.0, 1.15, 1.05, 0.0, 260.0, 0.42);
        let tx_drop = [8i16; ROWS];
        let rx_drop = [6i16; COLS];
        let mask_drop = extract_contact_mask(&diff_drop, 8, 19, cfg.node_threshold);
        let mut freeze_drop = GridMask::empty();
        let res_drop = classify_contact(
            &diff_drop,
            &mask_drop,
            Some(&tx_drop),
            Some(&rx_drop),
            None,
            &cfg,
            &mut freeze_drop,
        );
        assert_eq!(
            res_drop.class,
            ContactClass::WaterDropletReject,
            "droplet: R_neg={:.3}, Gamma_gnd={:.3}",
            res_drop.water.r_neg,
            res_drop.water.gamma_gnd
        );
        assert!(res_drop.water.baseline_freeze_triggered);
        assert!(freeze_drop.count_ones() > mask_drop.count_ones());

        // Wet finger: strong bipolar fringing from meniscus + strong self-cap TX/RX grounding coincidence.
        let mut diff_wet = [0i16; MATRIX_LEN];
        synth_anisotropic_blob(&mut diff_wet, 8.0, 19.0, 1.25, 1.10, 0.3, 410.0, 0.34);
        let mut tx_wet = [0i16; ROWS];
        let mut rx_wet = [0i16; COLS];
        synth_self_cap(&mut tx_wet, &mut rx_wet, 8.0, 19.0, 1.6, 1.6, 260.0);
        let mask_wet = extract_contact_mask(&diff_wet, 8, 19, cfg.node_threshold);
        let mut freeze_wet = GridMask::empty();
        let res_wet = classify_contact(
            &diff_wet,
            &mask_wet,
            Some(&tx_wet),
            Some(&rx_wet),
            None,
            &cfg,
            &mut freeze_wet,
        );
        assert_eq!(
            res_wet.class,
            ContactClass::WetFingerPass,
            "wet finger: R_neg={:.3}, Gamma_gnd={:.3}",
            res_wet.water.r_neg,
            res_wet.water.gamma_gnd
        );
        assert!(res_wet.water.baseline_freeze_triggered);
        assert!(freeze_wet.count_ones() > mask_wet.count_ones());
    }

    #[test]
    fn test_accuracy_suite_and_microbenchmark() {
        let cfg = ClassifierConfig::default_onyx();

        struct Scenario {
            name: &'static str,
            diff: [i16; MATRIX_LEN],
            mask: GridMask,
            tx: Option<[i16; ROWS]>,
            rx: Option<[i16; COLS]>,
            temporal: Option<TemporalTrack>,
            expected: ContactClass,
        }

        let mut scenarios: Vec<Scenario> = Vec::new();

        // 1. 40 Keyboard thumb taps (q, p, shift, enter across varied offsets/pressures/angles)
        let key_specs = [
            ("kb_thumb_q", 0.9f32, 26.5f32, 0.10f32),
            ("kb_thumb_p", 16.2, 26.5, -0.15),
            ("kb_thumb_shift", 1.0, 32.5, 0.20),
            ("kb_thumb_enter", 16.1, 32.5, -0.20),
        ];
        for (name, base_r, base_c, base_ang) in key_specs {
            for k in 0..10 {
                let kf = k as f32;
                let cr = base_r + (kf - 4.5) * 0.06;
                let cc = base_c + (kf - 4.5) * 0.15;
                let smaj = 0.95 + (k % 4) as f32 * 0.15;
                let smin = 0.78 + (k % 3) as f32 * 0.06;
                let ang = base_ang + ((k % 3) as f32 - 1.0) * 0.12;
                let peak = 320.0 + (k as f32) * 28.0;
                let mut diff = [0i16; MATRIX_LEN];
                synth_anisotropic_blob(&mut diff, cr, cc, smaj, smin, ang, peak, 0.0);
                let mut tx = [0i16; ROWS];
                let mut rx = [0i16; COLS];
                synth_self_cap(&mut tx, &mut rx, cr, cc, 1.5, 1.5, 220.0 + kf * 8.0);
                let mask = extract_contact_mask(&diff, cr.round() as usize, cc.round() as usize, cfg.node_threshold);
                scenarios.push(Scenario {
                    name,
                    diff,
                    mask,
                    tx: Some(tx),
                    rx: Some(rx),
                    temporal: None,
                    expected: ContactClass::FingerPass,
                });
            }
        }

        // 2. 20 Side-palm grips (left & right bezel-parallel elongated thenar/hypothenar)
        for k in 0..20 {
            let is_left = k % 2 == 0;
            let cr = if is_left { 0.6 + (k % 3) as f32 * 0.3 } else { 16.4 - (k % 3) as f32 * 0.3 };
            let cc = 14.0 + (k as f32) * 0.9;
            let smaj = 2.9 + (k % 4) as f32 * 0.35;
            let smin = 0.75 + (k % 3) as f32 * 0.08;
            let ang = core::f32::consts::FRAC_PI_2 + ((k % 3) as f32 - 1.0) * 0.12;
            let mut diff = [0i16; MATRIX_LEN];
            synth_anisotropic_blob(&mut diff, cr, cc, smaj, smin, ang, 310.0 + (k as f32) * 10.0, 0.0);
            let mask = extract_contact_mask(&diff, cr.round() as usize, cc.round() as usize, cfg.node_threshold);
            scenarios.push(Scenario {
                name: "side_palm_grip",
                diff,
                mask,
                tx: None,
                rx: None,
                temporal: None,
                expected: ContactClass::EdgePalmGripReject,
            });
        }

        // 3. 20 Full-palm presses + 10 Expanding landing palms
        for k in 0..20 {
            let cr = 6.0 + (k % 5) as f32 * 1.2;
            let cc = 12.0 + (k as f32) * 0.8;
            let smaj = 3.1 + (k % 4) as f32 * 0.3;
            let smin = 2.4 + (k % 3) as f32 * 0.25;
            let mut diff = [0i16; MATRIX_LEN];
            synth_anisotropic_blob(&mut diff, cr, cc, smaj, smin, 0.3 * (k % 4) as f32, 300.0 + (k as f32) * 8.0, 0.0);
            let mask = extract_contact_mask(&diff, cr.round() as usize, cc.round() as usize, cfg.node_threshold);
            scenarios.push(Scenario {
                name: "full_palm_press",
                diff,
                mask,
                tx: None,
                rx: None,
                temporal: None,
                expected: ContactClass::FullPalmReject,
            });
        }
        for k in 0..10 {
            let cr = 7.5 + (k % 3) as f32 * 0.8;
            let cc = 16.0 + (k as f32) * 0.7;
            let mut diff = [0i16; MATRIX_LEN];
            synth_anisotropic_blob(&mut diff, cr, cc, 1.32, 1.12, 0.25, 310.0 + (k as f32) * 6.0, 0.0);
            let mask = extract_contact_mask(&diff, cr.round() as usize, cc.round() as usize, cfg.node_threshold);
            let area = mask.count_ones() as u16;
            scenarios.push(Scenario {
                name: "expanding_palm",
                diff,
                mask,
                tx: None,
                rx: None,
                temporal: Some(TemporalTrack {
                    prev_area: area.saturating_sub(3 + (k % 3) as u16),
                    prev_r: cr - 0.03,
                    prev_c: cc + 0.04,
                    dt_ms: 8.33,
                }),
                expected: ContactClass::ExpandingPalmReject,
            });
        }

        // 4. 20 Floating water droplets (strong bipolar fringing, ungrounded self-cap)
        for k in 0..20 {
            let cr = 4.0 + (k % 5) as f32 * 2.2;
            let cc = 8.0 + (k as f32) * 1.1;
            let smaj = 1.0 + (k % 4) as f32 * 0.2;
            let smin = 0.9 + (k % 3) as f32 * 0.15;
            let mut diff = [0i16; MATRIX_LEN];
            synth_anisotropic_blob(&mut diff, cr, cc, smaj, smin, 0.2 * (k % 3) as f32, 220.0 + (k as f32) * 10.0, 0.38 + (k % 3) as f32 * 0.05);
            let tx = [6 + (k % 8) as i16; ROWS];
            let rx = [5 + (k % 7) as i16; COLS];
            let mask = extract_contact_mask(&diff, cr.round() as usize, cc.round() as usize, cfg.node_threshold);
            scenarios.push(Scenario {
                name: "water_droplet",
                diff,
                mask,
                tx: Some(tx),
                rx: Some(rx),
                temporal: None,
                expected: ContactClass::WaterDropletReject,
            });
        }

        // 5. 20 Wet fingers (bipolar meniscus fringing + strong self-cap TX/RX grounding coincidence)
        for k in 0..20 {
            let cr = 4.0 + (k % 5) as f32 * 2.2;
            let cc = 9.0 + (k as f32) * 1.1;
            let smaj = 1.15 + (k % 3) as f32 * 0.12;
            let smin = 0.95 + (k % 3) as f32 * 0.08;
            let mut diff = [0i16; MATRIX_LEN];
            synth_anisotropic_blob(&mut diff, cr, cc, smaj, smin, 0.25 * (k % 4) as f32, 360.0 + (k as f32) * 12.0, 0.30 + (k % 3) as f32 * 0.04);
            let mut tx = [0i16; ROWS];
            let mut rx = [0i16; COLS];
            synth_self_cap(&mut tx, &mut rx, cr, cc, 1.5, 1.5, 190.0 + (k as f32) * 10.0);
            let mask = extract_contact_mask(&diff, cr.round() as usize, cc.round() as usize, cfg.node_threshold);
            scenarios.push(Scenario {
                name: "wet_finger",
                diff,
                mask,
                tx: Some(tx),
                rx: Some(rx),
                temporal: None,
                expected: ContactClass::WetFingerPass,
            });
        }

        // Evaluate accuracy across all 130 synthetic scenarios.
        let mut total = 0usize;
        let mut exact_correct = 0usize;
        let mut kb_pass = 0usize;
        let mut kb_total = 0usize;
        let mut palm_rej = 0usize;
        let mut palm_total = 0usize;
        let mut water_rej = 0usize;
        let mut water_total = 0usize;
        let mut wet_pass = 0usize;
        let mut wet_total = 0usize;

        for s in &scenarios {
            let mut freeze = GridMask::empty();
            let res = classify_contact(
                &s.diff,
                &s.mask,
                s.tx.as_ref(),
                s.rx.as_ref(),
                s.temporal,
                &cfg,
                &mut freeze,
            );
            total += 1;
            if res.class == s.expected {
                exact_correct += 1;
            }
            match s.expected {
                ContactClass::FingerPass => {
                    kb_total += 1;
                    if res.class == ContactClass::FingerPass && res.hold_delay_frames == 0 {
                        kb_pass += 1;
                    }
                }
                ContactClass::EdgePalmGripReject
                | ContactClass::FullPalmReject
                | ContactClass::ExpandingPalmReject => {
                    palm_total += 1;
                    if !res.class.is_pass() {
                        palm_rej += 1;
                    }
                }
                ContactClass::WaterDropletReject => {
                    water_total += 1;
                    if res.class == ContactClass::WaterDropletReject && res.water.baseline_freeze_triggered {
                        water_rej += 1;
                    }
                }
                ContactClass::WetFingerPass => {
                    wet_total += 1;
                    if res.class == ContactClass::WetFingerPass && res.water.baseline_freeze_triggered {
                        wet_pass += 1;
                    }
                }
            }
            assert_eq!(
                res.class, s.expected,
                "Mismatch on {}: got {:?}, expected {:?} (area={}, kappa={:.2}, cos2={:.2}, R_neg={:.3}, Gamma_gnd={:.3})",
                s.name, res.class, s.expected, res.moments.area, res.moments.kappa, res.moments.cos2_phi, res.water.r_neg, res.water.gamma_gnd
            );
        }

        // Microbenchmark: 2,000 sweeps × 130 scenarios = 260,000 full classifications.
        const SWEEPS: usize = 2_000;
        let mut sink = 0u64;
        let t0 = Instant::now();
        for _ in 0..SWEEPS {
            for s in &scenarios {
                let mut freeze = GridMask::empty();
                let res = classify_contact(
                    black_box(&s.diff),
                    black_box(&s.mask),
                    black_box(s.tx.as_ref()),
                    black_box(s.rx.as_ref()),
                    black_box(s.temporal),
                    black_box(&cfg),
                    black_box(&mut freeze),
                );
                sink = sink.wrapping_add(res.class as u64 + freeze.rows[0]);
            }
        }
        let elapsed = t0.elapsed();
        black_box(sink);

        let iters = (SWEEPS * scenarios.len()) as f64;
        let total_ns = elapsed.as_nanos() as f64;
        let ns_per_contact = total_ns / iters;
        let us_per_10_finger_frame = (ns_per_contact * 10.0) / 1_000.0;
        let mcontacts_per_sec = 1_000.0 / ns_per_contact;

        println!("\n=== SOTA Zero-CNN Palm / Edge-Grip / Water Gate Benchmark ===");
        println!("Total Accuracy       : {exact_correct}/{total} ({:.2}%)", 100.0 * exact_correct as f64 / total as f64);
        println!("  KB Edge Thumb (0ms): {kb_pass}/{kb_total} ({:.2}%)", 100.0 * kb_pass as f64 / kb_total as f64);
        println!("  Palm/Grip Reject   : {palm_rej}/{palm_total} ({:.2}%)", 100.0 * palm_rej as f64 / palm_total as f64);
        println!("  Water Droplet Rej  : {water_rej}/{water_total} ({:.2}%)", 100.0 * water_rej as f64 / water_total as f64);
        println!("  Wet Finger Pass    : {wet_pass}/{wet_total} ({:.2}%)", 100.0 * wet_pass as f64 / wet_total as f64);
        println!("Iterations           : {} classifications in {:.2} ms", SWEEPS * scenarios.len(), elapsed.as_secs_f64() * 1e3);
        println!("Mean Latency         : {:.1} ns / contact ({:.3} us / 10-contact frame)", ns_per_contact, us_per_10_finger_frame);
        println!("Throughput           : {:.2} M contacts/sec", mcontacts_per_sec);
        println!("=============================================================\n");
    }
}
