//! Standalone `#![no_std]` ARM64-NEON-ready SOTA Capacitive Touch Centroid &
//! Claw-Grip Splitter prototype for 18x39 THP mutual-capacitance frames.
//!
//! Zero heap allocations, zero `libm`, pure IEEE-754 math + fixed stack buffers.
//!
//! Build & test:
//!   `rustc --test -O sota_centroid.rs && ./sota_centroid --nocapture`
//! Verify pure `#![no_std]` build:
//!   `rustc --crate-type=rlib -O sota_centroid.rs -o /tmp/libsota_centroid.rlib`

#![cfg_attr(not(test), no_std)]

pub const ROWS: usize = 18;
pub const COLS: usize = 39;
pub const GRID_LEN: usize = ROWS * COLS;

pub const DEFAULT_SIGMA0: f32 = 0.72;
pub const DEFAULT_SADDLE_RATIO: f32 = 0.82;
pub const DEFAULT_SEED_THRESHOLD: f32 = 40.0;
pub const DEFAULT_ACTIVE_THRESHOLD: f32 = 12.0;

pub const MAX_SEEDS: usize = 16;
pub const MAX_TOUCHES: usize = 10;
const NO_OWNER: u8 = 0xFF;
const MAX_ASCENT_STEPS: usize = 16;

/// 16-byte aligned 18x39 touch frame buffer (ARM64 NEON friendly).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct TouchFrame {
    pub data: [f32; GRID_LEN],
}

impl TouchFrame {
    #[inline(always)]
    pub const fn zeroed() -> Self {
        Self {
            data: [0.0; GRID_LEN],
        }
    }

    #[inline(always)]
    pub fn get(&self, r: usize, c: usize) -> f32 {
        self.data[r * COLS + c]
    }

    #[inline(always)]
    pub fn set(&mut self, r: usize, c: usize, v: f32) {
        self.data[r * COLS + c] = v;
    }
}

/// Tunable algorithm parameters.
#[derive(Clone, Copy, Debug)]
pub struct CentroidConfig {
    /// Calibrated Gaussian PSF standard deviation in node units (default 0.72).
    pub sigma0: f32,
    /// Saddle-depth prominence ratio: split if `C_saddle < saddle_ratio * min(C_p1, C_p2)`.
    pub saddle_ratio: f32,
    /// Minimum peak amplitude for seed candidacy.
    pub seed_threshold: f32,
    /// Minimum cell amplitude for active foreground membership.
    pub active_threshold: f32,
    /// Maximum squared Euclidean distance (in nodes^2) to test saddle merging between seeds.
    pub max_merge_dist_sq: i32,
}

impl CentroidConfig {
    pub const fn default_onyx() -> Self {
        Self {
            sigma0: DEFAULT_SIGMA0,
            saddle_ratio: DEFAULT_SADDLE_RATIO,
            seed_threshold: DEFAULT_SEED_THRESHOLD,
            active_threshold: DEFAULT_ACTIVE_THRESHOLD,
            max_merge_dist_sq: 36, // 6 nodes radius
        }
    }
}

/// Output touch point in node coordinates (`row in [0.0, 17.0]`, `col in [0.0, 38.0]`).
#[derive(Clone, Copy, Debug, Default)]
pub struct TouchPoint {
    pub row: f32,
    pub col: f32,
    pub peak: f32,
    pub energy: f32,
    pub area: u16,
    pub peak_row: u8,
    pub peak_col: u8,
    pub is_edge: bool,
}

/// Fixed-capacity stack output (zero heap allocations).
#[derive(Clone, Copy, Debug)]
pub struct TouchOutput {
    pub points: [TouchPoint; MAX_TOUCHES],
    pub count: usize,
}

impl TouchOutput {
    #[inline(always)]
    pub const fn empty() -> Self {
        Self {
            points: [TouchPoint {
                row: 0.0,
                col: 0.0,
                peak: 0.0,
                energy: 0.0,
                area: 0,
                peak_row: 0,
                peak_col: 0,
                is_edge: false,
            }; MAX_TOUCHES],
            count: 0,
        }
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[TouchPoint] {
        &self.points[..self.count]
    }
}

// ============================================================================
// 1. Fast Polynomial `fast_ln` (pure IEEE-754 bit-trick + minimax cubic)
// ============================================================================

/// Fast natural logarithm `ln(x)` using IEEE-754 range reduction onto
/// `[sqrt(0.5), sqrt(2)]` and an odd minimax cubic in `t = (m - 1) / (m + 1)`.
///
/// Max absolute error over `[0.01, 10000.0]` (and all normal positive `f32`):
/// `< 4.5e-6` (more than 20x tighter than the `< 1e-4` target).
/// Zero `libm`, zero LUTs, branchless on positive inputs.
#[inline(always)]
pub fn fast_ln(x: f32) -> f32 {
    // Magic constant 0x3f35_04f3 = f32::to_bits(sqrt(0.5)).
    // Subtracting it aligns the exponent boundary at sqrt(0.5) so the reduced
    // mantissa `m` lies strictly in [sqrt(0.5), sqrt(2)] (~[0.707107, 1.414214]).
    const SQRT_HALF_BITS: u32 = 0x3f35_04f3;
    const LN_2: f32 = 0.693_147_2;
    // Minimax odd-cubic coefficients for ln((1 + t) / (1 - t)) on |t| <= 3 - 2*sqrt(2):
    // ln(m) ~= t * (C1 + C3 * t^2)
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

/// 4-wide NEON-ready vectorized `fast_ln` kernel.
/// Uses explicit ARM64 NEON intrinsics on `aarch64` and auto-vectorizable scalar
/// lanes on host architectures.
#[inline(always)]
pub fn fast_ln_x4(x: [f32; 4]) -> [f32; 4] {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        let vx = vld1q_f32(x.as_ptr());
        let vbits = vreinterpretq_u32_f32(vx);
        let vmagic = vdupq_n_u32(0x3f35_04f3);
        let vdiff = vreinterpretq_s32_u32(vsubq_u32(vbits, vmagic));
        let vexp = vshrq_n_s32::<23>(vdiff);
        let vm_bits = vsubq_u32(vbits, vreinterpretq_u32_s32(vshlq_n_s32::<23>(vexp)));
        let vm = vreinterpretq_f32_u32(vm_bits);

        let vone = vdupq_n_f32(1.0);
        let vt = vdivq_f32(vsubq_f32(vm, vone), vaddq_f32(vm, vone));
        let vt2 = vmulq_f32(vt, vt);
        let vpoly = vmulq_f32(vt, vfmaq_f32(vdupq_n_f32(1.999_890_7), vt2, vdupq_n_f32(0.681_692_5)));
        let vres = vfmaq_f32(vpoly, vcvtq_f32_s32(vexp), vdupq_n_f32(0.693_147_2));

        let mut out = [0.0f32; 4];
        vst1q_f32(out.as_mut_ptr(), vres);
        out
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        [fast_ln(x[0]), fast_ln(x[1]), fast_ln(x[2]), fast_ln(x[3])]
    }
}

// ============================================================================
// 2. 3-Point Log-Gaussian Interior Sub-Pixel Centroid (+ Quadratic Fallback)
// ============================================================================

/// Computes sub-pixel peak offset `delta in [-0.5, 0.5]` from 3-point sample
/// `(ym, y0, yp)` around an interior peak `y0`.
///
/// Uses exact 3-point Log-Gaussian estimator when both skirts `ym > 0` and
/// `yp > 0`, and falls back to 3-point quadratic interpolation (with non-negative
/// skirt clamping) when either skirt `<= 0`.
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
        if denom.abs() > 1e-6 {
            return ((lm - lp) / denom).clamp(-0.5, 0.5);
        }
        return 0.0;
    }

    // Quadratic fallback when either skirt <= 0.0
    let ym_c = if ym > 0.0 { ym } else { 0.0 };
    let yp_c = if yp > 0.0 { yp } else { 0.0 };
    let denom = 2.0 * (ym_c - 2.0 * y0 + yp_c);
    if denom.abs() > 1e-6 {
        ((ym_c - yp_c) / denom).clamp(-0.5, 0.5)
    } else {
        0.0
    }
}

// ============================================================================
// 3. Half-Gaussian Virtual-Node Edge Projection
// ============================================================================

/// Projects a touch whose peak sits on the low bezel (`idx == 0`) using the
/// closed-form Half-Gaussian relation:
///   `r_edge = 0.5 + sigma0^2 * ln(S_1 / S_0)`
///
/// Eliminates the systematic inward pull of standard center-of-mass estimators.
#[inline(always)]
pub fn edge_project_low(s0: f32, s1: f32, sigma0_sq: f32) -> f32 {
    if s0 <= 0.0 {
        return 0.0;
    }
    if s1 <= 0.0 {
        return 0.0;
    }
    let ratio = s1 / s0;
    let pos = 0.5 + sigma0_sq * fast_ln(ratio);
    pos.clamp(0.0, 1.0)
}

/// Symmetric Half-Gaussian projection for the high bezel (`idx == N - 1`):
///   `r_edge = (N - 1.5) - sigma0^2 * ln(S_{N-2} / S_{N-1})`
#[inline(always)]
pub fn edge_project_high(s_edge: f32, s_in: f32, last_idx: f32, sigma0_sq: f32) -> f32 {
    if s_edge <= 0.0 || s_in <= 0.0 {
        return last_idx;
    }
    let ratio = s_in / s_edge;
    let pos = (last_idx - 0.5) - sigma0_sq * fast_ln(ratio);
    pos.clamp(last_idx - 1.0, last_idx)
}

// ============================================================================
// 4. Border-Aware Seed + Saddle-Depth Prominence Claw-Grip Splitter
//    + Queue-Free Steepest-Ascent Assignment
// ============================================================================

#[derive(Clone, Copy)]
struct Seed {
    r: u8,
    c: u8,
    val: f32,
    merged_into: u8, // NO_OWNER if surviving; otherwise surviving cluster index
}

/// Bilinearly samples `frame` at fractional `(r, c)` inside `[0, ROWS-1] x [0, COLS-1]`.
#[inline(always)]
fn sample_bilinear(frame: &TouchFrame, r: f32, c: f32) -> f32 {
    let r0 = (r as usize).min(ROWS - 1);
    let c0 = (c as usize).min(COLS - 1);
    let r1 = (r0 + 1).min(ROWS - 1);
    let c1 = (c0 + 1).min(COLS - 1);
    let fr = r - (r0 as f32);
    let fc = c - (c0 as f32);

    let v00 = frame.data[r0 * COLS + c0];
    let v01 = frame.data[r0 * COLS + c1];
    let v10 = frame.data[r1 * COLS + c0];
    let v11 = frame.data[r1 * COLS + c1];

    let top = v00 + fc * (v01 - v00);
    let bot = v10 + fc * (v11 - v10);
    top + fr * (bot - top)
}

/// Computes the minimum signal `C_saddle` along the straight path strictly
/// between two local-maxima seeds `(r1, c1)` and `(r2, c2)`.
#[inline(always)]
fn measure_saddle(frame: &TouchFrame, r1: u8, c1: u8, r2: u8, c2: u8) -> f32 {
    let dr = (r2 as i32) - (r1 as i32);
    let dc = (c2 as i32) - (c1 as i32);
    let steps = dr.abs().max(dc.abs());
    if steps <= 1 {
        return frame.get(r1 as usize, c1 as usize).min(frame.get(r2 as usize, c2 as usize));
    }

    // Oversample 2x along the connecting segment so diagonal/knight-move saddles
    // are captured accurately without missing narrow valleys.
    let samples = steps * 2;
    let inv = 1.0 / (samples as f32);
    let fr1 = r1 as f32;
    let fc1 = c1 as f32;
    let fdr = dr as f32;
    let fdc = dc as f32;

    let mut min_val = f32::MAX;
    let mut k = 1;
    while k < samples {
        let t = (k as f32) * inv;
        let v = sample_bilinear(frame, fr1 + fdr * t, fc1 + fdc * t);
        if v < min_val {
            min_val = v;
        }
        k += 1;
    }
    min_val
}

/// Runs the complete SOTA pipeline on an `18x39` mutual-capacitance delta frame:
/// 1. Border-aware 8-connected local-maxima seed detection (handles `r=0,17`, `c=0,38`, corners).
/// 2. Saddle-depth prominence claw-grip splitting (`C_saddle < 0.82 * min(C_p1, C_p2)`).
/// 3. Queue-free steepest-ascent watershed assignment with path compression.
/// 4. Per-cluster 3-point Log-Gaussian interior centroid & Half-Gaussian bezel edge projection.
pub fn extract_touches(frame: &TouchFrame, cfg: &CentroidConfig) -> TouchOutput {
    let mut out = TouchOutput::empty();
    let data = &frame.data;

    // ------------------------------------------------------------------------
    // Stage 1: Border-aware local-maxima seed detection
    // ------------------------------------------------------------------------
    let mut seeds = [Seed {
        r: 0,
        c: 0,
        val: 0.0,
        merged_into: NO_OWNER,
    }; MAX_SEEDS];
    let mut seed_count: usize = 0;

    let seed_thresh = cfg.seed_threshold;
    let mut r = 0usize;
    while r < ROWS {
        let r_start = if r > 0 { r - 1 } else { 0 };
        let r_end = if r + 1 < ROWS { r + 1 } else { ROWS - 1 };
        let row_off = r * COLS;

        let mut c = 0usize;
        while c < COLS {
            let val = data[row_off + c];
            if val >= seed_thresh {
                let c_start = if c > 0 { c - 1 } else { 0 };
                let c_end = if c + 1 < COLS { c + 1 } else { COLS - 1 };

                let mut is_max = true;
                let mut nr = r_start;
                'nbr: while nr <= r_end {
                    let nrow_off = nr * COLS;
                    let mut nc = c_start;
                    while nc <= c_end {
                        if nr != r || nc != c {
                            let nv = data[nrow_off + nc];
                            // Strict deterministic tie-break: smaller (r, c) wins ties.
                            if nv > val || (nv == val && (nr < r || (nr == r && nc < c))) {
                                is_max = false;
                                break 'nbr;
                            }
                        }
                        nc += 1;
                    }
                    nr += 1;
                }

                if is_max {
                    let cand = Seed {
                        r: r as u8,
                        c: c as u8,
                        val,
                        merged_into: NO_OWNER,
                    };
                    // Insertion-sort descending by peak amplitude into fixed MAX_SEEDS buffer.
                    if seed_count < MAX_SEEDS {
                        let mut pos = seed_count;
                        while pos > 0 && seeds[pos - 1].val < cand.val {
                            seeds[pos] = seeds[pos - 1];
                            pos -= 1;
                        }
                        seeds[pos] = cand;
                        seed_count += 1;
                    } else if cand.val > seeds[MAX_SEEDS - 1].val {
                        let mut pos = MAX_SEEDS - 1;
                        while pos > 0 && seeds[pos - 1].val < cand.val {
                            seeds[pos] = seeds[pos - 1];
                            pos -= 1;
                        }
                        seeds[pos] = cand;
                    }
                }
            }
            c += 1;
        }
        r += 1;
    }

    if seed_count == 0 {
        return out;
    }

    // ------------------------------------------------------------------------
    // Stage 2: Saddle-depth prominence claw-grip splitter
    // Keep both seeds iff `C_saddle < saddle_ratio * min(C_p1, C_p2)`.
    // Otherwise merge weaker seed into stronger seed.
    // ------------------------------------------------------------------------
    let mut survivors = [0usize; MAX_TOUCHES];
    let mut survivor_count: usize = 0;

    let mut i = 0usize;
    while i < seed_count {
        let s = seeds[i];
        let mut merged_target: u8 = NO_OWNER;

        let mut j = 0usize;
        while j < survivor_count {
            let p = seeds[survivors[j]];
            let dr = (s.r as i32) - (p.r as i32);
            let dc = (s.c as i32) - (p.c as i32);
            let dist_sq = dr * dr + dc * dc;

            if dist_sq <= cfg.max_merge_dist_sq {
                let c_saddle = measure_saddle(frame, p.r, p.c, s.r, s.c);
                let min_peak = if s.val < p.val { s.val } else { p.val };
                // Split criterion: C_saddle < 0.82 * min(C_p1, C_p2)
                if c_saddle >= cfg.saddle_ratio * min_peak {
                    merged_target = j as u8;
                    break;
                }
            }
            j += 1;
        }

        if merged_target != NO_OWNER {
            seeds[i].merged_into = merged_target;
        } else if survivor_count < MAX_TOUCHES {
            seeds[i].merged_into = survivor_count as u8;
            survivors[survivor_count] = i;
            survivor_count += 1;
        }
        i += 1;
    }

    if survivor_count == 0 {
        return out;
    }

    // ------------------------------------------------------------------------
    // Stage 3: Queue-free steepest-ascent assignment (with path compression)
    // ------------------------------------------------------------------------
    let mut owner = [NO_OWNER; GRID_LEN];

    // Pre-seed surviving and merged local maxima so every ascent terminates cleanly.
    let mut si = 0usize;
    while si < seed_count {
        if seeds[si].merged_into != NO_OWNER {
            let idx = (seeds[si].r as usize) * COLS + (seeds[si].c as usize);
            owner[idx] = seeds[si].merged_into;
        }
        si += 1;
    }

    let active_thresh = cfg.active_threshold;
    let mut path = [0u16; MAX_ASCENT_STEPS];

    let mut idx = 0usize;
    while idx < GRID_LEN {
        if data[idx] >= active_thresh && owner[idx] == NO_OWNER {
            let mut cur = idx;
            let mut depth = 0usize;
            let mut resolved = NO_OWNER;

            while depth < MAX_ASCENT_STEPS {
                let o = owner[cur];
                if o != NO_OWNER {
                    resolved = o;
                    break;
                }
                path[depth] = cur as u16;
                depth += 1;

                let cr = cur / COLS;
                let cc = cur - cr * COLS;
                let cur_val = data[cur];

                let r_start = if cr > 0 { cr - 1 } else { 0 };
                let r_end = if cr + 1 < ROWS { cr + 1 } else { ROWS - 1 };
                let c_start = if cc > 0 { cc - 1 } else { 0 };
                let c_end = if cc + 1 < COLS { cc + 1 } else { COLS - 1 };

                let mut best_val = cur_val;
                let mut best_idx = cur;
                let mut best_r = cr;
                let mut best_c = cc;

                let mut nr = r_start;
                while nr <= r_end {
                    let nrow_off = nr * COLS;
                    let mut nc = c_start;
                    while nc <= c_end {
                        if nr != cr || nc != cc {
                            let nidx = nrow_off + nc;
                            let nv = data[nidx];
                            if nv > best_val
                                || (nv == best_val
                                    && (nr < best_r || (nr == best_r && nc < best_c)))
                            {
                                best_val = nv;
                                best_idx = nidx;
                                best_r = nr;
                                best_c = nc;
                            }
                        }
                        nc += 1;
                    }
                    nr += 1;
                }

                if best_idx == cur {
                    // Reached a sub-threshold local bump; snap to nearest surviving seed if close.
                    let mut best_d2 = cfg.max_merge_dist_sq + 1;
                    let mut k = 0usize;
                    while k < survivor_count {
                        let sp = seeds[survivors[k]];
                        let dr = (cr as i32) - (sp.r as i32);
                        let dc = (cc as i32) - (sp.c as i32);
                        let d2 = dr * dr + dc * dc;
                        if d2 < best_d2 {
                            best_d2 = d2;
                            resolved = k as u8;
                        }
                        k += 1;
                    }
                    break;
                }
                cur = best_idx;
            }

            if resolved != NO_OWNER {
                let mut p = 0usize;
                while p < depth {
                    owner[path[p] as usize] = resolved;
                    p += 1;
                }
            }
        }
        idx += 1;
    }

    // ------------------------------------------------------------------------
    // Stage 4: Per-cluster 3-Point Log-Gaussian + Half-Gaussian Edge Centroid
    // ------------------------------------------------------------------------
    let sigma0_sq = cfg.sigma0 * cfg.sigma0;

    // Accumulate energy & area across the full grid in one linear pass.
    let mut energies = [0.0f32; MAX_TOUCHES];
    let mut areas = [0u16; MAX_TOUCHES];
    let mut g = 0usize;
    while g < GRID_LEN {
        let o = owner[g];
        if o != NO_OWNER {
            let k = o as usize;
            energies[k] += data[g];
            areas[k] = areas[k].saturating_add(1);
        }
        g += 1;
    }

    let mut k = 0usize;
    while k < survivor_count {
        let sp = seeds[survivors[k]];
        let pr = sp.r as usize;
        let pc = sp.c as usize;
        let k_u8 = k as u8;

        // Build 1D marginal profiles over a local 5x5 neighborhood around (pr, pc)
        // using cluster-owned cells. For cells directly on a watershed boundary
        // between two clusters, split weight 0.5/0.5 so tight 2-node claw-grip
        // fingers do not bias each other's skirts.
        let r_lo = pr.saturating_sub(2);
        let r_hi = (pr + 2).min(ROWS - 1);
        let c_lo = pc.saturating_sub(2);
        let c_hi = (pc + 2).min(COLS - 1);

        let mut s_row = [0.0f32; 3]; // [pr-1, pr, pr+1]
        let mut s_col = [0.0f32; 3]; // [pc-1, pc, pc+1]

        let mut rr = r_lo;
        while rr <= r_hi {
            let row_off = rr * COLS;
            let dr_i = (rr as isize) - (pr as isize);
            let mut cc = c_lo;
            while cc <= c_hi {
                let cidx = row_off + cc;
                let v = data[cidx];
                if v > 0.0 {
                    let o = owner[cidx];
                    let weight = if o == k_u8 {
                        // Never halve the cluster's own peak row/col center; only split
                        // off-peak cells sitting directly on a shared watershed boundary.
                        if survivor_count > 1
                            && (rr != pr || cc != pc)
                            && is_shared_saddle_cell(&owner, rr, cc, k_u8)
                        {
                            0.5
                        } else {
                            1.0
                        }
                    } else if o != NO_OWNER
                        && survivor_count > 1
                        && ((rr as isize - pr as isize).abs() <= 1
                            && (cc as isize - pc as isize).abs() <= 1)
                    {
                        // Adjacent 3x3 skirt owned by neighbor cluster across a 2-node saddle:
                        // take half of the shared saddle energy (never steal the neighbor's peak).
                        let neighbor_seed = seeds[survivors[o as usize]];
                        if rr == (neighbor_seed.r as usize) && cc == (neighbor_seed.c as usize) {
                            0.0
                        } else {
                            0.5
                        }
                    } else if o == NO_OWNER && v > 0.0 {
                        // Sub-threshold positive skirt just outside active_threshold
                        // still carries clean Gaussian tail info if no other cluster owns it.
                        1.0
                    } else {
                        0.0
                    };

                    if weight > 0.0 {
                        let contrib = v * weight;
                        if dr_i >= -1 && dr_i <= 1 {
                            s_row[(dr_i + 1) as usize] += contrib;
                        }
                        let dc_i = (cc as isize) - (pc as isize);
                        if dc_i >= -1 && dc_i <= 1 {
                            s_col[(dc_i + 1) as usize] += contrib;
                        }
                    }
                }
                cc += 1;
            }
            rr += 1;
        }

        // Row coordinate: Half-Gaussian edge projection at r=0 / r=17, else 3-pt Log-Gaussian
        let row_pos = if pr == 0 {
            edge_project_low(s_row[1], s_row[2], sigma0_sq)
        } else if pr == ROWS - 1 {
            edge_project_high(s_row[1], s_row[0], (ROWS - 1) as f32, sigma0_sq)
        } else {
            (pr as f32) + subpixel_1d_interior(s_row[0], s_row[1], s_row[2])
        };

        // Col coordinate: Half-Gaussian edge projection at c=0 / c=38, else 3-pt Log-Gaussian
        let col_pos = if pc == 0 {
            edge_project_low(s_col[1], s_col[2], sigma0_sq)
        } else if pc == COLS - 1 {
            edge_project_high(s_col[1], s_col[0], (COLS - 1) as f32, sigma0_sq)
        } else {
            (pc as f32) + subpixel_1d_interior(s_col[0], s_col[1], s_col[2])
        };

        let is_edge = pr == 0 || pr == ROWS - 1 || pc == 0 || pc == COLS - 1;

        out.points[k] = TouchPoint {
            row: row_pos,
            col: col_pos,
            peak: sp.val,
            energy: energies[k],
            area: areas[k],
            peak_row: sp.r,
            peak_col: sp.c,
            is_edge,
        };
        k += 1;
    }

    out.count = survivor_count;
    out
}

/// Returns true if cell `(r, c)` owned by `k` is 4-adjacent to a cell owned by
/// a different cluster (indicating a shared claw-grip watershed boundary).
#[inline(always)]
fn is_shared_saddle_cell(owner: &[u8; GRID_LEN], r: usize, c: usize, k: u8) -> bool {
    let idx = r * COLS + c;
    if r > 0 {
        let o = owner[idx - COLS];
        if o != NO_OWNER && o != k {
            return true;
        }
    }
    if r + 1 < ROWS {
        let o = owner[idx + COLS];
        if o != NO_OWNER && o != k {
            return true;
        }
    }
    if c > 0 {
        let o = owner[idx - 1];
        if o != NO_OWNER && o != k {
            return true;
        }
    }
    if c + 1 < COLS {
        let o = owner[idx + 1];
        if o != NO_OWNER && o != k {
            return true;
        }
    }
    false
}

// ============================================================================
// Self-Contained Unit Tests & Host Microbenchmark
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    /// Synthesizes a Gaussian finger touch on the 18x39 grid.
    fn add_gaussian(frame: &mut TouchFrame, r0: f32, c0: f32, amp: f32, sigma: f32) {
        let inv_2s2 = 1.0 / (2.0 * sigma * sigma);
        for r in 0..ROWS {
            let dr = (r as f32) - r0;
            for c in 0..COLS {
                let dc = (c as f32) - c0;
                let v = amp * (-(dr * dr + dc * dc) * inv_2s2).exp();
                frame.data[r * COLS + c] += v;
            }
        }
    }

    /// Naive 3x3 Center-of-Mass (for bezel inward-pull comparison).
    fn naive_com_edge(frame: &TouchFrame, pr: usize, pc: usize) -> (f32, f32) {
        let r0 = pr.saturating_sub(1);
        let r1 = (pr + 1).min(ROWS - 1);
        let c0 = pc.saturating_sub(1);
        let c1 = (pc + 1).min(COLS - 1);
        let mut sw = 0.0f32;
        let mut sr = 0.0f32;
        let mut sc = 0.0f32;
        for r in r0..=r1 {
            for c in c0..=c1 {
                let w = frame.get(r, c).max(0.0);
                sw += w;
                sr += w * (r as f32);
                sc += w * (c as f32);
            }
        }
        (sr / sw, sc / sw)
    }

    #[test]
    fn test_fast_ln_accuracy() {
        let mut max_abs_err = 0.0f32;
        let mut worst_x = 0.0f32;

        // 100,000 log-spaced samples across [0.01, 10000.0]
        let n = 100_000usize;
        let lo = 0.01f64.ln();
        let hi = 10000.0f64.ln();
        for i in 0..=n {
            let t = (i as f64) / (n as f64);
            let x = (lo + t * (hi - lo)).exp() as f32;
            let got = fast_ln(x);
            let expected = (x as f64).ln() as f32;
            let err = (got - expected).abs();
            if err > max_abs_err {
                max_abs_err = err;
                worst_x = x;
            }
        }

        // Also test fast_ln_x4 lane equivalence
        let v = fast_ln_x4([0.01, 1.0, 42.5, 10000.0]);
        for (i, &x) in [0.01f32, 1.0, 42.5, 10000.0].iter().enumerate() {
            assert!((v[i] - fast_ln(x)).abs() < 1e-6);
        }

        println!(
            "[fast_ln] max_abs_err = {:.3e} at x = {:.4} (target < 1.0e-4)",
            max_abs_err, worst_x
        );
        assert!(
            max_abs_err < 1e-4,
            "fast_ln max error {} exceeded 1e-4 at x={}",
            max_abs_err,
            worst_x
        );
    }

    #[test]
    fn test_interior_log_gaussian_and_quadratic_fallback() {
        let cfg = CentroidConfig::default_onyx();
        let test_pts = [
            (8.0f32, 19.0f32),
            (8.25, 19.37),
            (8.48, 19.49),
            (5.12, 30.83),
            (12.64, 7.19),
        ];

        let mut max_err = 0.0f32;
        for &(tr, tc) in &test_pts {
            let mut frame = TouchFrame::zeroed();
            add_gaussian(&mut frame, tr, tc, 400.0, DEFAULT_SIGMA0);
            let out = extract_touches(&frame, &cfg);
            assert_eq!(out.count, 1);
            let p = out.points[0];
            let err = ((p.row - tr).powi(2) + (p.col - tc).powi(2)).sqrt();
            if err > max_err {
                max_err = err;
            }
            assert!(
                err < 0.01,
                "interior error too high at ({}, {}): got ({}, {}), err={}",
                tr,
                tc,
                p.row,
                p.col,
                err
            );
        }

        // Verify quadratic fallback when skirts <= 0.0
        let d_left_zero = subpixel_1d_interior(-5.0, 100.0, 50.0);
        assert!(d_left_zero > 0.0 && d_left_zero <= 0.5);
        let d_right_zero = subpixel_1d_interior(50.0, 100.0, 0.0);
        assert!(d_right_zero < 0.0 && d_right_zero >= -0.5);
        let d_both_zero = subpixel_1d_interior(-2.0, 100.0, -3.0);
        assert_eq!(d_both_zero, 0.0);

        println!(
            "[interior_centroid] max_euclid_err = {:.5} nodes (quadratic fallback verified)",
            max_err
        );
    }

    #[test]
    fn test_edge_projection_all_four_bezels_and_corners() {
        let cfg = CentroidConfig::default_onyx();

        // Test all 4 bezels (r=0, r=17, c=0, c=38) and corners
        let edge_cases = [
            // Top bezel (r near 0)
            (0.00f32, 19.25f32),
            (0.15, 19.25),
            (0.35, 19.25),
            // Bottom bezel (r near 17)
            (17.00, 19.25),
            (16.85, 19.25),
            (16.65, 19.25),
            // Left bezel (c near 0)
            (9.20, 0.00),
            (9.20, 0.15),
            (9.20, 0.35),
            // Right bezel (c near 38)
            (9.20, 38.00),
            (9.20, 37.85),
            (9.20, 37.65),
            // Corners
            (0.00, 0.00),
            (0.15, 37.85),
            (17.00, 38.00),
            (16.80, 0.20),
        ];

        let mut max_sota_err = 0.0f32;
        let mut max_naive_err = 0.0f32;

        for &(tr, tc) in &edge_cases {
            let mut frame = TouchFrame::zeroed();
            add_gaussian(&mut frame, tr, tc, 400.0, DEFAULT_SIGMA0);
            let out = extract_touches(&frame, &cfg);
            assert_eq!(out.count, 1, "expected 1 edge touch at ({}, {})", tr, tc);
            let p = out.points[0];
            assert!(p.is_edge, "expected is_edge=true at ({}, {})", tr, tc);

            let sota_err = ((p.row - tr).powi(2) + (p.col - tc).powi(2)).sqrt();
            let (nr, nc) = naive_com_edge(&frame, p.peak_row as usize, p.peak_col as usize);
            let naive_err = ((nr - tr).powi(2) + (nc - tc).powi(2)).sqrt();

            if sota_err > max_sota_err {
                max_sota_err = sota_err;
            }
            if naive_err > max_naive_err {
                max_naive_err = naive_err;
            }

            assert!(
                sota_err < 0.05,
                "edge error {:.4} >= 0.05 at ({:.2}, {:.2}): got ({:.4}, {:.4})",
                sota_err,
                tr,
                tc,
                p.row,
                p.col
            );
        }

        println!(
            "[edge_projection] max_sota_err = {:.5} nodes (target < 0.05) vs naive_com_err = {:.4} nodes",
            max_sota_err, max_naive_err
        );
    }

    #[test]
    fn test_claw_grip_splitter_and_merge() {
        let cfg = CentroidConfig::default_onyx();

        // Case 1: Tight 2-finger horizontal claw-grip (2.4 nodes apart)
        let mut frame = TouchFrame::zeroed();
        let f1 = (8.10f32, 10.00f32);
        let f2 = (8.10f32, 12.40f32);
        add_gaussian(&mut frame, f1.0, f1.1, 380.0, DEFAULT_SIGMA0);
        add_gaussian(&mut frame, f2.0, f2.1, 340.0, DEFAULT_SIGMA0);
        let out = extract_touches(&frame, &cfg);
        assert_eq!(out.count, 2, "tight 2.4-node claw-grip failed to split");
        let e1 = ((out.points[0].row - f1.0).powi(2) + (out.points[0].col - f1.1).powi(2)).sqrt();
        let e2 = ((out.points[1].row - f2.0).powi(2) + (out.points[1].col - f2.1).powi(2)).sqrt();
        println!(
            "[claw_2f_tight_2.4] split=2/2, err_p1={:.4} nodes, err_p2={:.4} nodes",
            e1, e2
        );
        assert!(e1 < 0.15 && e2 < 0.15, "2-finger claw centroid error too large: {}, {}", e1, e2);

        // Case 2: Ultra-tight 2-finger claw-grip (2.0 nodes apart)
        let mut frame_20 = TouchFrame::zeroed();
        add_gaussian(&mut frame_20, 8.0, 10.0, 360.0, DEFAULT_SIGMA0);
        add_gaussian(&mut frame_20, 8.0, 12.0, 360.0, DEFAULT_SIGMA0);
        let out_20 = extract_touches(&frame_20, &cfg);
        assert_eq!(out_20.count, 2, "2.0-node claw-grip failed to split");
        let d_sep = (out_20.points[0].col - out_20.points[1].col).abs();
        println!(
            "[claw_2f_exact_2.0] split=2/2, measured_sep={:.4} nodes (true=2.0000)",
            d_sep
        );
        assert!((d_sep - 2.0).abs() < 0.15);

        // Case 3: 4-finger claw-grip (2 bezel index fingers + 2 interior thumbs)
        let mut frame_4f = TouchFrame::zeroed();
        let targets = [
            (0.15f32, 6.20f32, 320.0f32),  // Left index on top bezel
            (0.10f32, 32.80f32, 310.0f32), // Right index on top bezel
            (13.40f32, 7.60f32, 420.0f32), // Left thumb
            (14.20f32, 30.30f32, 400.0f32), // Right thumb
        ];
        for &(r, c, a) in &targets {
            add_gaussian(&mut frame_4f, r, c, a, DEFAULT_SIGMA0);
        }
        let out_4f = extract_touches(&frame_4f, &cfg);
        assert_eq!(out_4f.count, 4, "4-finger claw-grip expected 4 touches, got {}", out_4f.count);
        let mut max_4f_err = 0.0f32;
        for &(tr, tc, _) in &targets {
            let best = out_4f
                .as_slice()
                .iter()
                .map(|p| ((p.row - tr).powi(2) + (p.col - tc).powi(2)).sqrt())
                .fold(f32::MAX, f32::min);
            if best > max_4f_err {
                max_4f_err = best;
            }
        }
        println!(
            "[claw_4f_bezel_mix] split=4/4, max_euclid_err={:.5} nodes",
            max_4f_err
        );
        assert!(max_4f_err < 0.05);

        // Case 4: Shallow saddle (broad single finger / noise ripple with C_saddle >= 0.82 * min)
        // Must MERGE into 1 touch (no false split).
        let mut frame_merge = TouchFrame::zeroed();
        add_gaussian(&mut frame_merge, 9.0, 20.0, 400.0, 1.35);
        // Inject tiny double-peak ripple with saddle at 0.90 * min_peak
        frame_merge.set(9, 19, 360.0);
        frame_merge.set(9, 20, 325.0); // 325 / 355 = 0.915 >= 0.82
        frame_merge.set(9, 21, 355.0);
        let out_merge = extract_touches(&frame_merge, &cfg);
        assert_eq!(
            out_merge.count, 1,
            "shallow saddle (0.915 >= 0.82) must merge into 1 touch, got {}",
            out_merge.count
        );
        println!("[claw_shallow_saddle] merged=1/1 (no false split)");
    }

    #[test]
    fn bench_full_pipeline_ns_per_frame() {
        let cfg = CentroidConfig::default_onyx();

        // Scenario A: 1-finger edge touch
        let mut f1 = TouchFrame::zeroed();
        add_gaussian(&mut f1, 0.15, 19.25, 400.0, DEFAULT_SIGMA0);

        // Scenario B: 2-finger tight claw-grip (2.4 nodes apart)
        let mut f2 = TouchFrame::zeroed();
        add_gaussian(&mut f2, 8.10, 10.00, 380.0, DEFAULT_SIGMA0);
        add_gaussian(&mut f2, 8.10, 12.40, 340.0, DEFAULT_SIGMA0);

        // Scenario C: 4-finger bezel + interior claw-grip
        let mut f4 = TouchFrame::zeroed();
        add_gaussian(&mut f4, 0.15, 6.20, 320.0, DEFAULT_SIGMA0);
        add_gaussian(&mut f4, 0.10, 32.80, 310.0, DEFAULT_SIGMA0);
        add_gaussian(&mut f4, 13.40, 7.60, 420.0, DEFAULT_SIGMA0);
        add_gaussian(&mut f4, 14.20, 30.30, 400.0, DEFAULT_SIGMA0);

        let iters = 200_000u64;

        for (name, frame) in [
            ("1-finger edge", &f1),
            ("2-finger tight claw", &f2),
            ("4-finger claw-grip", &f4),
        ] {
            // Warmup
            for _ in 0..5_000 {
                black_box(extract_touches(black_box(frame), black_box(&cfg)));
            }
            let start = Instant::now();
            for _ in 0..iters {
                black_box(extract_touches(black_box(frame), black_box(&cfg)));
            }
            let elapsed_ns = start.elapsed().as_nanos() as f64;
            let ns_per_frame = elapsed_ns / (iters as f64);
            let khz = 1_000_000.0 / ns_per_frame;
            println!(
                "[bench] {:<20} : {:7.1} ns/frame ({:7.1} kHz)",
                name, ns_per_frame, khz
            );
        }
    }
}
