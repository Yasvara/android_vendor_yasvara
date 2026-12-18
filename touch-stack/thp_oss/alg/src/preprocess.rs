//! Baseline management, common-mode noise rejection, spatial/temporal filtering,
//! and self-cap water-noise zeroing for the open-source Novatek NT36xxx THP stack.
//!
//! All mutual-cap matrices use the 16-byte aligned `18×40` padded layout
//! (`ROWS = 18`, `COLS = 39`, `STRIDE = 40`, col 39 always zeroed) so ARM64 NEON
//! kernels process exactly 5 `int16x8_t` vectors per row with zero scalar tail.

use crate::types::*;

/// Number of `int16x8_t` SIMD blocks per 40-element padded row (`5 * 8 = 40`).
#[cfg(target_arch = "aarch64")]
const ROW_VECS: usize = STRIDE / 8;

/// Number of scan frequencies tracked for per-frequency host baselines (`scan_freq_num = 4`).
pub const SCAN_FREQ_NUM: usize = 4;

/// Constant baseline offset used when `base_mode == 3` (`0x2710`).
const BASE_MODE3_INIT_VAL: i16 = 10_000;

/// Persistent state for baseline tracking and temporal filters across frames.
pub struct PreprocessState {
    pub mc_base: [Matrix18x40; SCAN_FREQ_NUM],
    pub mc_base_ready: [bool; SCAN_FREQ_NUM],
    pub mc_diff: Matrix18x40,
    pub mc_diff_copy1: Matrix18x40,
    pub mc_diff_raw: Matrix18x40,
    pub mc_diff_prev: Matrix18x40,
    pub sc_base_0: [[i16; SELF_LEN]; SCAN_FREQ_NUM],
    pub sc_base_1: [[i16; SELF_LEN]; SCAN_FREQ_NUM],
    pub sc_diff_0: [i16; SELF_LEN],
    pub sc_diff_1: [i16; SELF_LEN],
    pub sc_diff_0_prev: [i16; SELF_LEN],
    pub sc_diff_1_prev: [i16; SELF_LEN],
    pub prev_freq_id: u16,
    pub base_refresh_debounce: i32,
    pub last_trace_us: u64,
    pub base_refreshed_this_frame: bool,
}

impl PreprocessState {
    #[inline]
    pub const fn new() -> Self {
        Self {
            mc_base: [
                Matrix18x40 { data: [0; ROWS * STRIDE] },
                Matrix18x40 { data: [0; ROWS * STRIDE] },
                Matrix18x40 { data: [0; ROWS * STRIDE] },
                Matrix18x40 { data: [0; ROWS * STRIDE] },
            ],
            mc_base_ready: [false; SCAN_FREQ_NUM],
            mc_diff: Matrix18x40 { data: [0; ROWS * STRIDE] },
            mc_diff_copy1: Matrix18x40 { data: [0; ROWS * STRIDE] },
            mc_diff_raw: Matrix18x40 { data: [0; ROWS * STRIDE] },
            mc_diff_prev: Matrix18x40 { data: [0; ROWS * STRIDE] },
            sc_base_0: [[0; SELF_LEN]; SCAN_FREQ_NUM],
            sc_base_1: [[0; SELF_LEN]; SCAN_FREQ_NUM],
            sc_diff_0: [0; SELF_LEN],
            sc_diff_1: [0; SELF_LEN],
            sc_diff_0_prev: [0; SELF_LEN],
            sc_diff_1_prev: [0; SELF_LEN],
            prev_freq_id: 0,
            base_refresh_debounce: 0,
            last_trace_us: 0,
            base_refreshed_this_frame: false,
        }
    }

    /// Invalidates all per-frequency baselines (e.g. on display resume or ESD reset).
    #[inline]
    pub fn reset_baselines(&mut self) {
        self.mc_base_ready = [false; SCAN_FREQ_NUM];
        self.base_refresh_debounce = 0;
        self.last_trace_us = 0;
        self.base_refreshed_this_frame = false;
    }
}

/// Per-frame telemetry passed into `base_compensate`.
#[derive(Clone, Copy)]
pub struct FrameStats {
    pub mc_max_pos: i32,
    pub mc_min_neg: i32,
    pub mc_pos_peak_num: u32,
    pub mc_neg_peak_num: i32,
    pub mc_valid_peak_num: u32,
    pub mc_neg_area_cnt: i32,
    pub touch_down: bool,
    pub sc_enabled: bool,
    pub glove_mode: bool,
    pub water_mode: bool,
    pub nf_drop_frame: bool,
    pub ic_freq_id: u16,
    pub ic_noise_status: u16,
    pub ic_recal_flag: bool,
    pub raw_flatness: i32,
    pub base_flatness: i32,
    pub neg_pit_flag: bool,
    pub edge_peak_flag: bool,
    pub now_us: u64,
    pub base_trace_interval_ms: u32,
    pub dif_base_mode: bool,
}

impl FrameStats {
    pub const fn zeroed() -> Self {
        Self {
            mc_max_pos: 0,
            mc_min_neg: 0,
            mc_pos_peak_num: 0,
            mc_neg_peak_num: 0,
            mc_valid_peak_num: 0,
            mc_neg_area_cnt: 0,
            touch_down: false,
            sc_enabled: true,
            glove_mode: false,
            water_mode: false,
            nf_drop_frame: false,
            ic_freq_id: 0,
            ic_noise_status: 0,
            ic_recal_flag: false,
            raw_flatness: 0,
            base_flatness: 0,
            neg_pit_flag: false,
            edge_peak_flag: false,
            now_us: 0,
            base_trace_interval_ms: 16,
            dif_base_mode: false,
        }
    }
}

/// Result of `abnormal_rawdata_check` (2nd-order horizontal + vertical gradient comparison).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbnormalCheckResult {
    pub s_raw: i32,
    pub s_base: i32,
    pub triggered: bool,
}

/// Per-frame mutual-cap extremum and thresholded area counts returned by
/// `preprocess_frame_fused`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FramePreprocessStats {
    pub max_val: i32,
    pub min_val: i32,
    pub pos_area_cnt: i32,
    pub neg_area_cnt: i32,
}

/// Exact integer square root (`floor(sqrt(n))`), matching `(int)sqrt((double)n)` for all `u32`.
#[inline]
fn isqrt_u32(n: u32) -> i32 {
    if n == 0 {
        return 0;
    }
    let mut x = 1u32 << ((32 - n.leading_zeros() + 1) >> 1);
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x as i32;
        }
        x = next;
    }
}

/// Zeroes the sentinel padding lane (column 39) on every row of a `Matrix18x40`.
#[inline]
pub fn zero_padding_col(mat: &mut Matrix18x40) {
    let mut r = 0;
    while r < ROWS {
        mat.data[r * STRIDE + COLS] = 0;
        r += 1;
    }
}

// ============================================================================
// 1. get_base_delta
// ============================================================================

/// Computes signed mutual-cap and self-cap diff frames.
///
/// - When `cfg.use_diff_frame == true` (Onyx Novatek production path), copies
///   `mc_raw` directly into `mc_diff`, `mc_diff_copy1`, and `mc_diff_raw`.
/// - When `cfg.use_diff_frame == false` (host-baseline mode), initializes the
///   per-frequency baseline on first frame (or fills `10000` for `base_mode == 3`)
///   and computes `base - raw` (`!dif_base_mode`) or `raw - base` (`dif_base_mode`).
pub fn get_base_delta(
    state: &mut PreprocessState,
    cfg: &AlgConfig,
    mc_raw: &Matrix18x40,
    sc_raw_0: &[i16; SELF_LEN],
    sc_raw_1: &[i16; SELF_LEN],
    freq_idx: usize,
    dif_base_mode: bool,
) {
    let f = if freq_idx < SCAN_FREQ_NUM { freq_idx } else { 0 };
    state.base_refreshed_this_frame = false;

    if cfg.use_diff_frame {
        copy_matrix_zero_pad(&mut state.mc_diff, mc_raw);
        state.mc_diff_copy1.data.copy_from_slice(&state.mc_diff.data);
        state.mc_diff_raw.data.copy_from_slice(&state.mc_diff.data);
        state.sc_diff_0.copy_from_slice(sc_raw_0);
        state.sc_diff_1.copy_from_slice(sc_raw_1);
        return;
    }

    if !state.mc_base_ready[f] {
        if cfg.base_mode == 3 {
            for r in 0..ROWS {
                let row_off = r * STRIDE;
                for c in 0..COLS {
                    state.mc_base[f].data[row_off + c] = BASE_MODE3_INIT_VAL;
                }
                state.mc_base[f].data[row_off + COLS] = 0;
            }
            state.sc_base_0[f].fill(BASE_MODE3_INIT_VAL);
            state.sc_base_1[f].fill(BASE_MODE3_INIT_VAL);
        } else {
            copy_matrix_zero_pad(&mut state.mc_base[f], mc_raw);
            state.sc_base_0[f].copy_from_slice(sc_raw_0);
            state.sc_base_1[f].copy_from_slice(sc_raw_1);
        }
        state.mc_base_ready[f] = true;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        sub_matrix_neon(&mut state.mc_diff, &state.mc_base[f], mc_raw, dif_base_mode);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        sub_matrix_scalar(&mut state.mc_diff, &state.mc_base[f], mc_raw, dif_base_mode);
    }

    state.mc_diff_copy1.data.copy_from_slice(&state.mc_diff.data);
    state.mc_diff_raw.data.copy_from_slice(&state.mc_diff.data);

    for i in 0..SELF_LEN {
        if !dif_base_mode {
            state.sc_diff_0[i] = state.sc_base_0[f][i].wrapping_sub(sc_raw_0[i]);
            state.sc_diff_1[i] = state.sc_base_1[f][i].wrapping_sub(sc_raw_1[i]);
        } else {
            state.sc_diff_0[i] = sc_raw_0[i].wrapping_sub(state.sc_base_0[f][i]);
            state.sc_diff_1[i] = sc_raw_1[i].wrapping_sub(state.sc_base_1[f][i]);
        }
    }
}

#[inline]
fn copy_matrix_zero_pad(dst: &mut Matrix18x40, src: &Matrix18x40) {
    dst.data.copy_from_slice(&src.data);
    zero_padding_col(dst);
}

#[cfg(any(not(target_arch = "aarch64"), test))]
fn sub_matrix_scalar(
    dst: &mut Matrix18x40,
    base: &Matrix18x40,
    raw: &Matrix18x40,
    dif_base_mode: bool,
) {
    for r in 0..ROWS {
        let off = r * STRIDE;
        for c in 0..COLS {
            let b = base.data[off + c];
            let x = raw.data[off + c];
            dst.data[off + c] = if !dif_base_mode {
                b.wrapping_sub(x)
            } else {
                x.wrapping_sub(b)
            };
        }
        dst.data[off + COLS] = 0;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn sub_matrix_neon(
    dst: &mut Matrix18x40,
    base: &Matrix18x40,
    raw: &Matrix18x40,
    dif_base_mode: bool,
) {
    use core::arch::aarch64::*;
    let tail_mask: [u16; 8] = [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0000];
    let v_tail = vld1q_u16(tail_mask.as_ptr());

    for r in 0..ROWS {
        let row_off = r * STRIDE;
        for blk in 0..ROW_VECS {
            let idx = row_off + blk * 8;
            let vb = vld1q_s16(base.data.as_ptr().add(idx));
            let vr = vld1q_s16(raw.data.as_ptr().add(idx));
            let mut vd = if !dif_base_mode {
                vsubq_s16(vb, vr)
            } else {
                vsubq_s16(vr, vb)
            };
            if blk == ROW_VECS - 1 {
                vd = vandq_s16(vd, vreinterpretq_s16_u16(v_tail));
            }
            vst1q_s16(dst.data.as_mut_ptr().add(idx), vd);
        }
    }
}

/// Fused single-pass unpack + baseline delta + frame min/max + pos/neg area count.
///
/// Unpacks a packed `18 × 39` (`702`-element) raw slice `mc_raw` directly into
/// 16-byte aligned `out_diff_raw` and `out_diff` (with padding column 39 zeroed),
/// computing `mc_base - mc_raw` when `!cfg.use_diff_frame` or copying `mc_raw`
/// directly when `cfg.use_diff_frame`, while accumulating `max_val`, `min_val`,
/// `pos_area_cnt` (`>= cfg.mc_area_thd`), and `neg_area_cnt` (`<= cfg.mc_neg_area_thd`).
pub fn preprocess_frame_fused(
    mc_raw: &[i16],
    cfg: &AlgConfig,
    mc_base: &Matrix18x40,
    out_diff_raw: &mut Matrix18x40,
    out_diff: &mut Matrix18x40,
) -> FramePreprocessStats {
    #[cfg(target_arch = "aarch64")]
    {
        if mc_raw.len() >= ROWS * COLS {
            return unsafe {
                preprocess_frame_fused_neon(mc_raw, cfg, mc_base, out_diff_raw, out_diff)
            };
        }
    }
    preprocess_frame_fused_scalar(mc_raw, cfg, mc_base, out_diff_raw, out_diff)
}

fn preprocess_frame_fused_scalar(
    mc_raw: &[i16],
    cfg: &AlgConfig,
    mc_base: &Matrix18x40,
    out_diff_raw: &mut Matrix18x40,
    out_diff: &mut Matrix18x40,
) -> FramePreprocessStats {
    let use_diff = cfg.use_diff_frame;
    let pos_thd = cfg.mc_area_thd;
    let neg_thd = cfg.mc_neg_area_thd;
    let raw_len = mc_raw.len();

    let mut max_val = i32::MIN;
    let mut min_val = i32::MAX;
    let mut pos_area_cnt = 0i32;
    let mut neg_area_cnt = 0i32;

    for r in 0..ROWS {
        let src_off = r * COLS;
        let dst_off = r * STRIDE;
        for c in 0..COLS {
            let src_idx = src_off + c;
            let raw_v = if src_idx < raw_len { mc_raw[src_idx] } else { 0 };
            let d = if use_diff {
                raw_v
            } else {
                mc_base.data[dst_off + c].wrapping_sub(raw_v)
            };
            out_diff_raw.data[dst_off + c] = d;
            out_diff.data[dst_off + c] = d;
            let di = d as i32;
            if di > max_val {
                max_val = di;
            }
            if di < min_val {
                min_val = di;
            }
            if d >= pos_thd {
                pos_area_cnt += 1;
            }
            if d <= neg_thd {
                neg_area_cnt += 1;
            }
        }
        out_diff_raw.data[dst_off + COLS] = 0;
        out_diff.data[dst_off + COLS] = 0;
    }

    FramePreprocessStats {
        max_val,
        min_val,
        pos_area_cnt,
        neg_area_cnt,
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn preprocess_frame_fused_neon(
    mc_raw: &[i16],
    cfg: &AlgConfig,
    mc_base: &Matrix18x40,
    out_diff_raw: &mut Matrix18x40,
    out_diff: &mut Matrix18x40,
) -> FramePreprocessStats {
    use core::arch::aarch64::*;

    const TAIL_MASK: [u16; 8] = [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0000];
    let v_tail = vld1q_u16(TAIL_MASK.as_ptr());
    let v_tail_s16 = vreinterpretq_s16_u16(v_tail);
    let v_pos_thd = vdupq_n_s16(cfg.mc_area_thd);
    let v_neg_thd = vdupq_n_s16(cfg.mc_neg_area_thd);
    let v_i16_min = vdupq_n_s16(i16::MIN);
    let v_i16_max = vdupq_n_s16(i16::MAX);

    let mut v_max = v_i16_min;
    let mut v_min = v_i16_max;
    let mut v_neg_pos_cnt = vdupq_n_s16(0);
    let mut v_neg_neg_cnt = vdupq_n_s16(0);

    let use_diff = cfg.use_diff_frame;
    let raw_len = mc_raw.len();
    let raw_ptr = mc_raw.as_ptr();
    let base_ptr = mc_base.data.as_ptr();
    let out_raw_ptr = out_diff_raw.data.as_mut_ptr();
    let out_diff_ptr = out_diff.data.as_mut_ptr();

    for r in 0..ROWS {
        let src_off = r * COLS;
        let dst_off = r * STRIDE;

        for blk in 0..ROW_VECS {
            let col_off = blk * 8;
            let vr = if blk < ROW_VECS - 1 || src_off + col_off + 8 <= raw_len {
                vld1q_s16(raw_ptr.add(src_off + col_off))
            } else {
                // Last row final 7-element chunk when mc_raw.len() == 702: avoid 1-lane OOB read.
                let mut tail_buf = [0i16; 8];
                core::ptr::copy_nonoverlapping(
                    raw_ptr.add(src_off + col_off),
                    tail_buf.as_mut_ptr(),
                    COLS - col_off,
                );
                vld1q_s16(tail_buf.as_ptr())
            };

            let vd = if use_diff {
                vr
            } else {
                let vb = vld1q_s16(base_ptr.add(dst_off + col_off));
                vsubq_s16(vb, vr)
            };

            if blk == ROW_VECS - 1 {
                let vd_store = vandq_s16(vd, v_tail_s16);
                vst1q_s16(out_raw_ptr.add(dst_off + col_off), vd_store);
                vst1q_s16(out_diff_ptr.add(dst_off + col_off), vd_store);

                v_max = vmaxq_s16(v_max, vbslq_s16(v_tail, vd, v_i16_min));
                v_min = vminq_s16(v_min, vbslq_s16(v_tail, vd, v_i16_max));

                let pos_m = vandq_u16(vcgeq_s16(vd, v_pos_thd), v_tail);
                let neg_m = vandq_u16(vcleq_s16(vd, v_neg_thd), v_tail);
                v_neg_pos_cnt = vaddq_s16(v_neg_pos_cnt, vreinterpretq_s16_u16(pos_m));
                v_neg_neg_cnt = vaddq_s16(v_neg_neg_cnt, vreinterpretq_s16_u16(neg_m));
            } else {
                vst1q_s16(out_raw_ptr.add(dst_off + col_off), vd);
                vst1q_s16(out_diff_ptr.add(dst_off + col_off), vd);

                v_max = vmaxq_s16(v_max, vd);
                v_min = vminq_s16(v_min, vd);

                let pos_m = vcgeq_s16(vd, v_pos_thd);
                let neg_m = vcleq_s16(vd, v_neg_thd);
                v_neg_pos_cnt = vaddq_s16(v_neg_pos_cnt, vreinterpretq_s16_u16(pos_m));
                v_neg_neg_cnt = vaddq_s16(v_neg_neg_cnt, vreinterpretq_s16_u16(neg_m));
            }
        }
    }

    FramePreprocessStats {
        max_val: vmaxvq_s16(v_max) as i32,
        min_val: vminvq_s16(v_min) as i32,
        pos_area_cnt: -(vaddvq_s16(v_neg_pos_cnt) as i32),
        neg_area_cnt: -(vaddvq_s16(v_neg_neg_cnt) as i32),
    }
}

// ============================================================================
// 2. row_noise_diff_filter (Onyx active path: use_diff_frame == 1, ic_vendor_id == 5)
// ============================================================================

/// Suppresses TX-column common-mode charger/display interference without attenuating
/// grounded fingers (verified via self-cap TX channel `< 25`).
///
/// Active only when `ic_noise_status > 1 && sc_enabled && !water_mode`.
pub fn row_noise_diff_filter(
    mc_diff: &mut Matrix18x40,
    sc_diff_0: &[i16; SELF_LEN],
    ic_noise_status: u16,
    sc_enabled: bool,
    water_mode: bool,
) {
    if ic_noise_status <= 1 || !sc_enabled || water_mode {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        row_noise_diff_filter_neon(mc_diff, sc_diff_0);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        row_noise_diff_filter_scalar(mc_diff, sc_diff_0);
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
fn row_noise_diff_filter_scalar(mc_diff: &mut Matrix18x40, sc_diff_0: &[i16; SELF_LEN]) {
    for c in 0..COLS {
        let mut cnt: i32 = 0;
        let mut sum_sq: i32 = 0;
        for r in 0..ROWS {
            let v = mc_diff.data[r * STRIDE + c];
            if v >= 51 {
                cnt += 1;
                sum_sq = sum_sq.wrapping_add((v as i32) * (v as i32));
            }
        }
        let mean_sq = if sum_sq > 0 { (sum_sq / ROWS as i32) as u32 } else { 0 };
        let rms = isqrt_u32(mean_sq).min(150) as i16;
        if cnt * 2 > ROWS as i32 && sc_diff_0[ROWS + c] < 25 {
            for r in 0..ROWS {
                let idx = r * STRIDE + c;
                if mc_diff.data[idx] > 120 {
                    mc_diff.data[idx] = mc_diff.data[idx].wrapping_sub(rms);
                }
            }
        }
    }
    zero_padding_col(mc_diff);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn row_noise_diff_filter_neon(mc_diff: &mut Matrix18x40, sc_diff_0: &[i16; SELF_LEN]) {
    use core::arch::aarch64::*;

    let v_51 = vdupq_n_s16(51);
    let v_120 = vdupq_n_s16(120);

    // Process 8 TX columns in parallel across all 18 rows (5 contiguous column groups).
    for blk in 0..ROW_VECS {
        let col_base = blk * 8;
        let mut v_neg_cnt = vdupq_n_s16(0);
        let mut v_sum_lo = vdupq_n_s32(0);
        let mut v_sum_hi = vdupq_n_s32(0);

        for r in 0..ROWS {
            let v = vld1q_s16(mc_diff.data.as_ptr().add(r * STRIDE + col_base));
            let mask = vcgeq_s16(v, v_51);
            let masked_v = vandq_s16(v, vreinterpretq_s16_u16(mask));
            // 0xFFFF == -1 in s16; accumulating it gives -cnt per lane.
            v_neg_cnt = vaddq_s16(v_neg_cnt, vreinterpretq_s16_u16(mask));
            let lo = vget_low_s16(masked_v);
            let hi = vget_high_s16(masked_v);
            v_sum_lo = vmlal_s16(v_sum_lo, lo, lo);
            v_sum_hi = vmlal_s16(v_sum_hi, hi, hi);
        }

        let mut neg_cnt_arr = [0i16; 8];
        let mut sum_lo_arr = [0i32; 4];
        let mut sum_hi_arr = [0i32; 4];
        vst1q_s16(neg_cnt_arr.as_mut_ptr(), v_neg_cnt);
        vst1q_s32(sum_lo_arr.as_mut_ptr(), v_sum_lo);
        vst1q_s32(sum_hi_arr.as_mut_ptr(), v_sum_hi);

        let mut rms_arr = [0i16; 8];
        let mut any_active = false;
        for lane in 0..8 {
            let c = col_base + lane;
            if c >= COLS {
                break;
            }
            let cnt = -(neg_cnt_arr[lane] as i32);
            if cnt * 2 > ROWS as i32 && sc_diff_0[ROWS + c] < 25 {
                let sum_sq = if lane < 4 { sum_lo_arr[lane] } else { sum_hi_arr[lane - 4] };
                let mean_sq = if sum_sq > 0 { (sum_sq / ROWS as i32) as u32 } else { 0 };
                let rms = isqrt_u32(mean_sq).min(150) as i16;
                if rms > 0 {
                    rms_arr[lane] = rms;
                    any_active = true;
                }
            }
        }

        if any_active {
            let v_rms = vld1q_s16(rms_arr.as_ptr());
            for r in 0..ROWS {
                let ptr = mc_diff.data.as_mut_ptr().add(r * STRIDE + col_base);
                let v = vld1q_s16(ptr);
                let gt_120 = vcgtq_s16(v, v_120);
                let sub_val = vandq_s16(v_rms, vreinterpretq_s16_u16(gt_120));
                vst1q_s16(ptr, vsubq_s16(v, sub_val));
            }
        }
    }
    zero_padding_col(mc_diff);
}

// ============================================================================
// 3. abnormal_rawdata_check
// ============================================================================

/// Evaluates 2nd-order horizontal gradient + vertical gradient excess on `mc_raw`
/// and `mc_base` to detect stuck baseline imprints (`base_mode == 1`).
pub fn abnormal_rawdata_check(
    mc_raw: &Matrix18x40,
    mc_base: &Matrix18x40,
    consis_noise_thd: i16,
    consis_noise_edge_thd: i16,
    refresh_abnormal_thd: i32,
) -> AbnormalCheckResult {
    #[cfg(target_arch = "aarch64")]
    let (s_raw, s_base) = unsafe {
        (
            abnormal_grad_score_neon(mc_raw, consis_noise_thd, consis_noise_edge_thd),
            abnormal_grad_score_neon(mc_base, consis_noise_thd, consis_noise_edge_thd),
        )
    };
    #[cfg(not(target_arch = "aarch64"))]
    let (s_raw, s_base) = (
        abnormal_grad_score_scalar(mc_raw, consis_noise_thd, consis_noise_edge_thd),
        abnormal_grad_score_scalar(mc_base, consis_noise_thd, consis_noise_edge_thd),
    );

    let triggered =
        (s_raw + refresh_abnormal_thd < s_base) && (s_raw * 3 < s_base * 2);
    AbnormalCheckResult { s_raw, s_base, triggered }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
fn abnormal_grad_score_scalar(
    mat: &Matrix18x40,
    consis_noise_thd: i16,
    consis_noise_edge_thd: i16,
) -> i32 {
    const G_COLS: usize = COLS - 3; // 36
    let mut g = [[0i32; G_COLS]; ROWS];

    for r in 0..ROWS {
        let off = r * STRIDE;
        for c in 0..G_COLS {
            let d0 = (mat.data[off + c + 2] as i32 - mat.data[off + c] as i32).abs();
            let d1 = (mat.data[off + c + 3] as i32 - mat.data[off + c + 1] as i32).abs();
            g[r][c] = d0 + d1;
        }
    }

    let mut total: i32 = 0;
    for r in 0..(ROWS - 1) {
        let is_border_row = r == 0 || r == ROWS - 2;
        let row_weight = if is_border_row { 2 } else { 1 };
        for c in 0..G_COLS {
            let is_border = is_border_row || c == 0 || c == G_COLS - 1;
            let thd = if is_border {
                consis_noise_edge_thd as i32
            } else {
                consis_noise_thd as i32
            };
            let vg = (g[r + 1][c] - g[r][c]).abs();
            if vg > thd {
                total += (vg - thd) * row_weight;
            }
        }
    }
    total
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn abnormal_grad_score_neon(
    mat: &Matrix18x40,
    consis_noise_thd: i16,
    consis_noise_edge_thd: i16,
) -> i32 {
    use core::arch::aarch64::*;

    let mut g = [[0i32; 40]; ROWS];

    // Compute g[r][c] = |x[c+2] - x[c]| + |x[c+3] - x[c+1]| using vextq_s16 + vabdq_s16.
    for r in 0..ROWS {
        let row_ptr = mat.data.as_ptr().add(r * STRIDE);
        let mut v_curr = vld1q_s16(row_ptr);
        for blk in 0..ROW_VECS {
            let v_next = if blk + 1 < ROW_VECS {
                vld1q_s16(row_ptr.add((blk + 1) * 8))
            } else {
                vdupq_n_s16(0)
            };
            let v_p1 = vextq_s16(v_curr, v_next, 1);
            let v_p2 = vextq_s16(v_curr, v_next, 2);
            let v_p3 = vextq_s16(v_curr, v_next, 3);

            // Widen to s32 before abs-diff to avoid s16 overflow on extreme inputs.
            let d0_lo = vabdq_s32(vmovl_s16(vget_low_s16(v_p2)), vmovl_s16(vget_low_s16(v_curr)));
            let d0_hi = vabdq_s32(vmovl_s16(vget_high_s16(v_p2)), vmovl_s16(vget_high_s16(v_curr)));
            let d1_lo = vabdq_s32(vmovl_s16(vget_low_s16(v_p3)), vmovl_s16(vget_low_s16(v_p1)));
            let d1_hi = vabdq_s32(vmovl_s16(vget_high_s16(v_p3)), vmovl_s16(vget_high_s16(v_p1)));

            let sum_lo = vaddq_s32(d0_lo, d1_lo);
            let sum_hi = vaddq_s32(d0_hi, d1_hi);
            let dst_ptr = g[r].as_mut_ptr().add(blk * 8);
            vst1q_s32(dst_ptr, sum_lo);
            vst1q_s32(dst_ptr.add(4), sum_hi);
            v_curr = v_next;
        }
    }

    let v_zero = vdupq_n_s32(0);
    let v_inner_thd = vdupq_n_s32(consis_noise_thd as i32);
    let v_edge_thd = vdupq_n_s32(consis_noise_edge_thd as i32);
    let mut total: i32 = 0;

    for r in 0..(ROWS - 1) {
        let is_border_row = r == 0 || r == ROWS - 2;
        let row_weight = if is_border_row { 2 } else { 1 };
        let mut row_acc = vdupq_n_s32(0);

        // Process 9 vectors of 4 i32s = 36 columns (G_COLS == 36).
        for q in 0..9 {
            let c = q * 4;
            let vg0 = vld1q_s32(g[r].as_ptr().add(c));
            let vg1 = vld1q_s32(g[r + 1].as_ptr().add(c));
            let diff = vabdq_s32(vg1, vg0);
            let thd = if is_border_row {
                v_edge_thd
            } else if q == 0 {
                let arr = [
                    consis_noise_edge_thd as i32,
                    consis_noise_thd as i32,
                    consis_noise_thd as i32,
                    consis_noise_thd as i32,
                ];
                vld1q_s32(arr.as_ptr())
            } else if q == 8 {
                let arr = [
                    consis_noise_thd as i32,
                    consis_noise_thd as i32,
                    consis_noise_thd as i32,
                    consis_noise_edge_thd as i32,
                ];
                vld1q_s32(arr.as_ptr())
            } else {
                v_inner_thd
            };
            let excess = vmaxq_s32(vsubq_s32(diff, thd), v_zero);
            row_acc = vaddq_s32(row_acc, excess);
        }
        total += vaddvq_s32(row_acc) * row_weight;
    }
    total
}

// ============================================================================
// 4. base_compensate (Host-baseline tracking, touch-hold freeze & re-baseline)
// ============================================================================

/// Runs host-side baseline refresh checks (`base_mode` 1..=4) and adaptive IIR
/// tracking with row-level touch-hold freeze.
///
/// Returns `true` if a full baseline refresh was executed this frame.
pub fn base_compensate(
    state: &mut PreprocessState,
    cfg: &AlgConfig,
    mc_raw: &Matrix18x40,
    sc_raw_0: &[i16; SELF_LEN],
    sc_raw_1: &[i16; SELF_LEN],
    freq_idx: usize,
    stats: &FrameStats,
) -> bool {
    if cfg.use_diff_frame || cfg.base_mode == 0 {
        return false;
    }
    let f = if freq_idx < SCAN_FREQ_NUM { freq_idx } else { 0 };

    // 1. Evaluate re-baseline triggers per base_mode.
    let mut trigger_refresh = false;
    let mut bypass_debounce = false;
    let mut halve_debounce = stats.glove_mode;

    match cfg.base_mode {
        1 => {
            if stats.ic_freq_id != state.prev_freq_id
                && !stats.nf_drop_frame
                && !stats.touch_down
                && stats.mc_valid_peak_num == 0
            {
                trigger_refresh = true;
            } else {
                let abn = abnormal_rawdata_check(mc_raw, &state.mc_base[f], 15, 30, 700);
                if abn.triggered || stats.neg_pit_flag {
                    trigger_refresh = true;
                }
            }
        }
        2 => {
            let margin = if stats.raw_flatness < 401 {
                140
            } else if stats.raw_flatness <= 2000 {
                140 + (372 * (stats.raw_flatness - 400)) / 1600
            } else {
                512
            };
            let flatness_fault = (stats.mc_max_pos < cfg.mc_peak_thd as i32
                && stats.base_flatness > stats.raw_flatness + 56)
                || (stats.base_flatness > stats.raw_flatness + margin);
            let pure_neg_peaks = stats.mc_neg_peak_num >= 1
                && stats.mc_neg_peak_num <= 2
                && stats.mc_pos_peak_num == 0
                && stats.base_flatness > stats.raw_flatness;
            let water_bipolar = stats.water_mode
                && stats.mc_max_pos > cfg.touch_up_threshold as i32
                && stats.mc_min_neg < -(cfg.touch_up_threshold as i32);

            if flatness_fault {
                trigger_refresh = true;
                if stats.base_flatness > stats.raw_flatness + margin {
                    bypass_debounce = true;
                }
            } else if pure_neg_peaks {
                trigger_refresh = true;
                halve_debounce = true;
            } else if water_bipolar {
                trigger_refresh = true;
            }
        }
        3 => {
            if stats.ic_recal_flag {
                trigger_refresh = true;
                bypass_debounce = true;
            }
        }
        4 => {
            let pure_neg = stats.mc_neg_peak_num > 0 && stats.mc_pos_peak_num == 0;
            let deep_pit = stats.mc_min_neg <= -501
                && (-stats.mc_min_neg) > stats.mc_max_pos + 50
                && stats.mc_neg_area_cnt >= 5;
            let wide_sag = if stats.mc_min_neg <= -111 && stats.edge_peak_flag {
                count_lt_threshold(&state.mc_diff, -80) > 300
            } else {
                false
            };
            if pure_neg || deep_pit || wide_sag {
                trigger_refresh = true;
                if pure_neg && stats.mc_neg_peak_num <= 2 {
                    halve_debounce = true;
                }
            }
        }
        _ => {}
    }

    if trigger_refresh {
        let req_cnt = if bypass_debounce {
            0
        } else if halve_debounce {
            (cfg.base_refresh_cnt / 2).max(1)
        } else {
            cfg.base_refresh_cnt.max(1)
        };
        state.base_refresh_debounce += 1;
        if state.base_refresh_debounce >= req_cnt {
            copy_matrix_zero_pad(&mut state.mc_base[f], mc_raw);
            state.sc_base_0[f].copy_from_slice(sc_raw_0);
            state.sc_base_1[f].copy_from_slice(sc_raw_1);
            state.mc_diff.data.fill(0);
            state.mc_diff_copy1.data.fill(0);
            state.mc_diff_raw.data.fill(0);
            state.sc_diff_0.fill(0);
            state.sc_diff_1.fill(0);
            state.prev_freq_id = stats.ic_freq_id;
            state.base_refresh_debounce = 0;
            state.base_refreshed_this_frame = true;
            return true;
        }
    } else {
        state.base_refresh_debounce = 0;
    }

    // 2. Touch-hold baseline freeze: stop IIR tracking whenever any finger is active.
    if stats.mc_valid_peak_num != 0 || stats.touch_down {
        return false;
    }

    // 3. Time-gate (base_trace_time_judge): 16 ms default, 8 ms in glove mode.
    let interval_ms = if stats.glove_mode {
        (stats.base_trace_interval_ms / 2).max(1)
    } else {
        stats.base_trace_interval_ms
    };
    let interval_us = (interval_ms as u64) * 1000;
    if state.last_trace_us != 0 && stats.now_us.wrapping_sub(state.last_trace_us) <= interval_us {
        return false;
    }
    state.last_trace_us = stats.now_us;

    // 4. Dynamic IIR tracking divisor.
    let mut rate = if cfg.mc_base_trace_rate > 0 {
        cfg.mc_base_trace_rate
    } else {
        12
    };
    if stats.mc_max_pos >= 61 || stats.mc_min_neg <= -61 {
        rate = 2;
    } else if stats.mc_max_pos >= 41 || stats.mc_min_neg <= -41 {
        rate = 3;
    } else if stats.mc_max_pos >= 21 || stats.mc_min_neg <= -21 {
        rate = 4;
    }

    // 5. Row-level touch-hold freeze guard + sub-LSB convergent IIR update.
    let hi_lim = cfg.mc_peak_thd;
    let lo_lim = -((3 * (cfg.mc_peak_thd as i32)) / 2) as i16;
    let add_mode = cfg.base_mode == 4;

    #[cfg(target_arch = "aarch64")]
    unsafe {
        base_track_rows_neon(
            &mut state.mc_base[f],
            &state.mc_diff_raw,
            rate,
            lo_lim,
            hi_lim,
            add_mode,
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        base_track_rows_scalar(
            &mut state.mc_base[f],
            &state.mc_diff_raw,
            rate,
            lo_lim,
            hi_lim,
            add_mode,
        );
    }

    // 6. Self-cap baseline tracking.
    if stats.sc_enabled {
        for i in 0..SELF_LEN {
            let s0 = (state.sc_diff_0[i] as i32) / rate;
            let s1 = (state.sc_diff_1[i] as i32) / rate;
            state.sc_base_0[f][i] = state.sc_base_0[f][i].wrapping_add(s0 as i16);
            state.sc_base_1[f][i] = state.sc_base_1[f][i].wrapping_add(s1 as i16);
        }
    }

    false
}

#[inline]
fn count_lt_threshold(mat: &Matrix18x40, thr: i16) -> i32 {
    let mut cnt = 0i32;
    for r in 0..ROWS {
        let off = r * STRIDE;
        for c in 0..COLS {
            if mat.data[off + c] < thr {
                cnt += 1;
            }
        }
    }
    cnt
}

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn sub_lsb_step(d: i32, rate: i32) -> i16 {
    let mut step = d / rate;
    if step.abs() < 4 {
        step = (5 * d) / (rate + d.abs());
    }
    step as i16
}

#[cfg(any(not(target_arch = "aarch64"), test))]
fn base_track_rows_scalar(
    mc_base: &mut Matrix18x40,
    mc_diff_raw: &Matrix18x40,
    rate: i32,
    lo_lim: i16,
    hi_lim: i16,
    add_mode: bool,
) {
    for r in 0..ROWS {
        let off = r * STRIDE;
        let mut frozen = false;
        for c in 0..COLS {
            let v = mc_diff_raw.data[off + c];
            if v > hi_lim || v < lo_lim {
                frozen = true;
                break;
            }
        }
        if frozen {
            continue;
        }
        for c in 0..COLS {
            let step = sub_lsb_step(mc_diff_raw.data[off + c] as i32, rate);
            if add_mode {
                mc_base.data[off + c] = mc_base.data[off + c].wrapping_add(step);
            } else {
                mc_base.data[off + c] = mc_base.data[off + c].wrapping_sub(step);
            }
        }
        mc_base.data[off + COLS] = 0;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn base_track_rows_neon(
    mc_base: &mut Matrix18x40,
    mc_diff_raw: &Matrix18x40,
    rate: i32,
    lo_lim: i16,
    hi_lim: i16,
    add_mode: bool,
) {
    use core::arch::aarch64::*;

    let rate = rate.max(1);
    let tail_mask: [u16; 8] = [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0000];
    let v_tail = vreinterpretq_s16_u16(vld1q_u16(tail_mask.as_ptr()));
    let v_4 = vdupq_n_s16(4);
    let v_5_f = vdupq_n_f32(5.0);
    let v_rate_f = vdupq_n_f32(rate as f32);

    for r in 0..ROWS {
        let off = r * STRIDE;
        let row_ptr = mc_diff_raw.data.as_ptr().add(off);

        // Vectorized row freeze check across all 5 vectors (lane 39 masked to 0, inside [lo_lim, hi_lim]).
        let v0 = vld1q_s16(row_ptr);
        let v1 = vld1q_s16(row_ptr.add(8));
        let v2 = vld1q_s16(row_ptr.add(16));
        let v3 = vld1q_s16(row_ptr.add(24));
        let v4 = vandq_s16(vld1q_s16(row_ptr.add(32)), v_tail);

        let rmax = vmaxvq_s16(vmaxq_s16(vmaxq_s16(vmaxq_s16(v0, v1), vmaxq_s16(v2, v3)), v4));
        let rmin = vminvq_s16(vminq_s16(vminq_s16(vminq_s16(v0, v1), vminq_s16(v2, v3)), v4));
        if rmax > hi_lim || rmin < lo_lim {
            continue;
        }

        let vecs = [v0, v1, v2, v3, v4];
        let base_row_ptr = mc_base.data.as_mut_ptr().add(off);

        for (blk, &vd) in vecs.iter().enumerate() {
            let abs_d = vabsq_s16(vd);
            let neg_mask = vcltzq_s16(vd);

            let abs_lo_f = vcvtq_f32_s32(vmovl_s16(vget_low_s16(abs_d)));
            let abs_hi_f = vcvtq_f32_s32(vmovl_s16(vget_high_s16(abs_d)));

            // Primary IIR step |d| / rate (fast shift for power-of-2 rates, exact fdiv otherwise).
            let abs_step_main = match rate {
                2 => vshrq_n_s16::<1>(abs_d),
                4 => vshrq_n_s16::<2>(abs_d),
                8 => vshrq_n_s16::<3>(abs_d),
                _ => {
                    let q_lo = vcvtq_s32_f32(vdivq_f32(abs_lo_f, v_rate_f));
                    let q_hi = vcvtq_s32_f32(vdivq_f32(abs_hi_f, v_rate_f));
                    vcombine_s16(vmovn_s32(q_lo), vmovn_s32(q_hi))
                }
            };

            // Sub-LSB convergent step: (5 * |d|) / (rate + |d|) when |d / rate| < 4.
            let sub_lo = vcvtq_s32_f32(vdivq_f32(
                vmulq_f32(v_5_f, abs_lo_f),
                vaddq_f32(v_rate_f, abs_lo_f),
            ));
            let sub_hi = vcvtq_s32_f32(vdivq_f32(
                vmulq_f32(v_5_f, abs_hi_f),
                vaddq_f32(v_rate_f, abs_hi_f),
            ));
            let abs_step_sub = vcombine_s16(vmovn_s32(sub_lo), vmovn_s32(sub_hi));

            let use_sub = vcltq_s16(abs_step_main, v_4);
            let abs_step = vbslq_s16(use_sub, abs_step_sub, abs_step_main);
            let step = vbslq_s16(neg_mask, vnegq_s16(abs_step), abs_step);

            let dst_ptr = base_row_ptr.add(blk * 8);
            let vb = vld1q_s16(dst_ptr);
            let mut out = if add_mode {
                vaddq_s16(vb, step)
            } else {
                vsubq_s16(vb, step)
            };
            if blk == ROW_VECS - 1 {
                out = vandq_s16(out, v_tail);
            }
            vst1q_s16(dst_ptr, out);
        }
    }
}

// ============================================================================
// 5. filter_noise (Hard floor gate: diff < threshold -> 0)
// ============================================================================

/// Zeroes all mutual-cap nodes strictly below `threshold` (INI default `100`) and
/// returns the count of surviving non-zero nodes across `18×39`.
pub fn filter_noise(mc_diff: &mut Matrix18x40, threshold: i16) -> u32 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        filter_noise_neon(mc_diff, threshold)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        filter_noise_scalar(mc_diff, threshold)
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
fn filter_noise_scalar(mc_diff: &mut Matrix18x40, threshold: i16) -> u32 {
    let mut nonzero_cnt = 0u32;
    for r in 0..ROWS {
        let off = r * STRIDE;
        for c in 0..COLS {
            let v = mc_diff.data[off + c];
            if v < threshold {
                mc_diff.data[off + c] = 0;
            } else if v != 0 {
                nonzero_cnt += 1;
            }
        }
        mc_diff.data[off + COLS] = 0;
    }
    nonzero_cnt
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn filter_noise_neon(mc_diff: &mut Matrix18x40, threshold: i16) -> u32 {
    use core::arch::aarch64::*;

    let v_thr = vdupq_n_s16(threshold);
    let v_zero = vdupq_n_s16(0);
    let tail_mask: [u16; 8] = [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0000];
    let v_tail = vld1q_u16(tail_mask.as_ptr());
    let mut v_neg_cnt = vdupq_n_s16(0);

    for r in 0..ROWS {
        let row_ptr = mc_diff.data.as_mut_ptr().add(r * STRIDE);
        for blk in 0..ROW_VECS {
            let ptr = row_ptr.add(blk * 8);
            let v = vld1q_s16(ptr);
            let mut keep = vcgeq_s16(v, v_thr);
            if blk == ROW_VECS - 1 {
                keep = vandq_u16(keep, v_tail);
            }
            let out = vandq_s16(v, vreinterpretq_s16_u16(keep));
            vst1q_s16(ptr, out);

            let nz = if threshold > 0 {
                keep
            } else {
                vandq_u16(vmvnq_u16(vceqq_s16(out, v_zero)), keep)
            };
            v_neg_cnt = vaddq_s16(v_neg_cnt, vreinterpretq_s16_u16(nz));
        }
    }

    (-(vaddvq_s16(v_neg_cnt) as i32)) as u32
}

// ============================================================================
// 6. global_diff_gaussian_filter (3x3 weighted average in water mode)
// ============================================================================

/// Applies a clamped 3×3 weighted average (`center_weight = kernel_core`, neighbor
/// weight = 1) to every node where `mc_diff_copy1[r, c] >= 100`.
pub fn global_diff_gaussian_filter(
    mc_diff: &mut Matrix18x40,
    mc_diff_copy1: &Matrix18x40,
    kernel_core: i16,
) {
    let w_c = if kernel_core > 0 { kernel_core as i32 } else { 8 };

    #[cfg(target_arch = "aarch64")]
    {
        if w_c == 8 {
            unsafe {
                global_diff_gaussian_filter_neon_w8(mc_diff, mc_diff_copy1);
            }
            return;
        }
    }

    global_diff_gaussian_filter_scalar(mc_diff, mc_diff_copy1, w_c);
}

fn global_diff_gaussian_filter_scalar(
    mc_diff: &mut Matrix18x40,
    mc_diff_copy1: &Matrix18x40,
    w_c: i32,
) {
    for r in 0..ROWS {
        let r_lo = r.saturating_sub(1);
        let r_hi = (r + 1).min(ROWS - 1);
        for c in 0..COLS {
            let center = mc_diff_copy1.data[r * STRIDE + c] as i32;
            if center < 100 {
                continue;
            }
            let c_lo = c.saturating_sub(1);
            let c_hi = (c + 1).min(COLS - 1);

            let mut sum = w_c * center;
            let mut n_nbr = 0i32;
            for rr in r_lo..=r_hi {
                let row_off = rr * STRIDE;
                for cc in c_lo..=c_hi {
                    if rr == r && cc == c {
                        continue;
                    }
                    sum += mc_diff_copy1.data[row_off + cc] as i32;
                    n_nbr += 1;
                }
            }
            mc_diff.data[r * STRIDE + c] = (sum / (w_c + n_nbr)) as i16;
        }
        mc_diff.data[r * STRIDE + COLS] = 0;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn global_diff_gaussian_filter_neon_w8(
    mc_diff: &mut Matrix18x40,
    mc_diff_copy1: &Matrix18x40,
) {
    use core::arch::aarch64::*;

    // Border-replicated `(ROWS + 2) × 48` padded buffer so all 18 rows × 39 cols
    // execute in 5 uniform 8-wide NEON chunks with zero scalar tail or border loop.
    const PADDED_STRIDE: usize = 48;
    const TAIL_MASK: [u16; 8] = [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0000];

    let mut padded = [0i16; (ROWS + 2) * PADDED_STRIDE];
    for r in 0..ROWS {
        let src_off = r * STRIDE;
        let dst_off = (r + 1) * PADDED_STRIDE;
        padded[dst_off] = mc_diff_copy1.data[src_off];
        padded[dst_off + 1..dst_off + 1 + COLS]
            .copy_from_slice(&mc_diff_copy1.data[src_off..src_off + COLS]);
        padded[dst_off + 1 + COLS] = mc_diff_copy1.data[src_off + COLS - 1];
    }
    // Replicate top and bottom halo rows.
    let top_src_ptr = padded.as_ptr().add(PADDED_STRIDE);
    core::ptr::copy_nonoverlapping(top_src_ptr, padded.as_mut_ptr(), PADDED_STRIDE);
    let bot_src_ptr = padded.as_ptr().add(ROWS * PADDED_STRIDE);
    let bot_dst_ptr = padded.as_mut_ptr().add((ROWS + 1) * PADDED_STRIDE);
    core::ptr::copy_nonoverlapping(bot_src_ptr, bot_dst_ptr, PADDED_STRIDE);

    let v_100 = vdupq_n_s16(100);
    let v_15 = vdupq_n_s32(15);
    let v_tail = vreinterpretq_s16_u16(vld1q_u16(TAIL_MASK.as_ptr()));

    for r in 0..ROWS {
        let p_up = padded.as_ptr().add(r * PADDED_STRIDE + 1);
        let p_mid = padded.as_ptr().add((r + 1) * PADDED_STRIDE + 1);
        let p_dn = padded.as_ptr().add((r + 2) * PADDED_STRIDE + 1);
        let p_out = mc_diff.data.as_mut_ptr().add(r * STRIDE);

        // All 39 columns in 5 NEON chunks: c = 0, 8, 16, 24, 32 (lane 39 masked to 0).
        for blk in 0..ROW_VECS {
            let c = blk * 8;
            let ul = vld1q_s16(p_up.add(c).sub(1));
            let u = vld1q_s16(p_up.add(c));
            let ur = vld1q_s16(p_up.add(c + 1));

            let l = vld1q_s16(p_mid.add(c).sub(1));
            let mid = vld1q_s16(p_mid.add(c));
            let ri = vld1q_s16(p_mid.add(c + 1));

            let dl = vld1q_s16(p_dn.add(c).sub(1));
            let d = vld1q_s16(p_dn.add(c));
            let dr = vld1q_s16(p_dn.add(c + 1));

            // Widen to s32 (lo & hi) so 16*32767 never overflows.
            let mut sum_lo = vshlq_n_s32::<3>(vmovl_s16(vget_low_s16(mid)));
            sum_lo = vaddq_s32(sum_lo, vaddl_s16(vget_low_s16(ul), vget_low_s16(u)));
            sum_lo = vaddq_s32(sum_lo, vaddl_s16(vget_low_s16(ur), vget_low_s16(l)));
            sum_lo = vaddq_s32(sum_lo, vaddl_s16(vget_low_s16(ri), vget_low_s16(dl)));
            sum_lo = vaddq_s32(sum_lo, vaddl_s16(vget_low_s16(d), vget_low_s16(dr)));

            let mut sum_hi = vshlq_n_s32::<3>(vmovl_s16(vget_high_s16(mid)));
            sum_hi = vaddq_s32(sum_hi, vaddl_s16(vget_high_s16(ul), vget_high_s16(u)));
            sum_hi = vaddq_s32(sum_hi, vaddl_s16(vget_high_s16(ur), vget_high_s16(l)));
            sum_hi = vaddq_s32(sum_hi, vaddl_s16(vget_high_s16(ri), vget_high_s16(dl)));
            sum_hi = vaddq_s32(sum_hi, vaddl_s16(vget_high_s16(d), vget_high_s16(dr)));

            // Exact C truncating division by 16: (sum + ((sum >> 31) & 15)) >> 4
            let bias_lo = vandq_s32(vshrq_n_s32::<31>(sum_lo), v_15);
            let bias_hi = vandq_s32(vshrq_n_s32::<31>(sum_hi), v_15);
            let q_lo = vshrq_n_s32::<4>(vaddq_s32(sum_lo, bias_lo));
            let q_hi = vshrq_n_s32::<4>(vaddq_s32(sum_hi, bias_hi));

            let avg = vcombine_s16(vmovn_s32(q_lo), vmovn_s32(q_hi));
            let mask = vcgeq_s16(mid, v_100);
            let cur = vld1q_s16(p_out.add(c));
            let mut blended = vbslq_s16(mask, avg, cur);
            if blk == ROW_VECS - 1 {
                blended = vandq_s16(blended, v_tail);
            }
            vst1q_s16(p_out.add(c), blended);
        }
    }
}

// ============================================================================
// 7. sc_diff_iir_filter (75% / 25%) & delta_iir_filter ((100-alpha) / alpha)
// ============================================================================

/// Applies 75%/25% temporal IIR across all 57 self-cap channels (`trunc((75*curr + 25*prev)/100)`).
pub fn sc_diff_iir_filter(sc_curr: &mut [i16; SELF_LEN], sc_prev: &[i16; SELF_LEN]) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        iir_slice_neon(sc_curr, sc_prev, 25);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        iir_slice_scalar(sc_curr, sc_prev, 25);
    }
}

/// Applies temporal IIR `trunc(((100 - alpha) * curr + alpha * prev) / 100)` across `18×40`.
pub fn delta_iir_filter(mc_diff: &mut Matrix18x40, mc_diff_prev: &Matrix18x40, alpha: i32) {
    if alpha <= 0 || alpha >= 100 {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        delta_iir_filter_neon(mc_diff, mc_diff_prev, alpha);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        delta_iir_filter_scalar(mc_diff, mc_diff_prev, alpha);
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
fn iir_slice_scalar(curr: &mut [i16], prev: &[i16], alpha: i32) {
    let w_curr = 100 - alpha;
    for i in 0..curr.len() {
        let acc = w_curr * (curr[i] as i32) + alpha * (prev[i] as i32);
        curr[i] = (acc / 100) as i16;
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
fn delta_iir_filter_scalar(mc_diff: &mut Matrix18x40, mc_diff_prev: &Matrix18x40, alpha: i32) {
    let w_curr = 100 - alpha;
    for r in 0..ROWS {
        let off = r * STRIDE;
        for c in 0..COLS {
            let acc = w_curr * (mc_diff.data[off + c] as i32)
                + alpha * (mc_diff_prev.data[off + c] as i32);
            mc_diff.data[off + c] = (acc / 100) as i16;
        }
        mc_diff.data[off + COLS] = 0;
    }
}

/// Exact C truncating `/ 100` on `int32x4_t` for `|acc| <= 3_276_800` (all `i16` IIR inputs).
///
/// Uses signed widening multiply by magic `0x51EB851F` (`1374389535`), arithmetic shift
/// right by `37`, plus sign-bit correction `(acc >> 31)` so negative quotients truncate
/// toward zero identically to integer `/ 100`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn div100_trunc_s32x4(acc: core::arch::aarch64::int32x4_t) -> core::arch::aarch64::int32x4_t {
    use core::arch::aarch64::*;
    let magic = vdupq_n_s32(0x51EB_851Fu32 as i32);
    // vqdmulhq_s32 computes ((2 * a * b) >> 32) = (a * b) >> 31 (no saturation for |a| <= 3.3e6).
    // Then arithmetic right shift by 6 gives (a * magic) >> 37.
    let q_floor = vshrq_n_s32::<6>(vqdmulhq_s32(acc, magic));
    // Subtract sign bit (acc >> 31 is -1 for negative, 0 for non-negative) -> adds +1 when acc < 0.
    vsubq_s32(q_floor, vshrq_n_s32::<31>(acc))
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn iir_slice_neon(curr: &mut [i16], prev: &[i16], alpha: i32) {
    use core::arch::aarch64::*;
    let w_curr = (100 - alpha) as i16;
    let w_prev = alpha as i16;
    let n = curr.len();
    let mut i = 0usize;

    while i + 8 <= n {
        let vc = vld1q_s16(curr.as_ptr().add(i));
        let vp = vld1q_s16(prev.as_ptr().add(i));
        let acc_lo = vmlal_n_s16(vmull_n_s16(vget_low_s16(vc), w_curr), vget_low_s16(vp), w_prev);
        let acc_hi = vmlal_n_s16(vmull_n_s16(vget_high_s16(vc), w_curr), vget_high_s16(vp), w_prev);
        let q_lo = div100_trunc_s32x4(acc_lo);
        let q_hi = div100_trunc_s32x4(acc_hi);
        let out = vcombine_s16(vmovn_s32(q_lo), vmovn_s32(q_hi));
        vst1q_s16(curr.as_mut_ptr().add(i), out);
        i += 8;
    }

    while i < n {
        let acc = (w_curr as i32) * (curr[i] as i32) + (w_prev as i32) * (prev[i] as i32);
        curr[i] = (acc / 100) as i16;
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn delta_iir_filter_neon(
    mc_diff: &mut Matrix18x40,
    mc_diff_prev: &Matrix18x40,
    alpha: i32,
) {
    use core::arch::aarch64::*;
    let w_curr = (100 - alpha) as i16;
    let w_prev = alpha as i16;
    let tail_mask: [u16; 8] = [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0000];
    let v_tail = vreinterpretq_s16_u16(vld1q_u16(tail_mask.as_ptr()));

    for r in 0..ROWS {
        let off = r * STRIDE;
        for blk in 0..ROW_VECS {
            let idx = off + blk * 8;
            let vc = vld1q_s16(mc_diff.data.as_ptr().add(idx));
            let vp = vld1q_s16(mc_diff_prev.data.as_ptr().add(idx));
            let acc_lo = vmlal_n_s16(vmull_n_s16(vget_low_s16(vc), w_curr), vget_low_s16(vp), w_prev);
            let acc_hi = vmlal_n_s16(vmull_n_s16(vget_high_s16(vc), w_curr), vget_high_s16(vp), w_prev);
            let mut out = vcombine_s16(
                vmovn_s32(div100_trunc_s32x4(acc_lo)),
                vmovn_s32(div100_trunc_s32x4(acc_hi)),
            );
            if blk == ROW_VECS - 1 {
                out = vandq_s16(out, v_tail);
            }
            vst1q_s16(mc_diff.data.as_mut_ptr().add(idx), out);
        }
    }
}

// ============================================================================
// 8. filter_water_noise_by_sc
// ============================================================================

/// Zeroes mutual-cap nodes `mc_diff[r, c]` wherever self-cap channels indicate
/// a water-droplet negative dip: `tx_sc < -20 || rx_sc < -20 || (tx_sc < 0 && rx_sc < 0)`.
pub fn filter_water_noise_by_sc(mc_diff: &mut Matrix18x40, sc_diff_0: &[i16; SELF_LEN]) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        filter_water_noise_by_sc_neon(mc_diff, sc_diff_0);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        filter_water_noise_by_sc_scalar(mc_diff, sc_diff_0);
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
fn filter_water_noise_by_sc_scalar(mc_diff: &mut Matrix18x40, sc_diff_0: &[i16; SELF_LEN]) {
    for r in 0..ROWS {
        let rx_sc = sc_diff_0[r];
        let off = r * STRIDE;
        for c in 0..COLS {
            let tx_sc = sc_diff_0[ROWS + c];
            if tx_sc < -20 || rx_sc < -20 || (tx_sc < 0 && rx_sc < 0) {
                mc_diff.data[off + c] = 0;
            }
        }
        mc_diff.data[off + COLS] = 0;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn filter_water_noise_by_sc_neon(mc_diff: &mut Matrix18x40, sc_diff_0: &[i16; SELF_LEN]) {
    use core::arch::aarch64::*;

    // Copy 39 TX self-cap values into a 40-element aligned buffer (col 39 = 0).
    let mut sc_tx_pad = [0i16; STRIDE];
    sc_tx_pad[..COLS].copy_from_slice(&sc_diff_0[ROWS..ROWS + COLS]);

    let v_m20 = vdupq_n_s16(-20);
    let tail_mask: [u16; 8] = [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0000];
    let v_tail = vreinterpretq_s16_u16(vld1q_u16(tail_mask.as_ptr()));

    for r in 0..ROWS {
        let rx_sc = sc_diff_0[r];
        let v_rx = vdupq_n_s16(rx_sc);
        let rx_lt_m20 = vcltq_s16(v_rx, v_m20);
        let rx_lt_0 = vcltzq_s16(v_rx);
        let row_ptr = mc_diff.data.as_mut_ptr().add(r * STRIDE);

        for blk in 0..ROW_VECS {
            let col_off = blk * 8;
            let v_tx = vld1q_s16(sc_tx_pad.as_ptr().add(col_off));
            let tx_lt_m20 = vcltq_s16(v_tx, v_m20);
            let tx_lt_0 = vcltzq_s16(v_tx);

            let zero_mask = vorrq_u16(
                vorrq_u16(tx_lt_m20, rx_lt_m20),
                vandq_u16(tx_lt_0, rx_lt_0),
            );
            let ptr = row_ptr.add(col_off);
            let v_mc = vld1q_s16(ptr);
            let mut out = vbicq_s16(v_mc, vreinterpretq_s16_u16(zero_mask));
            if blk == ROW_VECS - 1 {
                out = vandq_s16(out, v_tail);
            }
            vst1q_s16(ptr, out);
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn default_onyx_cfg() -> AlgConfig {
        let mut cfg = AlgConfig::for_csot();
        cfg.coor_cal_reduce_level = 0;
        cfg.skip_first_frame_num = 0;
        cfg.edge_filter_level = 0;
        cfg.pred_damping = 0;
        cfg
    }

    #[test]
    fn test_idle_zero_false_touch_filter_noise_and_row_noise() {
        let cfg = default_onyx_cfg();
        let mut state = PreprocessState::new();
        let mut raw = Matrix18x40 { data: [0; ROWS * STRIDE] };

        // Populate idle sub-threshold background noise (-45..+95) across all 18x39 nodes.
        for r in 0..ROWS {
            for c in 0..COLS {
                raw.set(r, c, ((r * 7 + c * 13) % 140) as i16 - 45);
            }
            // Deliberately dirty col 39 padding to verify zeroing.
            raw.data[r * STRIDE + COLS] = 999;
        }
        let sc0 = [0i16; SELF_LEN];
        let sc1 = [0i16; SELF_LEN];

        get_base_delta(&mut state, &cfg, &raw, &sc0, &sc1, 0, false);
        row_noise_diff_filter(&mut state.mc_diff, &state.sc_diff_0, 2, true, false);
        let surviving = filter_noise(&mut state.mc_diff, cfg.filter_noise);

        assert_eq!(surviving, 0, "Idle noise below 100 must yield zero false-touch nodes");
        for r in 0..ROWS {
            assert_eq!(state.mc_diff.data[r * STRIDE + COLS], 0);
            for c in 0..COLS {
                assert_eq!(state.mc_diff.get(r, c), 0);
            }
        }
    }

    #[test]
    fn test_row_noise_diff_filter_suppresses_charger_column_without_killing_finger() {
        let mut mc = Matrix18x40 { data: [0; ROWS * STRIDE] };
        let mut sc0 = [0i16; SELF_LEN];

        // Column 10: charger common-mode noise (~140 on all 18 rows, no SC grounding: sc_tx=5 < 25).
        for r in 0..ROWS {
            mc.set(r, 10, 140);
        }
        sc0[ROWS + 10] = 5;

        // Column 20: real grounded finger (peak 600, sc_tx = 90 >= 25).
        for r in 0..ROWS {
            mc.set(r, 20, 140);
        }
        mc.set(8, 20, 600);
        sc0[ROWS + 20] = 90;

        row_noise_diff_filter(&mut mc, &sc0, 2, true, false);

        // Column 10 should be reduced by rms=140 -> 0.
        for r in 0..ROWS {
            assert_eq!(mc.get(r, 10), 0);
        }
        // Column 20 must remain untouched because sc_tx >= 25.
        assert_eq!(mc.get(8, 20), 600);
    }

    #[test]
    fn test_filter_water_noise_by_sc_kills_droplet_preserves_dry_finger() {
        let mut mc = Matrix18x40 { data: [0; ROWS * STRIDE] };
        let mut sc0 = [0i16; SELF_LEN];

        // Droplet at (4, 12): rx_sc = -25 (< -20) -> must be zeroed.
        mc.set(4, 12, 420);
        sc0[4] = -25;
        sc0[ROWS + 12] = 10;

        // Droplet at (6, 15): both rx_sc < 0 and tx_sc < 0 -> must be zeroed.
        mc.set(6, 15, 380);
        sc0[6] = -5;
        sc0[ROWS + 15] = -3;

        // Real finger at (10, 25): positive SC on both axes -> must survive.
        mc.set(10, 25, 650);
        sc0[10] = 110;
        sc0[ROWS + 25] = 95;

        filter_water_noise_by_sc(&mut mc, &sc0);

        assert_eq!(mc.get(4, 12), 0);
        assert_eq!(mc.get(6, 15), 0);
        assert_eq!(mc.get(10, 25), 650);
    }

    #[test]
    fn test_gaussian_and_iir_exact_truncation() {
        let mut mc = Matrix18x40 { data: [0; ROWS * STRIDE] };
        let mut copy1 = Matrix18x40 { data: [0; ROWS * STRIDE] };
        // Interior node (5, 5) = 200, all 8 neighbors = 100 -> (8*200 + 8*100)/16 = 150.
        for dr in 4..=6 {
            for dc in 4..=6 {
                copy1.set(dr, dc, 100);
                mc.set(dr, dc, 100);
            }
        }
        copy1.set(5, 5, 200);
        mc.set(5, 5, 200);

        global_diff_gaussian_filter(&mut mc, &copy1, 8);
        assert_eq!(mc.get(5, 5), 150);

        // Self-cap 75/25 IIR including negative truncation toward zero:
        // (75 * -3 + 25 * -2) / 100 = -275 / 100 = -2.
        let mut sc_curr = [0i16; SELF_LEN];
        let mut sc_prev = [0i16; SELF_LEN];
        sc_curr[0] = 200;
        sc_prev[0] = 100;
        sc_curr[1] = -3;
        sc_prev[1] = -2;
        sc_diff_iir_filter(&mut sc_curr, &sc_prev);
        assert_eq!(sc_curr[0], 175);
        assert_eq!(sc_curr[1], -2);

        // Delta IIR with alpha = 20: (80 * 100 + 20 * 50) / 100 = 90.
        let mut prev = Matrix18x40 { data: [0; ROWS * STRIDE] };
        mc.set(2, 2, 100);
        prev.set(2, 2, 50);
        delta_iir_filter(&mut mc, &prev, 20);
        assert_eq!(mc.get(2, 2), 90);
    }

    #[test]
    fn test_host_baseline_tracking_and_row_touch_hold_freeze() {
        let mut cfg = default_onyx_cfg();
        cfg.use_diff_frame = false;
        cfg.base_mode = 1;
        let mut state = PreprocessState::new();

        let mut raw = Matrix18x40 { data: [0; ROWS * STRIDE] };
        for r in 0..ROWS {
            for c in 0..COLS {
                raw.set(r, c, 10_000);
            }
        }
        let sc0 = [500i16; SELF_LEN];
        let sc1 = [500i16; SELF_LEN];

        // Frame 0: initialize baseline to 10_000.
        get_base_delta(&mut state, &cfg, &raw, &sc0, &sc1, 0, false);
        assert!(state.mc_base_ready[0]);

        // Frame 1: small drift (+24) on row 2, finger skirt (+300 > mc_peak_thd 220) on row 5.
        raw.set(2, 10, 9_976); // diff = +24
        raw.set(5, 10, 9_700); // diff = +300 -> freezes entire row 5
        raw.set(5, 11, 9_980); // diff = +20 on frozen row 5
        get_base_delta(&mut state, &cfg, &raw, &sc0, &sc1, 0, false);

        let mut stats = FrameStats::zeroed();
        stats.mc_max_pos = 24;
        stats.now_us = 20_000;
        let refreshed = base_compensate(&mut state, &cfg, &raw, &sc0, &sc1, 0, &stats);
        assert!(!refreshed);

        // Row 2 should track downward toward raw (base < 10_000).
        assert!(state.mc_base[0].get(2, 10) < 10_000);
        // Row 5 must remain completely frozen at 10_000.
        assert_eq!(state.mc_base[0].get(5, 10), 10_000);
        assert_eq!(state.mc_base[0].get(5, 11), 10_000);
    }

    #[test]
    fn test_preprocess_frame_fused_diff_and_base_modes() {
        let mut cfg = default_onyx_cfg();
        cfg.use_diff_frame = true;
        cfg.mc_area_thd = 120;
        cfg.mc_neg_area_thd = -80;

        let mut raw_packed = [10i16; ROWS * COLS];
        raw_packed[0] = 450; // pos_area_cnt += 1, max = 450
        raw_packed[ROWS * COLS - 1] = -150; // neg_area_cnt += 1, min = -150 (final lane 38 on row 17)
        raw_packed[3 * COLS + 35] = 200; // pos_area_cnt += 1

        let base = Matrix18x40::new();
        let mut out_raw = Matrix18x40::new();
        let mut out_diff = Matrix18x40::new();
        for r in 0..ROWS {
            out_raw.data[r * STRIDE + COLS] = 777;
            out_diff.data[r * STRIDE + COLS] = 777;
        }

        let stats = preprocess_frame_fused(&raw_packed, &cfg, &base, &mut out_raw, &mut out_diff);
        assert_eq!(stats.max_val, 450);
        assert_eq!(stats.min_val, -150);
        assert_eq!(stats.pos_area_cnt, 2);
        assert_eq!(stats.neg_area_cnt, 1);
        assert_eq!(out_raw.get(0, 0), 450);
        assert_eq!(out_diff.get(ROWS - 1, COLS - 1), -150);
        for r in 0..ROWS {
            assert_eq!(out_raw.data[r * STRIDE + COLS], 0);
            assert_eq!(out_diff.data[r * STRIDE + COLS], 0);
        }

        // Host-baseline mode (use_diff_frame = false): diff = base - raw.
        cfg.use_diff_frame = false;
        let mut mc_base = Matrix18x40::new();
        for r in 0..ROWS {
            for c in 0..COLS {
                mc_base.set(r, c, 1000);
            }
        }
        let mut raw_base = [990i16; ROWS * COLS]; // base - raw = +10
        raw_base[5 * COLS + 12] = 700; // diff = +300 >= 120
        raw_base[17 * COLS + 38] = 1100; // diff = -100 <= -80

        let stats_b =
            preprocess_frame_fused(&raw_base, &cfg, &mc_base, &mut out_raw, &mut out_diff);
        assert_eq!(stats_b.max_val, 300);
        assert_eq!(stats_b.min_val, -100);
        assert_eq!(stats_b.pos_area_cnt, 1);
        assert_eq!(stats_b.neg_area_cnt, 1);
        assert_eq!(out_diff.get(5, 12), 300);
        assert_eq!(out_raw.get(17, 38), -100);
    }
}
