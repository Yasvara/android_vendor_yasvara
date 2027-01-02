// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Open-source `#![no_std]` THP capacitive touch DSP core (`thp_oss_alg`)
//! for SM8735 (POCO F7 / `onyx`, Novatek NT36xxx `18 × 39` mutual-cap panel).
//!
//! Full 6-stage DSP pipeline:
//! 1. `preprocess`: `get_base_delta` → `row_noise_diff_filter` / `base_compensate`
//!    → `water_sts_check` / `filter_water_noise_by_sc` → `global_diff_gaussian_filter`
//!    → `filter_noise`
//! 2. `peak_cluster`: `find_peaks_3x3` → `search_connected_domain` → `check_domain_shape`
//!    → `esd_block_filter` → `point_filter_defer` → `neon_accumulate_centroid` + `mapping_axis`
//! 3. `water_palm`: `palm_process` (suppresses candidates & emits clean Touch-Up on palm)
//! 4. `tracker`: 12-slot Kuhn-Munkres (Hungarian) + down/up debounce + `curve_smooth`
//! 5. `edge_fod`: `report_point_edge_filter` + `fod_check_report`
//! 6. `interpolator`: zero-overshoot 1×–8× PCHIP `AdaptiveInterpolator::push_frame`
//!    + 56-byte `HalReportPoint` emission + `last_timing_ns`.
//!
//! Exports a zero-allocation C FFI (`libthp_oss_alg`) for integration with
//! `thp_oss` / `libtouchreport` host daemons and AOSP `rust_ffi_shared`.

#![cfg_attr(feature = "standalone", no_std)]
#![allow(clippy::missing_safety_doc)]

pub mod edge_fod;
pub mod interpolator;
pub mod modes;
pub mod pacer;
pub mod peak_cluster;
pub mod preprocess;
pub mod tracker;
pub mod types;
pub mod water_palm;

use core::ffi::c_void;
use core::ptr::{self, addr_of, addr_of_mut};
use core::slice;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicUsize, Ordering};

use crate::edge_fod::{EdgeFilterState, FodState};
use crate::interpolator::AdaptiveInterpolator;
use crate::modes::alg_receive_common_data;
use crate::pacer::{PchipPacer, MAX_PACER_SUB_STEPS};
use crate::peak_cluster::{extract_candidates_with_peaks, find_peaks_3x3, point_filter_defer};
use crate::preprocess::{
    base_compensate, filter_noise, filter_water_noise_by_sc, global_diff_gaussian_filter,
    preprocess_frame_fused, row_noise_diff_filter, FrameStats, PreprocessState,
};
use crate::tracker::TrackerState;
use crate::types::{
    AlgConfig, HalReportPoint, Matrix18x40, Peak, TouchCandidate, TrackedFinger, COLS,
    MAX_FINGERS, MAX_PEAKS, MAX_SLOTS, ROWS, SELF_LEN, STRIDE, VENDOR_ID_CSOT,
};
use crate::water_palm::{
    esd_block_filter, palm_process, water_sts_check, BlockCandidate, DomainInfo, PeakInfo,
    WaterPalmState,
};

#[cfg(all(not(test), feature = "standalone"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Static zero-allocation pool size for `thp_oss_alg_create()`.
const MAX_CTX_INSTANCES: usize = 2;

/// Self-contained `#![no_std]` THP algorithm context holding all 6 DSP stages.
pub struct ThpOssAlgContext {
    pub cfg: AlgConfig,
    pub preprocess: PreprocessState,
    pub water_palm: WaterPalmState,
    pub tracker: TrackerState,
    pub edge: EdgeFilterState,
    pub fod: FodState,
    pub interp: AdaptiveInterpolator,
    pub mc_in_buf: Matrix18x40,
    pub diff_pre_gauss: Matrix18x40,
    pub sc_buf: [i16; SELF_LEN],
    pub fingers: [TrackedFinger; MAX_SLOTS],
    pub last_report: [HalReportPoint; MAX_FINGERS],
    pub last_report_count: usize,
    pub last_frame_has_peak: bool,
    pub last_timing_ns: u64,
    pub last_frame_us: u64,
    pub frame_seq: u64,
}

#[cfg(feature = "standalone")]
#[inline]
fn read_timer_start() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let cnt: u64;
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack));
        cnt
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

#[cfg(feature = "standalone")]
#[inline]
fn read_timer_elapsed_ns(start: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let end: u64;
        let freq: u64;
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) end, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
        if freq == 0 {
            0
        } else {
            ((end.saturating_sub(start) as u128 * 1_000_000_000u128) / freq as u128) as u64
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = start;
        0
    }
}

impl ThpOssAlgContext {
    pub const fn new() -> Self {
        Self {
            cfg: AlgConfig::for_tianma(),
            preprocess: PreprocessState::new(),
            water_palm: WaterPalmState::new(),
            tracker: TrackerState::new(),
            edge: EdgeFilterState::new(),
            fod: FodState::new(),
            interp: AdaptiveInterpolator::new(),
            mc_in_buf: Matrix18x40::new(),
            diff_pre_gauss: Matrix18x40::new(),
            sc_buf: [0; SELF_LEN],
            fingers: [TrackedFinger {
                id: 0,
                active: false,
                status: 0,
                x: 0,
                y: 0,
                raw_x: 0,
                raw_y: 0,
                peak_val: 0,
                area: 0,
                border_node_count: 0,
                major: 0,
                minor: 0,
                orientation: 0,
                cov_kappa_milli: 0,
                cov_cos2_phi_milli: 0,
                min_rx: 0,
                max_rx: 0,
                min_tx: 0,
                max_tx: 0,
                hold_frames: 0,
                down_ts_us: 0,
                is_palm: false,
                is_edge: false,
                fod_flag: false,
                suppressed: false,
            }; MAX_SLOTS],
            last_report: [HalReportPoint::empty(); MAX_FINGERS],
            last_report_count: 0,
            last_frame_has_peak: false,
            last_timing_ns: 0,
            last_frame_us: 0,
            frame_seq: 0,
        }
    }

    /// Configures panel profile (`VENDOR_ID_TIANMA = 25` or `VENDOR_ID_CSOT = 5`) and resets state.
    pub fn configure(&mut self, panel_vendor_id: u32) {
        self.cfg = if panel_vendor_id == VENDOR_ID_CSOT {
            AlgConfig::for_csot()
        } else {
            AlgConfig::for_tianma()
        };
        self.preprocess = PreprocessState::new();
        self.water_palm = WaterPalmState::new();
        self.tracker.reset();
        self.tracker.set_profile(self.cfg.touch_profile());
        self.edge.reset(&self.cfg);
        self.fod.reset();
        self.interp.reset();
        self.interp.set_target_hz(self.cfg.interp_target_hz);
        self.interp.set_damping(self.cfg.pred_damping);
        self.mc_in_buf.zero();
        self.diff_pre_gauss.zero();
        self.sc_buf = [0; SELF_LEN];
        self.fingers = [TrackedFinger::default(); MAX_SLOTS];
        self.last_report = [HalReportPoint::empty(); MAX_FINGERS];
        self.last_report_count = 0;
        self.last_frame_has_peak = false;
        self.last_timing_ns = 0;
        self.last_frame_us = 0;
        self.frame_seq = 0;
    }

    /// Dispatches stock Xiaomi THP modes and Yasvara custom modes (`20000..=20002`).
    pub fn set_mode(&mut self, mode: i32, value: i32) -> i32 {
        let res = alg_receive_common_data(
            &mut self.cfg,
            &mut self.edge,
            &mut self.interp,
            mode,
            value,
        );
        if res.status < 0 {
            res.status
        } else {
            if mode == modes::MODE_YAS_TOUCH_PROFILE {
                self.tracker.set_profile(self.cfg.touch_profile());
            }
            if res.forward_to_ic {
                1
            } else {
                0
            }
        }
    }

    /// Checks whether a candidate overlaps any currently active tracked slot bounding box.
    fn overlaps_active_slot(&self, cand: &TouchCandidate) -> bool {
        for si in 0..MAX_SLOTS {
            if (self.tracker.active_mask & (1u16 << si)) == 0 {
                continue;
            }
            let s = &self.tracker.slots[si];
            if cand.min_rx <= s.max_rx.saturating_add(1)
                && cand.max_rx.saturating_add(1) >= s.min_rx
                && cand.min_tx <= s.max_tx.saturating_add(1)
                && cand.max_tx.saturating_add(1) >= s.min_tx
            {
                return true;
            }
        }
        false
    }

    /// Processes one `18 × 39` mutual-cap + `57` self-cap frame through all 6 DSP stages:
    /// 1. `preprocess` (baseline delta, row noise, water check + SC water zeroing, Gaussian, noise floor)
    /// 2. `peak_cluster` (NEON 3×3 peaks, 8-connected BFS, 4-axis 2-finger split, ESD block filter,
    ///    `point_filter_defer`, NEON centroid halo + `mapping_axis` + PCA ellipse)
    /// 3. `water_palm::palm_process` (large-area palm suppression + clean Touch-Up across all active slots)
    /// 4. `tracker` (12-slot Kuhn-Munkres Hungarian + down/up debounce + `curve_smooth`)
    /// 5. `edge_fod` (`report_point_edge_filter` + `fod_check_report`)
    /// 6. `interpolator` (`AdaptiveInterpolator::push_frame`) + `HalReportPoint` output + `last_timing_ns`.
    #[inline]
    pub fn process_frame(
        &mut self,
        mc_raw: &[i16],
        sc_raw: &[i16],
        now_us: u64,
        is_resume_aod: bool,
        out_points: &mut [HalReportPoint; MAX_FINGERS],
    ) -> (usize, i32, bool) {
        self.process_frame_with_status(mc_raw, sc_raw, now_us, is_resume_aod, 0, out_points)
    }

    pub fn process_frame_with_status(
        &mut self,
        mc_raw: &[i16],
        sc_raw: &[i16],
        now_us: u64,
        is_resume_aod: bool,
        ic_noise_status: u16,
        out_points: &mut [HalReportPoint; MAX_FINGERS],
    ) -> (usize, i32, bool) {
        #[cfg(not(feature = "standalone"))]
        let t_std_start = std::time::Instant::now();
        #[cfg(feature = "standalone")]
        let t_hw_start = read_timer_start();

        self.frame_seq = self.frame_seq.saturating_add(1);
        self.sc_buf = [0; SELF_LEN];
        let sc_n = sc_raw.len().min(SELF_LEN);
        if sc_n > 0 {
            self.sc_buf[..sc_n].copy_from_slice(&sc_raw[..sc_n]);
        }

        // =====================================================================
        // Stage 1: Preprocess (fused unpack + baseline delta + min/max/area,
        //          row noise, water, noise, Gauss)
        // =====================================================================
        self.preprocess.base_refreshed_this_frame = false;
        if self.cfg.use_diff_frame {
            self.preprocess.sc_diff_0.copy_from_slice(&self.sc_buf);
            self.preprocess.sc_diff_1.copy_from_slice(&self.sc_buf);
        } else {
            if !self.preprocess.mc_base_ready[0] {
                if self.cfg.base_mode == 3 {
                    for r in 0..ROWS {
                        let row_off = r * STRIDE;
                        for c in 0..COLS {
                            self.preprocess.mc_base[0].data[row_off + c] = 10_000;
                        }
                        self.preprocess.mc_base[0].data[row_off + COLS] = 0;
                    }
                    self.preprocess.sc_base_0[0].fill(10_000);
                    self.preprocess.sc_base_1[0].fill(10_000);
                } else {
                    self.preprocess.mc_base[0].load_from_packed(mc_raw);
                    self.preprocess.sc_base_0[0].copy_from_slice(&self.sc_buf);
                    self.preprocess.sc_base_1[0].copy_from_slice(&self.sc_buf);
                }
                self.preprocess.mc_base_ready[0] = true;
            }
            for i in 0..SELF_LEN {
                self.preprocess.sc_diff_0[i] =
                    self.preprocess.sc_base_0[0][i].wrapping_sub(self.sc_buf[i]);
                self.preprocess.sc_diff_1[i] =
                    self.preprocess.sc_base_1[0][i].wrapping_sub(self.sc_buf[i]);
            }
        }

        let fused_stats = preprocess_frame_fused(
            mc_raw,
            &self.cfg,
            &self.preprocess.mc_base[0],
            &mut self.preprocess.mc_diff_raw,
            &mut self.preprocess.mc_diff,
        );
        self.preprocess
            .mc_diff_copy1
            .data
            .copy_from_slice(&self.preprocess.mc_diff_raw.data);

        row_noise_diff_filter(
            &mut self.preprocess.mc_diff,
            &self.preprocess.sc_diff_0,
            ic_noise_status,
            sc_n >= SELF_LEN,
            self.water_palm.water_mode,
        );

        let mc_frame_max = if fused_stats.max_val == i32::MIN {
            0
        } else {
            fused_stats.max_val
        };
        let mc_frame_min = if fused_stats.max_val == i32::MIN {
            0
        } else {
            fused_stats.min_val
        };
        let mc_pos_area_cnt = fused_stats.pos_area_cnt;
        let mc_neg_area_cnt = fused_stats.neg_area_cnt;

        if !self.cfg.use_diff_frame && self.cfg.base_mode != 0 {
            self.mc_in_buf.load_from_packed(mc_raw);
            let mut stats = FrameStats::zeroed();
            stats.now_us = now_us;
            stats.mc_max_pos = mc_frame_max;
            stats.mc_min_neg = mc_frame_min;
            stats.touch_down = self.tracker.active_mask != 0;
            stats.water_mode = self.water_palm.water_mode;
            stats.mc_valid_peak_num = self.tracker.last_finger_cnt as u32;
            base_compensate(
                &mut self.preprocess,
                &self.cfg,
                &self.mc_in_buf,
                &self.sc_buf,
                &self.sc_buf,
                0,
                &stats,
            );
        }

        // Pre-scan peaks for wet-screen detection (`water_sts_check`); reused directly
        // by `extract_candidates_with_peaks` in dry mode so `find_peaks_3x3` runs once.
        let mut pre_peaks = [Peak::default(); MAX_PEAKS];
        let (pre_peak_cnt, pre_frame_max) = find_peaks_3x3(
            &self.preprocess.mc_diff,
            &self.cfg,
            &self.tracker.hold_hysteresis,
            &mut pre_peaks,
        );
        let mut water_peaks = [PeakInfo::empty(); MAX_PEAKS];
        for i in 0..pre_peak_cnt {
            water_peaks[i] = PeakInfo {
                row: pre_peaks[i].rx,
                col: pre_peaks[i].tx,
                val: pre_peaks[i].val,
                valid: true,
            };
        }
        let water_res = water_sts_check(
            &mut self.water_palm,
            &self.cfg,
            &self.preprocess.mc_diff_copy1,
            &self.preprocess.sc_diff_0,
            &mut water_peaks[..pre_peak_cnt],
            mc_frame_max,
            mc_frame_min,
            ic_noise_status,
            false,
        );
        if water_res.water_mode {
            filter_water_noise_by_sc(&mut self.preprocess.mc_diff, &self.preprocess.sc_diff_0);
        }

        // Gate Gaussian smoothing strictly to wet mode (`!glove_mode`), matching stock
        // `decompiled_libtouchreport_alg.c:20801`, so dry edge & light fingertip peaks
        // are not attenuated by 30-50%.
        if water_res.water_mode && !self.cfg.glove_mode {
            self.diff_pre_gauss
                .data
                .copy_from_slice(&self.preprocess.mc_diff.data);
            global_diff_gaussian_filter(
                &mut self.preprocess.mc_diff,
                &self.diff_pre_gauss,
                self.cfg.gaussian_kernel_core,
            );
        }

        filter_noise(&mut self.preprocess.mc_diff, self.cfg.filter_noise);

        // =====================================================================
        // Stage 2: Peak Cluster (NEON 3×3, BFS, 4-axis split, ESD, defer, PCA)
        // =====================================================================
        let mut candidates = [TouchCandidate::default(); MAX_SLOTS];
        let pre_peaks_opt = if !water_res.water_mode {
            Some((&pre_peaks[..pre_peak_cnt], pre_frame_max))
        } else {
            None
        };
        let (cand_cnt, frame_max_filt) = extract_candidates_with_peaks(
            &self.preprocess.mc_diff,
            &self.preprocess.mc_diff_raw,
            &self.cfg,
            &self.tracker.hold_hysteresis,
            pre_peaks_opt,
            &mut candidates,
        );

        // Populate previous-frame peak diff for the approaching-finger fast path in tracker.
        for c in candidates.iter_mut().take(cand_cnt) {
            c.prev_peak_diff = self
                .preprocess
                .mc_diff_prev
                .get(c.peak_rx as usize, c.peak_tx as usize) as i32;
        }

        // Panel-specific ESD ghost-block rejection (Tianma vs CSOT).
        if cand_cnt > 1 {
            let mut blocks = [BlockCandidate::empty(); MAX_SLOTS];
            for i in 0..cand_cnt {
                let c = &candidates[i];
                blocks[i] = BlockCandidate {
                    peak_x: c.peak_tx,
                    peak_y: c.peak_rx,
                    peak_val: c.peak_val.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                    raw_node_val: self
                        .preprocess
                        .mc_diff_raw
                        .get(c.peak_rx as usize, c.peak_tx as usize),
                    area: c.area.clamp(0, u16::MAX as i32) as u16,
                    is_new_down: !self.overlaps_active_slot(c),
                    active: c.valid,
                    defer_frames: 0,
                };
            }
            esd_block_filter(
                &self.cfg,
                &mut blocks[..cand_cnt],
                self.tracker.last_finger_cnt,
            );
            for i in 0..cand_cnt {
                if !blocks[i].active {
                    candidates[i].valid = false;
                }
            }
        }

        // Small/thin newly-landed domain deferral (`point_filter_defer`).
        // Never permanently starve a standalone single-finger (`cand_cnt == 1`) or edge touch.
        if cand_cnt > 1 {
            for i in 0..cand_cnt {
                if candidates[i].valid
                    && !candidates[i].is_edge
                    && !self.overlaps_active_slot(&candidates[i])
                    && point_filter_defer(
                        &self.preprocess.mc_diff_raw,
                        &candidates[i],
                        &self.cfg,
                        frame_max_filt,
                    )
                {
                    candidates[i].valid = false;
                }
            }
        }

        // =====================================================================
        // Stage 3: Palm Process (suppress & force clean Touch-Up on palm)
        // =====================================================================
        let mut palm_peaks = [PeakInfo::empty(); MAX_PEAKS];
        let mut palm_peak_cnt = 0usize;
        let mut palm_domains = [DomainInfo::empty(); MAX_SLOTS];
        let mut palm_dom_cnt = 0usize;

        for i in 0..cand_cnt {
            let c = &candidates[i];
            if !c.valid {
                continue;
            }
            if palm_peak_cnt < MAX_PEAKS {
                palm_peaks[palm_peak_cnt] = PeakInfo {
                    row: c.peak_rx,
                    col: c.peak_tx,
                    val: c.peak_val.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                    valid: true,
                };
                palm_peak_cnt += 1;
            }
            if palm_dom_cnt < MAX_SLOTS {
                palm_domains[palm_dom_cnt] = DomainInfo {
                    x_min: c.min_tx,
                    x_max: c.max_tx,
                    y_min: c.min_rx,
                    y_max: c.max_rx,
                    area: c.area.clamp(0, u16::MAX as i32) as u16,
                    valid: true,
                };
                palm_dom_cnt += 1;
            }
        }
        // If no valid candidates survived, still feed pre-scan peaks so Trigger A can detect palms.
        if palm_peak_cnt == 0 && pre_peak_cnt > 0 {
            palm_peak_cnt = pre_peak_cnt.min(MAX_PEAKS);
            palm_peaks[..palm_peak_cnt].copy_from_slice(&water_peaks[..palm_peak_cnt]);
        }

        let palm_res = palm_process(
            &mut self.water_palm,
            &self.cfg,
            &self.preprocess.mc_diff_copy1,
            &mut palm_peaks[..palm_peak_cnt],
            &mut palm_domains[..palm_dom_cnt],
            mc_frame_max,
            mc_pos_area_cnt,
            mc_neg_area_cnt,
            self.tracker.active_mask,
            ic_noise_status,
            false,
        );

        let saved_up_confirm = self.tracker.up_confirm_count;
        if palm_res.palm_active {
            for c in &mut candidates[..cand_cnt] {
                c.valid = false;
            }
            if palm_res.release_all_slots {
                // Force immediate clean Touch-Up emission on this exact frame.
                self.tracker.up_confirm_count = 0;
            }
        }

        // =====================================================================
        // Stage 4: Tracker (12-slot Hungarian + debounce + curve_smooth)
        // =====================================================================
        let dt_ms = if self.last_frame_us > 0 && now_us > self.last_frame_us {
            ((now_us - self.last_frame_us) as f32) / 1000.0
        } else {
            4.167
        };
        self.last_frame_us = now_us;

        let mut tracked_out = [TrackedFinger::default(); MAX_FINGERS];
        let tracked_cnt = self.tracker.process_frame(
            &candidates,
            cand_cnt,
            &self.cfg,
            dt_ms,
            now_us,
            &mut tracked_out,
        );
        self.tracker.up_confirm_count = saved_up_confirm;

        self.fingers = [TrackedFinger::default(); MAX_SLOTS];
        for i in 0..tracked_cnt {
            let mut tf = tracked_out[i];
            let sid = tf.id as usize;
            if sid < MAX_SLOTS {
                // Keep `active = true` for UP frames so `edge_fod` and HAL emit `ACTION_UP`.
                tf.active = true;
                self.fingers[sid] = tf;
            }
        }

        // =====================================================================
        // Stage 5: Edge Filter + Optical FOD
        // =====================================================================
        self.edge
            .report_point_edge_filter(&self.cfg, &mut self.fingers, now_us);
        let fod_st = self.fod.fod_check_report(
            &self.cfg,
            &self.preprocess.mc_diff_raw,
            &mut self.fingers,
            is_resume_aod,
        );

        // =====================================================================
        // Stage 6: Interpolator feed + 56-byte HalReportPoint emission + timing
        // =====================================================================
        let mut count = 0usize;
        for pt in out_points.iter_mut() {
            *pt = HalReportPoint::empty();
        }
        for idx in 0..MAX_SLOTS {
            let f = &self.fingers[idx];
            if f.active && !f.suppressed && count < MAX_FINGERS {
                let aod_slot9 = fod_st.aod_slot9_isolated && f.id == 9;
                out_points[count] = f.to_hal_point(aod_slot9);
                count += 1;
            }
        }

        self.last_report = *out_points;
        self.last_report_count = count;
        self.last_frame_has_peak =
            pre_peak_cnt > 0 || cand_cnt > 0 || count > 0 || self.tracker.active_mask != 0;
        self.preprocess
            .mc_diff_prev
            .data
            .copy_from_slice(&self.preprocess.mc_diff_raw.data);
        let bypass = self.interp.push_frame(out_points, count) || fod_st.changed;

        #[cfg(not(feature = "standalone"))]
        {
            self.last_timing_ns = t_std_start.elapsed().as_nanos() as u64;
        }
        #[cfg(feature = "standalone")]
        {
            self.last_timing_ns = read_timer_elapsed_ns(t_hw_start);
        }

        (count, i32::from(fod_st.active), bypass)
    }
}

// Static zero-allocation context pool guarded by atomic slot claims.
static CTX_IN_USE: [AtomicBool; MAX_CTX_INSTANCES] =
    [AtomicBool::new(false), AtomicBool::new(false)];
static mut CTX_POOL: [ThpOssAlgContext; MAX_CTX_INSTANCES] =
    [ThpOssAlgContext::new(), ThpOssAlgContext::new()];

#[no_mangle]
pub unsafe extern "C" fn thp_oss_alg_create() -> *mut ThpOssAlgContext {
    for idx in 0..MAX_CTX_INSTANCES {
        if CTX_IN_USE[idx]
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let ptr = addr_of_mut!(CTX_POOL[idx]);
            (*ptr).configure(types::VENDOR_ID_TIANMA);
            return ptr;
        }
    }
    core::ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn thp_oss_alg_destroy(ctx: *mut ThpOssAlgContext) {
    if ctx.is_null() {
        return;
    }
    for idx in 0..MAX_CTX_INSTANCES {
        if core::ptr::eq(ctx, addr_of_mut!(CTX_POOL[idx])) {
            CTX_IN_USE[idx].store(false, Ordering::Release);
            return;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn thp_oss_alg_configure(
    ctx: *mut ThpOssAlgContext,
    panel_vendor_id: u32,
) -> i32 {
    let Some(c) = ctx.as_mut() else {
        return -22;
    };
    c.configure(panel_vendor_id);
    0
}

#[no_mangle]
pub unsafe extern "C" fn thp_oss_alg_set_mode(
    ctx: *mut ThpOssAlgContext,
    mode: i32,
    value: i32,
) -> i32 {
    let Some(c) = ctx.as_mut() else {
        return -22;
    };
    c.set_mode(mode, value)
}

#[no_mangle]
pub unsafe extern "C" fn thp_oss_alg_process_frame(
    ctx: *mut ThpOssAlgContext,
    mc_raw_18x39: *const i16,
    mc_len: usize,
    sc_raw_57: *const i16,
    sc_len: usize,
    now_us: u64,
    is_resume_aod: u32,
    out_points: *mut HalReportPoint,
    max_out: usize,
    out_fod_status: *mut i32,
    out_bypass_interp: *mut i32,
) -> i32 {
    let Some(c) = ctx.as_mut() else {
        return -22;
    };
    if mc_raw_18x39.is_null() || mc_len < ROWS * COLS || out_points.is_null() || max_out == 0 {
        return -22;
    }
    let mc = slice::from_raw_parts(mc_raw_18x39, mc_len);
    let sc = if sc_raw_57.is_null() || sc_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(sc_raw_57, sc_len)
    };

    let mut local_out = [HalReportPoint::empty(); MAX_FINGERS];
    let (count, fod_active, bypass) =
        c.process_frame(mc, sc, now_us, is_resume_aod != 0, &mut local_out);

    let to_copy = count.min(max_out).min(MAX_FINGERS);
    let dst = slice::from_raw_parts_mut(out_points, to_copy);
    dst.copy_from_slice(&local_out[..to_copy]);

    if let Some(fod_ptr) = out_fod_status.as_mut() {
        *fod_ptr = fod_active;
    }
    if let Some(byp_ptr) = out_bypass_interp.as_mut() {
        *byp_ptr = i32::from(bypass);
    }
    to_copy as i32
}

#[no_mangle]
pub unsafe extern "C" fn thp_oss_alg_interpolate_step(
    ctx: *const ThpOssAlgContext,
    sub_step: u32,
    out_points: *mut HalReportPoint,
    max_out: usize,
) -> i32 {
    let Some(c) = ctx.as_ref() else {
        return -22;
    };
    if out_points.is_null() || max_out == 0 {
        return -22;
    }
    let mut local_out = [HalReportPoint::empty(); MAX_FINGERS];
    let count = c.interp.eval_step(sub_step, &mut local_out);
    let to_copy = count.min(max_out).min(MAX_FINGERS);
    let dst = slice::from_raw_parts_mut(out_points, to_copy);
    dst.copy_from_slice(&local_out[..to_copy]);
    to_copy as i32
}

#[no_mangle]
pub unsafe extern "C" fn thp_oss_alg_last_timing_ns(ctx: *const ThpOssAlgContext) -> u64 {
    match ctx.as_ref() {
        Some(c) => c.last_timing_ns,
        None => 0,
    }
}

// ============================================================================
// Stock-Compatible `register_alg_module` C ABI Bridge (`thp_oss_abi.h`)
// ============================================================================

const THP_CMD_SET_CUR_VALUE: u8 = 0;
const THP_CMD_GET_CUR_VALUE: u8 = 1;
const THP_CMD_GET_MAX_VALUE: u8 = 4;
const THP_CMD_RESET_MODE: u8 = 6;
const THP_CMD_SET_LONG_VALUE: u8 = 7;

// Offsets inside stock packed `0x510`-byte `thp_decoded_frame_t`.
// `spi_hdr[0x40]` lives at `+0x3C..+0x7B`, so `spi_hdr[0x38]` (`frame_type`) is at `+0x3C + 0x38 = 0x74`.
const DECODED_FRAME_TS_SEC_OFF: usize = 0x24;
const DECODED_FRAME_TS_NSEC_OFF: usize = 0x2C;
const DECODED_FRAME_TYPE_OFF: usize = 0x74;
const DECODED_FRAME_STATUS_LEN_OFF: usize = 0x77;
const DECODED_FRAME_MUTUAL_PTR_OFF: usize = 0x7C;
const DECODED_FRAME_SELF_PTR_OFF: usize = 0x84;
const DECODED_FRAME_STATUS_PTR_OFF: usize = 0x94;

/// Normal capacitive touch frame type in `spi_hdr[0x38]` (populates both mutual-cap and self-cap).
const DECODED_FRAME_TYPE_NORMAL_TOUCH: u8 = 0x01;
/// `send_to_driver` command ID (`1`) for `THP_LOCK_SCAN_MODE` (`0` = ACTIVE `op_mode=1`, `1` = IDLE `op_mode=2`).
const DRIVER_CMD_LOCK_SCAN_MODE: i32 = 1;
/// `send_to_driver` command ID (`9`) writing `/sys/class/touch/touch_dev/touch_finger_status`.
const DRIVER_CMD_FOD_STATUS: i32 = 9;

const SCAN_MODE_UNKNOWN: u8 = 0;
const SCAN_MODE_ACTIVE: u8 = 1;
const SCAN_MODE_IDLE: u8 = 2;

/// Mirrors `common_data_t` (1032 bytes / `0x408`) in `thp_oss_abi.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ThpCommonData {
    pub touch_id: i8,
    pub cmd: u8,
    pub mode: u16,
    pub data_len: u16,
    pub reserved_pad: u16,
    pub data_buf: [i32; 256],
}
const _: () = assert!(core::mem::size_of::<ThpCommonData>() == 0x408);

/// Mirrors `thp_config_ops_t` in `thp_oss_abi.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ThpConfigOps {
    pub reserved_00: *mut c_void,
    pub get_int: Option<unsafe extern "C" fn(*const c_void, *const u8, i32) -> i32>,
    pub get_int_array:
        Option<unsafe extern "C" fn(*const c_void, *const u8, *mut i32, *mut i32) -> i32>,
    pub get_string:
        Option<unsafe extern "C" fn(*const c_void, *const u8, *mut u8, usize, *const u8) -> i32>,
}

/// Mirrors `thp_alg_callback_t` (144 bytes / `0x90`) in `thp_oss_abi.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ThpAlgCallback {
    pub report_point: Option<unsafe extern "C" fn(*const HalReportPoint, i32)>,
    pub send_to_driver: Option<unsafe extern "C" fn(i32, *const c_void, i32) -> i32>,
    pub log_alg: *const c_void,
    pub register_timer: Option<unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32>,
    pub create_thread:
        Option<unsafe extern "C" fn(*const u8, *mut c_void, *mut c_void, i32) -> *mut c_void>,
    pub all_log_set_level: Option<unsafe extern "C" fn()>,
    pub send_socket_data: Option<unsafe extern "C" fn(i32, *const c_void) -> i32>,
    pub update_mqs_data: Option<unsafe extern "C" fn(*mut c_void, i32) -> i32>,
    pub process_sensor_frame: Option<unsafe extern "C" fn(*const c_void) -> i32>,
    pub sensor_notify_event: Option<unsafe extern "C" fn(u32, u32)>,
    pub sensor_smooth_predict: Option<unsafe extern "C" fn(*const f32, *mut i32)>,
    pub get_utils: Option<unsafe extern "C" fn() -> *mut c_void>,
    pub check_cnt_infor: Option<unsafe extern "C" fn(u8, *const c_void)>,
    pub hot_area_strategy_check: Option<unsafe extern "C" fn(*mut c_void, u32) -> i32>,
    pub update_hot_area_param: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub save_log_0: Option<unsafe extern "C" fn(*const u8, i32)>,
    pub save_log_1: Option<unsafe extern "C" fn(*mut c_void)>,
    pub instance_idx: u8,
    pub pad_89: [u8; 7],
}
const _: () = assert!(core::mem::size_of::<ThpAlgCallback>() == 0x90);

impl ThpAlgCallback {
    pub const fn zeroed() -> Self {
        Self {
            report_point: None,
            send_to_driver: None,
            log_alg: ptr::null(),
            register_timer: None,
            create_thread: None,
            all_log_set_level: None,
            send_socket_data: None,
            update_mqs_data: None,
            process_sensor_frame: None,
            sensor_notify_event: None,
            sensor_smooth_predict: None,
            get_utils: None,
            check_cnt_infor: None,
            hot_area_strategy_check: None,
            update_hot_area_param: None,
            save_log_0: None,
            save_log_1: None,
            instance_idx: 0,
            pad_89: [0; 7],
        }
    }
}

/// Mirrors `thp_module_ops_t` (240 bytes / `0xF0`) in `thp_oss_abi.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ThpModuleOps {
    pub name: [u8; 32],
    pub initialized: u8,
    pub pad_21: [u8; 7],
    pub init: Option<unsafe extern "C" fn(u8) -> i32>,
    pub exit_fn: Option<unsafe extern "C" fn() -> i32>,
    pub set_power_state: Option<unsafe extern "C" fn(*mut c_void, i32) -> i32>,
    pub reserved_40: *mut c_void,
    pub suspend_resume: Option<unsafe extern "C" fn(u32) -> i32>,
    pub receive_common_data: Option<unsafe extern "C" fn(*mut ThpCommonData, *mut i32) -> i32>,
    pub update_frame_data: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub update_diff_data: Option<unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32>,
    pub process_aux: Option<unsafe extern "C" fn(*const c_void) -> i32>,
    pub parse_config: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *mut c_void,
            *mut c_void,
            i32,
            u32,
            u32,
            u16,
            u16,
        ) -> i32,
    >,
    pub report_point: Option<unsafe extern "C" fn(*const HalReportPoint, i32) -> i32>,
    pub get_version: Option<unsafe extern "C" fn() -> *const u8>,
    pub send_to_driver: Option<unsafe extern "C" fn(i32, *const c_void, i32) -> i32>,
    pub get_dump_data:
        Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut u32, u32) -> i32>,
    pub send_dump_data: Option<unsafe extern "C" fn(*const c_void, u64, u64, i64, u32) -> i64>,
    pub reserved_a0: *mut c_void,
    pub update_hot_area_param: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub hot_area_strategy_check: Option<unsafe extern "C" fn(*mut c_void, u32) -> i32>,
    pub get_frame_data: Option<unsafe extern "C" fn(*mut *mut c_void, *mut *mut c_void) -> i32>,
    pub register_timer: Option<unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32>,
    pub create_thread:
        Option<unsafe extern "C" fn(*const u8, *mut c_void, *mut c_void, i32) -> *mut c_void>,
    pub save_log_0: Option<unsafe extern "C" fn(*const u8, i32)>,
    pub save_log_1: Option<unsafe extern "C" fn(*mut c_void)>,
    pub update_mqs_data: Option<unsafe extern "C" fn(*mut c_void, i32) -> i32>,
    pub get_utils: Option<unsafe extern "C" fn() -> *mut c_void>,
}
const _: () = assert!(core::mem::size_of::<ThpModuleOps>() == 0xF0);

// ============================================================================
// Lock-Free MPSC Mode Queue, Atomic GET Mirror, and Pending Suspend Slot
// ============================================================================

const CMD_QUEUE_CAP: usize = 32;
const CMD_QUEUE_MASK: usize = CMD_QUEUE_CAP - 1;

struct ModeCmdSlot {
    seq: AtomicUsize,
    mode: AtomicI32,
    value: AtomicI32,
}

impl ModeCmdSlot {
    const fn new(seq: usize) -> Self {
        Self {
            seq: AtomicUsize::new(seq),
            mode: AtomicI32::new(0),
            value: AtomicI32::new(0),
        }
    }
}

/// Fixed-size bounded lock-free MPSC ring (Vyukov) transferring mode commands
/// from Binder/socket threads to the RT touch thread.
struct ModeCmdQueue {
    head: AtomicUsize,
    tail: AtomicUsize,
    slots: [ModeCmdSlot; CMD_QUEUE_CAP],
}

impl ModeCmdQueue {
    const fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: [
                ModeCmdSlot::new(0),
                ModeCmdSlot::new(1),
                ModeCmdSlot::new(2),
                ModeCmdSlot::new(3),
                ModeCmdSlot::new(4),
                ModeCmdSlot::new(5),
                ModeCmdSlot::new(6),
                ModeCmdSlot::new(7),
                ModeCmdSlot::new(8),
                ModeCmdSlot::new(9),
                ModeCmdSlot::new(10),
                ModeCmdSlot::new(11),
                ModeCmdSlot::new(12),
                ModeCmdSlot::new(13),
                ModeCmdSlot::new(14),
                ModeCmdSlot::new(15),
                ModeCmdSlot::new(16),
                ModeCmdSlot::new(17),
                ModeCmdSlot::new(18),
                ModeCmdSlot::new(19),
                ModeCmdSlot::new(20),
                ModeCmdSlot::new(21),
                ModeCmdSlot::new(22),
                ModeCmdSlot::new(23),
                ModeCmdSlot::new(24),
                ModeCmdSlot::new(25),
                ModeCmdSlot::new(26),
                ModeCmdSlot::new(27),
                ModeCmdSlot::new(28),
                ModeCmdSlot::new(29),
                ModeCmdSlot::new(30),
                ModeCmdSlot::new(31),
            ],
        }
    }

    fn reset(&self) {
        self.head.store(0, Ordering::Release);
        self.tail.store(0, Ordering::Release);
        for (i, slot) in self.slots.iter().enumerate() {
            slot.seq.store(i, Ordering::Release);
        }
    }

    fn push(&self, mode: i32, value: i32) -> bool {
        loop {
            let pos = self.head.load(Ordering::Relaxed);
            let slot = &self.slots[pos & CMD_QUEUE_MASK];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos) as isize;
            if diff == 0 {
                if self
                    .head
                    .compare_exchange_weak(
                        pos,
                        pos.wrapping_add(1),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    slot.mode.store(mode, Ordering::Relaxed);
                    slot.value.store(value, Ordering::Relaxed);
                    slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                    return true;
                }
            } else if diff < 0 {
                return false;
            } else {
                core::hint::spin_loop();
            }
        }
    }

    fn pop(&self) -> Option<(i32, i32)> {
        let pos = self.tail.load(Ordering::Relaxed);
        let slot = &self.slots[pos & CMD_QUEUE_MASK];
        let seq = slot.seq.load(Ordering::Acquire);
        let diff = seq.wrapping_sub(pos.wrapping_add(1)) as isize;
        if diff == 0 {
            let mode = slot.mode.load(Ordering::Relaxed);
            let value = slot.value.load(Ordering::Relaxed);
            slot.seq
                .store(pos.wrapping_add(CMD_QUEUE_CAP), Ordering::Release);
            self.tail.store(pos.wrapping_add(1), Ordering::Relaxed);
            Some((mode, value))
        } else {
            None
        }
    }
}

/// Lock-free atomic mirrors for `THP_CMD_GET_CUR_VALUE` queries from Binder/socket
/// threads so `&mut ThpOssAlgContext` remains exclusively owned by the RT thread.
struct ModeAtomicMirror {
    game_mode: AtomicI32,
    up_threshold_step: AtomicI32,
    tolerance_level: AtomicI32,
    tap_stability_level: AtomicI32,
    expert_mode: AtomicI32,
    edge_filter_level: AtomicI32,
    panel_orientation: AtomicI32,
    fod_mode: AtomicI32,
    move_jitter_mode: AtomicI32,
    ic_report_rate_hz: AtomicI32,
    vsync_report_enable: AtomicI32,
    hok_mode: AtomicI32,
    interp_target_hz: AtomicI32,
    pred_damping: AtomicI32,
    touch_profile: AtomicI32,
}

impl ModeAtomicMirror {
    const fn new() -> Self {
        Self {
            game_mode: AtomicI32::new(0),
            up_threshold_step: AtomicI32::new(2),
            tolerance_level: AtomicI32::new(1),
            tap_stability_level: AtomicI32::new(1),
            expert_mode: AtomicI32::new(0),
            edge_filter_level: AtomicI32::new(0),
            panel_orientation: AtomicI32::new(0),
            fod_mode: AtomicI32::new(1),
            move_jitter_mode: AtomicI32::new(0),
            ic_report_rate_hz: AtomicI32::new(240),
            vsync_report_enable: AtomicI32::new(0),
            hok_mode: AtomicI32::new(0),
            interp_target_hz: AtomicI32::new(240),
            pred_damping: AtomicI32::new(50),
            touch_profile: AtomicI32::new(0),
        }
    }

    fn sync_from_cfg(&self, cfg: &AlgConfig) {
        self.game_mode
            .store(i32::from(cfg.game_mode), Ordering::Release);
        self.up_threshold_step.store(
            modes::alg_get_common_data(cfg, modes::MODE_UP_THRESHOLD),
            Ordering::Release,
        );
        self.tolerance_level
            .store(cfg.tolerance_level as i32, Ordering::Release);
        self.tap_stability_level
            .store(cfg.tap_stability_level as i32, Ordering::Release);
        self.expert_mode.store(
            modes::alg_get_common_data(cfg, modes::MODE_EXPERT_MODE),
            Ordering::Release,
        );
        self.edge_filter_level
            .store(cfg.edge_filter_level as i32, Ordering::Release);
        self.panel_orientation
            .store(cfg.panel_orientation as i32, Ordering::Release);
        self.fod_mode
            .store(cfg.fod_mode as i32, Ordering::Release);
        self.move_jitter_mode
            .store(cfg.move_jitter_mode as i32, Ordering::Release);
        self.ic_report_rate_hz
            .store(cfg.ic_report_rate_hz, Ordering::Release);
        self.vsync_report_enable
            .store(i32::from(cfg.vsync_report_enable), Ordering::Release);
        self.hok_mode
            .store(i32::from(cfg.hok_mode), Ordering::Release);
        self.interp_target_hz
            .store(cfg.interp_target_hz as i32, Ordering::Release);
        self.pred_damping
            .store(cfg.pred_damping as i32, Ordering::Release);
        self.touch_profile
            .store(cfg.touch_profile() as i32, Ordering::Release);
    }

    fn apply_optimistic(&self, mode: i32, value: i32) {
        match mode {
            modes::MODE_GAME_MODE => {
                let on = value != 0;
                self.game_mode.store(i32::from(on), Ordering::Release);
                if !on {
                    self.expert_mode.store(0, Ordering::Release);
                    self.move_jitter_mode.store(0, Ordering::Release);
                    self.interp_target_hz.store(240, Ordering::Release);
                }
                self.ic_report_rate_hz.store(240, Ordering::Release);
            }
            modes::MODE_UP_THRESHOLD | modes::MODE_FINE_UP_THRESHOLD => {
                self.up_threshold_step
                    .store(value.clamp(0, 4), Ordering::Release);
            }
            modes::MODE_TOLERANCE => {
                self.tolerance_level
                    .store(value.clamp(0, 2), Ordering::Release);
            }
            modes::MODE_FINE_TOLERANCE => {
                self.tolerance_level
                    .store(value.clamp(0, 4), Ordering::Release);
            }
            modes::MODE_TAP_STABILITY => {
                self.tap_stability_level
                    .store(value.clamp(0, 2), Ordering::Release);
            }
            modes::MODE_FINE_TAP_STABILITY => {
                self.tap_stability_level
                    .store(value.clamp(0, 4), Ordering::Release);
            }
            modes::MODE_EXPERT_MODE => {
                self.expert_mode
                    .store(value.clamp(0, 3), Ordering::Release);
            }
            modes::MODE_EDGE_FILTER
            | modes::MODE_EDGE_FILTER_ALIAS
            | modes::MODE_FINE_EDGE_FILTER => {
                self.edge_filter_level
                    .store(value.clamp(0, 3), Ordering::Release);
            }
            modes::MODE_PANEL_ORIENTATION => {
                self.panel_orientation.store(value & 3, Ordering::Release);
            }
            modes::MODE_FOD_ENABLE => {
                self.fod_mode.store(value.clamp(0, 3), Ordering::Release);
            }
            modes::MODE_MOVE_JITTER => {
                self.move_jitter_mode.store(0, Ordering::Release);
            }
            modes::MODE_SUPER_REPORT => {
                let on = value != 0;
                let cur = self.interp_target_hz.load(Ordering::Acquire);
                if on && cur < 480 {
                    self.interp_target_hz.store(480, Ordering::Release);
                } else if !on && cur == 480 {
                    self.interp_target_hz.store(240, Ordering::Release);
                }
            }
            modes::MODE_REPORT_RATE_HZ => {
                // Hardware IC scan rate stays locked at 240 Hz.
                self.ic_report_rate_hz.store(240, Ordering::Release);
            }
            modes::MODE_VSYNC_REPORT => {
                self.vsync_report_enable.store(0, Ordering::Release);
            }
            modes::MODE_HONOR_OF_KINGS => {
                self.hok_mode
                    .store(i32::from(value != 0), Ordering::Release);
            }
            modes::MODE_YAS_INTERP_TARGET_HZ => {
                let hz = if value == 0 { 240 } else { value };
                self.interp_target_hz.store(hz, Ordering::Release);
            }
            modes::MODE_YAS_PRED_DAMPING => {
                self.pred_damping.store(50, Ordering::Release);
            }
            modes::MODE_YAS_TOUCH_PROFILE => {
                self.touch_profile.store(0, Ordering::Release);
            }
            _ => {}
        }
    }

    fn get(&self, mode: i32) -> i32 {
        match mode {
            modes::MODE_GAME_MODE => self.game_mode.load(Ordering::Acquire),
            modes::MODE_UP_THRESHOLD | modes::MODE_FINE_UP_THRESHOLD => {
                self.up_threshold_step.load(Ordering::Acquire)
            }
            modes::MODE_TOLERANCE | modes::MODE_FINE_TOLERANCE => {
                self.tolerance_level.load(Ordering::Acquire)
            }
            modes::MODE_TAP_STABILITY | modes::MODE_FINE_TAP_STABILITY => {
                self.tap_stability_level.load(Ordering::Acquire)
            }
            modes::MODE_EXPERT_MODE => self.expert_mode.load(Ordering::Acquire),
            modes::MODE_EDGE_FILTER
            | modes::MODE_EDGE_FILTER_ALIAS
            | modes::MODE_FINE_EDGE_FILTER => self.edge_filter_level.load(Ordering::Acquire),
            modes::MODE_PANEL_ORIENTATION => self.panel_orientation.load(Ordering::Acquire),
            modes::MODE_FOD_ENABLE => self.fod_mode.load(Ordering::Acquire),
            modes::MODE_MOVE_JITTER => self.move_jitter_mode.load(Ordering::Acquire),
            modes::MODE_REPORT_RATE_HZ => self
                .interp_target_hz
                .load(Ordering::Acquire)
                .max(self.ic_report_rate_hz.load(Ordering::Acquire))
                .max(240),
            modes::MODE_VSYNC_REPORT => self.vsync_report_enable.load(Ordering::Acquire),
            modes::MODE_HONOR_OF_KINGS => self.hok_mode.load(Ordering::Acquire),
            modes::MODE_YAS_INTERP_TARGET_HZ => self.interp_target_hz.load(Ordering::Acquire),
            modes::MODE_YAS_PRED_DAMPING => self.pred_damping.load(Ordering::Acquire),
            modes::MODE_YAS_TOUCH_PROFILE => self.touch_profile.load(Ordering::Acquire),
            _ => 0,
        }
    }
}

const PENDING_SUSPEND_NONE: u8 = 0;
const PENDING_SUSPEND_RESUME: u8 = 1;
const PENDING_SUSPEND_SUSPEND: u8 = 2;

static MODE_CMD_QUEUE: ModeCmdQueue = ModeCmdQueue::new();
static MODE_MIRROR: ModeAtomicMirror = ModeAtomicMirror::new();
static PENDING_SUSPEND: AtomicU8 = AtomicU8::new(PENDING_SUSPEND_NONE);
static PACER: PchipPacer = PchipPacer::new();

struct AlgModuleBridgeState {
    cb: ThpAlgCallback,
    ctx: *mut ThpOssAlgContext,
    last_frame_ptr: *mut c_void,
    is_suspended: bool,
    is_resume_aod: bool,
    aod_slot9_latched: bool,
    prev_fod_status: i32,
    scan_mode_state: u8,
    last_active_ts_us: u64,
}

static mut ALG_BRIDGE: AlgModuleBridgeState = AlgModuleBridgeState {
    cb: ThpAlgCallback::zeroed(),
    ctx: ptr::null_mut(),
    last_frame_ptr: ptr::null_mut(),
    is_suspended: false,
    is_resume_aod: false,
    aod_slot9_latched: false,
    prev_fod_status: 0,
    scan_mode_state: SCAN_MODE_UNKNOWN,
    last_active_ts_us: 0,
};

const ALG_MODULE_NAME: [u8; 32] = *b"thp_oss_alg\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
const ALG_VERSION_CSTR: &[u8] = b"alg-oss-0.1.0\0";
const CFG_KEY_VENDOR_ID: &[u8] = b"project_infor.project_vendor_id\0";

static mut ALG_MODULE_OPS: ThpModuleOps = ThpModuleOps {
    name: ALG_MODULE_NAME,
    initialized: 0,
    pad_21: [0; 7],
    init: Some(alg_mod_init),
    exit_fn: Some(alg_mod_exit),
    set_power_state: None,
    reserved_40: ptr::null_mut(),
    suspend_resume: Some(alg_mod_suspend_resume),
    receive_common_data: Some(alg_mod_receive_common_data),
    update_frame_data: Some(alg_mod_update_frame_data),
    update_diff_data: Some(alg_mod_update_diff_data),
    process_aux: None,
    parse_config: Some(alg_mod_parse_config),
    report_point: None,
    get_version: Some(alg_mod_get_version),
    send_to_driver: None,
    get_dump_data: None,
    send_dump_data: None,
    reserved_a0: ptr::null_mut(),
    update_hot_area_param: None,
    hot_area_strategy_check: None,
    get_frame_data: None,
    register_timer: None,
    create_thread: None,
    save_log_0: None,
    save_log_1: None,
    update_mqs_data: None,
    get_utils: None,
};

unsafe fn ensure_bridge_ctx() -> *mut ThpOssAlgContext {
    let st = &mut *addr_of_mut!(ALG_BRIDGE);
    if st.ctx.is_null() {
        st.ctx = thp_oss_alg_create();
        if !st.ctx.is_null() {
            MODE_MIRROR.sync_from_cfg(&(*st.ctx).cfg);
        }
    }
    st.ctx
}

unsafe fn drain_pending_rt_updates(st: &mut AlgModuleBridgeState, ctx: *mut ThpOssAlgContext) {
    let c = &mut *ctx;

    let susp_cmd = PENDING_SUSPEND.swap(PENDING_SUSPEND_NONE, Ordering::AcqRel);
    match susp_cmd {
        PENDING_SUSPEND_SUSPEND => {
            st.is_suspended = true;
            st.is_resume_aod = true;
            st.aod_slot9_latched = false;
            st.scan_mode_state = SCAN_MODE_UNKNOWN;
            st.last_active_ts_us = 0;
            c.tracker.reset();
            c.fod.reset();
            c.interp.reset();
            PACER.cancel();
            if st.prev_fod_status != 0 {
                st.prev_fod_status = 0;
                if let Some(send_fn) = st.cb.send_to_driver {
                    let zero = 0i32;
                    let _ = send_fn(
                        DRIVER_CMD_FOD_STATUS,
                        &zero as *const i32 as *const c_void,
                        core::mem::size_of::<i32>() as i32,
                    );
                }
            }
        }
        PENDING_SUSPEND_RESUME => {
            st.is_suspended = false;
            st.scan_mode_state = SCAN_MODE_UNKNOWN;
            st.last_active_ts_us = 0;
            // Latch AOD Slot 9 isolation across screen wake while the finger is still pressed.
            if !st.aod_slot9_latched {
                st.is_resume_aod = false;
            }
        }
        _ => {}
    }

    let mut applied_any = false;
    while let Some((mode, value)) = MODE_CMD_QUEUE.pop() {
        let _ = c.set_mode(mode, value);
        applied_any = true;
    }
    if applied_any {
        MODE_MIRROR.sync_from_cfg(&c.cfg);
    }
}

unsafe extern "C" fn alg_mod_init(_touch_id: u8) -> i32 {
    let ctx = ensure_bridge_ctx();
    if ctx.is_null() {
        return -12;
    }
    let st = &mut *addr_of_mut!(ALG_BRIDGE);
    st.scan_mode_state = SCAN_MODE_UNKNOWN;
    st.last_active_ts_us = 0;
    MODE_CMD_QUEUE.reset();
    PENDING_SUSPEND.store(PENDING_SUSPEND_NONE, Ordering::Release);
    MODE_MIRROR.sync_from_cfg(&(*ctx).cfg);
    let rc = PACER.start();
    if rc < 0 {
        return rc;
    }
    (*addr_of_mut!(ALG_MODULE_OPS)).initialized = 1;
    0
}

unsafe extern "C" fn alg_mod_exit() -> i32 {
    PACER.stop_and_join();
    MODE_CMD_QUEUE.reset();
    PENDING_SUSPEND.store(PENDING_SUSPEND_NONE, Ordering::Release);

    let st = &mut *addr_of_mut!(ALG_BRIDGE);
    if !st.ctx.is_null() {
        thp_oss_alg_destroy(st.ctx);
        st.ctx = ptr::null_mut();
    }
    st.last_frame_ptr = ptr::null_mut();
    st.is_suspended = false;
    st.is_resume_aod = false;
    st.aod_slot9_latched = false;
    st.prev_fod_status = 0;
    st.scan_mode_state = SCAN_MODE_UNKNOWN;
    st.last_active_ts_us = 0;
    (*addr_of_mut!(ALG_MODULE_OPS)).initialized = 0;
    0
}

unsafe extern "C" fn alg_mod_suspend_resume(is_suspended: u32) -> i32 {
    if is_suspended != 0 {
        // Cancel any pending PCHIP sub-steps immediately without touching `&mut ThpOssAlgContext`.
        PACER.cancel();
        PENDING_SUSPEND.store(PENDING_SUSPEND_SUSPEND, Ordering::Release);
    } else {
        PENDING_SUSPEND.store(PENDING_SUSPEND_RESUME, Ordering::Release);
    }
    0
}

unsafe extern "C" fn alg_mod_parse_config(
    _panel_info: *mut c_void,
    cfg_tree: *mut c_void,
    ini_ops: *mut c_void,
    _vendor_fd: i32,
    _max_x: u32,
    _max_y: u32,
    _p3: u16,
    _p2: u16,
) -> i32 {
    let ctx = ensure_bridge_ctx();
    if ctx.is_null() {
        return -12;
    }
    let mut vendor_id = types::VENDOR_ID_TIANMA;
    if !cfg_tree.is_null() && !ini_ops.is_null() {
        let ops = &*(ini_ops as *const ThpConfigOps);
        if let Some(get_int) = ops.get_int {
            let vid = get_int(
                cfg_tree as *const c_void,
                CFG_KEY_VENDOR_ID.as_ptr(),
                types::VENDOR_ID_TIANMA as i32,
            );
            if vid > 0 {
                vendor_id = vid as u32;
            }
        }
    }
    let rc = thp_oss_alg_configure(ctx, vendor_id);
    if rc == 0 {
        if !cfg_tree.is_null() && !ini_ops.is_null() {
            let ops = &*(ini_ops as *const ThpConfigOps);
            if let Some(get_int) = ops.get_int {
                let tree = cfg_tree as *const c_void;
                let cfg = &mut (*ctx).cfg;
                let rd = |k: &[u8], def: i32| -> i32 { get_int(tree, k.as_ptr(), def) };
                cfg.use_diff_frame = rd(b"project_infor.use_diff_frame\0", i32::from(cfg.use_diff_frame)) != 0;
                cfg.base_mode = rd(b"project_infor.dif_base_mode\0", cfg.base_mode);
                cfg.first_jitter_lock_dis = rd(b"jitter.first_jitter_lock_dis\0", cfg.first_jitter_lock_dis).clamp(4, 40);
                cfg.first_jitter_lock_dis_game = rd(b"jitter.first_jitter_lock_dis_game_mode\0", cfg.first_jitter_lock_dis_game).clamp(4, 30);
                cfg.first_jitter_max = rd(b"jitter.first_jitter_lock_dis_max\0", cfg.first_jitter_max).clamp(6, 40);
                cfg.first_jitter_min = rd(b"jitter.first_jitter_lock_dis_min\0", cfg.first_jitter_min).clamp(4, 24);
                cfg.first_jitter_stable_frame = rd(b"jitter.first_jitter_stable_frame\0", cfg.first_jitter_stable_frame as i32).clamp(4, 30) as u32;
                cfg.first_jitter_stable_frame_game = rd(b"jitter.first_jitter_stable_frame_game_mode\0", cfg.first_jitter_stable_frame_game as i32).clamp(4, 20) as u32;
                cfg.stable_jitter_lock_dis = rd(b"jitter.stable_jitter_lock_dis\0", cfg.stable_jitter_lock_dis).clamp(2, 20);
                cfg.stable_jitter_lock_dis_game = rd(b"jitter.stable_jitter_lock_dis_game_mode\0", cfg.stable_jitter_lock_dis_game).clamp(2, 16);
                cfg.move_jitter_lock_dis = 0;
                cfg.move_jitter_max = 0;
                cfg.move_jitter_min = 0;
                cfg.up_jitter_lock_dis = rd(b"jitter.up_jitter_lock_dis\0", cfg.up_jitter_lock_dis).max(30);
                cfg.big_thumb_lock_dis = rd(b"jitter.big_thumb_lock_dis\0", cfg.big_thumb_lock_dis).clamp(8, 60);
                cfg.ic_report_rate_hz = 240;
                cfg.idle_time_ms = 500;
                cfg.idle_baseline_time_ms = 400;
                cfg.filter_noise = rd(b"threshold1.filter_noise\0", cfg.filter_noise as i32) as i16;
                cfg.domain_noise = rd(b"threshold1.domain_noise\0", cfg.domain_noise as i32) as i16;
                cfg.mc_peak_thd = rd(b"threshold1.mc_peak_thd\0", cfg.mc_peak_thd as i32) as i16;
                cfg.mc_neg_peak_thd = rd(b"threshold1.mc_neg_peak_thd\0", cfg.mc_neg_peak_thd as i32) as i16;
                cfg.sc_touch_thd = rd(b"threshold1.sc_touch_thd\0", cfg.sc_touch_thd as i32) as i16;
                cfg.coor_cal_reduce_level = rd(b"threshold1.coor_cal_reduce_level\0", cfg.coor_cal_reduce_level);
                cfg.skip_first_frame_num = rd(b"threshold1.skip_first_frame_num\0", cfg.skip_first_frame_num as i32).clamp(0, 255) as u8;
                cfg.game_mode_step_num = rd(b"threshold3.game_mode_step_num\0", cfg.game_mode_step_num).max(2);
                cfg.touch_down_threshold = rd(b"threshold3.touch_down_threshold\0", cfg.touch_down_threshold);
                cfg.touch_up_threshold = rd(b"threshold3.touch_up_threshold\0", cfg.touch_up_threshold);
                cfg.touch_up_threshold_max = rd(b"threshold3.touch_up_threshold_max\0", cfg.touch_up_threshold_max);
                cfg.touch_up_threshold_min = rd(b"threshold3.touch_up_threshold_min\0", cfg.touch_up_threshold_min);
                cfg.island_th = rd(b"threshold3.island_th\0", cfg.island_th as i32) as i16;
                cfg.point_filter_small_thd = rd(b"point_filter.point_filter.point_filter_small_thd\0", cfg.point_filter_small_thd);
                cfg.point_filter_thd = rd(b"point_filter.point_filter.point_filter_thd\0", cfg.point_filter_thd);
                cfg.point_filter_big_thd = rd(b"point_filter.point_filter.point_filter_big_thd\0", cfg.point_filter_big_thd);
                cfg.point_filter_area_max = rd(b"point_filter.point_filter.point_filter_area_max\0", cfg.point_filter_area_max);
                cfg.alpha_angle_const = rd(b"point_filter.alpha_filter.alpha_angle_const\0", cfg.alpha_angle_const);
                cfg.alpha_angle_max = rd(b"point_filter.alpha_filter.alpha_angle_const_max\0", cfg.alpha_angle_max);
                cfg.alpha_angle_min = rd(b"point_filter.alpha_filter.alpha_angle_const_min\0", cfg.alpha_angle_min);
                cfg.nf_filter_thd = rd(b"point_filter.misc_point_filter.nf_filter_thd\0", cfg.nf_filter_thd as i32) as i16;
                cfg.water_check_thd = rd(b"water_check.water_check_thd\0", cfg.water_check_thd as i32) as i16;
                cfg.water_peak_sum_thd = rd(b"water_check.water_peak_sum_thd\0", cfg.water_peak_sum_thd);
                cfg.water_dynamic_high_thd = rd(b"water_check.water_dynamic_high_thd\0", cfg.water_dynamic_high_thd as i32) as i16;
                cfg.gaussian_kernel_core = rd(b"water_check.gaussian_kernel_core\0", cfg.gaussian_kernel_core as i32) as i16;
                cfg.palm_mode = rd(b"big_area_param.palm_mode\0", cfg.palm_mode);
                cfg.mc_area_thd = rd(b"big_area_param.mc_area_thd\0", cfg.mc_area_thd as i32) as i16;
                cfg.palm_info_cnt_filter = rd(b"big_area_param.palm_info_cnt_filter\0", cfg.palm_info_cnt_filter);
                cfg.palm_info_coe_filter = rd(b"big_area_param.palm_info_coe_filter\0", cfg.palm_info_coe_filter);
                cfg.palm_big_area_thd_min = rd(b"big_area_param.palm_big_area_thd_min\0", cfg.palm_big_area_thd_min as i32) as i16;
                cfg.palm_peak_thd_min = rd(b"big_area_param.palm_peak_thd_min\0", cfg.palm_peak_thd_min as i32) as i16;
                cfg.base_refresh_cnt = rd(b"base_trace.base_refresh_cnt\0", cfg.base_refresh_cnt);
                cfg.mc_base_trace_rate = rd(b"base_trace.mc_base_trace_rate\0", cfg.mc_base_trace_rate);
                cfg.fod_lx = rd(b"fod_param.fod_lx\0", cfg.fod_lx);
                cfg.fod_ly = rd(b"fod_param.fod_ly\0", cfg.fod_ly);
                cfg.fod_x_size = rd(b"fod_param.fod_x_size\0", cfg.fod_x_size);
                cfg.fod_y_size = rd(b"fod_param.fod_y_size\0", cfg.fod_y_size);
                cfg.fod_rx_start = rd(b"fod_param.fod_rx_start\0", cfg.fod_rx_start as i32).max(0) as usize;
                cfg.fod_rx_end = rd(b"fod_param.fod_rx_end\0", cfg.fod_rx_end as i32).max(0) as usize;
                cfg.fod_tx_start = rd(b"fod_param.fod_tx_start\0", cfg.fod_tx_start as i32).max(0) as usize;
                cfg.fod_tx_end = rd(b"fod_param.fod_tx_end\0", cfg.fod_tx_end as i32).max(0) as usize;
                cfg.fod_area_overlap = rd(b"fod_param.fod_area_overlap\0", cfg.fod_area_overlap);
                cfg.fod_peak_thd = rd(b"fod_param.fod_peak_thd\0", cfg.fod_peak_thd as i32) as i16;
                cfg.edge_area_peak_thd = rd(b"edge.edge_area_peak_thd\0", cfg.edge_area_peak_thd as i32) as i16;
                cfg.edge_area_peak_num_thd = rd(b"edge.edge_area_peak_num_thd\0", cfg.edge_area_peak_num_thd);
                cfg.edge_filting_move_distance = rd(b"edge.edge_filting_move_distance\0", cfg.edge_filting_move_distance);
                cfg.big_area_edge_filting_move_distance = rd(b"edge.big_area_edge_filting_move_distance\0", cfg.big_area_edge_filting_move_distance);
                cfg.edge_trend_pixel = rd(b"edge.edge_trend_pixel\0", cfg.edge_trend_pixel);
                (*ctx).edge.rebuild_zones(&(*ctx).cfg);
            }
        }
        MODE_MIRROR.sync_from_cfg(&(*ctx).cfg);
        (*addr_of_mut!(ALG_MODULE_OPS)).initialized = 1;
    }
    rc
}

unsafe extern "C" fn alg_mod_receive_common_data(
    data: *mut ThpCommonData,
    fwd_kernel: *mut i32,
) -> i32 {
    let Some(pkt) = data.as_mut() else {
        return -22;
    };
    match pkt.cmd {
        THP_CMD_SET_CUR_VALUE | THP_CMD_SET_LONG_VALUE => {
            let mode = pkt.mode as i32;
            let value = pkt.data_buf[0];
            let forward = match modes::validate_and_forward(mode, value) {
                Ok(fwd) => fwd,
                Err(rc) => return rc,
            };
            if !fwd_kernel.is_null() {
                if forward {
                    *fwd_kernel = 1;
                } else if modes::is_alg_handled_mode(mode) {
                    *fwd_kernel = 0;
                }
            }
            MODE_MIRROR.apply_optimistic(mode, value);
            let _ = MODE_CMD_QUEUE.push(mode, value);
            0
        }
        THP_CMD_GET_CUR_VALUE => {
            let mode = pkt.mode as i32;
            pkt.data_buf[0] = MODE_MIRROR.get(mode);
            pkt.data_len = 1;
            if modes::is_alg_get_only_mode(mode) && !fwd_kernel.is_null() {
                *fwd_kernel = 0;
            }
            0
        }
        THP_CMD_GET_MAX_VALUE => {
            let mode = pkt.mode as i32;
            pkt.data_buf[0] = modes::alg_get_max_value(mode);
            pkt.data_len = 1;
            if modes::is_alg_get_only_mode(mode) && !fwd_kernel.is_null() {
                *fwd_kernel = 0;
            }
            0
        }
        THP_CMD_RESET_MODE => {
            let m = pkt.mode as i32;
            if m == modes::MODE_GAME_MODE
                || m == modes::MODE_SUPER_REPORT
                || m == modes::MODE_YAS_INTERP_TARGET_HZ
                || m == modes::MODE_YAS_TOUCH_PROFILE
            {
                MODE_MIRROR.apply_optimistic(m, 0);
                let _ = MODE_CMD_QUEUE.push(m, 0);
            }
            0
        }
        _ => 0,
    }
}

unsafe extern "C" fn alg_mod_update_frame_data(frame_ptr: *mut c_void) -> i32 {
    if frame_ptr.is_null() {
        return -22;
    }
    let ctx = ensure_bridge_ctx();
    if ctx.is_null() {
        return -12;
    }
    let base = frame_ptr as *const u8;
    let mutual_ptr = ptr::read_unaligned(base.add(DECODED_FRAME_MUTUAL_PTR_OFF) as *const *const i16);
    if mutual_ptr.is_null() {
        return -22;
    }
    (*addr_of_mut!(ALG_BRIDGE)).last_frame_ptr = frame_ptr;
    0
}

unsafe extern "C" fn alg_mod_update_diff_data(
    _diff_ptr: *mut c_void,
    frame_ptr: *mut c_void,
) -> i32 {
    // Immediately cancel any stale pending PCHIP sub-steps when a real hardware frame arrives.
    PACER.cancel();

    let st = &mut *addr_of_mut!(ALG_BRIDGE);
    let ctx = if st.ctx.is_null() {
        ensure_bridge_ctx()
    } else {
        st.ctx
    };
    if ctx.is_null() {
        return -12;
    }

    // Drain Binder/socket mode & suspend queues exclusively on the RT thread.
    drain_pending_rt_updates(st, ctx);

    let fptr = if !frame_ptr.is_null() {
        frame_ptr
    } else {
        st.last_frame_ptr
    };
    if fptr.is_null() {
        return -22;
    }

    let base = fptr as *const u8;
    let frame_type = ptr::read_unaligned(base.add(DECODED_FRAME_TYPE_OFF));
    // Match stock `libtouchreport_alg.so` (`alg_compute_points_core` + `is_stylus_data`):
    // skip empty (`0x00`), stylus (`0x1D`), and unknown frame types; process valid
    // capacitive frame types (`0x01, 0x02, 0x04, 0x05, 0x0F, 0x10`).
    if !matches!(frame_type, 0x01 | 0x02 | 0x04 | 0x05 | 0x0F | 0x10) {
        return 0;
    }

    let ts_sec = ptr::read_unaligned(base.add(DECODED_FRAME_TS_SEC_OFF) as *const u64);
    let ts_nsec = ptr::read_unaligned(base.add(DECODED_FRAME_TS_NSEC_OFF) as *const u64);
    let mutual_ptr = ptr::read_unaligned(base.add(DECODED_FRAME_MUTUAL_PTR_OFF) as *const *const i16);
    let self_ptr = ptr::read_unaligned(base.add(DECODED_FRAME_SELF_PTR_OFF) as *const *const i16);
    if mutual_ptr.is_null() {
        return -22;
    }

    let now_us = ts_sec
        .saturating_mul(1_000_000)
        .saturating_add(ts_nsec / 1_000);
    // Only `0x01` populates self-cap data; other valid capacitive frames carry mutual-cap only.
    let sc_len = if frame_type == DECODED_FRAME_TYPE_NORMAL_TOUCH && !self_ptr.is_null() {
        SELF_LEN
    } else {
        0
    };

    let status_len = ptr::read_unaligned(base.add(DECODED_FRAME_STATUS_LEN_OFF));
    let status_ptr = ptr::read_unaligned(base.add(DECODED_FRAME_STATUS_PTR_OFF) as *const *const u8);
    let ic_noise_status: u16 = if status_len >= 1 && !status_ptr.is_null() {
        ptr::read_unaligned(status_ptr) as u16
    } else {
        0
    };

    let mc_slice = slice::from_raw_parts(mutual_ptr, ROWS * COLS);
    let sc_slice = if self_ptr.is_null() || sc_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(self_ptr, sc_len)
    };

    let mut out_points = [HalReportPoint::empty(); MAX_FINGERS];
    let (count_usize, fod_status, bypass_bool) = (*ctx).process_frame_with_status(
        mc_slice,
        sc_slice,
        now_us,
        st.is_resume_aod,
        ic_noise_status,
        &mut out_points,
    );
    let count = count_usize as i32;
    let bypass_interp = i32::from(bypass_bool);

    // Latch AOD Slot 9 isolation until that finger lifts (ACTION_UP).
    let mut saw_aod_slot9_down_move = false;
    let mut saw_aod_slot9_up = false;
    for pt in out_points.iter().take(count as usize) {
        if pt.prop[types::PROP_AOD_SLOT9] != 0 {
            if pt.point_action == types::ACTION_UP {
                saw_aod_slot9_up = true;
            } else if pt.point_action == types::ACTION_DOWN || pt.point_action == types::ACTION_MOVE
            {
                saw_aod_slot9_down_move = true;
            }
        }
    }
    if saw_aod_slot9_down_move {
        st.aod_slot9_latched = true;
    } else if saw_aod_slot9_up || st.aod_slot9_latched {
        st.aod_slot9_latched = false;
        if !st.is_suspended {
            st.is_resume_aod = false;
        }
    }

    // Active/Idle IC scan mode (`THP_LOCK_SCAN_MODE = 1000`, `send_to_driver(1, &mode, 1)`),
    // matching stock `thp_set_active_mode` (`libtouchreport_alg.so.c:2375-2384`):
    // emit ACTIVE (`0`) once on first frame after init/resume or whenever peaks/touches exist;
    // emit IDLE (`1`) only after `idle_time_ms` (`500 ms` normal / `10000 ms` game mode) of zero peaks.
    let has_activity = count > 0 || (*ctx).last_frame_has_peak;
    if has_activity || st.scan_mode_state == SCAN_MODE_UNKNOWN {
        st.last_active_ts_us = now_us;
        if st.scan_mode_state != SCAN_MODE_ACTIVE {
            st.scan_mode_state = SCAN_MODE_ACTIVE;
            if let Some(send_fn) = st.cb.send_to_driver {
                let mode: u8 = 0;
                let _ = send_fn(
                    DRIVER_CMD_LOCK_SCAN_MODE,
                    &mode as *const u8 as *const c_void,
                    1,
                );
            }
        }
    } else if st.scan_mode_state == SCAN_MODE_ACTIVE {
        let idle_limit_us = ((*ctx).cfg.idle_time_ms.max(0) as u64).saturating_mul(1_000);
        if now_us.saturating_sub(st.last_active_ts_us) >= idle_limit_us {
            st.scan_mode_state = SCAN_MODE_IDLE;
            if let Some(send_fn) = st.cb.send_to_driver {
                let mode: u8 = 1;
                let _ = send_fn(
                    DRIVER_CMD_LOCK_SCAN_MODE,
                    &mode as *const u8 as *const c_void,
                    1,
                );
            }
        }
    }

    // Notify kernel/HAL on optical FOD status transitions.
    let cur_fod = i32::from(fod_status != 0);
    if cur_fod != st.prev_fod_status {
        st.prev_fod_status = cur_fod;
        if let Some(send_fn) = st.cb.send_to_driver {
            let _ = send_fn(
                DRIVER_CMD_FOD_STATUS,
                &cur_fod as *const i32 as *const c_void,
                core::mem::size_of::<i32>() as i32,
            );
        }
    }

    if count > 0 {
        if let Some(report_fn) = st.cb.report_point {
            (*ctx)
                .interp
                .set_ic_rate_hz((*ctx).cfg.ic_report_rate_hz.max(60) as u32);
            let mult = (*ctx).interp.effective_multiplier();
            PACER.cancel();

            if mult <= 1 || bypass_interp != 0 {
                // Default Unified Pure-Hardware 1:1 (240 Hz, 1x) + immediate DOWN/UP/FOD
                // bypass: emit real hardware frame synchronously; pacer stays asleep.
                PACER.emit_locked(report_fn, out_points.as_ptr(), count);
            } else {
                // Opt-in lab/Pentas rate testing (modes 20000 / 202): strictly bounded
                // [p1, p2] Fritsch-Carlson monotone PCHIP via eval_step(1..=mult)
                // (0.0000 px overshoot). Skip pacer wakeups when finger is stationary.
                let same_points = |a: &[HalReportPoint; MAX_FINGERS],
                                   a_cnt: i32,
                                   b: &[HalReportPoint; MAX_FINGERS],
                                   b_cnt: i32|
                 -> bool {
                    if a_cnt != b_cnt || a_cnt <= 0 {
                        return false;
                    }
                    let n = (a_cnt as usize).min(MAX_FINGERS);
                    for i in 0..n {
                        if a[i].x != b[i].x
                            || a[i].y != b[i].y
                            || a[i].point_action != b[i].point_action
                        {
                            return false;
                        }
                    }
                    true
                };

                let mut step1 = [HalReportPoint::empty(); MAX_FINGERS];
                let step1_cnt = (*ctx).interp.eval_step(1, &mut step1) as i32;
                let stationary =
                    step1_cnt <= 0 || same_points(&step1, step1_cnt, &out_points, count);
                if stationary
                    || PENDING_SUSPEND.load(Ordering::Acquire) == PENDING_SUSPEND_SUSPEND
                {
                    PACER.emit_locked(report_fn, out_points.as_ptr(), count);
                } else {
                    PACER.emit_locked(report_fn, step1.as_ptr(), step1_cnt);
                    let mut prev_emitted = step1;
                    let mut prev_cnt = step1_cnt;
                    let delayed_cnt = ((mult - 1) as usize).min(MAX_PACER_SUB_STEPS);
                    let sub_tick_ns = (*ctx).interp.effective_sub_tick_ns();
                    PACER.publish(sub_tick_ns, report_fn, delayed_cnt as u8, |k, step| {
                        let sub_step = (k as u32) + 2; // 2..=mult (final step == exact p2)
                        let sub_cnt = (*ctx).interp.eval_step(sub_step, &mut step.points) as i32;
                        if sub_cnt > 0
                            && sub_step < mult
                            && same_points(&step.points, sub_cnt, &prev_emitted, prev_cnt)
                        {
                            step.count = 0;
                        } else {
                            step.count = sub_cnt.max(0);
                            if step.count > 0 {
                                prev_emitted = step.points;
                                prev_cnt = step.count;
                            }
                        }
                    });
                }
            }
        }
    }
    0
}

unsafe extern "C" fn alg_mod_get_version() -> *const u8 {
    ALG_VERSION_CSTR.as_ptr()
}

/// Stock-compatible submodule registration entry point resolved via `dlsym`
/// by `libtouchreport.so` / `thp_oss/core`.
#[no_mangle]
pub unsafe extern "C" fn register_alg_module(cb: *const ThpAlgCallback) -> *mut ThpModuleOps {
    let st = &mut *addr_of_mut!(ALG_BRIDGE);
    if let Some(cb_ref) = cb.as_ref() {
        st.cb = *cb_ref;
    } else {
        st.cb = ThpAlgCallback::zeroed();
    }
    let ctx = ensure_bridge_ctx();
    let ops = addr_of_mut!(ALG_MODULE_OPS);
    (*ops).initialized = u8::from(!ctx.is_null());
    // Reference `addr_of!` to ensure no unused import warnings in non-test builds.
    let _ = addr_of!(ALG_MODULE_OPS);
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ACTION_DOWN, ACTION_MOVE, ACTION_UP, MAX_X, MAX_Y, PROP_SLOT_ID, SUPER_RES};

    /// Helper: stamp a realistic 2D Gaussian capacitive finger blob into packed `18 × 39` MC data.
    fn stamp_finger(mc: &mut [i16; ROWS * COLS], cr: f32, cc: f32, amp: f32, sigma: f32) {
        let inv2s2 = 1.0 / (2.0 * sigma * sigma);
        for r in 0..ROWS {
            for c in 0..COLS {
                let dr = r as f32 - cr;
                let dc = c as f32 - cc;
                let v = (amp * (-((dr * dr + dc * dc) * inv2s2)).exp()) as i32;
                if v > 0 {
                    let idx = r * COLS + c;
                    mc[idx] = (mc[idx] as i32 + v).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                }
            }
        }
    }

    #[test]
    fn c_ffi_lifecycle_and_frame_pipeline() {
        unsafe {
            let ctx = thp_oss_alg_create();
            assert!(!ctx.is_null());
            assert_eq!(thp_oss_alg_configure(ctx, types::VENDOR_ID_TIANMA), 0);
            // Unified 1:1: MODE_GAME_MODE stays local to edge zones (never forwards to IC).
            assert_eq!(thp_oss_alg_set_mode(ctx, modes::MODE_GAME_MODE, 1), 0);
            assert_eq!(
                thp_oss_alg_set_mode(ctx, modes::MODE_YAS_INTERP_TARGET_HZ, 960),
                0
            );

            let mut mc = [0i16; ROWS * COLS];
            stamp_finger(&mut mc, 9.0, 19.0, 750.0, 1.3);
            let sc = [0i16; SELF_LEN];
            let mut out = [HalReportPoint::empty(); MAX_FINGERS];
            let mut fod = 0i32;
            let mut bypass = 0i32;

            let n = thp_oss_alg_process_frame(
                ctx,
                mc.as_ptr(),
                mc.len(),
                sc.as_ptr(),
                sc.len(),
                100_000,
                0,
                out.as_mut_ptr(),
                MAX_FINGERS,
                &mut fod,
                &mut bypass,
            );
            assert_eq!(n, 1);
            assert_eq!(out[0].point_action, ACTION_DOWN);
            assert_eq!(bypass, 1);
            assert!(thp_oss_alg_last_timing_ns(ctx) > 0);

            let mut interp_out = [HalReportPoint::empty(); MAX_FINGERS];
            let ni = thp_oss_alg_interpolate_step(ctx, 2, interp_out.as_mut_ptr(), MAX_FINGERS);
            assert_eq!(ni, 1);

            thp_oss_alg_destroy(ctx);
        }
    }

    #[test]
    fn e2e_idle_zero_false_touch() {
        let mut ctx = ThpOssAlgContext::new();
        ctx.configure(types::VENDOR_ID_TIANMA);
        let sc = [0i16; SELF_LEN];
        let mut out = [HalReportPoint::empty(); MAX_FINGERS];

        for frame in 0..30u64 {
            let mut mc = [0i16; ROWS * COLS];
            // Inject sub-threshold background noise (-80..+80)
            for i in 0..mc.len() {
                let n = (((i as u64 * 37 + frame * 13) % 161) as i16) - 80;
                mc[i] = n;
            }
            let (cnt, fod, _) = ctx.process_frame(&mc, &sc, 100_000 + frame * 4_167, false, &mut out);
            assert_eq!(cnt, 0, "idle frame {frame} emitted false touch");
            assert_eq!(fod, 0);
        }
    }

    #[test]
    fn e2e_one_finger_edge_to_edge_swipe() {
        let mut ctx = ThpOssAlgContext::new();
        ctx.configure(types::VENDOR_ID_CSOT);
        // Disable edge hold so we test raw edge-to-edge coordinate coverage across full panel
        ctx.set_mode(modes::MODE_EDGE_FILTER, 0);
        let sc = [0i16; SELF_LEN];
        let mut out = [HalReportPoint::empty(); MAX_FINGERS];

        let mut min_x = i32::MAX;
        let mut max_x = i32::MIN;
        let mut min_y = i32::MAX;
        let mut max_y = i32::MIN;
        let mut seen_down = false;
        let mut seen_move = false;

        for step in 0..25u64 {
            let mut mc = [0i16; ROWS * COLS];
            // Sweep from left/top rim (-0.35) to right/bottom rim (MAX + 0.35)
            // so edge-truncated finger footprints exercise full [0..MAX_X] x [0..MAX_Y] stretch.
            let t = step as f32 / 24.0;
            let r = -0.35 + t * ((ROWS - 1) as f32 + 0.70);
            let c = -0.35 + t * ((COLS - 1) as f32 + 0.70);
            stamp_finger(&mut mc, r, c, 900.0, 0.9);
            let (cnt, _, _) = ctx.process_frame(&mc, &sc, 100_000 + step * 4_167, false, &mut out);
            if cnt == 1 {
                if out[0].point_action == ACTION_DOWN {
                    seen_down = true;
                } else if out[0].point_action == ACTION_MOVE {
                    seen_move = true;
                }
                min_x = min_x.min(out[0].x);
                max_x = max_x.max(out[0].x);
                min_y = min_y.min(out[0].y);
                max_y = max_y.max(out[0].y);
            }
        }
        // Release finger
        let empty_mc = [0i16; ROWS * COLS];
        let (cnt_up, _, bypass_up) =
            ctx.process_frame(&empty_mc, &sc, 100_000 + 25 * 4_167, false, &mut out);
        assert_eq!(cnt_up, 1);
        assert_eq!(out[0].point_action, ACTION_UP);
        assert!(bypass_up);

        assert!(seen_down && seen_move);
        assert!(min_x < 5_000, "left edge not reached: min_x={min_x}");
        assert!(max_x > MAX_X - 5_000, "right edge not reached: max_x={max_x}");
        assert!(min_y < 5_000, "top edge not reached: min_y={min_y}");
        assert!(max_y > MAX_Y - 5_000, "bottom edge not reached: max_y={max_y}");
    }

    #[test]
    fn e2e_two_finger_split_and_five_finger_tracking() {
        let mut ctx = ThpOssAlgContext::new();
        ctx.configure(types::VENDOR_ID_TIANMA);
        ctx.set_mode(modes::MODE_EDGE_FILTER, 0);
        let sc = [0i16; SELF_LEN];
        let mut out = [HalReportPoint::empty(); MAX_FINGERS];

        // 1) Two close fingers separated by 3 TX columns (merged bridge -> 4-axis split)
        for frame in 0..4u64 {
            let mut mc = [0i16; ROWS * COLS];
            stamp_finger(&mut mc, 9.0, 16.0, 800.0, 1.1);
            stamp_finger(&mut mc, 9.0, 20.0, 800.0, 1.1);
            let (cnt, _, _) = ctx.process_frame(&mc, &sc, 100_000 + frame * 4_167, false, &mut out);
            if frame >= 1 {
                assert_eq!(cnt, 2, "frame {frame}: expected 2 split fingers, got {cnt}");
            }
        }

        // Lift both
        let empty_mc = [0i16; ROWS * COLS];
        ctx.process_frame(&empty_mc, &sc, 130_000, false, &mut out);
        ctx.process_frame(&empty_mc, &sc, 134_167, false, &mut out);

        // 2) Five-finger simultaneous tracking with stable slot IDs across 8 frames
        let bases = [(4.0f32, 8.0f32), (13.0, 8.0), (9.0, 19.0), (4.0, 30.0), (13.0, 30.0)];
        let mut initial_ids = [0i32; 5];
        for frame in 0..8u64 {
            let mut mc = [0i16; ROWS * COLS];
            let shift = frame as f32 * 0.2;
            for &(br, bc) in &bases {
                stamp_finger(&mut mc, br + shift * 0.5, bc + shift, 820.0, 1.15);
            }
            let (cnt, _, _) = ctx.process_frame(&mc, &sc, 200_000 + frame * 4_167, false, &mut out);
            assert_eq!(cnt, 5, "frame {frame}: expected 5 tracked fingers, got {cnt}");
            let mut ids = [0i32; 5];
            for k in 0..5 {
                ids[k] = out[k].prop[PROP_SLOT_ID];
            }
            ids.sort_unstable();
            if frame == 0 {
                initial_ids = ids;
            } else {
                assert_eq!(ids, initial_ids, "5-finger slot IDs drifted on frame {frame}");
            }
        }
    }

    #[test]
    fn e2e_palm_suppression_emits_clean_touch_up() {
        let mut ctx = ThpOssAlgContext::new();
        ctx.configure(types::VENDOR_ID_TIANMA);
        ctx.set_mode(modes::MODE_EDGE_FILTER, 0);
        let sc = [0i16; SELF_LEN];
        let mut out = [HalReportPoint::empty(); MAX_FINGERS];

        // Establish 1 normal finger first
        let mut mc_finger = [0i16; ROWS * COLS];
        stamp_finger(&mut mc_finger, 9.0, 19.0, 850.0, 1.3);
        let (cnt0, _, _) = ctx.process_frame(&mc_finger, &sc, 100_000, false, &mut out);
        assert_eq!(cnt0, 1);
        assert_eq!(out[0].point_action, ACTION_DOWN);

        // Now slam a large palm covering 10×10 = 100 nodes (>= 75 global area gate)
        let mut mc_palm = [0i16; ROWS * COLS];
        for r in 4..14 {
            for c in 14..24 {
                mc_palm[r * COLS + c] = 900;
            }
        }
        let (cnt_palm, _, _) = ctx.process_frame(&mc_palm, &sc, 104_167, false, &mut out);
        // Active slot must emit a clean ACTION_UP on palm trigger!
        assert_eq!(cnt_palm, 1);
        assert_eq!(out[0].point_action, ACTION_UP);

        // Subsequent palm frames remain suppressed (0 reported points)
        let (cnt_hold, _, _) = ctx.process_frame(&mc_palm, &sc, 108_334, false, &mut out);
        assert_eq!(cnt_hold, 0);
    }

    #[test]
    fn e2e_edge_grip_blocked_and_back_swipe_recovers() {
        let mut ctx = ThpOssAlgContext::new();
        ctx.configure(types::VENDOR_ID_TIANMA);
        ctx.set_mode(modes::MODE_EDGE_FILTER, 2);
        let sc = [0i16; SELF_LEN];
        let mut out = [HalReportPoint::empty(); MAX_FINGERS];

        // 1) Resting left-edge grip (rim-centered at rx=-0.35, tx=19 -> x < 60 px) stays suppressed
        let mut mc_edge = [0i16; ROWS * COLS];
        stamp_finger(&mut mc_edge, -0.35, 19.0, 900.0, 0.85);
        let mut any_reported = false;
        for f in 0..6u64 {
            let (cnt, _, _) = ctx.process_frame(&mc_edge, &sc, 100_000 + f * 4_167, false, &mut out);
            if cnt > 0 {
                any_reported = true;
            }
        }
        assert!(!any_reported, "resting edge grip should stay suppressed");

        // 2) Inward back-swipe from left edge breaks hold and emits recovered DOWN + MOVE
        let mut recovered = false;
        let mut down_x = i32::MAX;
        for step in 1..=12u64 {
            let mut mc = [0i16; ROWS * COLS];
            let r = -0.35 + step as f32 * 0.45;
            stamp_finger(&mut mc, r, 19.0, 900.0, 0.95);
            let (cnt, _, _) = ctx.process_frame(
                &mc,
                &sc,
                125_000 + step * 4_167,
                false,
                &mut out,
            );
            if cnt == 1 && !recovered {
                recovered = true;
                down_x = out[0].x;
                assert_eq!(out[0].point_action, ACTION_DOWN);
            }
        }
        assert!(recovered, "inward back-swipe must break edge hold");
        assert!(
            down_x < 100 * SUPER_RES,
            "recovered back-swipe should start near edge, got x={down_x}"
        );
    }

    #[test]
    fn e2e_optical_fod_and_zero_overshoot_all_rates() {
        let mut ctx = ThpOssAlgContext::new();
        ctx.configure(types::VENDOR_ID_TIANMA);
        let sc = [0i16; SELF_LEN];
        let mut out = [HalReportPoint::empty(); MAX_FINGERS];

        // 1) Optical FOD press centered in rx 8..=9, tx 33..=36 ([535..745] x [2413..2623])
        let mut mc_fod = [0i16; ROWS * COLS];
        stamp_finger(&mut mc_fod, 8.5, 34.5, 850.0, 1.4);
        let (cnt, fod_active, bypass) = ctx.process_frame(&mc_fod, &sc, 100_000, false, &mut out);
        assert_eq!(cnt, 1);
        assert_eq!(fod_active, 1, "optical FOD must trigger on sensor overlap");
        assert!(bypass, "FOD state transition must bypass interpolator");

        // Lift FOD finger
        let empty = [0i16; ROWS * COLS];
        ctx.process_frame(&empty, &sc, 110_000, false, &mut out);
        ctx.process_frame(&empty, &sc, 114_167, false, &mut out);

        // 2) End-to-end 0-overshoot verification at 480, 720, 960, 1000, and 1920 Hz
        for &hz in &[480u32, 720, 960, 1000, 1920] {
            ctx.configure(types::VENDOR_ID_TIANMA);
            ctx.set_mode(modes::MODE_EDGE_FILTER, 0);
            ctx.set_mode(modes::MODE_YAS_INTERP_TARGET_HZ, hz as i32);
            ctx.set_mode(modes::MODE_YAS_PRED_DAMPING, 50);

            let positions = [4.0f32, 6.0, 8.5, 11.0, 11.0];
            let mut prev_x = 0i32;
            for (fi, &r) in positions.iter().enumerate() {
                let mut mc = [0i16; ROWS * COLS];
                stamp_finger(&mut mc, r, 19.0, 850.0, 1.3);
                let (c, _, _) =
                    ctx.process_frame(&mc, &sc, 200_000 + fi as u64 * 4_167, false, &mut out);
                assert_eq!(c, 1);
                let cur_x = out[0].x;
                if fi >= 2 {
                    let lo = prev_x.min(cur_x);
                    let hi = prev_x.max(cur_x);
                    let mult = ctx.interp.multiplier();
                    for s in 1..mult {
                        let mut iout = [HalReportPoint::empty(); MAX_FINGERS];
                        let ic = ctx.interp.eval_step(s, &mut iout);
                        assert_eq!(ic, 1);
                        assert!(
                            iout[0].x >= lo && iout[0].x <= hi,
                            "{hz}Hz step {s}: x={} outside [{lo}, {hi}]",
                            iout[0].x
                        );
                    }
                }
                prev_x = cur_x;
            }
        }
    }

    static BRIDGE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn register_alg_module_abi_and_pchip_bridge() {
        let _guard = BRIDGE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use core::mem::offset_of;
        use core::sync::atomic::AtomicUsize;

        assert_eq!(DECODED_FRAME_TYPE_OFF, 0x74);

        // Verify exact byte offsets against thp_oss/core/include/thp_oss_abi.h
        assert_eq!(core::mem::size_of::<ThpModuleOps>(), 0xF0);
        assert_eq!(offset_of!(ThpModuleOps, initialized), 0x20);
        assert_eq!(offset_of!(ThpModuleOps, init), 0x28);
        assert_eq!(offset_of!(ThpModuleOps, exit_fn), 0x30);
        assert_eq!(offset_of!(ThpModuleOps, suspend_resume), 0x48);
        assert_eq!(offset_of!(ThpModuleOps, receive_common_data), 0x50);
        assert_eq!(offset_of!(ThpModuleOps, update_frame_data), 0x58);
        assert_eq!(offset_of!(ThpModuleOps, update_diff_data), 0x60);
        assert_eq!(offset_of!(ThpModuleOps, parse_config), 0x70);
        assert_eq!(offset_of!(ThpModuleOps, report_point), 0x78);
        assert_eq!(offset_of!(ThpModuleOps, get_version), 0x80);
        assert_eq!(offset_of!(ThpModuleOps, send_to_driver), 0x88);
        assert_eq!(offset_of!(ThpModuleOps, get_frame_data), 0xB8);
        assert_eq!(offset_of!(ThpModuleOps, create_thread), 0xC8);
        assert_eq!(offset_of!(ThpModuleOps, get_utils), 0xE8);

        assert_eq!(core::mem::size_of::<ThpAlgCallback>(), 0x90);
        assert_eq!(offset_of!(ThpAlgCallback, report_point), 0x00);
        assert_eq!(offset_of!(ThpAlgCallback, send_to_driver), 0x08);
        assert_eq!(offset_of!(ThpAlgCallback, hot_area_strategy_check), 0x68);
        assert_eq!(offset_of!(ThpAlgCallback, update_hot_area_param), 0x70);
        assert_eq!(offset_of!(ThpAlgCallback, instance_idx), 0x88);

        assert_eq!(core::mem::size_of::<ThpCommonData>(), 0x408);
        assert_eq!(offset_of!(ThpCommonData, data_buf), 0x08);

        static REPORT_CALLS: AtomicUsize = AtomicUsize::new(0);
        static LAST_SLOT_ID: AtomicI32 = AtomicI32::new(-1);
        static LAST_ACTION: AtomicI32 = AtomicI32::new(-1);
        static FOD_DRIVER_EVENTS: AtomicUsize = AtomicUsize::new(0);
        static LAST_FOD_DRIVER_VAL: AtomicI32 = AtomicI32::new(-1);

        unsafe extern "C" fn mock_report(pts: *const HalReportPoint, count: i32) {
            if count > 0 && !pts.is_null() {
                let p = *pts;
                LAST_SLOT_ID.store(p.prop[PROP_SLOT_ID], Ordering::SeqCst);
                LAST_ACTION.store(p.point_action, Ordering::SeqCst);
                REPORT_CALLS.fetch_add(1, Ordering::SeqCst);
            }
        }
        unsafe extern "C" fn mock_send_to_driver(cmd_id: i32, buf: *const c_void, len: i32) -> i32 {
            if cmd_id == DRIVER_CMD_FOD_STATUS && !buf.is_null() && len >= 4 {
                let val = *(buf as *const i32);
                LAST_FOD_DRIVER_VAL.store(val, Ordering::SeqCst);
                FOD_DRIVER_EVENTS.fetch_add(1, Ordering::SeqCst);
            }
            0
        }
        unsafe extern "C" fn mock_get_int(
            _tree: *const c_void,
            key: *const u8,
            def: i32,
        ) -> i32 {
            if !key.is_null() {
                let mut i = 0usize;
                let target = CFG_KEY_VENDOR_ID;
                while i < target.len() && *key.add(i) == target[i] {
                    if target[i] == 0 {
                        return types::VENDOR_ID_CSOT as i32;
                    }
                    i += 1;
                }
            }
            def
        }

        REPORT_CALLS.store(0, Ordering::SeqCst);
        LAST_SLOT_ID.store(-1, Ordering::SeqCst);
        LAST_ACTION.store(-1, Ordering::SeqCst);
        FOD_DRIVER_EVENTS.store(0, Ordering::SeqCst);
        LAST_FOD_DRIVER_VAL.store(-1, Ordering::SeqCst);

        let mut cb = ThpAlgCallback::zeroed();
        cb.report_point = Some(mock_report);
        cb.send_to_driver = Some(mock_send_to_driver);

        unsafe {
            let ops = register_alg_module(&cb);
            assert!(!ops.is_null());
            let ops_ref = &*ops;
            assert_eq!(ops_ref.initialized, 1);
            assert_eq!((ops_ref.init.unwrap())(0), 0);

            let cfg_ops = ThpConfigOps {
                reserved_00: ptr::null_mut(),
                get_int: Some(mock_get_int),
                get_int_array: None,
                get_string: None,
            };
            let dummy_tree = 1u8;
            assert_eq!(
                (ops_ref.parse_config.unwrap())(
                    ptr::null_mut(),
                    &dummy_tree as *const u8 as *mut c_void,
                    &cfg_ops as *const ThpConfigOps as *mut c_void,
                    -1,
                    128_000,
                    277_200,
                    39,
                    18,
                ),
                0
            );

            // Reject drifted 2000 Hz on mode 20000
            let mut cmd = ThpCommonData {
                touch_id: 0,
                cmd: THP_CMD_SET_CUR_VALUE,
                mode: modes::MODE_YAS_INTERP_TARGET_HZ as u16,
                data_len: 1,
                reserved_pad: 0,
                data_buf: [0; 256],
            };
            cmd.data_buf[0] = 2000;
            let mut fwd = 0i32;
            assert_eq!((ops_ref.receive_common_data.unwrap())(&mut cmd, &mut fwd), -22);

            // Set mode 20000 = 1000 Hz (4x multiplier -> step 0 immediate + 3 paced sub-steps)
            cmd.data_buf[0] = 1000;
            assert_eq!((ops_ref.receive_common_data.unwrap())(&mut cmd, &mut fwd), 0);
            assert_eq!(fwd, 0);

            // Verify atomic GET mirror returns 1000 immediately before RT drain
            let mut get_cmd = ThpCommonData {
                touch_id: 0,
                cmd: THP_CMD_GET_CUR_VALUE,
                mode: modes::MODE_YAS_INTERP_TARGET_HZ as u16,
                data_len: 0,
                reserved_pad: 0,
                data_buf: [0; 256],
            };
            assert_eq!(
                (ops_ref.receive_common_data.unwrap())(&mut get_cmd, ptr::null_mut()),
                0
            );
            assert_eq!(get_cmd.data_buf[0], 1000);

            // Verify MODE_YAS_TOUCH_PROFILE (20002): GET_MAX_VALUE = 2, SET/GET FPS (1), reject 3
            let mut max_cmd = ThpCommonData {
                touch_id: 0,
                cmd: THP_CMD_GET_MAX_VALUE,
                mode: modes::MODE_YAS_TOUCH_PROFILE as u16,
                data_len: 0,
                reserved_pad: 0,
                data_buf: [0; 256],
            };
            assert_eq!(
                (ops_ref.receive_common_data.unwrap())(&mut max_cmd, ptr::null_mut()),
                0
            );
            assert_eq!(max_cmd.data_buf[0], 2);

            cmd.mode = modes::MODE_YAS_TOUCH_PROFILE as u16;
            cmd.data_buf[0] = 3;
            assert_eq!((ops_ref.receive_common_data.unwrap())(&mut cmd, &mut fwd), -22);
            cmd.data_buf[0] = 1; // Neutralized -> accepted with 0, stays locked to Unified 1:1 (0)
            assert_eq!((ops_ref.receive_common_data.unwrap())(&mut cmd, &mut fwd), 0);
            get_cmd.mode = modes::MODE_YAS_TOUCH_PROFILE as u16;
            assert_eq!(
                (ops_ref.receive_common_data.unwrap())(&mut get_cmd, ptr::null_mut()),
                0
            );
            assert_eq!(get_cmd.data_buf[0], 0);

            // Disable edge filter so center swipes report cleanly
            cmd.mode = modes::MODE_EDGE_FILTER as u16;
            cmd.data_buf[0] = 0;
            assert_eq!((ops_ref.receive_common_data.unwrap())(&mut cmd, &mut fwd), 0);

            // Build packed 0x510-byte decoded frame buffer
            let mut frame_slot = [0u8; 0x510];
            let sc = [0i16; SELF_LEN];

            // Verify non-touch frame_type (0x1d = stylus) is skipped cleanly
            frame_slot[DECODED_FRAME_TYPE_OFF] = 0x1D;
            let mut mc_skip = [0i16; ROWS * COLS];
            stamp_finger(&mut mc_skip, 8.0, 19.0, 850.0, 1.3);
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_MUTUAL_PTR_OFF) as *mut *const i16,
                mc_skip.as_ptr(),
            );
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_SELF_PTR_OFF) as *mut *const i16,
                sc.as_ptr(),
            );
            let fptr = frame_slot.as_mut_ptr() as *mut c_void;
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(REPORT_CALLS.load(Ordering::SeqCst), 0);

            // Normal touch frames (`spi_hdr[0x38] == 0x01`) with paced PCHIP emission
            frame_slot[DECODED_FRAME_TYPE_OFF] = DECODED_FRAME_TYPE_NORMAL_TOUCH;
            for step in 0..3u64 {
                let mut mc = [0i16; ROWS * COLS];
                stamp_finger(&mut mc, 6.0 + step as f32 * 2.0, 19.0, 850.0, 1.3);
                let ts_sec = 100u64;
                let ts_nsec = step * 4_167_000u64;
                let mc_ptr = mc.as_ptr();
                let sc_ptr = sc.as_ptr();
                ptr::write_unaligned(
                    frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_SEC_OFF) as *mut u64,
                    ts_sec,
                );
                ptr::write_unaligned(
                    frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_NSEC_OFF) as *mut u64,
                    ts_nsec,
                );
                ptr::write_unaligned(
                    frame_slot.as_mut_ptr().add(DECODED_FRAME_MUTUAL_PTR_OFF) as *mut *const i16,
                    mc_ptr,
                );
                ptr::write_unaligned(
                    frame_slot.as_mut_ptr().add(DECODED_FRAME_SELF_PTR_OFF) as *mut *const i16,
                    sc_ptr,
                );

                let fptr = frame_slot.as_mut_ptr() as *mut c_void;
                let before = REPORT_CALLS.load(Ordering::SeqCst);
                assert_eq!((ops_ref.update_frame_data.unwrap())(fptr), 0);
                assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
                // Immediately after update_diff_data returns, only step 0 was emitted synchronously!
                let after_sync = REPORT_CALLS.load(Ordering::SeqCst);
                assert_eq!(
                    after_sync - before,
                    1,
                    "step {step} must not burst all sub-frames synchronously"
                );
                if step >= 1 {
                    // Allow paced 1000 Hz sub-steps (t0 + 1ms, 2ms, 3ms) to fire
                    std::thread::sleep(std::time::Duration::from_millis(8));
                }
            }

            // Frame 0 (DOWN -> bypass=1 -> 1 call), Frame 1 (MOVE -> 4 calls), Frame 2 (MOVE -> 4 calls) => 9 calls
            assert_eq!(REPORT_CALLS.load(Ordering::SeqCst), 9);

            // Suspend enters AOD mode, then FOD press -> screen wake -> finger stays on Slot 9 -> lift emits UP on Slot 9
            assert_eq!((ops_ref.suspend_resume.unwrap())(1), 0);
            let mut mc_fod = [0i16; ROWS * COLS];
            stamp_finger(&mut mc_fod, 8.5, 34.5, 850.0, 1.4);
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_SEC_OFF) as *mut u64,
                101u64,
            );
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_NSEC_OFF) as *mut u64,
                0u64,
            );
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_MUTUAL_PTR_OFF) as *mut *const i16,
                mc_fod.as_ptr(),
            );
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(LAST_SLOT_ID.load(Ordering::SeqCst), 9);
            assert_eq!(LAST_ACTION.load(Ordering::SeqCst), ACTION_DOWN);
            assert_eq!(LAST_FOD_DRIVER_VAL.load(Ordering::SeqCst), 1);
            assert_eq!(FOD_DRIVER_EVENTS.load(Ordering::SeqCst), 1);

            // Screen wakes while FOD finger is still pressed -> Slot 9 must remain latched!
            assert_eq!((ops_ref.suspend_resume.unwrap())(0), 0);
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_NSEC_OFF) as *mut u64,
                4_167_000u64,
            );
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(LAST_SLOT_ID.load(Ordering::SeqCst), 9);
            assert_eq!(LAST_ACTION.load(Ordering::SeqCst), ACTION_MOVE);
            assert_eq!(LAST_FOD_DRIVER_VAL.load(Ordering::SeqCst), 1);

            // Lift finger -> emits ACTION_UP on Slot 9 and notifies driver FOD = 0
            let empty_mc = [0i16; ROWS * COLS];
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_MUTUAL_PTR_OFF) as *mut *const i16,
                empty_mc.as_ptr(),
            );
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_NSEC_OFF) as *mut u64,
                8_334_000u64,
            );
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(LAST_SLOT_ID.load(Ordering::SeqCst), 9);
            assert_eq!(LAST_ACTION.load(Ordering::SeqCst), ACTION_UP);
            assert_eq!(LAST_FOD_DRIVER_VAL.load(Ordering::SeqCst), 0);
            assert_eq!(FOD_DRIVER_EVENTS.load(Ordering::SeqCst), 2);

            assert_eq!((ops_ref.exit_fn.unwrap())(), 0);
            assert_eq!((*ops).initialized, 0);
        }
    }

    #[test]
    fn frame_type_offset_0x74_and_capacitive_gating() {
        let _guard = BRIDGE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use core::sync::atomic::AtomicUsize;

        static CALLS: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "C" fn mock_report(_pts: *const HalReportPoint, count: i32) {
            if count > 0 {
                CALLS.fetch_add(1, Ordering::SeqCst);
            }
        }

        CALLS.store(0, Ordering::SeqCst);
        assert_eq!(DECODED_FRAME_TYPE_OFF, 0x74);

        let mut cb = ThpAlgCallback::zeroed();
        cb.report_point = Some(mock_report);

        unsafe {
            let ops = register_alg_module(&cb);
            assert!(!ops.is_null());
            let ops_ref = &*ops;
            assert_eq!((ops_ref.init.unwrap())(0), 0);

            // Disable edge filter and keep 1x rate for deterministic single-call assertions.
            let mut cmd = ThpCommonData {
                touch_id: 0,
                cmd: THP_CMD_SET_CUR_VALUE,
                mode: modes::MODE_EDGE_FILTER as u16,
                data_len: 1,
                reserved_pad: 0,
                data_buf: [0; 256],
            };
            let mut fwd = 0i32;
            assert_eq!((ops_ref.receive_common_data.unwrap())(&mut cmd, &mut fwd), 0);

            let mut frame_slot = [0u8; 0x510];
            let mut mc = [0i16; ROWS * COLS];
            let sc = [0i16; SELF_LEN];
            stamp_finger(&mut mc, 8.0, 19.0, 850.0, 1.3);
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_SEC_OFF) as *mut u64,
                200u64,
            );
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_MUTUAL_PTR_OFF) as *mut *const i16,
                mc.as_ptr(),
            );
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_SELF_PTR_OFF) as *mut *const i16,
                sc.as_ptr(),
            );
            let fptr = frame_slot.as_mut_ptr() as *mut c_void;

            // 0x00 at +0x74 (even with 0x01 at old wrong offset +0x38) must be skipped.
            frame_slot[0x38] = 0x01;
            frame_slot[0x74] = 0x00;
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(CALLS.load(Ordering::SeqCst), 0);

            // 0x1D (stylus) at +0x74 must be skipped.
            frame_slot[0x38] = 0x00;
            frame_slot[0x74] = 0x1D;
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(CALLS.load(Ordering::SeqCst), 0);

            // 0x01 (normal touch) at +0x74 with 0x00 at +0x38 must be processed.
            frame_slot[0x38] = 0x00;
            frame_slot[0x74] = 0x01;
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(CALLS.load(Ordering::SeqCst), 1);

            // Non-0x01 valid capacitive frame (e.g. 0x02) at +0x74 must also be processed
            // (with sc_len = 0, so mutual-cap still drives touch reporting).
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_NSEC_OFF) as *mut u64,
                4_167_000u64,
            );
            frame_slot[0x74] = 0x02;
            let fptr = frame_slot.as_mut_ptr() as *mut c_void;
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(CALLS.load(Ordering::SeqCst), 2);

            assert_eq!((ops_ref.exit_fn.unwrap())(), 0);
        }
    }

    #[test]
    fn dry_mode_bypasses_gaussian_and_preserves_light_edge_peak() {
        let mut ctx = ThpOssAlgContext::new();
        ctx.configure(types::VENDOR_ID_TIANMA);
        ctx.set_mode(modes::MODE_EDGE_FILTER, 0);
        let sc = [0i16; SELF_LEN];
        let mut out = [HalReportPoint::empty(); MAX_FINGERS];

        // Light dry fingertip on the left keyboard edge (r=0, c=30, peak=380):
        // With dry-mode Gaussian bypassed, peak stays 380 (>= 360 edge fast path) and
        // emits immediate ACTION_DOWN without 30-50% attenuation.
        let mut mc = [0i16; ROWS * COLS];
        mc[0 * COLS + 30] = 380;
        mc[0 * COLS + 29] = 160;
        mc[0 * COLS + 31] = 160;
        mc[1 * COLS + 30] = 180;

        let (cnt, _, _) = ctx.process_frame(&mc, &sc, 100_000, false, &mut out);
        assert_eq!(
            ctx.preprocess.mc_diff.get(0, 30),
            380,
            "dry-mode frame must bypass Gaussian smoothing and preserve exact peak amplitude"
        );
        assert_eq!(cnt, 1, "light dry edge tap must emit immediate ACTION_DOWN");
        assert_eq!(out[0].point_action, ACTION_DOWN);
    }

    #[test]
    fn bridge_active_idle_scan_mode_transitions() {
        let _guard = BRIDGE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        static SCAN_ACTIVE_CALLS: AtomicUsize = AtomicUsize::new(0);
        static SCAN_IDLE_CALLS: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "C" fn mock_send_to_driver(cmd_id: i32, buf: *const c_void, len: i32) -> i32 {
            if cmd_id == DRIVER_CMD_LOCK_SCAN_MODE && !buf.is_null() && len == 1 {
                let mode = *(buf as *const u8);
                if mode == 0 {
                    SCAN_ACTIVE_CALLS.fetch_add(1, Ordering::SeqCst);
                } else if mode == 1 {
                    SCAN_IDLE_CALLS.fetch_add(1, Ordering::SeqCst);
                }
            }
            0
        }

        SCAN_ACTIVE_CALLS.store(0, Ordering::SeqCst);
        SCAN_IDLE_CALLS.store(0, Ordering::SeqCst);

        let mut cb = ThpAlgCallback::zeroed();
        cb.send_to_driver = Some(mock_send_to_driver);

        unsafe {
            let ops = register_alg_module(&cb);
            let ops_ref = &*ops;
            assert_eq!((ops_ref.init.unwrap())(0), 0);

            let mut frame_slot = [0u8; 0x510];
            frame_slot[DECODED_FRAME_TYPE_OFF] = DECODED_FRAME_TYPE_NORMAL_TOUCH;
            let empty_mc = [0i16; ROWS * COLS];
            let sc = [0i16; SELF_LEN];
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_MUTUAL_PTR_OFF) as *mut *const i16,
                empty_mc.as_ptr(),
            );
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_SELF_PTR_OFF) as *mut *const i16,
                sc.as_ptr(),
            );
            let fptr = frame_slot.as_mut_ptr() as *mut c_void;

            // First frame after init -> emits ACTIVE (0) once.
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_SEC_OFF) as *mut u64,
                10u64,
            );
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_NSEC_OFF) as *mut u64,
                0u64,
            );
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(SCAN_ACTIVE_CALLS.load(Ordering::SeqCst), 1);
            assert_eq!(SCAN_IDLE_CALLS.load(Ordering::SeqCst), 0);

            // 400 ms of zero peaks (< 500 ms idle_time_ms) -> still ACTIVE.
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_NSEC_OFF) as *mut u64,
                400_000_000u64,
            );
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(SCAN_IDLE_CALLS.load(Ordering::SeqCst), 0);

            // 550 ms of zero peaks (>= 500 ms) -> emits IDLE (1) once.
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_NSEC_OFF) as *mut u64,
                550_000_000u64,
            );
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(SCAN_IDLE_CALLS.load(Ordering::SeqCst), 1);

            // Next touch peak wakes scan mode back to ACTIVE (0).
            let mut touch_mc = [0i16; ROWS * COLS];
            stamp_finger(&mut touch_mc, 9.0, 19.0, 800.0, 1.2);
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_MUTUAL_PTR_OFF) as *mut *const i16,
                touch_mc.as_ptr(),
            );
            ptr::write_unaligned(
                frame_slot.as_mut_ptr().add(DECODED_FRAME_TS_NSEC_OFF) as *mut u64,
                560_000_000u64,
            );
            assert_eq!((ops_ref.update_diff_data.unwrap())(ptr::null_mut(), fptr), 0);
            assert_eq!(SCAN_ACTIVE_CALLS.load(Ordering::SeqCst), 2);

            assert_eq!((ops_ref.exit_fn.unwrap())(), 0);
        }
    }

    #[test]
    fn e2e_wide_flat_thumb_on_fod_region_tracks_steadily_without_stall() {
        let mut ctx = ThpOssAlgContext::new();
        ctx.cfg = AlgConfig::for_csot();
        let sc = [0i16; SELF_LEN];
        let base_patch: [[i16; 4]; 4] = [
            [187, 205, 195, 113],
            [190, 201, 189, 91],
            [195, 207, 144, 28],
            [177, 188, 120, 20],
        ];

        let mut down_seen = false;
        let mut tracked_slot: Option<usize> = None;
        let mut move_frames = 0usize;
        let mut reports = [HalReportPoint::empty(); MAX_FINGERS];

        for frame in 0..10u64 {
            let mut mc = [0i16; ROWS * COLS];
            let jitter: i16 = if frame % 2 == 0 { 0 } else { -6 };
            for dr in 0..4 {
                for dc in 0..4 {
                    let r = 7 + dr;
                    let c = 30 + dc;
                    mc[r * COLS + c] = base_patch[dr][dc] + jitter;
                }
            }
            // Add mild -18 ADC baseline droop around the wide thumb perimeter.
            for r in 5..=12 {
                for c in 28..=35 {
                    if mc[r * COLS + c] == 0 {
                        mc[r * COLS + c] = -18;
                    }
                }
            }

            let (cnt, _fod_active, _palm) =
                ctx.process_frame(&mc, &sc, 100_000_000 + frame * 8_333_333, false, &mut reports);
            assert!(
                !ctx.water_palm.water_mode,
                "frame {frame}: wide flat dry thumb must not latch water_mode"
            );
            if frame == 0 && cnt == 0 {
                // Standard 1-frame down-debounce (`skip_first_frame_num = 1`).
                continue;
            }
            assert_eq!(
                cnt, 1,
                "frame {frame}: wide flat thumb must report exactly 1 active point, got {cnt}"
            );
            let pt = reports[0];
            if !down_seen {
                assert_eq!(pt.point_action, ACTION_DOWN, "frame {frame}: expected ACTION_DOWN");
                down_seen = true;
                tracked_slot = Some(pt.slot_id());
            } else {
                assert_eq!(
                    pt.point_action, ACTION_MOVE,
                    "frame {frame}: wide flat thumb stalled or lifted unexpectedly"
                );
                assert_eq!(Some(pt.slot_id()), tracked_slot, "frame {frame}: slot ID changed");
                move_frames += 1;
            }
        }
        assert!(down_seen && move_frames >= 8, "expected ACTION_DOWN + >=8 continuous MOVE frames, got down={down_seen}, moves={move_frames}");
    }

    #[test]
    fn parse_config_preserves_kinetic_tap_lock_ini_values_and_mode_tap_stability() {
        let _guard = BRIDGE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        unsafe extern "C" fn mock_get_int(_tree: *const c_void, key: *const u8, def: i32) -> i32 {
            if key.is_null() {
                return def;
            }
            let mut len = 0usize;
            while len < 128 && *key.add(len) != 0 {
                len += 1;
            }
            let k = core::slice::from_raw_parts(key, len);
            match k {
                b"project_infor.project_vendor_id" => types::VENDOR_ID_TIANMA as i32,
                b"jitter.first_jitter_lock_dis" => 18,
                b"jitter.first_jitter_lock_dis_game_mode" => 12,
                b"jitter.first_jitter_lock_dis_max" => 18,
                b"jitter.first_jitter_lock_dis_min" => 8,
                b"jitter.first_jitter_stable_frame" => 14,
                b"jitter.first_jitter_stable_frame_game_mode" => 8,
                b"jitter.stable_jitter_lock_dis" => 8,
                b"jitter.stable_jitter_lock_dis_game_mode" => 5,
                b"jitter.big_thumb_lock_dis" => 34,
                b"jitter.move_jitter_lock_dis" => 6, // must stay forced to 0
                _ => def,
            }
        }

        let cb = ThpAlgCallback::zeroed();
        unsafe {
            let ops = register_alg_module(&cb);
            let ops_ref = &*ops;
            assert_eq!((ops_ref.init.unwrap())(0), 0);

            let cfg_ops = ThpConfigOps {
                reserved_00: ptr::null_mut(),
                get_int: Some(mock_get_int),
                get_int_array: None,
                get_string: None,
            };
            let dummy_tree = 1u8;
            assert_eq!(
                (ops_ref.parse_config.unwrap())(
                    ptr::null_mut(),
                    &dummy_tree as *const u8 as *mut c_void,
                    &cfg_ops as *const ThpConfigOps as *mut c_void,
                    -1,
                    128_000,
                    277_200,
                    39,
                    18,
                ),
                0
            );

            let ctx = (*addr_of!(ALG_BRIDGE)).ctx;
            assert!(!ctx.is_null());
            let cfg = &(*ctx).cfg;
            assert_eq!(cfg.first_jitter_lock_dis, 18);
            assert_eq!(cfg.first_jitter_lock_dis_game, 12);
            assert_eq!(cfg.first_jitter_max, 18);
            assert_eq!(cfg.first_jitter_min, 8);
            assert_eq!(cfg.first_jitter_stable_frame, 14);
            assert_eq!(cfg.first_jitter_stable_frame_game, 8);
            assert_eq!(cfg.stable_jitter_lock_dis, 8);
            assert_eq!(cfg.stable_jitter_lock_dis_game, 5);
            assert_eq!(cfg.big_thumb_lock_dis, 34);
            assert_eq!(cfg.move_jitter_lock_dis, 0);

            // SET + GET MODE_TAP_STABILITY (5) through bridge mirror
            let mut cmd = ThpCommonData {
                touch_id: 0,
                cmd: THP_CMD_SET_CUR_VALUE,
                mode: modes::MODE_TAP_STABILITY as u16,
                data_len: 1,
                reserved_pad: 0,
                data_buf: [0; 256],
            };
            cmd.data_buf[0] = 2;
            let mut fwd = 99i32;
            assert_eq!((ops_ref.receive_common_data.unwrap())(&mut cmd, &mut fwd), 0);
            assert_eq!(fwd, 0);

            let mut get_cmd = ThpCommonData {
                touch_id: 0,
                cmd: THP_CMD_GET_CUR_VALUE,
                mode: modes::MODE_TAP_STABILITY as u16,
                data_len: 0,
                reserved_pad: 0,
                data_buf: [0; 256],
            };
            assert_eq!(
                (ops_ref.receive_common_data.unwrap())(&mut get_cmd, ptr::null_mut()),
                0
            );
            assert_eq!(get_cmd.data_buf[0], 2);

            assert_eq!((ops_ref.exit_fn.unwrap())(), 0);
        }
    }
}
