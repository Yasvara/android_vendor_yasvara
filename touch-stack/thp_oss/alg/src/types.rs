// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Shared `#![no_std]` data structures and panel configurations for `thp_oss_alg`.

/// Mutual-cap RX rows (Novatek NT36xxx on SM8735 Onyx).
pub const ROWS: usize = 18;
/// Mutual-cap TX columns.
pub const COLS: usize = 39;
/// SIMD-aligned row stride (`40 = 5 * 8` lanes of `i16` for ARM64 NEON `int16x8_t`).
pub const STRIDE: usize = 40;
/// Self-cap node count (`18 RX + 39 TX`).
pub const SELF_LEN: usize = 57;
/// Maximum simultaneous fingers reported to HAL/uinput.
pub const MAX_FINGERS: usize = 10;
/// Maximum internal tracking slots.
pub const MAX_SLOTS: usize = 12;
/// Maximum positive/negative peaks per frame.
pub const MAX_PEAKS: usize = 32;
/// Maximum connected domains per frame.
pub const MAX_DOMAINS: usize = 32;
/// Display X resolution in physical pixels.
pub const SCREEN_W: i32 = 1280;
/// Display Y resolution in physical pixels.
pub const SCREEN_H: i32 = 2772;
/// Internal sub-pixel coordinate multiplier (`1 px = 100 units`).
pub const SUPER_RES: i32 = 100;
/// Maximum valid scaled X coordinate (`127999`).
pub const MAX_X: i32 = SCREEN_W * SUPER_RES - 1;
/// Maximum valid scaled Y coordinate (`277199`).
pub const MAX_Y: i32 = SCREEN_H * SUPER_RES - 1;

/// Panel vendor IDs from `o10u_nova_*_thp_config.ini`.
pub const VENDOR_ID_CSOT: u32 = 5;
pub const VENDOR_ID_TIANMA: u32 = 25;
/// Touch IC vendor ID (`5` = Novatek NT36xxx).
pub const IC_VENDOR_ID_NOVATEK: u32 = 5;

/// `HalReportPoint::point_action` constants.
pub const ACTION_NONE: i32 = -1;
pub const ACTION_DOWN: i32 = 0;
pub const ACTION_MOVE: i32 = 1;
pub const ACTION_UP: i32 = 2;

/// `HalReportPoint::prop` indices.
pub const PROP_SLOT_ID: usize = 0;
pub const PROP_MAJOR: usize = 1;
pub const PROP_MINOR: usize = 2;
pub const PROP_ORIENTATION: usize = 3;
pub const PROP_PRESSURE: usize = 4;
pub const PROP_AREA: usize = 5;
pub const PROP_FOD_FLAG: usize = 6;
pub const PROP_PALM_FLAG: usize = 7;
pub const PROP_AOD_SLOT9: usize = 8;
pub const PROP_RESERVED: usize = 9;

/// 16-byte aligned `18 × 40` matrix for NEON-friendly mutual-cap processing.
/// Column `39` is a zero/sentinel padding column so each row is `5 × int16x8_t`.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
pub struct Matrix18x40 {
    pub data: [i16; ROWS * STRIDE],
}

impl Default for Matrix18x40 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Matrix18x40 {
    #[inline]
    pub const fn new() -> Self {
        Self {
            data: [0; ROWS * STRIDE],
        }
    }

    #[inline]
    pub fn zero(&mut self) {
        for v in self.data.iter_mut() {
            *v = 0;
        }
    }

    #[inline]
    pub fn get(&self, row: usize, col: usize) -> i16 {
        if row < ROWS && col < STRIDE {
            self.data[row * STRIDE + col]
        } else {
            0
        }
    }

    #[inline]
    pub fn set(&mut self, row: usize, col: usize, val: i16) {
        if row < ROWS && col < STRIDE {
            self.data[row * STRIDE + col] = val;
        }
    }

    #[inline]
    pub fn row(&self, row: usize) -> &[i16] {
        let start = row * STRIDE;
        &self.data[start..start + STRIDE]
    }

    #[inline]
    pub fn row_mut(&mut self, row: usize) -> &mut [i16] {
        let start = row * STRIDE;
        &mut self.data[start..start + STRIDE]
    }

    /// Clears the SIMD padding column (`col == 39`) across all 18 rows.
    #[inline]
    pub fn zero_pad_col(&mut self) {
        let mut r = 0;
        while r < ROWS {
            self.data[r * STRIDE + COLS] = 0;
            r += 1;
        }
    }

    /// Copies a packed `18 × 39` (`702`-element) raw frame into this padded `18 × 40` matrix.
    pub fn load_from_packed(&mut self, raw: &[i16]) {
        let mut r = 0;
        while r < ROWS {
            let src_base = r * COLS;
            let dst_base = r * STRIDE;
            let mut c = 0;
            while c < COLS {
                let idx = src_base + c;
                self.data[dst_base + c] = if idx < raw.len() { raw[idx] } else { 0 };
                c += 1;
            }
            self.data[dst_base + COLS] = 0;
            r += 1;
        }
    }
}

/// Exact 56-byte HAL report point structure matching `libtouchreport_hal.so`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HalReportPoint {
    pub input_style: i32,
    pub x: i32,
    pub y: i32,
    pub prop: [i32; 10],
    pub point_action: i32,
}

const _: () = assert!(core::mem::size_of::<HalReportPoint>() == 56);

impl Default for HalReportPoint {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl HalReportPoint {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            input_style: 0,
            x: 0,
            y: 0,
            prop: [0; 10],
            point_action: ACTION_NONE,
        }
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.point_action >= ACTION_DOWN && self.point_action <= ACTION_UP
    }

    #[inline]
    pub const fn slot_id(&self) -> usize {
        if self.prop[PROP_SLOT_ID] < 0 {
            0
        } else {
            self.prop[PROP_SLOT_ID] as usize
        }
    }

    #[inline]
    pub const fn fod_active(&self) -> bool {
        self.prop[PROP_FOD_FLAG] != 0
    }
}

/// Local extremum peak in the `18 × 39` mutual-cap diff matrix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Peak {
    pub rx: u8,
    pub tx: u8,
    pub val: i16,
    pub orig_val: i16,
    pub domain_id: u8,
    pub is_edge: bool,
    pub active: bool,
    pub valid: bool,
}

/// Clustered & centroid-resolved touch candidate before slot assignment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TouchCandidate {
    pub x: i32,
    pub y: i32,
    pub peak_val: i32,
    pub prev_peak_diff: i32,
    pub diff_sum: i32,
    pub area: i32,
    pub border_node_count: u16,
    pub major: i32,
    pub minor: i32,
    pub orientation: i32,
    /// Single-pass 2×2 covariance eccentricity `kappa = sqrt(lambda_1 / lambda_2)` in milli-units (`1000 = 1.0`).
    pub cov_kappa_milli: u16,
    /// Squared cosine of principal eigenvector vs nearest bezel tangent (`0..=1000`).
    pub cov_cos2_phi_milli: u16,
    pub peak_rx: u8,
    pub peak_tx: u8,
    pub min_rx: u8,
    pub max_rx: u8,
    pub min_tx: u8,
    pub max_tx: u8,
    pub domain_id: u8,
    pub is_edge: bool,
    pub is_corner: bool,
    pub is_palm: bool,
    pub valid: bool,
}

/// Per-slot tracked finger state flowing from tracker -> edge filter -> FOD -> HAL report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrackedFinger {
    pub id: u8,
    pub active: bool,
    /// Internal status: `0 = UP`, `1 = DOWN`, `2 = MOVE`.
    pub status: u8,
    /// Filtered/reported X in `super_resolution = 100` space (`0..127999`).
    pub x: i32,
    /// Filtered/reported Y in `super_resolution = 100` space (`0..277199`).
    pub y: i32,
    /// Unfiltered raw centroid X.
    pub raw_x: i32,
    /// Unfiltered raw centroid Y.
    pub raw_y: i32,
    pub peak_val: i32,
    pub area: i32,
    pub border_node_count: u16,
    pub major: i32,
    pub minor: i32,
    pub orientation: i32,
    /// Single-pass 2×2 covariance eccentricity `kappa` in milli-units (`0` if unset).
    pub cov_kappa_milli: u16,
    /// Squared cosine of principal eigenvector vs nearest bezel tangent (`0..=1000`).
    pub cov_cos2_phi_milli: u16,
    pub min_rx: u8,
    pub max_rx: u8,
    pub min_tx: u8,
    pub max_tx: u8,
    pub hold_frames: u32,
    pub down_ts_us: u64,
    pub is_palm: bool,
    pub is_edge: bool,
    pub fod_flag: bool,
    pub suppressed: bool,
}

impl TrackedFinger {
    /// Converts this tracked finger into a 56-byte `HalReportPoint`.
    pub fn to_hal_point(&self, aod_slot9: bool) -> HalReportPoint {
        let action = match self.status {
            1 => ACTION_DOWN,
            2 => ACTION_MOVE,
            0 => ACTION_UP,
            _ => ACTION_NONE,
        };
        let mut pt = HalReportPoint {
            input_style: 0,
            x: self.x.clamp(0, MAX_X),
            y: self.y.clamp(0, MAX_Y),
            prop: [0; 10],
            point_action: action,
        };
        pt.prop[PROP_SLOT_ID] = self.id as i32;
        pt.prop[PROP_MAJOR] = self.major;
        pt.prop[PROP_MINOR] = self.minor;
        pt.prop[PROP_ORIENTATION] = self.orientation;
        pt.prop[PROP_PRESSURE] = if self.peak_val > 0 { self.peak_val } else { 1 };
        pt.prop[PROP_AREA] = self.area;
        pt.prop[PROP_FOD_FLAG] = if self.fod_flag { 1 } else { 0 };
        pt.prop[PROP_PALM_FLAG] = if self.is_palm { 1 } else { 0 };
        pt.prop[PROP_AOD_SLOT9] = if aod_slot9 { 1 } else { 0 };
        pt
    }
}

/// Complete algorithm & runtime mode configuration.
/// `Default::default()` matches Tianma (`o10u_nova_tm_thp_config.ini`);
/// `AlgConfig::for_csot()` matches CSOT (`o10u_nova_csot_thp_config.ini`).
#[derive(Clone, Copy, Debug)]
pub struct AlgConfig {
    // Panel identity & geometry
    pub project_vendor_id: u32,
    pub ic_vendor_id: u32,
    pub screen_w: i32,
    pub screen_h: i32,
    pub super_res: i32,
    pub normal_super_res: i32,
    pub game_super_res: i32,

    // Preprocess / baseline / peak thresholds
    pub use_diff_frame: bool,
    pub base_mode: i32,
    pub base_refresh_cnt: i32,
    pub mc_base_trace_rate: i32,
    pub gaussian_kernel_core: i16,
    pub filter_noise: i16,
    pub domain_noise: i16,
    pub mc_peak_thd: i16,
    pub mc_neg_peak_thd: i16,
    pub sc_touch_thd: i16,
    pub mc_area_thd: i16,
    pub mc_neg_area_thd: i16,
    pub island_th: i16,
    pub coor_cal_reduce_level: i32,
    pub skip_first_frame_num: u8,

    // Water & palm rejection thresholds
    pub water_check_thd: i16,
    pub water_peak_sum_thd: i32,
    pub water_dynamic_high_thd: i16,
    pub finger_touch_thd: i16,
    pub palm_mode: i32,
    pub palm_info_cnt_filter: i32,
    pub palm_info_coe_filter: i32,
    pub palm_big_area_thd_min: i16,
    pub palm_peak_thd_min: i16,
    pub bigarea_retaining_timeout: u32,
    pub nf_filter_thd: i16,

    // Touch down/up & point-filter thresholds
    pub touch_down_threshold: i32,
    pub touch_up_threshold: i32,
    pub touch_up_threshold_max: i32,
    pub touch_up_threshold_min: i32,
    pub point_filter_thd: i32,
    pub point_filter_small_thd: i32,
    pub point_filter_big_thd: i32,
    pub point_filter_area_max: i32,

    // Jitter & smoothing (game mode step count = 3 -> step_div = 2)
    pub game_mode_step_num: i32,
    pub first_jitter_lock_dis: i32,
    pub first_jitter_lock_dis_game: i32,
    pub first_jitter_max: i32,
    pub first_jitter_min: i32,
    pub first_jitter_stable_frame: u32,
    pub first_jitter_stable_frame_game: u32,
    pub stable_jitter_lock_dis: i32,
    pub stable_jitter_lock_dis_game: i32,
    pub move_jitter_lock_dis: i32,
    pub move_jitter_max: i32,
    pub move_jitter_min: i32,
    pub up_jitter_lock_dis: i32,
    pub big_thumb_lock_dis: i32,
    pub alpha_angle_const: i32,
    pub alpha_angle_max: i32,
    pub alpha_angle_min: i32,

    // Edge filter parameters (in physical pixels; scaled by super_res internally)
    pub edge_panel_type: u8,
    pub pad_edge_suppression_en: bool,
    pub edge_area_peak_thd: i16,
    pub edge_area_peak_num_thd: i32,
    pub edge_filting_move_distance: i32,
    pub big_area_edge_filting_move_distance: i32,
    pub edge_trend_pixel: i32,
    pub edge_catching_count_min: u32,
    pub edge_catching_count_max: u32,
    pub edge_catching_dis_min: i32,
    pub edge_catching_dis_max: i32,
    pub zone_edge_long_press_time_limit_us: u64,
    pub zone_corner_report_time_limit_us: u64,
    pub zone_edge_report_time_limit_after_us: u64,
    pub zone_normal_up_time_limit_us: u64,
    pub cornerfilter_area_step: [i32; 4],
    pub game_long_side_for_vertical: i32,
    pub game_corner_long_size_for_vertical: i32,
    pub game_corner_short_size_for_vertical: i32,
    pub game_long_side_for_horizon: i32,
    pub game_short_size_for_horizon: i32,
    pub game_dead_short_size_for_horizon: i32,
    pub game_new_corner_size: i32,

    // Optical FOD parameters
    pub fod_lx: i32,
    pub fod_ly: i32,
    pub fod_x_size: i32,
    pub fod_y_size: i32,
    pub fod_rx_start: usize,
    pub fod_rx_end: usize,
    pub fod_tx_start: usize,
    pub fod_tx_end: usize,
    pub fod_area_overlap: i32,
    pub fod_peak_thd: i16,

    // Runtime mode flags & timers
    pub game_mode: bool,
    pub glove_mode: bool,
    pub expert_mode: bool,
    pub expert_preset: u8,
    pub tap_stability_level: u8,
    pub tolerance_level: u8,
    pub move_jitter_mode: u8,
    pub camera_mode: bool,
    pub edge_filter_level: u8,
    pub panel_orientation: u8,
    pub fod_mode: u8,
    pub hok_mode: bool,
    pub super_report_mode: bool,
    pub game_perf_mode: bool,
    pub vsync_report_enable: bool,
    pub vsync_active: bool,
    pub ic_report_rate_hz: i32,
    pub idle_time_ms: i32,
    pub idle_baseline_time_ms: i32,

    // Yasvara custom modes (20000, 20001, 20002)
    pub interp_target_hz: u32,
    pub pred_damping: u8,
    pub telemetry_flags: u32,
}

impl Default for AlgConfig {
    /// Exact Tianma (`o10u_nova_tm_thp_config.ini`) defaults (`vendor_id = 25`,
    /// `point_filter_small_thd = 450`).
    fn default() -> Self {
        Self::for_tianma()
    }
}

impl AlgConfig {
    /// Exact Tianma (`o10u_nova_tm_thp_config.ini`, `{2025, 04, 25, 001}`) configuration.
    pub const fn for_tianma() -> Self {
        Self {
            project_vendor_id: VENDOR_ID_TIANMA,
            ic_vendor_id: IC_VENDOR_ID_NOVATEK,
            screen_w: SCREEN_W,
            screen_h: SCREEN_H,
            super_res: SUPER_RES,
            normal_super_res: 1,
            game_super_res: 16,

            use_diff_frame: true,
            base_mode: 0,
            base_refresh_cnt: 8,
            mc_base_trace_rate: 12,
            gaussian_kernel_core: 8,
            filter_noise: 100,
            domain_noise: 100,
            mc_peak_thd: 220,
            mc_neg_peak_thd: -220,
            sc_touch_thd: 200,
            mc_area_thd: 300,
            mc_neg_area_thd: -300,
            island_th: 200,
            coor_cal_reduce_level: 25,
            skip_first_frame_num: 1,

            water_check_thd: 100,
            water_peak_sum_thd: 1000,
            water_dynamic_high_thd: 480,
            finger_touch_thd: 610,
            palm_mode: 0,
            palm_info_cnt_filter: 49,
            palm_info_coe_filter: 6,
            palm_big_area_thd_min: 200,
            palm_peak_thd_min: 300,
            bigarea_retaining_timeout: 20,
            nf_filter_thd: 550,

            touch_down_threshold: 300,
            touch_up_threshold: 220,
            touch_up_threshold_max: 300,
            touch_up_threshold_min: 150,
            point_filter_thd: 500,
            point_filter_small_thd: 450,
            point_filter_big_thd: 650,
            point_filter_area_max: 7,

            game_mode_step_num: 3,
            first_jitter_lock_dis: 18,
            first_jitter_lock_dis_game: 12,
            first_jitter_max: 18,
            first_jitter_min: 8,
            first_jitter_stable_frame: 14,
            first_jitter_stable_frame_game: 8,
            stable_jitter_lock_dis: 8,
            stable_jitter_lock_dis_game: 5,
            move_jitter_lock_dis: 0,
            move_jitter_max: 0,
            move_jitter_min: 0,
            up_jitter_lock_dis: 30,
            big_thumb_lock_dis: 34,
            alpha_angle_const: 90,
            alpha_angle_max: 200,
            alpha_angle_min: 20,

            edge_panel_type: 1,
            pad_edge_suppression_en: false,
            edge_area_peak_thd: 100,
            edge_area_peak_num_thd: 9,
            edge_filting_move_distance: 150,
            big_area_edge_filting_move_distance: 300,
            edge_trend_pixel: 50,
            edge_catching_count_min: 5,
            edge_catching_count_max: 20,
            edge_catching_dis_min: 10,
            edge_catching_dis_max: 20,
            zone_edge_long_press_time_limit_us: 500_000,
            zone_corner_report_time_limit_us: 500_000,
            zone_edge_report_time_limit_after_us: 30_000,
            zone_normal_up_time_limit_us: 200_000,
            cornerfilter_area_step: [0, 150, 280, 400],
            game_long_side_for_vertical: 60,
            game_corner_long_size_for_vertical: 400,
            game_corner_short_size_for_vertical: 250,
            game_long_side_for_horizon: 60,
            game_short_size_for_horizon: 70,
            game_dead_short_size_for_horizon: 7,
            game_new_corner_size: 100,

            fod_lx: 535,
            fod_ly: 2413,
            fod_x_size: 210,
            fod_y_size: 210,
            fod_rx_start: 8,
            fod_rx_end: 9,
            fod_tx_start: 33,
            fod_tx_end: 36,
            fod_area_overlap: 30,
            fod_peak_thd: 120,

            game_mode: false,
            glove_mode: false,
            expert_mode: false,
            expert_preset: 0,
            tap_stability_level: 1,
            tolerance_level: 1,
            move_jitter_mode: 0,
            camera_mode: false,
            edge_filter_level: 0,
            panel_orientation: 0,
            fod_mode: 1,
            hok_mode: false,
            super_report_mode: false,
            game_perf_mode: false,
            vsync_report_enable: false,
            vsync_active: false,
            ic_report_rate_hz: 240,
            idle_time_ms: 500,
            idle_baseline_time_ms: 400,

            interp_target_hz: 240,
            pred_damping: 50,
            telemetry_flags: 0,
        }
    }

    /// Exact CSOT (`o10u_nova_csot_thp_config.ini`, `{2025, 03, 12, 001}`) configuration.
    /// Differs from Tianma only in `project_vendor_id = 5` and `point_filter_small_thd = 400`.
    pub const fn for_csot() -> Self {
        let mut cfg = Self::for_tianma();
        cfg.project_vendor_id = VENDOR_ID_CSOT;
        cfg.point_filter_small_thd = 400;
        cfg
    }
}
