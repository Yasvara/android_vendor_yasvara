// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Edge/palm grip rejection (`report_point_edge_filter`) and optical FOD detection
//! (`fod_check_report`) matching `libtouchreport_alg.so` (`specs/05_alg_edge_fod_modes_interp.md`).

use crate::types::{
    AlgConfig, Matrix18x40, TrackedFinger, MAX_SLOTS, MAX_X, MAX_Y,
};

pub const MAX_ZONES: usize = 12;

/// Edge zone types (`DAT_001d5358` priority order: higher type wins on reverse lookup).
pub const ZONE_CORNER: u8 = 0;
pub const ZONE_EDGE: u8 = 1;
pub const ZONE_GAME_NEW_CORNER: u8 = 2;
pub const ZONE_SUPPRESSED_CORNER: u8 = 3;
pub const ZONE_BIG_AREA_PALM: u8 = 4;
pub const ZONE_EXTENDED_EDGE: u8 = 5;
pub const ZONE_GESTURE_STRIP: u8 = 6;
pub const ZONE_EDGE_WATER: u8 = 7;
pub const ZONE_NORMAL: u8 = 8;

/// Per-slot edge filter state (`DAT_001d4e08`).
pub const SLOT_IDLE: u8 = 0;
pub const SLOT_PASS_THROUGH: u8 = 1;
pub const SLOT_HELD: u8 = 3;
pub const SLOT_CATCHING: u8 = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EdgeZone {
    pub zone_type: u8,
    pub orient: u8,
    pub x0: i32,
    pub y0: i32,
    pub x1: i32,
    pub y1: i32,
    pub valid: bool,
}

impl EdgeZone {
    #[inline]
    pub const fn contains(&self, x: i32, y: i32) -> bool {
        self.valid && x >= self.x0 && x <= self.x1 && y >= self.y0 && y <= self.y1
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SlotEdgeState {
    state: u8,
    zone_type: u8,
    down_x: i32,
    down_y: i32,
    last_x: i32,
    last_y: i32,
    down_ts_us: u64,
    held_frames: u32,
    catch_step: u32,
    catch_total: u32,
    palm_flag: bool,
    trend_palm_flag: bool,
    synth_tap_frames: u8,
}

/// Edge & palm grip filter state machine (`report_point_edge_filter`).
#[derive(Clone, Copy, Debug)]
pub struct EdgeFilterState {
    zones: [EdgeZone; MAX_ZONES],
    zone_count: usize,
    slots: [SlotEdgeState; MAX_SLOTS],
    last_release_ts_us: [u64; MAX_SLOTS],
    last_normal_up_ts_us: u64,
}

impl Default for EdgeFilterState {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeFilterState {
    pub const fn new() -> Self {
        Self {
            zones: [EdgeZone {
                zone_type: ZONE_NORMAL,
                orient: 0,
                x0: 0,
                y0: 0,
                x1: 0,
                y1: 0,
                valid: false,
            }; MAX_ZONES],
            zone_count: 0,
            slots: [SlotEdgeState {
                state: SLOT_IDLE,
                zone_type: ZONE_NORMAL,
                down_x: 0,
                down_y: 0,
                last_x: 0,
                last_y: 0,
                down_ts_us: 0,
                held_frames: 0,
                catch_step: 0,
                catch_total: 0,
                palm_flag: false,
                trend_palm_flag: false,
                synth_tap_frames: 0,
            }; MAX_SLOTS],
            last_release_ts_us: [0; MAX_SLOTS],
            last_normal_up_ts_us: 0,
        }
    }

    pub fn reset(&mut self, cfg: &AlgConfig) {
        self.slots = [SlotEdgeState::default(); MAX_SLOTS];
        self.last_release_ts_us = [0; MAX_SLOTS];
        self.last_normal_up_ts_us = 0;
        self.rebuild_zones(cfg);
    }

    pub fn clear_zones(&mut self) {
        self.zone_count = 0;
        for z in self.zones.iter_mut() {
            z.valid = false;
        }
    }

    /// Inserts a zone in ascending `zone_type` order (`add_zone_range`, `FUN_0016e174`).
    pub fn add_zone_range(
        &mut self,
        zone_type: u8,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        orient: u8,
    ) {
        if self.zone_count >= MAX_ZONES || x0 > x1 || y0 > y1 {
            return;
        }
        let mut pos = self.zone_count;
        while pos > 0 && self.zones[pos - 1].zone_type > zone_type {
            self.zones[pos] = self.zones[pos - 1];
            pos -= 1;
        }
        self.zones[pos] = EdgeZone {
            zone_type,
            orient,
            x0,
            y0,
            x1,
            y1,
            valid: true,
        };
        self.zone_count += 1;
    }

    /// Queries highest-priority matching zone in reverse order (`get_point_zone_type`).
    pub fn get_point_zone_type(&self, x: i32, y: i32) -> u8 {
        let mut idx = self.zone_count;
        while idx > 0 {
            idx -= 1;
            if self.zones[idx].contains(x, y) {
                return self.zones[idx].zone_type;
            }
        }
        ZONE_NORMAL
    }

    pub fn zone_count(&self) -> usize {
        self.zone_count
    }

    /// Rebuilds portrait/landscape normal & game edge/corner/gesture zones
    /// (`update_normal_edgefilter` + `update_game_edgefilter` + `alg_edge_filter_check`).
    pub fn rebuild_zones(&mut self, cfg: &AlgConfig) {
        self.clear_zones();
        let s = cfg.super_res;
        let w = cfg.screen_w * s - 1;
        let h = cfg.screen_h * s - 1;
        let orient = cfg.panel_orientation & 3;

        if cfg.game_mode && cfg.edge_filter_level > 0 {
            let lvl = (cfg.edge_filter_level as usize).min(3);
            let fv = cfg.cornerfilter_area_step[lvl] * s;

            if orient == 0 || orient == 2 {
                // Game Portrait — register broad EDGE / GESTURE_STRIP first so
                // higher-priority CORNER zones win in reverse-order lookup.
                let cw = cfg.game_corner_short_size_for_vertical * s;
                let ch = cfg.game_corner_long_size_for_vertical * s;
                let ew = cfg.game_long_side_for_vertical * s;

                self.add_zone_range(ZONE_EDGE, 0, 0, ew, h, orient);
                self.add_zone_range(ZONE_EDGE, w - ew, 0, w, h, orient);
                // Bottom gesture strip
                self.add_zone_range(ZONE_GESTURE_STRIP, 0, h - 100 * s, w, h - 44 * s, orient);
                if orient == 0 {
                    self.add_zone_range(ZONE_CORNER, 0, h - ch, cw, h, orient);
                    self.add_zone_range(ZONE_CORNER, w - cw, h - ch, w, h, orient);
                } else {
                    self.add_zone_range(ZONE_CORNER, 0, 0, cw, ch, orient);
                    self.add_zone_range(ZONE_CORNER, w - cw, 0, w, ch, orient);
                }
            } else {
                // Game Landscape (orient 1 = 90° CCW, orient 3 = 270° CW)
                // Register EDGE / GESTURE_STRIP first so CORNER / GAME_NEW_CORNER win.
                let ew_x = cfg.game_long_side_for_horizon * s;
                let ew_y = cfg.game_short_size_for_horizon * s;
                let inner = cfg.game_new_corner_size * s;

                self.add_zone_range(ZONE_EDGE, 0, 0, ew_x, h, orient);
                self.add_zone_range(ZONE_EDGE, w - ew_x, 0, w, h, orient);
                self.add_zone_range(ZONE_EDGE, 0, 0, w, ew_y, orient);
                self.add_zone_range(ZONE_EDGE, 0, h - ew_y, w, h, orient);
                // Landscape gesture strips
                self.add_zone_range(ZONE_GESTURE_STRIP, 0, 55 * s, w, 100 * s, orient);
                self.add_zone_range(ZONE_GESTURE_STRIP, 0, h - 100 * s, w, h - 55 * s, orient);
                if fv > 0 {
                    if orient == 1 {
                        self.add_zone_range(ZONE_CORNER, 0, 0, fv, fv, orient);
                        self.add_zone_range(ZONE_CORNER, 0, h - fv, fv, h, orient);
                    } else {
                        self.add_zone_range(ZONE_CORNER, w - fv, 0, w, fv, orient);
                        self.add_zone_range(ZONE_CORNER, w - fv, h - fv, w, h, orient);
                    }
                }
                if !cfg.pad_edge_suppression_en && inner > 0 {
                    if orient == 1 {
                        self.add_zone_range(ZONE_GAME_NEW_CORNER, 0, 0, inner, inner, orient);
                        self.add_zone_range(ZONE_GAME_NEW_CORNER, 0, h - inner, inner, h, orient);
                    } else {
                        self.add_zone_range(ZONE_GAME_NEW_CORNER, w - inner, 0, w, inner, orient);
                        self.add_zone_range(
                            ZONE_GAME_NEW_CORNER,
                            w - inner,
                            h - inner,
                            w,
                            h,
                            orient,
                        );
                    }
                }
            }
        } else if cfg.edge_filter_level > 0 {
            // Normal Mode Portrait (orient 0 or 2) — register EDGE before CORNER so CORNER wins.
            let cw = (cfg.game_corner_short_size_for_vertical * 18 / 25) * s; // 180 px
            let ch = cfg.game_corner_long_size_for_vertical * s; // 400 px
            let ew = cfg.game_long_side_for_vertical * s; // 60 px
            let tb = if cfg.camera_mode {
                40 * s
            } else if cfg.pad_edge_suppression_en {
                10 * s
            } else {
                20 * s
            };

            self.add_zone_range(ZONE_EDGE, 0, 0, ew, h, orient);
            self.add_zone_range(ZONE_EDGE, w - ew, 0, w, h, orient);
            self.add_zone_range(ZONE_EDGE, 0, 0, w, tb, orient);
            self.add_zone_range(ZONE_EDGE, 0, h - tb, w, h, orient);
            if orient == 2 {
                self.add_zone_range(ZONE_CORNER, 0, 0, cw, ch, orient);
                self.add_zone_range(ZONE_CORNER, w - cw, 0, w, ch, orient);
            } else {
                self.add_zone_range(ZONE_CORNER, 0, h - ch, cw, h, orient);
                self.add_zone_range(ZONE_CORNER, w - cw, h - ch, w, h, orient);
            }
        }
    }

    /// Runs `report_point_edge_filter` across all tracked slots.
    /// - Blocks palm/grip contacts while preserving inward back-gestures and clean edge taps.
    pub fn report_point_edge_filter(
        &mut self,
        cfg: &AlgConfig,
        fingers: &mut [TrackedFinger; MAX_SLOTS],
        now_us: u64,
    ) {
        let s = cfg.super_res;
        let move_dis = cfg.edge_filting_move_distance * s;
        let big_move_dis = cfg.big_area_edge_filting_move_distance * s;
        let dead_rim = cfg.game_dead_short_size_for_horizon * s;
        let rim_3px = 3 * s;
        let w = cfg.screen_w * s - 1;
        let h = cfg.screen_h * s - 1;

        for idx in 0..MAX_SLOTS {
            let f = &mut fingers[idx];
            let cur_zone = self.get_point_zone_type(f.x, f.y);
            let st = &mut self.slots[idx];

            // Emit remaining synthetic clean-tap UP frame if pending from previous frame
            if !f.active && st.synth_tap_frames > 0 {
                st.synth_tap_frames -= 1;
                f.active = true;
                f.id = idx as u8;
                f.x = st.down_x;
                f.y = st.down_y;
                f.status = if st.synth_tap_frames == 0 { 0 } else { 2 };
                f.suppressed = false;
                if st.synth_tap_frames == 0 {
                    st.state = SLOT_IDLE;
                }
                continue;
            }

            if !f.active {
                st.state = SLOT_IDLE;
                continue;
            }

            // If a synthetic tap was pending from the previous frame and a new active
            // touch arrives immediately (bounce/re-allocated slot), emit the closing
            // ACTION_UP first so the slot is NEVER left stuck ACTION_DOWN (auto-repeat).
            if st.synth_tap_frames > 0 {
                f.active = true;
                f.id = idx as u8;
                f.status = 0;
                f.x = st.down_x;
                f.y = st.down_y;
                f.suppressed = false;
                st.synth_tap_frames = 0;
                st.state = SLOT_IDLE;
                continue;
            }

            // Finger UP transition
            if f.status == 0 {
                match st.state {
                    SLOT_PASS_THROUGH | SLOT_CATCHING => {
                        if st.zone_type == ZONE_NORMAL {
                            self.last_normal_up_ts_us = now_us;
                        }
                        self.last_release_ts_us[idx] = now_us;
                        f.suppressed = false;
                        st.state = SLOT_IDLE;
                    }
                    SLOT_HELD => {
                        // Quick-click / edge-tap recovery (`release_check_add_point`, FUN_00169118)
                        let dt = now_us.saturating_sub(st.down_ts_us);
                        let clean = !st.palm_flag && !st.trend_palm_flag && !f.is_palm;
                        let in_3px_rim = st.down_x <= rim_3px
                            || st.down_x >= w - rim_3px
                            || st.down_y <= rim_3px
                            || st.down_y >= h - rim_3px;
                        let rim_ok = !in_3px_rim
                            || now_us.saturating_sub(self.last_normal_up_ts_us)
                                > cfg.zone_normal_up_time_limit_us;

                        let synth_ok = clean
                            && match st.zone_type {
                                ZONE_CORNER | ZONE_GAME_NEW_CORNER => {
                                    dt >= 16_001
                                        && dt <= cfg.zone_corner_report_time_limit_us
                                        && rim_ok
                                }
                                ZONE_EDGE | ZONE_GESTURE_STRIP | ZONE_EXTENDED_EDGE => {
                                    let since_rel =
                                        st.down_ts_us.saturating_sub(self.last_release_ts_us[idx]);
                                    dt >= 25_001
                                        && dt < cfg.zone_edge_long_press_time_limit_us
                                        && since_rel >= cfg.zone_edge_report_time_limit_after_us
                                }
                                _ => false,
                            };

                        if synth_ok {
                            // Synthesize clean DOWN now, followed by UP on next frame
                            f.x = st.down_x;
                            f.y = st.down_y;
                            f.status = 1;
                            f.suppressed = false;
                            st.synth_tap_frames = 1;
                        } else {
                            f.suppressed = true;
                            st.state = SLOT_IDLE;
                        }
                        self.last_release_ts_us[idx] = now_us;
                    }
                    _ => {
                        f.suppressed = true;
                        st.state = SLOT_IDLE;
                    }
                }
                continue;
            }

            // Detect palm/grip characteristics using border-ring active node count
            // (matching stock `edge_area_peak_num_thd = 9`) + SOTA 2×2 covariance
            // eccentricity `kappa = sqrt(lambda_1/lambda_2)` & bezel-parallel alignment `cos^2(phi)`.
            // Also reject unmistakable elongated bezel-parallel hand grips right on the left/right
            // rim (`<= 45 px`) even when `edge_filter_level == 0`, while preserving compact
            // keyboard edge taps (`border_node_count <= 2`, low eccentricity).
            let big_area = (f.border_node_count as i32) >= cfg.edge_area_peak_num_thd;
            let cov_valid = f.cov_kappa_milli > 0;
            let on_bezel_rim = f.x <= 45 * s || f.x >= w - 45 * s;
            let cov_edge_palm = cov_valid
                && ((cur_zone != ZONE_NORMAL && f.area >= 7)
                    || (on_bezel_rim && (f.area >= 7 || f.border_node_count >= 4)))
                && f.cov_kappa_milli > 2_200
                && f.cov_cos2_phi_milli > 700;
            let cov_edge_thumb_pass = cov_valid
                && cur_zone == ZONE_EDGE
                && !big_area
                && !f.is_palm
                && !cov_edge_palm
                && f.area < 20
                && (f.cov_cos2_phi_milli < 350
                    || (f.cov_kappa_milli < 2_000 && f.cov_cos2_phi_milli < 550));
            let in_dead_rim = cfg.game_mode
                && cfg.edge_filter_level > 0
                && (f.x <= dead_rim || f.x >= w - dead_rim || f.y <= dead_rim || f.y >= h - dead_rim);

            // New touch DOWN (or idle slot)
            if f.status == 1 || st.state == SLOT_IDLE {
                st.down_x = f.x;
                st.down_y = f.y;
                st.last_x = f.x;
                st.last_y = f.y;
                st.down_ts_us = now_us;
                st.held_frames = 1;
                st.catch_step = 0;
                st.catch_total = 0;
                st.zone_type = cur_zone;
                st.palm_flag = f.is_palm
                    || (big_area && cur_zone != ZONE_NORMAL)
                    || cov_edge_palm
                    || in_dead_rim;
                st.trend_palm_flag = false;
                st.synth_tap_frames = 0;

                if (cur_zone == ZONE_NORMAL && !st.palm_flag)
                    || (cov_edge_thumb_pass && !in_dead_rim)
                {
                    st.state = SLOT_PASS_THROUGH;
                    f.suppressed = false;
                } else {
                    st.state = SLOT_HELD;
                    f.suppressed = true;
                }
                continue;
            }

            // Active MOVE
            match st.state {
                SLOT_PASS_THROUGH => {
                    f.suppressed = false;
                    st.last_x = f.x;
                    st.last_y = f.y;
                }
                SLOT_HELD => {
                    st.held_frames = st.held_frames.saturating_add(1);
                    if f.is_palm || (big_area && cur_zone != ZONE_NORMAL) || cov_edge_palm {
                        st.palm_flag = true;
                    }

                    let dx = (f.x - st.down_x).abs();
                    let dy = (f.y - st.down_y).abs();
                    let dt = now_us.saturating_sub(st.down_ts_us);

                    let threshold = if st.palm_flag
                        || st.zone_type == ZONE_BIG_AREA_PALM
                        || st.zone_type == ZONE_EXTENDED_EDGE
                    {
                        big_move_dis
                    } else if st.zone_type == ZONE_GESTURE_STRIP {
                        20 * s
                    } else {
                        move_dis
                    };

                    // Long-press recovery on clean corner or edge touch (>= 500 ms)
                    let corner_long_press = st.zone_type == ZONE_CORNER
                        && dt > cfg.zone_corner_report_time_limit_us;
                    let edge_long_press = st.zone_type == ZONE_EDGE
                        && dt >= cfg.zone_edge_long_press_time_limit_us;
                    if (corner_long_press || edge_long_press)
                        && !st.palm_flag
                        && !st.trend_palm_flag
                    {
                        st.state = SLOT_PASS_THROUGH;
                        f.status = 1;
                        f.suppressed = false;
                        st.last_x = f.x;
                        st.last_y = f.y;
                        continue;
                    }

                    // Active-swipe recovery (back-gesture / inward drag)
                    let exited_to_normal = cur_zone == ZONE_NORMAL && !st.palm_flag;
                    let gesture_swipe = st.zone_type == ZONE_GESTURE_STRIP && dy > 20 * s;
                    let moved_past_thd = dx > threshold || dy > threshold;

                    if exited_to_normal || gesture_swipe || moved_past_thd {
                        // Transition 3 -> 4: emit original (down_x, down_y) as DOWN
                        st.state = SLOT_CATCHING;
                        st.catch_step = 0;
                        st.catch_total = st
                            .held_frames
                            .clamp(cfg.edge_catching_count_min, cfg.edge_catching_count_max);

                        f.x = st.down_x;
                        f.y = st.down_y;
                        f.status = 1;
                        f.suppressed = false;
                        st.last_x = f.x;
                        st.last_y = f.y;
                    } else {
                        f.suppressed = true;
                        st.last_x = f.x;
                        st.last_y = f.y;
                    }
                }
                SLOT_CATCHING => {
                    let frame_dis = ((f.x - st.last_x).abs()).max((f.y - st.last_y).abs());
                    let step_inc = if frame_dis > cfg.edge_catching_dis_max * s
                        && st.catch_step + 5 < st.catch_total
                    {
                        6
                    } else if frame_dis > cfg.edge_catching_dis_min * s
                        && st.catch_step + 2 < st.catch_total
                    {
                        3
                    } else {
                        1
                    };
                    st.catch_step = (st.catch_step + step_inc).min(st.catch_total);
                    let denom = st.catch_total.max(1) as i64;
                    let num = st.catch_step as i64;
                    let out_x = ((f.x as i64 * num + st.down_x as i64 * (denom - num) + denom / 2)
                        / denom) as i32;
                    let out_y = ((f.y as i64 * num + st.down_y as i64 * (denom - num) + denom / 2)
                        / denom) as i32;

                    let rem_dx = (f.x - out_x).abs();
                    let rem_dy = (f.y - out_y).abs();
                    if st.catch_step >= st.catch_total
                        || (rem_dx < 3 * s && rem_dy < 3 * s)
                    {
                        st.state = SLOT_PASS_THROUGH;
                    }
                    f.x = out_x.clamp(0, MAX_X);
                    f.y = out_y.clamp(0, MAX_Y);
                    f.status = 2;
                    f.suppressed = false;
                    st.last_x = f.x;
                    st.last_y = f.y;
                }
                _ => {
                    st.state = SLOT_PASS_THROUGH;
                    f.suppressed = false;
                }
            }
        }
    }
}

/// Optical FOD check result returned by `fod_check_report`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FodStatus {
    pub active: bool,
    pub changed: bool,
    pub aod_slot9_isolated: bool,
    pub active_nodes: u8,
}

/// Sentinel indicating no AOD Slot 9 isolation latch is active.
const AOD_SLOT_NONE: u8 = u8::MAX;

/// Optical FOD state machine (`fod_check_report`).
#[derive(Clone, Copy, Debug)]
pub struct FodState {
    pub active: bool,
    pub armed: bool,
    pub slot_mask: u16,
    pub resume_frames: u8,
    /// Latched original tracker slot remapped to AOD Slot 9 until `ACTION_UP` (`u8::MAX` = none).
    pub aod_latched_slot: u8,
}

impl Default for FodState {
    fn default() -> Self {
        Self::new()
    }
}

impl FodState {
    pub const fn new() -> Self {
        Self {
            active: false,
            armed: false,
            slot_mask: 0,
            resume_frames: 0,
            aod_latched_slot: AOD_SLOT_NONE,
        }
    }

    pub fn reset(&mut self) {
        self.active = false;
        self.armed = false;
        self.slot_mask = 0;
        self.resume_frames = 0;
        self.aod_latched_slot = AOD_SLOT_NONE;
    }

    /// Evaluates optical FOD zone geometry, mutual-cap overlap (`rx 8..=9`, `tx 33..=36`,
    /// `>= 4/8` nodes above `fod_peak_thd = 150`), hysteresis exit, and AOD Slot 9 isolation.
    pub fn fod_check_report(
        &mut self,
        cfg: &AlgConfig,
        diff: &Matrix18x40,
        fingers: &mut [TrackedFinger; MAX_SLOTS],
        is_resume_aod: bool,
    ) -> FodStatus {
        let prev_active = self.active;

        // Guard: FOD disabled (`fod_mode == 0 || 3`) and no active FOD slot
        if (cfg.fod_mode == 0 || cfg.fod_mode == 3) && self.slot_mask == 0 {
            return FodStatus {
                active: false,
                changed: false,
                aod_slot9_isolated: false,
                active_nodes: 0,
            };
        }

        let s = cfg.super_res;
        let lx = cfg.fod_lx * s;
        let ly = cfg.fod_ly * s;
        let sx = cfg.fod_x_size * s;
        let sy = cfg.fod_y_size * s;
        let cx = lx + sx / 2;
        let cy = ly + sy / 2;

        // Hysteresis radii from decompiled `fod_check_report`:
        // Entry arming: (size * 30) / 22 = 286 px
        // Exit release: (size * 12) / 22 = 114 px
        let r_in_x = (sx * 30) / 22;
        let r_in_y = (sy * 30) / 22;
        let r_exit_x = (sx * 12) / 22;
        let r_exit_y = (sy * 12) / 22;

        // Scan mutual-cap ROI: rx in [8..=9], tx in [33..=36] (8 nodes)
        let mut active_nodes: i32 = 0;
        let mut total_nodes: i32 = 0;
        let mut rx = cfg.fod_rx_start;
        while rx <= cfg.fod_rx_end {
            let mut tx = cfg.fod_tx_start;
            while tx <= cfg.fod_tx_end {
                total_nodes += 1;
                if diff.get(rx, tx) > cfg.fod_peak_thd {
                    active_nodes += 1;
                }
                tx += 1;
            }
            rx += 1;
        }
        let overlap_ok = total_nodes > 0 && active_nodes * 100 >= cfg.fod_area_overlap * total_nodes;

        // Continue latched AOD Slot 9 isolation across screen wake until that finger lifts (ACTION_UP).
        if self.aod_latched_slot != AOD_SLOT_NONE {
            let orig = self.aod_latched_slot as usize;
            if orig < MAX_SLOTS && fingers[orig].active {
                let chosen = fingers[orig];
                for f in fingers.iter_mut() {
                    f.active = false;
                    f.suppressed = true;
                    f.fod_flag = false;
                }
                let mut slot9 = chosen;
                slot9.id = 9;
                slot9.active = true;
                slot9.suppressed = false;
                if chosen.status == 0 {
                    // Finger lifted: emit ACTION_UP on Slot 9 and release AOD latch.
                    slot9.fod_flag = false;
                    fingers[9] = slot9;
                    self.aod_latched_slot = AOD_SLOT_NONE;
                    self.active = false;
                    self.armed = false;
                    self.slot_mask = 0;
                    return FodStatus {
                        active: false,
                        changed: prev_active,
                        aod_slot9_isolated: true,
                        active_nodes: active_nodes as u8,
                    };
                }
                slot9.fod_flag = true;
                fingers[9] = slot9;
                self.active = true;
                self.armed = true;
                self.slot_mask = 1 << 9;
                return FodStatus {
                    active: true,
                    changed: !prev_active,
                    aod_slot9_isolated: true,
                    active_nodes: active_nodes as u8,
                };
            }
            // Original slot vanished without UP frame; clear stale latch.
            self.aod_latched_slot = AOD_SLOT_NONE;
            self.active = false;
            self.armed = false;
            self.slot_mask = 0;
        }

        // Resume / AOD FOD path (Slot 9 isolation)
        if is_resume_aod {
            let scale_num = if overlap_ok { 13 } else { 12 }; // 1.3x or 1.2x
            let half_x = (sx * scale_num) / 20;
            let half_y = (sy * scale_num) / 20;

            let mut best_idx: Option<usize> = None;
            let mut best_dist: i64 = i64::MAX;
            for idx in 0..MAX_SLOTS {
                let f = &fingers[idx];
                if !f.active || f.status == 0 {
                    continue;
                }
                let dx = (f.x - cx).abs();
                let dy = (f.y - cy).abs();
                if dx <= half_x && dy <= half_y {
                    let d2 = (dx as i64) * (dx as i64) + (dy as i64) * (dy as i64);
                    if d2 < best_dist {
                        best_dist = d2;
                        best_idx = Some(idx);
                    }
                }
            }

            if let Some(winner) = best_idx {
                let chosen = fingers[winner];
                for f in fingers.iter_mut() {
                    f.active = false;
                    f.suppressed = true;
                    f.fod_flag = false;
                }
                let mut slot9 = chosen;
                slot9.id = 9;
                slot9.active = true;
                slot9.suppressed = false;
                slot9.fod_flag = true;
                fingers[9] = slot9;

                self.aod_latched_slot = winner as u8;
                self.active = true;
                self.armed = true;
                self.slot_mask = 1 << 9;
                return FodStatus {
                    active: true,
                    changed: !prev_active,
                    aod_slot9_isolated: true,
                    active_nodes: active_nodes as u8,
                };
            }
        }

        // Normal screen-on FOD state machine
        let mut any_fod_now = false;
        for idx in 0..MAX_SLOTS {
            let f = &mut fingers[idx];
            let bit = 1u16 << (idx as u16);

            if !f.active || f.status == 0 {
                if (self.slot_mask & bit) != 0 {
                    self.slot_mask &= !bit;
                }
                f.fod_flag = false;
                continue;
            }

            // Arm on DOWN inside expanded entry box
            if f.status == 1
                && (f.x - cx).abs() <= r_in_x
                && (f.y - cy).abs() <= r_in_y
            {
                self.armed = true;
            }

            let already_fod = (self.slot_mask & bit) != 0;
            if already_fod {
                // Stay active while inside hysteresis exit box
                if (f.x - cx).abs() <= r_exit_x && (f.y - cy).abs() <= r_exit_y {
                    f.fod_flag = true;
                    f.suppressed = false;
                    any_fod_now = true;
                } else {
                    self.slot_mask &= !bit;
                    f.fod_flag = false;
                }
            } else {
                let in_exact_box = f.x >= lx && f.x <= lx + sx && f.y >= ly && f.y <= ly + sy;
                if in_exact_box && overlap_ok && self.armed {
                    self.slot_mask |= bit;
                    f.fod_flag = true;
                    f.suppressed = false;
                    any_fod_now = true;
                } else {
                    f.fod_flag = false;
                }
            }
        }

        self.active = any_fod_now;
        if !any_fod_now {
            self.slot_mask = 0;
            self.armed = false;
        }

        FodStatus {
            active: self.active,
            changed: self.active != prev_active,
            aod_slot9_isolated: false,
            active_nodes: active_nodes as u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_finger(id: u8, status: u8, x_px: i32, y_px: i32, area: i32, is_palm: bool) -> TrackedFinger {
        TrackedFinger {
            id,
            active: true,
            status,
            x: x_px * 100,
            y: y_px * 100,
            raw_x: x_px * 100,
            raw_y: y_px * 100,
            peak_val: 500,
            area,
            is_palm,
            ..TrackedFinger::default()
        }
    }

    #[test]
    fn back_gesture_recovers_original_down_xy() {
        let mut cfg = AlgConfig::default();
        cfg.edge_filter_level = 2;
        let mut edge = EdgeFilterState::new();
        edge.reset(&cfg);

        let mut fingers = [TrackedFinger::default(); MAX_SLOTS];
        // Frame 1: DOWN on left edge (x = 15 px, y = 1400 px) -> held
        fingers[0] = make_finger(0, 1, 15, 1400, 4, false);
        edge.report_point_edge_filter(&cfg, &mut fingers, 100_000);
        assert!(fingers[0].suppressed, "edge down must start held");

        // Frame 2: MOVE inward into center zone (x = 180 px) -> recovers with original down_x!
        fingers[0] = make_finger(0, 2, 180, 1400, 4, false);
        edge.report_point_edge_filter(&cfg, &mut fingers, 104_167);
        assert!(!fingers[0].suppressed, "inward swipe must recover");
        assert_eq!(fingers[0].status, 1, "recovery frame must emit DOWN");
        assert_eq!(fingers[0].x, 1500, "recovery must emit original edge down_x");
    }

    #[test]
    fn clean_edge_tap_synthesizes_down_while_palm_stays_blocked() {
        let mut cfg = AlgConfig::default();
        cfg.edge_filter_level = 2;
        let mut edge = EdgeFilterState::new();
        edge.reset(&cfg);

        // Clean edge tap (50 ms)
        let mut fingers = [TrackedFinger::default(); MAX_SLOTS];
        fingers[0] = make_finger(0, 1, 20, 1200, 3, false);
        edge.report_point_edge_filter(&cfg, &mut fingers, 1_000_000);
        assert!(fingers[0].suppressed);

        fingers[0] = make_finger(0, 0, 20, 1200, 3, false);
        edge.report_point_edge_filter(&cfg, &mut fingers, 1_050_000);
        assert!(!fingers[0].suppressed, "clean edge tap must synthesize DOWN");
        assert_eq!(fingers[0].status, 1);

        // Resting palm grip (area = 12, is_palm = true)
        let mut palm = [TrackedFinger::default(); MAX_SLOTS];
        palm[1] = make_finger(1, 1, 20, 1200, 12, true);
        edge.report_point_edge_filter(&cfg, &mut palm, 2_000_000);
        assert!(palm[1].suppressed);

        palm[1] = make_finger(1, 0, 20, 1200, 12, true);
        edge.report_point_edge_filter(&cfg, &mut palm, 2_050_000);
        assert!(palm[1].suppressed, "palm contact must never synthesize tap");
    }

    #[test]
    fn fod_requires_overlap_and_isolates_aod_slot9() {
        let cfg = AlgConfig::default();
        let mut fod = FodState::new();
        let mut diff = Matrix18x40::new();
        // Set 4 of 8 nodes in rx 8..=9, tx 33..=36 above 150
        for tx in 33..=36 {
            diff.set(8, tx, 220);
        }

        let mut fingers = [TrackedFinger::default(); MAX_SLOTS];
        fingers[0] = make_finger(0, 1, 640, 2518, 6, false);

        let st = fod.fod_check_report(&cfg, &diff, &mut fingers, false);
        assert!(st.active);
        assert!(st.changed);
        assert_eq!(st.active_nodes, 4);
        assert!(fingers[0].fod_flag);

        // AOD resume remaps to Slot 9
        let mut fod_aod = FodState::new();
        let mut aod_fingers = [TrackedFinger::default(); MAX_SLOTS];
        aod_fingers[0] = make_finger(0, 1, 640, 2518, 6, false);
        aod_fingers[1] = make_finger(1, 1, 200, 500, 4, false);
        let st_aod = fod_aod.fod_check_report(&cfg, &diff, &mut aod_fingers, true);
        assert!(st_aod.active);
        assert!(st_aod.aod_slot9_isolated);
        assert!(aod_fingers[9].active && aod_fingers[9].fod_flag);
        assert!(!aod_fingers[0].active && !aod_fingers[1].active);

        // Screen wakes (`is_resume_aod = false`) while finger is still pressed (MOVE):
        // AOD Slot 9 isolation MUST remain latched!
        let mut wake_fingers = [TrackedFinger::default(); MAX_SLOTS];
        wake_fingers[0] = make_finger(0, 2, 642, 2518, 6, false);
        wake_fingers[1] = make_finger(1, 2, 200, 500, 4, false);
        let st_wake = fod_aod.fod_check_report(&cfg, &diff, &mut wake_fingers, false);
        assert!(st_wake.active);
        assert!(st_wake.aod_slot9_isolated);
        assert!(wake_fingers[9].active && wake_fingers[9].fod_flag);
        assert!(!wake_fingers[0].active && !wake_fingers[1].active);

        // Finger lifts (`status == 0` / ACTION_UP): must emit UP on Slot 9 and release latch!
        let mut up_fingers = [TrackedFinger::default(); MAX_SLOTS];
        up_fingers[0] = make_finger(0, 0, 642, 2518, 6, false);
        let st_up = fod_aod.fod_check_report(&cfg, &diff, &mut up_fingers, false);
        assert!(!st_up.active);
        assert!(st_up.changed);
        assert!(st_up.aod_slot9_isolated);
        assert!(up_fingers[9].active && up_fingers[9].status == 0 && !up_fingers[9].fod_flag);
        assert_eq!(fod_aod.aod_latched_slot, AOD_SLOT_NONE);
    }

    #[test]
    fn border_ring_palm_check_allows_3x3_edge_thumb_and_blocks_wide_palm() {
        let mut cfg = AlgConfig::default();
        cfg.edge_filter_level = 2;
        let mut edge = EdgeFilterState::new();
        edge.reset(&cfg);

        // Normal 3x3 keyboard-edge thumb: raw 2D area = 9, but border_node_count = 3 (< 9).
        let mut fingers = [TrackedFinger::default(); MAX_SLOTS];
        let mut thumb = make_finger(0, 1, 20, 1200, 9, false);
        thumb.border_node_count = 3;
        fingers[0] = thumb;
        edge.report_point_edge_filter(&cfg, &mut fingers, 1_000_000);
        assert!(fingers[0].suppressed, "initial edge DOWN starts held");

        let mut thumb_up = make_finger(0, 0, 20, 1200, 9, false);
        thumb_up.border_node_count = 3;
        fingers[0] = thumb_up;
        edge.report_point_edge_filter(&cfg, &mut fingers, 1_050_000);
        assert!(
            !fingers[0].suppressed && fingers[0].status == 1,
            "3x3 edge thumb (border_node_count=3) must NOT be flagged as palm and must synthesize tap"
        );

        // Back-to-back active touch on the very next frame while synth_tap_frames == 1
        // must emit the closing ACTION_UP so the slot is never left orphaned DOWN.
        let mut next_tap = make_finger(0, 1, 640, 1200, 4, false);
        next_tap.border_node_count = 0;
        fingers[0] = next_tap;
        edge.report_point_edge_filter(&cfg, &mut fingers, 1_054_167);
        assert!(
            fingers[0].active && !fingers[0].suppressed && fingers[0].status == 0,
            "colliding active touch while synth_tap_frames > 0 must emit closing ACTION_UP"
        );
        assert_eq!(fingers[0].x, 20 * 100);
        assert_eq!(fingers[0].y, 1200 * 100);

        // Wide edge palm spanning 9 border-ring nodes (>= edge_area_peak_num_thd) must stay blocked.
        let mut palm_fingers = [TrackedFinger::default(); MAX_SLOTS];
        let mut palm = make_finger(1, 1, 20, 1200, 18, false);
        palm.border_node_count = 9;
        palm_fingers[1] = palm;
        edge.report_point_edge_filter(&cfg, &mut palm_fingers, 2_000_000);
        assert!(palm_fingers[1].suppressed);

        let mut palm_up = make_finger(1, 0, 20, 1200, 18, false);
        palm_up.border_node_count = 9;
        palm_fingers[1] = palm_up;
        edge.report_point_edge_filter(&cfg, &mut palm_fingers, 2_050_000);
        assert!(
            palm_fingers[1].suppressed,
            "wide border-ring palm (border_node_count=9) must stay blocked"
        );

        // Clean ZONE_EDGE long-press (>= 500 ms) must recover SLOT_HELD -> SLOT_PASS_THROUGH.
        let mut lp_fingers = [TrackedFinger::default(); MAX_SLOTS];
        let mut lp_down = make_finger(2, 1, 20, 1200, 4, false);
        lp_down.border_node_count = 2;
        lp_fingers[2] = lp_down;
        edge.report_point_edge_filter(&cfg, &mut lp_fingers, 3_000_000);
        assert!(lp_fingers[2].suppressed);

        let mut lp_hold = make_finger(2, 2, 20, 1200, 4, false);
        lp_hold.border_node_count = 2;
        lp_fingers[2] = lp_hold;
        edge.report_point_edge_filter(&cfg, &mut lp_fingers, 3_500_000);
        assert!(
            !lp_fingers[2].suppressed && lp_fingers[2].status == 1,
            "clean ZONE_EDGE long-press >= 500ms must recover to pass-through"
        );
    }

    #[test]
    fn edge_filter_level_zero_passes_keyboard_edge_tap_immediately() {
        let mut cfg = AlgConfig::default();
        cfg.game_mode = false;
        cfg.edge_filter_level = 0;

        let mut edge = EdgeFilterState::new();
        edge.reset(&cfg);
        assert_eq!(edge.zone_count(), 0, "edge_filter_level=0 in Normal Mode must clear zones");

        // Keyboard-edge tap at x = 18 px, y = 2400 px must pass through immediately on DOWN.
        let mut fingers = [TrackedFinger::default(); MAX_SLOTS];
        fingers[0] = make_finger(0, 1, 18, 2400, 4, false);
        edge.report_point_edge_filter(&cfg, &mut fingers, 100_000);
        assert!(
            !fingers[0].suppressed && fingers[0].status == 1,
            "edge_filter_level=0 must pass keyboard-edge tap through immediately"
        );
    }

    #[test]
    fn default_normal_mode_passes_bottom_corners_and_synth_tap_never_orphans_down() {
        // (a) Default Normal Mode (edge_filter_level == 0, edge_panel_type == 1) passes
        // bottom-left (90, 2500) and bottom-right (1190, 2560) taps immediately on frame 1.
        let cfg_default = AlgConfig::default();
        assert_eq!(cfg_default.edge_filter_level, 0);
        assert_eq!(cfg_default.edge_panel_type, 1);

        let mut edge = EdgeFilterState::new();
        edge.reset(&cfg_default);
        assert_eq!(edge.zone_count(), 0);

        let mut fingers = [TrackedFinger::default(); MAX_SLOTS];
        fingers[0] = make_finger(0, 1, 90, 2500, 4, false);
        fingers[1] = make_finger(1, 1, 1190, 2560, 4, false);
        edge.report_point_edge_filter(&cfg_default, &mut fingers, 100_000);
        assert!(
            !fingers[0].suppressed && fingers[0].status == 1,
            "default Normal Mode must pass bottom-left (90, 2500) tap on frame 1"
        );
        assert!(
            !fingers[1].suppressed && fingers[1].status == 1,
            "default Normal Mode must pass bottom-right (1190, 2560) tap on frame 1"
        );

        // (b) When edge_filter_level == 2, a colliding active touch on the frame after
        // synth_tap_frames = 1 must still emit ACTION_UP cleanly and never leave the slot
        // orphaned ACTION_DOWN.
        let mut cfg_filtered = AlgConfig::default();
        cfg_filtered.edge_filter_level = 2;
        edge.reset(&cfg_filtered);

        let mut f2 = [TrackedFinger::default(); MAX_SLOTS];
        f2[0] = make_finger(0, 1, 1260, 1800, 4, false);
        edge.report_point_edge_filter(&cfg_filtered, &mut f2, 1_000_000);
        assert!(f2[0].suppressed, "edge tap starts held when edge_filter_level == 2");

        f2[0] = make_finger(0, 0, 1260, 1800, 4, false);
        edge.report_point_edge_filter(&cfg_filtered, &mut f2, 1_045_000);
        assert!(
            !f2[0].suppressed && f2[0].status == 1,
            "release of clean edge tap must emit synthetic DOWN"
        );

        // Colliding active touch on the very next frame (bounce/re-allocated slot)
        f2[0] = make_finger(0, 1, 1255, 1805, 4, false);
        edge.report_point_edge_filter(&cfg_filtered, &mut f2, 1_049_167);
        assert!(
            f2[0].active && !f2[0].suppressed && f2[0].status == 0,
            "colliding touch after synth DOWN must emit closing ACTION_UP"
        );
        assert_eq!(f2[0].x, 1260 * 100);
        assert_eq!(f2[0].y, 1800 * 100);
        assert_eq!(edge.slots[0].synth_tap_frames, 0);
        assert_eq!(edge.slots[0].state, SLOT_IDLE);

        // Per-slot last_release_ts_us: a second thumb on slot 1 tapping within 30ms of
        // slot 0's release must NOT be blocked by slot 0's last_release_ts_us.
        let mut f3 = [TrackedFinger::default(); MAX_SLOTS];
        f3[1] = make_finger(1, 1, 20, 1800, 4, false);
        edge.report_point_edge_filter(&cfg_filtered, &mut f3, 1_055_000);
        assert!(f3[1].suppressed);

        f3[1] = make_finger(1, 0, 20, 1800, 4, false);
        edge.report_point_edge_filter(&cfg_filtered, &mut f3, 1_090_000);
        assert!(
            !f3[1].suppressed && f3[1].status == 1,
            "slot 1 edge tap within 30ms of slot 0 release must still synthesize DOWN"
        );
    }

    #[test]
    fn test_sota_covariance_edge_thumb_zero_delay_and_bezel_palm_reject() {
        // Normal Mode defaults remain intact
        let default_cfg = AlgConfig::default();
        assert_eq!(default_cfg.edge_filter_level, 0);
        assert_eq!(default_cfg.edge_panel_type, 1);

        // With edge_filter_level > 0:
        let mut cfg = AlgConfig::default();
        cfg.edge_filter_level = 2;
        let mut edge = EdgeFilterState::new();
        edge.reset(&cfg);

        // 1. Perpendicular / compact edge keyboard thumb passes at 0-frame delay!
        let mut fingers = [TrackedFinger::default(); MAX_SLOTS];
        let mut thumb = make_finger(0, 1, 35, 1900, 6, false);
        thumb.cov_kappa_milli = 1_350;
        thumb.cov_cos2_phi_milli = 250;
        fingers[0] = thumb;
        edge.report_point_edge_filter(&cfg, &mut fingers, 100_000);
        assert!(
            !fingers[0].suppressed && fingers[0].status == 1,
            "perpendicular/compact edge keyboard thumb must pass at 0-frame delay"
        );

        // 2. Elongated bezel-parallel edge palm (kappa > 2.2, cos2_phi > 0.70, area >= 7) is rejected!
        let mut palm = make_finger(1, 1, 20, 1400, 12, false);
        palm.cov_kappa_milli = 2_850;
        palm.cov_cos2_phi_milli = 920;
        fingers[1] = palm;
        edge.report_point_edge_filter(&cfg, &mut fingers, 100_000);
        assert!(fingers[1].suppressed, "elongated bezel-parallel palm must be rejected");
        assert!(edge.slots[1].palm_flag, "elongated bezel-parallel palm must set palm_flag");

        // 3. Even in default Normal Mode (edge_filter_level == 0), a thin elongated bezel-rim
        // grip along X=0 (border_node_count >= 4, kappa > 2.2, cos2_phi > 0.70) must be rejected
        // so holding the phone does not create a ghost second finger (`2F`).
        let mut edge_default = EdgeFilterState::new();
        edge_default.reset(&default_cfg);
        let mut f_grip = [TrackedFinger::default(); MAX_SLOTS];
        let mut grip = make_finger(1, 1, 0, 2200, 4, false);
        grip.border_node_count = 4;
        grip.cov_kappa_milli = 3_500;
        grip.cov_cos2_phi_milli = 980;
        f_grip[1] = grip;
        edge_default.report_point_edge_filter(&default_cfg, &mut f_grip, 200_000);
        assert!(
            f_grip[1].suppressed && edge_default.slots[1].palm_flag,
            "bezel-rim hand grip must be suppressed even when edge_filter_level == 0"
        );
    }
}
