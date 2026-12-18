// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation fixed-capacity ADPF PID + Heuristic Boost + UclampVoter Engine.
//!
//! Hotpath (`report_actual_durations`) performs zero heap allocations and uses
//! ARM64 NEON SIMD for ring-buffer statistics and multi-session uclamp aggregation.

use core::sync::atomic::{AtomicBool, Ordering};
use crate::config::{AdpfProfile, ADPF_DEFAULT, ADPF_SF};
use crate::simd::{aggregate_uclamp_u16, ring_stats_i32};

static GAME_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static LOW_POWER_ACTIVE: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn set_game_mode(enabled: bool) {
    GAME_MODE_ACTIVE.store(enabled, Ordering::Relaxed);
}

#[inline]
pub fn set_low_power(enabled: bool) {
    LOW_POWER_ACTIVE.store(enabled, Ordering::Relaxed);
}

#[inline]
pub fn reset_mode_flags() {
    GAME_MODE_ACTIVE.store(false, Ordering::Relaxed);
    LOW_POWER_ACTIVE.store(false, Ordering::Relaxed);
}

pub const MAX_SESSIONS: usize = 64;
pub const MAX_RING_RECORDS: usize = 50;
pub const UCLAMP_MAX: u16 = 1024;
const TARGET_CHANGE_RESET_PCT: i64 = 30;

/// C-ABI compatible WorkDuration matching `android.hardware.power.WorkDuration`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WorkDurationFfi {
    pub timestamp_ns: i64,
    pub duration_ns: i64,
    pub cpu_duration_ns: i64,
    pub gpu_duration_ns: i64,
}

/// Output of an ADPF session update or hint.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdpfVoteResult {
    pub uclamp_min: u16,
    pub uclamp_max: u16,
    pub janky_level: u8,
    pub valid: u8,
    pub stale_deadline_ns: i64,
}

impl AdpfVoteResult {
    pub const fn invalid() -> Self {
        Self {
            uclamp_min: 0,
            uclamp_max: UCLAMP_MAX,
            janky_level: 0,
            valid: 0,
            stale_deadline_ns: 0,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JankyLevel {
    Light = 0,
    Moderate = 1,
    Severe = 2,
}

#[derive(Clone, Copy)]
struct SessionSlot {
    in_use: bool,
    active: bool,
    is_sf: bool,
    target_ns: i64,
    integral_error: i64,
    previous_error: i64,
    pid_control_var: i32,
    vote_uclamp_min: u16,
    vote_uclamp_max: u16,
    boost_uclamp_min: u16,
    boost_deadline_ns: i64,
    last_update_ns: i64,
    stale_deadline_ns: i64,
    janky_level: JankyLevel,
    janky_frame_num: u32,
    /// Fixed-capacity ring buffer of recent frame durations (in microseconds).
    ring_us: [i32; 64],
    /// Monotonic timestamps (in ms) for low-FPS detection.
    ring_ts_ms: [i64; 64],
    ring_head: usize,
    ring_len: usize,
}

impl SessionSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            active: false,
            is_sf: false,
            target_ns: 0,
            integral_error: 0,
            previous_error: 0,
            pid_control_var: 0,
            vote_uclamp_min: 0,
            vote_uclamp_max: UCLAMP_MAX,
            boost_uclamp_min: 0,
            boost_deadline_ns: 0,
            last_update_ns: 0,
            stale_deadline_ns: 0,
            janky_level: JankyLevel::Light,
            janky_frame_num: 0,
            ring_us: [0; 64],
            ring_ts_ms: [0; 64],
            ring_head: 0,
            ring_len: 0,
        }
    }

    #[inline]
    fn profile(&self) -> &'static AdpfProfile {
        if self.is_sf {
            &ADPF_SF
        } else {
            &ADPF_DEFAULT
        }
    }

    #[inline]
    fn reset_heuristics(&mut self) {
        self.ring_head = 0;
        self.ring_len = 0;
        self.janky_level = JankyLevel::Light;
        self.janky_frame_num = 0;
    }

    #[inline]
    fn push_record(&mut self, dur_us: i32, ts_ms: i64, max_records: usize) {
        let cap = if max_records > MAX_RING_RECORDS {
            MAX_RING_RECORDS
        } else if max_records == 0 {
            1
        } else {
            max_records
        };
        self.ring_us[self.ring_head] = dur_us;
        self.ring_ts_ms[self.ring_head] = ts_ms;
        self.ring_head += 1;
        if self.ring_head >= cap {
            self.ring_head = 0;
        }
        if self.ring_len < cap {
            self.ring_len += 1;
        }
    }

    fn is_low_fps(&self, threshold_fps: u32) -> bool {
        if self.ring_len < 4 || threshold_fps == 0 {
            return false;
        }
        let newest_idx = if self.ring_head == 0 {
            self.ring_len - 1
        } else {
            self.ring_head - 1
        };
        let oldest_idx = if self.ring_len < MAX_RING_RECORDS {
            0
        } else {
            self.ring_head
        };
        let span_ms = self.ring_ts_ms[newest_idx] - self.ring_ts_ms[oldest_idx];
        if span_ms <= 0 {
            return false;
        }
        // fps = (ring_len - 1) * 1000 / span_ms
        let fps = ((self.ring_len as i64 - 1) * 1000) / span_ms;
        fps < threshold_fps as i64
    }

    fn effective_vote(&self, now_ns: i64) -> (u16, u16) {
        if !self.in_use || !self.active {
            return (0, UCLAMP_MAX);
        }
        let mut vmin = if self.stale_deadline_ns > 0 && now_ns <= self.stale_deadline_ns {
            self.vote_uclamp_min
        } else {
            0
        };
        if self.boost_deadline_ns > 0 && now_ns <= self.boost_deadline_ns {
            if self.boost_uclamp_min > vmin {
                vmin = self.boost_uclamp_min;
            }
        }
        let vmax = self.vote_uclamp_max;
        if vmin > vmax {
            (vmax, vmax)
        } else {
            (vmin, vmax)
        }
    }
}

#[inline]
fn ns_to_100us(ns: i64) -> i64 {
    ns / 100_000
}

pub struct AdpfEngine {
    sessions: [SessionSlot; MAX_SESSIONS],
}

impl AdpfEngine {
    pub const fn new() -> Self {
        Self {
            sessions: [SessionSlot::empty(); MAX_SESSIONS],
        }
    }

    /// Creates a new ADPF session slot (tag: 1 = SURFACEFLINGER, others = DEFAULT).
    /// Returns slot handle `0..63`, or `-1` if table is full.
    pub fn create_session(
        &mut self,
        tag: u8,
        target_ns: i64,
        now_ns: i64,
    ) -> (i32, AdpfVoteResult) {
        let mut idx = None;
        let mut i = 0;
        while i < MAX_SESSIONS {
            if !self.sessions[i].in_use {
                idx = Some(i);
                break;
            }
            i += 1;
        }
        let Some(slot_idx) = idx else {
            return (-1, AdpfVoteResult::invalid());
        };

        let is_sf = tag == 1;
        let prof = if is_sf { &ADPF_SF } else { &ADPF_DEFAULT };
        let scaled_target = if target_ns > 0 {
            (target_ns as f64 * prof.target_time_factor) as i64
        } else {
            16_666_666
        };

        let mut s = SessionSlot::empty();
        s.in_use = true;
        s.active = true;
        s.is_sf = is_sf;
        s.target_ns = scaled_target;
        s.integral_error = if prof.pid_i > 0.0 {
            (prof.pid_i_init as f64 / prof.pid_i) as i64
        } else {
            0
        };
        s.pid_control_var = prof.uclamp_min_init as i32;
        s.vote_uclamp_min = prof.uclamp_min_init;
        s.vote_uclamp_max = UCLAMP_MAX;
        s.boost_uclamp_min = prof.uclamp_min_load_reset;
        let boost_dur = ((scaled_target as f64) * prof.stale_time_factor / 2.0) as i64;
        s.boost_deadline_ns = now_ns.saturating_add(boost_dur);
        s.last_update_ns = now_ns;
        s.stale_deadline_ns = now_ns.saturating_add(scaled_target);

        let (eff_min, eff_max) = s.effective_vote(now_ns);
        let deadline = s.stale_deadline_ns.max(s.boost_deadline_ns);
        self.sessions[slot_idx] = s;

        (
            slot_idx as i32,
            AdpfVoteResult {
                uclamp_min: eff_min,
                uclamp_max: eff_max,
                janky_level: JankyLevel::Light as u8,
                valid: 1,
                stale_deadline_ns: deadline,
            },
        )
    }

    pub fn close_session(&mut self, handle: i32) -> bool {
        if handle < 0 || (handle as usize) >= MAX_SESSIONS {
            return false;
        }
        let s = &mut self.sessions[handle as usize];
        if !s.in_use {
            return false;
        }
        *s = SessionSlot::empty();
        true
    }

    pub fn pause_session(&mut self, handle: i32) -> bool {
        if handle < 0 || (handle as usize) >= MAX_SESSIONS {
            return false;
        }
        let s = &mut self.sessions[handle as usize];
        if !s.in_use || !s.active {
            return false;
        }
        s.active = false;
        true
    }

    pub fn resume_session(&mut self, handle: i32, now_ns: i64) -> AdpfVoteResult {
        if handle < 0 || (handle as usize) >= MAX_SESSIONS {
            return AdpfVoteResult::invalid();
        }
        let s = &mut self.sessions[handle as usize];
        if !s.in_use || s.active {
            return AdpfVoteResult::invalid();
        }
        s.active = true;
        s.last_update_ns = now_ns;
        let prof = s.profile();
        let dur = ((s.target_ns as f64) * prof.stale_time_factor / 2.0) as i64;
        s.stale_deadline_ns = now_ns.saturating_add(dur);
        let (eff_min, eff_max) = s.effective_vote(now_ns);
        AdpfVoteResult {
            uclamp_min: eff_min,
            uclamp_max: eff_max,
            janky_level: s.janky_level as u8,
            valid: 1,
            stale_deadline_ns: s.stale_deadline_ns,
        }
    }

    pub fn update_target_duration(&mut self, handle: i32, target_ns: i64) -> bool {
        if handle < 0 || (handle as usize) >= MAX_SESSIONS || target_ns <= 0 {
            return false;
        }
        let s = &mut self.sessions[handle as usize];
        if !s.in_use {
            return false;
        }
        let prof = s.profile();
        let scaled = (target_ns as f64 * prof.target_time_factor) as i64;
        if scaled != s.target_ns && prof.heuristic_boost_on && s.target_ns > 0 {
            let diff = (scaled - s.target_ns).abs();
            if diff > (s.target_ns / 100) * TARGET_CHANGE_RESET_PCT {
                s.reset_heuristics();
            }
        }
        s.target_ns = scaled;
        true
    }

    /// Hotpath called 60–120x/sec per ADPF session. Zero heap allocations.
    pub fn report_actual_durations(
        &mut self,
        handle: i32,
        durations: &[WorkDurationFfi],
        now_ns: i64,
    ) -> AdpfVoteResult {
        if handle < 0 || (handle as usize) >= MAX_SESSIONS || durations.is_empty() {
            return AdpfVoteResult::invalid();
        }
        let s = &mut self.sessions[handle as usize];
        if !s.in_use || !s.active || s.target_ns <= 0 {
            return AdpfVoteResult::invalid();
        }

        let prof = s.profile();
        s.last_update_ns = now_ns;
        // Disable one-shot load boosts once real frame reports arrive.
        s.boost_deadline_ns = 0;

        if !prof.pid_on {
            s.pid_control_var = prof.uclamp_min_high as i32;
            s.vote_uclamp_min = prof.uclamp_min_high;
            let stale_dur = ((s.target_ns as f64) * prof.stale_time_factor) as i64;
            s.stale_deadline_ns = now_ns.saturating_add(stale_dur);
            return AdpfVoteResult {
                uclamp_min: s.vote_uclamp_min,
                uclamp_max: s.vote_uclamp_max,
                janky_level: s.janky_level as u8,
                valid: 1,
                stale_deadline_ns: s.stale_deadline_ns,
            };
        }

        // 1. Update ring buffer & run ARM64 NEON batch stats for Heuristic Boost.
        if prof.heuristic_boost_on {
            for d in durations {
                if d.duration_ns > 0 {
                    let dur_us = (d.duration_ns / 1000).clamp(1, i32::MAX as i64) as i32;
                    let ts_ms = if d.timestamp_ns > 0 {
                        d.timestamp_ns / 1_000_000
                    } else {
                        now_ns / 1_000_000
                    };
                    s.push_record(dur_us, ts_ms, prof.max_records_num);
                }
            }
            let jank_thresh_us =
                ((s.target_ns as f64 * prof.jank_check_time_factor) / 1000.0) as i32;
            let stats = ring_stats_i32(&s.ring_us[..s.ring_len], jank_thresh_us);
            if stats.count > 0 && stats.sum_us > 0 {
                let avg_us = stats.sum_us as f64 / stats.count as f64;
                let max_to_avg = stats.max_us as f64 / avg_us;
                let low_fps = s.is_low_fps(prof.low_fps_threshold);
                s.janky_frame_num = stats.missed_cycles;
                s.janky_level = if low_fps {
                    JankyLevel::Light
                } else if stats.missed_cycles < prof.hboost_moderate_jank_thresh {
                    if s.janky_level == JankyLevel::Light
                        || max_to_avg < prof.hboost_off_max_avg_ratio
                    {
                        JankyLevel::Light
                    } else {
                        JankyLevel::Moderate
                    }
                } else if stats.missed_cycles < prof.hboost_severe_jank_thresh {
                    JankyLevel::Moderate
                } else {
                    JankyLevel::Severe
                };
            }
        }

        // 2. PID Control Algorithm (matching AOSP/Lineage PowerHintSession math).
        let len = durations.len();
        let p_start = if prof.sampling_window_p == 0 || prof.sampling_window_p > len {
            0
        } else {
            len - prof.sampling_window_p
        };
        let i_start = if prof.sampling_window_i == 0 || prof.sampling_window_i > len {
            0
        } else {
            len - prof.sampling_window_i
        };
        let d_start = if prof.sampling_window_d == 0 || prof.sampling_window_d > len {
            0
        } else {
            len - prof.sampling_window_d
        };
        let start = p_start.min(i_start).min(d_start);
        let dt = ns_to_100us(s.target_ns).max(1);
        let i_hi = prof.pid_i_high_div_i();
        let i_lo = prof.pid_i_low_div_i();

        let mut err_sum: i64 = 0;
        let mut deriv_sum: i64 = 0;
        let mut idx = start;
        while idx < len {
            let actual_ns = durations[idx].duration_ns;
            let error = ns_to_100us(actual_ns - s.target_ns);
            if idx >= d_start {
                deriv_sum += error - s.previous_error;
            }
            if idx >= p_start {
                err_sum += error;
            }
            if idx >= i_start {
                s.integral_error = (s.integral_error + error * dt).clamp(i_lo, i_hi);
            }
            s.previous_error = error;
            idx += 1;
        }

        let mut pid_pu_active = prof.pid_pu;
        if prof.heuristic_boost_on {
            let hboost_pu = if prof.hboost_severe_jank_pid_pu < prof.pid_pu {
                prof.hboost_severe_jank_pid_pu
            } else {
                prof.pid_pu
            };
            match s.janky_level {
                JankyLevel::Moderate => {
                    let denom =
                        (prof.hboost_severe_jank_thresh - prof.hboost_moderate_jank_thresh).max(1)
                            as f64;
                    let jf = if s.janky_frame_num < prof.hboost_moderate_jank_thresh {
                        0.0
                    } else {
                        (s.janky_frame_num - prof.hboost_moderate_jank_thresh) as f64 / denom
                    };
                    pid_pu_active = prof.pid_pu + jf * (hboost_pu - prof.pid_pu);
                }
                JankyLevel::Severe => pid_pu_active = hboost_pu,
                JankyLevel::Light => {}
            }
        }

        let p_count = (len - p_start).max(1) as f64;
        let d_count = (len - d_start).max(1) as f64;
        let p_gain = if err_sum > 0 {
            prof.pid_po
        } else {
            pid_pu_active
        };
        let d_gain = if deriv_sum > 0 {
            prof.pid_do
        } else {
            prof.pid_du
        };

        let p_out = (p_gain * (err_sum as f64) / p_count) as i64;
        let i_out = (prof.pid_i * (s.integral_error as f64)) as i64;
        let d_out = (d_gain * (deriv_sum as f64) / (dt as f64) / d_count) as i64;
        let output = p_out + i_out + d_out;

        // 3. Heuristic Boost dynamic uclamp floor & ceiling.
        let mut floor = prof.uclamp_min_low as i32;
        let mut ceil = prof.uclamp_min_high as i32;
        if prof.heuristic_boost_on {
            let f_lo = prof.uclamp_min_low.max(prof.hboost_uclamp_min_floor_lo) as i32;
            let f_hi = prof.uclamp_min_low.max(prof.hboost_uclamp_min_floor_hi) as i32;
            let c_lo = prof.uclamp_min_high.max(prof.hboost_uclamp_min_ceiling_lo) as i32;
            let c_hi = prof.uclamp_min_high.max(prof.hboost_uclamp_min_ceiling_hi) as i32;
            match s.janky_level {
                JankyLevel::Moderate => {
                    let denom =
                        (prof.hboost_severe_jank_thresh - prof.hboost_moderate_jank_thresh).max(1)
                            as f64;
                    let jf = if s.janky_frame_num < prof.hboost_moderate_jank_thresh {
                        0.0
                    } else {
                        (s.janky_frame_num - prof.hboost_moderate_jank_thresh) as f64 / denom
                    };
                    floor = f_lo + ((f_hi - f_lo) as f64 * jf) as i32;
                    ceil = c_lo + ((c_hi - c_lo) as f64 * jf) as i32;
                }
                JankyLevel::Severe => {
                    floor = f_hi;
                    ceil = c_hi;
                }
                JankyLevel::Light => {}
            }
        }

        // Respect LOW_POWER mode by capping uclamp_min gently.
        if LOW_POWER_ACTIVE.load(Ordering::Relaxed) && ceil > 384 {
            ceil = 384;
            if floor > ceil {
                floor = ceil;
            }
        }

        let next_min = (s.pid_control_var as i64 + output)
            .clamp(floor as i64, ceil as i64) as i32;
        s.pid_control_var = next_min;
        s.vote_uclamp_min = next_min.clamp(0, UCLAMP_MAX as i32) as u16;

        let stale_dur = ((s.target_ns as f64) * prof.stale_time_factor)
            .max((prof.reporting_rate_limit_ns * 2) as f64) as i64;
        s.stale_deadline_ns = now_ns.saturating_add(stale_dur);

        AdpfVoteResult {
            uclamp_min: s.vote_uclamp_min,
            uclamp_max: s.vote_uclamp_max,
            janky_level: s.janky_level as u8,
            valid: 1,
            stale_deadline_ns: s.stale_deadline_ns,
        }
    }

    /// Handles `IPowerHintSession::sendHint(SessionHint)`.
    pub fn send_hint(&mut self, handle: i32, hint: u8, now_ns: i64) -> AdpfVoteResult {
        if handle < 0 || (handle as usize) >= MAX_SESSIONS {
            return AdpfVoteResult::invalid();
        }
        let s = &mut self.sessions[handle as usize];
        if !s.in_use || s.target_ns <= 0 {
            return AdpfVoteResult::invalid();
        }
        let prof = s.profile();
        match hint {
            // CPU_LOAD_UP (0) / CPU_LOAD_SPIKE (8)
            0 | 8 => {
                s.boost_uclamp_min = prof.uclamp_min_load_up;
                s.boost_deadline_ns = now_ns.saturating_add(s.target_ns.saturating_mul(2));
            }
            // CPU_LOAD_DOWN (1)
            1 => {
                s.pid_control_var = prof.uclamp_min_low as i32;
                s.vote_uclamp_min = prof.uclamp_min_low;
                s.boost_deadline_ns = 0;
            }
            // CPU_LOAD_RESET (2)
            2 => {
                if (s.pid_control_var as u16) < prof.uclamp_min_init {
                    s.pid_control_var = prof.uclamp_min_init as i32;
                }
                s.boost_uclamp_min = prof.uclamp_min_load_reset;
                let dur = ((s.target_ns as f64) * prof.stale_time_factor / 2.0) as i64;
                s.boost_deadline_ns = now_ns.saturating_add(dur);
            }
            // CPU_LOAD_RESUME (3)
            3 => {
                s.boost_uclamp_min = s.pid_control_var.clamp(0, UCLAMP_MAX as i32) as u16;
                let dur = ((s.target_ns as f64) * prof.stale_time_factor / 2.0) as i64;
                s.boost_deadline_ns = now_ns.saturating_add(dur);
            }
            _ => {}
        }
        let (eff_min, eff_max) = s.effective_vote(now_ns);
        AdpfVoteResult {
            uclamp_min: eff_min,
            uclamp_max: eff_max,
            janky_level: s.janky_level as u8,
            valid: 1,
            stale_deadline_ns: s.stale_deadline_ns.max(s.boost_deadline_ns),
        }
    }

    /// Aggregates `(uclamp_min, uclamp_max)` across all currently active sessions
    /// using ARM64 NEON (`aggregate_uclamp_u16`).
    pub fn aggregate_all_active(&self, now_ns: i64) -> (u16, u16) {
        let mut mins = [0u16; MAX_SESSIONS];
        let mut maxs = [UCLAMP_MAX; MAX_SESSIONS];
        let mut i = 0;
        while i < MAX_SESSIONS {
            let (m, x) = self.sessions[i].effective_vote(now_ns);
            mins[i] = m;
            maxs[i] = x;
            i += 1;
        }
        aggregate_uclamp_u16(&mins, &maxs)
    }

    /// Aggregates `(uclamp_min, uclamp_max)` across a specific list of session handles
    /// sharing a thread (zero-alloc NEON path).
    pub fn aggregate_handles(&self, handles: &[i32], now_ns: i64) -> (u16, u16) {
        let mut mins = [0u16; MAX_SESSIONS];
        let mut maxs = [UCLAMP_MAX; MAX_SESSIONS];
        let mut count = 0usize;
        for &h in handles {
            if h >= 0 && (h as usize) < MAX_SESSIONS && count < MAX_SESSIONS {
                let (m, x) = self.sessions[h as usize].effective_vote(now_ns);
                mins[count] = m;
                maxs[count] = x;
                count += 1;
            }
        }
        if count == 0 {
            return (0, UCLAMP_MAX);
        }
        aggregate_uclamp_u16(&mins[..count], &maxs[..count])
    }

    /// Returns `(expired_mask, next_deadline_ns)` for active sessions at `now_ns`.
    pub fn expire_stale_sessions(&mut self, now_ns: i64) -> (u64, i64) {
        let mut expired_mask: u64 = 0;
        let mut next_deadline_ns: i64 = 0;
        let mut i = 0;
        while i < MAX_SESSIONS {
            let s = &mut self.sessions[i];
            if s.in_use && s.active {
                let deadline = s.stale_deadline_ns.max(s.boost_deadline_ns);
                if deadline > 0 {
                    if now_ns >= deadline {
                        s.stale_deadline_ns = 0;
                        s.boost_deadline_ns = 0;
                        s.vote_uclamp_min = 0;
                        expired_mask |= 1u64 << i;
                    } else if next_deadline_ns == 0 || deadline < next_deadline_ns {
                        next_deadline_ns = deadline;
                    }
                }
            }
            i += 1;
        }
        (expired_mask, next_deadline_ns)
    }

    pub fn active_session_count(&self) -> u32 {
        let mut c = 0u32;
        let mut i = 0;
        while i < MAX_SESSIONS {
            if self.sessions[i].in_use && self.sessions[i].active {
                c += 1;
            }
            i += 1;
        }
        c
    }
}
