// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Mode dispatcher (`alg_receive_common_data`) for stock Xiaomi THP modes
//! (`0, 2..8, 10, 202, 203, 1011, 1051..1055, 1085, 10100`) and Yasvara custom
//! modes (`20000`, `20001`, `20002`).

use crate::edge_fod::EdgeFilterState;
use crate::interpolator::AdaptiveInterpolator;
use crate::types::AlgConfig;

/// Stock Xiaomi THP mode IDs.
pub const MODE_GAME_MODE: i32 = 0;
pub const MODE_ACTIVE_MODE: i32 = 1;
pub const MODE_UP_THRESHOLD: i32 = 2;
pub const MODE_TOLERANCE: i32 = 3;
pub const MODE_AIM_SENSITIVITY: i32 = 4;
pub const MODE_TAP_STABILITY: i32 = 5;
pub const MODE_EXPERT_MODE: i32 = 6;
pub const MODE_EDGE_FILTER: i32 = 7;
pub const MODE_PANEL_ORIENTATION: i32 = 8;
pub const MODE_FOD_ENABLE: i32 = 10;
pub const MODE_SUPER_REPORT: i32 = 202; // 0xca
pub const MODE_GAME_PERF_MODE: i32 = 203; // 0xcb
pub const MODE_MOVE_JITTER: i32 = 206; // 0xce
pub const MODE_REPORT_RATE_HZ: i32 = 1011; // 0x3f3
pub const MODE_FINE_UP_THRESHOLD: i32 = 1051; // 0x41b
pub const MODE_FINE_TOLERANCE: i32 = 1052; // 0x41c
pub const MODE_FINE_AIM_SENSITIVITY: i32 = 1053; // 0x41d
pub const MODE_FINE_TAP_STABILITY: i32 = 1054; // 0x41e
pub const MODE_FINE_EDGE_FILTER: i32 = 1055; // 0x41f
pub const MODE_VSYNC_REPORT: i32 = 1085; // 0x43d
pub const MODE_EDGE_FILTER_ALIAS: i32 = 10004; // 0x2714
pub const MODE_HONOR_OF_KINGS: i32 = 10100; // 0x2774

/// Yasvara custom mode IDs.
pub const MODE_YAS_INTERP_TARGET_HZ: i32 = 20000;
pub const MODE_YAS_PRED_DAMPING: i32 = 20001;
/// Touch DSP profile (`0 = Balanced`, `1 = FPS`, `2 = MOBA`).
pub const MODE_YAS_TOUCH_PROFILE: i32 = 20002;
/// Legacy alias for mode `20002`.
pub const MODE_YAS_TELEMETRY_FLAGS: i32 = MODE_YAS_TOUCH_PROFILE;

/// Valid values for `MODE_YAS_TOUCH_PROFILE` (`20002`).
pub const TOUCH_PROFILE_BALANCED: u8 = 0;
pub const TOUCH_PROFILE_FPS: u8 = 1;
pub const TOUCH_PROFILE_MOBA: u8 = 2;
pub const TOUCH_PROFILE_MAX: i32 = 2;

impl AlgConfig {
    /// Active touch DSP profile (`0 = Balanced`, `1 = FPS`, `2 = MOBA`), backed by `telemetry_flags`.
    #[inline]
    pub const fn touch_profile(&self) -> u8 {
        match self.telemetry_flags {
            1 => TOUCH_PROFILE_FPS,
            2 => TOUCH_PROFILE_MOBA,
            _ => TOUCH_PROFILE_BALANCED,
        }
    }

    /// Sets the active touch DSP profile (`0..=2`, clamped).
    #[inline]
    pub fn set_touch_profile(&mut self, profile: u8) {
        self.telemetry_flags = if profile > TOUCH_PROFILE_MOBA {
            TOUCH_PROFILE_MOBA as u32
        } else {
            profile as u32
        };
    }
}

/// Outcome of `alg_receive_common_data`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeResult {
    /// `0` on success, negative errno on invalid argument.
    pub status: i32,
    /// `true` when the command must also be forwarded to the touch IC / kernel.
    pub forward_to_ic: bool,
}

impl ModeResult {
    #[inline]
    const fn ok(forward_to_ic: bool) -> Self {
        Self {
            status: 0,
            forward_to_ic,
        }
    }
}

#[inline]
fn update_idle_timers(cfg: &mut AlgConfig, _active: bool) {
    // Unified 500 ms auto-idle across both daily UI and games so Novatek op_mode=2
    // always parks cleanly when no finger is touching.
    cfg.idle_time_ms = 500;
    cfg.idle_baseline_time_ms = 400;
}

/// Returns `true` when `mode` is owned by the userspace THP ALG module so
/// `alg_mod_receive_common_data` can explicitly clear `*fwd_kernel = 0` when
/// `validate_and_forward` returns `Ok(false)` (preventing kernel `dmesg` errors
/// for THP-only modes such as `6`, `206`, `1011`, `1051..=1055`, `1085`).
#[inline]
pub const fn is_alg_handled_mode(mode: i32) -> bool {
    matches!(
        mode,
        MODE_GAME_MODE
            | MODE_UP_THRESHOLD
            | MODE_TOLERANCE
            | MODE_AIM_SENSITIVITY
            | MODE_TAP_STABILITY
            | MODE_EXPERT_MODE
            | MODE_EDGE_FILTER
            | MODE_PANEL_ORIENTATION
            | MODE_FOD_ENABLE
            | MODE_SUPER_REPORT
            | MODE_GAME_PERF_MODE
            | MODE_MOVE_JITTER
            | MODE_REPORT_RATE_HZ
            | MODE_FINE_UP_THRESHOLD..=MODE_FINE_EDGE_FILTER
            | MODE_VSYNC_REPORT
            | MODE_EDGE_FILTER_ALIAS
            | MODE_HONOR_OF_KINGS
            | MODE_YAS_INTERP_TARGET_HZ
            | MODE_YAS_PRED_DAMPING
            | MODE_YAS_TOUCH_PROFILE
    )
}

/// Returns `true` when a `GET_CUR_VALUE` / `GET_MAX_VALUE` query for `mode` must
/// be answered directly by ALG (`*fwd_kernel = 0`) instead of forwarding to the
/// kernel ioctl (which only supports `mode < Touch_Mode_NUM` and logs errors for
/// THP-only modes like `1011`).
#[inline]
pub const fn is_alg_get_only_mode(mode: i32) -> bool {
    matches!(
        mode,
        MODE_UP_THRESHOLD
            | MODE_EXPERT_MODE
            | MODE_EDGE_FILTER
            | MODE_MOVE_JITTER
            | MODE_REPORT_RATE_HZ
            | MODE_FINE_UP_THRESHOLD..=MODE_FINE_EDGE_FILTER
            | MODE_VSYNC_REPORT
            | MODE_EDGE_FILTER_ALIAS
            | MODE_HONOR_OF_KINGS
            | MODE_YAS_INTERP_TARGET_HZ
            | MODE_YAS_PRED_DAMPING
            | MODE_YAS_TOUCH_PROFILE
    )
}

/// Validates `(mode, value)` and returns `Ok(forward_to_ic)` or `Err(-22)` (`-EINVAL`)
/// without requiring mutable access to `AlgConfig`.
///
/// Under the Unified Pure-Hardware 1:1 architecture, only physical hardware UX controls
/// (`MODE_FOD_ENABLE`) forward directly to the kernel from AIDL; `MODE_GAME_MODE (0)` and
/// `MODE_REPORT_RATE_HZ (1011)` never forward to the kernel IC so external callers cannot
/// downclock the 240 Hz scan rate or stall `ts->lock`.
#[inline]
pub const fn validate_and_forward(mode: i32, value: i32) -> Result<bool, i32> {
    match mode {
        MODE_FOD_ENABLE => Ok(true),
        MODE_YAS_INTERP_TARGET_HZ => match value {
            0 | 240 | 480 | 720 | 960 | 1000 | 1920 | 3840 | 7680 | 15360 => Ok(false),
            _ => Err(-22),
        },
        MODE_YAS_TOUCH_PROFILE => match value {
            0..=TOUCH_PROFILE_MAX => Ok(false),
            _ => Err(-22),
        },
        _ => Ok(false),
    }
}

/// Dispatches `alg_receive_common_data` SET commands.
pub fn alg_receive_common_data(
    cfg: &mut AlgConfig,
    edge: &mut EdgeFilterState,
    interp: &mut AdaptiveInterpolator,
    mode: i32,
    value: i32,
) -> ModeResult {
    match mode {
        MODE_GAME_MODE => {
            let on = value != 0;
            cfg.game_mode = on;
            if !on {
                cfg.expert_mode = false;
                cfg.expert_preset = 0;
                cfg.move_jitter_mode = 0;
                cfg.super_report_mode = false;
                if cfg.interp_target_hz != 240 {
                    cfg.interp_target_hz = 240;
                    interp.set_target_hz(240);
                }
            }
            update_idle_timers(cfg, on);
            cfg.vsync_active = false;
            cfg.ic_report_rate_hz = 240;
            edge.rebuild_zones(cfg);
            ModeResult::ok(false)
        }
        MODE_ACTIVE_MODE => {
            update_idle_timers(cfg, false);
            ModeResult::ok(false)
        }
        MODE_UP_THRESHOLD | MODE_FINE_UP_THRESHOLD => {
            // Map 0..=4 sensitivity step into `[touch_up_threshold_min, touch_up_threshold_max]`.
            let v = value.clamp(0, 4);
            let step = ((cfg.touch_up_threshold_max - cfg.touch_up_threshold_min) >> 2).max(1);
            cfg.touch_up_threshold = (cfg.touch_up_threshold_max - step * v)
                .clamp(cfg.touch_up_threshold_min, cfg.touch_up_threshold_max);
            ModeResult::ok(false)
        }
        MODE_TOLERANCE | MODE_FINE_TOLERANCE => {
            // Game-mode post-stable follow-through tuning (`[4..=8] px`, higher = faster).
            // Never inflates moving deadzone (`move_jitter_lock_dis == 0`) or 1-Euro smoothing.
            let (v, denom) = if mode == MODE_FINE_TOLERANCE {
                (value.clamp(0, 4), 4)
            } else {
                let d = (cfg.game_mode_step_num - 1).max(1);
                (value.clamp(0, d), d)
            };
            cfg.tolerance_level = v as u8;
            let lo = 4;
            let hi = 8;
            cfg.stable_jitter_lock_dis_game = (hi - ((hi - lo) * v + denom / 2) / denom).clamp(lo, hi);
            ModeResult::ok(false)
        }
        MODE_TAP_STABILITY | MODE_FINE_TAP_STABILITY => {
            // Game-mode initial tap-lock tuning (`[first_jitter_min..=first_jitter_max]`,
            // default `[8..=18] px`; higher = tighter initial tap stability).
            // Never touches daily UI locks or moving 1:1 tracking (`move_jitter_lock_dis == 0`).
            let (v, denom) = if mode == MODE_FINE_TAP_STABILITY {
                (value.clamp(0, 4), 4)
            } else {
                let d = (cfg.game_mode_step_num - 1).max(1);
                (value.clamp(0, d), d)
            };
            cfg.tap_stability_level = v as u8;
            let lo = cfg.first_jitter_min.clamp(4, 24);
            let hi = cfg.first_jitter_max.clamp(lo, 30);
            cfg.first_jitter_lock_dis_game = (lo + ((hi - lo) * v + denom / 2) / denom).clamp(lo, hi);
            ModeResult::ok(false)
        }
        MODE_AIM_SENSITIVITY | MODE_FINE_AIM_SENSITIVITY | MODE_MOVE_JITTER => {
            // Moving 1:1 tracking stays strictly `move_jitter_lock_dis = 0`.
            cfg.move_jitter_lock_dis = 0;
            ModeResult::ok(false)
        }
        MODE_EXPERT_MODE => {
            // Record benign preset for GET parity only; never mutates DSP or deadzones.
            let preset = value.clamp(0, 3) as u8;
            cfg.expert_preset = preset;
            cfg.expert_mode = preset != 0;
            ModeResult::ok(false)
        }
        MODE_EDGE_FILTER | MODE_EDGE_FILTER_ALIAS | MODE_FINE_EDGE_FILTER => {
            cfg.edge_filter_level = value.clamp(0, 3) as u8;
            edge.rebuild_zones(cfg);
            ModeResult::ok(false)
        }
        MODE_PANEL_ORIENTATION => {
            cfg.panel_orientation = (value & 3) as u8;
            edge.rebuild_zones(cfg);
            ModeResult::ok(false)
        }
        MODE_FOD_ENABLE => {
            cfg.fod_mode = value.clamp(0, 3) as u8;
            ModeResult::ok(true)
        }
        MODE_SUPER_REPORT => {
            // Opt-in lab/Pentas 480 Hz (2x) monotone PCHIP exception.
            cfg.super_report_mode = value != 0;
            if cfg.super_report_mode && cfg.interp_target_hz < 480 {
                cfg.interp_target_hz = 480;
                interp.set_target_hz(480);
            } else if !cfg.super_report_mode && cfg.interp_target_hz == 480 {
                cfg.interp_target_hz = 240;
                interp.set_target_hz(240);
            }
            ModeResult::ok(false)
        }
        MODE_GAME_PERF_MODE => {
            cfg.game_perf_mode = value != 0;
            update_idle_timers(cfg, false);
            ModeResult::ok(false)
        }
        MODE_REPORT_RATE_HZ => {
            // Hardware IC scan rate stays locked at native 240 Hz; never downclock or
            // forward AIDL rate writes directly to the kernel driver.
            cfg.ic_report_rate_hz = 240;
            ModeResult::ok(false)
        }
        MODE_VSYNC_REPORT => {
            // Neutralized: Pentas uses 1085 for HTSR while legacy HAL treated it as 60 Hz vsync.
            cfg.vsync_report_enable = false;
            cfg.vsync_active = false;
            ModeResult::ok(false)
        }
        MODE_HONOR_OF_KINGS => {
            cfg.hok_mode = value != 0;
            ModeResult::ok(false)
        }
        // Yasvara custom modes:
        // - 20000 (INTERP_TARGET_HZ): kept active as opt-in monotone PCHIP exception
        // - 20001 (PRED_DAMPING) & 20002 (TOUCH_PROFILE): neutralized to Unified 1:1
        MODE_YAS_INTERP_TARGET_HZ => {
            let hz = match value {
                0 | 240 => 240,
                480 => 480,
                720 => 720,
                960 => 960,
                1000 => 1000,
                1920 => 1920,
                3840 => 3840,
                7680 => 7680,
                15360 => 15360,
                _ => return ModeResult { status: -22, forward_to_ic: false },
            };
            cfg.interp_target_hz = hz;
            interp.set_target_hz(hz);
            ModeResult::ok(false)
        }
        MODE_YAS_PRED_DAMPING => {
            // Fixed neutral monotone PCHIP damping (50); never drifts DSP/prediction.
            cfg.pred_damping = 50;
            interp.set_damping(50);
            ModeResult::ok(false)
        }
        MODE_YAS_TOUCH_PROFILE => {
            if !(0..=TOUCH_PROFILE_MAX).contains(&value) {
                return ModeResult {
                    status: -22,
                    forward_to_ic: false,
                };
            }
            // Locked to Unified 1:1 profile (0); return 0 cleanly for AIDL compatibility.
            cfg.set_touch_profile(TOUCH_PROFILE_BALANCED);
            ModeResult::ok(false)
        }
        _ => ModeResult::ok(false),
    }
}

/// Evaluates stock/custom GET queries matching `alg_receive_common_data` GET path.
pub fn alg_get_common_data(cfg: &AlgConfig, mode: i32) -> i32 {
    match mode {
        MODE_GAME_MODE => i32::from(cfg.game_mode),
        MODE_UP_THRESHOLD | MODE_FINE_UP_THRESHOLD => {
            let step = ((cfg.touch_up_threshold_max - cfg.touch_up_threshold_min) >> 2).max(1);
            ((cfg.touch_up_threshold_max - cfg.touch_up_threshold) / step).clamp(0, 4)
        }
        MODE_TOLERANCE | MODE_FINE_TOLERANCE => cfg.tolerance_level as i32,
        MODE_TAP_STABILITY | MODE_FINE_TAP_STABILITY => cfg.tap_stability_level as i32,
        MODE_EXPERT_MODE => {
            if cfg.expert_preset != 0 {
                cfg.expert_preset as i32
            } else {
                i32::from(cfg.expert_mode)
            }
        }
        MODE_EDGE_FILTER | MODE_EDGE_FILTER_ALIAS | MODE_FINE_EDGE_FILTER => {
            cfg.edge_filter_level as i32
        }
        MODE_PANEL_ORIENTATION => cfg.panel_orientation as i32,
        MODE_FOD_ENABLE => cfg.fod_mode as i32,
        MODE_MOVE_JITTER => 0,
        MODE_REPORT_RATE_HZ => (cfg.interp_target_hz as i32).max(cfg.ic_report_rate_hz).max(240),
        MODE_VSYNC_REPORT => 0,
        MODE_HONOR_OF_KINGS => i32::from(cfg.hok_mode),
        MODE_YAS_INTERP_TARGET_HZ => cfg.interp_target_hz as i32,
        MODE_YAS_PRED_DAMPING => 50,
        MODE_YAS_TOUCH_PROFILE => TOUCH_PROFILE_BALANCED as i32,
        _ => 0,
    }
}

/// Returns the maximum valid value for `THP_CMD_GET_MAX_VALUE` queries.
#[inline]
pub const fn alg_get_max_value(mode: i32) -> i32 {
    match mode {
        MODE_GAME_MODE | MODE_MOVE_JITTER | MODE_VSYNC_REPORT | MODE_HONOR_OF_KINGS => 1,
        MODE_UP_THRESHOLD
        | MODE_FINE_UP_THRESHOLD
        | MODE_FINE_TOLERANCE
        | MODE_FINE_TAP_STABILITY => 4,
        MODE_TOLERANCE | MODE_TAP_STABILITY => 2,
        MODE_EXPERT_MODE
        | MODE_EDGE_FILTER
        | MODE_EDGE_FILTER_ALIAS
        | MODE_FINE_EDGE_FILTER
        | MODE_PANEL_ORIENTATION
        | MODE_FOD_ENABLE => 3,
        MODE_YAS_INTERP_TARGET_HZ => 15360,
        MODE_YAS_PRED_DAMPING => 100,
        MODE_YAS_TOUCH_PROFILE => TOUCH_PROFILE_MAX,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_and_yasvara_modes_update_config() {
        let mut cfg = AlgConfig::default();
        let mut edge = EdgeFilterState::new();
        let mut interp = AdaptiveInterpolator::new();
        edge.reset(&cfg);

        // Game mode ON: scoped strictly to edge/grip zones (never forwards to IC,
        // never changes 240 Hz IC rate or 500 ms auto-idle timer).
        let r = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_GAME_MODE, 1);
        assert_eq!(r.status, 0);
        assert!(!r.forward_to_ic);
        assert!(cfg.game_mode);
        assert_eq!(cfg.ic_report_rate_hz, 240);
        assert_eq!(cfg.idle_time_ms, 500);
        assert_eq!(cfg.interp_target_hz, 240);

        // MODE_TAP_STABILITY (5 / 1054) tunes game-mode initial lock inside [8..=18] px,
        // MODE_TOLERANCE (3 / 1052) tunes game-mode post-stable lock inside [4..=8] px,
        // while keeping daily UI locks intact and `move_jitter_lock_dis == 0`.
        alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_TOLERANCE, 0);
        assert_eq!(cfg.stable_jitter_lock_dis_game, 8);
        alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_TOLERANCE, 2);
        assert_eq!(cfg.stable_jitter_lock_dis_game, 4);
        assert_eq!(cfg.stable_jitter_lock_dis, 8);

        alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_TAP_STABILITY, 0);
        assert_eq!(cfg.first_jitter_lock_dis_game, 8);
        alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_TAP_STABILITY, 2);
        assert_eq!(cfg.first_jitter_lock_dis_game, 18);
        alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_FINE_TAP_STABILITY, 2);
        assert_eq!(cfg.first_jitter_lock_dis_game, 13);
        assert_eq!(cfg.first_jitter_lock_dis, 18);

        alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_AIM_SENSITIVITY, 0);
        alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_MOVE_JITTER, 1);
        assert_eq!(cfg.move_jitter_lock_dis, 0);

        // External 1011 & 1085 must NEVER downclock hardware IC or forward to kernel.
        let r_rate = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_REPORT_RATE_HZ, 60);
        assert_eq!(r_rate.status, 0);
        assert!(!r_rate.forward_to_ic);
        assert_eq!(cfg.ic_report_rate_hz, 240);
        let r_vsync = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_VSYNC_REPORT, 1);
        assert_eq!(r_vsync.status, 0);
        assert!(!cfg.vsync_active);

        // Opt-in MODE_SUPER_REPORT (202) toggles 480 Hz <-> 240 Hz.
        let r_sr = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_SUPER_REPORT, 1);
        assert_eq!(r_sr.status, 0);
        assert_eq!(cfg.interp_target_hz, 480);
        assert_eq!(interp.multiplier(), 2);
        alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_SUPER_REPORT, 0);
        assert_eq!(cfg.interp_target_hz, 240);
        assert_eq!(interp.multiplier(), 1);

        // Fine tuning 1051..=1055 handled cleanly without kernel forward
        for m in 1051..=1055 {
            let res = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, m, 1);
            assert_eq!(res.status, 0);
            assert!(!res.forward_to_ic);
        }

        // Yasvara custom mode 20000 (opt-in monotone PCHIP rates)
        let r20k = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_INTERP_TARGET_HZ, 960);
        assert_eq!(r20k.status, 0);
        assert_eq!(interp.multiplier(), 4);
        assert_eq!(alg_get_common_data(&cfg, MODE_YAS_INTERP_TARGET_HZ), 960);
        assert_eq!(alg_get_common_data(&cfg, MODE_REPORT_RATE_HZ), 960);

        let r1k = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_INTERP_TARGET_HZ, 1000);
        assert_eq!(r1k.status, 0);
        assert_eq!(interp.multiplier(), 4);
        assert_eq!(interp.sub_tick_us(), 1000);
        assert_eq!(alg_get_common_data(&cfg, MODE_YAS_INTERP_TARGET_HZ), 1000);

        let r1920 = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_INTERP_TARGET_HZ, 1920);
        assert_eq!(r1920.status, 0);
        assert_eq!(interp.multiplier(), 8);
        assert_eq!(interp.sub_tick_us(), 521);

        // Safe experimental 4K (3840 Hz), 8K (7680 Hz), and 16K (15360 Hz)
        let r3840 = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_INTERP_TARGET_HZ, 3840);
        assert_eq!(r3840.status, 0);
        assert_eq!(interp.multiplier(), 16);
        assert_eq!(interp.sub_tick_ns(), 260_417);

        let r7680 = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_INTERP_TARGET_HZ, 7680);
        assert_eq!(r7680.status, 0);
        assert_eq!(interp.multiplier(), 32);
        assert_eq!(interp.sub_tick_ns(), 130_208);

        let r15360 = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_INTERP_TARGET_HZ, 15360);
        assert_eq!(r15360.status, 0);
        assert_eq!(interp.multiplier(), 64);
        assert_eq!(interp.sub_tick_ns(), 65_104);

        // Drifted 2000 Hz must be rejected with -EINVAL (-22)
        let r2k = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_INTERP_TARGET_HZ, 2000);
        assert_eq!(r2k.status, -22);
        assert_eq!(validate_and_forward(MODE_YAS_INTERP_TARGET_HZ, 2000), Err(-22));

        // Mode 20001 (PRED_DAMPING) neutralized: returns 0, keeps fixed damping=50
        let rd = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_PRED_DAMPING, 80);
        assert_eq!(rd.status, 0);
        assert_eq!(cfg.pred_damping, 50);
        assert_eq!(interp.damping(), 50);

        // Mode 20002 (TOUCH_PROFILE) neutralized to Unified 1:1 (0); rejects out-of-range
        assert_eq!(alg_get_max_value(MODE_YAS_TOUCH_PROFILE), 2);
        for p in 0..=2 {
            let rp = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_TOUCH_PROFILE, p);
            assert_eq!(rp.status, 0);
            assert!(!rp.forward_to_ic);
            assert_eq!(cfg.touch_profile(), TOUCH_PROFILE_BALANCED);
            assert_eq!(alg_get_common_data(&cfg, MODE_YAS_TOUCH_PROFILE), 0);
        }
        let r_bad = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_YAS_TOUCH_PROFILE, 3);
        assert_eq!(r_bad.status, -22);
        assert_eq!(validate_and_forward(MODE_YAS_TOUCH_PROFILE, 3), Err(-22));
        assert_eq!(validate_and_forward(MODE_YAS_TOUCH_PROFILE, -1), Err(-22));

        // Exiting game mode must reset sticky high interpolation rate back to 240 Hz (1x bypass)
        // while keeping hardware IC locked at 240 Hz.
        let r_off = alg_receive_common_data(&mut cfg, &mut edge, &mut interp, MODE_GAME_MODE, 0);
        assert_eq!(r_off.status, 0);
        assert!(!r_off.forward_to_ic);
        assert!(!cfg.game_mode);
        assert!(!cfg.super_report_mode);
        assert_eq!(cfg.ic_report_rate_hz, 240);
        assert_eq!(cfg.interp_target_hz, 240);
        assert_eq!(interp.multiplier(), 1);
    }
}
