// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` deterministic Refresh-Rate & Smart-Idle Timeout State Machine for `DisplayBuiltIn`.
//!
//! Replaces scattered boolean flags (`handle_idle_timeout_`, `enhance_idle_time_`,
//! `idle_time_ms_`, `pending_cycles_for_poms_setup_`) with a lock-free O(1) state machine
//! preventing 120 Hz <-> 60 Hz ping-pong micro-stutter on scroll <-> idle transitions.

pub const YAS_RR_STATE_ACTIVE: u8 = 0;
pub const YAS_RR_STATE_IDLE_ARMED: u8 = 1;
pub const YAS_RR_STATE_IDLE_LOWERED: u8 = 2;
pub const YAS_RR_STATE_CONFIG_SWITCHING: u8 = 3;

pub const YAS_RR_ERR_NONE: i32 = 0;
pub const YAS_RR_ERR_NOT_SUPPORTED: i32 = 3; // matches sdm::kErrorNotSupported
pub const YAS_RR_ERR_PARAMETERS: i32 = 6;    // matches sdm::kErrorParameters

pub const YAS_DEFAULT_IDLE_TIMEOUT_MS: u32 = 70;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasRefreshState {
    pub idle_armed_since_ms: u64,
    pub last_switch_ms: u64,
    pub current_fps: u32,
    pub min_fps: u32,
    pub max_fps: u32,
    pub idle_timeout_ms: u32,
    pub poms_pending_cycles: u32,
    pub state: u8,
    pub enhance_idle_time: u8,
    pub handle_idle_timeout: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasRefreshEvalIn {
    pub now_ms: u64,
    pub req_fps: u32,
    pub active: u8,
    pub dynamic_fps: u8,
    pub qsync_active: u8,
    pub disable_dyn_fps: u8,
    pub final_rate: u8,
    pub idle_screen: u8,
    pub enable_qsync_idle: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasRefreshEvalOut {
    pub error: i32,
    pub target_fps: u32,
    pub apply_hw: u8,
    pub process_idle_safe_mode: u8,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasIdleTimeoutOut {
    pub accepted: u8,
    pub process_comp_idle: u8,
    pub request_refresh: u8,
    pub clear_poms: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasActiveConfigOut {
    pub set_qsync_continuous: u8,
    pub set_avr_step: u8,
    pub needs_power_cycle: u8,
    pub _pad: u8,
    pub poms_cycles: u32,
}

#[inline]
pub fn rr_init(
    st: &mut YasRefreshState,
    min_fps: u32,
    max_fps: u32,
    current_fps: u32,
    idle_timeout_ms: u32,
    enhance_idle: bool,
) {
    st.idle_armed_since_ms = 0;
    st.last_switch_ms = 0;
    st.min_fps = if min_fps == 0 { 60 } else { min_fps };
    st.max_fps = if max_fps < st.min_fps { st.min_fps } else { max_fps };
    st.current_fps = if current_fps == 0 { st.max_fps } else { current_fps };
    st.idle_timeout_ms = if idle_timeout_ms == 0 {
        YAS_DEFAULT_IDLE_TIMEOUT_MS
    } else {
        idle_timeout_ms
    };
    st.poms_pending_cycles = 0;
    st.state = YAS_RR_STATE_ACTIVE;
    st.enhance_idle_time = if enhance_idle { 1 } else { 0 };
    st.handle_idle_timeout = 0;
    st._pad = 0;
}

#[inline]
pub fn rr_can_lower_fps(st: &YasRefreshState, now_ms: u64, idle_screen: bool) -> bool {
    if st.enhance_idle_time == 0 {
        return st.handle_idle_timeout != 0;
    }
    if st.handle_idle_timeout == 0 || !idle_screen {
        return false;
    }
    let elapsed = now_ms.saturating_sub(st.idle_armed_since_ms);
    elapsed >= (st.idle_timeout_ms as u64)
}

pub fn rr_on_idle_timeout(
    st: &mut YasRefreshState,
    now_ms: u64,
    display_on: bool,
    avr_step_enabled: bool,
    pending_commit: bool,
    out: &mut YasIdleTimeoutOut,
) {
    *out = YasIdleTimeoutOut::default();
    if st.poms_pending_cycles > 0 {
        st.poms_pending_cycles = 0;
        out.clear_poms = 1;
    }
    if !display_on || avr_step_enabled || pending_commit {
        return;
    }
    st.handle_idle_timeout = 1;
    st.idle_armed_since_ms = now_ms;
    st.state = YAS_RR_STATE_IDLE_ARMED;
    out.accepted = 1;
    out.process_comp_idle = if st.enhance_idle_time == 0 { 1 } else { 0 };
    out.request_refresh = 1;
}

pub fn rr_eval_set_fps(st: &mut YasRefreshState, inp: &YasRefreshEvalIn, out: &mut YasRefreshEvalOut) {
    *out = YasRefreshEvalOut::default();
    if inp.active == 0
        || inp.dynamic_fps == 0
        || inp.qsync_active != 0
        || inp.disable_dyn_fps != 0
    {
        out.error = YAS_RR_ERR_NOT_SUPPORTED;
        return;
    }
    if inp.req_fps < st.min_fps || inp.req_fps > st.max_fps {
        out.error = YAS_RR_ERR_PARAMETERS;
        return;
    }

    let mut target = inp.req_fps;
    if rr_can_lower_fps(st, inp.now_ms, inp.idle_screen != 0)
        && inp.final_rate == 0
        && inp.enable_qsync_idle == 0
    {
        target = st.min_fps;
    }

    out.error = YAS_RR_ERR_NONE;
    out.target_fps = target;
    out.apply_hw = if target != st.current_fps { 1 } else { 0 };
    out.process_idle_safe_mode =
        if st.enhance_idle_time != 0 && st.handle_idle_timeout != 0 && target == st.min_fps {
            1
        } else {
            0
        };
}

#[inline]
pub fn rr_on_hw_fps_result(st: &mut YasRefreshState, applied_fps: u32, success: bool, now_ms: u64) {
    if !success {
        // RF interference or driver rejection: drop idle lowering cleanly
        st.handle_idle_timeout = 0;
        st.state = YAS_RR_STATE_ACTIVE;
        return;
    }
    st.current_fps = applied_fps;
    st.last_switch_ms = now_ms;
    if st.handle_idle_timeout != 0 && applied_fps == st.min_fps {
        st.state = YAS_RR_STATE_IDLE_LOWERED;
    } else {
        st.state = YAS_RR_STATE_ACTIVE;
    }
}

pub fn rr_on_active_config(
    st: &mut YasRefreshState,
    new_fps: u32,
    vrr_enabled: bool,
    avr_step: u32,
    dms_non_seamless: bool,
    out: &mut YasActiveConfigOut,
) {
    *out = YasActiveConfigOut::default();
    if new_fps > 0 {
        st.current_fps = new_fps;
    }
    st.handle_idle_timeout = 0;
    st.state = YAS_RR_STATE_CONFIG_SWITCHING;
    if vrr_enabled {
        out.set_qsync_continuous = if avr_step != 0 { 1 } else { 0 };
        out.set_avr_step = if avr_step != 0 { 1 } else { 0 };
    }
    out.needs_power_cycle = if dms_non_seamless { 1 } else { 0 };
    // ~70 ms POMS setup window scaled to current FPS (matches `(fps >> 4) + 1`)
    let cycles = (st.current_fps >> 4) + 1;
    st.poms_pending_cycles = cycles;
    out.poms_cycles = cycles;
}

// =============================== C FFI =================================

#[no_mangle]
pub unsafe extern "C" fn yas_rr_init(
    st: *mut YasRefreshState,
    min_fps: u32,
    max_fps: u32,
    current_fps: u32,
    idle_timeout_ms: u32,
    enhance_idle: u8,
) {
    if !st.is_null() {
        rr_init(
            &mut *st,
            min_fps,
            max_fps,
            current_fps,
            idle_timeout_ms,
            enhance_idle != 0,
        );
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rr_set_idle_timeout(
    st: *mut YasRefreshState,
    idle_timeout_ms: u32,
) {
    if !st.is_null() {
        if idle_timeout_ms > 0 {
            (*st).idle_timeout_ms = idle_timeout_ms;
        }
        (*st).handle_idle_timeout = 0;
        (*st).state = YAS_RR_STATE_ACTIVE;
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rr_can_lower_fps(
    st: *const YasRefreshState,
    now_ms: u64,
    idle_screen: u8,
) -> u8 {
    if st.is_null() {
        return 0;
    }
    if rr_can_lower_fps(&*st, now_ms, idle_screen != 0) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rr_on_idle_timeout(
    st: *mut YasRefreshState,
    now_ms: u64,
    display_on: u8,
    avr_step_enabled: u8,
    pending_commit: u8,
    out: *mut YasIdleTimeoutOut,
) {
    if st.is_null() || out.is_null() {
        return;
    }
    rr_on_idle_timeout(
        &mut *st,
        now_ms,
        display_on != 0,
        avr_step_enabled != 0,
        pending_commit != 0,
        &mut *out,
    );
}

#[no_mangle]
pub unsafe extern "C" fn yas_rr_eval_set_fps(
    st: *mut YasRefreshState,
    inp: *const YasRefreshEvalIn,
    out: *mut YasRefreshEvalOut,
) {
    if st.is_null() || inp.is_null() || out.is_null() {
        return;
    }
    rr_eval_set_fps(&mut *st, &*inp, &mut *out);
}

#[no_mangle]
pub unsafe extern "C" fn yas_rr_on_hw_fps_result(
    st: *mut YasRefreshState,
    applied_fps: u32,
    success: u8,
    now_ms: u64,
) {
    if !st.is_null() {
        rr_on_hw_fps_result(&mut *st, applied_fps, success != 0, now_ms);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_rr_on_active_config(
    st: *mut YasRefreshState,
    new_fps: u32,
    vrr_enabled: u8,
    avr_step: u32,
    dms_non_seamless: u8,
    out: *mut YasActiveConfigOut,
) {
    if st.is_null() || out.is_null() {
        return;
    }
    rr_on_active_config(
        &mut *st,
        new_fps,
        vrr_enabled != 0,
        avr_step,
        dms_non_seamless != 0,
        &mut *out,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_rate_120_to_60_smart_idle_and_wake() {
        let mut st = YasRefreshState::default();
        rr_init(&mut st, 60, 120, 120, 70, true);
        assert_eq!(st.state, YAS_RR_STATE_ACTIVE);

        // Idle timeout armed at t=1000 ms
        let mut idle_out = YasIdleTimeoutOut::default();
        rr_on_idle_timeout(&mut st, 1000, true, false, false, &mut idle_out);
        assert_eq!(idle_out.accepted, 1);
        assert_eq!(idle_out.request_refresh, 1);
        assert_eq!(idle_out.process_comp_idle, 0); // enhance_idle defers safe mode until lowered
        assert_eq!(st.state, YAS_RR_STATE_IDLE_ARMED);

        // Before 70ms dwell (t=1050ms): must stay at 120 Hz (no premature drop!)
        let mut eval_out = YasRefreshEvalOut::default();
        let inp_early = YasRefreshEvalIn {
            now_ms: 1050,
            req_fps: 120,
            active: 1,
            dynamic_fps: 1,
            idle_screen: 1,
            ..Default::default()
        };
        rr_eval_set_fps(&mut st, &inp_early, &mut eval_out);
        assert_eq!(eval_out.error, YAS_RR_ERR_NONE);
        assert_eq!(eval_out.target_fps, 120);
        assert_eq!(eval_out.apply_hw, 0);

        // After 70ms dwell (t=1075ms): deterministically drops to 60 Hz + triggers safe mode
        let inp_dwell = YasRefreshEvalIn {
            now_ms: 1075,
            ..inp_early
        };
        rr_eval_set_fps(&mut st, &inp_dwell, &mut eval_out);
        assert_eq!(eval_out.target_fps, 60);
        assert_eq!(eval_out.apply_hw, 1);
        assert_eq!(eval_out.process_idle_safe_mode, 1);

        rr_on_hw_fps_result(&mut st, 60, true, 1075);
        assert_eq!(st.state, YAS_RR_STATE_IDLE_LOWERED);
        assert_eq!(st.current_fps, 60);

        // Touch/scroll wakes back to 120 Hz (idle_screen=0)
        let inp_wake = YasRefreshEvalIn {
            now_ms: 1200,
            req_fps: 120,
            active: 1,
            dynamic_fps: 1,
            idle_screen: 0,
            ..Default::default()
        };
        rr_eval_set_fps(&mut st, &inp_wake, &mut eval_out);
        assert_eq!(eval_out.target_fps, 120);
        assert_eq!(eval_out.apply_hw, 1);
        rr_on_hw_fps_result(&mut st, 120, true, 1200);
        assert_eq!(st.state, YAS_RR_STATE_ACTIVE);
    }

    #[test]
    fn active_config_and_rf_failure_recovery() {
        let mut st = YasRefreshState::default();
        rr_init(&mut st, 60, 120, 120, 70, false);

        // Out-of-range FPS rejected
        let mut eval_out = YasRefreshEvalOut::default();
        let inp_bad = YasRefreshEvalIn {
            req_fps: 144,
            active: 1,
            dynamic_fps: 1,
            ..Default::default()
        };
        rr_eval_set_fps(&mut st, &inp_bad, &mut eval_out);
        assert_eq!(eval_out.error, YAS_RR_ERR_PARAMETERS);

        // RF interference failure resets idle flag cleanly
        st.handle_idle_timeout = 1;
        rr_on_hw_fps_result(&mut st, 60, false, 500);
        assert_eq!(st.handle_idle_timeout, 0);
        assert_eq!(st.state, YAS_RR_STATE_ACTIVE);

        // Active config computes POMS setup cycles `(120 >> 4) + 1 = 8`
        let mut cfg_out = YasActiveConfigOut::default();
        rr_on_active_config(&mut st, 120, true, 1, false, &mut cfg_out);
        assert_eq!(cfg_out.set_qsync_continuous, 1);
        assert_eq!(cfg_out.poms_cycles, 8);
    }
}
