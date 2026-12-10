// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` hysteresis + debounce gate for DPPS (`ControlDpps`) and
//! Xiaomi DisplayFeature HDR notifications (`handleDisplayRequest` case 10).
//!
//! Prevents out-of-band CRTC property storms (`libdpps.so` `Clear Ltm PCC config`
//! / `drmModeObjectSetProperty`) and asynchronous `MiStcService::AssignLut`
//! loopback races during rapid `SRGB (7) <-> DISPLAY_P3 (9)` HDR transitions.

/// Default debounce window (ms) for suppressing rapid color-mode / HDR ping-pong.
pub const YAS_DPPS_DEFAULT_DEBOUNCE_MS: u64 = 750;

/// Android / SDM color mode constants used for ping-pong classification.
pub const YAS_COLOR_MODE_SRGB: u32 = 7;
pub const YAS_COLOR_MODE_DISPLAY_P3: u32 = 9;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct YasDppsGate {
    pub last_transition_ms: u64,
    pub debounce_ms: u64,
    pub last_color_mode: u32,
    pub last_render_intent: u32,
    pub last_hdr_type: i32,
    pub suppressed_dpps_count: u32,
    pub suppressed_df_count: u32,
    pub last_hdr_present: u8,
    pub last_dpps_enabled: u8,
    pub initialized: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct YasDppsGateInput {
    pub now_ms: u64,
    pub color_mode: u32,
    pub render_intent: u32,
    pub hdr_type: i32,
    pub hdr_present: u8,
    pub want_dpps_enable: u8,
    pub force_flush: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct YasDppsGateDecision {
    pub emit_dpps_ctrl: u8,
    pub dpps_enable: u8,
    pub emit_df_hdr: u8,
    pub suppressed_bounce: u8,
}

#[inline]
fn is_srgb_p3_pair(a: u32, b: u32) -> bool {
    (a == YAS_COLOR_MODE_SRGB && b == YAS_COLOR_MODE_DISPLAY_P3)
        || (a == YAS_COLOR_MODE_DISPLAY_P3 && b == YAS_COLOR_MODE_SRGB)
}

impl YasDppsGate {
    pub fn init(&mut self, debounce_ms: u64) {
        *self = Self {
            debounce_ms: if debounce_ms == 0 {
                YAS_DPPS_DEFAULT_DEBOUNCE_MS
            } else {
                debounce_ms
            },
            ..Self::default()
        };
    }

    pub fn eval(&mut self, inp: &YasDppsGateInput) -> YasDppsGateDecision {
        let want_hdr = u8::from(inp.hdr_present != 0);
        let want_dpps = u8::from(inp.want_dpps_enable != 0);

        if self.initialized == 0 || inp.force_flush != 0 {
            self.initialized = 1;
            self.last_transition_ms = inp.now_ms;
            self.last_color_mode = inp.color_mode;
            self.last_render_intent = inp.render_intent;
            self.last_hdr_type = inp.hdr_type;
            self.last_hdr_present = want_hdr;
            self.last_dpps_enabled = want_dpps;
            return YasDppsGateDecision {
                emit_dpps_ctrl: 1,
                dpps_enable: want_dpps,
                emit_df_hdr: 1,
                suppressed_bounce: 0,
            };
        }

        let elapsed = inp.now_ms.saturating_sub(self.last_transition_ms);
        let debounce = if self.debounce_ms == 0 { YAS_DPPS_DEFAULT_DEBOUNCE_MS } else { self.debounce_ms };
        let in_bounce_window = elapsed < debounce;
        let dpps_changed = want_dpps != self.last_dpps_enabled;
        let hdr_changed = want_hdr != self.last_hdr_present || inp.hdr_type != self.last_hdr_type;
        let mode_ping_pong = is_srgb_p3_pair(self.last_color_mode, inp.color_mode)
            && self.last_render_intent == inp.render_intent;

        // 1. Suppress redundant DPPS writes when DPPS enable state did not actually change.
        //    In DisplayBuiltIn::SetStcColorMode, ControlDpps() was called unconditionally on
        //    every SRGB <-> P3 transition, causing libdpps.so LtmFeatureImp::HwInit to emit
        //    "Clear Ltm PCC config" out-of-band even though dynamic_range stayed SDR.
        let mut emit_dpps = 0u8;
        let mut suppressed_bounce = 0u8;
        if dpps_changed {
            if in_bounce_window && mode_ping_pong {
                self.suppressed_dpps_count = self.suppressed_dpps_count.saturating_add(1);
                suppressed_bounce = 1;
            } else {
                emit_dpps = 1;
                self.last_dpps_enabled = want_dpps;
            }
        } else {
            self.suppressed_dpps_count = self.suppressed_dpps_count.saturating_add(1);
        }

        // 2. Suppress DisplayFeature case-10 loopback storms during rapid HDR/color-mode bounce.
        let mut emit_df = 0u8;
        if hdr_changed {
            if in_bounce_window && want_hdr == 0 {
                // Hold off transient HDR->SDR drop inside the debounce window to prevent
                // DisplayFeature from firing MiStcService::AssignLut while HDR is oscillating.
                self.suppressed_df_count = self.suppressed_df_count.saturating_add(1);
                suppressed_bounce = 1;
            } else {
                emit_df = 1;
                self.last_hdr_present = want_hdr;
                self.last_hdr_type = inp.hdr_type;
            }
        }

        if emit_dpps != 0 || emit_df != 0 || inp.color_mode != self.last_color_mode {
            self.last_transition_ms = inp.now_ms;
            self.last_color_mode = inp.color_mode;
            self.last_render_intent = inp.render_intent;
        }

        YasDppsGateDecision {
            emit_dpps_ctrl: emit_dpps,
            dpps_enable: self.last_dpps_enabled,
            emit_df_hdr: emit_df,
            suppressed_bounce,
        }
    }
}

/// Initializes a `YasDppsGate` with the given debounce window (0 = default 750 ms).
///
/// # Safety
/// `gate` must be either null (no-op) or a valid aligned pointer to `YasDppsGate`.
#[no_mangle]
pub unsafe extern "C" fn yas_dpps_gate_init(gate: *mut YasDppsGate, debounce_ms: u64) {
    if gate.is_null() {
        return;
    }
    // SAFETY: caller guarantees `gate` points to valid writable storage.
    (*gate).init(debounce_ms);
}

/// Evaluates whether `ControlDpps()` and DisplayFeature `case 10` should fire for this transition.
///
/// # Safety
/// `gate`, `inp`, and `out` must be valid aligned pointers (null pointers safely return false).
#[no_mangle]
pub unsafe extern "C" fn yas_dpps_gate_eval(
    gate: *mut YasDppsGate,
    inp: *const YasDppsGateInput,
    out: *mut YasDppsGateDecision,
) -> bool {
    if gate.is_null() || inp.is_null() || out.is_null() {
        return false;
    }
    // SAFETY: pointers checked non-null; C++ caller enforces layout via static_assert.
    *out = (*gate).eval(&*inp);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_srgb_p3_ping_pong_suppresses_redundant_dpps() {
        let mut gate = YasDppsGate::default();
        gate.init(750);

        // Initial commit at t=1000ms (SRGB, SDR, DPPS enabled)
        let d0 = gate.eval(&YasDppsGateInput {
            now_ms: 1000,
            color_mode: YAS_COLOR_MODE_SRGB,
            render_intent: 269,
            hdr_type: 0,
            hdr_present: 0,
            want_dpps_enable: 1,
            force_flush: 0,
            _pad: 0,
        });
        assert_eq!(d0.emit_dpps_ctrl, 1);
        assert_eq!(d0.dpps_enable, 1);

        // Ping-pong SRGB <-> P3 every 500ms while staying SDR: must NEVER re-emit ControlDpps
        for step in 1..=20u64 {
            let mode = if step % 2 == 1 {
                YAS_COLOR_MODE_DISPLAY_P3
            } else {
                YAS_COLOR_MODE_SRGB
            };
            let d = gate.eval(&YasDppsGateInput {
                now_ms: 1000 + step * 500,
                color_mode: mode,
                render_intent: 269,
                hdr_type: 0,
                hdr_present: 0,
                want_dpps_enable: 1,
                force_flush: 0,
                _pad: 0,
            });
            assert_eq!(d.emit_dpps_ctrl, 0);
            assert_eq!(d.emit_df_hdr, 0);
        }
        assert_eq!(gate.suppressed_dpps_count, 20);
    }

    #[test]
    fn test_hdr_enter_and_debounced_exit() {
        let mut gate = YasDppsGate::default();
        gate.init(750);

        gate.eval(&YasDppsGateInput {
            now_ms: 1000,
            color_mode: YAS_COLOR_MODE_DISPLAY_P3,
            render_intent: 269,
            hdr_type: 0,
            hdr_present: 0,
            want_dpps_enable: 1,
            force_flush: 0,
            _pad: 0,
        });

        // Genuine HDR entry at t=2000ms (> 750ms later): disable DPPS + notify DF
        let enter = gate.eval(&YasDppsGateInput {
            now_ms: 2000,
            color_mode: YAS_COLOR_MODE_DISPLAY_P3,
            render_intent: 269,
            hdr_type: 1,
            hdr_present: 1,
            want_dpps_enable: 0,
            force_flush: 0,
            _pad: 0,
        });
        assert_eq!(enter.emit_dpps_ctrl, 1);
        assert_eq!(enter.dpps_enable, 0);
        assert_eq!(enter.emit_df_hdr, 1);

        // Rapid bounce back to SRGB/SDR 300ms later (< 750ms): suppressed!
        let bounce = gate.eval(&YasDppsGateInput {
            now_ms: 2300,
            color_mode: YAS_COLOR_MODE_SRGB,
            render_intent: 269,
            hdr_type: 0,
            hdr_present: 0,
            want_dpps_enable: 1,
            force_flush: 0,
            _pad: 0,
        });
        assert_eq!(bounce.emit_dpps_ctrl, 0);
        assert_eq!(bounce.emit_df_hdr, 0);
        assert_eq!(bounce.suppressed_bounce, 1);

        // Stable exit 1000ms after last transition: allowed!
        let exit = gate.eval(&YasDppsGateInput {
            now_ms: 3300,
            color_mode: YAS_COLOR_MODE_SRGB,
            render_intent: 269,
            hdr_type: 0,
            hdr_present: 0,
            want_dpps_enable: 1,
            force_flush: 0,
            _pad: 0,
        });
        assert_eq!(exit.emit_dpps_ctrl, 1);
        assert_eq!(exit.dpps_enable, 1);
        assert_eq!(exit.emit_df_hdr, 1);
    }

    #[test]
    fn test_ffi_null_safety() {
        unsafe {
            yas_dpps_gate_init(core::ptr::null_mut(), 500);
            assert!(!yas_dpps_gate_eval(
                core::ptr::null_mut(),
                core::ptr::null(),
                core::ptr::null_mut()
            ));
        }
    }
}
