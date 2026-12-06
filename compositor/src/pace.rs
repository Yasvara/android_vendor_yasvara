//! `Yasvara-Pace`: Velocity-driven mid-scroll LTPO refresh-rate governor.
//!
//! Computes physical scroll velocity in mm/s (`velocity_px_s / dpi * 25.4`) and steps down
//! smoothly (`120 -> 90 -> 60 -> 30 Hz`) during fling deceleration with asymmetric hysteresis
//! (instant 0-frame ramp-up on touch or fast motion; smooth hold before stepping down).

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct YasPaceState {
    pub current_hz: u32,
    pub hold_frames: u32,
    pub smoothed_vel_px_s: f32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct YasPaceInput {
    pub velocity_px_s: f32,
    pub dpi: f32,
    pub touch_down: u32,
    pub max_hz: u32,
    pub min_hz: u32,
    pub has_90hz_mode: u32,
}

// Perceptual motion thresholds in physical mm/s (independent of panel PPI):
// - >= 45 mm/s (~790 px/s @ 447 DPI): 120 Hz required to avoid double-image judder
// - 18..45 mm/s (~315..790 px/s):     90 Hz (if panel supports 90 Hz)
// - 3..18 mm/s (~52..315 px/s):       60 Hz perceptually indistinguishable
// - < 3 mm/s (static/nearly stopped): min_hz (60 or 30 Hz)
const THRESH_120_MM_S: f32 = 45.0;
const THRESH_90_MM_S: f32 = 18.0;
const THRESH_60_MM_S: f32 = 3.0;
const STEP_DOWN_HOLD_FRAMES: u32 = 8;

pub fn init(state: &mut YasPaceState, initial_hz: u32) {
    state.current_hz = if initial_hz == 0 { 60 } else { initial_hz };
    state.hold_frames = 0;
    state.smoothed_vel_px_s = 0.0;
    state._pad = 0;
}

pub fn step(state: &mut YasPaceState, input: &YasPaceInput) -> u32 {
    let max_hz = if input.max_hz == 0 { 120 } else { input.max_hz };
    let min_hz = if input.min_hz == 0 { 60 } else { input.min_hz.min(max_hz) };
    let dpi = if input.dpi > 50.0 { input.dpi } else { 440.0 };

    let abs_vel = if input.velocity_px_s < 0.0 {
        -input.velocity_px_s
    } else {
        input.velocity_px_s
    };

    // Instant ramp-up on acceleration; EMA smooth on deceleration.
    if abs_vel >= state.smoothed_vel_px_s {
        state.smoothed_vel_px_s = abs_vel;
    } else {
        state.smoothed_vel_px_s = state.smoothed_vel_px_s * 0.65 + abs_vel * 0.35;
    }

    let vel_mm_s = (state.smoothed_vel_px_s / dpi) * 25.4;

    let raw_target = if input.touch_down != 0 {
        // Active finger drag: keep max_hz for lowest touch-to-photon latency.
        max_hz
    } else if vel_mm_s >= THRESH_120_MM_S {
        max_hz
    } else if vel_mm_s >= THRESH_90_MM_S && input.has_90hz_mode != 0 && max_hz >= 90 {
        90
    } else if vel_mm_s >= THRESH_60_MM_S {
        60u32.min(max_hz)
    } else {
        min_hz
    };

    let target = raw_target.clamp(min_hz, max_hz);

    if target > state.current_hz {
        // Zero-lag ramp-up.
        state.current_hz = target;
        state.hold_frames = 0;
    } else if target < state.current_hz {
        state.hold_frames = state.hold_frames.saturating_add(1);
        if state.hold_frames >= STEP_DOWN_HOLD_FRAMES {
            state.current_hz = target;
            state.hold_frames = 0;
        }
    } else {
        state.hold_frames = 0;
    }

    state.current_hz
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ramps_up_instantly_and_steps_down_mid_fling() {
        let mut st = YasPaceState::default();
        init(&mut st, 60);

        let touch_in = YasPaceInput {
            velocity_px_s: 2000.0,
            dpi: 447.0,
            touch_down: 1,
            max_hz: 120,
            min_hz: 60,
            has_90hz_mode: 1,
        };
        assert_eq!(step(&mut st, &touch_in), 120);

        // Decelerating tail (~500 px/s ~= 28 mm/s -> 90 Hz)
        let mid_fling = YasPaceInput {
            velocity_px_s: 500.0,
            touch_down: 0,
            ..touch_in
        };
        let mut hz = 120;
        for _ in 0..16 {
            hz = step(&mut st, &mid_fling);
        }
        assert_eq!(hz, 90);

        // Slow tail (~150 px/s ~= 8.5 mm/s -> 60 Hz)
        let slow_tail = YasPaceInput {
            velocity_px_s: 150.0,
            touch_down: 0,
            ..touch_in
        };
        for _ in 0..16 {
            hz = step(&mut st, &slow_tail);
        }
        assert_eq!(hz, 60);
    }
}
