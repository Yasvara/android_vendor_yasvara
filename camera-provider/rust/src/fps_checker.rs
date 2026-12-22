// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` zero-alloc `mihal::FPSChecker` core.
//!
//! Layout-compatible with the caller-allocated `mihal::FPSChecker` inline storage
//! (0x4a4 = 1188 bytes verified via `yv-re dec` on `libmicamera_fps_checker.so`:
//! capture-frame ring of 240 `u32` slots = 960 bytes at offset `0xe4`).

use crate::neon::zero_u32_slice;

/// Number of capture-frame ring slots (exact parity with stock `frameNumber % 240`).
pub const CAPTURE_RING_LEN: usize = 240;

/// Maximum inline storage budget owned by `AidlCameraDeviceSession` (`0xe4 + 960 = 1188` bytes).
pub const STOCK_FPS_CHECKER_MIN_BYTES: usize = 0xe4 + CAPTURE_RING_LEN * 4;

/// Compact zero-allocation FPS checker state stored directly inside `this`.
/// Total size is strictly `<= STOCK_FPS_CHECKER_MIN_BYTES` (1024 <= 1188 bytes).
#[repr(C, align(16))]
pub struct YasvaraFpsState {
    pub last_timestamp_ns: i64,
    pub expected_duration_ns: i64,
    pub total_drops: u64,
    pub camera_id: i32,
    pub stream_id: i32,
    pub app_module: i32,
    pub skip_frames: u32,
    pub initialized: u32,
    pub _pad: [u32; 3],
    pub capture_ring: [u32; CAPTURE_RING_LEN],
}

const _: () = assert!(core::mem::size_of::<YasvaraFpsState>() <= STOCK_FPS_CHECKER_MIN_BYTES);

impl YasvaraFpsState {
    /// Initializes FPS checker state and clears the 240-slot ring via NEON 64B burst stores.
    pub fn init(&mut self, camera_id: i32, stream_id: i32, app_module: i32, default_fps: f32) {
        self.last_timestamp_ns = 0;
        self.total_drops = 0;
        self.camera_id = camera_id;
        self.stream_id = stream_id;
        self.app_module = app_module;
        self.skip_frames = 0;
        self.initialized = 1;
        let fps = if default_fps > 1.0 && default_fps <= 480.0 {
            default_fps
        } else if app_module == 172 {
            // Slow-motion mode default 60 fps (0x42700000 verified in stock FPSChecker::init).
            60.0
        } else {
            30.0
        };
        self.expected_duration_ns = (1_000_000_000.0f64 / (fps as f64)) as i64;
        zero_u32_slice(&mut self.capture_ring);
    }

    /// Marks `frame_number` as a still-capture request so transient shutter latency is not
    /// miscounted as a preview frame drop.
    #[inline]
    pub fn mark_capture_frame(&mut self, frame_number: u32) {
        let slot = (frame_number as usize) % CAPTURE_RING_LEN;
        self.capture_ring[slot] = frame_number.wrapping_add(1);
    }

    /// Updates target frame duration (nanoseconds) when `ANDROID_SENSOR_FRAME_DURATION` changes.
    #[inline]
    pub fn update_frame_duration(&mut self, duration_ns: i64) {
        if duration_ns > 0 && duration_ns != self.expected_duration_ns {
            self.expected_duration_ns = duration_ns;
            if self.app_module != 172 {
                self.skip_frames = 2;
            }
        }
    }

    /// Requests skipping the next drop check (e.g. on dynamic FPS switch or exposure ramp).
    #[inline]
    pub fn skip_next(&mut self) {
        self.skip_frames = self.skip_frames.saturating_add(1);
    }

    /// Evaluates frame interval against expected duration.
    /// Returns number of dropped frames (`0` when smooth, `> 0` on drop).
    #[inline]
    pub fn check_frame_drop(&mut self, frame_number: u32, now_ns: i64) -> u32 {
        if self.initialized == 0 || now_ns <= 0 {
            self.last_timestamp_ns = now_ns;
            return 0;
        }
        let prev = self.last_timestamp_ns;
        self.last_timestamp_ns = now_ns;

        let slot = (frame_number as usize) % CAPTURE_RING_LEN;
        if self.capture_ring[slot] == frame_number.wrapping_add(1) {
            self.capture_ring[slot] = 0;
            return 0;
        }
        if self.skip_frames > 0 {
            self.skip_frames -= 1;
            return 0;
        }
        if prev <= 0 || now_ns <= prev {
            return 0;
        }

        let delta = now_ns - prev;
        let expected = self.expected_duration_ns.max(4_000_000); // floor 250 fps (4 ms)
        // Drop threshold: > 1.5x expected frame interval.
        let threshold = expected + (expected >> 1);
        if delta > threshold {
            let drops = ((delta / expected) as u32).saturating_sub(1);
            self.total_drops = self.total_drops.saturating_add(drops as u64);
            return drops;
        }
        0
    }
}

// --- C ABI Exports ---

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_fps_init(
    state: *mut YasvaraFpsState,
    camera_id: i32,
    stream_id: i32,
    app_module: i32,
    default_fps: f32,
) {
    if let Some(st) = unsafe { state.as_mut() } {
        st.init(camera_id, stream_id, app_module, default_fps);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_fps_mark_capture(
    state: *mut YasvaraFpsState,
    frame_number: u32,
) {
    if let Some(st) = unsafe { state.as_mut() } {
        st.mark_capture_frame(frame_number);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_fps_update_duration(
    state: *mut YasvaraFpsState,
    duration_ns: i64,
) {
    if let Some(st) = unsafe { state.as_mut() } {
        st.update_frame_duration(duration_ns);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_fps_skip(state: *mut YasvaraFpsState) {
    if let Some(st) = unsafe { state.as_mut() } {
        st.skip_next();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_fps_check_drop(
    state: *mut YasvaraFpsState,
    frame_number: u32,
    now_ns: i64,
) -> u32 {
    match unsafe { state.as_mut() } {
        Some(st) => st.check_frame_drop(frame_number, now_ns),
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fps_checker_smooth_and_drop_and_capture() {
        let mut st = YasvaraFpsState {
            last_timestamp_ns: 0,
            expected_duration_ns: 0,
            total_drops: 0,
            camera_id: 0,
            stream_id: 0,
            app_module: 0,
            skip_frames: 0,
            initialized: 0,
            _pad: [0; 3],
            capture_ring: [0xFFFF_FFFF; CAPTURE_RING_LEN],
        };
        st.init(0, 1, 163, 30.0);
        assert_eq!(st.capture_ring[0], 0);
        assert_eq!(st.capture_ring[239], 0);

        // Smooth 30fps (33.3ms)
        assert_eq!(st.check_frame_drop(1, 1_000_000_000), 0);
        assert_eq!(st.check_frame_drop(2, 1_033_333_333), 0);

        // Marked capture frame with 100ms shutter pause -> 0 drops
        st.mark_capture_frame(3);
        assert_eq!(st.check_frame_drop(3, 1_133_333_333), 0);

        // Unmarked 100ms stall (~3x 33.3ms) -> 2 drops
        assert_eq!(st.check_frame_drop(4, 1_233_333_333), 2);
        assert_eq!(st.total_drops, 2);

        // Skip next check suppresses transient spike
        st.skip_next();
        assert_eq!(st.check_frame_drop(5, 1_400_000_000), 0);
    }
}
