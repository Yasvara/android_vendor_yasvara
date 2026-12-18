// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Linux `/dev/input/event*` `O_NONBLOCK` + `poll(2)` evdev reader with
//! per-device `EVIOCGABS` calibration (via `pulih_sys::evdev::EvdevDevices`, zero C++!)
//! and automatic 1-second hotplug rescan for late-arriving `NVTCapacitiveTouchScreen`.

use crate::input::{InputEvent, InputState};
#[cfg(target_os = "android")]
use pulih_sys::evdev::{EvdevDevices, RawInputEvent};
use std::time::{Duration, Instant};

pub struct EvdevPoller {
    #[cfg(target_os = "android")]
    devices: EvdevDevices,
    last_scan: Instant,
    pub state: InputState,
    pub last_touch: Option<(i32, i32)>,
}

impl EvdevPoller {
    pub fn open_all(screen_w: i32, screen_h: i32) -> Self {
        Self {
            #[cfg(target_os = "android")]
            devices: EvdevDevices::open_all(),
            last_scan: Instant::now(),
            state: InputState::new(screen_w, screen_h, screen_w - 1, screen_h - 1),
            last_touch: None,
        }
    }

    pub fn rescan_if_needed(&mut self) {
        if self.last_scan.elapsed() >= Duration::from_secs(1) {
            self.last_scan = Instant::now();
            #[cfg(target_os = "android")]
            {
                let _ = self.devices.rescan();
            }
        }
    }

    /// Returns `(device_count, touch_max_x, touch_max_y)` for live diagnostics.
    pub fn diagnostics(&self) -> (usize, i32, i32) {
        #[cfg(target_os = "android")]
        {
            return self.devices.diagnostics();
        }
        #[cfg(not(target_os = "android"))]
        (0, 0, 0)
    }

    pub fn poll_events(&mut self, timeout_ms: i32) -> Vec<InputEvent> {
        self.rescan_if_needed();
        #[cfg(target_os = "android")]
        {
            let mut raw: Vec<RawInputEvent> = Vec::with_capacity(64);
            let _ = self.devices.poll(timeout_ms, &mut raw);
            let mut out = Vec::new();
            for ev in raw {
                if ev.has_abs != 0 && ev.max_x > ev.min_x && ev.max_y > ev.min_y {
                    self.state
                        .update_abs_range(ev.min_x, ev.max_x, ev.min_y, ev.max_y);
                }
                if let Some(mapped) = self.state.feed(ev.type_, ev.code, ev.value) {
                    match mapped {
                        InputEvent::TouchDown { x, y }
                        | InputEvent::TouchMove { x, y }
                        | InputEvent::TouchUp { x, y } => {
                            self.last_touch = Some((x, y));
                        }
                        _ => {}
                    }
                    out.push(mapped);
                }
            }
            out
        }
        #[cfg(not(target_os = "android"))]
        {
            if timeout_ms > 0 {
                std::thread::sleep(Duration::from_millis(timeout_ms.min(250) as u64));
            }
            Vec::new()
        }
    }

    /// Polls raw uncoalesced evdev events paired with their kernel `CLOCK_MONOTONIC`
    /// nanosecond timestamps for 240Hz touch resampling.
    pub fn poll_timestamped(&mut self, timeout_ms: i32) -> Vec<(InputEvent, u64)> {
        self.rescan_if_needed();
        #[cfg(target_os = "android")]
        {
            let raw = self.devices.poll_timestamped(timeout_ms);
            self.map_timestamped_events(raw)
        }
        #[cfg(not(target_os = "android"))]
        {
            if timeout_ms > 0 {
                std::thread::sleep(Duration::from_millis(timeout_ms.min(250) as u64));
            }
            Vec::new()
        }
    }

    /// Non-blocking drain of all remaining queued kernel-timestamped evdev events.
    pub fn drain_timestamped(&mut self) -> Vec<(InputEvent, u64)> {
        #[cfg(target_os = "android")]
        {
            let raw = self.devices.drain_timestamped();
            self.map_timestamped_events(raw)
        }
        #[cfg(not(target_os = "android"))]
        {
            Vec::new()
        }
    }

    #[cfg(target_os = "android")]
    fn map_timestamped_events(
        &mut self,
        raw: Vec<pulih_sys::evdev::TimestampedEvent>,
    ) -> Vec<(InputEvent, u64)> {
        let mut out = Vec::with_capacity(raw.len());
        for tev in raw {
            let ev = tev.event;
            if ev.has_abs != 0 && ev.max_x > ev.min_x && ev.max_y > ev.min_y {
                self.state
                    .update_abs_range(ev.min_x, ev.max_x, ev.min_y, ev.max_y);
            }
            if let Some(mapped) = self.state.feed(ev.type_, ev.code, ev.value) {
                match mapped {
                    InputEvent::TouchDown { x, y }
                    | InputEvent::TouchMove { x, y }
                    | InputEvent::TouchUp { x, y } => {
                        self.last_touch = Some((x, y));
                    }
                    _ => {}
                }
                out.push((mapped, tev.timestamp_ns));
            }
        }
        out
    }
}
