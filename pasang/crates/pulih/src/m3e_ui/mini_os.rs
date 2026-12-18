// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Android 17 Lite Mini-OS Window Manager, Spring Animator, and Multi-Gesture Controller.
//!
//! 100% pure Rust (`std`-only), zero external crates, zero `unsafe`, and warning-free
//! under `RUSTFLAGS="-D warnings"` and Android Soong `lints: "vendor"`.
//!
//! Coordinates Quick Settings shade springs, Recents switcher springs, per-screen
//! kinetic touch scrolling, predictive edge-back gestures, and the LRU recent-app stack
//! while guaranteeing `0.0%` idle CPU usage once all animations settle.

use std::time::Instant;

use super::apps::{AppId, AppManifest};
use super::palette::Palette;
use super::physics::{KineticScroll, Spring1D};
use super::recents::RecentAppCard;

/// Maximum number of recent application screen IDs retained in the LRU stack.
pub const MAX_RECENT_APPS: usize = 8;

/// Top gesture zone threshold (`y < 64.0`) for pulling down the Quick Settings shade.
pub const QS_PULL_TOP_Y: f32 = 64.0;

/// Bottom gesture pill zone threshold (`y > 1136.0`) for pulling up Recents.
pub const RECENTS_PULL_BOTTOM_Y: f32 = 1136.0;

/// Left predictive-back edge zone threshold (`x < 28.0`).
pub const EDGE_BACK_LEFT_X: f32 = 28.0;

/// Right predictive-back edge zone threshold (`x > 512.0`).
pub const EDGE_BACK_RIGHT_X: f32 = 512.0;

/// Maximum upward drag excursion of the bottom gesture pill (`0.0..=28.0`).
pub const PILL_MAX_DRAG_Y: f32 = 28.0;

/// Velocity threshold (`px/s`) matching [`KineticScroll`] rest detection.
const KINETIC_REST_VELOCITY: f32 = 8.0;

/// Card width (`340.0`) + gap (`24.0`) stride in `recents.rs` for scroll clamping.
const RECENTS_CARD_STRIDE_X: f32 = 364.0;

/// Capacity of the timestamped touch velocity sample ring buffer.
const VEL_SAMPLE_CAP: usize = 8;

/// Lookback window in seconds (`75 ms`) for computing smooth fling velocity.
const VEL_WINDOW_SECS: f32 = 0.075;

/// Minimum delta in seconds (`4 ms`) for the final touch sample before treating it as lift jitter.
const VEL_LIFT_JITTER_SECS: f32 = 0.004;

/// Maximum absolute fling velocity (`px/s`) emitted by [`MiniOsController::compute_fling_velocity`].
const VEL_MAX_PX_PER_SEC: f32 = 4500.0;

/// Minimum allowed number of Home workspace pages.
const HOME_PAGE_COUNT_MIN: usize = 1;

/// Maximum allowed number of Home workspace pages.
const HOME_PAGE_COUNT_MAX: usize = 4;

/// Default number of Home workspace pages.
const HOME_PAGE_COUNT_DEFAULT: usize = 2;

/// Rubber-band resistance multiplier when dragging past the first or last Home page.
const HOME_RUBBER_BAND_FACTOR: f32 = 0.35;

/// Horizontal fling velocity threshold (`px/s`) that flips the Home workspace page.
const HOME_FLING_VEL_THRESHOLD: f32 = 380.0;

/// Fractional page-width displacement threshold (`> 30%`) that snaps to an adjacent Home page.
const HOME_SNAP_POSITION_RATIO: f32 = 0.30;

/// Critically-damped natural angular frequency (`rad/s`) for Home horizontal page snapping.
const HOME_SPRING_OMEGA: f32 = 18.0;

/// Position settling threshold (`px`) for Home horizontal page snapping.
const HOME_SPRING_POS_EPS: f32 = 0.5;

/// Velocity settling threshold (`px/s`) for Home horizontal page snapping.
const HOME_SPRING_VEL_EPS: f32 = 1.0;

/// Alias for [`MiniOsController`] used by Mini-OS workspace state callers.
pub type MiniOsState = MiniOsController;

/// Active touch gesture currently claiming pointer input in the Mini-OS shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveGesture {
    /// No active gesture.
    None,
    /// Pulling Quick Settings shade down from top (`y < 64.0`) or dragging it up to close.
    QsPullDown,
    /// Pulling up from the bottom gesture pill (`y > 1136.0`) to invoke Recents.
    RecentsPullUp,
    /// Horizontal swipe scrolling cards inside the Recents Switcher.
    RecentsScrollX,
    /// Predictive back gesture from the left (`side = -1`, `x < 28.0`) or right (`side = 1`, `x > 512.0`) edge.
    EdgeBack { side: i8 },
    /// Vertical touch-drag kinetic scroll in Files, Install, Browser, or Settings.
    ContentScrollY,
    /// Brightness or setting slider drag (must never trigger scrolling).
    SliderDrag,
}

/// Android 17 Lite Mini-OS window manager, spring animator, and multi-gesture controller.
#[derive(Clone, Debug)]
pub struct MiniOsController {
    /// Quick Settings shade spring (`0.0` closed .. `1.0` open).
    pub qs_spring: Spring1D,
    /// Recents switcher spring (`0.0` closed .. `1.0` open).
    pub recents_spring: Spring1D,
    /// Horizontal kinetic scroller for the Recents card carousel.
    pub recents_scroll_x: KineticScroll,
    /// Vertical kinetic scroller for the Files screen (`screen == 1`).
    pub scroll_files: KineticScroll,
    /// Vertical kinetic scroller for the Install screen (`screen == 5`).
    pub scroll_install: KineticScroll,
    /// Vertical kinetic scroller for the Browser screen (`screen == 2`).
    pub scroll_browser: KineticScroll,
    /// Vertical kinetic scroller for the Settings screen (`screen == 4`).
    pub scroll_settings: KineticScroll,
    /// LRU stack of opened app screen IDs (most recent first; excludes Home `0`).
    pub recent_apps: Vec<usize>,
    /// Currently latched touch gesture mode.
    pub gesture: ActiveGesture,
    /// Pointer X coordinate at touch-down (logical `0.0..=540.0`).
    pub touch_start_x: f32,
    /// Pointer Y coordinate at touch-down (logical `0.0..=1200.0`).
    pub touch_start_y: f32,
    /// Most recent pointer X coordinate.
    pub last_x: f32,
    /// Most recent pointer Y coordinate.
    pub last_y: f32,
    /// Most recent horizontal pointer velocity (`px/s`).
    pub last_vel_x: f32,
    /// Most recent vertical pointer velocity (`px/s`).
    pub last_vel_y: f32,
    /// Normalized predictive edge-back pull progress (`0.0..=1.0`).
    pub edge_back_pull: f32,
    /// Vertical anchor position (`px`) of the predictive edge-back chevron.
    pub edge_back_y: f32,
    /// Upward drag displacement (`0.0..=28.0`) of the bottom gesture pill.
    pub pill_drag_y: f32,
    /// `true` while a finger is actively touching and dragging on screen.
    pub is_dragging: bool,
    /// Fractional vertical scroll accumulator (`px`) for discrete line-stepped views
    /// (Files TextViewer and Browser) so sub-frame drags at 120Hz/240Hz are never lost.
    pub scroll_accum_y: f32,
    /// Active Home workspace page index (`0..home_page_count`).
    pub home_page: usize,
    /// Total number of Home workspace pages (clamped to `1..=4`, default `2`).
    pub home_page_count: usize,
    /// Current horizontal Home workspace offset in logical pixels (`0.0` = page 0, `page_w` = page 1).
    pub home_scroll_x: f32,
    /// Horizontal velocity (`px/s`) in `home_scroll_x` space for critically-damped page snapping.
    pub home_vel_x: f32,
    /// `true` while the user is actively dragging the Home workspace horizontally.
    pub home_dragging: bool,
    /// `true` when the Android 17 Customize Home sheet is open.
    pub home_edit_open: bool,
    /// Active tab in the Customize Home sheet (`0` = Widgets, `1` = Layout, `2` = Style).
    pub home_edit_tab: u8,
    /// `true` whenever Recents needs a fresh blurred Launcher backdrop capture.
    pub recents_blur_dirty: bool,
    /// Compact ring buffer of timestamped `(Instant, x, y)` touch samples.
    vel_samples: [(Instant, f32, f32); VEL_SAMPLE_CAP],
    /// Number of valid samples stored in `vel_samples` (`0..=8`).
    vel_len: usize,
    /// Next write cursor inside `vel_samples` (`0..8`).
    vel_head: usize,
}

impl Default for MiniOsController {
    fn default() -> Self {
        Self::new()
    }
}

impl MiniOsController {
    /// Creates a new idle [`MiniOsController`] with all springs settled at `0.0`.
    #[must_use]
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            qs_spring: Spring1D::spatial_default(),
            recents_spring: Spring1D::spatial_default(),
            recents_scroll_x: KineticScroll::new(0.0),
            scroll_files: KineticScroll::new(0.0),
            scroll_install: KineticScroll::new(0.0),
            scroll_browser: KineticScroll::new(0.0),
            scroll_settings: KineticScroll::new(0.0),
            recent_apps: Vec::new(),
            gesture: ActiveGesture::None,
            touch_start_x: 0.0,
            touch_start_y: 0.0,
            last_x: 0.0,
            last_y: 0.0,
            last_vel_x: 0.0,
            last_vel_y: 0.0,
            edge_back_pull: 0.0,
            edge_back_y: 600.0,
            pill_drag_y: 0.0,
            is_dragging: false,
            scroll_accum_y: 0.0,
            home_page: 0,
            home_page_count: HOME_PAGE_COUNT_DEFAULT,
            home_scroll_x: 0.0,
            home_vel_x: 0.0,
            home_dragging: false,
            home_edit_open: false,
            home_edit_tab: 0,
            recents_blur_dirty: false,
            vel_samples: [(now, 0.0, 0.0); VEL_SAMPLE_CAP],
            vel_len: 0,
            vel_head: 0,
        }
    }

    /// Pushes a timestamped touch sample `(Instant::now(), x, y)` into the velocity ring buffer.
    pub fn record_touch_sample(&mut self, x: f32, y: f32) {
        self.record_touch_sample_at(Instant::now(), x, y);
    }

    /// Pushes a touch sample with an explicit timestamp into the velocity ring buffer.
    pub(crate) fn record_touch_sample_at(&mut self, ts: Instant, x: f32, y: f32) {
        if !x.is_finite() || !y.is_finite() {
            return;
        }
        self.vel_samples[self.vel_head] = (ts, x, y);
        self.vel_head = (self.vel_head + 1) % VEL_SAMPLE_CAP;
        if self.vel_len < VEL_SAMPLE_CAP {
            self.vel_len += 1;
        }
    }

    /// Clears all buffered touch velocity samples (should be called on touch-down).
    pub fn clear_touch_samples(&mut self) {
        self.vel_len = 0;
        self.vel_head = 0;
    }

    /// Computes smooth pointer fling velocity `(vx, vy)` in `px/s` from samples within the
    /// last `75ms`, skipping any final `< 4ms` or tiny lift-jitter sample when older samples
    /// exist, and clamping each axis to `[-4500.0, 4500.0]`.
    #[must_use]
    pub fn compute_fling_velocity(&self) -> (f32, f32) {
        if self.vel_len < 2 {
            return (0.0, 0.0);
        }

        let start = (self.vel_head + VEL_SAMPLE_CAP - self.vel_len) % VEL_SAMPLE_CAP;
        let mut pts = [self.vel_samples[start]; VEL_SAMPLE_CAP];
        for (i, slot) in pts.iter_mut().take(self.vel_len).enumerate() {
            *slot = self.vel_samples[(start + i) % VEL_SAMPLE_CAP];
        }
        let mut end = self.vel_len;

        // If the pointer stopped moving for longer than the lookback window before release,
        // treat the gesture as a stationary release with zero fling velocity.
        if Instant::now()
            .saturating_duration_since(pts[end - 1].0)
            .as_secs_f32()
            > VEL_WINDOW_SECS
        {
            return (0.0, 0.0);
        }

        // Skip trailing sub-4ms lift-jitter samples while preserving at least 2 samples.
        while end > 2 {
            let last_dt = pts[end - 1]
                .0
                .saturating_duration_since(pts[end - 2].0)
                .as_secs_f32();
            if last_dt < VEL_LIFT_JITTER_SECS {
                end -= 1;
            } else {
                break;
            }
        }

        // Also skip a single tiny final lift-jitter sample (< 1.5px) when the preceding step moved.
        if end > 2 {
            let last_dist = (pts[end - 1].1 - pts[end - 2].1).hypot(pts[end - 1].2 - pts[end - 2].2);
            let prev_dist = (pts[end - 2].1 - pts[end - 3].1).hypot(pts[end - 2].2 - pts[end - 3].2);
            if last_dist < 1.5 && prev_dist > 3.0 {
                end -= 1;
            }
        }

        // Restrict to samples within the last 75ms relative to the final retained sample.
        let newest_ts = pts[end - 1].0;
        let mut first = end - 1;
        while first > 0 {
            let age = newest_ts
                .saturating_duration_since(pts[first - 1].0)
                .as_secs_f32();
            if age <= VEL_WINDOW_SECS {
                first -= 1;
            } else {
                break;
            }
        }

        let slice = &pts[first..end];
        if slice.len() < 2 {
            return (0.0, 0.0);
        }

        let origin_ts = slice[0].0;
        let total_dt = newest_ts.saturating_duration_since(origin_ts).as_secs_f32();
        if total_dt < 0.0005 {
            return (0.0, 0.0);
        }

        // Ordinary least squares linear regression of x(t) and y(t) for smooth, jitter-resistant px/s.
        let count = slice.len() as f32;
        let mut sum_t = 0.0f32;
        let mut sum_x = 0.0f32;
        let mut sum_y = 0.0f32;
        for &(ts, x, y) in slice {
            sum_t += ts.saturating_duration_since(origin_ts).as_secs_f32();
            sum_x += x;
            sum_y += y;
        }
        let mean_t = sum_t / count;
        let mean_x = sum_x / count;
        let mean_y = sum_y / count;

        let mut var_t = 0.0f32;
        let mut cov_tx = 0.0f32;
        let mut cov_ty = 0.0f32;
        for &(ts, x, y) in slice {
            let dt = ts.saturating_duration_since(origin_ts).as_secs_f32() - mean_t;
            var_t += dt * dt;
            cov_tx += dt * (x - mean_x);
            cov_ty += dt * (y - mean_y);
        }

        if var_t <= 1.0e-9 {
            return (0.0, 0.0);
        }

        let vx = (cov_tx / var_t).clamp(-VEL_MAX_PX_PER_SEC, VEL_MAX_PX_PER_SEC);
        let vy = (cov_ty / var_t).clamp(-VEL_MAX_PX_PER_SEC, VEL_MAX_PX_PER_SEC);
        if !vx.is_finite() || !vy.is_finite() {
            return (0.0, 0.0);
        }
        (vx, vy)
    }

    /// Returns `true` when the Quick Settings shade is visibly open or animating open.
    #[inline]
    #[must_use]
    pub fn is_qs_open(&self) -> bool {
        self.qs_spring.pos > 0.02 || self.qs_spring.target > 0.5
    }

    /// Returns `true` when the Recents switcher is visibly open or animating open.
    #[inline]
    #[must_use]
    pub fn is_recents_open(&self) -> bool {
        self.recents_spring.pos > 0.02 || self.recents_spring.target > 0.5
    }

    /// Animates the Quick Settings shade open (and dismisses Recents if open).
    pub fn open_qs(&mut self) {
        self.recents_spring.set_target(0.0);
        self.qs_spring.set_target(1.0);
    }

    /// Animates the Quick Settings shade closed.
    pub fn close_qs(&mut self) {
        self.qs_spring.set_target(0.0);
    }

    /// Animates the Recents switcher open (and dismisses Quick Settings if open).
    pub fn open_recents(&mut self) {
        self.qs_spring.set_target(0.0);
        self.recents_spring.set_target(1.0);
    }

    /// Animates the Recents switcher closed.
    pub fn close_recents(&mut self) {
        self.recents_spring.set_target(0.0);
    }

    /// Toggles the Recents switcher open or closed.
    pub fn toggle_recents(&mut self) {
        if self.is_recents_open() {
            self.close_recents();
        } else {
            self.open_recents();
        }
    }

    /// Opens the Recents switcher, flags the blurred Launcher backdrop for recapture,
    /// and dismisses the Customize Home sheet if open.
    pub fn open_recents_blurred(&mut self) {
        self.open_recents();
        self.recents_blur_dirty = true;
        self.home_edit_open = false;
        self.home_dragging = false;
    }

    /// Dismisses Recents and Customize Home, returning cleanly to the Launcher home workspace.
    pub fn go_home_from_recents(&mut self) {
        self.close_recents();
        self.close_qs();
        self.home_edit_open = false;
        self.home_dragging = false;
        self.recents_blur_dirty = false;
        self.gesture = ActiveGesture::None;
    }

    /// Begins a horizontal drag gesture on the Home workspace pager.
    pub fn home_drag_begin(&mut self) {
        self.home_dragging = true;
        self.home_vel_x = 0.0;
    }

    /// Updates `home_scroll_x -= dx` with smooth `0.35x` rubber-band resistance past
    /// `0.0` and `(home_page_count - 1) * page_w`.
    pub fn home_drag_move(&mut self, dx: f32, page_w: f32) {
        if !dx.is_finite() || !page_w.is_finite() || page_w <= 0.0 {
            return;
        }
        let page_count = self
            .home_page_count
            .clamp(HOME_PAGE_COUNT_MIN, HOME_PAGE_COUNT_MAX);
        self.home_page_count = page_count;
        self.home_dragging = true;

        let max_scroll = ((page_count - 1) as f32) * page_w;
        let raw_delta = -dx;

        if raw_delta < 0.0 {
            if self.home_scroll_x <= 0.0 {
                self.home_scroll_x += raw_delta * HOME_RUBBER_BAND_FACTOR;
            } else if self.home_scroll_x + raw_delta < 0.0 {
                let overshoot = self.home_scroll_x + raw_delta;
                self.home_scroll_x = overshoot * HOME_RUBBER_BAND_FACTOR;
            } else {
                self.home_scroll_x += raw_delta;
            }
        } else if raw_delta > 0.0 {
            if self.home_scroll_x >= max_scroll {
                self.home_scroll_x += raw_delta * HOME_RUBBER_BAND_FACTOR;
            } else if self.home_scroll_x + raw_delta > max_scroll {
                let overshoot = (self.home_scroll_x + raw_delta) - max_scroll;
                self.home_scroll_x = max_scroll + overshoot * HOME_RUBBER_BAND_FACTOR;
            } else {
                self.home_scroll_x += raw_delta;
            }
        }
    }

    /// Ends a horizontal Home workspace drag, choosing the target `home_page` via
    /// velocity threshold (`|vx| > 380.0 px/s`) or displacement threshold (`> 30%` of `page_w`),
    /// clamped to `0..home_page_count`.
    pub fn home_drag_end(&mut self, vx_px_per_sec: f32, page_w: f32) {
        self.home_dragging = false;
        let page_count = self
            .home_page_count
            .clamp(HOME_PAGE_COUNT_MIN, HOME_PAGE_COUNT_MAX);
        self.home_page_count = page_count;
        let max_page = page_count - 1;
        let current_page = self.home_page.min(max_page);

        if !page_w.is_finite() || page_w <= 0.0 {
            self.home_page = current_page;
            self.home_vel_x = 0.0;
            return;
        }

        let vx = if vx_px_per_sec.is_finite() {
            vx_px_per_sec.clamp(-VEL_MAX_PX_PER_SEC, VEL_MAX_PX_PER_SEC)
        } else {
            0.0
        };
        // Pointer velocity is opposite to scroll_x direction (home_scroll_x -= dx).
        self.home_vel_x = -vx;

        let target_page = if vx < -HOME_FLING_VEL_THRESHOLD {
            (current_page + 1).min(max_page)
        } else if vx > HOME_FLING_VEL_THRESHOLD {
            current_page.saturating_sub(1)
        } else {
            let current_origin = (current_page as f32) * page_w;
            let displacement = self.home_scroll_x - current_origin;
            let threshold = page_w * HOME_SNAP_POSITION_RATIO;
            if displacement > threshold {
                let page_by_pos = ((self.home_scroll_x / page_w)
                    + (1.0 - HOME_SNAP_POSITION_RATIO))
                    .floor()
                    .max(0.0) as usize;
                page_by_pos.max(current_page + 1).min(max_page)
            } else if displacement < -threshold {
                let page_by_pos = ((self.home_scroll_x / page_w) + HOME_SNAP_POSITION_RATIO)
                    .floor()
                    .max(0.0) as usize;
                page_by_pos.min(current_page.saturating_sub(1))
            } else {
                current_page
            }
        };

        self.home_page = target_page.min(max_page);
    }

    /// Immediately selects a clamped Home workspace page and snaps `home_scroll_x` to it.
    pub fn set_home_page(&mut self, page: usize, page_w: f32) {
        let page_count = self
            .home_page_count
            .clamp(HOME_PAGE_COUNT_MIN, HOME_PAGE_COUNT_MAX);
        self.home_page_count = page_count;
        self.home_page = page.min(page_count - 1);
        self.home_dragging = false;
        self.home_vel_x = 0.0;
        if page_w.is_finite() && page_w > 0.0 {
            self.home_scroll_x = (self.home_page as f32) * page_w;
        }
    }

    /// Advances the critically-damped Home horizontal paging spring (`omega = 18.0 rad/s`)
    /// toward `home_page as f32 * page_w`.
    ///
    /// Returns `true` while still dragging or animating so the 120 Hz loop keeps rendering,
    /// and snaps cleanly to rest when `|err| < 0.5 && |vel| < 1.0`.
    pub fn tick_home_paging(&mut self, dt_sec: f32, page_w: f32) -> bool {
        let page_count = self
            .home_page_count
            .clamp(HOME_PAGE_COUNT_MIN, HOME_PAGE_COUNT_MAX);
        self.home_page_count = page_count;
        self.home_page = self.home_page.min(page_count - 1);

        if self.home_dragging {
            return true;
        }
        if !page_w.is_finite() || page_w <= 0.0 {
            return false;
        }

        let target = (self.home_page as f32) * page_w;
        let err = self.home_scroll_x - target;
        if err.abs() < HOME_SPRING_POS_EPS && self.home_vel_x.abs() < HOME_SPRING_VEL_EPS {
            self.home_scroll_x = target;
            self.home_vel_x = 0.0;
            return false;
        }

        if !dt_sec.is_finite() || dt_sec <= 0.0 {
            return true;
        }

        let dt = dt_sec.min(0.1);
        let decay = (-HOME_SPRING_OMEGA * dt).exp();
        let b = self.home_vel_x + HOME_SPRING_OMEGA * err;
        let next_err = (err + b * dt) * decay;
        let next_vel = (self.home_vel_x - HOME_SPRING_OMEGA * b * dt) * decay;

        if !next_err.is_finite()
            || !next_vel.is_finite()
            || (next_err.abs() < HOME_SPRING_POS_EPS && next_vel.abs() < HOME_SPRING_VEL_EPS)
        {
            self.home_scroll_x = target;
            self.home_vel_x = 0.0;
            false
        } else {
            self.home_scroll_x = target + next_err;
            self.home_vel_x = next_vel;
            true
        }
    }

    /// Records that `screen_id` was opened, moving it to the front of the LRU stack.
    ///
    /// Ignores Home (`0`) and caps [`Self::recent_apps`] at [`MAX_RECENT_APPS`] (`8`).
    pub fn record_app_open(&mut self, screen_id: usize) {
        if screen_id == 0
            || AppManifest::by_screen_id(screen_id).is_some_and(|m| !m.track_in_recents)
        {
            return;
        }
        self.recent_apps.retain(|&id| id != screen_id);
        self.recent_apps.insert(0, screen_id);
        if self.recent_apps.len() > MAX_RECENT_APPS {
            self.recent_apps.truncate(MAX_RECENT_APPS);
        }
        self.sync_recents_scroll_bounds();
    }

    /// Dismisses a single app from the LRU stack by `screen_id`.
    pub fn dismiss_recent(&mut self, screen_id: usize) {
        self.recent_apps.retain(|&id| id != screen_id);
        self.sync_recents_scroll_bounds();
    }

    /// Clears all entries from the recent apps LRU stack and resets Recents scroll.
    pub fn clear_recents(&mut self) {
        self.recent_apps.clear();
        self.recents_scroll_x.clamp(0.0);
    }

    /// Advances all springs and kinetic scrollers by `dt` seconds.
    ///
    /// Returns `true` ONLY while at least one animation or scroll is actively moving,
    /// allowing the render loop to drop to `0.0%` idle CPU once everything settles.
    pub fn step(&mut self, dt: f32) -> bool {
        let qs_moving = self.qs_spring.step(dt);
        let recents_moving = self.recents_spring.step(dt);
        let recents_scroll_moving = self.recents_scroll_x.step(dt);
        let files_moving = self.scroll_files.step(dt);
        let install_moving = self.scroll_install.step(dt);
        let browser_moving = self.scroll_browser.step(dt);
        let settings_moving = self.scroll_settings.step(dt);

        let mut gesture_rebound = false;
        if !self.is_dragging && dt.is_finite() && dt > 0.0 {
            let decay = (-dt.min(0.1) * 18.0).exp();
            if self.edge_back_pull > 0.0 {
                self.edge_back_pull *= decay;
                if self.edge_back_pull < 0.005 {
                    self.edge_back_pull = 0.0;
                } else {
                    gesture_rebound = true;
                }
            }
            if self.pill_drag_y > 0.0 {
                self.pill_drag_y *= decay;
                if self.pill_drag_y < 0.1 {
                    self.pill_drag_y = 0.0;
                } else {
                    gesture_rebound = true;
                }
            }
        }

        qs_moving
            || recents_moving
            || recents_scroll_moving
            || files_moving
            || install_moving
            || browser_moving
            || settings_moving
            || gesture_rebound
    }

    /// Returns `true` if a finger drag is active or any spring, kinetic scroller, or
    /// released gesture indicator still needs animation frames to settle.
    #[must_use]
    pub fn is_animating(&self) -> bool {
        if self.is_dragging || self.home_dragging {
            return true;
        }
        let springs_active = !self.qs_spring.is_settled()
            || !self.recents_spring.is_settled()
            || self.home_vel_x.abs() >= HOME_SPRING_VEL_EPS;
        let scrolls_active = Self::kinetic_is_active(&self.recents_scroll_x)
            || Self::kinetic_is_active(&self.scroll_files)
            || Self::kinetic_is_active(&self.scroll_install)
            || Self::kinetic_is_active(&self.scroll_browser)
            || Self::kinetic_is_active(&self.scroll_settings);
        let rebound_active = self.edge_back_pull > 0.0 || self.pill_drag_y > 0.0;

        springs_active || scrolls_active || rebound_active
    }

    /// Maps the current LRU `recent_apps` stack into [`RecentAppCard`] descriptors
    /// with contextual titles, subtitles, Material Symbols icon names, and ARGB accents
    /// derived from [`AppManifest`].
    #[must_use]
    pub fn build_recent_cards(
        &self,
        pal: &Palette,
        files_path: &str,
        browser_url: &str,
        queued_zips: usize,
    ) -> Vec<RecentAppCard> {
        self.recent_apps
            .iter()
            .copied()
            .map(|screen_id| {
                Self::card_for_screen(screen_id, pal, files_path, browser_url, queued_zips)
            })
            .collect()
    }

    /// Updates `recents_scroll_x.max_offset` to match the current number of recent cards.
    fn sync_recents_scroll_bounds(&mut self) {
        let max_off = if self.recent_apps.len() > 1 {
            ((self.recent_apps.len() - 1) as f32) * RECENTS_CARD_STRIDE_X
        } else {
            0.0
        };
        self.recents_scroll_x.clamp(max_off);
    }

    /// Returns `true` when a [`KineticScroll`] is actively dragged or will still move on the next `step()`.
    #[inline]
    fn kinetic_is_active(scroll: &KineticScroll) -> bool {
        if scroll.dragging {
            return true;
        }
        let max_off = scroll.max_offset.max(0.0);
        let out_of_bounds = scroll.offset < 0.0 || scroll.offset > max_off;
        out_of_bounds || scroll.velocity.abs() >= KINETIC_REST_VELOCITY
    }

    /// Constructs a [`RecentAppCard`] for a given Pulih screen ID using [`AppManifest`].
    fn card_for_screen(
        screen_id: usize,
        pal: &Palette,
        files_path: &str,
        browser_url: &str,
        queued_zips: usize,
    ) -> RecentAppCard {
        if let Some(manifest) = AppManifest::by_screen_id(screen_id) {
            let subtitle = match manifest.id {
                AppId::Files => {
                    if files_path.is_empty() {
                        "/sdcard".to_string()
                    } else {
                        files_path.to_string()
                    }
                }
                AppId::Browser => {
                    if browser_url.is_empty() {
                        "about:blank".to_string()
                    } else {
                        browser_url.to_string()
                    }
                }
                AppId::Terminal => "Recovery shell session".to_string(),
                AppId::Settings => "Theme, display & navigation".to_string(),
                AppId::Install => match queued_zips {
                    0 => "Select ZIP or IMG to flash".to_string(),
                    1 => "1 ZIP queued for flash".to_string(),
                    n => format!("{n} ZIPs queued for flash"),
                },
                AppId::Wipe => "Format data, Dalvik & cache".to_string(),
                AppId::Backup => "Partition backup & restore".to_string(),
                AppId::Adb => "USB sideload & fastbootd".to_string(),
                AppId::Reboot => "Power & slot control".to_string(),
            };
            RecentAppCard {
                screen_id,
                title: manifest.title.to_string(),
                subtitle,
                icon: manifest.icon,
                accent: manifest.accent.resolve(pal),
            }
        } else {
            RecentAppCard {
                screen_id,
                title: format!("App {screen_id}"),
                subtitle: "Pulih Recovery".to_string(),
                icon: "home",
                accent: pal.primary,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qs_spring_open_close_converges_to_zero_idle() {
        let mut ctrl = MiniOsController::default();
        assert!(!ctrl.is_qs_open());
        assert!(!ctrl.is_animating());
        assert!(!ctrl.step(1.0 / 120.0));

        // Open Quick Settings shade and step at 120 Hz until settled.
        ctrl.open_qs();
        assert!(ctrl.is_qs_open());
        assert!(ctrl.is_animating());

        let mut frames = 0usize;
        while ctrl.step(1.0 / 120.0) {
            frames += 1;
            assert!(frames < 600, "QS open spring failed to settle in 5s");
        }
        assert!(frames > 5, "QS open spring should animate across multiple frames");
        assert!((ctrl.qs_spring.pos - 1.0).abs() < 1.0e-5);
        assert_eq!(ctrl.qs_spring.vel, 0.0);
        assert!(ctrl.is_qs_open());
        assert!(!ctrl.is_animating());
        assert!(!ctrl.step(1.0 / 120.0));

        // Close Quick Settings shade and verify convergence back to 0.0 idle.
        ctrl.close_qs();
        assert!(ctrl.is_animating());
        let mut close_frames = 0usize;
        while ctrl.step(1.0 / 120.0) {
            close_frames += 1;
            assert!(close_frames < 600, "QS close spring failed to settle in 5s");
        }
        assert!(close_frames > 5);
        assert_eq!(ctrl.qs_spring.pos, 0.0);
        assert_eq!(ctrl.qs_spring.vel, 0.0);
        assert!(!ctrl.is_qs_open());
        assert!(!ctrl.is_animating());
        assert!(!ctrl.step(1.0 / 120.0));
    }

    #[test]
    fn recents_lru_ordering_dismiss_and_clear_all() {
        let mut ctrl = MiniOsController::new();

        // Home (0) must be ignored.
        ctrl.record_app_open(0);
        assert!(ctrl.recent_apps.is_empty());

        // LRU insertion & promotion to front.
        ctrl.record_app_open(1);
        ctrl.record_app_open(5);
        ctrl.record_app_open(2);
        ctrl.record_app_open(4);
        assert_eq!(ctrl.recent_apps, vec![4, 2, 5, 1]);

        // Re-opening Files (1) promotes it to front without duplicating.
        ctrl.record_app_open(1);
        assert_eq!(ctrl.recent_apps, vec![1, 4, 2, 5]);

        // Cap at 8 unique apps.
        for id in [3, 6, 7, 8, 9, 10] {
            ctrl.record_app_open(id);
        }
        assert_eq!(ctrl.recent_apps.len(), MAX_RECENT_APPS);
        assert_eq!(ctrl.recent_apps[0], 10);
        assert!(!ctrl.recent_apps.contains(&5));

        // Verify card generation preserves order and contextual metadata.
        let pal = super::super::palette::resolve_palette(
            super::super::palette::UiSystem::M3Expressive,
            super::super::palette::UiMode::Dark,
        );
        let cards = ctrl.build_recent_cards(&pal, "/sdcard/Download", "https://yasvara.dev", 2);
        assert_eq!(cards.len(), MAX_RECENT_APPS);
        let files_card = cards.iter().find(|c| c.screen_id == 1).expect("Files card");
        assert_eq!(files_card.title, "Files");
        assert_eq!(files_card.subtitle, "/sdcard/Download");
        assert_eq!(files_card.icon, "folder");

        // Dismiss single app.
        ctrl.dismiss_recent(1);
        assert!(!ctrl.recent_apps.contains(&1));
        assert_eq!(ctrl.recent_apps.len(), MAX_RECENT_APPS - 1);

        // Clear all recents.
        ctrl.clear_recents();
        assert!(ctrl.recent_apps.is_empty());
        assert_eq!(ctrl.recents_scroll_x.offset, 0.0);
        assert!(ctrl.build_recent_cards(&pal, "/sdcard", "", 0).is_empty());
    }

    #[test]
    fn kinetic_scroll_and_spring_step_returns_false_once_settled() {
        let mut ctrl = MiniOsController::new();
        ctrl.scroll_files.clamp(1200.0);
        ctrl.scroll_files.on_drag_delta(120.0);
        ctrl.scroll_files.on_release(1800.0);
        ctrl.toggle_recents();

        assert!(ctrl.is_recents_open());
        assert!(ctrl.is_animating());

        let mut steps = 0usize;
        while ctrl.step(1.0 / 120.0) {
            steps += 1;
            assert!(steps < 1200, "Combined scroll + spring failed to settle");
        }

        assert!(steps > 10);
        assert!(ctrl.scroll_files.offset > 120.0);
        assert!(ctrl.scroll_files.offset <= 1200.0);
        assert_eq!(ctrl.scroll_files.velocity, 0.0);
        assert!((ctrl.recents_spring.pos - 1.0).abs() < 1.0e-5);
        assert!(!ctrl.is_animating());
        assert!(!ctrl.step(1.0 / 120.0));
    }

    #[test]
    fn timestamped_velocity_tracker_handles_120hz_jitter_window_and_clamp() {
        use std::time::Duration;

        let mut ctrl = MiniOsController::new();
        assert_eq!(ctrl.compute_fling_velocity(), (0.0, 0.0));

        // 120Hz constant drag (~8ms steps): +600 px/s in X, -1200 px/s in Y.
        let now = Instant::now();
        let base = now.checked_sub(Duration::from_millis(40)).unwrap_or(now);
        for i in 0..5u64 {
            let dt_ms = i * 8;
            let ts = base + Duration::from_millis(dt_ms);
            let t = dt_ms as f32 / 1000.0;
            ctrl.record_touch_sample_at(ts, 100.0 + 600.0 * t, 500.0 - 1200.0 * t);
        }
        // Append a sub-4ms lift-jitter sample that should be ignored.
        ctrl.record_touch_sample_at(base + Duration::from_millis(34), 119.2, 461.6);

        let (vx, vy) = ctrl.compute_fling_velocity();
        assert!((vx - 600.0).abs() < 5.0, "expected ~600 px/s, got {vx}");
        assert!((vy - (-1200.0)).abs() < 5.0, "expected ~-1200 px/s, got {vy}");

        // Clamping at +-4500 px/s for extreme flicks.
        ctrl.clear_touch_samples();
        let t0 = now.checked_sub(Duration::from_millis(16)).unwrap_or(now);
        ctrl.record_touch_sample_at(t0, 0.0, 0.0);
        ctrl.record_touch_sample_at(t0 + Duration::from_millis(8), 200.0, -200.0);
        let (cvx, cvy) = ctrl.compute_fling_velocity();
        assert_eq!(cvx, 4500.0);
        assert_eq!(cvy, -4500.0);

        // Clearing samples resets velocity to zero.
        ctrl.clear_touch_samples();
        assert_eq!(ctrl.compute_fling_velocity(), (0.0, 0.0));
    }

    #[test]
    fn active_drag_reports_is_animating_true_until_release() {
        let mut ctrl = MiniOsController::new();
        assert!(!ctrl.is_animating());

        ctrl.is_dragging = true;
        assert!(ctrl.is_animating());

        ctrl.is_dragging = false;
        assert!(!ctrl.is_animating());

        ctrl.scroll_files.clamp(500.0);
        ctrl.scroll_files.on_drag_delta(20.0);
        assert!(ctrl.is_animating());
        ctrl.scroll_files.on_release(0.0);
        assert!(!ctrl.is_animating());
    }

    #[test]
    fn home_swipe_left_from_page_zero_snaps_to_page_one_without_opening_app() {
        const PAGE_W: f32 = 540.0;
        let mut ctrl = MiniOsState::default();
        assert_eq!(ctrl.home_page, 0);
        assert_eq!(ctrl.home_page_count, 2);
        assert_eq!(ctrl.home_scroll_x, 0.0);
        assert!(ctrl.recent_apps.is_empty());

        // Position-threshold swipe left (>30% of 540px = 162px).
        ctrl.home_drag_begin();
        assert!(ctrl.home_dragging);
        assert!(ctrl.is_animating());
        ctrl.home_drag_move(-200.0, PAGE_W);
        assert!((ctrl.home_scroll_x - 200.0).abs() < 1.0e-4);

        ctrl.home_drag_end(0.0, PAGE_W);
        assert!(!ctrl.home_dragging);
        assert_eq!(ctrl.home_page, 1);

        let mut frames = 0usize;
        while ctrl.tick_home_paging(1.0 / 120.0, PAGE_W) {
            frames += 1;
            assert!(frames < 600, "Home page 0 -> 1 spring failed to settle");
        }
        assert!(frames > 5, "Spring should animate smoothly across frames");
        assert_eq!(ctrl.home_page, 1);
        assert_eq!(ctrl.home_scroll_x, PAGE_W);
        assert_eq!(ctrl.home_vel_x, 0.0);
        assert!(!ctrl.tick_home_paging(1.0 / 120.0, PAGE_W));
        // Swiping home pages must never launch or record an app.
        assert!(ctrl.recent_apps.is_empty());

        // Velocity-threshold fling left (|vx| > 380 px/s) even with a short drag.
        ctrl.set_home_page(0, PAGE_W);
        ctrl.home_drag_begin();
        ctrl.home_drag_move(-40.0, PAGE_W);
        ctrl.home_drag_end(-520.0, PAGE_W);
        assert_eq!(ctrl.home_page, 1);
        while ctrl.tick_home_paging(1.0 / 120.0, PAGE_W) {}
        assert_eq!(ctrl.home_scroll_x, PAGE_W);
        assert!(ctrl.recent_apps.is_empty());
    }

    #[test]
    fn home_swipe_right_from_page_one_snaps_back_to_page_zero() {
        const PAGE_W: f32 = 540.0;
        let mut ctrl = MiniOsState::new();
        ctrl.set_home_page(1, PAGE_W);
        assert_eq!(ctrl.home_page, 1);
        assert_eq!(ctrl.home_scroll_x, PAGE_W);

        // Sub-threshold drag right (<30%) should snap back to Page 1.
        ctrl.home_drag_begin();
        ctrl.home_drag_move(80.0, PAGE_W);
        assert!((ctrl.home_scroll_x - (PAGE_W - 80.0)).abs() < 1.0e-4);
        ctrl.home_drag_end(0.0, PAGE_W);
        assert_eq!(ctrl.home_page, 1);
        while ctrl.tick_home_paging(1.0 / 120.0, PAGE_W) {}
        assert_eq!(ctrl.home_scroll_x, PAGE_W);

        // Full swipe right (>30% and fling > 380 px/s) snaps back to Page 0.
        ctrl.home_drag_begin();
        ctrl.home_drag_move(210.0, PAGE_W);
        ctrl.home_drag_end(460.0, PAGE_W);
        assert_eq!(ctrl.home_page, 0);

        let mut frames = 0usize;
        while ctrl.tick_home_paging(1.0 / 120.0, PAGE_W) {
            frames += 1;
            assert!(frames < 600, "Home page 1 -> 0 spring failed to settle");
        }
        assert!(frames > 5);
        assert_eq!(ctrl.home_page, 0);
        assert_eq!(ctrl.home_scroll_x, 0.0);
        assert_eq!(ctrl.home_vel_x, 0.0);
    }

    #[test]
    fn home_edge_rubber_banding_past_first_and_last_page_springs_back() {
        const PAGE_W: f32 = 540.0;
        let mut ctrl = MiniOsState::new();

        // Pull right past Page 0 -> 0.35x rubber-band resistance.
        ctrl.home_drag_begin();
        ctrl.home_drag_move(100.0, PAGE_W);
        assert!(
            (ctrl.home_scroll_x - (-35.0)).abs() < 1.0e-4,
            "expected -35.0, got {}",
            ctrl.home_scroll_x
        );
        ctrl.home_drag_end(500.0, PAGE_W);
        assert_eq!(ctrl.home_page, 0);

        let mut left_frames = 0usize;
        while ctrl.tick_home_paging(1.0 / 120.0, PAGE_W) {
            left_frames += 1;
            assert!(left_frames < 600, "Left edge rubber-band failed to settle");
        }
        assert!(left_frames > 3);
        assert_eq!(ctrl.home_scroll_x, 0.0);
        assert_eq!(ctrl.home_vel_x, 0.0);

        // Pull left past last page (Page 1) -> 0.35x rubber-band resistance.
        ctrl.set_home_page(1, PAGE_W);
        ctrl.home_drag_begin();
        ctrl.home_drag_move(-100.0, PAGE_W);
        assert!(
            (ctrl.home_scroll_x - (PAGE_W + 35.0)).abs() < 1.0e-4,
            "expected {}, got {}",
            PAGE_W + 35.0,
            ctrl.home_scroll_x
        );
        ctrl.home_drag_end(-600.0, PAGE_W);
        assert_eq!(ctrl.home_page, 1);

        let mut right_frames = 0usize;
        while ctrl.tick_home_paging(1.0 / 120.0, PAGE_W) {
            right_frames += 1;
            assert!(right_frames < 600, "Right edge rubber-band failed to settle");
        }
        assert!(right_frames > 3);
        assert_eq!(ctrl.home_scroll_x, PAGE_W);
        assert_eq!(ctrl.home_vel_x, 0.0);
    }

    #[test]
    fn open_recents_blurred_and_go_home_from_recents_closes_cleanly() {
        let mut ctrl = MiniOsState::new();
        ctrl.home_edit_open = true;
        ctrl.home_edit_tab = 2;
        ctrl.home_dragging = true;

        ctrl.open_recents_blurred();
        assert!(ctrl.is_recents_open());
        assert!(ctrl.recents_blur_dirty);
        assert!(!ctrl.home_edit_open);
        assert!(!ctrl.home_dragging);

        // Animate Recents open to full resting state.
        let mut open_frames = 0usize;
        while ctrl.step(1.0 / 120.0) {
            open_frames += 1;
            assert!(open_frames < 600, "Recents open spring failed to settle");
        }
        assert!(ctrl.is_recents_open());

        // Return home from Recents and confirm clean dismissal.
        ctrl.home_edit_open = true;
        ctrl.gesture = ActiveGesture::RecentsScrollX;
        ctrl.go_home_from_recents();
        assert_eq!(ctrl.recents_spring.target, 0.0);
        assert!(!ctrl.home_edit_open);
        assert!(!ctrl.home_dragging);
        assert!(!ctrl.recents_blur_dirty);
        assert_eq!(ctrl.gesture, ActiveGesture::None);

        let mut close_frames = 0usize;
        while ctrl.step(1.0 / 120.0) {
            close_frames += 1;
            assert!(close_frames < 600, "Recents close spring failed to settle");
        }
        assert!(!ctrl.is_recents_open());
        assert_eq!(ctrl.recents_spring.pos, 0.0);
        assert!(!ctrl.is_animating());
    }
}
