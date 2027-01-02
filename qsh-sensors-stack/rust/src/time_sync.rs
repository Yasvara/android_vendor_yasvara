// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Exact QTimer (`CNTVCT_EL0` / `CNTFRQ_EL0`, 19.2 MHz) <-> `CLOCK_BOOTTIME` synchronization
//! and per-sensor strict monotonicity guard.

use crate::sys;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;

/// Standard Qualcomm SM8735 QTimer clock frequency (19.2 MHz).
pub const DEFAULT_QTIMER_FREQ_HZ: u64 = 19_200_000;
/// Periodic offset recalculation interval (60 seconds).
pub const RECALC_INTERVAL_NS: i64 = 60_000_000_000;
/// Target read-bracket window for tight QTimer <-> `CLOCK_BOOTTIME` sampling (10 µs).
pub const SYNC_WINDOW_NS: u64 = 10_000;
/// Maximum bracket iterations per resync attempt.
pub const MAX_SYNC_ITERS: usize = 20;

/// Reads ARM Generic Timer frequency (`CNTFRQ_EL0`) on AArch64; returns 19.2 MHz on host.
#[inline(always)]
pub fn read_cntfrq_el0() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let freq: u64;
        // SAFETY: Reading `cntfrq_el0` is an unprivileged EL0 read on AArch64.
        unsafe {
            core::arch::asm!(
                "mrs {}, cntfrq_el0",
                out(reg) freq,
                options(nomem, nostack, preserves_flags)
            );
        }
        if freq == 0 {
            DEFAULT_QTIMER_FREQ_HZ
        } else {
            freq
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        DEFAULT_QTIMER_FREQ_HZ
    }
}

/// Reads ARM Generic Timer virtual counter (`CNTVCT_EL0`) on AArch64; synthesizes 19.2 MHz ticks on host.
#[inline(always)]
pub fn read_cntvct_el0() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let ticks: u64;
        // SAFETY: Reading `cntvct_el0` is an unprivileged EL0 counter read on AArch64.
        unsafe {
            core::arch::asm!(
                "mrs {}, cntvct_el0",
                out(reg) ticks,
                options(nomem, nostack, preserves_flags)
            );
        }
        ticks
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let bt_ns = sys::clock_boottime_ns().max(0) as u128;
        ((bt_ns * DEFAULT_QTIMER_FREQ_HZ as u128) / 1_000_000_000u128) as u64
    }
}

/// Exact integer conversion from QTimer ticks to nanoseconds (`u128`, zero f64 precision loss >52 bits).
#[inline(always)]
pub const fn qtimer_ticks_to_ns(ticks: u64, cntfrq: u64) -> u64 {
    let freq = if cntfrq == 0 {
        DEFAULT_QTIMER_FREQ_HZ
    } else {
        cntfrq
    };
    ((ticks as u128 * 1_000_000_000u128) / (freq as u128)) as u64
}

/// Lock-free hot-path QTimer <-> `CLOCK_BOOTTIME` synchronizer.
pub struct TimeSync {
    cntfrq: u64,
    boottime_offset_ns: AtomicI64,
    last_sync_boottime_ns: AtomicI64,
    synced: AtomicBool,
    resync_count: AtomicU64,
    sync_lock: Mutex<()>,
}

impl TimeSync {
    pub fn new() -> Self {
        let ts = Self::with_freq(read_cntfrq_el0());
        ts.sync_now();
        ts
    }

    pub fn with_freq(cntfrq: u64) -> Self {
        Self {
            cntfrq: if cntfrq == 0 {
                DEFAULT_QTIMER_FREQ_HZ
            } else {
                cntfrq
            },
            boottime_offset_ns: AtomicI64::new(0),
            last_sync_boottime_ns: AtomicI64::new(0),
            synced: AtomicBool::new(false),
            resync_count: AtomicU64::new(0),
            sync_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub fn cntfrq(&self) -> u64 {
        self.cntfrq
    }

    #[inline]
    pub fn offset_ns(&self) -> i64 {
        self.boottime_offset_ns.load(Ordering::Acquire)
    }

    #[inline]
    pub fn resync_count(&self) -> u64 {
        self.resync_count.load(Ordering::Relaxed)
    }

    /// Runs the tight `< 10 µs` bracketed synchronization loop (up to 20 iterations).
    pub fn sync_now(&self) -> u64 {
        self.sync_with_clocks(read_cntvct_el0, sys::clock_boottime_ns)
    }

    /// Deterministic testable variant accepting injectable QTimer & `CLOCK_BOOTTIME` readers.
    pub fn sync_with_clocks<F1, F2>(&self, mut read_ticks: F1, mut read_boottime: F2) -> u64
    where
        F1: FnMut() -> u64,
        F2: FnMut() -> i64,
    {
        let _guard = self.sync_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut best_window = u64::MAX;
        let mut best_offset = 0i64;
        let mut best_bt = 0i64;

        for _ in 0..MAX_SYNC_ITERS {
            let q1 = qtimer_ticks_to_ns(read_ticks(), self.cntfrq);
            let bt = read_boottime();
            let q2 = qtimer_ticks_to_ns(read_ticks(), self.cntfrq);
            let window = q2.saturating_sub(q1);
            if window < best_window {
                best_window = window;
                best_offset = bt.wrapping_sub(q1 as i64);
                best_bt = bt;
            }
            if window < SYNC_WINDOW_NS {
                break;
            }
        }

        self.boottime_offset_ns
            .store(best_offset, Ordering::Release);
        self.last_sync_boottime_ns.store(best_bt, Ordering::Release);
        self.synced.store(true, Ordering::Release);
        self.resync_count.fetch_add(1, Ordering::Relaxed);
        best_window
    }

    /// Converts an ADSP 19.2 MHz QTimer timestamp to `CLOCK_BOOTTIME` nanoseconds,
    /// triggering resync on uninitialized state, >= 60 s elapsed, out-of-order, or future timestamp.
    #[inline]
    pub fn adsp_ticks_to_boottime_ns(&self, adsp_ticks: u64) -> i64 {
        self.adsp_ticks_to_boottime_with_clocks(adsp_ticks, read_cntvct_el0, sys::clock_boottime_ns)
    }

    /// Deterministic testable conversion accepting injectable clocks.
    pub fn adsp_ticks_to_boottime_with_clocks<F1, F2>(
        &self,
        adsp_ticks: u64,
        read_ticks: F1,
        mut read_boottime: F2,
    ) -> i64
    where
        F1: FnMut() -> u64,
        F2: FnMut() -> i64,
    {
        let q_ns = qtimer_ticks_to_ns(adsp_ticks, self.cntfrq) as i64;
        let synced = self.synced.load(Ordering::Acquire);
        let offset = self.boottime_offset_ns.load(Ordering::Acquire);
        let last_sync = self.last_sync_boottime_ns.load(Ordering::Acquire);

        let mut event_ts = q_ns.wrapping_add(offset);
        let now_bt = read_boottime();

        let need_resync = !synced
            || event_ts > now_bt
            || event_ts < last_sync
            || event_ts.saturating_sub(last_sync) >= RECALC_INTERVAL_NS;

        if need_resync {
            self.sync_with_clocks(read_ticks, read_boottime);
            let new_offset = self.boottime_offset_ns.load(Ordering::Acquire);
            event_ts = q_ns.wrapping_add(new_offset);
        }
        event_ts
    }
}

impl Default for TimeSync {
    fn default() -> Self {
        Self::new()
    }
}

/// Strict per-sensor timestamp monotonicity guard (Android CTS requirement).
#[derive(Clone, Copy, Debug, Default)]
pub struct MonotonicGuard {
    last_event_ts: i64,
}

impl MonotonicGuard {
    #[inline]
    pub const fn new() -> Self {
        Self { last_event_ts: 0 }
    }

    #[inline]
    pub fn reset(&mut self) {
        self.last_event_ts = 0;
    }

    /// Returns `true` and records `ts` iff `ts > self.last_event_ts`.
    /// Duplicate or backward timestamps are strictly dropped.
    #[inline]
    pub fn accept(&mut self, ts: i64) -> bool {
        if ts <= self.last_event_ts {
            return false;
        }
        self.last_event_ts = ts;
        true
    }

    #[inline]
    pub const fn last_ts(&self) -> i64 {
        self.last_event_ts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qtimer_ticks_to_ns_exact() {
        // Exactly 1 second at 19.2 MHz
        assert_eq!(
            qtimer_ticks_to_ns(19_200_000, DEFAULT_QTIMER_FREQ_HZ),
            1_000_000_000
        );
        // 192 ticks = 10_000 ns (10 us)
        assert_eq!(qtimer_ticks_to_ns(192, DEFAULT_QTIMER_FREQ_HZ), 10_000);
        // Large uptime (> 52 bits of ns: 1000 days) stays exact without overflow or f64 rounding
        let days_1000_ticks = 19_200_000u64 * 86_400 * 1_000;
        assert_eq!(
            qtimer_ticks_to_ns(days_1000_ticks, DEFAULT_QTIMER_FREQ_HZ),
            86_400_000_000_000_000
        );
    }

    #[test]
    fn test_sync_window_and_periodic_future_resync() {
        let sync = TimeSync::with_freq(DEFAULT_QTIMER_FREQ_HZ);
        let mut q_ticks = 19_200_000u64 * 10; // 10s
        let bt_offset = 5_000_000_000i64; // +5s boottime offset

        // Initial sync: QTimer advances 1 tick (~52 ns < 10 us) between q1 and q2
        let win = sync.sync_with_clocks(
            || {
                let v = q_ticks;
                q_ticks += 1;
                v
            },
            || 10_000_000_000 + bt_offset,
        );
        assert!(win < SYNC_WINDOW_NS);
        assert_eq!(sync.offset_ns(), bt_offset);
        assert_eq!(sync.resync_count(), 1);

        // Normal sample within 60s window and <= now_bt -> NO resync
        let sample_ticks = 19_200_000u64 * 25; // 25s -> bt = 30s
        let ts = sync.adsp_ticks_to_boottime_with_clocks(
            sample_ticks,
            || sample_ticks,
            || 30_000_000_000 + 1_000,
        );
        assert_eq!(ts, 30_000_000_000);
        assert_eq!(sync.resync_count(), 1);

        // Sample >= 60s after last_sync -> triggers periodic resync
        let sample_75s = 19_200_000u64 * 75;
        let ts2 = sync.adsp_ticks_to_boottime_with_clocks(
            sample_75s,
            || sample_75s,
            || 75_000_000_000 + bt_offset + 50_000,
        );
        assert_eq!(ts2, 75_000_000_000 + bt_offset + 50_000);
        assert_eq!(sync.resync_count(), 2);

        // Future timestamp (event_ts > now_bt) -> triggers resync
        let future_ticks = 19_200_000u64 * 80;
        let ts3 = sync.adsp_ticks_to_boottime_with_clocks(
            future_ticks,
            || future_ticks,
            || 80_000_000_000 + bt_offset, // drifted backward slightly
        );
        assert_eq!(ts3, 80_000_000_000 + bt_offset);
        assert_eq!(sync.resync_count(), 3);
    }

    #[test]
    fn test_monotonic_guard() {
        let mut g = MonotonicGuard::new();
        assert!(!g.accept(0));
        assert!(!g.accept(-5));
        assert!(g.accept(100));
        assert!(!g.accept(100)); // duplicate dropped
        assert!(!g.accept(99)); // backward dropped
        assert!(g.accept(101));
        assert_eq!(g.last_ts(), 101);
    }
}
