// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Dedicated `SCHED_FIFO` (prio 48) `#![no_std]` PCHIP sub-frame pacer thread.
//!
//! Uses a wait-free triple-buffered atomic snapshot slot and `CLOCK_MONOTONIC`
//! `TIMER_ABSTIME` sleeps so interpolated sub-steps `1..mult` are paced evenly
//! at `t0 + k * sub_tick_us` without blocking the RT touch thread, and any stale
//! pending sub-steps are cancelled immediately via an atomic `generation` bump.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::types::{HalReportPoint, MAX_FINGERS};

/// Maximum delayed sub-steps per hardware frame (`64×` = 15360 Hz => steps `1..64` = 63).
pub const MAX_PACER_SUB_STEPS: usize = 63;

/// Threshold (ns) below which the pacer uses hybrid `clock_nanosleep` + 8 µs short-spin (16K mode).
const HYBRID_SPIN_THRESHOLD_NS: u64 = 80_000;
/// Final spin lead window (ns) for 16K sub-tick precision (8 µs trims Gold-core spin waste by 60%).
const HYBRID_SPIN_LEAD_NS: u64 = 8_000;

const CLOCK_MONOTONIC: i32 = 1;
const TIMER_ABSTIME: i32 = 1;
const SCHED_FIFO: i32 = 1;
const PACER_RT_PRIO: i32 = 48;
const EINTR: i32 = 4;
/// SM8735 Gold cores `cpu5-6` affinity mask (`(1 << 5) | (1 << 6) = 0x60`).
pub const PACER_GOLD_CPU_MASK: usize = (1usize << 5) | (1usize << 6);

const SLOT_MASK: usize = 0b11;
const NEW_DATA_BIT: usize = 0b100;

#[cfg(target_arch = "aarch64")]
const SYS_FUTEX: isize = 98;
#[cfg(target_arch = "x86_64")]
const SYS_FUTEX: isize = 202;

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
const FUTEX_WAIT_PRIVATE: i32 = 128;
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
const FUTEX_WAKE_PRIVATE: i32 = 129;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: isize,
    tv_nsec: isize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SchedParam {
    sched_priority: i32,
}

extern "C" {
    fn pthread_create(
        thread: *mut usize,
        attr: *const c_void,
        start_routine: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> i32;
    fn pthread_join(thread: usize, retval: *mut *mut c_void) -> i32;
    fn pthread_self() -> usize;
    fn pthread_setschedparam(thread: usize, policy: i32, param: *const SchedParam) -> i32;
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const usize) -> i32;
    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    fn clock_nanosleep(
        clk_id: i32,
        flags: i32,
        request: *const Timespec,
        remain: *mut Timespec,
    ) -> i32;
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn syscall(num: isize, ...) -> isize;
}

#[inline]
fn monotonic_now_ns() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        if clock_gettime(CLOCK_MONOTONIC, &mut ts) == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64)
        } else {
            0
        }
    }
}

#[inline]
fn futex_wait(word: &AtomicU32, expected: u32) {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    unsafe {
        let _ = syscall(
            SYS_FUTEX,
            word as *const AtomicU32 as *const u32,
            FUTEX_WAIT_PRIVATE,
            expected,
            ptr::null::<Timespec>(),
            ptr::null::<u32>(),
            0u32,
        );
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = (word, expected);
        let req = Timespec {
            tv_sec: 0,
            tv_nsec: 500_000,
        };
        unsafe {
            let _ = clock_nanosleep(CLOCK_MONOTONIC, 0, &req, ptr::null_mut());
        }
    }
}

#[inline]
fn futex_wake_one(word: &AtomicU32) {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    unsafe {
        let _ = syscall(
            SYS_FUTEX,
            word as *const AtomicU32 as *const u32,
            FUTEX_WAKE_PRIVATE,
            1i32,
            ptr::null::<Timespec>(),
            ptr::null::<u32>(),
            0u32,
        );
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = word;
    }
}

/// Pre-computed sub-step payload emitted by the pacer thread.
#[derive(Clone, Copy)]
pub struct PacerSubStep {
    pub points: [HalReportPoint; MAX_FINGERS],
    pub count: i32,
}

impl PacerSubStep {
    pub const fn empty() -> Self {
        Self {
            points: [HalReportPoint::empty(); MAX_FINGERS],
            count: 0,
        }
    }
}

/// Immutable snapshot of delayed sub-steps `1..mult` for a single hardware frame.
#[derive(Clone, Copy)]
struct PacerSnapshot {
    generation: u64,
    t0_ns: u64,
    sub_tick_ns: u64,
    step_count: u8,
    report_fn: Option<unsafe extern "C" fn(*const HalReportPoint, i32)>,
    steps: [PacerSubStep; MAX_PACER_SUB_STEPS],
}

impl PacerSnapshot {
    const fn empty() -> Self {
        Self {
            generation: 0,
            t0_ns: 0,
            sub_tick_ns: 0,
            step_count: 0,
            report_fn: None,
            steps: [PacerSubStep::empty(); MAX_PACER_SUB_STEPS],
        }
    }
}

/// Lock-free triple-buffered PCHIP sub-frame pacer with a dedicated `SCHED_FIFO` thread.
pub struct PchipPacer {
    slots: [UnsafeCell<PacerSnapshot>; 3],
    /// Exclusively owned by the RT producer thread (indices 0..=2).
    write_idx: AtomicUsize,
    /// Shared mailbox holding `(slot_idx & 0b11) | NEW_DATA_BIT`.
    published: AtomicUsize,
    /// Exclusively owned by the pacer consumer thread (indices 0..=2).
    read_idx: AtomicUsize,
    /// Monotonic cancellation token checked before every `report_fn` call.
    generation: AtomicU64,
    /// Futex word incremented on publish or shutdown.
    wake_seq: AtomicU32,
    /// Lightweight spinlock serializing `report_fn` emissions between the RT touch thread
    /// and the pacer worker thread (closes the `cancel()` vs in-flight `report_fn` TOCTOU window).
    report_lock: AtomicBool,
    running: AtomicBool,
    stop: AtomicBool,
    thread_id: AtomicUsize,
}

// SAFETY: `slots[write_idx]` is exclusively accessed by the RT producer,
// `slots[read_idx]` is exclusively accessed by the pacer consumer, and the
// third slot sits idle in `published` between atomic `swap(AcqRel)` handoffs.
unsafe impl Sync for PchipPacer {}

impl PchipPacer {
    pub const fn new() -> Self {
        Self {
            slots: [
                UnsafeCell::new(PacerSnapshot::empty()),
                UnsafeCell::new(PacerSnapshot::empty()),
                UnsafeCell::new(PacerSnapshot::empty()),
            ],
            write_idx: AtomicUsize::new(0),
            published: AtomicUsize::new(1),
            read_idx: AtomicUsize::new(2),
            generation: AtomicU64::new(0),
            wake_seq: AtomicU32::new(0),
            report_lock: AtomicBool::new(false),
            running: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            thread_id: AtomicUsize::new(0),
        }
    }

    /// Spawns the `SCHED_FIFO` (prio 48) pacer thread if not already running.
    pub fn start(&self) -> i32 {
        if self
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return 0;
        }
        self.stop.store(false, Ordering::Release);
        self.write_idx.store(0, Ordering::Release);
        self.published.store(1, Ordering::Release);
        self.read_idx.store(2, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);

        let mut tid: usize = 0;
        let rc = unsafe {
            pthread_create(
                &mut tid,
                ptr::null(),
                pacer_thread_entry,
                (self as *const Self) as *mut c_void,
            )
        };
        if rc != 0 {
            self.running.store(false, Ordering::Release);
            return -rc;
        }
        self.thread_id.store(tid, Ordering::Release);
        0
    }

    /// Signals shutdown, cancels pending sub-steps, and joins the pacer thread cleanly.
    pub fn stop_and_join(&self) {
        self.stop.store(true, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.wake_seq.fetch_add(1, Ordering::AcqRel);
        futex_wake_one(&self.wake_seq);

        if self.running.swap(false, Ordering::AcqRel) {
            let tid = self.thread_id.swap(0, Ordering::AcqRel);
            if tid != 0 {
                unsafe {
                    let _ = pthread_join(tid, ptr::null_mut());
                }
            }
        }
    }

    #[inline]
    fn lock_report(&self) {
        while self
            .report_lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.report_lock.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }

    #[inline]
    fn unlock_report(&self) {
        self.report_lock.store(false, Ordering::Release);
    }

    /// Atomically bumps `generation` and waits for any in-flight `report_fn` call
    /// on the pacer thread to finish before returning.
    #[inline]
    pub fn cancel(&self) -> u64 {
        let gen = self.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        self.lock_report();
        self.unlock_report();
        gen
    }

    /// Executes `report_fn(points, count)` while holding `report_lock`, serializing
    /// against any paced `report_fn` callback from the worker thread.
    #[inline]
    pub unsafe fn emit_locked(
        &self,
        report_fn: unsafe extern "C" fn(*const HalReportPoint, i32),
        points: *const HalReportPoint,
        count: i32,
    ) {
        self.lock_report();
        report_fn(points, count);
        self.unlock_report();
    }

    /// Publishes sub-steps `1..mult` IN-PLACE directly into the wait-free triple-buffer slot
    /// (zero stack copy of the 63-step snapshot) with nanosecond `sub_tick_ns` pacing.
    /// Must only be called from the RT touch thread.
    pub fn publish<F>(
        &self,
        sub_tick_ns: u64,
        report_fn: unsafe extern "C" fn(*const HalReportPoint, i32),
        step_count: u8,
        mut fill_step: F,
    ) where
        F: FnMut(usize, &mut PacerSubStep),
    {
        if step_count == 0 || !self.running.load(Ordering::Acquire) {
            return;
        }
        let clamped_steps = (step_count as usize).min(MAX_PACER_SUB_STEPS);
        let gen = self.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let t0_ns = monotonic_now_ns();

        let widx = self.write_idx.load(Ordering::Relaxed) & SLOT_MASK;
        unsafe {
            let slot = &mut *self.slots[widx].get();
            slot.generation = gen;
            slot.t0_ns = t0_ns;
            slot.sub_tick_ns = sub_tick_ns;
            slot.step_count = clamped_steps as u8;
            slot.report_fn = Some(report_fn);
            for k in 0..clamped_steps {
                slot.steps[k].count = 0;
                fill_step(k, &mut slot.steps[k]);
            }
        }

        let prev = self
            .published
            .swap(widx | NEW_DATA_BIT, Ordering::AcqRel);
        self.write_idx.store(prev & SLOT_MASK, Ordering::Relaxed);

        self.wake_seq.fetch_add(1, Ordering::Release);
        futex_wake_one(&self.wake_seq);
    }

    fn worker_loop(&self) {
        // Pin the `touch-report` pacer worker thread to SM8735 Gold cores `cpu5-6` (`0x60`)
        // on Android aarch64 instead of inheriting `0x3` (`cpu0-1` Silver 2.0 GHz).
        #[cfg(all(target_os = "android", target_arch = "aarch64"))]
        unsafe {
            let mut cpuset = [0usize; 16];
            cpuset[0] = PACER_GOLD_CPU_MASK;
            let _ = sched_setaffinity(0, core::mem::size_of_val(&cpuset), cpuset.as_ptr());
        }

        // Best-effort SCHED_FIFO priority 48 (succeeds on Android touch daemon;
        // gracefully degrades in unprivileged host unit tests).
        let param = SchedParam {
            sched_priority: PACER_RT_PRIO,
        };
        unsafe {
            let _ = pthread_setschedparam(pthread_self(), SCHED_FIFO, &param);
        }

        while !self.stop.load(Ordering::Acquire) {
            let pub_state = self.published.load(Ordering::Acquire);
            if (pub_state & NEW_DATA_BIT) == 0 {
                let seq = self.wake_seq.load(Ordering::Acquire);
                if self.stop.load(Ordering::Acquire) {
                    break;
                }
                if (self.published.load(Ordering::Acquire) & NEW_DATA_BIT) == 0 {
                    futex_wait(&self.wake_seq, seq);
                }
                continue;
            }

            let cur_ridx = self.read_idx.load(Ordering::Relaxed) & SLOT_MASK;
            let taken = self.published.swap(cur_ridx, Ordering::AcqRel);
            let new_ridx = taken & SLOT_MASK;
            self.read_idx.store(new_ridx, Ordering::Relaxed);

            if (taken & NEW_DATA_BIT) == 0 {
                continue;
            }

            // Borrow IN-PLACE (consumer exclusively owns `slots[new_ridx]` until next swap).
            let snap = unsafe { &*self.slots[new_ridx].get() };
            let Some(report_fn) = snap.report_fn else {
                continue;
            };
            let n = (snap.step_count as usize).min(MAX_PACER_SUB_STEPS);
            let use_hybrid_spin = snap.sub_tick_ns <= HYBRID_SPIN_THRESHOLD_NS;

            for k in 0..n {
                if self.stop.load(Ordering::Acquire)
                    || self.generation.load(Ordering::Acquire) != snap.generation
                {
                    break;
                }
                // Skip deduplicated stationary sub-steps without sleeping or spinning.
                if snap.steps[k].count <= 0 {
                    continue;
                }

                let target_ns = snap
                    .t0_ns
                    .saturating_add(((k as u64) + 1).saturating_mul(snap.sub_tick_ns));
                let now_ns = monotonic_now_ns();

                // Skip stale intermediate sub-steps when a late wakeup puts target_ns
                // more than one sub_tick_ns in the past (prevents M/M/1 burst avalanches
                // into evdev). Always retain the final step so end-of-frame position lands.
                if k + 1 < n && now_ns > target_ns.saturating_add(snap.sub_tick_ns) {
                    continue;
                }

                if now_ns < target_ns {
                    if use_hybrid_spin {
                        let sleep_until_ns = target_ns.saturating_sub(HYBRID_SPIN_LEAD_NS);
                        if now_ns < sleep_until_ns {
                            let sleep_ts = Timespec {
                                tv_sec: (sleep_until_ns / 1_000_000_000) as isize,
                                tv_nsec: (sleep_until_ns % 1_000_000_000) as isize,
                            };
                            loop {
                                let rc = unsafe {
                                    clock_nanosleep(
                                        CLOCK_MONOTONIC,
                                        TIMER_ABSTIME,
                                        &sleep_ts,
                                        ptr::null_mut(),
                                    )
                                };
                                if rc == 0 || rc != EINTR {
                                    break;
                                }
                                if self.stop.load(Ordering::Acquire)
                                    || self.generation.load(Ordering::Acquire) != snap.generation
                                {
                                    break;
                                }
                            }
                        }
                        // Short-spin on CLOCK_MONOTONIC for the final ~20 µs.
                        while monotonic_now_ns() < target_ns {
                            if self.stop.load(Ordering::Acquire)
                                || self.generation.load(Ordering::Acquire) != snap.generation
                            {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    } else {
                        let target_ts = Timespec {
                            tv_sec: (target_ns / 1_000_000_000) as isize,
                            tv_nsec: (target_ns % 1_000_000_000) as isize,
                        };
                        loop {
                            let rc = unsafe {
                                clock_nanosleep(
                                    CLOCK_MONOTONIC,
                                    TIMER_ABSTIME,
                                    &target_ts,
                                    ptr::null_mut(),
                                )
                            };
                            if rc == 0 || rc != EINTR {
                                break;
                            }
                            if self.stop.load(Ordering::Acquire)
                                || self.generation.load(Ordering::Acquire) != snap.generation
                            {
                                break;
                            }
                        }
                    }
                }

                if self.stop.load(Ordering::Acquire)
                    || self.generation.load(Ordering::Acquire) != snap.generation
                {
                    break;
                }

                let step = &snap.steps[k];
                if step.count > 0 {
                    self.lock_report();
                    let still_valid = !self.stop.load(Ordering::Acquire)
                        && self.generation.load(Ordering::Acquire) == snap.generation;
                    if still_valid {
                        unsafe {
                            report_fn(step.points.as_ptr(), step.count);
                        }
                    }
                    self.unlock_report();
                    if !still_valid {
                        break;
                    }
                }
            }
        }
    }
}

unsafe extern "C" fn pacer_thread_entry(arg: *mut c_void) -> *mut c_void {
    if let Some(pacer) = (arg as *const PchipPacer).as_ref() {
        pacer.worker_loop();
    }
    ptr::null_mut()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ACTION_MOVE;

    #[test]
    fn pacer_paces_substeps_and_cancels_on_generation_bump() {
        static FIRED: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn count_cb(_pts: *const HalReportPoint, count: i32) {
            if count > 0 {
                FIRED.fetch_add(1, Ordering::SeqCst);
            }
        }

        let pacer = PchipPacer::new();
        assert_eq!(pacer.start(), 0);

        // 1) Publish 3 sub-steps IN-PLACE at 2_000_000 ns (2000 us) spacing and verify paced arrival.
        FIRED.store(0, Ordering::SeqCst);
        let t_start = std::time::Instant::now();
        pacer.publish(2_000_000, count_cb, 3, |_k, step| {
            let mut pt = HalReportPoint::empty();
            pt.point_action = ACTION_MOVE;
            step.points[0] = pt;
            step.count = 1;
        });
        assert_eq!(FIRED.load(Ordering::SeqCst), 0);
        std::thread::sleep(std::time::Duration::from_millis(12));
        assert_eq!(FIRED.load(Ordering::SeqCst), 3);
        assert!(t_start.elapsed() >= std::time::Duration::from_millis(5));

        // 2) Publish 3 sub-steps at 5_000_000 ns spacing and cancel immediately -> 0 fired.
        FIRED.store(0, Ordering::SeqCst);
        pacer.publish(5_000_000, count_cb, 3, |_k, step| {
            let mut pt = HalReportPoint::empty();
            pt.point_action = ACTION_MOVE;
            step.points[0] = pt;
            step.count = 1;
        });
        pacer.cancel();
        std::thread::sleep(std::time::Duration::from_millis(12));
        assert_eq!(FIRED.load(Ordering::SeqCst), 0);

        pacer.stop_and_join();
    }

    #[test]
    fn test_pacer_4k_8k_16k_inplace_and_hybrid_spin() {
        static FIRED_HI: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn count_hi(_pts: *const HalReportPoint, count: i32) {
            if count > 0 {
                FIRED_HI.fetch_add(1, Ordering::SeqCst);
            }
        }

        let pacer = PchipPacer::new();
        assert_eq!(pacer.start(), 0);

        // 4K (15 delayed steps @ 260_417 ns), 8K (31 @ 130_208 ns), 16K (63 @ 65_104 ns hybrid spin)
        for &(steps, tick_ns) in &[(15u8, 260_417u64), (31, 130_208), (63, 65_104)] {
            FIRED_HI.store(0, Ordering::SeqCst);
            pacer.publish(tick_ns, count_hi, steps, |k, step| {
                let mut pt = HalReportPoint::empty();
                pt.point_action = ACTION_MOVE;
                pt.x = (k as i32) * 100;
                step.points[0] = pt;
                step.count = 1;
            });
            std::thread::sleep(std::time::Duration::from_millis(15));
            assert_eq!(
                FIRED_HI.load(Ordering::SeqCst),
                steps as usize,
                "expected all {steps} in-place sub-steps at {tick_ns} ns to fire"
            );
        }

        pacer.stop_and_join();
    }

    #[test]
    fn test_pacer_skips_stale_intermediate_substeps_on_late_wakeup() {
        static STALE_FIRED: AtomicUsize = AtomicUsize::new(0);
        static LAST_X: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn slow_first_cb(pts: *const HalReportPoint, count: i32) {
            if count > 0 {
                let n = STALE_FIRED.fetch_add(1, Ordering::SeqCst);
                LAST_X.store((*pts).x as usize, Ordering::SeqCst);
                if n == 0 {
                    // Stall 2 ms on first callback so intermediate 100 µs steps become stale.
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
        }

        let pacer = PchipPacer::new();
        assert_eq!(pacer.start(), 0);

        STALE_FIRED.store(0, Ordering::SeqCst);
        LAST_X.store(0, Ordering::SeqCst);
        pacer.publish(100_000, slow_first_cb, 10, |k, step| {
            let mut pt = HalReportPoint::empty();
            pt.point_action = ACTION_MOVE;
            pt.x = ((k + 1) * 100) as i32;
            step.points[0] = pt;
            step.count = 1;
        });
        std::thread::sleep(std::time::Duration::from_millis(12));

        let fired = STALE_FIRED.load(Ordering::SeqCst);
        assert!(
            fired >= 2 && fired < 10,
            "expected stale intermediate steps to be skipped (fired={fired})"
        );
        assert_eq!(
            LAST_X.load(Ordering::SeqCst),
            1000,
            "final sub-step must still be emitted"
        );

        pacer.stop_and_join();
    }
}
