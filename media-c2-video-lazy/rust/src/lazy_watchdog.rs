// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Lock-free ARMv8.1 LSE atomic Lazy HAL lifecycle & live C2 instance watchdog state machine.
//!
//! Combines `servicemanager` client-presence notifications (`onClients`) AND active
//! `C2Component` / `C2ComponentInterface` refcounts into a single cache-line-isolated
//! `AtomicU64` so there are zero torn reads and zero mutexes on hot codec creation/destruction.
//!
//! Packed `AtomicU64` bit layout:
//! - Bit 0: `has_binder_clients` (`1` = servicemanager reports >= 1 client, `0` = idle)
//! - Bits 1..=20 (20 bits): `active_instances` (live `C2Component` + `C2ComponentInterface` count)
//! - Bits 21..=63 (43 bits): monotonic `generation` counter (incremented on every state change)

use core::sync::atomic::{AtomicU64, Ordering};

use crate::codec_policy::trim_ascii_ws;

const BIT_HAS_CLIENTS: u64 = 1u64 << 0;
const INST_SHIFT: u32 = 1;
const INST_MASK: u64 = 0xF_FFFF; // 20 bits (max 1,048,575)
const GEN_SHIFT: u32 = 21;
const GEN_MASK: u64 = (1u64 << 43) - 1;

/// Default idle grace period (seconds) before calling `AServiceManager_tryUnregister`.
pub const DEFAULT_GRACE_SECS: u32 = 5;
/// Minimum allowed grace period (seconds).
pub const MIN_GRACE_SECS: u32 = 1;
/// Maximum allowed grace period (seconds).
pub const MAX_GRACE_SECS: u32 = 120;

/// Action returned by [`YasvaraC2LazyState::evaluate`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C2WatchdogAction {
    /// Service is active (clients connected or live C2 components/interfaces exist).
    KeepAlive = 0,
    /// Service just entered idle state; sleep for `grace_secs` and re-check `observed_token`.
    WaitGrace = 1,
    /// Service remained untouched and idle for the full grace period; call `tryUnregister`.
    TryUnregisterAndExit = 2,
}

/// Flat `#[repr(C)]` POD decision returned to the C++ watchdog thread.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C2WatchdogPlan {
    pub action: u8,
    pub has_clients: u8,
    pub _pad: [u8; 2],
    pub active_instances: u32,
    pub observed_token: u64,
    pub grace_secs: u32,
    pub _pad2: u32,
}

/// Cache-line isolated (`align(64)`) lock-free Lazy HAL state.
#[repr(C, align(64))]
pub struct YasvaraC2LazyState {
    packed: AtomicU64,
}

impl YasvaraC2LazyState {
    /// Starts active (`has_binder_clients = 1`, `active_instances = 0`, `generation = 0`)
    /// so the freshly-spawned service stays alive while servicing its triggering client.
    pub const fn new() -> Self {
        Self {
            packed: AtomicU64::new(BIT_HAS_CLIENTS),
        }
    }

    #[inline]
    pub fn reset(&self) {
        self.packed.store(BIT_HAS_CLIENTS, Ordering::Release);
    }

    #[inline]
    const fn pack(has_clients: bool, active_instances: u32, generation: u64) -> u64 {
        let c = if has_clients { BIT_HAS_CLIENTS } else { 0 };
        let inst = ((active_instances as u64) & INST_MASK) << INST_SHIFT;
        let gen = (generation & GEN_MASK) << GEN_SHIFT;
        c | inst | gen
    }

    #[inline]
    pub const fn unpack_has_clients(packed: u64) -> bool {
        (packed & BIT_HAS_CLIENTS) != 0
    }

    #[inline]
    pub const fn unpack_active_instances(packed: u64) -> u32 {
        ((packed >> INST_SHIFT) & INST_MASK) as u32
    }

    #[inline]
    pub const fn unpack_generation(packed: u64) -> u64 {
        (packed >> GEN_SHIFT) & GEN_MASK
    }

    #[inline]
    pub const fn is_idle_token(packed: u64) -> bool {
        !Self::unpack_has_clients(packed) && Self::unpack_active_instances(packed) == 0
    }

    /// Updates `has_binder_clients` from `servicemanager`'s `onClients` callback and bumps
    /// the generation atomically via ARMv8.1 LSE CAS.
    #[inline]
    pub fn on_clients_changed(&self, has_clients: bool) -> u64 {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let inst = Self::unpack_active_instances(cur);
            let next_gen = Self::unpack_generation(cur).wrapping_add(1) & GEN_MASK;
            let next = Self::pack(has_clients, inst, next_gen);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Increments the live `C2Component` / `C2ComponentInterface` count (saturating at 20-bit max)
    /// and bumps the generation atomically.
    #[inline]
    pub fn on_instance_acquired(&self) -> u64 {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let has_clients = Self::unpack_has_clients(cur);
            let inst = Self::unpack_active_instances(cur);
            let next_inst = if (inst as u64) < INST_MASK {
                inst + 1
            } else {
                inst
            };
            let next_gen = Self::unpack_generation(cur).wrapping_add(1) & GEN_MASK;
            let next = Self::pack(has_clients, next_inst, next_gen);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Decrements the live `C2Component` / `C2ComponentInterface` count (saturating at 0)
    /// and bumps the generation atomically.
    #[inline]
    pub fn on_instance_released(&self) -> u64 {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let has_clients = Self::unpack_has_clients(cur);
            let inst = Self::unpack_active_instances(cur);
            let next_inst = inst.saturating_sub(1);
            let next_gen = Self::unpack_generation(cur).wrapping_add(1) & GEN_MASK;
            let next = Self::pack(has_clients, next_inst, next_gen);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn snapshot(&self) -> u64 {
        self.packed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_idle(&self) -> bool {
        Self::is_idle_token(self.snapshot())
    }

    /// Returns `true` iff the state is still idle AND has not changed since `observed_token`.
    #[inline]
    pub fn should_exit(&self, observed_token: u64) -> bool {
        let cur = self.snapshot();
        cur == observed_token && Self::is_idle_token(cur)
    }

    /// Evaluates the watchdog step given an optional previously-observed idle token.
    ///
    /// - Pass `prev_idle_token = 0` before sleeping to check whether to wait for grace.
    /// - Pass `prev_idle_token = plan.observed_token` after sleeping `grace_secs` to check
    ///   whether it is safe to invoke `AServiceManager_tryUnregister()`.
    #[inline]
    pub fn evaluate(&self, prev_idle_token: u64, grace_secs: u32) -> C2WatchdogPlan {
        let cur = self.snapshot();
        let has_clients = Self::unpack_has_clients(cur);
        let active_instances = Self::unpack_active_instances(cur);
        let clamped_grace = clamp_grace_secs(grace_secs);

        let action = if !Self::is_idle_token(cur) {
            C2WatchdogAction::KeepAlive
        } else if prev_idle_token != 0 && cur == prev_idle_token {
            C2WatchdogAction::TryUnregisterAndExit
        } else {
            C2WatchdogAction::WaitGrace
        };

        C2WatchdogPlan {
            action: action as u8,
            has_clients: u8::from(has_clients),
            _pad: [0; 2],
            active_instances,
            observed_token: cur,
            grace_secs: clamped_grace,
            _pad2: 0,
        }
    }
}

impl Default for YasvaraC2LazyState {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
pub const fn clamp_grace_secs(secs: u32) -> u32 {
    if secs < MIN_GRACE_SECS {
        MIN_GRACE_SECS
    } else if secs > MAX_GRACE_SECS {
        MAX_GRACE_SECS
    } else {
        secs
    }
}

/// Parses `persist.vendor.c2video.lazy_grace_secs` safely in `#![no_std]`.
///
/// Trims ASCII whitespace, rejects empty/non-numeric/zero/negative inputs (returning
/// [`DEFAULT_GRACE_SECS`]), and clamps valid positive integers to `[1, 120]`.
pub fn parse_grace_secs(raw: &[u8]) -> u32 {
    let s = trim_ascii_ws(raw);
    if s.is_empty() {
        return DEFAULT_GRACE_SECS;
    }
    let mut acc: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return DEFAULT_GRACE_SECS;
        }
        acc = acc.saturating_mul(10).saturating_add((b - b'0') as u64);
        if acc > MAX_GRACE_SECS as u64 {
            // Keep validating remaining characters are digits so `"999abc"` falls back to default.
            acc = MAX_GRACE_SECS as u64 + 1;
        }
    }
    if acc == 0 {
        return DEFAULT_GRACE_SECS;
    }
    if acc > MAX_GRACE_SECS as u64 {
        MAX_GRACE_SECS
    } else {
        acc as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lifecycle_idle_requires_zero_clients_and_zero_instances() {
        let st = YasvaraC2LazyState::new();
        assert!(!st.is_idle());
        assert_eq!(
            st.evaluate(0, 5).action,
            C2WatchdogAction::KeepAlive as u8
        );

        // Component created while client active
        let _ = st.on_instance_acquired();
        assert_eq!(YasvaraC2LazyState::unpack_active_instances(st.snapshot()), 1);

        // Binder clients drop, but live C2Component still exists -> MUST stay alive!
        let _ = st.on_clients_changed(false);
        assert!(!st.is_idle());
        assert_eq!(
            st.evaluate(0, 5).action,
            C2WatchdogAction::KeepAlive as u8
        );

        // Component destroyed -> now truly idle -> WaitGrace
        let idle_tok = st.on_instance_released();
        assert!(st.is_idle());
        let plan_wait = st.evaluate(0, 5);
        assert_eq!(plan_wait.action, C2WatchdogAction::WaitGrace as u8);
        assert_eq!(plan_wait.observed_token, idle_tok);

        // Full grace elapsed with no generation change -> TryUnregisterAndExit
        let plan_exit = st.evaluate(plan_wait.observed_token, 5);
        assert_eq!(
            plan_exit.action,
            C2WatchdogAction::TryUnregisterAndExit as u8
        );
        assert!(st.should_exit(idle_tok));
    }

    #[test]
    fn test_generation_bump_cancels_exit_on_transient_wake() {
        let st = YasvaraC2LazyState::new();
        let idle1 = st.on_clients_changed(false);
        assert!(st.should_exit(idle1));

        // Transient client connects and disconnects during grace window
        let _ = st.on_clients_changed(true);
        let idle2 = st.on_clients_changed(false);
        assert_ne!(idle1, idle2);
        assert!(!st.should_exit(idle1));
        assert!(st.should_exit(idle2));

        // Passing stale token to evaluate restarts grace wait instead of exiting immediately
        let plan = st.evaluate(idle1, 5);
        assert_eq!(plan.action, C2WatchdogAction::WaitGrace as u8);
        assert_eq!(plan.observed_token, idle2);
    }

    #[test]
    fn test_instance_release_saturates_at_zero() {
        let st = YasvaraC2LazyState::new();
        let _ = st.on_instance_released();
        assert_eq!(YasvaraC2LazyState::unpack_active_instances(st.snapshot()), 0);
        assert!(YasvaraC2LazyState::unpack_has_clients(st.snapshot()));
    }

    #[test]
    fn test_parse_grace_secs() {
        assert_eq!(parse_grace_secs(b""), DEFAULT_GRACE_SECS);
        assert_eq!(parse_grace_secs(b"   "), DEFAULT_GRACE_SECS);
        assert_eq!(parse_grace_secs(b"0"), DEFAULT_GRACE_SECS);
        assert_eq!(parse_grace_secs(b"-5"), DEFAULT_GRACE_SECS);
        assert_eq!(parse_grace_secs(b"abc"), DEFAULT_GRACE_SECS);
        assert_eq!(parse_grace_secs(b"15abc"), DEFAULT_GRACE_SECS);
        assert_eq!(parse_grace_secs(b"999abc"), DEFAULT_GRACE_SECS);
        assert_eq!(parse_grace_secs(b"1"), 1);
        assert_eq!(parse_grace_secs(b" 10\n"), 10);
        assert_eq!(parse_grace_secs(b"120"), 120);
        assert_eq!(parse_grace_secs(b"9999"), MAX_GRACE_SECS);
    }
}
