//! Ghidra-verified `CallManager` & `CallStateMachine` single-threaded actor for
//! the Yasvara Full-OSS Rust QCRIL data stack.
//!
//! Designed to compile cleanly under `#![no_std]` with `extern crate alloc;`
//! (uses `core` only outside `#[cfg(test)]`) and zero warnings under `-D warnings`.

use core::fmt;

/// Maximum number of concurrent data calls supported by the modem (CID slots `0..20`).
pub const MAX_DATA_CALLS: usize = 20;

/// Timeout in milliseconds for `SetupDataCall` (`155_000 ms`).
pub const SETUP_DATA_CALL_TIMEOUT_MS: u64 = 155_000;

/// Timeout in milliseconds for `PartialRetryResponse` (`155_000 ms`).
pub const PARTIAL_RETRY_RESPONSE_TIMEOUT_MS: u64 = 155_000;

/// Timeout in milliseconds for `DeactivateDataCall` (`90_000 ms`).
pub const DEACTIVATE_DATA_CALL_TIMEOUT_MS: u64 = 90_000;

/// 3GPP call end reason type (`DSI_CE_TYPE_3GPP_SPEC_DEFINED`).
pub const CE_TYPE_3GPP: i32 = 6;

/// Internal call end reason type (`DSI_CE_TYPE_INTERNAL`).
pub const CE_TYPE_INTERNAL: i32 = 2;

const fn bit(n: u32) -> u128 {
    1u128 << n
}

const fn range_bits(start: u32, end_inclusive: u32) -> u128 {
    let width = end_inclusive - start + 1;
    ((1u128 << width) - 1) << start
}

/// O(1) `u128` bitmask of 3GPP (`ce_type == 6`) call end reason codes that trigger
/// PDN throttling:
/// `{8, 26..=35, 38, 39, 46, 50, 51, 53..=55, 57, 58, 61, 65..=70, 82, 95..=101, 111..=113}`.
pub const PDN_THROTTLE_3GPP_MASK: u128 = bit(8)
    | range_bits(26, 35)
    | bit(38)
    | bit(39)
    | bit(46)
    | bit(50)
    | bit(51)
    | range_bits(53, 55)
    | bit(57)
    | bit(58)
    | bit(61)
    | range_bits(65, 70)
    | bit(82)
    | range_bits(95, 101)
    | range_bits(111, 113);

/// Ghidra-verified `CallState` enum (`#[repr(u32)]`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallState {
    Idle = 0,
    Connecting = 1,
    Connected = 2,
    Handover = 3,
    Disconnecting = 4,
    Latching = 5,
    Disconnected = 6,
}

impl CallState {
    /// Converts a raw `u32` discriminant into a [`CallState`].
    #[inline]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Idle),
            1 => Some(Self::Connecting),
            2 => Some(Self::Connected),
            3 => Some(Self::Handover),
            4 => Some(Self::Disconnecting),
            5 => Some(Self::Latching),
            6 => Some(Self::Disconnected),
            _ => None,
        }
    }

    /// Returns the raw `u32` discriminant.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Ghidra-verified `CallEventType` enum (`#[repr(u32)]`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallEventType {
    SetupDataCall = 0,
    DeactivateDataCall = 1,
    RilEventDataCallback = 2,
    TimerExpired = 3,
    HandoverInformationInd = 4,
    SetPreferredSystem = 5,
    LinkPropertiesChanged = 6,
    ThrottleTimeAvailable = 7,
    CleanUp = 8,
    DisconnectCallFromOlderDdsSub = 9,
    DisconnectAllTds = 10,
}

impl CallEventType {
    /// Converts a raw `u32` discriminant into a [`CallEventType`].
    #[inline]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::SetupDataCall),
            1 => Some(Self::DeactivateDataCall),
            2 => Some(Self::RilEventDataCallback),
            3 => Some(Self::TimerExpired),
            4 => Some(Self::HandoverInformationInd),
            5 => Some(Self::SetPreferredSystem),
            6 => Some(Self::LinkPropertiesChanged),
            7 => Some(Self::ThrottleTimeAvailable),
            8 => Some(Self::CleanUp),
            9 => Some(Self::DisconnectCallFromOlderDdsSub),
            10 => Some(Self::DisconnectAllTds),
            _ => None,
        }
    }

    /// Returns the raw `u32` discriminant.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Ghidra-verified `DataCallTimerType` enum (`#[repr(u32)]`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataCallTimerType {
    Handover = 0,
    SetupDataCall = 1,
    PartialRetry = 2,
    PartialRetryResponse = 3,
    DeactivateDataCall = 4,
    IpAddressReconfigure = 5,
}

impl DataCallTimerType {
    /// Converts a raw `u32` discriminant into a [`DataCallTimerType`].
    #[inline]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Handover),
            1 => Some(Self::SetupDataCall),
            2 => Some(Self::PartialRetry),
            3 => Some(Self::PartialRetryResponse),
            4 => Some(Self::DeactivateDataCall),
            5 => Some(Self::IpAddressReconfigure),
            _ => None,
        }
    }

    /// Returns the bitmask flag for this timer in [`CallSlot::active_timers`].
    #[inline]
    pub const fn bit(self) -> u8 {
        1u8 << (self as u32)
    }

    /// Returns the fixed timeout duration in milliseconds for timers with static
    /// QCRIL durations, or `None` for dynamically computed timers.
    #[inline]
    pub const fn fixed_timeout_ms(self) -> Option<u64> {
        match self {
            Self::SetupDataCall => Some(SETUP_DATA_CALL_TIMEOUT_MS),
            Self::PartialRetryResponse => Some(PARTIAL_RETRY_RESPONSE_TIMEOUT_MS),
            Self::DeactivateDataCall => Some(DEACTIVATE_DATA_CALL_TIMEOUT_MS),
            Self::Handover | Self::PartialRetry | Self::IpAddressReconfigure => None,
        }
    }
}

/// Computes the exponential backoff delay in milliseconds for a dual-stack partial
/// retry: `min(5000 << min(retry_count, 20), max_retry_secs * 1000)`.
#[inline]
pub const fn partial_retry_delay_ms(retry_count: u32, max_retry_secs: u64) -> u64 {
    let shift = if retry_count > 20 { 20 } else { retry_count };
    let exp_ms = 5000u64 << shift;
    let max_ms = max_retry_secs.saturating_mul(1000);
    if exp_ms < max_ms { exp_ms } else { max_ms }
}

/// Returns `true` if the given call end reason `(ce_type, ce_code)` triggers PDN
/// throttling according to the Ghidra-verified QCRIL throttle table.
///
/// - `ce_type == 6` (3GPP): O(1) lookup via [`PDN_THROTTLE_3GPP_MASK`].
/// - `ce_type == 2` (internal): `{209, 211, 265}`.
/// - All other `ce_type` values return `false`.
#[inline]
pub const fn is_reason_pdn_throttled(ce_type: i32, ce_code: i32) -> bool {
    match ce_type {
        CE_TYPE_3GPP => {
            if ce_code >= 0 && ce_code < 128 {
                (PDN_THROTTLE_3GPP_MASK & (1u128 << (ce_code as u32))) != 0
            } else {
                false
            }
        }
        CE_TYPE_INTERNAL => matches!(ce_code, 209 | 211 | 265),
        _ => false,
    }
}

/// Error returned by [`CallStateMachine`] / [`CallManager`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallSmError {
    /// The CID is out of bounds (`>= MAX_DATA_CALLS`) or not currently allocated.
    InvalidCid(u32),
    /// The event is not valid for the call's current state.
    InvalidTransition {
        from: CallState,
        event: CallEventType,
    },
}

impl fmt::Display for CallSmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidCid(cid) => write!(f, "invalid or unallocated CID: {}", cid),
            Self::InvalidTransition { from, event } => {
                write!(f, "invalid transition from {:?} on {:?}", from, event)
            }
        }
    }
}

/// Per-CID data call state and metadata slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallSlot {
    pub cid: u32,
    pub state: CallState,
    pub active_timers: u8,
    pub partial_retry_count: u32,
    pub mtu_v4: u32,
    pub mtu_v6: u32,
    pub pdu_id: u32,
    pub preferred_rat: u32,
    pub throttled: bool,
}

impl CallSlot {
    /// Creates a freshly initialized [`CallSlot`] in [`CallState::Idle`].
    #[inline]
    pub const fn new(cid: u32) -> Self {
        Self {
            cid,
            state: CallState::Idle,
            active_timers: 0,
            partial_retry_count: 0,
            mtu_v4: 0,
            mtu_v6: 0,
            pdu_id: 0,
            preferred_rat: 0,
            throttled: false,
        }
    }

    /// Resets transient per-call metadata and disarms all timers on `CleanUp`.
    #[inline]
    pub fn reset_metadata(&mut self) {
        self.active_timers = 0;
        self.partial_retry_count = 0;
        self.mtu_v4 = 0;
        self.mtu_v6 = 0;
        self.pdu_id = 0;
        self.preferred_rat = 0;
        self.throttled = false;
    }

    /// Arms the specified timer.
    ///
    /// Per the Ghidra-verified QCRIL rule, [`DataCallTimerType::IpAddressReconfigure`]
    /// must **not** restart if already active: calling `start_timer` when it is already
    /// armed returns `false` and leaves the timer bit unchanged. All other timers arm or
    /// restart and return `true`.
    #[inline]
    pub fn start_timer(&mut self, timer: DataCallTimerType) -> bool {
        let flag = timer.bit();
        if matches!(timer, DataCallTimerType::IpAddressReconfigure)
            && (self.active_timers & flag) != 0
        {
            return false;
        }
        self.active_timers |= flag;
        true
    }

    /// Disarms the specified timer, returning `true` if it had been active.
    #[inline]
    pub fn stop_timer(&mut self, timer: DataCallTimerType) -> bool {
        let flag = timer.bit();
        let was_active = (self.active_timers & flag) != 0;
        self.active_timers &= !flag;
        was_active
    }

    /// Returns `true` if the specified timer is currently armed.
    #[inline]
    pub const fn is_timer_active(&self, timer: DataCallTimerType) -> bool {
        (self.active_timers & timer.bit()) != 0
    }

    /// Disarms all timers on this slot.
    #[inline]
    pub fn stop_all_timers(&mut self) {
        self.active_timers = 0;
    }

    /// Computes the next partial retry backoff delay and increments `partial_retry_count`.
    #[inline]
    pub fn next_partial_retry_delay_ms(&mut self, max_retry_secs: u64) -> u64 {
        let delay = partial_retry_delay_ms(self.partial_retry_count, max_retry_secs);
        self.partial_retry_count = self.partial_retry_count.saturating_add(1);
        delay
    }

    /// Evaluates a call end reason via [`is_reason_pdn_throttled`], updates `self.throttled`,
    /// and returns the resulting throttle status.
    #[inline]
    pub fn apply_call_end_reason(&mut self, ce_type: i32, ce_code: i32) -> bool {
        let throttled = is_reason_pdn_throttled(ce_type, ce_code);
        self.throttled = throttled;
        throttled
    }
}

/// Stateless transition engine for a single [`CallSlot`] actor.
pub struct CallStateMachine;

impl CallStateMachine {
    /// Applies `event` to `slot`, updating its state and active timer bitmask according
    /// to the Ghidra-verified 7-state QCRIL `CallStateMachine` transition table.
    pub fn process_event(
        slot: &mut CallSlot,
        event: CallEventType,
    ) -> Result<CallState, CallSmError> {
        let next = match (slot.state, event) {
            // --- Idle ---
            (CallState::Idle, CallEventType::SetupDataCall) => {
                slot.throttled = false;
                slot.start_timer(DataCallTimerType::SetupDataCall);
                CallState::Connecting
            }
            // --- CleanUp (universal reset to Idle) ---
            (_, CallEventType::CleanUp) => {
                slot.reset_metadata();
                CallState::Idle
            }

            // --- Idle ---
            (CallState::Idle, CallEventType::SetPreferredSystem) => CallState::Latching,
            (
                CallState::Idle,
                CallEventType::DeactivateDataCall
                | CallEventType::DisconnectCallFromOlderDdsSub
                | CallEventType::DisconnectAllTds,
            ) => {
                slot.stop_all_timers();
                CallState::Disconnected
            }

            // --- Latching ---
            (CallState::Latching, CallEventType::SetupDataCall | CallEventType::RilEventDataCallback) => {
                slot.throttled = false;
                slot.start_timer(DataCallTimerType::SetupDataCall);
                CallState::Connecting
            }
            (
                CallState::Latching,
                CallEventType::DeactivateDataCall
                | CallEventType::DisconnectCallFromOlderDdsSub
                | CallEventType::DisconnectAllTds,
            ) => {
                slot.stop_all_timers();
                slot.start_timer(DataCallTimerType::DeactivateDataCall);
                CallState::Disconnecting
            }
            (CallState::Latching, CallEventType::TimerExpired) => {
                slot.stop_all_timers();
                CallState::Disconnected
            }

            // --- Connecting ---
            (CallState::Connecting, CallEventType::RilEventDataCallback) => {
                slot.stop_timer(DataCallTimerType::SetupDataCall);
                slot.partial_retry_count = 0;
                CallState::Connected
            }
            (CallState::Connecting, CallEventType::SetPreferredSystem) => {
                slot.stop_timer(DataCallTimerType::SetupDataCall);
                CallState::Latching
            }
            (
                CallState::Connecting,
                CallEventType::DeactivateDataCall
                | CallEventType::DisconnectCallFromOlderDdsSub
                | CallEventType::DisconnectAllTds,
            ) => {
                slot.stop_timer(DataCallTimerType::SetupDataCall);
                slot.start_timer(DataCallTimerType::DeactivateDataCall);
                CallState::Disconnecting
            }
            (CallState::Connecting, CallEventType::TimerExpired) => {
                slot.stop_all_timers();
                CallState::Disconnected
            }
            (CallState::Connecting, CallEventType::ThrottleTimeAvailable) => {
                slot.stop_all_timers();
                slot.throttled = true;
                CallState::Disconnected
            }

            // --- Connected ---
            (
                CallState::Connected,
                CallEventType::HandoverInformationInd | CallEventType::SetPreferredSystem,
            ) => {
                slot.start_timer(DataCallTimerType::Handover);
                CallState::Handover
            }
            (CallState::Connected, CallEventType::LinkPropertiesChanged) => {
                let _ = slot.start_timer(DataCallTimerType::IpAddressReconfigure);
                CallState::Connected
            }
            (CallState::Connected, CallEventType::RilEventDataCallback) => CallState::Connected,
            (CallState::Connected, CallEventType::ThrottleTimeAvailable) => {
                slot.throttled = true;
                CallState::Connected
            }
            (CallState::Connected, CallEventType::TimerExpired) => {
                slot.stop_timer(DataCallTimerType::PartialRetry);
                slot.stop_timer(DataCallTimerType::PartialRetryResponse);
                slot.stop_timer(DataCallTimerType::IpAddressReconfigure);
                CallState::Connected
            }
            (
                CallState::Connected,
                CallEventType::DeactivateDataCall
                | CallEventType::DisconnectCallFromOlderDdsSub
                | CallEventType::DisconnectAllTds,
            ) => {
                slot.stop_all_timers();
                slot.start_timer(DataCallTimerType::DeactivateDataCall);
                CallState::Disconnecting
            }

            // --- Handover ---
            (
                CallState::Handover,
                CallEventType::HandoverInformationInd
                | CallEventType::RilEventDataCallback
                | CallEventType::TimerExpired,
            ) => {
                slot.stop_timer(DataCallTimerType::Handover);
                CallState::Connected
            }
            (
                CallState::Handover,
                CallEventType::DeactivateDataCall
                | CallEventType::DisconnectCallFromOlderDdsSub
                | CallEventType::DisconnectAllTds,
            ) => {
                slot.stop_all_timers();
                slot.start_timer(DataCallTimerType::DeactivateDataCall);
                CallState::Disconnecting
            }

            // --- Disconnecting ---
            (
                CallState::Disconnecting,
                CallEventType::RilEventDataCallback | CallEventType::TimerExpired,
            ) => {
                slot.stop_all_timers();
                CallState::Disconnected
            }
            (
                CallState::Disconnecting,
                CallEventType::DeactivateDataCall
                | CallEventType::DisconnectCallFromOlderDdsSub
                | CallEventType::DisconnectAllTds,
            ) => CallState::Disconnecting,

            // --- Disconnected ---
            (CallState::Disconnected, CallEventType::SetupDataCall) => {
                slot.throttled = false;
                slot.start_timer(DataCallTimerType::SetupDataCall);
                CallState::Connecting
            }
            (CallState::Disconnected, CallEventType::ThrottleTimeAvailable) => {
                slot.throttled = true;
                CallState::Disconnected
            }
            (
                CallState::Disconnected,
                CallEventType::DeactivateDataCall
                | CallEventType::DisconnectCallFromOlderDdsSub
                | CallEventType::DisconnectAllTds,
            ) => CallState::Disconnected,

            // --- Unhandled ---
            (from, ev) => {
                return Err(CallSmError::InvalidTransition { from, event: ev });
            }
        };

        slot.state = next;
        Ok(next)
    }
}

/// Single-threaded actor managing up to [`MAX_DATA_CALLS`] (20) concurrent CID slots.
#[derive(Debug, Clone)]
pub struct CallManager {
    slots: [Option<CallSlot>; MAX_DATA_CALLS],
}

impl Default for CallManager {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl CallManager {
    /// Creates an empty [`CallManager`] with all 20 CID slots unallocated.
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_DATA_CALLS],
        }
    }

    /// Allocates the lowest free CID in `0..MAX_DATA_CALLS`, returning `None` if all 20
    /// slots are currently occupied.
    pub fn allocate_cid(&mut self) -> Option<u32> {
        let mut idx = 0usize;
        while idx < MAX_DATA_CALLS {
            if self.slots[idx].is_none() {
                let cid = idx as u32;
                self.slots[idx] = Some(CallSlot::new(cid));
                return Some(cid);
            }
            idx += 1;
        }
        None
    }

    /// Releases an allocated CID back to the pool, returning the removed [`CallSlot`].
    #[inline]
    pub fn release_cid(&mut self, cid: u32) -> Option<CallSlot> {
        let idx = cid as usize;
        if idx < MAX_DATA_CALLS {
            self.slots[idx].take()
        } else {
            None
        }
    }

    /// Returns an immutable reference to the [`CallSlot`] for `cid`, if allocated.
    #[inline]
    pub fn get(&self, cid: u32) -> Option<&CallSlot> {
        let idx = cid as usize;
        if idx < MAX_DATA_CALLS {
            self.slots[idx].as_ref()
        } else {
            None
        }
    }

    /// Returns a mutable reference to the [`CallSlot`] for `cid`, if allocated.
    #[inline]
    pub fn get_mut(&mut self, cid: u32) -> Option<&mut CallSlot> {
        let idx = cid as usize;
        if idx < MAX_DATA_CALLS {
            self.slots[idx].as_mut()
        } else {
            None
        }
    }

    /// Drives the [`CallStateMachine`] for `cid` with `event`.
    #[inline]
    pub fn transition(
        &mut self,
        cid: u32,
        event: CallEventType,
    ) -> Result<CallState, CallSmError> {
        let slot = self.get_mut(cid).ok_or(CallSmError::InvalidCid(cid))?;
        CallStateMachine::process_event(slot, event)
    }

    /// Returns the number of currently allocated call slots.
    pub fn active_call_count(&self) -> usize {
        let mut count = 0usize;
        let mut idx = 0usize;
        while idx < MAX_DATA_CALLS {
            if self.slots[idx].is_some() {
                count += 1;
            }
            idx += 1;
        }
        count
    }

    /// Tears down and releases all allocated call slots.
    pub fn cleanup_all(&mut self) {
        let mut idx = 0usize;
        while idx < MAX_DATA_CALLS {
            if let Some(slot) = self.slots[idx].as_mut() {
                slot.stop_all_timers();
                slot.state = CallState::Idle;
            }
            self.slots[idx] = None;
            idx += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_enum_discriminants() {
        assert_eq!(CallState::Idle as u32, 0);
        assert_eq!(CallState::Connecting as u32, 1);
        assert_eq!(CallState::Connected as u32, 2);
        assert_eq!(CallState::Handover as u32, 3);
        assert_eq!(CallState::Disconnecting as u32, 4);
        assert_eq!(CallState::Latching as u32, 5);
        assert_eq!(CallState::Disconnected as u32, 6);
        for v in 0..=6u32 {
            assert_eq!(CallState::from_u32(v).unwrap().as_u32(), v);
        }
        assert_eq!(CallState::from_u32(7), None);

        assert_eq!(CallEventType::SetupDataCall as u32, 0);
        assert_eq!(CallEventType::DeactivateDataCall as u32, 1);
        assert_eq!(CallEventType::RilEventDataCallback as u32, 2);
        assert_eq!(CallEventType::TimerExpired as u32, 3);
        assert_eq!(CallEventType::HandoverInformationInd as u32, 4);
        assert_eq!(CallEventType::SetPreferredSystem as u32, 5);
        assert_eq!(CallEventType::LinkPropertiesChanged as u32, 6);
        assert_eq!(CallEventType::ThrottleTimeAvailable as u32, 7);
        assert_eq!(CallEventType::CleanUp as u32, 8);
        assert_eq!(CallEventType::DisconnectCallFromOlderDdsSub as u32, 9);
        assert_eq!(CallEventType::DisconnectAllTds as u32, 10);
        for v in 0..=10u32 {
            assert_eq!(CallEventType::from_u32(v).unwrap().as_u32(), v);
        }
        assert_eq!(CallEventType::from_u32(11), None);

        assert_eq!(DataCallTimerType::Handover as u32, 0);
        assert_eq!(DataCallTimerType::SetupDataCall as u32, 1);
        assert_eq!(DataCallTimerType::PartialRetry as u32, 2);
        assert_eq!(DataCallTimerType::PartialRetryResponse as u32, 3);
        assert_eq!(DataCallTimerType::DeactivateDataCall as u32, 4);
        assert_eq!(DataCallTimerType::IpAddressReconfigure as u32, 5);
        assert_eq!(
            DataCallTimerType::SetupDataCall.fixed_timeout_ms(),
            Some(155_000)
        );
        assert_eq!(
            DataCallTimerType::PartialRetryResponse.fixed_timeout_ms(),
            Some(155_000)
        );
        assert_eq!(
            DataCallTimerType::DeactivateDataCall.fixed_timeout_ms(),
            Some(90_000)
        );
        assert_eq!(DataCallTimerType::Handover.fixed_timeout_ms(), None);
        assert_eq!(DataCallTimerType::PartialRetry.fixed_timeout_ms(), None);
        assert_eq!(
            DataCallTimerType::IpAddressReconfigure.fixed_timeout_ms(),
            None
        );
    }

    #[test]
    fn test_all_seven_state_transitions() {
        let mut mgr = CallManager::new();
        let cid = mgr.allocate_cid().expect("first CID");
        assert_eq!(mgr.get(cid).unwrap().state, CallState::Idle);

        // 1. Idle -> Latching (SetPreferredSystem)
        assert_eq!(
            mgr.transition(cid, CallEventType::SetPreferredSystem),
            Ok(CallState::Latching)
        );
        // 2. Latching -> Connecting (SetupDataCall)
        assert_eq!(
            mgr.transition(cid, CallEventType::SetupDataCall),
            Ok(CallState::Connecting)
        );
        assert!(mgr
            .get(cid)
            .unwrap()
            .is_timer_active(DataCallTimerType::SetupDataCall));

        // 3. Connecting -> Connected (RilEventDataCallback)
        assert_eq!(
            mgr.transition(cid, CallEventType::RilEventDataCallback),
            Ok(CallState::Connected)
        );
        assert!(!mgr
            .get(cid)
            .unwrap()
            .is_timer_active(DataCallTimerType::SetupDataCall));

        // 4. Connected -> Handover (HandoverInformationInd)
        assert_eq!(
            mgr.transition(cid, CallEventType::HandoverInformationInd),
            Ok(CallState::Handover)
        );
        assert!(mgr
            .get(cid)
            .unwrap()
            .is_timer_active(DataCallTimerType::Handover));

        // 5. Handover -> Connected (HandoverInformationInd completion)
        assert_eq!(
            mgr.transition(cid, CallEventType::HandoverInformationInd),
            Ok(CallState::Connected)
        );
        assert!(!mgr
            .get(cid)
            .unwrap()
            .is_timer_active(DataCallTimerType::Handover));

        // 6. Connected -> Disconnecting (DeactivateDataCall)
        assert_eq!(
            mgr.transition(cid, CallEventType::DeactivateDataCall),
            Ok(CallState::Disconnecting)
        );
        assert!(mgr
            .get(cid)
            .unwrap()
            .is_timer_active(DataCallTimerType::DeactivateDataCall));

        // 7. Disconnecting -> Disconnected (RilEventDataCallback)
        assert_eq!(
            mgr.transition(cid, CallEventType::RilEventDataCallback),
            Ok(CallState::Disconnected)
        );
        assert_eq!(mgr.get(cid).unwrap().active_timers, 0);

        // Disconnected -> Idle (CleanUp)
        assert_eq!(
            mgr.transition(cid, CallEventType::CleanUp),
            Ok(CallState::Idle)
        );

        // Invalid transition check: Idle cannot receive HandoverInformationInd
        assert_eq!(
            mgr.transition(cid, CallEventType::HandoverInformationInd),
            Err(CallSmError::InvalidTransition {
                from: CallState::Idle,
                event: CallEventType::HandoverInformationInd,
            })
        );
    }

    #[test]
    fn test_secondary_disconnect_and_timeout_paths() {
        let mut mgr = CallManager::new();
        let cid = mgr.allocate_cid().unwrap();

        // Connecting timeout -> Disconnected
        assert_eq!(
            mgr.transition(cid, CallEventType::SetupDataCall),
            Ok(CallState::Connecting)
        );
        assert_eq!(
            mgr.transition(cid, CallEventType::TimerExpired),
            Ok(CallState::Disconnected)
        );

        // Disconnected -> Connecting -> Connected -> DisconnectCallFromOlderDdsSub -> Disconnecting
        assert_eq!(
            mgr.transition(cid, CallEventType::SetupDataCall),
            Ok(CallState::Connecting)
        );
        assert_eq!(
            mgr.transition(cid, CallEventType::RilEventDataCallback),
            Ok(CallState::Connected)
        );
        assert_eq!(
            mgr.transition(cid, CallEventType::DisconnectCallFromOlderDdsSub),
            Ok(CallState::Disconnecting)
        );
        assert_eq!(
            mgr.transition(cid, CallEventType::TimerExpired),
            Ok(CallState::Disconnected)
        );

        // Connected -> DisconnectAllTds -> Disconnecting
        assert_eq!(
            mgr.transition(cid, CallEventType::SetupDataCall),
            Ok(CallState::Connecting)
        );
        assert_eq!(
            mgr.transition(cid, CallEventType::RilEventDataCallback),
            Ok(CallState::Connected)
        );
        assert_eq!(
            mgr.transition(cid, CallEventType::DisconnectAllTds),
            Ok(CallState::Disconnecting)
        );
    }

    #[test]
    fn test_cid_allocation_exhaustion_and_cleanup() {
        let mut mgr = CallManager::new();
        assert_eq!(mgr.active_call_count(), 0);

        for expected in 0..MAX_DATA_CALLS as u32 {
            let cid = mgr.allocate_cid().expect("slot should be available");
            assert_eq!(cid, expected);
            assert_eq!(mgr.get(cid).unwrap().cid, expected);
        }
        assert_eq!(mgr.active_call_count(), MAX_DATA_CALLS);
        assert_eq!(mgr.allocate_cid(), None);
        assert_eq!(mgr.get(MAX_DATA_CALLS as u32), None);
        assert_eq!(
            mgr.transition(MAX_DATA_CALLS as u32, CallEventType::SetupDataCall),
            Err(CallSmError::InvalidCid(MAX_DATA_CALLS as u32))
        );

        // Release slot 7 and verify lowest-free reuse
        let removed = mgr.release_cid(7).expect("slot 7 was allocated");
        assert_eq!(removed.cid, 7);
        assert_eq!(mgr.active_call_count(), MAX_DATA_CALLS - 1);
        assert_eq!(mgr.allocate_cid(), Some(7));
        assert_eq!(mgr.active_call_count(), MAX_DATA_CALLS);

        // Full cleanup resets everything
        mgr.cleanup_all();
        assert_eq!(mgr.active_call_count(), 0);
        assert_eq!(mgr.get(0), None);
        assert_eq!(mgr.allocate_cid(), Some(0));
    }

    #[test]
    fn test_pdn_throttled_codes_exhaustive() {
        let expected_3gpp: &[i32] = &[
            8, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 38, 39, 46, 50, 51, 53, 54, 55, 57, 58, 61,
            65, 66, 67, 68, 69, 70, 82, 95, 96, 97, 98, 99, 100, 101, 111, 112, 113,
        ];

        // Verify exact bit count matches expected set size (39 codes)
        assert_eq!(PDN_THROTTLE_3GPP_MASK.count_ones() as usize, expected_3gpp.len());

        // Check every 3GPP code in -16..=300
        for code in -16..=300 {
            let expected = expected_3gpp.contains(&code);
            assert_eq!(
                is_reason_pdn_throttled(CE_TYPE_3GPP, code),
                expected,
                "3GPP code {} mismatch",
                code
            );
        }

        // Check internal codes (ce_type == 2)
        let expected_internal: &[i32] = &[209, 211, 265];
        for code in -16..=300 {
            let expected = expected_internal.contains(&code);
            assert_eq!(
                is_reason_pdn_throttled(CE_TYPE_INTERNAL, code),
                expected,
                "Internal code {} mismatch",
                code
            );
        }

        // Check non-throttled ce_types
        for ce_type in [-1, 0, 1, 3, 4, 5, 7, 12] {
            assert!(!is_reason_pdn_throttled(ce_type, 8));
            assert!(!is_reason_pdn_throttled(ce_type, 27));
            assert!(!is_reason_pdn_throttled(ce_type, 209));
            assert!(!is_reason_pdn_throttled(ce_type, 265));
        }

        // Verify CallSlot::apply_call_end_reason updates throttled flag
        let mut slot = CallSlot::new(0);
        assert!(slot.apply_call_end_reason(6, 27));
        assert!(slot.throttled);
        assert!(!slot.apply_call_end_reason(6, 36));
        assert!(!slot.throttled);
        assert!(slot.apply_call_end_reason(2, 265));
        assert!(slot.throttled);
    }

    #[test]
    fn test_partial_retry_exponential_backoff() {
        // Uncapped progression: 5s, 10s, 20s, 40s, 80s, ...
        assert_eq!(partial_retry_delay_ms(0, 100), 5_000);
        assert_eq!(partial_retry_delay_ms(1, 100), 10_000);
        assert_eq!(partial_retry_delay_ms(2, 100), 20_000);
        assert_eq!(partial_retry_delay_ms(3, 100), 40_000);
        assert_eq!(partial_retry_delay_ms(4, 100), 80_000);
        // Capped at max_retry_secs * 1000
        assert_eq!(partial_retry_delay_ms(5, 100), 100_000);
        assert_eq!(partial_retry_delay_ms(10, 100), 100_000);

        // Shift clamped at 20 (5000 << 20 = 5_242_880_000 ms)
        assert_eq!(partial_retry_delay_ms(20, u64::MAX), 5000u64 << 20);
        assert_eq!(partial_retry_delay_ms(25, u64::MAX), 5000u64 << 20);
        assert_eq!(partial_retry_delay_ms(u32::MAX, u64::MAX), 5000u64 << 20);

        // Zero max_retry_secs always yields 0
        assert_eq!(partial_retry_delay_ms(0, 0), 0);

        // Slot helper increments retry count
        let mut slot = CallSlot::new(1);
        assert_eq!(slot.next_partial_retry_delay_ms(30), 5_000);
        assert_eq!(slot.next_partial_retry_delay_ms(30), 10_000);
        assert_eq!(slot.next_partial_retry_delay_ms(30), 20_000);
        assert_eq!(slot.next_partial_retry_delay_ms(30), 30_000);
        assert_eq!(slot.partial_retry_count, 4);
    }

    #[test]
    fn test_ip_address_reconfigure_no_restart_rule() {
        let mut slot = CallSlot::new(0);

        // First arm succeeds
        assert!(slot.start_timer(DataCallTimerType::IpAddressReconfigure));
        assert!(slot.is_timer_active(DataCallTimerType::IpAddressReconfigure));

        // Second arm while already active MUST return false (no restart)
        assert!(!slot.start_timer(DataCallTimerType::IpAddressReconfigure));
        assert!(slot.is_timer_active(DataCallTimerType::IpAddressReconfigure));

        // Other timers CAN restart while active
        assert!(slot.start_timer(DataCallTimerType::SetupDataCall));
        assert!(slot.start_timer(DataCallTimerType::SetupDataCall));
        assert!(slot.start_timer(DataCallTimerType::Handover));
        assert!(slot.start_timer(DataCallTimerType::Handover));

        // Stopping IpAddressReconfigure allows re-arming again
        assert!(slot.stop_timer(DataCallTimerType::IpAddressReconfigure));
        assert!(!slot.is_timer_active(DataCallTimerType::IpAddressReconfigure));
        assert!(slot.start_timer(DataCallTimerType::IpAddressReconfigure));
    }
}
