// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Lock-free atomic Qualcomm In-Band Sleep (IBS) finite state machine.
//!
//! Verified bit-exact against `IbsHandler` in `android.hardware.bluetooth@1.0-impl-qti.so`:
//! - Wire bytes: `0xFD` (`WAKE_IND`), `0xFC` (`WAKE_ACK`), `0xFE` (`SLEEP_IND`).
//! - Timers (all driven via `CLOCK_MONOTONIC` `timerfd` in the single `epoll` loop —
//!   zero `usleep` polling, zero POSIX signal timers, zero mutexes):
//!   - Idle TX timeout: `250 ms` (`0xFA`)
//!   - WACK retransmit: `10 ms`, max `776` (`0x308`) retries (`SocRxDWakeup` every 10th retry if enabled)
//!   - UART clock vote-off debounce: `100 ms`
//!   - Spurious RX wake watchdog: `3000 ms`
//!   - Wakelock delayed release: `150 ms` (`persist.vendor.bluetooth.rx_delay` default)
//!   - Clean teardown RX `SLEEP_IND` wait: `1000 ms`

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering};

use crate::h4_neon::{IBS_SLEEP_IND, IBS_WAKE_ACK, IBS_WAKE_IND};

pub const IDLE_TIMEOUT_MS: u64 = 250;
pub const WACK_RETRANS_MS: u64 = 10;
pub const MAX_WACK_RETRIES: u16 = 0x0308; // 776 retries (~7.76 s)
pub const RXD_WAKEUP_RETRY_STRIDE: u16 = 10;
pub const VOTE_OFF_DELAY_MS: u64 = 100;
pub const SPURIOUS_WAKE_TIMEOUT_MS: u64 = 3000;
pub const DEFAULT_WAKELOCK_RELEASE_DELAY_MS: u64 = 150;
pub const CLOSE_SLEEP_IND_WAIT_MS: u64 = 1000;

/// Host TX power state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TxState {
    Asleep = 0,
    Waking = 1,
    Awake = 2,
}

impl TxState {
    #[inline(always)]
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Waking,
            2 => Self::Awake,
            _ => Self::Asleep,
        }
    }
}

/// Controller RX power state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RxState {
    Asleep = 0,
    Awake = 1,
}

impl RxState {
    #[inline(always)]
    fn from_u8(v: u8) -> Self {
        if v == 1 { Self::Awake } else { Self::Asleep }
    }
}

const VOTE_TX_BIT: u8 = 1 << 0;
const VOTE_RX_BIT: u8 = 1 << 1;

/// Pure action record emitted by [`IbsFsm`] transitions so the `epoll` loop
/// executes I/O and `timerfd` operations without locking inside the FSM.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IbsActions {
    /// Single IBS byte to write directly to UART (`0xFC`, `0xFD`, or `0xFE`).
    pub write_byte: Option<u8>,
    /// Immediate `MSM_GENI_SERIAL_TIOCPMGET` (`0x54ED`) UART clock ON vote.
    pub vote_clock_on: bool,
    /// Arm 100 ms vote-off timer (`MSM_GENI_SERIAL_TIOCPMPUT` on expiry).
    pub arm_vote_off_timer: bool,
    /// Disarm vote-off timer (activity resumed before 100 ms elapsed).
    pub disarm_vote_off_timer: bool,
    /// Acquire kernel sysfs wakelock `"hal_bluetooth_lock"`.
    pub acquire_wakelock: bool,
    /// Arm delayed wakelock release timer (150 ms default).
    pub arm_wakelock_release_timer: bool,
    /// Disarm delayed wakelock release timer.
    pub disarm_wakelock_release_timer: bool,
    /// Arm 250 ms TX idle sleep timer.
    pub arm_idle_timer: bool,
    /// Disarm 250 ms TX idle sleep timer.
    pub disarm_idle_timer: bool,
    /// Arm 10 ms WACK retransmit timer.
    pub arm_wack_timer: bool,
    /// Disarm 10 ms WACK retransmit timer.
    pub disarm_wack_timer: bool,
    /// Arm 3000 ms spurious wake watchdog timer.
    pub arm_spurious_timer: bool,
    /// Disarm 3000 ms spurious wake watchdog timer.
    pub disarm_spurious_timer: bool,
    /// Execute `SocRxDWakeup` (flow off -> 38400 bps -> 0x00 -> max baud -> flow on).
    pub trigger_rxd_wakeup: bool,
    /// TX transitioned to `Awake`; caller should immediately drain queued HCI packets.
    pub tx_ready_to_drain: bool,
    /// WACK retries exhausted (`>= 776`); trigger deterministic SSR recovery.
    pub wake_timeout_ssr: bool,
    /// RX `SLEEP_IND` (`0xFE`) received (unblocks graceful `close()`).
    pub rx_sleep_ind_received: bool,
}

/// Lock-free atomic IBS state machine.
pub struct IbsFsm {
    enabled: AtomicBool,
    tx_state: AtomicU8,
    rx_state: AtomicU8,
    clock_votes: AtomicU8,
    wack_retries: AtomicU16,
    rxd_wakeup_enabled: AtomicBool,
    rx_data_received: AtomicBool,
    sleep_ind_recvd: AtomicBool,
    tx_in_progress: AtomicBool,
}

impl IbsFsm {
    pub fn new(enabled: bool, rxd_wakeup_enabled: bool) -> Self {
        // After firmware download & HCI Reset, both host TX and controller RX start AWAKE
        // with UART clock voted ON (matching `IbsHandler::IbsHandler` / `UartController::Init`).
        Self {
            enabled: AtomicBool::new(enabled),
            tx_state: AtomicU8::new(TxState::Awake as u8),
            rx_state: AtomicU8::new(RxState::Awake as u8),
            clock_votes: AtomicU8::new(if enabled { VOTE_TX_BIT | VOTE_RX_BIT } else { VOTE_TX_BIT }),
            wack_retries: AtomicU16::new(0),
            rxd_wakeup_enabled: AtomicBool::new(rxd_wakeup_enabled),
            rx_data_received: AtomicBool::new(false),
            sleep_ind_recvd: AtomicBool::new(false),
            tx_in_progress: AtomicBool::new(false),
        }
    }

    #[inline(always)]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn tx_state(&self) -> TxState {
        TxState::from_u8(self.tx_state.load(Ordering::Acquire))
    }

    #[inline(always)]
    pub fn rx_state(&self) -> RxState {
        RxState::from_u8(self.rx_state.load(Ordering::Acquire))
    }

    #[inline(always)]
    pub fn is_rx_asleep(&self) -> bool {
        self.rx_state() == RxState::Asleep
    }

    #[inline(always)]
    pub fn sleep_ind_received(&self) -> bool {
        self.sleep_ind_recvd.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn clock_votes(&self) -> u8 {
        self.clock_votes.load(Ordering::Acquire)
    }

    pub fn set_rxd_wakeup_enabled(&self, enabled: bool) {
        self.rxd_wakeup_enabled.store(enabled, Ordering::Release);
    }

    /// Updates the combined `(tx_vote | rx_vote)` bitmask atomically and records
    /// whether the UART clock / wakelock crossed the `0 <-> non-zero` boundary.
    fn apply_clock_vote(&self, bit: u8, on: bool, actions: &mut IbsActions) {
        let prev = if on {
            self.clock_votes.fetch_or(bit, Ordering::AcqRel)
        } else {
            self.clock_votes.fetch_and(!bit, Ordering::AcqRel)
        };
        let next = if on { prev | bit } else { prev & !bit };
        if prev == 0 && next != 0 {
            actions.disarm_vote_off_timer = true;
            actions.disarm_wakelock_release_timer = true;
            actions.vote_clock_on = true;
            actions.acquire_wakelock = true;
            if bit == VOTE_TX_BIT && self.rxd_wakeup_enabled.load(Ordering::Acquire) {
                actions.trigger_rxd_wakeup = true;
            }
        } else if prev != 0 && next == 0 {
            actions.arm_vote_off_timer = true;
            actions.arm_wakelock_release_timer = true;
        }
    }

    /// Called by the `epoll` loop when TX packets are queued and ready to transmit.
    /// Returns `true` via `actions.tx_ready_to_drain` if the UART is already awake.
    pub fn prepare_tx(&self) -> IbsActions {
        let mut actions = IbsActions::default();
        if !self.is_enabled() {
            actions.tx_ready_to_drain = true;
            return actions;
        }

        actions.disarm_idle_timer = true;
        self.tx_in_progress.store(true, Ordering::Release);

        match self.tx_state() {
            TxState::Awake => {
                actions.tx_ready_to_drain = true;
            }
            TxState::Asleep => {
                self.tx_state.store(TxState::Waking as u8, Ordering::Release);
                self.wack_retries.store(0, Ordering::Release);
                self.apply_clock_vote(VOTE_TX_BIT, true, &mut actions);
                actions.write_byte = Some(IBS_WAKE_IND);
                actions.arm_wack_timer = true;
            }
            TxState::Waking => {
                // Already waiting for `0xFC` (`WAKE_ACK`); keep packets queued until ACK arrives.
            }
        }
        actions
    }

    /// Called by the `epoll` loop after the TX ring has been completely drained to UART.
    pub fn on_tx_queue_drained(&self) -> IbsActions {
        let mut actions = IbsActions::default();
        self.tx_in_progress.store(false, Ordering::Release);
        if self.is_enabled() && self.tx_state() == TxState::Awake {
            actions.arm_idle_timer = true;
        }
        actions
    }

    /// Called when the 250 ms TX idle timer fires (`IbsHandler::DeviceSleep`).
    pub fn on_idle_timeout(&self, tx_queue_empty: bool) -> IbsActions {
        let mut actions = IbsActions::default();
        if !self.is_enabled() {
            return actions;
        }
        if !tx_queue_empty || self.tx_in_progress.load(Ordering::Acquire) {
            return actions;
        }
        if self.tx_state() == TxState::Awake {
            self.tx_state.store(TxState::Asleep as u8, Ordering::Release);
            actions.write_byte = Some(IBS_SLEEP_IND);
            self.apply_clock_vote(VOTE_TX_BIT, false, &mut actions);
        }
        actions
    }

    /// Forces host TX sleep immediately during graceful `close()`.
    pub fn force_tx_sleep(&self) -> IbsActions {
        let mut actions = IbsActions::default();
        if !self.is_enabled() {
            return actions;
        }
        self.tx_in_progress.store(false, Ordering::Release);
        actions.disarm_idle_timer = true;
        actions.disarm_wack_timer = true;
        if self.tx_state() == TxState::Awake {
            self.tx_state.store(TxState::Asleep as u8, Ordering::Release);
            actions.write_byte = Some(IBS_SLEEP_IND);
            self.apply_clock_vote(VOTE_TX_BIT, false, &mut actions);
        } else if self.tx_state() == TxState::Waking {
            self.tx_state.store(TxState::Asleep as u8, Ordering::Release);
            self.apply_clock_vote(VOTE_TX_BIT, false, &mut actions);
        }
        actions
    }

    /// Called when the 10 ms WACK retransmit timer expires (`IbsHandler::WakeRetransTimeout`).
    pub fn on_wack_timeout(&self) -> IbsActions {
        let mut actions = IbsActions::default();
        if !self.is_enabled() || self.tx_state() != TxState::Waking {
            actions.disarm_wack_timer = true;
            return actions;
        }
        let retries = self.wack_retries.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        if retries >= MAX_WACK_RETRIES {
            actions.disarm_wack_timer = true;
            actions.wake_timeout_ssr = true;
            return actions;
        }
        if self.rxd_wakeup_enabled.load(Ordering::Acquire) && (retries % RXD_WAKEUP_RETRY_STRIDE) == 0 {
            actions.trigger_rxd_wakeup = true;
        }
        actions.write_byte = Some(IBS_WAKE_IND);
        actions.arm_wack_timer = true;
        actions
    }

    /// Called when a Qualcomm IBS control byte (`0xFC`, `0xFD`, `0xFE`) arrives on UART RX.
    pub fn on_rx_ibs_byte(&self, byte: u8) -> IbsActions {
        let mut actions = IbsActions::default();
        if !self.is_enabled() {
            return actions;
        }
        match byte {
            IBS_WAKE_ACK => {
                // Controller acknowledged our `0xFD` (`WAKE_IND`).
                actions.disarm_wack_timer = true;
                self.wack_retries.store(0, Ordering::Release);
                if self.tx_state() == TxState::Waking {
                    self.tx_state.store(TxState::Awake as u8, Ordering::Release);
                    actions.tx_ready_to_drain = true;
                }
            }
            IBS_WAKE_IND => {
                // Controller wants to send data to host; cancel any pending vote-off.
                actions.disarm_vote_off_timer = true;
                self.sleep_ind_recvd.store(false, Ordering::Release);
                if self.rx_state() == RxState::Asleep {
                    self.apply_clock_vote(VOTE_RX_BIT, true, &mut actions);
                    self.rx_state.store(RxState::Awake as u8, Ordering::Release);
                    actions.arm_spurious_timer = true;
                }
                actions.write_byte = Some(IBS_WAKE_ACK);
            }
            IBS_SLEEP_IND => {
                // Controller finished sending and is returning to sleep.
                actions.disarm_spurious_timer = true;
                self.rx_data_received.store(false, Ordering::Release);
                if self.rx_state() == RxState::Awake {
                    self.rx_state.store(RxState::Asleep as u8, Ordering::Release);
                    self.apply_clock_vote(VOTE_RX_BIT, false, &mut actions);
                }
                self.sleep_ind_recvd.store(true, Ordering::Release);
                actions.rx_sleep_ind_received = true;
            }
            _ => {}
        }
        actions
    }

    /// Called whenever H4 payload data arrives on UART RX (refreshes spurious-wake watchdog).
    pub fn on_rx_hci_data(&self) -> IbsActions {
        let mut actions = IbsActions::default();
        if self.is_enabled() && self.rx_state() == RxState::Awake {
            self.rx_data_received.store(true, Ordering::Release);
            actions.arm_spurious_timer = true;
        }
        actions
    }

    /// Called when the 3000 ms spurious-wake timer fires without an `0xFE` from the SoC.
    /// Gracefully transitions RX back to `Asleep` and votes RX clock OFF so the SoC/host
    /// never leaks a wakelock on a missed `SLEEP_IND`.
    pub fn on_spurious_wake_timeout(&self) -> IbsActions {
        let mut actions = IbsActions::default();
        if !self.is_enabled() {
            return actions;
        }
        self.rx_data_received.store(false, Ordering::Release);
        if self.rx_state() == RxState::Awake {
            self.rx_state.store(RxState::Asleep as u8, Ordering::Release);
            self.apply_clock_vote(VOTE_RX_BIT, false, &mut actions);
        }
        actions
    }
}
