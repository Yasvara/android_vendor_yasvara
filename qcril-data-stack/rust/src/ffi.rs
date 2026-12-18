//! C ABI entry points for `libqcrilDataModule.so` backed by spin-locked
//! global `CallManager`, `ProfileStore`, `KeepAliveManager`, and
//! `NetworkAvailabilityTracker` instances.

use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::call_sm::{
    is_reason_pdn_throttled, partial_retry_delay_ms, CallEventType, CallManager,
};
use crate::dsi::clamp_mtu;
use crate::keepalive::KeepAliveManager;
use crate::network_avail::NetworkAvailabilityTracker;
use crate::profile::ProfileStore;
use crate::qmi_endpoints::{is_xiaomi_4_5g_dsd_ind, is_xiaomi_tcp_ka_wds_ind};

struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> SpinLock<T> {
    const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    #[inline]
    fn lock(&self) -> SpinLockGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                spin_loop();
            }
        }
        SpinLockGuard { lock: self }
    }
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

struct DataStackState {
    instance_id: i32,
    calls: CallManager,
    _profiles: ProfileStore,
    _keepalive: KeepAliveManager,
    _network_avail: NetworkAvailabilityTracker,
}

impl DataStackState {
    fn new(instance_id: i32) -> Self {
        Self {
            instance_id,
            calls: CallManager::new(),
            _profiles: ProfileStore::new(),
            _keepalive: KeepAliveManager::new(),
            _network_avail: NetworkAvailabilityTracker::new(),
        }
    }
}

static DATA_STACK: SpinLock<Option<DataStackState>> = SpinLock::new(None);

#[inline]
fn with_state<R>(f: impl FnOnce(&mut DataStackState) -> R) -> R {
    let mut guard = DATA_STACK.lock();
    let state = guard.get_or_insert_with(|| DataStackState::new(0));
    f(state)
}

#[inline]
fn decode_call_event(event: u32) -> Option<CallEventType> {
    CallEventType::from_u32(event)
}

/// Initialize or re-initialize the Yasvara QCRIL data stack for `instance_id`.
/// Returns `0` on success, `-1` if `instance_id` is negative.
#[no_mangle]
pub extern "C" fn yasvara_data_init(instance_id: i32) -> i32 {
    if instance_id < 0 {
        return -1;
    }
    let mut guard = DATA_STACK.lock();
    *guard = Some(DataStackState::new(instance_id));
    0
}

/// Allocate a free data call ID (CID). Returns `-1` if all slots are exhausted.
#[no_mangle]
pub extern "C" fn yasvara_data_allocate_cid() -> i32 {
    with_state(|state| state.calls.allocate_cid().map(|c| c as i32).unwrap_or(-1))
}

/// Apply a state-machine transition event to `cid`.
/// Returns the resulting state discriminant (`>= 0`) on success, or `-1` on invalid
/// CID, invalid event code, or rejected transition.
#[no_mangle]
pub extern "C" fn yasvara_data_transition(cid: i32, event: u32) -> i32 {
    if cid < 0 {
        return -1;
    }
    let Some(ev) = decode_call_event(event) else {
        return -1;
    };
    with_state(|state| match state.calls.transition(cid as u32, ev) {
        Ok(new_state) => new_state as i32,
        Err(_) => -1,
    })
}

/// Returns `1` if the call-end `(ce_type, ce_code)` indicates PDN throttling, else `0`.
#[no_mangle]
pub extern "C" fn yasvara_data_is_pdn_throttled(ce_type: i32, ce_code: i32) -> i32 {
    if is_reason_pdn_throttled(ce_type, ce_code) {
        1
    } else {
        0
    }
}

/// Clamp MTU to valid IPv4/IPv6 cellular bounds.
#[no_mangle]
pub extern "C" fn yasvara_data_clamp_mtu(mtu: u32, is_ipv6: i32) -> u32 {
    clamp_mtu(mtu, is_ipv6 != 0)
}

/// Compute exponential backoff delay (ms) for partial dual-IP retry.
#[no_mangle]
pub extern "C" fn yasvara_data_partial_retry_ms(retry_count: u32, max_retry_secs: u64) -> u64 {
    partial_retry_delay_ms(retry_count, max_retry_secs)
}

/// Returns `1` if `msg_id` is a Xiaomi 4.5G DSD unsolicited indication, else `0`.
#[no_mangle]
pub extern "C" fn yasvara_data_is_xiaomi_4_5g_ind(msg_id: u16) -> i32 {
    if is_xiaomi_4_5g_dsd_ind(msg_id) {
        1
    } else {
        0
    }
}

/// Returns `1` if `msg_id` is a Xiaomi auto TCP keepalive WDS indication, else `0`.
#[no_mangle]
pub extern "C" fn yasvara_data_is_xiaomi_tcp_ka_ind(msg_id: u16) -> i32 {
    if is_xiaomi_tcp_ka_wds_ind(msg_id) {
        1
    } else {
        0
    }
}

/// Returns the current number of active data calls.
#[no_mangle]
pub extern "C" fn yasvara_data_active_calls() -> i32 {
    with_state(|state| state.calls.active_call_count() as i32)
}

/// Clean up all active calls, profiles, keepalive sessions, and network trackers.
#[no_mangle]
pub extern "C" fn yasvara_data_cleanup_all() {
    let mut guard = DATA_STACK.lock();
    let instance_id = guard.as_ref().map(|s| s.instance_id).unwrap_or(0);
    *guard = Some(DataStackState::new(instance_id));
}
