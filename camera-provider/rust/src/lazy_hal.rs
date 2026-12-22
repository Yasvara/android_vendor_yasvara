// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Lock-free ARMv8.1 LSE atomic Lazy HAL lifecycle controller & NEON service-name matcher.
//!
//! Eliminates the temporary `persist.sys.camera.provider_sleep` hack by intercepting
//! Xiaomi's non-lazy `AServiceManager_addService("vendor.xiaomi.hardware.aidlbgservice.IBGService/default")`
//! registration inside `libmicamera_hal_core.so` and routing it to `AServiceManager_registerLazyService`.

use core::slice;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::neon::bytes_eq_neon;

const BG_SERVICE_INSTANCE: &[u8] = b"vendor.xiaomi.hardware.aidlbgservice.IBGService/default";
const AON_SERVICE_INSTANCE: &[u8] = b"vendor.xiaomi.hardware.aon.IAlwaysOn/miaonservicehal";
const QUICKCAM_SERVICE_INSTANCE: &[u8] =
    b"vendor.xiaomi.hardware.quickcamera.IQuickCameraService/default";

/// Cache-line isolated (`align(64)`) lock-free Lazy HAL state.
///
/// Bit layout of `packed`:
/// - Bit 0: `has_clients` (`1` = active clients present, `0` = idle)
/// - Bits 1..64: monotonically increasing generation counter
#[repr(C, align(64))]
pub struct YasvaraLazyState {
    packed: AtomicU64,
}

impl YasvaraLazyState {
    pub const fn new() -> Self {
        Self {
            packed: AtomicU64::new(1), // start active (has_clients = 1, gen = 0)
        }
    }

    /// Updates `has_clients` and bumps the generation atomically using ARMv8.1 LSE CAS.
    /// Returns the new packed state.
    #[inline]
    pub fn on_clients_changed(&self, has_clients: bool) -> u64 {
        let active_bit = u64::from(has_clients);
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let next_gen = (cur >> 1).wrapping_add(1);
            let next = (next_gen << 1) | active_bit;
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
    pub fn is_idle(packed: u64) -> bool {
        (packed & 1) == 0
    }

    #[inline]
    pub fn should_exit(&self, observed_packed: u64) -> bool {
        let cur = self.packed.load(Ordering::Acquire);
        cur == observed_packed && Self::is_idle(cur)
    }
}

/// Checks whether a Binder instance name belongs to the provider's co-hosted Xiaomi AIDL
/// services that MUST be registered lazily so `servicemanager` can tear down the idle process.
#[inline]
pub fn is_cohosted_lazy_service(name: &[u8]) -> bool {
    bytes_eq_neon(name, BG_SERVICE_INSTANCE)
        || bytes_eq_neon(name, AON_SERVICE_INSTANCE)
        || bytes_eq_neon(name, QUICKCAM_SERVICE_INSTANCE)
}

// --- C ABI Exports ---

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_lazy_init(state: *mut YasvaraLazyState) {
    if let Some(st) = unsafe { state.as_mut() } {
        st.packed.store(1, Ordering::Release);
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_lazy_on_clients_changed(
    state: *const YasvaraLazyState,
    has_clients: bool,
) -> u64 {
    match unsafe { state.as_ref() } {
        Some(st) => st.on_clients_changed(has_clients),
        None => 1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_lazy_snapshot(state: *const YasvaraLazyState) -> u64 {
    match unsafe { state.as_ref() } {
        Some(st) => st.snapshot(),
        None => 1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_lazy_should_exit(
    state: *const YasvaraLazyState,
    observed_packed: u64,
) -> bool {
    match unsafe { state.as_ref() } {
        Some(st) => st.should_exit(observed_packed),
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_is_lazy_service_name_neon(
    instance: *const u8,
    len: usize,
) -> bool {
    if instance.is_null() || len == 0 {
        return false;
    }
    // SAFETY: Caller guarantees `instance` points to `len` readable bytes.
    let s = unsafe { slice::from_raw_parts(instance, len) };
    is_cohosted_lazy_service(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lazy_state_transitions() {
        let st = YasvaraLazyState::new();
        assert!(!YasvaraLazyState::is_idle(st.snapshot()));

        let idle_snap = st.on_clients_changed(false);
        assert!(YasvaraLazyState::is_idle(idle_snap));
        assert!(st.should_exit(idle_snap));

        // Client wakes up during grace window -> generation changes, abort exit
        let active_snap = st.on_clients_changed(true);
        assert!(!YasvaraLazyState::is_idle(active_snap));
        assert!(!st.should_exit(idle_snap));
    }

    #[test]
    fn test_cohosted_lazy_service_matcher() {
        assert!(is_cohosted_lazy_service(
            b"vendor.xiaomi.hardware.aidlbgservice.IBGService/default"
        ));
        assert!(is_cohosted_lazy_service(
            b"vendor.xiaomi.hardware.aon.IAlwaysOn/miaonservicehal"
        ));
        assert!(is_cohosted_lazy_service(
            b"vendor.xiaomi.hardware.quickcamera.IQuickCameraService/default"
        ));
        assert!(!is_cohosted_lazy_service(
            b"android.hardware.camera.provider.ICameraProvider/vendor_qti/0"
        ));
    }
}
