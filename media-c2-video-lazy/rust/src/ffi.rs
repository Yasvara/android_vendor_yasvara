// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure C ABI exports for `libyasvara_c2video_lazy_rs`.
//!
//! Zero business logic lives here — every function validates pointers/lengths and delegates
//! directly to [`crate::codec_policy`], [`crate::seccomp_policy`], [`crate::lazy_watchdog`],
//! or [`crate::neon`].

use core::mem::{align_of, size_of};
use core::slice;

use crate::codec_policy::{classify_codec, parse_bool_prop, C2VideoCodecDecision};
use crate::lazy_watchdog::{
    parse_grace_secs, C2WatchdogPlan, YasvaraC2LazyState, DEFAULT_GRACE_SECS,
};
use crate::neon::crc32c_hw;
use crate::seccomp_policy::{
    is_valid_service_instance, validate_seccomp_paths, C2SeccompCheckResult, C2SeccompVerdict,
};

/// Number of entries written by [`yasvara_c2video_abi_sizes`].
pub const ABI_SIZES_COUNT: usize = 8;

/// Classifies a Codec2 component name and returns the policy decision POD.
///
/// # Safety
/// `name` must point to `name_len` readable bytes (or be null when `name_len == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_classify_codec(
    name: *const u8,
    name_len: usize,
    policy_flags: u32,
) -> C2VideoCodecDecision {
    if name.is_null() || name_len == 0 {
        return C2VideoCodecDecision::invalid();
    }
    // SAFETY: per this function's contract.
    let bytes = unsafe { slice::from_raw_parts(name, name_len) };
    classify_codec(bytes, policy_flags)
}

/// Parses a boolean Android system property value (`"1"`, `"true"`, `"yes"`, `"on"`).
///
/// # Safety
/// `val` must point to `len` readable bytes (or be null when `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_parse_bool_prop(val: *const u8, len: usize) -> bool {
    if val.is_null() || len == 0 {
        return false;
    }
    // SAFETY: per this function's contract.
    let bytes = unsafe { slice::from_raw_parts(val, len) };
    parse_bool_prop(bytes)
}

/// Validates base and extension minijail seccomp policy paths before invoking `SetUpMinijail`.
///
/// # Safety
/// `base_path` must point to `base_len` readable bytes (or be null when `base_len == 0`);
/// `ext_path` must point to `ext_len` readable bytes (or be null when `ext_len == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_validate_seccomp_paths(
    base_path: *const u8,
    base_len: usize,
    ext_path: *const u8,
    ext_len: usize,
    allow_empty_ext: bool,
) -> C2SeccompCheckResult {
    if (base_path.is_null() && base_len != 0) || (ext_path.is_null() && ext_len != 0) {
        return C2SeccompCheckResult {
            verdict: C2SeccompVerdict::InvalidBothPaths as u8,
            base_valid: 0,
            ext_valid: 0,
            _reserved: 0,
            base_crc32c: 0,
            ext_crc32c: 0,
        };
    }
    // SAFETY: per this function's contract.
    let base = if base_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(base_path, base_len) }
    };
    // SAFETY: per this function's contract.
    let ext = if ext_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ext_path, ext_len) }
    };
    validate_seccomp_paths(base, ext, allow_empty_ext)
}

/// Validates the AIDL `IComponentStore` instance suffix (expects `"/default"`).
///
/// # Safety
/// `instance` must point to `len` readable bytes (or be null when `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_validate_instance(
    instance: *const u8,
    len: usize,
) -> bool {
    if instance.is_null() || len == 0 {
        return false;
    }
    // SAFETY: per this function's contract.
    let bytes = unsafe { slice::from_raw_parts(instance, len) };
    is_valid_service_instance(bytes)
}

/// Initializes a caller-owned [`YasvaraC2LazyState`] to active (`has_clients = 1, instances = 0`).
///
/// # Safety
/// `state` must be null or point to a properly aligned writable [`YasvaraC2LazyState`].
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_lazy_init(state: *mut YasvaraC2LazyState) {
    // SAFETY: per this function's contract.
    if let Some(st) = unsafe { state.as_mut() } {
        st.reset();
    }
}

/// Records a `servicemanager` `onClients(has_clients)` notification and returns the new token.
///
/// # Safety
/// `state` must be null or point to a valid initialized [`YasvaraC2LazyState`].
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_lazy_on_clients(
    state: *const YasvaraC2LazyState,
    has_clients: bool,
) -> u64 {
    // SAFETY: per this function's contract.
    match unsafe { state.as_ref() } {
        Some(st) => st.on_clients_changed(has_clients),
        None => 1,
    }
}

/// Increments the active `C2Component` / `C2ComponentInterface` refcount and returns the new token.
///
/// # Safety
/// `state` must be null or point to a valid initialized [`YasvaraC2LazyState`].
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_lazy_on_instance_acquired(
    state: *const YasvaraC2LazyState,
) -> u64 {
    // SAFETY: per this function's contract.
    match unsafe { state.as_ref() } {
        Some(st) => st.on_instance_acquired(),
        None => 1,
    }
}

/// Decrements the active `C2Component` / `C2ComponentInterface` refcount and returns the new token.
///
/// # Safety
/// `state` must be null or point to a valid initialized [`YasvaraC2LazyState`].
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_lazy_on_instance_released(
    state: *const YasvaraC2LazyState,
) -> u64 {
    // SAFETY: per this function's contract.
    match unsafe { state.as_ref() } {
        Some(st) => st.on_instance_released(),
        None => 1,
    }
}

/// Reads the current packed lazy-state token with Acquire ordering.
///
/// # Safety
/// `state` must be null or point to a valid initialized [`YasvaraC2LazyState`].
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_lazy_snapshot(state: *const YasvaraC2LazyState) -> u64 {
    // SAFETY: per this function's contract.
    match unsafe { state.as_ref() } {
        Some(st) => st.snapshot(),
        None => 1,
    }
}

/// Returns `true` iff both binder clients and active C2 component/interface counts are zero.
///
/// # Safety
/// `state` must be null or point to a valid initialized [`YasvaraC2LazyState`].
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_lazy_is_idle(state: *const YasvaraC2LazyState) -> bool {
    // SAFETY: per this function's contract.
    match unsafe { state.as_ref() } {
        Some(st) => st.is_idle(),
        None => false,
    }
}

/// Evaluates the idle watchdog transition and writes a flat [`C2WatchdogPlan`] POD.
///
/// # Safety
/// `state` must be null or point to a valid initialized [`YasvaraC2LazyState`].
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_lazy_evaluate(
    state: *const YasvaraC2LazyState,
    prev_idle_token: u64,
    grace_secs: u32,
) -> C2WatchdogPlan {
    // SAFETY: per this function's contract.
    match unsafe { state.as_ref() } {
        Some(st) => st.evaluate(prev_idle_token, grace_secs),
        None => C2WatchdogPlan {
            action: 0,
            has_clients: 1,
            _pad: [0; 2],
            active_instances: 0,
            observed_token: 1,
            grace_secs: DEFAULT_GRACE_SECS,
            _pad2: 0,
        },
    }
}

/// Parses `persist.vendor.c2video.lazy_grace_secs` into a clamped `[1, 120]` second duration.
///
/// # Safety
/// `val` must point to `len` readable bytes (or be null when `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_parse_grace_secs(val: *const u8, len: usize) -> u32 {
    if val.is_null() || len == 0 {
        return DEFAULT_GRACE_SECS;
    }
    // SAFETY: per this function's contract.
    let bytes = unsafe { slice::from_raw_parts(val, len) };
    parse_grace_secs(bytes)
}

/// Computes hardware-accelerated Castagnoli CRC-32C over `data[..len]`.
///
/// # Safety
/// `data` must point to `len` readable bytes (or be null when `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_crc32c(data: *const u8, len: usize, init: u32) -> u32 {
    if data.is_null() || len == 0 {
        return init;
    }
    // SAFETY: per this function's contract.
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    crc32c_hw(bytes, init)
}

/// Writes Rust `sizeof` / `alignof` pairs for all C ABI structs into `out[..ABI_SIZES_COUNT]`.
///
/// # Safety
/// `out` must point to at least `count` writable `usize` elements (or be null).
#[no_mangle]
pub unsafe extern "C" fn yasvara_c2video_abi_sizes(out: *mut usize, count: usize) -> bool {
    if out.is_null() || count < ABI_SIZES_COUNT {
        return false;
    }
    let layout = [
        size_of::<C2VideoCodecDecision>(),
        align_of::<C2VideoCodecDecision>(),
        size_of::<C2SeccompCheckResult>(),
        align_of::<C2SeccompCheckResult>(),
        size_of::<YasvaraC2LazyState>(),
        align_of::<YasvaraC2LazyState>(),
        size_of::<C2WatchdogPlan>(),
        align_of::<C2WatchdogPlan>(),
    ];
    // SAFETY: per this function's contract (`count >= ABI_SIZES_COUNT`).
    let dst = unsafe { slice::from_raw_parts_mut(out, ABI_SIZES_COUNT) };
    dst.copy_from_slice(&layout);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec_policy::{C2PolicyAction, POLICY_FLAG_FILTER_YASVARA_OVERLAP};
    use crate::lazy_watchdog::C2WatchdogAction;
    use crate::seccomp_policy::{CANONICAL_BASE_POLICY_PATH, CANONICAL_EXT_POLICY_PATH};
    use core::ptr;

    #[test]
    fn test_ffi_null_and_bounds_safety() {
        // SAFETY: Testing explicit null-pointer guards.
        unsafe {
            assert_eq!(
                yasvara_c2video_classify_codec(ptr::null(), 10, 0).action,
                C2PolicyAction::RejectInvalid as u8
            );
            assert!(!yasvara_c2video_parse_bool_prop(ptr::null(), 4));
            assert_eq!(
                yasvara_c2video_validate_seccomp_paths(ptr::null(), 5, ptr::null(), 0, false)
                    .verdict,
                C2SeccompVerdict::InvalidBothPaths as u8
            );
            assert!(!yasvara_c2video_validate_instance(ptr::null(), 8));
            yasvara_c2video_lazy_init(ptr::null_mut());
            assert_eq!(yasvara_c2video_lazy_on_clients(ptr::null(), false), 1);
            assert_eq!(yasvara_c2video_lazy_on_instance_acquired(ptr::null()), 1);
            assert_eq!(yasvara_c2video_lazy_on_instance_released(ptr::null()), 1);
            assert_eq!(yasvara_c2video_lazy_snapshot(ptr::null()), 1);
            assert!(!yasvara_c2video_lazy_is_idle(ptr::null()));
            assert_eq!(
                yasvara_c2video_lazy_evaluate(ptr::null(), 0, 5).action,
                C2WatchdogAction::KeepAlive as u8
            );
            assert_eq!(
                yasvara_c2video_parse_grace_secs(ptr::null(), 3),
                DEFAULT_GRACE_SECS
            );
            assert_eq!(yasvara_c2video_crc32c(ptr::null(), 3, 0x1234), 0x1234);
            assert!(!yasvara_c2video_abi_sizes(ptr::null_mut(), ABI_SIZES_COUNT));
        }
    }

    #[test]
    fn test_ffi_end_to_end_and_abi_layout() {
        let mut sizes = [0usize; ABI_SIZES_COUNT];
        // SAFETY: Valid local stack buffers with matching lengths.
        unsafe {
            assert!(yasvara_c2video_abi_sizes(sizes.as_mut_ptr(), sizes.len()));
            assert_eq!(sizes, [16, 4, 12, 4, 64, 64, 24, 8]);

            let name = b"c2.qti.avc.decoder";
            let d_allow = yasvara_c2video_classify_codec(name.as_ptr(), name.len(), 0);
            assert_eq!(d_allow.action, C2PolicyAction::Allow as u8);
            let d_filt = yasvara_c2video_classify_codec(
                name.as_ptr(),
                name.len(),
                POLICY_FLAG_FILTER_YASVARA_OVERLAP,
            );
            assert_eq!(d_filt.action, C2PolicyAction::RejectFiltered as u8);

            let sec = yasvara_c2video_validate_seccomp_paths(
                CANONICAL_BASE_POLICY_PATH.as_ptr(),
                CANONICAL_BASE_POLICY_PATH.len(),
                CANONICAL_EXT_POLICY_PATH.as_ptr(),
                CANONICAL_EXT_POLICY_PATH.len(),
                false,
            );
            assert_eq!(sec.verdict, C2SeccompVerdict::Valid as u8);

            let inst = b"/default";
            assert!(yasvara_c2video_validate_instance(inst.as_ptr(), inst.len()));

            let mut st = YasvaraC2LazyState::new();
            yasvara_c2video_lazy_init(&mut st);
            let _ = yasvara_c2video_lazy_on_instance_acquired(&st);
            let _ = yasvara_c2video_lazy_on_clients(&st, false);
            assert!(!yasvara_c2video_lazy_is_idle(&st));
            let tok = yasvara_c2video_lazy_on_instance_released(&st);
            assert!(yasvara_c2video_lazy_is_idle(&st));
            let plan1 = yasvara_c2video_lazy_evaluate(&st, 0, 5);
            assert_eq!(plan1.action, C2WatchdogAction::WaitGrace as u8);
            assert_eq!(plan1.observed_token, tok);
            let plan2 = yasvara_c2video_lazy_evaluate(&st, plan1.observed_token, 5);
            assert_eq!(plan2.action, C2WatchdogAction::TryUnregisterAndExit as u8);
        }
    }
}
