//! Pure C ABI boundary for `yasvara_compositor` (`SPEC-0000 §2.2`).
//! Zero business logic here; every pointer & slice length is validated before `unsafe`.

use core::mem::size_of;

use crate::backdrop_cache::{
    self, YasBackdropCacheState, YasBackdropLayerDigest, YasBackdropQuery, YasBlurCacheDecision,
    BLUR_ACTION_REGENERATE,
};
use crate::fastflip::{self, YasFastFlipDecision, YasFastFlipState, YasTopologyLayerPod};
use crate::layer_dirty::{self, YasLayerDirtyGate};
use crate::pace::{self, YasPaceInput, YasPaceState};
use crate::vk_blur::{self, YasVkBlurKacaQuery, YasVkBlurPlan, YasVkBlurStockQuery};

/// # Safety
/// `state` is either null (no-op) or a valid writable pointer to `YasBackdropCacheState`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_backdrop_cache_init(state: *mut YasBackdropCacheState) {
    if state.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    backdrop_cache::init(unsafe { &mut *state });
}

/// # Safety
/// `state` is either null (no-op) or a valid writable pointer to `YasBackdropCacheState`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_backdrop_cache_invalidate(state: *mut YasBackdropCacheState) {
    if state.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    backdrop_cache::invalidate(unsafe { &mut *state });
}

/// # Safety
/// `state`, `query`, and `out` are non-null valid pointers; `layers` holds `layer_count`
/// readable elements (or is null when `layer_count == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_backdrop_cache_plan(
    state: *mut YasBackdropCacheState,
    query: *const YasBackdropQuery,
    layers: *const YasBackdropLayerDigest,
    layer_count: usize,
    out: *mut YasBlurCacheDecision,
) {
    if out.is_null() {
        return;
    }
    if state.is_null() || query.is_null() || (layers.is_null() && layer_count != 0) {
        // SAFETY: per this function's contract (`out` non-null).
        unsafe {
            *out = YasBlurCacheDecision {
                action: BLUR_ACTION_REGENERATE,
                slot_index: 0,
                fingerprint: 0,
            };
        }
        return;
    }
    // SAFETY: per this function's contract.
    let slice = if layer_count == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(layers, layer_count) }
    };
    // SAFETY: per this function's contract.
    let decision = backdrop_cache::plan(unsafe { &mut *state }, unsafe { &*query }, slice);
    // SAFETY: per this function's contract.
    unsafe {
        *out = decision;
    }
}

/// # Safety
/// `gate` is either null (no-op) or a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_layer_gate_init(gate: *mut YasLayerDirtyGate) {
    if gate.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    layer_dirty::init(unsafe { &mut *gate });
}

/// # Safety
/// `gate` is either null (no-op) or a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_layer_gate_mark_inactive_dirty(gate: *mut YasLayerDirtyGate) {
    if gate.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    layer_dirty::mark_inactive_dirty(unsafe { &mut *gate });
}

/// # Safety
/// `gate` is either null (returns 1 = safe fallback scan) or a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_layer_gate_should_scan_inactive(
    gate: *mut YasLayerDirtyGate,
    inactive_count: u32,
    force_scan: u32,
) -> u32 {
    if gate.is_null() {
        return 1;
    }
    // SAFETY: per this function's contract.
    layer_dirty::should_scan_inactive(unsafe { &mut *gate }, inactive_count, force_scan)
}

/// # Safety
/// `state` is either null (no-op) or a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_fastflip_init(state: *mut YasFastFlipState) {
    if state.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    fastflip::init(unsafe { &mut *state });
}

/// # Safety
/// `state` and `out` are non-null valid pointers; `layers` holds `layer_count` readable items
/// (or is null when `layer_count == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_fastflip_eval(
    state: *mut YasFastFlipState,
    layers: *const YasTopologyLayerPod,
    layer_count: usize,
    has_structural_change: u32,
    out: *mut YasFastFlipDecision,
) {
    if out.is_null() {
        return;
    }
    if state.is_null() || (layers.is_null() && layer_count != 0) {
        // SAFETY: per this function's contract (`out` non-null).
        unsafe {
            *out = YasFastFlipDecision::default();
        }
        return;
    }
    // SAFETY: per this function's contract.
    let slice = if layer_count == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(layers, layer_count) }
    };
    // SAFETY: per this function's contract.
    let dec = fastflip::eval(unsafe { &mut *state }, slice, has_structural_change);
    // SAFETY: per this function's contract.
    unsafe {
        *out = dec;
    }
}

/// # Safety
/// `state` is either null (no-op) or a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_pace_init(state: *mut YasPaceState, initial_hz: u32) {
    if state.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    pace::init(unsafe { &mut *state }, initial_hz);
}

/// # Safety
/// `state` and `input` are valid non-null pointers (returns 60 on null).
#[no_mangle]
pub unsafe extern "C" fn yasvara_pace_step(
    state: *mut YasPaceState,
    input: *const YasPaceInput,
) -> u32 {
    if state.is_null() || input.is_null() {
        return 60;
    }
    // SAFETY: per this function's contract.
    pace::step(unsafe { &mut *state }, unsafe { &*input })
}

/// # Safety
/// `query` and `out` are valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn yasvara_vk_blur_plan_stock(
    query: *const YasVkBlurStockQuery,
    out: *mut YasVkBlurPlan,
) {
    if out.is_null() {
        return;
    }
    if query.is_null() {
        // SAFETY: per this function's contract (`out` non-null).
        unsafe {
            *out = YasVkBlurPlan::default();
        }
        return;
    }
    // SAFETY: per this function's contract.
    vk_blur::plan_stock(unsafe { &*query }, unsafe { &mut *out });
}

/// # Safety
/// `query` and `out` are valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn yasvara_vk_blur_plan_kaca(
    query: *const YasVkBlurKacaQuery,
    out: *mut YasVkBlurPlan,
) {
    if out.is_null() {
        return;
    }
    if query.is_null() {
        // SAFETY: per this function's contract (`out` non-null).
        unsafe {
            *out = YasVkBlurPlan::default();
        }
        return;
    }
    // SAFETY: per this function's contract.
    vk_blur::plan_kaca(unsafe { &*query }, unsafe { &mut *out });
}

/// # Safety
/// `out_sizes` points to at least 8 writable `usize` slots (or is null).
#[no_mangle]
pub unsafe extern "C" fn yasvara_compositor_abi_sizes(out_sizes: *mut usize) {
    if out_sizes.is_null() {
        return;
    }
    let sizes: [usize; 8] = [
        size_of::<YasBackdropLayerDigest>(),
        size_of::<YasBackdropQuery>(),
        size_of::<YasBackdropCacheState>(),
        size_of::<YasBlurCacheDecision>(),
        size_of::<YasLayerDirtyGate>(),
        size_of::<YasTopologyLayerPod>(),
        size_of::<YasFastFlipState>(),
        size_of::<YasPaceState>(),
    ];
    // SAFETY: per this function's contract.
    unsafe {
        core::ptr::copy_nonoverlapping(sizes.as_ptr(), out_sizes, 8);
    }
}
