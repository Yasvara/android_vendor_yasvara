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

use crate::renderengine_kernels::{self, YasBorderMeshCounts};

/// # Safety
/// `src` points to at least `len` floats and `dst` points to at least `len * 4` u16s.
#[no_mangle]
pub unsafe extern "C" fn yasvara_lut_pack_1d_f32_to_rgba_f16(
    src: *const f32,
    len: usize,
    dst: *mut u16,
) {
    if src.is_null() || dst.is_null() || len == 0 {
        return;
    }
    // SAFETY: per caller contract.
    let s = unsafe { core::slice::from_raw_parts(src, len) };
    let d = unsafe { core::slice::from_raw_parts_mut(dst, len * 4) };
    renderengine_kernels::pack_lut_1d_f32_to_rgba_f16(s, d);
}

/// # Safety
/// `src_r`, `src_g`, `src_b` each point to at least `len` floats; `dst` points to at least `len * 4` u16s.
#[no_mangle]
pub unsafe extern "C" fn yasvara_lut_pack_3d_f32_to_rgba_f16(
    src_r: *const f32,
    src_g: *const f32,
    src_b: *const f32,
    len: usize,
    dst: *mut u16,
) {
    if src_r.is_null() || src_g.is_null() || src_b.is_null() || dst.is_null() || len == 0 {
        return;
    }
    // SAFETY: per caller contract.
    let sr = unsafe { core::slice::from_raw_parts(src_r, len) };
    let sg = unsafe { core::slice::from_raw_parts(src_g, len) };
    let sb = unsafe { core::slice::from_raw_parts(src_b, len) };
    let d = unsafe { core::slice::from_raw_parts_mut(dst, len * 4) };
    renderengine_kernels::pack_lut_3d_f32_to_rgba_f16(sr, sg, sb, d);
}

/// # Safety
/// `out_pos_xy` holds at least 544 f32s, `out_colors` 272 u32s, `out_indices` 1224 u16s.
#[no_mangle]
pub unsafe extern "C" fn yasvara_renderengine_build_border_mesh(
    left: f32,
    top: f32,
    right: f32,
    bottom: f32,
    corner_radius: f32,
    border_width: f32,
    color_opaque: u32,
    color_transparent: u32,
    out_pos_xy: *mut f32,
    out_colors: *mut u32,
    out_indices: *mut u16,
) -> YasBorderMeshCounts {
    if out_pos_xy.is_null() || out_colors.is_null() || out_indices.is_null() {
        return YasBorderMeshCounts::default();
    }
    // SAFETY: per caller contract (max 272 vertices, 1224 indices).
    let pos = unsafe { core::slice::from_raw_parts_mut(out_pos_xy, 272 * 2) };
    let cols = unsafe { core::slice::from_raw_parts_mut(out_colors, 272) };
    let idxs = unsafe { core::slice::from_raw_parts_mut(out_indices, 1224) };
    renderengine_kernels::build_border_mesh(
        left,
        top,
        right,
        bottom,
        corner_radius,
        border_width,
        color_opaque,
        color_transparent,
        pos,
        cols,
        idxs,
    )
}

/// # Safety
/// `vals` points to at least `count` floats (or is null when `count == 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_fnv1a_mix_f32_batch(
    seed: u32,
    vals: *const f32,
    count: usize,
) -> u32 {
    if vals.is_null() || count == 0 {
        return seed;
    }
    // SAFETY: per caller contract.
    let slice = unsafe { core::slice::from_raw_parts(vals, count) };
    renderengine_kernels::fnv1a_mix_f32_batch(seed, slice)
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
