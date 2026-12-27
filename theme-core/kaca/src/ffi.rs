// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure C ABI exports for `libyasvara_kaca_rs` (matches `kaca/include/yasvara_kaca_ffi.h`).

use crate::{
    needs_sharp_backdrop, parse_custom_csv, plan_pyramid, solve_region, uses_r8_pyramid,
    vk_engine::{
        get_spv_words, plan_kaca_vk, record_vk_passes, YasKacaVkExecCtx, YasKacaVkPlan,
        YasKacaVkQuery,
    },
    YasKacaConfig, YasKacaPyramidPlan, YasKacaSurfaceUniforms,
};

/// # Safety
/// `out_cfg` must be a valid writable pointer (or null, in which case this is a no-op).
#[no_mangle]
pub unsafe extern "C" fn yasvara_kaca_default_config(out_cfg: *mut YasKacaConfig) {
    if out_cfg.is_null() {
        return;
    }
    // SAFETY: per this function's contract.
    unsafe {
        *out_cfg = YasKacaConfig::stock_default();
    }
}

/// # Safety
/// `data` holds `len` readable bytes (or is null when `len == 0`); `out_cfg` is writable.
#[no_mangle]
pub unsafe extern "C" fn yasvara_kaca_parse_custom(
    data: *const u8,
    len: usize,
    out_cfg: *mut YasKacaConfig,
) {
    if out_cfg.is_null() || (data.is_null() && len != 0) {
        return;
    }
    // SAFETY: per this function's contract.
    let bytes = if len == 0 { &[] } else { unsafe { core::slice::from_raw_parts(data, len) } };
    // SAFETY: per this function's contract.
    let cfg = unsafe { &mut *out_cfg };
    parse_custom_csv(bytes, cfg);
}

/// # Safety
/// `cfg` must be a valid readable pointer (or null, which returns `false`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_kaca_uses_r8_pyramid(cfg: *const YasKacaConfig) -> bool {
    if cfg.is_null() {
        return false;
    }
    // SAFETY: per this function's contract.
    uses_r8_pyramid(unsafe { &*cfg })
}

/// # Safety
/// `cfg` must be a valid readable pointer (or null, which falls back to stock default).
#[no_mangle]
pub unsafe extern "C" fn yasvara_kaca_needs_sharp_backdrop(
    cfg: *const YasKacaConfig,
    bg_blur_radius: u32,
    has_rounded_regions: bool,
    min_region_radius: u32,
    max_crossfade_radius: f32,
) -> bool {
    let default = YasKacaConfig::stock_default();
    // SAFETY: per this function's contract.
    let c = if cfg.is_null() { &default } else { unsafe { &*cfg } };
    needs_sharp_backdrop(
        c,
        bg_blur_radius,
        has_rounded_regions,
        min_region_radius,
        max_crossfade_radius,
    )
}

/// # Safety
/// `cfg` is readable (or null → stock default); `out_plan` is writable (or null → no-op).
#[no_mangle]
pub unsafe extern "C" fn yasvara_kaca_plan_pyramid(
    src_width: u32,
    src_height: u32,
    blur_radius_px: u32,
    cfg: *const YasKacaConfig,
    out_plan: *mut YasKacaPyramidPlan,
) {
    if out_plan.is_null() {
        return;
    }
    let default = YasKacaConfig::stock_default();
    // SAFETY: per this function's contract.
    let c = if cfg.is_null() { &default } else { unsafe { &*cfg } };
    let plan = plan_pyramid(src_width, src_height, blur_radius_px, c);
    // SAFETY: per this function's contract.
    unsafe {
        *out_plan = plan;
    }
}

/// # Safety
/// `cfg` is readable (or null → stock default); `out_uniforms` is writable (or null → no-op).
#[no_mangle]
pub unsafe extern "C" fn yasvara_kaca_solve_region(
    rect_w: f32,
    rect_h: f32,
    corner_radius: f32,
    blur_radius_px: u32,
    max_crossfade_radius: f32,
    is_rounded_region: bool,
    cfg: *const YasKacaConfig,
    out_uniforms: *mut YasKacaSurfaceUniforms,
) {
    if out_uniforms.is_null() {
        return;
    }
    let default = YasKacaConfig::stock_default();
    // SAFETY: per this function's contract.
    let c = if cfg.is_null() { &default } else { unsafe { &*cfg } };
    let uniforms = solve_region(
        rect_w,
        rect_h,
        corner_radius,
        blur_radius_px,
        max_crossfade_radius,
        is_rounded_region,
        c,
    );
    // SAFETY: per this function's contract.
    unsafe {
        *out_uniforms = uniforms;
    }
}

/// Returns pointer + byte size of the embedded Vulkan 1.3 SPIR-V shader owned by `yasvara_kaca`.
///
/// # Safety
/// `out_byte_len` may be null or a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_kaca_get_spv(
    shader_id: u32,
    out_byte_len: *mut usize,
) -> *const u32 {
    match get_spv_words(shader_id) {
        Some(words) => {
            if !out_byte_len.is_null() {
                // SAFETY: per contract.
                unsafe {
                    *out_byte_len = core::mem::size_of_val(words);
                }
            }
            words.as_ptr()
        }
        None => {
            if !out_byte_len.is_null() {
                // SAFETY: per contract.
                unsafe {
                    *out_byte_len = 0;
                }
            }
            core::ptr::null()
        }
    }
}

/// Plans the dual-output Kaca Vulkan 1.3 blur + crisp optical glass pyramid in pure Rust.
///
/// # Safety
/// `query` must be readable and `out_plan` must be writable.
#[no_mangle]
pub unsafe extern "C" fn yasvara_kaca_plan_vk_pyramid(
    query: *const YasKacaVkQuery,
    out_plan: *mut YasKacaVkPlan,
) {
    if out_plan.is_null() {
        return;
    }
    if query.is_null() {
        // SAFETY: per contract.
        unsafe {
            *out_plan = YasKacaVkPlan::default();
        }
        return;
    }
    // SAFETY: per contract.
    unsafe {
        plan_kaca_vk(&*query, &mut *out_plan);
    }
}

/// Records all Vulkan 1.3 blur + crisp optical glass passes directly into Skia's primary
/// `VkCommandBuffer` from pure Rust (returns `1` on success, `0` on invalid input).
///
/// # Safety
/// `ctx` and `plan` must be valid readable pointers with live Vulkan handles inside `ctx`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_kaca_vk_record_passes(
    ctx: *const YasKacaVkExecCtx,
    plan: *const YasKacaVkPlan,
) -> u32 {
    if ctx.is_null() || plan.is_null() {
        return 0;
    }
    // SAFETY: per contract.
    unsafe { record_vk_passes(&*ctx, &*plan) }
}
