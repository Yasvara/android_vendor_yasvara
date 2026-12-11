// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Clean-room `#![no_std]` replacement for Qualcomm `sdm::SdmPropUtils` (`GetUtilsFactoryIntf`).
//!
//! Initialized once at boot from `CoreImpl::InitializeSDMUtils(hw_resource_)` with zero heap
//! allocations and O(1) pure dimension/scaling/rotation/decimation helpers.

use core::sync::atomic::{AtomicBool, Ordering};

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasPropUtilsConfig {
    pub max_upscale: u32,
    pub max_downscale: u32,
    pub max_pipe_width: u32,
    pub max_pipe_width_dma: u32,
    pub max_mixer_width: u32,
    pub secondary_max_fetch_layers: u8,
    pub disable_decimation: u8,
    pub disable_rotator_downscale: u8,
    pub allow_tonemap_native: u8,
    pub has_inline_rotator: u8,
    pub has_ubwc: u8,
    pub _pad: [u8; 2],
}

struct PropUtilsSlot {
    initialized: AtomicBool,
    cfg: core::cell::UnsafeCell<YasPropUtilsConfig>,
}
unsafe impl Sync for PropUtilsSlot {}

static PROP_UTILS_SLOT: PropUtilsSlot = PropUtilsSlot {
    initialized: AtomicBool::new(false),
    cfg: core::cell::UnsafeCell::new(YasPropUtilsConfig {
        max_upscale: 20,
        max_downscale: 4,
        max_pipe_width: 2560,
        max_pipe_width_dma: 2560,
        max_mixer_width: 2560,
        secondary_max_fetch_layers: 2,
        disable_decimation: 0,
        disable_rotator_downscale: 0,
        allow_tonemap_native: 0,
        has_inline_rotator: 1,
        has_ubwc: 1,
        _pad: [0; 2],
    }),
};

/// Stores immutable boot-time hardware & property configuration (called once at boot).
pub fn init_prop_utils(cfg: &YasPropUtilsConfig) {
    let mut sanitized = *cfg;
    if sanitized.max_upscale == 0 {
        sanitized.max_upscale = 20;
    }
    if sanitized.max_downscale == 0 {
        sanitized.max_downscale = 4;
    }
    // SAFETY: Cold boot initialization before concurrent readers; readers tolerate default values.
    unsafe {
        *PROP_UTILS_SLOT.cfg.get() = sanitized;
    }
    PROP_UTILS_SLOT.initialized.store(true, Ordering::Release);
}

#[inline]
pub fn get_prop_utils_config() -> YasPropUtilsConfig {
    let _ = PROP_UTILS_SLOT.initialized.load(Ordering::Acquire);
    // SAFETY: Written once at boot and POD Copy.
    unsafe { *PROP_UTILS_SLOT.cfg.get() }
}

/// Mirrors `SdmPropUtils::IsRotationNeeded(uint32_t rot_deg)`.
#[inline]
pub const fn is_rotation_needed(rot_deg: u32) -> bool {
    rot_deg == 90 || rot_deg == 270
}

/// Mirrors `SdmPropUtils::IsDecimationDisabled()`.
#[inline]
pub fn is_decimation_disabled() -> bool {
    get_prop_utils_config().disable_decimation != 0
}

/// Mirrors `SdmPropUtils::NeedsScaling(...)`.
#[inline]
pub fn needs_scaling(
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    rot90: bool,
    is_yuv: bool,
) -> bool {
    if is_yuv {
        return true;
    }
    let (eff_w, eff_h) = if rot90 { (src_h, src_w) } else { (src_w, src_h) };
    eff_w != dst_w || eff_h != dst_h
}

/// Mirrors `SdmPropUtils::ValidateDimensions(...)` using integer cross-multiplication (zero float div).
#[inline]
pub fn validate_dimensions(
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
    rot90: bool,
    is_rotator: bool,
) -> bool {
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return false;
    }
    let cfg = get_prop_utils_config();
    let (eff_w, eff_h) = if rot90 {
        (src_h as u64, src_w as u64)
    } else {
        (src_w as u64, src_h as u64)
    };
    let dw = dst_w as u64;
    let dh = dst_h as u64;
    let max_up = cfg.max_upscale.max(1) as u64;
    let max_dn = if is_rotator && cfg.disable_rotator_downscale != 0 {
        1u64
    } else {
        cfg.max_downscale.max(1) as u64
    };

    if dw > eff_w.saturating_mul(max_up) || dh > eff_h.saturating_mul(max_up) {
        return false;
    }
    if eff_w > dw.saturating_mul(max_dn) || eff_h > dh.saturating_mul(max_dn) {
        return false;
    }
    true
}
