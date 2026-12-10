#![allow(non_upper_case_globals)]
//! Clean-room `#![no_std]` replacement for Qualcomm `sdm::CapabilitiesImpl`.
//!
//! O(1) bitmask capability lookup (zero `dlopen`, zero heap alloc, zero vector scan).

use crate::abi::{
    DisplayError_kErrorNone, DisplayError_kErrorNotSupported, DisplayError_kErrorParameters,
    FeatureCapability_kDolbyVisionCapability, FeatureCapability_kHDR10Capability,
    FeatureCapability_kHDR10PlusCapability,
};

pub const CAP_FLAG_HDR10: u32 = 1 << 0;
pub const CAP_FLAG_HDR10_PLUS: u32 = 1 << 1;
pub const CAP_FLAG_DOLBY_VISION: u32 = 1 << 2;

/// Resolves `sdm::CapabilitiesInterface::GetCapability` in O(1) time.
#[inline]
pub fn get_capability(hw_cap_flags: u32, capability: i32, support_out: &mut u8) -> i32 {
    let supported = match capability {
        FeatureCapability_kHDR10Capability => (hw_cap_flags & CAP_FLAG_HDR10) != 0,
        FeatureCapability_kHDR10PlusCapability => (hw_cap_flags & CAP_FLAG_HDR10_PLUS) != 0,
        FeatureCapability_kDolbyVisionCapability => (hw_cap_flags & CAP_FLAG_DOLBY_VISION) != 0,
        _ => {
            *support_out = 0;
            return DisplayError_kErrorNotSupported;
        }
    };
    *support_out = if supported { 1 } else { 0 };
    DisplayError_kErrorNone
}

/// Computes default SM8735/SM8750 capability flags from `HWResourceInfo::has_hdr`.
#[inline]
pub const fn default_caps_from_hw(has_hdr: bool, has_dolby_vision: bool) -> u32 {
    let mut flags = 0u32;
    if has_hdr {
        flags |= CAP_FLAG_HDR10 | CAP_FLAG_HDR10_PLUS;
    }
    if has_hdr && has_dolby_vision {
        flags |= CAP_FLAG_DOLBY_VISION;
    }
    flags
}

#[inline]
pub fn validate_cap_out_ptr(is_null: bool) -> i32 {
    if is_null {
        DisplayError_kErrorParameters
    } else {
        DisplayError_kErrorNone
    }
}
