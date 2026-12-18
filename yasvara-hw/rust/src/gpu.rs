// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! SoC-agnostic GPU vendor and Vulkan/AHardwareBuffer capability descriptor.
//!
//! Probes runtime Vulkan device extension lists for Qualcomm tile/render-pass
//! optimizations and Android Hardware Buffer zero-copy support, falling back
//! cleanly to portable Vulkan paths when vendor or AHB extensions are absent.

/// Vulkan extension name constants for runtime probing.
pub const VK_QCOM_RENDER_PASS_TRANSFORM: &str = "VK_QCOM_render_pass_transform";
pub const VK_QCOM_RENDER_PASS_STORE_OPS: &str = "VK_QCOM_render_pass_store_ops";
pub const VK_QCOM_RENDER_PASS_SHADER_RESOLVE: &str = "VK_QCOM_render_pass_shader_resolve";
pub const VK_QCOM_TILE_PROPERTIES: &str = "VK_QCOM_tile_properties";
pub const VK_QCOM_TILE_SHADING: &str = "VK_QCOM_tile_shading";
pub const VK_QCOM_TILE_MEMORY_HEAP: &str = "VK_QCOM_tile_memory_heap";
pub const VK_QCOM_FRAGMENT_DENSITY_MAP_OFFSET: &str = "VK_QCOM_fragment_density_map_offset";
pub const VK_ANDROID_EXTERNAL_MEMORY_AHB: &str =
    "VK_ANDROID_external_memory_android_hardware_buffer";

/// Standard PCI/Khronos GPU vendor IDs.
pub const PCI_VENDOR_QUALCOMM: u32 = 0x5143;
pub const PCI_VENDOR_ARM: u32 = 0x13B5;
pub const PCI_VENDOR_IMAGINATION: u32 = 0x1010;
pub const PCI_VENDOR_NVIDIA: u32 = 0x10DE;
pub const PCI_VENDOR_AMD: u32 = 0x1002;
pub const PCI_VENDOR_INTEL: u32 = 0x8086;

/// SoC-agnostic GPU hardware vendor identifier (C-ABI compatible).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GpuVendor {
    #[default]
    Unknown = 0,
    Qualcomm = 1,
    Arm = 2,
    Imagination = 3,
    Nvidia = 4,
    Amd = 5,
    Intel = 6,
}

impl GpuVendor {
    /// Maps a Khronos/PCI `VkPhysicalDeviceProperties::vendorID` to [`GpuVendor`].
    #[inline]
    pub const fn from_vendor_id(vendor_id: u32) -> Self {
        match vendor_id {
            PCI_VENDOR_QUALCOMM => Self::Qualcomm,
            PCI_VENDOR_ARM => Self::Arm,
            PCI_VENDOR_IMAGINATION => Self::Imagination,
            PCI_VENDOR_NVIDIA => Self::Nvidia,
            PCI_VENDOR_AMD => Self::Amd,
            PCI_VENDOR_INTEL => Self::Intel,
            _ => Self::Unknown,
        }
    }

    /// Returns a static lowercase vendor name.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Qualcomm => "qualcomm",
            Self::Arm => "arm",
            Self::Imagination => "imagination",
            Self::Nvidia => "nvidia",
            Self::Amd => "amd",
            Self::Intel => "intel",
        }
    }
}

/// Qualcomm Vulkan extension & Android Hardware Buffer flags (C-ABI compatible).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QcomExtensionFlags {
    pub render_pass_transform: bool,
    pub render_pass_store_ops: bool,
    pub render_pass_shader_resolve: bool,
    pub tile_properties: bool,
    pub tile_shading: bool,
    pub tile_memory_heap: bool,
    pub fragment_density_map_offset: bool,
    pub android_external_memory_ahb: bool,
}

impl QcomExtensionFlags {
    /// Returns `true` if any Qualcomm tile or render-pass optimization extension is present.
    #[inline]
    pub const fn has_tile_ops(self) -> bool {
        self.render_pass_transform
            || self.render_pass_store_ops
            || self.render_pass_shader_resolve
            || self.tile_properties
            || self.tile_shading
            || self.tile_memory_heap
    }

    /// Returns `true` if any `VK_QCOM_*` extension is present.
    #[inline]
    pub const fn has_any_qcom(self) -> bool {
        self.has_tile_ops() || self.fragment_density_map_offset
    }

    /// Packs extension flags into a compact bitmask.
    #[inline]
    pub const fn to_bitmask(self) -> u32 {
        let mut bits = 0u32;
        if self.render_pass_transform {
            bits |= 1 << 0;
        }
        if self.render_pass_store_ops {
            bits |= 1 << 1;
        }
        if self.render_pass_shader_resolve {
            bits |= 1 << 2;
        }
        if self.tile_properties {
            bits |= 1 << 3;
        }
        if self.tile_shading {
            bits |= 1 << 4;
        }
        if self.tile_memory_heap {
            bits |= 1 << 5;
        }
        if self.fragment_density_map_offset {
            bits |= 1 << 6;
        }
        if self.android_external_memory_ahb {
            bits |= 1 << 7;
        }
        bits
    }

    /// Unpacks extension flags from a bitmask produced by [`Self::to_bitmask`].
    #[inline]
    pub const fn from_bitmask(bits: u32) -> Self {
        Self {
            render_pass_transform: (bits & (1 << 0)) != 0,
            render_pass_store_ops: (bits & (1 << 1)) != 0,
            render_pass_shader_resolve: (bits & (1 << 2)) != 0,
            tile_properties: (bits & (1 << 3)) != 0,
            tile_shading: (bits & (1 << 4)) != 0,
            tile_memory_heap: (bits & (1 << 5)) != 0,
            fragment_density_map_offset: (bits & (1 << 6)) != 0,
            android_external_memory_ahb: (bits & (1 << 7)) != 0,
        }
    }

    /// Updates the matching flag for a single Vulkan extension name.
    #[inline]
    pub fn record_extension(&mut self, ext: &str) {
        match ext {
            VK_QCOM_RENDER_PASS_TRANSFORM => self.render_pass_transform = true,
            VK_QCOM_RENDER_PASS_STORE_OPS => self.render_pass_store_ops = true,
            VK_QCOM_RENDER_PASS_SHADER_RESOLVE => self.render_pass_shader_resolve = true,
            VK_QCOM_TILE_PROPERTIES => self.tile_properties = true,
            VK_QCOM_TILE_SHADING => self.tile_shading = true,
            VK_QCOM_TILE_MEMORY_HEAP => self.tile_memory_heap = true,
            VK_QCOM_FRAGMENT_DENSITY_MAP_OFFSET => self.fragment_density_map_offset = true,
            VK_ANDROID_EXTERNAL_MEMORY_AHB => self.android_external_memory_ahb = true,
            _ => {}
        }
    }
}

/// Runtime GPU capability descriptor (C-ABI compatible with `yasvara_hw_gpu_caps_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpuCaps {
    pub vendor: GpuVendor,
    pub qcom_exts: QcomExtensionFlags,
    pub qcom_tile_ops: bool,
    pub ahb_zerocopy: bool,
    pub portable_fallback: bool,
}

impl Default for GpuCaps {
    #[inline]
    fn default() -> Self {
        Self::portable_default()
    }
}

impl GpuCaps {
    /// Returns a portable fallback descriptor with all vendor-specific and AHB flags disabled.
    #[inline]
    pub const fn portable_default() -> Self {
        Self {
            vendor: GpuVendor::Unknown,
            qcom_exts: QcomExtensionFlags {
                render_pass_transform: false,
                render_pass_store_ops: false,
                render_pass_shader_resolve: false,
                tile_properties: false,
                tile_shading: false,
                tile_memory_heap: false,
                fragment_density_map_offset: false,
                android_external_memory_ahb: false,
            },
            qcom_tile_ops: false,
            ahb_zerocopy: false,
            portable_fallback: true,
        }
    }

    /// Builds [`GpuCaps`] from an explicit [`GpuVendor`] and probed extension flags.
    #[inline]
    pub const fn from_parts(vendor: GpuVendor, qcom_exts: QcomExtensionFlags) -> Self {
        let qcom_tile_ops = qcom_exts.has_tile_ops();
        let ahb_zerocopy = qcom_exts.android_external_memory_ahb;
        let portable_fallback = !qcom_tile_ops || !ahb_zerocopy;
        Self {
            vendor,
            qcom_exts,
            qcom_tile_ops,
            ahb_zerocopy,
            portable_fallback,
        }
    }

    /// Returns `true` if Qualcomm tile/render-pass optimizations are supported.
    #[inline]
    pub const fn has_qcom_tile_ops(self) -> bool {
        self.qcom_tile_ops
    }

    /// Returns `true` if zero-copy `AHardwareBuffer` import/export is supported.
    #[inline]
    pub const fn ahb_zerocopy_supported(self) -> bool {
        self.ahb_zerocopy
    }
}

/// Probes a runtime slice of Vulkan device extension names and returns [`GpuCaps`].
///
/// Infers `GpuVendor::Qualcomm` when any `VK_QCOM_*` extension is present, and
/// sets `portable_fallback` whenever `VK_QCOM_*` tile ops or `AHardwareBuffer`
/// zero-copy support are absent.
pub fn probe_vk_extensions(exts: &[&str]) -> GpuCaps {
    let mut flags = QcomExtensionFlags::default();
    let mut saw_arm_ext = false;

    for &ext in exts {
        flags.record_extension(ext);
        if ext.starts_with("VK_ARM_") {
            saw_arm_ext = true;
        }
    }

    let vendor = if flags.has_any_qcom() {
        GpuVendor::Qualcomm
    } else if saw_arm_ext {
        GpuVendor::Arm
    } else {
        GpuVendor::Unknown
    };

    GpuCaps::from_parts(vendor, flags)
}

/// Probes Vulkan device extensions with an explicit [`GpuVendor`] (e.g. from `vendorID`).
pub fn probe_vk_extensions_with_vendor(vendor: GpuVendor, exts: &[&str]) -> GpuCaps {
    let mut flags = QcomExtensionFlags::default();
    for &ext in exts {
        flags.record_extension(ext);
    }
    GpuCaps::from_parts(vendor, flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_full_qcom_and_ahb_extensions() {
        let exts = [
            "VK_KHR_swapchain",
            VK_QCOM_RENDER_PASS_TRANSFORM,
            VK_QCOM_RENDER_PASS_STORE_OPS,
            VK_QCOM_RENDER_PASS_SHADER_RESOLVE,
            VK_QCOM_TILE_PROPERTIES,
            VK_QCOM_TILE_SHADING,
            VK_QCOM_TILE_MEMORY_HEAP,
            VK_QCOM_FRAGMENT_DENSITY_MAP_OFFSET,
            VK_ANDROID_EXTERNAL_MEMORY_AHB,
        ];

        let caps = probe_vk_extensions(&exts);
        assert_eq!(caps.vendor, GpuVendor::Qualcomm);
        assert!(caps.has_qcom_tile_ops());
        assert!(caps.ahb_zerocopy_supported());
        assert!(!caps.portable_fallback);
        assert_eq!(caps.qcom_exts.to_bitmask(), 0xFF);
        assert_eq!(QcomExtensionFlags::from_bitmask(0xFF), caps.qcom_exts);
    }

    #[test]
    fn probe_portable_fallback_when_extensions_absent() {
        let empty = probe_vk_extensions(&[]);
        assert_eq!(empty, GpuCaps::portable_default());
        assert_eq!(empty.vendor, GpuVendor::Unknown);
        assert!(!empty.has_qcom_tile_ops());
        assert!(!empty.ahb_zerocopy_supported());
        assert!(empty.portable_fallback);

        let non_qcom = probe_vk_extensions(&["VK_KHR_swapchain", "VK_ARM_shader_core_builtins"]);
        assert_eq!(non_qcom.vendor, GpuVendor::Arm);
        assert!(!non_qcom.has_qcom_tile_ops());
        assert!(!non_qcom.ahb_zerocopy_supported());
        assert!(non_qcom.portable_fallback);
    }

    #[test]
    fn probe_ahb_without_qcom_uses_portable_tile_fallback() {
        let caps = probe_vk_extensions(&[VK_ANDROID_EXTERNAL_MEMORY_AHB]);
        assert_eq!(caps.vendor, GpuVendor::Unknown);
        assert!(!caps.has_qcom_tile_ops());
        assert!(caps.ahb_zerocopy_supported());
        assert!(caps.portable_fallback);
    }

    #[test]
    fn probe_with_explicit_vendor_id() {
        assert_eq!(GpuVendor::from_vendor_id(PCI_VENDOR_QUALCOMM), GpuVendor::Qualcomm);
        assert_eq!(GpuVendor::from_vendor_id(PCI_VENDOR_ARM), GpuVendor::Arm);
        assert_eq!(GpuVendor::from_vendor_id(0xFFFF), GpuVendor::Unknown);

        let caps = probe_vk_extensions_with_vendor(
            GpuVendor::Qualcomm,
            &[VK_QCOM_TILE_PROPERTIES],
        );
        assert_eq!(caps.vendor, GpuVendor::Qualcomm);
        assert!(caps.has_qcom_tile_ops());
        assert!(!caps.ahb_zerocopy_supported());
        assert!(caps.portable_fallback);
    }
}
