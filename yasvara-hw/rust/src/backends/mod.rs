// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pluggable SoC hardware offload backend traits (network, NPU, GPU compute).

pub mod qcom;

/// Network data-path hardware offload backend (e.g. IPA/RMNET QMAPv5).
pub trait NetOffloadBackend {
    /// Human-readable backend name.
    fn name(&self) -> &'static str;
    /// Parent mux network interface name (e.g. `"rmnet_ipa0"`).
    fn parent_iface(&self) -> &'static str;
    /// Virtual data interface prefix (e.g. `"rmnet_data"` or `"datarmnet"`).
    fn data_iface_prefix(&self) -> &'static str;
    /// Returns QMAPv5 / offload feature flags for the requested checksum configuration.
    fn qmap_flags(&self, ul_checksum_offload: bool) -> u32;
    /// Probes whether this network offload backend is present on the running device.
    fn probe_available(&self) -> bool;
}

/// NPU / DSP acceleration backend (e.g. Hexagon CDSP via FastRPC).
pub trait NpuBackend {
    /// Human-readable backend name.
    fn name(&self) -> &'static str;
    /// Primary kernel device node path (e.g. `"/dev/fastrpc-cdsp"`).
    fn device_node(&self) -> &'static str;
    /// Probes whether the NPU device node is accessible on the running device.
    fn probe_available(&self) -> bool;
}

/// GPU compute / graphics interop backend (e.g. Adreno Vulkan + AHardwareBuffer).
pub trait GpuComputeBackend {
    /// Human-readable backend name.
    fn name(&self) -> &'static str;
    /// Kernel GPU device node path (e.g. `"/dev/kgsl-3d0"`).
    fn device_node(&self) -> &'static str;
    /// Expected Vulkan ICD library path on Android vendor partition.
    fn vulkan_icd_path(&self) -> &'static str;
    /// Whether the backend supports zero-copy Android Hardware Buffer (AHB) import.
    fn supports_ahb_import(&self) -> bool;
    /// Probes whether the GPU compute backend is present on the running device.
    fn probe_available(&self) -> bool;
}

/// Probes whether a NUL-terminated filesystem path exists (`access(path, F_OK) == 0`).
#[inline]
pub(crate) fn path_exists_cstr(path_nul: &[u8]) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use core::ffi::{c_char, c_int};
        const F_OK: c_int = 0;
        extern "C" {
            fn access(pathname: *const c_char, mode: c_int) -> c_int;
        }
        if path_nul.last() != Some(&0) {
            return false;
        }
        // SAFETY: `path_nul` is NUL-terminated and valid for the duration of `access`.
        unsafe { access(path_nul.as_ptr().cast::<c_char>(), F_OK) == 0 }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = path_nul;
        false
    }
}
