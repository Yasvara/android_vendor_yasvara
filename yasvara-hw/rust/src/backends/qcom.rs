// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Qualcomm Snapdragon hardware offload backend implementations (SoC-agnostic across QCOM platforms).

use super::{path_exists_cstr, GpuComputeBackend, NetOffloadBackend, NpuBackend};

/// Default Qualcomm IPA RMNET parent interface.
pub const RMNET_PARENT_IFACE: &str = "rmnet_ipa0";
/// Default Qualcomm RMNET virtual data interface prefix.
pub const RMNET_DATA_PREFIX: &str = "rmnet_data";
/// Alternate Qualcomm datarmnet interface prefix used by newer RMNET drivers.
pub const DATARMNET_PREFIX: &str = "datarmnet";

/// QMAPv5 flags with both DL + UL checksum offload and aggregation enabled.
pub const QMAP_V5_FLAGS_FULL_OFFLOAD: u32 = 0x8000_0071;
/// QMAPv5 flags with DL checksum offload enabled and UL checksum offload disabled.
pub const QMAP_V5_FLAGS_DL_ONLY: u32 = 0x8000_0061;

/// Qualcomm Hexagon CDSP FastRPC device node.
pub const FASTRPC_CDSP_NODE: &str = "/dev/fastrpc-cdsp";
/// Qualcomm Hexagon CDSP secure FastRPC device node.
pub const FASTRPC_CDSP_SECURE_NODE: &str = "/dev/fastrpc-cdsp-secure";

/// Qualcomm Adreno KGSL kernel device node.
pub const KGSL_3D0_NODE: &str = "/dev/kgsl-3d0";
/// Qualcomm Adreno Vulkan ICD vendor library path.
pub const ADRENO_VULKAN_ICD: &str = "/vendor/lib64/hw/vulkan.adreno.so";

const RMNET_SYSFS_PATH: &[u8] = b"/sys/class/net/rmnet_ipa0\0";
const FASTRPC_CDSP_PATH: &[u8] = b"/dev/fastrpc-cdsp\0";
const KGSL_3D0_PATH: &[u8] = b"/dev/kgsl-3d0\0";
const ADRENO_VULKAN_ICD_PATH: &[u8] = b"/vendor/lib64/hw/vulkan.adreno.so\0";

/// Qualcomm IPA / RMNET QMAPv5 network offload backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct QcomNetOffload {
    /// When `true`, uses `"datarmnet"` instead of `"rmnet_data"` as data interface prefix.
    pub use_datarmnet_prefix: bool,
}

impl QcomNetOffload {
    #[inline]
    pub const fn new() -> Self {
        Self {
            use_datarmnet_prefix: false,
        }
    }

    #[inline]
    pub const fn with_datarmnet() -> Self {
        Self {
            use_datarmnet_prefix: true,
        }
    }
}

impl NetOffloadBackend for QcomNetOffload {
    #[inline]
    fn name(&self) -> &'static str {
        "qcom-rmnet-ipa"
    }

    #[inline]
    fn parent_iface(&self) -> &'static str {
        RMNET_PARENT_IFACE
    }

    #[inline]
    fn data_iface_prefix(&self) -> &'static str {
        if self.use_datarmnet_prefix {
            DATARMNET_PREFIX
        } else {
            RMNET_DATA_PREFIX
        }
    }

    #[inline]
    fn qmap_flags(&self, ul_checksum_offload: bool) -> u32 {
        if ul_checksum_offload {
            QMAP_V5_FLAGS_FULL_OFFLOAD
        } else {
            QMAP_V5_FLAGS_DL_ONLY
        }
    }

    #[inline]
    fn probe_available(&self) -> bool {
        path_exists_cstr(RMNET_SYSFS_PATH)
    }
}

/// Qualcomm Hexagon CDSP NPU backend (`/dev/fastrpc-cdsp`).
#[derive(Debug, Clone, Copy, Default)]
pub struct QcomHexagonNpu;

impl NpuBackend for QcomHexagonNpu {
    #[inline]
    fn name(&self) -> &'static str {
        "qcom-hexagon-cdsp"
    }

    #[inline]
    fn device_node(&self) -> &'static str {
        FASTRPC_CDSP_NODE
    }

    #[inline]
    fn probe_available(&self) -> bool {
        path_exists_cstr(FASTRPC_CDSP_PATH)
    }
}

/// Qualcomm Adreno GPU compute / Vulkan + AHardwareBuffer backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct QcomAdrenoGpu;

impl QcomAdrenoGpu {
    /// Probes whether the Adreno Vulkan ICD shared library is present on `/vendor`.
    #[inline]
    pub fn probe_vulkan_icd(&self) -> bool {
        path_exists_cstr(ADRENO_VULKAN_ICD_PATH)
    }
}

impl GpuComputeBackend for QcomAdrenoGpu {
    #[inline]
    fn name(&self) -> &'static str {
        "qcom-adreno-vulkan"
    }

    #[inline]
    fn device_node(&self) -> &'static str {
        KGSL_3D0_NODE
    }

    #[inline]
    fn vulkan_icd_path(&self) -> &'static str {
        ADRENO_VULKAN_ICD
    }

    #[inline]
    fn supports_ahb_import(&self) -> bool {
        true
    }

    #[inline]
    fn probe_available(&self) -> bool {
        path_exists_cstr(KGSL_3D0_PATH) && self.probe_vulkan_icd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qcom_net_offload_constants_and_flags() {
        let rmnet = QcomNetOffload::new();
        assert_eq!(rmnet.name(), "qcom-rmnet-ipa");
        assert_eq!(rmnet.parent_iface(), "rmnet_ipa0");
        assert_eq!(rmnet.data_iface_prefix(), "rmnet_data");
        assert_eq!(rmnet.qmap_flags(true), 0x8000_0071);
        assert_eq!(rmnet.qmap_flags(false), 0x8000_0061);

        let datarmnet = QcomNetOffload::with_datarmnet();
        assert_eq!(datarmnet.data_iface_prefix(), "datarmnet");
        let _ = rmnet.probe_available();
    }

    #[test]
    fn qcom_npu_and_gpu_metadata() {
        let npu = QcomHexagonNpu;
        assert_eq!(npu.name(), "qcom-hexagon-cdsp");
        assert_eq!(npu.device_node(), "/dev/fastrpc-cdsp");
        let _ = npu.probe_available();

        let gpu = QcomAdrenoGpu;
        assert_eq!(gpu.name(), "qcom-adreno-vulkan");
        assert_eq!(gpu.device_node(), "/dev/kgsl-3d0");
        assert_eq!(gpu.vulkan_icd_path(), "/vendor/lib64/hw/vulkan.adreno.so");
        assert!(gpu.supports_ahb_import());
        let _ = gpu.probe_available();
    }
}
