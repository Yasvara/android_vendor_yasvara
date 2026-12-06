// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Compile-time ABI lock against prebuilt Xiaomi SM8735 `/vendor/lib64/libsdedrm.so`
// (every size, offset, and enum value verified via Ghidra + llvm-objdump).

#ifndef YASVARA_SDE_DRM_ABI_CHECK_HPP_
#define YASVARA_SDE_DRM_ABI_CHECK_HPP_

#include <cstddef>
#include <utility>

#include "drm_interface.h"
#include "drm_property.h"

namespace sde_drm {

// Struct sizes & critical offsets (prebuilt Xiaomi libsdedrm.so ARM64)
static_assert(sizeof(DRMSubModeInfo) == 0x30, "DRMSubModeInfo size mismatch");
static_assert(offsetof(DRMSubModeInfo, pixel_clk_khz) == 0x28, "DRMSubModeInfo::pixel_clk_khz");
static_assert(offsetof(DRMSubModeInfo, bpp_mode) == 0x2c, "DRMSubModeInfo::bpp_mode");

static_assert(sizeof(DRMModeInfo) == 0x100, "DRMModeInfo size mismatch");
static_assert(offsetof(DRMModeInfo, vhm_support) == 0xe8, "DRMModeInfo::vhm_support");
static_assert(offsetof(DRMModeInfo, ddic_mode) == 0xec, "DRMModeInfo::ddic_mode");
static_assert(offsetof(DRMModeInfo, timing_refresh_rate) == 0xf0, "DRMModeInfo::timing_refresh_rate");
static_assert(offsetof(DRMModeInfo, sf_refresh_rate) == 0xf4, "DRMModeInfo::sf_refresh_rate");
static_assert(offsetof(DRMModeInfo, ddic_min_refresh_rate) == 0xf8,
              "DRMModeInfo::ddic_min_refresh_rate");

static_assert(sizeof(DRMConnectorInfo) == 0x120, "DRMConnectorInfo size mismatch");
static_assert(offsetof(DRMConnectorInfo, is_connected) == 0xb1, "DRMConnectorInfo::is_connected");
static_assert(offsetof(DRMConnectorInfo, is_reserved) == 0xf8, "DRMConnectorInfo::is_reserved");
static_assert(offsetof(DRMConnectorInfo, backlight_type) == 0x100,
              "DRMConnectorInfo::backlight_type");
static_assert(offsetof(DRMConnectorInfo, dms_type) == 0x11c, "DRMConnectorInfo::dms_type");

static_assert(sizeof(DRMCrtcInfo) == 0x138, "DRMCrtcInfo size mismatch");
static_assert(offsetof(DRMCrtcInfo, comp_ratio_rt_map) == 0x58, "DRMCrtcInfo::comp_ratio_rt_map");
static_assert(offsetof(DRMCrtcInfo, line_width_limits) == 0xd8, "DRMCrtcInfo::line_width_limits");
static_assert(offsetof(DRMCrtcInfo, ai_scaler_count) == 0x130, "DRMCrtcInfo::ai_scaler_count");

static_assert(sizeof(DRMPlaneTypeInfo) == 0xe0, "DRMPlaneTypeInfo size mismatch");
static_assert(sizeof(std::pair<uint32_t, DRMPlaneTypeInfo>) == 0xe8, "DRMPlanesInfo elem size");

static_assert(sizeof(DRMPanelFeatureInfo) == 0x20, "DRMPanelFeatureInfo size mismatch");
static_assert(sizeof(DRMDppsFeatureInfo) == 0x18, "DRMDppsFeatureInfo size mismatch");
static_assert(sizeof(DRMDisplayToken) == 0x14, "DRMDisplayToken size mismatch");

// DRMOps enum ABI lock (passed by prebuilt libsdmdal.so to DRMAtomicReq::Perform)
static_assert(static_cast<int>(DRMOps::CRTC_SET_ACTIVE) == 0x25, "CRTC_SET_ACTIVE");
static_assert(static_cast<int>(DRMOps::CRTC_SET_UBWC_CLK) == 0x3e, "CRTC_SET_UBWC_CLK");
static_assert(static_cast<int>(DRMOps::CONNECTOR_GET_RETIRE_FENCE) == 0x3f,
              "CONNECTOR_GET_RETIRE_FENCE");
static_assert(static_cast<int>(DRMOps::CONNECTOR_WB_USAGE_TYPE) == 0x5c, "CONNECTOR_WB_USAGE_TYPE");
static_assert(static_cast<int>(DRMOps::CONNECTOR_WCM_MODE) == 0x5d, "CONNECTOR_WCM_MODE");
static_assert(static_cast<int>(DRMOps::CONNECTOR_SET_CACHE_STATE) == 0x5e,
              "CONNECTOR_SET_CACHE_STATE");
static_assert(static_cast<int>(DRMOps::CONNECTOR_SET_EPT) == 0x5f, "CONNECTOR_SET_EPT");
static_assert(static_cast<int>(DRMOps::CONNECTOR_SET_BPP_MODE) == 0x60, "CONNECTOR_SET_BPP_MODE");
static_assert(static_cast<int>(DRMOps::CONNECTOR_SET_AVR_STEP_STATE) == 0x61,
              "CONNECTOR_SET_AVR_STEP_STATE");
static_assert(static_cast<int>(DRMOps::CONNECTOR_SET_FRAME_INTERVAL) == 0x62,
              "CONNECTOR_SET_FRAME_INTERVAL");
static_assert(static_cast<int>(DRMOps::CONNECTOR_SET_USECASE_IDX) == 0x63,
              "CONNECTOR_SET_USECASE_IDX");
static_assert(static_cast<int>(DRMOps::CONNECTOR_SET_BRIGHTNESS) == 0x64,
              "CONNECTOR_SET_BRIGHTNESS");
static_assert(static_cast<int>(DRMOps::CONNECTOR_SET_MAFR_STATE) == 0x65,
              "CONNECTOR_SET_MAFR_STATE");
static_assert(static_cast<int>(DRMOps::CONNECTOR_SET_EMV_INFO) == 0x66, "CONNECTOR_SET_EMV_INFO");

// DRMProperty enum ABI lock (matches rust/src/prop_name.rs)
static_assert(static_cast<int>(DRMProperty::ROT_FB_ID) == 0x5a, "ROT_FB_ID");
static_assert(static_cast<int>(DRMProperty::WB_USAGE_TYPE) == 0xa1, "WB_USAGE_TYPE");
static_assert(static_cast<int>(DRMProperty::WCM_MODE) == 0xa2, "WCM_MODE");
static_assert(static_cast<int>(DRMProperty::SDE_SSPP_FP16_IGC_V1) == 0xa3, "SDE_SSPP_FP16_IGC_V1");
static_assert(static_cast<int>(DRMProperty::EPT) == 0xae, "EPT");
static_assert(static_cast<int>(DRMProperty::AIQE_ABC_V1) == 0xbc, "AIQE_ABC_V1");
static_assert(static_cast<int>(DRMProperty::BRIGHTNESS) == 0xc0, "BRIGHTNESS");
static_assert(static_cast<int>(DRMProperty::MI_MODE_INFO) == 0xc1, "MI_MODE_INFO");
static_assert(static_cast<int>(DRMProperty::MI_MAFR_INFO) == 0xc2, "MI_MAFR_INFO");
static_assert(static_cast<int>(DRMProperty::MI_EMV_INFO) == 0xc3, "MI_EMV_INFO");
static_assert(static_cast<int>(DRMProperty::MAX) == 0xc4, "DRMProperty::MAX");

static_assert(kDRMPanelFeatureMax == 22, "kDRMPanelFeatureMax");
static_assert(kDppsFeaturesMax == 30, "kDppsFeaturesMax");

}  // namespace sde_drm

#endif  // YASVARA_SDE_DRM_ABI_CHECK_HPP_
