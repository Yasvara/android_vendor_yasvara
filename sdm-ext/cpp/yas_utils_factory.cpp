// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "yas_utils_factory.h"

#include <utils/debug.h>

#include "yasvara_sdm_rs.h"

namespace yasvara_sdm {

void YasUtilsFactory::CreateSDMPropUtils(const std::vector<sdm::HWResourceInfo> &hw_res_info) {
  YasPropUtilsConfig cfg = {};
  if (!hw_res_info.empty()) {
    const sdm::HWResourceInfo &hw = hw_res_info[0];
    cfg.max_upscale = hw.max_scale_up;
    cfg.max_downscale = hw.max_scale_down;
    cfg.max_pipe_width = hw.max_pipe_width;
    cfg.max_pipe_width_dma = hw.max_pipe_width_dma;
    cfg.max_mixer_width = hw.max_mixer_width;
    cfg.has_inline_rotator =
        (hw.inline_rot_info.inrot_version != sdm::kInlineRotationNone) ? 1u : 0u;
    cfg.has_ubwc = hw.has_ubwc ? 1u : 0u;
  }

  cfg.secondary_max_fetch_layers =
      static_cast<uint8_t>(sdm::Debug::GetSecondaryMaxFetchLayers());

  int prop_val = 0;
  if (sdm::Debug::Get()->GetProperty(DISABLE_DECIMATION_PROP, &prop_val) == sdm::kErrorNone) {
    cfg.disable_decimation = (prop_val == 1) ? 1u : 0u;
  }
  prop_val = 0;
  if (sdm::Debug::Get()->GetProperty("vendor.display.disable_rotator_downscale", &prop_val) == sdm::kErrorNone) {
    cfg.disable_rotator_downscale = (prop_val == 1) ? 1u : 0u;
  }
  prop_val = 0;
  if (sdm::Debug::Get()->GetProperty(ALLOW_TONEMAP_NATIVE, &prop_val) == sdm::kErrorNone) {
    cfg.allow_tonemap_native = (prop_val == 1) ? 1u : 0u;
  }

  yas_sdm_prop_utils_init(&cfg);
}

sdm::UtilsFactoryIntf *GetYasUtilsFactoryIntf() {
  static YasUtilsFactory g_factory;
  return &g_factory;
}

}  // namespace yasvara_sdm
