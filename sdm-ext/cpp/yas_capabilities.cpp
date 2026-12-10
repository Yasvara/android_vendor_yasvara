#include "yas_capabilities.h"

#include "yasvara_sdm_rs.h"

namespace yasvara_sdm {

YasCapabilities::YasCapabilities(const sdm::HWResourceInfo &hw_res_info) {
  hw_cap_flags_ = yas_sdm_default_caps_from_hw(hw_res_info.has_hdr ? 1u : 0u, 0u);
}

sdm::DisplayError YasCapabilities::GetCapability(sdm::FeatureCapability capability, bool *support) {
  if (!support) return sdm::kErrorParameters;
  uint8_t sup = 0;
  int32_t err = yas_sdm_get_capability(hw_cap_flags_, static_cast<int32_t>(capability), &sup);
  if (err == sdm::kErrorNone) {
    *support = (sup != 0);
  }
  return static_cast<sdm::DisplayError>(err);
}

}  // namespace yasvara_sdm
