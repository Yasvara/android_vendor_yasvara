#pragma once

#include <private/extension_interface.h>
#include <stdint.h>

namespace yasvara_sdm {

// 100% open-source `#![no_std]` Rust-backed replacement for Qualcomm `sdm::CapabilitiesImpl`.
// Zero `dlopen`, zero heap alloc, O(1) bitmask capability lookup.
class YasCapabilities final : public sdm::CapabilitiesInterface {
 public:
  explicit YasCapabilities(const sdm::HWResourceInfo &hw_res_info);
  ~YasCapabilities() override = default;

  sdm::DisplayError Init() override { return sdm::kErrorNone; }
  sdm::DisplayError GetCapability(sdm::FeatureCapability capability, bool *support) override;
  sdm::DisplayError Deinit() override { return sdm::kErrorNone; }

 private:
  uint32_t hw_cap_flags_ = 0;
};

}  // namespace yasvara_sdm
