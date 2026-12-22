// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __DISPLAY_SKU_UTILS_H__
#define __DISPLAY_SKU_UTILS_H__

#include <cstdint>

namespace sdm {

enum class DisplayFeature : uint32_t {
  kHDR10Plus = 0,
  kGCP = 1,
  kGCPDE = 2,
  kAdaptiveHDR = 3,
  kMax = 4,
};

enum class DisplayResolution : uint32_t {
  kHD = 0,
  kFHD = 1,
  kQHD = 2,
  k3K3K = 3,
  k4K4K = 4,
  kMax = 5,
};

class DisplaySkuUtils {
 public:
  struct FuseProperties {
    const char* name = nullptr;
    uint64_t offset = 0;
    uint64_t mask = 0;
    uint32_t shift = 0;
    uint32_t length = 4;  // bytes to read (1..8)
  };

  static DisplaySkuUtils sku_utils_;

  DisplaySkuUtils();

  int GetSocId();
  uint32_t GetMaxPhysicalDisplayCount();
  bool IsXRVariant();
  bool IsFeatureEnabled(DisplayFeature feature);

  bool IsHDR10PlusSupported();
  bool IsGCPSupported();
  bool IsGCPDESupported();
  bool IsAdaptiveHDRSupported();

  uint32_t GetMaxFrameRate(DisplayResolution resolution);
  uint32_t GetFrameRateHD();
  uint32_t GetFrameRateFHD();
  uint32_t GetFrameRateQHD();
  uint32_t GetFrameRate3K3K();
  uint32_t GetFrameRate4K4K();

  bool IsDisplayHWAvailable();
  bool IsGPUHWAvailable();
  void ApplyPipeLimits(unsigned int* max_pipes, unsigned int* max_stages);

  int GetFuseValue(const FuseProperties& fuse, unsigned long* value);
  uint32_t GetFrameRate(const FuseProperties& fuse);

 private:
  int soc_id_ = -1;
  uint32_t max_physical_displays_ = 2;
  uint32_t feature_mask_ = 0;
  uint32_t max_fps_[static_cast<uint32_t>(DisplayResolution::kMax)] = {
      144, 144, 120, 90, 60};
  uint32_t max_pipes_ = 0;
  uint32_t max_stages_ = 0;
  bool is_xr_variant_ = false;
  bool display_hw_available_ = true;
  bool gpu_hw_available_ = true;
};

}  // namespace sdm

#endif  // __DISPLAY_SKU_UTILS_H__
