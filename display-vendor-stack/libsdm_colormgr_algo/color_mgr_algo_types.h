// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __COLOR_MGR_ALGO_TYPES_H__
#define __COLOR_MGR_ALGO_TYPES_H__

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <list>
#include <memory>
#include <utility>
#include <vector>

#include <core/sdm_types.h>
#include <display_color_processing.h>
#include <private/color_params.h>
#include <utils/debug.h>

namespace sdm {

enum ColorMgrAlgoTypes : uint32_t {
  kColorMgrAlgoGamut = 0,
  kColorMgrAlgoIgc = 1,
  kColorMgrAlgoGc = 2,
  kColorMgrAlgoMax = 3,
};

struct ColorMgrAlgoPropPayload {
  ColorMgrAlgoTypes type = kColorMgrAlgoMax;
  uint32_t prop_id = 0;
  uint32_t size = 0;
  void *payload = nullptr;
};

struct ColorMgrAlgoCapEntry {
  ColorMgrAlgoTypes type = kColorMgrAlgoMax;
  uint32_t version = 0;
  uint32_t flags = 0;
};

struct ColorMgrAlgoCaps {
  uint32_t num_caps = 0;
  std::vector<ColorMgrAlgoCapEntry> caps;
};

struct AlgoDataPayload {
  uint32_t version = 0;
  uint32_t in_size = 0;
  const void *in_data = nullptr;
  uint32_t out_size = 0;
  void *out_data = nullptr;
  uint64_t flags = 0;
};

struct ColorMgrAlgoInput {
  ColorMgrAlgoTypes type = kColorMgrAlgoMax;
  uint32_t version = 0;
  uint32_t in_size = 0;
  const void *in_data = nullptr;
  PPFeatureInfo *feature_info = nullptr;
};

class ColorAlgoBase {
 public:
  virtual ~ColorAlgoBase() = default;
  virtual DisplayError Init(uint32_t version) = 0;
  virtual DisplayError SetProp(ColorMgrAlgoPropPayload *payload) = 0;
  virtual DisplayError GetProp(ColorMgrAlgoPropPayload *payload) = 0;
  virtual DisplayError Execute(AlgoDataPayload *payload) = 0;
};

class ColorMgrAlgoIntf {
 public:
  virtual ~ColorMgrAlgoIntf() = default;
  virtual DisplayError Init(std::list<std::pair<ColorMgrAlgoTypes, uint32_t>> algos) = 0;
  virtual DisplayError DeInit() = 0;
  virtual DisplayError SetProp(ColorMgrAlgoPropPayload *payload) = 0;
  virtual DisplayError GetProp(ColorMgrAlgoPropPayload *payload) = 0;
  virtual DisplayError EnumerateCaps(ColorMgrAlgoCaps *caps) = 0;
  virtual DisplayError Execute(ColorMgrAlgoInput *in) = 0;
};

inline bool IsFinitePositive(double v) {
  return std::isfinite(v) && v > 0.0;
}

inline double ClampFinite(double v, double lo, double hi, double fallback) {
  if (!std::isfinite(v)) return fallback;
  if (v < lo) return lo;
  if (v > hi) return hi;
  return v;
}

inline uint32_t ClampToU32(double v, uint32_t max_val) {
  const double clamped = ClampFinite(v, 0.0, static_cast<double>(max_val), 0.0);
  return static_cast<uint32_t>(clamped + 0.5);
}

inline uint32_t ClampChannelToWidth(uint32_t val, uint32_t bit_width) {
  if (bit_width == 0 || bit_width > 31) return 0;
  const uint32_t max_val = (1U << bit_width) - 1U;
  return (val > max_val) ? max_val : val;
}

inline bool IsValidLutBitWidth(uint32_t bit_width) {
  return bit_width >= 8U && bit_width <= 16U;
}

inline bool ValidatePointerAndSize(const void *ptr, uint32_t size, size_t min_size) {
  return ptr != nullptr && static_cast<size_t>(size) >= min_size;
}

}  // namespace sdm

#endif  // __COLOR_MGR_ALGO_TYPES_H__
