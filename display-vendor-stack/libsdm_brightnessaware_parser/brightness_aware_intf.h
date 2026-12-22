// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __BRIGHTNESS_AWARE_INTF_H__
#define __BRIGHTNESS_AWARE_INTF_H__

#include <cstdint>
#include <map>
#include <memory>
#include <string>

#include <private/generic_intf.h>
#include <private/generic_payload.h>

namespace sdm {

constexpr uint32_t kBAGridDim = 17;
constexpr uint32_t kBALutMaxEntries = kBAGridDim * kBAGridDim * kBAGridDim;  // 4913
constexpr int32_t kBADefaultInterval = 5;

enum class BrightnessAwareParams : int32_t {
  kGetInterval = 1,
};

enum class BrightnessAwareOps : int32_t {
  kProcessConfig = 0,
};

struct BrightnessAwareLutEntry {
  uint32_t in_r = 0;
  uint32_t in_g = 0;
  uint32_t in_b = 0;
  uint32_t out_r = 0;
  uint32_t out_g = 0;
  uint32_t out_b = 0;
};
static_assert(sizeof(BrightnessAwareLutEntry) == 24, "LUT entry size mismatch");

struct BrightnessAwareLutData {
  uint64_t reserved = 0;
  uint32_t is_uniform = 0;
  uint32_t num_entries = 0;
  BrightnessAwareLutEntry entries[kBALutMaxEntries]{};
};
static_assert(sizeof(BrightnessAwareLutData) == 0x1cca8, "BrightnessAwareLutData ABI mismatch");

struct BrightnessAwareInputPayload {
  uint32_t reserved_0 = 0;
  int32_t color_primary = 0;
  int32_t gamma_transfer = 0;
  uint32_t render_intent = 0;
  uint8_t reserved_rest[24]{};
};
static_assert(sizeof(BrightnessAwareInputPayload) == 0x28, "Input payload ABI mismatch");

struct BrightnessAwareOutputPayload {
  uint64_t reserved = 0;
  std::map<uint32_t, BrightnessAwareLutData> lut_map;
};
static_assert(sizeof(BrightnessAwareOutputPayload) == 0x20, "Output payload ABI mismatch");

struct BrightnessAwareMode {
  std::string mode_name;
  int32_t color_primary = 0;
  int32_t gamma_transfer = 0;
  uint32_t render_intent = 0;
  std::string render_intent_name;
  std::map<uint32_t, BrightnessAwareLutData> lut_map;
};
static_assert(sizeof(BrightnessAwareMode) == 0x58, "BrightnessAwareMode ABI mismatch");

using BrightnessAwareParserIntf =
    GenericIntf<BrightnessAwareParams, BrightnessAwareOps, GenericPayload>;

class BrightnessAwareFactoryIntf {
 public:
  virtual ~BrightnessAwareFactoryIntf() = default;
  virtual std::unique_ptr<BrightnessAwareParserIntf> CreateBrightnessAwareParser(
      std::string panel_name) = 0;
};

}  // namespace sdm

extern "C" sdm::BrightnessAwareFactoryIntf* GetBrightnessAwareFactoryIntf();

#endif  // __BRIGHTNESS_AWARE_INTF_H__
