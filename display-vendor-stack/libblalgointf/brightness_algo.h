// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
// Clean-room C++ + NEON128 Rust rewrite of libBlAlgointf.so (BrightnessAlgo).

#pragma once

#include <utils/RefBase.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct BlLinearRange {
  float min_level = 0.0f;
  float max_level = 0.0f;
  float min_nit = 0.0f;
  float max_nit = 0.0f;
};

struct BlLinearCoeff {
  float k = 1.0f;
  float b = 0.0f;
};

struct BlPowerParam {
  float gamma = 2.0f;
  float peak_nit = 2.0f;
  float scale = 1.0f;
};

class __attribute__((visibility("default"))) BrightnessAlgo : public android::RefBase {
 public:
  explicit BrightnessAlgo(int disp_id);
  ~BrightnessAlgo() override;

  int getRemapBrightness(int level);
  int remapBrightness(int level);
  int getTargetDbv(int brightness);
  int brightness2dbv(int brightness);
  std::string getPanelInfo(int disp_id);
  void ParseRemapBlParams(const std::string& json_path);
  void ParseBlParams(const std::string& json_path);
  void ParsePowerParams(const std::string& json_path);
  void initXYZCalibParam(int disp_id);
  BlPowerParam getPowerParam();
  std::vector<int> stringToIntVector(const std::string& str);
  std::vector<float> stringToFloatVector(const std::string& str);

 private:
  // Exact ABI layout matching proprietary libBlAlgointf.so (sizeof == 0x158)
  // android::RefBase occupies [0x00..0x10)
  int32_t remap_enable_ = 0;                 // 0x10
  int32_t pad14_ = 0;                        // 0x14
  double min_nit_ = 0.0;                     // 0x18
  int32_t min_brightness_ = 0;               // 0x20
  int32_t max_brightness_ = 0;               // 0x24
  int32_t pad28_ = 0;                        // 0x28
  int32_t pad2c_ = 0;                        // 0x2c
  double nit_scale_ = 1.0;                   // 0x30
  int32_t dbv_passthrough_ = 0;              // 0x38
  int32_t max_dbv_ = 0x1fff;                 // 0x3c
  int32_t bl_min_ = 1;                       // 0x40
  int32_t pad44_ = 0;                        // 0x44
  int32_t dbv_mode_ = 1;                     // 0x48
  int32_t dbv_min_ = 16;                     // 0x4c
  int32_t dbv_thr_ = 0x7ff;                  // 0x50
  int32_t bl_thr_ = 0x1fff;                  // 0x54
  int32_t bl_max_ = 0x3fff;                  // 0x58
  int32_t dbv_step_ = 400;                   // 0x5c
  int32_t dbv_div_ = 100;                    // 0x60
  int32_t dbv_zero_mode_ = 0;                // 0x64
  int32_t range_count_ = 4;                  // 0x68
  int32_t pad6c_ = 0;                        // 0x6c
  BlLinearRange* ranges_ = nullptr;          // 0x70
  BlLinearCoeff* coeffs_ = nullptr;          // 0x78
  uint8_t reserved_80_[0x50] = {};           // 0x80..0xd0
  std::vector<float> nit_table_;             // 0xd0..0xe8 (24 B)
  std::vector<int32_t> dbv_table_;           // 0xe8..0x100 (24 B)
  uint8_t reserved_100_[0x48] = {};          // 0x100..0x148
  float power_gamma_ = 2.0f;                 // 0x148
  float power_peak_ = 2.0f;                  // 0x14c
  float calib_scale_ = 1.0f;                 // 0x150
  int32_t pad154_ = 0;                       // 0x154
};

static_assert(sizeof(BrightnessAlgo) == 0x158, "BrightnessAlgo sizeof ABI mismatch");
