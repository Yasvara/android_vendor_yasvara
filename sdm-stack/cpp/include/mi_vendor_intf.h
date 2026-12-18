// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Exact ABI-locked forward declarations for Xiaomi proprietary display helper DSOs:
//   - libdfintf.so (DisplayFeatureIntf)
//   - libBlAlgointf.so (BrightnessAlgo)

#include <android/binder_interface_utils.h>
#include <android/hidl/base/1.0/IBase.h>
#include <hidl/HidlSupport.h>
#include <utils/RefBase.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

class DisplayFeatureIntf : public android::hardware::hidl_death_recipient {
 public:
  DisplayFeatureIntf();
  ~DisplayFeatureIntf() override = default;

  void handleDisplayRequest(int disp_id, int cmd, int val);
  void setFeature(int disp_id, int case_id, int mode_id, int cookie);
  void sendMessage(int index, int value, const std::string &cmd);
  void setDisplayFeatureGameMode(int mode);

  void serviceDied(uint64_t cookie,
                   const android::wp<android::hidl::base::V1_0::IBase> &who) override;

 private:
  // Ghidra verified: operator_new(0x68) in libsdmdal/libsdmcore/libsdmclient.
  uint8_t opaque_[0x68 - sizeof(android::hardware::hidl_death_recipient)];
};

static_assert(sizeof(DisplayFeatureIntf) == 0x68, "DisplayFeatureIntf sizeof mismatch");

class BrightnessAlgo : public android::RefBase {
 public:
  explicit BrightnessAlgo(int disp_id);
  ~BrightnessAlgo() override;

  int getRemapBrightness(int level);

 private:
  // Ghidra verified: operator_new(0x158) in MiHwDeviceDrm::MiHwDeviceDrm.
  uint8_t opaque_[0x158 - sizeof(android::RefBase)];
};

static_assert(sizeof(BrightnessAlgo) == 0x158, "BrightnessAlgo sizeof mismatch");

