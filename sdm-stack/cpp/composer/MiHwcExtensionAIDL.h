// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <android/binder_ibinder.h>
#include <android/binder_interface_utils.h>

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "sdm_display_intf_settings.h"

// Exact ABI declarations matching prebuilt vendor.xiaomi.hardware.display.mihwcextension-V1-ndk.so
// (verified against Ghidra vtable slots 6..17 and onTransact transactions 1..9).
namespace aidl::vendor::xiaomi::hardware::display::mihwcextension {

enum class QsyncMode : int32_t {
  NONE = 0,
  WAIT_FOR_FENCES_ONE_FRAME = 1,
  WAIT_FOR_FENCES_EACH_FRAME = 2,
  WAIT_FOR_COMMIT_EACH_FRAME = 3,
};

enum class FeatureId : int32_t {
  MI_MAFR = 1,
  MI_FP_DETECT_STATE = 2,
  MI_FULL_SCREEN_AOD_FLAG = 3,
  MI_SUPER_WALLPAPER_AOD_FLAG = 4,
};

class IMiHwcExtensionCallback;

class IMiHwcExtension : public ::ndk::ICInterface {
 public:
  static const char *descriptor;
  IMiHwcExtension();
  ~IMiHwcExtension() override;

  // Vtable slots 6..14 (exact ABI order)
  virtual ::ndk::ScopedAStatus setQsyncMode(int32_t in_display, QsyncMode in_mode) = 0;
  virtual ::ndk::ScopedAStatus setPanelBrightness(int32_t in_display, int32_t in_level) = 0;
  virtual ::ndk::ScopedAStatus getPanelBrightness(int32_t in_display, int32_t *_aidl_return) = 0;
  virtual ::ndk::ScopedAStatus notifyVirtualDisplayStatusToHwc(int32_t in_status) = 0;
  virtual ::ndk::ScopedAStatus hwcExtensionSetFeature(int32_t in_display, FeatureId in_featureId,
                                                      int32_t in_featureValue) = 0;
  virtual ::ndk::ScopedAStatus notifyLayerFlagToHwc(int32_t in_flag) = 0;
  virtual ::ndk::ScopedAStatus registerCallback(
      const std::shared_ptr<IMiHwcExtensionCallback> &in_callback, int32_t *_aidl_return) = 0;
  virtual ::ndk::ScopedAStatus execMiCommands(int32_t in_display, int64_t in_cmd,
                                              const std::vector<int64_t> &in_params,
                                              int32_t *_aidl_return) = 0;
  virtual ::ndk::ScopedAStatus sendMVInfo(int32_t in_display,
                                          const std::vector<float> &in_mvInfo) = 0;
  virtual ::ndk::ScopedAStatus getInterfaceVersion(int32_t *_aidl_return) = 0;
  virtual ::ndk::ScopedAStatus getInterfaceHash(std::string *_aidl_return) = 0;
};

class BnMiHwcExtension : public ::ndk::BnCInterface<IMiHwcExtension> {
 public:
  BnMiHwcExtension();
  ~BnMiHwcExtension() override;
  ::ndk::ScopedAStatus getInterfaceVersion(int32_t *_aidl_return) final;
  ::ndk::ScopedAStatus getInterfaceHash(std::string *_aidl_return) final;

 protected:
  ::ndk::SpAIBinder createBinder() override;
};

class MiHwcExtensionAIDL : public BnMiHwcExtension {
 public:
  MiHwcExtensionAIDL();
  ~MiHwcExtensionAIDL() override = default;

  ::ndk::ScopedAStatus setQsyncMode(int32_t in_display, QsyncMode in_mode) override;
  ::ndk::ScopedAStatus setPanelBrightness(int32_t in_display, int32_t in_level) override;
  ::ndk::ScopedAStatus getPanelBrightness(int32_t in_display, int32_t *_aidl_return) override;
  ::ndk::ScopedAStatus notifyVirtualDisplayStatusToHwc(int32_t in_status) override;
  ::ndk::ScopedAStatus hwcExtensionSetFeature(int32_t in_display, FeatureId in_featureId,
                                              int32_t in_featureValue) override;
  ::ndk::ScopedAStatus notifyLayerFlagToHwc(int32_t in_flag) override;
  ::ndk::ScopedAStatus registerCallback(
      const std::shared_ptr<IMiHwcExtensionCallback> &in_callback, int32_t *_aidl_return) override;
  ::ndk::ScopedAStatus execMiCommands(int32_t in_display, int64_t in_cmd,
                                      const std::vector<int64_t> &in_params,
                                      int32_t *_aidl_return) override;
  ::ndk::ScopedAStatus sendMVInfo(int32_t in_display,
                                  const std::vector<float> &in_mvInfo) override;

 protected:
  ::ndk::SpAIBinder createBinder() override;

 private:
  std::shared_ptr<sdm::SDMDisplaySettingsIntf> settings_intf_;
  std::mutex cb_mutex_;
  std::unordered_map<uint64_t, std::shared_ptr<IMiHwcExtensionCallback>> callbacks_;
  uint64_t next_cb_id_ = 0;
};

}  // namespace aidl::vendor::xiaomi::hardware::display::mihwcextension
