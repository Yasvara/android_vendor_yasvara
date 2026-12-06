// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "MiHwcExtensionAIDL.h"

#include <android/binder_ibinder_platform.h>
#include <log/log.h>

#include "cpuhint.h"
#include "sdm_debugger.h"
#include "sdm_factory.h"
#include "yasvara_sdm_stack_rs.h"

namespace aidl::vendor::xiaomi::hardware::display::mihwcextension {

using ::ndk::ScopedAStatus;

MiHwcExtensionAIDL::MiHwcExtensionAIDL() {
  auto *factory = sdm::GetSDMInterfaceFactory();
  if (factory) {
    settings_intf_ = factory->CreateSettingsIntf();
  }
}

::ndk::SpAIBinder MiHwcExtensionAIDL::createBinder() {
  auto binder = BnMiHwcExtension::createBinder();
  if (binder.get() != nullptr) {
    AIBinder_setInheritRt(binder.get(), true);
  }
  return binder;
}

ScopedAStatus MiHwcExtensionAIDL::setQsyncMode(int32_t in_display, QsyncMode in_mode) {
  if (!settings_intf_) {
    return ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
  }
  auto qsync_mode = static_cast<sdm::QSyncMode>(yas_mi_qsync_to_sdm(static_cast<int32_t>(in_mode)));
  auto err = settings_intf_->SetQsyncMode(static_cast<uint64_t>(in_display), qsync_mode);
  if (err != sdm::kErrorNone) {
    ALOGW("%s: failed: %d", __FUNCTION__, err);
    return ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
  }
  return ScopedAStatus::ok();
}

ScopedAStatus MiHwcExtensionAIDL::setPanelBrightness(int32_t /*in_display*/, int32_t in_level) {
  float b = -1.0f;
  if (!yas_mi_brightness_to_float(in_level, &b)) {
    ALOGW("%s: Invalid panel brightness level :%d", __FUNCTION__, in_level);
    return ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
  }
  if (settings_intf_) {
    settings_intf_->SetDisplayBrightness(0, b, false);
  }
  return ScopedAStatus::ok();
}

ScopedAStatus MiHwcExtensionAIDL::getPanelBrightness(int32_t /*in_display*/,
                                                     int32_t *_aidl_return) {
  float b = -1.0f;
  if (settings_intf_) {
    settings_intf_->GetDisplayBrightness(0, &b);
  }
  if (_aidl_return) {
    *_aidl_return = yas_mi_float_to_brightness(b);
  }
  return ScopedAStatus::ok();
}

ScopedAStatus MiHwcExtensionAIDL::notifyVirtualDisplayStatusToHwc(int32_t in_status) {
  auto *cpu_hint = new sdm::CPUHint();
  if (cpu_hint->Init(static_cast<sdm::SDMDebugHandler *>(sdm::SDMDebugHandler::Get()), nullptr) ==
      sdm::kErrorNone) {
    cpu_hint->ReqEvent(in_status ? 0x1041 : 0x1040);
  }
  delete cpu_hint;
  return ScopedAStatus::ok();
}

ScopedAStatus MiHwcExtensionAIDL::hwcExtensionSetFeature(int32_t in_display, FeatureId in_featureId,
                                                         int32_t in_featureValue) {
  if (!settings_intf_) {
    return ScopedAStatus::ok();
  }
  switch (in_featureId) {
    case FeatureId::MI_MAFR:
      settings_intf_->SetDisplayMafrState(static_cast<sdm::Display>(in_display), in_featureValue);
      break;
    case FeatureId::MI_FP_DETECT_STATE:
      settings_intf_->SetFpDetectState(static_cast<sdm::Display>(in_display), in_featureValue);
      break;
    case FeatureId::MI_FULL_SCREEN_AOD_FLAG:
    case FeatureId::MI_SUPER_WALLPAPER_AOD_FLAG:
    default:
      ALOGI("%s: display=%d feature=%d value=%d", __FUNCTION__, in_display,
            static_cast<int32_t>(in_featureId), in_featureValue);
      break;
  }
  return ScopedAStatus::ok();
}

ScopedAStatus MiHwcExtensionAIDL::notifyLayerFlagToHwc(int32_t in_flag) {
  ALOGI("colorfade changed to %d", in_flag);
  return ScopedAStatus::ok();
}

ScopedAStatus MiHwcExtensionAIDL::registerCallback(
    const std::shared_ptr<IMiHwcExtensionCallback> &in_callback, int32_t *_aidl_return) {
  if (in_callback != nullptr) {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    uint64_t id = next_cb_id_++;
    callbacks_[id] = in_callback;
    if (_aidl_return) {
      *_aidl_return = static_cast<int32_t>(id);
    }
  }
  return ScopedAStatus::ok();
}

ScopedAStatus MiHwcExtensionAIDL::execMiCommands(int32_t /*in_display*/, int64_t /*in_cmd*/,
                                                 const std::vector<int64_t> & /*in_params*/,
                                                 int32_t *_aidl_return) {
  ALOGW("%s", __FUNCTION__);
  if (_aidl_return) {
    *_aidl_return = 0;
  }
  return ScopedAStatus::ok();
}

ScopedAStatus MiHwcExtensionAIDL::sendMVInfo(int32_t in_display,
                                             const std::vector<float> &in_mvInfo) {
  ALOGW("%s", __FUNCTION__);
  if (settings_intf_) {
    settings_intf_->SendEmvInfo(static_cast<sdm::Display>(in_display), in_mvInfo);
  }
  return ScopedAStatus::ok();
}

}  // namespace aidl::vendor::xiaomi::hardware::display::mihwcextension
