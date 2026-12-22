// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
// Clean-room C++ rewrite of libdfintf.so (DisplayFeatureIntf, AIDL-first).

#pragma once

#include <aidl/vendor/xiaomi/hardware/displayfeature_aidl/IDisplayFeature.h>
#include <aidl/vendor/xiaomi/hardware/displayfeature_aidl/IDisplayFeatureCallback.h>
#include <android/binder_ibinder.h>
#include <android/hidl/base/1.0/IBase.h>
#include <hidl/HidlSupport.h>
#include <pthread.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

class __attribute__((visibility("default"))) DisplayFeatureIntf
    : public android::hardware::hidl_death_recipient {
 public:
  DisplayFeatureIntf();
  ~DisplayFeatureIntf() override;

  bool setFeature(int disp_id, int case_id, int mode_id, int cookie);
  bool sendMessage(int index, int value, const std::string& cmd);
  bool sendGamePkgName(int disp_id, int case_id, int mode_id, const std::string& pkg);
  void handleDisplayRequest(int disp_id, int cmd, int val);
  void setDisplayFeatureGameMode(int mode);

  bool registerCallback(
      int disp_id,
      const std::shared_ptr<
          aidl::vendor::xiaomi::hardware::displayfeature_aidl::IDisplayFeatureCallback>& cb);

  std::shared_ptr<aidl::vendor::xiaomi::hardware::displayfeature_aidl::IDisplayFeature>
  getDisplayFeatureAidlService();

  void serviceDied(uint64_t cookie,
                   const android::wp<android::hidl::base::V1_0::IBase>& who) override;
  void serviceDied();
  static void onBinderDied(void* cookie);
  void Dump(std::string& out);

 private:
  // Exact ABI layout matching proprietary libdfintf.so (sizeof == 0x68):
  //   0x00..0x08: primary vptr
  //   0x08..0x30: pthread_mutex_t (40 bytes on LP64 Bionic)
  //   0x30..0x40: std::shared_ptr<IDisplayFeature> (16 bytes)
  //   0x40..0x48: AIBinder_DeathRecipient* (8 bytes)
  //   0x48..0x50: reserved / death_linked flag (8 bytes)
  //   0x50..0x58: use_hidl_ + padding (8 bytes)
  //   0x58..0x68: virtual base android::RefBase (16 bytes)
  pthread_mutex_t mutex_{};                                                          // 0x08..0x30
  std::shared_ptr<aidl::vendor::xiaomi::hardware::displayfeature_aidl::IDisplayFeature>
      aidl_service_;                                                                 // 0x30..0x40
  AIBinder_DeathRecipient* death_recipient_ = nullptr;                               // 0x40..0x48
  uint64_t reserved_48_ = 0;                                                         // 0x48..0x50
  bool use_hidl_ = false;                                                            // 0x50
  uint8_t pad_51_[7] = {};                                                           // 0x51..0x58
};

static_assert(sizeof(DisplayFeatureIntf) == 0x68, "DisplayFeatureIntf sizeof ABI mismatch");
