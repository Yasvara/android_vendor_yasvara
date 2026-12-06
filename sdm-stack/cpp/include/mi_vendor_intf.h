// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Exact ABI-locked forward declarations for Xiaomi proprietary display helper DSOs:
//   - libdfintf.so (DisplayFeatureIntf)
//   - libBlAlgointf.so (BrightnessAlgo)
//   - libframemasterintf.so (android::FrameMasterIntf, android::FrameMasterCallbackHandler)
//   - libclient2slpi.notifier.so (clientRGBNotifier)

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

namespace aidl::vendor::xiaomi::hardware::framemaster {
class IFrameMasterCallback : public ::ndk::ICInterface {
 public:
  virtual ::ndk::ScopedAStatus frameMasterInfoChanged(int32_t, int32_t, int32_t,
                                                      const std::string &) = 0;
  virtual ::ndk::ScopedAStatus getInterfaceVersion(int32_t *_aidl_return) = 0;
  virtual ::ndk::ScopedAStatus getInterfaceHash(std::string *_aidl_return) = 0;
};
class BnFrameMasterCallback : public ::ndk::BnCInterface<IFrameMasterCallback> {
 public:
  BnFrameMasterCallback();
  ~BnFrameMasterCallback() override;
  ::ndk::ScopedAStatus getInterfaceVersion(int32_t *_aidl_return) final;
  ::ndk::ScopedAStatus getInterfaceHash(std::string *_aidl_return) final;

 protected:
  ::ndk::SpAIBinder createBinder() override;
};
}  // namespace aidl::vendor::xiaomi::hardware::framemaster

namespace android {

class FrameMasterIntf : public android::RefBase {
 public:
  FrameMasterIntf();
  ~FrameMasterIntf() override = default;
  int registerCallback(
      const std::shared_ptr<aidl::vendor::xiaomi::hardware::framemaster::IFrameMasterCallback>
          &cb);

 private:
  // Binary verified: operator_new(0x50) in libsdmcore.so MiDisplayBase::DualDpuInit.
  uint8_t opaque_[0x50 - sizeof(android::RefBase)];
};

static_assert(sizeof(FrameMasterIntf) == 0x50, "FrameMasterIntf sizeof mismatch");

using FrameMasterCbFn = void (*)(void *, int, int, int, const std::string &);

class FrameMasterCallbackHandler
    : public aidl::vendor::xiaomi::hardware::framemaster::BnFrameMasterCallback {
 public:
  FrameMasterCallbackHandler(FrameMasterCbFn cb, void *user_data);
  ~FrameMasterCallbackHandler() override = default;
  ::ndk::ScopedAStatus frameMasterInfoChanged(int32_t p1, int32_t p2, int32_t p3,
                                              const std::string &str) override;

 private:
  // Binary verified: malloc(0x60) in libsdmcore.so MiDisplayBase::getDualDPUState.
  uint8_t opaque_[0x60 - sizeof(aidl::vendor::xiaomi::hardware::framemaster::BnFrameMasterCallback)];
};

static_assert(sizeof(FrameMasterCallbackHandler) == 0x60,
              "FrameMasterCallbackHandler sizeof mismatch");

}  // namespace android

class clientRGBNotifier : public android::RefBase {
 public:
  clientRGBNotifier();
  ~clientRGBNotifier() override;
  void SendFrameUpdateSingnal(bool active);
};

// Binary verified: operator_new(0x10) in libsdmclient.so SDMDisplay::Init.
static_assert(sizeof(clientRGBNotifier) == 0x10, "clientRGBNotifier sizeof mismatch");
