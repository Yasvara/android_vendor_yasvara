// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "DisplayFeatureIntf"

#include "display_feature_intf.h"

#include <android/binder_manager.h>
#include <cutils/properties.h>
#include <log/log.h>

#include <utility>

namespace {

using ::aidl::vendor::xiaomi::hardware::displayfeature_aidl::IDisplayFeature;
using ::aidl::vendor::xiaomi::hardware::displayfeature_aidl::IDisplayFeatureCallback;

constexpr const char* kAidlServiceName =
    "vendor.xiaomi.hardware.displayfeature_aidl.IDisplayFeature/default";
constexpr int kGameModeCaseId = 19;

struct MutexGuard {
  pthread_mutex_t* m;
  explicit MutexGuard(pthread_mutex_t* lock) : m(lock) { pthread_mutex_lock(m); }
  ~MutexGuard() { pthread_mutex_unlock(m); }
  MutexGuard(const MutexGuard&) = delete;
  MutexGuard& operator=(const MutexGuard&) = delete;
};

}  // namespace

DisplayFeatureIntf::DisplayFeatureIntf() {
  pthread_mutex_init(&mutex_, nullptr);
  use_hidl_ = property_get_bool("sys.displayfeature_hidl", false);
}

DisplayFeatureIntf::~DisplayFeatureIntf() {
  {
    MutexGuard guard(&mutex_);
    if (aidl_service_ && death_recipient_) {
      AIBinder_unlinkToDeath(aidl_service_->asBinder().get(), death_recipient_, this);
    }
    aidl_service_.reset();
    if (death_recipient_) {
      AIBinder_DeathRecipient_delete(death_recipient_);
      death_recipient_ = nullptr;
    }
  }
  pthread_mutex_destroy(&mutex_);
}

void DisplayFeatureIntf::onBinderDied(void* cookie) {
  auto* self = static_cast<DisplayFeatureIntf*>(cookie);
  if (self != nullptr) {
    self->serviceDied();
  }
}

void DisplayFeatureIntf::serviceDied() {
  ALOGW("DisplayFeatureIntf: displayfeature AIDL service died, clearing cached proxy");
  MutexGuard guard(&mutex_);
  aidl_service_.reset();
}

void DisplayFeatureIntf::serviceDied(
    uint64_t /*cookie*/, const android::wp<android::hidl::base::V1_0::IBase>& /*who*/) {
  serviceDied();
}

std::shared_ptr<IDisplayFeature> DisplayFeatureIntf::getDisplayFeatureAidlService() {
  if (aidl_service_ != nullptr) {
    if (AIBinder_isAlive(aidl_service_->asBinder().get())) {
      return aidl_service_;
    }
    aidl_service_.reset();
  }

  ndk::SpAIBinder binder(AServiceManager_checkService(kAidlServiceName));
  if (binder.get() == nullptr) {
    ALOGW("DisplayFeatureIntf: %s not available", kAidlServiceName);
    return nullptr;
  }

  auto svc = IDisplayFeature::fromBinder(binder);
  if (!svc) {
    return nullptr;
  }

  if (death_recipient_ == nullptr) {
    death_recipient_ = AIBinder_DeathRecipient_new(&DisplayFeatureIntf::onBinderDied);
  }
  if (death_recipient_ != nullptr) {
    (void)AIBinder_linkToDeath(binder.get(), death_recipient_, this);
  }
  aidl_service_ = std::move(svc);
  return aidl_service_;
}

bool DisplayFeatureIntf::setFeature(int disp_id, int case_id, int mode_id, int cookie) {
  std::shared_ptr<IDisplayFeature> svc;
  {
    MutexGuard guard(&mutex_);
    svc = getDisplayFeatureAidlService();
  }
  if (!svc) {
    return false;
  }
  ndk::ScopedAStatus st = svc->setFeature(disp_id, case_id, mode_id, cookie);
  if (!st.isOk()) {
    ALOGW("Failed to setFeature(%d, %d, %d, %d) to DisplayFeature",
          disp_id, case_id, mode_id, cookie);
    return false;
  }
  return true;
}

bool DisplayFeatureIntf::sendMessage(int index, int value, const std::string& cmd) {
  std::shared_ptr<IDisplayFeature> svc;
  {
    MutexGuard guard(&mutex_);
    svc = getDisplayFeatureAidlService();
  }
  if (!svc) {
    return false;
  }
  ndk::ScopedAStatus st = svc->sendMessage(index, value, cmd);
  if (!st.isOk()) {
    ALOGW("Failed to sendMessage(%d, %d) to DisplayFeature", index, value);
    return false;
  }
  return true;
}

bool DisplayFeatureIntf::sendGamePkgName(int disp_id, int case_id, int mode_id,
                                         const std::string& pkg) {
  std::shared_ptr<IDisplayFeature> svc;
  {
    MutexGuard guard(&mutex_);
    svc = getDisplayFeatureAidlService();
  }
  if (!svc) {
    return false;
  }
  ndk::ScopedAStatus st = svc->sendGamePkgName(disp_id, case_id, mode_id, pkg);
  if (!st.isOk()) {
    ALOGW("Failed to sendGamePkgName to DisplayFeature");
    return false;
  }
  return true;
}

void DisplayFeatureIntf::handleDisplayRequest(int disp_id, int cmd, int val) {
  static const std::string kEmpty;
  const int packed_index = (disp_id << 16) | (cmd & 0xFFFF);
  (void)sendMessage(packed_index, val, kEmpty);
}

void DisplayFeatureIntf::setDisplayFeatureGameMode(int mode) {
  (void)setFeature(0, kGameModeCaseId, mode, 0);
}

bool DisplayFeatureIntf::registerCallback(
    int disp_id, const std::shared_ptr<IDisplayFeatureCallback>& cb) {
  if (!cb) return false;
  std::shared_ptr<IDisplayFeature> svc;
  {
    MutexGuard guard(&mutex_);
    svc = getDisplayFeatureAidlService();
  }
  if (!svc) {
    return false;
  }
  ndk::ScopedAStatus st = svc->registerCallback(disp_id, cb);
  return st.isOk();
}

void DisplayFeatureIntf::Dump(std::string& out) {
  out += "DisplayFeatureIntf (Yasvara AIDL)\n";
}
