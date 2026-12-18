// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 `libdisplayfeatureservice.so` (`/vendor/lib64/libdisplayfeatureservice.so`).
// Drop-in replacement bridging legacy `DisplayFeatureControl` (libbinder) to
// `vendor.xiaomi.hardware.displayfeature_aidl.IDisplayFeature/default` (AIDL NDK).
//
// Zero-overhead improvements over stock:
//   - Eliminates unused `libhidltransport.so` and `libhidlbase.so` links.
//   - Single shared cached AIDL proxy with `AIBinder_isAlive()` auto-reconnect
//     (replaces 4 separate static caches and 3x per-call `std::string` heap allocs).
//   - O(1) `#![no_std]` Rust feature router; zero debug logcat spam on hot path.

#define LOG_TAG "yasvara-displayfeature"

#include "DisplayFeatureService.h"

#include <aidl/vendor/xiaomi/hardware/displayfeature_aidl/IDisplayFeature.h>
#include <android/binder_ibinder.h>
#include <android/binder_manager.h>
#include <binder/IServiceManager.h>
#include <cutils/properties.h>
#include <log/log.h>

#include <memory>
#include <mutex>
#include <string>

#include "yasvara_displayfeature_rs.h"

namespace android {

ANDROID_SINGLETON_STATIC_INSTANCE(DisplayEffect);

namespace {

using ::aidl::vendor::xiaomi::hardware::displayfeature_aidl::IDisplayFeature;

constexpr const char* kControlServiceName = "DisplayFeatureControl";
constexpr const char* kAidlInstanceName =
    "vendor.xiaomi.hardware.displayfeature_aidl.IDisplayFeature/default";
constexpr const char* kEntryEnableProp = "vendor.displayfeature.entry.enable";

std::shared_ptr<IDisplayFeature> getAidlService() {
    static std::mutex sAidlLock;
    static std::shared_ptr<IDisplayFeature> sAidlSvc;

    {
        std::lock_guard<std::mutex> lock(sAidlLock);
        if (sAidlSvc != nullptr) {
            auto binder = sAidlSvc->asBinder();
            if (binder.get() != nullptr && AIBinder_isAlive(binder.get())) {
                return sAidlSvc;
            }
            sAidlSvc.reset();
        }
    }

    ndk::SpAIBinder binder(AServiceManager_checkService(kAidlInstanceName));
    if (binder.get() == nullptr) {
        ALOGE("Query DisplayFeature AIDL service returned null");
        return nullptr;
    }
    auto svc = IDisplayFeature::fromBinder(binder);
    if (svc == nullptr) {
        return nullptr;
    }

    std::lock_guard<std::mutex> lock(sAidlLock);
    sAidlSvc = svc;
    return sAidlSvc;
}

const std::string& senderTag() {
    static const std::string kTag("displayfeatureservice");
    return kTag;
}

}  // namespace

DisplayEffect::DisplayEffect() = default;

void DisplayEffect::set_displayId(int displayId) {
    mDisplayId.store(displayId, std::memory_order_relaxed);
}

int DisplayEffect::get_displayId() const {
    return mDisplayId.load(std::memory_order_relaxed);
}

int DisplayEffect::getEffectStatus() const {
    return mEffectStatus.load(std::memory_order_relaxed);
}

int DisplayEffect::getEffectStatus(int mask) const {
    return mEffectStatus.load(std::memory_order_relaxed) & mask;
}

void DisplayEffect::setEffectStatus(int status) {
    mEffectStatus.store(status, std::memory_order_relaxed);
}

int DisplayEffect::getNightModeStatus() const {
    return (mEffectStatus.load(std::memory_order_relaxed) & 0x400) != 0 ? 1 : 0;
}

int DisplayEffect::handleDisplayRequest(int displayId, int caseId, int modeId, int cookie) {
    auto svc = getAidlService();
    if (svc == nullptr) {
        return -1;
    }
    ndk::ScopedAStatus status = svc->setFeature(displayId, caseId, modeId, cookie);
    return status.isOk() ? 0 : -1;
}

void DisplayEffect::NotifyBrightness(int brightness) {
    auto svc = getAidlService();
    if (svc == nullptr) {
        return;
    }
    (void)svc->notifyBrightness(brightness);
}

int DisplayEffect::setInt32(const std::string& key, int value) {
    std::lock_guard<std::mutex> lock(mKvLock);
    mKvStore[key] = value;
    return 0;
}

int DisplayEffect::getInt32(const std::string& key, int* outValue) {
    if (outValue == nullptr) {
        return -1;
    }
    std::lock_guard<std::mutex> lock(mKvLock);
    auto it = mKvStore.find(key);
    if (it == mKvStore.end()) {
        return -1;
    }
    *outValue = it->second;
    return 0;
}

DisplayFeatureService::DisplayFeatureService() = default;

void DisplayFeatureService::instantiate() {
    sp<IServiceManager> sm = defaultServiceManager();
    if (sm == nullptr) {
        ALOGE("defaultServiceManager() returned null");
        return;
    }
    sm->addService(String16(kControlServiceName), new DisplayFeatureService(), false,
                   IServiceManager::DUMP_FLAG_PRIORITY_DEFAULT);
}

int DisplayFeatureService::setFeatureEnable(int displayId, int caseId, int modeId, int cookie) {
    DisplayEffect& effect = DisplayEffect::getInstance();
    effect.set_displayId(displayId);

    YasDfFeatureCmd cmd{};
    if (yas_df_map_feature(displayId, caseId, modeId, cookie, &cmd) != YAS_DF_ACT_FORWARD) {
        return 0;
    }

    const int ret = effect.handleDisplayRequest(cmd.display_id, cmd.case_id, cmd.mode_id,
                                                cmd.cookie);
    if (ret == 0 && cmd.update_status != 0) {
        std::lock_guard<std::mutex> lock(mLock);
        constexpr int kNightModeBit = 0x400;
        const int currentStatus = effect.getEffectStatus();
        int nextStatus = currentStatus;
        if (cmd.case_id == 9) {
            if (cmd.mode_id != 0) {
                nextStatus = currentStatus | kNightModeBit;
            } else {
                nextStatus = currentStatus & ~kNightModeBit;
            }
        } else {
            nextStatus = (currentStatus & kNightModeBit) | static_cast<int>(cmd.status_mask);
        }
        effect.setEffectStatus(nextStatus);
    }
    return ret;
}

int DisplayFeatureService::setFunctionEnable(int displayId, int caseId, int modeId, int cookie) {
    (void)DisplayEffect::getInstance();

    if (!property_get_bool(kEntryEnableProp, false) || caseId == 99) {
        return 0;
    }

    auto svc = getAidlService();
    if (svc == nullptr) {
        return -1;
    }
    ndk::ScopedAStatus status = svc->setFunction(displayId, caseId, modeId, cookie);
    return status.isOk() ? 0 : -1;
}

void DisplayFeatureService::notify(int /*displayId*/, int /*caseId*/, int modeId, int cookie) {
    if (modeId != 5) {
        return;
    }
    mBrightness.store(cookie, std::memory_order_relaxed);
    DisplayEffect::getInstance().NotifyBrightness(cookie);
}

void DisplayFeatureService::sendMessage(int /*displayId*/, int index, int value) {
    auto svc = getAidlService();
    if (svc == nullptr) {
        return;
    }
    (void)svc->sendMessage(index, value, senderTag());
}

void DisplayFeatureService::setBrightness(int brightness) {
    mBrightness.store(brightness, std::memory_order_relaxed);
}

int DisplayFeatureService::getBrightness() const {
    return mBrightness.load(std::memory_order_relaxed);
}

}  // namespace android
