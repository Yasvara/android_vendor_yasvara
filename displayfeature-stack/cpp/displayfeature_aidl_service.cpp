// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara `/vendor/bin/hw/vendor.xiaomi.hardware.displayfeature_aidl-service`.
// Drop-in replacement for Xiaomi's DisplayFeature AIDL HAL wrapper bridging
// `vendor.xiaomi.hardware.displayfeature_aidl.IDisplayFeature/default` to
// the `displayfeature` (`displayfeature-color`) libhardware module.
//
// Zero-overhead improvements over stock:
//   - Drops unused `libbase.so` and `libcutils.so` links.
//   - Deadlock-free callback dispatch (snapshots target proxies on stack under
//     lock, invokes binder IPC outside lock with zero heap allocations).
//   - Full dead-callback sweep in `onServiceDied()` (fixes stock early-return
//     bug when multiple clients die concurrently) and clean death-recipient
//     teardown in destructor.
//   - Zero hot-path debug logcat spam.

#define LOG_TAG "yasvara-displayfeature-aidl"

#include <aidl/vendor/xiaomi/hardware/displayfeature_aidl/BnDisplayFeature.h>
#include <aidl/vendor/xiaomi/hardware/displayfeature_aidl/IDisplayFeatureCallback.h>
#include <android/binder_ibinder.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <binder/ProcessState.h>
#include <hardware/hardware.h>
#include <log/log.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <unistd.h>

namespace aidl::vendor::xiaomi::hardware::displayfeature_aidl {

namespace {

constexpr const char* kHardwareModuleId = "displayfeature";
constexpr const char* kHardwareDeviceName = "displayfeature-color";
constexpr const char* kInstanceSuffix = "/default";

constexpr int32_t kDfFuncSetFeature = 1;
constexpr int32_t kDfFuncSetFunction = 2;
constexpr int32_t kDfFuncSendMessage = 3;
constexpr int32_t kDfFuncSetListener = 4;
constexpr int32_t kDfFuncDump = 5;
constexpr int32_t kDfFuncSetGameName = 6;

constexpr int32_t kCallbackTagEyecareRgb = 1000;
constexpr int32_t kCallbackTagIpa = 1001;
constexpr int32_t kEventCaseEyecareRgb = 98000;
constexpr int32_t kEventCaseIpa = 97001;  // 0x17ae9
constexpr int32_t kBrightnessMessageIndex = 5;

constexpr size_t kMaxCallbacks = 6;

using df_function_pointer_t = void (*)();

struct df_device_t {
    hw_device_t common;
    void (*getCapabilities)(df_device_t* device, uint32_t* outCount, int32_t* outCapabilities);
    df_function_pointer_t (*getFunction)(df_device_t* device, int32_t descriptor);
};

static_assert(offsetof(df_device_t, common.close) == 0x70, "hw_device_t::close ABI mismatch");
static_assert(offsetof(df_device_t, getFunction) == 0x80, "df_device_t::getFunction ABI mismatch");

using DfSetFeatureFn = void (*)(df_device_t* dev, int32_t displayId, int32_t caseId,
                                int32_t modeId, int32_t cookie);
using DfSetFunctionFn = void (*)(df_device_t* dev, int32_t displayId, int32_t caseId,
                                 int32_t modeId, int32_t cookie);
using DfSendMessageFn = void (*)(df_device_t* dev, int32_t index, int32_t value,
                                 const std::string& cmd);
using DfListenerFn = void (*)(int32_t caseId, int32_t value, float red, float green, float blue);
using DfSetListenerFn = void (*)(df_device_t* dev, DfListenerFn listener);
using DfDumpFn = void (*)(df_device_t* dev, bool dumpAll, std::string* out);
using DfSetGameNameFn = void (*)(df_device_t* dev, int32_t displayId, int32_t caseId,
                                 int32_t modeId, const std::string& pkgName);

struct CallbackRegistry {
    std::mutex lock;
    std::array<std::shared_ptr<IDisplayFeatureCallback>, kMaxCallbacks> slots{};
    int32_t ipaIndex = -1;
    int32_t eyecareRgbIndex = -1;
};

CallbackRegistry& callbackRegistry() {
    static CallbackRegistry registry;
    return registry;
}

void writeAll(int fd, const char* data, size_t len) {
    size_t written = 0;
    while (written < len) {
        const ssize_t n = TEMP_FAILURE_RETRY(write(fd, data + written, len - written));
        if (n <= 0) {
            break;
        }
        written += static_cast<size_t>(n);
    }
}

class DisplayFeature final : public BnDisplayFeature {
  public:
    DisplayFeature() : mDeathRecipient(AIBinder_DeathRecipient_new(&DisplayFeature::onBinderDied)) {}

    ~DisplayFeature() override {
        if (mDevice != nullptr && mDevice->common.close != nullptr) {
            mDevice->common.close(&mDevice->common);
            mDevice = nullptr;
        }
        if (mDeathRecipient != nullptr) {
            AIBinder_DeathRecipient_delete(mDeathRecipient);
            mDeathRecipient = nullptr;
        }
    }

    void instantiate() {
        const hw_module_t* module = nullptr;
        const int modRet = hw_get_module(kHardwareModuleId, &module);
        if (modRet != 0 || module == nullptr || module->methods == nullptr ||
            module->methods->open == nullptr) {
            ALOGE("Failed to load hw module '%s' (err=%d)", kHardwareModuleId, modRet);
            return;
        }

        hw_device_t* rawDevice = nullptr;
        const int openRet = module->methods->open(module, kHardwareDeviceName, &rawDevice);
        if (openRet != 0 || rawDevice == nullptr) {
            ALOGE("Failed to open '%s' device (%s)", kHardwareDeviceName, strerror(-openRet));
            return;
        }

        mDevice = reinterpret_cast<df_device_t*>(rawDevice);
        const uint32_t ver = mDevice->common.version;
        ALOGI("Loaded DisplayFeature HAL v%u.%u", (ver >> 24) & 0xFu, (ver >> 16) & 0xFu);

        initDispatch();
        mInitialized = true;
    }

    binder_status_t dump(int fd, const char** args, uint32_t numArgs) override {
        if (!mInitialized || mDump == nullptr) {
            ALOGE("dump skipped: DisplayFeature HAL not initialized");
            return STATUS_OK;
        }

        bool dumpAll = true;
        if (numArgs > 0 && args != nullptr && args[0] != nullptr &&
            std::strcmp(args[0], "--displayfeature") == 0) {
            dumpAll = false;
        }

        std::string out;
        mDump(mDevice, dumpAll, &out);
        if (!out.empty()) {
            writeAll(fd, out.data(), out.size());
        }
        return STATUS_OK;
    }

    ndk::ScopedAStatus setFeature(int32_t displayId, int32_t caseId, int32_t modeId,
                                  int32_t cookie) override {
        if (!mInitialized || mSetFeature == nullptr) {
            ALOGE("setFeature failed: HAL dispatch unavailable");
            return ndk::ScopedAStatus::ok();
        }
        mSetFeature(mDevice, displayId, caseId, modeId, cookie);
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus setFunction(int32_t displayId, int32_t caseId, int32_t modeId,
                                   int32_t cookie) override {
        if (!mInitialized || mSetFunction == nullptr) {
            ALOGE("setFunction failed: HAL dispatch unavailable");
            return ndk::ScopedAStatus::ok();
        }
        mSetFunction(mDevice, displayId, caseId, modeId, cookie);
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus sendMessage(int32_t index, int32_t value, const std::string& cmd) override {
        if (!mInitialized || mSendMessage == nullptr) {
            ALOGE("sendMessage failed: HAL dispatch unavailable");
            return ndk::ScopedAStatus::ok();
        }
        mSendMessage(mDevice, index, value, cmd);
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus sendPanelCommand(const std::string& /*cmd*/) override {
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus sendRefreshCommand() override {
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus sendPostProcCommand(int32_t /*cmd*/, int32_t /*value*/) override {
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus notifyBrightness(int32_t brightness) override {
        static const std::string kEmptyCmd;
        (void)sendMessage(kBrightnessMessageIndex, brightness, kEmptyCmd);
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus sendGamePkgName(int32_t displayId, int32_t caseId, int32_t modeId,
                                       const std::string& pkgName) override {
        if (!mInitialized) {
            ALOGE("sendGamePkgName failed: HAL not initialized");
            return ndk::ScopedAStatus::ok();
        }
        if (mSetGameName != nullptr) {
            mSetGameName(mDevice, displayId, caseId, modeId, pkgName);
        } else if (mSetFeature != nullptr) {
            mSetFeature(mDevice, displayId, caseId, modeId, 0xff);
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus registerCallback(
            int32_t displayId, const std::shared_ptr<IDisplayFeatureCallback>& callback) override {
        if (callback == nullptr) {
            return ndk::ScopedAStatus::ok();
        }

        auto& reg = callbackRegistry();
        {
            std::lock_guard<std::mutex> guard(reg.lock);
            for (size_t i = 0; i < kMaxCallbacks; ++i) {
                if (reg.slots[i] == nullptr) {
                    if (displayId == kCallbackTagEyecareRgb) {
                        reg.eyecareRgbIndex = static_cast<int32_t>(i);
                    } else if (displayId == kCallbackTagIpa) {
                        reg.ipaIndex = static_cast<int32_t>(i);
                    }
                    reg.slots[i] = callback;
                    if (mDeathRecipient != nullptr) {
                        auto binder = callback->asBinder();
                        if (binder.get() != nullptr) {
                            AIBinder_linkToDeath(binder.get(), mDeathRecipient, this);
                        }
                    }
                    break;
                }
            }
        }

        if (mInitialized && mSetListener != nullptr) {
            mSetListener(mDevice, &DisplayFeature::notifyListeners);
        } else if (!mInitialized) {
            ALOGE("registerCallback: HAL not initialized for setListener");
        }
        return ndk::ScopedAStatus::ok();
    }

  private:
    void initDispatch() {
        if (mDevice == nullptr || mDevice->getFunction == nullptr) {
            return;
        }
        mSetFeature = reinterpret_cast<DfSetFeatureFn>(mDevice->getFunction(mDevice, kDfFuncSetFeature));
        mSetFunction =
                reinterpret_cast<DfSetFunctionFn>(mDevice->getFunction(mDevice, kDfFuncSetFunction));
        mSendMessage =
                reinterpret_cast<DfSendMessageFn>(mDevice->getFunction(mDevice, kDfFuncSendMessage));
        mSetListener =
                reinterpret_cast<DfSetListenerFn>(mDevice->getFunction(mDevice, kDfFuncSetListener));
        mDump = reinterpret_cast<DfDumpFn>(mDevice->getFunction(mDevice, kDfFuncDump));
        mSetGameName =
                reinterpret_cast<DfSetGameNameFn>(mDevice->getFunction(mDevice, kDfFuncSetGameName));
    }

    static void notifyListeners(int32_t caseId, int32_t value, float red, float green, float blue) {
        std::array<std::shared_ptr<IDisplayFeatureCallback>, kMaxCallbacks> targets{};
        size_t targetCount = 0;

        auto& reg = callbackRegistry();
        {
            std::lock_guard<std::mutex> guard(reg.lock);
            if (caseId == kEventCaseIpa && reg.ipaIndex >= 0 &&
                static_cast<size_t>(reg.ipaIndex) < kMaxCallbacks &&
                reg.slots[static_cast<size_t>(reg.ipaIndex)] != nullptr) {
                targets[targetCount++] = reg.slots[static_cast<size_t>(reg.ipaIndex)];
            } else if (caseId == kEventCaseEyecareRgb && reg.eyecareRgbIndex >= 0 &&
                       static_cast<size_t>(reg.eyecareRgbIndex) < kMaxCallbacks &&
                       reg.slots[static_cast<size_t>(reg.eyecareRgbIndex)] != nullptr) {
                targets[targetCount++] = reg.slots[static_cast<size_t>(reg.eyecareRgbIndex)];
            } else {
                for (size_t i = 0; i < kMaxCallbacks; ++i) {
                    if (static_cast<int32_t>(i) == reg.ipaIndex ||
                        static_cast<int32_t>(i) == reg.eyecareRgbIndex) {
                        continue;
                    }
                    if (reg.slots[i] != nullptr) {
                        targets[targetCount++] = reg.slots[i];
                    }
                }
            }
        }

        for (size_t i = 0; i < targetCount; ++i) {
            ndk::ScopedAStatus status =
                    targets[i]->displayfeatureInfoChanged(caseId, value, red, green, blue);
            if (!status.isOk()) {
                ALOGW("displayfeatureInfoChanged failed: %s", status.getDescription().c_str());
            }
        }
    }

    static void onBinderDied(void* cookie) {
        auto* self = static_cast<DisplayFeature*>(cookie);
        if (self != nullptr) {
            self->onServiceDied();
        }
    }

    void onServiceDied() {
        auto& reg = callbackRegistry();
        std::lock_guard<std::mutex> guard(reg.lock);
        for (size_t i = 0; i < kMaxCallbacks; ++i) {
            if (reg.slots[i] == nullptr) {
                continue;
            }
            auto binder = reg.slots[i]->asBinder();
            if (binder.get() != nullptr && AIBinder_isAlive(binder.get())) {
                continue;
            }
            if (mDeathRecipient != nullptr && binder.get() != nullptr) {
                AIBinder_unlinkToDeath(binder.get(), mDeathRecipient, this);
            }
            reg.slots[i].reset();
            if (reg.ipaIndex == static_cast<int32_t>(i)) {
                reg.ipaIndex = -1;
            }
            if (reg.eyecareRgbIndex == static_cast<int32_t>(i)) {
                reg.eyecareRgbIndex = -1;
            }
            ALOGW("DisplayFeature callback slot %zu died and was cleared", i);
        }
    }

    bool mInitialized = false;
    DfSetFeatureFn mSetFeature = nullptr;
    DfSetFunctionFn mSetFunction = nullptr;
    DfSendMessageFn mSendMessage = nullptr;
    DfSetListenerFn mSetListener = nullptr;
    DfDumpFn mDump = nullptr;
    DfSetGameNameFn mSetGameName = nullptr;
    df_device_t* mDevice = nullptr;
    AIBinder_DeathRecipient* mDeathRecipient = nullptr;
};

}  // namespace

}  // namespace aidl::vendor::xiaomi::hardware::displayfeature_aidl

int main() {
    android::ProcessState::initWithDriver("/dev/vndbinder");
    ABinderProcess_setThreadPoolMaxThreadCount(0);
    ABinderProcess_startThreadPool();

    using aidl::vendor::xiaomi::hardware::displayfeature_aidl::DisplayFeature;
    using aidl::vendor::xiaomi::hardware::displayfeature_aidl::IDisplayFeature;

    auto service = ndk::SharedRefBase::make<DisplayFeature>();
    if (service == nullptr) {
        ALOGE("Failed to create DisplayFeature AIDL instance");
        return 1;
    }

    const std::string instance = std::string(IDisplayFeature::descriptor) +
                                 aidl::vendor::xiaomi::hardware::displayfeature_aidl::kInstanceSuffix;
    const binder_status_t status =
            AServiceManager_addService(service->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        ALOGE("Failed to register %s (status=%d)", instance.c_str(), status);
        return -1;
    }

    service->instantiate();
    ABinderProcess_joinThreadPool();
    return 1;
}
