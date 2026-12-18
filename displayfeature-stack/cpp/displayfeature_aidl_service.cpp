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
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <memory>
#include <mutex>
#include <string>
#include <sys/system_properties.h>
#include <unistd.h>

namespace aidl::vendor::xiaomi::hardware::displayfeature_aidl {

namespace {

constexpr const char* kHardwareModuleId = "displayfeature";
constexpr const char* kHardwareDeviceName = "displayfeature-color";
constexpr const char* kInstanceSuffix = "/default";
constexpr const char* kBackendProp = "persist.vendor.df.backend";
constexpr const char* kOssBackendLib = "libyasvara_df_engine.so";
constexpr const char* kStockFallbackLib = "/odm/lib64/displayfeature.default.so";

enum class BackendMode {
    Stock,
    Shadow,
    Oss,
};

BackendMode readBackendMode() {
    char value[PROP_VALUE_MAX] = {};
    const int len = __system_property_get(kBackendProp, value);
    if (len <= 0) {
        return BackendMode::Stock;
    }
    if (std::strcmp(value, "oss") == 0) {
        return BackendMode::Oss;
    }
    if (std::strcmp(value, "shadow") == 0) {
        return BackendMode::Shadow;
    }
    return BackendMode::Stock;
}

const char* backendModeName(BackendMode mode) {
    switch (mode) {
        case BackendMode::Oss:
            return "oss";
        case BackendMode::Shadow:
            return "shadow";
        case BackendMode::Stock:
        default:
            return "stock";
    }
}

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

bool tryOpenFromDlopen(const char* libPath, void** outHandle, df_device_t** outDevice) {
    void* handle = dlopen(libPath, RTLD_NOW);
    if (handle == nullptr) {
        ALOGW("dlopen('%s') failed: %s", libPath, dlerror());
        return false;
    }

    const auto* module =
            static_cast<const hw_module_t*>(dlsym(handle, HAL_MODULE_INFO_SYM_AS_STR));
    if (module == nullptr || module->methods == nullptr || module->methods->open == nullptr) {
        ALOGW("'%s' missing valid %s symbol", libPath, HAL_MODULE_INFO_SYM_AS_STR);
        dlclose(handle);
        return false;
    }

    hw_device_t* rawDevice = nullptr;
    const int openRet = module->methods->open(module, kHardwareDeviceName, &rawDevice);
    if (openRet != 0 || rawDevice == nullptr) {
        ALOGW("Failed to open '%s' from '%s' (%s)", kHardwareDeviceName, libPath,
              strerror(-openRet));
        dlclose(handle);
        return false;
    }

    auto* dev = reinterpret_cast<df_device_t*>(rawDevice);
    if (dev->getFunction == nullptr) {
        ALOGW("'%s' returned device without getFunction", libPath);
        if (dev->common.close != nullptr) {
            dev->common.close(&dev->common);
        }
        dlclose(handle);
        return false;
    }

    *outHandle = handle;
    *outDevice = dev;
    return true;
}

bool tryOpenStockBackend(void** outHandle, df_device_t** outDevice) {
    const hw_module_t* module = nullptr;
    const int modRet = hw_get_module(kHardwareModuleId, &module);
    if (modRet == 0 && module != nullptr && module->methods != nullptr &&
        module->methods->open != nullptr) {
        hw_device_t* rawDevice = nullptr;
        const int openRet = module->methods->open(module, kHardwareDeviceName, &rawDevice);
        if (openRet == 0 && rawDevice != nullptr) {
            *outHandle = nullptr;
            *outDevice = reinterpret_cast<df_device_t*>(rawDevice);
            return true;
        }
        ALOGE("Failed to open '%s' device via hw_get_module (%s)", kHardwareDeviceName,
              strerror(-openRet));
    } else {
        ALOGW("hw_get_module('%s') failed (err=%d); trying direct dlopen of '%s'",
              kHardwareModuleId, modRet, kStockFallbackLib);
    }

    return tryOpenFromDlopen(kStockFallbackLib, outHandle, outDevice);
}

class DisplayFeature final : public BnDisplayFeature {
  public:
    DisplayFeature() : mDeathRecipient(AIBinder_DeathRecipient_new(&DisplayFeature::onBinderDied)) {}

    ~DisplayFeature() override {
        mInitialized.store(false, std::memory_order_release);
        closeBackend(mShadow);
        closeBackend(mPrimary);

        {
            auto& reg = callbackRegistry();
            std::lock_guard<std::mutex> guard(reg.lock);
            for (size_t i = 0; i < kMaxCallbacks; ++i) {
                if (reg.slots[i] != nullptr) {
                    if (mDeathRecipient != nullptr) {
                        auto binder = reg.slots[i]->asBinder();
                        if (binder.get() != nullptr) {
                            AIBinder_unlinkToDeath(binder.get(), mDeathRecipient, this);
                        }
                    }
                    reg.slots[i].reset();
                }
            }
            reg.ipaIndex = -1;
            reg.eyecareRgbIndex = -1;
        }

        if (mDeathRecipient != nullptr) {
            AIBinder_DeathRecipient_delete(mDeathRecipient);
            mDeathRecipient = nullptr;
        }
    }

    void instantiate() {
        const BackendMode mode = readBackendMode();
        const char* activeBackend = "stock";

        if (mode == BackendMode::Shadow) {
            // Shadow mode: stock is the primary hardware executor, OSS is the shadow observer.
            void* stockHandle = nullptr;
            df_device_t* stockDev = nullptr;
            if (!tryOpenStockBackend(&stockHandle, &stockDev) ||
                !initDispatch(stockDev, mPrimary)) {
                ALOGE("Shadow mode failed to load primary stock DisplayFeature HAL backend");
                if (stockDev != nullptr && stockDev->common.close != nullptr) {
                    stockDev->common.close(&stockDev->common);
                }
                if (stockHandle != nullptr) {
                    dlclose(stockHandle);
                }
                return;
            }
            mPrimary.handle = stockHandle;
            mPrimary.device.store(stockDev, std::memory_order_release);

            void* ossHandle = nullptr;
            df_device_t* ossDev = nullptr;
            if (tryOpenFromDlopen(kOssBackendLib, &ossHandle, &ossDev)) {
                if (initDispatch(ossDev, mShadow)) {
                    mShadow.handle = ossHandle;
                    mShadow.device.store(ossDev, std::memory_order_release);
                    activeBackend = "shadow (stock+oss)";
                } else {
                    ALOGW("Shadow observer '%s' failed dispatch init; running stock only",
                          kOssBackendLib);
                    if (ossDev->common.close != nullptr) {
                        ossDev->common.close(&ossDev->common);
                    }
                    dlclose(ossHandle);
                    activeBackend = "stock (shadow oss unavailable)";
                }
            } else {
                ALOGW("Shadow observer '%s' unavailable; running stock only", kOssBackendLib);
                activeBackend = "stock (shadow oss unavailable)";
            }
        } else {
            void* handle = nullptr;
            df_device_t* dev = nullptr;

            if (mode == BackendMode::Oss) {
                if (tryOpenFromDlopen(kOssBackendLib, &handle, &dev)) {
                    if (initDispatch(dev, mPrimary)) {
                        activeBackend = backendModeName(mode);
                    } else {
                        ALOGW("Backend '%s' ('%s') failed dispatch init; falling back to stock",
                              backendModeName(mode), kOssBackendLib);
                        if (dev->common.close != nullptr) {
                            dev->common.close(&dev->common);
                        }
                        dlclose(handle);
                        dev = nullptr;
                        handle = nullptr;
                    }
                } else {
                    ALOGW("Backend '%s' ('%s') unavailable; falling back to stock",
                          backendModeName(mode), kOssBackendLib);
                }
            }

            if (dev == nullptr) {
                if (!tryOpenStockBackend(&handle, &dev)) {
                    ALOGE("Failed to load stock DisplayFeature HAL backend");
                    return;
                }
                if (!initDispatch(dev, mPrimary)) {
                    ALOGE("Stock DisplayFeature HAL dispatch init failed");
                    if (dev->common.close != nullptr) {
                        dev->common.close(&dev->common);
                    }
                    if (handle != nullptr) {
                        dlclose(handle);
                    }
                    return;
                }
                activeBackend = (mode == BackendMode::Stock) ? "stock" : "stock (fallback)";
            }

            mPrimary.handle = handle;
            mPrimary.device.store(dev, std::memory_order_release);
        }

        auto* primaryDev = mPrimary.device.load(std::memory_order_acquire);
        const uint32_t ver = primaryDev->common.version;
        ALOGI("Loaded DisplayFeature HAL v%u.%u [backend=%s, requested=%s]", (ver >> 24) & 0xFu,
              (ver >> 16) & 0xFu, activeBackend, backendModeName(mode));

        mInitialized.store(true, std::memory_order_release);

        bool hasCallbacks = false;
        {
            auto& reg = callbackRegistry();
            std::lock_guard<std::mutex> guard(reg.lock);
            for (const auto& slot : reg.slots) {
                if (slot != nullptr) {
                    hasCallbacks = true;
                    break;
                }
            }
        }
        if (hasCallbacks) {
            auto setListener = mPrimary.setListener.load(std::memory_order_acquire);
            if (setListener != nullptr) {
                setListener(primaryDev, &DisplayFeature::notifyListeners);
            }
        }
    }

    binder_status_t dump(int fd, const char** args, uint32_t numArgs) override {
        auto* dev = mPrimary.device.load(std::memory_order_acquire);
        auto dumpFn = mPrimary.dump.load(std::memory_order_acquire);
        if (!mInitialized.load(std::memory_order_acquire) || dev == nullptr || dumpFn == nullptr) {
            ALOGE("dump skipped: DisplayFeature HAL not initialized");
            return STATUS_OK;
        }

        bool dumpAll = true;
        if (numArgs > 0 && args != nullptr && args[0] != nullptr &&
            std::strcmp(args[0], "--displayfeature") == 0) {
            dumpAll = false;
        }

        std::string out;
        dumpFn(dev, dumpAll, &out);
        if (!out.empty()) {
            writeAll(fd, out.data(), out.size());
        }

        auto* shadowDev = mShadow.device.load(std::memory_order_acquire);
        auto shadowDumpFn = mShadow.dump.load(std::memory_order_acquire);
        if (shadowDev != nullptr && shadowDumpFn != nullptr) {
            std::string shadowOut;
            shadowDumpFn(shadowDev, dumpAll, &shadowOut);
            if (!shadowOut.empty()) {
                static constexpr const char kHeader[] = "\n--- Shadow OSS Observer ---\n";
                writeAll(fd, kHeader, sizeof(kHeader) - 1);
                writeAll(fd, shadowOut.data(), shadowOut.size());
            }
        }
        return STATUS_OK;
    }

    ndk::ScopedAStatus setFeature(int32_t displayId, int32_t caseId, int32_t modeId,
                                  int32_t cookie) override {
        auto* dev = mPrimary.device.load(std::memory_order_acquire);
        auto setFeatureFn = mPrimary.setFeature.load(std::memory_order_acquire);
        if (!mInitialized.load(std::memory_order_acquire) || dev == nullptr ||
            setFeatureFn == nullptr) {
            ALOGE("setFeature failed: HAL dispatch unavailable");
            return ndk::ScopedAStatus::ok();
        }
        setFeatureFn(dev, displayId, caseId, modeId, cookie);

        auto* shadowDev = mShadow.device.load(std::memory_order_acquire);
        auto shadowFn = mShadow.setFeature.load(std::memory_order_acquire);
        if (shadowDev != nullptr && shadowFn != nullptr) {
            shadowFn(shadowDev, displayId, caseId, modeId, cookie);
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus setFunction(int32_t displayId, int32_t caseId, int32_t modeId,
                                   int32_t cookie) override {
        auto* dev = mPrimary.device.load(std::memory_order_acquire);
        auto setFunctionFn = mPrimary.setFunction.load(std::memory_order_acquire);
        if (!mInitialized.load(std::memory_order_acquire) || dev == nullptr ||
            setFunctionFn == nullptr) {
            ALOGE("setFunction failed: HAL dispatch unavailable");
            return ndk::ScopedAStatus::ok();
        }
        setFunctionFn(dev, displayId, caseId, modeId, cookie);

        auto* shadowDev = mShadow.device.load(std::memory_order_acquire);
        auto shadowFn = mShadow.setFunction.load(std::memory_order_acquire);
        if (shadowDev != nullptr && shadowFn != nullptr) {
            shadowFn(shadowDev, displayId, caseId, modeId, cookie);
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus sendMessage(int32_t index, int32_t value, const std::string& cmd) override {
        auto* dev = mPrimary.device.load(std::memory_order_acquire);
        auto sendMessageFn = mPrimary.sendMessage.load(std::memory_order_acquire);
        if (!mInitialized.load(std::memory_order_acquire) || dev == nullptr ||
            sendMessageFn == nullptr) {
            ALOGE("sendMessage failed: HAL dispatch unavailable");
            return ndk::ScopedAStatus::ok();
        }
        sendMessageFn(dev, index, value, cmd);

        auto* shadowDev = mShadow.device.load(std::memory_order_acquire);
        auto shadowFn = mShadow.sendMessage.load(std::memory_order_acquire);
        if (shadowDev != nullptr && shadowFn != nullptr) {
            shadowFn(shadowDev, index, value, cmd);
        }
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
        auto* dev = mPrimary.device.load(std::memory_order_acquire);
        if (!mInitialized.load(std::memory_order_acquire) || dev == nullptr) {
            ALOGE("sendGamePkgName failed: HAL not initialized");
            return ndk::ScopedAStatus::ok();
        }
        auto setGameNameFn = mPrimary.setGameName.load(std::memory_order_acquire);
        if (setGameNameFn != nullptr) {
            setGameNameFn(dev, displayId, caseId, modeId, pkgName);
        } else {
            auto setFeatureFn = mPrimary.setFeature.load(std::memory_order_acquire);
            if (setFeatureFn != nullptr) {
                setFeatureFn(dev, displayId, caseId, modeId, 0xff);
            }
        }

        auto* shadowDev = mShadow.device.load(std::memory_order_acquire);
        if (shadowDev != nullptr) {
            auto shadowGameFn = mShadow.setGameName.load(std::memory_order_acquire);
            if (shadowGameFn != nullptr) {
                shadowGameFn(shadowDev, displayId, caseId, modeId, pkgName);
            } else {
                auto shadowFeatFn = mShadow.setFeature.load(std::memory_order_acquire);
                if (shadowFeatFn != nullptr) {
                    shadowFeatFn(shadowDev, displayId, caseId, modeId, 0xff);
                }
            }
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus registerCallback(
            int32_t displayId, const std::shared_ptr<IDisplayFeatureCallback>& callback) override {
        if (callback == nullptr) {
            return ndk::ScopedAStatus::ok();
        }

        AIBinder* newBinder = callback->asBinder().get();
        auto& reg = callbackRegistry();
        {
            std::lock_guard<std::mutex> guard(reg.lock);

            auto matchesBinder = [newBinder, &callback](
                                         const std::shared_ptr<IDisplayFeatureCallback>& existing) {
                if (existing == nullptr) {
                    return false;
                }
                if (existing == callback) {
                    return true;
                }
                AIBinder* existingBinder = existing->asBinder().get();
                return newBinder != nullptr && existingBinder == newBinder;
            };

            auto unlinkAndClearSlot = [this, &reg](size_t idx) {
                if (reg.slots[idx] == nullptr) {
                    return;
                }
                if (mDeathRecipient != nullptr) {
                    auto binder = reg.slots[idx]->asBinder();
                    if (binder.get() != nullptr) {
                        AIBinder_unlinkToDeath(binder.get(), mDeathRecipient, this);
                    }
                }
                reg.slots[idx].reset();
                if (reg.ipaIndex == static_cast<int32_t>(idx)) {
                    reg.ipaIndex = -1;
                }
                if (reg.eyecareRgbIndex == static_cast<int32_t>(idx)) {
                    reg.eyecareRgbIndex = -1;
                }
            };

            auto linkSlot = [this, &reg](size_t idx,
                                         const std::shared_ptr<IDisplayFeatureCallback>& cb) {
                reg.slots[idx] = cb;
                if (mDeathRecipient != nullptr) {
                    auto binder = cb->asBinder();
                    if (binder.get() != nullptr) {
                        AIBinder_linkToDeath(binder.get(), mDeathRecipient, this);
                    }
                }
            };

            const bool isEyecareTag = (displayId == kCallbackTagEyecareRgb);
            const bool isIpaTag = (displayId == kCallbackTagIpa);

            if (isEyecareTag || isIpaTag) {
                int32_t& tagIndex = isEyecareTag ? reg.eyecareRgbIndex : reg.ipaIndex;

                for (size_t i = 0; i < kMaxCallbacks; ++i) {
                    if (static_cast<int32_t>(i) == tagIndex) {
                        continue;
                    }
                    if (matchesBinder(reg.slots[i])) {
                        unlinkAndClearSlot(i);
                    }
                }

                if (tagIndex >= 0 && static_cast<size_t>(tagIndex) < kMaxCallbacks) {
                    const size_t idx = static_cast<size_t>(tagIndex);
                    if (!matchesBinder(reg.slots[idx])) {
                        unlinkAndClearSlot(idx);
                        linkSlot(idx, callback);
                        tagIndex = static_cast<int32_t>(idx);
                    }
                } else {
                    bool placed = false;
                    for (size_t i = 0; i < kMaxCallbacks; ++i) {
                        if (reg.slots[i] == nullptr) {
                            linkSlot(i, callback);
                            tagIndex = static_cast<int32_t>(i);
                            placed = true;
                            break;
                        }
                    }
                    if (!placed) {
                        ALOGW("registerCallback: registry full, dropping tagged callback (%d)",
                              displayId);
                    }
                }
            } else {
                bool alreadyRegistered = false;
                for (size_t i = 0; i < kMaxCallbacks; ++i) {
                    if (matchesBinder(reg.slots[i])) {
                        alreadyRegistered = true;
                        break;
                    }
                }
                if (!alreadyRegistered) {
                    bool placed = false;
                    for (size_t i = 0; i < kMaxCallbacks; ++i) {
                        if (reg.slots[i] == nullptr) {
                            linkSlot(i, callback);
                            placed = true;
                            break;
                        }
                    }
                    if (!placed) {
                        ALOGW("registerCallback: registry full, dropping callback (%d)", displayId);
                    }
                }
            }
        }

        if (mInitialized.load(std::memory_order_acquire)) {
            auto* dev = mPrimary.device.load(std::memory_order_acquire);
            auto setListener = mPrimary.setListener.load(std::memory_order_acquire);
            if (dev != nullptr && setListener != nullptr) {
                setListener(dev, &DisplayFeature::notifyListeners);
            }
        } else {
            ALOGE("registerCallback: HAL not initialized for setListener");
        }
        return ndk::ScopedAStatus::ok();
    }

  private:
    struct HalBackend {
        std::atomic<DfSetFeatureFn> setFeature{nullptr};
        std::atomic<DfSetFunctionFn> setFunction{nullptr};
        std::atomic<DfSendMessageFn> sendMessage{nullptr};
        std::atomic<DfSetListenerFn> setListener{nullptr};
        std::atomic<DfDumpFn> dump{nullptr};
        std::atomic<DfSetGameNameFn> setGameName{nullptr};
        std::atomic<df_device_t*> device{nullptr};
        void* handle = nullptr;
    };

    static void closeBackend(HalBackend& backend) {
        auto* dev = backend.device.exchange(nullptr, std::memory_order_acq_rel);
        auto setListener = backend.setListener.exchange(nullptr, std::memory_order_acq_rel);
        backend.setFeature.store(nullptr, std::memory_order_release);
        backend.setFunction.store(nullptr, std::memory_order_release);
        backend.sendMessage.store(nullptr, std::memory_order_release);
        backend.dump.store(nullptr, std::memory_order_release);
        backend.setGameName.store(nullptr, std::memory_order_release);

        if (dev != nullptr) {
            if (setListener != nullptr) {
                setListener(dev, nullptr);
            }
            if (dev->common.close != nullptr) {
                dev->common.close(&dev->common);
            }
        }
        if (backend.handle != nullptr) {
            dlclose(backend.handle);
            backend.handle = nullptr;
        }
    }

    static bool initDispatch(df_device_t* dev, HalBackend& backend) {
        if (dev == nullptr || dev->getFunction == nullptr) {
            return false;
        }
        auto setFeature =
                reinterpret_cast<DfSetFeatureFn>(dev->getFunction(dev, kDfFuncSetFeature));
        auto setFunction =
                reinterpret_cast<DfSetFunctionFn>(dev->getFunction(dev, kDfFuncSetFunction));
        auto sendMessage =
                reinterpret_cast<DfSendMessageFn>(dev->getFunction(dev, kDfFuncSendMessage));
        auto setListener =
                reinterpret_cast<DfSetListenerFn>(dev->getFunction(dev, kDfFuncSetListener));
        auto dumpFn = reinterpret_cast<DfDumpFn>(dev->getFunction(dev, kDfFuncDump));
        auto setGameName =
                reinterpret_cast<DfSetGameNameFn>(dev->getFunction(dev, kDfFuncSetGameName));

        if (setFeature == nullptr && setFunction == nullptr && sendMessage == nullptr) {
            return false;
        }

        backend.setFeature.store(setFeature, std::memory_order_release);
        backend.setFunction.store(setFunction, std::memory_order_release);
        backend.sendMessage.store(sendMessage, std::memory_order_release);
        backend.setListener.store(setListener, std::memory_order_release);
        backend.dump.store(dumpFn, std::memory_order_release);
        backend.setGameName.store(setGameName, std::memory_order_release);
        return true;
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

    std::atomic<bool> mInitialized{false};
    HalBackend mPrimary;
    HalBackend mShadow;
    AIBinder_DeathRecipient* mDeathRecipient = nullptr;
};

}  // namespace

}  // namespace aidl::vendor::xiaomi::hardware::displayfeature_aidl

int main() {
    android::ProcessState::initWithDriver("/dev/vndbinder");
    ABinderProcess_setThreadPoolMaxThreadCount(4);

    using aidl::vendor::xiaomi::hardware::displayfeature_aidl::DisplayFeature;
    using aidl::vendor::xiaomi::hardware::displayfeature_aidl::IDisplayFeature;

    auto service = ndk::SharedRefBase::make<DisplayFeature>();
    if (service == nullptr) {
        ALOGE("Failed to create DisplayFeature AIDL instance");
        return 1;
    }

    service->instantiate();
    ABinderProcess_startThreadPool();

    const std::string instance = std::string(IDisplayFeature::descriptor) +
                                 aidl::vendor::xiaomi::hardware::displayfeature_aidl::kInstanceSuffix;
    const binder_status_t status =
            AServiceManager_addService(service->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        ALOGE("Failed to register %s (status=%d)", instance.c_str(), status);
        return -1;
    }

    ABinderProcess_joinThreadPool();
    return 1;
}
