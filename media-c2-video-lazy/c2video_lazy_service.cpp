// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "vendor.qti.media.c2-service"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <memory>
#include <mutex>
#include <string>
#include <string.h>
#include <sys/system_properties.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <vector>

#include <C2Component.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <codec2/aidl/ComponentStore.h>
#include <log/log.h>
#include <minijail.h>

#include "yasvara_c2video_lazy.h"

// Spec 0 compile-time C ABI layout locks against `rust/src/ffi.rs`.
static_assert(std::is_standard_layout_v<C2VideoCodecDecision>);
static_assert(std::is_trivially_copyable_v<C2VideoCodecDecision>);
static_assert(sizeof(C2VideoCodecDecision) == 16);
static_assert(alignof(C2VideoCodecDecision) == 4);
static_assert(offsetof(C2VideoCodecDecision, action) == 0);
static_assert(offsetof(C2VideoCodecDecision, kind) == 1);
static_assert(offsetof(C2VideoCodecDecision, flags) == 2);
static_assert(offsetof(C2VideoCodecDecision, name_crc32c) == 4);
static_assert(offsetof(C2VideoCodecDecision, normalized_len) == 8);

static_assert(std::is_standard_layout_v<C2SeccompCheckResult>);
static_assert(std::is_trivially_copyable_v<C2SeccompCheckResult>);
static_assert(sizeof(C2SeccompCheckResult) == 12);
static_assert(alignof(C2SeccompCheckResult) == 4);
static_assert(offsetof(C2SeccompCheckResult, verdict) == 0);
static_assert(offsetof(C2SeccompCheckResult, base_valid) == 1);
static_assert(offsetof(C2SeccompCheckResult, ext_valid) == 2);
static_assert(offsetof(C2SeccompCheckResult, base_crc32c) == 4);
static_assert(offsetof(C2SeccompCheckResult, ext_crc32c) == 8);

static_assert(std::is_standard_layout_v<YasvaraC2LazyState>);
static_assert(sizeof(YasvaraC2LazyState) == 64);
static_assert(alignof(YasvaraC2LazyState) == 64);
static_assert(offsetof(YasvaraC2LazyState, packed) == 0);

static_assert(std::is_standard_layout_v<C2WatchdogPlan>);
static_assert(std::is_trivially_copyable_v<C2WatchdogPlan>);
static_assert(sizeof(C2WatchdogPlan) == 24);
static_assert(alignof(C2WatchdogPlan) == 8);
static_assert(offsetof(C2WatchdogPlan, action) == 0);
static_assert(offsetof(C2WatchdogPlan, has_clients) == 1);
static_assert(offsetof(C2WatchdogPlan, active_instances) == 4);
static_assert(offsetof(C2WatchdogPlan, observed_token) == 8);
static_assert(offsetof(C2WatchdogPlan, grace_secs) == 16);

namespace {

constexpr char kBaseSeccompPolicyPath[] =
        "/vendor/etc/seccomp_policy/codec2.vendor.base-arm64.policy";
constexpr char kExtSeccompPolicyPath[] =
        "/vendor/etc/seccomp_policy/codec2.vendor.ext-arm64.policy";
constexpr char kVideoStoreLib[] = "libqcodec2_core.so";
constexpr char kFactoryGetterSymbol[] = "QC2ComponentStoreFactoryGetter";
constexpr char kServiceInstance[] = "/default";
constexpr char kProcTitle[] = "media.hwcodec";
constexpr char kLazyGraceProp[] = "persist.vendor.c2video.lazy_grace_secs";
constexpr char kFilterAvcProp[] = "persist.vendor.c2video.filter_avc";
constexpr int kThreadCount = 8;

// ABI verified against `libqcodec2_core.so` (`QC2ComponentStoreFactoryGetter` @ 0x41ee4):
// vtable[0..1] = ~QC2StoreFactory(), vtable[2] = QC2ComponentStore::Get().
class QC2StoreFactory {
public:
    virtual ~QC2StoreFactory() = default;
    virtual std::shared_ptr<C2ComponentStore> getComponentStore() = 0;
};

using StoreFactoryGetterFn = QC2StoreFactory* (*)(int majorVersion, int minorVersion);

uint32_t readLazyGraceSecs() {
    char value[PROP_VALUE_MAX] = {};
    const int len = __system_property_get(kLazyGraceProp, value);
    if (len <= 0) {
        return yasvara_c2video_parse_grace_secs(nullptr, 0);
    }
    return yasvara_c2video_parse_grace_secs(reinterpret_cast<const uint8_t*>(value),
                                            static_cast<size_t>(len));
}

uint32_t readCodecPolicyFlags() {
    char value[PROP_VALUE_MAX] = {};
    const int len = __system_property_get(kFilterAvcProp, value);
    if (len > 0 &&
        yasvara_c2video_parse_bool_prop(reinterpret_cast<const uint8_t*>(value),
                                        static_cast<size_t>(len))) {
        return YASVARA_C2VIDEO_POLICY_FILTER_YASVARA_OVERLAP;
    }
    return 0u;
}

// Thin C++ executor over Rust's lock-free LSE atomic `YasvaraC2LazyState`.
struct LazyLifecycleController {
    YasvaraC2LazyState state{};
    std::mutex waitMutex;
    std::condition_variable cv;

    LazyLifecycleController() { yasvara_c2video_lazy_init(&state); }

    void onClientsChanged(bool active) {
        (void)yasvara_c2video_lazy_on_clients(&state, active);
        std::lock_guard<std::mutex> lock(waitMutex);
        cv.notify_one();
    }

    void onInstanceAcquired() { (void)yasvara_c2video_lazy_on_instance_acquired(&state); }

    void onInstanceReleased() {
        (void)yasvara_c2video_lazy_on_instance_released(&state);
        if (yasvara_c2video_lazy_is_idle(&state)) {
            std::lock_guard<std::mutex> lock(waitMutex);
            cv.notify_one();
        }
    }

    [[noreturn]] void run() {
        std::unique_lock<std::mutex> lock(waitMutex);
        for (;;) {
            cv.wait(lock, [this]() { return yasvara_c2video_lazy_is_idle(&state); });

            const uint32_t graceSecs = readLazyGraceSecs();
            const C2WatchdogPlan waitPlan = yasvara_c2video_lazy_evaluate(&state, 0u, graceSecs);
            if (waitPlan.action != YASVARA_C2VIDEO_WATCHDOG_WAIT_GRACE) {
                continue;
            }

            const uint64_t observed = waitPlan.observed_token;
            if (cv.wait_for(lock, std::chrono::seconds(waitPlan.grace_secs), [this, observed]() {
                    return yasvara_c2video_lazy_snapshot(&state) != observed;
                })) {
                continue;
            }

            const C2WatchdogPlan exitPlan =
                    yasvara_c2video_lazy_evaluate(&state, observed, waitPlan.grace_secs);
            if (exitPlan.action != YASVARA_C2VIDEO_WATCHDOG_TRY_EXIT) {
                continue;
            }
            lock.unlock();

            if (__builtin_available(android 31, *)) {
                // Atomically unregister only if servicemanager still observes zero clients.
                // Use _exit(0) so live proprietary `libqcodec2_core.so` worker threads cannot
                // deadlock on torn-down globals inside `__cxa_finalize`.
                if (AServiceManager_tryUnregister()) {
                    ALOGI("Codec2 video HAL idle (%u s, 0 live instances); exiting to 0 MB RSS",
                          exitPlan.grace_secs);
                    _exit(EXIT_SUCCESS);
                }
                AServiceManager_reRegister();
            }

            lock.lock();
        }
    }
};

LazyLifecycleController& getLazyController() {
    static auto* controller = new LazyLifecycleController();
    return *controller;
}

bool onActiveServicesChanged(bool hasClients, void* /*context*/) {
    getLazyController().onClientsChanged(hasClients);
    // Return true so AidlLazyServiceRegistrar delegates shutdown to our watchdog
    // (which honors live C2Component lifetimes, grace period, and `_exit(0)`).
    return true;
}

// Thin C++ proxy over `qc2::QC2ComponentStore`:
// - Routes codec name validation & optional Yasvara-overlap filtering through Rust.
// - Tracks live C2Component / C2ComponentInterface lifetimes via shared_ptr custom deleter
//   aliasing (zero per-frame virtual indirection on decode/encode hot paths).
class LazyC2VideoStoreProxy final : public C2ComponentStore {
public:
    LazyC2VideoStoreProxy(std::shared_ptr<C2ComponentStore> inner,
                          LazyLifecycleController* controller, uint32_t policyFlags)
        : mInner(std::move(inner)), mController(controller), mPolicyFlags(policyFlags) {}

    C2String getName() const override { return mInner->getName(); }

    c2_status_t createComponent(C2String name,
                                std::shared_ptr<C2Component>* const component) override {
        if (component == nullptr) {
            return C2_BAD_VALUE;
        }
        component->reset();

        const C2VideoCodecDecision decision = yasvara_c2video_classify_codec(
                reinterpret_cast<const uint8_t*>(name.data()), name.size(), mPolicyFlags);
        if (decision.action == YASVARA_C2VIDEO_ACTION_REJECT_INVALID) {
            return C2_BAD_VALUE;
        }
        if (decision.action == YASVARA_C2VIDEO_ACTION_REJECT_FILTERED) {
            return C2_NOT_FOUND;
        }

        std::shared_ptr<C2Component> innerComp;
        const c2_status_t status = mInner->createComponent(std::move(name), &innerComp);
        if (status == C2_OK && innerComp) {
            mController->onInstanceAcquired();
            C2Component* raw = innerComp.get();
            LazyLifecycleController* ctrl = mController;
            component->reset(raw, [held = std::move(innerComp), ctrl](C2Component*) mutable {
                held.reset();
                ctrl->onInstanceReleased();
            });
        }
        return status;
    }

    c2_status_t createInterface(C2String name,
                                std::shared_ptr<C2ComponentInterface>* const interface) override {
        if (interface == nullptr) {
            return C2_BAD_VALUE;
        }
        interface->reset();

        const C2VideoCodecDecision decision = yasvara_c2video_classify_codec(
                reinterpret_cast<const uint8_t*>(name.data()), name.size(), mPolicyFlags);
        if (decision.action == YASVARA_C2VIDEO_ACTION_REJECT_INVALID) {
            return C2_BAD_VALUE;
        }
        if (decision.action == YASVARA_C2VIDEO_ACTION_REJECT_FILTERED) {
            return C2_NOT_FOUND;
        }

        std::shared_ptr<C2ComponentInterface> innerIntf;
        const c2_status_t status = mInner->createInterface(std::move(name), &innerIntf);
        if (status == C2_OK && innerIntf) {
            mController->onInstanceAcquired();
            C2ComponentInterface* raw = innerIntf.get();
            LazyLifecycleController* ctrl = mController;
            interface->reset(
                    raw, [held = std::move(innerIntf), ctrl](C2ComponentInterface*) mutable {
                        held.reset();
                        ctrl->onInstanceReleased();
                    });
        }
        return status;
    }

    std::vector<std::shared_ptr<const C2Component::Traits>> listComponents() override {
        std::vector<std::shared_ptr<const C2Component::Traits>> traits = mInner->listComponents();
        if ((mPolicyFlags & YASVARA_C2VIDEO_POLICY_FILTER_YASVARA_OVERLAP) == 0u) {
            return traits;
        }
        std::vector<std::shared_ptr<const C2Component::Traits>> filtered;
        filtered.reserve(traits.size());
        for (auto& trait : traits) {
            if (!trait) {
                continue;
            }
            const C2VideoCodecDecision decision = yasvara_c2video_classify_codec(
                    reinterpret_cast<const uint8_t*>(trait->name.data()), trait->name.size(),
                    mPolicyFlags);
            if (decision.action == YASVARA_C2VIDEO_ACTION_ALLOW) {
                filtered.push_back(std::move(trait));
            }
        }
        return filtered;
    }

    c2_status_t copyBuffer(std::shared_ptr<C2GraphicBuffer> src,
                           std::shared_ptr<C2GraphicBuffer> dst) override {
        return mInner->copyBuffer(std::move(src), std::move(dst));
    }

    c2_status_t query_sm(const std::vector<C2Param*>& stackParams,
                         const std::vector<C2Param::Index>& heapParamIndices,
                         std::vector<std::unique_ptr<C2Param>>* const heapParams) const override {
        return mInner->query_sm(stackParams, heapParamIndices, heapParams);
    }

    c2_status_t config_sm(const std::vector<C2Param*>& params,
                          std::vector<std::unique_ptr<C2SettingResult>>* const failures) override {
        return mInner->config_sm(params, failures);
    }

    std::shared_ptr<C2ParamReflector> getParamReflector() const override {
        return mInner->getParamReflector();
    }

    c2_status_t querySupportedParams_nb(
            std::vector<std::shared_ptr<C2ParamDescriptor>>* const params) const override {
        return mInner->querySupportedParams_nb(params);
    }

    c2_status_t querySupportedValues_sm(
            std::vector<C2FieldSupportedValuesQuery>& fields) const override {
        return mInner->querySupportedValues_sm(fields);
    }

private:
    std::shared_ptr<C2ComponentStore> mInner;
    LazyLifecycleController* mController;
    uint32_t mPolicyFlags;
};

}  // namespace

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);

    // Verify canonical seccomp policy paths in Rust before entering minijail (fail-closed).
    const C2SeccompCheckResult seccompCheck = yasvara_c2video_validate_seccomp_paths(
            reinterpret_cast<const uint8_t*>(kBaseSeccompPolicyPath),
            sizeof(kBaseSeccompPolicyPath) - 1,
            reinterpret_cast<const uint8_t*>(kExtSeccompPolicyPath),
            sizeof(kExtSeccompPolicyPath) - 1, false);
    if (seccompCheck.verdict != YASVARA_C2VIDEO_SECCOMP_VALID) {
        ALOGE("Seccomp policy path validation failed (verdict=%u)", seccompCheck.verdict);
        return EXIT_FAILURE;
    }

    if (!yasvara_c2video_validate_instance(reinterpret_cast<const uint8_t*>(kServiceInstance),
                                           sizeof(kServiceInstance) - 1)) {
        ALOGE("Invalid AIDL service instance suffix: %s", kServiceInstance);
        return EXIT_FAILURE;
    }

    android::SetUpMinijail(kBaseSeccompPolicyPath, kExtSeccompPolicyPath);

    // Preserve stock `media.hwcodec` process title for `ps` and tombstone parity.
    if (argc >= 1 && argv != nullptr && argv[0] != nullptr) {
        const size_t origLen = std::strlen(argv[0]);
        if (origLen > 0) {
            ::strlcpy(argv[0], kProcTitle, origLen + 1);
        }
    }

    ABinderProcess_setThreadPoolMaxThreadCount(kThreadCount);
    ABinderProcess_startThreadPool();

    void* handle = dlopen(kVideoStoreLib, RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        ALOGE("Failed to dlopen %s: %s", kVideoStoreLib, dlerror());
        return EXIT_FAILURE;
    }

    auto* getter = reinterpret_cast<StoreFactoryGetterFn>(dlsym(handle, kFactoryGetterSymbol));
    if (getter == nullptr) {
        ALOGE("Failed to resolve %s: %s", kFactoryGetterSymbol, dlerror());
        return EXIT_FAILURE;
    }

    std::unique_ptr<QC2StoreFactory> factory(getter(1, 0));
    if (!factory) {
        ALOGE("%s(1, 0) returned null", kFactoryGetterSymbol);
        return EXIT_FAILURE;
    }

    std::shared_ptr<C2ComponentStore> rawStore = factory->getComponentStore();
    if (!rawStore) {
        ALOGE("Failed to obtain QC2 video C2ComponentStore");
        return EXIT_FAILURE;
    }

    LazyLifecycleController& controller = getLazyController();
    const uint32_t policyFlags = readCodecPolicyFlags();
    std::shared_ptr<C2ComponentStore> proxyStore =
            std::make_shared<LazyC2VideoStoreProxy>(std::move(rawStore), &controller, policyFlags);

    using ::aidl::android::hardware::media::c2::IComponentStore;
    using ::aidl::android::hardware::media::c2::utils::ComponentStore;

    auto service = ::ndk::SharedRefBase::make<ComponentStore>(std::move(proxyStore));
    if (!service || service->status() != C2_OK) {
        ALOGE("Failed to create AIDL ComponentStore wrapper");
        return EXIT_FAILURE;
    }

    const std::string serviceName = std::string(IComponentStore::descriptor) + kServiceInstance;
    binder_status_t status = STATUS_INVALID_OPERATION;
    if (__builtin_available(android 31, *)) {
        std::thread watchdog([]() { getLazyController().run(); });
        watchdog.detach();

        AServiceManager_setActiveServicesCallback(onActiveServicesChanged, nullptr);
        status = AServiceManager_registerLazyService(service->asBinder().get(),
                                                     serviceName.c_str());
    } else {
        status = AServiceManager_addService(service->asBinder().get(), serviceName.c_str());
    }
    if (status != STATUS_OK) {
        ALOGE("Failed to register lazy service %s (status=%d)", serviceName.c_str(), status);
        return EXIT_FAILURE;
    }

    ALOGI("Registered lazy AIDL Codec2 video service: %s (policy_flags=0x%x)",
          serviceName.c_str(), policyFlags);
    ABinderProcess_joinThreadPool();
    return EXIT_SUCCESS;
}
