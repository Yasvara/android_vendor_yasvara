// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "vendor.qti.media.c2audio-service"

#include <csignal>
#include <cstdlib>
#include <dlfcn.h>
#include <memory>
#include <string>

#include <C2Component.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <codec2/aidl/ComponentStore.h>
#include <log/log.h>
#include <minijail.h>

namespace {

constexpr char kBaseSeccompPolicyPath[] =
        "/vendor/etc/seccomp_policy/c2audio.vendor.base-arm64.policy";
constexpr char kExtSeccompPolicyPath[] =
        "/vendor/etc/seccomp_policy/c2audio.vendor.ext-arm64.policy";
constexpr char kAudioStoreLib[] = "libqc2audio_core.so";
constexpr char kFactoryGetterSymbol[] = "QC2AudioComponentStoreFactoryGetter";
constexpr char kServiceInstance[] = "/default2";
constexpr int kThreadCount = 8;

class QC2AudioStoreFactory {
public:
    virtual ~QC2AudioStoreFactory() = default;
    virtual std::shared_ptr<C2ComponentStore> getComponentStore() = 0;
};

using StoreFactoryGetterFn = QC2AudioStoreFactory* (*)(int majorVersion, int minorVersion);

}  // namespace

int main() {
    std::signal(SIGPIPE, SIG_IGN);
    android::SetUpMinijail(kBaseSeccompPolicyPath, kExtSeccompPolicyPath);

    ABinderProcess_setThreadPoolMaxThreadCount(kThreadCount);
    ABinderProcess_startThreadPool();

    void* handle = dlopen(kAudioStoreLib, RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        ALOGE("Failed to dlopen %s: %s", kAudioStoreLib, dlerror());
        return EXIT_FAILURE;
    }

    auto* getter = reinterpret_cast<StoreFactoryGetterFn>(dlsym(handle, kFactoryGetterSymbol));
    if (getter == nullptr) {
        ALOGE("Failed to resolve %s: %s", kFactoryGetterSymbol, dlerror());
        return EXIT_FAILURE;
    }

    std::unique_ptr<QC2AudioStoreFactory> factory(getter(1, 0));
    if (!factory) {
        ALOGE("QC2AudioComponentStoreFactoryGetter(1, 0) returned null");
        return EXIT_FAILURE;
    }

    std::shared_ptr<C2ComponentStore> c2Store = factory->getComponentStore();
    if (!c2Store) {
        ALOGE("Failed to obtain QC2 audio C2ComponentStore");
        return EXIT_FAILURE;
    }

    using ::aidl::android::hardware::media::c2::IComponentStore;
    using ::aidl::android::hardware::media::c2::utils::ComponentStore;

    auto service = ::ndk::SharedRefBase::make<ComponentStore>(c2Store);
    if (!service || service->status() != C2_OK) {
        ALOGE("Failed to create AIDL ComponentStore wrapper");
        return EXIT_FAILURE;
    }

    const std::string serviceName = std::string(IComponentStore::descriptor) + kServiceInstance;
    binder_status_t status = STATUS_INVALID_OPERATION;
    if (__builtin_available(android 31, *)) {
        status = AServiceManager_registerLazyService(service->asBinder().get(),
                                                     serviceName.c_str());
    } else {
        status = AServiceManager_addService(service->asBinder().get(), serviceName.c_str());
    }
    if (status != STATUS_OK) {
        ALOGE("Failed to register lazy service %s (status=%d)", serviceName.c_str(), status);
        return EXIT_FAILURE;
    }

    ALOGI("Registered lazy AIDL Codec2 audio service: %s", serviceName.c_str());
    ABinderProcess_joinThreadPool();
    return EXIT_SUCCESS;
}
