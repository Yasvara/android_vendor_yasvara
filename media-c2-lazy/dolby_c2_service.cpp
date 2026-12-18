// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "vendor.dolby.media.c2-service"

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

namespace {

constexpr char kDolbyStoreLib[] = "libcodec2_store_dolby.so";
constexpr char kDolbyStoreSymbol[] = "_ZN7android28GetCodec2DolbyComponentStoreEv";
constexpr char kServiceInstance[] = "/default9";
constexpr int kThreadCount = 8;

using GetDolbyStoreFn = std::shared_ptr<C2ComponentStore> (*)();

}  // namespace

int main() {
    std::signal(SIGPIPE, SIG_IGN);

    ABinderProcess_setThreadPoolMaxThreadCount(kThreadCount);
    ABinderProcess_startThreadPool();

    void* handle = dlopen(kDolbyStoreLib, RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        ALOGE("Failed to dlopen %s: %s", kDolbyStoreLib, dlerror());
        return EXIT_FAILURE;
    }

    auto* getStore = reinterpret_cast<GetDolbyStoreFn>(dlsym(handle, kDolbyStoreSymbol));
    if (getStore == nullptr) {
        ALOGE("Failed to resolve %s: %s", kDolbyStoreSymbol, dlerror());
        return EXIT_FAILURE;
    }

    std::shared_ptr<C2ComponentStore> c2Store = getStore();
    if (!c2Store) {
        ALOGE("Failed to obtain Dolby C2ComponentStore");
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

    ALOGI("Registered lazy AIDL Dolby Codec2 service: %s", serviceName.c_str());
    ABinderProcess_joinThreadPool();
    return EXIT_SUCCESS;
}
