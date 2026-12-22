/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#define LOG_TAG "vendor.yasvara.media.c2video-service"

#include <C2Component.h>
#include <android-base/logging.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <codec2/aidl/ComponentStore.h>

#include <csignal>
#include <memory>
#include <string>

extern "C" C2ComponentStore* CreateYasvaraAvcComponentStoreRaw();

namespace {
constexpr int kBinderThreads = 8;
constexpr char kInstanceName[] = "yasvara_video";
}  // namespace

int main() {
    signal(SIGPIPE, SIG_IGN);
    ABinderProcess_setThreadPoolMaxThreadCount(kBinderThreads);
    ABinderProcess_startThreadPool();

    using namespace ::aidl::android::hardware::media::c2;
    std::shared_ptr<C2ComponentStore> rawStore(CreateYasvaraAvcComponentStoreRaw());
    std::shared_ptr<IComponentStore> service =
            ::ndk::SharedRefBase::make<utils::ComponentStore>(rawStore);

    if (!service) {
        LOG(ERROR) << "Failed to instantiate Yasvara Codec2 IComponentStore";
        return 1;
    }

    const std::string serviceName =
            std::string(IComponentStore::descriptor) + "/" + kInstanceName;
    binder_exception_t ex =
            AServiceManager_addService(service->asBinder().get(), serviceName.c_str());
    if (ex != EX_NONE) {
        LOG(ERROR) << "Failed to register " << serviceName << " (ex=" << ex << ")";
        return 1;
    }

    LOG(INFO) << "Registered Yasvara V4L2 AVC Codec2 service: " << serviceName;
    ABinderProcess_joinThreadPool();
    return 0;
}
