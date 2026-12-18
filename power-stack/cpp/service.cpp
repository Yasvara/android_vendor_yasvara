// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "yasvara-power"

#include <android/binder_ibinder_platform.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <log/log.h>

#include <cstdlib>
#include <memory>
#include <string>

#include "PowerService.h"

int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(0);

    auto service = ndk::SharedRefBase::make<yasvara::power::PowerService>();
    ndk::SpAIBinder binder = service->asBinder();
    AIBinder_setMinSchedulerPolicy(binder.get(), SCHED_NORMAL, -20);

    const std::string instance = std::string(yasvara::power::PowerService::descriptor) + "/default";
    binder_status_t status = AServiceManager_addService(binder.get(), instance.c_str());
    if (status != STATUS_OK) {
        ALOGE("Failed to register %s (status=%d)", instance.c_str(), status);
        return EXIT_FAILURE;
    }

    service->start();
    ABinderProcess_joinThreadPool();
    ALOGE("Yasvara Power HAL AIDL service exited unexpectedly");
    return EXIT_FAILURE;
}
