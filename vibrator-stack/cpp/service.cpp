// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "vendor.yasvara.vibrator-service"

#include <android-base/logging.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>

#include <memory>
#include <string>

#include "StreamEngine.h"
#include "Tagger.h"
#include "VibratorService.h"

using aidl::android::hardware::vibrator::BnVibrator;
using aidl::android::hardware::vibrator::SiHapticFF;
using aidl::android::hardware::vibrator::StreamEngine;
using aidl::android::hardware::vibrator::VibratorService;
using aidl::android::hardware::vibrator::makeHentakFollower;

int main() {
    // Four binder threads serve IVibrator/default, IVibrator/hentak (200 Hz), and ITagger/default
    // concurrently without head-of-line blocking.
    ABinderProcess_setThreadPoolMaxThreadCount(4);
    ABinderProcess_startThreadPool();

    auto ff = std::make_shared<SiHapticFF>();
    auto stream = std::make_shared<StreamEngine>();
    auto vib = ndk::SharedRefBase::make<VibratorService>(ff, stream);

    const std::string defaultName = std::string(VibratorService::descriptor) + "/default";
    const binder_status_t status =
            AServiceManager_addService(vib->asBinder().get(), defaultName.c_str());
    CHECK(status == STATUS_OK) << "Failed to register " << defaultName;

    if (auto hentak = makeHentakFollower(ff, stream)) {
        const std::string hentakName = std::string(VibratorService::descriptor) + "/hentak";
        if (AServiceManager_addService(hentak->asBinder().get(), hentakName.c_str()) != STATUS_OK) {
            LOG(WARNING) << "Could not register " << hentakName;
        }
    }

    if (auto tagger = aidl::vendor::yasvara::hentak::Tagger::create()) {
        const std::string taggerName =
                std::string(aidl::vendor::yasvara::hentak::Tagger::descriptor) + "/default";
        if (AServiceManager_addService(tagger->asBinder().get(), taggerName.c_str()) != STATUS_OK) {
            LOG(WARNING) << "Could not register " << taggerName;
        }
    }

    ABinderProcess_joinThreadPool();
    return EXIT_FAILURE;
}
