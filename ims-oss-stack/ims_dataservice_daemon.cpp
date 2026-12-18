// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Clean-room C++20 replacement for vendor/bin/ims-dataservice-daemon.

#include "ims_abi.h"

#include <android/binder_process.h>

#include <memory>

// Exported by lib-imsdcservice.so
extern std::shared_ptr<IImsService> getImsDcServiceMainInstance();

namespace {

std::shared_ptr<IImsService> gImsDcMain;

}  // namespace

int main() {
    gImsDcMain = getImsDcServiceMainInstance();

    ImsLog::printLog(ImsLog::kLevelInfo, __FILE__, __LINE__, "IMSDataServiceMain:Started ===");

    ABinderProcess_startThreadPool();

    if (gImsDcMain != nullptr) {
        gImsDcMain->startService();
    }

    ABinderProcess_joinThreadPool();
    return 0;
}
