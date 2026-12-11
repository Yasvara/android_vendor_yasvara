// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 `displayfeature` daemon (`/vendor/bin/displayfeature`).
// Drop-in replacement eliminating dead `libtflite.so` link from stock binary.

#include <binder/IPCThreadState.h>
#include <binder/ProcessState.h>

#include "DisplayFeatureService.h"

int main() {
    android::sp<android::ProcessState> proc = android::ProcessState::self();
    android::DisplayFeatureService::instantiate();
    proc->startThreadPool();
    android::IPCThreadState::self()->joinThreadPool();
    return 0;
}
