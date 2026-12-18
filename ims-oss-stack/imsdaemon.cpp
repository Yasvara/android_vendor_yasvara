// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Pure open-source C++20 replacement for vendor/bin/imsdaemon.
// Hosts the yasvara_ims_ipc AF_UNIX server backed by libyasvara_ims_ffi
// (direct SM8735 QRTR/QMI IMSA/IMSS/WMS modem control + yasvara-sip/rtp).

#include "yasvara_ims_ipc.h"

#include <android/log.h>
#include <signal.h>
#include <unistd.h>

namespace {

constexpr const char* kLogTag = "YasvaraImsDaemon";

}  // namespace

int main() {
    __android_log_print(ANDROID_LOG_INFO, kLogTag,
                        "Starting pure OSS imsdaemon (no proprietary QTI blobs)");

    // Block termination signals before starting worker threads so sigwait()
    // handles clean shutdown deterministically.
    sigset_t waitSet;
    sigemptyset(&waitSet);
    sigaddset(&waitSet, SIGINT);
    sigaddset(&waitSet, SIGTERM);
    sigaddset(&waitSet, SIGQUIT);
    pthread_sigmask(SIG_BLOCK, &waitSet, nullptr);
    signal(SIGPIPE, SIG_IGN);

    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Starting OSS yasvara_ims_ipc server");
    yasvara::ims::startImsIpcServer();

    int sig = 0;
    if (sigwait(&waitSet, &sig) == 0) {
        __android_log_print(ANDROID_LOG_INFO, kLogTag,
                            "Received signal %d; shutting down yasvara_ims_ipc server", sig);
    }

    yasvara::ims::stopImsIpcServer();
    return 0;
}
