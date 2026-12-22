// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <pthread.h>
#include <utils/Thread.h>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <mutex>

namespace android {

class DisplayLogThread : public Thread {
public:
    DisplayLogThread();
    ~DisplayLogThread() override;

    static void* ThreadWrapperDisplayLog(void* arg);

    int dumpinfo();
    int registerPollEvent();

    status_t readyToRun() override;
    bool threadLoop() override;

private:
    int mDispLogFd = -1;
    pthread_t mThread = 0;
    bool mThreadStarted = false;
    uint8_t* mStorageBuffer = nullptr;
    size_t mBufferCapacity = 0;
    size_t mBufferUsed = 0;
    int mActiveDumpFile = 0;
    std::time_t mLastDumpTime = 0;
    std::mutex mLock;
};

}  // namespace android
