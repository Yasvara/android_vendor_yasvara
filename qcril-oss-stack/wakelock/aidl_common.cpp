// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "wakelock/WakeLock.h"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>

namespace {

constexpr auto kWakeLockTimeout = std::chrono::milliseconds(200);
constexpr const char* kAidlWakeLockName = "qcril_aidl_wakelock";

// Manages a shared partial wake lock with reference counting and a 200ms
// auto-release watchdog timer so leaked grabs cannot keep the SoC awake.
class AidlWakeLockController {
 public:
    static AidlWakeLockController& instance() {
        static AidlWakeLockController controller;
        return controller;
    }

    void grabPartial() {
        std::lock_guard<std::mutex> lock(mMutex);
        ensureWatchdogStartedLocked();
        mWakeLock.acquire(WakeLock::LockType::DONT_CARE);
        if (mRefCount < UINT32_MAX) {
            ++mRefCount;
        }
        mDeadline = std::chrono::steady_clock::now() + kWakeLockTimeout;
        mHasDeadline = true;
        mCv.notify_one();
    }

    void release() {
        std::lock_guard<std::mutex> lock(mMutex);
        if (mRefCount > 1) {
            --mRefCount;
            return;
        }
        mRefCount = 0;
        mHasDeadline = false;
        mWakeLock.release();
    }

 private:
    AidlWakeLockController() : mWakeLock(kAidlWakeLockName) {}

    ~AidlWakeLockController() {
        {
            std::lock_guard<std::mutex> lock(mMutex);
            mStop = true;
            mHasDeadline = false;
            if (mRefCount > 0) {
                mRefCount = 0;
                mWakeLock.release();
            }
        }
        mCv.notify_all();
        if (mWatchdog.joinable()) {
            mWatchdog.join();
        }
    }

    void ensureWatchdogStartedLocked() {
        if (!mWatchdogStarted) {
            mWatchdogStarted = true;
            mWatchdog = std::thread([this]() { watchdogLoop(); });
        }
    }

    void watchdogLoop() {
        std::unique_lock<std::mutex> lock(mMutex);
        while (!mStop) {
            if (!mHasDeadline) {
                mCv.wait(lock, [this]() { return mStop || mHasDeadline; });
                continue;
            }
            const auto deadline = mDeadline;
            if (mCv.wait_until(lock, deadline, [this, deadline]() {
                    return mStop || !mHasDeadline || mDeadline != deadline;
                })) {
                continue;
            }
            // Timer expired without a newer grab or explicit release.
            mHasDeadline = false;
            if (mRefCount > 0) {
                --mRefCount;
                if (mRefCount == 0) {
                    mWakeLock.release();
                } else {
                    mDeadline = std::chrono::steady_clock::now() + kWakeLockTimeout;
                    mHasDeadline = true;
                }
            }
        }
    }

    std::mutex mMutex;
    std::condition_variable mCv;
    WakeLock mWakeLock;
    uint32_t mRefCount{0};
    bool mHasDeadline{false};
    bool mStop{false};
    bool mWatchdogStarted{false};
    std::chrono::steady_clock::time_point mDeadline{};
    std::thread mWatchdog;
};

}  // namespace

namespace qti::ril::utils {

void grabPartialWakeLock() {
    AidlWakeLockController::instance().grabPartial();
}

void releaseWakeLock() {
    AidlWakeLockController::instance().release();
}

}  // namespace qti::ril::utils
