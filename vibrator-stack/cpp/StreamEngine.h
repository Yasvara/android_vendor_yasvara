// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <aidl/android/hardware/vibrator/BnVibrator.h>
#include <yasvara_vibrator_rs.h>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

namespace aidl::android::hardware::vibrator {

// Thin zero-heap POSIX/mmap/ioctl driver wrapping the `#![no_std]` Rust DSP core
// (`libyasvara_vibrator_rs`) for `/dev/si_haptic`.
class StreamEngine {
  public:
    enum class Drive : uint8_t { NORMAL = 0, FIRM = 1, STRONG = 2 };

    StreamEngine();
    ~StreamEngine();

    StreamEngine(const StreamEngine&) = delete;
    StreamEngine& operator=(const StreamEngine&) = delete;

    bool ready() const { return mFd >= 0 && mRing != nullptr; }

    void playComposition(const std::vector<CompositeEffect>& composite,
                         std::shared_ptr<IVibratorCallback> callback);
    bool playTexture(int32_t wave, float scale, std::shared_ptr<IVibratorCallback> callback);
    void stop();

    // Live game audio haptic envelope (`IVibrator/hentak`).
    void follow(float level);
    void holdFollow(int32_t ms);

    int32_t bankCount() const { return yas_vib_bank_count(); }
    bool hasTexture(int32_t wave) const { return wave >= 1 && wave <= yas_vib_bank_count(); }
    int32_t bankDurationMs(int32_t wave) const { return yas_vib_bank_duration_ms(wave); }
    int32_t primitiveDurationMs(CompositePrimitive primitive) const;
    int32_t ramIdFor(CompositePrimitive primitive) const;

    void setReskin(int32_t primitive, int32_t wave);
    void setTextureBoost(float boost);
    void setDrive(Drive drive);

    static bool isTexture(CompositePrimitive primitive) {
        return static_cast<int32_t>(primitive) > YAS_VIB_TEXTURE_BASE_ID;
    }

  private:
    struct PendingJob {
        YasCompositionCursor cursor{};
        std::shared_ptr<IVibratorCallback> callback;
        uint64_t generation = 0;
    };

    void submitJob(PendingJob&& job);
    void workerLoop();
    void runFollow(uint64_t generation);
    int64_t followWaitLocked(int64_t nowNs) const;
    void snapshotReskin(int32_t out[YAS_VIB_RESKIN_COUNT]) const;

    int mFd = -1;
    YasSihMmapBuf* mRing = nullptr;

    std::array<std::atomic<int32_t>, YAS_VIB_RESKIN_COUNT> mReskin{};
    std::atomic<float> mBoost{0.0f};
    std::atomic<float> mDriveKnee{YAS_VIB_KNEE_NORMAL};

    std::atomic<float> mFollowLevel{0.0f};
    std::atomic<int64_t> mFollowStampNs{0};

    std::mutex mLock;
    std::condition_variable mWake;
    std::condition_variable mIdle;
    PendingJob mJob;
    bool mHasJob = false;
    bool mExit = false;
    bool mWorkerIdle = true;
    uint64_t mGeneration = 1;
    int64_t mFollowHoldUntilNs = 0;

    std::thread mThread;
};

}  // namespace aidl::android::hardware::vibrator
