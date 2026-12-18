// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <aidl/android/hardware/vibrator/BnVibrator.h>
#include <yasvara_vibrator_rs.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "StreamEngine.h"

namespace aidl::android::hardware::vibrator {

// Persistent single-FD Linux EV_FF driver for `si_haptic` (`/dev/input/event*`).
// Zero `open()`/`close()` in hotpath, shared safely between `IVibrator/default`
// and `IVibrator/hentak`.
class SiHapticFF {
  public:
    SiHapticFF();
    ~SiHapticFF();

    SiHapticFF(const SiHapticFF&) = delete;
    SiHapticFF& operator=(const SiHapticFF&) = delete;

    bool isPresent() const { return mFd >= 0; }
    bool supportsGain() const { return mSupportGain; }
    bool supportsEffects() const { return mSupportEffects; }

    int on(int32_t timeoutMs);
    int off();
    int setAmplitude(float amplitude);
    int playEffect(int32_t effectId, EffectStrength strength, int32_t* playLengthMs);
    int playWave(int32_t ramId, float scale, int32_t* playLengthMs);

  private:
    int playLocked(int32_t effectId, uint32_t timeoutMs, int32_t* playLengthMs);

    int mFd = -1;
    int16_t mCurrAppId = -1;
    int16_t mCurrMagnitude = 0x7FFF;
    bool mSupportGain = false;
    bool mSupportEffects = false;
    std::mutex mLock;
};

// `android.hardware.vibrator.IVibrator/default` (V2)
class VibratorService : public BnVibrator {
  public:
    VibratorService(std::shared_ptr<SiHapticFF> ff, std::shared_ptr<StreamEngine> stream);
    ~VibratorService() override;

    ndk::ScopedAStatus getCapabilities(int32_t* _aidl_return) override;
    ndk::ScopedAStatus off() override;
    ndk::ScopedAStatus on(int32_t timeoutMs,
                          const std::shared_ptr<IVibratorCallback>& callback) override;
    ndk::ScopedAStatus perform(Effect effect, EffectStrength strength,
                               const std::shared_ptr<IVibratorCallback>& callback,
                               int32_t* _aidl_return) override;
    ndk::ScopedAStatus getSupportedEffects(std::vector<Effect>* _aidl_return) override;
    ndk::ScopedAStatus setAmplitude(float amplitude) override;
    ndk::ScopedAStatus setExternalControl(bool enabled) override;
    ndk::ScopedAStatus getCompositionDelayMax(int32_t* maxDelayMs) override;
    ndk::ScopedAStatus getCompositionSizeMax(int32_t* maxSize) override;
    ndk::ScopedAStatus getSupportedPrimitives(std::vector<CompositePrimitive>* supported) override;
    ndk::ScopedAStatus getPrimitiveDuration(CompositePrimitive primitive,
                                            int32_t* durationMs) override;
    ndk::ScopedAStatus compose(const std::vector<CompositeEffect>& composite,
                               const std::shared_ptr<IVibratorCallback>& callback) override;
    ndk::ScopedAStatus getSupportedAlwaysOnEffects(std::vector<Effect>* _aidl_return) override;
    ndk::ScopedAStatus alwaysOnEnable(int32_t id, Effect effect, EffectStrength strength) override;
    ndk::ScopedAStatus alwaysOnDisable(int32_t id) override;
    ndk::ScopedAStatus getResonantFrequency(float* resonantFreqHz) override;
    ndk::ScopedAStatus getQFactor(float* qFactor) override;
    ndk::ScopedAStatus getFrequencyResolution(float* freqResolutionHz) override;
    ndk::ScopedAStatus getFrequencyMinimum(float* freqMinimumHz) override;
    ndk::ScopedAStatus getBandwidthAmplitudeMap(std::vector<float>* _aidl_return) override;
    ndk::ScopedAStatus getPwlePrimitiveDurationMax(int32_t* durationMs) override;
    ndk::ScopedAStatus getPwleCompositionSizeMax(int32_t* maxSize) override;
    ndk::ScopedAStatus getSupportedBraking(std::vector<Braking>* supported) override;
    ndk::ScopedAStatus composePwle(const std::vector<PrimitivePwle>& composite,
                                   const std::shared_ptr<IVibratorCallback>& callback) override;

  private:
    enum class TaskKind : uint8_t { NONE = 0, TIMER_CALLBACK = 1, RAM_COMPOSE = 2 };

    struct AsyncTask {
        TaskKind kind = TaskKind::NONE;
        int32_t waitMs = 0;
        size_t stepCount = 0;
        YasComposeStep steps[YAS_VIB_MAX_COMPOSE_STEPS]{};
        std::shared_ptr<IVibratorCallback> callback;
        uint64_t generation = 0;
    };

    int32_t textureForEffect(Effect effect) const;
    bool playsFromRam(const std::vector<CompositeEffect>& composite) const;
    void scheduleTimerCallback(int32_t waitMs, std::shared_ptr<IVibratorCallback> callback);
    void scheduleRamCompose(const std::vector<CompositeEffect>& composite,
                            std::shared_ptr<IVibratorCallback> callback);
    void cancelAsyncTask();
    void asyncWorkerLoop();

    std::shared_ptr<SiHapticFF> mFF;
    std::shared_ptr<StreamEngine> mStream;
    std::atomic<bool> mExternalControl{false};

    // Single persistent worker replacing per-click `std::thread::detach()`
    std::mutex mAsyncLock;
    std::condition_variable mAsyncWake;
    AsyncTask mPendingTask;
    uint64_t mAsyncGen = 0;
    bool mAsyncExit = false;
    std::thread mAsyncThread;
};

// `android.hardware.vibrator.IVibrator/hentak` (V2)
std::shared_ptr<BnVibrator> makeHentakFollower(std::shared_ptr<SiHapticFF> ff,
                                               std::shared_ptr<StreamEngine> stream);

}  // namespace aidl::android::hardware::vibrator
