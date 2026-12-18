// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "vendor.yasvara.vibrator"

#include "VibratorService.h"

#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <log/log.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>

namespace aidl::android::hardware::vibrator {

namespace {

constexpr int32_t kComposeDelayMaxMs = 1000;
constexpr int32_t kComposeSizeMax = YAS_VIB_MAX_COMPOSE_STEPS;
constexpr int32_t kCustomDataLen = 3;

inline bool testBit(size_t bit, const uint8_t* array) {
    return (array[bit / 8] & (1u << (bit % 8))) != 0;
}

inline int64_t monoNs() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1'000'000'000LL + ts.tv_nsec;
}

inline bool isReskinId(int32_t id) {
    return id > YAS_VIB_RESKIN_BASE_ID && id < YAS_VIB_RESKIN_BASE_ID + YAS_VIB_RESKIN_COUNT;
}

inline bool isSupportedName(const char* name) {
    return strcmp(name, "si_haptic") == 0 || strcmp(name, "qcom-hv-haptics") == 0 ||
           strcmp(name, "qti-haptics") == 0 || strcmp(name, "aw8697_haptic") == 0 ||
           strcmp(name, "awinic_haptic") == 0;
}

}  // namespace

// ---------------------------------------------------------------------------
// SiHapticFF (single persistent /dev/input/event* FD)
// ---------------------------------------------------------------------------

SiHapticFF::SiHapticFF() {
    DIR* dp = opendir("/dev/input");
    if (!dp) {
        ALOGE("opendir(/dev/input) failed: errno=%d", errno);
        return;
    }

    struct dirent* entry = nullptr;
    char path[PATH_MAX];
    char name[64];
    uint8_t ffBits[(FF_CNT + 7) / 8] = {};

    while ((entry = readdir(dp)) != nullptr) {
        if (entry->d_name[0] == '.') continue;
        snprintf(path, sizeof(path), "/dev/input/%s", entry->d_name);
        int fd = TEMP_FAILURE_RETRY(open(path, O_RDWR | O_CLOEXEC));
        if (fd < 0) continue;

        memset(name, 0, sizeof(name));
        if (TEMP_FAILURE_RETRY(ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name)) < 0 ||
            !isSupportedName(name)) {
            close(fd);
            continue;
        }

        memset(ffBits, 0, sizeof(ffBits));
        if (TEMP_FAILURE_RETRY(ioctl(fd, EVIOCGBIT(EV_FF, sizeof(ffBits)), ffBits)) < 0) {
            close(fd);
            continue;
        }

        if (testBit(FF_CONSTANT, ffBits) || testBit(FF_PERIODIC, ffBits)) {
            mFd = fd;
            mSupportEffects = testBit(FF_CUSTOM, ffBits);
            mSupportGain = testBit(FF_GAIN, ffBits);
            ALOGI("detected FF haptic '%s' at %s (effects=%d gain=%d)", name, path,
                  mSupportEffects, mSupportGain);
            break;
        }
        close(fd);
    }

    closedir(dp);
}

SiHapticFF::~SiHapticFF() {
    if (mFd >= 0) {
        close(mFd);
        mFd = -1;
    }
}

int SiHapticFF::playLocked(int32_t effectId, uint32_t timeoutMs, int32_t* playLengthMs) {
    if (mFd < 0) {
        if (playLengthMs) *playLengthMs = 0;
        return 0;
    }

    if (timeoutMs != 0) {
        if (mCurrAppId != -1) {
            if (TEMP_FAILURE_RETRY(ioctl(mFd, EVIOCRMFF, mCurrAppId)) == -1) {
                ALOGE("EVIOCRMFF failed: errno=%d", errno);
                mCurrAppId = -1;
                return -1;
            }
            mCurrAppId = -1;
        }

        struct ff_effect effect{};
        int16_t data[kCustomDataLen] = {0, 0, 0};

        if (effectId >= 0) {
            data[0] = static_cast<int16_t>(effectId);
            effect.type = FF_PERIODIC;
            effect.u.periodic.waveform = FF_CUSTOM;
            effect.u.periodic.magnitude = mCurrMagnitude;
            effect.u.periodic.custom_data = data;
            effect.u.periodic.custom_len = sizeof(int16_t) * kCustomDataLen;
        } else {
            effect.type = FF_CONSTANT;
            effect.u.constant.level = mCurrMagnitude;
            effect.replay.length = static_cast<uint16_t>(std::min<uint32_t>(timeoutMs, 0xFFFFu));
        }

        effect.id = -1;
        effect.replay.delay = 0;

        if (TEMP_FAILURE_RETRY(ioctl(mFd, EVIOCSFF, &effect)) == -1) {
            ALOGE("EVIOCSFF failed: errno=%d", errno);
            return -1;
        }
        mCurrAppId = effect.id;

        if (effectId >= 0 && playLengthMs != nullptr) {
            *playLengthMs = static_cast<int32_t>(data[1]) * 1000 + data[2];
        }

        struct input_event play{};
        play.type = EV_FF;
        play.code = static_cast<uint16_t>(mCurrAppId);
        play.value = 1;
        if (TEMP_FAILURE_RETRY(write(mFd, &play, sizeof(play))) == -1) {
            ALOGE("write EV_FF failed: errno=%d", errno);
            TEMP_FAILURE_RETRY(ioctl(mFd, EVIOCRMFF, mCurrAppId));
            mCurrAppId = -1;
            return -1;
        }
    } else if (mCurrAppId != -1) {
        if (TEMP_FAILURE_RETRY(ioctl(mFd, EVIOCRMFF, mCurrAppId)) == -1) {
            ALOGE("EVIOCRMFF(off) failed: errno=%d", errno);
            mCurrAppId = -1;
            return -1;
        }
        mCurrAppId = -1;
    }

    return 0;
}

int SiHapticFF::on(int32_t timeoutMs) {
    std::lock_guard<std::mutex> lock(mLock);
    return playLocked(-1, static_cast<uint32_t>(std::max<int32_t>(timeoutMs, 0)), nullptr);
}

int SiHapticFF::off() {
    std::lock_guard<std::mutex> lock(mLock);
    return playLocked(-1, 0, nullptr);
}

int SiHapticFF::setAmplitude(float amplitude) {
    std::lock_guard<std::mutex> lock(mLock);
    if (mFd < 0) return 0;

    const int16_t mag = yas_vib_amplitude_to_ff_gain(amplitude);
    struct input_event ie{};
    ie.type = EV_FF;
    ie.code = FF_GAIN;
    ie.value = mag;

    if (TEMP_FAILURE_RETRY(write(mFd, &ie, sizeof(ie))) == -1) {
        ALOGE("write FF_GAIN failed: errno=%d", errno);
        return -1;
    }
    mCurrMagnitude = mag;
    return 0;
}

int SiHapticFF::playEffect(int32_t effectId, EffectStrength strength, int32_t* playLengthMs) {
    const int32_t mag = yas_vib_strength_to_ff_mag(static_cast<int32_t>(strength));
    if (mag < 0 || effectId > 32767) return -1;

    std::lock_guard<std::mutex> lock(mLock);
    mCurrMagnitude = static_cast<int16_t>(mag);
    return playLocked(effectId, 0xFFFFu, playLengthMs);
}

int SiHapticFF::playWave(int32_t ramId, float scale, int32_t* playLengthMs) {
    if (ramId < 0 || ramId >= YAS_VIB_RAM_WAVES) return -1;

    std::lock_guard<std::mutex> lock(mLock);
    mCurrMagnitude = yas_vib_scale_to_ff_mag(scale);
    return playLocked(ramId, 0xFFFFu, playLengthMs);
}

// ---------------------------------------------------------------------------
// VibratorService (`IVibrator/default`)
// ---------------------------------------------------------------------------

VibratorService::VibratorService(std::shared_ptr<SiHapticFF> ff,
                                 std::shared_ptr<StreamEngine> stream)
    : mFF(std::move(ff)), mStream(std::move(stream)) {
    mAsyncThread = std::thread([this] { asyncWorkerLoop(); });
}

VibratorService::~VibratorService() {
    {
        std::lock_guard<std::mutex> lock(mAsyncLock);
        mAsyncExit = true;
        mAsyncGen++;
    }
    mAsyncWake.notify_all();
    if (mAsyncThread.joinable()) mAsyncThread.join();
}

void VibratorService::cancelAsyncTask() {
    std::shared_ptr<IVibratorCallback> dropped;
    {
        std::lock_guard<std::mutex> lock(mAsyncLock);
        mAsyncGen++;
        if (mPendingTask.kind != TaskKind::NONE) {
            dropped = std::move(mPendingTask.callback);
            mPendingTask.kind = TaskKind::NONE;
        }
    }
    mAsyncWake.notify_all();
    if (dropped != nullptr) dropped->onComplete();
}

void VibratorService::scheduleTimerCallback(int32_t waitMs,
                                            std::shared_ptr<IVibratorCallback> callback) {
    if (callback == nullptr) return;
    std::shared_ptr<IVibratorCallback> dropped;
    {
        std::lock_guard<std::mutex> lock(mAsyncLock);
        if (mPendingTask.kind != TaskKind::NONE) dropped = std::move(mPendingTask.callback);
        mPendingTask.kind = TaskKind::TIMER_CALLBACK;
        mPendingTask.waitMs = std::max<int32_t>(waitMs, 0);
        mPendingTask.stepCount = 0;
        mPendingTask.callback = std::move(callback);
        mPendingTask.generation = ++mAsyncGen;
    }
    mAsyncWake.notify_all();
    if (dropped != nullptr) dropped->onComplete();
}

void VibratorService::scheduleRamCompose(const std::vector<CompositeEffect>& composite,
                                         std::shared_ptr<IVibratorCallback> callback) {
    std::shared_ptr<IVibratorCallback> dropped;
    {
        std::lock_guard<std::mutex> lock(mAsyncLock);
        if (mPendingTask.kind != TaskKind::NONE) dropped = std::move(mPendingTask.callback);
        mPendingTask.kind = TaskKind::RAM_COMPOSE;
        mPendingTask.waitMs = 0;
        const size_t n = std::min<size_t>(composite.size(), YAS_VIB_MAX_COMPOSE_STEPS);
        mPendingTask.stepCount = n;
        for (size_t i = 0; i < n; i++) {
            mPendingTask.steps[i].delay_ms = composite[i].delayMs;
            mPendingTask.steps[i].primitive = static_cast<int32_t>(composite[i].primitive);
            mPendingTask.steps[i].scale = composite[i].scale;
        }
        mPendingTask.callback = std::move(callback);
        mPendingTask.generation = ++mAsyncGen;
    }
    mAsyncWake.notify_all();
    if (dropped != nullptr) dropped->onComplete();
}

void VibratorService::asyncWorkerLoop() {
    std::unique_lock<std::mutex> lock(mAsyncLock);
    for (;;) {
        mAsyncWake.wait(lock, [this] { return mAsyncExit || mPendingTask.kind != TaskKind::NONE; });
        if (mAsyncExit) return;

        AsyncTask task = mPendingTask;
        mPendingTask.kind = TaskKind::NONE;
        mPendingTask.callback.reset();

        if (task.kind == TaskKind::TIMER_CALLBACK) {
            const bool canceled = mAsyncWake.wait_for(
                    lock, std::chrono::milliseconds(task.waitMs),
                    [&] { return mAsyncExit || mAsyncGen != task.generation; });
            lock.unlock();
            if (!canceled && task.callback != nullptr) {
                task.callback->onComplete();
            }
            lock.lock();
        } else if (task.kind == TaskKind::RAM_COMPOSE) {
            bool canceled = false;
            for (size_t i = 0; i < task.stepCount; i++) {
                const YasComposeStep& step = task.steps[i];
                if (step.delay_ms > 0) {
                    canceled = mAsyncWake.wait_for(
                            lock, std::chrono::milliseconds(step.delay_ms),
                            [&] { return mAsyncExit || mAsyncGen != task.generation; });
                    if (canceled) break;
                }
                if (step.primitive == static_cast<int32_t>(CompositePrimitive::NOOP)) continue;

                lock.unlock();
                int32_t playMs = 0;
                const auto prim = static_cast<CompositePrimitive>(step.primitive);
                const int32_t ramId = mStream->ramIdFor(prim);
                if (ramId >= 0) {
                    mFF->playWave(ramId, step.scale, &playMs);
                    if (mStream->hasTexture(ramId + 1)) {
                        playMs = mStream->bankDurationMs(ramId + 1);
                    }
                }
                lock.lock();
                if (mAsyncExit || mAsyncGen != task.generation) {
                    canceled = true;
                    break;
                }
                if (playMs > 0) {
                    canceled = mAsyncWake.wait_for(
                            lock, std::chrono::milliseconds(playMs),
                            [&] { return mAsyncExit || mAsyncGen != task.generation; });
                    if (canceled) {
                        lock.unlock();
                        mFF->off();
                        lock.lock();
                        break;
                    }
                }
            }
            lock.unlock();
            if (task.callback != nullptr) task.callback->onComplete();
            lock.lock();
        }
    }
}

int32_t VibratorService::textureForEffect(Effect effect) const {
    if (!mStream->ready()) return 0;
    if (effect < Effect::RINGTONE_1 || effect > Effect::RINGTONE_5) return 0;
    const int32_t wave = static_cast<int32_t>(effect) + 1;
    return mStream->hasTexture(wave) ? wave : 0;
}

bool VibratorService::playsFromRam(const std::vector<CompositeEffect>& composite) const {
    return std::all_of(composite.begin(), composite.end(), [this](const CompositeEffect& e) {
        return e.primitive == CompositePrimitive::NOOP || mStream->ramIdFor(e.primitive) >= 0;
    });
}

ndk::ScopedAStatus VibratorService::getCapabilities(int32_t* _aidl_return) {
    int32_t caps = IVibrator::CAP_ON_CALLBACK | IVibrator::CAP_EXTERNAL_CONTROL;
    if (mFF->supportsGain()) caps |= IVibrator::CAP_AMPLITUDE_CONTROL;
    if (mFF->supportsEffects()) caps |= IVibrator::CAP_PERFORM_CALLBACK;
    if (mStream->ready()) {
        caps |= IVibrator::CAP_COMPOSE_EFFECTS | IVibrator::CAP_AMPLITUDE_CONTROL;
    }
    *_aidl_return = caps;
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::off() {
    cancelAsyncTask();
    if (mStream->ready()) mStream->stop();
    if (mFF->off() != 0) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_SERVICE_SPECIFIC);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::on(int32_t timeoutMs,
                                       const std::shared_ptr<IVibratorCallback>& callback) {
    cancelAsyncTask();
    if (mStream->ready()) {
        mStream->stop();
        mStream->holdFollow(timeoutMs + 10);
    }
    if (mFF->on(timeoutMs) != 0) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_SERVICE_SPECIFIC);
    }
    scheduleTimerCallback(timeoutMs, callback);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::perform(Effect effect, EffectStrength strength,
                                            const std::shared_ptr<IVibratorCallback>& callback,
                                            int32_t* _aidl_return) {
    const float scale = yas_vib_strength_to_scale(static_cast<int32_t>(strength));
    if (scale < 0.0f) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }

    const int32_t wave = textureForEffect(effect);
    if (wave > YAS_VIB_RAM_WAVES) {
        cancelAsyncTask();
        mStream->playTexture(wave, scale, callback);
        *_aidl_return = mStream->bankDurationMs(wave) + 5;
        return ndk::ScopedAStatus::ok();
    }

    if ((effect < Effect::CLICK || effect > Effect::HEAVY_CLICK) && wave == 0) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }

    cancelAsyncTask();
    if (mStream->ready()) mStream->stop();

    int32_t playLengthMs = 0;
    if (mFF->playEffect(static_cast<int32_t>(effect), strength, &playLengthMs) != 0) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_SERVICE_SPECIFIC);
    }
    if (mStream->ready()) mStream->holdFollow(playLengthMs + 10);

    scheduleTimerCallback(playLengthMs, callback);
    *_aidl_return = playLengthMs;
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::getSupportedEffects(std::vector<Effect>* _aidl_return) {
    *_aidl_return = {Effect::CLICK, Effect::DOUBLE_CLICK, Effect::TICK,
                     Effect::THUD,  Effect::POP,          Effect::HEAVY_CLICK};
    for (int32_t id = static_cast<int32_t>(Effect::RINGTONE_1);
         id <= static_cast<int32_t>(Effect::RINGTONE_5); id++) {
        const auto eff = static_cast<Effect>(id);
        if (textureForEffect(eff) != 0) _aidl_return->push_back(eff);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::setAmplitude(float amplitude) {
    if (!mFF->supportsGain()) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }
    if (amplitude <= 0.0f || amplitude > 1.0f) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    if (mExternalControl.load(std::memory_order_relaxed)) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }
    if (mFF->setAmplitude(amplitude) != 0) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_SERVICE_SPECIFIC);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::setExternalControl(bool enabled) {
    mExternalControl.store(enabled, std::memory_order_relaxed);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::getCompositionDelayMax(int32_t* maxDelayMs) {
    *maxDelayMs = kComposeDelayMaxMs;
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::getCompositionSizeMax(int32_t* maxSize) {
    *maxSize = kComposeSizeMax;
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::getSupportedPrimitives(
        std::vector<CompositePrimitive>* supported) {
    *supported = {
            CompositePrimitive::NOOP,       CompositePrimitive::CLICK,
            CompositePrimitive::THUD,       CompositePrimitive::SPIN,
            CompositePrimitive::QUICK_RISE, CompositePrimitive::SLOW_RISE,
            CompositePrimitive::QUICK_FALL, CompositePrimitive::LIGHT_TICK,
            CompositePrimitive::LOW_TICK,
    };
    if (mStream->ready()) {
        const int32_t count = mStream->bankCount();
        for (int32_t wave = 1; wave <= count; wave++) {
            supported->push_back(static_cast<CompositePrimitive>(YAS_VIB_TEXTURE_BASE_ID + wave));
        }
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::getPrimitiveDuration(CompositePrimitive primitive,
                                                         int32_t* durationMs) {
    if (!mStream->ready()) {
        *durationMs = 0;
        return ndk::ScopedAStatus::ok();
    }
    const int32_t ramId = mStream->ramIdFor(primitive);
    *durationMs = (ramId >= 0 && mStream->hasTexture(ramId + 1))
                          ? mStream->bankDurationMs(ramId + 1)
                          : mStream->primitiveDurationMs(primitive);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::compose(const std::vector<CompositeEffect>& composite,
                                            const std::shared_ptr<IVibratorCallback>& callback) {
    if (composite.size() > static_cast<size_t>(kComposeSizeMax)) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }

    int32_t totalMs = 0;
    const int32_t maxTex = mStream->ready() ? mStream->bankCount() : 0;
    for (const auto& e : composite) {
        if (e.delayMs < 0 || e.delayMs > kComposeDelayMaxMs || e.scale < 0.0f || e.scale > 1.0f) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }
        const int32_t id = static_cast<int32_t>(e.primitive);
        const bool standard = (id >= 0 && id < YAS_VIB_RESKIN_COUNT);
        const bool texture = (id > YAS_VIB_TEXTURE_BASE_ID && id <= YAS_VIB_TEXTURE_BASE_ID + maxTex);
        if (!standard && !texture) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
        }
        int32_t dur = 0;
        getPrimitiveDuration(e.primitive, &dur);
        totalMs += dur + e.delayMs;
    }

    cancelAsyncTask();
    if (mStream->ready()) {
        if (!playsFromRam(composite)) {
            mStream->playComposition(composite, callback);
            return ndk::ScopedAStatus::ok();
        }
        mStream->stop();
        mStream->holdFollow(totalMs + 10);
    }

    scheduleRamCompose(composite, callback);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::getSupportedAlwaysOnEffects(
        std::vector<Effect>* _aidl_return __unused) {
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::alwaysOnEnable(int32_t id, Effect effect,
                                                   EffectStrength strength) {
    if (!mStream->ready()) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }
    if (isReskinId(id)) {
        mStream->setReskin(id - YAS_VIB_RESKIN_BASE_ID, static_cast<int32_t>(effect));
        return ndk::ScopedAStatus::ok();
    }
    if (id == YAS_VIB_BOOST_CHANNEL_ID) {
        mStream->setTextureBoost(static_cast<int32_t>(effect) / 100.0f);
        return ndk::ScopedAStatus::ok();
    }
    if (id == YAS_VIB_DRIVE_CHANNEL_ID) {
        const auto drive = (strength == EffectStrength::STRONG)   ? StreamEngine::Drive::STRONG
                           : (strength == EffectStrength::MEDIUM) ? StreamEngine::Drive::FIRM
                                                                  : StreamEngine::Drive::NORMAL;
        mStream->setDrive(drive);
        return ndk::ScopedAStatus::ok();
    }
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::alwaysOnDisable(int32_t id) {
    if (!mStream->ready()) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }
    if (isReskinId(id)) {
        mStream->setReskin(id - YAS_VIB_RESKIN_BASE_ID, 0);
        return ndk::ScopedAStatus::ok();
    }
    if (id == YAS_VIB_BOOST_CHANNEL_ID) {
        mStream->setTextureBoost(0.0f);
        return ndk::ScopedAStatus::ok();
    }
    if (id == YAS_VIB_DRIVE_CHANNEL_ID) {
        mStream->setDrive(StreamEngine::Drive::NORMAL);
        return ndk::ScopedAStatus::ok();
    }
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::getResonantFrequency(float* resonantFreqHz) {
    if (!mStream->ready()) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }
    *resonantFreqHz = yas_vib_get_f0();
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus VibratorService::getQFactor(float* qFactor __unused) {
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::getFrequencyResolution(float* freqResolutionHz __unused) {
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::getFrequencyMinimum(float* freqMinimumHz __unused) {
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::getBandwidthAmplitudeMap(
        std::vector<float>* _aidl_return __unused) {
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::getPwlePrimitiveDurationMax(int32_t* durationMs __unused) {
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::getPwleCompositionSizeMax(int32_t* maxSize __unused) {
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::getSupportedBraking(std::vector<Braking>* supported __unused) {
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus VibratorService::composePwle(
        const std::vector<PrimitivePwle>& composite __unused,
        const std::shared_ptr<IVibratorCallback>& callback __unused) {
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

// ---------------------------------------------------------------------------
// HentakFollower (`IVibrator/hentak`)
// ---------------------------------------------------------------------------

namespace {

class HentakFollower : public IVibratorDefault {
  public:
    HentakFollower(std::shared_ptr<SiHapticFF> ff, std::shared_ptr<StreamEngine> stream)
        : mFF(std::move(ff)), mStream(std::move(stream)) {
        yas_vib_hit_detector_reset(&mHit);
    }

    ndk::ScopedAStatus getCapabilities(int32_t* caps) override {
        *caps = IVibrator::CAP_AMPLITUDE_CONTROL;
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus setAmplitude(float level) override {
        if (!mRamMode.load(std::memory_order_relaxed)) {
            mStream->follow(level);
            return ndk::ScopedAStatus::ok();
        }
        std::lock_guard<std::mutex> lock(mHitLock);
        if (yas_vib_hit_detector_update(&mHit, level, monoNs()) != 0) {
            mFF->playWave(YAS_VIB_RAM_HEAVY_CLICK, level, nullptr);
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus off() override {
        {
            std::lock_guard<std::mutex> lock(mHitLock);
            yas_vib_hit_detector_reset(&mHit);
        }
        mStream->follow(0.0f);
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus setExternalControl(bool ram) override {
        if (mRamMode.exchange(ram, std::memory_order_relaxed) != ram) {
            mStream->follow(0.0f);
            std::lock_guard<std::mutex> lock(mHitLock);
            yas_vib_hit_detector_reset(&mHit);
            ALOGI("hentak game hits from %s", ram ? "RAM" : "RTP stream");
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus getInterfaceVersion(int32_t* version) override {
        *version = IVibrator::version;
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus getInterfaceHash(std::string* hash) override {
        *hash = IVibrator::hash;
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SiHapticFF> mFF;
    std::shared_ptr<StreamEngine> mStream;
    std::atomic<bool> mRamMode{false};
    std::mutex mHitLock;
    YasHentakHitDetector mHit{};
};

}  // namespace

std::shared_ptr<BnVibrator> makeHentakFollower(std::shared_ptr<SiHapticFF> ff,
                                               std::shared_ptr<StreamEngine> stream) {
    if (!stream || !stream->ready()) return nullptr;
    return ndk::SharedRefBase::make<IVibratorDelegator>(
            ndk::SharedRefBase::make<HentakFollower>(std::move(ff), std::move(stream)));
}

}  // namespace aidl::android::hardware::vibrator
