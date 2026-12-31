// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "yasvara-power"

#include "PowerService.h"

#include <cutils/properties.h>
#include <log/log.h>
#include <time.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstring>

namespace yasvara::power {

namespace {

constexpr int32_t kDefaultInteractionMs = 80;
constexpr int32_t kMaxInteractionMs = 5000;
constexpr int32_t kLaunchDurationMs = 2000;
constexpr int32_t kCameraLaunchDurationMs = 1000;
constexpr int32_t kMaxCameraLaunchDurationMs = 5000;

int32_t modeToHintId(Mode type) {
    switch (type) {
        case Mode::DOUBLE_TAP_TO_WAKE:
            return YAS_HINT_DOUBLE_TAP_TO_WAKE;
        case Mode::LOW_POWER:
            return YAS_HINT_LOW_POWER;
        case Mode::SUSTAINED_PERFORMANCE:
            return YAS_HINT_SUSTAINED_PERFORMANCE;
        case Mode::FIXED_PERFORMANCE:
            return YAS_HINT_FIXED_PERFORMANCE;
        case Mode::LAUNCH:
            return YAS_HINT_LAUNCH;
        case Mode::EXPENSIVE_RENDERING:
            return YAS_HINT_EXPENSIVE_RENDERING;
        case Mode::INTERACTIVE:
            return YAS_HINT_INTERACTIVE;
        case Mode::DEVICE_IDLE:
            return YAS_HINT_DEVICE_IDLE;
        case Mode::DISPLAY_INACTIVE:
            return YAS_HINT_DISPLAY_INACTIVE;
        case Mode::AUDIO_STREAMING_LOW_LATENCY:
            return YAS_HINT_AUDIO_STREAMING_LOW_LATENCY;
        case Mode::CAMERA_STREAMING_LOW:
            return YAS_HINT_CAMERA_STREAMING_LOW;
        case Mode::CAMERA_STREAMING_MID:
            return YAS_HINT_CAMERA_STREAMING_MID;
        case Mode::CAMERA_STREAMING_HIGH:
            return YAS_HINT_CAMERA_STREAMING_HIGH;
        case Mode::GAME:
            return YAS_HINT_GAME;
        case Mode::GAME_LOADING:
            return YAS_HINT_GAME_LOADING;
        default:
            return -1;
    }
}

int32_t boostToHintId(Boost type) {
    switch (type) {
        case Boost::INTERACTION:
            return YAS_HINT_INTERACTION;
        case Boost::CAMERA_LAUNCH:
            return YAS_HINT_CAMERA_LAUNCH;
        default:
            return -1;
    }
}

}  // namespace

// ── PowerHintSessionImpl ────────────────────────────────────────────────────

PowerHintSessionImpl::PowerHintSessionImpl(PowerService* service, int32_t handle,
                                           int64_t sessionId, int32_t tgid, int32_t uid,
                                           const std::vector<int32_t>& threadIds,
                                           int64_t targetNs, SessionTag tag)
    : mService(service),
      mHandle(handle),
      mSessionId(sessionId),
      mTgid(tgid),
      mUid(uid),
      mTag(tag) {
    (void)targetNs;
    mTidCount = threadIds.size() < kMaxTids ? threadIds.size() : kMaxTids;
    for (size_t i = 0; i < mTidCount; ++i) {
        mTids[i] = threadIds[i];
    }
}

PowerHintSessionImpl::~PowerHintSessionImpl() {
    close();
}

void PowerHintSessionImpl::applyVoteToThreadsLocked(uint16_t uclampMin, uint16_t uclampMax) {
    if (uclampMin == mLastAppliedMin && uclampMax == mLastAppliedMax) {
        return;
    }
    for (size_t i = 0; i < mTidCount; ++i) {
        SysfsPool::setThreadUclamp(mTids[i], uclampMin, uclampMax);
    }
    mLastAppliedMin = uclampMin;
    mLastAppliedMax = uclampMax;
}

void PowerHintSessionImpl::resetThreadsOnStale() {
    std::lock_guard<std::mutex> lock(mSessionMutex);
    if (mClosed) return;
    applyVoteToThreadsLocked(0, 1024);
}

ndk::ScopedAStatus PowerHintSessionImpl::updateTargetWorkDuration(int64_t targetDurationNanos) {
    if (targetDurationNanos <= 0) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    std::lock_guard<std::mutex> slock(mSessionMutex);
    if (mClosed) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    std::lock_guard<std::mutex> alock(mService->adpfMutex());
    if (!yas_adpf_update_target(mHandle, targetDurationNanos)) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerHintSessionImpl::reportActualWorkDuration(
        const std::vector<WorkDuration>& actualDurations) {
    if (actualDurations.empty()) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }

    // Zero-heap stack staging buffer (64 frames max per batch).
    constexpr size_t kMaxBatch = 64;
    YasWorkDuration stackBuf[kMaxBatch];
    size_t total = actualDurations.size();
    size_t startIdx = total > kMaxBatch ? (total - kMaxBatch) : 0;
    size_t count = total - startIdx;
    for (size_t i = 0; i < count; ++i) {
        const auto& src = actualDurations[startIdx + i];
        stackBuf[i].timestamp_ns = src.timeStampNanos;
        stackBuf[i].duration_ns = src.durationNanos;
        stackBuf[i].cpu_duration_ns = src.cpuDurationNanos;
        stackBuf[i].gpu_duration_ns = src.gpuDurationNanos;
    }

    std::lock_guard<std::mutex> slock(mSessionMutex);
    if (mClosed || !mActive) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }

    int64_t nowNs = PowerService::nowMonotonicNs();
    YasAdpfVoteResult vote = {};
    {
        std::lock_guard<std::mutex> alock(mService->adpfMutex());
        if (!yas_adpf_report_actual(mHandle, stackBuf, count, nowNs, &vote)) {
            return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
        }
    }

    applyVoteToThreadsLocked(vote.uclamp_min, vote.uclamp_max);
    if (vote.stale_deadline_ns > 0) {
        mService->scheduleAdpfWatchdog(vote.stale_deadline_ns);
    }
    return ndk::ScopedAStatus::ok();
}

void PowerHintSessionImpl::applyInitialVote(uint16_t uclampMin, uint16_t uclampMax) {
    std::lock_guard<std::mutex> slock(mSessionMutex);
    if (mClosed || !mActive) {
        return;
    }
    applyVoteToThreadsLocked(uclampMin, uclampMax);
}

ndk::ScopedAStatus PowerHintSessionImpl::pause() {
    std::lock_guard<std::mutex> slock(mSessionMutex);
    if (mClosed || !mActive) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    mActive = false;
    {
        std::lock_guard<std::mutex> alock(mService->adpfMutex());
        yas_adpf_pause_session(mHandle);
    }
    applyVoteToThreadsLocked(0, 1024);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerHintSessionImpl::resume() {
    std::lock_guard<std::mutex> slock(mSessionMutex);
    if (mClosed || mActive) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    mActive = true;
    int64_t nowNs = PowerService::nowMonotonicNs();
    YasAdpfVoteResult vote = {};
    {
        std::lock_guard<std::mutex> alock(mService->adpfMutex());
        yas_adpf_resume_session(mHandle, nowNs, &vote);
    }
    if (vote.valid) {
        applyVoteToThreadsLocked(vote.uclamp_min, vote.uclamp_max);
        if (vote.stale_deadline_ns > 0) {
            mService->scheduleAdpfWatchdog(vote.stale_deadline_ns);
        }
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerHintSessionImpl::close() {
    std::lock_guard<std::mutex> slock(mSessionMutex);
    if (mClosed) {
        return ndk::ScopedAStatus::ok();
    }
    mClosed = true;
    mActive = false;
    applyVoteToThreadsLocked(0, 1024);
    {
        std::lock_guard<std::mutex> alock(mService->adpfMutex());
        yas_adpf_close_session(mHandle);
    }
    mService->unregisterSessionSlot(mHandle);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerHintSessionImpl::sendHint(SessionHint hint) {
    std::lock_guard<std::mutex> slock(mSessionMutex);
    if (mClosed) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    int64_t nowNs = PowerService::nowMonotonicNs();
    YasAdpfVoteResult vote = {};
    {
        std::lock_guard<std::mutex> alock(mService->adpfMutex());
        yas_adpf_send_hint(mHandle, static_cast<uint8_t>(hint), nowNs, &vote);
    }
    if (vote.valid && mActive) {
        applyVoteToThreadsLocked(vote.uclamp_min, vote.uclamp_max);
        if (vote.stale_deadline_ns > 0) {
            mService->scheduleAdpfWatchdog(vote.stale_deadline_ns);
        }
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerHintSessionImpl::setThreads(const std::vector<int32_t>& threadIds) {
    if (threadIds.empty()) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    std::lock_guard<std::mutex> slock(mSessionMutex);
    if (mClosed) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    // Reset old threads before replacing.
    for (size_t i = 0; i < mTidCount; ++i) {
        SysfsPool::setThreadUclamp(mTids[i], 0, 1024);
    }
    mTidCount = threadIds.size() < kMaxTids ? threadIds.size() : kMaxTids;
    for (size_t i = 0; i < mTidCount; ++i) {
        mTids[i] = threadIds[i];
    }
    if (mActive && (mLastAppliedMin != 0 || mLastAppliedMax != 1024)) {
        for (size_t i = 0; i < mTidCount; ++i) {
            SysfsPool::setThreadUclamp(mTids[i], mLastAppliedMin, mLastAppliedMax);
        }
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerHintSessionImpl::setMode(SessionMode type, bool enabled) {
    (void)type;
    (void)enabled;
    std::lock_guard<std::mutex> slock(mSessionMutex);
    if (mClosed) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerHintSessionImpl::getSessionConfig(SessionConfig* _aidl_return) {
    if (!_aidl_return) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    _aidl_return->id = mSessionId;
    return ndk::ScopedAStatus::ok();
}

// ── PowerService ────────────────────────────────────────────────────────────

PowerService::PowerService() : mSupportInfo(buildSupportInfo()) {
    yas_power_init();
}

PowerService::~PowerService() {
    {
        std::lock_guard<std::mutex> lock(mTimerMutex);
        mStopTimer = true;
    }
    mTimerCv.notify_all();
    if (mTimerThread.joinable()) {
        mTimerThread.join();
    }
}

int64_t PowerService::nowMonotonicNs() {
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

int64_t PowerService::nowMonotonicMs() {
    return nowMonotonicNs() / 1000000LL;
}

SupportInfo PowerService::buildSupportInfo() {
    SupportInfo info;
    info.usesSessions = true;

    uint64_t modeBits = 0;
    auto setModeBit = [&](Mode m) { modeBits |= (1ULL << static_cast<int>(m)); };
    setModeBit(Mode::DOUBLE_TAP_TO_WAKE);
    setModeBit(Mode::LOW_POWER);
    setModeBit(Mode::SUSTAINED_PERFORMANCE);
    setModeBit(Mode::FIXED_PERFORMANCE);
    setModeBit(Mode::LAUNCH);
    setModeBit(Mode::EXPENSIVE_RENDERING);
    setModeBit(Mode::INTERACTIVE);
    setModeBit(Mode::DEVICE_IDLE);
    setModeBit(Mode::DISPLAY_INACTIVE);
    setModeBit(Mode::AUDIO_STREAMING_LOW_LATENCY);
    setModeBit(Mode::CAMERA_STREAMING_LOW);
    setModeBit(Mode::CAMERA_STREAMING_MID);
    setModeBit(Mode::CAMERA_STREAMING_HIGH);
    setModeBit(Mode::GAME);
    setModeBit(Mode::GAME_LOADING);
    info.modes = static_cast<int64_t>(modeBits);

    uint64_t boostBits = 0;
    boostBits |= (1ULL << static_cast<int>(Boost::INTERACTION));
    boostBits |= (1ULL << static_cast<int>(Boost::CAMERA_LAUNCH));
    info.boosts = static_cast<int64_t>(boostBits);

    uint64_t hintBits = 0;
    hintBits |= (1ULL << static_cast<int>(SessionHint::CPU_LOAD_UP));
    hintBits |= (1ULL << static_cast<int>(SessionHint::CPU_LOAD_DOWN));
    hintBits |= (1ULL << static_cast<int>(SessionHint::CPU_LOAD_RESET));
    hintBits |= (1ULL << static_cast<int>(SessionHint::CPU_LOAD_RESUME));
    hintBits |= (1ULL << static_cast<int>(SessionHint::CPU_LOAD_SPIKE));
    info.sessionHints = static_cast<int64_t>(hintBits);

    uint64_t sessModeBits = 0;
    sessModeBits |= (1ULL << static_cast<int>(SessionMode::AUTO_CPU));
    sessModeBits |= (1ULL << static_cast<int>(SessionMode::AUTO_GPU));
    info.sessionModes = static_cast<int64_t>(sessModeBits);

    uint64_t tagBits = 0;
    tagBits |= (1ULL << static_cast<int>(SessionTag::OTHER));
    tagBits |= (1ULL << static_cast<int>(SessionTag::SURFACEFLINGER));
    tagBits |= (1ULL << static_cast<int>(SessionTag::HWUI));
    tagBits |= (1ULL << static_cast<int>(SessionTag::GAME));
    tagBits |= (1ULL << static_cast<int>(SessionTag::APP));
    tagBits |= (1ULL << static_cast<int>(SessionTag::SYSUI));
    info.sessionTags = static_cast<int64_t>(tagBits);

    info.compositionData.isSupported = false;
    info.compositionData.disableGpuFences = false;
    info.compositionData.maxBatchSize = 1;
    info.compositionData.alwaysBatch = false;

    info.headroom.isCpuSupported = false;
    info.headroom.isGpuSupported = false;
    info.headroom.cpuMinIntervalMillis = 0;
    info.headroom.gpuMinIntervalMillis = 0;

    return info;
}

void PowerService::start() {
    mSysfs.init();
    mSysfs.refreshCeilings();

    // Apply initial defaults (ResetOnInit parity with powerhint.json).
    YasNodeWriteOp ops[YAS_POWER_NODE_COUNT];
    int64_t nextDeadline = 0;
    {
        std::lock_guard<std::mutex> lock(mModeMutex);
        size_t n = yas_power_tick(nowMonotonicMs(), ops, YAS_POWER_NODE_COUNT, &nextDeadline);
        mSysfs.applyOps(ops, n);
    }

    // Restore persistent state props if framework restarted.
    char stateProp[PROPERTY_VALUE_MAX] = {};
    if (property_get("vendor.powerhal.state", stateProp, "") > 0 &&
        std::strcmp(stateProp, "SUSTAINED_PERFORMANCE") == 0) {
        setMode(Mode::SUSTAINED_PERFORMANCE, true);
    }

    mTimerThread = std::thread(&PowerService::timerLoop, this);
    ALOGI("Yasvara Rust Power HAL V7 started (SM8735 NEON + CRC32C, 0-alloc ADPF)");
}

void PowerService::timerLoop() {
    std::unique_lock<std::mutex> lock(mTimerMutex);
    while (!mStopTimer) {
        int64_t nowNs = nowMonotonicNs();
        int64_t nowMs = nowNs / 1000000LL;

        int64_t waitMs = 0;
        bool hasWait = false;
        if (mNextModeDeadlineMs > 0) {
            waitMs = mNextModeDeadlineMs > nowMs ? (mNextModeDeadlineMs - nowMs) : 0;
            hasWait = true;
        }
        if (mNextAdpfDeadlineNs > 0) {
            int64_t adpfWaitMs =
                    mNextAdpfDeadlineNs > nowNs ? ((mNextAdpfDeadlineNs - nowNs) / 1000000LL + 1) : 0;
            if (!hasWait || adpfWaitMs < waitMs) {
                waitMs = adpfWaitMs;
                hasWait = true;
            }
        }

        if (!hasWait) {
            mTimerCv.wait(lock);
        } else if (waitMs > 0) {
            mTimerCv.wait_for(lock, std::chrono::milliseconds(waitMs));
        }
        if (mStopTimer) break;

        nowNs = nowMonotonicNs();
        nowMs = nowNs / 1000000LL;
        bool runMode = (mNextModeDeadlineMs > 0 && nowMs >= mNextModeDeadlineMs);
        bool runAdpf = (mNextAdpfDeadlineNs > 0 && nowNs >= mNextAdpfDeadlineNs);
        if (runMode) mNextModeDeadlineMs = 0;
        if (runAdpf) mNextAdpfDeadlineNs = 0;
        lock.unlock();

        if (runMode) {
            YasNodeWriteOp ops[YAS_POWER_NODE_COUNT];
            int64_t nextMs = 0;
            {
                std::lock_guard<std::mutex> mlock(mModeMutex);
                mSysfs.refreshCeilings();
                size_t n = yas_power_tick(nowMs, ops, YAS_POWER_NODE_COUNT, &nextMs);
                mSysfs.applyOps(ops, n);
            }
            if (nextMs > 0) {
                std::lock_guard<std::mutex> tlock(mTimerMutex);
                if (mNextModeDeadlineMs == 0 || nextMs < mNextModeDeadlineMs) {
                    mNextModeDeadlineMs = nextMs;
                }
            }
        }

        if (runAdpf) {
            uint64_t expiredMask = 0;
            int64_t nextAdpfNs = 0;
            std::shared_ptr<PowerHintSessionImpl> toReset[YAS_POWER_MAX_SESSIONS];
            size_t resetCount = 0;
            {
                std::lock_guard<std::mutex> alock(mAdpfMutex);
                expiredMask = yas_adpf_expire_stale(nowNs, &nextAdpfNs);
                for (size_t i = 0; i < YAS_POWER_MAX_SESSIONS; ++i) {
                    if (expiredMask & (1ULL << i)) {
                        if (auto sp = mSessionSlots[i].lock()) {
                            toReset[resetCount++] = std::move(sp);
                        }
                    }
                }
            }
            if (nextAdpfNs > 0) {
                std::lock_guard<std::mutex> tlock(mTimerMutex);
                if (mNextAdpfDeadlineNs == 0 || nextAdpfNs < mNextAdpfDeadlineNs) {
                    mNextAdpfDeadlineNs = nextAdpfNs;
                }
            }
            for (size_t i = 0; i < resetCount; ++i) {
                toReset[i]->resetThreadsOnStale();
            }
        }

        lock.lock();
    }
}

void PowerService::unregisterSessionSlot(int32_t handle) {
    if (handle >= 0 && handle < YAS_POWER_MAX_SESSIONS) {
        std::lock_guard<std::mutex> alock(mAdpfMutex);
        mSessionSlots[handle].reset();
    }
}

void PowerService::scheduleAdpfWatchdog(int64_t deadlineNs) {
    std::lock_guard<std::mutex> lock(mTimerMutex);
    if (mNextAdpfDeadlineNs == 0 || deadlineNs < mNextAdpfDeadlineNs) {
        mNextAdpfDeadlineNs = deadlineNs;
        mTimerCv.notify_one();
    }
}

ndk::ScopedAStatus PowerService::setMode(Mode type, bool enabled) {
    if (type == Mode::DOUBLE_TAP_TO_WAKE) {
        std::lock_guard<std::mutex> lock(mModeMutex);
        mSysfs.setDoubleTapToWake(enabled);
        return ndk::ScopedAStatus::ok();
    }

    int32_t hintId = modeToHintId(type);
    if (hintId < 0) {
        return ndk::ScopedAStatus::ok();
    }

    int32_t durationMs = 0;
    if (type == Mode::LAUNCH && enabled) {
        durationMs = kLaunchDurationMs;
    }

    YasNodeWriteOp ops[YAS_POWER_NODE_COUNT];
    int64_t nextMs = 0;
    {
        std::lock_guard<std::mutex> lock(mModeMutex);
        mSysfs.refreshCeilings();
        size_t n = yas_power_set_hint(static_cast<uint8_t>(hintId), enabled ? 1 : 0, durationMs,
                                      nowMonotonicMs(), ops, YAS_POWER_NODE_COUNT, &nextMs);
        mSysfs.applyOps(ops, n);
    }

    if (nextMs > 0) {
        std::lock_guard<std::mutex> tlock(mTimerMutex);
        if (mNextModeDeadlineMs == 0 || nextMs < mNextModeDeadlineMs) {
            mNextModeDeadlineMs = nextMs;
            mTimerCv.notify_one();
        }
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerService::isModeSupported(Mode type, bool* _aidl_return) {
    if (!_aidl_return) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    int idx = static_cast<int>(type);
    *_aidl_return = (idx >= 0 && idx < 64) &&
                    ((static_cast<uint64_t>(mSupportInfo.modes) & (1ULL << idx)) != 0);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerService::setBoost(Boost type, int32_t durationMs) {
    int32_t hintId = boostToHintId(type);
    if (hintId < 0) {
        return ndk::ScopedAStatus::ok();
    }

    int32_t effDur = durationMs;
    if (type == Boost::INTERACTION) {
        if (effDur == 0) effDur = kDefaultInteractionMs;
        if (effDur > kMaxInteractionMs) effDur = kMaxInteractionMs;
    } else if (type == Boost::CAMERA_LAUNCH) {
        if (effDur == 0) effDur = kCameraLaunchDurationMs;
        if (effDur > kMaxCameraLaunchDurationMs) effDur = kMaxCameraLaunchDurationMs;
    }

    YasNodeWriteOp ops[YAS_POWER_NODE_COUNT];
    int64_t nextMs = 0;
    {
        std::lock_guard<std::mutex> lock(mModeMutex);
        mSysfs.refreshCeilings();
        size_t n = yas_power_set_hint(static_cast<uint8_t>(hintId), effDur >= 0 ? 1 : 0, effDur,
                                      nowMonotonicMs(), ops, YAS_POWER_NODE_COUNT, &nextMs);
        mSysfs.applyOps(ops, n);
    }

    if (nextMs > 0) {
        std::lock_guard<std::mutex> tlock(mTimerMutex);
        if (mNextModeDeadlineMs == 0 || nextMs < mNextModeDeadlineMs) {
            mNextModeDeadlineMs = nextMs;
            mTimerCv.notify_one();
        }
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerService::isBoostSupported(Boost type, bool* _aidl_return) {
    if (!_aidl_return) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    int idx = static_cast<int>(type);
    *_aidl_return = (idx >= 0 && idx < 64) &&
                    ((static_cast<uint64_t>(mSupportInfo.boosts) & (1ULL << idx)) != 0);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerService::createHintSession(
        int32_t tgid, int32_t uid, const std::vector<int32_t>& threadIds, int64_t durationNanos,
        std::shared_ptr<IPowerHintSession>* _aidl_return) {
    SessionConfig config;
    return createHintSessionWithConfig(tgid, uid, threadIds, durationNanos, SessionTag::OTHER,
                                       &config, _aidl_return);
}

ndk::ScopedAStatus PowerService::createHintSessionWithConfig(
        int32_t tgid, int32_t uid, const std::vector<int32_t>& threadIds, int64_t durationNanos,
        SessionTag tag, SessionConfig* config,
        std::shared_ptr<IPowerHintSession>* _aidl_return) {
    if (threadIds.empty() || !_aidl_return) {
        if (_aidl_return) *_aidl_return = nullptr;
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }

    int64_t nowNs = nowMonotonicNs();
    YasAdpfVoteResult initVote = {};
    int32_t handle = -1;
    int64_t sid = mNextSessionId.fetch_add(1, std::memory_order_relaxed);
    std::shared_ptr<PowerHintSessionImpl> session;

    {
        std::lock_guard<std::mutex> alock(mAdpfMutex);
        handle = yas_adpf_create_session(static_cast<uint8_t>(tag), durationNanos, nowNs,
                                         &initVote);
        if (handle < 0) {
            *_aidl_return = nullptr;
            return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
        }
        session = ndk::SharedRefBase::make<PowerHintSessionImpl>(this, handle, sid, tgid, uid,
                                                                 threadIds, durationNanos, tag);
        mSessionSlots[handle] = session;
    }

    if (initVote.valid) {
        session->applyInitialVote(initVote.uclamp_min, initVote.uclamp_max);
        if (initVote.stale_deadline_ns > 0) {
            scheduleAdpfWatchdog(initVote.stale_deadline_ns);
        }
    }

    if (config) {
        config->id = sid;
    }
    *_aidl_return = session;
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerService::getHintSessionPreferredRate(int64_t* _aidl_return) {
    if (!_aidl_return) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    *_aidl_return = yas_power_preferred_rate_ns();
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerService::getSessionChannel(int32_t tgid, int32_t uid,
                                                   ChannelConfig* _aidl_return) {
    (void)tgid;
    (void)uid;
    (void)_aidl_return;
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus PowerService::closeSessionChannel(int32_t tgid, int32_t uid) {
    (void)tgid;
    (void)uid;
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerService::getSupportInfo(SupportInfo* _aidl_return) {
    if (!_aidl_return) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    *_aidl_return = mSupportInfo;
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerService::getCpuHeadroom(const CpuHeadroomParams& in_params,
                                                CpuHeadroomResult* _aidl_return) {
    (void)in_params;
    (void)_aidl_return;
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus PowerService::getGpuHeadroom(const GpuHeadroomParams& in_params,
                                                GpuHeadroomResult* _aidl_return) {
    (void)in_params;
    (void)_aidl_return;
    return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
}

ndk::ScopedAStatus PowerService::sendCompositionData(
        const std::vector<CompositionData>& in_data) {
    (void)in_data;
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus PowerService::sendCompositionUpdate(const CompositionUpdate& in_update) {
    (void)in_update;
    return ndk::ScopedAStatus::ok();
}

binder_status_t PowerService::dump(int fd, const char** args, uint32_t numArgs) {
    (void)args;
    (void)numArgs;
    uint32_t modeMask = 0;
    uint32_t adpfActive = 0;
    {
        std::lock_guard<std::mutex> mlock(mModeMutex);
        modeMask = yas_power_active_mode_mask();
    }
    {
        std::lock_guard<std::mutex> alock(mAdpfMutex);
        adpfActive = yas_adpf_active_count();
    }
    char buf[256];
    int n = std::snprintf(buf, sizeof(buf),
                          "Yasvara SM8735 Rust Power HAL (IPower V7)\n"
                          "ActiveModeMask: 0x%08x\n"
                          "ActiveAdpfSessions: %u\n"
                          "PreferredRateNs: %lld\n",
                          modeMask, adpfActive,
                          static_cast<long long>(yas_power_preferred_rate_ns()));
    if (n > 0) {
        (void)TEMP_FAILURE_RETRY(write(fd, buf, static_cast<size_t>(n)));
    }
    return STATUS_OK;
}

}  // namespace yasvara::power
