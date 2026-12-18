// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <aidl/android/hardware/power/BnPower.h>
#include <aidl/android/hardware/power/BnPowerHintSession.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "SysfsPool.h"
#include "yasvara_power_rs.h"

namespace yasvara::power {

using ::aidl::android::hardware::power::BnPower;
using ::aidl::android::hardware::power::BnPowerHintSession;
using ::aidl::android::hardware::power::Boost;
using ::aidl::android::hardware::power::ChannelConfig;
using ::aidl::android::hardware::power::CompositionData;
using ::aidl::android::hardware::power::CompositionUpdate;
using ::aidl::android::hardware::power::CpuHeadroomParams;
using ::aidl::android::hardware::power::CpuHeadroomResult;
using ::aidl::android::hardware::power::GpuHeadroomParams;
using ::aidl::android::hardware::power::GpuHeadroomResult;
using ::aidl::android::hardware::power::IPowerHintSession;
using ::aidl::android::hardware::power::Mode;
using ::aidl::android::hardware::power::SessionConfig;
using ::aidl::android::hardware::power::SessionHint;
using ::aidl::android::hardware::power::SessionMode;
using ::aidl::android::hardware::power::SessionTag;
using ::aidl::android::hardware::power::SupportInfo;
using ::aidl::android::hardware::power::WorkDuration;

class PowerService;

class PowerHintSessionImpl : public BnPowerHintSession {
  public:
    PowerHintSessionImpl(PowerService* service, int32_t handle, int64_t sessionId,
                         int32_t tgid, int32_t uid, const std::vector<int32_t>& threadIds,
                         int64_t targetNs, SessionTag tag);
    ~PowerHintSessionImpl() override;

    ndk::ScopedAStatus updateTargetWorkDuration(int64_t targetDurationNanos) override;
    ndk::ScopedAStatus reportActualWorkDuration(
            const std::vector<WorkDuration>& actualDurations) override;
    ndk::ScopedAStatus pause() override;
    ndk::ScopedAStatus resume() override;
    ndk::ScopedAStatus close() override;
    ndk::ScopedAStatus sendHint(SessionHint hint) override;
    ndk::ScopedAStatus setThreads(const std::vector<int32_t>& threadIds) override;
    ndk::ScopedAStatus setMode(SessionMode type, bool enabled) override;
    ndk::ScopedAStatus getSessionConfig(SessionConfig* _aidl_return) override;

    void resetThreadsOnStale();
    void applyInitialVote(uint16_t uclampMin, uint16_t uclampMax);

  private:
    static constexpr size_t kMaxTids = 32;

    void applyVoteToThreadsLocked(uint16_t uclampMin, uint16_t uclampMax);

    PowerService* mService;
    int32_t mHandle;
    int64_t mSessionId;
    int32_t mTgid;
    int32_t mUid;
    SessionTag mTag;

    std::mutex mSessionMutex;
    bool mClosed = false;
    bool mActive = true;
    int32_t mTids[kMaxTids] = {};
    size_t mTidCount = 0;
    uint16_t mLastAppliedMin = 0;
    uint16_t mLastAppliedMax = 1024;
};

class PowerService : public BnPower {
  public:
    PowerService();
    ~PowerService() override;

    void start();

    ndk::ScopedAStatus setMode(Mode type, bool enabled) override;
    ndk::ScopedAStatus isModeSupported(Mode type, bool* _aidl_return) override;
    ndk::ScopedAStatus setBoost(Boost type, int32_t durationMs) override;
    ndk::ScopedAStatus isBoostSupported(Boost type, bool* _aidl_return) override;
    ndk::ScopedAStatus createHintSession(
            int32_t tgid, int32_t uid, const std::vector<int32_t>& threadIds,
            int64_t durationNanos, std::shared_ptr<IPowerHintSession>* _aidl_return) override;
    ndk::ScopedAStatus createHintSessionWithConfig(
            int32_t tgid, int32_t uid, const std::vector<int32_t>& threadIds,
            int64_t durationNanos, SessionTag tag, SessionConfig* config,
            std::shared_ptr<IPowerHintSession>* _aidl_return) override;
    ndk::ScopedAStatus getHintSessionPreferredRate(int64_t* _aidl_return) override;
    ndk::ScopedAStatus getSessionChannel(int32_t tgid, int32_t uid,
                                         ChannelConfig* _aidl_return) override;
    ndk::ScopedAStatus closeSessionChannel(int32_t tgid, int32_t uid) override;
    ndk::ScopedAStatus getSupportInfo(SupportInfo* _aidl_return) override;
    ndk::ScopedAStatus getCpuHeadroom(const CpuHeadroomParams& in_params,
                                      CpuHeadroomResult* _aidl_return) override;
    ndk::ScopedAStatus getGpuHeadroom(const GpuHeadroomParams& in_params,
                                      GpuHeadroomResult* _aidl_return) override;
    ndk::ScopedAStatus sendCompositionData(
            const std::vector<CompositionData>& in_data) override;
    ndk::ScopedAStatus sendCompositionUpdate(const CompositionUpdate& in_update) override;

    binder_status_t dump(int fd, const char** args, uint32_t numArgs) override;

    // Internal hooks for PowerHintSessionImpl
    std::mutex& adpfMutex() { return mAdpfMutex; }
    void unregisterSessionSlot(int32_t handle);
    void scheduleAdpfWatchdog(int64_t deadlineNs);

    static int64_t nowMonotonicNs();
    static int64_t nowMonotonicMs();

  private:
    static SupportInfo buildSupportInfo();
    void timerLoop();

    SysfsPool mSysfs;
    SupportInfo mSupportInfo;

    std::mutex mModeMutex;
    std::mutex mAdpfMutex;

    std::mutex mTimerMutex;
    std::condition_variable mTimerCv;
    bool mStopTimer = false;
    int64_t mNextModeDeadlineMs = 0;
    int64_t mNextAdpfDeadlineNs = 0;
    std::thread mTimerThread;

    std::atomic<int64_t> mNextSessionId{1};
    std::weak_ptr<PowerHintSessionImpl> mSessionSlots[YAS_POWER_MAX_SESSIONS];
};

}  // namespace yasvara::power
