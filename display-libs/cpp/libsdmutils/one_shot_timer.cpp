// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// ABI-locked `sdm::OneShotTimer` implementation verified byte-for-byte against
// Ghidra decompilation of prebuilt Xiaomi `libsdmutils.so` (sizeof == 0xb0).

#include <errno.h>
#include <log/log.h>
#include <pthread.h>
#include <semaphore.h>
#include <time.h>
#include <utils/Timers.h>

#include <atomic>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <utility>

namespace sdm {

class Clock {
 public:
  virtual ~Clock() = default;
  virtual std::chrono::steady_clock::time_point now() const = 0;
};

class OneShotTimer {
 public:
  using Interval = std::chrono::milliseconds;
  using ResetCallback = std::function<void()>;
  using TimeoutCallback = std::function<void()>;

  enum class TimerState {
    STOPPED = 0,
    RESET = 1,
    WAITING = 2,
    IDLE = 3,
  };

  OneShotTimer(std::string name, const Interval &interval, const ResetCallback &resetCallback,
               const TimeoutCallback &timeoutCallback, std::unique_ptr<Clock> clock);
  ~OneShotTimer();

  void start();
  void stop();
  void reset();
  void pause();
  void resume();

 private:
  void loop();
  TimerState checkForResetAndStop(TimerState state);

  std::thread mThread;                             // +0x00 (8B)
  std::unique_ptr<Clock> mClock;                   // +0x08 (8B)
  sem_t mSemaphore;                                // +0x10 (16B on bionic aarch64)
  std::string mName;                               // +0x20 (24B)
  Interval mInterval;                              // +0x38 (8B)
  ResetCallback mResetCallback;                    // +0x40 (48B)
  TimeoutCallback mTimeoutCallback;                // +0x70 (48B)
  std::atomic<bool> mResetTriggered{false};        // +0xa0 (1B)
  std::atomic<bool> mStopTriggered{false};         // +0xa1 (1B)
  std::atomic<bool> mWaiting{false};               // +0xa2 (1B)
  std::atomic<bool> mPaused{false};                // +0xa3 (1B)
  std::atomic<int64_t> mLastResetTime{INT64_MIN};  // +0xa8 (8B)

  friend void VerifyOneShotTimerAbi();
};

void VerifyOneShotTimerAbi() {
  static_assert(sizeof(OneShotTimer) == 0xb0, "OneShotTimer sizeof mismatch");
  static_assert(offsetof(OneShotTimer, mThread) == 0x00, "mThread offset");
  static_assert(offsetof(OneShotTimer, mClock) == 0x08, "mClock offset");
  static_assert(offsetof(OneShotTimer, mSemaphore) == 0x10, "mSemaphore offset");
  static_assert(offsetof(OneShotTimer, mName) == 0x20, "mName offset");
  static_assert(offsetof(OneShotTimer, mInterval) == 0x38, "mInterval offset");
  static_assert(offsetof(OneShotTimer, mResetCallback) == 0x40, "mResetCallback offset");
  static_assert(offsetof(OneShotTimer, mTimeoutCallback) == 0x70, "mTimeoutCallback offset");
  static_assert(offsetof(OneShotTimer, mResetTriggered) == 0xa0, "mResetTriggered offset");
  static_assert(offsetof(OneShotTimer, mStopTriggered) == 0xa1, "mStopTriggered offset");
  static_assert(offsetof(OneShotTimer, mWaiting) == 0xa2, "mWaiting offset");
  static_assert(offsetof(OneShotTimer, mPaused) == 0xa3, "mPaused offset");
  static_assert(offsetof(OneShotTimer, mLastResetTime) == 0xa8, "mLastResetTime offset");
}

static inline int64_t ClockNowNs(const Clock *clock) {
  return clock->now().time_since_epoch().count();
}

OneShotTimer::OneShotTimer(std::string name, const Interval &interval,
                           const ResetCallback &resetCallback,
                           const TimeoutCallback &timeoutCallback, std::unique_ptr<Clock> clock)
    : mClock(std::move(clock)),
      mName(std::move(name)),
      mInterval(interval),
      mResetCallback(resetCallback),
      mTimeoutCallback(timeoutCallback),
      mResetTriggered(false),
      mStopTriggered(false),
      mWaiting(false),
      mPaused(false),
      mLastResetTime(INT64_MIN) {
  LOG_ALWAYS_FATAL_IF(!mClock, "Clock must not be provided");
}

OneShotTimer::~OneShotTimer() {
  stop();
}

void OneShotTimer::start() {
  int result = sem_init(&mSemaphore, 0, 0);
  LOG_ALWAYS_FATAL_IF(result != 0, "sem_init failed");
  if (!mThread.joinable()) {
    mThread = std::thread(&OneShotTimer::loop, this);
  }
}

void OneShotTimer::stop() {
  mStopTriggered = true;
  if (mThread.joinable()) {
    int result = sem_post(&mSemaphore);
    LOG_ALWAYS_FATAL_IF(result != 0, "sem_post failed");
    mThread.join();
    result = sem_destroy(&mSemaphore);
    LOG_ALWAYS_FATAL_IF(result != 0, "sem_destroy failed");
  }
}

void OneShotTimer::reset() {
  mLastResetTime.store(ClockNowNs(mClock.get()), std::memory_order_release);
  mResetTriggered.store(true, std::memory_order_release);
  if (!mWaiting.load(std::memory_order_acquire)) {
    int result = sem_post(&mSemaphore);
    LOG_ALWAYS_FATAL_IF(result != 0, "sem_post failed");
  }
}

void OneShotTimer::pause() {
  mPaused.store(true, std::memory_order_release);
}

void OneShotTimer::resume() {
  if (mPaused.exchange(false, std::memory_order_acq_rel)) {
    int result = sem_post(&mSemaphore);
    LOG_ALWAYS_FATAL_IF(result != 0, "sem_post failed");
  }
}

OneShotTimer::TimerState OneShotTimer::checkForResetAndStop(TimerState state) {
  if (mStopTriggered.exchange(false, std::memory_order_acq_rel)) {
    return TimerState::STOPPED;
  }
  if (state != TimerState::STOPPED &&
      mResetTriggered.exchange(false, std::memory_order_acq_rel)) {
    return TimerState::RESET;
  }
  return state;
}

void OneShotTimer::loop() {
  if (pthread_setname_np(pthread_self(), mName.c_str()) != 0) {
    ALOGW("Failed to set thread name on dispatch thread");
  }

  TimerState state = TimerState::RESET;
  while (true) {
    bool triggerReset = false;
    bool triggerTimeout = false;

    state = checkForResetAndStop(state);
    if (state == TimerState::STOPPED) {
      break;
    }

    if (state == TimerState::IDLE) {
      int result = sem_wait(&mSemaphore);
      if (result != 0 && errno != EINTR) {
        ALOGE("sem_wait failed (%d)", errno);
        break;
      }
      continue;
    }

    if (state == TimerState::RESET) {
      triggerReset = true;
    }

    if (triggerReset && mResetCallback) {
      mResetCallback();
    }

    state = checkForResetAndStop(TimerState::WAITING);
    if (state == TimerState::STOPPED) {
      break;
    }

    int64_t interval_ns = static_cast<int64_t>(mInterval.count()) * 1000000LL;
    int64_t triggerTime = ClockNowNs(mClock.get()) + interval_ns;
    state = TimerState::WAITING;

    while (true) {
      if (mPaused.load(std::memory_order_acquire)) {
        mWaiting.store(true, std::memory_order_release);
        int result = sem_wait(&mSemaphore);
        if (result != 0 && errno != EINTR) {
          ALOGE("sem_wait failed (%d)", errno);
          mWaiting.store(false, std::memory_order_release);
          return;
        }
        mWaiting.store(false, std::memory_order_release);
        state = checkForResetAndStop(TimerState::WAITING);
        if (state == TimerState::STOPPED) {
          return;
        }
      }

      int64_t wait_ns = triggerTime - ClockNowNs(mClock.get());
      if (wait_ns > 0) {
        mWaiting.store(true, std::memory_order_release);
        int64_t abs_ns = systemTime(SYSTEM_TIME_MONOTONIC) + wait_ns;
        struct timespec ts;
        ts.tv_sec = abs_ns / 1000000000LL;
        ts.tv_nsec = abs_ns % 1000000000LL;
        int result = sem_clockwait(&mSemaphore, CLOCK_MONOTONIC, &ts);
        if (result != 0 && errno != EINTR && errno != ETIMEDOUT) {
          ALOGE("sem_clockwait failed (%d)", errno);
          mWaiting.store(false, std::memory_order_release);
          return;
        }
      }
      mWaiting.store(false, std::memory_order_release);

      state = checkForResetAndStop(state);
      if (state == TimerState::STOPPED) {
        return;
      }
      if (state == TimerState::RESET) {
        triggerTime = mLastResetTime.load(std::memory_order_acquire) + interval_ns;
        state = TimerState::WAITING;
        continue;
      }
      if (state == TimerState::WAITING && !mPaused.load(std::memory_order_acquire)) {
        if (triggerTime - ClockNowNs(mClock.get()) <= 0) {
          triggerTimeout = true;
          state = TimerState::IDLE;
          break;
        }
      }
    }

    if (triggerTimeout && mTimeoutCallback) {
      mTimeoutCallback();
    }
  }
}

}  // namespace sdm
