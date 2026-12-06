// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <semaphore.h>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>

namespace sdm {

class Clock {
 public:
  virtual ~Clock() = default;
  virtual std::chrono::steady_clock::time_point now() const = 0;
};

class OneShotSteadyClock : public Clock {
 public:
  std::chrono::steady_clock::time_point now() const override {
    return std::chrono::steady_clock::now();
  }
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
               const TimeoutCallback &timeoutCallback,
               std::unique_ptr<Clock> clock = std::make_unique<OneShotSteadyClock>());
  ~OneShotTimer();

  void start();
  void stop();
  void reset();
  void pause();
  void resume();

 private:
  void loop();
  TimerState checkForResetAndStop(TimerState state);

  std::thread mThread;
  std::unique_ptr<Clock> mClock;
  sem_t mSemaphore;
  std::string mName;
  Interval mInterval;
  ResetCallback mResetCallback;
  TimeoutCallback mTimeoutCallback;
  std::atomic<bool> mResetTriggered{false};
  std::atomic<bool> mStopTriggered{false};
  std::atomic<bool> mWaiting{false};
  std::atomic<bool> mPaused{false};
  std::atomic<int64_t> mLastResetTime{INT64_MIN};
};

static_assert(sizeof(OneShotTimer) == 0xb0, "OneShotTimer sizeof mismatch");

}  // namespace sdm
