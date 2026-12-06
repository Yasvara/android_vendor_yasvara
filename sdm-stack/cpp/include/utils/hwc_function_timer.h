// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>

namespace sdm {

struct HwcFunctionMessage {
  int display_id = 0;
  uint32_t fps = 60;
  std::string func_name;
  int64_t start_time = 0;
  int64_t duration = -1;
  uint64_t threshold = 0;
};

class HWCFunctionTimer {
 public:
  HWCFunctionTimer();
  virtual ~HWCFunctionTimer();

  static void BuffersDump();
  static void triggerDump();
  static void SetPowerMode(int mode);
  static void noticeTimerFps(int display_id, int fps);
  static void saveLogToBuffer();
  static void addFunctionMessage(HwcFunctionMessage msg);
  static void updateFunctionMessage(int display_id, const std::string &func_name, long duration);
  static void hwcFunctiontimerSwitch(bool enable);

  static std::atomic<bool> mLogSaving;
  static int mCurrentmode;
  static std::condition_variable mLogSaveCond;
  static std::mutex mLogSaveMutex;
  static bool mCurrentStatus;
  static bool mForceCopyToFile;
  static std::chrono::system_clock::time_point mLastTriggerDumpTime;
  static std::condition_variable mCond;
  static std::mutex mLogMutex;

 private:
  std::thread thread_;
};

class HWCFunctionEntry {
 public:
  HWCFunctionEntry(int display_id, const std::string &func_name, bool save_to_buf = false);
  ~HWCFunctionEntry();

 private:
  int display_id_;
  uint32_t fps_;
  std::string func_name_;
  int64_t start_time_;
  int64_t duration_;
  uint64_t threshold_;
  bool active_;
  bool save_to_buf_;
  uint16_t reserved_;
  uint32_t slot_token_;
};

static_assert(sizeof(HWCFunctionTimer) == 0x10, "HWCFunctionTimer sizeof mismatch");
static_assert(sizeof(HWCFunctionEntry) == 0x40, "HWCFunctionEntry sizeof mismatch");

const char *GetEventNameString(int event_id);
void ReportMievent(int event_id, int err_type);

}  // namespace sdm
