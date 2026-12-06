// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// ABI-compatible, zero-alloc replacement for Xiaomi's HWCFunctionTimer/HWCFunctionEntry
// and ReportMievent inside libdisplaydebug.so.
//
// Prebuilt Xiaomi HWCFunctionEntry copied std::string (heap alloc + free for strings >22B)
// on EVERY HWC call even when mCurrentStatus == false, and locked std::mutex + O(N) vector
// shift when enabled. This implementation:
//   - Fast-paths disabled state with a single atomic load and 0 heap allocations (~3ns).
//   - Uses `#![no_std]` Rust 64-slot stack-inline ring buffer + atomic FPS LUT when enabled.
//   - Lazily dlopens libmisight.so only if ReportMievent is actually called.

#include <debug_handler.h>
#include <dlfcn.h>
#include <utils/Timers.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "yasvara_display_rs.h"

namespace sdm {

struct FpsInfo {
  int fps = 60;
  uint64_t threshold_ns = 20000000;
};

struct HwcFunctionMessage {
  int display_id = 0;
  uint32_t fps = 60;
  std::string func_name;
  int64_t start_time = 0;
  int64_t duration = -1;
  uint64_t threshold = 0;
};

// ABI-matched globals exported by Xiaomi's libdisplaydebug.so
const char *file_dump_ = "/data/vendor/display/HWCFuncBuffer1";
std::map<unsigned int, FpsInfo> displayFpsMap;
void *storage_buffer_ = nullptr;
std::vector<HwcFunctionMessage> hwcFunctionMessage;
std::string saveBufferFunctionName1 = "DisplayBase::PerformHwCommit";
std::string saveBufferFunctionName2 = "SDMDisplayBuiltIn::CommitOrPrepare";
std::string saveBufferFunctionName3 = "ConcurrencyMgr::PresentDisplay";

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
  HWCFunctionEntry(int display_id, const std::string &func_name, bool save_to_buf);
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

  friend void VerifyHwcTimerAbi();
};

// Compile-time ABI parity locks verified against Ghidra libdisplaydebug.so
void VerifyHwcTimerAbi() {
  static_assert(sizeof(HwcFunctionMessage) == 0x38, "HwcFunctionMessage sizeof mismatch");
  static_assert(sizeof(HWCFunctionTimer) == 0x10, "HWCFunctionTimer sizeof mismatch");
  static_assert(sizeof(HWCFunctionEntry) == 0x40, "HWCFunctionEntry sizeof mismatch");
  static_assert(offsetof(HWCFunctionEntry, active_) == 0x38, "HWCFunctionEntry::active_ mismatch");
  static_assert(offsetof(HWCFunctionEntry, save_to_buf_) == 0x39,
                "HWCFunctionEntry::save_to_buf_ mismatch");
}

std::atomic<bool> HWCFunctionTimer::mLogSaving{false};
int HWCFunctionTimer::mCurrentmode = 2;
std::condition_variable HWCFunctionTimer::mLogSaveCond;
std::mutex HWCFunctionTimer::mLogSaveMutex;
bool HWCFunctionTimer::mCurrentStatus = false;
bool HWCFunctionTimer::mForceCopyToFile = false;
std::chrono::system_clock::time_point HWCFunctionTimer::mLastTriggerDumpTime =
    std::chrono::system_clock::now();
std::condition_variable HWCFunctionTimer::mCond;
std::mutex HWCFunctionTimer::mLogMutex;

HWCFunctionTimer::HWCFunctionTimer() {
  // Lazy: avoid spawning an idle dump thread & allocating 8KB at boot when disabled.
}

HWCFunctionTimer::~HWCFunctionTimer() {
  if (thread_.joinable()) {
    thread_.join();
  }
  if (storage_buffer_ != nullptr) {
    std::free(storage_buffer_);
    storage_buffer_ = nullptr;
  }
}

void HWCFunctionTimer::BuffersDump() {
  char buf[4096];
  size_t n = yas_hwc_timer_drain_formatted(reinterpret_cast<uint8_t *>(buf), sizeof(buf));
  if (n == 0) {
    return;
  }
  FILE *fp = std::fopen(file_dump_, "a");
  if (fp != nullptr) {
    std::fwrite(buf, 1, n, fp);
    std::fclose(fp);
  }
}

void HWCFunctionTimer::triggerDump() {
  auto now = std::chrono::system_clock::now();
  if (std::chrono::duration_cast<std::chrono::seconds>(now - mLastTriggerDumpTime).count() < 30) {
    return;
  }
  mLastTriggerDumpTime = now;
  if (!yas_hwc_timer_is_enabled()) {
    return;
  }
  std::lock_guard<std::mutex> lk(mLogSaveMutex);
  mForceCopyToFile = true;
  BuffersDump();
  mForceCopyToFile = false;
}

void HWCFunctionTimer::SetPowerMode(int mode) {
  mCurrentmode = mode;
  yas_hwc_timer_set_power_mode(mode);
}

void HWCFunctionTimer::noticeTimerFps(int display_id, int fps) {
  yas_hwc_timer_set_fps(display_id, fps);
}

void HWCFunctionTimer::saveLogToBuffer() {
  if (!mLogSaving.load(std::memory_order_acquire)) {
    mLogSaveCond.notify_one();
  }
}

void HWCFunctionTimer::addFunctionMessage(HwcFunctionMessage msg) {
  yas_hwc_timer_record_enter(msg.display_id, msg.fps,
                             reinterpret_cast<const uint8_t *>(msg.func_name.data()),
                             msg.func_name.size(), msg.start_time, msg.threshold);
}

void HWCFunctionTimer::updateFunctionMessage(int display_id, const std::string &func_name,
                                             long duration) {
  yas_hwc_timer_record_exit(display_id, reinterpret_cast<const uint8_t *>(func_name.data()),
                            func_name.size(), static_cast<int64_t>(duration));
}

void HWCFunctionTimer::hwcFunctiontimerSwitch(bool enable) {
  mCurrentStatus = enable;
  yas_hwc_timer_set_enabled(enable);
}

HWCFunctionEntry::HWCFunctionEntry(int display_id, const std::string &func_name, bool save_to_buf)
    : display_id_(display_id),
      fps_(60),
      func_name_(),  // SSO empty: 0 heap allocations even when enabled!
      start_time_(0),
      duration_(0),
      threshold_(0),
      active_(false),
      save_to_buf_(false),
      reserved_(0),
      slot_token_(0xFFFFFFFFu) {
  if (!yas_hwc_timer_is_enabled()) {
    return;
  }
  active_ = true;
  save_to_buf_ = save_to_buf;
  start_time_ = systemTime(SYSTEM_TIME_MONOTONIC);
  yas_hwc_timer_get_fps_info(display_id, &fps_, &threshold_);
  slot_token_ = yas_hwc_timer_record_enter(display_id, fps_,
                                           reinterpret_cast<const uint8_t *>(func_name.data()),
                                           func_name.size(), start_time_, threshold_);
}

HWCFunctionEntry::~HWCFunctionEntry() {
  if (!active_) {
    return;
  }
  duration_ = systemTime(SYSTEM_TIME_MONOTONIC) - start_time_;
  yas_hwc_timer_record_exit_slot(slot_token_, duration_);
  if (static_cast<uint64_t>(duration_) > threshold_ && save_to_buf_ &&
      yas_hwc_timer_get_power_mode() == 2) {
    HWCFunctionTimer::saveLogToBuffer();
  }
}

const char *GetEventNameString(int event_id) {
  return yas_hwc_event_name(event_id);
}

void ReportMievent(int event_id, int err_type) {
  const char *name = yas_hwc_event_name(event_id);
  if (std::strcmp(name, "unknow") == 0) {
    return;
  }

  // Lazily bridge to libmisight.so if present, avoiding a hard proprietary DT_NEEDED dep.
  struct MiEventOpaque {
    uint64_t words[3];
  };
  using CtorFn = void (*)(MiEventOpaque *, unsigned int);
  using DtorFn = void (*)(MiEventOpaque *);
  using PutIntFn = void (*)(MiEventOpaque *, const std::string &, int);
  using SendFn = void (*)(MiEventOpaque &);

  static std::once_flag once;
  static CtorFn ctor_fn = nullptr;
  static DtorFn dtor_fn = nullptr;
  static PutIntFn put_int_fn = nullptr;
  static SendFn send_fn = nullptr;
  static std::atomic<int> counts[4] = {{0}, {0}, {0}, {0}};

  std::call_once(once, []() {
    void *h = dlopen("libmisight.so", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return;
    ctor_fn = reinterpret_cast<CtorFn>(dlsym(h, "_ZN7android7MiEventC1Ej"));
    dtor_fn = reinterpret_cast<DtorFn>(dlsym(h, "_ZN7android7MiEventD1Ev"));
    put_int_fn = reinterpret_cast<PutIntFn>(
        dlsym(h, "_ZN7android7MiEvent6putIntERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_"
                 "9allocatorIcEEEEi"));
    send_fn = reinterpret_cast<SendFn>(dlsym(h, "_ZN7android7MiSight9sendEventERNS_7MiEventE"));
  });

  int idx = 0;
  switch (event_id) {
    case 0x364cc5ba: idx = 0; break;
    case 0x364cc5bc: idx = 1; break;
    case 0x364cc995: idx = 2; break;
    case 0x364cc996: idx = 3; break;
    default: return;
  }
  int cnt = counts[idx].fetch_add(1, std::memory_order_relaxed) + 1;
  if (!ctor_fn || !dtor_fn || !put_int_fn || !send_fn) {
    return;
  }

  MiEventOpaque ev = {};
  ctor_fn(&ev, static_cast<unsigned int>(event_id));
  put_int_fn(&ev, std::string(name), cnt);
  put_int_fn(&ev, std::string("err_type"), err_type);
  send_fn(ev);
  dtor_fn(&ev);
}

}  // namespace sdm
