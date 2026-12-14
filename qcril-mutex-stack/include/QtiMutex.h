// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <pthread.h>
#include <sys/types.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <ostream>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

extern "C" {
void* qtimutex_recursive_mutex_create(void);
void qtimutex_recursive_mutex_destroy(void* m);
void qtimutex_recursive_mutex_lock(void* m);
bool qtimutex_recursive_mutex_try_lock(void* m);
void qtimutex_recursive_mutex_unlock(void* m);

void* qtimutex_shared_mutex_create(void);
void qtimutex_shared_mutex_destroy(void* m);
void qtimutex_shared_mutex_lock(void* m);
void qtimutex_shared_mutex_lock_shared(void* m);
bool qtimutex_shared_mutex_try_lock(void* m);
bool qtimutex_shared_mutex_try_lock_shared(void* m);
void qtimutex_shared_mutex_unlock(void* m);
void qtimutex_shared_mutex_unlock_shared(void* m);
}

void get_backtrace(unsigned long* buf, unsigned long max_frames);

namespace qtimutex {

using BacktraceArray = std::array<unsigned long, 10>;

enum class DeadlockDebugLevel : int32_t {
  DEFAULT = 0,
  DISABLED = 2,
};

void dump_stack(std::ostream& os, BacktraceArray& bt);

class QtiMutexDefaults {
 public:
  QtiMutexDefaults();
  ~QtiMutexDefaults() = default;

  static QtiMutexDefaults& getInstance();

  void setDefaultDeadlockTimeout(std::chrono::milliseconds timeout);
  void setDefaultDeadlockAction(std::function<void()> action);
  void setDefaultDeadlockLogger(std::function<void(std::string)> logger);
  void setDefaultDebugLogger(std::function<void(std::string)> logger);
  void setPropertyName(std::string name);
  void setDebugFlag(bool flag);
  void setDeadlockDebugLevel(DeadlockDebugLevel level);

  std::chrono::milliseconds getDeadlockTimeout();
  std::function<void()> getDeadlockAction();
  std::function<void(std::string)> getDeadlockLogger();
  std::function<void(std::string)> getDebugLogger();
  std::string getPropertyName();
  bool getDebugFlag();
  DeadlockDebugLevel getDeadlockDebugLevel();

  std::ostream& getOutputStream();
  void releaseOutputStream(std::ostream& os);

 private:
  std::chrono::milliseconds deadlock_timeout_;
  std::function<void()> deadlock_action_;
  std::function<void(std::string)> deadlock_logger_;
  std::function<void(std::string)> debug_logger_;
  std::string property_name_;
  bool debug_flag_;
  DeadlockDebugLevel deadlock_debug_level_;
};

class QtiRecursiveMutex;
class QtiSharedMutex;

class QtiRecursiveMutexHolder {
 public:
  explicit QtiRecursiveMutexHolder(QtiRecursiveMutex* owner)
      : owner_tid_(0), mutex_(owner) {}

  void retrieveLockBacktrace();
  void releaseLockBacktrace();
  void dump(std::ostream& os);

 private:
  pid_t owner_tid_;
  QtiRecursiveMutex* mutex_;
  std::vector<BacktraceArray> backtraces_;
};

class QtiSharedMutexHolder {
 public:
  explicit QtiSharedMutexHolder(QtiSharedMutex* owner)
      : exclusive_tid_(0),
        exclusive_backtrace_{},
        is_exclusive_locked_(false),
        mutex_(owner) {
    shared_map_.max_load_factor(1.0f);
  }

  void retrieveLockBacktrace();
  void releaseLockBacktrace();
  void retrieveSharedLockBacktrace();
  void releaseSharedLockBacktrace();
  void dump(std::ostream& os);

 private:
  pid_t exclusive_tid_;
  BacktraceArray exclusive_backtrace_;
  std::atomic<bool> is_exclusive_locked_;
  std::mutex shared_map_mutex_;
  std::unordered_map<pid_t, BacktraceArray> shared_map_;
  QtiSharedMutex* mutex_;
};

class QtiRecursiveMutex {
 public:
  QtiRecursiveMutex()
      : holder_(std::make_unique<QtiRecursiveMutexHolder>(this)),
        lock_count_(0) {}

  void lock();
  bool try_lock();
  void unlock();

 private:
  std::recursive_timed_mutex mutex_;
  std::unique_ptr<QtiRecursiveMutexHolder> holder_;
  std::atomic<uint32_t> lock_count_;
};

class QtiSharedMutex {
 public:
  QtiSharedMutex()
      : holder_(std::make_unique<QtiSharedMutexHolder>(this)),
        exclusive_lock_count_(0) {}

  void lock();
  void lock_shared();
  bool try_lock();
  bool try_lock_shared();
  void unlock();
  void unlock_shared();

 private:
  std::shared_timed_mutex mutex_;
  std::unique_ptr<QtiSharedMutexHolder> holder_;
  std::atomic<int32_t> exclusive_lock_count_;
};

class QtiShmMutex {
 public:
  QtiShmMutex();
  ~QtiShmMutex() = default;

  void lock();
  bool try_lock();
  void unlock();

 private:
  pthread_mutex_t mutex_;
};

class QtiShmConditionVariable {
 public:
  QtiShmConditionVariable();
  ~QtiShmConditionVariable();

  void notify_one();
  void notify_all();

 private:
  pthread_cond_t cond_;
};

static_assert(sizeof(QtiMutexDefaults) == 0xc0, "QtiMutexDefaults ABI size mismatch");
static_assert(alignof(QtiMutexDefaults) == 16, "QtiMutexDefaults ABI align mismatch");
static_assert(sizeof(QtiRecursiveMutexHolder) == 0x28, "QtiRecursiveMutexHolder ABI size mismatch");
static_assert(sizeof(QtiSharedMutexHolder) == 0xb8, "QtiSharedMutexHolder ABI size mismatch");
static_assert(sizeof(QtiRecursiveMutex) == 0x78, "QtiRecursiveMutex ABI size mismatch");
static_assert(sizeof(QtiSharedMutex) == 0xa0, "QtiSharedMutex ABI size mismatch");
static_assert(sizeof(QtiShmMutex) == 0x28, "QtiShmMutex ABI size mismatch");
static_assert(sizeof(QtiShmConditionVariable) == 0x30, "QtiShmConditionVariable ABI size mismatch");

}  // namespace qtimutex
