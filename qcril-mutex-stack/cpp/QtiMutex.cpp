// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#include "QtiMutex.h"

#include <cutils/properties.h>
#include <dlfcn.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace {

inline pid_t get_tid() {
  return static_cast<pid_t>(syscall(SYS_gettid));
}

bool is_bypass_enabled() {
  const std::string prop = qtimutex::QtiMutexDefaults::getInstance().getPropertyName();
  if (prop.empty()) {
    return false;
  }
  char val[PROPERTY_VALUE_MAX] = {};
  property_get(prop.c_str(), val, "");
  return std::memcmp(val, "false", 6) == 0;
}

inline bool is_debug_enabled() {
  return qtimutex::QtiMutexDefaults::getInstance().getDebugFlag();
}

inline bool is_backtrace_enabled() {
  return qtimutex::QtiMutexDefaults::getInstance().getDeadlockDebugLevel() !=
         qtimutex::DeadlockDebugLevel::DISABLED;
}

}  // namespace

void get_backtrace(unsigned long* buf, unsigned long max_frames) {
  if (buf == nullptr || max_frames == 0 || (max_frames >> 61) != 0) {
    return;
  }
  std::memset(buf, 0, max_frames * sizeof(unsigned long));

  pthread_attr_t attr;
  if (pthread_getattr_np(pthread_self(), &attr) != 0) {
    return;
  }
  void* stack_addr = nullptr;
  size_t stack_size = 0;
  const int rc = pthread_attr_getstack(&attr, &stack_addr, &stack_size);
  pthread_attr_destroy(&attr);
  if (rc != 0 || stack_addr == nullptr || stack_size < sizeof(uintptr_t) * 2) {
    return;
  }

  const uintptr_t stack_low = reinterpret_cast<uintptr_t>(stack_addr);
  const uintptr_t stack_high = stack_low + stack_size;
  uintptr_t fp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));

  for (unsigned long i = 0; i < max_frames; ++i) {
    if ((fp & 0xfU) != 0 || fp < stack_low || fp + sizeof(uintptr_t) * 2 > stack_high) {
      break;
    }
    const uintptr_t* frame = reinterpret_cast<const uintptr_t*>(fp);
    const uintptr_t next_fp = frame[0];
    const uintptr_t lr = frame[1];
    if (lr >= 4) {
      buf[i] = static_cast<unsigned long>(lr - 4);
    }
    if (next_fp <= fp || (next_fp & 0xfU) != 0 || next_fp >= stack_high) {
      break;
    }
    fp = next_fp;
  }
}

namespace qtimutex {

void dump_stack(std::ostream& os, BacktraceArray& bt) {
  auto logger = QtiMutexDefaults::getInstance().getDeadlockLogger();
  int idx = 0;

  for (unsigned long raw_addr : bt) {
    if (raw_addr == 0) {
      continue;
    }
    const uintptr_t addr = static_cast<uintptr_t>(raw_addr) & 0x7fffffffffULL;
    std::stringstream ss;
    ss << "#" << std::setw(2) << std::setfill('0') << std::dec << idx << ": 0x" << std::hex << addr
       << " | ";

    Dl_info info{};
    if (dladdr(reinterpret_cast<const void*>(addr), &info) != 0) {
      ss << (info.dli_sname ? info.dli_sname : "no symbol matching exact address") << " | ";
      ss << (info.dli_fname ? info.dli_fname : "pathname of .so not found") << " | ";
      if (info.dli_fbase != nullptr) {
        const uintptr_t base = reinterpret_cast<uintptr_t>(info.dli_fbase);
        const uintptr_t offset = (addr >= base) ? (addr - base) : 0;
        ss << info.dli_fbase << " (base address of .so) | " << std::hex << std::setw(16)
           << std::setfill('0') << offset << "(offset address) | ";
      } else {
        ss << "base address of .so not found | ";
      }
      if (info.dli_saddr != nullptr) {
        ss << info.dli_saddr << "(exact address of symbol)";
      }
      os << ss.rdbuf() << std::endl;
      if (logger) {
        logger(ss.str());
      }
    }
    ++idx;
  }
}

QtiMutexDefaults::QtiMutexDefaults()
    : deadlock_timeout_(std::chrono::milliseconds(300000)),
      deadlock_action_([]() { std::abort(); }),
      deadlock_logger_([](std::string) {}),
      debug_logger_([](std::string) {}),
      property_name_(),
      debug_flag_(false),
      deadlock_debug_level_(DeadlockDebugLevel::DEFAULT) {}

QtiMutexDefaults& QtiMutexDefaults::getInstance() {
  static QtiMutexDefaults instance;
  return instance;
}

void QtiMutexDefaults::setDefaultDeadlockTimeout(std::chrono::milliseconds timeout) {
  deadlock_timeout_ = timeout;
}

void QtiMutexDefaults::setDefaultDeadlockAction(std::function<void()> action) {
  deadlock_action_ = std::move(action);
}

void QtiMutexDefaults::setDefaultDeadlockLogger(std::function<void(std::string)> logger) {
  deadlock_logger_ = std::move(logger);
}

void QtiMutexDefaults::setDefaultDebugLogger(std::function<void(std::string)> logger) {
  debug_logger_ = std::move(logger);
}

void QtiMutexDefaults::setPropertyName(std::string name) {
  property_name_ = std::move(name);
}

void QtiMutexDefaults::setDebugFlag(bool flag) {
  debug_flag_ = flag;
}

void QtiMutexDefaults::setDeadlockDebugLevel(DeadlockDebugLevel level) {
  deadlock_debug_level_ = level;
}

std::chrono::milliseconds QtiMutexDefaults::getDeadlockTimeout() {
  return deadlock_timeout_;
}

std::function<void()> QtiMutexDefaults::getDeadlockAction() {
  return deadlock_action_;
}

std::function<void(std::string)> QtiMutexDefaults::getDeadlockLogger() {
  return deadlock_logger_;
}

std::function<void(std::string)> QtiMutexDefaults::getDebugLogger() {
  return debug_logger_;
}

std::string QtiMutexDefaults::getPropertyName() {
  return property_name_;
}

bool QtiMutexDefaults::getDebugFlag() {
  return debug_flag_;
}

DeadlockDebugLevel QtiMutexDefaults::getDeadlockDebugLevel() {
  return deadlock_debug_level_;
}

std::ostream& QtiMutexDefaults::getOutputStream() {
  std::string path("/data/vendor/radio/deadlocklog");
  const time_t now = std::time(nullptr);
  struct tm tm_buf {};
  localtime_r(&now, &tm_buf);
  std::ostringstream oss;
  oss << std::put_time(&tm_buf, "%Y_%m_%d_%H_%M_%S");
  path.append(oss.str());
  return *(new std::ofstream(path.c_str(), std::ios_base::out));
}

void QtiMutexDefaults::releaseOutputStream(std::ostream& os) {
  delete &os;
}

void QtiRecursiveMutexHolder::retrieveLockBacktrace() {
  owner_tid_ = get_tid();
  BacktraceArray bt{};
  get_backtrace(bt.data(), bt.size());
  backtraces_.push_back(bt);
}

void QtiRecursiveMutexHolder::releaseLockBacktrace() {
  if (backtraces_.empty()) {
    std::abort();
  }
  backtraces_.pop_back();
}

void QtiRecursiveMutexHolder::dump(std::ostream& os) {
  if (backtraces_.empty()) {
    return;
  }
  auto logger = QtiMutexDefaults::getInstance().getDeadlockLogger();
  const std::string hdr = "[" + std::to_string(owner_tid_) + "] Thread is holding the recursive lock: ";
  os << "\n" << hdr << std::endl;
  if (logger) {
    logger(hdr);
  }
  for (size_t i = 0; i < backtraces_.size(); ++i) {
    const std::string sub = "#" + std::to_string(i) + " acquire:";
    if (logger) {
      logger(sub);
    }
    os << sub << std::endl;
    dump_stack(os, backtraces_[i]);
  }
}

void QtiSharedMutexHolder::retrieveLockBacktrace() {
  if (is_exclusive_locked_.load(std::memory_order_acquire)) {
    auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
    if (dbg) {
      dbg("QtiSharedMutexHolder::retrieveLockBacktrace :trying to relock while holding the exclusive access lock");
    }
    std::abort();
  }
  is_exclusive_locked_.store(true, std::memory_order_release);
  exclusive_tid_ = get_tid();
  get_backtrace(exclusive_backtrace_.data(), exclusive_backtrace_.size());
}

void QtiSharedMutexHolder::releaseLockBacktrace() {
  if (!is_exclusive_locked_.load(std::memory_order_acquire)) {
    auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
    if (dbg) {
      dbg("QtiSharedMutexHolder::releaseLockBacktrace :trying to unlock without holding the lock");
    }
    std::abort();
  }
  is_exclusive_locked_.store(false, std::memory_order_release);
}

void QtiSharedMutexHolder::retrieveSharedLockBacktrace() {
  BacktraceArray bt{};
  const pid_t tid = get_tid();
  get_backtrace(bt.data(), bt.size());

  std::unique_lock<std::mutex> lk(shared_map_mutex_);
  if (shared_map_.find(tid) != shared_map_.end()) {
    lk.unlock();
    auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
    if (dbg) {
      dbg("QtiSharedMutexHolder::retrieveSharedLockBacktrace :trying to relock while holding the share lock");
    }
    std::abort();
  }
  shared_map_.emplace(tid, bt);
}

void QtiSharedMutexHolder::releaseSharedLockBacktrace() {
  const pid_t tid = get_tid();
  std::unique_lock<std::mutex> lk(shared_map_mutex_);
  auto it = shared_map_.find(tid);
  if (it == shared_map_.end()) {
    lk.unlock();
    auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
    if (dbg) {
      dbg("QtiSharedMutexHolder::releaseSharedLockBacktrace :trying to unlock_shared without holding the lock");
    }
    std::abort();
  }
  shared_map_.erase(it);
}

void QtiSharedMutexHolder::dump(std::ostream& os) {
  auto logger = QtiMutexDefaults::getInstance().getDeadlockLogger();
  if (is_exclusive_locked_.load(std::memory_order_acquire)) {
    const std::string msg =
        "[" + std::to_string(exclusive_tid_) + "] Thread is holding the exclusive lock :";
    os << "\n" << msg << std::endl;
    if (logger) {
      logger(msg);
    }
    dump_stack(os, exclusive_backtrace_);
  }
  std::lock_guard<std::mutex> lk(shared_map_mutex_);
  int i = 0;
  for (auto& kv : shared_map_) {
    const std::string msg =
        "[" + std::to_string(kv.first) + "] " + std::to_string(i++) + ": Thread is holding the shared_lock: ";
    os << "\n" << msg << std::endl;
    if (logger) {
      logger(msg);
    }
    dump_stack(os, kv.second);
  }
}

void QtiRecursiveMutex::lock() {
  if (is_bypass_enabled()) {
    mutex_.lock();
    return;
  }

  auto& defaults = QtiMutexDefaults::getInstance();
  auto dbg = defaults.getDebugLogger();
  auto dl_log = defaults.getDeadlockLogger();
  auto dl_act = defaults.getDeadlockAction();

  if (is_debug_enabled() && dbg) {
    dbg("Entering QtiRecursiveMutex::lock()");
  }

  if (mutex_.try_lock_for(defaults.getDeadlockTimeout())) {
    lock_count_.fetch_add(1, std::memory_order_acq_rel);
    if (is_backtrace_enabled() && holder_) {
      holder_->retrieveLockBacktrace();
    }
  } else {
    if (dl_log) {
      dl_log("FAILURE - QtiRecursiveMutex timeout.");
    }
    if (is_backtrace_enabled() && holder_) {
      std::ostream& os = defaults.getOutputStream();
      holder_->dump(os);
      defaults.releaseOutputStream(os);
    }
    if (dl_act) {
      dl_act();
    }
  }

  if (is_debug_enabled() && dbg) {
    dbg("Exiting QtiRecursiveMutex::lock()");
  }
}

bool QtiRecursiveMutex::try_lock() {
  if (is_bypass_enabled()) {
    return mutex_.try_lock();
  }

  auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
  if (is_debug_enabled() && dbg) {
    dbg("Entering QtiRecursiveMutex::try_lock()");
  }

  const bool acquired = mutex_.try_lock();
  if (acquired) {
    lock_count_.fetch_add(1, std::memory_order_acq_rel);
    if (is_backtrace_enabled() && holder_) {
      holder_->retrieveLockBacktrace();
    }
  }

  if (is_debug_enabled() && dbg) {
    dbg(acquired ? "Exiting QtiRecursiveMutex::try_lock() with return true"
                 : "Exiting QtiRecursiveMutex::try_lock() with return false");
  }
  return acquired;
}

void QtiRecursiveMutex::unlock() {
  if (lock_count_.fetch_sub(1, std::memory_order_relaxed) == 0) {
    std::abort();
  }

  if (is_bypass_enabled()) {
    mutex_.unlock();
    return;
  }

  auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
  if (is_debug_enabled() && dbg) {
    dbg("Entering QtiRecursiveMutex::unlock()");
  }

  if (is_backtrace_enabled() && holder_) {
    holder_->releaseLockBacktrace();
  }
  mutex_.unlock();

  if (is_debug_enabled() && dbg) {
    dbg("Exiting QtiRecursiveMutex::unlock()");
  }
}

void QtiSharedMutex::lock() {
  if (is_bypass_enabled()) {
    mutex_.lock();
    return;
  }

  auto& defaults = QtiMutexDefaults::getInstance();
  auto dbg = defaults.getDebugLogger();
  auto dl_log = defaults.getDeadlockLogger();
  auto dl_act = defaults.getDeadlockAction();

  if (is_debug_enabled() && dbg) {
    dbg("Entering QtiSharedMutex::lock()");
  }

  if (mutex_.try_lock_for(defaults.getDeadlockTimeout())) {
    exclusive_lock_count_.fetch_add(1, std::memory_order_seq_cst);
    if (is_backtrace_enabled() && holder_) {
      holder_->retrieveLockBacktrace();
    }
  } else {
    if (dl_log) {
      dl_log("FAILURE - QtiSharedMutex timeout.");
    }
    if (is_backtrace_enabled() && holder_) {
      std::ostream& os = defaults.getOutputStream();
      holder_->dump(os);
      defaults.releaseOutputStream(os);
    }
    if (dl_act) {
      dl_act();
    }
  }

  if (is_debug_enabled() && dbg) {
    dbg("Exiting QtiSharedMutex::lock()");
  }
}

void QtiSharedMutex::lock_shared() {
  if (is_bypass_enabled()) {
    mutex_.lock_shared();
    return;
  }

  auto& defaults = QtiMutexDefaults::getInstance();
  auto dbg = defaults.getDebugLogger();
  auto dl_log = defaults.getDeadlockLogger();
  auto dl_act = defaults.getDeadlockAction();

  if (is_debug_enabled() && dbg) {
    dbg("Entering QtiSharedMutex::lock_shared()");
  }

  if (mutex_.try_lock_shared_for(defaults.getDeadlockTimeout())) {
    if (is_backtrace_enabled() && holder_) {
      holder_->retrieveSharedLockBacktrace();
    }
  } else {
    if (dl_log) {
      dl_log("FAILURE - QtiSharedMutex timeout.");
    }
    if (is_backtrace_enabled() && holder_) {
      std::ostream& os = defaults.getOutputStream();
      holder_->dump(os);
      defaults.releaseOutputStream(os);
    }
    if (dl_act) {
      dl_act();
    }
  }

  if (is_debug_enabled() && dbg) {
    dbg("Exiting QtiSharedMutex::lock_shared()");
  }
}

bool QtiSharedMutex::try_lock() {
  if (is_bypass_enabled()) {
    return mutex_.try_lock();
  }

  auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
  if (is_debug_enabled() && dbg) {
    dbg("Entering QtiSharedMutex::try_lock()");
  }

  const bool acquired = mutex_.try_lock();
  if (acquired) {
    exclusive_lock_count_.fetch_add(1, std::memory_order_seq_cst);
    if (is_backtrace_enabled() && holder_) {
      holder_->retrieveLockBacktrace();
    }
  }

  if (is_debug_enabled() && dbg) {
    dbg(acquired ? "Exiting QtiSharedMutex::try_lock() with return true"
                 : "Exiting QtiSharedMutex::try_lock() with return false");
  }
  return acquired;
}

bool QtiSharedMutex::try_lock_shared() {
  if (is_bypass_enabled()) {
    return mutex_.try_lock_shared();
  }

  auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
  if (is_debug_enabled() && dbg) {
    dbg("Entering QtiSharedMutex::try_lock_shared()");
  }

  const bool acquired = mutex_.try_lock_shared();
  if (acquired) {
    if (is_backtrace_enabled() && holder_) {
      holder_->retrieveSharedLockBacktrace();
    }
  }

  if (is_debug_enabled() && dbg) {
    dbg(acquired ? "Exiting QtiSharedMutex::try_lock_shared() with return true"
                 : "Exiting QtiSharedMutex::try_lock_shared() with return false");
  }
  return acquired;
}

void QtiSharedMutex::unlock() {
  if (exclusive_lock_count_.fetch_sub(1, std::memory_order_relaxed) == 0) {
    std::abort();
  }

  if (is_bypass_enabled()) {
    mutex_.unlock();
    return;
  }

  auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
  if (is_debug_enabled() && dbg) {
    dbg("Entering QtiSharedMutex::unlock()");
  }

  if (is_backtrace_enabled() && holder_) {
    holder_->releaseLockBacktrace();
  }
  mutex_.unlock();

  if (is_debug_enabled() && dbg) {
    dbg("Exiting QtiSharedMutex::unlock()");
  }
}

void QtiSharedMutex::unlock_shared() {
  if (is_bypass_enabled()) {
    mutex_.unlock_shared();
    return;
  }

  auto dbg = QtiMutexDefaults::getInstance().getDebugLogger();
  if (is_debug_enabled() && dbg) {
    dbg("Entering QtiSharedMutex::unlock_shared()");
  }

  if (is_backtrace_enabled() && holder_) {
    holder_->releaseSharedLockBacktrace();
  }
  mutex_.unlock_shared();

  if (is_debug_enabled() && dbg) {
    dbg("Exiting QtiSharedMutex::unlock_shared()");
  }
}

QtiShmMutex::QtiShmMutex() {
  pthread_mutexattr_t attr{};
  pthread_mutexattr_init(&attr);
  pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
  pthread_mutex_init(&mutex_, &attr);
}

void QtiShmMutex::lock() {
  pthread_mutex_lock(&mutex_);
}

bool QtiShmMutex::try_lock() {
  return pthread_mutex_trylock(&mutex_) != 0;
}

void QtiShmMutex::unlock() {
  pthread_mutex_unlock(&mutex_);
}

QtiShmConditionVariable::QtiShmConditionVariable() {
  pthread_condattr_t attr{};
  pthread_condattr_init(&attr);
  if (pthread_condattr_setpshared(&attr, PTHREAD_PROCESS_SHARED) != 0) {
    std::abort();
  }
  pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
  pthread_cond_init(&cond_, &attr);
}

QtiShmConditionVariable::~QtiShmConditionVariable() {
  pthread_cond_destroy(&cond_);
}

void QtiShmConditionVariable::notify_one() {
  pthread_cond_signal(&cond_);
}

void QtiShmConditionVariable::notify_all() {
  pthread_cond_broadcast(&cond_);
}

}  // namespace qtimutex

extern "C" {

void* qtimutex_recursive_mutex_create(void) {
  return new qtimutex::QtiRecursiveMutex();
}

void qtimutex_recursive_mutex_destroy(void* m) {
  delete static_cast<qtimutex::QtiRecursiveMutex*>(m);
}

void qtimutex_recursive_mutex_lock(void* m) {
  if (m) {
    static_cast<qtimutex::QtiRecursiveMutex*>(m)->lock();
  }
}

bool qtimutex_recursive_mutex_try_lock(void* m) {
  return m ? static_cast<qtimutex::QtiRecursiveMutex*>(m)->try_lock() : false;
}

void qtimutex_recursive_mutex_unlock(void* m) {
  if (m) {
    static_cast<qtimutex::QtiRecursiveMutex*>(m)->unlock();
  }
}

void* qtimutex_shared_mutex_create(void) {
  return new qtimutex::QtiSharedMutex();
}

void qtimutex_shared_mutex_destroy(void* m) {
  delete static_cast<qtimutex::QtiSharedMutex*>(m);
}

void qtimutex_shared_mutex_lock(void* m) {
  if (m) {
    static_cast<qtimutex::QtiSharedMutex*>(m)->lock();
  }
}

void qtimutex_shared_mutex_lock_shared(void* m) {
  if (m) {
    static_cast<qtimutex::QtiSharedMutex*>(m)->lock_shared();
  }
}

bool qtimutex_shared_mutex_try_lock(void* m) {
  return m ? static_cast<qtimutex::QtiSharedMutex*>(m)->try_lock() : false;
}

bool qtimutex_shared_mutex_try_lock_shared(void* m) {
  return m ? static_cast<qtimutex::QtiSharedMutex*>(m)->try_lock_shared() : false;
}

void qtimutex_shared_mutex_unlock(void* m) {
  if (m) {
    static_cast<qtimutex::QtiSharedMutex*>(m)->unlock();
  }
}

void qtimutex_shared_mutex_unlock_shared(void* m) {
  if (m) {
    static_cast<qtimutex::QtiSharedMutex*>(m)->unlock_shared();
  }
}

}  // extern "C"
