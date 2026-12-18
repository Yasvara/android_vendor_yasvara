// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "wakelock/WakeLock.h"

#include <hardware_legacy/power.h>
#include <log/log.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

#if defined(__aarch64__)
#include <arm_acle.h>
#endif

#undef LOG_TAG
#define LOG_TAG "YasvaraQtiWakeLock"

namespace {

constexpr const char* kSysfsWakeLockPath = "/sys/power/wake_lock";
constexpr const char* kSysfsWakeUnlockPath = "/sys/power/wake_unlock";
constexpr size_t kTableBuckets = 64;  // power of two

// 64-bit hardware-accelerated CRC32C hash for lock names on ARM64.
// Uses __attribute__((target("+crc"))) so callers never require a -march downgrade.
#if defined(__aarch64__)
__attribute__((target("+crc")))
uint64_t hashLockName(std::string_view name) noexcept {
    uint32_t h1 = 0x811C9DC5u;
    uint32_t h2 = 0x9E3779B9u;
    const auto* ptr = reinterpret_cast<const uint8_t*>(name.data());
    size_t len = name.size();

    while (len >= 8) {
        uint64_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        h1 = __crc32cd(h1, chunk);
        h2 = __crc32cd(h2, chunk ^ 0xA5A5A5A5A5A5A5A5ull);
        ptr += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        h1 = __crc32cw(h1, chunk);
        h2 = __crc32cw(h2, chunk ^ 0x5A5A5A5Au);
        ptr += 4;
        len -= 4;
    }
    while (len > 0) {
        h1 = __crc32cb(h1, *ptr);
        h2 = __crc32cb(h2, static_cast<uint8_t>(*ptr ^ 0x5Au));
        ++ptr;
        --len;
    }
    return (static_cast<uint64_t>(h1) << 32) | static_cast<uint64_t>(h2);
}
#else
uint64_t hashLockName(std::string_view name) noexcept {
    uint64_t hash = 0xCBF29CE484222325ull;
    for (unsigned char c : name) {
        hash ^= c;
        hash *= 0x100000001B3ull;
    }
    return hash;
}
#endif

// Kernel wakelock backend:
// Prefers direct /sys/power/wake_lock & /sys/power/wake_unlock writes when permitted,
// and falls back transparently to libhardware_legacy (ISystemSuspend AIDL) when SELinux
// restricts direct sysfs access to system_suspend.
class KernelWakeLockBackend {
 public:
    static KernelWakeLockBackend& instance() {
        static KernelWakeLockBackend backend;
        return backend;
    }

    bool acquire(const std::string& name, WakeLock::LockType lockType) {
        initOnce();
        if (mUseSysfs.load(std::memory_order_acquire)) {
            if (writeFull(mLockFd, name.data(), name.size())) {
                return true;
            }
            // Fall back to libhardware_legacy if sysfs write fails.
        }
        const int level = (lockType == WakeLock::LockType::FULL)
                              ? FULL_WAKE_LOCK
                              : PARTIAL_WAKE_LOCK;
        return acquire_wake_lock(level, name.c_str()) == 0;
    }

    bool release(const std::string& name) {
        initOnce();
        if (mUseSysfs.load(std::memory_order_acquire)) {
            if (writeFull(mUnlockFd, name.data(), name.size())) {
                return true;
            }
        }
        return release_wake_lock(name.c_str()) == 0;
    }

 private:
    KernelWakeLockBackend() = default;
    ~KernelWakeLockBackend() {
        if (mLockFd >= 0) {
            close(mLockFd);
        }
        if (mUnlockFd >= 0) {
            close(mUnlockFd);
        }
    }

    void initOnce() {
        std::call_once(mInitFlag, [this]() {
            int lockFd = open(kSysfsWakeLockPath, O_WRONLY | O_CLOEXEC);
            int unlockFd = open(kSysfsWakeUnlockPath, O_WRONLY | O_CLOEXEC);
            if (lockFd >= 0 && unlockFd >= 0) {
                mLockFd = lockFd;
                mUnlockFd = unlockFd;
                mUseSysfs.store(true, std::memory_order_release);
            } else {
                if (lockFd >= 0) {
                    close(lockFd);
                }
                if (unlockFd >= 0) {
                    close(unlockFd);
                }
                mUseSysfs.store(false, std::memory_order_release);
            }
        });
    }

    static bool writeFull(int fd, const char* data, size_t len) noexcept {
        if (fd < 0 || data == nullptr || len == 0) {
            return false;
        }
        size_t written = 0;
        while (written < len) {
            ssize_t rc = write(fd, data + written, len - written);
            if (rc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return false;
            }
            if (rc == 0) {
                return false;
            }
            written += static_cast<size_t>(rc);
        }
        return true;
    }

    std::once_flag mInitFlag;
    std::atomic<bool> mUseSysfs{false};
    int mLockFd{-1};
    int mUnlockFd{-1};
};

// Striped hash-bucket refcount registry keyed by ARM64 CRC32C hash + lock name.
struct LockEntry {
    uint64_t hash;
    std::string name;
    uint32_t refCount;
    WakeLock::LockType activeType;
};

struct Bucket {
    std::mutex mutex;
    std::vector<LockEntry> entries;
};

class WakeLockRegistry {
 public:
    static WakeLockRegistry& instance() {
        static WakeLockRegistry registry;
        return registry;
    }

    bool acquire(const std::string& name, WakeLock::LockType lockType) {
        if (name.empty()) {
            return false;
        }
        const uint64_t hash = hashLockName(name);
        Bucket& bucket = mBuckets[hash & (kTableBuckets - 1)];

        std::lock_guard<std::mutex> guard(bucket.mutex);
        LockEntry* entry = findOrCreate(bucket, hash, name);
        const bool needKernelAcquire =
            (entry->refCount == 0) ||
            (lockType == WakeLock::LockType::FULL &&
             entry->activeType != WakeLock::LockType::FULL);

        if (needKernelAcquire) {
            if (!KernelWakeLockBackend::instance().acquire(name, lockType)) {
                return false;
            }
            entry->activeType = lockType;
        }
        if (entry->refCount < UINT32_MAX) {
            ++entry->refCount;
        }
        return true;
    }

    bool release(const std::string& name) {
        if (name.empty()) {
            return false;
        }
        const uint64_t hash = hashLockName(name);
        Bucket& bucket = mBuckets[hash & (kTableBuckets - 1)];

        std::lock_guard<std::mutex> guard(bucket.mutex);
        for (auto& entry : bucket.entries) {
            if (entry.hash == hash && entry.name == name) {
                if (entry.refCount == 0) {
                    return true;
                }
                --entry.refCount;
                if (entry.refCount == 0) {
                    entry.activeType = WakeLock::LockType::DONT_CARE;
                    return KernelWakeLockBackend::instance().release(name);
                }
                return true;
            }
        }
        return true;
    }

 private:
    static LockEntry* findOrCreate(Bucket& bucket, uint64_t hash, const std::string& name) {
        for (auto& entry : bucket.entries) {
            if (entry.hash == hash && entry.name == name) {
                return &entry;
            }
        }
        bucket.entries.push_back(LockEntry{hash, name, 0, WakeLock::LockType::DONT_CARE});
        return &bucket.entries.back();
    }

    Bucket mBuckets[kTableBuckets];
};

}  // namespace

// ---------------------------------------------------------------------------
// WakeLockImpl / AndroidWakeLockImpl
// ---------------------------------------------------------------------------

WakeLockImpl::WakeLockImpl() = default;

WakeLockImpl::~WakeLockImpl() = default;

AndroidWakeLockImpl::~AndroidWakeLockImpl() = default;

bool AndroidWakeLockImpl::acquire(std::string lockName, WakeLock::LockType lockType) {
    return WakeLockRegistry::instance().acquire(lockName, lockType);
}

bool AndroidWakeLockImpl::release(std::string lockName) {
    return WakeLockRegistry::instance().release(lockName);
}

WakeLockImpl* getPlatformWakeLockImpl() {
    static AndroidWakeLockImpl sAndroidImpl;
    return &sAndroidImpl;
}

// ---------------------------------------------------------------------------
// WakeLock
// ---------------------------------------------------------------------------

std::recursive_mutex WakeLock::mWakeLockMutex;
WakeLockImpl* WakeLock::mLockImpl = nullptr;

WakeLock::WakeLock(std::string lockName) {
    std::lock_guard<std::recursive_mutex> guard(mWakeLockMutex);
    mLockName = std::move(lockName);
    if (mLockImpl == nullptr) {
        mLockImpl = getPlatformWakeLockImpl();
    }
}

WakeLock::~WakeLock() {
    std::lock_guard<std::recursive_mutex> guard(mWakeLockMutex);
    if (mLockImpl != nullptr && !mLockName.empty()) {
        mLockImpl->release(mLockName);
    }
}

std::string WakeLock::getLockName() {
    std::lock_guard<std::recursive_mutex> guard(mWakeLockMutex);
    return mLockName;
}

bool WakeLock::acquire(LockType lockType) {
    std::lock_guard<std::recursive_mutex> guard(mWakeLockMutex);
    if (mLockImpl == nullptr) {
        mLockImpl = getPlatformWakeLockImpl();
    }
    if (mLockImpl == nullptr) {
        return false;
    }
    return mLockImpl->acquire(mLockName, lockType);
}

bool WakeLock::release() {
    std::lock_guard<std::recursive_mutex> guard(mWakeLockMutex);
    if (mLockImpl == nullptr) {
        return false;
    }
    return mLockImpl->release(mLockName);
}
