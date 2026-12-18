// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <mutex>
#include <string>

class WakeLockImpl;

class WakeLock {
 public:
    enum LockType {
        DONT_CARE = 0,
        FULL = 1,
    };

    explicit WakeLock(std::string lockName);
    ~WakeLock();

    std::string getLockName();
    bool acquire(LockType lockType = LockType::DONT_CARE);
    bool release();

 private:
    // ABI-critical: proprietary QCRIL consumers allocate sizeof(WakeLock) == sizeof(std::string)
    // (24 bytes on AArch64 libc++). Do not add non-static data members.
    std::string mLockName;

    static std::recursive_mutex mWakeLockMutex;
    static WakeLockImpl* mLockImpl;
};

static_assert(sizeof(WakeLock) == sizeof(std::string),
              "WakeLock object size must remain ABI-compatible with std::string");

class WakeLockImpl {
 public:
    WakeLockImpl();
    virtual ~WakeLockImpl();

    virtual bool acquire(std::string lockName, WakeLock::LockType lockType) = 0;
    virtual bool release(std::string lockName) = 0;
};

class AndroidWakeLockImpl : public WakeLockImpl {
 public:
    AndroidWakeLockImpl() = default;
    ~AndroidWakeLockImpl() override;

    bool acquire(std::string lockName, WakeLock::LockType lockType) override;
    bool release(std::string lockName) override;
};

WakeLockImpl* getPlatformWakeLockImpl();
