// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "displaylog"

#include "DisplayLog.h"

#include <fcntl.h>
#include <log/log.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>

#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#endif

namespace android {

namespace {

constexpr const char* kDispLogDev = "/dev/mi_display/disp_log";
constexpr const char* kDumpFile1 = "/data/vendor/display/KernelFuncBufferdump1.txt";
constexpr const char* kDumpFile2 = "/data/vendor/display/KernelFuncBufferdump2.txt";
constexpr size_t kStorageBufferBytes = 64u * 1024u;
constexpr double kDumpRotateIntervalSec = 60.0;

inline void copyBufferNeon(uint8_t* __restrict dst, const uint8_t* __restrict src, size_t len) {
#if defined(__aarch64__) && defined(__ARM_NEON)
    while (len >= 64u) {
        const uint8x16_t v0 = vld1q_u8(src);
        const uint8x16_t v1 = vld1q_u8(src + 16);
        const uint8x16_t v2 = vld1q_u8(src + 32);
        const uint8x16_t v3 = vld1q_u8(src + 48);
        vst1q_u8(dst, v0);
        vst1q_u8(dst + 16, v1);
        vst1q_u8(dst + 32, v2);
        vst1q_u8(dst + 48, v3);
        src += 64;
        dst += 64;
        len -= 64;
    }
#endif
    for (size_t i = 0; i < len; ++i) {
        dst[i] = src[i];
    }
}

inline void zeroBufferNeon(uint8_t* dst, size_t len) {
#if defined(__aarch64__) && defined(__ARM_NEON)
    const uint8x16_t zero = vdupq_n_u8(0);
    while (len >= 64u) {
        vst1q_u8(dst, zero);
        vst1q_u8(dst + 16, zero);
        vst1q_u8(dst + 32, zero);
        vst1q_u8(dst + 48, zero);
        dst += 64;
        len -= 64;
    }
#endif
    for (size_t i = 0; i < len; ++i) {
        dst[i] = 0;
    }
}

}  // namespace

DisplayLogThread::DisplayLogThread() : Thread(false) {
    mStorageBuffer = static_cast<uint8_t*>(std::calloc(1, kStorageBufferBytes));
    if (!mStorageBuffer) {
        ALOGE("malloc mStorageBuffer failed");
    } else {
        mBufferCapacity = kStorageBufferBytes;
    }
    mLastDumpTime = std::time(nullptr);
    if (pthread_create(&mThread, nullptr, &DisplayLogThread::ThreadWrapperDisplayLog, this) == 0) {
        mThreadStarted = true;
    }
}

DisplayLogThread::~DisplayLogThread() {
    requestExit();
    if (mDispLogFd >= 0) {
        ::close(mDispLogFd);
        mDispLogFd = -1;
    }
    if (mThreadStarted) {
        pthread_join(mThread, nullptr);
        mThreadStarted = false;
    }
    std::lock_guard<std::mutex> guard(mLock);
    if (mStorageBuffer) {
        std::free(mStorageBuffer);
        mStorageBuffer = nullptr;
    }
    mBufferCapacity = 0;
    mBufferUsed = 0;
}

void* DisplayLogThread::ThreadWrapperDisplayLog(void* arg) {
    auto* self = static_cast<DisplayLogThread*>(arg);
    if (self) {
        self->run("DisplayLogThread", PRIORITY_NORMAL, 0);
    }
    pthread_exit(nullptr);
    return nullptr;
}

int DisplayLogThread::registerPollEvent() {
    if (mDispLogFd < 0) {
        mDispLogFd = ::open(kDispLogDev, O_RDONLY | O_CLOEXEC);
        if (mDispLogFd < 0) {
            ALOGE("registerPollEvent open %s failed", kDispLogDev);
            return -errno;
        }
    }
    return 0;
}

status_t DisplayLogThread::readyToRun() {
    if (mDispLogFd < 0) {
        mDispLogFd = ::open(kDispLogDev, O_RDONLY | O_CLOEXEC);
        if (mDispLogFd < 0) {
            ALOGE("readyToRun open %s failed, error = %s", kDispLogDev, std::strerror(errno));
            return -errno;
        }
    }
    if (registerPollEvent() != 0) {
        ALOGE("register poll event failed");
        return -EIO;
    }
    return NO_ERROR;
}

int DisplayLogThread::dumpinfo() {
    ALOGD("DisplayLogThread::dumpinfo");
    std::lock_guard<std::mutex> guard(mLock);
    if (!mStorageBuffer || mBufferUsed == 0) {
        return 0;
    }

    const char* path = (mActiveDumpFile == 0) ? kDumpFile1 : kDumpFile2;
    int fd = ::open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0640);
    if (fd < 0) {
        ALOGE("open %s failed, error = %s", path, std::strerror(errno));
        return -errno;
    }
    if (::chmod(path, 0640) < 0) {
        ALOGW("Failed to change permissions on %s directory", path);
    }
    if (::ftruncate(fd, 0) < 0) {
        ALOGW("ftruncate %s failed: %s", path, std::strerror(errno));
    }

    size_t offset = 0;
    while (offset < mBufferUsed) {
        ssize_t w = ::write(fd, mStorageBuffer + offset, mBufferUsed - offset);
        if (w < 0) {
            if (errno == EINTR) continue;
            int err = errno;
            ::close(fd);
            return -err;
        }
        offset += static_cast<size_t>(w);
    }

    (void)::fsync(fd);
    ::close(fd);

    zeroBufferNeon(mStorageBuffer, mBufferUsed);
    mBufferUsed = 0;
    mActiveDumpFile ^= 1;
    mLastDumpTime = std::time(nullptr);
    return 0;
}

bool DisplayLogThread::threadLoop() {
    if (mDispLogFd < 0) {
        return false;
    }

    struct pollfd pfd{};
    pfd.fd = mDispLogFd;
    pfd.events = POLLIN | POLLERR;

    int pollResult = ::poll(&pfd, 1, 5000);
    if (pollResult < 0) {
        if (errno != EINTR) {
            ALOGE("Could not poll events");
        }
        return true;
    }
    if (pollResult == 0) {
        ALOGV("pollResult == 0");
        return true;
    }

    uint8_t chunk[4096]{};
    ssize_t n = ::read(mDispLogFd, chunk, sizeof(chunk));
    if (n <= 0) {
        ALOGE("read disp feature event failed.");
        return true;
    }

    bool shouldDump = false;
    {
        std::lock_guard<std::mutex> guard(mLock);
        if (mStorageBuffer && mBufferCapacity > 0) {
            const size_t avail = mBufferCapacity - mBufferUsed;
            const size_t copyLen = static_cast<size_t>(n) <= avail ? static_cast<size_t>(n) : avail;
            if (copyLen > 0) {
                copyBufferNeon(mStorageBuffer + mBufferUsed, chunk, copyLen);
                mBufferUsed += copyLen;
            }
            const std::time_t now = std::time(nullptr);
            if (mBufferUsed >= (mBufferCapacity * 3u) / 4u ||
                std::difftime(now, mLastDumpTime) >= kDumpRotateIntervalSec) {
                shouldDump = true;
            }
        }
    }

    if (shouldDump) {
        (void)dumpinfo();
    }

    return true;
}

}  // namespace android
