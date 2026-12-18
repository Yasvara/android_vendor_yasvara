// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "vendor.yasvara.vibrator.stream"

#include "StreamEngine.h"

#include <fcntl.h>
#include <log/log.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace aidl::android::hardware::vibrator {

namespace {

constexpr unsigned kIoctlGroup = 0x52;
constexpr unsigned long kIoctlSetGain = _IO(kIoctlGroup, 0x05);
constexpr unsigned long kIoctlStream = _IO(kIoctlGroup, 0x0A);
constexpr unsigned long kIoctlGetF0 = _IO(kIoctlGroup, 0x11);
constexpr unsigned long kIoctlStop = _IO(kIoctlGroup, 0x12);

constexpr char kStreamDev[] = "/dev/si_haptic";
constexpr char kBoostSysfs[] = "/sys/bus/i2c/drivers/sih_haptic_688X/5-006b/drv_vboost";
constexpr const char* kBankPaths[] = {
        "/odm/firmware/aw8697_haptic.bin",
        "/vendor/firmware/aw8697_haptic.bin",
};

constexpr int kFollowAhead = 2;
constexpr int64_t kFollowWatchdogNs = 150'000'000;
constexpr int64_t kStopHoldNs = 30'000'000;
constexpr int64_t kStopWaitNs = 500'000'000;
constexpr int64_t kFollowStallNs = 50'000'000;
constexpr int64_t kJobStallNs = 120'000'000;
constexpr int kWorkerNice = -19;

static_assert(sizeof(YasSihMmapBuf) == 1024, "YasSihMmapBuf must match 1024-byte kernel ABI");

inline int64_t monoNs() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1'000'000'000LL + ts.tv_nsec;
}

inline int pendingBuffers(const YasSihMmapBuf* ring) {
    int pending = 0;
    for (int i = 0; i < YAS_SIH_BUF_COUNT; i++) {
        pending += (ring[i].status == YAS_SIH_BUF_VALID);
    }
    return pending;
}

void loadTextureBankOnce() {
    static uint8_t sFileBuf[65536];
    for (const char* path : kBankPaths) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        size_t total = 0;
        while (total < sizeof(sFileBuf)) {
            ssize_t n = read(fd, sFileBuf + total, sizeof(sFileBuf) - total);
            if (n <= 0) break;
            total += static_cast<size_t>(n);
        }
        close(fd);
        int32_t count = yas_vib_load_bank(sFileBuf, total);
        if (count > 0) {
            ALOGI("loaded %d textures from %s (crc32c=0x%08x)", count, path, yas_vib_bank_crc32c());
            return;
        }
        ALOGW("%s: invalid haptic texture bank", path);
    }
}

}  // namespace

StreamEngine::StreamEngine() {
    for (auto& r : mReskin) r.store(0, std::memory_order_relaxed);

    mFd = open(kStreamDev, O_RDWR | O_CLOEXEC);
    if (mFd < 0) {
        ALOGI("%s unavailable (errno=%d): RTP stream disabled", kStreamDev, errno);
        return;
    }

    void* mapped = mmap(nullptr, sizeof(YasSihMmapBuf) * YAS_SIH_BUF_COUNT,
                        PROT_READ | PROT_WRITE, MAP_SHARED, mFd, 0);
    if (mapped == MAP_FAILED) {
        ALOGE("mmap %s failed (errno=%d)", kStreamDev, errno);
        close(mFd);
        mFd = -1;
        return;
    }
    mRing = static_cast<YasSihMmapBuf*>(mapped);

    uint32_t f0Tenths = 0;
    if (ioctl(mFd, kIoctlGetF0, &f0Tenths) != 0) f0Tenths = 0;

    uint8_t boostBuf[64] = {};
    size_t boostLen = 0;
    if (int bfd = open(kBoostSysfs, O_RDONLY | O_CLOEXEC); bfd >= 0) {
        ssize_t n = read(bfd, boostBuf, sizeof(boostBuf) - 1);
        if (n > 0) boostLen = static_cast<size_t>(n);
        close(bfd);
    }

    yas_vib_init(f0Tenths, boostBuf, boostLen, monoNs());
    loadTextureBankOnce();

    mThread = std::thread([this] { workerLoop(); });
    ALOGI("sih688x stream ready: f0=%.1f Hz, boost=%.1f V, textures=%d",
          yas_vib_get_f0(), yas_vib_get_boost_volts(), yas_vib_bank_count());
}

StreamEngine::~StreamEngine() {
    {
        std::lock_guard<std::mutex> lock(mLock);
        mExit = true;
        if (++mGeneration == 0) mGeneration = 1;
    }
    mWake.notify_all();
    if (mThread.joinable()) mThread.join();
    if (mRing != nullptr) {
        munmap(mRing, sizeof(YasSihMmapBuf) * YAS_SIH_BUF_COUNT);
        mRing = nullptr;
    }
    if (mFd >= 0) {
        close(mFd);
        mFd = -1;
    }
}

void StreamEngine::snapshotReskin(int32_t out[YAS_VIB_RESKIN_COUNT]) const {
    for (int i = 0; i < YAS_VIB_RESKIN_COUNT; i++) {
        out[i] = mReskin[i].load(std::memory_order_relaxed);
    }
}

int32_t StreamEngine::ramIdFor(CompositePrimitive primitive) const {
    int32_t reskin[YAS_VIB_RESKIN_COUNT];
    snapshotReskin(reskin);
    return yas_vib_ram_id_for_primitive(static_cast<int32_t>(primitive), reskin);
}

int32_t StreamEngine::primitiveDurationMs(CompositePrimitive primitive) const {
    int32_t reskin[YAS_VIB_RESKIN_COUNT];
    snapshotReskin(reskin);
    return yas_vib_primitive_duration_ms(static_cast<int32_t>(primitive), reskin,
                                         mBoost.load(std::memory_order_relaxed), monoNs());
}

void StreamEngine::setReskin(int32_t primitive, int32_t wave) {
    if (primitive <= 0 || primitive >= YAS_VIB_RESKIN_COUNT) return;
    if (wave != 0 && !hasTexture(wave)) return;
    if (mReskin[primitive].exchange(wave, std::memory_order_relaxed) != wave) {
        ALOGI("primitive %d reskinned to texture %d", primitive, wave);
    }
}

void StreamEngine::setTextureBoost(float boost) {
    float clamped = std::isfinite(boost) ? std::clamp(boost, 0.0f, 1.0f) : 0.0f;
    if (mBoost.exchange(clamped, std::memory_order_relaxed) != clamped) {
        ALOGI("texture boost=%.2f", clamped);
    }
}

void StreamEngine::setDrive(Drive drive) {
    float knee = (drive == Drive::STRONG) ? YAS_VIB_KNEE_STRONG
                 : (drive == Drive::FIRM) ? YAS_VIB_KNEE_FIRM
                                          : YAS_VIB_KNEE_NORMAL;
    mDriveKnee.store(knee, std::memory_order_relaxed);
    ALOGI("drive=%u (knee=%.2f)", static_cast<unsigned>(drive), knee);
}

void StreamEngine::submitJob(PendingJob&& job) {
    std::shared_ptr<IVibratorCallback> dropped;
    {
        std::lock_guard<std::mutex> lock(mLock);
        if (mHasJob) dropped = std::move(mJob.callback);
        if (++mGeneration == 0) mGeneration = 1;
        job.generation = mGeneration;
        mJob = std::move(job);
        mHasJob = true;
    }
    mWake.notify_all();
    if (dropped != nullptr) dropped->onComplete();
}

void StreamEngine::playComposition(const std::vector<CompositeEffect>& composite,
                                   std::shared_ptr<IVibratorCallback> callback) {
    YasComposeStep steps[YAS_VIB_MAX_COMPOSE_STEPS];
    const size_t count = std::min<size_t>(composite.size(), YAS_VIB_MAX_COMPOSE_STEPS);
    for (size_t i = 0; i < count; i++) {
        steps[i].delay_ms = composite[i].delayMs;
        steps[i].primitive = static_cast<int32_t>(composite[i].primitive);
        steps[i].scale = composite[i].scale;
    }

    int32_t reskin[YAS_VIB_RESKIN_COUNT];
    snapshotReskin(reskin);

    PendingJob job;
    yas_vib_compose_init(&job.cursor, steps, count, mDriveKnee.load(std::memory_order_relaxed),
                         mBoost.load(std::memory_order_relaxed), monoNs(), reskin);
    job.callback = std::move(callback);
    submitJob(std::move(job));
}

bool StreamEngine::playTexture(int32_t wave, float scale,
                               std::shared_ptr<IVibratorCallback> callback) {
    if (!hasTexture(wave)) return false;

    YasComposeStep step{0, YAS_VIB_TEXTURE_BASE_ID + wave, scale};
    int32_t reskin[YAS_VIB_RESKIN_COUNT];
    snapshotReskin(reskin);

    PendingJob job;
    yas_vib_compose_init(&job.cursor, &step, 1, mDriveKnee.load(std::memory_order_relaxed),
                         mBoost.load(std::memory_order_relaxed), monoNs(), reskin);
    job.callback = std::move(callback);
    submitJob(std::move(job));
    return true;
}

void StreamEngine::follow(float level) {
    float clamped = std::isfinite(level) ? std::clamp(level, 0.0f, 1.0f) : 0.0f;
    const int64_t now = monoNs();
    const bool start = clamped > 0.0f &&
                       (mFollowLevel.load(std::memory_order_relaxed) <= 0.0f ||
                        now - mFollowStampNs.load(std::memory_order_relaxed) > kFollowWatchdogNs);
    mFollowLevel.store(clamped, std::memory_order_relaxed);
    mFollowStampNs.store(now, std::memory_order_relaxed);
    if (start) {
        { std::lock_guard<std::mutex> lock(mLock); }
        mWake.notify_all();
    }
}

void StreamEngine::holdFollow(int32_t ms) {
    std::lock_guard<std::mutex> lock(mLock);
    const int64_t until = monoNs() + static_cast<int64_t>(ms) * 1'000'000LL;
    if (until > mFollowHoldUntilNs) mFollowHoldUntilNs = until;
}

int64_t StreamEngine::followWaitLocked(int64_t now) const {
    if (mFollowLevel.load(std::memory_order_relaxed) <= 0.0f ||
        now - mFollowStampNs.load(std::memory_order_relaxed) > kFollowWatchdogNs) {
        return -1;
    }
    return now < mFollowHoldUntilNs ? (mFollowHoldUntilNs - now) : 0;
}

void StreamEngine::stop() {
    std::shared_ptr<IVibratorCallback> dropped;
    std::unique_lock<std::mutex> lock(mLock);
    if (mHasJob) dropped = std::move(mJob.callback);
    if (++mGeneration == 0) mGeneration = 1;
    mHasJob = false;
    const int64_t until = monoNs() + kStopHoldNs;
    if (until > mFollowHoldUntilNs) mFollowHoldUntilNs = until;
    mWake.notify_all();
    if (!mIdle.wait_for(lock, std::chrono::nanoseconds(kStopWaitNs),
                        [this] { return mWorkerIdle || mExit; })) {
        ALOGE("stop: worker still busy after %lld ms",
              static_cast<long long>(kStopWaitNs / 1'000'000));
    }
    lock.unlock();
    if (dropped != nullptr) dropped->onComplete();
}

void StreamEngine::workerLoop() {
    if (setpriority(PRIO_PROCESS, 0, kWorkerNice) != 0) {
        ALOGW("setpriority(%d) failed: errno=%d", kWorkerNice, errno);
    }

    int32_t reskin[YAS_VIB_RESKIN_COUNT];
    YasRingWatch watch{};

    for (;;) {
        PendingJob job;
        uint64_t followGen = 0;

        {
            std::unique_lock<std::mutex> lock(mLock);
            mWorkerIdle = true;
            mIdle.notify_all();
            for (;;) {
                if (mExit) return;
                if (mHasJob) break;
                const int64_t waitNs = followWaitLocked(monoNs());
                if (waitNs == 0) {
                    followGen = mGeneration;
                    break;
                }
                if (waitNs > 0) {
                    mWake.wait_for(lock, std::chrono::nanoseconds(waitNs));
                } else {
                    mWake.wait_for(lock, std::chrono::milliseconds(200));
                }
            }
            if (followGen == 0) {
                job = std::move(mJob);
                mHasJob = false;
            }
            mWorkerIdle = false;
        }

        if (followGen != 0) {
            runFollow(followGen);
            continue;
        }

        auto isCurrent = [&] {
            std::lock_guard<std::mutex> lock(mLock);
            return mGeneration == job.generation && !mExit;
        };

        snapshotReskin(reskin);
        ioctl(mFd, kIoctlSetGain, YAS_SIH_UNITY_GAIN);
        ioctl(mFd, kIoctlStream, 0);
        yas_vib_ring_watch_reset(&watch, kJobStallNs, monoNs());

        size_t written = 0;
        int idx = 0;
        int64_t firstTaken = 0;
        bool live = true;
        bool stalled = false;

        while (live) {
            live = isCurrent();
            if (!live) break;
            if (!firstTaken && written > 0 && mRing[0].status != YAS_SIH_BUF_VALID) {
                firstTaken = monoNs();
            }

            const int pending = pendingBuffers(mRing);
            if (yas_vib_ring_watch_stalled(&watch, pending, monoNs()) != 0) {
                ALOGW("stream stalled with %d queued: effect dropped", pending);
                stalled = true;
                break;
            }

            YasSihMmapBuf& b = mRing[idx];
            if (b.status == YAS_SIH_BUF_VALID) {
                usleep(1000);
                continue;
            }

            const size_t n = yas_vib_compose_render_chunk(
                    &job.cursor, reskin, monoNs(), reinterpret_cast<int8_t*>(b.data),
                    YAS_SIH_BUF_DATA);
            if (n == 0) break;

            b.length = static_cast<int16_t>(n);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            b.status = YAS_SIH_BUF_VALID;
            yas_vib_ring_watch_queued(&watch);
            written += n;
            idx = (idx + 1) % YAS_SIH_BUF_COUNT;
        }

        if (live && !stalled) {
            for (int spin = 0; spin < 1000 && isCurrent(); spin++) {
                const int pending = pendingBuffers(mRing);
                if (pending == 0 || yas_vib_ring_watch_stalled(&watch, pending, monoNs()) != 0) {
                    break;
                }
                if (!firstTaken && mRing[0].status != YAS_SIH_BUF_VALID) {
                    firstTaken = monoNs();
                }
                usleep(1000);
            }
            if (!firstTaken) firstTaken = monoNs();
            const int64_t endNs =
                    firstTaken + static_cast<int64_t>(written) * 1'000'000'000LL / YAS_SIH_SAMPLE_RATE;
            while (isCurrent() && monoNs() < endNs) {
                usleep(1000);
            }
        }

        bool hasNext = false;
        {
            std::lock_guard<std::mutex> lock(mLock);
            hasNext = mHasJob;
        }
        if (!hasNext) ioctl(mFd, kIoctlStop, 0);
        if (job.callback != nullptr) job.callback->onComplete();
    }
}

void StreamEngine::runFollow(uint64_t generation) {
    auto isCurrent = [&] {
        std::lock_guard<std::mutex> lock(mLock);
        return mGeneration == generation && !mExit;
    };

    const float knee = mDriveKnee.load(std::memory_order_relaxed);
    ioctl(mFd, kIoctlSetGain, YAS_SIH_UNITY_GAIN);
    ioctl(mFd, kIoctlStream, 0);

    YasRingWatch watch{};
    YasFollowState followState{};
    const int64_t startNs = monoNs();
    yas_vib_ring_watch_reset(&watch, kFollowStallNs, startNs);
    yas_vib_follow_reset(&followState);

    int idx = 0;
    int restarts = 0;
    bool live = true;

    while ((live = isCurrent())) {
        const int pending = pendingBuffers(mRing);
        const int64_t now = monoNs();
        if (yas_vib_ring_watch_stalled(&watch, pending, now) != 0) {
            if (++restarts <= 3 || restarts % 100 == 0) {
                ALOGW("follow stalled (%d queued): restart %d", pending, restarts);
            }
            ioctl(mFd, kIoctlStream, 0);
            yas_vib_ring_watch_reset(&watch, kFollowStallNs, monoNs());
            yas_vib_follow_reset(&followState);
            idx = 0;
            continue;
        }

        YasSihMmapBuf& b = mRing[idx];
        if (b.status == YAS_SIH_BUF_VALID || pending >= kFollowAhead) {
            usleep(1000);
            continue;
        }

        const float level = (now - mFollowStampNs.load(std::memory_order_relaxed) > kFollowWatchdogNs)
                                    ? 0.0f
                                    : mFollowLevel.load(std::memory_order_relaxed);

        const int32_t idle = yas_vib_follow_render_chunk(
                &followState, level, knee, now, reinterpret_cast<int8_t*>(b.data));
        if (idle != 0) break;

        b.length = static_cast<int16_t>(YAS_SIH_FOLLOW_CHUNK);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        b.status = YAS_SIH_BUF_VALID;
        yas_vib_ring_watch_queued(&watch);
        idx = (idx + 1) % YAS_SIH_BUF_COUNT;
    }

    if (live) {
        for (int spin = 0; spin < 100 && isCurrent(); spin++) {
            if (pendingBuffers(mRing) == 0) break;
            usleep(1000);
        }
    }

    bool hasNext = false;
    {
        std::lock_guard<std::mutex> lock(mLock);
        hasNext = mHasJob;
    }
    if (!hasNext) ioctl(mFd, kIoctlStop, 0);
}

}  // namespace aidl::android::hardware::vibrator
