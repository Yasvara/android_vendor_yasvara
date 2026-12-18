// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Touch Detect SubHAL (`/odm/lib64/sensors.touch.detect.so`).
// Drop-in replacement for Xiaomi's proprietary 150 KB `sensors.touch.detect.so`
// (`xiaomi.sensor.large_area_detect`, handle 1).
// Eliminates protobuf-lite, QSH, snsapi, and dead fused-sensor threads.

#define LOG_TAG "yasvara-touch-subhal"

#include <V2_0/ScopedWakelock.h>
#include <V2_0/SubHal.h>
#include <android/hardware/sensors/1.0/types.h>
#include <android/hardware/sensors/2.0/types.h>
#include <log/log.h>
#include <utils/SystemClock.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <string>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "yasvara_touch_rs.h"

namespace {

using ::android::sp;
using ::android::hardware::hidl_handle;
using ::android::hardware::hidl_string;
using ::android::hardware::hidl_vec;
using ::android::hardware::Return;
using ::android::hardware::Void;
using ::android::hardware::sensors::V1_0::Event;
using ::android::hardware::sensors::V1_0::OperationMode;
using ::android::hardware::sensors::V1_0::RateLevel;
using ::android::hardware::sensors::V1_0::Result;
using ::android::hardware::sensors::V1_0::SensorFlagBits;
using ::android::hardware::sensors::V1_0::SensorInfo;
using ::android::hardware::sensors::V1_0::SensorType;
using ::android::hardware::sensors::V1_0::SharedMemInfo;
using ::android::hardware::sensors::V2_0::implementation::IHalProxyCallback;
using ::android::hardware::sensors::V2_0::implementation::ISensorsSubHal;

constexpr int32_t kPalmSensorHandle = 1;
constexpr int32_t kLargeAreaDetectType = 0x1fa2657;  // 33171031
constexpr const char* kPalmSensorPath = "/sys/class/touch/touch_dev/palm_sensor";

class YasvaraTouchSubHal final : public ISensorsSubHal {
public:
    YasvaraTouchSubHal() {
        info_.sensorHandle = kPalmSensorHandle;
        info_.name = "Touch Sensor";
        info_.vendor = "Xiaomi Large Area Detect";
        info_.version = 1;
        info_.type = static_cast<SensorType>(kLargeAreaDetectType);
        info_.typeAsString = "xiaomi.sensor.large_area_detect";
        info_.maxRange = 5.0f;
        info_.resolution = 1.0f;
        info_.power = 1.0f;
        info_.minDelay = 20;
        info_.fifoReservedEventCount = 0;
        info_.fifoMaxEventCount = 0;
        info_.requiredPermission = "";
        info_.maxDelay = 0;
        info_.flags = static_cast<uint32_t>(SensorFlagBits::ON_CHANGE_MODE);

        wake_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        palm_fd_ = open(kPalmSensorPath, O_RDWR | O_CLOEXEC);
        if (palm_fd_ < 0) {
            ALOGW("Initial open %s failed (%s); will retry on activate", kPalmSensorPath,
                  strerror(errno));
        }

        yas_touch_palm_reset();
        worker_ = std::thread(&YasvaraTouchSubHal::workerLoop, this);
    }

    ~YasvaraTouchSubHal() override {
        stop_.store(true, std::memory_order_release);
        signalWake();
        if (worker_.joinable()) {
            worker_.join();
        }
        std::lock_guard<std::mutex> lock(mu_);
        if (palm_fd_ >= 0) {
            close(palm_fd_);
            palm_fd_ = -1;
        }
        if (wake_fd_ >= 0) {
            close(wake_fd_);
            wake_fd_ = -1;
        }
    }

    const std::string getName() override { return "YasvaraTouchSubHal"; }

    Return<void> getSensorsList(getSensorsList_cb _hidl_cb) override {
        hidl_vec<SensorInfo> sensors(1);
        sensors[0] = info_;
        _hidl_cb(sensors);
        return Void();
    }

    Return<Result> setOperationMode(OperationMode mode) override {
        return (mode == OperationMode::NORMAL) ? Result::OK : Result::BAD_VALUE;
    }

    Return<Result> activate(int32_t sensorHandle, bool enabled) override {
        if (sensorHandle != kPalmSensorHandle) {
            return Result::BAD_VALUE;
        }

        float initial_val = 0.0f;
        bool emit_initial = false;

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (enabled_ == enabled) {
                return Result::OK;
            }

            if (enabled && palm_fd_ < 0) {
                palm_fd_ = open(kPalmSensorPath, O_RDWR | O_CLOEXEC);
                if (palm_fd_ < 0) {
                    ALOGE("Failed to open %s on activate: %s", kPalmSensorPath, strerror(errno));
                    return Result::INVALID_OPERATION;
                }
            }

            if (palm_fd_ >= 0) {
                const char payload[2] = {enabled ? '1' : '0', '\0'};
                ssize_t w = write(palm_fd_, payload, sizeof(payload));
                if (w <= 0) {
                    ALOGE("Failed to write %s=%c: %s", kPalmSensorPath, payload[0],
                          strerror(errno));
                    return Result::INVALID_OPERATION;
                }
            }

            yas_touch_palm_reset();
            enabled_ = enabled;

            // Drain current sysfs state to clear sticky POLLPRI before entering poll().
            if (enabled && palm_fd_ >= 0) {
                uint8_t buf[16];
                ssize_t r = pread(palm_fd_, buf, sizeof(buf) - 1, 0);
                if (r > 0) {
                    emit_initial =
                        (yas_touch_palm_parse(buf, static_cast<size_t>(r), &initial_val) == 1);
                }
            }
        }

        if (emit_initial) {
            postPalmEvent(initial_val);
        }
        signalWake();
        return Result::OK;
    }

    Return<Result> batch(int32_t sensorHandle, int64_t /*samplingPeriodNs*/,
                         int64_t /*maxReportLatencyNs*/) override {
        return (sensorHandle == kPalmSensorHandle) ? Result::OK : Result::BAD_VALUE;
    }

    Return<Result> flush(int32_t sensorHandle) override {
        if (sensorHandle != kPalmSensorHandle) {
            return Result::BAD_VALUE;
        }
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!enabled_) {
                return Result::BAD_VALUE;
            }
        }
        Event ev{};
        ev.sensorHandle = kPalmSensorHandle;
        ev.sensorType = SensorType::META_DATA;
        ev.u.meta.what = ::android::hardware::sensors::V1_0::MetaDataEventType::META_DATA_FLUSH_COMPLETE;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            postRawEventLocked(ev);
        }
        return Result::OK;
    }

    Return<Result> injectSensorData(const Event& /*event*/) override {
        return Result::INVALID_OPERATION;
    }

    Return<void> registerDirectChannel(const SharedMemInfo& /*mem*/,
                                       registerDirectChannel_cb _hidl_cb) override {
        _hidl_cb(Result::INVALID_OPERATION, -1);
        return Void();
    }

    Return<Result> unregisterDirectChannel(int32_t /*channelHandle*/) override {
        return Result::INVALID_OPERATION;
    }

    Return<void> configDirectReport(int32_t /*sensorHandle*/, int32_t /*channelHandle*/,
                                    RateLevel /*rate*/, configDirectReport_cb _hidl_cb) override {
        _hidl_cb(Result::INVALID_OPERATION, 0);
        return Void();
    }

    Return<void> debug(const hidl_handle& /*fd*/, const hidl_vec<hidl_string>& /*args*/) override {
        return Void();
    }

    Return<Result> initialize(const sp<IHalProxyCallback>& halProxyCallback) override {
        std::lock_guard<std::mutex> lock(cb_mu_);
        cb_ = halProxyCallback;
        return Result::OK;
    }

private:
    void signalWake() {
        if (wake_fd_ >= 0) {
            uint64_t one = 1;
            ssize_t ignored = write(wake_fd_, &one, sizeof(one));
            (void)ignored;
        }
    }

    void drainWake() {
        if (wake_fd_ >= 0) {
            uint64_t val = 0;
            while (read(wake_fd_, &val, sizeof(val)) > 0) {
            }
        }
    }

    void postPalmEvent(float val) {
        Event ev{};
        ev.sensorHandle = kPalmSensorHandle;
        ev.sensorType = static_cast<SensorType>(kLargeAreaDetectType);
        ev.timestamp = android::elapsedRealtimeNano();
        ev.u.data[0] = val;

        std::lock_guard<std::mutex> lock(cb_mu_);
        postRawEventLocked(ev);
    }

    void postRawEventLocked(const Event& ev) {
        if (cb_ == nullptr) {
            return;
        }
        std::vector<Event> batch{ev};
        cb_->postEvents(batch, cb_->createScopedWakelock(false));
    }

    void workerLoop() {
        while (!stop_.load(std::memory_order_acquire)) {
            int pfd = -1;
            bool is_enabled = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                is_enabled = enabled_;
                pfd = palm_fd_;
            }

            if (!is_enabled || pfd < 0) {
                if (wake_fd_ < 0) {
                    usleep(50000);
                    continue;
                }
                struct pollfd fds[1] = {{wake_fd_, POLLIN, 0}};
                int rc = poll(fds, 1, -1);
                if (rc > 0 && (fds[0].revents & POLLIN)) {
                    drainWake();
                }
                continue;
            }

            struct pollfd fds[2] = {
                {pfd, POLLPRI | POLLERR, 0},
                {wake_fd_, POLLIN, 0},
            };
            nfds_t nfds = (wake_fd_ >= 0) ? 2 : 1;
            int timeout_ms = (wake_fd_ >= 0) ? -1 : 100;
            int rc = poll(fds, nfds, timeout_ms);
            if (rc <= 0) {
                continue;
            }
            if (nfds == 2 && (fds[1].revents & POLLIN)) {
                drainWake();
                if (stop_.load(std::memory_order_acquire)) {
                    break;
                }
            }
            if (fds[0].revents & (POLLPRI | POLLERR)) {
                uint8_t buf[16];
                ssize_t r = pread(pfd, buf, sizeof(buf) - 1, 0);
                if (r > 0) {
                    float val = 0.0f;
                    bool emit = false;
                    {
                        std::lock_guard<std::mutex> lock(mu_);
                        if (enabled_) {
                            emit = (yas_touch_palm_parse(buf, static_cast<size_t>(r), &val) == 1);
                        }
                    }
                    if (emit) {
                        postPalmEvent(val);
                    }
                }
            }
        }
    }

    SensorInfo info_{};
    std::mutex mu_;
    bool enabled_ = false;
    int palm_fd_ = -1;
    int wake_fd_ = -1;

    std::mutex cb_mu_;
    sp<IHalProxyCallback> cb_;

    std::atomic<bool> stop_{false};
    std::thread worker_;
};

}  // namespace

extern "C" ISensorsSubHal* sensorsHalGetSubHal(uint32_t* version) {
    static YasvaraTouchSubHal subHal;
    *version = SUB_HAL_2_0_VERSION;
    return &subHal;
}
