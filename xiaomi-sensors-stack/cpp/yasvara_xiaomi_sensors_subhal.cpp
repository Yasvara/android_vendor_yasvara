// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 Xiaomi Gesture/UDFPS SubHAL V2.1 (`/vendor/lib64/sensors.xiaomi.v2.so`).
// Drop-in replacement collapsing stock's 3 threads, 3 pipes, std::ofstream,
// sscanf, std::map, and unused libfmq/libhardware/libpower links into:
//   - 0 threads when idle/unactivated, max 1 shared epoll thread for all 3 sensors
//   - Fixed 3-slot array (O(1) handle lookup, zero heap allocs on event path)
//   - `#![no_std]` Rust sysfs parser + exact stock ABI/sysfs semantics

#define LOG_TAG "yasvara-xiaomi-sensors"

#include <V2_0/ScopedWakelock.h>
#include <V2_1/SubHal.h>
#include <android/hardware/sensors/1.0/types.h>
#include <android/hardware/sensors/2.0/types.h>
#include <android/hardware/sensors/2.1/types.h>
#include <cutils/properties.h>
#include <log/log.h>
#include <utils/SystemClock.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "yasvara_xiaomi_sensors_rs.h"

namespace {

using ::android::sp;
using ::android::hardware::hidl_handle;
using ::android::hardware::hidl_string;
using ::android::hardware::hidl_vec;
using ::android::hardware::Return;
using ::android::hardware::Void;
using ::android::hardware::sensors::V1_0::OperationMode;
using ::android::hardware::sensors::V1_0::RateLevel;
using ::android::hardware::sensors::V1_0::Result;
using ::android::hardware::sensors::V1_0::SensorFlagBits;
using ::android::hardware::sensors::V1_0::SharedMemInfo;
using ::android::hardware::sensors::V2_1::Event;
using ::android::hardware::sensors::V2_1::SensorInfo;
using ::android::hardware::sensors::V2_1::SensorType;
using ::android::hardware::sensors::V2_1::implementation::IHalProxyCallback;
using ::android::hardware::sensors::V2_1::implementation::ISensorsSubHal;

constexpr uint64_t kEpollTagWake = 0xFFFFFFFFu;

struct SensorSlot {
    SensorInfo info{};
    const char* pollPath = nullptr;
    const char* enablePath = nullptr;
    uint8_t kind = YAS_XS_KIND_TAP;
    int pollFd = -1;
    int enableFd = -1;
    bool active = false;
    bool inEpoll = false;
};

void drainSysfsFd(int fd) {
    if (fd < 0) {
        return;
    }
    char discard[64];
    (void)lseek(fd, 0, SEEK_SET);
    (void)read(fd, discard, sizeof(discard));
}

class YasvaraXiaomiSensorsSubHal final : public ISensorsSubHal {
public:
    YasvaraXiaomiSensorsSubHal() {
        if (property_get_bool("ro.vendor.sensors.xiaomi.double_tap", false)) {
            addSlot("Double Tap Sensor",
                    "org.lineageos.sensor.double_tap",
                    static_cast<SensorType>(YAS_XS_TYPE_DOUBLE_TAP),
                    "/sys/class/touch/touch_dev/gesture_double_tap_state",
                    "/sys/class/touch/touch_dev/gesture_double_tap_enabled",
                    YAS_XS_KIND_TAP);
        }
        if (property_get_bool("ro.vendor.sensors.xiaomi.single_tap", false)) {
            addSlot("Single Tap Sensor",
                    "org.lineageos.sensor.single_tap",
                    static_cast<SensorType>(YAS_XS_TYPE_SINGLE_TAP),
                    "/sys/class/touch/touch_dev/gesture_single_tap_state",
                    "/sys/class/touch/touch_dev/gesture_single_tap_enabled",
                    YAS_XS_KIND_TAP);
        }
        if (property_get_bool("ro.vendor.sensors.xiaomi.udfps", false)) {
            addSlot("UDFPS Sensor",
                    "org.lineageos.sensor.udfps",
                    static_cast<SensorType>(YAS_XS_TYPE_UDFPS),
                    "/sys/class/touch/touch_dev/fod_press_status",
                    "/sys/class/touch/touch_dev/fod_longpress_gesture_enabled",
                    YAS_XS_KIND_UDFPS);
        }
        eventBuf_.reserve(1);
    }

    ~YasvaraXiaomiSensorsSubHal() override {
        stop_.store(true, std::memory_order_release);
        signalWake();
        if (worker_.joinable()) {
            worker_.join();
        }
        for (uint32_t i = 0; i < count_; ++i) {
            if (slots_[i].pollFd >= 0) {
                close(slots_[i].pollFd);
            }
            if (slots_[i].enableFd >= 0) {
                close(slots_[i].enableFd);
            }
        }
        if (epollFd_ >= 0) {
            close(epollFd_);
        }
        if (wakeFd_ >= 0) {
            close(wakeFd_);
        }
    }

    const std::string getName() override {
        return "yasvara-xiaomi-sensors";
    }

    Return<void> getSensorsList_2_1(getSensorsList_2_1_cb _hidl_cb) override {
        std::vector<SensorInfo> list;
        list.reserve(count_);
        for (uint32_t i = 0; i < count_; ++i) {
            list.push_back(slots_[i].info);
        }
        _hidl_cb(list);
        return Void();
    }

    Return<Result> setOperationMode(OperationMode mode) override {
        std::lock_guard<std::mutex> lock(lock_);
        if (mode == OperationMode::NORMAL) {
            opMode_ = mode;
            syncEpollLocked();
            return Result::OK;
        }
        return Result::BAD_VALUE;
    }

    Return<Result> activate(int32_t sensorHandle, bool enabled) override {
        std::lock_guard<std::mutex> lock(lock_);
        const int idx = handleToIndex(sensorHandle);
        if (idx < 0) {
            return Result::BAD_VALUE;
        }
        SensorSlot& slot = slots_[idx];
        if (slot.pollFd < 0) {
            return Result::INVALID_OPERATION;
        }
        if (slot.active == enabled) {
            return Result::OK;
        }

        if (enabled) {
            if (!ensureWorkerStartedLocked()) {
                return Result::INVALID_OPERATION;
            }
            // Clear any stale sysfs_notify state before arming the sensor.
            drainSysfsFd(slot.pollFd);
        }

        writeEnableLocked(slot, enabled);
        slot.active = enabled;
        syncEpollLocked();
        signalWake();
        return Result::OK;
    }

    Return<Result> batch(int32_t sensorHandle,
                         int64_t /*samplingPeriodNs*/,
                         int64_t /*maxReportLatencyNs*/) override {
        return handleToIndex(sensorHandle) >= 0 ? Result::OK : Result::BAD_VALUE;
    }

    Return<Result> flush(int32_t sensorHandle) override {
        // One-shot sensors MUST return BAD_VALUE for flush() per Android Sensors HAL spec.
        (void)sensorHandle;
        return Result::BAD_VALUE;
    }

    Return<Result> injectSensorData_2_1(const Event& /*event*/) override {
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

    Return<void> configDirectReport(int32_t /*sensorHandle*/,
                                    int32_t /*channelHandle*/,
                                    RateLevel /*rate*/,
                                    configDirectReport_cb _hidl_cb) override {
        _hidl_cb(Result::INVALID_OPERATION, 0);
        return Void();
    }

    Return<void> debug(const hidl_handle& /*fd*/, const hidl_vec<hidl_string>& /*args*/) override {
        return Void();
    }

    Return<Result> initialize(const sp<IHalProxyCallback>& halProxyCallback) override {
        std::lock_guard<std::mutex> lock(lock_);
        callback_ = halProxyCallback;
        opMode_ = OperationMode::NORMAL;
        return Result::OK;
    }

private:
    void addSlot(const char* name,
                 const char* typeStr,
                 SensorType type,
                 const char* pollPath,
                 const char* enablePath,
                 uint8_t kind) {
        if (count_ >= YAS_XS_MAX_SENSORS) {
            return;
        }
        SensorSlot& slot = slots_[count_];
        slot.info.sensorHandle = static_cast<int32_t>(count_ + 1);
        slot.info.name = name;
        slot.info.vendor = "The LineageOS Project";
        slot.info.version = 1;
        slot.info.type = type;
        slot.info.typeAsString = typeStr;
        slot.info.maxRange = 2048.0f;
        slot.info.resolution = 1.0f;
        slot.info.power = 0.0f;
        slot.info.minDelay = -1;
        slot.info.fifoReservedEventCount = 0;
        slot.info.fifoMaxEventCount = 0;
        slot.info.requiredPermission = "";
        slot.info.maxDelay = 0;
        slot.info.flags = static_cast<uint32_t>(SensorFlagBits::ONE_SHOT_MODE) |
                          static_cast<uint32_t>(SensorFlagBits::WAKE_UP);
        slot.pollPath = pollPath;
        slot.enablePath = enablePath;
        slot.kind = kind;
        slot.pollFd = open(pollPath, O_RDONLY | O_CLOEXEC);
        if (slot.pollFd < 0) {
            ALOGE("failed to open poll fd %s: %d", pollPath, errno);
        }
        ++count_;
    }

    int handleToIndex(int32_t handle) const {
        if (handle < 1 || static_cast<uint32_t>(handle) > count_) {
            return -1;
        }
        return handle - 1;
    }

    void writeEnableLocked(SensorSlot& slot, bool enabled) {
        if (!yas_xs_should_write_enable(slot.kind, enabled ? 1 : 0)) {
            return;
        }
        if (slot.enableFd < 0) {
            slot.enableFd = open(slot.enablePath, O_WRONLY | O_CLOEXEC);
            if (slot.enableFd < 0) {
                ALOGE("failed to open enable fd %s: %d", slot.enablePath, errno);
                return;
            }
        }
        const char val = enabled ? '1' : '0';
        if (pwrite(slot.enableFd, &val, 1, 0) != 1) {
            ALOGE("failed to write enable to %s: %d", slot.enablePath, errno);
        }
    }

    bool ensureWorkerStartedLocked() {
        if (workerStarted_) {
            return true;
        }
        epollFd_ = epoll_create1(EPOLL_CLOEXEC);
        wakeFd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (epollFd_ < 0 || wakeFd_ < 0) {
            ALOGE("failed to init epoll/eventfd: %d", errno);
            return false;
        }
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.u64 = kEpollTagWake;
        if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, wakeFd_, &ev) != 0) {
            ALOGE("epoll_ctl ADD wakeFd failed: %d", errno);
            return false;
        }
        workerStarted_ = true;
        worker_ = std::thread(&YasvaraXiaomiSensorsSubHal::workerLoop, this);
        return true;
    }

    void syncEpollLocked() {
        if (epollFd_ < 0) {
            return;
        }
        for (uint32_t i = 0; i < count_; ++i) {
            SensorSlot& slot = slots_[i];
            const bool wantPoll =
                slot.active && opMode_ == OperationMode::NORMAL && slot.pollFd >= 0;
            if (wantPoll && !slot.inEpoll) {
                epoll_event ev{};
                ev.events = EPOLLPRI | EPOLLERR;
                ev.data.u64 = i;
                if (epoll_ctl(epollFd_, EPOLL_CTL_ADD, slot.pollFd, &ev) == 0) {
                    slot.inEpoll = true;
                } else {
                    ALOGE("epoll_ctl ADD %s failed: %d", slot.pollPath, errno);
                }
            } else if (!wantPoll && slot.inEpoll) {
                (void)epoll_ctl(epollFd_, EPOLL_CTL_DEL, slot.pollFd, nullptr);
                slot.inEpoll = false;
            }
        }
    }

    void signalWake() {
        if (wakeFd_ >= 0) {
            const uint64_t one = 1;
            (void)write(wakeFd_, &one, sizeof(one));
        }
    }

    void workerLoop() {
        epoll_event events[YAS_XS_MAX_SENSORS + 1];
        uint8_t readBuf[512];

        while (!stop_.load(std::memory_order_acquire)) {
            const int n = epoll_wait(epollFd_, events, YAS_XS_MAX_SENSORS + 1, -1);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ALOGE("epoll_wait failed: %d", errno);
                break;
            }

            for (int i = 0; i < n; ++i) {
                const uint64_t tag = events[i].data.u64;
                if (tag == kEpollTagWake) {
                    uint64_t val = 0;
                    while (read(wakeFd_, &val, sizeof(val)) > 0) {
                    }
                    continue;
                }
                if (tag >= count_) {
                    continue;
                }

                sp<IHalProxyCallback> cb;
                Event outEvent{};
                bool fire = false;

                {
                    std::lock_guard<std::mutex> lock(lock_);
                    SensorSlot& slot = slots_[tag];
                    if (!slot.active || slot.pollFd < 0) {
                        continue;
                    }
                    if (lseek(slot.pollFd, 0, SEEK_SET) != 0) {
                        ALOGE("failed to seek %s: %d", slot.pollPath, errno);
                        continue;
                    }
                    const ssize_t r = read(slot.pollFd, readBuf, sizeof(readBuf));
                    if (r <= 0) {
                        continue;
                    }

                    const YasXsParsedEvent parsed =
                        (slot.kind == YAS_XS_KIND_UDFPS)
                            ? yas_xs_parse_udfps(readBuf, static_cast<size_t>(r))
                            : yas_xs_parse_tap(readBuf, static_cast<size_t>(r));
                    if (parsed.triggered == 0) {
                        continue;
                    }

                    // One-shot auto-deactivate before posting event.
                    writeEnableLocked(slot, false);
                    slot.active = false;
                    syncEpollLocked();

                    outEvent.timestamp = ::android::elapsedRealtimeNano();
                    outEvent.sensorHandle = slot.info.sensorHandle;
                    outEvent.sensorType = slot.info.type;
                    outEvent.u.data[0] = parsed.x;
                    outEvent.u.data[1] = parsed.y;
                    cb = callback_;
                    fire = (cb != nullptr);
                }

                if (fire) {
                    eventBuf_.clear();
                    eventBuf_.push_back(outEvent);
                    cb->postEvents(eventBuf_, cb->createScopedWakelock(true));
                }
            }
        }
    }

    SensorSlot slots_[YAS_XS_MAX_SENSORS]{};
    uint32_t count_ = 0;

    std::mutex lock_;
    sp<IHalProxyCallback> callback_;
    OperationMode opMode_ = OperationMode::NORMAL;

    int epollFd_ = -1;
    int wakeFd_ = -1;
    bool workerStarted_ = false;
    std::atomic<bool> stop_{false};
    std::thread worker_;
    std::vector<Event> eventBuf_;
};

}  // namespace

extern "C" ISensorsSubHal* sensorsHalGetSubHal_2_1(uint32_t* version) {
    static YasvaraXiaomiSensorsSubHal subHal;
    *version = SUB_HAL_2_1_VERSION;
    return &subHal;
}
