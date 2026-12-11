// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 Ultrasound Proximity SubHAL (`/odm/lib64/sensors.ultrasoundproximity.so`).
// Drop-in replacement for Xiaomi's proprietary 119 KB `sensors.ultrasoundproximity.so`
// (`android.sensor.proximity`, handle 1).
//
// Zero-overhead architecture:
//   - Collapses stock's 3 threads (setup + epoll + polling deque loop) into 1 single
//     event-driven epoll thread (0% CPU when idle, zero heap allocations on event path).
//   - Eliminates unused QSH/FMQ/HIDL-transport links.
//   - Dynamically resolves `ultraSoundEnable(bool)` from `libultrasound_notify.so`.
//   - Speaks exact `audio_us_socket_1` wire protocol (72-byte msg, cmd 0xA2, dist @ offset 8,
//     2-byte LE ACK `{0x01, 0x00}`).

#define LOG_TAG "yasvara-usprox-subhal"

#include <V2_0/ScopedWakelock.h>
#include <V2_0/SubHal.h>
#include <android/hardware/sensors/1.0/types.h>
#include <android/hardware/sensors/2.0/types.h>
#include <cutils/sockets.h>
#include <dlfcn.h>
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
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "yasvara_usprox_rs.h"

namespace {

using ::android::sp;
using ::android::hardware::hidl_handle;
using ::android::hardware::hidl_string;
using ::android::hardware::hidl_vec;
using ::android::hardware::Return;
using ::android::hardware::Void;
using ::android::hardware::sensors::V1_0::Event;
using ::android::hardware::sensors::V1_0::MetaDataEventType;
using ::android::hardware::sensors::V1_0::OperationMode;
using ::android::hardware::sensors::V1_0::RateLevel;
using ::android::hardware::sensors::V1_0::Result;
using ::android::hardware::sensors::V1_0::SensorFlagBits;
using ::android::hardware::sensors::V1_0::SensorInfo;
using ::android::hardware::sensors::V1_0::SensorType;
using ::android::hardware::sensors::V1_0::SharedMemInfo;
using ::android::hardware::sensors::V2_0::implementation::IHalProxyCallback;
using ::android::hardware::sensors::V2_0::implementation::ISensorsSubHal;

constexpr int32_t kUsProxSensorHandle = 1;
constexpr const char* kControlSocketName = "audio_us_socket_1";
constexpr const char* kNotifyLibName = "libultrasound_notify.so";
constexpr const char* kNotifySymName = "ultraSoundEnable";
constexpr size_t kMaxClients = 4;
constexpr int kMaxSocketRetries = 5;
constexpr int kSocketRetryMs = 800;

using UltraSoundEnableFn = void (*)(bool);

bool setNonBlocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

class YasvaraUsProxSubHal final : public ISensorsSubHal {
public:
    YasvaraUsProxSubHal() {
        info_.sensorHandle = kUsProxSensorHandle;
        info_.name = "Proximity Sensor";
        info_.vendor = "xiaomi Inc.";
        info_.version = 1;
        info_.type = SensorType::PROXIMITY;
        info_.typeAsString = "android.sensor.proximity";
        info_.maxRange = 5.0f;
        info_.resolution = 1.0f;
        info_.power = 0.012f;
        info_.minDelay = YAS_USPROX_MIN_DELAY_US;
        info_.fifoReservedEventCount = YAS_USPROX_FIFO_RESERVED;
        info_.fifoMaxEventCount = YAS_USPROX_FIFO_MAX;
        info_.requiredPermission = "";
        info_.maxDelay = YAS_USPROX_MAX_DELAY_US;
        info_.flags = static_cast<uint32_t>(SensorFlagBits::WAKE_UP) |
                      static_cast<uint32_t>(SensorFlagBits::ON_CHANGE_MODE);

        for (size_t i = 0; i < kMaxClients; ++i) {
            clients_[i] = -1;
        }
        event_buf_.reserve(1);
        yas_usprox_reset(&state_);

        loadNotifySymbolLocked();

        wake_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        worker_ = std::thread(&YasvaraUsProxSubHal::workerLoop, this);
    }

    ~YasvaraUsProxSubHal() override {
        stop_.store(true, std::memory_order_release);
        signalWake();
        if (worker_.joinable()) {
            worker_.join();
        }
        if (wake_fd_ >= 0) {
            close(wake_fd_);
            wake_fd_ = -1;
        }
        std::lock_guard<std::mutex> lock(mu_);
        if (notify_dl_ != nullptr) {
            dlclose(notify_dl_);
            notify_dl_ = nullptr;
            ultra_sound_enable_ = nullptr;
        }
    }

    const std::string getName() override { return "YasvaraUsProxSubHal"; }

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
        if (sensorHandle != kUsProxSensorHandle) {
            return Result::BAD_VALUE;
        }

        UltraSoundEnableFn fn = nullptr;
        bool state_changed = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (enabled_ != enabled) {
                if (ultra_sound_enable_ == nullptr) {
                    loadNotifySymbolLocked();
                }
                fn = ultra_sound_enable_;
                enabled_ = enabled;
                yas_usprox_reset(&state_);
                state_changed = true;
            }
        }

        if (state_changed && fn != nullptr) {
            fn(enabled);
        }
        return Result::OK;
    }

    Return<Result> batch(int32_t sensorHandle, int64_t samplingPeriodNs,
                         int64_t /*maxReportLatencyNs*/) override {
        if (sensorHandle != kUsProxSensorHandle) {
            return Result::BAD_VALUE;
        }
        sampling_period_ns_.store(yas_usprox_clamp_period_ns(samplingPeriodNs),
                                  std::memory_order_relaxed);
        return Result::OK;
    }

    Return<Result> flush(int32_t sensorHandle) override {
        if (sensorHandle != kUsProxSensorHandle) {
            return Result::BAD_VALUE;
        }
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!enabled_) {
                return Result::BAD_VALUE;
            }
        }

        Event ev{};
        ev.sensorHandle = kUsProxSensorHandle;
        ev.sensorType = SensorType::META_DATA;
        ev.u.meta.what = MetaDataEventType::META_DATA_FLUSH_COMPLETE;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            postEventLocked(ev, false);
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
    void loadNotifySymbolLocked() {
        if (notify_dl_ == nullptr) {
            notify_dl_ = dlopen(kNotifyLibName, RTLD_NOW | RTLD_LOCAL);
            if (notify_dl_ == nullptr) {
                ALOGW("dlopen(%s) failed: %s", kNotifyLibName, dlerror());
                return;
            }
        }
        if (ultra_sound_enable_ == nullptr) {
            void* sym = dlsym(notify_dl_, kNotifySymName);
            if (sym == nullptr) {
                ALOGE("dlsym(%s) failed: %s", kNotifySymName, dlerror());
                return;
            }
            ultra_sound_enable_ = reinterpret_cast<UltraSoundEnableFn>(sym);
        }
    }

    void signalWake() {
        if (wake_fd_ >= 0) {
            uint64_t one = 1;
            ssize_t ignored = write(wake_fd_, &one, sizeof(one));
            (void)ignored;
        }
    }

    void postProximityEvent(float distance_cm) {
        Event ev{};
        ev.sensorHandle = kUsProxSensorHandle;
        ev.sensorType = SensorType::PROXIMITY;
        ev.timestamp = android::elapsedRealtimeNano();
        ev.u.scalar = distance_cm;

        std::lock_guard<std::mutex> lock(cb_mu_);
        postEventLocked(ev, true);
    }

    void postEventLocked(const Event& ev, bool wake_up) {
        if (cb_ == nullptr) {
            return;
        }
        event_buf_.clear();
        event_buf_.push_back(ev);
        cb_->postEvents(event_buf_, cb_->createScopedWakelock(wake_up));
    }

    int acquireControlSocket() {
        for (int attempt = 0; attempt < kMaxSocketRetries; ++attempt) {
            int fd = android_get_control_socket(kControlSocketName);
            if (fd >= 0) {
                return fd;
            }
            if (stop_.load(std::memory_order_acquire)) {
                return -1;
            }
            if (wake_fd_ >= 0) {
                struct pollfd pfd = {wake_fd_, POLLIN, 0};
                poll(&pfd, 1, kSocketRetryMs);
                if (stop_.load(std::memory_order_acquire)) {
                    return -1;
                }
            } else {
                usleep(kSocketRetryMs * 1000);
            }
        }
        ALOGE("Failed to acquire control socket %s after %d attempts", kControlSocketName,
              kMaxSocketRetries);
        return -1;
    }

    void closeClient(int epfd, int fd) {
        epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
        close(fd);
        for (size_t i = 0; i < kMaxClients; ++i) {
            if (clients_[i] == fd) {
                clients_[i] = -1;
                break;
            }
        }
    }

    void acceptClients(int epfd, int srv_fd) {
        for (;;) {
            int cfd = accept4(srv_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            size_t slot = kMaxClients;
            for (size_t i = 0; i < kMaxClients; ++i) {
                if (clients_[i] < 0) {
                    slot = i;
                    break;
                }
            }
            if (slot == kMaxClients) {
                // Evict oldest client slot to keep Audio HAL reconnects healthy.
                closeClient(epfd, clients_[0]);
                slot = 0;
            }
            struct epoll_event ev{};
            ev.events = EPOLLIN | EPOLLRDHUP;
            ev.data.fd = cfd;
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &ev) != 0) {
                ALOGE("epoll_ctl ADD client fd=%d failed: %s", cfd, strerror(errno));
                close(cfd);
                continue;
            }
            clients_[slot] = cfd;
        }
    }

    void handleClientEvent(int epfd, int cfd, uint32_t events) {
        if ((events & EPOLLIN) == 0) {
            if (events & (EPOLLHUP | EPOLLERR | EPOLLRDHUP)) {
                closeClient(epfd, cfd);
            }
            return;
        }

        uint8_t buf[YAS_USPROX_PACKET_SIZE];
        ssize_t r = 0;
        do {
            r = read(cfd, buf, sizeof(buf));
        } while (r < 0 && errno == EINTR);

        if (r == 0) {
            closeClient(epfd, cfd);
            return;
        }
        if (r < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                closeClient(epfd, cfd);
            }
            return;
        }

        // Mandatory 2-byte little-endian ACK (`uint16_t = 1`) expected by Audio HAL.
        static constexpr uint8_t kAck[2] = {0x01, 0x00};
        ssize_t w = 0;
        do {
            w = write(cfd, kAck, sizeof(kAck));
        } while (w < 0 && errno == EINTR);
        if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            ALOGW("ACK write failed on client fd=%d: %s", cfd, strerror(errno));
        }

        float distance_cm = 0.0f;
        bool emit = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (enabled_) {
                int32_t rc = yas_usprox_parse_packet(&state_, buf, static_cast<size_t>(r),
                                                     &distance_cm);
                if (rc == YAS_USPROX_EMIT) {
                    emit = true;
                } else if (rc < 0) {
                    ALOGW("Ignored malformed usprox packet (len=%zd, rc=%d)", r, rc);
                }
            }
        }

        if (emit) {
            postProximityEvent(distance_cm);
        }

        if (events & (EPOLLHUP | EPOLLERR | EPOLLRDHUP)) {
            closeClient(epfd, cfd);
        }
    }

    void workerLoop() {
        int srv_fd = acquireControlSocket();
        if (srv_fd < 0) {
            return;
        }
        setNonBlocking(srv_fd);
        if (listen(srv_fd, static_cast<int>(kMaxClients)) != 0) {
            ALOGE("listen(%s) failed: %s", kControlSocketName, strerror(errno));
            close(srv_fd);
            return;
        }

        int epfd = epoll_create1(EPOLL_CLOEXEC);
        if (epfd < 0) {
            ALOGE("epoll_create1 failed: %s", strerror(errno));
            close(srv_fd);
            return;
        }

        struct epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = srv_fd;
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, srv_fd, &ev) != 0) {
            ALOGE("epoll_ctl ADD srv_fd failed: %s", strerror(errno));
            close(epfd);
            close(srv_fd);
            return;
        }
        if (wake_fd_ >= 0) {
            ev.events = EPOLLIN;
            ev.data.fd = wake_fd_;
            epoll_ctl(epfd, EPOLL_CTL_ADD, wake_fd_, &ev);
        }

        struct epoll_event events[8];
        while (!stop_.load(std::memory_order_acquire)) {
            int n = epoll_wait(epfd, events, 8, -1);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ALOGE("epoll_wait failed: %s", strerror(errno));
                break;
            }
            for (int i = 0; i < n; ++i) {
                int fd = events[i].data.fd;
                if (fd == wake_fd_) {
                    uint64_t val = 0;
                    while (read(wake_fd_, &val, sizeof(val)) > 0) {
                    }
                    if (stop_.load(std::memory_order_acquire)) {
                        break;
                    }
                } else if (fd == srv_fd) {
                    if (events[i].events & EPOLLIN) {
                        acceptClients(epfd, srv_fd);
                    }
                } else {
                    handleClientEvent(epfd, fd, events[i].events);
                }
            }
        }

        for (size_t i = 0; i < kMaxClients; ++i) {
            if (clients_[i] >= 0) {
                close(clients_[i]);
                clients_[i] = -1;
            }
        }
        close(epfd);
        close(srv_fd);
    }

    SensorInfo info_{};

    std::mutex mu_;
    bool enabled_ = false;
    YasUsProxState state_{};
    void* notify_dl_ = nullptr;
    UltraSoundEnableFn ultra_sound_enable_ = nullptr;

    std::atomic<int64_t> sampling_period_ns_{YAS_USPROX_MIN_DELAY_US * 1000LL};

    std::mutex cb_mu_;
    sp<IHalProxyCallback> cb_;
    std::vector<Event> event_buf_;

    int wake_fd_ = -1;
    int clients_[kMaxClients];
    std::atomic<bool> stop_{false};
    std::thread worker_;
};

}  // namespace

extern "C" ISensorsSubHal* sensorsHalGetSubHal(uint32_t* version) {
    static YasvaraUsProxSubHal subHal;
    *version = SUB_HAL_2_0_VERSION;
    return &subHal;
}
