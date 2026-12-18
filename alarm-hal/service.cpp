//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

#define LOG_TAG "vendor.qti.hardware.alarm-service"

#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <linux/rtc.h>
#include <memory>
#include <mutex>
#include <string>
#include <sys/ioctl.h>
#include <unistd.h>

#include <aidl/vendor/qti/hardware/alarm/BnAlarm.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <log/log.h>

namespace aidl::vendor::qti::hardware::alarm {

namespace {

constexpr const char* kRtcDevicePath = "/dev/rtc0";

class UniqueFd {
public:
    explicit UniqueFd(int fd = -1) : fd_(fd) {}
    ~UniqueFd() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    int get() const { return fd_; }
    bool valid() const { return fd_ >= 0; }

private:
    int fd_;
};

UniqueFd openRtcDevice() {
    // SELinux grants vendor_hal_alarm_qti_default r_file_perms on rtc_device;
    // Linux RTC alarm ioctls (RTC_WKALM_SET/RD, RTC_RD_TIME) operate on O_RDONLY fds.
    return UniqueFd(::open(kRtcDevicePath, O_RDONLY | O_CLOEXEC));
}

void tmToRtcTime(const struct tm& src, struct rtc_time& dst) {
    dst.tm_sec = src.tm_sec;
    dst.tm_min = src.tm_min;
    dst.tm_hour = src.tm_hour;
    dst.tm_mday = src.tm_mday;
    dst.tm_mon = src.tm_mon;
    dst.tm_year = src.tm_year;
    dst.tm_wday = src.tm_wday;
    dst.tm_yday = src.tm_yday;
    dst.tm_isdst = src.tm_isdst;
}

void rtcTimeToTm(const struct rtc_time& src, struct tm& dst) {
    std::memset(&dst, 0, sizeof(dst));
    dst.tm_sec = src.tm_sec;
    dst.tm_min = src.tm_min;
    dst.tm_hour = src.tm_hour;
    dst.tm_mday = src.tm_mday;
    dst.tm_mon = src.tm_mon;
    dst.tm_year = src.tm_year;
    dst.tm_wday = src.tm_wday;
    dst.tm_yday = src.tm_yday;
    dst.tm_isdst = src.tm_isdst;
}

class AlarmService final : public BnAlarm {
public:
    ::ndk::ScopedAStatus setAlarm(int64_t in_time, int32_t* _aidl_return) override {
        if (_aidl_return == nullptr) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_NULL_POINTER);
        }
        if (in_time < 0) {
            ALOGE("setAlarm: rejecting negative epoch time %" PRId64, in_time);
            *_aidl_return = -EINVAL;
            return ::ndk::ScopedAStatus::ok();
        }

        const time_t epoch = static_cast<time_t>(in_time);
        struct tm utc_tm{};
        if (::gmtime_r(&epoch, &utc_tm) == nullptr) {
            const int err = errno ? errno : EINVAL;
            ALOGE("setAlarm: gmtime_r failed for %" PRId64 ": %s", in_time, std::strerror(err));
            *_aidl_return = -err;
            return ::ndk::ScopedAStatus::ok();
        }

        struct rtc_wkalrm wkalrm{};
        wkalrm.enabled = 1;
        wkalrm.pending = 0;
        tmToRtcTime(utc_tm, wkalrm.time);

        std::lock_guard<std::mutex> lock(rtc_mutex_);
        UniqueFd fd = openRtcDevice();
        if (!fd.valid()) {
            const int err = errno;
            ALOGE("setAlarm: failed to open %s: %s", kRtcDevicePath, std::strerror(err));
            *_aidl_return = -err;
            return ::ndk::ScopedAStatus::ok();
        }

        if (::ioctl(fd.get(), RTC_WKALM_SET, &wkalrm) != 0) {
            const int err = errno;
            ALOGE("setAlarm: RTC_WKALM_SET failed: %s", std::strerror(err));
            *_aidl_return = -err;
            return ::ndk::ScopedAStatus::ok();
        }

        ALOGI("setAlarm: scheduled RTC wake alarm for %" PRId64, in_time);
        *_aidl_return = 0;
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus getAlarm(int64_t* _aidl_return) override {
        if (_aidl_return == nullptr) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_NULL_POINTER);
        }

        struct rtc_wkalrm wkalrm{};
        {
            std::lock_guard<std::mutex> lock(rtc_mutex_);
            UniqueFd fd = openRtcDevice();
            if (!fd.valid()) {
                const int err = errno;
                ALOGE("getAlarm: failed to open %s: %s", kRtcDevicePath, std::strerror(err));
                *_aidl_return = -err;
                return ::ndk::ScopedAStatus::ok();
            }

            if (::ioctl(fd.get(), RTC_WKALM_RD, &wkalrm) != 0) {
                const int err = errno;
                ALOGE("getAlarm: RTC_WKALM_RD failed: %s", std::strerror(err));
                *_aidl_return = -err;
                return ::ndk::ScopedAStatus::ok();
            }
        }

        if (wkalrm.enabled == 0) {
            *_aidl_return = 0;
            return ::ndk::ScopedAStatus::ok();
        }

        struct tm utc_tm{};
        rtcTimeToTm(wkalrm.time, utc_tm);
        const time_t epoch = ::timegm(&utc_tm);
        if (epoch < 0) {
            ALOGE("getAlarm: timegm failed for RTC wake alarm");
            *_aidl_return = -EINVAL;
            return ::ndk::ScopedAStatus::ok();
        }

        *_aidl_return = static_cast<int64_t>(epoch);
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus cancelAlarm(int32_t* _aidl_return) override {
        if (_aidl_return == nullptr) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_NULL_POINTER);
        }

        std::lock_guard<std::mutex> lock(rtc_mutex_);
        UniqueFd fd = openRtcDevice();
        if (!fd.valid()) {
            const int err = errno;
            ALOGE("cancelAlarm: failed to open %s: %s", kRtcDevicePath, std::strerror(err));
            *_aidl_return = -err;
            return ::ndk::ScopedAStatus::ok();
        }

        struct rtc_wkalrm wkalrm{};
        // Preserve a valid rtc_time before disabling so rtc_valid_tm() succeeds in kernel.
        if (::ioctl(fd.get(), RTC_WKALM_RD, &wkalrm) != 0 ||
            wkalrm.time.tm_year < 70 || wkalrm.time.tm_mday < 1) {
            std::memset(&wkalrm, 0, sizeof(wkalrm));
            if (::ioctl(fd.get(), RTC_RD_TIME, &wkalrm.time) != 0 ||
                wkalrm.time.tm_year < 70 || wkalrm.time.tm_mday < 1) {
                wkalrm.time.tm_year = 70;
                wkalrm.time.tm_mon = 0;
                wkalrm.time.tm_mday = 1;
            }
        }
        wkalrm.enabled = 0;
        wkalrm.pending = 0;

        if (::ioctl(fd.get(), RTC_WKALM_SET, &wkalrm) != 0) {
            const int err = errno;
            ALOGE("cancelAlarm: RTC_WKALM_SET failed: %s", std::strerror(err));
            *_aidl_return = -err;
            return ::ndk::ScopedAStatus::ok();
        }

        ALOGI("cancelAlarm: cleared RTC wake alarm");
        *_aidl_return = 0;
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus getRtcTime(int64_t* _aidl_return) override {
        if (_aidl_return == nullptr) {
            return ::ndk::ScopedAStatus::fromExceptionCode(EX_NULL_POINTER);
        }

        struct rtc_time rtc_tm{};
        {
            std::lock_guard<std::mutex> lock(rtc_mutex_);
            UniqueFd fd = openRtcDevice();
            if (!fd.valid()) {
                const int err = errno;
                ALOGE("getRtcTime: failed to open %s: %s", kRtcDevicePath, std::strerror(err));
                *_aidl_return = -err;
                return ::ndk::ScopedAStatus::ok();
            }

            if (::ioctl(fd.get(), RTC_RD_TIME, &rtc_tm) != 0) {
                const int err = errno;
                ALOGE("getRtcTime: RTC_RD_TIME failed: %s", std::strerror(err));
                *_aidl_return = -err;
                return ::ndk::ScopedAStatus::ok();
            }
        }

        struct tm utc_tm{};
        rtcTimeToTm(rtc_tm, utc_tm);
        const time_t epoch = ::timegm(&utc_tm);
        if (epoch < 0) {
            ALOGE("getRtcTime: timegm failed for RTC time");
            *_aidl_return = -EINVAL;
            return ::ndk::ScopedAStatus::ok();
        }

        *_aidl_return = static_cast<int64_t>(epoch);
        return ::ndk::ScopedAStatus::ok();
    }

private:
    std::mutex rtc_mutex_;
};

}  // namespace
}  // namespace aidl::vendor::qti::hardware::alarm

int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(0);

    auto service = ::ndk::SharedRefBase::make<aidl::vendor::qti::hardware::alarm::AlarmService>();
    const std::string instance =
            std::string(aidl::vendor::qti::hardware::alarm::IAlarm::descriptor) + "/default";

    const binder_status_t status =
            AServiceManager_registerLazyService(service->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        ALOGE("Failed to register lazy alarm service %s (status=%d)", instance.c_str(), status);
        return EXIT_FAILURE;
    }

    ALOGI("Registered lazy alarm HAL service: %s", instance.c_str());
    ABinderProcess_joinThreadPool();
    return EXIT_FAILURE;
}
