// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Thin Spec 0 Android Sensors Multi-HAL 2.1 shim (`/vendor/lib64/sensors.qsh.so`).
// All QRTR/QMI transport, Protobuf coding, QTimer sync, NEON bias/dedup math,
// and 47-datatype -> 69-sensor catalog logic live in `libyasvara_qsh_rs`.

#define LOG_TAG "yasvara-qsh-subhal"

#include <V2_0/ScopedWakelock.h>
#include <V2_1/SubHal.h>
#include <android/hardware/sensors/1.0/types.h>
#include <android/hardware/sensors/2.0/types.h>
#include <android/hardware/sensors/2.1/types.h>
#include <log/log.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <unistd.h>
#include <vector>

#include "yasvara_qsh_ffi.h"

// Compile-time Rust <-> C++ POD ABI locks (Spec 0 §2.2).
static_assert(sizeof(QshSensorInfoPod) == 336, "QshSensorInfoPod size mismatch");
static_assert(alignof(QshSensorInfoPod) == 4, "QshSensorInfoPod align mismatch");
static_assert(offsetof(QshSensorInfoPod, name) == 48, "QshSensorInfoPod::name offset mismatch");
static_assert(offsetof(QshSensorInfoPod, vendor) == 144, "QshSensorInfoPod::vendor offset mismatch");
static_assert(offsetof(QshSensorInfoPod, type_as_string) == 208,
              "QshSensorInfoPod::type_as_string offset mismatch");
static_assert(offsetof(QshSensorInfoPod, required_permission) == 272,
              "QshSensorInfoPod::required_permission offset mismatch");
static_assert(sizeof(QshEventPod) == 96, "QshEventPod size mismatch");
static_assert(alignof(QshEventPod) == 8, "QshEventPod align mismatch");
static_assert(offsetof(QshEventPod, data) == 16, "QshEventPod::data offset mismatch");
static_assert(offsetof(QshEventPod, step_count) == 80, "QshEventPod::step_count offset mismatch");
static_assert(offsetof(QshEventPod, aux_u32) == 88, "QshEventPod::aux_u32 offset mismatch");
static_assert(offsetof(QshEventPod, kind) == 92, "QshEventPod::kind offset mismatch");
static_assert(sizeof(QshSuidPod) == 16, "QshSuidPod size mismatch");

namespace {

using ::android::sp;
using ::android::hardware::hidl_handle;
using ::android::hardware::hidl_string;
using ::android::hardware::hidl_vec;
using ::android::hardware::Return;
using ::android::hardware::Void;
using ::android::hardware::sensors::V1_0::AdditionalInfoType;
using ::android::hardware::sensors::V1_0::MetaDataEventType;
using ::android::hardware::sensors::V1_0::OperationMode;
using ::android::hardware::sensors::V1_0::RateLevel;
using ::android::hardware::sensors::V1_0::Result;
using ::android::hardware::sensors::V1_0::SensorStatus;
using ::android::hardware::sensors::V1_0::SharedMemInfo;
using ::android::hardware::sensors::V2_1::Event;
using ::android::hardware::sensors::V2_1::SensorInfo;
using ::android::hardware::sensors::V2_1::SensorType;
using ::android::hardware::sensors::V2_1::implementation::IHalProxyCallback;
using ::android::hardware::sensors::V2_1::implementation::ISensorsSubHal;

Result errnoToResult(int32_t rc) {
    if (rc == 0) {
        return Result::OK;
    }
    if (rc == -EINVAL) {
        return Result::BAD_VALUE;
    }
    return Result::INVALID_OPERATION;
}

Event podToHidlEvent(const QshEventPod& pod) {
    Event ev{};
    ev.timestamp = pod.timestamp;
    ev.sensorHandle = pod.sensor_handle;
    ev.sensorType = static_cast<SensorType>(pod.sensor_type);

    switch (pod.kind) {
        case YAS_QSH_EVENT_VEC3:
            ev.u.vec3.x = pod.data[0];
            ev.u.vec3.y = pod.data[1];
            ev.u.vec3.z = pod.data[2];
            ev.u.vec3.status = static_cast<SensorStatus>(pod.status);
            break;
        case YAS_QSH_EVENT_VEC4:
            ev.u.vec4.x = pod.data[0];
            ev.u.vec4.y = pod.data[1];
            ev.u.vec4.z = pod.data[2];
            ev.u.vec4.w = pod.data[3];
            break;
        case YAS_QSH_EVENT_UNCAL:
            ev.u.uncal.x = pod.data[0];
            ev.u.uncal.y = pod.data[1];
            ev.u.uncal.z = pod.data[2];
            ev.u.uncal.x_bias = pod.data[3];
            ev.u.uncal.y_bias = pod.data[4];
            ev.u.uncal.z_bias = pod.data[5];
            break;
        case YAS_QSH_EVENT_SCALAR:
            ev.u.scalar = pod.data[0];
            break;
        case YAS_QSH_EVENT_STEP_COUNTER:
            ev.u.stepCount = pod.step_count;
            break;
        case YAS_QSH_EVENT_META_FLUSH:
            ev.timestamp = 0;
            ev.sensorType = SensorType::META_DATA;
            ev.u.meta.what = MetaDataEventType::META_DATA_FLUSH_COMPLETE;
            break;
        case YAS_QSH_EVENT_ADDITIONAL_INFO:
            ev.sensorType = SensorType::ADDITIONAL_INFO;
            ev.u.additional.type = static_cast<AdditionalInfoType>(pod.aux_u32);
            ev.u.additional.serial = 0;
            for (size_t i = 0; i < 14; ++i) {
                ev.u.additional.u.data_float[i] = pod.data[i];
            }
            break;
        case YAS_QSH_EVENT_DATA_F32:
        default: {
            const size_t n = pod.data_len <= 16 ? pod.data_len : 16;
            for (size_t i = 0; i < n; ++i) {
                ev.u.data[i] = pod.data[i];
            }
            break;
        }
    }
    return ev;
}

class YasvaraQshSensorsSubHal final : public ISensorsSubHal {
public:
    YasvaraQshSensorsSubHal() {
        QshAbiSizes sizes{};
        yasvara_qsh_abi_sizes(&sizes);
        if (sizes.sensor_info_size != sizeof(QshSensorInfoPod) ||
            sizes.event_size != sizeof(QshEventPod) ||
            sizes.suid_size != sizeof(QshSuidPod)) {
            ALOGE("ABI size mismatch between Rust and C++ shims!");
        }
        core_ = yasvara_qsh_subhal_create();
    }

    ~YasvaraQshSensorsSubHal() override {
        if (core_ != nullptr) {
            yasvara_qsh_subhal_initialize(core_, nullptr, nullptr);
            yasvara_qsh_subhal_destroy(core_);
            core_ = nullptr;
        }
    }

    const std::string getName() override {
        return "QTI-SubHAL";
    }

    Return<void> getSensorsList_2_1(getSensorsList_2_1_cb _hidl_cb) override {
        std::vector<SensorInfo> out;
        if (core_ != nullptr) {
            const size_t count = yasvara_qsh_subhal_get_sensors_count(core_);
            if (count > 0) {
                std::vector<QshSensorInfoPod> pods(count);
                const size_t got = yasvara_qsh_subhal_get_sensors_list(core_, pods.data(), count);
                out.reserve(got);
                for (size_t i = 0; i < got; ++i) {
                    const QshSensorInfoPod& p = pods[i];
                    SensorInfo info{};
                    info.sensorHandle = p.handle;
                    info.name = p.name;
                    info.vendor = p.vendor;
                    info.version = p.version;
                    info.type = static_cast<SensorType>(p.sensor_type);
                    info.typeAsString = p.type_as_string;
                    info.maxRange = p.max_range;
                    info.resolution = p.resolution;
                    info.power = p.power;
                    info.minDelay = p.min_delay;
                    info.fifoReservedEventCount = p.fifo_reserved_event_count;
                    info.fifoMaxEventCount = p.fifo_max_event_count;
                    info.requiredPermission = p.required_permission;
                    info.maxDelay = p.max_delay;
                    info.flags = p.flags;
                    out.push_back(std::move(info));
                }
            }
        }
        _hidl_cb(out);
        return Void();
    }

    Return<Result> setOperationMode(OperationMode mode) override {
        return (mode == OperationMode::NORMAL) ? Result::OK : Result::BAD_VALUE;
    }

    Return<Result> activate(int32_t sensorHandle, bool enabled) override {
        if (core_ == nullptr) {
            return Result::INVALID_OPERATION;
        }
        return errnoToResult(
            yasvara_qsh_subhal_activate(core_, sensorHandle, enabled ? 1u : 0u));
    }

    Return<Result> batch(int32_t sensorHandle,
                         int64_t samplingPeriodNs,
                         int64_t maxReportLatencyNs) override {
        if (core_ == nullptr) {
            return Result::INVALID_OPERATION;
        }
        return errnoToResult(yasvara_qsh_subhal_batch(
            core_, sensorHandle, samplingPeriodNs, maxReportLatencyNs));
    }

    Return<Result> flush(int32_t sensorHandle) override {
        if (core_ == nullptr) {
            return Result::INVALID_OPERATION;
        }
        return errnoToResult(yasvara_qsh_subhal_flush(core_, sensorHandle));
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

    Return<void> debug(const hidl_handle& fd, const hidl_vec<hidl_string>& args) override {
        if (core_ == nullptr) {
            return Void();
        }
        const uint8_t* argPtr = nullptr;
        size_t argLen = 0;
        std::string firstArg;
        if (args.size() > 0) {
            firstArg = args[0];
            argPtr = reinterpret_cast<const uint8_t*>(firstArg.data());
            argLen = firstArg.size();
        }
        uint8_t buf[4096];
        const size_t n = yasvara_qsh_subhal_debug(core_, argPtr, argLen, buf, sizeof(buf));
        if (fd != nullptr && fd->numFds >= 1 && fd->data[0] >= 0 && n > 0) {
            (void)write(fd->data[0], buf, n);
        }
        return Void();
    }

    Return<Result> initialize(const sp<IHalProxyCallback>& halProxyCallback) override {
        {
            std::lock_guard<std::mutex> lk(cbMu_);
            callback_ = halProxyCallback;
        }
        if (core_ == nullptr) {
            return Result::INVALID_OPERATION;
        }
        return errnoToResult(yasvara_qsh_subhal_initialize(core_, &OnRustEvents, this));
    }

private:
    static void OnRustEvents(void* ctx,
                             const QshEventPod* events,
                             size_t count,
                             uint8_t wakeup) {
        if (ctx == nullptr || events == nullptr || count == 0) {
            return;
        }
        auto* self = static_cast<YasvaraQshSensorsSubHal*>(ctx);
        sp<IHalProxyCallback> cb;
        {
            std::lock_guard<std::mutex> lk(self->cbMu_);
            cb = self->callback_;
        }
        if (cb == nullptr) {
            return;
        }
        // Single thread (Rust epoll worker) invokes OnRustEvents; reuse preallocated buffer.
        self->postBuf_.clear();
        self->postBuf_.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            self->postBuf_.push_back(podToHidlEvent(events[i]));
        }
        cb->postEvents(self->postBuf_, cb->createScopedWakelock(wakeup != 0));
    }

    QshSubHalHandle* core_ = nullptr;
    std::mutex cbMu_;
    sp<IHalProxyCallback> callback_;
    std::vector<Event> postBuf_;
};

}  // namespace

extern "C" __attribute__((visibility("default"))) ISensorsSubHal* sensorsHalGetSubHal_2_1(
    uint32_t* version) {
    static YasvaraQshSensorsSubHal subHal;
    if (version != nullptr) {
        *version = SUB_HAL_2_1_VERSION;
    }
    return &subHal;
}
