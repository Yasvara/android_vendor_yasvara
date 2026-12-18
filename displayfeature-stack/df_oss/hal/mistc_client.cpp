// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "yasvara-df-mistc"

#include "mistc_client.h"

#include <cerrno>
#include <mutex>

#ifdef __ANDROID__
#include <binder/IBinder.h>
#include <binder/IServiceManager.h>
#include <binder/Parcel.h>
#include <log/log.h>
#include <utils/String16.h>
#else
#define ALOGD(...) ((void)0)
#define ALOGI(...) ((void)0)
#define ALOGW(...) ((void)0)
#define ALOGE(...) ((void)0)
#endif

namespace yasvara::df {

namespace {

#ifdef __ANDROID__
class AndroidBinderMiStcTransport final : public IMiStcTransport {
public:
    int transactMiStc(uint32_t code, const MiStcPayload& payload) override {
        android::sp<android::IBinder> binder = getServiceCached(kMiStcServiceName, &mistc_binder_);
        if (binder == nullptr) {
            ALOGW("Failed to acquire %s", kMiStcServiceName);
            return -ENODEV;
        }
        android::Parcel data;
        android::Parcel reply;
        data.writeInterfaceToken(android::String16(kMiStcInterfaceDescriptor));
        marshalPayload(payload, &data);
        android::status_t st = binder->transact(code, data, &reply, 0);
        return (st == android::NO_ERROR) ? 0 : static_cast<int>(st);
    }

    int transactQService(uint32_t code, const MiStcPayload& payload) override {
        android::sp<android::IBinder> binder = getServiceCached(kQServiceName, &qservice_binder_);
        if (binder == nullptr) {
            ALOGW("Failed to acquire %s", kQServiceName);
            return -ENODEV;
        }
        android::Parcel data;
        android::Parcel reply;
        data.writeInterfaceToken(android::String16(kQServiceInterfaceDescriptor));
        marshalPayload(payload, &data);
        android::status_t st = binder->transact(code, data, &reply, 0);
        return (st == android::NO_ERROR) ? 0 : static_cast<int>(st);
    }

private:
    android::sp<android::IBinder> getServiceCached(const char* name,
                                                   android::sp<android::IBinder>* cache) {
        std::lock_guard<std::mutex> guard(lock_);
        if (*cache != nullptr && (*cache)->isBinderAlive()) {
            return *cache;
        }
        cache->clear();
        android::sp<android::IServiceManager> sm = android::defaultServiceManager();
        if (sm == nullptr) {
            return nullptr;
        }
        *cache = sm->checkService(android::String16(name));
        return *cache;
    }

    static void marshalPayload(const MiStcPayload& payload, android::Parcel* data) {
        for (int32_t v : payload.int32s) {
            data->writeInt32(v);
        }
        for (float f : payload.floats) {
            data->writeFloat(f);
        }
        for (double d : payload.doubles) {
            data->writeDouble(d);
        }
        if (payload.has_int32_vec) {
            data->writeInt32Vector(payload.int32_vec);
        }
    }

    std::mutex lock_;
    android::sp<android::IBinder> mistc_binder_;
    android::sp<android::IBinder> qservice_binder_;
};
#else
class NullHostMiStcTransport final : public IMiStcTransport {
public:
    int transactMiStc(uint32_t /*code*/, const MiStcPayload& /*payload*/) override {
        return -ENODEV;
    }
    int transactQService(uint32_t /*code*/, const MiStcPayload& /*payload*/) override {
        return -ENODEV;
    }
};
#endif

}  // namespace

MiStcClient::MiStcClient(IMiStcTransport* transport)
    : transport_(transport), owns_transport_(transport == nullptr) {
    if (owns_transport_) {
#ifdef __ANDROID__
        transport_ = new AndroidBinderMiStcTransport();
#else
        transport_ = new NullHostMiStcTransport();
#endif
    }
}

MiStcClient::~MiStcClient() {
    if (owns_transport_) {
        delete transport_;
        transport_ = nullptr;
    }
}

int MiStcClient::sendMiStc(uint32_t code, const MiStcPayload& payload) {
    if (dry_run_) {
        ALOGD("shadow/dry-run mistcservice code=%u (i32=%zu f32=%zu f64=%zu vec=%zu)",
              code, payload.int32s.size(), payload.floats.size(),
              payload.doubles.size(), payload.int32_vec.size());
        return 0;
    }
    if (transport_ == nullptr) {
        return -ENODEV;
    }
    return transport_->transactMiStc(code, payload);
}

int MiStcClient::sendQService(uint32_t code, const MiStcPayload& payload) {
    if (dry_run_) {
        ALOGD("shadow/dry-run qservice code=%u (i32=%zu)", code, payload.int32s.size());
        return 0;
    }
    if (transport_ == nullptr) {
        return -ENODEV;
    }
    return transport_->transactQService(code, payload);
}

int MiStcClient::setPcc(int32_t display_id, const double matrix_4x4[16]) {
    if (matrix_4x4 == nullptr) {
        return -EINVAL;
    }
    MiStcPayload p;
    p.int32s = {display_id, 1};
    p.doubles.assign(matrix_4x4, matrix_4x4 + 16);
    return sendMiStc(kMiStcTxPcc, p);
}

int MiStcClient::setPcc3x3(int32_t display_id, const double matrix_3x3[9]) {
    if (matrix_3x3 == nullptr) {
        return -EINVAL;
    }
    // Expand 3x3 into row-major 4x4 homogeneous matrix matching `DSPP_Platform::setPccConfig`.
    double m4[16] = {
        matrix_3x3[0], matrix_3x3[1], matrix_3x3[2], 0.0,
        matrix_3x3[3], matrix_3x3[4], matrix_3x3[5], 0.0,
        matrix_3x3[6], matrix_3x3[7], matrix_3x3[8], 0.0,
        0.0,           0.0,           0.0,           1.0,
    };
    return setPcc(display_id, m4);
}

int MiStcClient::disablePcc(int32_t display_id) {
    MiStcPayload p;
    p.int32s = {display_id, 0};
    return sendMiStc(kMiStcTxPcc, p);
}

int MiStcClient::setPaHsic(int32_t display_id,
                           int32_t mode_flag,
                           int32_t hue,
                           float saturation,
                           float value,
                           float contrast,
                           float sat_thresh) {
    MiStcPayload p;
    p.int32s = {display_id, 1, mode_flag, hue};
    p.floats = {saturation, value, contrast, sat_thresh};
    return sendMiStc(kMiStcTxPaHsic, p);
}

int MiStcClient::disablePa(int32_t display_id) {
    MiStcPayload p;
    p.int32s = {display_id, 0, 0};
    return sendMiStc(kMiStcTxPaHsic, p);
}

int MiStcClient::setIgc(int32_t display_id, int32_t index, int32_t flags, int32_t mode) {
    MiStcPayload p;
    p.int32s = {display_id, 1, index, flags};
    if (mode >= 0) {
        p.int32s.push_back(mode);
    }
    return sendMiStc(kMiStcTxIgc, p);
}

int MiStcClient::disableIgc(int32_t display_id) {
    MiStcPayload p;
    p.int32s = {display_id, 0, 0};
    return sendMiStc(kMiStcTxIgc, p);
}

int MiStcClient::setGc(int32_t display_id, int32_t index, int32_t flags) {
    MiStcPayload p;
    p.int32s = {display_id, 1, index, flags};
    return sendMiStc(kMiStcTxGc, p);
}

int MiStcClient::disableGc(int32_t display_id) {
    MiStcPayload p;
    p.int32s = {display_id, 0, 0};
    return sendMiStc(kMiStcTxGc, p);
}

int MiStcClient::set3dLut(int32_t display_id, int32_t lut_id, int32_t mode, int32_t flags) {
    MiStcPayload p;
    p.int32s = {display_id, 1, lut_id, mode, flags};
    return sendMiStc(kMiStcTx3dLut, p);
}

int MiStcClient::disable3dLut(int32_t display_id) {
    MiStcPayload p;
    p.int32s = {display_id, 0, 0};
    return sendMiStc(kMiStcTx3dLut, p);
}

int MiStcClient::setCustomLut(int32_t display_id,
                              int32_t type,
                              int32_t flags,
                              std::vector<int32_t> lut_data) {
    MiStcPayload p;
    p.int32s = {display_id, 1, type, flags};
    p.int32_vec = std::move(lut_data);
    p.has_int32_vec = true;
    return sendMiStc(kMiStcTxCustomLut, p);
}

int MiStcClient::setIgcDither(int32_t display_id, int32_t enable, int32_t strength) {
    MiStcPayload p;
    p.int32s = {display_id, enable, strength};
    return sendMiStc(kMiStcTxIgcDither, p);
}

int MiStcClient::setDisplayMode(int32_t display_id, int32_t pp_mode_id) {
    MiStcPayload p;
    p.int32s = {display_id, pp_mode_id};
    return sendQService(kQServiceTxSetMode, p);
}

int MiStcClient::forceScreenRefresh(int32_t display_id) {
    MiStcPayload p;
    p.int32s = {display_id};
    return sendQService(kQServiceTxRefresh, p);
}

}  // namespace yasvara::df
