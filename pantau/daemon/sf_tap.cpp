/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#define LOG_TAG "pantaud"

#include "sf_tap.h"

#include <vector>

#include <android-base/logging.h>
#include <binder/IServiceManager.h>
#include <binder/Parcel.h>
#include <utils/String16.h>

#include "pantau_tap.h"

namespace pantau {

using android::defaultServiceManager;
using android::IBinder;
using android::OK;
using android::Parcel;
using android::sp;
using android::String16;

SfTapClient::~SfTapClient() {
    if (mArmedMask != 0) {
        sync(0, 0, 0, nullptr);
    }
}

sp<IBinder> SfTapClient::getSf() {
    if (mSf == nullptr || !mSf->isBinderAlive()) {
        mSf = defaultServiceManager()->checkService(String16("SurfaceFlinger"));
    }
    return mSf;
}

void SfTapClient::ingestReply(const Parcel& reply, PantauEngine* eng) {
    if (!eng) return;
    uint32_t drops = 0;
    std::vector<uint8_t> frames;
    std::vector<uint8_t> blurs;
    std::vector<uint8_t> deltas;
    if (reply.readUint32(&drops) != OK) return;
    if (reply.readByteVector(&frames) != OK) return;
    if (reply.readByteVector(&blurs) != OK) return;
    if (reply.readByteVector(&deltas) != OK) return;
    pantau_engine_ingest_sf_taps(eng, frames.data(), frames.size(), blurs.data(), blurs.size(),
                                 deltas.data(), deltas.size(), drops);
}

void SfTapClient::sync(uint32_t mask, uint32_t uidMode, uint32_t ttlSec, PantauEngine* eng) {
    if (mask == mArmedMask && uidMode == mArmedUid) {
        return;
    }
    sp<IBinder> sf = getSf();
    if (sf == nullptr) {
        LOG(WARNING) << "SfTapClient: SurfaceFlinger binder unavailable";
        mArmedMask = 0;
        mArmedUid = 0;
        return;
    }

    if (mask == 0) {
        Parcel data, reply;
        data.writeInterfaceToken(String16("android.ui.ISurfaceComposer"));
        data.writeUint32(PANTAU_SF_TAP_OP_DISARM);
        const android::status_t st = sf->transact(PANTAU_SF_TAP_CODE, data, &reply);
        mArmedMask = 0;
        mArmedUid = 0;
        if (st == OK) {
            ingestReply(reply, eng);
        } else {
            LOG(WARNING) << "SfTapClient DISARM failed: " << st;
        }
        return;
    }

    Parcel data, reply;
    data.writeInterfaceToken(String16("android.ui.ISurfaceComposer"));
    data.writeUint32(PANTAU_SF_TAP_OP_ARM);
    data.writeUint32(mask);
    data.writeUint32(uidMode);
    data.writeUint32(ttlSec);
    const android::status_t st = sf->transact(PANTAU_SF_TAP_CODE, data, &reply);
    if (st == OK) {
        mArmedMask = mask;
        mArmedUid = uidMode;
    } else {
        LOG(WARNING) << "SfTapClient ARM failed: " << st;
        mArmedMask = 0;
        mArmedUid = 0;
    }
}

void SfTapClient::drain(PantauEngine* eng) {
    if (mArmedMask == 0 || !eng) return;
    sp<IBinder> sf = getSf();
    if (sf == nullptr) return;

    Parcel data, reply;
    data.writeInterfaceToken(String16("android.ui.ISurfaceComposer"));
    data.writeUint32(PANTAU_SF_TAP_OP_DRAIN);
    if (sf->transact(PANTAU_SF_TAP_CODE, data, &reply) == OK) {
        ingestReply(reply, eng);
    }
}

} // namespace pantau
