/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <cstdint>

#include <binder/IBinder.h>
#include <utils/StrongPointer.h>

#include "pantau_core.h"

namespace pantau {

// Thin Binder client talking to SurfaceFlinger's private `PANTAU_SF_TAP_CODE` ("YPTA") endpoint
// to arm/drain/disarm the zero-overhead `#![no_std]` `libpantau_tap` SPSC rings.
class SfTapClient {
public:
    SfTapClient() = default;
    ~SfTapClient();

    void sync(uint32_t mask, uint32_t uidMode, uint32_t ttlSec, PantauEngine* eng);
    void drain(PantauEngine* eng);
    bool isArmed() const { return mArmedMask != 0; }

private:
    android::sp<android::IBinder> getSf();
    void ingestReply(const android::Parcel& reply, PantauEngine* eng);

    android::sp<android::IBinder> mSf;
    uint32_t mArmedMask = 0;
    uint32_t mArmedUid = 0;
};

} // namespace pantau
