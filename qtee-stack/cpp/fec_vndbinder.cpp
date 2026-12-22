// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Minimal /dev/vndbinder registration shim for featenab_client.service (android.IFECService).
// All QSEECom, Mink PFM, DRM clock, and inotify logic lives in Rust (feature_enabler_main.rs).

#include <binder/Binder.h>
#include <binder/IPCThreadState.h>
#include <binder/IInterface.h>
#include <binder/IServiceManager.h>
#include <binder/Parcel.h>
#include <binder/ProcessState.h>
#include <utils/String16.h>
#include <cstdint>

extern "C" int32_t yasvara_fec_on_command(uint32_t code, int32_t arg, int32_t calling_uid);

namespace {

using namespace android;

static const String16 kInterfaceDescriptor("android.IFECService");

class YasvaraFECService : public BBinder {
  public:
    const String16& getInterfaceDescriptor() const override {
        return kInterfaceDescriptor;
    }

    status_t onTransact(uint32_t code, const Parcel& data, Parcel* reply,
                        uint32_t flags) override {
        if (code >= 2 && code <= 100) {
            if (!data.checkInterface(this)) {
                return PERMISSION_DENIED;
            }
            const int32_t uid = IPCThreadState::self()->getCallingUid();
            int32_t arg = 0;
            if (data.dataAvail() >= sizeof(int32_t)) {
                arg = data.readInt32();
            }
            int32_t ret = yasvara_fec_on_command(code, arg, uid);
            if (reply != nullptr) {
                reply->writeInt32(ret);
            }
            return NO_ERROR;
        }
        return BBinder::onTransact(code, data, reply, flags);
    }
};

static sp<YasvaraFECService> gFecService;

}  // namespace

extern "C" int32_t yasvara_fec_register_vndbinder() {
    ProcessState::initWithDriver("/dev/vndbinder");
    sp<ProcessState> proc(ProcessState::self());
    proc->setThreadPoolMaxThreadCount(2);
    proc->startThreadPool();

    gFecService = new YasvaraFECService();
    sp<IServiceManager> sm = defaultServiceManager();
    if (sm == nullptr) {
        return -1;
    }
    return sm->addService(String16("featenab_client.service"), gFecService);
}
