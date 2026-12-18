// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 `libdisplayfeature.so` (`/vendor/lib64/libdisplayfeature.so`).
// Drop-in replacement preserving exact Binder descriptor, service name,
// transaction codes, UID 2000 access check, and C++ client ABI.

#define LOG_TAG "DisplayFeatureControl"

#include "DisplayFeature.h"

#include <binder/IPCThreadState.h>
#include <binder/IServiceManager.h>
#include <log/log.h>

#include "yasvara_displayfeature_rs.h"

namespace android {

namespace {

constexpr const char* kServiceName = "DisplayFeatureControl";
constexpr uint32_t kTxNotify = 98;
constexpr uint32_t kTxSetFeatureEnable = 100;

class BpDisplayFeatureControl final : public BpInterface<IDisplayFeatureControl> {
public:
    explicit BpDisplayFeatureControl(const sp<IBinder>& impl)
        : BpInterface<IDisplayFeatureControl>(impl) {}

    int setFeatureEnable(int displayId, int caseId, int modeId, int cookie) override {
        Parcel data, reply;
        data.writeInterfaceToken(IDisplayFeatureControl::getInterfaceDescriptor());
        data.writeStrongBinder(sp<IBinder>());
        data.writeInt32(displayId);
        data.writeInt32(caseId);
        data.writeInt32(modeId);
        data.writeInt32(cookie);
        if (remote()->transact(kTxSetFeatureEnable, data, &reply, 0) != NO_ERROR) {
            return -1;
        }
        if (reply.readExceptionCode() != 0) {
            return -1;
        }
        return reply.readInt32();
    }

    int setFunctionEnable(int displayId, int caseId, int modeId, int cookie) override {
        Parcel data, reply;
        data.writeInterfaceToken(IDisplayFeatureControl::getInterfaceDescriptor());
        data.writeStrongBinder(sp<IBinder>());
        data.writeInt32(displayId);
        data.writeInt32(caseId);
        data.writeInt32(modeId);
        data.writeInt32(cookie);
        if (remote()->transact(static_cast<uint32_t>(caseId), data, &reply, 0) != NO_ERROR) {
            return -1;
        }
        if (reply.readExceptionCode() != 0) {
            return -1;
        }
        return reply.readInt32();
    }

    void notify(int displayId, int caseId, int modeId, int cookie) override {
        Parcel data, reply;
        data.writeInterfaceToken(IDisplayFeatureControl::getInterfaceDescriptor());
        data.writeStrongBinder(sp<IBinder>());
        data.writeInt32(displayId);
        data.writeInt32(caseId);
        data.writeInt32(modeId);
        data.writeInt32(cookie);
        remote()->transact(kTxNotify, data, &reply, IBinder::FLAG_ONEWAY);
    }
};

}  // namespace

// Exact UTF-16 interface descriptor verified from Onyx `libdisplayfeature.so` (.rodata @ 0x1000c).
IMPLEMENT_META_INTERFACE(DisplayFeatureControl, "miui.hareware.display.IDisplayFeatureService");

status_t BnDisplayFeatureControl::onTransact(uint32_t code,
                                             const Parcel& data,
                                             Parcel* reply,
                                             uint32_t flags) {
    IPCThreadState* ipc = IPCThreadState::self();
    const int32_t uid = static_cast<int32_t>(ipc->getCallingUid());
    if (!yas_df_is_allowed_uid(uid)) {
        ALOGE("displayfeatureservice access denied: command=%u pid=%d uid=%d",
              code, ipc->getCallingPid(), uid);
        return UNKNOWN_ERROR;
    }

    switch (yas_df_classify_tx(code)) {
        case YAS_DF_TX_SET_FUNCTION: {
            if (!data.checkInterface(this)) {
                return UNKNOWN_ERROR;
            }
            (void)data.readStrongBinder();
            const int displayId = data.readInt32();
            const int caseId = data.readInt32();
            const int modeId = data.readInt32();
            const int cookie = data.readInt32();
            const int ret = setFunctionEnable(displayId, caseId, modeId, cookie);
            if (reply != nullptr) {
                reply->writeNoException();
                reply->writeInt32(ret);
            }
            return NO_ERROR;
        }
        case YAS_DF_TX_NOTIFY: {
            if (!data.checkInterface(this)) {
                return UNKNOWN_ERROR;
            }
            (void)data.readStrongBinder();
            const int displayId = data.readInt32();
            const int caseId = data.readInt32();
            const int modeId = data.readInt32();
            const int cookie = data.readInt32();
            notify(displayId, caseId, modeId, cookie);
            return NO_ERROR;
        }
        case YAS_DF_TX_SET_FEATURE: {
            if (!data.checkInterface(this)) {
                return UNKNOWN_ERROR;
            }
            (void)data.readStrongBinder();
            const int displayId = data.readInt32();
            const int caseId = data.readInt32();
            const int modeId = data.readInt32();
            const int cookie = data.readInt32();
            const int ret = setFeatureEnable(displayId, caseId, modeId, cookie);
            if (reply != nullptr) {
                reply->writeNoException();
                reply->writeInt32(ret);
            }
            return NO_ERROR;
        }
        default:
            return BBinder::onTransact(code, data, reply, flags);
    }
}

Mutex IDisplayDeathNotifier::sServiceLock;
sp<IDisplayFeatureControl> IDisplayDeathNotifier::sDisplayFeatureService;
sp<IDisplayDeathNotifier::DeathNotifier> IDisplayDeathNotifier::sDeathNotifier;
SortedVector<wp<IDisplayDeathNotifier>> IDisplayDeathNotifier::sObitRecipients;

sp<IDisplayFeatureControl> IDisplayDeathNotifier::getDisplayFeatureService() {
    Mutex::Autolock _l(sServiceLock);
    if (sDisplayFeatureService == nullptr) {
        sp<IServiceManager> sm = defaultServiceManager();
        if (sm != nullptr) {
            sp<IBinder> binder = sm->checkService(String16(kServiceName));
            if (binder != nullptr) {
                if (sDeathNotifier == nullptr) {
                    sDeathNotifier = new DeathNotifier();
                }
                binder->linkToDeath(sDeathNotifier);
                sDisplayFeatureService = interface_cast<IDisplayFeatureControl>(binder);
            }
        }
    }
    return sDisplayFeatureService;
}

void IDisplayDeathNotifier::addObitRecipient(const wp<IDisplayDeathNotifier>& recipient) {
    Mutex::Autolock _l(sServiceLock);
    sObitRecipients.add(recipient);
}

void IDisplayDeathNotifier::removeObitRecipient(const wp<IDisplayDeathNotifier>& recipient) {
    Mutex::Autolock _l(sServiceLock);
    sObitRecipients.remove(recipient);
}

void IDisplayDeathNotifier::DeathNotifier::binderDied(const wp<IBinder>& /*who*/) {
    SortedVector<wp<IDisplayDeathNotifier>> recipients;
    {
        Mutex::Autolock _l(sServiceLock);
        sDisplayFeatureService.clear();
        recipients = sObitRecipients;
    }
    for (size_t i = 0; i < recipients.size(); ++i) {
        sp<IDisplayDeathNotifier> recipient = recipients[i].promote();
        if (recipient != nullptr) {
            recipient->died();
        }
    }
}

DisplayFeature::DisplayFeature() {
    IDisplayDeathNotifier::addObitRecipient(this);
}

DisplayFeature::~DisplayFeature() {
    IDisplayDeathNotifier::removeObitRecipient(this);
    Mutex::Autolock _l(mLock);
    mListener.clear();
}

int DisplayFeature::setFeatureEnable(int displayId, int modeId, int cookie) {
    sp<IDisplayFeatureControl> svc = IDisplayDeathNotifier::getDisplayFeatureService();
    if (svc == nullptr) {
        return -1;
    }
    return svc->setFeatureEnable(displayId, 0, modeId, cookie);
}

int DisplayFeature::setFunctionEnable(int displayId, int caseId, int modeId, int cookie) {
    sp<IDisplayFeatureControl> svc = IDisplayDeathNotifier::getDisplayFeatureService();
    if (svc == nullptr) {
        return -1;
    }
    return svc->setFunctionEnable(displayId, caseId, modeId, cookie);
}

void DisplayFeature::sendBrightness(int displayId, int brightness) {
    sp<IDisplayFeatureControl> svc = IDisplayDeathNotifier::getDisplayFeatureService();
    if (svc != nullptr) {
        svc->notify(displayId, 0, 5, brightness);
    }
}

status_t DisplayFeature::setListener(const sp<DisplayFeatureListener>& listener) {
    Mutex::Autolock _l(mLock);
    mListener = listener;
    return NO_ERROR;
}

void DisplayFeature::notify(int msg, int ext1, int ext2, const Parcel* obj) {
    sp<DisplayFeatureListener> listener;
    {
        Mutex::Autolock _l(mLock);
        listener = mListener;
    }
    if (listener != nullptr) {
        listener->notify(msg, ext1, ext2, obj);
    }
}

void DisplayFeature::died() {
    notify(100, 0, 0, nullptr);
}

}  // namespace android
