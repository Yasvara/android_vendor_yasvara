// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <binder/IBinder.h>
#include <binder/IInterface.h>
#include <binder/Parcel.h>
#include <utils/Mutex.h>
#include <utils/RefBase.h>
#include <utils/SortedVector.h>

namespace android {

class DisplayFeatureListener : public virtual RefBase {
public:
    virtual void notify(int msg, int ext1, int ext2, const Parcel* obj) = 0;
};

class IDisplayFeatureControl : public IInterface {
public:
    DECLARE_META_INTERFACE(DisplayFeatureControl);

    virtual int setFeatureEnable(int displayId, int caseId, int modeId, int cookie) = 0;
    virtual int setFunctionEnable(int displayId, int caseId, int modeId, int cookie) = 0;
    virtual void notify(int displayId, int caseId, int modeId, int cookie) = 0;
};

class BnDisplayFeatureControl : public BnInterface<IDisplayFeatureControl> {
public:
    status_t onTransact(uint32_t code,
                        const Parcel& data,
                        Parcel* reply,
                        uint32_t flags = 0) override;
};

class IDisplayDeathNotifier : public virtual RefBase {
public:
    IDisplayDeathNotifier() = default;
    ~IDisplayDeathNotifier() override = default;

    virtual void died() = 0;

    static sp<IDisplayFeatureControl> getDisplayFeatureService();
    static void addObitRecipient(const wp<IDisplayDeathNotifier>& recipient);
    static void removeObitRecipient(const wp<IDisplayDeathNotifier>& recipient);

    class DeathNotifier : public IBinder::DeathRecipient {
    public:
        DeathNotifier() = default;
        ~DeathNotifier() override = default;
        void binderDied(const wp<IBinder>& who) override;
    };

    static Mutex sServiceLock;
    static sp<IDisplayFeatureControl> sDisplayFeatureService;
    static sp<DeathNotifier> sDeathNotifier;
    static SortedVector<wp<IDisplayDeathNotifier>> sObitRecipients;
};

class DisplayFeature : public IDisplayDeathNotifier {
public:
    DisplayFeature();
    ~DisplayFeature() override;

    int setFeatureEnable(int displayId, int modeId, int cookie);
    int setFunctionEnable(int displayId, int caseId, int modeId, int cookie);
    void sendBrightness(int displayId, int brightness);
    status_t setListener(const sp<DisplayFeatureListener>& listener);
    void notify(int msg, int ext1, int ext2, const Parcel* obj);
    void died() override;

private:
    Mutex mLock;
    sp<DisplayFeatureListener> mListener;
};

}  // namespace android
