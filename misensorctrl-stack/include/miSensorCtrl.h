// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <aidl/android/frameworks/sensorservice/BnEventQueueCallback.h>
#include <aidl/android/frameworks/sensorservice/IEventQueue.h>
#include <aidl/android/frameworks/sensorservice/ISensorManager.h>
#include <aidl/android/hardware/sensors/Event.h>
#include <aidl/android/hardware/sensors/SensorInfo.h>
#include <utils/RefBase.h>
#include <utils/Singleton.h>
#include <utils/String16.h>

#include <memory>
#include <mutex>

#include "yasvara_misensorctrl_rs.h"

namespace android {

struct DFLOG {
    static int loglevel;
};

enum SENSOR_USER {
    SENSOR_USER_DEFAULT = 0,
};

using SensorEventCallbackFn = void (*)(int, void*, const ::aidl::android::hardware::sensors::Event&);
using RegisteredCallbackFn = void (*)(int, const ::aidl::android::hardware::sensors::Event&, void*);

class SensorCallback
    : public ::aidl::android::frameworks::sensorservice::BnEventQueueCallback {
public:
    SensorCallback(SensorEventCallbackFn cb, void* cookie);
    ~SensorCallback() override = default;

    ::ndk::ScopedAStatus onEvent(
        const ::aidl::android::hardware::sensors::Event& e) override;

private:
    SensorEventCallbackFn mCb = nullptr;
    void* mCookie = nullptr;
};

class SensorControl : public RefBase {
public:
    static int sensor_log;

    explicit SensorControl(const String16& name);
    SensorControl(const String16& name, int sensorType, SensorEventCallbackFn cb, void* cookie);
    ~SensorControl() override;

    int set(int sensorType, SensorEventCallbackFn cb, void* cookie);
    int set(int sensorType, SensorEventCallbackFn cb, void* cookie, bool wakeup);
    int start(int samplingPeriodUs, int reserved, bool wakeup);
    int stop();

private:
    String16 mName;
    int mStatus = -1;
    std::shared_ptr<::aidl::android::frameworks::sensorservice::ISensorManager> mSensorManager;
    std::shared_ptr<::aidl::android::frameworks::sensorservice::IEventQueue> mEventQueue;
    ::aidl::android::hardware::sensors::SensorInfo mSensorInfo{};
    int mSensorType = 0;
    std::mutex mLock;
};

class SensorCtrlIntf : public Singleton<SensorCtrlIntf> {
public:
    SensorCtrlIntf();
    ~SensorCtrlIntf();

    int isSensorRunning(unsigned int slot, int displayId);
    int checkActiveUserList(int slot, SENSOR_USER user);
    void addToActiveUser(int slot, SENSOR_USER user);
    void removeFromActiveUser(int slot, SENSOR_USER user);
    void initializeSensor(int slot, int displayId);
    void updateUserCount(int op, int slot, int displayId, SENSOR_USER user);
    int handleSensorOperation(int op, int slot, int displayId);
    int sensorControlOP(int displayId, int op, int slot, SENSOR_USER user);
    void setDisplayState(int state);
    void registerCallBack(void* cb, void* cookie);
    void sensorCallback(int sensorType, const ::aidl::android::hardware::sensors::Event& event);

private:
    friend class Singleton<SensorCtrlIntf>;

    void ensureSensorInitializedLocked(int slot, int displayId);

    sp<SensorControl> mSensors[YAS_MSC_MAX_SLOTS][YAS_MSC_MAX_DISPLAYS];
    bool mInitialized[YAS_MSC_MAX_SLOTS][YAS_MSC_MAX_DISPLAYS]{};
    YasMscTracker mTracker{};

    void* mCallbacks[YAS_MSC_MAX_CALLBACKS]{};
    void* mCallbackCookies[YAS_MSC_MAX_CALLBACKS]{};
    uint32_t mCallbackCount = 0;

    int mDisplayState = 0;
    int mSecScreenLightSensor = YAS_MSC_SENSOR_SEC_LIGHT_DEFAULT;
    std::mutex mLock;
};

}  // namespace android
