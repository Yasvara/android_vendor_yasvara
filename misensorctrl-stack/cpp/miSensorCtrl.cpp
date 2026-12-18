// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 `libmiSensorCtrl.so` (`/vendor/lib64/libmiSensorCtrl.so`).
// Drop-in replacement eliminating unused `libbinder.so` & `libbase.so` links,
// per-call std::string heap allocations, repeated ServiceManager/getSensorList
// Binder IPCs, and dead IEventQueue allocations for absent sensors.

#define LOG_TAG "yasvara-misensorctrl"

#include "miSensorCtrl.h"

#include <android/binder_ibinder.h>
#include <android/binder_manager.h>
#include <cutils/properties.h>
#include <log/log.h>

#include <vector>

namespace android {

int DFLOG::loglevel = 2;
int SensorControl::sensor_log = 0;

ANDROID_SINGLETON_STATIC_INSTANCE(SensorCtrlIntf);

namespace {

using ::aidl::android::frameworks::sensorservice::IEventQueue;
using ::aidl::android::frameworks::sensorservice::ISensorManager;
using ::aidl::android::hardware::sensors::Event;
using ::aidl::android::hardware::sensors::SensorInfo;

constexpr const char* kSensorManagerInstance =
    "android.frameworks.sensorservice.ISensorManager/default";
constexpr const char* kSecLightProp = "ro.vendor.display.sec_screen_light_sensor_type";
constexpr int32_t kDefaultSamplingUs = 500000;

struct CachedSensorService {
    std::mutex lock;
    std::shared_ptr<ISensorManager> mgr;
    std::vector<SensorInfo> sensorList;
    bool listValid = false;
};

CachedSensorService& sensorServiceCache() {
    static CachedSensorService sCache;
    return sCache;
}

struct ControlMeta {
    const SensorControl* ctrl;
    SensorEventCallbackFn cb;
    void* cookie;
    bool wakeup;
};

struct ControlMetaRegistry {
    std::mutex lock;
    std::vector<ControlMeta> entries;
};

ControlMetaRegistry& controlMetaRegistry() {
    static ControlMetaRegistry sRegistry;
    return sRegistry;
}

void saveControlMeta(const SensorControl* ctrl,
                     SensorEventCallbackFn cb,
                     void* cookie,
                     bool wakeup) {
    auto& reg = controlMetaRegistry();
    std::lock_guard<std::mutex> lock(reg.lock);
    for (auto& e : reg.entries) {
        if (e.ctrl == ctrl) {
            e.cb = cb;
            e.cookie = cookie;
            e.wakeup = wakeup;
            return;
        }
    }
    reg.entries.push_back(ControlMeta{ctrl, cb, cookie, wakeup});
}

bool loadControlMeta(const SensorControl* ctrl, ControlMeta* out) {
    auto& reg = controlMetaRegistry();
    std::lock_guard<std::mutex> lock(reg.lock);
    for (const auto& e : reg.entries) {
        if (e.ctrl == ctrl) {
            *out = e;
            return true;
        }
    }
    return false;
}

void eraseControlMeta(const SensorControl* ctrl) {
    auto& reg = controlMetaRegistry();
    std::lock_guard<std::mutex> lock(reg.lock);
    for (auto it = reg.entries.begin(); it != reg.entries.end(); ++it) {
        if (it->ctrl == ctrl) {
            reg.entries.erase(it);
            return;
        }
    }
}

bool findSensorInCache(int sensorType,
                       bool wakeup,
                       std::shared_ptr<ISensorManager>* outMgr,
                       SensorInfo* outInfo,
                       bool forceRefresh = false) {
    auto& cache = sensorServiceCache();
    std::lock_guard<std::mutex> lock(cache.lock);

    if (forceRefresh) {
        cache.mgr.reset();
        cache.sensorList.clear();
        cache.listValid = false;
    }

    if (cache.mgr != nullptr) {
        auto binder = cache.mgr->asBinder();
        if (binder.get() == nullptr || !AIBinder_isAlive(binder.get())) {
            cache.mgr.reset();
            cache.sensorList.clear();
            cache.listValid = false;
        }
    }

    if (cache.mgr == nullptr) {
        if (!AServiceManager_isDeclared(kSensorManagerInstance)) {
            return false;
        }
        ndk::SpAIBinder binder(AServiceManager_waitForService(kSensorManagerInstance));
        if (binder.get() == nullptr) {
            return false;
        }
        cache.mgr = ISensorManager::fromBinder(binder);
        if (cache.mgr == nullptr) {
            return false;
        }
    }

    if (!cache.listValid) {
        cache.sensorList.clear();
        ndk::ScopedAStatus st = cache.mgr->getSensorList(&cache.sensorList);
        if (!st.isOk()) {
            ALOGE("getSensorList failed");
            return false;
        }
        cache.listValid = true;
    }

    for (auto it = cache.sensorList.rbegin(); it != cache.sensorList.rend(); ++it) {
        const bool isWakeUp = (it->flags & SensorInfo::SENSOR_FLAG_BITS_WAKE_UP) != 0;
        if (static_cast<int>(it->type) == sensorType && isWakeUp == wakeup) {
            *outMgr = cache.mgr;
            *outInfo = *it;
            return true;
        }
    }
    return false;
}

void sensorRecordCallbackFunction(int sensorType, void* cookie, const Event& event) {
    if (cookie == nullptr || !yas_msc_is_accepted_event_type(sensorType)) {
        return;
    }
    static_cast<SensorCtrlIntf*>(cookie)->sensorCallback(sensorType, event);
}

}  // namespace

SensorCallback::SensorCallback(SensorEventCallbackFn cb, void* cookie)
    : mCb(cb), mCookie(cookie) {}

ndk::ScopedAStatus SensorCallback::onEvent(const Event& e) {
    if (mCb != nullptr) {
        mCb(static_cast<int>(e.sensorType), mCookie, e);
    }
    return ndk::ScopedAStatus::ok();
}

SensorControl::SensorControl(const String16& name) : mName(name) {}

SensorControl::SensorControl(const String16& name,
                             int sensorType,
                             SensorEventCallbackFn cb,
                             void* cookie)
    : mName(name) {
    mStatus = set(sensorType, cb, cookie);
    if (sensorType == YAS_MSC_SENSOR_CCT_PRIMARY && mStatus != 0) {
        mStatus = set(YAS_MSC_SENSOR_CCT_FALLBACK, cb, cookie);
    }
}

SensorControl::~SensorControl() {
    if (mStatus == 0) {
        stop();
    }
    eraseControlMeta(this);
}

int SensorControl::set(int sensorType, SensorEventCallbackFn cb, void* cookie) {
    return set(sensorType, cb, cookie, false);
}

int SensorControl::set(int sensorType, SensorEventCallbackFn cb, void* cookie, bool wakeup) {
    std::shared_ptr<ISensorManager> mgr;
    SensorInfo matched{};
    if (!findSensorInCache(sensorType, wakeup, &mgr, &matched)) {
        ALOGW("No sensor match for type=0x%x wakeup=%d", sensorType, wakeup ? 1 : 0);
        return -1;
    }

    auto callback = ndk::SharedRefBase::make<SensorCallback>(cb, cookie);
    std::shared_ptr<IEventQueue> queue;
    ndk::ScopedAStatus st = mgr->createEventQueue(callback, &queue);
    if (!st.isOk() || queue == nullptr) {
        ALOGE("createEventQueue failed");
        return -1;
    }

    std::lock_guard<std::mutex> lock(mLock);
    mSensorManager = std::move(mgr);
    mEventQueue = std::move(queue);
    mSensorInfo = std::move(matched);
    mSensorType = static_cast<int>(mSensorInfo.type);
    mStatus = 0;
    saveControlMeta(this, cb, cookie, wakeup);
    return 0;
}

int SensorControl::start(int samplingPeriodUs, int /*reserved*/, bool /*wakeup*/) {
    std::lock_guard<std::mutex> lock(mLock);
    if (mStatus != 0) {
        return mStatus;
    }

    auto reinitQueueLocked = [&]() -> bool {
        ControlMeta meta{};
        if (!loadControlMeta(this, &meta)) {
            return false;
        }
        mEventQueue.reset();
        mSensorManager.reset();

        std::shared_ptr<ISensorManager> mgr;
        SensorInfo matched{};
        if (!findSensorInCache(mSensorType, meta.wakeup, &mgr, &matched, /*forceRefresh=*/true)) {
            return false;
        }

        auto callback = ndk::SharedRefBase::make<SensorCallback>(meta.cb, meta.cookie);
        std::shared_ptr<IEventQueue> queue;
        ndk::ScopedAStatus createSt = mgr->createEventQueue(callback, &queue);
        if (!createSt.isOk() || queue == nullptr) {
            ALOGE("createEventQueue failed during re-init for type=0x%x", mSensorType);
            return false;
        }

        mSensorManager = std::move(mgr);
        mEventQueue = std::move(queue);
        mSensorInfo = std::move(matched);
        mSensorType = static_cast<int>(mSensorInfo.type);
        return true;
    };

    if (mEventQueue == nullptr && !reinitQueueLocked()) {
        ALOGE("enableSensor(type=0x%x) failed: event queue unavailable", mSensorType);
        return -1;
    }

    ndk::ScopedAStatus st = mEventQueue->enableSensor(mSensorInfo.sensorHandle,
                                                      samplingPeriodUs, 0);
    if (st.isOk()) {
        return 0;
    }

    ALOGW("enableSensor(type=0x%x) failed (%s); re-initializing stale event queue",
          mSensorType, st.getDescription().c_str());
    if (!reinitQueueLocked()) {
        ALOGE("enableSensor(type=0x%x) re-init failed", mSensorType);
        return -1;
    }

    st = mEventQueue->enableSensor(mSensorInfo.sensorHandle, samplingPeriodUs, 0);
    if (!st.isOk()) {
        ALOGE("enableSensor(type=0x%x) failed after re-init (%s)",
              mSensorType, st.getDescription().c_str());
        mEventQueue.reset();
        return -1;
    }
    ALOGI("Re-initialized event queue and enabled sensor type=0x%x", mSensorType);
    return 0;
}

int SensorControl::stop() {
    std::lock_guard<std::mutex> lock(mLock);
    if (mStatus != 0 || mEventQueue == nullptr) {
        return mStatus != 0 ? mStatus : -1;
    }
    ndk::ScopedAStatus st = mEventQueue->disableSensor(mSensorInfo.sensorHandle);
    if (!st.isOk()) {
        ALOGE("disableSensor(type=0x%x) failed", mSensorType);
        return -1;
    }
    return 0;
}

SensorCtrlIntf::SensorCtrlIntf() {
    yas_msc_tracker_init(&mTracker);
    mSecScreenLightSensor = property_get_int32(kSecLightProp, YAS_MSC_SENSOR_SEC_LIGHT_DEFAULT);
}

SensorCtrlIntf::~SensorCtrlIntf() = default;

int SensorCtrlIntf::isSensorRunning(unsigned int slot, int displayId) {
    return yas_msc_is_running(&mTracker, slot, displayId);
}

int SensorCtrlIntf::checkActiveUserList(int slot, SENSOR_USER user) {
    return yas_msc_check_user(&mTracker, slot, static_cast<uint32_t>(user));
}

void SensorCtrlIntf::addToActiveUser(int slot, SENSOR_USER user) {
    yas_msc_set_user(&mTracker, slot, static_cast<uint32_t>(user), 1);
}

void SensorCtrlIntf::removeFromActiveUser(int slot, SENSOR_USER user) {
    yas_msc_set_user(&mTracker, slot, static_cast<uint32_t>(user), 0);
}

void SensorCtrlIntf::ensureSensorInitializedLocked(int slot, int displayId) {
    if (slot < 0 || static_cast<uint32_t>(slot) >= YAS_MSC_MAX_SLOTS ||
        displayId < 0 || static_cast<uint32_t>(displayId) >= YAS_MSC_MAX_DISPLAYS) {
        return;
    }
    if (mInitialized[slot][displayId]) {
        return;
    }

    const YasMscSensorSpec spec = yas_msc_resolve_slot(slot, displayId, mSecScreenLightSensor);
    if (spec.valid == 0) {
        return;
    }

    const char* name = (slot == 1) ? "DISPLAYFEATURE"
                                   : (displayId == 1 ? "DISPLAYFEATURE1" : "DISPLAYFEATURE0");
    if (spec.wakeup != 0) {
        sp<SensorControl> ctrl = new SensorControl(String16(name));
        ctrl->set(spec.primary_type, sensorRecordCallbackFunction, this, true);
        mSensors[slot][displayId] = ctrl;
    } else {
        mSensors[slot][displayId] = new SensorControl(
            String16(name), spec.primary_type, sensorRecordCallbackFunction, this);
    }
    mInitialized[slot][displayId] = true;
}

void SensorCtrlIntf::initializeSensor(int slot, int displayId) {
    ensureSensorInitializedLocked(slot, displayId);
}

void SensorCtrlIntf::updateUserCount(int op, int slot, int displayId, SENSOR_USER user) {
    (void)yas_msc_update_user(&mTracker, op, slot, displayId, static_cast<uint32_t>(user));
}

int SensorCtrlIntf::handleSensorOperation(int op, int slot, int displayId) {
    if (slot < 0 || static_cast<uint32_t>(slot) >= YAS_MSC_MAX_SLOTS ||
        displayId < 0 || static_cast<uint32_t>(displayId) >= YAS_MSC_MAX_DISPLAYS) {
        return -1;
    }
    sp<SensorControl> ctrl = mSensors[slot][displayId];
    if (ctrl == nullptr) {
        return -1;
    }

    const int32_t trans = yas_msc_plan_transition(&mTracker, op, slot, displayId);
    if (trans == YAS_MSC_TRANS_STOP) {
        const int ret = ctrl->stop();
        yas_msc_set_running(&mTracker, slot, displayId, 0);
        return ret;
    }
    if (trans == YAS_MSC_TRANS_START) {
        const int ret = ctrl->start(kDefaultSamplingUs, 0, false);
        if (ret != 0 && slot != 1) {
            return ret;
        }
        yas_msc_set_running(&mTracker, slot, displayId, 1);
        return ret;
    }
    return 0;
}

int SensorCtrlIntf::sensorControlOP(int displayId, int op, int slot, SENSOR_USER user) {
    std::lock_guard<std::mutex> lock(mLock);
    if (slot < 0 || static_cast<uint32_t>(slot) >= YAS_MSC_MAX_SLOTS ||
        displayId < 0 || static_cast<uint32_t>(displayId) >= YAS_MSC_MAX_DISPLAYS) {
        return 0;
    }
    ensureSensorInitializedLocked(slot, displayId);
    updateUserCount(op, slot, displayId, user);
    return handleSensorOperation(op, slot, displayId);
}

void SensorCtrlIntf::setDisplayState(int state) {
    mDisplayState = state;
}

void SensorCtrlIntf::registerCallBack(void* cb, void* cookie) {
    std::lock_guard<std::mutex> lock(mLock);
    if (cb != nullptr && mCallbackCount < YAS_MSC_MAX_CALLBACKS) {
        mCallbacks[mCallbackCount] = cb;
        mCallbackCookies[mCallbackCount] = cookie;
        ++mCallbackCount;
    }
}

void SensorCtrlIntf::sensorCallback(int sensorType, const Event& event) {
    void* cbs[YAS_MSC_MAX_CALLBACKS];
    void* cookies[YAS_MSC_MAX_CALLBACKS];
    uint32_t count = 0;
    {
        std::lock_guard<std::mutex> lock(mLock);
        count = mCallbackCount;
        for (uint32_t i = 0; i < count; ++i) {
            cbs[i] = mCallbacks[i];
            cookies[i] = mCallbackCookies[i];
        }
    }
    for (uint32_t i = 0; i < count; ++i) {
        if (cbs[i] != nullptr) {
            reinterpret_cast<RegisteredCallbackFn>(cbs[i])(sensorType, event, cookies[i]);
        }
    }
}

}  // namespace android
