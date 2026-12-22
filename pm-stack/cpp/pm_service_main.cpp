// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Ultra-thin C++20 vndbinder host shim for Yasvara Rust Peripheral Manager
// (`pm-service`). All peripheral state, remoteproc cdev power refcounting,
// handwritten NEON uevent scanning, and QMI SSREQ service live in Rust
// (`libyasvara_pm_rs`).

#ifndef DO_NOT_CHECK_MANUAL_BINDER_INTERFACES
#define DO_NOT_CHECK_MANUAL_BINDER_INTERFACES
#endif

#include "yasvara_pm_ffi.h"

#include <binder/IBinder.h>
#include <binder/IInterface.h>
#include <binder/IPCThreadState.h>
#include <binder/IServiceManager.h>
#include <binder/Parcel.h>
#include <binder/ProcessState.h>
#include <utils/String16.h>
#include <utils/String8.h>

#include <log/log.h>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <unordered_map>

#undef LOG_TAG
#define LOG_TAG "yasvara_pm_svc"

namespace android {

// Matching ABI declarations exported by libperipheral_client.so
class IPeriperalManagerCb : public IInterface {
public:
    DECLARE_META_INTERFACE(PeriperalManagerCb)
    virtual status_t notifyCallback(int32_t event) = 0;
};

class IPeripheralManager : public IInterface {
public:
    DECLARE_META_INTERFACE(PeripheralManager)
    virtual status_t regist(const String8& devName,
                            const String8& clientName,
                            const sp<IPeriperalManagerCb>& cb,
                            int64_t* id,
                            int64_t* state) = 0;
    virtual status_t unregister(int64_t id) = 0;
    virtual status_t connect(int64_t id) = 0;
    virtual status_t disconnect(int64_t id) = 0;
    virtual status_t acknowledge(int64_t id, int32_t event) = 0;
    virtual status_t shutdown() = 0;
};

class BnPeripheralManager : public BnInterface<IPeripheralManager> {
public:
    status_t onTransact(uint32_t code,
                        const Parcel& data,
                        Parcel* reply,
                        uint32_t flags = 0) override;
};

namespace {

struct ClientRecord {
    sp<IPeriperalManagerCb> cb;
    sp<IBinder::DeathRecipient> death;
};

std::mutex g_cb_mutex;
std::unordered_map<uintptr_t, ClientRecord> g_cb_map;
std::unordered_map<int64_t, uintptr_t> g_id_to_cookie;

void rust_notify_trampoline(uintptr_t cb_cookie, int32_t event) {
    sp<IPeriperalManagerCb> cb;
    {
        std::lock_guard<std::mutex> lock(g_cb_mutex);
        auto it = g_cb_map.find(cb_cookie);
        if (it != g_cb_map.end()) {
            cb = it->second.cb;
        }
    }
    if (cb != nullptr) {
        cb->notifyCallback(event);
    }
}

class ClientDeathRecipient final : public IBinder::DeathRecipient {
public:
    ClientDeathRecipient(int64_t id, uintptr_t cookie) : id_(id), cookie_(cookie) {}

    void binderDied(const wp<IBinder>& /*who*/) override {
        {
            std::lock_guard<std::mutex> lock(g_cb_mutex);
            g_cb_map.erase(cookie_);
            g_id_to_cookie.erase(id_);
        }
        yasvara_pm_client_died(id_);
    }

private:
    int64_t id_;
    uintptr_t cookie_;
};

class YasvaraPeripheralManager final : public BnPeripheralManager {
public:
    status_t regist(const String8& devName,
                    const String8& clientName,
                    const sp<IPeriperalManagerCb>& cb,
                    int64_t* id,
                    int64_t* state) override {
        int64_t out_id = 0;
        int64_t out_state = 1;
        static std::atomic<uintptr_t> next_cookie{1};
        const uintptr_t cookie =
            (cb != nullptr) ? next_cookie.fetch_add(1, std::memory_order_relaxed) : 0;

        if (cb != nullptr) {
            std::lock_guard<std::mutex> lock(g_cb_mutex);
            g_cb_map.emplace(cookie, ClientRecord{cb, nullptr});
        }

        const int32_t rc = yasvara_pm_register(devName.c_str(),
                                               clientName.c_str(),
                                               cookie,
                                               &out_id,
                                               &out_state);
        if (rc != 0) {
            if (cookie != 0) {
                std::lock_guard<std::mutex> lock(g_cb_mutex);
                g_cb_map.erase(cookie);
            }
            return UNKNOWN_ERROR;
        }

        if (cb != nullptr) {
            sp<ClientDeathRecipient> dr = new ClientDeathRecipient(out_id, cookie);
            sp<IBinder> b = IInterface::asBinder(cb);
            if (b != nullptr) {
                b->linkToDeath(dr);
            }
            std::lock_guard<std::mutex> lock(g_cb_mutex);
            auto it = g_cb_map.find(cookie);
            if (it != g_cb_map.end()) {
                it->second.death = dr;
            }
            g_id_to_cookie[out_id] = cookie;
        }

        if (id != nullptr) *id = out_id;
        if (state != nullptr) *state = out_state;
        return NO_ERROR;
    }

    status_t unregister(int64_t id) override {
        {
            std::lock_guard<std::mutex> lock(g_cb_mutex);
            auto it = g_id_to_cookie.find(id);
            if (it != g_id_to_cookie.end()) {
                const uintptr_t cookie = it->second;
                auto cbit = g_cb_map.find(cookie);
                if (cbit != g_cb_map.end()) {
                    sp<IBinder> b = IInterface::asBinder(cbit->second.cb);
                    if (b != nullptr && cbit->second.death != nullptr) {
                        b->unlinkToDeath(cbit->second.death);
                    }
                    g_cb_map.erase(cbit);
                }
                g_id_to_cookie.erase(it);
            }
        }
        return (yasvara_pm_unregister(id) == 0) ? NO_ERROR : UNKNOWN_ERROR;
    }

    status_t connect(int64_t id) override {
        return (yasvara_pm_connect(id) == 0) ? NO_ERROR : UNKNOWN_ERROR;
    }

    status_t disconnect(int64_t id) override {
        return (yasvara_pm_disconnect(id) == 0) ? NO_ERROR : UNKNOWN_ERROR;
    }

    status_t acknowledge(int64_t id, int32_t event) override {
        return (yasvara_pm_acknowledge(id, event) == 0) ? NO_ERROR : UNKNOWN_ERROR;
    }

    status_t shutdown() override {
        return (yasvara_pm_shutdown() == 0) ? NO_ERROR : UNKNOWN_ERROR;
    }
};

}  // namespace
}  // namespace android

int main(int /*argc*/, char** /*argv*/) {
    if (yasvara_pm_init(android::rust_notify_trampoline) != 0) {
        ALOGE("yasvara_pm_init failed");
        return 1;
    }

    android::sp<android::ProcessState> proc =
        android::ProcessState::initWithDriver("/dev/vndbinder");
    if (proc == nullptr) {
        ALOGE("Failed to init /dev/vndbinder");
        return 1;
    }
    proc->setThreadPoolMaxThreadCount(4);

    android::sp<android::IServiceManager> sm = android::defaultServiceManager();
    if (sm == nullptr) {
        ALOGE("Failed to get vndservicemanager");
        return 1;
    }

    android::sp<android::YasvaraPeripheralManager> svc =
        new android::YasvaraPeripheralManager();
    const android::status_t rc =
        sm->addService(android::String16("vendor.qcom.PeripheralManager"), svc);
    if (rc != android::NO_ERROR) {
        ALOGE("Adding Peripheral Manager service failed: %d", rc);
        return 1;
    }

    ALOGI("Yasvara Rust pm-service registered vendor.qcom.PeripheralManager");
    proc->startThreadPool();
    android::IPCThreadState::self()->joinThreadPool();
    return 0;
}
