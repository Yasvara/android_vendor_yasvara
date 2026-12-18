//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

// Clean-room C++20 replacement for libperipheral_client.so.
// Provides lock-free/LSE-atomic peripheral client lifecycle over sysfs +
// libmdmdetect, plus full C++ Binder ABI parity (IPeripheralManager /
// BnPeripheralManager) for vendor/bin/pm-service.

#ifndef DO_NOT_CHECK_MANUAL_BINDER_INTERFACES
#define DO_NOT_CHECK_MANUAL_BINDER_INTERFACES
#endif

#include "mdm_detect.h"
#include "pm-service.h"

#include <binder/IBinder.h>
#include <binder/IInterface.h>
#include <binder/IServiceManager.h>
#include <binder/Parcel.h>
#include <binder/ProcessState.h>
#include <utils/String16.h>
#include <utils/String8.h>

#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>

#include <log/log.h>

#undef LOG_TAG
#define LOG_TAG "yasvara_pm_client"

namespace android {

// ---------------------------------------------------------------------------
// IPeriperalManagerCb (exact Qualcomm ABI spelling preserved)
// ---------------------------------------------------------------------------
class PM_CLIENT_EXPORT IPeriperalManagerCb : public IInterface {
public:
    DECLARE_META_INTERFACE(PeriperalManagerCb)

    enum {
        NOTIFY_CALLBACK = IBinder::FIRST_CALL_TRANSACTION,
    };

    virtual status_t notifyCallback(int32_t event) = 0;
};

class BpPeriperalManagerCb : public BpInterface<IPeriperalManagerCb> {
public:
    explicit BpPeriperalManagerCb(const sp<IBinder> &impl)
        : BpInterface<IPeriperalManagerCb>(impl) {}

    status_t notifyCallback(int32_t event) override {
        Parcel data;
        Parcel reply;
        data.writeInterfaceToken(IPeriperalManagerCb::getInterfaceDescriptor());
        data.writeInt32(event);
        return remote()->transact(NOTIFY_CALLBACK, data, &reply, IBinder::FLAG_ONEWAY);
    }
};

IMPLEMENT_META_INTERFACE(PeriperalManagerCb, "com.qualcomm.IPeriperalManagerCb")

class PM_CLIENT_EXPORT BnPeriperalManagerCb : public BnInterface<IPeriperalManagerCb> {
public:
    status_t onTransact(uint32_t code,
                        const Parcel &data,
                        Parcel *reply,
                        uint32_t flags = 0) override;
};

status_t BnPeriperalManagerCb::onTransact(uint32_t code,
                                          const Parcel &data,
                                          Parcel *reply,
                                          uint32_t flags) {
    switch (code) {
        case NOTIFY_CALLBACK: {
            CHECK_INTERFACE(IPeriperalManagerCb, data, reply);
            int32_t event = data.readInt32();
            status_t res = notifyCallback(event);
            if (reply != nullptr) {
                reply->writeInt32(res);
            }
            return NO_ERROR;
        }
        default:
            return BBinder::onTransact(code, data, reply, flags);
    }
}

// ---------------------------------------------------------------------------
// IPeripheralManager / BnPeripheralManager (required by vendor/bin/pm-service)
// ---------------------------------------------------------------------------
class PM_CLIENT_EXPORT IPeripheralManager : public IInterface {
public:
    DECLARE_META_INTERFACE(PeripheralManager)

    enum {
        REGISTER    = IBinder::FIRST_CALL_TRANSACTION,
        UNREGISTER  = IBinder::FIRST_CALL_TRANSACTION + 1,
        CONNECT     = IBinder::FIRST_CALL_TRANSACTION + 2,
        DISCONNECT  = IBinder::FIRST_CALL_TRANSACTION + 3,
        ACKNOWLEDGE = IBinder::FIRST_CALL_TRANSACTION + 4,
        SHUTDOWN    = IBinder::FIRST_CALL_TRANSACTION + 5,
    };

    virtual status_t regist(const String8 &devName,
                            const String8 &clientName,
                            const sp<IPeriperalManagerCb> &cb,
                            int64_t *id,
                            int64_t *state) = 0;
    virtual status_t unregister(int64_t id) = 0;
    virtual status_t connect(int64_t id) = 0;
    virtual status_t disconnect(int64_t id) = 0;
    virtual status_t acknowledge(int64_t id, int32_t event) = 0;
    virtual status_t shutdown() = 0;
};

class BpPeripheralManager : public BpInterface<IPeripheralManager> {
public:
    explicit BpPeripheralManager(const sp<IBinder> &impl)
        : BpInterface<IPeripheralManager>(impl) {}

    status_t regist(const String8 &devName,
                    const String8 &clientName,
                    const sp<IPeriperalManagerCb> &cb,
                    int64_t *id,
                    int64_t *state) override {
        Parcel data;
        Parcel reply;
        data.writeInterfaceToken(IPeripheralManager::getInterfaceDescriptor());
        data.writeString8(devName);
        data.writeString8(clientName);
        data.writeStrongBinder(IInterface::asBinder(cb));
        status_t st = remote()->transact(REGISTER, data, &reply);
        if (st != NO_ERROR) return st;
        status_t res = reply.readInt32();
        if (id != nullptr) *id = reply.readInt64();
        if (state != nullptr) *state = reply.readInt64();
        return res;
    }

    status_t unregister(int64_t id) override {
        Parcel data;
        Parcel reply;
        data.writeInterfaceToken(IPeripheralManager::getInterfaceDescriptor());
        data.writeInt64(id);
        status_t st = remote()->transact(UNREGISTER, data, &reply);
        return (st == NO_ERROR) ? reply.readInt32() : st;
    }

    status_t connect(int64_t id) override {
        Parcel data;
        Parcel reply;
        data.writeInterfaceToken(IPeripheralManager::getInterfaceDescriptor());
        data.writeInt64(id);
        status_t st = remote()->transact(CONNECT, data, &reply);
        return (st == NO_ERROR) ? reply.readInt32() : st;
    }

    status_t disconnect(int64_t id) override {
        Parcel data;
        Parcel reply;
        data.writeInterfaceToken(IPeripheralManager::getInterfaceDescriptor());
        data.writeInt64(id);
        status_t st = remote()->transact(DISCONNECT, data, &reply);
        return (st == NO_ERROR) ? reply.readInt32() : st;
    }

    status_t acknowledge(int64_t id, int32_t event) override {
        Parcel data;
        Parcel reply;
        data.writeInterfaceToken(IPeripheralManager::getInterfaceDescriptor());
        data.writeInt64(id);
        data.writeInt32(event);
        status_t st = remote()->transact(ACKNOWLEDGE, data, &reply);
        return (st == NO_ERROR) ? reply.readInt32() : st;
    }

    status_t shutdown() override {
        Parcel data;
        Parcel reply;
        data.writeInterfaceToken(IPeripheralManager::getInterfaceDescriptor());
        status_t st = remote()->transact(SHUTDOWN, data, &reply);
        return (st == NO_ERROR) ? reply.readInt32() : st;
    }
};

IMPLEMENT_META_INTERFACE(PeripheralManager, "vendor.qcom.IPeripheralManager")

class PM_CLIENT_EXPORT BnPeripheralManager : public BnInterface<IPeripheralManager> {
public:
    status_t onTransact(uint32_t code,
                        const Parcel &data,
                        Parcel *reply,
                        uint32_t flags = 0) override;
};

status_t BnPeripheralManager::onTransact(uint32_t code,
                                         const Parcel &data,
                                         Parcel *reply,
                                         uint32_t flags) {
    switch (code) {
        case REGISTER: {
            CHECK_INTERFACE(IPeripheralManager, data, reply);
            String8 devName = data.readString8();
            String8 clientName = data.readString8();
            sp<IPeriperalManagerCb> cb =
                interface_cast<IPeriperalManagerCb>(data.readStrongBinder());
            int64_t id = 0;
            int64_t state = EVENT_PERIPH_IS_OFFLINE;
            status_t res = regist(devName, clientName, cb, &id, &state);
            if (reply != nullptr) {
                reply->writeInt32(res);
                reply->writeInt64(id);
                reply->writeInt64(state);
            }
            return NO_ERROR;
        }
        case UNREGISTER: {
            CHECK_INTERFACE(IPeripheralManager, data, reply);
            int64_t id = data.readInt64();
            status_t res = unregister(id);
            if (reply != nullptr) reply->writeInt32(res);
            return NO_ERROR;
        }
        case CONNECT: {
            CHECK_INTERFACE(IPeripheralManager, data, reply);
            int64_t id = data.readInt64();
            status_t res = connect(id);
            if (reply != nullptr) reply->writeInt32(res);
            return NO_ERROR;
        }
        case DISCONNECT: {
            CHECK_INTERFACE(IPeripheralManager, data, reply);
            int64_t id = data.readInt64();
            status_t res = disconnect(id);
            if (reply != nullptr) reply->writeInt32(res);
            return NO_ERROR;
        }
        case ACKNOWLEDGE: {
            CHECK_INTERFACE(IPeripheralManager, data, reply);
            int64_t id = data.readInt64();
            int32_t event = data.readInt32();
            status_t res = acknowledge(id, event);
            if (reply != nullptr) reply->writeInt32(res);
            return NO_ERROR;
        }
        case SHUTDOWN: {
            CHECK_INTERFACE(IPeripheralManager, data, reply);
            status_t res = shutdown();
            if (reply != nullptr) reply->writeInt32(res);
            return NO_ERROR;
        }
        default:
            return BBinder::onTransact(code, data, reply, flags);
    }
}

}  // namespace android

// ---------------------------------------------------------------------------
// Lock-free / LSE-atomic sysfs-backed C Peripheral Manager Client
// ---------------------------------------------------------------------------
namespace {

constexpr size_t kMaxClients = 64;
constexpr uint32_t kClientMagic = 0x5956504Du;  // "YVPM"

struct alignas(64) PmClientSlot {
    std::atomic<uint32_t> in_use{0};
    std::atomic<uint32_t> connect_refs{0};
    std::atomic<int32_t> last_event{EVENT_PERIPH_IS_OFFLINE};
    std::atomic<int32_t> last_ack{EVENT_PERIPH_IS_OFFLINE};
    std::atomic<int32_t> subsys_fd{-1};
    uint32_t magic{0};
    int64_t remote_id{-1};
    android::sp<android::IPeripheralManager> pm_service;
    android::sp<android::IPeriperalManagerCb> cb_binder;
    pm_client_notifier notifier{nullptr};
    void *client_data{nullptr};
    char dev_name[MAX_NAME_LEN]{};
    char client_name[MAX_NAME_LEN]{};
};

class PmClientCallback final : public android::BnPeriperalManagerCb {
public:
    explicit PmClientCallback(PmClientSlot *slot) : slot_(slot) {}

    android::status_t notifyCallback(int32_t event) override {
        if (slot_ == nullptr || slot_->in_use.load(std::memory_order_acquire) != 1) {
            return android::NO_ERROR;
        }
        slot_->last_event.store(event, std::memory_order_release);
        pm_client_notifier cb = slot_->notifier;
        void *data = slot_->client_data;
        if (cb != nullptr) {
            cb(data, static_cast<enum pm_event>(event));
        }
        return android::NO_ERROR;
    }

private:
    PmClientSlot *slot_;
};

std::once_flag g_vndbinder_once;

android::sp<android::IPeripheralManager> get_pm_service() {
    std::call_once(g_vndbinder_once, []() {
        auto proc = android::ProcessState::initWithDriver("/dev/vndbinder");
        if (proc != nullptr) {
            proc->startThreadPool();
        }
    });

    auto sm = android::defaultServiceManager();
    if (sm == nullptr) {
        return nullptr;
    }

    const android::String16 svc_name("vendor.qcom.PeripheralManager");
    for (int attempt = 0; attempt < 20; ++attempt) {
        auto binder = sm->checkService(svc_name);
        if (binder != nullptr) {
            return android::interface_cast<android::IPeripheralManager>(binder);
        }
        ::usleep(100 * 1000);
    }
    return nullptr;
}

alignas(64) PmClientSlot g_clients[kMaxClients];
std::atomic<uint32_t> g_shutdown_flag{0};

inline enum pm_event query_sysfs_pm_event(const char *dev_name) noexcept {
    const int st = get_peripheral_state(dev_name);
    return (st == SUBSYS_STATE_ONLINE) ? EVENT_PERIPH_IS_ONLINE : EVENT_PERIPH_IS_OFFLINE;
}

inline PmClientSlot *validate_handle(void *handle) noexcept {
    if (handle == nullptr) return nullptr;
    const auto addr = reinterpret_cast<uintptr_t>(handle);
    const auto base = reinterpret_cast<uintptr_t>(&g_clients[0]);
    const auto end  = reinterpret_cast<uintptr_t>(&g_clients[kMaxClients]);
    if (addr < base || addr >= end) return nullptr;
    if ((addr - base) % sizeof(PmClientSlot) != 0) return nullptr;

    auto *slot = static_cast<PmClientSlot *>(handle);
    if (slot->in_use.load(std::memory_order_acquire) != 1 || slot->magic != kClientMagic) {
        return nullptr;
    }
    return slot;
}

inline void copy_name(char *dst, size_t dst_sz, const char *src) noexcept {
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    const size_t n = ::strnlen(src, dst_sz - 1);
    std::memcpy(dst, src, n);
    dst[n] = '\0';
}

inline void close_subsys_fd(PmClientSlot *slot) noexcept {
    const int fd = slot->subsys_fd.exchange(-1, std::memory_order_acq_rel);
    if (fd >= 0) {
        ::close(fd);
    }
}

}  // namespace

extern "C" {

PM_CLIENT_EXPORT int pm_client_register(pm_client_notifier notifier,
                                        void *client_data,
                                        const char *dev_name,
                                        const char *client_name,
                                        enum pm_event *event,
                                        void **handle) {
    if (dev_name == nullptr || dev_name[0] == '\0' ||
        client_name == nullptr || client_name[0] == '\0' ||
        handle == nullptr) {
        ALOGE("pm_client_register: invalid arguments");
        return PM_RET_FAILED;
    }
    if (g_shutdown_flag.load(std::memory_order_acquire) != 0) {
        return PM_RET_FAILED;
    }

    PmClientSlot *slot = nullptr;
    for (size_t i = 0; i < kMaxClients; ++i) {
        uint32_t expected = 0;
        if (g_clients[i].in_use.compare_exchange_strong(expected, 2,
                                                        std::memory_order_acq_rel,
                                                        std::memory_order_relaxed)) {
            slot = &g_clients[i];
            break;
        }
    }
    if (slot == nullptr) {
        ALOGE("pm_client_register: client table exhausted (%zu)", kMaxClients);
        return PM_RET_FAILED;
    }

    slot->magic = kClientMagic;
    slot->remote_id = -1;
    slot->pm_service.clear();
    slot->cb_binder.clear();
    slot->notifier = notifier;
    slot->client_data = client_data;
    slot->connect_refs.store(0, std::memory_order_relaxed);
    slot->subsys_fd.store(-1, std::memory_order_relaxed);
    copy_name(slot->dev_name, sizeof(slot->dev_name), dev_name);
    copy_name(slot->client_name, sizeof(slot->client_name), client_name);

    enum pm_event cur = EVENT_PERIPH_IS_OFFLINE;
    auto pm = get_pm_service();
    if (pm != nullptr) {
        android::sp<android::IPeriperalManagerCb> cb = new PmClientCallback(slot);
        int64_t remote_id = 0;
        int64_t remote_state = EVENT_PERIPH_IS_OFFLINE;
        android::status_t st = pm->regist(android::String8(slot->dev_name),
                                          android::String8(slot->client_name),
                                          cb,
                                          &remote_id,
                                          &remote_state);
        if (st == android::NO_ERROR) {
            slot->pm_service = pm;
            slot->cb_binder = cb;
            slot->remote_id = remote_id;
            cur = static_cast<enum pm_event>(remote_state);
            ALOGI("pm_client_register: registered %s/%s via PeripheralManager (id=%#llx state=%lld)",
                  slot->dev_name, slot->client_name,
                  static_cast<unsigned long long>(remote_id),
                  static_cast<long long>(remote_state));
        } else {
            ALOGW("pm_client_register: PeripheralManager::regist(%s, %s) failed (%d), falling back to sysfs",
                  slot->dev_name, slot->client_name, st);
            cur = query_sysfs_pm_event(slot->dev_name);
        }
    } else {
        ALOGW("pm_client_register: vendor.qcom.PeripheralManager unavailable for %s/%s, falling back to sysfs",
              slot->dev_name, slot->client_name);
        cur = query_sysfs_pm_event(slot->dev_name);
    }

    slot->last_event.store(static_cast<int32_t>(cur), std::memory_order_relaxed);
    slot->last_ack.store(static_cast<int32_t>(cur), std::memory_order_relaxed);

    slot->in_use.store(1, std::memory_order_release);

    if (event != nullptr) {
        *event = cur;
    }
    *handle = static_cast<void *>(slot);
    return PM_RET_SUCCESS;
}

PM_CLIENT_EXPORT int pm_client_unregister(void *handle) {
    PmClientSlot *slot = validate_handle(handle);
    if (slot == nullptr) {
        return PM_RET_FAILED;
    }
    if (slot->pm_service != nullptr && slot->remote_id != 0) {
        slot->pm_service->unregister(slot->remote_id);
    }
    slot->pm_service.clear();
    slot->cb_binder.clear();
    slot->remote_id = -1;
    close_subsys_fd(slot);
    slot->connect_refs.store(0, std::memory_order_relaxed);
    slot->notifier = nullptr;
    slot->client_data = nullptr;
    slot->magic = 0;
    slot->in_use.store(0, std::memory_order_release);
    return PM_RET_SUCCESS;
}

PM_CLIENT_EXPORT int pm_client_connect(void *handle) {
    PmClientSlot *slot = validate_handle(handle);
    if (slot == nullptr) {
        return PM_RET_FAILED;
    }

    const uint32_t prev = slot->connect_refs.fetch_add(1, std::memory_order_acq_rel);
    if (slot->pm_service != nullptr && slot->remote_id != 0) {
        android::status_t st = slot->pm_service->connect(slot->remote_id);
        if (st != android::NO_ERROR) {
            ALOGE("pm_client_connect: PeripheralManager::connect(%s id=%lld) failed (%d)",
                  slot->dev_name, static_cast<long long>(slot->remote_id), st);
            slot->connect_refs.fetch_sub(1, std::memory_order_acq_rel);
            return PM_RET_FAILED;
        }
        ALOGI("pm_client_connect: voted %s UP via PeripheralManager (id=%lld)",
              slot->dev_name, static_cast<long long>(slot->remote_id));
        return PM_RET_SUCCESS;
    }

    if (prev == 0) {
        // Fallback: optional kernel PIL vote via /dev/subsys_<name> when present & permitted.
        char node_path[MAX_PATH_LEN];
        std::snprintf(node_path, sizeof(node_path), "/dev/subsys_%s", slot->dev_name);
        const int fd = ::open(node_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 0) {
            int expected = -1;
            if (!slot->subsys_fd.compare_exchange_strong(expected, fd,
                                                         std::memory_order_acq_rel,
                                                         std::memory_order_relaxed)) {
                ::close(fd);
            }
        }
    }

    const enum pm_event cur = query_sysfs_pm_event(slot->dev_name);
    slot->last_event.store(static_cast<int32_t>(cur), std::memory_order_release);
    return PM_RET_SUCCESS;
}

PM_CLIENT_EXPORT int pm_client_disconnect(void *handle) {
    PmClientSlot *slot = validate_handle(handle);
    if (slot == nullptr) {
        return PM_RET_FAILED;
    }

    uint32_t cur = slot->connect_refs.load(std::memory_order_acquire);
    while (cur > 0) {
        if (slot->connect_refs.compare_exchange_weak(cur, cur - 1,
                                                     std::memory_order_acq_rel,
                                                     std::memory_order_acquire)) {
            if (cur == 1) {
                if (slot->pm_service != nullptr && slot->remote_id != 0) {
                    slot->pm_service->disconnect(slot->remote_id);
                }
                close_subsys_fd(slot);
            }
            break;
        }
    }
    return PM_RET_SUCCESS;
}

PM_CLIENT_EXPORT int pm_client_event_acknowledge(void *handle, enum pm_event event) {
    PmClientSlot *slot = validate_handle(handle);
    if (slot == nullptr || event < EVENT_PERIPH_GOING_OFFLINE || event >= EVENT_MAX) {
        return PM_RET_FAILED;
    }
    slot->last_ack.store(static_cast<int32_t>(event), std::memory_order_release);
    if (slot->pm_service != nullptr && slot->remote_id != 0) {
        android::status_t st = slot->pm_service->acknowledge(slot->remote_id,
                                                             static_cast<int32_t>(event));
        if (st != android::NO_ERROR) {
            return PM_RET_FAILED;
        }
    }
    return PM_RET_SUCCESS;
}

PM_CLIENT_EXPORT int pm_client_get_event_status(void *handle, enum pm_event *event) {
    PmClientSlot *slot = validate_handle(handle);
    if (slot == nullptr || event == nullptr) {
        return PM_RET_FAILED;
    }
    if (slot->pm_service != nullptr && slot->remote_id != 0) {
        *event = static_cast<enum pm_event>(slot->last_event.load(std::memory_order_acquire));
        return PM_RET_SUCCESS;
    }
    const enum pm_event cur = query_sysfs_pm_event(slot->dev_name);
    slot->last_event.store(static_cast<int32_t>(cur), std::memory_order_release);
    *event = cur;
    return PM_RET_SUCCESS;
}

PM_CLIENT_EXPORT int pm_show_peripherals(void) {
    struct dev_info info {};
    if (get_system_info(&info) != RET_SUCCESS) {
        return PM_RET_FAILED;
    }
    ALOGI("Detected modems: %d (additional subsystems: %d)",
          info.num_modems, info.num_additional_subsystems);
    for (int i = 0; i < info.num_modems && i < MAX_SUPPORTED_MDM; ++i) {
        ALOGI("  [%d] name=%s type=%d link=%s node=%s",
              i,
              info.mdm_list[i].mdm_name,
              static_cast<int>(info.mdm_list[i].type),
              info.mdm_list[i].mdm_link,
              info.mdm_list[i].powerup_node);
    }
    return PM_RET_SUCCESS;
}

PM_CLIENT_EXPORT int pm_service_shutdown(void) {
    g_shutdown_flag.store(1, std::memory_order_release);
    auto pm = get_pm_service();
    if (pm != nullptr) {
        pm->shutdown();
    }
    for (size_t i = 0; i < kMaxClients; ++i) {
        if (g_clients[i].in_use.load(std::memory_order_acquire) == 1) {
            g_clients[i].pm_service.clear();
            g_clients[i].cb_binder.clear();
            close_subsys_fd(&g_clients[i]);
        }
    }
    return PM_RET_SUCCESS;
}

}  // extern "C"
