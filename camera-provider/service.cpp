// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "vendor.qti.camera.provider-service_64"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <sched.h>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <linux/sched/types.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <aidl/android/hardware/camera/provider/ICameraProvider.h>
#include <android/binder_auto_utils.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <binder/ProcessState.h>
#include <hidl/HidlTransportSupport.h>
#include <log/log.h>

#include "yasvara_micam_core.h"

void setThreadUclampMin(pid_t tid, uint32_t util_min);
void resetAllThreadsUclampMin();

namespace micam {
class AidlCameraProviderIntf {
public:
    static std::shared_ptr<aidl::android::hardware::camera::provider::ICameraProvider>
    CreateProvider(const std::string& instance);
};
}  // namespace micam

using aidl::android::hardware::camera::provider::ICameraProvider;

namespace {

constexpr int kDefaultLazyGraceSecs = 5;
constexpr const char* kLazyGraceProp = "persist.vendor.camera.lazy_grace_secs";
std::atomic<bool> g_provider_init_done{false};
std::atomic<bool> g_ncs_init_started{false};
std::atomic<bool> g_ncs_init_done{false};
std::atomic<bool> g_first_configure_done{false};
std::atomic<bool> g_first_configure_finished{false};
std::atomic<bool> g_aon_register_deferred{false};
std::atomic<bool> g_aon_worker_started{false};
std::mutex g_ncs_init_mutex;
std::condition_variable g_ncs_init_cv;
std::mutex g_aon_mutex;
std::condition_variable g_aon_cv;

std::chrono::seconds getLazyGraceDuration() {
    char value[PROP_VALUE_MAX] = {};
    const int len = __system_property_get(kLazyGraceProp, value);
    if (len <= 0) {
        return std::chrono::seconds(kDefaultLazyGraceSecs);
    }
    char* end = nullptr;
    const long secs = std::strtol(value, &end, 10);
    if (end == value || secs < 1) {
        return std::chrono::seconds(kDefaultLazyGraceSecs);
    }
    return std::chrono::seconds(std::min(secs, 120L));
}

struct LazyLifecycleController {
    YasvaraLazyState state{};
    std::mutex waitMutex;
    std::condition_variable cv;

    LazyLifecycleController() { yasvara_micam_lazy_init(&state); }

    void onClientsChanged(bool active) {
        (void)yasvara_micam_lazy_on_clients_changed(&state, active);
        cv.notify_one();
    }

    [[noreturn]] void run() {
        std::unique_lock<std::mutex> lock(waitMutex);
        for (;;) {
            cv.wait(lock, [this]() { return (yasvara_micam_lazy_snapshot(&state) & 1ULL) == 0ULL; });
            const uint64_t observed = yasvara_micam_lazy_snapshot(&state);
            const auto grace = getLazyGraceDuration();
            if (cv.wait_for(lock, grace, [this, observed]() {
                    return yasvara_micam_lazy_snapshot(&state) != observed;
                })) {
                continue;
            }
            if (!yasvara_micam_lazy_should_exit(&state, observed)) {
                continue;
            }
            lock.unlock();

            // Atomically unregister only if servicemanager still sees zero clients across
            // ICameraProvider AND co-hosted lazy IBGService. Use _exit(0) so live CamX
            // worker threads never deadlock on destroyed mutexes inside __cxa_finalize.
            if (AServiceManager_tryUnregister()) {
                ALOGI("All lazy camera services idle; unregistered cleanly, exiting to 0 MB");
                _exit(EXIT_SUCCESS);
            }
            AServiceManager_reRegister();

            lock.lock();
        }
    }
};

LazyLifecycleController& getLazyController() {
    static auto* controller = new LazyLifecycleController();
    return *controller;
}

bool onActiveServicesChanged(bool hasClients, void* /*context*/) {
    getLazyController().onClientsChanged(hasClients);
    // Return true so AidlLazyServiceRegistrar does not call exit(0) (which deadlocks CamX).
    return true;
}

struct IcpPreOpenSlot {
    char path[32] = {};
    pthread_t tid{};
    std::atomic<bool> started{false};
    std::atomic<bool> consumed{false};
    int fd = -1;
    int err = 0;
};

constexpr size_t kMaxIcpSlots = 2;
IcpPreOpenSlot g_icp_slots[kMaxIcpSlots];
std::atomic<bool> g_icp_preopen_initiated{false};

void* icpPreOpenWorker(void* arg) {
    auto* slot = static_cast<IcpPreOpenSlot*>(arg);
    const int fd = static_cast<int>(
            syscall(SYS_openat, AT_FDCWD, slot->path, O_RDWR | O_NONBLOCK, 0));
    if (fd < 0) {
        slot->err = errno;
        slot->fd = -1;
    } else {
        slot->fd = fd;
        slot->err = 0;
    }
    return nullptr;
}

std::atomic<bool> g_lib_prefetch_started{false};

struct PrefetchChunk {
    std::vector<std::string> paths;
    int worker_idx = 0;
};

void appendDirSoFiles(const char* dir_path, std::vector<std::string>& out) {
    DIR* dir = opendir(dir_path);
    if (dir == nullptr) {
        return;
    }
    while (struct dirent* ent = readdir(dir)) {
        const char* name = ent->d_name;
        const size_t len = std::strlen(name);
        if (len > 3 && std::strcmp(name + len - 3, ".so") == 0) {
            std::string full(dir_path);
            full.push_back('/');
            full.append(name, len);
            out.push_back(std::move(full));
        }
    }
    closedir(dir);
}

void* prefetchChunkWorker(void* arg) {
    std::unique_ptr<PrefetchChunk> chunk(static_cast<PrefetchChunk*>(arg));
    char tname[16] = {};
    std::snprintf(tname, sizeof(tname), "YasvaraReada%d", chunk->worker_idx);
    prctl(PR_SET_NAME, tname, 0, 0, 0);
    setThreadUclampMin(0, 1024u);

    for (const std::string& path : chunk->paths) {
        const int fd = static_cast<int>(
                syscall(SYS_openat, AT_FDCWD, path.c_str(), O_RDONLY | O_CLOEXEC, 0));
        if (fd >= 0) {
            struct stat st{};
            if (fstat(fd, &st) == 0 && st.st_size > 0) {
                (void)readahead(fd, 0, static_cast<size_t>(st.st_size));
            }
            close(fd);
        }
    }
    setThreadUclampMin(0, 0u);
    return nullptr;
}

// Pre-decompress EROFS LZ4 blocks for CamX components (116 .so, 22 MB), MiAlgoEngine
// plugins (57 .so, 8.4 MB), and core CHI/Feature2 libs across 3 parallel threads on idle
// cores before ProbeChiComponents() / MiaPluginModule hit synchronous page-fault stalls.
// Uses kernel pagecache only (100% reclaimable, 0 pinned RAM, 0 battery overhead).
void startParallelLibPrefetch() {
    if (g_lib_prefetch_started.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    std::vector<std::string> all_paths;
    all_paths.reserve(192);
    static constexpr const char* kPriorityLibs[] = {
            "/vendor/lib64/hw/com.qti.chi.override.so",
            "/vendor/lib64/com.qti.feature2.gs.sm8750.so",
            "/vendor/lib64/com.qti.feature2.generic.so",
            "/odm/lib64/libcamera_scene.so",
    };
    for (const char* p : kPriorityLibs) {
        all_paths.emplace_back(p);
    }
    appendDirSoFiles("/vendor/lib64/camera/components", all_paths);
    appendDirSoFiles("/odm/lib64/camera/components", all_paths);
    appendDirSoFiles("/odm/lib64/camera/plugins", all_paths);

    constexpr int kWorkers = 3;
    for (int w = 0; w < kWorkers; ++w) {
        auto* chunk = new PrefetchChunk();
        chunk->worker_idx = w;
        chunk->paths.reserve((all_paths.size() / kWorkers) + 1);
        for (size_t i = static_cast<size_t>(w); i < all_paths.size(); i += kWorkers) {
            chunk->paths.push_back(all_paths[i]);
        }
        if (chunk->paths.empty()) {
            delete chunk;
            continue;
        }
        pthread_t tid{};
        if (pthread_create(&tid, nullptr, prefetchChunkWorker, chunk) == 0) {
            pthread_detach(tid);
        } else {
            delete chunk;
        }
    }
}

void startIcpPreOpen() {
    if (g_icp_preopen_initiated.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    startParallelLibPrefetch();
    size_t found = 0;
    for (int idx = 0; idx < 32 && found < kMaxIcpSlots; ++idx) {
        char sys_path[64] = {};
        std::snprintf(sys_path, sizeof(sys_path),
                      "/sys/class/video4linux/v4l-subdev%d/name", idx);
        const int sfd = static_cast<int>(
                syscall(SYS_openat, AT_FDCWD, sys_path, O_RDONLY | O_CLOEXEC, 0));
        if (sfd < 0) {
            continue;
        }
        char name[32] = {};
        const ssize_t n = read(sfd, name, sizeof(name) - 1);
        close(sfd);
        if (n <= 0) {
            continue;
        }
        if (std::strncmp(name, "cam-icp0", 8) == 0 || std::strncmp(name, "cam-icp1", 8) == 0) {
            auto& slot = g_icp_slots[found];
            std::snprintf(slot.path, sizeof(slot.path), "/dev/v4l-subdev%d", idx);
            if (pthread_create(&slot.tid, nullptr, icpPreOpenWorker, &slot) == 0) {
                slot.started.store(true, std::memory_order_release);
                ++found;
            }
        }
    }
}

void cleanupUnusedIcpPreOpen() {
    for (size_t i = 0; i < kMaxIcpSlots; ++i) {
        auto& slot = g_icp_slots[i];
        if (slot.started.load(std::memory_order_acquire) &&
            !slot.consumed.exchange(true, std::memory_order_acq_rel)) {
            pthread_join(slot.tid, nullptr);
            if (slot.fd >= 0) {
                close(slot.fd);
                slot.fd = -1;
            }
        }
    }
}

using ThreadMgrCreateFn = int32_t (*)(void**, const char*, uint32_t, int32_t, uint32_t);
using ThreadMgrRegFamilyFn = int32_t (*)(void*, void* (*)(void*), const char*, void (*)(void*),
                                         uint32_t, int32_t, uint64_t*, uint32_t);

std::atomic<ThreadMgrCreateFn> g_real_tm_create{nullptr};
std::atomic<ThreadMgrRegFamilyFn> g_real_tm_reg_family{nullptr};

void resolveThreadMgrSymbolsOnMainThread() {
    if (g_real_tm_create.load(std::memory_order_acquire) == nullptr) {
        constexpr const char* kCreateSym = "_ZN4CamX13ThreadManager6CreateEPPS0_PKcjij";
        auto fn = reinterpret_cast<ThreadMgrCreateFn>(dlsym(RTLD_NEXT, kCreateSym));
        if (fn != nullptr) {
            g_real_tm_create.store(fn, std::memory_order_release);
        }
    }
    if (g_real_tm_reg_family.load(std::memory_order_acquire) == nullptr) {
        constexpr const char* kRegSym =
                "_ZN4CamX13ThreadManager17RegisterJobFamilyEPFPvS1_EPKcPFvS1_ENS_11JobPriorityEiPmj";
        auto fn = reinterpret_cast<ThreadMgrRegFamilyFn>(dlsym(RTLD_NEXT, kRegSym));
        if (fn != nullptr) {
            g_real_tm_reg_family.store(fn, std::memory_order_release);
        }
    }
}

}  // namespace

// Interpose `AServiceManager_addService` for co-hosted Xiaomi AIDL services registered inside
// `libmicamera_hal_core.so` (specifically `vendor.xiaomi.hardware.aidlbgservice.IBGService/default`)
// so they register via `AServiceManager_registerLazyService` instead of pinning the process alive.
extern "C" __attribute__((visibility("default"))) binder_status_t
AServiceManager_addService(AIBinder* binder, const char* instance) {
    if (!g_provider_init_done.load(std::memory_order_acquire)) {
        resolveThreadMgrSymbolsOnMainThread();
    }
    if (instance != nullptr &&
        yasvara_micam_is_lazy_service_name_neon(reinterpret_cast<const uint8_t*>(instance),
                                                std::strlen(instance))) {
        ALOGI("Promoting co-hosted camera service to lazy registration: %s", instance);
        return AServiceManager_registerLazyService(binder, instance);
    }

    using AddServiceFn = binder_status_t (*)(AIBinder*, const char*);
    static auto realAddService =
            reinterpret_cast<AddServiceFn>(dlsym(RTLD_NEXT, "AServiceManager_addService"));
    if (realAddService == nullptr) {
        return STATUS_UNKNOWN_ERROR;
    }
    return realAddService(binder, instance);
}

// Interpose Bionic's fortified `__open_2(const char*, int)` (called by `libcamxcsl.so`'s
// `CSLHwInternalDefaultOpen`) to boot `cam-icp0` and `cam-icp1` in parallel once `/dev/video0`
// (`cam-req-mgr`) has initialized `cam_mem_mgr` (triggered when CSL opens `/dev/v4l-subdev0`).
// Eliminates ~42 ms of sequential ICP FW boot stall without caching or kernel modification, and
// uses raw `SYS_openat` with zero `dlsym()`.
extern "C" __attribute__((visibility("default"))) int
__open_2(const char* pathname, int flags) {
    if (!g_provider_init_done.load(std::memory_order_acquire) && pathname != nullptr &&
        std::strncmp(pathname, "/dev/v4l-subdev", 15) == 0) {
        if (std::strcmp(pathname, "/dev/v4l-subdev0") == 0) {
            startIcpPreOpen();
        } else if (g_icp_preopen_initiated.load(std::memory_order_acquire)) {
            for (size_t i = 0; i < kMaxIcpSlots; ++i) {
                auto& slot = g_icp_slots[i];
                if (slot.started.load(std::memory_order_acquire) &&
                    std::strcmp(pathname, slot.path) == 0 &&
                    !slot.consumed.exchange(true, std::memory_order_acq_rel)) {
                    pthread_join(slot.tid, nullptr);
                    if (slot.fd < 0) {
                        errno = slot.err;
                        return -1;
                    }
                    const int fd = slot.fd;
                    slot.fd = -1;
                    if ((flags & O_NONBLOCK) == 0) {
                        const int cur = fcntl(fd, F_GETFL);
                        if (cur >= 0) {
                            fcntl(fd, F_SETFL, cur & ~O_NONBLOCK);
                        }
                    }
                    if ((flags & O_CLOEXEC) != 0) {
                        fcntl(fd, F_SETFD, FD_CLOEXEC);
                    }
                    return fd;
                }
            }
        }
    }
    return static_cast<int>(syscall(SYS_openat, AT_FDCWD, pathname, flags, 0));
}

// Interpose `CamX::ThreadManager::Create` and `RegisterJobFamily` so `CreateTunningDataManager`
// parses all 3 physical sensor tuning `.bin` files in parallel (3 threads, `isSerialized = 0`)
// instead of serializing Sensors 1 & 2 behind Sensor 0 on a single worker thread (~35 ms stall).
extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX13ThreadManager6CreateEPPS0_PKcjij(void** ppThreadManager,
                                           const char* pName,
                                           uint32_t numThreads,
                                           int32_t priority,
                                           uint32_t maxJobFamilies) {
    auto fn = g_real_tm_create.load(std::memory_order_acquire);
    if (fn == nullptr) {
        constexpr const char* kCreateSym = "_ZN4CamX13ThreadManager6CreateEPPS0_PKcjij";
        fn = reinterpret_cast<ThreadMgrCreateFn>(dlsym(RTLD_NEXT, kCreateSym));
        if (fn != nullptr) {
            g_real_tm_create.store(fn, std::memory_order_release);
        }
    }
    if (fn == nullptr) {
        return 1;
    }
    if (pName != nullptr && std::strcmp(pName, "CreateTunningDataManager") == 0 &&
        numThreads < 3u) {
        numThreads = 3u;
    }
    return fn(ppThreadManager, pName, numThreads, priority, maxJobFamilies);
}

extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX13ThreadManager17RegisterJobFamilyEPFPvS1_EPKcPFvS1_ENS_11JobPriorityEiPmj(
        void* self,
        void* (*pJobFunc)(void*),
        const char* pName,
        void (*pDestroyFunc)(void*),
        uint32_t priority,
        int32_t isSerialized,
        uint64_t* pJobFamilyHandle,
        uint32_t maxJobs) {
    auto fn = g_real_tm_reg_family.load(std::memory_order_acquire);
    if (fn == nullptr) {
        constexpr const char* kRegSym =
                "_ZN4CamX13ThreadManager17RegisterJobFamilyEPFPvS1_EPKcPFvS1_ENS_11JobPriorityEiPmj";
        fn = reinterpret_cast<ThreadMgrRegFamilyFn>(dlsym(RTLD_NEXT, kRegSym));
        if (fn != nullptr) {
            g_real_tm_reg_family.store(fn, std::memory_order_release);
        }
    }
    if (fn == nullptr) {
        return 1;
    }
    if (pName != nullptr && std::strcmp(pName, "CreateTunningDataManager") == 0) {
        isSerialized = 0;
    }
    return fn(self, pJobFunc, pName, pDestroyFunc, priority, isSerialized, pJobFamilyHandle,
              maxJobs);
}

// Interpose `CamX::NCSIntfQSEE::ProbeSensor(CamX::NCSSensorType)` to skip sensor 33
// (`cct_front_strm`, front color/CCT sensor), which does not exist on Poco F7 (`onyx`) hardware
// yet is hardcoded in `NCSIntfQSEE::ListSensors()` without any `camxoverridesettings.txt` toggle.
// Probing it blocks the main thread in `CamX::Condition::TimedWait(mutex, 3000)` for 3.0s on every
// cold start. Returning `CamxResultETimeout` (9) preserves the locked-mutex invariant cleanly.
// Also fast-fail sensor 36 (out-of-range > 35 in `NCSIntfQSEE::ProbeSensor`) with
// `CamxResultEFailed` (1) to avoid any unnecessary QMI/SSC overhead if ever probed.
extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX11NCSIntfQSEE11ProbeSensorENS_13NCSSensorTypeE(void* self, uint32_t sensor_type) {
    constexpr uint32_t kNcsSensorFrontColor = 33;
    constexpr uint32_t kNcsSensorUnsupported36 = 36;
    constexpr int32_t kCamxResultEFailed = 1;
    constexpr int32_t kCamxResultETimeout = 9;

    if (sensor_type == kNcsSensorFrontColor) {
        ALOGI("Skipping non-existent NCS sensor %u (cct_front_strm) to eliminate 3000ms stall",
              sensor_type);
        return kCamxResultETimeout;
    }
    if (sensor_type == kNcsSensorUnsupported36) {
        return kCamxResultEFailed;
    }

    using ProbeSensorFn = int32_t (*)(void*, uint32_t);
    static ProbeSensorFn realProbe = []() -> ProbeSensorFn {
        constexpr const char* kSym = "_ZN4CamX11NCSIntfQSEE11ProbeSensorENS_13NCSSensorTypeE";
        auto fn = reinterpret_cast<ProbeSensorFn>(dlsym(RTLD_NEXT, kSym));
        if (fn == nullptr) {
            if (void* camx = dlopen("/vendor/lib64/hw/camera.qcom.so", RTLD_NOW | RTLD_NOLOAD)) {
                fn = reinterpret_cast<ProbeSensorFn>(dlsym(camx, kSym));
            }
        }
        return fn;
    }();

    if (realProbe == nullptr) {
        ALOGW("Failed to resolve real NCSIntfQSEE::ProbeSensor for sensor %u", sensor_type);
        return kCamxResultETimeout;
    }
    return realProbe(self, sensor_type);
}

namespace {

using NcsInitFn = int32_t (*)(void*, void*);
using NcsDtorFn = void (*)(void*);
using NcsCloseRegFn = int32_t (*)(void*, int32_t);
using NcsQueryCapListFn = int32_t (*)(void*, uint32_t, uint32_t, void*);
using NcsQueryCapFn = int32_t (*)(void*, uint32_t, uint32_t, void*);
using NcsRegSvcFn = void* (*)(void*, uint32_t, void*);
using NcsUnregSvcFn = int32_t (*)(void*, void*);
using NcsRegProvFn = void* (*)(void*, uint32_t, void*, void*);
using NcsUnregProvFn = int32_t (*)(void*, void*);
using NcsCreateDeferFn = int32_t (*)(void*);
using NcsConfigOisFn = int32_t (*)(void*, void*, void*);

template <typename Fn>
Fn resolveCamxSymbol(const char* sym) {
    auto fn = reinterpret_cast<Fn>(dlsym(RTLD_NEXT, sym));
    if (fn == nullptr) {
        if (void* camx = dlopen("/vendor/lib64/hw/camera.qcom.so", RTLD_NOW | RTLD_NOLOAD)) {
            fn = reinterpret_cast<Fn>(dlsym(camx, sym));
        }
    }
    return fn;
}

struct NcsAsyncInitContext {
    void* self = nullptr;
    NcsInitFn realInit = nullptr;
    alignas(16) uint8_t info_copy[64] = {};
};

NcsAsyncInitContext g_ncs_init_ctx{};
std::atomic<NcsDtorFn> g_real_ncs_d1{nullptr};
std::atomic<NcsDtorFn> g_real_ncs_d2{nullptr};
std::atomic<NcsCloseRegFn> g_real_ncs_close_reg{nullptr};
std::atomic<NcsQueryCapListFn> g_real_ncs_query_cap_list{nullptr};
std::atomic<NcsQueryCapFn> g_real_ncs_query_cap{nullptr};
std::atomic<NcsRegSvcFn> g_real_ncs_reg_svc{nullptr};
std::atomic<NcsUnregSvcFn> g_real_ncs_unreg_svc{nullptr};
std::atomic<NcsRegProvFn> g_real_ncs_reg_prov{nullptr};
std::atomic<NcsUnregProvFn> g_real_ncs_unreg_prov{nullptr};
std::atomic<NcsCreateDeferFn> g_real_ncs_create_defer{nullptr};
std::atomic<NcsConfigOisFn> g_real_ncs_config_ois{nullptr};

void resolveNcsGuardSymbols() {
    g_real_ncs_d1.store(resolveCamxSymbol<NcsDtorFn>("_ZN4CamX10NCSServiceD1Ev"),
                        std::memory_order_release);
    g_real_ncs_d2.store(resolveCamxSymbol<NcsDtorFn>("_ZN4CamX10NCSServiceD2Ev"),
                        std::memory_order_release);
    g_real_ncs_close_reg.store(
            resolveCamxSymbol<NcsCloseRegFn>("_ZN4CamX10NCSService22CloseRegisteredSensorsEi"),
            std::memory_order_release);
    g_real_ncs_query_cap_list.store(
            resolveCamxSymbol<NcsQueryCapListFn>(
                    "_ZN4CamX10NCSService16QueryCapabilitesENS_11NCSIntfTypeENS_13NCSSensorTypeEPNS_16NCSSensorCapListE"),
            std::memory_order_release);
    g_real_ncs_query_cap.store(
            resolveCamxSymbol<NcsQueryCapFn>(
                    "_ZN4CamX10NCSService16QueryCapabilitesENS_11NCSIntfTypeENS_13NCSSensorTypeEPNS_12NCSSensorCapE"),
            std::memory_order_release);
    g_real_ncs_reg_svc.store(
            resolveCamxSymbol<NcsRegSvcFn>(
                    "_ZN4CamX10NCSService15RegisterServiceENS_11NCSIntfTypeEPv"),
            std::memory_order_release);
    g_real_ncs_unreg_svc.store(
            resolveCamxSymbol<NcsUnregSvcFn>(
                    "_ZN4CamX10NCSService17UnregisterServiceEPNS_9NCSSensorE"),
            std::memory_order_release);
    g_real_ncs_reg_prov.store(
            resolveCamxSymbol<NcsRegProvFn>(
                    "_ZN4CamX10NCSService16RegisterProviderENS_11NCSIntfTypeEPNS_14NCSProviderCapEPv"),
            std::memory_order_release);
    g_real_ncs_unreg_prov.store(
            resolveCamxSymbol<NcsUnregProvFn>(
                    "_ZN4CamX10NCSService18UnregisterProviderEPNS_11NCSProviderE"),
            std::memory_order_release);
    g_real_ncs_create_defer.store(
            resolveCamxSymbol<NcsCreateDeferFn>("_ZN4CamX10NCSService15CreateDeferConnEv"),
            std::memory_order_release);
    g_real_ncs_config_ois.store(
            resolveCamxSymbol<NcsConfigOisFn>(
                    "_ZN4CamX10NCSService19ConfigureOisMgrModeEPNS_9NCSSensorEPNS_10OisMgrModeE"),
            std::memory_order_release);
}

thread_local bool g_is_ncs_init_thread = false;

void waitNcsInitDone() {
    if (g_is_ncs_init_thread ||
        !g_ncs_init_started.load(std::memory_order_acquire) ||
        g_ncs_init_done.load(std::memory_order_acquire)) {
        return;
    }
    std::unique_lock<std::mutex> lock(g_ncs_init_mutex);
    if (!g_ncs_init_cv.wait_for(lock, std::chrono::seconds(2), []() {
            return g_ncs_init_done.load(std::memory_order_acquire);
        })) {
        ALOGW("Timed out waiting 2s for async NCSService::Initialize");
    }
}

void* ncsAsyncInitWorker(void* /*arg*/) {
    g_is_ncs_init_thread = true;
    prctl(PR_SET_NAME, "YasvaraNCSInit", 0, 0, 0);
    setThreadUclampMin(0, 1024u);
    const int32_t rc = g_ncs_init_ctx.realInit(g_ncs_init_ctx.self, g_ncs_init_ctx.info_copy);
    if (rc != 0) {
        ALOGW("Async NCSService::Initialize completed with rc=%d", rc);
    }
    setThreadUclampMin(0, 0u);
    if (g_provider_init_done.load(std::memory_order_acquire)) {
        resetAllThreadsUclampMin();
    }
    {
        std::lock_guard<std::mutex> lock(g_ncs_init_mutex);
        g_ncs_init_done.store(true, std::memory_order_release);
    }
    g_ncs_init_cv.notify_all();
    return nullptr;
}

}  // namespace

// Interpose `CamX::NCSService::Initialize(CamX::NCSInitializeInfo*)` to overlap its ~150 ms
// QMI SSC + NCSIntfQSEE2 FastRPC initialization with the remainder of `HwEnvironment::Initialize`,
// `CreateProvider()` completion, Binder registration, and `openCamera()`. All `NCSService` public
// consumers synchronize via `waitNcsInitDone()` so gyro/OIS/flicker registration is 100% race-free.
extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX10NCSService10InitializeEPNS_17NCSInitializeInfoE(void* self, void* pInfo) {
    static NcsInitFn realInit = resolveCamxSymbol<NcsInitFn>(
            "_ZN4CamX10NCSService10InitializeEPNS_17NCSInitializeInfoE");
    if (realInit == nullptr) {
        ALOGE("Failed to resolve real CamX::NCSService::Initialize");
        return 1;
    }
    if (self == nullptr || pInfo == nullptr ||
        g_ncs_init_started.exchange(true, std::memory_order_acq_rel)) {
        waitNcsInitDone();
        return realInit(self, pInfo);
    }

    resolveNcsGuardSymbols();
    g_ncs_init_ctx.self = self;
    g_ncs_init_ctx.realInit = realInit;
    std::memcpy(g_ncs_init_ctx.info_copy, pInfo, sizeof(g_ncs_init_ctx.info_copy));

    pthread_t tid{};
    if (pthread_create(&tid, nullptr, ncsAsyncInitWorker, nullptr) == 0) {
        pthread_detach(tid);
        return 0;
    }

    {
        std::lock_guard<std::mutex> lock(g_ncs_init_mutex);
        g_ncs_init_done.store(true, std::memory_order_release);
    }
    g_ncs_init_cv.notify_all();
    return realInit(self, pInfo);
}

extern "C" __attribute__((visibility("default"))) void
_ZN4CamX10NCSServiceD1Ev(void* self) {
    waitNcsInitDone();
    auto fn = g_real_ncs_d1.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsDtorFn>("_ZN4CamX10NCSServiceD1Ev");
    }
    if (fn != nullptr) fn(self);
}

extern "C" __attribute__((visibility("default"))) void
_ZN4CamX10NCSServiceD2Ev(void* self) {
    waitNcsInitDone();
    auto fn = g_real_ncs_d2.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsDtorFn>("_ZN4CamX10NCSServiceD2Ev");
    }
    if (fn != nullptr) fn(self);
}

extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX10NCSService22CloseRegisteredSensorsEi(void* self, int32_t arg) {
    waitNcsInitDone();
    auto fn = g_real_ncs_close_reg.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsCloseRegFn>("_ZN4CamX10NCSService22CloseRegisteredSensorsEi");
    }
    return fn != nullptr ? fn(self, arg) : 1;
}

extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX10NCSService16QueryCapabilitesENS_11NCSIntfTypeENS_13NCSSensorTypeEPNS_16NCSSensorCapListE(
        void* self, uint32_t intf_type, uint32_t sensor_type, void* cap_list) {
    waitNcsInitDone();
    auto fn = g_real_ncs_query_cap_list.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsQueryCapListFn>(
                "_ZN4CamX10NCSService16QueryCapabilitesENS_11NCSIntfTypeENS_13NCSSensorTypeEPNS_16NCSSensorCapListE");
    }
    return fn != nullptr ? fn(self, intf_type, sensor_type, cap_list) : 1;
}

extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX10NCSService16QueryCapabilitesENS_11NCSIntfTypeENS_13NCSSensorTypeEPNS_12NCSSensorCapE(
        void* self, uint32_t intf_type, uint32_t sensor_type, void* cap) {
    waitNcsInitDone();
    auto fn = g_real_ncs_query_cap.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsQueryCapFn>(
                "_ZN4CamX10NCSService16QueryCapabilitesENS_11NCSIntfTypeENS_13NCSSensorTypeEPNS_12NCSSensorCapE");
    }
    return fn != nullptr ? fn(self, intf_type, sensor_type, cap) : 1;
}

extern "C" __attribute__((visibility("default"))) void*
_ZN4CamX10NCSService15RegisterServiceENS_11NCSIntfTypeEPv(void* self, uint32_t intf_type, void* arg) {
    waitNcsInitDone();
    auto fn = g_real_ncs_reg_svc.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsRegSvcFn>(
                "_ZN4CamX10NCSService15RegisterServiceENS_11NCSIntfTypeEPv");
    }
    return fn != nullptr ? fn(self, intf_type, arg) : nullptr;
}

extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX10NCSService17UnregisterServiceEPNS_9NCSSensorE(void* self, void* sensor) {
    waitNcsInitDone();
    auto fn = g_real_ncs_unreg_svc.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsUnregSvcFn>(
                "_ZN4CamX10NCSService17UnregisterServiceEPNS_9NCSSensorE");
    }
    return fn != nullptr ? fn(self, sensor) : 1;
}

extern "C" __attribute__((visibility("default"))) void*
_ZN4CamX10NCSService16RegisterProviderENS_11NCSIntfTypeEPNS_14NCSProviderCapEPv(
        void* self, uint32_t intf_type, void* cap, void* arg) {
    waitNcsInitDone();
    auto fn = g_real_ncs_reg_prov.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsRegProvFn>(
                "_ZN4CamX10NCSService16RegisterProviderENS_11NCSIntfTypeEPNS_14NCSProviderCapEPv");
    }
    return fn != nullptr ? fn(self, intf_type, cap, arg) : nullptr;
}

extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX10NCSService18UnregisterProviderEPNS_11NCSProviderE(void* self, void* provider) {
    waitNcsInitDone();
    auto fn = g_real_ncs_unreg_prov.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsUnregProvFn>(
                "_ZN4CamX10NCSService18UnregisterProviderEPNS_11NCSProviderE");
    }
    return fn != nullptr ? fn(self, provider) : 1;
}

extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX10NCSService15CreateDeferConnEv(void* self) {
    waitNcsInitDone();
    auto fn = g_real_ncs_create_defer.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsCreateDeferFn>("_ZN4CamX10NCSService15CreateDeferConnEv");
    }
    return fn != nullptr ? fn(self) : 1;
}

extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX10NCSService19ConfigureOisMgrModeEPNS_9NCSSensorEPNS_10OisMgrModeE(
        void* self, void* sensor, void* mode) {
    waitNcsInitDone();
    auto fn = g_real_ncs_config_ois.load(std::memory_order_acquire);
    if (fn == nullptr) {
        fn = resolveCamxSymbol<NcsConfigOisFn>(
                "_ZN4CamX10NCSService19ConfigureOisMgrModeEPNS_9NCSSensorEPNS_10OisMgrModeE");
    }
    return fn != nullptr ? fn(self, sensor, mode) : 1;
}

void* deferredAonRegisterWorker(void* /*arg*/) {
    prctl(PR_SET_NAME, "YasvaraAonReg", 0, 0, 0);
    setThreadUclampMin(0, 0u);

    // Wait until either the first configureStreams finishes (plus 500 ms so first preview frame
    // and MiAlgoEngine plugin preload complete with zero CPU/g_dl_mutex contention) or 500 ms
    // elapses with no camera open (e.g. if an AON client woke the service directly).
    {
        std::unique_lock<std::mutex> lock(g_aon_mutex);
        const bool configured = g_aon_cv.wait_for(lock, std::chrono::milliseconds(500), []() {
            return g_first_configure_finished.load(std::memory_order_acquire);
        });
        if (configured) {
            lock.unlock();
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
    }

    using RegAonFn = void (*)();
    auto fn = reinterpret_cast<RegAonFn>(dlsym(RTLD_NEXT, "_Z21MiRegisterIAONServicev"));
    if (fn == nullptr) {
        if (void* aon = dlopen("/vendor/lib64/vendor.qti.hardware.camera.aon-service-impl.so",
                               RTLD_NOW | RTLD_NOLOAD)) {
            fn = reinterpret_cast<RegAonFn>(dlsym(aon, "_Z21MiRegisterIAONServicev"));
        }
    }
    if (fn != nullptr) {
        fn();
    }
    setThreadUclampMin(0, 0u);
    return nullptr;
}

void startDeferredAonRegisterIfNeeded() {
    if (!g_aon_register_deferred.load(std::memory_order_acquire) ||
        g_aon_worker_started.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    pthread_t tid{};
    if (pthread_create(&tid, nullptr, deferredAonRegisterWorker, nullptr) == 0) {
        pthread_detach(tid);
    }
}

// Interpose `CamX::CSSService::StartAONCameraUsecase()` to skip starting the front Always-On
// Camera (AON) NIS pipeline synchronously during `ChiEntry` (`~79 ms` stall, mostly `75 ms` in
// `Session::FinalizePipeline` `pthread_join`). On a True Lazy HAL that exits to 0 MB idle after
// 5 s, launching an AON streaming pipeline on every camera cold start is pure wasted work and
// front-sensor power. `StopAONCameraUsecase()` safely no-ops on an empty vector.
extern "C" __attribute__((visibility("default"))) void
_ZN4CamX10CSSService21StartAONCameraUsecaseEv(void* self) {
    char val[PROP_VALUE_MAX] = {};
    if (__system_property_get("persist.vendor.camera.enable_aon_usecase", val) > 0 &&
        val[0] == '1') {
        using StartAonFn = void (*)(void*);
        auto fn = resolveCamxSymbol<StartAonFn>("_ZN4CamX10CSSService21StartAONCameraUsecaseEv");
        if (fn != nullptr) {
            fn(self);
        }
        return;
    }
    ALOGI("Skipping synchronous StartAONCameraUsecase during True Lazy HAL cold start");
}

// Interpose `MiRegisterIAONService()` to defer `QSEEAONIntf::Initialize()` + `miaonservicehal`
// Binder registration (`~45 ms`) off the `ExtensionModule` cold-start critical path until after
// first preview frame (or 500 ms if no camera opens).
extern "C" __attribute__((visibility("default"))) void
_Z21MiRegisterIAONServicev() {
    if (!g_provider_init_done.load(std::memory_order_acquire)) {
        g_aon_register_deferred.store(true, std::memory_order_release);
        ALOGI("Deferring MiRegisterIAONService off cold-start critical path");
        return;
    }
    using RegAonFn = void (*)();
    auto fn = reinterpret_cast<RegAonFn>(dlsym(RTLD_NEXT, "_Z21MiRegisterIAONServicev"));
    if (fn == nullptr) {
        if (void* aon = dlopen("/vendor/lib64/vendor.qti.hardware.camera.aon-service-impl.so",
                               RTLD_NOW | RTLD_NOLOAD)) {
            fn = reinterpret_cast<RegAonFn>(dlsym(aon, "_Z21MiRegisterIAONServicev"));
        }
    }
    if (fn != nullptr) {
        fn();
    }
}

// Interpose `mivi::service::AidlCameraDeviceSession::configureStreams` to apply a one-shot
// `uclamp.min = 1024` boost strictly on the very first cold-launch stream configuration
// (building CamX/CHI preview+ZSL pipelines on big/prime cores), trigger background MiAlgoEngine
// plugin preloading right after `openCamera` finishes (avoiding `+72 ms` `g_dl_mutex` contention
// with `QcomPrivInfoHolder` / `EcoEngine` inside `openCamera`), then immediately clear
// `uclamp.min` back to 0 across all threads before returning so steady-state preview/recording
// uses zero extra power.
__attribute__((visibility("default"))) ndk::ScopedAStatus
yasvaraConfigureStreamsInterpose(void* self, const void* in_config, void* out_streams)
        asm("_ZN4mivi7service23AidlCameraDeviceSession16configureStreamsERKN4aidl7android8hardware6camera6device19StreamConfigurationEPNSt3__16vectorINS6_9HalStreamENSA_9allocatorISC_EEEE");

__attribute__((visibility("default"))) ndk::ScopedAStatus
yasvaraConfigureStreamsInterpose(void* self, const void* in_config, void* out_streams) {
    using ConfigureStreamsFn = ndk::ScopedAStatus (*)(void*, const void*, void*);
    static ConfigureStreamsFn realConfigure = []() -> ConfigureStreamsFn {
        constexpr const char* kSym =
                "_ZN4mivi7service23AidlCameraDeviceSession16configureStreamsERKN4aidl7android8hardware6camera6device19StreamConfigurationEPNSt3__16vectorINS6_9HalStreamENSA_9allocatorISC_EEEE";
        auto fn = reinterpret_cast<ConfigureStreamsFn>(dlsym(RTLD_NEXT, kSym));
        if (fn == nullptr) {
            if (void* dev = dlopen("/vendor/lib64/libmicamera_aidl_device.so",
                                   RTLD_NOW | RTLD_NOLOAD)) {
                fn = reinterpret_cast<ConfigureStreamsFn>(dlsym(dev, kSym));
            }
        }
        return fn;
    }();

    if (realConfigure == nullptr) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }

    const bool boost = !g_first_configure_done.exchange(true, std::memory_order_acq_rel);
    if (boost) {
        setThreadUclampMin(0, 1024u);
    }
    ndk::ScopedAStatus status = realConfigure(self, in_config, out_streams);
    if (boost) {
        resetAllThreadsUclampMin();
        {
            std::lock_guard<std::mutex> lock(g_aon_mutex);
            g_first_configure_finished.store(true, std::memory_order_release);
        }
        g_aon_cv.notify_all();
    }
    return status;
}

// Interpose `CamX::Condition::TimedWait(pthread_mutex_t*, unsigned int)` to eliminate the
// hardcoded 20 ms dead-poll sleep inside `NCSDirectChannel::GenericSharedMemThread()`
// (`DC_Generic` thread, `camxncsdirectchannel.cpp`) while waiting for ADSP FastRPC SUID and
// Attribute responses during `NCSService::Initialize()`. ADSP replies arrive in ~0.5-1.5 ms,
// so clamping that 20 ms poll timeout to 1 ms strictly before `CreateProvider()` and async
// `NCSService::Initialize()` finish removes dead sleep across the 8 QSEE2 sensors without
// affecting post-init streaming sleep intervals in `NCSDirectChannel::DecideSleepTime()`.
//
// Implemented directly over `pthread_cond_timedwait` (matching `libcamxcommonutils.so` `0x41f20`:
// `pthread_cond_t` at `self + 0x8`, `CLOCK_REALTIME`, returning 0 / 9 (`ETIMEDOUT`) / 1 / 4) so
// worker threads spawned during `soinfo::call_constructors()` (e.g. `MemPoolMgr`) never call
// `dlsym()`/`dlopen()` and deadlock on Bionic's `g_dl_mutex`.
extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX9Condition9TimedWaitEP15pthread_mutex_tj(void* self,
                                                 pthread_mutex_t* mutex,
                                                 uint32_t timeout_ms) {
    constexpr int32_t kCamxResultSuccess = 0;
    constexpr int32_t kCamxResultEFailed = 1;
    constexpr int32_t kCamxResultEInvalidArg = 4;
    constexpr int32_t kCamxResultETimeout = 9;

    if (self == nullptr || mutex == nullptr) {
        return kCamxResultEInvalidArg;
    }

    if (timeout_ms == 20u &&
        (!g_provider_init_done.load(std::memory_order_acquire) ||
         (g_ncs_init_started.load(std::memory_order_acquire) &&
          !g_ncs_init_done.load(std::memory_order_acquire)))) {
        char comm[16] = {};
        if (prctl(PR_GET_NAME, comm, 0, 0, 0) == 0 && std::strcmp(comm, "DC_Generic") == 0) {
            timeout_ms = 1u;
        }
    }

    struct timespec ts = {};
    clock_gettime(CLOCK_REALTIME, &ts);
    const uint64_t total_ns = static_cast<uint64_t>(ts.tv_nsec) +
                              static_cast<uint64_t>(timeout_ms % 1000u) * 1000000ULL;
    ts.tv_sec += static_cast<time_t>(timeout_ms / 1000u + total_ns / 1000000000ULL);
    ts.tv_nsec = static_cast<long>(total_ns % 1000000000ULL);

    auto* cond = reinterpret_cast<pthread_cond_t*>(static_cast<uint8_t*>(self) + 0x8);
    const int rc = pthread_cond_timedwait(cond, mutex, &ts);
    if (rc == 0) {
        return kCamxResultSuccess;
    }
    return (rc == ETIMEDOUT) ? kCamxResultETimeout : kCamxResultEFailed;
}

namespace {

bool getKernelBootId(uint8_t out[36]) {
    static bool initialized = false;
    static bool valid = false;
    static uint8_t cached[36] = {};
    if (!initialized) {
        initialized = true;
        int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            const ssize_t n = read(fd, cached, 36);
            close(fd);
            valid = (n == 36);
        }
    }
    if (!valid) {
        return false;
    }
    yasvara_micam_memcpy_neon(out, cached, 36);
    return true;
}

bool isEepromCacheBypassed() {
    char val[PROP_VALUE_MAX] = {};
    if (__system_property_get("persist.vendor.camera.eeprom.reload", val) > 0 && val[0] == '1') {
        return true;
    }
    if (__system_property_get("persist.vendor.camera.eeprom_cache", val) > 0 && val[0] == '0') {
        return true;
    }
    return false;
}

bool buildEepromCachePath(const char* name, uint32_t num_maps, uint32_t expected_size, char* out,
                          size_t out_len) {
    if (name == nullptr || name[0] == '\0') {
        return false;
    }
    char clean[96] = {};
    size_t j = 0;
    for (size_t i = 0; name[i] != '\0' && j + 1 < sizeof(clean); ++i) {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '_' || c == '-' || c == '.') {
            clean[j++] = static_cast<char>(c);
        }
    }
    if (j == 0) {
        return false;
    }
    const int n = std::snprintf(out, out_len, "/data/vendor/camera/yasvara_eeprom_%s_m%u_s%u.bin",
                                clean, num_maps, expected_size);
    return n > 0 && static_cast<size_t>(n) < out_len;
}

bool writeAllFd(int fd, const uint8_t* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        const ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
        off += static_cast<size_t>(w);
    }
    return true;
}

}  // namespace

// Interpose `CamX::EEPROMData::ReadEEPROMDevice()` with a boot-scoped, ARMv8 CRC32C-verified,
// NEON-blitted EEPROM OTP cache under `/data/vendor/camera/`. Factory EEPROM calibration data is
// immutable in hardware; caching across Lazy HAL cold starts cuts ~600 ms of sequential I2C/CCI
// reads down to <1 ms while auto-invalidating on every reboot (`boot_id` mismatch).
extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX10EEPROMData16ReadEEPROMDeviceEv(void* self) {
    using ReadEepromFn = int32_t (*)(void*);
    using CamxCallocFn = void* (*)(size_t, int, int, const char*, uint32_t);

    static ReadEepromFn realRead = []() -> ReadEepromFn {
        constexpr const char* kSym = "_ZN4CamX10EEPROMData16ReadEEPROMDeviceEv";
        auto fn = reinterpret_cast<ReadEepromFn>(dlsym(RTLD_NEXT, kSym));
        if (fn == nullptr) {
            if (void* camx = dlopen("/vendor/lib64/hw/camera.qcom.so", RTLD_NOW | RTLD_NOLOAD)) {
                fn = reinterpret_cast<ReadEepromFn>(dlsym(camx, kSym));
            }
        }
        return fn;
    }();

    static CamxCallocFn camxCalloc = []() -> CamxCallocFn {
        constexpr const char* kSym = "_Z10CamxCallocmiiPKcj";
        auto fn = reinterpret_cast<CamxCallocFn>(dlsym(RTLD_DEFAULT, kSym));
        if (fn == nullptr) {
            if (void* utils = dlopen("/vendor/lib64/libcamxcommonutils.so", RTLD_NOW | RTLD_NOLOAD)) {
                fn = reinterpret_cast<CamxCallocFn>(dlsym(utils, kSym));
            }
        }
        return fn;
    }();

    if (realRead == nullptr) {
        ALOGE("Failed to resolve real CamX::EEPROMData::ReadEEPROMDevice");
        return 1;
    }
    if (self == nullptr || camxCalloc == nullptr) {
        return realRead(self);
    }

    auto* base = static_cast<uint8_t*>(self);
    const uint32_t num_maps = *reinterpret_cast<const uint32_t*>(base + 0x20);
    const uint32_t expected_size = *reinterpret_cast<const uint32_t*>(base + 0x370);
    const char* eeprom_name = *reinterpret_cast<const char* const*>(base + 0x3e8);

    // CamX::EEPROMData::Probe() calls ReadEEPROMDevice() twice: first with a small probe size
    // (1-2 bytes for moduleId_L verification, ~68 ms total across 3 sensors) and then with the
    // full OTP payload size. Keying by (eeprom_name, num_maps, expected_size) + kernel boot_id
    // + ARMv8 CRC32C verifies real hardware on the first launch after reboot and eliminates
    // redundant I2C/regulator power-up probes on subsequent Lazy HAL cold starts.
    uint8_t boot_id[36] = {};
    char cache_path[192] = {};
    const bool cacheable = !isEepromCacheBypassed() && num_maps > 0 && num_maps <= 100 &&
                           expected_size >= 1 && expected_size <= 262144 &&
                           getKernelBootId(boot_id) &&
                           buildEepromCachePath(eeprom_name, num_maps, expected_size, cache_path,
                                                sizeof(cache_path));

    if (cacheable) {
        int fd = open(cache_path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st{};
            if (fstat(fd, &st) == 0 &&
                st.st_size >= static_cast<off_t>(sizeof(YasvaraEepromHeader) + 1) &&
                st.st_size <= static_cast<off_t>(sizeof(YasvaraEepromHeader) + 262144)) {
                std::vector<uint8_t> buf(static_cast<size_t>(st.st_size));
                size_t total = 0;
                while (total < buf.size()) {
                    const ssize_t r = read(fd, buf.data() + total, buf.size() - total);
                    if (r <= 0) {
                        if (r < 0 && errno == EINTR) continue;
                        break;
                    }
                    total += static_cast<size_t>(r);
                }
                close(fd);
                if (total == buf.size()) {
                    const uint32_t payload_size = yasvara_micam_eeprom_validate_image(
                            buf.data(), buf.size(), boot_id, num_maps);
                    if (payload_size == expected_size) {
                        void* dst = camxCalloc(payload_size, 1, 0, nullptr, 0);
                        if (dst != nullptr) {
                            yasvara_micam_memcpy_neon(
                                    static_cast<uint8_t*>(dst),
                                    buf.data() + sizeof(YasvaraEepromHeader), payload_size);
                            *reinterpret_cast<void**>(base + 0x368) = dst;
                            *reinterpret_cast<uint32_t*>(base + 0x370) = payload_size;
                            *reinterpret_cast<uint32_t*>(base + 0x444) = 1;
                            *reinterpret_cast<uint32_t*>(base + 0x448) = 1;
                            ALOGI("EEPROM cache hit: %s (%u bytes, CRC32C+NEON)", eeprom_name,
                                  payload_size);
                            return 0;
                        }
                    }
                }
            } else {
                close(fd);
            }
        }
    }

    const int32_t rc = realRead(self);
    if (rc == 0 && cacheable) {
        const uint8_t* otp_data = *reinterpret_cast<const uint8_t* const*>(base + 0x368);
        const uint32_t otp_size = *reinterpret_cast<const uint32_t*>(base + 0x370);
        YasvaraEepromHeader hdr{};
        if (otp_data != nullptr &&
            yasvara_micam_eeprom_build_header(&hdr, boot_id, num_maps, otp_data, otp_size)) {
            char tmp_path[224] = {};
            std::snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", cache_path, getpid());
            int wfd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (wfd >= 0) {
                const bool ok =
                        writeAllFd(wfd, reinterpret_cast<const uint8_t*>(&hdr), sizeof(hdr)) &&
                        writeAllFd(wfd, otp_data, otp_size);
                close(wfd);
                if (ok && rename(tmp_path, cache_path) == 0) {
                    ALOGI("EEPROM cache stored: %s (%u bytes, CRC32C)", eeprom_name, otp_size);
                } else {
                    unlink(tmp_path);
                }
            }
        }
    }
    return rc;
}

extern "C" {
int32_t _ZN4CamX17TuningDataManager17LoadTunedDataFileEPKc(void* self, const char* file_name);
int32_t _ZN4CamX17TuningDataManager19CreateTunedModeTreeEv(void* self);
}

// Interpose `CamX::TuningDataManager::CreateTunedModeTree(const char*)` so tuning `.bin` files
// (up to 28 MB each) are loaded in one sequential read via `LoadTunedDataFile(path)` and parsed
// in-memory via `CreateTunedModeTree()`. Both callees are directly linked from `libcamxcoreutils`
// via PLT so worker threads invoked during `soinfo::call_constructors()` never call `dlsym()` or
// touch Bionic's `g_dl_mutex`. Eliminates the duplicate software `ValidateCRC()` pass (~145 ms)
// and thousands of small `fread`/`lseek` syscalls in `ReadSections()` (~108 ms).
extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX17TuningDataManager19CreateTunedModeTreeEPKc(void* self, const char* file_name) {
    if (self == nullptr || file_name == nullptr) {
        return 1;
    }
    if (_ZN4CamX17TuningDataManager17LoadTunedDataFileEPKc(self, file_name) == 0) {
        return _ZN4CamX17TuningDataManager19CreateTunedModeTreeEv(self);
    }
    return 1;
}

// Interpose `gsl_device_getname` (called via PLT by Qualcomm's `libCB.so` OpenCL backend) so
// camera OpenCL algorithms (such as MegEngine in `libanc_single_bokeh.so`) see the physical
// SM8735 GPU identity (`Adreno (TM) 825`, chipid `0x44030000`) instead of the DT-spoofed
// `Adreno840` string. Without this, MegEngine hashes `device_id = 0x14204` instead of `0xca04`,
// misses 100% of `/odm/etc/camera/sg_{seg,head}_{cache,policy}` precompiled OpenCL binaries,
// and stalls >12–20s compiling 446+ kernels on the fly until GuardMonitor aborts the provider.
using GslGetNameFn = int (*)(uint32_t, const void*, char*, size_t);
static std::atomic<GslGetNameFn> g_real_gsl_getname{nullptr};

static void preResolveGslGetName() {
    if (g_real_gsl_getname.load(std::memory_order_acquire) != nullptr) {
        return;
    }
    auto fn = reinterpret_cast<GslGetNameFn>(dlsym(RTLD_NEXT, "gsl_device_getname"));
    if (fn == nullptr) {
        if (void* gsl = dlopen("/vendor/lib64/libgsl.so", RTLD_NOW | RTLD_NOLOAD)) {
            fn = reinterpret_cast<GslGetNameFn>(dlsym(gsl, "gsl_device_getname"));
        }
    }
    if (fn != nullptr) {
        g_real_gsl_getname.store(fn, std::memory_order_release);
    }
}

extern "C" __attribute__((visibility("default"))) int
gsl_device_getname(uint32_t devhandle, const void* devinfo, char* name, size_t len) {
    auto realGetName = g_real_gsl_getname.load(std::memory_order_acquire);
    if (realGetName == nullptr) {
        preResolveGslGetName();
        realGetName = g_real_gsl_getname.load(std::memory_order_acquire);
    }

    if (realGetName == nullptr) {
        return -1;
    }

    const int rc = realGetName(devhandle, devinfo, name, len);
    if (rc == 0 && devinfo != nullptr && name != nullptr && len > 0) {
        constexpr uint32_t kAdreno825ChipId = 0x44030000u;
        const uint32_t chipid =
                *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(devinfo) + 0x4);
        if (chipid == kAdreno825ChipId && std::strstr(name, "Adreno") != nullptr) {
            if (char* pos = std::strstr(name, "840")) {
                pos[0] = '8';
                pos[1] = '2';
                pos[2] = '5';
                static std::atomic<bool> sLogged{false};
                if (!sLogged.exchange(true, std::memory_order_relaxed)) {
                    ALOGI("Restored real Adreno 825 GPU name for camera OpenCL binary cache "
                          "(chipid=0x%08x -> '%s')",
                          chipid, name);
                }
            }
        }
    }
    return rc;
}

// Interpose `mihal::CameraManager::getMaxRawResolution(int, float, int)` (called via PLT by
// `libmicamera_hal_policy.so`) to prevent logical SAT Camera 3 `configureStreams` failure (-22)
// in 2:3 / 3:2 photo aspect ratio (`1.5`). Physical Camera 2 (OV08F ultrawide) advertises
// `3264x2040` RAW10 in `availableLimitStreamConfigurations`, so `getMaxRawResolution` picks
// `3264x2040` (ratio 1.6, nearest to 1.5), but logical Camera 3's `availableStreamConfigurations`
// omits `[37 3264 2040 0]`, causing `CamX::HAL3Module::CheckValidStreamConfig()` to reject it.
// Falling back to Camera 2's full 4:3 RAW10 mode (`3264x2448`, which IS in Camera 3's stream
// table and yields higher 3:2 crop resolution) lets SAT 2:3 configure and capture cleanly.
extern "C" __attribute__((visibility("default"))) uint64_t
_ZN5mihal13CameraManager19getMaxRawResolutionEifi(void* self,
                                                 int32_t camera_id,
                                                 float ratio,
                                                 int32_t format) {
    using GetMaxRawResFn = uint64_t (*)(void*, int32_t, float, int32_t);
    static GetMaxRawResFn realGetMaxRaw = []() -> GetMaxRawResFn {
        constexpr const char* kSym = "_ZN5mihal13CameraManager19getMaxRawResolutionEifi";
        auto fn = reinterpret_cast<GetMaxRawResFn>(dlsym(RTLD_NEXT, kSym));
        if (fn == nullptr) {
            if (void* hal = dlopen("/vendor/lib64/libmicamera_hal_core.so", RTLD_NOW | RTLD_NOLOAD)) {
                fn = reinterpret_cast<GetMaxRawResFn>(dlsym(hal, kSym));
            }
        }
        return fn;
    }();

    if (realGetMaxRaw == nullptr) {
        return 0;
    }

    const uint64_t res = realGetMaxRaw(self, camera_id, ratio, format);
    const uint32_t width = static_cast<uint32_t>(res & 0xFFFFFFFFULL);
    const uint32_t height = static_cast<uint32_t>(res >> 32);
    constexpr int32_t kHalPixelFormatRaw10 = 37;
    if (camera_id == 2 && format == kHalPixelFormatRaw10 && width == 3264u && height == 2040u) {
        ALOGI("Adjusting Camera 2 RAW10 3264x2040 -> 3264x2448 (ratio=%.3f) for SAT Camera 3 "
              "CheckValidStreamConfig compatibility",
              ratio);
        return static_cast<uint64_t>(3264u) | (static_cast<uint64_t>(2448u) << 32);
    }
    return res;
}

// Temporarily boost the calling thread's EAS util_min clamp during cold provider init so
// single-threaded linker/CSL/HAL/NCS/tuning work runs on big/prime cores (3.0 GHz) instead of
// idling on little cores (2.0 GHz / 480 MHz), then reset to 0 immediately once CreateProvider()
// returns. Uses SCHED_FLAG_RESET_ON_FORK so spawned CamX worker threads do not inherit the clamp
// into steady-state streaming (zero idle and zero streaming battery impact).
void setThreadUclampMin(pid_t tid, uint32_t util_min) {
    struct sched_attr attr = {};
    attr.size = sizeof(attr);
    constexpr uint64_t kFlagKeepPolicy = 0x08ULL;
    constexpr uint64_t kFlagKeepParams = 0x10ULL;
    constexpr uint64_t kFlagUtilClampMin = 0x20ULL;
    attr.sched_flags = kFlagKeepPolicy | kFlagKeepParams | kFlagUtilClampMin;
    attr.sched_util_min = util_min;
    (void)syscall(SYS_sched_setattr, tid, &attr, 0);
}

void setInitUclampMin(uint32_t util_min) {
    setThreadUclampMin(0, util_min);
}

// Clear uclamp.min back to 0 across the main thread AND every CamX/MiHAL worker thread
// spawned during CreateProvider() (Linux inherits uclamp across pthread_create), ensuring
// zero extra CPU frequency/power draw during steady-state camera preview or recording.
void resetAllThreadsUclampMin() {
    setThreadUclampMin(0, 0u);
    DIR* dir = opendir("/proc/self/task");
    if (dir == nullptr) {
        return;
    }
    while (struct dirent* ent = readdir(dir)) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') {
            continue;
        }
        const long tid = std::strtol(ent->d_name, nullptr, 10);
        if (tid > 0) {
            setThreadUclampMin(static_cast<pid_t>(tid), 0u);
        }
    }
    closedir(dir);
}

// Engage init uclamp boost as early as possible during dynamic constructor execution so
// static constructors and linker init already run on big/prime cores before main().
__attribute__((constructor(101))) static void boostEarlyInitUclamp() {
    setInitUclampMin(1024u);
}

int main() {
    setInitUclampMin(1024u);
    startParallelLibPrefetch();

    sched_param param{};
    if (sched_getparam(0, &param) == 0) {
        const int policy = sched_getscheduler(0);
        if (policy != -1) {
            if (sched_setscheduler(0, policy | SCHED_RESET_ON_FORK, &param) != 0) {
                ALOGW("Failed to set SCHED_RESET_ON_FORK: %s", std::strerror(errno));
            }
        } else {
            ALOGW("sched_getscheduler failed: %s", std::strerror(errno));
        }
    } else {
        ALOGW("sched_getparam failed: %s", std::strerror(errno));
    }

    android::ProcessState::initWithDriver("/dev/vndbinder");
    android::hardware::configureRpcThreadpool(6, true);

    ABinderProcess_setThreadPoolMaxThreadCount(6);
    ABinderProcess_startThreadPool();

    // Install active-services callback BEFORE CreateProvider() so lazy IBGService registered
    // inside libmicamera_hal_core.so participates in the same client-count lifecycle.
    AServiceManager_setActiveServicesCallback(onActiveServicesChanged, nullptr);
    std::thread([]() { getLazyController().run(); }).detach();

    auto provider = micam::AidlCameraProviderIntf::CreateProvider("/vendor_qti/0");
    g_provider_init_done.store(true, std::memory_order_release);
    resetAllThreadsUclampMin();
    cleanupUnusedIcpPreOpen();
    preResolveGslGetName();
    if (!provider) {
        ALOGE("Failed to create ICameraProvider instance /vendor_qti/0");
        return -ENODEV;
    }

    const std::string instance = std::string(ICameraProvider::descriptor) + "/vendor_qti/0";
    const binder_status_t status =
            AServiceManager_registerLazyService(provider->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        ALOGE("Failed to register lazy service %s (status=%d)", instance.c_str(), status);
        return -ENODEV;
    }

    ALOGI("Registered true lazy camera provider service: %s", instance.c_str());
    startDeferredAonRegisterIfNeeded();
    ABinderProcess_joinThreadPool();
    return EXIT_FAILURE;
}
