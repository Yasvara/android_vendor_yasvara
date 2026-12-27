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
#include <dlfcn.h>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <sched.h>
#include <string>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <aidl/android/hardware/camera/provider/ICameraProvider.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <binder/ProcessState.h>
#include <hidl/HidlTransportSupport.h>
#include <log/log.h>

#include "yasvara_micam_core.h"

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

}  // namespace

// Interpose `AServiceManager_addService` for co-hosted Xiaomi AIDL services registered inside
// `libmicamera_hal_core.so` (specifically `vendor.xiaomi.hardware.aidlbgservice.IBGService/default`)
// so they register via `AServiceManager_registerLazyService` instead of pinning the process alive.
extern "C" __attribute__((visibility("default"))) binder_status_t
AServiceManager_addService(AIBinder* binder, const char* instance) {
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

// Interpose `CamX::NCSIntfQSEE::ProbeSensor(CamX::NCSSensorType)` to skip sensor 33
// (`cct_front_strm`, front color/CCT sensor), which does not exist on Poco F7 (`onyx`) hardware
// yet is hardcoded in `NCSIntfQSEE::ListSensors()` without any `camxoverridesettings.txt` toggle.
// Probing it blocks the main thread in `CamX::Condition::TimedWait(mutex, 3000)` for 3.0s on every
// cold start. Returning `CamxResultETimeout` (9) preserves the locked-mutex invariant cleanly.
extern "C" __attribute__((visibility("default"))) int32_t
_ZN4CamX11NCSIntfQSEE11ProbeSensorENS_13NCSSensorTypeE(void* self, uint32_t sensor_type) {
    constexpr uint32_t kNcsSensorFrontColor = 33;
    constexpr int32_t kCamxResultETimeout = 9;

    if (sensor_type == kNcsSensorFrontColor) {
        ALOGI("Skipping non-existent NCS sensor %u (cct_front_strm) to eliminate 3000ms stall",
              sensor_type);
        return kCamxResultETimeout;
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

bool buildEepromCachePath(const char* name, uint32_t num_maps, char* out, size_t out_len) {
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
    const int n = std::snprintf(out, out_len, "/data/vendor/camera/yasvara_eeprom_%s_m%u.bin",
                                clean, num_maps);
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
    // (e.g. 1-2 bytes for moduleId_L verification) and then with the full OTP payload size
    // (>= 64 bytes). Only cache the full OTP read so moduleId_L still verifies physical hardware
    // and never collides with the full-image cache.
    uint8_t boot_id[36] = {};
    char cache_path[192] = {};
    const bool cacheable = !isEepromCacheBypassed() && num_maps > 0 && num_maps <= 100 &&
                           expected_size >= 64 && expected_size <= 262144 &&
                           getKernelBootId(boot_id) &&
                           buildEepromCachePath(eeprom_name, num_maps, cache_path,
                                                sizeof(cache_path));

    if (cacheable) {
        int fd = open(cache_path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st{};
            if (fstat(fd, &st) == 0 &&
                st.st_size >= static_cast<off_t>(sizeof(YasvaraEepromHeader) + 64) &&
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
extern "C" __attribute__((visibility("default"))) int
gsl_device_getname(uint32_t devhandle, const void* devinfo, char* name, size_t len) {
    using GetNameFn = int (*)(uint32_t, const void*, char*, size_t);
    static GetNameFn realGetName = []() -> GetNameFn {
        auto fn = reinterpret_cast<GetNameFn>(dlsym(RTLD_NEXT, "gsl_device_getname"));
        if (fn == nullptr) {
            if (void* gsl = dlopen("/vendor/lib64/libgsl.so", RTLD_NOW | RTLD_NOLOAD)) {
                fn = reinterpret_cast<GetNameFn>(dlsym(gsl, "gsl_device_getname"));
            }
        }
        return fn;
    }();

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

int main() {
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
    ABinderProcess_joinThreadPool();
    return EXIT_FAILURE;
}
