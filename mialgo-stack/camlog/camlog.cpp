// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Clean-room replacement for `libcamlog.so` (POCO F7 / onyx).
// Preserves all 15 exported C/C++ symbols (`CAMLOG_INTERFACE`, `camlogOpenLib`,
// `getVersion`, `sendMessageToMqs`, `camlog::*`, `CamLogManager::*`) while
// eliminating Xiaomi skynet background threads and `libutilscallstack` bloat.

#define LOG_TAG "YasvaraCamLog"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <unistd.h>

#include <log/log.h>

struct CameraTime {
    int64_t tv_sec;
    int64_t tv_nsec;
};

enum LogType : int32_t {
    kLogTypeDefault = 0,
    kLogTypeMialgo = 7,
};

enum CamlogOfflineLoggerType : int32_t {
    kOfflineLoggerDefault = 0,
};

using OfflineLoggerCb = void (*)(CamlogOfflineLoggerType, int32_t);

namespace camlog {

namespace {
std::atomic<OfflineLoggerCb> gQcomOfflineCb{nullptr};
std::atomic<OfflineLoggerCb> gAfterSaleOfflineCb{nullptr};
}  // namespace

__attribute__((visibility("default")))
void GetTime(CameraTime* out) {
    struct timespec ts {};
    // Stock calls clock_gettime(CLOCK_BOOTTIME=7, &ts)
    clock_gettime(CLOCK_BOOTTIME, &ts);
    if (out) {
        out->tv_sec = static_cast<int64_t>(ts.tv_sec);
        out->tv_nsec = static_cast<int64_t>(ts.tv_nsec);
    }
}

__attribute__((visibility("default")))
int64_t TimeToMillis(CameraTime* t) {
    if (!t) return 0;
    return t->tv_sec * 1000LL + (t->tv_nsec / 1000000LL);
}

__attribute__((visibility("default")))
int32_t GetCurrentTemperature() {
    int fd = open("/sys/class/thermal/thermal_message/board_sensor_temp", O_RDONLY);
    if (fd < 0) return 0;
    char buf[16] = {};
    ssize_t n = read(fd, buf, 7);
    close(fd);
    if (n <= 0 || n >= static_cast<ssize_t>(sizeof(buf))) return 0;
    buf[n] = '\0';
    return std::atoi(buf) / 1000;
}

__attribute__((visibility("default")))
int32_t send_message_to_mqs(char* msg, int32_t flag, LogType type) {
    if (msg && msg[0] != '\0') {
        ALOGD("camlog[type=%d,flag=%d]: %s", static_cast<int>(type), flag, msg);
    }
    return 0;
}

__attribute__((visibility("default")))
void setQCOMOfflinelog(CamlogOfflineLoggerType /*type*/, OfflineLoggerCb cb) {
    gQcomOfflineCb.store(cb, std::memory_order_release);
}

__attribute__((visibility("default")))
void setAfterSaleOfflinelog(CamlogOfflineLoggerType /*type*/, OfflineLoggerCb cb) {
    gAfterSaleOfflineCb.store(cb, std::memory_order_release);
}

}  // namespace camlog

class __attribute__((visibility("default"))) CamLogManager {
  public:
    CamLogManager();
    bool IsTimeChange(const char* a, const char* b);
    void XiaoMiCheckSoChange();
    void* checkSkynetPlatform(void* arg);
};

CamLogManager::CamLogManager() = default;

bool CamLogManager::IsTimeChange(const char* a, const char* b) {
    if (!a || !b) return false;
    return std::strcmp(a, b) != 0;
}

void CamLogManager::XiaoMiCheckSoChange() {
    // Intentionally a clean no-op: no background /odm/lib64 or /product/priv-app scanning.
}

void* CamLogManager::checkSkynetPlatform(void* /*arg*/) {
    return nullptr;
}

struct CamlogInterfaceAbi {
    const char* (*getVersion)();
    int32_t (*sendMessageToMqs)(char*, int32_t, LogType);
};
static_assert(sizeof(CamlogInterfaceAbi) == 16, "CAMLOG_INTERFACE must be 16 bytes");

extern "C" {

__attribute__((visibility("default")))
const char* getVersion() {
    return "camlog 1.0";
}

__attribute__((visibility("default")))
int32_t sendMessageToMqs(char* msg, int32_t flag, LogType type) {
    return camlog::send_message_to_mqs(msg, flag & 1, type);
}

__attribute__((visibility("default")))
CamlogInterfaceAbi CAMLOG_INTERFACE = {
        &getVersion,
        &sendMessageToMqs,
};

__attribute__((visibility("default")))
void* camlogOpenLib() {
    return &CAMLOG_INTERFACE;
}

}  // extern "C"
