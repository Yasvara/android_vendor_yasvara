// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <android/multinetwork.h>
#include <log/log.h>

#include <array>
#include <cstdint>
#include <ctime>
#include <string>
#include <vector>

namespace yasvara::xtra {

inline constexpr const char* kLogTag = "yasvara-xtra";
inline constexpr const char* kGpsConfPath = "/vendor/etc/gps.conf";
inline constexpr const char* kStateFilePath = "/data/vendor/location/xtra/state.bin";
inline constexpr const char* kStateTmpPath = "/data/vendor/location/xtra/state.bin.tmp";
inline constexpr const char* kSocketXtraPath = "/dev/socket/location/xtra/socket_xtra";
inline constexpr const char* kSocketHalPath = "/dev/socket/location/socket_hal";

inline constexpr const char* kDefaultCaConscrypt = "/apex/com.android.conscrypt/cacerts";
inline constexpr const char* kDefaultCaSystem = "/system/etc/security/cacerts";
inline constexpr const char* kVendorXtraCert = "/vendor/etc/xtra_root_cert.pem";

inline constexpr uint32_t kDefaultDownloadIntervalSec = 24u * 3600u;
inline constexpr uint32_t kMinDownloadIntervalSec = 3600u;
inline constexpr uint32_t kMaxDownloadIntervalSec = 168u * 3600u;
inline constexpr uint32_t kDefaultValidHours = 72u;
inline constexpr uint32_t kMinNtpIntervalSec = 1800u;
inline constexpr uint32_t kMinRetryBackoffSec = 60u;
inline constexpr uint32_t kMaxRetryBackoffSec = 3600u;
inline constexpr size_t kMaxXtraPayloadBytes = 512u * 1024u;
inline constexpr size_t kMinXtraPayloadBytes = 64u;

inline int g_debug_level = 3;

#define XTRA_LOGE(fmt, ...)                                                            \
    do {                                                                               \
        if (::yasvara::xtra::g_debug_level >= 1) {                                     \
            __android_log_print(ANDROID_LOG_ERROR, ::yasvara::xtra::kLogTag, fmt,      \
                                ##__VA_ARGS__);                                        \
        }                                                                              \
    } while (0)

#define XTRA_LOGW(fmt, ...)                                                            \
    do {                                                                               \
        if (::yasvara::xtra::g_debug_level >= 2) {                                     \
            __android_log_print(ANDROID_LOG_WARN, ::yasvara::xtra::kLogTag, fmt,       \
                                ##__VA_ARGS__);                                        \
        }                                                                              \
    } while (0)

#define XTRA_LOGI(fmt, ...)                                                            \
    do {                                                                               \
        if (::yasvara::xtra::g_debug_level >= 3) {                                     \
            __android_log_print(ANDROID_LOG_INFO, ::yasvara::xtra::kLogTag, fmt,       \
                                ##__VA_ARGS__);                                        \
        }                                                                              \
    } while (0)

#define XTRA_LOGD(fmt, ...)                                                            \
    do {                                                                               \
        if (::yasvara::xtra::g_debug_level >= 4) {                                     \
            __android_log_print(ANDROID_LOG_DEBUG, ::yasvara::xtra::kLogTag, fmt,      \
                                ##__VA_ARGS__);                                        \
        }                                                                              \
    } while (0)

enum class XtraDataStatus : uint8_t {
    kUnknown = 0,
    kNotAvail = 1,
    kNotValid = 2,
    kValid = 3,
};

struct Config {
    std::vector<std::string> ntp_servers;
    std::vector<std::string> xtra_servers;
    std::string ca_path = "/usr/lib/ssl-1.1/certs";
    bool system_time_inject = true;
    bool throttle_enabled = true;
    uint32_t download_interval_sec = kDefaultDownloadIntervalSec;
    int debug_level = 3;
};

struct HalNetworkHandle {
    net_handle_t handle = NETWORK_UNSPECIFIED;
    uint32_t type = 0;
};

struct SystemStatus {
    int32_t gps_lock = 0;               // Bit 0: MO lock (disables XTRA when set)
    uint64_t connections = 0;           // Bitmask of active connectivity types
    bool connectivity_known = false;
    bool xtra_throttle = false;
    std::array<HalNetworkHandle, 10> net_handles{};
    net_handle_t preferred_net_handle = NETWORK_UNSPECIFIED;

    [[nodiscard]] bool gps_enabled() const noexcept {
        return (gps_lock & 0x1) == 0;
    }

    [[nodiscard]] bool has_connectivity() const noexcept {
        return !connectivity_known || connections != 0 ||
               preferred_net_handle != NETWORK_UNSPECIFIED;
    }
};

inline int64_t now_utc_sec() noexcept {
    struct timespec ts {};
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return static_cast<int64_t>(ts.tv_sec);
}

inline int64_t now_utc_ms() noexcept {
    struct timespec ts {};
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return static_cast<int64_t>(ts.tv_sec) * 1000LL +
           static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

inline int64_t now_mono_ms() noexcept {
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<int64_t>(ts.tv_sec) * 1000LL +
           static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

}  // namespace yasvara::xtra
