//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

// Clean-room C++20 replacement for libmdmdetect.so.
// Enumerates remoteproc/msm_subsys/esoc/soc0 sysfs nodes with a cache-line-aligned
// snapshot and ARM64 hardware CRC32C (__crc32cd) subsystem-name matching.

#include "mdm_detect.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <string_view>

#if defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#endif

#include <log/log.h>

#undef LOG_TAG
#define LOG_TAG "yasvara_mdmdetect"

namespace {

constexpr const char *kRemoteprocDir = "/sys/class/remoteproc";
constexpr const char *kMsmSubsysDir  = "/sys/bus/msm_subsys/devices";
constexpr const char *kEsocDir       = "/sys/bus/esoc/devices";
constexpr const char *kSoc0Dir       = "/sys/devices/soc0";

// Compile-time Castagnoli CRC32C (0x82F63B78) matching ARMv8+ __crc32c* instructions.
constexpr uint32_t crc32c_sw_byte(uint32_t crc, uint8_t b) noexcept {
    crc ^= b;
    for (int i = 0; i < 8; ++i) {
        crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
    }
    return crc;
}

constexpr uint32_t crc32c_const(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (char ch : sv) {
        uint8_t b = static_cast<uint8_t>(ch);
        if (b >= 'A' && b <= 'Z') {
            b = static_cast<uint8_t>(b + ('a' - 'A'));
        }
        crc = crc32c_sw_byte(crc, b);
    }
    return ~crc;
}

// Runtime lowercase CRC32C using ARM64 HW __crc32cd (64-bit chunks) + __crc32cb tail.
inline uint32_t crc32c_lower_hw(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    const size_t n = sv.size();
    const auto *p = reinterpret_cast<const uint8_t *>(sv.data());
    size_t i = 0;

#if defined(__ARM_FEATURE_CRC32)
    while (i + 8 <= n) {
        uint64_t chunk = 0;
        std::memcpy(&chunk, p + i, sizeof(chunk));
        // Branchless ASCII uppercase -> lowercase per byte inside 64-bit word.
        uint64_t lower = 0;
        for (int shift = 0; shift < 64; shift += 8) {
            uint8_t b = static_cast<uint8_t>((chunk >> shift) & 0xFFu);
            if (b >= 'A' && b <= 'Z') {
                b = static_cast<uint8_t>(b + ('a' - 'A'));
            }
            lower |= static_cast<uint64_t>(b) << shift;
        }
        crc = __crc32cd(crc, lower);
        i += 8;
    }
    while (i < n) {
        uint8_t b = p[i++];
        if (b >= 'A' && b <= 'Z') {
            b = static_cast<uint8_t>(b + ('a' - 'A'));
        }
        crc = __crc32cb(crc, b);
    }
#else
    while (i < n) {
        uint8_t b = p[i++];
        if (b >= 'A' && b <= 'Z') {
            b = static_cast<uint8_t>(b + ('a' - 'A'));
        }
        crc = crc32c_sw_byte(crc, b);
    }
#endif
    return ~crc;
}

// Precomputed Castagnoli CRC32C hashes for fast O(1) subsystem classification.
constexpr uint32_t kHashModem         = crc32c_const("modem");
constexpr uint32_t kHashMss           = crc32c_const("mss");
constexpr uint32_t kHashRemoteprocMss = crc32c_const("remoteproc-mss");
constexpr uint32_t kHashAdsp          = crc32c_const("adsp");
constexpr uint32_t kHashRemoteprocAdsp= crc32c_const("remoteproc-adsp");
constexpr uint32_t kHashCdsp          = crc32c_const("cdsp");
constexpr uint32_t kHashRemoteprocCdsp= crc32c_const("remoteproc-cdsp");
constexpr uint32_t kHashSlpi          = crc32c_const("slpi");
constexpr uint32_t kHashSpss          = crc32c_const("spss");
constexpr uint32_t kHashWpss          = crc32c_const("wpss");
constexpr uint32_t kHashWlan          = crc32c_const("wlan");
constexpr uint32_t kHashRunning       = crc32c_const("running");
constexpr uint32_t kHashOnline        = crc32c_const("online");
constexpr uint32_t kHashOffline       = crc32c_const("offline");
constexpr uint32_t kHashSuspended     = crc32c_const("suspended");

enum class SubsysKind : uint8_t {
    Unknown = 0,
    Modem,
    Adsp,
    Cdsp,
    Slpi,
    Spss,
    Wpss,
    Wlan,
};

inline SubsysKind classify_subsys(std::string_view name) noexcept {
    const uint32_t h = crc32c_lower_hw(name);
    switch (h) {
        case kHashModem:
        case kHashMss:
        case kHashRemoteprocMss:
            return SubsysKind::Modem;
        case kHashAdsp:
        case kHashRemoteprocAdsp:
            return SubsysKind::Adsp;
        case kHashCdsp:
        case kHashRemoteprocCdsp:
            return SubsysKind::Cdsp;
        case kHashSlpi:
            return SubsysKind::Slpi;
        case kHashSpss:
            return SubsysKind::Spss;
        case kHashWpss:
            return SubsysKind::Wpss;
        case kHashWlan:
            return SubsysKind::Wlan;
        default:
            break;
    }
    // Handle remoteproc names like "4080000.remoteproc:modem" or "q6v5-mss".
    if (name.find("mss") != std::string_view::npos ||
        name.find("modem") != std::string_view::npos ||
        name.find("mpss") != std::string_view::npos) {
        return SubsysKind::Modem;
    }
    if (name.find("adsp") != std::string_view::npos) return SubsysKind::Adsp;
    if (name.find("cdsp") != std::string_view::npos) return SubsysKind::Cdsp;
    if (name.find("wpss") != std::string_view::npos) return SubsysKind::Wpss;
    return SubsysKind::Unknown;
}

inline bool names_match_hw(std::string_view a, std::string_view b) noexcept {
    if (a.empty() || b.empty()) return false;
    if (crc32c_lower_hw(a) == crc32c_lower_hw(b) && a.size() == b.size()) {
        return true;
    }
    const SubsysKind ka = classify_subsys(a);
    const SubsysKind kb = classify_subsys(b);
    return ka != SubsysKind::Unknown && ka == kb;
}

// Read a single-line sysfs attribute, stripping trailing whitespace/newlines.
size_t read_sysfs_line(const char *path, char *buf, size_t buf_sz) noexcept {
    if (buf == nullptr || buf_sz == 0) return 0;
    buf[0] = '\0';
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    const ssize_t n = ::read(fd, buf, buf_sz - 1);
    ::close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return 0;
    }
    size_t len = static_cast<size_t>(n);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
                       buf[len - 1] == ' ' || buf[len - 1] == '\t')) {
        --len;
    }
    buf[len] = '\0';
    return len;
}

void copy_str(char *dst, size_t dst_sz, std::string_view src) noexcept {
    if (dst == nullptr || dst_sz == 0) return;
    const size_t n = (src.size() < dst_sz - 1) ? src.size() : (dst_sz - 1);
    if (n > 0) {
        std::memcpy(dst, src.data(), n);
    }
    dst[n] = '\0';
}

bool dir_exists(const char *path) noexcept {
    struct stat st {};
    return ::stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

void read_soc0_machine(char *out, size_t out_sz) noexcept {
    char path[MAX_PATH_LEN];
    std::snprintf(path, sizeof(path), "%s/machine", kSoc0Dir);
    if (read_sysfs_line(path, out, out_sz) > 0) return;

    std::snprintf(path, sizeof(path), "%s/soc_id", kSoc0Dir);
    if (read_sysfs_line(path, out, out_sz) > 0) return;

    copy_str(out, out_sz, "MSM");
}

void populate_internal_modem(struct mdm_info *info,
                             std::string_view subsys_name,
                             std::string_view soc_machine,
                             std::string_view dev_node_name = {}) noexcept {
    std::memset(info, 0, sizeof(*info));
    info->type = MDM_TYPE_INTERNAL;
    if (!subsys_name.empty()) {
        // pm-service (PerMgrSrv) registers internal peripherals by subsystem name
        // ("modem", "slpi", etc.) rather than /sys/devices/soc0/machine (e.g. "TUNA").
        copy_str(info->mdm_name, sizeof(info->mdm_name), subsys_name);
    } else if (!soc_machine.empty()) {
        copy_str(info->mdm_name, sizeof(info->mdm_name), soc_machine);
    } else {
        copy_str(info->mdm_name, sizeof(info->mdm_name), "MSM");
    }
    copy_str(info->mdm_link, sizeof(info->mdm_link), "SMD");
    if (!dev_node_name.empty()) {
        std::snprintf(info->powerup_node, sizeof(info->powerup_node),
                      "/dev/%.*s",
                      static_cast<int>(dev_node_name.size()), dev_node_name.data());
    } else {
        std::snprintf(info->powerup_node, sizeof(info->powerup_node),
                      "/dev/subsys_%.*s",
                      static_cast<int>(subsys_name.size()), subsys_name.data());
    }
    copy_str(info->ram_dump_path, sizeof(info->ram_dump_path), "/data/vendor/tombstones/rfs/modem");
}

bool scan_esoc_devices(struct dev_info *out) noexcept {
    DIR *dir = ::opendir(kEsocDir);
    if (dir == nullptr) return false;

    bool found = false;
    struct dirent *ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        if (ent->d_name[0] == '.') continue;
        if (std::strncmp(ent->d_name, "esoc", 4) != 0) continue;
        if (out->num_modems >= MAX_SUPPORTED_MDM) break;

        struct mdm_info &slot = out->mdm_list[out->num_modems];
        if (get_esoc_details(&slot, ent->d_name) == RET_SUCCESS) {
            ++out->num_modems;
            found = true;
        }
    }
    ::closedir(dir);
    return found;
}

bool scan_sysfs_for_internal_modem(const char *root_dir,
                                   const char *prefix,
                                   struct dev_info *out,
                                   std::string_view soc_machine) noexcept {
    DIR *dir = ::opendir(root_dir);
    if (dir == nullptr) return false;

    const size_t prefix_len = std::strlen(prefix);
    bool found_modem = false;
    struct dirent *ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        if (ent->d_name[0] == '.') continue;
        if (std::strncmp(ent->d_name, prefix, prefix_len) != 0) continue;

        char name_path[MAX_PATH_LEN];
        std::snprintf(name_path, sizeof(name_path), "%s/%s/name", root_dir, ent->d_name);
        char subsys_name[64];
        const size_t nlen = read_sysfs_line(name_path, subsys_name, sizeof(subsys_name));
        if (nlen == 0) continue;

        const std::string_view sv(subsys_name, nlen);
        const SubsysKind kind = classify_subsys(sv);
        if (kind == SubsysKind::Modem) {
            if (!found_modem && out->num_modems < MAX_SUPPORTED_MDM) {
                const std::string_view dev_node =
                    (std::strcmp(prefix, "remoteproc") == 0)
                        ? std::string_view(ent->d_name)
                        : std::string_view{};
                populate_internal_modem(&out->mdm_list[out->num_modems], "modem", soc_machine, dev_node);
                ++out->num_modems;
                found_modem = true;
            }
        } else if (kind != SubsysKind::Unknown) {
            ++out->num_additional_subsystems;
        }
    }
    ::closedir(dir);
    return found_modem;
}

// Cache-line-aligned snapshot so repeated get_system_info() queries stay in L1 cache.
struct alignas(64) CachedSystemSnapshot {
    std::atomic<uint32_t> state{0};  // 0 = empty, 1 = building, 2 = ready
    struct dev_info info {};
    char soc_machine[MAX_NAME_LEN] {};
};

CachedSystemSnapshot g_snapshot;

void build_snapshot_once() noexcept {
    uint32_t expected = 0;
    if (g_snapshot.state.compare_exchange_strong(expected, 1,
                                                 std::memory_order_acq_rel,
                                                 std::memory_order_acquire)) {
        std::memset(&g_snapshot.info, 0, sizeof(g_snapshot.info));
        read_soc0_machine(g_snapshot.soc_machine, sizeof(g_snapshot.soc_machine));
        const std::string_view soc_sv(g_snapshot.soc_machine);

        // 1. Check external ESOC modems first.
        scan_esoc_devices(&g_snapshot.info);

        // 2. Scan /sys/class/remoteproc/remoteproc* (modern upstream/GKI 6.12).
        bool has_internal = scan_sysfs_for_internal_modem(
            kRemoteprocDir, "remoteproc", &g_snapshot.info, soc_sv);

        // 3. Fallback / complement with legacy /sys/bus/msm_subsys/devices/subsys*.
        if (!has_internal) {
            scan_sysfs_for_internal_modem(
                kMsmSubsysDir, "subsys", &g_snapshot.info, soc_sv);
        }

        g_snapshot.state.store(2, std::memory_order_release);
        return;
    }

    // Another thread is initializing; spin-yield briefly with ARM64 yield hint.
    while (g_snapshot.state.load(std::memory_order_acquire) != 2) {
#if defined(__aarch64__)
        asm volatile("yield" ::: "memory");
#endif
    }
}

int query_state_in_dir(const char *root_dir,
                       const char *prefix,
                       std::string_view target) noexcept {
    DIR *dir = ::opendir(root_dir);
    if (dir == nullptr) return SUBSYS_STATE_UNKNOWN;

    const size_t prefix_len = std::strlen(prefix);
    int result = SUBSYS_STATE_UNKNOWN;
    struct dirent *ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        if (ent->d_name[0] == '.') continue;
        if (std::strncmp(ent->d_name, prefix, prefix_len) != 0) continue;

        char path[MAX_PATH_LEN];
        std::snprintf(path, sizeof(path), "%s/%s/name", root_dir, ent->d_name);
        char name_buf[64];
        const size_t nlen = read_sysfs_line(path, name_buf, sizeof(name_buf));
        if (nlen == 0) continue;

        if (!names_match_hw(std::string_view(name_buf, nlen), target)) continue;

        std::snprintf(path, sizeof(path), "%s/%s/state", root_dir, ent->d_name);
        char state_buf[32];
        const size_t slen = read_sysfs_line(path, state_buf, sizeof(state_buf));
        if (slen == 0) {
            result = SUBSYS_STATE_OFFLINE;
            break;
        }
        const uint32_t sh = crc32c_lower_hw(std::string_view(state_buf, slen));
        if (sh == kHashRunning || sh == kHashOnline) {
            result = SUBSYS_STATE_ONLINE;
        } else if (sh == kHashOffline || sh == kHashSuspended) {
            result = SUBSYS_STATE_OFFLINE;
        } else {
            result = SUBSYS_STATE_OFFLINE;
        }
        break;
    }
    ::closedir(dir);
    return result;
}

}  // namespace

extern "C" {

MDM_DETECT_EXPORT const char *legacy_modems[] = {
    "MDM9x15",
    "MDM9x25",
    "MDM9x35",
    "MDM9x45",
    "MDM9x55",
    nullptr,
};

MDM_DETECT_EXPORT int get_system_info(struct dev_info *dev) {
    if (dev == nullptr) {
        ALOGE("get_system_info: null dev_info pointer");
        return 1;
    }
    if (g_snapshot.state.load(std::memory_order_acquire) != 2) {
        build_snapshot_once();
    }
    std::memcpy(dev, &g_snapshot.info, sizeof(*dev));
    return RET_SUCCESS;
}

MDM_DETECT_EXPORT int get_peripheral_state(const char *subsys_name) {
    if (subsys_name == nullptr || subsys_name[0] == '\0') {
        return SUBSYS_STATE_UNKNOWN;
    }
    const std::string_view target(subsys_name);
    int state = query_state_in_dir(kRemoteprocDir, "remoteproc", target);
    if (state != SUBSYS_STATE_UNKNOWN) {
        return state;
    }
    return query_state_in_dir(kMsmSubsysDir, "subsys", target);
}

MDM_DETECT_EXPORT int get_subsystem_info(struct dev_info *dev, const char *subsys_name) {
    if (dev == nullptr || subsys_name == nullptr || subsys_name[0] == '\0') {
        ALOGE("get_subsystem_info: invalid arguments");
        return 1;
    }
    if (get_system_info(dev) != RET_SUCCESS) {
        return 1;
    }
    // Ensure requested subsystem is present if active in sysfs.
    if (get_peripheral_state(subsys_name) != SUBSYS_STATE_UNKNOWN &&
        dev->num_modems == 0) {
        populate_internal_modem(&dev->mdm_list[0], subsys_name, g_snapshot.soc_machine);
        dev->num_modems = 1;
    }
    return RET_SUCCESS;
}

MDM_DETECT_EXPORT int esoc_framework_supported(void) {
    return dir_exists(kEsocDir) ? 1 : 0;
}

MDM_DETECT_EXPORT int esoc_supported(const char *esoc_dev) {
    if (esoc_dev == nullptr || esoc_dev[0] == '\0') return 0;
    char path[MAX_PATH_LEN];
    std::snprintf(path, sizeof(path), "%s/%s/esoc_name", kEsocDir, esoc_dev);
    char name[MAX_NAME_LEN];
    return read_sysfs_line(path, name, sizeof(name)) > 0 ? 1 : 0;
}

MDM_DETECT_EXPORT int get_soc_name(const char *esoc_dev, char *name, size_t len) {
    if (esoc_dev == nullptr || name == nullptr || len == 0) return RET_FAILED;
    char path[MAX_PATH_LEN];
    std::snprintf(path, sizeof(path), "%s/%s/esoc_name", kEsocDir, esoc_dev);
    return read_sysfs_line(path, name, len) > 0 ? RET_SUCCESS : RET_FAILED;
}

MDM_DETECT_EXPORT int get_soc_link(const char *esoc_dev, char *link, size_t len) {
    if (esoc_dev == nullptr || link == nullptr || len == 0) return RET_FAILED;
    char path[MAX_PATH_LEN];
    std::snprintf(path, sizeof(path), "%s/%s/esoc_link", kEsocDir, esoc_dev);
    return read_sysfs_line(path, link, len) > 0 ? RET_SUCCESS : RET_FAILED;
}

MDM_DETECT_EXPORT int get_soc_extra_link_info(const char *esoc_dev, char *info, size_t len) {
    if (esoc_dev == nullptr || info == nullptr || len == 0) return RET_FAILED;
    char path[MAX_PATH_LEN];
    std::snprintf(path, sizeof(path), "%s/%s/esoc_link_info", kEsocDir, esoc_dev);
    return read_sysfs_line(path, info, len) > 0 ? RET_SUCCESS : RET_FAILED;
}

MDM_DETECT_EXPORT int get_soc_ramdump_path(const char *esoc_dev, char *path_out, size_t len) {
    if (esoc_dev == nullptr || path_out == nullptr || len == 0) return RET_FAILED;
    std::snprintf(path_out, len, "/data/vendor/tombstones/rfs/%s", esoc_dev);
    return RET_SUCCESS;
}

MDM_DETECT_EXPORT int get_soc_port(const char *esoc_dev, char *port, size_t len) {
    if (esoc_dev == nullptr || port == nullptr || len == 0) return RET_FAILED;
    std::snprintf(port, len, "/dev/%s", esoc_dev);
    return RET_SUCCESS;
}

MDM_DETECT_EXPORT int get_esoc_details(struct mdm_info *info, const char *esoc_dev) {
    if (info == nullptr || esoc_dev == nullptr || esoc_dev[0] == '\0') return RET_FAILED;
    std::memset(info, 0, sizeof(*info));
    info->type = MDM_TYPE_EXTERNAL;
    copy_str(info->esoc_node, sizeof(info->esoc_node), esoc_dev);
    if (get_soc_name(esoc_dev, info->mdm_name, sizeof(info->mdm_name)) != RET_SUCCESS) {
        return RET_FAILED;
    }
    (void)get_soc_link(esoc_dev, info->mdm_link, sizeof(info->mdm_link));
    (void)get_soc_extra_link_info(esoc_dev, info->mdm_link_extra_data,
                                  sizeof(info->mdm_link_extra_data));
    (void)get_soc_ramdump_path(esoc_dev, info->ram_dump_path, sizeof(info->ram_dump_path));
    (void)get_soc_port(esoc_dev, info->drv_port, sizeof(info->drv_port));
    std::snprintf(info->powerup_node, sizeof(info->powerup_node), "/dev/%s", esoc_dev);
    return RET_SUCCESS;
}

MDM_DETECT_EXPORT int is_sdx(const char *name) {
    if (name == nullptr) return 0;
    const std::string_view sv(name);
    if (sv.size() < 3) return 0;
    const auto lower = [](char c) noexcept -> char {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    };
    return (lower(sv[0]) == 's' && lower(sv[1]) == 'd' && lower(sv[2]) == 'x') ? 1 : 0;
}

}  // extern "C"
