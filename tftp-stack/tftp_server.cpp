// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Clean-room C++20 AF_QIPCRTR TFTP server (RFC 1350 / 2347 / 2348 / 2349 / 7440
// + Qualcomm RFS extensions: rsize, wsize, timeoutms, seek, append, unlink).
// Replaces proprietary /vendor/bin/tftp_server with zero libqsocket/libqrtr deps.

#define LOG_TAG "tftp_server"

#include <arpa/inet.h>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <endian.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/qrtr.h>
#include <log/log.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <limits>
#include <string_view>

#if defined(__aarch64__)
#include <arm_acle.h>
#include <arm_neon.h>
#endif

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

namespace yasvara::tftp {

// ============================================================================
// Constants & Protocol Definitions
// ============================================================================

constexpr uint32_t kQrtrServiceId = 4096u;  // 0x1000 (Qualcomm RFS TFTP)

constexpr uint16_t kDefaultBlksize = 512u;
constexpr uint16_t kMinBlksize = 8u;
constexpr uint16_t kMaxBlksize = 65464u;
constexpr uint16_t kHeaderSize = 4u;
constexpr size_t kMaxPacketSize = kHeaderSize + kMaxBlksize;

constexpr uint16_t kMinWsize = 1u;
constexpr uint16_t kMaxWsize = 64u;
constexpr uint32_t kDefaultTimeoutMs = 1000u;
constexpr uint32_t kMinTimeoutMs = 10u;
constexpr uint32_t kMaxTimeoutMs = 60000u;
constexpr uint32_t kMaxRetries = 5u;

constexpr size_t kMaxSessions = 64u;
constexpr size_t kMaxListeners = 16u;
constexpr size_t kMaxPathLen = PATH_MAX;

enum class Opcode : uint16_t {
    kRrq = 1,
    kWrq = 2,
    kData = 3,
    kAck = 4,
    kError = 5,
    kOack = 6,
};

enum class ErrorCode : uint16_t {
    kUndefined = 0,
    kFileNotFound = 1,
    kAccessViolation = 2,
    kDiskFull = 3,
    kIllegalOp = 4,
    kUnknownTid = 5,
    kFileExists = 6,
    kNoSuchUser = 7,
    kBadOption = 8,
};

// QRTR instance ID -> root path table matching Qualcomm RFS subsystem layout.
struct InstanceMapping {
    uint32_t instance_id;
    std::string_view root_path;
};

constexpr std::array<InstanceMapping, 13> kInstanceMappings = {{
    {1u, "/vendor/rfs/msm/mpss"},
    {2u, "/vendor/rfs/msm/adsp"},
    {3u, "/vendor/rfs/mdm/mpss"},
    {4u, "/vendor/rfs/mdm/adsp"},
    {5u, "/vendor/rfs/mdm/tn"},
    {6u, "/vendor/rfs/apq/gnss"},
    {7u, "/vendor/rfs/msm/slpi"},
    {8u, "/vendor/rfs/mdm/slpi"},
    {9u, "/vendor/rfs/msm/cdsp"},
    {10u, "/vendor/rfs/mdm/cdsp"},
    {15u, "/vendor/rfs/msm/ois"},
    {16u, "/vendor/rfs/mdm/ois"},
    {0u, "/data/vendor/tftp"},
}};

// Allowed canonical root prefixes after symlink resolution.
struct RootPrefixRule {
    std::string_view prefix;
    bool read_only;
};

constexpr std::array<RootPrefixRule, 8> kAllowedRoots = {{
    {"/vendor/firmware_mnt", true},
    {"/mnt/vendor/persist/rfs", false},
    {"/mnt/vendor/persist/hlos_rfs", false},
    {"/data/vendor/tftp", false},
    {"/data/vendor/tombstones/rfs", false},
    {"/vendor/rfs", false},
    {"/vendor/modem_firmware", true},
    {"/vendor/firmware", true},
}};

// ============================================================================
// ARMv9.2 / ARM64 Hardware Primitives: CRC32 (__crc32cd) & NEON Fast Copy
// ============================================================================

// Compile-time Castagnoli CRC32C (reflected polynomial 0x82F63B78), bit-identical
// to ARM64 hardware __crc32cb / __crc32cw / __crc32cd (crc32c*) instructions.
constexpr uint32_t crc32_constexpr(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (unsigned char c : sv) {
        crc ^= c;
        for (int b = 0; b < 8; ++b) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return crc;
}

// Runtime hardware-accelerated CRC32C using ARM64 __crc32cd (8 bytes/step).
[[gnu::always_inline]] inline uint32_t crc32_hw(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
    while (len >= 8u) {
        uint64_t v = 0;
        std::memcpy(&v, data, sizeof(v));
        crc = __crc32cd(crc, v);
        data += 8u;
        len -= 8u;
    }
    if (len >= 4u) {
        uint32_t v = 0;
        std::memcpy(&v, data, sizeof(v));
        crc = __crc32cw(crc, v);
        data += 4u;
        len -= 4u;
    }
    while (len > 0u) {
        crc = __crc32cb(crc, *data++);
        --len;
    }
#else
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
#endif
    return crc;
}

[[gnu::always_inline]] inline uint32_t crc32_hw_sv(std::string_view sv) noexcept {
    return crc32_hw(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
}

// Case-insensitive ASCII CRC32 for TFTP option key dispatch.
inline uint32_t crc32_lower_hw(std::string_view sv) noexcept {
    alignas(16) uint8_t scratch[32];
    if (sv.size() > sizeof(scratch)) {
        return 0u;
    }
    for (size_t i = 0; i < sv.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(sv[i]);
        scratch[i] = (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + ('a' - 'A')) : c;
    }
    return crc32_hw(scratch, sv.size());
}

// NEON / unaligned 64-byte unrolled fast copy for transfer payloads.
inline void fast_copy(void* __restrict dst_ptr, const void* __restrict src_ptr,
                      size_t len) noexcept {
    if (len == 0u) {
        return;
    }
    auto* dst = static_cast<uint8_t*>(dst_ptr);
    const auto* src = static_cast<const uint8_t*>(src_ptr);

#if defined(__aarch64__)
    while (len >= 64u) {
        __builtin_prefetch(src + 256, 0, 0);
        const uint8x16_t v0 = vld1q_u8(src);
        const uint8x16_t v1 = vld1q_u8(src + 16);
        const uint8x16_t v2 = vld1q_u8(src + 32);
        const uint8x16_t v3 = vld1q_u8(src + 48);
        vst1q_u8(dst, v0);
        vst1q_u8(dst + 16, v1);
        vst1q_u8(dst + 32, v2);
        vst1q_u8(dst + 48, v3);
        src += 64u;
        dst += 64u;
        len -= 64u;
    }
    while (len >= 16u) {
        vst1q_u8(dst, vld1q_u8(src));
        src += 16u;
        dst += 16u;
        len -= 16u;
    }
    while (len >= 8u) {
        uint64_t v = 0;
        std::memcpy(&v, src, sizeof(v));
        std::memcpy(dst, &v, sizeof(v));
        src += 8u;
        dst += 8u;
        len -= 8u;
    }
    while (len > 0u) {
        *dst++ = *src++;
        --len;
    }
#else
    std::memcpy(dst, src, len);
#endif
}

// ============================================================================
// Monotonic Time & Big-Endian Helpers
// ============================================================================

inline uint64_t now_ms() noexcept {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ull +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ull;
}

inline uint16_t load_be16(const uint8_t* p) noexcept {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return ntohs(v);
}

inline void store_be16(uint8_t* p, uint16_t v) noexcept {
    const uint16_t be = htons(v);
    std::memcpy(p, &be, sizeof(be));
}

inline bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb + ('a' - 'A'));
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

inline bool parse_u64(std::string_view sv, uint64_t& out) noexcept {
    if (sv.empty() || sv.size() > 20u) {
        return false;
    }
    uint64_t val = 0;
    for (char ch : sv) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        const uint64_t digit = static_cast<uint64_t>(ch - '0');
        if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10u) {
            return false;
        }
        val = val * 10u + digit;
    }
    out = val;
    return true;
}

// ============================================================================
// ARM64 HW __crc32cd Path-Prefix Dispatcher & Strict Canonicalization
// ============================================================================

enum class RootClass : uint8_t {
    kDenied = 0,
    kReadOnly = 1,
    kReadWrite = 2,
};

inline bool has_prefix_boundary(std::string_view path, std::string_view prefix) noexcept {
    if (path.size() < prefix.size()) {
        return false;
    }
    if (std::memcmp(path.data(), prefix.data(), prefix.size()) != 0) {
        return false;
    }
    return path.size() == prefix.size() || path[prefix.size()] == '/';
}

// O(1) hardware CRC32 prefix dispatch over allowed canonical root directories.
inline RootClass classify_canonical_root(std::string_view canonical_path) noexcept {
    constexpr uint32_t kHashFirmwareMnt = crc32_constexpr("/vendor/firmware_mnt");
    constexpr uint32_t kHashPersistRfs = crc32_constexpr("/mnt/vendor/persist/rfs");
    constexpr uint32_t kHashPersistHlos = crc32_constexpr("/mnt/vendor/persist/hlos_rfs");
    constexpr uint32_t kHashDataTftp = crc32_constexpr("/data/vendor/tftp");
    constexpr uint32_t kHashTombstonesRfs = crc32_constexpr("/data/vendor/tombstones/rfs");
    constexpr uint32_t kHashVendorRfs = crc32_constexpr("/vendor/rfs");
    constexpr uint32_t kHashModemFirmware = crc32_constexpr("/vendor/modem_firmware");
    constexpr uint32_t kHashVendorFirmware = crc32_constexpr("/vendor/firmware");

    // Check fixed-length candidate prefixes using __crc32cd + exact boundary verification.
    constexpr std::array<size_t, 8> kPrefixLens = {
        kAllowedRoots[0].prefix.size(),  // 20: /vendor/firmware_mnt
        kAllowedRoots[1].prefix.size(),  // 23: /mnt/vendor/persist/rfs
        kAllowedRoots[2].prefix.size(),  // 28: /mnt/vendor/persist/hlos_rfs
        kAllowedRoots[3].prefix.size(),  // 17: /data/vendor/tftp
        kAllowedRoots[4].prefix.size(),  // 27: /data/vendor/tombstones/rfs
        kAllowedRoots[5].prefix.size(),  // 11: /vendor/rfs
        kAllowedRoots[6].prefix.size(),  // 22: /vendor/modem_firmware
        kAllowedRoots[7].prefix.size(),  // 16: /vendor/firmware
    };

    for (size_t plen : kPrefixLens) {
        if (canonical_path.size() < plen) {
            continue;
        }
        if (canonical_path.size() > plen && canonical_path[plen] != '/') {
            continue;
        }
        const uint32_t h = crc32_hw_sv(canonical_path.substr(0, plen));
        switch (h) {
            case kHashFirmwareMnt:
                if (has_prefix_boundary(canonical_path, kAllowedRoots[0].prefix)) {
                    return RootClass::kReadOnly;
                }
                break;
            case kHashPersistRfs:
                if (has_prefix_boundary(canonical_path, kAllowedRoots[1].prefix)) {
                    return RootClass::kReadWrite;
                }
                break;
            case kHashPersistHlos:
                if (has_prefix_boundary(canonical_path, kAllowedRoots[2].prefix)) {
                    return RootClass::kReadWrite;
                }
                break;
            case kHashDataTftp:
                if (has_prefix_boundary(canonical_path, kAllowedRoots[3].prefix)) {
                    return RootClass::kReadWrite;
                }
                break;
            case kHashTombstonesRfs:
                if (has_prefix_boundary(canonical_path, kAllowedRoots[4].prefix)) {
                    return RootClass::kReadWrite;
                }
                break;
            case kHashVendorRfs:
                if (has_prefix_boundary(canonical_path, kAllowedRoots[5].prefix)) {
                    return RootClass::kReadWrite;
                }
                break;
            case kHashModemFirmware:
                if (has_prefix_boundary(canonical_path, kAllowedRoots[6].prefix)) {
                    return RootClass::kReadOnly;
                }
                break;
            case kHashVendorFirmware:
                if (has_prefix_boundary(canonical_path, kAllowedRoots[7].prefix)) {
                    return RootClass::kReadOnly;
                }
                break;
            default:
                break;
        }
    }
    return RootClass::kDenied;
}

// Strictly canonicalizes client-supplied relative path: rejects backslashes,
// control characters, empty paths, and ANY ".." traversal component.
inline bool sanitize_relative_path(std::string_view raw, char* out, size_t out_cap,
                                   size_t& out_len) noexcept {
    if (raw.empty() || out_cap < 2u) {
        return false;
    }

    size_t w = 0;
    size_t i = 0;
    while (i < raw.size()) {
        // Skip redundant slashes.
        while (i < raw.size() && raw[i] == '/') {
            ++i;
        }
        if (i >= raw.size()) {
            break;
        }

        const size_t seg_start = i;
        while (i < raw.size() && raw[i] != '/') {
            const unsigned char c = static_cast<unsigned char>(raw[i]);
            if (c == '\\' || c < 0x20u || c == 0x7Fu) {
                return false;
            }
            ++i;
        }
        const std::string_view seg = raw.substr(seg_start, i - seg_start);
        if (seg == "..") {
            return false;
        }
        if (seg == ".") {
            continue;
        }

        if (w > 0u) {
            if (w + 1u >= out_cap) {
                return false;
            }
            out[w++] = '/';
        }
        if (w + seg.size() >= out_cap) {
            return false;
        }
        fast_copy(out + w, seg.data(), seg.size());
        w += seg.size();
    }

    if (w == 0u) {
        return false;
    }
    out[w] = '\0';
    out_len = w;
    return true;
}

// Joins instance root + sanitized relative path, resolves symlinks safely,
// and validates against the HW CRC32 root prefix whitelist + read-only policy.
inline bool resolve_and_validate_path(std::string_view root_dir, std::string_view client_path,
                                      bool is_write, char* resolved_out, size_t resolved_cap,
                                      ErrorCode& err_out) noexcept {
    char rel[kMaxPathLen];
    size_t rel_len = 0;
    if (!sanitize_relative_path(client_path, rel, sizeof(rel), rel_len)) {
        err_out = ErrorCode::kAccessViolation;
        return false;
    }

    const std::string_view rel_sv(rel, rel_len);
    if (is_write &&
        (rel_sv.starts_with("readonly/") || rel_sv == "readonly" ||
         rel_sv.find("/readonly/") != std::string_view::npos)) {
        err_out = ErrorCode::kAccessViolation;
        return false;
    }

    char joined[kMaxPathLen];
    const int n = std::snprintf(joined, sizeof(joined), "%.*s/%.*s",
                                static_cast<int>(root_dir.size()), root_dir.data(),
                                static_cast<int>(rel_len), rel);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(joined)) {
        err_out = ErrorCode::kAccessViolation;
        return false;
    }

    char canon[PATH_MAX];
    if (!is_write) {
        if (realpath(joined, canon) == nullptr) {
            err_out = (errno == ENOENT || errno == ENOTDIR) ? ErrorCode::kFileNotFound
                                                            : ErrorCode::kAccessViolation;
            return false;
        }
        const RootClass rc = classify_canonical_root(canon);
        if (rc == RootClass::kDenied) {
            err_out = ErrorCode::kAccessViolation;
            return false;
        }
        const size_t len = std::strlen(canon);
        if (len + 1u > resolved_cap) {
            err_out = ErrorCode::kAccessViolation;
            return false;
        }
        fast_copy(resolved_out, canon, len + 1u);
        return true;
    }

    // For WRQ / unlink: canonicalize parent directory (which must exist or be
    // creatable under an allowed root) and append the validated final leaf name.
    const char* last_slash = std::strrchr(joined, '/');
    if (last_slash == nullptr || last_slash[1] == '\0') {
        err_out = ErrorCode::kAccessViolation;
        return false;
    }
    const size_t dir_len = static_cast<size_t>(last_slash - joined);
    const std::string_view leaf(last_slash + 1);
    if (leaf == "." || leaf == ".." || leaf.empty()) {
        err_out = ErrorCode::kAccessViolation;
        return false;
    }

    char parent[kMaxPathLen];
    if (dir_len == 0u || dir_len >= sizeof(parent)) {
        err_out = ErrorCode::kAccessViolation;
        return false;
    }
    fast_copy(parent, joined, dir_len);
    parent[dir_len] = '\0';

    if (realpath(parent, canon) == nullptr) {
        err_out = (errno == ENOENT) ? ErrorCode::kFileNotFound : ErrorCode::kAccessViolation;
        return false;
    }
    const RootClass rc = classify_canonical_root(canon);
    if (rc != RootClass::kReadWrite) {
        err_out = ErrorCode::kAccessViolation;
        return false;
    }

    const int rn = std::snprintf(resolved_out, resolved_cap, "%s/%.*s", canon,
                                 static_cast<int>(leaf.size()), leaf.data());
    if (rn <= 0 || static_cast<size_t>(rn) >= resolved_cap) {
        err_out = ErrorCode::kAccessViolation;
        return false;
    }
    return true;
}

// ============================================================================
// Wakelock Guard (Best-Effort, Non-Fatal)
// ============================================================================

class WakelockManager {
  public:
    WakelockManager() noexcept {
        lock_fd_ = open("/sys/power/wake_lock", O_WRONLY | O_CLOEXEC);
        unlock_fd_ = open("/sys/power/wake_unlock", O_WRONLY | O_CLOEXEC);
    }

    ~WakelockManager() noexcept {
        if (held_ && unlock_fd_ >= 0) {
            release();
        }
        if (lock_fd_ >= 0) close(lock_fd_);
        if (unlock_fd_ >= 0) close(unlock_fd_);
    }

    void acquire() noexcept {
        if (!held_ && lock_fd_ >= 0) {
            static constexpr char kName[] = "tftp_server_wakelock";
            const ssize_t r = write(lock_fd_, kName, sizeof(kName) - 1u);
            if (r > 0) {
                held_ = true;
            }
        }
    }

    void release() noexcept {
        if (held_ && unlock_fd_ >= 0) {
            static constexpr char kName[] = "tftp_server_wakelock";
            const ssize_t r = write(unlock_fd_, kName, sizeof(kName) - 1u);
            if (r > 0) {
                held_ = false;
            }
        }
    }

  private:
    int lock_fd_ = -1;
    int unlock_fd_ = -1;
    bool held_ = false;
};

constexpr uid_t kVendorRfsUid = 2903u;
constexpr gid_t kVendorRfsGid = 2903u;
constexpr gid_t kVendorRfsSharedGid = 2904u;
constexpr gid_t kSystemGid = 1000u;

inline bool drop_privileges() noexcept {
    if (geteuid() != 0) {
        return true;
    }
    const gid_t supp_groups[] = {kVendorRfsGid, kVendorRfsSharedGid, kSystemGid};
    if (setgroups(sizeof(supp_groups) / sizeof(supp_groups[0]), supp_groups) != 0) {
        ALOGE("setgroups failed: %s", std::strerror(errno));
        return false;
    }
    if (setgid(kVendorRfsGid) != 0) {
        ALOGE("setgid(%u) failed: %s", kVendorRfsGid, std::strerror(errno));
        return false;
    }
    if (setuid(kVendorRfsUid) != 0) {
        ALOGE("setuid(%u) failed: %s", kVendorRfsUid, std::strerror(errno));
        return false;
    }
    return true;
}

// ============================================================================
// QRTR Socket Helpers (Direct AF_QIPCRTR, Zero libqsocket / libqrtr)
// ============================================================================

inline int create_qrtr_socket(sockaddr_qrtr& local_addr) noexcept {
    const int fd = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    // Kernel qrtr_create() already auto-assigns an ephemeral local (node, port);
    // calling bind() with sq_port == 0 returns -EINVAL in net/qrtr/af_qrtr.c.
    socklen_t len = sizeof(local_addr);
    std::memset(&local_addr, 0, sizeof(local_addr));
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&local_addr), &len) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

inline bool publish_qrtr_service(int fd, const sockaddr_qrtr& local_addr, uint32_t service,
                                 uint32_t instance, bool publish) noexcept {
    qrtr_ctrl_pkt pkt {};
    pkt.cmd = htole32(publish ? QRTR_TYPE_NEW_SERVER : QRTR_TYPE_DEL_SERVER);
    pkt.server.service = htole32(service);
    pkt.server.instance = htole32(instance);
    pkt.server.node = htole32(local_addr.sq_node);
    pkt.server.port = htole32(local_addr.sq_port);

    sockaddr_qrtr ctrl {};
    ctrl.sq_family = AF_QIPCRTR;
    ctrl.sq_node = local_addr.sq_node;
    ctrl.sq_port = QRTR_PORT_CTRL;

    const ssize_t rc = sendto(fd, &pkt, sizeof(pkt), 0,
                              reinterpret_cast<const sockaddr*>(&ctrl), sizeof(ctrl));
    return rc == static_cast<ssize_t>(sizeof(pkt));
}

// ============================================================================
// TFTP Option Parsing & OACK Builder
// ============================================================================

struct TransferOptions {
    uint16_t blksize = kDefaultBlksize;
    uint16_t wsize = kMinWsize;
    uint32_t timeout_ms = kDefaultTimeoutMs;
    uint64_t tsize = 0u;
    uint64_t rsize = 0u;
    uint64_t seek = 0u;
    bool has_blksize = false;
    bool has_tsize = false;
    bool has_rsize = false;
    bool has_wsize = false;
    bool has_timeout = false;
    bool has_timeoutms = false;
    bool has_seek = false;
    bool has_append = false;
    bool has_unlink = false;
    bool any_option = false;
};

struct ParsedRequest {
    Opcode opcode = Opcode::kRrq;
    std::string_view filename;
    std::string_view mode;
    TransferOptions opts;
};

inline bool parse_request_packet(const uint8_t* buf, size_t len, ParsedRequest& out,
                                 ErrorCode& err) noexcept {
    if (len < 6u) {
        err = ErrorCode::kIllegalOp;
        return false;
    }
    const uint16_t op = load_be16(buf);
    if (op != static_cast<uint16_t>(Opcode::kRrq) && op != static_cast<uint16_t>(Opcode::kWrq)) {
        err = ErrorCode::kIllegalOp;
        return false;
    }
    out.opcode = static_cast<Opcode>(op);

    auto next_cstr = [&](size_t& pos, std::string_view& field) noexcept -> bool {
        if (pos >= len) {
            return false;
        }
        const void* nul = std::memchr(buf + pos, 0, len - pos);
        if (nul == nullptr) {
            return false;
        }
        const size_t end = static_cast<size_t>(static_cast<const uint8_t*>(nul) - buf);
        field = std::string_view(reinterpret_cast<const char*>(buf + pos), end - pos);
        pos = end + 1u;
        return true;
    };

    size_t pos = 2u;
    if (!next_cstr(pos, out.filename) || out.filename.empty()) {
        err = ErrorCode::kIllegalOp;
        return false;
    }
    if (!next_cstr(pos, out.mode) ||
        (!iequals_ascii(out.mode, "octet") && !iequals_ascii(out.mode, "netascii"))) {
        err = ErrorCode::kIllegalOp;
        return false;
    }

    constexpr uint32_t kOptBlksize = crc32_constexpr("blksize");
    constexpr uint32_t kOptTsize = crc32_constexpr("tsize");
    constexpr uint32_t kOptRsize = crc32_constexpr("rsize");
    constexpr uint32_t kOptWsize = crc32_constexpr("wsize");
    constexpr uint32_t kOptTimeout = crc32_constexpr("timeout");
    constexpr uint32_t kOptTimeoutMs = crc32_constexpr("timeoutms");
    constexpr uint32_t kOptSeek = crc32_constexpr("seek");
    constexpr uint32_t kOptAppend = crc32_constexpr("append");
    constexpr uint32_t kOptUnlink = crc32_constexpr("unlink");

    while (pos < len) {
        std::string_view key;
        std::string_view val;
        if (!next_cstr(pos, key) || !next_cstr(pos, val)) {
            err = ErrorCode::kBadOption;
            return false;
        }
        uint64_t num = 0;
        const uint32_t kh = crc32_lower_hw(key);
        switch (kh) {
            case kOptBlksize:
                if (iequals_ascii(key, "blksize")) {
                    if (!parse_u64(val, num) || num < kMinBlksize) {
                        err = ErrorCode::kBadOption;
                        return false;
                    }
                    out.opts.blksize = static_cast<uint16_t>(
                        std::min<uint64_t>(num, kMaxBlksize));
                    out.opts.has_blksize = true;
                    out.opts.any_option = true;
                }
                break;
            case kOptTsize:
                if (iequals_ascii(key, "tsize")) {
                    if (!parse_u64(val, num)) {
                        err = ErrorCode::kBadOption;
                        return false;
                    }
                    out.opts.tsize = num;
                    out.opts.has_tsize = true;
                    out.opts.any_option = true;
                }
                break;
            case kOptRsize:
                if (iequals_ascii(key, "rsize")) {
                    if (!parse_u64(val, num)) {
                        err = ErrorCode::kBadOption;
                        return false;
                    }
                    out.opts.rsize = num;
                    out.opts.has_rsize = true;
                    out.opts.any_option = true;
                }
                break;
            case kOptWsize:
                if (iequals_ascii(key, "wsize")) {
                    if (!parse_u64(val, num) || num < kMinWsize) {
                        err = ErrorCode::kBadOption;
                        return false;
                    }
                    out.opts.wsize = static_cast<uint16_t>(std::min<uint64_t>(num, kMaxWsize));
                    out.opts.has_wsize = true;
                    out.opts.any_option = true;
                }
                break;
            case kOptTimeout:
                if (iequals_ascii(key, "timeout")) {
                    if (!parse_u64(val, num) || num < 1u || num > 255u) {
                        err = ErrorCode::kBadOption;
                        return false;
                    }
                    out.opts.timeout_ms = static_cast<uint32_t>(
                        std::min<uint64_t>(num * 1000ull, kMaxTimeoutMs));
                    out.opts.has_timeout = true;
                    out.opts.any_option = true;
                }
                break;
            case kOptTimeoutMs:
                if (iequals_ascii(key, "timeoutms")) {
                    if (!parse_u64(val, num) || num < kMinTimeoutMs) {
                        err = ErrorCode::kBadOption;
                        return false;
                    }
                    out.opts.timeout_ms = static_cast<uint32_t>(
                        std::min<uint64_t>(num, kMaxTimeoutMs));
                    out.opts.has_timeoutms = true;
                    out.opts.any_option = true;
                }
                break;
            case kOptSeek:
                if (iequals_ascii(key, "seek")) {
                    if (!parse_u64(val, num)) {
                        err = ErrorCode::kBadOption;
                        return false;
                    }
                    out.opts.seek = num;
                    out.opts.has_seek = true;
                    out.opts.any_option = true;
                }
                break;
            case kOptAppend:
                if (iequals_ascii(key, "append")) {
                    out.opts.has_append = true;
                    out.opts.any_option = true;
                }
                break;
            case kOptUnlink:
                if (iequals_ascii(key, "unlink")) {
                    out.opts.has_unlink = true;
                    out.opts.any_option = true;
                }
                break;
            default:
                // RFC 2347: unrecognized options are silently ignored.
                break;
        }
    }
    return true;
}

inline size_t build_error_packet(uint8_t* dst, ErrorCode code, std::string_view msg) noexcept {
    store_be16(dst, static_cast<uint16_t>(Opcode::kError));
    store_be16(dst + 2u, static_cast<uint16_t>(code));
    const size_t msg_len = std::min<size_t>(msg.size(), 256u);
    fast_copy(dst + 4u, msg.data(), msg_len);
    dst[4u + msg_len] = '\0';
    return 5u + msg_len;
}

inline size_t build_oack_packet(uint8_t* dst, size_t cap, const TransferOptions& opts) noexcept {
    if (cap < 4u) {
        return 0u;
    }
    store_be16(dst, static_cast<uint16_t>(Opcode::kOack));
    size_t pos = 2u;

    auto append_opt = [&](std::string_view k, uint64_t v) noexcept -> bool {
        char numbuf[32];
        const int n = std::snprintf(numbuf, sizeof(numbuf), "%llu",
                                    static_cast<unsigned long long>(v));
        if (n <= 0) {
            return false;
        }
        const size_t need = k.size() + 1u + static_cast<size_t>(n) + 1u;
        if (pos + need > cap) {
            return false;
        }
        fast_copy(dst + pos, k.data(), k.size());
        pos += k.size();
        dst[pos++] = '\0';
        fast_copy(dst + pos, numbuf, static_cast<size_t>(n));
        pos += static_cast<size_t>(n);
        dst[pos++] = '\0';
        return true;
    };

    if (opts.has_blksize) append_opt("blksize", opts.blksize);
    if (opts.has_tsize) append_opt("tsize", opts.tsize);
    if (opts.has_rsize) append_opt("rsize", opts.rsize);
    if (opts.has_wsize) append_opt("wsize", opts.wsize);
    if (opts.has_timeoutms) {
        append_opt("timeoutms", opts.timeout_ms);
    } else if (opts.has_timeout) {
        append_opt("timeout", std::max<uint32_t>(1u, opts.timeout_ms / 1000u));
    }
    if (opts.has_seek) append_opt("seek", opts.seek);
    if (opts.has_append) append_opt("append", 1u);
    if (opts.has_unlink) append_opt("unlink", 1u);
    return pos;
}

// ============================================================================
// Non-Blocking Multi-Session State Machine
// ============================================================================

enum class SessionState : uint8_t {
    kIdle = 0,
    kRrqWaitOackAck,
    kRrqSending,
    kRrqWaitFinalAck,
    kWrqReceiving,
};

struct alignas(64) Session {
    bool active = false;
    SessionState state = SessionState::kIdle;
    int sock_fd = -1;
    int file_fd = -1;
    sockaddr_qrtr peer {};

    TransferOptions opts {};
    uint64_t file_offset = 0u;
    uint64_t rrq_remaining = 0u;
    uint64_t window_base_offset = 0u;
    uint16_t window_start_block = 1u;
    uint16_t last_sent_block = 0u;
    uint16_t expected_block = 1u;
    uint16_t wrq_window_count = 0u;
    bool eof_sent = false;
    bool rrq_bounded = false;

    uint32_t retries = 0u;
    uint64_t deadline_ms = 0u;

    size_t oack_len = 0u;
    alignas(64) uint8_t oack_buf[512] {};
    alignas(64) uint8_t tx_buf[kMaxPacketSize] {};
};

struct Listener {
    int fd = -1;
    uint32_t instance_id = 0u;
    std::string_view root_path;
    sockaddr_qrtr local_addr {};
    bool published = false;
};

// Tag epoll_data.u64 to distinguish signalfd, listeners, and sessions in O(1).
enum class EpollKind : uint64_t {
    kSignal = 1ull << 60,
    kListener = 2ull << 60,
    kSession = 3ull << 60,
};

constexpr uint64_t kEpollKindMask = 0xFull << 60;
constexpr uint64_t kEpollIdxMask = ~kEpollKindMask;

class TftpServer {
  public:
    TftpServer() noexcept = default;
    ~TftpServer() noexcept { shutdown(); }

    bool init() noexcept {
        epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
        if (epoll_fd_ < 0) {
            ALOGE("epoll_create1 failed: %s", std::strerror(errno));
            return false;
        }

        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGINT);
        sigaddset(&mask, SIGTERM);
        sigaddset(&mask, SIGHUP);
        sigprocmask(SIG_BLOCK, &mask, nullptr);

        sig_fd_ = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
        if (sig_fd_ < 0) {
            ALOGE("signalfd failed: %s", std::strerror(errno));
            return false;
        }
        if (!epoll_add(sig_fd_, static_cast<uint64_t>(EpollKind::kSignal))) {
            return false;
        }

        // Bind one AF_QIPCRTR listener per known RFS instance ID.
        for (const auto& m : kInstanceMappings) {
            if (listener_count_ >= kMaxListeners) {
                break;
            }
            Listener& l = listeners_[listener_count_];
            l.instance_id = m.instance_id;
            l.root_path = m.root_path;
            l.fd = create_qrtr_socket(l.local_addr);
            if (l.fd < 0) {
                ALOGE("AF_QIPCRTR socket failed for instance %u: %s", m.instance_id,
                      std::strerror(errno));
                continue;
            }
            if (!epoll_add(l.fd, static_cast<uint64_t>(EpollKind::kListener) | listener_count_)) {
                close(l.fd);
                l.fd = -1;
                continue;
            }
            l.published = publish_qrtr_service(l.fd, l.local_addr, kQrtrServiceId, l.instance_id,
                                               true);
            ++listener_count_;
        }

        if (listener_count_ == 0u) {
            ALOGE("Failed to bind any AF_QIPCRTR listeners");
            return false;
        }

        if (!drop_privileges()) {
            ALOGE("Failed to drop privileges to vendor_rfs");
            return false;
        }

        ALOGI("tftp_server ready: %zu QRTR listeners bound on service 0x%x (uid=%u gid=%u)",
              listener_count_, kQrtrServiceId, static_cast<unsigned>(getuid()),
              static_cast<unsigned>(getgid()));
        return true;
    }

    int run() noexcept {
        constexpr int kMaxEvents = 32;
        epoll_event events[kMaxEvents];
        uint64_t next_reannounce_ms = now_ms() + 200u;

        while (!stop_) {
            const uint64_t now = now_ms();
            int timeout_ms = compute_epoll_timeout(now, next_reannounce_ms);
            const int n = epoll_wait(epoll_fd_, events, kMaxEvents, timeout_ms);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ALOGE("epoll_wait failed: %s", std::strerror(errno));
                return 1;
            }

            for (int i = 0; i < n; ++i) {
                const uint64_t tag = events[i].data.u64;
                const uint64_t kind = tag & kEpollKindMask;
                const size_t idx = static_cast<size_t>(tag & kEpollIdxMask);

                if (kind == static_cast<uint64_t>(EpollKind::kSignal)) {
                    handle_signal();
                } else if (kind == static_cast<uint64_t>(EpollKind::kListener)) {
                    if (idx < listener_count_) {
                        handle_listener_rx(listeners_[idx]);
                    }
                } else if (kind == static_cast<uint64_t>(EpollKind::kSession)) {
                    if (idx < kMaxSessions && sessions_[idx].active) {
                        handle_session_rx(sessions_[idx]);
                    }
                }
            }

            const uint64_t after = now_ms();
            sweep_session_timeouts(after);
            if (has_unpublished_listeners() && after >= next_reannounce_ms) {
                retry_unpublished_listeners();
                next_reannounce_ms = after + 250u;
            }
        }
        return 0;
    }

    void shutdown() noexcept {
        for (size_t i = 0; i < kMaxSessions; ++i) {
            if (sessions_[i].active) {
                close_session(sessions_[i]);
            }
        }
        for (size_t i = 0; i < listener_count_; ++i) {
            Listener& l = listeners_[i];
            if (l.fd >= 0) {
                if (l.published) {
                    publish_qrtr_service(l.fd, l.local_addr, kQrtrServiceId, l.instance_id, false);
                }
                close(l.fd);
                l.fd = -1;
            }
        }
        listener_count_ = 0u;
        if (sig_fd_ >= 0) {
            close(sig_fd_);
            sig_fd_ = -1;
        }
        if (epoll_fd_ >= 0) {
            close(epoll_fd_);
            epoll_fd_ = -1;
        }
    }

  private:
    bool epoll_add(int fd, uint64_t tag) noexcept {
        epoll_event ev {};
        ev.events = EPOLLIN;
        ev.data.u64 = tag;
        return epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) == 0;
    }

    bool has_unpublished_listeners() const noexcept {
        for (size_t i = 0; i < listener_count_; ++i) {
            if (listeners_[i].fd >= 0 && !listeners_[i].published) {
                return true;
            }
        }
        return false;
    }

    void retry_unpublished_listeners() noexcept {
        for (size_t i = 0; i < listener_count_; ++i) {
            Listener& l = listeners_[i];
            if (l.fd >= 0 && !l.published) {
                l.published = publish_qrtr_service(l.fd, l.local_addr, kQrtrServiceId,
                                                   l.instance_id, true);
            }
        }
    }

    int compute_epoll_timeout(uint64_t now, uint64_t next_reannounce_ms) const noexcept {
        uint64_t earliest = UINT64_MAX;
        if (has_unpublished_listeners()) {
            earliest = std::min(earliest, next_reannounce_ms);
        }
        for (size_t i = 0; i < kMaxSessions; ++i) {
            if (sessions_[i].active) {
                earliest = std::min(earliest, sessions_[i].deadline_ms);
            }
        }
        if (earliest == UINT64_MAX) {
            return -1;
        }
        if (earliest <= now) {
            return 0;
        }
        const uint64_t delta = earliest - now;
        return static_cast<int>(std::min<uint64_t>(delta, 30000ull));
    }

    void handle_signal() noexcept {
        signalfd_siginfo info {};
        while (read(sig_fd_, &info, sizeof(info)) == static_cast<ssize_t>(sizeof(info))) {
            if (info.ssi_signo == SIGINT || info.ssi_signo == SIGTERM) {
                stop_ = true;
            }
        }
    }

    void send_error_direct(int sock_fd, const sockaddr_qrtr& peer, ErrorCode code,
                           std::string_view msg) noexcept {
        alignas(64) uint8_t pkt[300];
        const size_t n = build_error_packet(pkt, code, msg);
        (void)sendto(sock_fd, pkt, n, MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&peer),
                     sizeof(peer));
    }

    void send_ack(Session& s, uint16_t block) noexcept {
        alignas(16) uint8_t pkt[4];
        store_be16(pkt, static_cast<uint16_t>(Opcode::kAck));
        store_be16(pkt + 2u, block);
        (void)sendto(s.sock_fd, pkt, sizeof(pkt), MSG_DONTWAIT,
                     reinterpret_cast<const sockaddr*>(&s.peer), sizeof(s.peer));
    }

    void handle_listener_rx(Listener& l) noexcept {
        for (;;) {
            sockaddr_qrtr peer {};
            socklen_t peer_len = sizeof(peer);
            const ssize_t n = recvfrom(l.fd, rx_buf_, sizeof(rx_buf_), MSG_DONTWAIT,
                                       reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return;
                }
                return;
            }
            if (n == 0) {
                continue;
            }
            // Ignore QRTR control packets delivered to the service socket.
            if (peer.sq_port == QRTR_PORT_CTRL) {
                continue;
            }

            ParsedRequest req {};
            ErrorCode err = ErrorCode::kUndefined;
            if (!parse_request_packet(rx_buf_, static_cast<size_t>(n), req, err)) {
                send_error_direct(l.fd, peer, err, "Malformed TFTP request");
                continue;
            }

            start_session(l, peer, req);
        }
    }

    Session* alloc_session(size_t& out_idx) noexcept {
        for (size_t i = 0; i < kMaxSessions; ++i) {
            if (!sessions_[i].active) {
                out_idx = i;
                return &sessions_[i];
            }
        }
        return nullptr;
    }

    void start_session(const Listener& l, const sockaddr_qrtr& peer,
                       const ParsedRequest& req) noexcept {
        const bool is_write = (req.opcode == Opcode::kWrq);

        // Unlink on RRQ is illegal (matches proprietary behavior).
        if (!is_write && req.opts.has_unlink) {
            send_error_direct(l.fd, peer, ErrorCode::kIllegalOp, "unlink invalid on RRQ");
            return;
        }

        char resolved[kMaxPathLen];
        ErrorCode err = ErrorCode::kUndefined;
        if (!resolve_and_validate_path(l.root_path, req.filename, is_write, resolved,
                                       sizeof(resolved), err)) {
            send_error_direct(l.fd, peer, err, "Path denied or not found");
            return;
        }

        // Fast-path WRQ unlink: remove file, reply OACK from an ephemeral socket, done.
        if (is_write && req.opts.has_unlink) {
            sockaddr_qrtr tmp_local {};
            const int tmp_fd = create_qrtr_socket(tmp_local);
            const int reply_fd = (tmp_fd >= 0) ? tmp_fd : l.fd;
            if (unlink(resolved) < 0 && errno != ENOENT) {
                send_error_direct(reply_fd, peer, ErrorCode::kAccessViolation, "unlink failed");
            } else {
                alignas(64) uint8_t oack[256];
                const size_t olen = build_oack_packet(oack, sizeof(oack), req.opts);
                (void)sendto(reply_fd, oack, olen, MSG_DONTWAIT,
                             reinterpret_cast<const sockaddr*>(&peer), sizeof(peer));
            }
            if (tmp_fd >= 0) {
                close(tmp_fd);
            }
            return;
        }

        size_t sidx = 0;
        Session* s = alloc_session(sidx);
        if (s == nullptr) {
            send_error_direct(l.fd, peer, ErrorCode::kUndefined, "Max sessions reached");
            return;
        }

        sockaddr_qrtr local_addr {};
        const int sfd = create_qrtr_socket(local_addr);
        if (sfd < 0) {
            send_error_direct(l.fd, peer, ErrorCode::kUndefined, "Session socket failed");
            return;
        }

        int file_fd = -1;
        TransferOptions negotiated = req.opts;
        uint64_t rrq_remaining = 0u;
        bool rrq_bounded = false;

        if (!is_write) {
            file_fd = open(resolved, O_RDONLY | O_CLOEXEC);
            if (file_fd < 0) {
                const ErrorCode e = (errno == ENOENT) ? ErrorCode::kFileNotFound
                                                      : ErrorCode::kAccessViolation;
                send_error_direct(sfd, peer, e, "Open failed");
                close(sfd);
                return;
            }
            struct stat st {};
            if (fstat(file_fd, &st) < 0 || !S_ISREG(st.st_mode)) {
                send_error_direct(sfd, peer, ErrorCode::kAccessViolation, "Not a regular file");
                close(file_fd);
                close(sfd);
                return;
            }
            const uint64_t fsize = static_cast<uint64_t>(st.st_size);
            if (negotiated.has_seek && negotiated.seek > fsize) {
                send_error_direct(sfd, peer, ErrorCode::kBadOption, "seek past EOF");
                close(file_fd);
                close(sfd);
                return;
            }
            uint64_t avail = fsize - (negotiated.has_seek ? negotiated.seek : 0u);
            if (negotiated.has_rsize && negotiated.rsize < avail) {
                avail = negotiated.rsize;
                rrq_bounded = true;
            }
            rrq_remaining = avail;
            if (negotiated.has_tsize) {
                negotiated.tsize = avail;
            }
        } else {
            int flags = O_WRONLY | O_CREAT | O_CLOEXEC;
            if (negotiated.has_append) {
                flags |= O_APPEND;
            } else if (!negotiated.has_seek) {
                flags |= O_TRUNC;
            }
            file_fd = open(resolved, flags, 0660);
            if (file_fd < 0) {
                const ErrorCode e = (errno == ENOSPC) ? ErrorCode::kDiskFull
                                                      : ErrorCode::kAccessViolation;
                send_error_direct(sfd, peer, e, "Create/open failed");
                close(sfd);
                return;
            }
        }

        if (!epoll_add(sfd, static_cast<uint64_t>(EpollKind::kSession) | sidx)) {
            close(file_fd);
            close(sfd);
            return;
        }

        s->active = true;
        s->sock_fd = sfd;
        s->file_fd = file_fd;
        s->peer = peer;
        s->opts = negotiated;
        s->file_offset = negotiated.has_seek ? negotiated.seek : 0u;
        s->rrq_remaining = rrq_remaining;
        s->rrq_bounded = rrq_bounded;
        s->window_base_offset = s->file_offset;
        s->window_start_block = 1u;
        s->last_sent_block = 0u;
        s->expected_block = 1u;
        s->wrq_window_count = 0u;
        s->eof_sent = false;
        s->retries = 0u;
        s->deadline_ms = now_ms() + s->opts.timeout_ms;

        if (++active_sessions_ == 1u) {
            wakelock_.acquire();
        }

        if (!is_write) {
            if (negotiated.any_option) {
                s->oack_len = build_oack_packet(s->oack_buf, sizeof(s->oack_buf), negotiated);
                s->state = SessionState::kRrqWaitOackAck;
                (void)sendto(s->sock_fd, s->oack_buf, s->oack_len, MSG_DONTWAIT,
                             reinterpret_cast<const sockaddr*>(&s->peer), sizeof(s->peer));
            } else {
                s->state = SessionState::kRrqSending;
                send_rrq_window(*s);
            }
        } else {
            s->state = SessionState::kWrqReceiving;
            if (negotiated.any_option) {
                s->oack_len = build_oack_packet(s->oack_buf, sizeof(s->oack_buf), negotiated);
                (void)sendto(s->sock_fd, s->oack_buf, s->oack_len, MSG_DONTWAIT,
                             reinterpret_cast<const sockaddr*>(&s->peer), sizeof(s->peer));
            } else {
                s->oack_len = 0u;
                send_ack(*s, 0u);
            }
        }
    }

    void send_rrq_window(Session& s) noexcept {
        uint64_t off = s.window_base_offset;
        uint16_t blk = s.window_start_block;
        s.eof_sent = false;

        for (uint16_t i = 0; i < s.opts.wsize; ++i) {
            size_t to_read = s.opts.blksize;
            if (s.rrq_bounded) {
                const uint64_t consumed = off - (s.opts.has_seek ? s.opts.seek : 0u);
                if (consumed >= s.rrq_remaining) {
                    to_read = 0u;
                } else {
                    const uint64_t left = s.rrq_remaining - consumed;
                    if (left < to_read) {
                        to_read = static_cast<size_t>(left);
                    }
                }
            }

            ssize_t got = 0;
            if (to_read > 0u) {
                got = pread(s.file_fd, s.tx_buf + kHeaderSize, to_read, static_cast<off_t>(off));
                if (got < 0) {
                    send_error_direct(s.sock_fd, s.peer, ErrorCode::kAccessViolation,
                                      "Read error");
                    close_session(s);
                    return;
                }
            }

            store_be16(s.tx_buf, static_cast<uint16_t>(Opcode::kData));
            store_be16(s.tx_buf + 2u, blk);
            (void)sendto(s.sock_fd, s.tx_buf, kHeaderSize + static_cast<size_t>(got), MSG_DONTWAIT,
                         reinterpret_cast<const sockaddr*>(&s.peer), sizeof(s.peer));

            s.last_sent_block = blk;
            off += static_cast<uint64_t>(got);

            if (static_cast<size_t>(got) < s.opts.blksize) {
                s.eof_sent = true;
                s.state = SessionState::kRrqWaitFinalAck;
                break;
            }
            blk = static_cast<uint16_t>(blk + 1u);
        }

        s.file_offset = off;
        s.deadline_ms = now_ms() + s.opts.timeout_ms;
    }

    void handle_session_rx(Session& s) noexcept {
        for (;;) {
            if (!s.active) {
                return;
            }
            sockaddr_qrtr peer {};
            socklen_t peer_len = sizeof(peer);
            const ssize_t n = recvfrom(s.sock_fd, rx_buf_, sizeof(rx_buf_), MSG_DONTWAIT,
                                       reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return;
                }
                close_session(s);
                return;
            }
            if (n < 4) {
                continue;
            }
            if (peer.sq_node != s.peer.sq_node || peer.sq_port != s.peer.sq_port) {
                send_error_direct(s.sock_fd, peer, ErrorCode::kUnknownTid, "Unknown TID");
                continue;
            }

            const Opcode op = static_cast<Opcode>(load_be16(rx_buf_));
            if (op == Opcode::kError) {
                close_session(s);
                return;
            }

            if (s.state == SessionState::kRrqWaitOackAck) {
                if (op == Opcode::kAck && load_be16(rx_buf_ + 2u) == 0u) {
                    s.retries = 0u;
                    s.state = SessionState::kRrqSending;
                    send_rrq_window(s);
                }
            } else if (s.state == SessionState::kRrqSending ||
                       s.state == SessionState::kRrqWaitFinalAck) {
                if (op != Opcode::kAck) {
                    send_error_direct(s.sock_fd, s.peer, ErrorCode::kIllegalOp, "Expected ACK");
                    close_session(s);
                    return;
                }
                const uint16_t ack_blk = load_be16(rx_buf_ + 2u);
                if (ack_blk == s.last_sent_block) {
                    if (s.eof_sent) {
                        close_session(s);
                        return;
                    }
                    s.retries = 0u;
                    s.window_base_offset = s.file_offset;
                    s.window_start_block = static_cast<uint16_t>(ack_blk + 1u);
                    send_rrq_window(s);
                } else {
                    // Partial window ACK: advance window_base_offset for acknowledged blocks.
                    const uint16_t delta = static_cast<uint16_t>(ack_blk - s.window_start_block);
                    const uint16_t sent_span =
                        static_cast<uint16_t>(s.last_sent_block - s.window_start_block);
                    if (delta < sent_span) {
                        s.retries = 0u;
                        const uint64_t acked_blocks = static_cast<uint64_t>(delta) + 1u;
                        s.window_base_offset += acked_blocks * s.opts.blksize;
                        s.window_start_block = static_cast<uint16_t>(ack_blk + 1u);
                        s.state = SessionState::kRrqSending;
                        send_rrq_window(s);
                    }
                }
            } else if (s.state == SessionState::kWrqReceiving) {
                if (op != Opcode::kData) {
                    send_error_direct(s.sock_fd, s.peer, ErrorCode::kIllegalOp, "Expected DATA");
                    close_session(s);
                    return;
                }
                const uint16_t blk = load_be16(rx_buf_ + 2u);
                const size_t payload_len = static_cast<size_t>(n) - kHeaderSize;
                if (payload_len > s.opts.blksize) {
                    send_error_direct(s.sock_fd, s.peer, ErrorCode::kIllegalOp, "Block too large");
                    close_session(s);
                    return;
                }

                if (blk == s.expected_block) {
                    if (payload_len > 0u) {
                        ssize_t written = 0;
                        if (s.opts.has_append) {
                            written = write(s.file_fd, rx_buf_ + kHeaderSize, payload_len);
                        } else {
                            written = pwrite(s.file_fd, rx_buf_ + kHeaderSize, payload_len,
                                             static_cast<off_t>(s.file_offset));
                        }
                        if (written != static_cast<ssize_t>(payload_len)) {
                            const ErrorCode e = (errno == ENOSPC) ? ErrorCode::kDiskFull
                                                                  : ErrorCode::kAccessViolation;
                            send_error_direct(s.sock_fd, s.peer, e, "Write failed");
                            close_session(s);
                            return;
                        }
                        s.file_offset += payload_len;
                    }

                    s.retries = 0u;
                    s.expected_block = static_cast<uint16_t>(s.expected_block + 1u);
                    ++s.wrq_window_count;
                    s.deadline_ms = now_ms() + s.opts.timeout_ms;

                    const bool is_final = (payload_len < s.opts.blksize);
                    if (is_final || s.wrq_window_count >= s.opts.wsize) {
                        if (is_final) {
                            (void)fdatasync(s.file_fd);
                        }
                        send_ack(s, blk);
                        s.wrq_window_count = 0u;
                    }
                    if (is_final) {
                        close_session(s);
                        return;
                    }
                } else if (blk == static_cast<uint16_t>(s.expected_block - 1u)) {
                    // Duplicate previous DATA block: re-ACK without rewriting.
                    send_ack(s, blk);
                    s.deadline_ms = now_ms() + s.opts.timeout_ms;
                }
            }
        }
    }

    void sweep_session_timeouts(uint64_t now) noexcept {
        for (size_t i = 0; i < kMaxSessions; ++i) {
            Session& s = sessions_[i];
            if (!s.active || now < s.deadline_ms) {
                continue;
            }
            if (++s.retries > kMaxRetries) {
                send_error_direct(s.sock_fd, s.peer, ErrorCode::kUndefined, "Transfer timed out");
                close_session(s);
                continue;
            }

            if (s.state == SessionState::kRrqWaitOackAck) {
                (void)sendto(s.sock_fd, s.oack_buf, s.oack_len, MSG_DONTWAIT,
                             reinterpret_cast<const sockaddr*>(&s.peer), sizeof(s.peer));
                s.deadline_ms = now + s.opts.timeout_ms;
            } else if (s.state == SessionState::kRrqSending ||
                       s.state == SessionState::kRrqWaitFinalAck) {
                send_rrq_window(s);
            } else if (s.state == SessionState::kWrqReceiving) {
                if (s.expected_block == 1u && s.oack_len > 0u) {
                    (void)sendto(s.sock_fd, s.oack_buf, s.oack_len, MSG_DONTWAIT,
                                 reinterpret_cast<const sockaddr*>(&s.peer), sizeof(s.peer));
                } else {
                    send_ack(s, static_cast<uint16_t>(s.expected_block - 1u));
                }
                s.wrq_window_count = 0u;
                s.deadline_ms = now + s.opts.timeout_ms;
            }
        }
    }

    void close_session(Session& s) noexcept {
        if (!s.active) {
            return;
        }
        if (s.sock_fd >= 0) {
            epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, s.sock_fd, nullptr);
            close(s.sock_fd);
            s.sock_fd = -1;
        }
        if (s.file_fd >= 0) {
            close(s.file_fd);
            s.file_fd = -1;
        }
        s.active = false;
        s.state = SessionState::kIdle;
        if (active_sessions_ > 0u && --active_sessions_ == 0u) {
            wakelock_.release();
        }
    }

    int epoll_fd_ = -1;
    int sig_fd_ = -1;
    bool stop_ = false;
    size_t listener_count_ = 0u;
    size_t active_sessions_ = 0u;
    WakelockManager wakelock_ {};
    std::array<Listener, kMaxListeners> listeners_ {};
    std::array<Session, kMaxSessions> sessions_ {};
    alignas(64) uint8_t rx_buf_[kMaxPacketSize] {};
};

}  // namespace yasvara::tftp

int main() {
    umask(0007);
    yasvara::tftp::TftpServer server;
    if (!server.init()) {
        return 1;
    }
    return server.run();
}
