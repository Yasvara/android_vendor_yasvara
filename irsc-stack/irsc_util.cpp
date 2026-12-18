// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Clean-room C++20 OSS replacement for Qualcomm irsc_util.
// Parses /vendor/etc/sec_config with zero heap allocations and submits
// deduplicated IPC Router security rules via AF_MSM_IPC ioctl, exiting
// gracefully on pure-QRTR kernels where AF_MSM_IPC is absent.

#define LOG_TAG "irsc_util"

#include <android/log.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#endif

namespace {

// Legacy Qualcomm MSM IPC Router address family (net/msm_ipc.h).
constexpr int kAfMsmIpc = 27;

// IPC_ROUTER_IOCTL_CONFIG_SEC_RULES = _IOR(0xC3, 5, struct ConfigSecRulesHeader)
// Direction: _IOC_READ (2), Size: 16 bytes (0x10), Magic: 0xC3, Nr: 5.
constexpr unsigned long kIpcRouterIoctlConfigSecRules = 0x8010C305UL;

// Maximum client GIDs per security rule (matches 1036-byte entry stride).
constexpr uint32_t kMaxGroupsPerRule = 256;

// Maximum config file size accepted for mmap (4 MiB safety ceiling).
constexpr size_t kMaxConfigBytes = 4U * 1024U * 1024U;

// Open-addressed deduplication table capacity (power of two).
constexpr size_t kDedupeTableCapacity = 2048;
constexpr size_t kDedupeTableMask = kDedupeTableCapacity - 1;
constexpr size_t kDedupeMaxLoad = (kDedupeTableCapacity * 3) / 4;

struct ConfigSecRulesHeader {
    uint32_t num_group_info;
    uint32_t service_id;
    uint32_t instance_id;
    uint32_t reserved;
};

static_assert(sizeof(ConfigSecRulesHeader) == 16,
              "ConfigSecRulesHeader must match 16-byte kernel ioctl ABI");

struct ConfigSecRulesPayload {
    ConfigSecRulesHeader header;
    uint32_t group_id[kMaxGroupsPerRule];
};

static_assert(offsetof(ConfigSecRulesPayload, group_id) == 16,
              "group_id flexible array must start at byte offset 0x10");

class ScopedFd {
  public:
    explicit ScopedFd(int fd) noexcept : fd_(fd) {}
    ~ScopedFd() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

  private:
    int fd_;
};

class MappedFile {
  public:
    MappedFile() noexcept = default;
    ~MappedFile() noexcept { reset(); }

    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    bool open(const char* path) noexcept {
        reset();
        ScopedFd fd(::open(path, O_RDONLY | O_CLOEXEC));
        if (!fd.valid()) {
            return false;
        }

        struct stat st {};
        if (::fstat(fd.get(), &st) != 0) {
            return false;
        }
        if (st.st_size <= 0) {
            // Valid empty file.
            size_ = 0;
            return true;
        }
        if (static_cast<uint64_t>(st.st_size) > kMaxConfigBytes) {
            errno = EFBIG;
            return false;
        }

        const size_t len = static_cast<size_t>(st.st_size);
        void* addr = ::mmap(nullptr, len, PROT_READ, MAP_PRIVATE, fd.get(), 0);
        if (addr == MAP_FAILED) {
            return false;
        }
        data_ = static_cast<const char*>(addr);
        size_ = len;
        return true;
    }

    [[nodiscard]] std::string_view view() const noexcept {
        return data_ ? std::string_view(data_, size_) : std::string_view{};
    }

  private:
    void reset() noexcept {
        if (data_ != nullptr) {
            ::munmap(const_cast<char*>(data_), size_);
            data_ = nullptr;
            size_ = 0;
        }
    }

    const char* data_ = nullptr;
    size_t size_ = 0;
};

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
[[nodiscard]] inline uint32_t crc32c_u64(uint32_t crc, uint64_t val) noexcept {
    return __crc32cd(crc, val);
}

[[nodiscard]] inline uint32_t crc32c_u32(uint32_t crc, uint32_t val) noexcept {
    return __crc32cw(crc, val);
}
#else
[[nodiscard]] inline uint32_t crc32c_u32(uint32_t crc, uint32_t val) noexcept {
    constexpr uint32_t kCastagnoliPoly = 0x82F63B78U;
    crc ^= val;
    for (int i = 0; i < 32; ++i) {
        const uint32_t mask = -(crc & 1U);
        crc = (crc >> 1) ^ (kCastagnoliPoly & mask);
    }
    return crc;
}

[[nodiscard]] inline uint32_t crc32c_u64(uint32_t crc, uint64_t val) noexcept {
    crc = crc32c_u32(crc, static_cast<uint32_t>(val));
    return crc32c_u32(crc, static_cast<uint32_t>(val >> 32));
}
#endif

// Dual-seed 64-bit hardware CRC32C fingerprint for a parsed security rule.
[[nodiscard]] uint64_t hash_rule(const ConfigSecRulesPayload& rule) noexcept {
    uint32_t h1 = 0xFFFFFFFFU;
    uint32_t h2 = 0x9E3779B9U;

    const uint64_t svc_inst =
        static_cast<uint64_t>(rule.header.service_id) |
        (static_cast<uint64_t>(rule.header.instance_id) << 32);
    h1 = crc32c_u64(h1, svc_inst);
    h2 = crc32c_u64(h2, svc_inst ^ 0xA5A5A5A55A5A5A5AULL);

    const uint32_t count = rule.header.num_group_info;
    h1 = crc32c_u32(h1, count);
    h2 = crc32c_u32(h2, count);

    uint32_t i = 0;
    for (; i + 1 < count; i += 2) {
        const uint64_t pair =
            static_cast<uint64_t>(rule.group_id[i]) |
            (static_cast<uint64_t>(rule.group_id[i + 1]) << 32);
        h1 = crc32c_u64(h1, pair);
        h2 = crc32c_u64(h2, pair);
    }
    if (i < count) {
        h1 = crc32c_u32(h1, rule.group_id[i]);
        h2 = crc32c_u32(h2, rule.group_id[i]);
    }

    const uint64_t fp = (static_cast<uint64_t>(~h1) << 32) | static_cast<uint64_t>(~h2);
    return fp == 0 ? 1ULL : fp;  // 0 is reserved for empty table slots.
}

class RuleDedupeSet {
  public:
    // Returns true if fingerprint was newly inserted (or table is saturated).
    [[nodiscard]] bool insert_unique(uint64_t fp) noexcept {
        size_t idx = static_cast<size_t>(fp ^ (fp >> 32)) & kDedupeTableMask;
        for (size_t probe = 0; probe < kDedupeTableCapacity; ++probe) {
            const uint64_t slot = slots_[idx];
            if (slot == fp) {
                return false;
            }
            if (slot == 0) {
                if (count_ < kDedupeMaxLoad) {
                    slots_[idx] = fp;
                    ++count_;
                }
                return true;
            }
            idx = (idx + 1) & kDedupeTableMask;
        }
        return true;
    }

  private:
    uint64_t slots_[kDedupeTableCapacity]{};
    size_t count_ = 0;
};

[[nodiscard]] constexpr bool is_ascii_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

[[nodiscard]] std::string_view trim_view(std::string_view sv) noexcept {
    while (!sv.empty() && is_ascii_space(sv.front())) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && is_ascii_space(sv.back())) {
        sv.remove_suffix(1);
    }
    return sv;
}

[[nodiscard]] bool is_ignorable_line(std::string_view line) noexcept {
    return line.empty() || line.starts_with("/*") || line.starts_with("//") ||
           line.starts_with('#');
}

[[nodiscard]] bool parse_u32(std::string_view token, uint32_t& out) noexcept {
    if (token.empty()) {
        return false;
    }
    uint32_t value = 0;
    for (char c : token) {
        if (c < '0' || c > '9') {
            return false;
        }
        const uint32_t digit = static_cast<uint32_t>(c - '0');
        if (value > (std::numeric_limits<uint32_t>::max() - digit) / 10U) {
            return false;
        }
        value = value * 10U + digit;
    }
    out = value;
    return true;
}

// Parses "<service_id>:<instance_id>:<gid_0>[:<gid_1>...]" with zero allocations.
[[nodiscard]] bool parse_rule_line(std::string_view line,
                                   ConfigSecRulesPayload& out) noexcept {
    out.header.num_group_info = 0;
    out.header.service_id = 0;
    out.header.instance_id = 0;
    out.header.reserved = 0;

    uint32_t field_idx = 0;
    size_t pos = 0;
    while (pos <= line.size()) {
        const size_t colon = line.find(':', pos);
        const std::string_view token =
            (colon == std::string_view::npos) ? line.substr(pos)
                                              : line.substr(pos, colon - pos);

        uint32_t val = 0;
        if (!parse_u32(token, val)) {
            return false;
        }

        if (field_idx == 0) {
            out.header.service_id = val;
        } else if (field_idx == 1) {
            out.header.instance_id = val;
        } else {
            const uint32_t group_idx = field_idx - 2;
            if (group_idx >= kMaxGroupsPerRule) {
                return false;
            }
            out.group_id[group_idx] = val;
            out.header.num_group_info = group_idx + 1;
        }

        ++field_idx;
        if (colon == std::string_view::npos) {
            break;
        }
        pos = colon + 1;
    }

    return out.header.num_group_info > 0;
}

int submit_default_rule(int sock_fd) noexcept {
    ConfigSecRulesPayload empty_rule{};
    if (::ioctl(sock_fd, kIpcRouterIoctlConfigSecRules, &empty_rule) < 0) {
        __android_log_print(ANDROID_LOG_INFO, LOG_TAG,
                            "Absent/Invalid config,Default rules apply (ioctl errno=%d)",
                            errno);
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argv[1] == nullptr || argv[1][0] == '\0') {
        __android_log_print(ANDROID_LOG_ERROR, LOG_TAG,
                            "Usage: IRSC Tool Mandatory File Name required");
        return -1;
    }

    __android_log_print(ANDROID_LOG_INFO, LOG_TAG, "Starting irsc tool");

    ScopedFd sock(::socket(kAfMsmIpc, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (!sock.valid()) {
        const int err = errno;
        if (err == EAFNOSUPPORT || err == EPROTONOSUPPORT || err == ENOSYS) {
            __android_log_print(ANDROID_LOG_INFO, LOG_TAG,
                                "AF_MSM_IPC unavailable (pure QRTR kernel); skipping sec_config");
            return 0;
        }
        __android_log_print(ANDROID_LOG_ERROR, LOG_TAG,
                            "Failed to open AF_MSM_IPC socket: %s (%d)",
                            std::strerror(err), err);
        return -1;
    }

    MappedFile config_file;
    if (!config_file.open(argv[1])) {
        __android_log_print(ANDROID_LOG_ERROR, LOG_TAG,
                            "Failed to open file:%s (%s)", argv[1],
                            std::strerror(errno));
        return submit_default_rule(sock.get());
    }

    RuleDedupeSet dedupe;
    ConfigSecRulesPayload rule{};
    uint32_t submitted = 0;
    uint32_t skipped_dups = 0;

    const std::string_view content = config_file.view();
    size_t offset = 0;
    while (offset < content.size()) {
        const size_t nl = content.find('\n', offset);
        const std::string_view raw_line =
            (nl == std::string_view::npos) ? content.substr(offset)
                                           : content.substr(offset, nl - offset);
        offset = (nl == std::string_view::npos) ? content.size() : nl + 1;

        const std::string_view line = trim_view(raw_line);
        if (is_ignorable_line(line)) {
            continue;
        }

        if (!parse_rule_line(line, rule)) {
            __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                "file_parser Invalid Format - '%.*s'",
                                static_cast<int>(line.size()), line.data());
            continue;
        }

        const uint64_t fp = hash_rule(rule);
        if (!dedupe.insert_unique(fp)) {
            ++skipped_dups;
            continue;
        }

        if (::ioctl(sock.get(), kIpcRouterIoctlConfigSecRules, &rule) < 0) {
            __android_log_print(ANDROID_LOG_ERROR, LOG_TAG,
                                "irsc_feed_config: Security config ioctl failed (%s)",
                                std::strerror(errno));
            return -1;
        }
        ++submitted;
    }

    if (submitted == 0) {
        return submit_default_rule(sock.get());
    }

    __android_log_print(ANDROID_LOG_INFO, LOG_TAG,
                        "Ending irsc tool (submitted=%u, deduplicated=%u)",
                        submitted, skipped_dups);
    return 0;
}
