// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Clean-room C++20 OSS Protection Domain Mapper (pd-mapper) for Yasvara OS.
// - Zero libqmi_* / libjson / libcutils dependencies (links only liblog).
// - Streaming zero-heap-allocation JSON parser for firmware `.jsn` PD maps.
// - Direct AF_QIPCRTR QMI SERVREG_LOC server (service 0x40, v1, inst 1).
// - ARMv9.2 optimizations: alignas(64) tables, HW __crc32cd lookup, prfm prefetch.

#include <android/log.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/qrtr.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>

#if defined(__aarch64__)
#include <arm_acle.h>
#endif

namespace yasvara::pdm {

namespace {

constexpr const char* kLogTag = "pd-mapper";

#define PDM_LOGI(fmt, ...) \
    __android_log_print(ANDROID_LOG_INFO, kLogTag, fmt, ##__VA_ARGS__)
#define PDM_LOGW(fmt, ...) \
    __android_log_print(ANDROID_LOG_WARN, kLogTag, fmt, ##__VA_ARGS__)
#define PDM_LOGE(fmt, ...) \
    __android_log_print(ANDROID_LOG_ERROR, kLogTag, fmt, ##__VA_ARGS__)

// AF_QIPCRTR may not be defined in older NDK sysroots even when linux/qrtr.h is present.
#ifndef AF_QIPCRTR
constexpr int kAfQipcrtr = 42;
#else
constexpr int kAfQipcrtr = AF_QIPCRTR;
#endif

// QMI SERVREG_LOC v01 wire protocol constants (verified against SM8735 kernel pdr_internal.h).
constexpr uint32_t kServregLocServiceId = 0x40u;  // SERVREG_LOCATOR_SERVICE (64)
constexpr uint32_t kServregLocVersion = 1u;
constexpr uint32_t kServregLocInstance = 1u;
constexpr uint32_t kServregLocQrtrInstance = (kServregLocInstance << 8) | kServregLocVersion;

constexpr uint8_t kQmiTypeReq = 0x00u;
constexpr uint8_t kQmiTypeResp = 0x02u;

constexpr uint16_t kMsgIndRegisterReq = 0x0020u;
constexpr uint16_t kMsgGetDomainListReq = 0x0021u;
constexpr uint16_t kMsgPfrReqLegacy = 0x0023u;
constexpr uint16_t kMsgPfrReq = 0x0024u;

constexpr uint16_t kQmiResultSuccess = 0x0000u;
constexpr uint16_t kQmiResultFailure = 0x0001u;

constexpr uint16_t kQmiErrNone = 0x0000u;
constexpr uint16_t kQmiErrMalformedMsg = 0x0001u;
constexpr uint16_t kQmiErrInvalidIndex = 0x0029u;   // 41
constexpr uint16_t kQmiErrInvalidArg = 0x0030u;     // 48
constexpr uint16_t kQmiErrNotSupported = 0x0047u;   // 71

constexpr uint8_t kTlvRespResult = 0x02u;
constexpr uint8_t kTlvServiceName = 0x01u;
constexpr uint8_t kTlvPfrReason = 0x02u;
constexpr uint8_t kTlvDomainOffset = 0x10u;
constexpr uint8_t kTlvTotalDomains = 0x10u;
constexpr uint8_t kTlvDbRevCount = 0x11u;
constexpr uint8_t kTlvDomainList = 0x12u;

constexpr size_t kQmiHeaderSize = 7u;
constexpr size_t kTlvHeaderSize = 3u;
constexpr size_t kMaxNameLen = 64u;
constexpr size_t kMaxReasonLen = 256u;
constexpr size_t kMaxDomainsPerResp = 32u;  // SERVREG_DOMAIN_LIST_LENGTH
constexpr size_t kMaxRxBuf = 4096u;
constexpr size_t kMaxTxBuf = 4096u;

// Table capacities (power-of-two service hash table for branchless masking).
constexpr uint32_t kServiceTableCap = 512u;
constexpr uint32_t kServiceTableMask = kServiceTableCap - 1u;
constexpr uint32_t kMaxDomainEntries = 2048u;
constexpr uint32_t kInvalidIndex = 0xFFFFFFFFu;

// Firmware `.jsn` search paths (matches proprietary pd-mapper + /odm/firmware + /vendor/modem_firmware/image).
constexpr std::array<const char*, 8> kFirmwareSearchDirs = {
    "/vendor/modem_firmware/image",
    "/vendor/firmware_mnt/image",
    "/vendor/firmware_mnt/image/sdx55m",
    "/vendor/firmware_mnt/image/sdx60m",
    "/vendor/firmware_mnt/image/sdx65m",
    "/vendor/firmware/image",
    "/vendor/firmware",
    "/odm/firmware",
};

volatile sig_atomic_t gShutdownRequested = 0;

void handleSignal(int /*sig*/) {
    gShutdownRequested = 1;
}

// ---------------------------------------------------------------------------
// ARMv9.2 Hardware Primitives: CRC32C Hashing & Cache-Line Prefetch
// ---------------------------------------------------------------------------

[[gnu::always_inline]] inline void prefetchRead(const void* addr) noexcept {
#if defined(__aarch64__)
    asm volatile("prfm pldl1keep, [%0]" :: "r"(addr));
#else
    __builtin_prefetch(addr, 0, 3);
#endif
}

#if defined(__aarch64__)
[[gnu::target("+crc")]] uint32_t crc32cServiceName(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    const auto* p = reinterpret_cast<const uint8_t*>(sv.data());
    size_t len = sv.size();

    while (len >= 8u) {
        uint64_t chunk = 0;
        std::memcpy(&chunk, p, sizeof(chunk));
        crc = __crc32cd(crc, chunk);
        p += 8u;
        len -= 8u;
    }
    if (len >= 4u) {
        uint32_t chunk = 0;
        std::memcpy(&chunk, p, sizeof(chunk));
        crc = __crc32cw(crc, chunk);
        p += 4u;
        len -= 4u;
    }
    if (len >= 2u) {
        uint16_t chunk = 0;
        std::memcpy(&chunk, p, sizeof(chunk));
        crc = __crc32ch(crc, chunk);
        p += 2u;
        len -= 2u;
    }
    if (len == 1u) {
        crc = __crc32cb(crc, *p);
    }
    return ~crc;
}
#else
uint32_t crc32cServiceName(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (unsigned char c : sv) {
        crc ^= c;
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0x82F63B78u & -(crc & 1u));
        }
    }
    return ~crc;
}
#endif

// ---------------------------------------------------------------------------
// Cache-Line Aligned Protection Domain Registry (Zero Heap Allocation)
// ---------------------------------------------------------------------------

struct alignas(64) DomainEntry {
    char domain_name[kMaxNameLen + 1];
    uint8_t domain_name_len;
    uint8_t service_data_valid;
    uint16_t reserved;
    uint32_t instance_id;
    uint32_t service_data;
    uint32_t next_idx;
};
static_assert(alignof(DomainEntry) == 64);

struct alignas(64) ServiceBucket {
    char service_name[kMaxNameLen + 1];
    uint8_t name_len;
    uint8_t occupied;
    uint16_t domain_count;
    uint32_t hash;
    uint32_t head_idx;
    uint32_t tail_idx;
};
static_assert(alignof(ServiceBucket) == 64);

class alignas(64) DomainRegistry {
public:
    DomainRegistry() noexcept { clear(); }

    void clear() noexcept {
        std::memset(buckets_, 0, sizeof(buckets_));
        domain_count_ = 0;
        service_count_ = 0;
        files_parsed_ = 0;
        db_rev_count_ = 1;
    }

    bool addMapping(std::string_view service_name,
                    std::string_view domain_name,
                    uint32_t instance_id,
                    uint8_t service_data_valid,
                    uint32_t service_data) noexcept {
        if (service_name.empty() || service_name.size() > kMaxNameLen ||
            domain_name.empty() || domain_name.size() > kMaxNameLen) {
            return false;
        }

        const uint32_t h = crc32cServiceName(service_name);
        uint32_t slot = h & kServiceTableMask;

        for (uint32_t probe = 0; probe < kServiceTableCap; ++probe) {
            prefetchRead(&buckets_[(slot + 1u) & kServiceTableMask]);
            ServiceBucket& b = buckets_[slot];

            if (!b.occupied) {
                b.occupied = 1;
                b.hash = h;
                b.name_len = static_cast<uint8_t>(service_name.size());
                std::memcpy(b.service_name, service_name.data(), service_name.size());
                b.service_name[service_name.size()] = '\0';
                b.domain_count = 0;
                b.head_idx = kInvalidIndex;
                b.tail_idx = kInvalidIndex;
                ++service_count_;
                return appendDomain(b, domain_name, instance_id, service_data_valid, service_data);
            }

            if (b.hash == h && b.name_len == service_name.size() &&
                std::memcmp(b.service_name, service_name.data(), service_name.size()) == 0) {
                return appendDomain(b, domain_name, instance_id, service_data_valid, service_data);
            }

            slot = (slot + 1u) & kServiceTableMask;
        }

        PDM_LOGW("Service hash table full (%u services)", service_count_);
        return false;
    }

    const ServiceBucket* findService(std::string_view service_name) const noexcept {
        if (service_name.empty() || service_name.size() > kMaxNameLen) {
            return nullptr;
        }

        const uint32_t h = crc32cServiceName(service_name);
        uint32_t slot = h & kServiceTableMask;
        prefetchRead(&buckets_[slot]);

        for (uint32_t probe = 0; probe < kServiceTableCap; ++probe) {
            prefetchRead(&buckets_[(slot + 1u) & kServiceTableMask]);
            const ServiceBucket& b = buckets_[slot];
            if (!b.occupied) {
                return nullptr;
            }
            if (b.hash == h && b.name_len == service_name.size() &&
                std::memcmp(b.service_name, service_name.data(), service_name.size()) == 0) {
                if (b.head_idx != kInvalidIndex) {
                    prefetchRead(&domains_[b.head_idx]);
                }
                return &b;
            }
            slot = (slot + 1u) & kServiceTableMask;
        }
        return nullptr;
    }

    const DomainEntry& entryAt(uint32_t idx) const noexcept { return domains_[idx]; }
    void prefetchEntry(uint32_t idx) const noexcept {
        if (idx != kInvalidIndex) {
            prefetchRead(&domains_[idx]);
        }
    }

    uint16_t dbRevCount() const noexcept { return db_rev_count_; }
    uint32_t serviceCount() const noexcept { return service_count_; }
    uint32_t domainCount() const noexcept { return domain_count_; }
    uint32_t filesParsed() const noexcept { return files_parsed_; }
    void incrementFilesParsed() noexcept { ++files_parsed_; }

private:
    bool appendDomain(ServiceBucket& bucket,
                      std::string_view domain_name,
                      uint32_t instance_id,
                      uint8_t service_data_valid,
                      uint32_t service_data) noexcept {
        // Deduplicate identical (domain_name, instance_id) within the same service.
        for (uint32_t idx = bucket.head_idx; idx != kInvalidIndex;) {
            const DomainEntry& cur = domains_[idx];
            if (cur.next_idx != kInvalidIndex) {
                prefetchRead(&domains_[cur.next_idx]);
            }
            if (cur.instance_id == instance_id &&
                cur.domain_name_len == domain_name.size() &&
                std::memcmp(cur.domain_name, domain_name.data(), domain_name.size()) == 0) {
                return true;
            }
            idx = cur.next_idx;
        }

        if (domain_count_ >= kMaxDomainEntries) {
            PDM_LOGW("Domain entry pool full (%u entries)", domain_count_);
            return false;
        }

        const uint32_t new_idx = domain_count_++;
        DomainEntry& e = domains_[new_idx];
        std::memcpy(e.domain_name, domain_name.data(), domain_name.size());
        e.domain_name[domain_name.size()] = '\0';
        e.domain_name_len = static_cast<uint8_t>(domain_name.size());
        e.service_data_valid = service_data_valid;
        e.reserved = 0;
        e.instance_id = instance_id;
        e.service_data = service_data;
        e.next_idx = kInvalidIndex;

        if (bucket.head_idx == kInvalidIndex) {
            bucket.head_idx = new_idx;
            bucket.tail_idx = new_idx;
        } else {
            domains_[bucket.tail_idx].next_idx = new_idx;
            bucket.tail_idx = new_idx;
        }
        ++bucket.domain_count;
        return true;
    }

    alignas(64) ServiceBucket buckets_[kServiceTableCap];
    alignas(64) DomainEntry domains_[kMaxDomainEntries];
    uint32_t domain_count_ = 0;
    uint32_t service_count_ = 0;
    uint32_t files_parsed_ = 0;
    uint16_t db_rev_count_ = 1;
};

// ---------------------------------------------------------------------------
// Zero-Dependency Streaming JSON Parser for Firmware `.jsn` Files
// ---------------------------------------------------------------------------

class StreamingJsonReader {
public:
    explicit StreamingJsonReader(int fd) noexcept : fd_(fd) {}

    int peek() noexcept {
        if (pos_ >= len_ && !refill()) {
            return -1;
        }
        return static_cast<unsigned char>(buf_[pos_]);
    }

    int get() noexcept {
        int c = peek();
        if (c >= 0) {
            ++pos_;
        }
        return c;
    }

    void skipWs() noexcept {
        for (;;) {
            int c = peek();
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool consumeChar(char expected) noexcept {
        skipWs();
        if (peek() == static_cast<unsigned char>(expected)) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool parseString(char* out, size_t out_cap, size_t* out_len = nullptr) noexcept {
        skipWs();
        if (get() != '"') {
            return false;
        }

        size_t n = 0;
        for (;;) {
            int c = get();
            if (c < 0) {
                return false;
            }
            if (c == '"') {
                if (out_cap > 0) {
                    out[n < out_cap ? n : out_cap - 1u] = '\0';
                }
                if (out_len != nullptr) {
                    *out_len = (out_cap > 0 && n >= out_cap) ? (out_cap - 1u) : n;
                }
                return true;
            }
            if (c == '\\') {
                int esc = get();
                if (esc < 0) {
                    return false;
                }
                switch (esc) {
                    case '"':  c = '"';  break;
                    case '\\': c = '\\'; break;
                    case '/':  c = '/';  break;
                    case 'b':  c = '\b'; break;
                    case 'f':  c = '\f'; break;
                    case 'n':  c = '\n'; break;
                    case 'r':  c = '\r'; break;
                    case 't':  c = '\t'; break;
                    case 'u': {
                        // Consume 4 hex digits; emit ASCII subset or '?' for non-ASCII.
                        uint32_t cp = 0;
                        for (int i = 0; i < 4; ++i) {
                            int h = get();
                            if (h < 0) return false;
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(10 + h - 'a');
                            else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(10 + h - 'A');
                            else return false;
                        }
                        c = (cp <= 0x7Fu) ? static_cast<int>(cp) : '?';
                        break;
                    }
                    default:
                        return false;
                }
            }
            if (out_cap > 0 && n + 1u < out_cap) {
                out[n++] = static_cast<char>(c);
            } else {
                ++n;
            }
        }
    }

    bool parseUint32(uint32_t& out) noexcept {
        skipWs();
        int c = peek();
        if (c == 't') {
            return consumeLiteral("true") && ((out = 1u), true);
        }
        if (c == 'f') {
            return consumeLiteral("false") && ((out = 0u), true);
        }
        bool neg = false;
        if (c == '-') {
            neg = true;
            ++pos_;
            c = peek();
        }
        if (c < '0' || c > '9') {
            return false;
        }
        uint64_t val = 0;
        while ((c = peek()) >= '0' && c <= '9') {
            val = val * 10u + static_cast<uint64_t>(c - '0');
            ++pos_;
        }
        // Skip optional fractional/exponent suffix if any.
        if (peek() == '.') {
            ++pos_;
            while ((c = peek()) >= '0' && c <= '9') ++pos_;
        }
        if (peek() == 'e' || peek() == 'E') {
            ++pos_;
            if (peek() == '+' || peek() == '-') ++pos_;
            while ((c = peek()) >= '0' && c <= '9') ++pos_;
        }
        out = neg ? static_cast<uint32_t>(-static_cast<int64_t>(val))
                  : static_cast<uint32_t>(val);
        return true;
    }

    bool skipValue(int depth = 0) noexcept {
        if (depth > 16) {
            return false;
        }
        skipWs();
        int c = peek();
        if (c < 0) {
            return false;
        }
        if (c == '"') {
            char discard[1];
            return parseString(discard, 0);
        }
        if (c == '{') {
            ++pos_;
            skipWs();
            if (peek() == '}') {
                ++pos_;
                return true;
            }
            for (;;) {
                char key[1];
                if (!parseString(key, 0) || !consumeChar(':') || !skipValue(depth + 1)) {
                    return false;
                }
                skipWs();
                if (peek() == ',') {
                    ++pos_;
                    continue;
                }
                return consumeChar('}');
            }
        }
        if (c == '[') {
            ++pos_;
            skipWs();
            if (peek() == ']') {
                ++pos_;
                return true;
            }
            for (;;) {
                if (!skipValue(depth + 1)) {
                    return false;
                }
                skipWs();
                if (peek() == ',') {
                    ++pos_;
                    continue;
                }
                return consumeChar(']');
            }
        }
        if (c == 't') return consumeLiteral("true");
        if (c == 'f') return consumeLiteral("false");
        if (c == 'n') return consumeLiteral("null");
        if (c == '-' || (c >= '0' && c <= '9')) {
            uint32_t dummy = 0;
            return parseUint32(dummy);
        }
        return false;
    }

private:
    bool consumeLiteral(const char* lit) noexcept {
        for (size_t i = 0; lit[i] != '\0'; ++i) {
            if (get() != static_cast<unsigned char>(lit[i])) {
                return false;
            }
        }
        return true;
    }

    bool refill() noexcept {
        for (;;) {
            ssize_t r = ::read(fd_, buf_, sizeof(buf_));
            if (r > 0) {
                pos_ = 0;
                len_ = static_cast<size_t>(r);
                return true;
            }
            if (r < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
    }

    int fd_;
    size_t pos_ = 0;
    size_t len_ = 0;
    char buf_[4096];
};

struct ParsedDomain {
    char soc[32] = {};
    char domain[32] = {};
    char subdomain[32] = {};
    uint32_t qmi_instance_id = 0;
    bool has_soc = false;
    bool has_domain = false;
    bool has_subdomain = false;
    bool has_instance = false;
};

struct ParsedService {
    char provider[32] = {};
    char service[32] = {};
    uint8_t service_data_valid = 0;
    uint32_t service_data = 0;
    bool has_provider = false;
    bool has_service = false;
};

bool parseSrDomainObject(StreamingJsonReader& reader, ParsedDomain& out) noexcept {
    if (!reader.consumeChar('{')) {
        return false;
    }
    reader.skipWs();
    if (reader.peek() == '}') {
        reader.get();
        return true;
    }

    char key[32];
    for (;;) {
        size_t klen = 0;
        if (!reader.parseString(key, sizeof(key), &klen) || !reader.consumeChar(':')) {
            return false;
        }
        std::string_view k(key, klen);
        if (k == "soc") {
            if (!reader.parseString(out.soc, sizeof(out.soc))) return false;
            out.has_soc = true;
        } else if (k == "domain") {
            if (!reader.parseString(out.domain, sizeof(out.domain))) return false;
            out.has_domain = true;
        } else if (k == "subdomain") {
            if (!reader.parseString(out.subdomain, sizeof(out.subdomain))) return false;
            out.has_subdomain = true;
        } else if (k == "qmi_instance_id") {
            if (!reader.parseUint32(out.qmi_instance_id)) return false;
            out.has_instance = true;
        } else {
            if (!reader.skipValue()) return false;
        }

        reader.skipWs();
        if (reader.peek() == ',') {
            reader.get();
            continue;
        }
        return reader.consumeChar('}');
    }
}

bool parseSrServiceItem(StreamingJsonReader& reader, ParsedService& out) noexcept {
    if (!reader.consumeChar('{')) {
        return false;
    }
    reader.skipWs();
    if (reader.peek() == '}') {
        reader.get();
        return true;
    }

    char key[32];
    for (;;) {
        size_t klen = 0;
        if (!reader.parseString(key, sizeof(key), &klen) || !reader.consumeChar(':')) {
            return false;
        }
        std::string_view k(key, klen);
        if (k == "provider") {
            if (!reader.parseString(out.provider, sizeof(out.provider))) return false;
            out.has_provider = true;
        } else if (k == "service") {
            if (!reader.parseString(out.service, sizeof(out.service))) return false;
            out.has_service = true;
        } else if (k == "service_data_valid") {
            uint32_t v = 0;
            if (!reader.parseUint32(v)) return false;
            out.service_data_valid = (v != 0u) ? 1u : 0u;
        } else if (k == "service_data") {
            if (!reader.parseUint32(out.service_data)) return false;
        } else {
            if (!reader.skipValue()) return false;
        }

        reader.skipWs();
        if (reader.peek() == ',') {
            reader.get();
            continue;
        }
        return reader.consumeChar('}');
    }
}

bool parseJsnFile(const char* filepath, DomainRegistry& registry) noexcept {
    int fd = ::open(filepath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        PDM_LOGW("Unable to open %s: %s", filepath, std::strerror(errno));
        return false;
    }

    StreamingJsonReader reader(fd);
    ParsedDomain pd{};

    constexpr size_t kMaxServicesPerFile = 128u;
    ParsedService services[kMaxServicesPerFile];
    size_t service_count = 0;

    bool ok = reader.consumeChar('{');
    if (ok) {
        reader.skipWs();
        if (reader.peek() == '}') {
            reader.get();
        } else {
            char key[32];
            for (;;) {
                size_t klen = 0;
                if (!reader.parseString(key, sizeof(key), &klen) || !reader.consumeChar(':')) {
                    ok = false;
                    break;
                }
                std::string_view k(key, klen);
                if (k == "sr_domain") {
                    if (!parseSrDomainObject(reader, pd)) {
                        ok = false;
                        break;
                    }
                } else if (k == "sr_service") {
                    if (!reader.consumeChar('[')) {
                        ok = false;
                        break;
                    }
                    reader.skipWs();
                    if (reader.peek() == ']') {
                        reader.get();
                    } else {
                        for (;;) {
                            ParsedService item{};
                            if (!parseSrServiceItem(reader, item)) {
                                ok = false;
                                break;
                            }
                            if (item.has_provider && item.has_service &&
                                service_count < kMaxServicesPerFile) {
                                services[service_count++] = item;
                            }
                            reader.skipWs();
                            if (reader.peek() == ',') {
                                reader.get();
                                continue;
                            }
                            if (!reader.consumeChar(']')) {
                                ok = false;
                            }
                            break;
                        }
                    }
                    if (!ok) break;
                } else {
                    if (!reader.skipValue()) {
                        ok = false;
                        break;
                    }
                }

                reader.skipWs();
                if (reader.peek() == ',') {
                    reader.get();
                    continue;
                }
                ok = reader.consumeChar('}');
                break;
            }
        }
    }

    ::close(fd);

    if (!ok || !pd.has_soc || !pd.has_domain || !pd.has_subdomain || !pd.has_instance) {
        PDM_LOGW("Skipping invalid PD map %s", filepath);
        return false;
    }

    char domain_path[kMaxNameLen + 1];
    int dlen = std::snprintf(domain_path, sizeof(domain_path), "%s/%s/%s",
                             pd.soc, pd.domain, pd.subdomain);
    if (dlen <= 0 || static_cast<size_t>(dlen) > kMaxNameLen) {
        return false;
    }
    std::string_view domain_sv(domain_path, static_cast<size_t>(dlen));

    for (size_t i = 0; i < service_count; ++i) {
        char svc_path[kMaxNameLen + 1];
        int slen = std::snprintf(svc_path, sizeof(svc_path), "%s/%s",
                                 services[i].provider, services[i].service);
        if (slen <= 0 || static_cast<size_t>(slen) > kMaxNameLen) {
            continue;
        }
        registry.addMapping(std::string_view(svc_path, static_cast<size_t>(slen)),
                            domain_sv,
                            pd.qmi_instance_id,
                            services[i].service_data_valid,
                            services[i].service_data);
    }

    registry.incrementFilesParsed();
    return true;
}

bool hasJsnExtension(const char* name) noexcept {
    const size_t len = std::strlen(name);
    return len > 4u && std::memcmp(name + len - 4u, ".jsn", 4u) == 0;
}

void scanFirmwareDirectories(DomainRegistry& registry) noexcept {
    for (const char* dir_path : kFirmwareSearchDirs) {
        DIR* dir = ::opendir(dir_path);
        if (dir == nullptr) {
            continue;
        }
        while (const dirent* ent = ::readdir(dir)) {
            if (!hasJsnExtension(ent->d_name)) {
                continue;
            }
            char full_path[512];
            int n = std::snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, ent->d_name);
            if (n > 0 && static_cast<size_t>(n) < sizeof(full_path)) {
                parseJsnFile(full_path, registry);
            }
        }
        ::closedir(dir);
    }
    PDM_LOGI("Parsed %u .jsn maps (%u services, %u domain entries)",
             registry.filesParsed(), registry.serviceCount(), registry.domainCount());
}

// ---------------------------------------------------------------------------
// QMI Wire Encoding / Decoding Helpers (Little-Endian)
// ---------------------------------------------------------------------------

inline uint16_t readLe16(const uint8_t* p) noexcept {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint32_t readLe32(const uint8_t* p) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline void writeLe16(uint8_t* p, uint16_t v) noexcept {
    std::memcpy(p, &v, sizeof(v));
}

inline void writeLe32(uint8_t* p, uint32_t v) noexcept {
    std::memcpy(p, &v, sizeof(v));
}

class QmiWriter {
public:
    QmiWriter(uint8_t* buf, size_t cap, uint16_t txn_id, uint16_t msg_id) noexcept
        : buf_(buf), cap_(cap), pos_(kQmiHeaderSize) {
        buf_[0] = kQmiTypeResp;
        writeLe16(buf_ + 1u, txn_id);
        writeLe16(buf_ + 3u, msg_id);
        writeLe16(buf_ + 5u, 0u);
    }

    bool appendResultTlv(uint16_t result, uint16_t error) noexcept {
        if (pos_ + kTlvHeaderSize + 4u > cap_) return false;
        buf_[pos_++] = kTlvRespResult;
        writeLe16(buf_ + pos_, 4u);
        pos_ += 2u;
        writeLe16(buf_ + pos_, result);
        pos_ += 2u;
        writeLe16(buf_ + pos_, error);
        pos_ += 2u;
        return true;
    }

    bool appendU16Tlv(uint8_t tag, uint16_t val) noexcept {
        if (pos_ + kTlvHeaderSize + 2u > cap_) return false;
        buf_[pos_++] = tag;
        writeLe16(buf_ + pos_, 2u);
        pos_ += 2u;
        writeLe16(buf_ + pos_, val);
        pos_ += 2u;
        return true;
    }

    bool beginTlv(uint8_t tag, size_t& len_offset) noexcept {
        if (pos_ + kTlvHeaderSize > cap_) return false;
        buf_[pos_++] = tag;
        len_offset = pos_;
        writeLe16(buf_ + pos_, 0u);
        pos_ += 2u;
        return true;
    }

    void endTlv(size_t len_offset) noexcept {
        const uint16_t tlv_len = static_cast<uint16_t>(pos_ - (len_offset + 2u));
        writeLe16(buf_ + len_offset, tlv_len);
    }

    bool appendU8(uint8_t v) noexcept {
        if (pos_ + 1u > cap_) return false;
        buf_[pos_++] = v;
        return true;
    }

    bool appendU32(uint32_t v) noexcept {
        if (pos_ + 4u > cap_) return false;
        writeLe32(buf_ + pos_, v);
        pos_ += 4u;
        return true;
    }

    bool appendBytes(const void* data, size_t n) noexcept {
        if (pos_ + n > cap_) return false;
        std::memcpy(buf_ + pos_, data, n);
        pos_ += n;
        return true;
    }

    size_t finish() noexcept {
        writeLe16(buf_ + 5u, static_cast<uint16_t>(pos_ - kQmiHeaderSize));
        return pos_;
    }

    size_t pos() const noexcept { return pos_; }
    size_t remaining() const noexcept { return cap_ - pos_; }
    void patchU8(size_t offset, uint8_t v) noexcept { buf_[offset] = v; }

private:
    uint8_t* buf_;
    size_t cap_;
    size_t pos_;
};

// ---------------------------------------------------------------------------
// QMI SERVREG_LOC Request Handlers
// ---------------------------------------------------------------------------

void logPfrToKmsg(std::string_view service, std::string_view reason) noexcept {
    int fd = ::open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    char line[384];
    int n = std::snprintf(line, sizeof(line), "<3>PD_ERR: %.*s : %.*s\n",
                          static_cast<int>(service.size()), service.data(),
                          static_cast<int>(reason.size()), reason.data());
    if (n > 0) {
        const size_t to_write = static_cast<size_t>(n) < sizeof(line) ? static_cast<size_t>(n)
                                                                      : sizeof(line) - 1u;
        [[maybe_unused]] ssize_t ignored = ::write(fd, line, to_write);
    }
    ::close(fd);
}

size_t handleIndicationRegister(uint16_t txn_id,
                                uint8_t* tx_buf,
                                size_t tx_cap) noexcept {
    QmiWriter w(tx_buf, tx_cap, txn_id, kMsgIndRegisterReq);
    w.appendResultTlv(kQmiResultSuccess, kQmiErrNone);
    return w.finish();
}

size_t handleGetDomainList(const DomainRegistry& registry,
                           uint16_t txn_id,
                           const uint8_t* payload,
                           size_t payload_len,
                           uint8_t* tx_buf,
                           size_t tx_cap) noexcept {
    std::string_view service_name;
    bool has_service = false;
    uint32_t offset = 0;
    bool has_offset = false;

    size_t off = 0;
    while (off + kTlvHeaderSize <= payload_len) {
        const uint8_t tag = payload[off];
        const uint16_t len = readLe16(payload + off + 1u);
        off += kTlvHeaderSize;
        if (off + len > payload_len) {
            QmiWriter w(tx_buf, tx_cap, txn_id, kMsgGetDomainListReq);
            w.appendResultTlv(kQmiResultFailure, kQmiErrMalformedMsg);
            return w.finish();
        }
        if (tag == kTlvServiceName) {
            // Trim trailing NUL if a client includes one.
            size_t slen = len;
            while (slen > 0 && payload[off + slen - 1u] == '\0') {
                --slen;
            }
            service_name = std::string_view(reinterpret_cast<const char*>(payload + off), slen);
            has_service = true;
        } else if (tag == kTlvDomainOffset && len == 4u) {
            offset = readLe32(payload + off);
            has_offset = true;
        }
        off += len;
    }

    QmiWriter w(tx_buf, tx_cap, txn_id, kMsgGetDomainListReq);
    if (!has_service || service_name.empty() || service_name.size() > kMaxNameLen) {
        w.appendResultTlv(kQmiResultFailure, kQmiErrInvalidArg);
        return w.finish();
    }

    const ServiceBucket* bucket = registry.findService(service_name);
    const uint16_t total_domains = (bucket != nullptr) ? bucket->domain_count : 0u;

    if (has_offset && total_domains > 0u && offset >= total_domains) {
        PDM_LOGW("Invalid domain offset %u for %.*s (total %u)",
                 offset, static_cast<int>(service_name.size()), service_name.data(),
                 total_domains);
        w.appendResultTlv(kQmiResultFailure, kQmiErrInvalidIndex);
        return w.finish();
    }

    w.appendResultTlv(kQmiResultSuccess, kQmiErrNone);
    w.appendU16Tlv(kTlvTotalDomains, total_domains);
    w.appendU16Tlv(kTlvDbRevCount, registry.dbRevCount());

    if (bucket != nullptr && total_domains > 0u) {
        size_t tlv_len_off = 0;
        if (w.beginTlv(kTlvDomainList, tlv_len_off)) {
            const size_t count_off = w.pos();
            w.appendU8(0u);

            uint32_t cur_idx = bucket->head_idx;
            uint32_t skipped = 0;
            while (cur_idx != kInvalidIndex && skipped < offset) {
                const DomainEntry& e = registry.entryAt(cur_idx);
                registry.prefetchEntry(e.next_idx);
                cur_idx = e.next_idx;
                ++skipped;
            }

            uint8_t emitted = 0;
            while (cur_idx != kInvalidIndex && emitted < kMaxDomainsPerResp) {
                const DomainEntry& e = registry.entryAt(cur_idx);
                registry.prefetchEntry(e.next_idx);

                // servreg_location_entry wire layout (qcom_pdr_msg.c):
                //   u8 name_len + char name[name_len]
                //   u32 instance
                //   u8 service_data_valid
                //   u32 service_data
                const size_t entry_wire_size = 1u + e.domain_name_len + 4u + 1u + 4u;
                if (w.remaining() < entry_wire_size) {
                    break;
                }
                w.appendU8(e.domain_name_len);
                w.appendBytes(e.domain_name, e.domain_name_len);
                w.appendU32(e.instance_id);
                w.appendU8(e.service_data_valid);
                w.appendU32(e.service_data);

                ++emitted;
                cur_idx = e.next_idx;
            }

            w.patchU8(count_off, emitted);
            w.endTlv(tlv_len_off);
        }
    }

    return w.finish();
}

size_t handlePfrRequest(uint16_t txn_id,
                        uint16_t msg_id,
                        const uint8_t* payload,
                        size_t payload_len,
                        uint8_t* tx_buf,
                        size_t tx_cap) noexcept {
    std::string_view service;
    std::string_view reason;

    size_t off = 0;
    while (off + kTlvHeaderSize <= payload_len) {
        const uint8_t tag = payload[off];
        const uint16_t len = readLe16(payload + off + 1u);
        off += kTlvHeaderSize;
        if (off + len > payload_len) {
            QmiWriter w(tx_buf, tx_cap, txn_id, msg_id);
            w.appendResultTlv(kQmiResultFailure, kQmiErrMalformedMsg);
            return w.finish();
        }
        size_t slen = len;
        while (slen > 0 && payload[off + slen - 1u] == '\0') {
            --slen;
        }
        if (tag == kTlvServiceName) {
            if (slen > kMaxNameLen) slen = kMaxNameLen;
            service = std::string_view(reinterpret_cast<const char*>(payload + off), slen);
        } else if (tag == kTlvPfrReason) {
            if (slen > kMaxReasonLen) slen = kMaxReasonLen;
            reason = std::string_view(reinterpret_cast<const char*>(payload + off), slen);
        }
        off += len;
    }

    PDM_LOGE("PD failure reason [%.*s]: %.*s",
             static_cast<int>(service.size()), service.data(),
             static_cast<int>(reason.size()), reason.data());
    logPfrToKmsg(service, reason);

    QmiWriter w(tx_buf, tx_cap, txn_id, msg_id);
    w.appendResultTlv(kQmiResultSuccess, kQmiErrNone);
    return w.finish();
}

// ---------------------------------------------------------------------------
// QRTR Control Plane & Main Event Loop
// ---------------------------------------------------------------------------

bool publishQrtrService(int sock, const sockaddr_qrtr& local, uint32_t cmd) noexcept {
    qrtr_ctrl_pkt pkt{};
    pkt.cmd = cmd;
    pkt.server.service = kServregLocServiceId;
    pkt.server.instance = kServregLocQrtrInstance;
    pkt.server.node = local.sq_node;
    pkt.server.port = local.sq_port;

    sockaddr_qrtr ctrl{};
    ctrl.sq_family = static_cast<__kernel_sa_family_t>(kAfQipcrtr);
    ctrl.sq_node = local.sq_node;
    ctrl.sq_port = QRTR_PORT_CTRL;

    ssize_t rc = ::sendto(sock, &pkt, sizeof(pkt), 0,
                          reinterpret_cast<const sockaddr*>(&ctrl), sizeof(ctrl));
    if (rc != static_cast<ssize_t>(sizeof(pkt))) {
        PDM_LOGE("QRTR ctrl cmd %u failed: %s", cmd, std::strerror(errno));
        return false;
    }
    return true;
}

int runServer(const DomainRegistry& registry) noexcept {
    int sock = ::socket(kAfQipcrtr, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        PDM_LOGE("Failed to open AF_QIPCRTR socket: %s", std::strerror(errno));
        return 1;
    }

    // Kernel qrtr_create() already auto-assigns an ephemeral local (node, port);
    // calling bind() with sq_port == 0 returns -EINVAL in net/qrtr/af_qrtr.c.
    sockaddr_qrtr local{};
    socklen_t local_len = sizeof(local);
    if (::getsockname(sock, reinterpret_cast<sockaddr*>(&local), &local_len) < 0) {
        PDM_LOGE("getsockname(AF_QIPCRTR) failed: %s", std::strerror(errno));
        ::close(sock);
        return 1;
    }

    if (!publishQrtrService(sock, local, QRTR_TYPE_NEW_SERVER)) {
        ::close(sock);
        return 1;
    }

    PDM_LOGI("SERVREG_LOC ready (service=0x%x ver=%u inst=%u node=%u port=%u)",
             kServregLocServiceId, kServregLocVersion, kServregLocInstance,
             local.sq_node, local.sq_port);

    alignas(64) uint8_t rx_buf[kMaxRxBuf];
    alignas(64) uint8_t tx_buf[kMaxTxBuf];

    pollfd pfd{};
    pfd.fd = sock;
    pfd.events = POLLIN;

    while (!gShutdownRequested) {
        int prc = ::poll(&pfd, 1, -1);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            PDM_LOGE("poll() failed: %s", std::strerror(errno));
            break;
        }
        if ((pfd.revents & POLLIN) == 0) {
            continue;
        }

        sockaddr_qrtr peer{};
        socklen_t peer_len = sizeof(peer);
        ssize_t n = ::recvfrom(sock, rx_buf, sizeof(rx_buf), 0,
                               reinterpret_cast<sockaddr*>(&peer), &peer_len);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            PDM_LOGE("recvfrom() failed: %s", std::strerror(errno));
            break;
        }

        // Ignore QRTR control messages (e.g., BYE / DEL_CLIENT).
        if (peer.sq_port == QRTR_PORT_CTRL) {
            continue;
        }

        if (static_cast<size_t>(n) < kQmiHeaderSize) {
            continue;
        }

        const uint8_t type = rx_buf[0];
        const uint16_t txn_id = readLe16(rx_buf + 1u);
        const uint16_t msg_id = readLe16(rx_buf + 3u);
        const uint16_t msg_len = readLe16(rx_buf + 5u);

        if (type != kQmiTypeReq || kQmiHeaderSize + msg_len > static_cast<size_t>(n)) {
            continue;
        }

        const uint8_t* payload = rx_buf + kQmiHeaderSize;
        size_t resp_len = 0;

        switch (msg_id) {
            case kMsgIndRegisterReq:
                resp_len = handleIndicationRegister(txn_id, tx_buf, sizeof(tx_buf));
                break;
            case kMsgGetDomainListReq:
                resp_len = handleGetDomainList(registry, txn_id, payload, msg_len,
                                               tx_buf, sizeof(tx_buf));
                break;
            case kMsgPfrReqLegacy:
            case kMsgPfrReq:
                resp_len = handlePfrRequest(txn_id, msg_id, payload, msg_len,
                                            tx_buf, sizeof(tx_buf));
                break;
            default: {
                PDM_LOGW("Unsupported SERVREG_LOC msg_id 0x%04x", msg_id);
                QmiWriter w(tx_buf, sizeof(tx_buf), txn_id, msg_id);
                w.appendResultTlv(kQmiResultFailure, kQmiErrNotSupported);
                resp_len = w.finish();
                break;
            }
        }

        if (resp_len > 0) {
            ssize_t sent = ::sendto(sock, tx_buf, resp_len, 0,
                                    reinterpret_cast<const sockaddr*>(&peer), peer_len);
            if (sent != static_cast<ssize_t>(resp_len)) {
                PDM_LOGW("sendto(node=%u port=%u) failed: %s",
                         peer.sq_node, peer.sq_port, std::strerror(errno));
            }
        }
    }

    publishQrtrService(sock, local, QRTR_TYPE_DEL_SERVER);
    ::close(sock);
    return 0;
}

}  // namespace

}  // namespace yasvara::pdm

int main() {
    struct sigaction sa{};
    sa.sa_handler = yasvara::pdm::handleSignal;
    sigemptyset(&sa.sa_mask);
    ::sigaction(SIGTERM, &sa, nullptr);
    ::sigaction(SIGINT, &sa, nullptr);

    static yasvara::pdm::DomainRegistry registry;
    yasvara::pdm::scanFirmwareDirectories(registry);
    return yasvara::pdm::runServer(registry);
}
