//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Clean-room C++20 replacement for Qualcomm time_daemon.
// - Single-threaded epoll loop multiplexing AF_QIPCRTR QMI TIME (service 0x18)
//   and the abstract Unix domain socket "\0time_genoff" (wire-compatible with
//   libtime_genoff.so 32-byte send_recv_data_params).
// - Reads /dev/rtc0 (RTC_RD_TIME), persists /data/vendor/time/ats_<base>
//   offsets atomically (tmp + fsync + rename + dir fsync).
// - Maintains an alignas(64) LSE-atomic offset table with ARM64 hardware
//   __crc32cd integrity verification. Zero libqmi_* dependencies.
//

#define LOG_TAG "time_daemon"

#include <cerrno>
#include <cinttypes>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include <array>
#include <atomic>
#include <string_view>

#include <fcntl.h>
#include <linux/qrtr.h>
#include <linux/rtc.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <arm_acle.h>
#endif

#include <cutils/properties.h>
#include <log/log.h>

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

namespace yasvara::time_daemon {
namespace {

// ---------------------------------------------------------------------------
// Constants & Protocol Definitions
// ---------------------------------------------------------------------------

constexpr const char* kRtcDevicePath = "/dev/rtc0";
constexpr const char* kDataTimeDir = "/data/vendor/time";
constexpr const char* kPersistTimeDir = "/mnt/vendor/persist/time";
constexpr const char kGenoffAbstractName[] = "time_genoff";  // "\0time_genoff", 12 bytes
constexpr uint32_t kCrcSeed = 0x5954494Du;                   // "YTIM"

// Sanity bounds for wall-clock updates: [2020-01-01, 2100-01-01) in ms.
constexpr int64_t kMinValidEpochMs = 1577836800000LL;
constexpr int64_t kMaxValidEpochMs = 4102444800000LL;

// QMI TIME v01 service & message IDs (over AF_QIPCRTR).
constexpr uint32_t kQmiServiceTime = 0x18u;  // 24
constexpr uint8_t kQmiCtrlFlagRequest = 0x00u;
constexpr uint8_t kQmiCtrlFlagResponse = 0x02u;
constexpr uint8_t kQmiCtrlFlagIndication = 0x04u;

constexpr uint16_t kQmiTimeGenoffSetReq = 0x0020u;
constexpr uint16_t kQmiTimeGenoffGetReq = 0x0021u;
constexpr uint16_t kQmiTimeTurnOnIndReq = 0x0023u;

constexpr uint16_t kQmiTimeAtsRtcUpdateInd = 0x0026u;
constexpr uint16_t kQmiTimeAtsTodUpdateInd = 0x0027u;
constexpr uint16_t kQmiTimeAtsUserUpdateInd = 0x0028u;
constexpr uint16_t kQmiTimeAtsSecureUpdateInd = 0x0029u;
constexpr uint16_t kQmiTimeAtsDrmUpdateInd = 0x002Au;
constexpr uint16_t kQmiTimeAtsUserUtcUpdateInd = 0x002Bu;
constexpr uint16_t kQmiTimeAtsUserTzDlUpdateInd = 0x002Cu;
constexpr uint16_t kQmiTimeAtsGpsUpdateInd = 0x002Du;
constexpr uint16_t kQmiTimeAts1xUpdateInd = 0x002Eu;
constexpr uint16_t kQmiTimeAtsHdrUpdateInd = 0x002Fu;
constexpr uint16_t kQmiTimeAtsWcdmaUpdateInd = 0x0030u;
constexpr uint16_t kQmiTimeAtsBrewUpdateInd = 0x0031u;
constexpr uint16_t kQmiTimeAts3gppUpdateInd = 0x0032u;
constexpr uint16_t kQmiTimeAts5gUpdateInd = 0x0033u;

// QMI TIME indication masks for QMI_TIME_TURN_ON_IND_REQ (TLV 0x01).
constexpr uint32_t kQmiTimeIndAtsRtc = 0x00000001u;
constexpr uint32_t kQmiTimeIndAtsTod = 0x00000002u;
constexpr uint32_t kQmiTimeIndAts3gpp = 0x00000400u;
constexpr uint32_t kQmiTimeIndAtsGps = 0x00000080u;

// Time bases matching Qualcomm ats_<base> numbering.
enum TimeBase : uint32_t {
    ATS_RTC = 0,
    ATS_TOD = 1,
    ATS_USER = 2,
    ATS_SECURE = 3,
    ATS_DRM = 4,
    ATS_USER_UTC = 5,
    ATS_USER_TZ_DL = 6,
    ATS_GPS = 7,
    ATS_1X = 8,
    ATS_HDR = 9,
    ATS_WCDMA = 10,
    ATS_MFLO = 11,
    ATS_3GPP = 12,
    ATS_UTC = 13,
    ATS_LTE_HR = 14,
    ATS_LTE_HR_GPS = 15,
    ATS_WLAN_WT = 16,
    ATS_5G = 17,
    ATS_MAX = 18,
};

enum TimeUnit : int32_t {
    TIME_RTC = 0,
    TIME_SECS = 1,
    TIME_MSEC = 2,
    TIME_JULIAN = 3,
    TIME_20MS_FRAME = 4,
};

enum TimeOperation : int32_t {
    T_SET = 0,
    T_GET = 1,
    T_IS_SET = 2,
    T_DISABLE = 3,
    T_ENABLE = 4,
};

// Exact 32-byte wire layout exchanged with libtime_genoff.so on "\0time_genoff".
struct GenoffWirePacket {
    int32_t base;
    int32_t unit;
    int32_t operation;
    int32_t reserved;
    uint64_t value;
    int32_t result;
    int32_t pad;
};
static_assert(sizeof(GenoffWirePacket) == 32, "GenoffWirePacket must be 32 bytes");
static_assert(offsetof(GenoffWirePacket, base) == 0);
static_assert(offsetof(GenoffWirePacket, unit) == 4);
static_assert(offsetof(GenoffWirePacket, operation) == 8);
static_assert(offsetof(GenoffWirePacket, value) == 16);
static_assert(offsetof(GenoffWirePacket, result) == 24);

// ---------------------------------------------------------------------------
// ARM64 Hardware CRC32C (__crc32cd) Integrity Engine
// ---------------------------------------------------------------------------

#if defined(__aarch64__)
__attribute__((target("crc")))
uint32_t crc32c_u64(uint32_t crc, uint64_t val) noexcept {
    return __crc32cd(crc, val);
}

__attribute__((target("crc")))
uint32_t crc32c_u32(uint32_t crc, uint32_t val) noexcept {
    return __crc32cw(crc, val);
}
#else
uint32_t crc32c_u64(uint32_t crc, uint64_t val) noexcept {
    for (int i = 0; i < 8; ++i) {
        crc ^= static_cast<uint32_t>((val >> (i * 8)) & 0xFFu);
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
        }
    }
    return crc;
}

uint32_t crc32c_u32(uint32_t crc, uint32_t val) noexcept {
    for (int i = 0; i < 4; ++i) {
        crc ^= static_cast<uint32_t>((val >> (i * 8)) & 0xFFu);
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
        }
    }
    return crc;
}
#endif

inline uint32_t compute_slot_crc(uint32_t base, int64_t offset_ms, uint32_t flags) noexcept {
    uint32_t crc = crc32c_u64(kCrcSeed, static_cast<uint64_t>(offset_ms));
    const uint64_t meta = (static_cast<uint64_t>(flags) << 32) | static_cast<uint64_t>(base);
    return crc32c_u64(crc, meta);
}

// ---------------------------------------------------------------------------
// Cache-Line Aligned LSE-Atomic Offset Table
// ---------------------------------------------------------------------------

constexpr uint32_t kFlagInitialized = 1u << 0;
constexpr uint32_t kFlagValid = 1u << 1;
constexpr uint32_t kFlagPersisted = 1u << 2;
constexpr uint32_t kFlagDisabled = 1u << 3;

struct alignas(64) OffsetSlot {
    std::atomic<int64_t> offset_ms{0};
    std::atomic<uint32_t> flags{0};
    std::atomic<uint32_t> crc32c{0};
    std::atomic<uint64_t> seq{0};
    uint8_t pad[40]{};
};

static_assert(sizeof(OffsetSlot) == 64, "OffsetSlot must occupy exactly one 64-byte cache line");
static_assert(alignof(OffsetSlot) == 64, "OffsetSlot must be 64-byte aligned");
static_assert(std::atomic<int64_t>::is_always_lock_free, "int64_t atomics must be LSE lock-free");

class alignas(64) OffsetTable {
public:
    OffsetTable() noexcept {
        for (uint32_t base = 0; base < ATS_MAX; ++base) {
            const uint32_t init_flags = (base == ATS_RTC) ? (kFlagInitialized | kFlagValid) : 0u;
            slots_[base].offset_ms.store(0, std::memory_order_relaxed);
            slots_[base].flags.store(init_flags, std::memory_order_relaxed);
            slots_[base].crc32c.store(compute_slot_crc(base, 0, init_flags),
                                      std::memory_order_relaxed);
            slots_[base].seq.store(1, std::memory_order_release);
        }
        recompute_table_crc();
    }

    bool write_offset(uint32_t base, int64_t offset_ms, uint32_t set_flags,
                      uint32_t clear_flags = 0u) noexcept {
        if (base >= ATS_MAX) return false;
        OffsetSlot& slot = slots_[base];
        const uint32_t cur_flags = slot.flags.load(std::memory_order_acquire);
        const uint32_t new_flags = (cur_flags | set_flags) & ~clear_flags;
        const uint32_t new_crc = compute_slot_crc(base, offset_ms, new_flags);

        slot.offset_ms.store(offset_ms, std::memory_order_release);
        slot.flags.store(new_flags, std::memory_order_release);
        slot.crc32c.store(new_crc, std::memory_order_release);
        slot.seq.fetch_add(1, std::memory_order_acq_rel);

        recompute_table_crc();
        return true;
    }

    bool update_flags(uint32_t base, uint32_t set_flags, uint32_t clear_flags) noexcept {
        if (base >= ATS_MAX) return false;
        int64_t cur_offset = 0;
        uint32_t cur_flags = 0;
        if (!read_slot(base, cur_offset, cur_flags)) {
            cur_offset = 0;
        }
        return write_offset(base, cur_offset, set_flags, clear_flags);
    }

    bool read_slot(uint32_t base, int64_t& out_offset_ms, uint32_t& out_flags) const noexcept {
        if (base >= ATS_MAX) return false;
        const OffsetSlot& slot = slots_[base];
        const int64_t off = slot.offset_ms.load(std::memory_order_acquire);
        const uint32_t flg = slot.flags.load(std::memory_order_acquire);
        const uint32_t stored_crc = slot.crc32c.load(std::memory_order_acquire);
        const uint32_t expected_crc = compute_slot_crc(base, off, flg);
        if (stored_crc != expected_crc) {
            ALOGE("CRC32C mismatch on base=%u (stored=0x%08x expected=0x%08x)", base, stored_crc,
                  expected_crc);
            return false;
        }
        out_offset_ms = off;
        out_flags = flg;
        return true;
    }

    bool verify_table_integrity() const noexcept {
        uint32_t crc = kCrcSeed;
        for (uint32_t base = 0; base < ATS_MAX; ++base) {
            int64_t off = 0;
            uint32_t flg = 0;
            if (!read_slot(base, off, flg)) return false;
            crc = crc32c_u64(crc, static_cast<uint64_t>(off));
            crc = crc32c_u32(crc, flg);
        }
        return crc == table_crc32c_.load(std::memory_order_acquire);
    }

    uint64_t generation() const noexcept {
        return generation_.load(std::memory_order_acquire);
    }

private:
    void recompute_table_crc() noexcept {
        uint32_t crc = kCrcSeed;
        for (uint32_t base = 0; base < ATS_MAX; ++base) {
            const int64_t off = slots_[base].offset_ms.load(std::memory_order_relaxed);
            const uint32_t flg = slots_[base].flags.load(std::memory_order_relaxed);
            crc = crc32c_u64(crc, static_cast<uint64_t>(off));
            crc = crc32c_u32(crc, flg);
        }
        table_crc32c_.store(crc, std::memory_order_release);
        generation_.fetch_add(1, std::memory_order_acq_rel);
    }

    std::array<OffsetSlot, ATS_MAX> slots_{};
    alignas(64) std::atomic<uint32_t> table_crc32c_{0};
    std::atomic<uint64_t> generation_{0};
};

// ---------------------------------------------------------------------------
// RAII Fd & Time Helpers
// ---------------------------------------------------------------------------

class UniqueFd {
public:
    explicit UniqueFd(int fd = -1) noexcept : fd_(fd) {}
    ~UniqueFd() noexcept { reset(); }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = other.fd_;
            other.fd_ = -1;
        }
        return *this;
    }

    void reset(int new_fd = -1) noexcept {
        if (fd_ >= 0) ::close(fd_);
        fd_ = new_fd;
    }

    int get() const noexcept { return fd_; }
    bool valid() const noexcept { return fd_ >= 0; }

private:
    int fd_;
};

// Branchless Howard Hinnant civil-to-days conversion (UTC, no TZ mutation).
int64_t days_from_civil(int64_t y, unsigned m, unsigned d) noexcept {
    y -= (m <= 2u) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2u ? -3u : 9u)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

bool read_rtc_ms(int64_t& out_ms) noexcept {
    UniqueFd fd(::open(kRtcDevicePath, O_RDONLY | O_CLOEXEC));
    if (fd.valid()) {
        struct rtc_time rt {};
        if (::ioctl(fd.get(), RTC_RD_TIME, &rt) == 0) {
            if (rt.tm_mon >= 0 && rt.tm_mon <= 11 && rt.tm_mday >= 1 && rt.tm_mday <= 31 &&
                rt.tm_hour >= 0 && rt.tm_hour <= 23 && rt.tm_min >= 0 && rt.tm_min <= 59 &&
                rt.tm_sec >= 0 && rt.tm_sec <= 60) {
                const int64_t year = static_cast<int64_t>(rt.tm_year) + 1900;
                const int64_t days = days_from_civil(
                    year, static_cast<unsigned>(rt.tm_mon + 1), static_cast<unsigned>(rt.tm_mday));
                const int64_t secs = days * 86400LL + static_cast<int64_t>(rt.tm_hour) * 3600LL +
                                     static_cast<int64_t>(rt.tm_min) * 60LL +
                                     static_cast<int64_t>(rt.tm_sec);
                out_ms = secs * 1000LL;
                return true;
            }
        }
    }

    // Fallback to monotonic boottime if /dev/rtc0 is transiently unavailable.
    struct timespec ts {};
    if (::clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        out_ms = static_cast<int64_t>(ts.tv_sec) * 1000LL +
                 static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
        return true;
    }
    return false;
}

int64_t read_realtime_ms() noexcept {
    struct timespec ts {};
    if (::clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return static_cast<int64_t>(ts.tv_sec) * 1000LL +
           static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
}

bool set_system_tod_ms(int64_t epoch_ms) noexcept {
    if (epoch_ms < kMinValidEpochMs || epoch_ms >= kMaxValidEpochMs) {
        ALOGW("Ignoring out-of-range TOD update: %" PRId64 " ms", epoch_ms);
        return false;
    }
    struct timespec ts {};
    ts.tv_sec = static_cast<time_t>(epoch_ms / 1000LL);
    ts.tv_nsec = static_cast<long>((epoch_ms % 1000LL) * 1000000LL);
    if (::clock_settime(CLOCK_REALTIME, &ts) != 0) {
        ALOGE("clock_settime(%" PRId64 " ms) failed: %s", epoch_ms, std::strerror(errno));
        return false;
    }
    return true;
}

bool unit_to_ms(int32_t unit, uint64_t value, int64_t& out_ms) noexcept {
    switch (unit) {
        case TIME_MSEC:
        case TIME_RTC:
            out_ms = static_cast<int64_t>(value);
            return true;
        case TIME_SECS:
            out_ms = static_cast<int64_t>(value) * 1000LL;
            return true;
        case TIME_20MS_FRAME:
            out_ms = static_cast<int64_t>(value) * 20LL;
            return true;
        default:
            return false;
    }
}

bool ms_to_unit(int32_t unit, int64_t time_ms, uint64_t& out_value) noexcept {
    if (time_ms < 0) time_ms = 0;
    switch (unit) {
        case TIME_MSEC:
        case TIME_RTC:
            out_value = static_cast<uint64_t>(time_ms);
            return true;
        case TIME_SECS:
            out_value = static_cast<uint64_t>(time_ms / 1000LL);
            return true;
        case TIME_20MS_FRAME:
            out_value = static_cast<uint64_t>(time_ms / 20LL);
            return true;
        default:
            return false;
    }
}

// ---------------------------------------------------------------------------
// Atomic Persistent Storage (/data/vendor/time/ats_<base>)
// ---------------------------------------------------------------------------

bool write_all(int fd, const uint8_t* buf, size_t len) noexcept {
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::write(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool read_offset_file(const char* path, int64_t& out_offset_ms) noexcept {
    UniqueFd fd(::open(path, O_RDONLY | O_CLOEXEC));
    if (!fd.valid()) return false;
    uint8_t buf[8]{};
    ssize_t n = 0;
    do {
        n = ::read(fd.get(), buf, sizeof(buf));
    } while (n < 0 && errno == EINTR);
    if (n != static_cast<ssize_t>(sizeof(buf))) return false;

    uint64_t raw = 0;
    std::memcpy(&raw, buf, sizeof(raw));
    out_offset_ms = static_cast<int64_t>(raw);
    return true;
}

bool load_persisted_offset(uint32_t base, int64_t& out_offset_ms) noexcept {
    char path[128]{};
    std::snprintf(path, sizeof(path), "%s/ats_%u", kDataTimeDir, base);
    if (read_offset_file(path, out_offset_ms)) return true;

    std::snprintf(path, sizeof(path), "%s/ats_%u", kPersistTimeDir, base);
    return read_offset_file(path, out_offset_ms);
}

bool persist_offset_atomic(uint32_t base, int64_t offset_ms) noexcept {
    if (base == ATS_RTC || base >= ATS_MAX) return false;

    // Ensure directory exists (no-op if already created by init).
    (void)::mkdir(kDataTimeDir, 0770);

    char tmp_path[160]{};
    char dst_path[128]{};
    std::snprintf(tmp_path, sizeof(tmp_path), "%s/.ats_%u.tmp.%d", kDataTimeDir, base,
                  static_cast<int>(::getpid()));
    std::snprintf(dst_path, sizeof(dst_path), "%s/ats_%u", kDataTimeDir, base);

    UniqueFd fd(::open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0660));
    if (!fd.valid()) {
        ALOGE("Failed to open temp file %s: %s", tmp_path, std::strerror(errno));
        return false;
    }

    uint8_t raw[8]{};
    const uint64_t val = static_cast<uint64_t>(offset_ms);
    std::memcpy(raw, &val, sizeof(raw));

    if (!write_all(fd.get(), raw, sizeof(raw)) || ::fsync(fd.get()) != 0) {
        ALOGE("Failed to write/fsync %s: %s", tmp_path, std::strerror(errno));
        fd.reset();
        (void)::unlink(tmp_path);
        return false;
    }
    fd.reset();

    if (::rename(tmp_path, dst_path) != 0) {
        ALOGE("Failed to rename %s -> %s: %s", tmp_path, dst_path, std::strerror(errno));
        (void)::unlink(tmp_path);
        return false;
    }

    UniqueFd dir_fd(::open(kDataTimeDir, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dir_fd.valid()) {
        (void)::fsync(dir_fd.get());
    }
    return true;
}

// ---------------------------------------------------------------------------
// QMI TIME (0x18) Direct AF_QIPCRTR Client / Indication Handler
// ---------------------------------------------------------------------------

struct QmiServerEndpoint {
    bool active{false};
    uint32_t node{0};
    uint32_t port{0};
    uint32_t instance{0};
};

constexpr size_t kMaxQmiServers = 8;

inline uint16_t read_le16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

inline uint32_t read_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t read_le64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline void write_le16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void write_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void write_le64(uint8_t* p, uint64_t v) noexcept {
    std::memcpy(p, &v, sizeof(v));
}

bool ind_msg_id_to_base(uint16_t msg_id, uint32_t& out_base) noexcept {
    switch (msg_id) {
        case kQmiTimeAtsRtcUpdateInd:        out_base = ATS_RTC; return true;
        case kQmiTimeAtsTodUpdateInd:        out_base = ATS_TOD; return true;
        case kQmiTimeAtsUserUpdateInd:       out_base = ATS_USER; return true;
        case kQmiTimeAtsSecureUpdateInd:     out_base = ATS_SECURE; return true;
        case kQmiTimeAtsDrmUpdateInd:        out_base = ATS_DRM; return true;
        case kQmiTimeAtsUserUtcUpdateInd:    out_base = ATS_USER_UTC; return true;
        case kQmiTimeAtsUserTzDlUpdateInd:   out_base = ATS_USER_TZ_DL; return true;
        case kQmiTimeAtsGpsUpdateInd:        out_base = ATS_GPS; return true;
        case kQmiTimeAts1xUpdateInd:         out_base = ATS_1X; return true;
        case kQmiTimeAtsHdrUpdateInd:        out_base = ATS_HDR; return true;
        case kQmiTimeAtsWcdmaUpdateInd:      out_base = ATS_WCDMA; return true;
        case kQmiTimeAtsBrewUpdateInd:       out_base = ATS_MFLO; return true;
        case kQmiTimeAts3gppUpdateInd:       out_base = ATS_3GPP; return true;
        case kQmiTimeAts5gUpdateInd:         out_base = ATS_5G; return true;
        default:                             return false;
    }
}

// ---------------------------------------------------------------------------
// Daemon Core (Single Epoll Multiplexer)
// ---------------------------------------------------------------------------

struct ClientSlot {
    int fd{-1};
    uint8_t rx_buf[sizeof(GenoffWirePacket)]{};
    size_t rx_len{0};
};

constexpr size_t kMaxClients = 32;
constexpr int kMaxEpollEvents = 32;

class TimeDaemon {
public:
    bool init() noexcept {
        delta_time_enabled_ = property_get_bool("persist.vendor.delta_time.enable", true);

        init_bases_from_storage();

        if (!init_signal_fd()) return false;
        if (!init_genoff_socket()) return false;
        init_qrtr_socket();  // Non-fatal if QRTR is unavailable on host/emulated env.

        epoll_fd_.reset(::epoll_create1(EPOLL_CLOEXEC));
        if (!epoll_fd_.valid()) {
            ALOGE("epoll_create1 failed: %s", std::strerror(errno));
            return false;
        }

        if (!add_epoll_fd(signal_fd_.get(), EPOLLIN)) return false;
        if (!add_epoll_fd(genoff_listen_fd_.get(), EPOLLIN)) return false;
        if (qrtr_fd_.valid()) {
            (void)add_epoll_fd(qrtr_fd_.get(), EPOLLIN);
        }

        ALOGI("Yasvara time_daemon initialized (genoff=\\0%s, qmi_svc=0x%02x, qrtr=%s)",
              kGenoffAbstractName, kQmiServiceTime, qrtr_fd_.valid() ? "active" : "inactive");
        return true;
    }

    int run() noexcept {
        struct epoll_event events[kMaxEpollEvents]{};
        while (!stop_requested_) {
            const int n = ::epoll_wait(epoll_fd_.get(), events, kMaxEpollEvents, -1);
            if (n < 0) {
                if (errno == EINTR) continue;
                ALOGE("epoll_wait failed: %s", std::strerror(errno));
                return 1;
            }
            for (int i = 0; i < n; ++i) {
                const int fd = events[i].data.fd;
                const uint32_t ev = events[i].events;

                if (fd == signal_fd_.get()) {
                    handle_signal();
                } else if (fd == genoff_listen_fd_.get()) {
                    accept_genoff_clients();
                } else if (qrtr_fd_.valid() && fd == qrtr_fd_.get()) {
                    drain_qrtr_packets();
                } else {
                    handle_client_event(fd, ev);
                }
            }
        }
        cleanup_clients();
        ALOGI("Yasvara time_daemon exiting cleanly (gen=%" PRIu64 ")", offsets_.generation());
        return 0;
    }

private:
    void init_bases_from_storage() noexcept {
        int64_t rtc_ms = 0;
        const bool have_rtc = read_rtc_ms(rtc_ms);

        for (uint32_t base = 1; base < ATS_MAX; ++base) {
            int64_t persisted_ms = 0;
            if (load_persisted_offset(base, persisted_ms)) {
                offsets_.write_offset(base, persisted_ms,
                                      kFlagInitialized | kFlagValid | kFlagPersisted);
            } else {
                offsets_.write_offset(base, 0, kFlagInitialized);
            }
        }

        // Apply persisted ATS_TOD offset to system clock at boot if valid and ahead of current time.
        int64_t tod_offset_ms = 0;
        uint32_t tod_flags = 0;
        if (have_rtc && offsets_.read_slot(ATS_TOD, tod_offset_ms, tod_flags) &&
            (tod_flags & kFlagValid) != 0u && tod_offset_ms > 0) {
            const int64_t candidate_ms = rtc_ms + tod_offset_ms;
            const int64_t now_ms = read_realtime_ms();
            if (candidate_ms >= kMinValidEpochMs && candidate_ms < kMaxValidEpochMs &&
                candidate_ms > now_ms) {
                if (set_system_tod_ms(candidate_ms)) {
                    ALOGI("Boot TOD restored from ats_1: %" PRId64 " ms (rtc=%" PRId64
                          " offset=%" PRId64 ")",
                          candidate_ms, rtc_ms, tod_offset_ms);
                }
            }
        }
    }

    bool init_signal_fd() noexcept {
        sigset_t mask;
        ::sigemptyset(&mask);
        ::sigaddset(&mask, SIGTERM);
        ::sigaddset(&mask, SIGINT);
        ::sigaddset(&mask, SIGHUP);
        if (::sigprocmask(SIG_BLOCK, &mask, nullptr) != 0) {
            ALOGE("sigprocmask failed: %s", std::strerror(errno));
            return false;
        }
        ::signal(SIGPIPE, SIG_IGN);
        signal_fd_.reset(::signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC));
        if (!signal_fd_.valid()) {
            ALOGE("signalfd failed: %s", std::strerror(errno));
            return false;
        }
        return true;
    }

    bool init_genoff_socket() noexcept {
        genoff_listen_fd_.reset(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        if (!genoff_listen_fd_.valid()) {
            ALOGE("socket(AF_UNIX) failed: %s", std::strerror(errno));
            return false;
        }

        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        // Abstract Unix socket "\0time_genoff" matching libtime_genoff.so (addrlen = 14).
        constexpr size_t kNameLen = sizeof(kGenoffAbstractName) - 1;
        addr.sun_path[0] = '\0';
        std::memcpy(addr.sun_path + 1, kGenoffAbstractName, kNameLen);
        const socklen_t addrlen =
            static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1 + kNameLen);

        if (::bind(genoff_listen_fd_.get(), reinterpret_cast<const struct sockaddr*>(&addr),
                   addrlen) != 0) {
            ALOGE("bind(\\0%s) failed: %s", kGenoffAbstractName, std::strerror(errno));
            return false;
        }
        if (::listen(genoff_listen_fd_.get(), 16) != 0) {
            ALOGE("listen(\\0%s) failed: %s", kGenoffAbstractName, std::strerror(errno));
            return false;
        }
        return true;
    }

    void init_qrtr_socket() noexcept {
        qrtr_fd_.reset(::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        if (!qrtr_fd_.valid()) {
            ALOGW("socket(AF_QIPCRTR) unavailable (%s); running in local RTC/genoff mode",
                  std::strerror(errno));
            return;
        }

        // Kernel qrtr_create() already auto-assigns an ephemeral local (node, port);
        // calling bind() with sq_port == 0 returns -EINVAL in net/qrtr/af_qrtr.c.
        struct sockaddr_qrtr local {};
        socklen_t local_len = sizeof(local);
        if (::getsockname(qrtr_fd_.get(), reinterpret_cast<struct sockaddr*>(&local),
                          &local_len) != 0) {
            ALOGW("getsockname(AF_QIPCRTR) failed: %s", std::strerror(errno));
            qrtr_fd_.reset();
            return;
        }
        local_qrtr_node_ = local.sq_node;

        // Subscribe to QMI TIME service (0x18) discovery via QRTR control port.
        struct qrtr_ctrl_pkt lookup {};
        lookup.cmd = QRTR_TYPE_NEW_LOOKUP;
        lookup.server.service = kQmiServiceTime;
        lookup.server.instance = 0;

        struct sockaddr_qrtr ctrl {};
        ctrl.sq_family = AF_QIPCRTR;
        ctrl.sq_node = local_qrtr_node_;
        ctrl.sq_port = QRTR_PORT_CTRL;

        if (::sendto(qrtr_fd_.get(), &lookup, sizeof(lookup), 0,
                     reinterpret_cast<const struct sockaddr*>(&ctrl), sizeof(ctrl)) < 0) {
            ALOGW("QRTR_TYPE_NEW_LOOKUP(0x%02x) failed: %s", kQmiServiceTime,
                  std::strerror(errno));
        }
    }

    bool add_epoll_fd(int fd, uint32_t events) noexcept {
        struct epoll_event ev {};
        ev.events = events;
        ev.data.fd = fd;
        if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_ADD, fd, &ev) != 0) {
            ALOGE("epoll_ctl(ADD, fd=%d) failed: %s", fd, std::strerror(errno));
            return false;
        }
        return true;
    }

    void handle_signal() noexcept {
        struct signalfd_siginfo info {};
        while (::read(signal_fd_.get(), &info, sizeof(info)) ==
               static_cast<ssize_t>(sizeof(info))) {
            if (info.ssi_signo == SIGTERM || info.ssi_signo == SIGINT) {
                stop_requested_ = true;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Unix genoff Client Handling
    // -----------------------------------------------------------------------

    void accept_genoff_clients() noexcept {
        for (;;) {
            const int cfd = ::accept4(genoff_listen_fd_.get(), nullptr, nullptr,
                                      SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                ALOGW("accept4 failed: %s", std::strerror(errno));
                break;
            }

            ClientSlot* slot = alloc_client_slot();
            if (slot == nullptr) {
                ALOGW("Client table full (%zu); dropping connection", kMaxClients);
                ::close(cfd);
                continue;
            }
            slot->fd = cfd;
            slot->rx_len = 0;
            if (!add_epoll_fd(cfd, EPOLLIN | EPOLLRDHUP)) {
                close_client_slot(*slot);
            }
        }
    }

    ClientSlot* alloc_client_slot() noexcept {
        for (ClientSlot& c : clients_) {
            if (c.fd < 0) return &c;
        }
        return nullptr;
    }

    ClientSlot* find_client_slot(int fd) noexcept {
        for (ClientSlot& c : clients_) {
            if (c.fd == fd) return &c;
        }
        return nullptr;
    }

    void close_client_slot(ClientSlot& slot) noexcept {
        if (slot.fd >= 0) {
            (void)::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_DEL, slot.fd, nullptr);
            ::close(slot.fd);
            slot.fd = -1;
            slot.rx_len = 0;
        }
    }

    void cleanup_clients() noexcept {
        for (ClientSlot& c : clients_) {
            close_client_slot(c);
        }
    }

    void handle_client_event(int fd, uint32_t ev) noexcept {
        ClientSlot* slot = find_client_slot(fd);
        if (slot == nullptr) {
            ::close(fd);
            return;
        }
        if ((ev & (EPOLLERR | EPOLLHUP)) != 0u && (ev & EPOLLIN) == 0u) {
            close_client_slot(*slot);
            return;
        }

        while (slot->rx_len < sizeof(GenoffWirePacket)) {
            const ssize_t n = ::recv(slot->fd, slot->rx_buf + slot->rx_len,
                                     sizeof(GenoffWirePacket) - slot->rx_len, MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                close_client_slot(*slot);
                return;
            }
            if (n == 0) {
                close_client_slot(*slot);
                return;
            }
            slot->rx_len += static_cast<size_t>(n);
        }

        GenoffWirePacket pkt{};
        std::memcpy(&pkt, slot->rx_buf, sizeof(pkt));
        slot->rx_len = 0;

        process_genoff_packet(pkt);

        // Send 32-byte response back to libtime_genoff.so client.
        const uint8_t* out = reinterpret_cast<const uint8_t*>(&pkt);
        size_t sent = 0;
        while (sent < sizeof(pkt)) {
            const ssize_t n = ::send(slot->fd, out + sent, sizeof(pkt) - sent, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            sent += static_cast<size_t>(n);
        }

        // libtime_genoff.so uses one request/response per connection; close if peer hung up.
        if ((ev & EPOLLRDHUP) != 0u) {
            close_client_slot(*slot);
        }
    }

    void process_genoff_packet(GenoffWirePacket& pkt) noexcept {
        pkt.result = -EINVAL;
        if (pkt.base < 0 || static_cast<uint32_t>(pkt.base) >= ATS_MAX) {
            ALOGW("genoff: invalid base=%d", pkt.base);
            return;
        }
        const uint32_t base = static_cast<uint32_t>(pkt.base);

        switch (pkt.operation) {
            case T_GET: {
                int64_t rtc_ms = 0;
                if (!read_rtc_ms(rtc_ms)) {
                    pkt.result = -EIO;
                    return;
                }
                int64_t offset_ms = 0;
                uint32_t flags = 0;
                if (!offsets_.read_slot(base, offset_ms, flags)) {
                    pkt.result = -EIO;
                    return;
                }
                const int64_t total_ms = (base == ATS_RTC) ? rtc_ms : (rtc_ms + offset_ms);
                uint64_t out_val = 0;
                if (!ms_to_unit(pkt.unit, total_ms, out_val)) {
                    pkt.result = -EINVAL;
                    return;
                }
                pkt.value = out_val;
                pkt.result = 0;
                break;
            }

            case T_SET: {
                if (base == ATS_RTC) {
                    pkt.result = -EPERM;
                    return;
                }
                int64_t target_ms = 0;
                if (!unit_to_ms(pkt.unit, pkt.value, target_ms)) {
                    pkt.result = -EINVAL;
                    return;
                }
                int64_t rtc_ms = 0;
                if (!read_rtc_ms(rtc_ms)) {
                    pkt.result = -EIO;
                    return;
                }
                const int64_t new_offset_ms = target_ms - rtc_ms;
                const bool persisted = persist_offset_atomic(base, new_offset_ms);
                offsets_.write_offset(
                    base, new_offset_ms,
                    kFlagInitialized | kFlagValid | (persisted ? kFlagPersisted : 0u));

                if (base == ATS_TOD) {
                    (void)set_system_tod_ms(target_ms);
                }
                broadcast_qmi_genoff_set(base, static_cast<uint64_t>(new_offset_ms));
                pkt.result = 0;
                break;
            }

            case T_IS_SET: {
                int64_t offset_ms = 0;
                uint32_t flags = 0;
                if (!offsets_.read_slot(base, offset_ms, flags)) {
                    pkt.result = -EIO;
                    return;
                }
                pkt.value = ((flags & kFlagValid) != 0u) ? 1u : 0u;
                pkt.result = 0;
                break;
            }

            case T_DISABLE: {
                offsets_.update_flags(base, kFlagDisabled, 0u);
                pkt.result = 0;
                break;
            }

            case T_ENABLE: {
                offsets_.update_flags(base, 0u, kFlagDisabled);
                pkt.result = 0;
                break;
            }

            default:
                ALOGW("genoff: unsupported op=%d for base=%u", pkt.operation, base);
                pkt.result = -EINVAL;
                break;
        }
    }

    // -----------------------------------------------------------------------
    // AF_QIPCRTR QMI TIME (0x18) Handling
    // -----------------------------------------------------------------------

    void drain_qrtr_packets() noexcept {
        uint8_t buf[512]{};
        for (;;) {
            struct sockaddr_qrtr src {};
            socklen_t src_len = sizeof(src);
            const ssize_t n = ::recvfrom(qrtr_fd_.get(), buf, sizeof(buf), MSG_DONTWAIT,
                                         reinterpret_cast<struct sockaddr*>(&src), &src_len);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                ALOGW("recvfrom(AF_QIPCRTR) failed: %s", std::strerror(errno));
                break;
            }
            if (n == 0) break;

            if (src.sq_port == QRTR_PORT_CTRL) {
                handle_qrtr_ctrl(buf, static_cast<size_t>(n));
            } else {
                handle_qmi_message(src, buf, static_cast<size_t>(n));
            }
        }
    }

    void handle_qrtr_ctrl(const uint8_t* data, size_t len) noexcept {
        if (len < sizeof(uint32_t)) return;
        struct qrtr_ctrl_pkt pkt {};
        std::memcpy(&pkt, data, (len < sizeof(pkt)) ? len : sizeof(pkt));

        if (pkt.cmd == QRTR_TYPE_NEW_SERVER) {
            if (pkt.server.node == 0 && pkt.server.port == 0) return;  // End-of-list sentinel.
            if (pkt.server.service != kQmiServiceTime) return;
            register_qmi_server(pkt.server.node, pkt.server.port, pkt.server.instance);
        } else if (pkt.cmd == QRTR_TYPE_DEL_SERVER) {
            if (pkt.server.service != kQmiServiceTime) return;
            unregister_qmi_server(pkt.server.node, pkt.server.port);
        }
    }

    void register_qmi_server(uint32_t node, uint32_t port, uint32_t instance) noexcept {
        QmiServerEndpoint* free_slot = nullptr;
        for (QmiServerEndpoint& ep : qmi_servers_) {
            if (ep.active && ep.node == node && ep.port == port) {
                ep.instance = instance;
                return;
            }
            if (!ep.active && free_slot == nullptr) {
                free_slot = &ep;
            }
        }
        if (free_slot == nullptr) {
            ALOGW("QMI TIME server table full; ignoring node=%u port=%u", node, port);
            return;
        }
        free_slot->active = true;
        free_slot->node = node;
        free_slot->port = port;
        free_slot->instance = instance;
        ALOGI("QMI TIME (0x%02x) server online: node=%u port=%u instance=0x%x", kQmiServiceTime,
              node, port, instance);

        // Enable TOD/RTC/3GPP/GPS indications from this QMI TIME server.
        send_qmi_turn_on_ind(*free_slot,
                             kQmiTimeIndAtsRtc | kQmiTimeIndAtsTod | kQmiTimeIndAts3gpp |
                                 kQmiTimeIndAtsGps);

        // Push current valid ATS_TOD offset to newly discovered peripheral.
        int64_t tod_offset_ms = 0;
        uint32_t tod_flags = 0;
        if (offsets_.read_slot(ATS_TOD, tod_offset_ms, tod_flags) &&
            (tod_flags & kFlagValid) != 0u) {
            send_qmi_genoff_set(*free_slot, ATS_TOD, static_cast<uint64_t>(tod_offset_ms));
        }
    }

    void unregister_qmi_server(uint32_t node, uint32_t port) noexcept {
        for (QmiServerEndpoint& ep : qmi_servers_) {
            if (ep.active && ep.node == node && ep.port == port) {
                ep.active = false;
                ALOGI("QMI TIME (0x%02x) server offline: node=%u port=%u", kQmiServiceTime, node,
                      port);
                return;
            }
        }
    }

    uint16_t next_qmi_txn_id() noexcept {
        uint16_t id = ++qmi_txn_id_;
        if (id == 0) id = ++qmi_txn_id_;
        return id;
    }

    void send_qmi_turn_on_ind(const QmiServerEndpoint& ep, uint32_t ind_mask) noexcept {
        if (!qrtr_fd_.valid() || !ep.active) return;

        // 7-byte QMI header + TLV 0x01 (u32 msg/indication mask, 7 bytes) = 14 bytes.
        uint8_t msg[14]{};
        msg[0] = kQmiCtrlFlagRequest;
        write_le16(msg + 1, next_qmi_txn_id());
        write_le16(msg + 3, kQmiTimeTurnOnIndReq);
        write_le16(msg + 5, 7u);
        msg[7] = 0x01u;
        write_le16(msg + 8, 4u);
        write_le32(msg + 10, ind_mask);

        struct sockaddr_qrtr dst {};
        dst.sq_family = AF_QIPCRTR;
        dst.sq_node = ep.node;
        dst.sq_port = ep.port;
        (void)::sendto(qrtr_fd_.get(), msg, sizeof(msg), MSG_DONTWAIT,
                       reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
    }

    void send_qmi_genoff_set(const QmiServerEndpoint& ep, uint32_t base,
                             uint64_t generic_offset_ms) noexcept {
        if (!qrtr_fd_.valid() || !ep.active) return;

        // 7-byte QMI header + TLV 0x01 (u32 base, 7 bytes) + TLV 0x02 (u64 offset, 11 bytes) = 25.
        uint8_t msg[25]{};
        msg[0] = kQmiCtrlFlagRequest;
        write_le16(msg + 1, next_qmi_txn_id());
        write_le16(msg + 3, kQmiTimeGenoffSetReq);
        write_le16(msg + 5, 18u);

        msg[7] = 0x01u;
        write_le16(msg + 8, 4u);
        write_le32(msg + 10, base);

        msg[14] = 0x02u;
        write_le16(msg + 15, 8u);
        write_le64(msg + 17, generic_offset_ms);

        struct sockaddr_qrtr dst {};
        dst.sq_family = AF_QIPCRTR;
        dst.sq_node = ep.node;
        dst.sq_port = ep.port;
        (void)::sendto(qrtr_fd_.get(), msg, sizeof(msg), MSG_DONTWAIT,
                       reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
    }

    void broadcast_qmi_genoff_set(uint32_t base, uint64_t generic_offset_ms) noexcept {
        for (const QmiServerEndpoint& ep : qmi_servers_) {
            if (ep.active) {
                send_qmi_genoff_set(ep, base, generic_offset_ms);
            }
        }
    }

    void handle_qmi_message(const struct sockaddr_qrtr& src, const uint8_t* data,
                            size_t len) noexcept {
        if (len < 7u) return;
        const uint8_t ctrl = data[0];
        const uint16_t msg_id = read_le16(data + 3);
        const uint16_t payload_len = read_le16(data + 5);
        if (len < 7u + static_cast<size_t>(payload_len)) return;

        const uint8_t* payload = data + 7u;

        if (ctrl == kQmiCtrlFlagIndication) {
            handle_qmi_indication(src, msg_id, payload, payload_len);
        } else if (ctrl == kQmiCtrlFlagResponse) {
            handle_qmi_response(msg_id, payload, payload_len);
        }
    }

    void handle_qmi_indication(const struct sockaddr_qrtr& src, uint16_t msg_id,
                               const uint8_t* payload, size_t payload_len) noexcept {
        uint32_t base = 0;
        if (!ind_msg_id_to_base(msg_id, base)) return;

        bool got_offset = false;
        uint64_t offset_raw = 0;
        size_t off = 0;
        while (off + 3u <= payload_len) {
            const uint8_t tlv_type = payload[off];
            const uint16_t tlv_len = read_le16(payload + off + 1);
            off += 3u;
            if (off + tlv_len > payload_len) break;

            if (tlv_type == 0x01u && tlv_len >= 8u) {
                offset_raw = read_le64(payload + off);
                got_offset = true;
            }
            off += tlv_len;
        }
        if (!got_offset) return;

        int64_t cur_offset = 0;
        uint32_t cur_flags = 0;
        if (offsets_.read_slot(base, cur_offset, cur_flags) &&
            (cur_flags & kFlagDisabled) != 0u) {
            ALOGI("Ignoring QMI indication for disabled base=%u from node=%u", base, src.sq_node);
            return;
        }

        const int64_t new_offset_ms = static_cast<int64_t>(offset_raw);
        const bool persisted =
            (base != ATS_RTC) ? persist_offset_atomic(base, new_offset_ms) : false;
        offsets_.write_offset(base, new_offset_ms,
                              kFlagInitialized | kFlagValid | (persisted ? kFlagPersisted : 0u));

        if (base == ATS_TOD && delta_time_enabled_) {
            int64_t rtc_ms = 0;
            if (read_rtc_ms(rtc_ms)) {
                (void)set_system_tod_ms(rtc_ms + new_offset_ms);
            }
        }
    }

    void handle_qmi_response(uint16_t msg_id, const uint8_t* payload,
                             size_t payload_len) noexcept {
        bool qmi_ok = false;
        uint16_t qmi_err = 0;
        bool got_base = false;
        bool got_offset = false;
        uint32_t base = 0;
        uint64_t offset_raw = 0;

        size_t off = 0;
        while (off + 3u <= payload_len) {
            const uint8_t tlv_type = payload[off];
            const uint16_t tlv_len = read_le16(payload + off + 1);
            off += 3u;
            if (off + tlv_len > payload_len) break;

            if (tlv_type == 0x02u && tlv_len >= 4u) {
                const uint16_t res = read_le16(payload + off);
                qmi_err = read_le16(payload + off + 2);
                qmi_ok = (res == 0u);
            } else if (msg_id == kQmiTimeGenoffGetReq) {
                if (tlv_type == 0x10u && tlv_len >= 4u) {
                    base = read_le32(payload + off);
                    got_base = true;
                } else if (tlv_type == 0x11u && tlv_len >= 8u) {
                    offset_raw = read_le64(payload + off);
                    got_offset = true;
                }
            }
            off += tlv_len;
        }

        if (!qmi_ok) {
            ALOGW("QMI TIME resp msg=0x%04x failed (err=0x%04x)", msg_id, qmi_err);
            return;
        }

        if (msg_id == kQmiTimeGenoffGetReq && got_base && got_offset && base < ATS_MAX) {
            const int64_t new_offset_ms = static_cast<int64_t>(offset_raw);
            const bool persisted =
                (base != ATS_RTC) ? persist_offset_atomic(base, new_offset_ms) : false;
            offsets_.write_offset(
                base, new_offset_ms,
                kFlagInitialized | kFlagValid | (persisted ? kFlagPersisted : 0u));
        }
    }

    OffsetTable offsets_{};
    UniqueFd epoll_fd_{};
    UniqueFd signal_fd_{};
    UniqueFd genoff_listen_fd_{};
    UniqueFd qrtr_fd_{};
    uint32_t local_qrtr_node_{0};
    uint16_t qmi_txn_id_{0};
    bool delta_time_enabled_{true};
    bool stop_requested_{false};
    std::array<ClientSlot, kMaxClients> clients_{};
    std::array<QmiServerEndpoint, kMaxQmiServers> qmi_servers_{};
};

}  // namespace
}  // namespace yasvara::time_daemon

int main() {
    yasvara::time_daemon::TimeDaemon daemon;
    if (!daemon.init()) {
        return 1;
    }
    return daemon.run();
}
