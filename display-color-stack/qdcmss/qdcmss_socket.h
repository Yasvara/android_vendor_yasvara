#ifndef YASVARA_DISPLAY_COLOR_STACK_QDCMSS_SOCKET_H_
#define YASVARA_DISPLAY_COLOR_STACK_QDCMSS_SOCKET_H_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <unistd.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace qdcmss {

constexpr const char* kControlSocketName = "qdcmsocket";
constexpr const char* kDefaultSocketPath = "/dev/socket/qdcmsocket";
constexpr const char* kLogTag = "QDCMSocketService";

constexpr uint32_t kRequestMagic = 0x5144434Du;   // "QDCM"
constexpr uint32_t kResponseMagic = 0x51444352u;  // "QDCR"
constexpr uint16_t kProtocolVersion = 1u;

constexpr size_t kHeaderSize = 16u;
constexpr size_t kBlockSize = 64u;
constexpr size_t kMaxPayloadSize = 4096u;
constexpr size_t kMaxPacketSize = kHeaderSize + kMaxPayloadSize;
constexpr size_t kMaxClients = 16u;
constexpr int kListenBacklog = 8;

constexpr uint32_t kChecksumMixConst = 0x9E3779B9u;
constexpr uint32_t kTailFnvPrime = 0x01000193u;

enum class CommandId : uint16_t {
    kPing = 0x0000u,
    kGetGlobalColorBalanceRange = 0x0001u,
    kSetGlobalColorBalance = 0x0002u,
    kSetGlobalColorBalanceConfig = 0x0003u,
    kSetGlobalColorFillPatternConfig = 0x0004u,
    kGetGlobalMemColorConfig = 0x0005u,
    kSetGlobalMemColorConfig = 0x0006u,
    kGetGlobalMemColorConfigOffset = 0x0007u,
    kSetGlobalMemColorConfigOffset = 0x0008u,
    kGetGlobalMemColorProtection = 0x0009u,
    kSetGlobalMemColorProtection = 0x000Au,
    kGetGlobalMemColorRange = 0x000Bu,
    kSetGlobalMemColorRange = 0x000Cu,
    kStartSaveMode = 0x0010u,
    kStopSaveMode = 0x0011u,
    kSaveQdcmMode = 0x0012u,
};

enum class StatusCode : int16_t {
    kOk = 0,
    kErrBadMagic = -1,
    kErrBadVersion = -2,
    kErrBadLength = -3,
    kErrBadChecksum = -4,
    kErrUnknownCommand = -5,
    kErrNotSupported = -6,
    kErrIo = -7,
};

struct PacketHeader {
    uint32_t magic;
    uint16_t version;
    uint16_t command;
    uint32_t payload_len;
    uint32_t checksum;
};

struct ResponseHeader {
    uint32_t magic;
    uint16_t version;
    int16_t status;
    uint32_t payload_len;
    uint32_t checksum;
};

static_assert(sizeof(PacketHeader) == kHeaderSize, "PacketHeader must be 16 bytes");
static_assert(sizeof(ResponseHeader) == kHeaderSize, "ResponseHeader must be 16 bytes");

// RAII file descriptor wrapper guaranteeing zero FD leaks.
class UniqueFd {
public:
    UniqueFd() noexcept : fd_(-1) {}
    explicit UniqueFd(int fd) noexcept : fd_(fd) {}
    ~UniqueFd() noexcept { reset(); }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset(other.fd_);
            other.fd_ = -1;
        }
        return *this;
    }

    int get() const noexcept { return fd_; }
    bool valid() const noexcept { return fd_ >= 0; }

    int release() noexcept {
        const int fd = fd_;
        fd_ = -1;
        return fd;
    }

    void reset(int new_fd = -1) noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = new_fd;
    }

private:
    int fd_;
};

inline uint32_t LoadLe32(const uint8_t* ptr) noexcept {
    return static_cast<uint32_t>(ptr[0]) |
           (static_cast<uint32_t>(ptr[1]) << 8) |
           (static_cast<uint32_t>(ptr[2]) << 16) |
           (static_cast<uint32_t>(ptr[3]) << 24);
}

inline uint32_t RotateLeft32(uint32_t v, unsigned shift) noexcept {
    return (v << shift) | (v >> (32u - shift));
}

// Fast 64-byte payload copy + 32-bit framing checksum.
// Uses handwritten AArch64 NEON on __aarch64__ (strictly NO SVE/SVE2),
// with a bit-for-bit identical scalar fallback on other architectures.
inline uint32_t CopyPayloadAndChecksum(uint8_t* dst, const uint8_t* src, size_t len) noexcept {
    if (len == 0u || src == nullptr) {
        return 0u;
    }

    size_t offset = 0u;
    uint32_t sum = 0u;

#if defined(__aarch64__)
    const uint32x4_t kMix = vdupq_n_u32(kChecksumMixConst);
    uint32x4_t acc = vdupq_n_u32(0u);

    while (offset + kBlockSize <= len) {
        const uint8x16_t b0 = vld1q_u8(src + offset);
        const uint8x16_t b1 = vld1q_u8(src + offset + 16u);
        const uint8x16_t b2 = vld1q_u8(src + offset + 32u);
        const uint8x16_t b3 = vld1q_u8(src + offset + 48u);

        if (dst != nullptr) {
            vst1q_u8(dst + offset, b0);
            vst1q_u8(dst + offset + 16u, b1);
            vst1q_u8(dst + offset + 32u, b2);
            vst1q_u8(dst + offset + 48u, b3);
        }

        const uint32x4_t w0 = vreinterpretq_u32_u8(b0);
        const uint32x4_t w1 = vreinterpretq_u32_u8(b1);
        const uint32x4_t w2 = vreinterpretq_u32_u8(b2);
        const uint32x4_t w3 = vreinterpretq_u32_u8(b3);

        acc = vaddq_u32(veorq_u32(acc, w0), kMix);
        acc = vorrq_u32(vshlq_n_u32(acc, 5), vshrq_n_u32(acc, 27));

        acc = vaddq_u32(veorq_u32(acc, w1), kMix);
        acc = vorrq_u32(vshlq_n_u32(acc, 5), vshrq_n_u32(acc, 27));

        acc = vaddq_u32(veorq_u32(acc, w2), kMix);
        acc = vorrq_u32(vshlq_n_u32(acc, 5), vshrq_n_u32(acc, 27));

        acc = vaddq_u32(veorq_u32(acc, w3), kMix);
        acc = vorrq_u32(vshlq_n_u32(acc, 5), vshrq_n_u32(acc, 27));

        offset += kBlockSize;
    }

    sum = vaddvq_u32(acc);
#else
    uint32_t acc[4] = {0u, 0u, 0u, 0u};

    while (offset + kBlockSize <= len) {
        if (dst != nullptr) {
            std::memcpy(dst + offset, src + offset, kBlockSize);
        }

        for (size_t chunk = 0u; chunk < 4u; ++chunk) {
            const uint8_t* p = src + offset + (chunk * 16u);
            for (size_t lane = 0u; lane < 4u; ++lane) {
                const uint32_t w = LoadLe32(p + (lane * 4u));
                acc[lane] = RotateLeft32((acc[lane] ^ w) + kChecksumMixConst, 5u);
            }
        }

        offset += kBlockSize;
    }

    sum = acc[0] + acc[1] + acc[2] + acc[3];
#endif

    for (size_t i = offset; i < len; ++i) {
        const uint8_t byte = src[i];
        if (dst != nullptr) {
            dst[i] = byte;
        }
        sum = (sum ^ static_cast<uint32_t>(byte)) * kTailFnvPrime;
    }

    return sum;
}

inline uint32_t ComputePayloadChecksum(const uint8_t* src, size_t len) noexcept {
    return CopyPayloadAndChecksum(nullptr, src, len);
}

inline void CopySanitizeAscii(uint8_t* dst, const uint8_t* src, size_t len) noexcept {
    if (dst == nullptr || src == nullptr || len == 0u) {
        return;
    }

    size_t offset = 0u;

#if defined(__aarch64__)
    const uint8x16_t kZero = vdupq_n_u8(0x00u);
    const uint8x16_t kSpace = vdupq_n_u8(0x20u);
    const uint8x16_t kMaxPrintable = vdupq_n_u8(0x7Eu);

    while (offset + kBlockSize <= len) {
        for (size_t chunk = 0u; chunk < 4u; ++chunk) {
            const uint8x16_t v = vld1q_u8(src + offset + (chunk * 16u));
            const uint8x16_t is_zero = vceqq_u8(v, kZero);
            const uint8x16_t is_ctrl = vcltq_u8(v, kSpace);
            const uint8x16_t is_high = vcgtq_u8(v, kMaxPrintable);
            const uint8x16_t bad = vandq_u8(vorrq_u8(is_ctrl, is_high), vmvnq_u8(is_zero));
            const uint8x16_t out = vbslq_u8(bad, kSpace, v);
            vst1q_u8(dst + offset + (chunk * 16u), out);
        }
        offset += kBlockSize;
    }
#endif

    for (size_t i = offset; i < len; ++i) {
        const uint8_t c = src[i];
        const bool is_valid = (c == 0x00u) || (c >= 0x20u && c <= 0x7Eu);
        dst[i] = is_valid ? c : 0x20u;
    }
}

}  // namespace qdcmss

#endif  // YASVARA_DISPLAY_COLOR_STACK_QDCMSS_SOCKET_H_
