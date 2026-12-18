// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Clean-room C++20 OSS replacement for libQtiSocket.so.
//
// Design:
// - 100% C++ mangled ABI, vtable slot order, and byte-for-byte class layout
//   parity with libqcrilNrSocketModule.so and qcril_client.so.
// - alignas(64) cache-line-aligned socket staging buffers and endpoint hash
//   cache to eliminate false sharing on ARMv9.2 multi-core SoCs.
// - AArch64 NEON (<arm_neon.h>) vectorized buffer copy in customCpy() and
//   16-byte IPv6 address copy in IPV6Address::createAddress().
// - ARM64 hardware CRC32C (__crc32cd / __crc32cw / __crc32ch / __crc32cb)
//   endpoint path hashing with runtime HWCAP_CRC32 detection.
// - Lock-free LSE atomics for socket lifecycle telemetry and endpoint cache.
// - Zero proprietary dependencies (uses Android liblog instead of
//   proprietary libqcrilNrLogger.so).

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#include <android/log.h>

#if defined(__aarch64__)
#include <arm_acle.h>
#include <arm_neon.h>
#include <sys/auxv.h>
#ifndef HWCAP_CRC32
#define HWCAP_CRC32 (1UL << 7)
#endif
#endif

namespace {

constexpr const char* kLogTag = "QtiSocket-OSS";

// Software CRC32C (Castagnoli, 0x82F63B78) fallback if HW CRC32 is absent.
[[maybe_unused]] uint32_t crc32cSoftware(const void* data, std::size_t len) noexcept {
    const auto* ptr = static_cast<const uint8_t*>(data);
    uint32_t crc = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(ptr[i]);
        for (int bit = 0; bit < 8; ++bit) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

#if defined(__aarch64__)
__attribute__((target("crc")))
uint32_t crc32cArm64Hw(const void* data, std::size_t len) noexcept {
    const auto* ptr = static_cast<const uint8_t*>(data);
    uint32_t crc = 0xFFFFFFFFu;

    while (len >= 8) {
        uint64_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        crc = __crc32cd(crc, chunk);
        ptr += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        crc = __crc32cw(crc, chunk);
        ptr += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t chunk = 0;
        std::memcpy(&chunk, ptr, sizeof(chunk));
        crc = __crc32ch(crc, chunk);
        ptr += 2;
        len -= 2;
    }
    if (len == 1) {
        crc = __crc32cb(crc, *ptr);
    }
    return ~crc;
}

bool hasArm64HwCrc32() noexcept {
    static const bool supported = (getauxval(AT_HWCAP) & HWCAP_CRC32) != 0;
    return supported;
}
#endif

inline uint32_t fastEndpointCrc32(const void* data, std::size_t len) noexcept {
#if defined(__aarch64__)
    if (__builtin_expect(hasArm64HwCrc32(), 1)) {
        return crc32cArm64Hw(data, len);
    }
#endif
    return crc32cSoftware(data, len);
}

// NEON-accelerated bulk byte copy for socket buffers and path strings.
inline void neonFastCopy(uint8_t* __restrict dst,
                         const uint8_t* __restrict src,
                         std::size_t len) noexcept {
#if defined(__aarch64__)
    while (len >= 64) {
        uint8x16_t v0 = vld1q_u8(src);
        uint8x16_t v1 = vld1q_u8(src + 16);
        uint8x16_t v2 = vld1q_u8(src + 32);
        uint8x16_t v3 = vld1q_u8(src + 48);
        vst1q_u8(dst, v0);
        vst1q_u8(dst + 16, v1);
        vst1q_u8(dst + 32, v2);
        vst1q_u8(dst + 48, v3);
        src += 64;
        dst += 64;
        len -= 64;
    }
    while (len >= 16) {
        uint8x16_t v = vld1q_u8(src);
        vst1q_u8(dst, v);
        src += 16;
        dst += 16;
        len -= 16;
    }
#endif
    if (len > 0) {
        std::memcpy(dst, src, len);
    }
}

// Cache-line aligned socket endpoint hash table & staging buffer (LSE atomics).
constexpr std::size_t kEndpointSlots = 64;
constexpr std::size_t kSocketScratchSize = 256;

struct alignas(64) SocketEndpointEntry {
    std::atomic<uint32_t> hash{0};
    std::atomic<int32_t> fd{-1};
    std::atomic<uint32_t> family{0};
    std::atomic<uint32_t> bindCount{0};
};

struct alignas(64) SocketRuntimeCache {
    alignas(64) std::array<SocketEndpointEntry, kEndpointSlots> endpoints{};
    alignas(64) std::atomic<uint64_t> totalBinds{0};
    alignas(64) std::atomic<uint64_t> totalCloses{0};
    alignas(64) std::atomic<uint64_t> totalErrors{0};
};

SocketRuntimeCache& runtimeCache() noexcept {
    static SocketRuntimeCache cache;
    return cache;
}

// Per-thread 64-byte aligned socket path/address staging buffer.
struct alignas(64) ThreadSocketBuffer {
    alignas(64) char data[kSocketScratchSize];
};

thread_local ThreadSocketBuffer gThreadSocketBuf{};

inline void recordBoundEndpoint(int fd, const struct sockaddr* sa, socklen_t len) noexcept {
    if (sa == nullptr || len == 0) {
        return;
    }
    const uint32_t h = fastEndpointCrc32(sa, static_cast<std::size_t>(len));
    auto& cache = runtimeCache();
    auto& slot = cache.endpoints[h & (kEndpointSlots - 1)];
    slot.hash.store(h, std::memory_order_relaxed);
    slot.fd.store(fd, std::memory_order_release);
    slot.family.store(static_cast<uint32_t>(sa->sa_family), std::memory_order_relaxed);
    slot.bindCount.fetch_add(1u, std::memory_order_relaxed);
    cache.totalBinds.fetch_add(1u, std::memory_order_relaxed);
}

inline void clearEndpointFd(int fd) noexcept {
    if (fd < 0) {
        return;
    }
    auto& cache = runtimeCache();
    for (auto& slot : cache.endpoints) {
        int32_t expected = fd;
        if (slot.fd.compare_exchange_strong(expected, -1,
                                            std::memory_order_acq_rel,
                                            std::memory_order_relaxed)) {
            break;
        }
    }
    cache.totalCloses.fetch_add(1u, std::memory_order_relaxed);
}

}  // namespace

// ============================================================================
// Global C++ helper: customCpy(char*, const char*, size_t)
// Exact strlcpy semantics with AArch64 NEON fast copy and alignas(64) staging.
// ============================================================================

std::size_t customCpy(char* dst, const char* src, std::size_t size) {
    if (src == nullptr) {
        if (dst != nullptr && size > 0) {
            dst[0] = '\0';
        }
        return 0;
    }

    const std::size_t srcLen = std::strlen(src);
    if (dst == nullptr || size == 0) {
        return srcLen;
    }

    const std::size_t copyLen = (srcLen >= size) ? (size - 1) : srcLen;
    if (copyLen > 0) {
        if (copyLen < kSocketScratchSize && dst != src) {
            neonFastCopy(reinterpret_cast<uint8_t*>(gThreadSocketBuf.data),
                         reinterpret_cast<const uint8_t*>(src),
                         copyLen);
            neonFastCopy(reinterpret_cast<uint8_t*>(dst),
                         reinterpret_cast<const uint8_t*>(gThreadSocketBuf.data),
                         copyLen);
        } else {
            neonFastCopy(reinterpret_cast<uint8_t*>(dst),
                         reinterpret_cast<const uint8_t*>(src),
                         copyLen);
        }
    }
    dst[copyLen] = '\0';
    return srcLen;
}

// ============================================================================
// SocketAddress hierarchy (exact vtable slot order & object layout)
//
// Vtable slots:
//   [0] virtual socklen_t size() const = 0;
//   [1] virtual const struct sockaddr* sockaddr_ptr() const = 0;
//   [2] virtual struct sockaddr* sockaddr_ptr() = 0;
//   [3] virtual sa_family_t family() const;
//   [4] virtual ~SocketAddress() (D1)
//   [5] virtual ~SocketAddress() (D0)
// ============================================================================

class SocketAddress {
  public:
    virtual socklen_t size() const = 0;
    virtual const struct sockaddr* sockaddr_ptr() const = 0;
    virtual struct sockaddr* sockaddr_ptr() = 0;
    virtual sa_family_t family() const;
    virtual ~SocketAddress() = default;
};

sa_family_t SocketAddress::family() const {
    const struct sockaddr* sa = sockaddr_ptr();
    return (sa != nullptr) ? sa->sa_family : static_cast<sa_family_t>(0);
}

// ----------------------------------------------------------------------------
// UnixAddress (layout: vptr @ +0x0, struct sockaddr_un addr @ +0x8)
// ----------------------------------------------------------------------------

class UnixAddress : public SocketAddress {
  public:
    explicit UnixAddress(const std::string& path);
    socklen_t size() const override;
    const struct sockaddr* sockaddr_ptr() const override;
    struct sockaddr* sockaddr_ptr() override;
    ~UnixAddress() override = default;

    std::string getPath() const;

  private:
    struct sockaddr_un addr{};
};

static_assert(sizeof(UnixAddress) == 120, "UnixAddress ABI layout mismatch");

UnixAddress::UnixAddress(const std::string& path) {
    addr.sun_family = AF_UNIX;
    customCpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path));
}

socklen_t UnixAddress::size() const {
    return static_cast<socklen_t>(sizeof(struct sockaddr_un));
}

const struct sockaddr* UnixAddress::sockaddr_ptr() const {
    return reinterpret_cast<const struct sockaddr*>(&addr);
}

struct sockaddr* UnixAddress::sockaddr_ptr() {
    return reinterpret_cast<struct sockaddr*>(&addr);
}

std::string UnixAddress::getPath() const {
    const std::size_t len = strnlen(addr.sun_path, sizeof(addr.sun_path));
    return std::string(addr.sun_path, len);
}

// ----------------------------------------------------------------------------
// IPV4Address (layout: vptr @ +0x0, struct sockaddr_in addr @ +0x8)
// ----------------------------------------------------------------------------

class IPV4Address : public SocketAddress {
  public:
    explicit IPV4Address(uint16_t port);
    IPV4Address(uint32_t ip, uint16_t port);
    IPV4Address(const std::string& ip, uint16_t port);

    socklen_t size() const override;
    const struct sockaddr* sockaddr_ptr() const override;
    struct sockaddr* sockaddr_ptr() override;
    ~IPV4Address() override = default;

    void createAddress(uint32_t ip, uint16_t port);

  private:
    struct sockaddr_in addr{};
};

static_assert(sizeof(IPV4Address) == sizeof(void*) + sizeof(struct sockaddr_in),
              "IPV4Address ABI layout mismatch");

IPV4Address::IPV4Address(uint16_t port) {
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
}

IPV4Address::IPV4Address(uint32_t ip, uint16_t port) {
    createAddress(ip, port);
}

IPV4Address::IPV4Address(const std::string& ip, uint16_t port) {
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(ip.c_str());
    addr.sin_port = htons(port);
}

void IPV4Address::createAddress(uint32_t ip, uint16_t port) {
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(ip);
    addr.sin_port = htons(port);
}

socklen_t IPV4Address::size() const {
    return static_cast<socklen_t>(sizeof(struct sockaddr_in));
}

const struct sockaddr* IPV4Address::sockaddr_ptr() const {
    return reinterpret_cast<const struct sockaddr*>(&addr);
}

struct sockaddr* IPV4Address::sockaddr_ptr() {
    return reinterpret_cast<struct sockaddr*>(&addr);
}

// ----------------------------------------------------------------------------
// IPV6Address (layout: vptr @ +0x0, struct sockaddr_in6 addr @ +0x8)
// ----------------------------------------------------------------------------

class IPV6Address : public SocketAddress {
  public:
    explicit IPV6Address(uint16_t port);

    socklen_t size() const override;
    const struct sockaddr* sockaddr_ptr() const override;
    struct sockaddr* sockaddr_ptr() override;
    ~IPV6Address() override = default;

    void createAddress(const struct in6_addr& ip, uint16_t port);

  private:
    struct sockaddr_in6 addr{};
};

static_assert(sizeof(IPV6Address) == 40, "IPV6Address ABI layout mismatch");

IPV6Address::IPV6Address(uint16_t port) {
    std::memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
}

void IPV6Address::createAddress(const struct in6_addr& ip, uint16_t port) {
    std::memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
    addr.sin6_flowinfo = 0;
#if defined(__aarch64__)
    uint8x16_t v = vld1q_u8(reinterpret_cast<const uint8_t*>(&ip));
    vst1q_u8(reinterpret_cast<uint8_t*>(&addr.sin6_addr), v);
#else
    std::memcpy(&addr.sin6_addr, &ip, sizeof(struct in6_addr));
#endif
}

socklen_t IPV6Address::size() const {
    return static_cast<socklen_t>(sizeof(struct sockaddr_in6));
}

const struct sockaddr* IPV6Address::sockaddr_ptr() const {
    return reinterpret_cast<const struct sockaddr*>(&addr);
}

struct sockaddr* IPV6Address::sockaddr_ptr() {
    return reinterpret_cast<struct sockaddr*>(&addr);
}

// ============================================================================
// Socket (exact 8-byte layout: int fd @ +0x0, int err @ +0x4)
// ============================================================================

class Socket {
  public:
    bool close(int fd);
    int getSocketFd() const;
    void setError(int err);
    void resetSocketFd(int fd);
    bool close();
    bool checkRetVal(int ret);
    bool bind(const SocketAddress& addr);
    int releaseFd();
    bool setFlags(int flags);
    bool operator!() const;
    explicit operator bool() const;

  private:
    int mFd = -1;
    int mErr = 0;
};

static_assert(sizeof(Socket) == 8, "Socket ABI layout mismatch");

bool Socket::close(int fd) {
    const int ret = ::close(fd);
    if (ret == 0) {
        clearEndpointFd(fd);
        return true;
    }
    return false;
}

int Socket::getSocketFd() const {
    return mFd;
}

void Socket::setError(int err) {
    mErr = err;
    if (err != 0) {
        runtimeCache().totalErrors.fetch_add(1u, std::memory_order_relaxed);
    }
}

void Socket::resetSocketFd(int fd) {
    const int oldFd = mFd;
    mFd = fd;
    if (oldFd != -1) {
        ::close(oldFd);
        clearEndpointFd(oldFd);
    }
    mErr = 0;
}

bool Socket::close() {
    if (mFd == -1) {
        return true;
    }
    if (::close(mFd) != 0) {
        mErr = errno;
        runtimeCache().totalErrors.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    clearEndpointFd(mFd);
    return true;
}

bool Socket::checkRetVal(int ret) {
    if (ret < 0) {
        mErr = errno;
        runtimeCache().totalErrors.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    mErr = 0;
    return true;
}

bool Socket::bind(const SocketAddress& addr) {
    const struct sockaddr* sa = addr.sockaddr_ptr();
    const socklen_t len = addr.size();
    if (sa == nullptr) {
        mErr = EINVAL;
        runtimeCache().totalErrors.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    if (sa->sa_family == AF_UNIX) {
        const auto* un = reinterpret_cast<const struct sockaddr_un*>(sa);
        if (un->sun_path[0] != '\0') {
            ::unlink(un->sun_path);
        }
    }

    const int ret = ::bind(mFd, sa, len);
    const bool ok = checkRetVal(ret);
    if (ok) {
        recordBoundEndpoint(mFd, sa, len);
    } else {
        __android_log_print(ANDROID_LOG_WARN, kLogTag,
                            "bind(fd=%d, family=%u) failed: errno=%d",
                            mFd, static_cast<unsigned>(sa->sa_family), mErr);
    }
    return ok;
}

int Socket::releaseFd() {
    const int oldFd = mFd;
    mFd = -1;
    clearEndpointFd(oldFd);
    return oldFd;
}

bool Socket::setFlags(int flags) {
    const int ret = ::fcntl(mFd, F_SETFL, flags);
    if (ret == -1) {
        mErr = errno;
        runtimeCache().totalErrors.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    return true;
}

bool Socket::operator!() const {
    return (mFd == -1) || (mErr != 0);
}

Socket::operator bool() const {
    return (mFd != -1) && (mErr == 0);
}
