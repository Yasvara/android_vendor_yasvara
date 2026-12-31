//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Clean-room C++20 OSS replacement for Qualcomm rmt_storage (rmtfs).
// Implements QMI RMTFS v1 (service_id = 0x0E, version = 1) directly over
// AF_QIPCRTR with ARMv9.2/ARM64 hardware CRC32C path dispatch, NEON sector
// transfers, cache-line-aligned caller slots, and fsync durability.
//

#define LOG_TAG "rmt_storage"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string_view>

#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/qrtr.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <arm_acle.h>
#include <arm_neon.h>
#endif

#include <cutils/properties.h>
#include <log/log.h>

namespace {

#ifndef AF_QIPCRTR
constexpr int AF_QIPCRTR = 42;
#endif

// ---------------------------------------------------------------------------
// QMI RMTFS v1 Protocol Constants (service_id = 14 / 0x0E, version = 1)
// ---------------------------------------------------------------------------
constexpr uint32_t kQmiServiceRmtfs = 0x0Eu;
constexpr uint32_t kQmiRmtfsVersion = 1u;
constexpr uint32_t kQmiRmtfsInstance = 0u;
constexpr uint32_t kQrtrInstanceWord = (kQmiRmtfsInstance << 8) | kQmiRmtfsVersion;

constexpr uint8_t kQmiTypeRequest = 0x00u;
constexpr uint8_t kQmiTypeResponse = 0x02u;

constexpr uint16_t kMsgOpen = 0x0001u;
constexpr uint16_t kMsgClose = 0x0002u;
constexpr uint16_t kMsgRwIovec = 0x0003u;
constexpr uint16_t kMsgAllocBuff = 0x0004u;
constexpr uint16_t kMsgGetDevError = 0x0005u;
constexpr uint16_t kMsgForceSync = 0x0006u;

constexpr uint16_t kQmiResultSuccess = 0x0000u;
constexpr uint16_t kQmiResultFailure = 0x0001u;

constexpr uint16_t kQmiErrNone = 0x0000u;
constexpr uint16_t kQmiErrMalformedMsg = 0x0001u;
constexpr uint16_t kQmiErrNoMemory = 0x0002u;
constexpr uint16_t kQmiErrInternal = 0x0003u;
constexpr uint16_t kQmiErrInvalidHandle = 0x0030u;
constexpr uint16_t kQmiErrInvalidArg = 0x0047u;

constexpr uint8_t kTlvResult = 0x02u;
constexpr uint8_t kTlvOptPrimary = 0x10u;

constexpr uint32_t kSectorSize = 512u;
constexpr size_t kMaxCallerSlots = 16u;
constexpr size_t kMaxIovecEntries = 255u;
constexpr size_t kMaxPacketBytes = 8192u;
constexpr size_t kStagingBytes = 64u * 1024u;  // 128 sectors per NEON transfer chunk

constexpr const char* kWakeLockPath = "/sys/power/wake_lock";
constexpr const char* kWakeUnlockPath = "/sys/power/wake_unlock";
constexpr const char* kWakeLockName = "rmt_storage";

struct __attribute__((packed)) QmiHeader {
    uint8_t type;
    uint16_t txn_id;
    uint16_t msg_id;
    uint16_t msg_len;
};
static_assert(sizeof(QmiHeader) == 7, "QmiHeader must be 7 bytes");

struct __attribute__((packed)) QmiTlvHeader {
    uint8_t type;
    uint16_t len;
};
static_assert(sizeof(QmiTlvHeader) == 3, "QmiTlvHeader must be 3 bytes");

struct __attribute__((packed)) QmiResultTlv {
    uint16_t result;
    uint16_t error;
};
static_assert(sizeof(QmiResultTlv) == 4, "QmiResultTlv must be 4 bytes");

struct __attribute__((packed)) RmtfsIovecEntry {
    uint32_t sector_addr;
    uint32_t data_phy_addr_offset;
    uint32_t num_sector;
};
static_assert(sizeof(RmtfsIovecEntry) == 12, "RmtfsIovecEntry must be 12 bytes");

// ---------------------------------------------------------------------------
// ARM64 Hardware CRC32C Path Hash (Castagnoli 0x82F63B78)
// ---------------------------------------------------------------------------
constexpr uint32_t crc32c_sw(std::string_view sv) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (char ch : sv) {
        crc ^= static_cast<uint8_t>(ch);
        for (int i = 0; i < 8; ++i) {
            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

inline uint32_t crc32c_hw(std::string_view sv) noexcept {
#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
    uint32_t crc = 0xFFFFFFFFu;
    const auto* ptr = reinterpret_cast<const uint8_t*>(sv.data());
    size_t remaining = sv.size();

    while (remaining >= 8u) {
        uint64_t word = 0;
        std::memcpy(&word, ptr, sizeof(word));
        crc = __crc32cd(crc, word);
        ptr += 8u;
        remaining -= 8u;
    }
    if (remaining >= 4u) {
        uint32_t word = 0;
        std::memcpy(&word, ptr, sizeof(word));
        crc = __crc32cw(crc, word);
        ptr += 4u;
        remaining -= 4u;
    }
    if (remaining >= 2u) {
        uint16_t half = 0;
        std::memcpy(&half, ptr, sizeof(half));
        crc = __crc32ch(crc, half);
        ptr += 2u;
        remaining -= 2u;
    }
    if (remaining == 1u) {
        crc = __crc32cb(crc, *ptr);
    }
    return crc ^ 0xFFFFFFFFu;
#else
    return crc32c_sw(sv);
#endif
}

// ---------------------------------------------------------------------------
// Partition Table (confirmed against Onyx proprietary rmt_storage)
// ---------------------------------------------------------------------------
struct PartitionEntry {
    uint32_t path_hash;
    std::string_view virtual_path;
    const char* block_device;
    bool allow_ro_fallback;
};

constexpr std::array<PartitionEntry, 4> kPartitions = {{
    {crc32c_sw("/boot/modem_fs1"), "/boot/modem_fs1", "/dev/block/bootdevice/by-name/modemst1", false},
    {crc32c_sw("/boot/modem_fs2"), "/boot/modem_fs2", "/dev/block/bootdevice/by-name/modemst2", false},
    {crc32c_sw("/boot/modem_fsg"), "/boot/modem_fsg", "/dev/block/bootdevice/by-name/fsg", true},
    {crc32c_sw("/boot/modem_fsc"), "/boot/modem_fsc", "/dev/block/bootdevice/by-name/fsc", false},
}};

const PartitionEntry* lookup_partition(std::string_view path) noexcept {
    const uint32_t h = crc32c_hw(path);
    for (const auto& entry : kPartitions) {
        if (entry.path_hash == h && entry.virtual_path == path) {
            return &entry;
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// NEON Sector Copy (64-byte unrolled SIMD loop + ARM64 memory barriers)
// ---------------------------------------------------------------------------
inline void memory_barrier_full() noexcept {
#if defined(__aarch64__)
    asm volatile("dsb sy" ::: "memory");
#else
    std::atomic_thread_fence(std::memory_order_seq_cst);
#endif
}

inline void neon_copy_sectors(uint8_t* __restrict dst,
                              const uint8_t* __restrict src,
                              size_t bytes) noexcept {
#if defined(__aarch64__)
    size_t i = 0;
    for (; i + 64u <= bytes; i += 64u) {
        const uint8x16_t v0 = vld1q_u8(src + i + 0u);
        const uint8x16_t v1 = vld1q_u8(src + i + 16u);
        const uint8x16_t v2 = vld1q_u8(src + i + 32u);
        const uint8x16_t v3 = vld1q_u8(src + i + 48u);
        vst1q_u8(dst + i + 0u, v0);
        vst1q_u8(dst + i + 16u, v1);
        vst1q_u8(dst + i + 32u, v2);
        vst1q_u8(dst + i + 48u, v3);
    }
    for (; i + 16u <= bytes; i += 16u) {
        vst1q_u8(dst + i, vld1q_u8(src + i));
    }
    if (i < bytes) {
        std::memcpy(dst + i, src + i, bytes - i);
    }
#else
    std::memcpy(dst, src, bytes);
#endif
}

// ---------------------------------------------------------------------------
// Cache-line-aligned Caller Slot (zero false sharing, zero heap alloc)
// ---------------------------------------------------------------------------
struct alignas(64) CallerSlot {
    uint32_t caller_id = 0;
    uint32_t client_node = 0;
    uint32_t client_port = 0;
    int fd = -1;
    uint64_t part_size_bytes = 0;
    uint64_t write_count = 0;
    const PartitionEntry* part = nullptr;
    uint8_t dev_error = 0;
    bool in_use = false;
    bool read_only = false;
    bool dirty = false;
};
static_assert(alignof(CallerSlot) == 64, "CallerSlot must be 64-byte aligned");

// ---------------------------------------------------------------------------
// Shared Memory Region (/dev/uioN "rmtfs" primary, /dev/qcom_rmtfs_mem* fallback)
// ---------------------------------------------------------------------------
struct SharedMemRegion {
    int fd = -1;
    uint8_t* base = nullptr;
    uint64_t phys_addr = 0;
    size_t size = 0;

    bool valid() const noexcept {
        return base != nullptr && base != MAP_FAILED && size > 0;
    }

    void close_region() noexcept {
        if (valid()) {
            ::munmap(base, size);
        }
        base = nullptr;
        size = 0;
        phys_addr = 0;
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }
};

bool read_sysfs_string(const char* path, char* out, size_t out_cap) noexcept {
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const ssize_t n = ::read(fd, out, out_cap - 1u);
    ::close(fd);
    if (n <= 0) return false;
    size_t len = static_cast<size_t>(n);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r' || out[len - 1] == ' ')) {
        --len;
    }
    out[len] = '\0';
    return true;
}

bool read_sysfs_u64(const char* path, uint64_t& out) noexcept {
    char buf[64]{};
    if (!read_sysfs_string(path, buf, sizeof(buf))) return false;
    char* end = nullptr;
    errno = 0;
    const unsigned long long val = std::strtoull(buf, &end, 0);
    if (errno != 0 || end == buf) return false;
    out = static_cast<uint64_t>(val);
    return true;
}

bool probe_uio_rmtfs(SharedMemRegion& out) noexcept {
    DIR* dir = ::opendir("/sys/class/uio");
    if (!dir) return false;

    bool found = false;
    while (const dirent* ent = ::readdir(dir)) {
        if (std::strncmp(ent->d_name, "uio", 3) != 0) continue;
        char* end = nullptr;
        const unsigned long idx = std::strtoul(ent->d_name + 3, &end, 10);
        if (!end || *end != '\0') continue;

        char name_path[96]{};
        std::snprintf(name_path, sizeof(name_path), "/sys/class/uio/uio%lu/name", idx);
        char name_val[64]{};
        if (!read_sysfs_string(name_path, name_val, sizeof(name_val))) continue;
        if (std::strcmp(name_val, "rmtfs") != 0) continue;

        char addr_path[112]{};
        char size_path[112]{};
        std::snprintf(addr_path, sizeof(addr_path), "/sys/class/uio/uio%lu/maps/map0/addr", idx);
        std::snprintf(size_path, sizeof(size_path), "/sys/class/uio/uio%lu/maps/map0/size", idx);

        uint64_t phys = 0;
        uint64_t sz = 0;
        if (!read_sysfs_u64(addr_path, phys) || !read_sysfs_u64(size_path, sz) || sz == 0) {
            ALOGE("UIO rmtfs uio%lu missing valid map0 addr/size", idx);
            continue;
        }

        char dev_path[64]{};
        std::snprintf(dev_path, sizeof(dev_path), "/dev/uio%lu", idx);
        const int fd = ::open(dev_path, O_RDWR | O_SYNC | O_CLOEXEC);
        if (fd < 0) {
            ALOGE("Failed to open %s: %s", dev_path, std::strerror(errno));
            continue;
        }

        void* mapped = ::mmap(nullptr, static_cast<size_t>(sz), PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0);
        if (mapped == MAP_FAILED) {
            ALOGE("mmap(%s, %llu) failed: %s", dev_path,
                  static_cast<unsigned long long>(sz), std::strerror(errno));
            ::close(fd);
            continue;
        }

        out.fd = fd;
        out.base = static_cast<uint8_t*>(mapped);
        out.phys_addr = phys;
        out.size = static_cast<size_t>(sz);
        found = true;
        ALOGI("Mapped UIO shared memory %s: phys=0x%llx size=%zu", dev_path,
              static_cast<unsigned long long>(out.phys_addr), out.size);
        break;
    }

    ::closedir(dir);
    return found;
}

bool probe_qcom_rmtfs_mem(SharedMemRegion& out) noexcept {
    constexpr std::array<const char*, 2> kDevCandidates = {
        "/dev/qcom_rmtfs_mem1",
        "/dev/qcom_rmtfs_mem",
    };

    for (const char* dev_path : kDevCandidates) {
        const int fd = ::open(dev_path, O_RDWR | O_SYNC | O_CLOEXEC);
        if (fd < 0) continue;

        const char* base_name = std::strrchr(dev_path, '/');
        base_name = base_name ? base_name + 1 : dev_path;

        char phys_path[128]{};
        char size_path[128]{};
        std::snprintf(phys_path, sizeof(phys_path), "/sys/class/rmtfs_mem/%s/phys_addr", base_name);
        std::snprintf(size_path, sizeof(size_path), "/sys/class/rmtfs_mem/%s/size", base_name);

        uint64_t phys = 0;
        uint64_t sz = 0;
        if (!read_sysfs_u64(phys_path, phys) || !read_sysfs_u64(size_path, sz) || sz == 0) {
            ::close(fd);
            continue;
        }

        void* mapped = ::mmap(nullptr, static_cast<size_t>(sz), PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0);
        if (mapped == MAP_FAILED) {
            ::close(fd);
            continue;
        }

        out.fd = fd;
        out.base = static_cast<uint8_t*>(mapped);
        out.phys_addr = phys;
        out.size = static_cast<size_t>(sz);
        ALOGI("Mapped qcom_rmtfs_mem %s: phys=0x%llx size=%zu", dev_path,
              static_cast<unsigned long long>(out.phys_addr), out.size);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Scoped Kernel Wakelock
// ---------------------------------------------------------------------------
class ScopedWakeLock {
  public:
    ScopedWakeLock(int lock_fd, int unlock_fd) noexcept
        : unlock_fd_(unlock_fd), acquired_(false) {
        if (lock_fd >= 0) {
            const ssize_t n = ::write(lock_fd, kWakeLockName, std::strlen(kWakeLockName));
            acquired_ = (n > 0);
        }
    }

    ~ScopedWakeLock() noexcept {
        if (acquired_ && unlock_fd_ >= 0) {
            (void)::write(unlock_fd_, kWakeLockName, std::strlen(kWakeLockName));
        }
    }

    ScopedWakeLock(const ScopedWakeLock&) = delete;
    ScopedWakeLock& operator=(const ScopedWakeLock&) = delete;

  private:
    int unlock_fd_;
    bool acquired_;
};

// ---------------------------------------------------------------------------
// QMI TLV Reader / Writer (zero heap allocation)
// ---------------------------------------------------------------------------
struct TlvView {
    uint8_t type;
    const uint8_t* data;
    uint16_t len;
};

bool find_tlv(const uint8_t* payload, size_t payload_len, uint8_t target_type,
              TlvView& out) noexcept {
    size_t offset = 0;
    while (offset + sizeof(QmiTlvHeader) <= payload_len) {
        QmiTlvHeader hdr{};
        std::memcpy(&hdr, payload + offset, sizeof(hdr));
        offset += sizeof(hdr);
        if (offset + hdr.len > payload_len) {
            return false;
        }
        if (hdr.type == target_type) {
            out.type = hdr.type;
            out.data = payload + offset;
            out.len = hdr.len;
            return true;
        }
        offset += hdr.len;
    }
    return false;
}

class QmiResponseBuilder {
  public:
    QmiResponseBuilder(uint16_t txn_id, uint16_t msg_id) noexcept {
        QmiHeader hdr{};
        hdr.type = kQmiTypeResponse;
        hdr.txn_id = txn_id;
        hdr.msg_id = msg_id;
        hdr.msg_len = 0;
        std::memcpy(buf_.data(), &hdr, sizeof(hdr));
        pos_ = sizeof(hdr);
    }

    bool append_tlv(uint8_t type, const void* data, uint16_t len) noexcept {
        if (pos_ + sizeof(QmiTlvHeader) + len > buf_.size()) return false;
        QmiTlvHeader thdr{type, len};
        std::memcpy(buf_.data() + pos_, &thdr, sizeof(thdr));
        pos_ += sizeof(thdr);
        if (len > 0 && data != nullptr) {
            std::memcpy(buf_.data() + pos_, data, len);
            pos_ += len;
        }
        return true;
    }

    bool append_result(uint16_t result, uint16_t error) noexcept {
        QmiResultTlv res{result, error};
        return append_tlv(kTlvResult, &res, sizeof(res));
    }

    const uint8_t* finalize(size_t& out_len) noexcept {
        const uint16_t body_len = static_cast<uint16_t>(pos_ - sizeof(QmiHeader));
        std::memcpy(buf_.data() + offsetof(QmiHeader, msg_len), &body_len, sizeof(body_len));
        out_len = pos_;
        return buf_.data();
    }

  private:
    alignas(16) std::array<uint8_t, 256> buf_{};
    size_t pos_ = 0;
};

// ---------------------------------------------------------------------------
// Block Device I/O Helpers
// ---------------------------------------------------------------------------
uint64_t query_block_size_bytes(int fd) noexcept {
    uint64_t sz = 0;
    if (::ioctl(fd, BLKGETSIZE64, &sz) == 0 && sz > 0) {
        return sz;
    }
    struct stat st {};
    if (::fstat(fd, &st) == 0 && st.st_size > 0) {
        return static_cast<uint64_t>(st.st_size);
    }
    return 0;
}

bool pread_all(int fd, uint8_t* dst, size_t count, off_t offset) noexcept {
    size_t done = 0;
    while (done < count) {
        const ssize_t n = ::pread(fd, dst + done, count - done, offset + static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool pwrite_all(int fd, const uint8_t* src, size_t count, off_t offset) noexcept {
    size_t done = 0;
    while (done < count) {
        const ssize_t n = ::pwrite(fd, src + done, count - done, offset + static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Global Signal Flag
// ---------------------------------------------------------------------------
std::atomic<bool> g_running{true};

void handle_signal(int /*sig*/) noexcept {
    g_running.store(false, std::memory_order_relaxed);
}

// ---------------------------------------------------------------------------
// RMTFS Server
// ---------------------------------------------------------------------------
class RmtfsServer {
  public:
    RmtfsServer() noexcept = default;
    ~RmtfsServer() noexcept { shutdown(); }

    RmtfsServer(const RmtfsServer&) = delete;
    RmtfsServer& operator=(const RmtfsServer&) = delete;

    bool init() noexcept {
        if (!probe_uio_rmtfs(shm_) && !probe_qcom_rmtfs_mem(shm_)) {
            ALOGE("No rmtfs shared memory region found (/sys/class/uio or /dev/qcom_rmtfs_mem)");
            return false;
        }

        wake_lock_fd_ = ::open(kWakeLockPath, O_WRONLY | O_CLOEXEC);
        wake_unlock_fd_ = ::open(kWakeUnlockPath, O_WRONLY | O_CLOEXEC);

        sock_fd_ = ::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (sock_fd_ < 0) {
            ALOGE("socket(AF_QIPCRTR) failed: %s", std::strerror(errno));
            return false;
        }

        // Kernel qrtr_create() already auto-assigns an ephemeral local (node, port);
        // calling bind() with sq_port == 0 returns -EINVAL in net/qrtr/af_qrtr.c.
        socklen_t slen = sizeof(local_);
        if (::getsockname(sock_fd_, reinterpret_cast<sockaddr*>(&local_), &slen) < 0) {
            ALOGE("getsockname(AF_QIPCRTR) failed: %s", std::strerror(errno));
            return false;
        }

        if (!register_qrtr_service()) {
            ALOGE("Failed to register QMI RMTFS service (0x%02x) with QRTR", kQmiServiceRmtfs);
            return false;
        }

        ALOGI("Registered QMI RMTFS v%u (service=0x%02x) on QRTR node=%u port=%u",
              kQmiRmtfsVersion, kQmiServiceRmtfs, local_.sq_node, local_.sq_port);
        return true;
    }

    void run(int sig_fd = -1) noexcept {
        alignas(64) std::array<uint8_t, kMaxPacketBytes> rx_buf{};
        std::array<pollfd, 2> pfds{};
        pfds[0].fd = sock_fd_;
        pfds[0].events = POLLIN;
        nfds_t nfds = 1;
        if (sig_fd >= 0) {
            pfds[1].fd = sig_fd;
            pfds[1].events = POLLIN;
            nfds = 2;
        }

        while (g_running.load(std::memory_order_relaxed)) {
            const int pret = ::poll(pfds.data(), nfds, -1);
            if (pret < 0) {
                if (errno == EINTR) continue;
                ALOGE("poll() failed: %s", std::strerror(errno));
                break;
            }
            if (pret == 0) continue;

            if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP))) {
                signalfd_siginfo si{};
                (void)::read(sig_fd, &si, sizeof(si));
                break;
            }

            if (!(pfds[0].revents & POLLIN)) continue;

            sockaddr_qrtr peer{};
            socklen_t peer_len = sizeof(peer);
            const ssize_t n = ::recvfrom(sock_fd_, rx_buf.data(), rx_buf.size(), 0,
                                         reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN) continue;
                ALOGE("recvfrom(AF_QIPCRTR) failed: %s", std::strerror(errno));
                continue;
            }

            if (peer.sq_port == QRTR_PORT_CTRL) {
                handle_qrtr_ctrl(rx_buf.data(), static_cast<size_t>(n));
                continue;
            }

            handle_qmi_packet(peer, rx_buf.data(), static_cast<size_t>(n));
        }
    }

    void shutdown() noexcept {
        for (auto& slot : slots_) {
            close_slot(slot);
        }
        if (sock_fd_ >= 0) {
            ::close(sock_fd_);
            sock_fd_ = -1;
        }
        if (wake_lock_fd_ >= 0) {
            ::close(wake_lock_fd_);
            wake_lock_fd_ = -1;
        }
        if (wake_unlock_fd_ >= 0) {
            ::close(wake_unlock_fd_);
            wake_unlock_fd_ = -1;
        }
        shm_.close_region();
    }

  private:
    bool register_qrtr_service() noexcept {
        qrtr_ctrl_pkt pkt{};
        pkt.cmd = QRTR_TYPE_NEW_SERVER;
        pkt.server.service = kQmiServiceRmtfs;
        pkt.server.instance = kQrtrInstanceWord;
        pkt.server.node = local_.sq_node;
        pkt.server.port = local_.sq_port;

        sockaddr_qrtr ctrl{};
        ctrl.sq_family = AF_QIPCRTR;
        ctrl.sq_node = local_.sq_node;
        ctrl.sq_port = QRTR_PORT_CTRL;

        const ssize_t sent = ::sendto(sock_fd_, &pkt, sizeof(pkt), 0,
                                      reinterpret_cast<const sockaddr*>(&ctrl), sizeof(ctrl));
        return sent == static_cast<ssize_t>(sizeof(pkt));
    }

    void handle_qrtr_ctrl(const uint8_t* data, size_t len) noexcept {
        if (len < sizeof(qrtr_ctrl_pkt)) return;
        qrtr_ctrl_pkt pkt{};
        std::memcpy(&pkt, data, sizeof(pkt));

        // QMI RMTFS caller_id handles persist across ephemeral QRTR client ports;
        // only close slots on explicit QMI_RMTFS_CLOSE_REQ (0x0002) or node-wide QRTR_TYPE_BYE.
        if (pkt.cmd == QRTR_TYPE_BYE) {
            for (auto& slot : slots_) {
                if (slot.in_use && slot.client_node == pkt.client.node) {
                    ALOGI("QRTR BYE node=%u: closing caller_id=%u",
                          pkt.client.node, slot.caller_id);
                    close_slot(slot);
                }
            }
        }
    }

    void send_response(const sockaddr_qrtr& peer, QmiResponseBuilder& resp) noexcept {
        size_t out_len = 0;
        const uint8_t* raw = resp.finalize(out_len);
        const ssize_t sent = ::sendto(sock_fd_, raw, out_len, 0,
                                      reinterpret_cast<const sockaddr*>(&peer), sizeof(peer));
        if (sent != static_cast<ssize_t>(out_len)) {
            ALOGE("sendto(node=%u port=%u) failed: %s",
                  peer.sq_node, peer.sq_port, std::strerror(errno));
        }
    }

    CallerSlot* find_slot(uint32_t caller_id) noexcept {
        if (caller_id == 0) return nullptr;
        for (auto& slot : slots_) {
            if (slot.in_use && slot.caller_id == caller_id) {
                return &slot;
            }
        }
        return nullptr;
    }

    CallerSlot* alloc_slot(const sockaddr_qrtr& peer) noexcept {
        for (auto& slot : slots_) {
            if (!slot.in_use) {
                uint32_t id = next_caller_id_++;
                if (id == 0) id = next_caller_id_++;
                slot = CallerSlot{};
                slot.in_use = true;
                slot.caller_id = id;
                slot.client_node = peer.sq_node;
                slot.client_port = peer.sq_port;
                return &slot;
            }
        }
        return nullptr;
    }

    void close_slot(CallerSlot& slot) noexcept {
        if (!slot.in_use) return;
        if (slot.fd >= 0) {
            if (slot.dirty && !slot.read_only) {
                if (::fsync(slot.fd) < 0) {
                    ALOGE("fsync on close failed for caller_id=%u: %s",
                          slot.caller_id, std::strerror(errno));
                }
            }
            ::close(slot.fd);
        }
        slot = CallerSlot{};
    }

    void handle_qmi_packet(const sockaddr_qrtr& peer, const uint8_t* data, size_t len) noexcept {
        if (len < sizeof(QmiHeader)) {
            ALOGW("Dropping truncated QMI packet (%zu bytes)", len);
            return;
        }

        QmiHeader hdr{};
        std::memcpy(&hdr, data, sizeof(hdr));
        if (hdr.type != kQmiTypeRequest) {
            return;
        }
        if (sizeof(QmiHeader) + hdr.msg_len > len) {
            ALOGW("Dropping QMI msg_id=0x%04x with invalid msg_len=%u (pkt=%zu)",
                  hdr.msg_id, hdr.msg_len, len);
            return;
        }

        const uint8_t* payload = data + sizeof(QmiHeader);
        const size_t payload_len = hdr.msg_len;

        switch (hdr.msg_id) {
            case kMsgOpen:
                handle_open(peer, hdr.txn_id, payload, payload_len);
                break;
            case kMsgClose:
                handle_close(peer, hdr.txn_id, payload, payload_len);
                break;
            case kMsgRwIovec:
                handle_rw_iovec(peer, hdr.txn_id, payload, payload_len);
                break;
            case kMsgAllocBuff:
                handle_alloc_buff(peer, hdr.txn_id, payload, payload_len);
                break;
            case kMsgGetDevError:
                handle_get_dev_error(peer, hdr.txn_id, payload, payload_len);
                break;
            case kMsgForceSync:
                handle_force_sync(peer, hdr.txn_id, payload, payload_len);
                break;
            default: {
                ALOGW("Unsupported QMI RMTFS msg_id=0x%04x", hdr.msg_id);
                QmiResponseBuilder resp(hdr.txn_id, hdr.msg_id);
                resp.append_result(kQmiResultFailure, kQmiErrMalformedMsg);
                send_response(peer, resp);
                break;
            }
        }
    }

    void handle_open(const sockaddr_qrtr& peer, uint16_t txn_id,
                     const uint8_t* payload, size_t payload_len) noexcept {
        QmiResponseBuilder resp(txn_id, kMsgOpen);
        TlvView path_tlv{};
        if (!find_tlv(payload, payload_len, 0x01u, path_tlv) || path_tlv.len == 0) {
            resp.append_result(kQmiResultFailure, kQmiErrMalformedMsg);
            send_response(peer, resp);
            return;
        }

        const char* raw_str = reinterpret_cast<const char*>(path_tlv.data);
        size_t str_len = path_tlv.len;
        // Tolerate optional 1-byte length prefix if not starting with '/'
        if (str_len >= 2 && static_cast<uint8_t>(raw_str[0]) == str_len - 1u && raw_str[1] == '/') {
            ++raw_str;
            --str_len;
        }
        while (str_len > 0 && raw_str[str_len - 1] == '\0') {
            --str_len;
        }
        const std::string_view vpath(raw_str, str_len);

        const PartitionEntry* part = lookup_partition(vpath);
        if (!part) {
            ALOGE("OPEN rejected unknown path '%.*s'",
                  static_cast<int>(vpath.size()), vpath.data());
            resp.append_result(kQmiResultFailure, kQmiErrInvalidArg);
            send_response(peer, resp);
            return;
        }

        bool is_ro = false;
        int fd = ::open(part->block_device, O_RDWR | O_CLOEXEC);
        if (fd < 0 && part->allow_ro_fallback) {
            fd = ::open(part->block_device, O_RDONLY | O_CLOEXEC);
            is_ro = (fd >= 0);
        }
        if (fd < 0) {
            ALOGE("OPEN failed for %s (%s): %s",
                  part->virtual_path.data(), part->block_device, std::strerror(errno));
            resp.append_result(kQmiResultFailure, kQmiErrInternal);
            send_response(peer, resp);
            return;
        }

        const uint64_t part_bytes = query_block_size_bytes(fd);
        if (part_bytes < kSectorSize) {
            ALOGE("OPEN failed: unable to determine partition size for %s", part->block_device);
            ::close(fd);
            resp.append_result(kQmiResultFailure, kQmiErrInternal);
            send_response(peer, resp);
            return;
        }

        CallerSlot* slot = alloc_slot(peer);
        if (!slot) {
            ALOGE("OPEN failed: maximum caller slots (%zu) exhausted", kMaxCallerSlots);
            ::close(fd);
            resp.append_result(kQmiResultFailure, kQmiErrNoMemory);
            send_response(peer, resp);
            return;
        }

        slot->fd = fd;
        slot->part = part;
        slot->part_size_bytes = part_bytes;
        slot->read_only = is_ro;
        slot->dev_error = 0;

        ALOGI("OPEN %s -> %s (caller_id=%u, size=%llu, ro=%d)",
              part->virtual_path.data(), part->block_device, slot->caller_id,
              static_cast<unsigned long long>(part_bytes), is_ro ? 1 : 0);

        resp.append_result(kQmiResultSuccess, kQmiErrNone);
        resp.append_tlv(kTlvOptPrimary, &slot->caller_id, sizeof(slot->caller_id));
        send_response(peer, resp);
    }

    void handle_close(const sockaddr_qrtr& peer, uint16_t txn_id,
                      const uint8_t* payload, size_t payload_len) noexcept {
        QmiResponseBuilder resp(txn_id, kMsgClose);
        TlvView cid_tlv{};
        if (!find_tlv(payload, payload_len, 0x01u, cid_tlv) || cid_tlv.len != sizeof(uint32_t)) {
            resp.append_result(kQmiResultFailure, kQmiErrMalformedMsg);
            send_response(peer, resp);
            return;
        }

        uint32_t caller_id = 0;
        std::memcpy(&caller_id, cid_tlv.data, sizeof(caller_id));

        CallerSlot* slot = find_slot(caller_id);
        if (!slot) {
            resp.append_result(kQmiResultFailure, kQmiErrInvalidHandle);
            send_response(peer, resp);
            return;
        }

        ALOGI("CLOSE caller_id=%u (%s, writes=%llu)",
              caller_id, slot->part ? slot->part->virtual_path.data() : "?",
              static_cast<unsigned long long>(slot->write_count));
        close_slot(*slot);

        resp.append_result(kQmiResultSuccess, kQmiErrNone);
        send_response(peer, resp);
    }

    bool resolve_shm_offset(uint32_t raw_offset, size_t byte_len, size_t& out_offset) const noexcept {
        if (!shm_.valid() || byte_len == 0 || byte_len > shm_.size) {
            return false;
        }
        const uint64_t off64 = raw_offset;
        if (off64 <= shm_.size - byte_len) {
            out_offset = static_cast<size_t>(off64);
            return true;
        }
        if (off64 >= shm_.phys_addr) {
            const uint64_t rel = off64 - shm_.phys_addr;
            if (rel <= shm_.size - byte_len) {
                out_offset = static_cast<size_t>(rel);
                return true;
            }
        }
        return false;
    }

    void handle_rw_iovec(const sockaddr_qrtr& peer, uint16_t txn_id,
                         const uint8_t* payload, size_t payload_len) noexcept {
        QmiResponseBuilder resp(txn_id, kMsgRwIovec);
        TlvView cid_tlv{}, dir_tlv{}, iov_tlv{}, sync_tlv{};
        if (!find_tlv(payload, payload_len, 0x01u, cid_tlv) || cid_tlv.len != sizeof(uint32_t) ||
            !find_tlv(payload, payload_len, 0x02u, dir_tlv) || dir_tlv.len != sizeof(uint8_t) ||
            !find_tlv(payload, payload_len, 0x03u, iov_tlv) || iov_tlv.len < 1u ||
            !find_tlv(payload, payload_len, 0x04u, sync_tlv) || sync_tlv.len != sizeof(uint8_t)) {
            resp.append_result(kQmiResultFailure, kQmiErrMalformedMsg);
            send_response(peer, resp);
            return;
        }

        uint32_t caller_id = 0;
        std::memcpy(&caller_id, cid_tlv.data, sizeof(caller_id));
        const uint8_t direction = dir_tlv.data[0];  // 0 = read, 1 = write
        const uint8_t is_force_sync = sync_tlv.data[0];
        const uint8_t iov_count = iov_tlv.data[0];

        if (iov_count == 0 || iov_count > kMaxIovecEntries ||
            iov_tlv.len != 1u + static_cast<size_t>(iov_count) * sizeof(RmtfsIovecEntry)) {
            resp.append_result(kQmiResultFailure, kQmiErrMalformedMsg);
            send_response(peer, resp);
            return;
        }

        CallerSlot* slot = find_slot(caller_id);
        if (!slot || slot->fd < 0) {
            resp.append_result(kQmiResultFailure, kQmiErrInvalidHandle);
            send_response(peer, resp);
            return;
        }

        if (direction > 1u || (direction == 1u && slot->read_only)) {
            ALOGE("RW_IOVEC invalid direction=%u (ro=%d) for caller_id=%u",
                  direction, slot->read_only ? 1 : 0, caller_id);
            slot->dev_error = 1u;
            resp.append_result(kQmiResultFailure, kQmiErrInvalidArg);
            send_response(peer, resp);
            return;
        }

        ScopedWakeLock wakelock(wake_lock_fd_, wake_unlock_fd_);
        const uint8_t* entry_ptr = iov_tlv.data + 1u;

        // Pre-validate every iovec entry before touching storage or shared memory.
        for (uint8_t i = 0; i < iov_count; ++i) {
            RmtfsIovecEntry e{};
            std::memcpy(&e, entry_ptr + static_cast<size_t>(i) * sizeof(e), sizeof(e));
            if (e.num_sector == 0) continue;

            const uint64_t byte_len = static_cast<uint64_t>(e.num_sector) * kSectorSize;
            const uint64_t disk_off = static_cast<uint64_t>(e.sector_addr) * kSectorSize;
            if (disk_off > slot->part_size_bytes || byte_len > slot->part_size_bytes - disk_off) {
                ALOGE("RW_IOVEC sector out of bounds: sector=%u count=%u part_bytes=%llu",
                      e.sector_addr, e.num_sector,
                      static_cast<unsigned long long>(slot->part_size_bytes));
                slot->dev_error = 1u;
                resp.append_result(kQmiResultFailure, kQmiErrInvalidArg);
                send_response(peer, resp);
                return;
            }

            size_t shm_off = 0;
            if (!resolve_shm_offset(e.data_phy_addr_offset, static_cast<size_t>(byte_len), shm_off)) {
                ALOGE("RW_IOVEC bad shm offset=0x%x bytes=%llu (shm_size=%zu)",
                      e.data_phy_addr_offset, static_cast<unsigned long long>(byte_len), shm_.size);
                slot->dev_error = 1u;
                resp.append_result(kQmiResultFailure, kQmiErrInvalidArg);
                send_response(peer, resp);
                return;
            }
        }

        if (direction == 1u) {
            // Ensure modem DMA writes into shared memory are visible before reading.
            memory_barrier_full();
        }

        for (uint8_t i = 0; i < iov_count; ++i) {
            RmtfsIovecEntry e{};
            std::memcpy(&e, entry_ptr + static_cast<size_t>(i) * sizeof(e), sizeof(e));
            if (e.num_sector == 0) continue;

            size_t remaining = static_cast<size_t>(e.num_sector) * kSectorSize;
            uint64_t disk_off = static_cast<uint64_t>(e.sector_addr) * kSectorSize;
            size_t shm_off = 0;
            (void)resolve_shm_offset(e.data_phy_addr_offset, remaining, shm_off);

            while (remaining > 0) {
                const size_t chunk = std::min(remaining, staging_buf_.size());
                if (direction == 0u) {
                    if (!pread_all(slot->fd, staging_buf_.data(), chunk,
                                   static_cast<off_t>(disk_off))) {
                        ALOGE("RW_IOVEC pread failed on %s: %s",
                              slot->part->block_device, std::strerror(errno));
                        slot->dev_error = 1u;
                        resp.append_result(kQmiResultFailure, kQmiErrInternal);
                        send_response(peer, resp);
                        return;
                    }
                    neon_copy_sectors(shm_.base + shm_off, staging_buf_.data(), chunk);
                } else {
                    neon_copy_sectors(staging_buf_.data(), shm_.base + shm_off, chunk);
                    if (!pwrite_all(slot->fd, staging_buf_.data(), chunk,
                                    static_cast<off_t>(disk_off))) {
                        ALOGE("RW_IOVEC pwrite failed on %s: %s",
                              slot->part->block_device, std::strerror(errno));
                        slot->dev_error = 1u;
                        resp.append_result(kQmiResultFailure, kQmiErrInternal);
                        send_response(peer, resp);
                        return;
                    }
                }
                disk_off += chunk;
                shm_off += chunk;
                remaining -= chunk;
            }
        }

        if (direction == 0u) {
            // Ensure NEON stores to shared memory complete before notifying modem.
            memory_barrier_full();
        } else {
            ++slot->write_count;
            slot->dirty = true;
            if (is_force_sync != 0u) {
                if (::fsync(slot->fd) < 0) {
                    ALOGE("RW_IOVEC fsync failed on %s: %s",
                          slot->part->block_device, std::strerror(errno));
                    slot->dev_error = 1u;
                    resp.append_result(kQmiResultFailure, kQmiErrInternal);
                    send_response(peer, resp);
                    return;
                }
                slot->dirty = false;
            }
        }

        slot->dev_error = 0;
        resp.append_result(kQmiResultSuccess, kQmiErrNone);
        send_response(peer, resp);
    }

    void handle_alloc_buff(const sockaddr_qrtr& peer, uint16_t txn_id,
                           const uint8_t* payload, size_t payload_len) noexcept {
        QmiResponseBuilder resp(txn_id, kMsgAllocBuff);
        TlvView cid_tlv{}, size_tlv{};
        if (!find_tlv(payload, payload_len, 0x01u, cid_tlv) || cid_tlv.len != sizeof(uint32_t) ||
            !find_tlv(payload, payload_len, 0x02u, size_tlv) || size_tlv.len != sizeof(uint32_t)) {
            resp.append_result(kQmiResultFailure, kQmiErrMalformedMsg);
            send_response(peer, resp);
            return;
        }

        uint32_t caller_id = 0;
        uint32_t req_size = 0;
        std::memcpy(&caller_id, cid_tlv.data, sizeof(caller_id));
        std::memcpy(&req_size, size_tlv.data, sizeof(req_size));

        if (!find_slot(caller_id)) {
            resp.append_result(kQmiResultFailure, kQmiErrInvalidHandle);
            send_response(peer, resp);
            return;
        }

        if (!shm_.valid() || req_size > shm_.size) {
            ALOGE("ALLOC_BUFF caller_id=%u req_size=%u exceeds shm_size=%zu",
                  caller_id, req_size, shm_.size);
            resp.append_result(kQmiResultFailure, kQmiErrNoMemory);
            send_response(peer, resp);
            return;
        }

        ALOGI("ALLOC_BUFF caller_id=%u req_size=%u -> phys=0x%llx (avail=%zu)",
              caller_id, req_size, static_cast<unsigned long long>(shm_.phys_addr), shm_.size);

        resp.append_result(kQmiResultSuccess, kQmiErrNone);
        resp.append_tlv(kTlvOptPrimary, &shm_.phys_addr, sizeof(shm_.phys_addr));
        send_response(peer, resp);
    }

    void handle_get_dev_error(const sockaddr_qrtr& peer, uint16_t txn_id,
                              const uint8_t* payload, size_t payload_len) noexcept {
        QmiResponseBuilder resp(txn_id, kMsgGetDevError);
        TlvView cid_tlv{};
        if (!find_tlv(payload, payload_len, 0x01u, cid_tlv) || cid_tlv.len != sizeof(uint32_t)) {
            resp.append_result(kQmiResultFailure, kQmiErrMalformedMsg);
            send_response(peer, resp);
            return;
        }

        uint32_t caller_id = 0;
        std::memcpy(&caller_id, cid_tlv.data, sizeof(caller_id));

        CallerSlot* slot = find_slot(caller_id);
        if (!slot) {
            resp.append_result(kQmiResultFailure, kQmiErrInvalidHandle);
            send_response(peer, resp);
            return;
        }

        const uint8_t status = slot->dev_error;
        resp.append_result(kQmiResultSuccess, kQmiErrNone);
        resp.append_tlv(kTlvOptPrimary, &status, sizeof(status));
        send_response(peer, resp);
    }

    void handle_force_sync(const sockaddr_qrtr& peer, uint16_t txn_id,
                           const uint8_t* payload, size_t payload_len) noexcept {
        QmiResponseBuilder resp(txn_id, kMsgForceSync);
        TlvView cid_tlv{};
        if (!find_tlv(payload, payload_len, 0x01u, cid_tlv) || cid_tlv.len == 0) {
            resp.append_result(kQmiResultFailure, kQmiErrMalformedMsg);
            send_response(peer, resp);
            return;
        }

        ScopedWakeLock wakelock(wake_lock_fd_, wake_unlock_fd_);
        bool any_error = false;

        auto sync_caller = [&](uint32_t cid) noexcept {
            CallerSlot* slot = find_slot(cid);
            if (!slot || slot->fd < 0) {
                any_error = true;
                return;
            }
            if (!slot->read_only) {
                if (::fsync(slot->fd) < 0) {
                    ALOGE("FORCE_SYNC fsync failed for caller_id=%u: %s",
                          cid, std::strerror(errno));
                    slot->dev_error = 1u;
                    any_error = true;
                    return;
                }
                slot->dirty = false;
            }
        };

        if (cid_tlv.len == sizeof(uint32_t)) {
            uint32_t cid = 0;
            std::memcpy(&cid, cid_tlv.data, sizeof(cid));
            sync_caller(cid);
        } else {
            const uint8_t count = cid_tlv.data[0];
            if (cid_tlv.len != 1u + static_cast<size_t>(count) * sizeof(uint32_t)) {
                resp.append_result(kQmiResultFailure, kQmiErrMalformedMsg);
                send_response(peer, resp);
                return;
            }
            for (uint8_t i = 0; i < count; ++i) {
                uint32_t cid = 0;
                std::memcpy(&cid, cid_tlv.data + 1u + static_cast<size_t>(i) * sizeof(uint32_t),
                            sizeof(cid));
                sync_caller(cid);
            }
        }

        resp.append_result(any_error ? kQmiResultFailure : kQmiResultSuccess,
                           any_error ? kQmiErrInternal : kQmiErrNone);
        send_response(peer, resp);
    }

    int sock_fd_ = -1;
    int wake_lock_fd_ = -1;
    int wake_unlock_fd_ = -1;
    sockaddr_qrtr local_{};
    SharedMemRegion shm_{};
    uint32_t next_caller_id_ = 1u;
    std::array<CallerSlot, kMaxCallerSlots> slots_{};
    alignas(64) std::array<uint8_t, kStagingBytes> staging_buf_{};
};

}  // namespace

int main() {
    char baseband[PROPERTY_VALUE_MAX]{};
    property_get("ro.baseband", baseband, "unknown");
    if (std::strcmp(baseband, "apq") == 0 || std::strcmp(baseband, "sda") == 0) {
        ALOGI("No modem subsystem on ro.baseband=%s; exiting cleanly", baseband);
        return 0;
    }

    sigset_t sigmask{};
    sigemptyset(&sigmask);
    sigaddset(&sigmask, SIGTERM);
    sigaddset(&sigmask, SIGINT);

    int sig_fd = -1;
    if (::sigprocmask(SIG_BLOCK, &sigmask, nullptr) == 0) {
        sig_fd = ::signalfd(-1, &sigmask, SFD_NONBLOCK | SFD_CLOEXEC);
    }
    if (sig_fd < 0) {
        ALOGW("signalfd() unavailable (%s); falling back to signal handler", std::strerror(errno));
        ::sigprocmask(SIG_UNBLOCK, &sigmask, nullptr);
        struct sigaction sa {};
        sa.sa_handler = handle_signal;
        sigemptyset(&sa.sa_mask);
        ::sigaction(SIGTERM, &sa, nullptr);
        ::sigaction(SIGINT, &sa, nullptr);
    }
    ::signal(SIGPIPE, SIG_IGN);

    RmtfsServer server;
    if (!server.init()) {
        ALOGE("rmt_storage initialization failed");
        if (sig_fd >= 0) ::close(sig_fd);
        return 1;
    }

    server.run(sig_fd);
    if (sig_fd >= 0) ::close(sig_fd);
    ALOGI("rmt_storage shutting down cleanly");
    return 0;
}
