//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Clean-room C++20 OSS replacement for Qualcomm cnss-daemon.
// Single-epoll event loop:
//   1. AF_QIPCRTR client for cnss_plat_ipc_qmi_svc (Service ID 0x042E v1):
//      coldboot caldata (wlfw_cal_%02d.bin) & QDSS file upload/download.
//   2. cnss-genl ("cnss-genl" / "cnss-genl-grp") bounded FW/SSR dump writer.
//   3. NETLINK_ROUTE default-gateway IPv4/MAC monitor -> nl80211 vendor cmd.
//   4. cld80211 ("svc_msgs") WLAN_SVC_RPS_ENABLE_IND (0x10A) sysfs writer.
//

#define LOG_TAG "cnss-daemon"

#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <getopt.h>
#include <net/if.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <linux/genetlink.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <linux/qrtr.h>
#include <linux/rtnetlink.h>

#include <algorithm>
#include <array>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#if defined(__aarch64__)
#include <arm_acle.h>
#include <arm_neon.h>
#endif

#include <cutils/properties.h>
#include <log/log.h>

#include <cld80211_lib.h>
#include <netlink/attr.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/msg.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>

namespace yasvara::cnss {

// ---------------------------------------------------------------------------
// Protocol Constants (verified against sm8735 kernel sources & cnss-daemon)
// ---------------------------------------------------------------------------

// cnss_plat_ipc_service_v01.h
constexpr uint32_t kCnssPlatServiceId = 0x042Eu;
constexpr uint32_t kCnssPlatServiceVers = 0x01u;
constexpr int32_t kCnssPlatClientIdDaemon = 1;

constexpr uint16_t kQmiMsgInitSetup = 0x0001u;
constexpr uint16_t kQmiMsgFileDownloadInd = 0x0002u;
constexpr uint16_t kQmiMsgFileDownload = 0x0003u;
constexpr uint16_t kQmiMsgFileUploadInd = 0x0004u;
constexpr uint16_t kQmiMsgFileUpload = 0x0005u;
constexpr uint16_t kQmiMsgRegClient = 0x0006u;

constexpr uint8_t kQmiCtrlReq = 0x00u;
constexpr uint8_t kQmiCtrlResp = 0x02u;
constexpr uint8_t kQmiCtrlInd = 0x04u;

constexpr size_t kQmiMaxFileNameLen = 32;
constexpr size_t kQmiMaxDataSize = 61440;
constexpr size_t kQmiMaxMsgSize = 65535;
constexpr size_t kQmiMaxTransferFileSize = 64u * 1024u * 1024u;

// cnss2/genl.h
constexpr const char* kCnssGenlFamily = "cnss-genl";
constexpr const char* kCnssGenlMcastGroup = "cnss-genl-grp";

constexpr uint8_t kCnssGenlCmdMsg = 1;
enum CnssGenlMsgAttr : int {
    CNSS_GENL_ATTR_MSG_UNSPEC = 0,
    CNSS_GENL_ATTR_MSG_TYPE = 1,
    CNSS_GENL_ATTR_MSG_FILE_NAME = 2,
    CNSS_GENL_ATTR_MSG_TOTAL_SIZE = 3,
    CNSS_GENL_ATTR_MSG_SEG_ID = 4,
    CNSS_GENL_ATTR_MSG_END = 5,
    CNSS_GENL_ATTR_MSG_DATA_LEN = 6,
    CNSS_GENL_ATTR_MSG_DATA = 7,
    CNSS_GENL_ATTR_MSG_INSTANCE_ID = 8,
    CNSS_GENL_ATTR_MSG_VALUE = 9,
    CNSS_GENL_ATTR_MSG_MAX = 9,
};

// qca_vendor.h / wlan_hdd_subnet_detect.c
constexpr uint32_t kQcaNl80211VendorId = 0x001374u;
constexpr uint32_t kQcaSubcmdGwParamConfig = 102u;
constexpr int kGwAttrMacAddr = 1;
constexpr int kGwAttrIpv4Addr = 2;

// wlan_nlink_common.h
constexpr const char* kCld80211McastSvcMsgs = "svc_msgs";
constexpr uint16_t kWlanSvcRpsEnableInd = 0x010Au;
constexpr size_t kWlanSvcMaxRpsQueues = 6;

// Filesystem paths
constexpr const char* kWifiDataDir = "/data/vendor/wifi";
constexpr const char* kWlanLogsDir = "/data/vendor/wlan_logs";

// Default CLI limits
constexpr uint32_t kDefaultMaxFileCount = 3;
constexpr uint32_t kDefaultMaxFileSizeMb = 20;

// ---------------------------------------------------------------------------
// Wire Structures
// ---------------------------------------------------------------------------

struct __attribute__((packed)) QmiHeader {
    uint8_t flags;
    uint16_t txn_id;
    uint16_t msg_id;
    uint16_t msg_len;
};
static_assert(sizeof(QmiHeader) == 7);

struct __attribute__((packed)) QmiTlvHeader {
    uint8_t type;
    uint16_t len;
};
static_assert(sizeof(QmiTlvHeader) == 3);

struct __attribute__((packed)) QmiResultTlv {
    uint16_t result;
    uint16_t error;
};
static_assert(sizeof(QmiResultTlv) == 4);

struct __attribute__((packed)) AniMsgHdr {
    uint16_t type;
    uint16_t length;
};
static_assert(sizeof(AniMsgHdr) == 4);

struct WlanRpsData {
    char ifname[IFNAMSIZ];
    uint16_t num_queues;
    uint16_t cpu_map_list[kWlanSvcMaxRpsQueues];
};
static_assert(sizeof(WlanRpsData) == IFNAMSIZ + 2 + 2 * kWlanSvcMaxRpsQueues);

// ---------------------------------------------------------------------------
// ARMv9.2 Hardware-Accelerated Primitives (CRC32C + NEON block copy)
// ---------------------------------------------------------------------------

[[nodiscard]] inline uint32_t hw_crc32c(const uint8_t* data, size_t len,
                                        uint32_t seed = 0xFFFFFFFFu) noexcept {
    uint32_t crc = seed;
    size_t i = 0;
#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
    while (i + 8 <= len) {
        uint64_t v = 0;
        std::memcpy(&v, data + i, sizeof(v));
        crc = __crc32cd(crc, v);
        i += 8;
    }
    if (i + 4 <= len) {
        uint32_t v = 0;
        std::memcpy(&v, data + i, sizeof(v));
        crc = __crc32cw(crc, v);
        i += 4;
    }
    if (i + 2 <= len) {
        uint16_t v = 0;
        std::memcpy(&v, data + i, sizeof(v));
        crc = __crc32ch(crc, v);
        i += 2;
    }
    if (i < len) {
        crc = __crc32cb(crc, data[i]);
    }
#else
    for (; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
#endif
    return ~crc;
}

inline void neon_copy_bytes(uint8_t* __restrict dst,
                            const uint8_t* __restrict src,
                            size_t len) noexcept {
    size_t i = 0;
#if defined(__aarch64__) && defined(__ARM_NEON)
    while (i + 64 <= len) {
        const uint8x16_t v0 = vld1q_u8(src + i);
        const uint8x16_t v1 = vld1q_u8(src + i + 16);
        const uint8x16_t v2 = vld1q_u8(src + i + 32);
        const uint8x16_t v3 = vld1q_u8(src + i + 48);
        vst1q_u8(dst + i, v0);
        vst1q_u8(dst + i + 16, v1);
        vst1q_u8(dst + i + 32, v2);
        vst1q_u8(dst + i + 48, v3);
        i += 64;
    }
    while (i + 16 <= len) {
        vst1q_u8(dst + i, vld1q_u8(src + i));
        i += 16;
    }
#endif
    if (i < len) {
        std::memcpy(dst + i, src + i, len - i);
    }
}

// ---------------------------------------------------------------------------
// Logging & Config
// ---------------------------------------------------------------------------

struct DaemonConfig {
    bool no_daemon = false;
    bool log_to_logcat = false;
    int debug_level = 0;
    uint32_t max_file_count = kDefaultMaxFileCount;
    uint32_t max_file_size_mb = kDefaultMaxFileSizeMb;
    std::string interface_filter;
};

static DaemonConfig g_cfg{};

__attribute__((format(printf, 2, 3))) static void log_msg(int prio,
                                                          const char* fmt,
                                                          ...) noexcept {
    if (prio == ANDROID_LOG_DEBUG && g_cfg.debug_level <= 0) {
        return;
    }
    if (prio == ANDROID_LOG_VERBOSE && g_cfg.debug_level < 2) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    if (g_cfg.log_to_logcat) {
        __android_log_vprint(prio, LOG_TAG, fmt, ap);
    } else {
        std::vfprintf(stderr, fmt, ap);
        std::fputc('\n', stderr);
    }
    va_end(ap);
}

#define CNSS_LOGE(fmt, ...) log_msg(ANDROID_LOG_ERROR, fmt, ##__VA_ARGS__)
#define CNSS_LOGW(fmt, ...) log_msg(ANDROID_LOG_WARN, fmt, ##__VA_ARGS__)
#define CNSS_LOGI(fmt, ...) log_msg(ANDROID_LOG_INFO, fmt, ##__VA_ARGS__)
#define CNSS_LOGD(fmt, ...) log_msg(ANDROID_LOG_DEBUG, fmt, ##__VA_ARGS__)

// ---------------------------------------------------------------------------
// RAII Helpers & Safe Path Validation
// ---------------------------------------------------------------------------

class UniqueFd {
public:
    UniqueFd() = default;
    explicit UniqueFd(int fd) noexcept : fd_(fd) {}
    ~UniqueFd() { reset(); }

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
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = new_fd;
    }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

private:
    int fd_ = -1;
};

[[nodiscard]] static bool is_safe_filename(std::string_view name) noexcept {
    if (name.empty() || name.size() > 64) {
        return false;
    }
    if (name == "." || name == "..") {
        return false;
    }
    for (const char c : name) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (!(std::isalnum(uc) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    if (name.find("..") != std::string_view::npos) {
        return false;
    }
    return true;
}

[[nodiscard]] static bool is_safe_ifname(std::string_view name) noexcept {
    if (name.empty() || name.size() >= IFNAMSIZ) {
        return false;
    }
    for (const char c : name) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (!(std::isalnum(uc) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] static bool write_all(int fd, const uint8_t* buf,
                                    size_t len) noexcept {
    size_t off = 0;
    while (off < len) {
        const ssize_t n = ::write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

[[nodiscard]] static bool read_file_bytes(const std::string& path,
                                          std::vector<uint8_t>& out,
                                          size_t max_bytes) noexcept {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd.valid()) {
        return false;
    }
    struct stat st {};
    if (::fstat(fd.get(), &st) != 0 || st.st_size <= 0 ||
        static_cast<size_t>(st.st_size) > max_bytes) {
        return false;
    }
    const size_t total = static_cast<size_t>(st.st_size);
    out.resize(total);
    size_t off = 0;
    while (off < total) {
        const ssize_t n = ::read(fd.get(), out.data() + off, total - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            out.clear();
            return false;
        }
        if (n == 0) {
            break;
        }
        off += static_cast<size_t>(n);
    }
    out.resize(off);
    return !out.empty();
}

[[nodiscard]] static bool write_file_atomic(const std::string& path,
                                            const uint8_t* data,
                                            size_t len) noexcept {
    const std::string tmp = path + ".tmp";
    UniqueFd fd(::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                       0660));
    if (!fd.valid()) {
        CNSS_LOGE("Failed to open %s for write: %s", tmp.c_str(),
                  std::strerror(errno));
        return false;
    }
    if (!write_all(fd.get(), data, len)) {
        CNSS_LOGE("Failed to write %s: %s", tmp.c_str(), std::strerror(errno));
        ::unlink(tmp.c_str());
        return false;
    }
    ::fsync(fd.get());
    fd.reset();
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        CNSS_LOGE("Failed to rename %s -> %s: %s", tmp.c_str(), path.c_str(),
                  std::strerror(errno));
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

static void ensure_dir_exists(const char* dir) noexcept {
    if (::mkdir(dir, 0770) != 0 && errno != EEXIST) {
        CNSS_LOGD("mkdir(%s): %s", dir, std::strerror(errno));
    }
}

// ---------------------------------------------------------------------------
// QMI TLV Encoding / Decoding Helpers (zero-copy / bounds-checked)
// ---------------------------------------------------------------------------

class QmiWriter {
public:
    QmiWriter(uint8_t* buf, size_t cap) noexcept : buf_(buf), cap_(cap) {}

    bool begin(uint8_t flags, uint16_t txn_id, uint16_t msg_id) noexcept {
        if (cap_ < sizeof(QmiHeader)) {
            return false;
        }
        QmiHeader hdr{flags, txn_id, msg_id, 0};
        std::memcpy(buf_, &hdr, sizeof(hdr));
        pos_ = sizeof(hdr);
        return true;
    }

    bool put_u8(uint8_t type, uint8_t val) noexcept {
        return put_raw(type, &val, sizeof(val));
    }

    bool put_u32(uint8_t type, uint32_t val) noexcept {
        return put_raw(type, &val, sizeof(val));
    }

    bool put_i32(uint8_t type, int32_t val) noexcept {
        return put_raw(type, &val, sizeof(val));
    }

    bool put_u16_len_blob(uint8_t type, const uint8_t* data,
                          uint16_t len) noexcept {
        const size_t tlv_len = sizeof(uint16_t) + static_cast<size_t>(len);
        if (tlv_len > UINT16_MAX ||
            pos_ + sizeof(QmiTlvHeader) + tlv_len > cap_) {
            return false;
        }
        QmiTlvHeader th{type, static_cast<uint16_t>(tlv_len)};
        std::memcpy(buf_ + pos_, &th, sizeof(th));
        pos_ += sizeof(th);
        std::memcpy(buf_ + pos_, &len, sizeof(len));
        pos_ += sizeof(len);
        if (len > 0) {
            neon_copy_bytes(buf_ + pos_, data, len);
            pos_ += len;
        }
        return true;
    }

    bool put_raw(uint8_t type, const void* data, uint16_t len) noexcept {
        if (pos_ + sizeof(QmiTlvHeader) + len > cap_) {
            return false;
        }
        QmiTlvHeader th{type, len};
        std::memcpy(buf_ + pos_, &th, sizeof(th));
        pos_ += sizeof(th);
        if (len > 0) {
            std::memcpy(buf_ + pos_, data, len);
            pos_ += len;
        }
        return true;
    }

    [[nodiscard]] size_t finish() noexcept {
        if (pos_ < sizeof(QmiHeader)) {
            return 0;
        }
        const uint16_t payload_len =
            static_cast<uint16_t>(pos_ - sizeof(QmiHeader));
        std::memcpy(buf_ + offsetof(QmiHeader, msg_len), &payload_len,
                    sizeof(payload_len));
        return pos_;
    }

private:
    uint8_t* buf_;
    size_t cap_;
    size_t pos_ = 0;
};

struct QmiTlvView {
    uint8_t type = 0;
    const uint8_t* data = nullptr;
    uint16_t len = 0;
};

template <typename Fn>
static bool parse_qmi_tlvs(const uint8_t* payload, size_t payload_len,
                           Fn&& fn) noexcept {
    size_t off = 0;
    while (off + sizeof(QmiTlvHeader) <= payload_len) {
        QmiTlvHeader th{};
        std::memcpy(&th, payload + off, sizeof(th));
        off += sizeof(th);
        if (off + th.len > payload_len) {
            return false;
        }
        fn(QmiTlvView{th.type, payload + off, th.len});
        off += th.len;
    }
    return off == payload_len;
}

// ---------------------------------------------------------------------------
// Subsystem 1: AF_QIPCRTR Client for cnss_plat_ipc_qmi_svc (0x042E)
// ---------------------------------------------------------------------------

class PlatIpcQmiClient {
public:
    bool init() noexcept {
        const int s = ::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (s < 0) {
            CNSS_LOGE("AF_QIPCRTR socket() failed: %s", std::strerror(errno));
            return false;
        }
        fd_.reset(s);

        // Increase socket buffers to accommodate 64 KiB QMI segments.
        constexpr int kBufSize = 256 * 1024;
        (void)::setsockopt(fd_.get(), SOL_SOCKET, SO_RCVBUF, &kBufSize,
                           sizeof(kBufSize));
        (void)::setsockopt(fd_.get(), SOL_SOCKET, SO_SNDBUF, &kBufSize,
                           sizeof(kBufSize));

        // Kernel qrtr_create() already auto-assigns an ephemeral local (node, port);
        // calling bind() with sq_port == 0 returns -EINVAL in net/qrtr/af_qrtr.c.
        // Start QRTR lookup for cnss_plat_ipc_qmi_svc (0x042E).
        if (!send_qrtr_lookup()) {
            return false;
        }
        CNSS_LOGI("QRTR lookup registered for cnss_plat_ipc_qmi_svc (0x%04x v%u)",
                  kCnssPlatServiceId, kCnssPlatServiceVers);
        return true;
    }

    [[nodiscard]] int fd() const noexcept { return fd_.get(); }

    void on_readable() noexcept {
        for (;;) {
            sockaddr_qrtr from{};
            socklen_t from_len = sizeof(from);
            const ssize_t n = ::recvfrom(
                fd_.get(), rx_buf_.data(), rx_buf_.size(), 0,
                reinterpret_cast<sockaddr*>(&from), &from_len);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                CNSS_LOGE("QRTR recvfrom failed: %s", std::strerror(errno));
                break;
            }
            if (n == 0) {
                continue;
            }
            const size_t len = static_cast<size_t>(n);
            if (from.sq_port == QRTR_PORT_CTRL) {
                handle_ctrl_pkt(rx_buf_.data(), len);
            } else {
                handle_qmi_pkt(from, rx_buf_.data(), len);
            }
        }
    }

private:
    struct DownloadSession {
        bool active = false;
        uint32_t file_id = 0;
        uint32_t seg_index = 0;
        std::string file_name;
        std::vector<uint8_t> data;
    };

    struct UploadSession {
        bool active = false;
        uint32_t file_id = 0;
        uint32_t expected_size = 0;
        uint32_t next_seg_index = 0;
        std::string file_name;
        std::vector<uint8_t> data;
    };

    bool send_qrtr_lookup() noexcept {
        qrtr_ctrl_pkt pkt{};
        pkt.cmd = QRTR_TYPE_NEW_LOOKUP;
        pkt.server.service = kCnssPlatServiceId;
        pkt.server.instance = 0;  // match any instance of 0x042E

        sockaddr_qrtr ctrl{};
        ctrl.sq_family = AF_QIPCRTR;
        ctrl.sq_node = QRTR_NODE_BCAST;
        ctrl.sq_port = QRTR_PORT_CTRL;

        const ssize_t sent = ::sendto(
            fd_.get(), &pkt, sizeof(pkt), 0,
            reinterpret_cast<const sockaddr*>(&ctrl), sizeof(ctrl));
        if (sent != static_cast<ssize_t>(sizeof(pkt))) {
            CNSS_LOGE("QRTR NEW_LOOKUP failed: %s", std::strerror(errno));
            return false;
        }
        return true;
    }

    [[nodiscard]] uint16_t next_txn() noexcept {
        if (++txn_id_ == 0) {
            txn_id_ = 1;
        }
        return txn_id_;
    }

    bool send_qmi(const uint8_t* data, size_t len) noexcept {
        if (!server_ready_) {
            return false;
        }
        const ssize_t sent = ::sendto(
            fd_.get(), data, len, 0,
            reinterpret_cast<const sockaddr*>(&server_addr_),
            sizeof(server_addr_));
        if (sent != static_cast<ssize_t>(len)) {
            CNSS_LOGE("QRTR sendto(%zu bytes) failed: %s", len,
                      std::strerror(errno));
            return false;
        }
        return true;
    }

    [[nodiscard]] uint32_t scan_caldata_bitmask() noexcept {
        uint32_t mask = 0;
        for (uint32_t idx = 0; idx < 32; ++idx) {
            char path[128];
            std::snprintf(path, sizeof(path), "%s/wlfw_cal_%02u.bin",
                          kWifiDataDir, idx);
            std::vector<uint8_t> tmp;
            if (read_file_bytes(path, tmp, kQmiMaxTransferFileSize)) {
                const uint32_t crc = hw_crc32c(tmp.data(), tmp.size());
                cal_crc_cache_[idx] = crc;
                mask |= (1u << idx);
                CNSS_LOGD("Caldata %s ready (%zu bytes, crc32c=0x%08x)", path,
                          tmp.size(), crc);
            }
        }
        return mask;
    }

    void send_reg_client_req() noexcept {
        QmiWriter w(tx_buf_.data(), tx_buf_.size());
        if (!w.begin(kQmiCtrlReq, next_txn(), kQmiMsgRegClient)) {
            return;
        }
        // TLV 0x10: optional client_id (s32 enum) = CNSS_PLAT_IPC_DAEMON_QMI_CLIENT_V01 (1)
        if (!w.put_i32(0x10u, kCnssPlatClientIdDaemon)) {
            return;
        }
        const size_t len = w.finish();
        if (send_qmi(tx_buf_.data(), len)) {
            CNSS_LOGI("Sent CNSS_PLAT_IPC_QMI_REG_CLIENT_REQ (client_id=%d)",
                      kCnssPlatClientIdDaemon);
        }
    }

    void send_init_setup_req() noexcept {
        const uint8_t hw_trc_override =
            property_get_bool(
                "persist.vendor.cnss-daemon.hw_trc_disable_override", false)
                ? 1u
                : 0u;
        const uint32_t cal_mask = scan_caldata_bitmask();

        QmiWriter w(tx_buf_.data(), tx_buf_.size());
        if (!w.begin(kQmiCtrlReq, next_txn(), kQmiMsgInitSetup)) {
            return;
        }
        // TLV 0x01: dms_mac_addr_supported (u8)
        // TLV 0x02: qdss_hw_trace_override (u8)
        // TLV 0x03: cal_file_available_bitmask (u32)
        if (!w.put_u8(0x01u, 0u) || !w.put_u8(0x02u, hw_trc_override) ||
            !w.put_u32(0x03u, cal_mask)) {
            return;
        }
        const size_t len = w.finish();
        if (send_qmi(tx_buf_.data(), len)) {
            CNSS_LOGI(
                "Sent CNSS_PLAT_IPC_QMI_INIT_SETUP_REQ (hw_trc=%u cal_mask=0x%08x)",
                hw_trc_override, cal_mask);
        }
    }

    void handle_ctrl_pkt(const uint8_t* data, size_t len) noexcept {
        if (len < sizeof(qrtr_ctrl_pkt)) {
            return;
        }
        qrtr_ctrl_pkt pkt{};
        std::memcpy(&pkt, data, sizeof(pkt));
        if (pkt.cmd == QRTR_TYPE_NEW_SERVER &&
            pkt.server.service == kCnssPlatServiceId) {
            server_addr_.sq_family = AF_QIPCRTR;
            server_addr_.sq_node = pkt.server.node;
            server_addr_.sq_port = pkt.server.port;
            server_ready_ = true;
            CNSS_LOGI("CNSS Platform QMI service connected (node=%u port=%u inst=0x%x)",
                      pkt.server.node, pkt.server.port, pkt.server.instance);
            send_reg_client_req();
            send_init_setup_req();
        } else if (pkt.cmd == QRTR_TYPE_DEL_SERVER &&
                   pkt.server.service == kCnssPlatServiceId) {
            CNSS_LOGW("CNSS Platform QMI service disconnected (node=%u port=%u)",
                      pkt.server.node, pkt.server.port);
            server_ready_ = false;
            dl_ = DownloadSession{};
            ul_ = UploadSession{};
        }
    }

    [[nodiscard]] static std::string resolve_ipc_path(
        std::string_view fname) noexcept {
        if (fname == "qdss_trace.bin" ||
            fname.rfind("pcss_", 0) == 0 ||
            fname.rfind("fw_", 0) == 0) {
            return std::string(kWlanLogsDir) + "/" + std::string(fname);
        }
        return std::string(kWifiDataDir) + "/" + std::string(fname);
    }

    void handle_file_download_ind(const uint8_t* payload, size_t len) noexcept {
        std::string fname;
        uint32_t file_id = 0;
        bool has_name = false;
        bool has_id = false;

        (void)parse_qmi_tlvs(payload, len, [&](const QmiTlvView& tlv) {
            if (tlv.type == 0x01u && tlv.len > 0) {
                const size_t n = std::min<size_t>(tlv.len, kQmiMaxFileNameLen);
                size_t slen = 0;
                while (slen < n && tlv.data[slen] != '\0') {
                    ++slen;
                }
                fname.assign(reinterpret_cast<const char*>(tlv.data), slen);
                has_name = true;
            } else if (tlv.type == 0x02u && tlv.len == sizeof(uint32_t)) {
                std::memcpy(&file_id, tlv.data, sizeof(file_id));
                has_id = true;
            }
        });

        if (!has_name || !has_id || !is_safe_filename(fname)) {
            CNSS_LOGE("Invalid FILE_DOWNLOAD_IND (has_name=%d has_id=%d name=%s)",
                      has_name, has_id, fname.c_str());
            return;
        }

        const std::string full_path = resolve_ipc_path(fname);
        dl_ = DownloadSession{};
        if (!read_file_bytes(full_path, dl_.data, kQmiMaxTransferFileSize)) {
            CNSS_LOGW("Caldata/IPC file not readable for download: %s",
                      full_path.c_str());
            return;
        }

        const uint32_t crc = hw_crc32c(dl_.data.data(), dl_.data.size());
        dl_.active = true;
        dl_.file_id = file_id;
        dl_.seg_index = 0;
        dl_.file_name = fname;
        CNSS_LOGI("Starting QMI download %s (file_id=%u size=%zu crc32c=0x%08x)",
                  full_path.c_str(), file_id, dl_.data.size(), crc);
        send_next_download_segment();
    }

    void send_next_download_segment() noexcept {
        if (!dl_.active) {
            return;
        }
        const size_t offset =
            static_cast<size_t>(dl_.seg_index) * kQmiMaxDataSize;
        if (offset >= dl_.data.size()) {
            dl_.active = false;
            return;
        }
        const size_t remaining = dl_.data.size() - offset;
        const uint16_t chunk = static_cast<uint16_t>(
            std::min<size_t>(remaining, kQmiMaxDataSize));
        const uint8_t end_flag = (offset + chunk >= dl_.data.size()) ? 1u : 0u;

        QmiWriter w(tx_buf_.data(), tx_buf_.size());
        if (!w.begin(kQmiCtrlReq, next_txn(), kQmiMsgFileDownload)) {
            dl_.active = false;
            return;
        }
        // TLV 0x01: file_id (u32)
        // TLV 0x02: file_size (u32)
        // TLV 0x03: end (u8)
        // TLV 0x04: seg_index (u32)
        // TLV 0x05: seg_buf (u16 len + bytes)
        if (!w.put_u32(0x01u, dl_.file_id) ||
            !w.put_u32(0x02u, static_cast<uint32_t>(dl_.data.size())) ||
            !w.put_u8(0x03u, end_flag) ||
            !w.put_u32(0x04u, dl_.seg_index) ||
            !w.put_u16_len_blob(0x05u, dl_.data.data() + offset, chunk)) {
            dl_.active = false;
            return;
        }
        const size_t msg_len = w.finish();
        if (!send_qmi(tx_buf_.data(), msg_len)) {
            dl_.active = false;
            return;
        }
        CNSS_LOGD("Download %s seg=%u chunk=%u end=%u", dl_.file_name.c_str(),
                  dl_.seg_index, chunk, end_flag);
        if (end_flag) {
            dl_.active = false;
        } else {
            ++dl_.seg_index;
        }
    }

    void handle_file_download_resp(const uint8_t* payload, size_t len) noexcept {
        QmiResultTlv res{1, 1};
        uint32_t file_id = 0;
        (void)parse_qmi_tlvs(payload, len, [&](const QmiTlvView& tlv) {
            if (tlv.type == 0x02u && tlv.len == sizeof(QmiResultTlv)) {
                std::memcpy(&res, tlv.data, sizeof(res));
            } else if (tlv.type == 0x03u && tlv.len == sizeof(uint32_t)) {
                std::memcpy(&file_id, tlv.data, sizeof(file_id));
            }
        });
        if (res.result != 0) {
            CNSS_LOGE("FILE_DOWNLOAD_RESP error (file_id=%u err=%u)", file_id,
                      res.error);
            dl_.active = false;
            return;
        }
        if (dl_.active && file_id == dl_.file_id) {
            send_next_download_segment();
        }
    }

    void handle_file_upload_ind(const uint8_t* payload, size_t len) noexcept {
        std::string fname;
        uint32_t file_id = 0;
        uint32_t file_size = 0;
        bool has_name = false;
        bool has_id = false;

        (void)parse_qmi_tlvs(payload, len, [&](const QmiTlvView& tlv) {
            if (tlv.type == 0x01u && tlv.len > 0) {
                const size_t n = std::min<size_t>(tlv.len, kQmiMaxFileNameLen);
                size_t slen = 0;
                while (slen < n && tlv.data[slen] != '\0') {
                    ++slen;
                }
                fname.assign(reinterpret_cast<const char*>(tlv.data), slen);
                has_name = true;
            } else if (tlv.type == 0x02u && tlv.len == sizeof(uint32_t)) {
                std::memcpy(&file_id, tlv.data, sizeof(file_id));
                has_id = true;
            } else if (tlv.type == 0x03u && tlv.len == sizeof(uint32_t)) {
                std::memcpy(&file_size, tlv.data, sizeof(file_size));
            }
        });

        if (!has_name || !has_id || !is_safe_filename(fname) ||
            file_size == 0 || file_size > kQmiMaxTransferFileSize) {
            CNSS_LOGE("Invalid FILE_UPLOAD_IND (name=%s id=%u size=%u)",
                      fname.c_str(), file_id, file_size);
            return;
        }

        ul_ = UploadSession{};
        ul_.active = true;
        ul_.file_id = file_id;
        ul_.expected_size = file_size;
        ul_.next_seg_index = 0;
        ul_.file_name = fname;
        ul_.data.reserve(file_size);

        CNSS_LOGI("Starting QMI upload %s (file_id=%u expected=%u bytes)",
                  fname.c_str(), file_id, file_size);
        send_file_upload_req();
    }

    void send_file_upload_req() noexcept {
        if (!ul_.active) {
            return;
        }
        QmiWriter w(tx_buf_.data(), tx_buf_.size());
        if (!w.begin(kQmiCtrlReq, next_txn(), kQmiMsgFileUpload)) {
            ul_.active = false;
            return;
        }
        // TLV 0x01: file_id (u32)
        // TLV 0x02: seg_index (u32)
        if (!w.put_u32(0x01u, ul_.file_id) ||
            !w.put_u32(0x02u, ul_.next_seg_index)) {
            ul_.active = false;
            return;
        }
        if (!send_qmi(tx_buf_.data(), w.finish())) {
            ul_.active = false;
        }
    }

    void handle_file_upload_resp(const uint8_t* payload, size_t len) noexcept {
        if (!ul_.active) {
            return;
        }
        QmiResultTlv res{0, 0};
        uint32_t file_id = 0;
        uint8_t end_flag = 0;
        uint32_t seg_idx = 0;
        const uint8_t* seg_data = nullptr;
        uint16_t seg_len = 0;

        (void)parse_qmi_tlvs(payload, len, [&](const QmiTlvView& tlv) {
            if (tlv.type == 0x02u && tlv.len == sizeof(QmiResultTlv)) {
                std::memcpy(&res, tlv.data, sizeof(res));
            } else if (tlv.type == 0x03u && tlv.len == sizeof(uint32_t)) {
                std::memcpy(&file_id, tlv.data, sizeof(file_id));
            } else if (tlv.type == 0x04u && tlv.len == sizeof(uint8_t)) {
                end_flag = tlv.data[0];
            } else if (tlv.type == 0x05u && tlv.len == sizeof(uint32_t)) {
                std::memcpy(&seg_idx, tlv.data, sizeof(seg_idx));
            } else if (tlv.type == 0x06u && tlv.len >= sizeof(uint16_t)) {
                uint16_t declared = 0;
                std::memcpy(&declared, tlv.data, sizeof(declared));
                if (sizeof(uint16_t) + declared <= tlv.len &&
                    declared <= kQmiMaxDataSize) {
                    seg_len = declared;
                    seg_data = tlv.data + sizeof(uint16_t);
                }
            }
        });

        if (res.result != 0 || file_id != ul_.file_id ||
            seg_idx != ul_.next_seg_index) {
            CNSS_LOGE("FILE_UPLOAD_RESP mismatch (err=%u id=%u/%u seg=%u/%u)",
                      res.error, file_id, ul_.file_id, seg_idx,
                      ul_.next_seg_index);
            ul_.active = false;
            return;
        }

        if (seg_data != nullptr && seg_len > 0) {
            if (ul_.data.size() + seg_len > kQmiMaxTransferFileSize) {
                CNSS_LOGE("Upload %s exceeded max transfer size",
                          ul_.file_name.c_str());
                ul_.active = false;
                return;
            }
            const size_t old_sz = ul_.data.size();
            ul_.data.resize(old_sz + seg_len);
            neon_copy_bytes(ul_.data.data() + old_sz, seg_data, seg_len);
        }

        if (end_flag) {
            const std::string out_path = resolve_ipc_path(ul_.file_name);
            ensure_dir_exists(kWifiDataDir);
            ensure_dir_exists(kWlanLogsDir);
            const uint32_t crc = hw_crc32c(ul_.data.data(), ul_.data.size());
            if (write_file_atomic(out_path, ul_.data.data(), ul_.data.size())) {
                CNSS_LOGI("Saved uploaded %s (%zu bytes, crc32c=0x%08x)",
                          out_path.c_str(), ul_.data.size(), crc);
            }
            ul_ = UploadSession{};
        } else {
            ++ul_.next_seg_index;
            send_file_upload_req();
        }
    }

    void handle_qmi_pkt(const sockaddr_qrtr& /*from*/, const uint8_t* data,
                        size_t len) noexcept {
        if (len < sizeof(QmiHeader)) {
            return;
        }
        QmiHeader hdr{};
        std::memcpy(&hdr, data, sizeof(hdr));
        if (sizeof(QmiHeader) + hdr.msg_len > len) {
            return;
        }
        const uint8_t* payload = data + sizeof(QmiHeader);
        const size_t payload_len = hdr.msg_len;

        if (hdr.flags == kQmiCtrlInd) {
            switch (hdr.msg_id) {
                case kQmiMsgFileDownloadInd:
                    handle_file_download_ind(payload, payload_len);
                    break;
                case kQmiMsgFileUploadInd:
                    handle_file_upload_ind(payload, payload_len);
                    break;
                default:
                    CNSS_LOGD("Unhandled QMI indication msg_id=0x%04x",
                              hdr.msg_id);
                    break;
            }
        } else if (hdr.flags == kQmiCtrlResp) {
            switch (hdr.msg_id) {
                case kQmiMsgRegClient:
                    CNSS_LOGD("Received REG_CLIENT_RESP");
                    break;
                case kQmiMsgInitSetup: {
                    uint64_t drv_status = 0;
                    (void)parse_qmi_tlvs(payload, payload_len,
                                         [&](const QmiTlvView& tlv) {
                                             if (tlv.type == 0x03u &&
                                                 tlv.len == sizeof(uint64_t)) {
                                                 std::memcpy(&drv_status,
                                                             tlv.data,
                                                             sizeof(drv_status));
                                             }
                                         });
                    CNSS_LOGI("INIT_SETUP_RESP received (drv_status=0x%llx)",
                              static_cast<unsigned long long>(drv_status));
                    break;
                }
                case kQmiMsgFileDownload:
                    handle_file_download_resp(payload, payload_len);
                    break;
                case kQmiMsgFileUpload:
                    handle_file_upload_resp(payload, payload_len);
                    break;
                default:
                    break;
            }
        }
    }

    UniqueFd fd_;
    sockaddr_qrtr server_addr_{};
    bool server_ready_ = false;
    uint16_t txn_id_ = 0;
    DownloadSession dl_{};
    UploadSession ul_{};
    std::array<uint32_t, 32> cal_crc_cache_{};
    alignas(64) std::array<uint8_t, kQmiMaxMsgSize + 64> rx_buf_{};
    alignas(64) std::array<uint8_t, kQmiMaxMsgSize + 64> tx_buf_{};
};

// ---------------------------------------------------------------------------
// Subsystem 2: cnss-genl Bounded FW/SSR Dump Writer
// ---------------------------------------------------------------------------

class CnssGenlDumpWriter {
public:
    ~CnssGenlDumpWriter() {
        if (cb_ != nullptr) {
            nl_cb_put(cb_);
            cb_ = nullptr;
        }
        if (sk_ != nullptr) {
            nl_socket_free(sk_);
            sk_ = nullptr;
        }
    }

    bool init(uint32_t max_file_count, uint32_t max_file_size_mb) noexcept {
        max_file_count_ = std::max<uint32_t>(1u, max_file_count);
        max_file_bytes_ = static_cast<size_t>(std::max<uint32_t>(1u, max_file_size_mb)) *
                          1024u * 1024u;

        sk_ = nl_socket_alloc();
        if (sk_ == nullptr) {
            CNSS_LOGE("cnss-genl: nl_socket_alloc failed");
            return false;
        }
        nl_socket_disable_seq_check(sk_);
        if (genl_connect(sk_) != 0) {
            CNSS_LOGE("cnss-genl: genl_connect failed");
            return false;
        }
        family_id_ = genl_ctrl_resolve(sk_, kCnssGenlFamily);
        if (family_id_ < 0) {
            CNSS_LOGW("cnss-genl: family '%s' not registered yet (%d)",
                      kCnssGenlFamily, family_id_);
            return false;
        }
        const int mcgrp =
            genl_ctrl_resolve_grp(sk_, kCnssGenlFamily, kCnssGenlMcastGroup);
        if (mcgrp < 0) {
            CNSS_LOGW("cnss-genl: mcast group '%s' not found (%d)",
                      kCnssGenlMcastGroup, mcgrp);
            return false;
        }
        if (nl_socket_add_membership(sk_, mcgrp) != 0) {
            CNSS_LOGE("cnss-genl: nl_socket_add_membership(%d) failed", mcgrp);
            return false;
        }
        (void)nl_socket_set_buffer_size(sk_, 256 * 1024, 64 * 1024);
        (void)nl_socket_set_nonblocking(sk_);

        cb_ = nl_cb_alloc(NL_CB_DEFAULT);
        if (cb_ == nullptr) {
            return false;
        }
        nl_cb_set(cb_, NL_CB_VALID, NL_CB_CUSTOM, &CnssGenlDumpWriter::on_msg_cb,
                  this);
        CNSS_LOGI("cnss-genl attached (family=%d grp=%d max_files=%u max_mb=%u)",
                  family_id_, mcgrp, max_file_count_, max_file_size_mb);
        return true;
    }

    [[nodiscard]] int fd() const noexcept {
        return sk_ != nullptr ? nl_socket_get_fd(sk_) : -1;
    }

    void on_readable() noexcept {
        if (sk_ == nullptr || cb_ == nullptr) {
            return;
        }
        while (nl_recvmsgs(sk_, cb_) >= 0) {
            // Drain all queued non-blocking netlink messages.
        }
    }

private:
    struct ActiveDump {
        UniqueFd fd;
        std::string path;
        size_t bytes_written = 0;
        uint32_t expected_seg = 0;
    };

    static int on_msg_cb(nl_msg* msg, void* arg) noexcept {
        auto* self = static_cast<CnssGenlDumpWriter*>(arg);
        self->handle_msg(msg);
        return NL_OK;
    }

    [[nodiscard]] std::string make_rotated_path(
        const std::string& raw_name) noexcept {
        uint32_t& idx = file_ring_idx_[raw_name];
        const uint32_t cur = idx % max_file_count_;
        idx = (cur + 1u) % max_file_count_;

        const size_t dot = raw_name.rfind('.');
        char path[256];
        if (dot != std::string::npos && dot > 0 && dot + 1 < raw_name.size()) {
            const std::string base = raw_name.substr(0, dot);
            const std::string ext = raw_name.substr(dot + 1);
            std::snprintf(path, sizeof(path), "%s/%s_%03u.%s", kWlanLogsDir,
                          base.c_str(), cur, ext.c_str());
        } else {
            std::snprintf(path, sizeof(path), "%s/%s_%03u", kWlanLogsDir,
                          raw_name.c_str(), cur);
        }
        return std::string(path);
    }

    void handle_msg(nl_msg* msg) noexcept {
        auto* nlh = nlmsg_hdr(msg);
        auto* gnlh = static_cast<genlmsghdr*>(nlmsg_data(nlh));
        if (gnlh->cmd != kCnssGenlCmdMsg) {
            return;
        }
        nlattr* attrs[CNSS_GENL_ATTR_MSG_MAX + 1] = {};
        if (genlmsg_parse(nlh, 0, attrs, CNSS_GENL_ATTR_MSG_MAX, nullptr) < 0) {
            return;
        }
        if (attrs[CNSS_GENL_ATTR_MSG_DATA] == nullptr) {
            return;
        }

        std::string fname = "default";
        if (attrs[CNSS_GENL_ATTR_MSG_FILE_NAME] != nullptr) {
            const char* s = nla_get_string(attrs[CNSS_GENL_ATTR_MSG_FILE_NAME]);
            if (s != nullptr && is_safe_filename(s)) {
                fname = s;
            }
        }

        const uint32_t seg_id =
            attrs[CNSS_GENL_ATTR_MSG_SEG_ID] != nullptr
                ? nla_get_u32(attrs[CNSS_GENL_ATTR_MSG_SEG_ID])
                : 0u;
        const uint8_t end_flag =
            attrs[CNSS_GENL_ATTR_MSG_END] != nullptr
                ? nla_get_u8(attrs[CNSS_GENL_ATTR_MSG_END])
                : 1u;

        const auto* data =
            static_cast<const uint8_t*>(nla_data(attrs[CNSS_GENL_ATTR_MSG_DATA]));
        size_t data_len =
            static_cast<size_t>(nla_len(attrs[CNSS_GENL_ATTR_MSG_DATA]));
        if (attrs[CNSS_GENL_ATTR_MSG_DATA_LEN] != nullptr) {
            const uint32_t declared =
                nla_get_u32(attrs[CNSS_GENL_ATTR_MSG_DATA_LEN]);
            data_len = std::min<size_t>(data_len, declared);
        }

        auto& active = dumps_[fname];
        if (seg_id == 0 || !active.fd.valid()) {
            ensure_dir_exists(kWlanLogsDir);
            active.path = make_rotated_path(fname);
            active.fd.reset(::open(active.path.c_str(),
                                   O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                                   0660));
            active.bytes_written = 0;
            active.expected_seg = 0;
            if (!active.fd.valid()) {
                CNSS_LOGE("cnss-genl: failed to open %s: %s",
                          active.path.c_str(), std::strerror(errno));
                return;
            }
        }

        if (data_len > 0 && active.bytes_written < max_file_bytes_) {
            const size_t avail = max_file_bytes_ - active.bytes_written;
            const size_t to_write = std::min(data_len, avail);
            // Copy through aligned scratch buffer when segment fits.
            if (to_write <= scratch_.size()) {
                neon_copy_bytes(scratch_.data(), data, to_write);
                if (write_all(active.fd.get(), scratch_.data(), to_write)) {
                    active.bytes_written += to_write;
                }
            } else if (write_all(active.fd.get(), data, to_write)) {
                active.bytes_written += to_write;
            }
        }
        ++active.expected_seg;

        if (end_flag) {
            CNSS_LOGI("cnss-genl: completed dump %s (%zu bytes)",
                      active.path.c_str(), active.bytes_written);
            active.fd.reset();
        }
    }

    nl_sock* sk_ = nullptr;
    nl_cb* cb_ = nullptr;
    int family_id_ = -1;
    uint32_t max_file_count_ = kDefaultMaxFileCount;
    size_t max_file_bytes_ = kDefaultMaxFileSizeMb * 1024u * 1024u;
    std::unordered_map<std::string, uint32_t> file_ring_idx_;
    std::unordered_map<std::string, ActiveDump> dumps_;
    alignas(64) std::array<uint8_t, 16384> scratch_{};
};

// ---------------------------------------------------------------------------
// Subsystem 3: NETLINK_ROUTE Default-Gateway Monitor -> nl80211 Vendor Cmd
// ---------------------------------------------------------------------------

class GatewayMonitor {
public:
    ~GatewayMonitor() {
        if (nl80211_sk_ != nullptr) {
            nl_socket_free(nl80211_sk_);
            nl80211_sk_ = nullptr;
        }
    }

    bool init() noexcept {
        // 1. nl80211 socket for QCA_NL80211_VENDOR_SUBCMD_GW_PARAM_CONFIG.
        nl80211_sk_ = nl_socket_alloc();
        if (nl80211_sk_ != nullptr && genl_connect(nl80211_sk_) == 0) {
            nl80211_id_ = genl_ctrl_resolve(nl80211_sk_, "nl80211");
            if (nl80211_id_ < 0) {
                CNSS_LOGW("nl80211 family not resolved yet (%d)", nl80211_id_);
            }
        }

        // 2. NETLINK_ROUTE socket for default gateway & ARP/neigh changes.
        const int s =
            ::socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                     NETLINK_ROUTE);
        if (s < 0) {
            CNSS_LOGE("NETLINK_ROUTE socket() failed: %s",
                      std::strerror(errno));
            return false;
        }
        rt_fd_.reset(s);

        sockaddr_nl sa{};
        sa.nl_family = AF_NETLINK;
        sa.nl_groups = RTMGRP_IPV4_ROUTE | RTMGRP_NEIGH | RTMGRP_LINK;
        if (::bind(rt_fd_.get(), reinterpret_cast<const sockaddr*>(&sa),
                   sizeof(sa)) != 0) {
            CNSS_LOGE("NETLINK_ROUTE bind() failed: %s", std::strerror(errno));
            rt_fd_.reset();
            return false;
        }

        // Trigger initial route + neighbor dump so active STA gateway is learned.
        send_rt_dump_req(RTM_GETROUTE);
        send_rt_dump_req(RTM_GETNEIGH);
        CNSS_LOGI("NETLINK_ROUTE gateway monitor initialized (nl80211=%d)",
                  nl80211_id_);
        return true;
    }

    [[nodiscard]] int fd() const noexcept { return rt_fd_.get(); }

    void on_readable() noexcept {
        for (;;) {
            const ssize_t n =
                ::recv(rt_fd_.get(), rx_buf_.data(), rx_buf_.size(), 0);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                CNSS_LOGE("NETLINK_ROUTE recv failed: %s",
                          std::strerror(errno));
                break;
            }
            if (n == 0) {
                break;
            }
            parse_rtnetlink(rx_buf_.data(), static_cast<size_t>(n));
        }
    }

private:
    struct GwState {
        int ifindex = 0;
        uint32_t ipv4_be = 0;
        std::array<uint8_t, 6> mac{};
        bool has_route = false;
        bool has_mac = false;
    };

    void send_rt_dump_req(uint16_t type) noexcept {
        struct {
            nlmsghdr nlh;
            rtgenmsg rtg;
        } req{};
        req.nlh.nlmsg_len = sizeof(req);
        req.nlh.nlmsg_type = type;
        req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        req.nlh.nlmsg_seq = ++rt_seq_;
        req.rtg.rtgen_family = AF_INET;
        (void)::send(rt_fd_.get(), &req, sizeof(req), 0);
    }

    [[nodiscard]] static bool is_wlan_ifindex(int ifindex) noexcept {
        char name[IFNAMSIZ] = {};
        if (::if_indextoname(static_cast<unsigned int>(ifindex), name) ==
            nullptr) {
            return false;
        }
        return std::strncmp(name, "wlan", 4) == 0 ||
               std::strncmp(name, "p2p", 3) == 0;
    }

    void parse_rtnetlink(const uint8_t* buf, size_t len) noexcept {
        const auto* nlh = reinterpret_cast<const nlmsghdr*>(buf);
        size_t rem = len;
        while (NLMSG_OK(nlh, rem)) {
            if (nlh->nlmsg_type == NLMSG_DONE ||
                nlh->nlmsg_type == NLMSG_ERROR) {
                break;
            }
            if (nlh->nlmsg_type == RTM_NEWROUTE ||
                nlh->nlmsg_type == RTM_DELROUTE) {
                handle_route_msg(nlh);
            } else if (nlh->nlmsg_type == RTM_NEWNEIGH) {
                handle_neigh_msg(nlh);
            }
            nlh = NLMSG_NEXT(nlh, rem);
        }
    }

    void handle_route_msg(const nlmsghdr* nlh) noexcept {
        if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg))) {
            return;
        }
        const auto* rtm = static_cast<const rtmsg*>(NLMSG_DATA(nlh));
        if (rtm->rtm_family != AF_INET || rtm->rtm_dst_len != 0) {
            return;  // Only default IPv4 route (0.0.0.0/0).
        }
        int oif = 0;
        uint32_t gw_ip = 0;
        bool has_gw = false;

        int rta_len = static_cast<int>(RTM_PAYLOAD(nlh));
        for (const rtattr* rta = RTM_RTA(rtm); RTA_OK(rta, rta_len);
             rta = RTA_NEXT(rta, rta_len)) {
            if (rta->rta_type == RTA_OIF &&
                RTA_PAYLOAD(rta) >= sizeof(int)) {
                std::memcpy(&oif, RTA_DATA(rta), sizeof(oif));
            } else if (rta->rta_type == RTA_GATEWAY &&
                       RTA_PAYLOAD(rta) >= sizeof(uint32_t)) {
                std::memcpy(&gw_ip, RTA_DATA(rta), sizeof(gw_ip));
                has_gw = true;
            }
        }

        if (oif <= 0 || !has_gw || !is_wlan_ifindex(oif)) {
            return;
        }

        if (nlh->nlmsg_type == RTM_DELROUTE) {
            if (gw_.has_route && gw_.ifindex == oif && gw_.ipv4_be == gw_ip) {
                gw_ = GwState{};
            }
            return;
        }

        if (!gw_.has_route || gw_.ifindex != oif || gw_.ipv4_be != gw_ip) {
            gw_.ifindex = oif;
            gw_.ipv4_be = gw_ip;
            gw_.has_route = true;
            gw_.has_mac = false;

            const auto it = neigh_cache_.find(gw_ip);
            if (it != neigh_cache_.end()) {
                gw_.mac = it->second;
                gw_.has_mac = true;
                maybe_push_gateway_update();
            } else {
                send_rt_dump_req(RTM_GETNEIGH);
            }
        }
    }

    void handle_neigh_msg(const nlmsghdr* nlh) noexcept {
        if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(ndmsg))) {
            return;
        }
        const auto* ndm = static_cast<const ndmsg*>(NLMSG_DATA(nlh));
        if (ndm->ndm_family != AF_INET) {
            return;
        }
        if ((ndm->ndm_state & (NUD_REACHABLE | NUD_STALE | NUD_PERMANENT)) ==
            0) {
            return;
        }

        uint32_t dst_ip = 0;
        bool has_ip = false;
        std::array<uint8_t, 6> mac{};
        bool has_mac = false;

        int rta_len = static_cast<int>(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(ndmsg)));
        const auto* rta = reinterpret_cast<const rtattr*>(
            reinterpret_cast<const uint8_t*>(ndm) + NLMSG_ALIGN(sizeof(ndmsg)));
        for (; RTA_OK(rta, rta_len); rta = RTA_NEXT(rta, rta_len)) {
            if (rta->rta_type == NDA_DST &&
                RTA_PAYLOAD(rta) >= sizeof(uint32_t)) {
                std::memcpy(&dst_ip, RTA_DATA(rta), sizeof(dst_ip));
                has_ip = true;
            } else if (rta->rta_type == NDA_LLADDR && RTA_PAYLOAD(rta) >= 6) {
                std::memcpy(mac.data(), RTA_DATA(rta), mac.size());
                has_mac = true;
            }
        }

        if (!has_ip || !has_mac) {
            return;
        }
        neigh_cache_[dst_ip] = mac;
        if (gw_.has_route && gw_.ifindex == ndm->ndm_ifindex &&
            gw_.ipv4_be == dst_ip) {
            gw_.mac = mac;
            gw_.has_mac = true;
            maybe_push_gateway_update();
        }
    }

    void maybe_push_gateway_update() noexcept {
        if (!gw_.has_route || !gw_.has_mac) {
            return;
        }
        if (last_sent_.has_route && last_sent_.ifindex == gw_.ifindex &&
            last_sent_.ipv4_be == gw_.ipv4_be && last_sent_.mac == gw_.mac) {
            return;
        }

        if (nl80211_sk_ == nullptr) {
            return;
        }
        if (nl80211_id_ < 0) {
            nl80211_id_ = genl_ctrl_resolve(nl80211_sk_, "nl80211");
            if (nl80211_id_ < 0) {
                return;
            }
        }

        nl_msg* msg = nlmsg_alloc();
        if (msg == nullptr) {
            return;
        }
        if (genlmsg_put(msg, 0, 0, nl80211_id_, 0, 0, NL80211_CMD_VENDOR, 0) ==
            nullptr) {
            nlmsg_free(msg);
            return;
        }
        if (nla_put_u32(msg, NL80211_ATTR_IFINDEX,
                        static_cast<uint32_t>(gw_.ifindex)) < 0 ||
            nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, kQcaNl80211VendorId) < 0 ||
            nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD,
                        kQcaSubcmdGwParamConfig) < 0) {
            nlmsg_free(msg);
            return;
        }

        nlattr* vdata = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA);
        if (vdata == nullptr) {
            nlmsg_free(msg);
            return;
        }
        if (nla_put(msg, kGwAttrMacAddr, static_cast<int>(gw_.mac.size()),
                    gw_.mac.data()) < 0 ||
            nla_put(msg, kGwAttrIpv4Addr, sizeof(gw_.ipv4_be), &gw_.ipv4_be) <
                0) {
            nlmsg_free(msg);
            return;
        }
        nla_nest_end(msg, vdata);

        const int rc = nl_send_auto(nl80211_sk_, msg);
        nlmsg_free(msg);

        char ip_str[INET_ADDRSTRLEN] = {};
        (void)::inet_ntop(AF_INET, &gw_.ipv4_be, ip_str, sizeof(ip_str));
        if (rc >= 0) {
            last_sent_ = gw_;
            CNSS_LOGI(
                "Updated gateway params (ifindex=%d ipv4=%s mac=%02x:%02x:%02x:%02x:%02x:%02x)",
                gw_.ifindex, ip_str, gw_.mac[0], gw_.mac[1], gw_.mac[2],
                gw_.mac[3], gw_.mac[4], gw_.mac[5]);
        } else {
            CNSS_LOGW("Failed to send nl80211 gateway update (%d)", rc);
        }
    }

    UniqueFd rt_fd_;
    nl_sock* nl80211_sk_ = nullptr;
    int nl80211_id_ = -1;
    uint32_t rt_seq_ = 0;
    GwState gw_{};
    GwState last_sent_{};
    std::unordered_map<uint32_t, std::array<uint8_t, 6>> neigh_cache_;
    alignas(64) std::array<uint8_t, 16384> rx_buf_{};
};

// ---------------------------------------------------------------------------
// Subsystem 4: cld80211 WLAN_SVC_RPS_ENABLE_IND (0x10A) Sysfs Writer
// ---------------------------------------------------------------------------

class Cld80211SvcListener {
public:
    ~Cld80211SvcListener() {
        if (cb_ != nullptr) {
            nl_cb_put(cb_);
            cb_ = nullptr;
        }
        if (cld_ctx_ != nullptr) {
            (void)cld80211_remove_mcast_group(cld_ctx_, kCld80211McastSvcMsgs);
            cld80211_deinit(cld_ctx_);
            cld_ctx_ = nullptr;
        }
    }

    bool init() noexcept {
        cld_ctx_ = cld80211_init();
        if (cld_ctx_ == nullptr) {
            CNSS_LOGW("cld80211_init() returned null (wlan driver not loaded yet)");
            return false;
        }
        if (cld80211_add_mcast_group(cld_ctx_, kCld80211McastSvcMsgs) != 0) {
            CNSS_LOGE("cld80211_add_mcast_group('%s') failed",
                      kCld80211McastSvcMsgs);
            cld80211_deinit(cld_ctx_);
            cld_ctx_ = nullptr;
            return false;
        }
        nl_sock* sk = cld80211_get_nl_socket_ctx(cld_ctx_);
        if (sk == nullptr) {
            cld80211_deinit(cld_ctx_);
            cld_ctx_ = nullptr;
            return false;
        }
        (void)nl_socket_set_nonblocking(sk);
        cb_ = nl_cb_alloc(NL_CB_DEFAULT);
        if (cb_ == nullptr) {
            return false;
        }
        nl_cb_set(cb_, NL_CB_VALID, NL_CB_CUSTOM,
                  &Cld80211SvcListener::on_msg_cb, this);
        CNSS_LOGI("cld80211 attached to '%s' for WLAN_SVC_RPS_ENABLE_IND",
                  kCld80211McastSvcMsgs);
        return true;
    }

    [[nodiscard]] int fd() const noexcept {
        if (cld_ctx_ == nullptr) {
            return -1;
        }
        nl_sock* sk = cld80211_get_nl_socket_ctx(cld_ctx_);
        return sk != nullptr ? nl_socket_get_fd(sk) : -1;
    }

    void on_readable() noexcept {
        if (cld_ctx_ == nullptr || cb_ == nullptr) {
            return;
        }
        nl_sock* sk = cld80211_get_nl_socket_ctx(cld_ctx_);
        if (sk == nullptr) {
            return;
        }
        while (cld80211_recv_msg(sk, cb_) >= 0) {
            // Drain all pending non-blocking cld80211 messages.
        }
    }

private:
    static int on_msg_cb(nl_msg* msg, void* arg) noexcept {
        auto* self = static_cast<Cld80211SvcListener*>(arg);
        self->handle_msg(msg);
        return NL_OK;
    }

    static void apply_rps(const WlanRpsData& rps) noexcept {
        char ifname_buf[IFNAMSIZ] = {};
        std::memcpy(ifname_buf, rps.ifname, IFNAMSIZ - 1);
        if (!is_safe_ifname(ifname_buf)) {
            CNSS_LOGE("RPS_ENABLE_IND: invalid ifname");
            return;
        }
        const size_t nqueues =
            std::min<size_t>(rps.num_queues, kWlanSvcMaxRpsQueues);
        for (size_t q = 0; q < nqueues; ++q) {
            char sysfs_path[128];
            std::snprintf(sysfs_path, sizeof(sysfs_path),
                          "/sys/class/net/%s/queues/rx-%zu/rps_cpus",
                          ifname_buf, q);
            char val[16];
            const int vlen =
                std::snprintf(val, sizeof(val), "%x\n", rps.cpu_map_list[q]);
            if (vlen <= 0) {
                continue;
            }
            UniqueFd fd(::open(sysfs_path, O_WRONLY | O_CLOEXEC));
            if (!fd.valid()) {
                CNSS_LOGD("RPS open(%s) failed: %s", sysfs_path,
                          std::strerror(errno));
                continue;
            }
            if (!write_all(fd.get(), reinterpret_cast<const uint8_t*>(val),
                           static_cast<size_t>(vlen))) {
                CNSS_LOGW("RPS write(%s, 0x%x) failed: %s", sysfs_path,
                          rps.cpu_map_list[q], std::strerror(errno));
            } else {
                CNSS_LOGI("RPS %s queue %zu map 0x%x", ifname_buf, q,
                          rps.cpu_map_list[q]);
            }
        }
    }

    void handle_msg(nl_msg* msg) noexcept {
        auto* nlh = nlmsg_hdr(msg);
        nlattr* attrs[CLD80211_ATTR_MAX + 1] = {};
        if (genlmsg_parse(nlh, 0, attrs, CLD80211_ATTR_MAX, nullptr) < 0) {
            return;
        }

        const nlattr* data_attr = attrs[CLD80211_ATTR_DATA];
        if (data_attr == nullptr && attrs[CLD80211_ATTR_VENDOR_DATA] != nullptr) {
            nlattr* nested[CLD80211_ATTR_MAX + 1] = {};
            if (nla_parse_nested(nested, CLD80211_ATTR_MAX,
                                 attrs[CLD80211_ATTR_VENDOR_DATA],
                                 nullptr) == 0) {
                data_attr = nested[CLD80211_ATTR_DATA];
            }
        }
        if (data_attr == nullptr) {
            return;
        }

        const auto* raw = static_cast<const uint8_t*>(nla_data(data_attr));
        const size_t raw_len = static_cast<size_t>(nla_len(data_attr));
        if (raw_len < sizeof(AniMsgHdr)) {
            return;
        }
        AniMsgHdr ani{};
        std::memcpy(&ani, raw, sizeof(ani));
        const uint8_t* body = raw + sizeof(AniMsgHdr);
        const size_t body_len = raw_len - sizeof(AniMsgHdr);

        if (ani.type == kWlanSvcRpsEnableInd &&
            body_len >= sizeof(WlanRpsData)) {
            WlanRpsData rps{};
            std::memcpy(&rps, body, sizeof(rps));
            apply_rps(rps);
        }
    }

    void* cld_ctx_ = nullptr;
    nl_cb* cb_ = nullptr;
};

// ---------------------------------------------------------------------------
// CLI Parsing & Single-epoll Main Loop
// ---------------------------------------------------------------------------

static void print_usage(const char* prog) noexcept {
    std::fprintf(
        stderr,
        "Usage: %s [options]\n"
        "  -i, --interface <name>       specify interface name (optional)\n"
        "  -n, --nodaemon               do not run as a daemon\n"
        "  -d                           show more debug messages (-dd for more)\n"
        "  -b, --max_file_size <MB>     max size of each fw data file, unit[MB]\n"
        "  -c, --max_file_count <N>     max count of fw data files\n"
        "  -l                           log output to logcat\n"
        "  -h, --help                   display this help and exit\n",
        prog);
}

static bool parse_u32_arg(const char* arg, uint32_t& out) noexcept {
    if (arg == nullptr || *arg == '\0') {
        return false;
    }
    char* end = nullptr;
    errno = 0;
    const unsigned long v = std::strtoul(arg, &end, 10);
    if (errno != 0 || end == arg || *end != '\0' || v == 0 ||
        v > UINT32_MAX) {
        return false;
    }
    out = static_cast<uint32_t>(v);
    return true;
}

static int parse_args(int argc, char** argv) noexcept {
    static constexpr option kLongOpts[] = {
        {"interface", required_argument, nullptr, 'i'},
        {"nodaemon", no_argument, nullptr, 'n'},
        {"max_file_size", required_argument, nullptr, 'b'},
        {"max_file_count", required_argument, nullptr, 'c'},
        {"help", no_argument, nullptr, 'h'},
        {nullptr, 0, nullptr, 0},
    };

    g_cfg.debug_level =
        property_get_int32("persist.vendor.cnss-daemon.debug_level", 0);

    int opt = 0;
    while ((opt = ::getopt_long(argc, argv, "i:ndb:c:lh", kLongOpts, nullptr)) !=
           -1) {
        switch (opt) {
            case 'i':
                g_cfg.interface_filter = optarg != nullptr ? optarg : "";
                break;
            case 'n':
                g_cfg.no_daemon = true;
                break;
            case 'd':
                ++g_cfg.debug_level;
                break;
            case 'b':
                if (!parse_u32_arg(optarg, g_cfg.max_file_size_mb)) {
                    std::fprintf(stderr,
                                 "invalid -b option, expecting a number\n");
                    return -1;
                }
                break;
            case 'c':
                if (!parse_u32_arg(optarg, g_cfg.max_file_count)) {
                    std::fprintf(stderr,
                                 "invalid -c option, expecting a number\n");
                    return -1;
                }
                break;
            case 'l':
                g_cfg.log_to_logcat = true;
                break;
            case 'h':
                print_usage(argv[0]);
                return 1;
            default:
                print_usage(argv[0]);
                return -1;
        }
    }
    return 0;
}

enum class FdTag : uint32_t {
    kSignal = 1,
    kQrtr = 2,
    kCnssGenl = 3,
    kRtNetlink = 4,
    kCld80211 = 5,
};

static bool epoll_register(int epfd, int fd, FdTag tag) noexcept {
    if (fd < 0) {
        return false;
    }
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u32 = static_cast<uint32_t>(tag);
    if (::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
        CNSS_LOGE("epoll_ctl(ADD fd=%d tag=%u) failed: %s", fd,
                  static_cast<unsigned>(tag), std::strerror(errno));
        return false;
    }
    return true;
}

static int run_daemon() noexcept {
    if (!g_cfg.no_daemon) {
        if (::daemon(0, 0) != 0) {
            CNSS_LOGE("daemon() failed: %s", std::strerror(errno));
            return EXIT_FAILURE;
        }
    }

    // Block SIGINT/SIGTERM and handle cleanly via signalfd inside epoll.
    sigset_t mask{};
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    (void)::sigprocmask(SIG_BLOCK, &mask, nullptr);

    UniqueFd sig_fd(::signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC));
    UniqueFd epfd(::epoll_create1(EPOLL_CLOEXEC));
    if (!sig_fd.valid() || !epfd.valid()) {
        CNSS_LOGE("Failed to create signalfd/epoll: %s", std::strerror(errno));
        return EXIT_FAILURE;
    }

    PlatIpcQmiClient qmi_client;
    CnssGenlDumpWriter genl_writer;
    GatewayMonitor gw_monitor;
    Cld80211SvcListener cld_listener;

    (void)epoll_register(epfd.get(), sig_fd.get(), FdTag::kSignal);

    if (qmi_client.init()) {
        (void)epoll_register(epfd.get(), qmi_client.fd(), FdTag::kQrtr);
    }
    if (genl_writer.init(g_cfg.max_file_count, g_cfg.max_file_size_mb)) {
        (void)epoll_register(epfd.get(), genl_writer.fd(), FdTag::kCnssGenl);
    }
    if (gw_monitor.init()) {
        (void)epoll_register(epfd.get(), gw_monitor.fd(), FdTag::kRtNetlink);
    }
    if (cld_listener.init()) {
        (void)epoll_register(epfd.get(), cld_listener.fd(), FdTag::kCld80211);
    }

    CNSS_LOGI("yasvara cnss-daemon running (max_files=%u max_size_mb=%u)",
              g_cfg.max_file_count, g_cfg.max_file_size_mb);

    alignas(64) std::array<epoll_event, 16> events{};
    bool running = true;
    while (running) {
        const int n = ::epoll_wait(epfd.get(), events.data(),
                                   static_cast<int>(events.size()), -1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            CNSS_LOGE("epoll_wait failed: %s", std::strerror(errno));
            break;
        }
        for (int i = 0; i < n; ++i) {
            const auto tag = static_cast<FdTag>(events[i].data.u32);
            switch (tag) {
                case FdTag::kSignal: {
                    signalfd_siginfo si{};
                    while (::read(sig_fd.get(), &si, sizeof(si)) ==
                           static_cast<ssize_t>(sizeof(si))) {
                        CNSS_LOGI("Received signal %u, shutting down",
                                  si.ssi_signo);
                        running = false;
                    }
                    break;
                }
                case FdTag::kQrtr:
                    qmi_client.on_readable();
                    break;
                case FdTag::kCnssGenl:
                    genl_writer.on_readable();
                    break;
                case FdTag::kRtNetlink:
                    gw_monitor.on_readable();
                    break;
                case FdTag::kCld80211:
                    cld_listener.on_readable();
                    break;
            }
        }
    }

    CNSS_LOGI("yasvara cnss-daemon exiting cleanly");
    return EXIT_SUCCESS;
}

}  // namespace yasvara::cnss

int main(int argc, char** argv) {
    const int rc = yasvara::cnss::parse_args(argc, argv);
    if (rc > 0) {
        return EXIT_SUCCESS;
    }
    if (rc < 0) {
        return EXIT_FAILURE;
    }
    return yasvara::cnss::run_daemon();
}
