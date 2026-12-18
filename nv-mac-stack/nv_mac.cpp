//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Clean-room, zero-bloat C++20 replacement for vendor/bin/nv_mac.
// Eliminates proprietary nv_mac + libxiaomi_qmi.so + libqcrilNrQtiMutex teardown SIGSEGV.
//

#define LOG_TAG "nv_mac"

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>

#include <fcntl.h>
#include <linux/qrtr.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <arm_acle.h>
#endif

#include <cutils/properties.h>
#include <log/log.h>

namespace {

using MacAddr = std::array<uint8_t, 6>;

constexpr const char* kMacDir = "/data/vendor/mac_addr/";
constexpr const char* kWlanOutPath = "/data/vendor/mac_addr/wlan.mac";
constexpr const char* kWlanTmpPath = "/data/vendor/mac_addr/.wlan.mac.tmp";
constexpr const char* kBtOutPath = "/data/vendor/mac_addr/bt.mac";
constexpr const char* kBtTmpPath = "/data/vendor/mac_addr/.bt.mac.tmp";

constexpr const char* kWlanPersistPath = "/mnt/vendor/persist/wlan/wlan_mac.bin";
constexpr const char* kBtPersistPath = "/mnt/vendor/persist/bluetooth/.bt_nv.bin";

constexpr uid_t kAidSystem = 1000;
constexpr gid_t kGidSystem = 1000;

constexpr uint32_t kQmiServiceDms = 0x02u;
constexpr uint16_t kQmiDmsGetMacAddressReq = 0x005Cu;
constexpr uint8_t kQmiCtrlFlagRequest = 0x00u;
constexpr uint8_t kQmiCtrlFlagResponse = 0x02u;

enum class DmsMacDevice : uint32_t {
    kWlan = 0,
    kBt = 1,
};

constexpr bool is_zero_or_broadcast(const MacAddr& mac) noexcept {
    uint8_t or_all = 0;
    uint8_t and_all = 0xFFu;
    for (uint8_t b : mac) {
        or_all |= b;
        and_all &= b;
    }
    return (or_all == 0u) || (and_all == 0xFFu);
}

inline void sanitize_factory_wlan_mac(MacAddr& mac) noexcept {
    // Enforce globally-administered unicast first octet (matches stock nv_mac).
    if ((mac[0] & 0x03u) != 0u) {
        ALOGW("Invalid WLAN MAC first byte (0x%02x), clearing multicast/LAA bits", mac[0]);
        mac[0] &= 0xFCu;
    }
}

inline void sanitize_laa_mac(MacAddr& mac) noexcept {
    // Enforce locally-administered unicast address (bit 1 = 1, bit 0 = 0).
    mac[0] = static_cast<uint8_t>((mac[0] & 0xFEu) | 0x02u);
}

constexpr int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parse_hex_pair(char hi, char lo, uint8_t& out) noexcept {
    int h = hex_nibble(hi);
    int l = hex_nibble(lo);
    if (h < 0 || l < 0) return false;
    out = static_cast<uint8_t>((h << 4) | l);
    return true;
}

bool parse_compact_hex_mac(std::string_view sv, MacAddr& out) noexcept {
    if (sv.size() < 12) return false;
    for (size_t i = 0; i < 6; ++i) {
        if (!parse_hex_pair(sv[i * 2], sv[i * 2 + 1], out[i])) return false;
    }
    return true;
}

bool parse_colon_hex_mac(std::string_view sv, MacAddr& out) noexcept {
    if (sv.size() < 17) return false;
    for (size_t i = 0; i < 6; ++i) {
        size_t off = i * 3;
        if (!parse_hex_pair(sv[off], sv[off + 1], out[i])) return false;
        if (i < 5 && sv[off + 2] != ':' && sv[off + 2] != '-') return false;
    }
    return true;
}

bool parse_mac_value(std::string_view sv, MacAddr& out) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
        sv.remove_prefix(1);
    }
    return parse_colon_hex_mac(sv, out) || parse_compact_hex_mac(sv, out);
}

bool ensure_readable(const char* path) noexcept {
    if (access(path, R_OK) == 0) return true;
    if (errno == EACCES) {
        if (chmod(path, 0440) == 0 && access(path, R_OK) == 0) {
            return true;
        }
    }
    return false;
}

ssize_t read_file_bounded(const char* path, uint8_t* buf, size_t max_len) noexcept {
    if (!ensure_readable(path)) return -1;

    int fd = -1;
    do {
        fd = open(path, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;

    size_t total = 0;
    while (total < max_len) {
        ssize_t n = read(fd, buf + total, max_len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += static_cast<size_t>(n);
    }
    close(fd);
    return static_cast<ssize_t>(total);
}

bool read_wlan_persist(MacAddr& out) noexcept {
    uint8_t buf[512];
    ssize_t n = read_file_bounded(kWlanPersistPath, buf, sizeof(buf));
    if (n <= 0) return false;

    // Raw 6-byte binary form.
    if (n == 6) {
        MacAddr candidate{};
        std::memcpy(candidate.data(), buf, 6);
        if (!is_zero_or_broadcast(candidate)) {
            out = candidate;
            sanitize_factory_wlan_mac(out);
            return true;
        }
    }

    // Text forms: "wlan0=XXXXXXXXXXXX", "Intf0MacAddress=XXXXXXXXXXXX", or raw hex line.
    std::string_view text(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
    constexpr std::string_view kKeys[] = {
        "wlan0=",
        "Intf0MacAddress=",
    };
    for (std::string_view key : kKeys) {
        size_t pos = text.find(key);
        if (pos != std::string_view::npos) {
            MacAddr candidate{};
            if (parse_mac_value(text.substr(pos + key.size()), candidate) &&
                !is_zero_or_broadcast(candidate)) {
                out = candidate;
                sanitize_factory_wlan_mac(out);
                return true;
            }
        }
    }

    MacAddr candidate{};
    if (parse_mac_value(text, candidate) && !is_zero_or_broadcast(candidate)) {
        out = candidate;
        sanitize_factory_wlan_mac(out);
        return true;
    }
    return false;
}

bool read_bt_persist(MacAddr& out) noexcept {
    uint8_t buf[128];
    ssize_t n = read_file_bounded(kBtPersistPath, buf, sizeof(buf));
    if (n <= 0) return false;

    // Stock Xiaomi .bt_nv.bin: 6 raw bytes in MSB-first order.
    if (n == 6) {
        MacAddr candidate{};
        std::memcpy(candidate.data(), buf, 6);
        if (!is_zero_or_broadcast(candidate)) {
            out = candidate;
            return true;
        }
    }

    // Standard QCOM .bt_nv.bin header (0x01, 0x02, 0x06) + 6 bytes LSB-first.
    if (n >= 9 && buf[0] == 0x01u && buf[1] == 0x02u && buf[2] == 0x06u) {
        MacAddr candidate{};
        for (size_t i = 0; i < 6; ++i) {
            candidate[i] = buf[8 - i];
        }
        if (!is_zero_or_broadcast(candidate)) {
            out = candidate;
            return true;
        }
    }

    // Fallback: text hex representation.
    std::string_view text(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
    MacAddr candidate{};
    if (parse_mac_value(text, candidate) && !is_zero_or_broadcast(candidate)) {
        out = candidate;
        return true;
    }
    return false;
}

bool query_qmi_dms_mac(DmsMacDevice device, MacAddr& out) noexcept {
    int sock = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) return false;

    const timeval tv{0, 500000};  // 500 ms bound so boot never stalls.
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_qrtr local{};
    socklen_t local_len = sizeof(local);
    if (getsockname(sock, reinterpret_cast<sockaddr*>(&local), &local_len) < 0) {
        close(sock);
        return false;
    }

    // Step 1: Lookup QMI DMS (service 0x02) via QRTR control port.
    qrtr_ctrl_pkt lookup{};
    lookup.cmd = QRTR_TYPE_NEW_LOOKUP;
    lookup.server.service = kQmiServiceDms;
    lookup.server.instance = 0;

    sockaddr_qrtr ctrl_addr{};
    ctrl_addr.sq_family = AF_QIPCRTR;
    ctrl_addr.sq_node = local.sq_node;
    ctrl_addr.sq_port = QRTR_PORT_CTRL;

    if (sendto(sock, &lookup, sizeof(lookup), 0,
               reinterpret_cast<const sockaddr*>(&ctrl_addr), sizeof(ctrl_addr)) < 0) {
        close(sock);
        return false;
    }

    uint32_t dms_node = 0;
    uint32_t dms_port = 0;
    bool found = false;
    for (int i = 0; i < 16; ++i) {
        qrtr_ctrl_pkt resp{};
        ssize_t r = recv(sock, &resp, sizeof(resp), 0);
        if (r < static_cast<ssize_t>(sizeof(resp.cmd))) break;
        if (resp.cmd != QRTR_TYPE_NEW_SERVER) continue;
        if (resp.server.node == 0 && resp.server.port == 0) break;  // End-of-list sentinel.
        if (resp.server.service == kQmiServiceDms) {
            dms_node = resp.server.node;
            dms_port = resp.server.port;
            found = true;
            break;
        }
    }

    if (!found) {
        close(sock);
        return false;
    }

    // Step 2: Send QMI_DMS_GET_MAC_ADDRESS_REQ (0x005C) with TLV 0x01 (device).
    const uint32_t dev_le = static_cast<uint32_t>(device);
    uint8_t req[14]{};
    req[0] = kQmiCtrlFlagRequest;
    req[1] = 0x01u;  // txn_id LSB
    req[2] = 0x00u;  // txn_id MSB
    req[3] = static_cast<uint8_t>(kQmiDmsGetMacAddressReq & 0xFFu);
    req[4] = static_cast<uint8_t>((kQmiDmsGetMacAddressReq >> 8) & 0xFFu);
    req[5] = 0x07u;  // payload len LSB (1 + 2 + 4)
    req[6] = 0x00u;  // payload len MSB
    req[7] = 0x01u;  // TLV type: device
    req[8] = 0x04u;  // TLV len LSB
    req[9] = 0x00u;  // TLV len MSB
    req[10] = static_cast<uint8_t>(dev_le & 0xFFu);
    req[11] = static_cast<uint8_t>((dev_le >> 8) & 0xFFu);
    req[12] = static_cast<uint8_t>((dev_le >> 16) & 0xFFu);
    req[13] = static_cast<uint8_t>((dev_le >> 24) & 0xFFu);

    sockaddr_qrtr dms_addr{};
    dms_addr.sq_family = AF_QIPCRTR;
    dms_addr.sq_node = dms_node;
    dms_addr.sq_port = dms_port;

    if (sendto(sock, req, sizeof(req), 0,
               reinterpret_cast<const sockaddr*>(&dms_addr), sizeof(dms_addr)) < 0) {
        close(sock);
        return false;
    }

    uint8_t rsp[256]{};
    ssize_t rsp_len = recv(sock, rsp, sizeof(rsp), 0);
    close(sock);

    if (rsp_len < 7) return false;
    const uint8_t ctrl = rsp[0];
    const uint16_t txn_id = static_cast<uint16_t>(rsp[1] | (static_cast<uint16_t>(rsp[2]) << 8));
    const uint16_t msg_id = static_cast<uint16_t>(rsp[3] | (static_cast<uint16_t>(rsp[4]) << 8));
    const uint16_t payload_len =
        static_cast<uint16_t>(rsp[5] | (static_cast<uint16_t>(rsp[6]) << 8));

    if (ctrl != kQmiCtrlFlagResponse || txn_id != 0x0001u || msg_id != kQmiDmsGetMacAddressReq) {
        return false;
    }
    if (static_cast<size_t>(rsp_len) < 7u + payload_len) return false;

    bool qmi_ok = false;
    bool got_mac = false;
    MacAddr candidate{};

    size_t off = 7;
    const size_t end = 7u + payload_len;
    while (off + 3 <= end) {
        const uint8_t tlv_type = rsp[off];
        const uint16_t tlv_len =
            static_cast<uint16_t>(rsp[off + 1] | (static_cast<uint16_t>(rsp[off + 2]) << 8));
        off += 3;
        if (off + tlv_len > end) break;

        if (tlv_type == 0x02u && tlv_len >= 4u) {
            const uint16_t result =
                static_cast<uint16_t>(rsp[off] | (static_cast<uint16_t>(rsp[off + 1]) << 8));
            qmi_ok = (result == 0u);
        } else if (tlv_type == 0x10u && tlv_len >= 7u && rsp[off] == 6u) {
            std::memcpy(candidate.data(), rsp + off + 1, 6);
            got_mac = true;
        }
        off += tlv_len;
    }

    if (!qmi_ok || !got_mac || is_zero_or_broadcast(candidate)) return false;

    out = candidate;
    if (device == DmsMacDevice::kWlan) {
        sanitize_factory_wlan_mac(out);
    }
    return true;
}

#if defined(__aarch64__)
__attribute__((target("crc")))
uint32_t crc32c_hw(uint32_t seed, const uint8_t* data, size_t len) noexcept {
    uint32_t crc = seed;
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t chunk = 0;
        std::memcpy(&chunk, data + i, sizeof(chunk));
        crc = __crc32cd(crc, chunk);
        i += 8;
    }
    while (i < len) {
        crc = __crc32cb(crc, data[i]);
        ++i;
    }
    return crc;
}
#else
uint32_t crc32c_hw(uint32_t seed, const uint8_t* data, size_t len) noexcept {
    uint32_t crc = seed;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
        }
    }
    return crc;
}
#endif

MacAddr derive_deterministic_mac(std::string_view domain) noexcept {
    char serial[PROPERTY_VALUE_MAX]{};
    int slen = property_get("ro.serialno", serial, "");
    if (slen <= 0) {
        slen = property_get("ro.boot.serialno", serial, "yasvara-onyx");
    }

    uint8_t input[PROPERTY_VALUE_MAX + 16]{};
    size_t idx = 0;
    for (char c : domain) {
        if (idx < sizeof(input)) input[idx++] = static_cast<uint8_t>(c);
    }
    if (idx < sizeof(input)) input[idx++] = ':';
    for (int i = 0; i < slen && idx < sizeof(input); ++i) {
        input[idx++] = static_cast<uint8_t>(serial[i]);
    }

    const uint32_t h0 = crc32c_hw(0x59415356u, input, idx);  // "YASV"
    const uint32_t h1 = crc32c_hw(0x4F4E5958u, input, idx);  // "ONYX"

    MacAddr mac{
        static_cast<uint8_t>((h0 >> 0) & 0xFFu),
        static_cast<uint8_t>((h0 >> 8) & 0xFFu),
        static_cast<uint8_t>((h0 >> 16) & 0xFFu),
        static_cast<uint8_t>((h0 >> 24) & 0xFFu),
        static_cast<uint8_t>((h1 >> 0) & 0xFFu),
        static_cast<uint8_t>((h1 >> 8) & 0xFFu),
    };
    sanitize_laa_mac(mac);
    return mac;
}

bool write_mac_atomic(const char* dst_path, const char* tmp_path, const MacAddr& mac) noexcept {
    int fd = -1;
    do {
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        ALOGE("Cannot create \"%s\": %s", tmp_path, std::strerror(errno));
        return false;
    }

    size_t written = 0;
    while (written < mac.size()) {
        ssize_t n = write(fd, mac.data() + written, mac.size() - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            ALOGE("Save %s error: %s", dst_path, std::strerror(errno));
            close(fd);
            unlink(tmp_path);
            return false;
        }
        written += static_cast<size_t>(n);
    }

    if (fchmod(fd, 0644) < 0) {
        ALOGW("Error changing permissions of %s to 0644: %s", dst_path, std::strerror(errno));
    }
    if (fchown(fd, kAidSystem, kGidSystem) < 0 && errno != EPERM) {
        ALOGW("Error changing ownership of %s to %u:%u: %s",
              dst_path, kAidSystem, kGidSystem, std::strerror(errno));
    }
    (void)fsync(fd);
    close(fd);

    if (rename(tmp_path, dst_path) < 0) {
        ALOGE("Rename %s -> %s error: %s", tmp_path, dst_path, std::strerror(errno));
        unlink(tmp_path);
        return false;
    }
    return true;
}

}  // namespace

int main() {
    if (chmod(kMacDir, 0755) < 0 && errno != ENOENT && errno != EPERM) {
        ALOGW("Cannot chmod \"%s\" to 0755: %s", kMacDir, std::strerror(errno));
    }

    // 1. WLAN MAC: persist -> QMI DMS 0x02 -> deterministic HW CRC32C LAA fallback.
    MacAddr wlan_mac{};
    const char* wlan_src = "persist";
    if (!read_wlan_persist(wlan_mac)) {
        if (query_qmi_dms_mac(DmsMacDevice::kWlan, wlan_mac)) {
            wlan_src = "qmi_dms";
        } else {
            wlan_mac = derive_deterministic_mac("wlan");
            wlan_src = "crc32c_laa";
        }
    }
    if (write_mac_atomic(kWlanOutPath, kWlanTmpPath, wlan_mac)) {
        ALOGI("wlan mac (%s): %02x:%02x:%02x:xx:xx:xx",
              wlan_src, wlan_mac[0], wlan_mac[1], wlan_mac[2]);
    }

    // 2. Bluetooth MAC: persist -> QMI DMS 0x02 -> deterministic HW CRC32C LAA fallback.
    MacAddr bt_mac{};
    const char* bt_src = "persist";
    if (!read_bt_persist(bt_mac)) {
        if (query_qmi_dms_mac(DmsMacDevice::kBt, bt_mac)) {
            bt_src = "qmi_dms";
        } else {
            bt_mac = derive_deterministic_mac("bt");
            bt_src = "crc32c_laa";
        }
    }
    if (write_mac_atomic(kBtOutPath, kBtTmpPath, bt_mac)) {
        ALOGI("bt mac (%s): %02x:%02x:%02x:xx:xx:xx",
              bt_src, bt_mac[0], bt_mac[1], bt_mac[2]);
    }

    return 0;
}
