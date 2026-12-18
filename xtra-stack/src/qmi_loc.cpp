// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "qmi_loc.h"

#include <cerrno>
#include <cstring>
#include <endian.h>
#include <linux/qrtr.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

namespace yasvara::xtra {

namespace {

constexpr uint32_t kQmiLocServiceId = 0x10u;

// QMI control flags
constexpr uint8_t kQmiCtlRequest = 0x00u;
constexpr uint8_t kQmiCtlResponse = 0x02u;
constexpr uint8_t kQmiCtlIndication = 0x04u;

// QMI_LOC v02 Message IDs
constexpr uint16_t kQmiLocRegEventsReqV02 = 0x0021u;
constexpr uint16_t kQmiLocEventInjectTimeReqIndV02 = 0x0029u;
constexpr uint16_t kQmiLocEventInjectPredictedOrbitsReqIndV02 = 0x002Au;
constexpr uint16_t kQmiLocInjectPredictedOrbitsDataReqV02 = 0x0034u;
constexpr uint16_t kQmiLocInjectPredictedOrbitsDataIndV02 = 0x0034u;
constexpr uint16_t kQmiLocInjectUtcTimeReqV02 = 0x0038u;
constexpr uint16_t kQmiLocInjectUtcTimeIndV02 = 0x0038u;

// QMI_LOC v02 Event registration mask bits
constexpr uint64_t kEventMaskInjectTimeReq = 1ULL << 5;             // 0x20
constexpr uint64_t kEventMaskInjectPredictedOrbitsReq = 1ULL << 6;  // 0x40

// QMI_LOC predicted orbits constants
constexpr size_t kOrbitsChunkBytes = 1024u;
constexpr uint32_t kOrbitsFormatXtra = 0u;  // eQMI_LOC_PREDICTED_ORBITS_XTRA_V02
constexpr int64_t kChunkTimeoutMs = 15000LL;

struct __attribute__((packed)) QmiHeader {
    uint8_t ctl_flags;
    uint16_t txn_id;
    uint16_t msg_id;
    uint16_t msg_len;
};

static_assert(sizeof(QmiHeader) == 7, "QMI header must be 7 bytes");

void append_u16_le(std::vector<uint8_t>& out, uint16_t v) noexcept {
    const uint16_t le = htole16(v);
    const auto* p = reinterpret_cast<const uint8_t*>(&le);
    out.push_back(p[0]);
    out.push_back(p[1]);
}

void append_u32_le(std::vector<uint8_t>& out, uint32_t v) noexcept {
    const uint32_t le = htole32(v);
    const auto* p = reinterpret_cast<const uint8_t*>(&le);
    out.insert(out.end(), p, p + sizeof(le));
}

void append_u64_le(std::vector<uint8_t>& out, uint64_t v) noexcept {
    const uint64_t le = htole64(v);
    const auto* p = reinterpret_cast<const uint8_t*>(&le);
    out.insert(out.end(), p, p + sizeof(le));
}

void append_tlv_u16(std::vector<uint8_t>& out, uint8_t type, uint16_t v) noexcept {
    out.push_back(type);
    append_u16_le(out, sizeof(uint16_t));
    append_u16_le(out, v);
}

void append_tlv_u32(std::vector<uint8_t>& out, uint8_t type, uint32_t v) noexcept {
    out.push_back(type);
    append_u16_le(out, sizeof(uint32_t));
    append_u32_le(out, v);
}

void append_tlv_u64(std::vector<uint8_t>& out, uint8_t type, uint64_t v) noexcept {
    out.push_back(type);
    append_u16_le(out, sizeof(uint64_t));
    append_u64_le(out, v);
}

// Finds a TLV by type inside a QMI payload. Returns pointer to value and sets out_len.
const uint8_t* find_tlv(const uint8_t* payload, size_t payload_len, uint8_t target_type,
                        uint16_t& out_len) noexcept {
    size_t offset = 0;
    while (offset + 3u <= payload_len) {
        const uint8_t type = payload[offset];
        uint16_t len_le = 0;
        std::memcpy(&len_le, payload + offset + 1u, sizeof(len_le));
        const uint16_t len = le16toh(len_le);
        offset += 3u;
        if (offset + len > payload_len) {
            return nullptr;
        }
        if (type == target_type) {
            out_len = len;
            return payload + offset;
        }
        offset += len;
    }
    return nullptr;
}

bool parse_qmi_result_tlv(const uint8_t* payload, size_t payload_len, uint16_t& out_result,
                          uint16_t& out_error) noexcept {
    uint16_t len = 0;
    const uint8_t* val = find_tlv(payload, payload_len, 0x02u, len);
    if (val == nullptr || len < 4u) {
        return false;
    }
    uint16_t res_le = 0;
    uint16_t err_le = 0;
    std::memcpy(&res_le, val, sizeof(res_le));
    std::memcpy(&err_le, val + 2u, sizeof(err_le));
    out_result = le16toh(res_le);
    out_error = le16toh(err_le);
    return true;
}

bool parse_tlv_u32(const uint8_t* payload, size_t payload_len, uint8_t type,
                   uint32_t& out_val) noexcept {
    uint16_t len = 0;
    const uint8_t* val = find_tlv(payload, payload_len, type, len);
    if (val == nullptr || len < 4u) {
        return false;
    }
    uint32_t raw = 0;
    std::memcpy(&raw, val, sizeof(raw));
    out_val = le32toh(raw);
    return true;
}

bool parse_tlv_u16(const uint8_t* payload, size_t payload_len, uint8_t type,
                   uint16_t& out_val) noexcept {
    uint16_t len = 0;
    const uint8_t* val = find_tlv(payload, payload_len, type, len);
    if (val == nullptr || len < 2u) {
        return false;
    }
    uint16_t raw = 0;
    std::memcpy(&raw, val, sizeof(raw));
    out_val = le16toh(raw);
    return true;
}

}  // namespace

QmiLocClient::~QmiLocClient() noexcept {
    close_socket();
}

bool QmiLocClient::init() noexcept {
    close_socket();

    sock_fd_ = ::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sock_fd_ < 0) {
        XTRA_LOGE("QmiLoc: socket(AF_QIPCRTR) failed (errno=%d)", errno);
        return false;
    }

    // Kernel qrtr_create() already auto-assigns an ephemeral local (node, port);
    // calling bind() with sq_port == 0 returns -EINVAL in net/qrtr/af_qrtr.c.
    struct sockaddr_qrtr local {};
    socklen_t slen = sizeof(local);
    if (::getsockname(sock_fd_, reinterpret_cast<struct sockaddr*>(&local), &slen) == 0) {
        local_node_ = local.sq_node;
        local_port_ = local.sq_port;
    }

    XTRA_LOGI("QmiLoc: QRTR bound (node=%u port=%u); looking up service 0x%x",
              local_node_, local_port_, kQmiLocServiceId);
    return send_service_lookup();
}

void QmiLocClient::close_socket() noexcept {
    if (sock_fd_ >= 0) {
        ::close(sock_fd_);
        sock_fd_ = -1;
    }
    connected_ = false;
    events_registered_ = false;
    service_node_ = 0;
    service_port_ = 0;
    orbit_tx_.reset();
}

bool QmiLocClient::send_service_lookup() noexcept {
    if (sock_fd_ < 0) {
        return false;
    }

    struct qrtr_ctrl_pkt pkt {};
    pkt.cmd = htole32(QRTR_TYPE_NEW_LOOKUP);
    pkt.server.service = htole32(kQmiLocServiceId);
    pkt.server.instance = htole32(0u);  // wildcard instance

    struct sockaddr_qrtr ctrl {};
    ctrl.sq_family = AF_QIPCRTR;
    ctrl.sq_node = local_node_;
    ctrl.sq_port = QRTR_PORT_CTRL;

    const ssize_t rc = ::sendto(sock_fd_, &pkt, sizeof(pkt), MSG_DONTWAIT,
                                reinterpret_cast<const struct sockaddr*>(&ctrl), sizeof(ctrl));
    if (rc < 0) {
        XTRA_LOGW("QmiLoc: QRTR_TYPE_NEW_LOOKUP sendto failed (errno=%d)", errno);
        return false;
    }
    return true;
}

bool QmiLocClient::send_qmi_request(uint16_t msg_id, const uint8_t* tlv_data,
                                    size_t tlv_len) noexcept {
    if (sock_fd_ < 0 || !connected_ || tlv_len > 0xFFFFu) {
        return false;
    }

    std::vector<uint8_t> frame;
    frame.resize(sizeof(QmiHeader) + tlv_len);

    QmiHeader hdr{};
    hdr.ctl_flags = kQmiCtlRequest;
    hdr.txn_id = htole16(next_txn_id_);
    next_txn_id_ = (next_txn_id_ == 0xFFFFu) ? 1u : static_cast<uint16_t>(next_txn_id_ + 1u);
    hdr.msg_id = htole16(msg_id);
    hdr.msg_len = htole16(static_cast<uint16_t>(tlv_len));

    std::memcpy(frame.data(), &hdr, sizeof(hdr));
    if (tlv_len > 0 && tlv_data != nullptr) {
        std::memcpy(frame.data() + sizeof(hdr), tlv_data, tlv_len);
    }

    struct sockaddr_qrtr dst {};
    dst.sq_family = AF_QIPCRTR;
    dst.sq_node = service_node_;
    dst.sq_port = service_port_;

    const ssize_t rc = ::sendto(sock_fd_, frame.data(), frame.size(), MSG_DONTWAIT,
                                reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
    if (rc < 0) {
        XTRA_LOGW("QmiLoc: sendto(msg=0x%04x len=%zu) failed (errno=%d)",
                  msg_id, frame.size(), errno);
        return false;
    }
    return true;
}

bool QmiLocClient::send_reg_events() noexcept {
    std::vector<uint8_t> tlv;
    tlv.reserve(16);
    append_tlv_u64(tlv, 0x01u, kEventMaskInjectTimeReq | kEventMaskInjectPredictedOrbitsReq);
    XTRA_LOGI("QmiLoc: registering events (mask=0x%llx)",
              static_cast<unsigned long long>(kEventMaskInjectTimeReq |
                                              kEventMaskInjectPredictedOrbitsReq));
    return send_qmi_request(kQmiLocRegEventsReqV02, tlv.data(), tlv.size());
}

bool QmiLocClient::inject_utc_time(uint64_t utc_ms, uint32_t unc_ms) noexcept {
    if (!connected_) {
        return false;
    }
    std::vector<uint8_t> tlv;
    tlv.reserve(24);
    append_tlv_u64(tlv, 0x01u, utc_ms);
    append_tlv_u32(tlv, 0x02u, unc_ms);
    XTRA_LOGI("QmiLoc: injecting UTC time=%llu ms unc=%u ms",
              static_cast<unsigned long long>(utc_ms), unc_ms);
    return send_qmi_request(kQmiLocInjectUtcTimeReqV02, tlv.data(), tlv.size());
}

bool QmiLocClient::start_orbits_injection(std::vector<uint8_t> payload) noexcept {
    if (!connected_ || payload.empty() || payload.size() > kMaxXtraPayloadBytes) {
        return false;
    }
    if (orbit_tx_.active) {
        XTRA_LOGW("QmiLoc: orbit injection already in progress");
        return false;
    }

    const size_t parts = (payload.size() + kOrbitsChunkBytes - 1u) / kOrbitsChunkBytes;
    if (parts == 0 || parts > 0xFFFFu) {
        return false;
    }

    orbit_tx_.payload = std::move(payload);
    orbit_tx_.total_parts = static_cast<uint16_t>(parts);
    orbit_tx_.current_part = 1u;
    orbit_tx_.active = true;
    orbit_tx_.last_chunk_mono_ms = now_mono_ms();

    XTRA_LOGI("QmiLoc: starting chunked XTRA3 injection (%zu bytes, %u parts)",
              orbit_tx_.payload.size(), orbit_tx_.total_parts);
    if (!send_next_orbit_chunk()) {
        orbit_tx_.reset();
        return false;
    }
    return true;
}

bool QmiLocClient::send_next_orbit_chunk() noexcept {
    if (!orbit_tx_.active || !connected_) {
        return false;
    }

    const size_t offset = static_cast<size_t>(orbit_tx_.current_part - 1u) * kOrbitsChunkBytes;
    if (offset >= orbit_tx_.payload.size()) {
        return false;
    }
    const size_t remaining = orbit_tx_.payload.size() - offset;
    const uint16_t chunk_len = static_cast<uint16_t>(
        (remaining > kOrbitsChunkBytes) ? kOrbitsChunkBytes : remaining);

    std::vector<uint8_t> tlv;
    tlv.reserve(chunk_len + 48u);

    // TLV 0x01: totalSize (uint32)
    append_tlv_u32(tlv, 0x01u, static_cast<uint32_t>(orbit_tx_.payload.size()));
    // TLV 0x02: totalParts (uint16)
    append_tlv_u16(tlv, 0x02u, orbit_tx_.total_parts);
    // TLV 0x03: partNum (uint16, 1-based)
    append_tlv_u16(tlv, 0x03u, orbit_tx_.current_part);
    // TLV 0x04: partData (uint16 count + raw bytes)
    tlv.push_back(0x04u);
    append_u16_le(tlv, static_cast<uint16_t>(sizeof(uint16_t) + chunk_len));
    append_u16_le(tlv, chunk_len);
    tlv.insert(tlv.end(), orbit_tx_.payload.begin() + static_cast<ptrdiff_t>(offset),
               orbit_tx_.payload.begin() + static_cast<ptrdiff_t>(offset + chunk_len));
    // TLV 0x10 (optional): formatType = eQMI_LOC_PREDICTED_ORBITS_XTRA_V02 (0)
    append_tlv_u32(tlv, 0x10u, kOrbitsFormatXtra);

    orbit_tx_.last_chunk_mono_ms = now_mono_ms();
    return send_qmi_request(kQmiLocInjectPredictedOrbitsDataReqV02, tlv.data(), tlv.size());
}

bool QmiLocClient::check_injection_timeout(int64_t now_mono_ms_val) noexcept {
    if (!orbit_tx_.active) {
        return false;
    }
    if (now_mono_ms_val - orbit_tx_.last_chunk_mono_ms >= kChunkTimeoutMs) {
        XTRA_LOGW("QmiLoc: orbit injection timed out at part %u/%u",
                  orbit_tx_.current_part, orbit_tx_.total_parts);
        orbit_tx_.reset();
        return true;
    }
    return false;
}

QmiLocEvents QmiLocClient::handle_readable() noexcept {
    QmiLocEvents events{};
    if (sock_fd_ < 0) {
        return events;
    }

    uint8_t buf[4096];
    for (;;) {
        struct sockaddr_qrtr src {};
        socklen_t slen = sizeof(src);
        const ssize_t rc = ::recvfrom(sock_fd_, buf, sizeof(buf), MSG_DONTWAIT,
                                      reinterpret_cast<struct sockaddr*>(&src), &slen);
        if (rc < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            XTRA_LOGW("QmiLoc: recvfrom failed (errno=%d)", errno);
            break;
        }
        if (rc == 0) {
            break;
        }

        if (src.sq_port == QRTR_PORT_CTRL) {
            handle_ctrl_pkt(buf, static_cast<size_t>(rc), events);
        } else if (connected_ && src.sq_node == service_node_ && src.sq_port == service_port_) {
            handle_qmi_pkt(buf, static_cast<size_t>(rc), events);
        }
    }
    return events;
}

void QmiLocClient::handle_disconnect(QmiLocEvents& events) noexcept {
    const bool was_injecting = orbit_tx_.active;
    connected_ = false;
    events_registered_ = false;
    service_node_ = 0;
    service_port_ = 0;
    orbit_tx_.reset();
    events.ssr_offline = true;
    if (was_injecting) {
        events.orbits_inject_done = true;
        events.orbits_inject_ok = false;
    }
}

void QmiLocClient::handle_ctrl_pkt(const uint8_t* buf, size_t len, QmiLocEvents& events) noexcept {
    if (len < sizeof(uint32_t)) {
        return;
    }
    struct qrtr_ctrl_pkt pkt {};
    const size_t copy_len = (len < sizeof(pkt)) ? len : sizeof(pkt);
    std::memcpy(&pkt, buf, copy_len);

    const uint32_t cmd = le32toh(pkt.cmd);
    if (cmd == QRTR_TYPE_NEW_SERVER && len >= sizeof(pkt)) {
        const uint32_t svc = le32toh(pkt.server.service);
        const uint32_t inst = le32toh(pkt.server.instance);
        const uint32_t node = le32toh(pkt.server.node);
        const uint32_t port = le32toh(pkt.server.port);
        if (svc == kQmiLocServiceId && port != 0) {
            service_node_ = node;
            service_port_ = port;
            connected_ = true;
            events_registered_ = false;
            orbit_tx_.reset();
            XTRA_LOGI("QmiLoc: QRTR NEW_SERVER svc=0x%x inst=%u node=%u port=%u",
                      svc, inst, node, port);
            send_reg_events();
            events.service_online = true;
        }
    } else if (cmd == QRTR_TYPE_DEL_SERVER && len >= sizeof(pkt)) {
        const uint32_t svc = le32toh(pkt.server.service);
        const uint32_t node = le32toh(pkt.server.node);
        const uint32_t port = le32toh(pkt.server.port);
        if (connected_ && svc == kQmiLocServiceId && node == service_node_ &&
            port == service_port_) {
            XTRA_LOGW("QmiLoc: QRTR DEL_SERVER (Modem SSR offline) node=%u port=%u", node, port);
            handle_disconnect(events);
        }
    } else if (cmd == QRTR_TYPE_BYE && len >= 12u) {
        const uint32_t node = le32toh(pkt.client.node);
        if (connected_ && node == service_node_) {
            XTRA_LOGW("QmiLoc: QRTR BYE from node=%u (Modem SSR)", node);
            handle_disconnect(events);
        }
    }
}

void QmiLocClient::handle_qmi_pkt(const uint8_t* buf, size_t len, QmiLocEvents& events) noexcept {
    if (len < sizeof(QmiHeader)) {
        return;
    }

    QmiHeader hdr{};
    std::memcpy(&hdr, buf, sizeof(hdr));
    const uint16_t msg_id = le16toh(hdr.msg_id);
    const uint16_t msg_len = le16toh(hdr.msg_len);

    if (sizeof(QmiHeader) + msg_len > len) {
        XTRA_LOGW("QmiLoc: truncated QMI packet msg=0x%04x len=%u buf=%zu", msg_id, msg_len, len);
        return;
    }

    const uint8_t* payload = buf + sizeof(QmiHeader);

    if (hdr.ctl_flags == kQmiCtlResponse) {
        uint16_t result = 0;
        uint16_t err = 0;
        const bool has_res = parse_qmi_result_tlv(payload, msg_len, result, err);
        if (msg_id == kQmiLocRegEventsReqV02) {
            if (has_res && result == 0) {
                events_registered_ = true;
                XTRA_LOGI("QmiLoc: event registration succeeded");
            } else {
                XTRA_LOGW("QmiLoc: event registration failed (res=%u err=%u)", result, err);
            }
        } else if (msg_id == kQmiLocInjectPredictedOrbitsDataReqV02) {
            if (has_res && result != 0 && orbit_tx_.active) {
                XTRA_LOGW("QmiLoc: orbit chunk %u/%u rejected (res=%u err=%u)",
                          orbit_tx_.current_part, orbit_tx_.total_parts, result, err);
                orbit_tx_.reset();
                events.orbits_inject_done = true;
                events.orbits_inject_ok = false;
            }
        } else if (msg_id == kQmiLocInjectUtcTimeReqV02 && has_res && result != 0) {
            XTRA_LOGW("QmiLoc: UTC time injection rejected (res=%u err=%u)", result, err);
        }
        return;
    }

    if (hdr.ctl_flags == kQmiCtlIndication) {
        if (msg_id == kQmiLocEventInjectTimeReqIndV02) {
            XTRA_LOGI("QmiLoc <- IND: INJECT_TIME_REQ");
            events.inject_time_requested = true;
        } else if (msg_id == kQmiLocEventInjectPredictedOrbitsReqIndV02) {
            XTRA_LOGI("QmiLoc <- IND: INJECT_PREDICTED_ORBITS_REQ");
            events.inject_orbits_requested = true;
        } else if (msg_id == kQmiLocInjectUtcTimeIndV02) {
            uint32_t status = 0;
            if (parse_tlv_u32(payload, msg_len, 0x01u, status)) {
                XTRA_LOGI("QmiLoc <- IND: INJECT_UTC_TIME status=%u", status);
            }
        } else if (msg_id == kQmiLocInjectPredictedOrbitsDataIndV02) {
            uint32_t status = 1u;
            uint16_t part_num = 0;
            (void)parse_tlv_u32(payload, msg_len, 0x01u, status);
            (void)parse_tlv_u16(payload, msg_len, 0x10u, part_num);

            if (!orbit_tx_.active) {
                return;
            }
            if (status != 0) {
                XTRA_LOGW("QmiLoc <- IND: INJECT_ORBITS failed at part %u/%u (ind_part=%u status=%u)",
                          orbit_tx_.current_part, orbit_tx_.total_parts, part_num, status);
                orbit_tx_.reset();
                events.orbits_inject_done = true;
                events.orbits_inject_ok = false;
                return;
            }

            if (orbit_tx_.current_part >= orbit_tx_.total_parts) {
                XTRA_LOGI("QmiLoc: XTRA3 injection complete (%u parts, %zu bytes)",
                          orbit_tx_.total_parts, orbit_tx_.payload.size());
                orbit_tx_.reset();
                events.orbits_inject_done = true;
                events.orbits_inject_ok = true;
                return;
            }

            ++orbit_tx_.current_part;
            if (!send_next_orbit_chunk()) {
                XTRA_LOGW("QmiLoc: failed sending orbit part %u/%u",
                          orbit_tx_.current_part, orbit_tx_.total_parts);
                orbit_tx_.reset();
                events.orbits_inject_done = true;
                events.orbits_inject_ok = false;
            }
        }
    }
}

}  // namespace yasvara::xtra
