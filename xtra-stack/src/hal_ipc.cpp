// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "hal_ipc.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace yasvara::xtra {

namespace {

bool starts_with(const char* data, size_t len, const char* prefix) noexcept {
    const size_t plen = std::strlen(prefix);
    return len >= plen && std::memcmp(data, prefix, plen) == 0;
}

const char* next_line(const char* cur, const char* end, const char*& line_start,
                      const char*& line_end) noexcept {
    if (cur >= end) {
        return nullptr;
    }
    line_start = cur;
    const void* nl = std::memchr(cur, '\n', static_cast<size_t>(end - cur));
    if (nl == nullptr) {
        line_end = end;
        return end;
    }
    line_end = static_cast<const char*>(nl);
    if (line_end > line_start && *(line_end - 1) == '\r') {
        --line_end;
    }
    return static_cast<const char*>(nl) + 1;
}

bool parse_u64_line(const char* start, const char* end, uint64_t& out) noexcept {
    if (start >= end) {
        return false;
    }
    char buf[64];
    const size_t n = static_cast<size_t>(end - start);
    if (n >= sizeof(buf)) {
        return false;
    }
    std::memcpy(buf, start, n);
    buf[n] = '\0';
    char* parse_end = nullptr;
    errno = 0;
    const unsigned long long val = std::strtoull(buf, &parse_end, 0);
    if (errno != 0 || parse_end == buf) {
        return false;
    }
    out = static_cast<uint64_t>(val);
    return true;
}

bool parse_i32_line(const char* start, const char* end, int32_t& out) noexcept {
    if (start >= end) {
        return false;
    }
    char buf[64];
    const size_t n = static_cast<size_t>(end - start);
    if (n >= sizeof(buf)) {
        return false;
    }
    std::memcpy(buf, start, n);
    buf[n] = '\0';
    char* parse_end = nullptr;
    errno = 0;
    const long val = std::strtol(buf, &parse_end, 0);
    if (errno != 0 || parse_end == buf) {
        return false;
    }
    out = static_cast<int32_t>(val);
    return true;
}

// Parses a NetworkInfoType::toString() line (e.g., "<handle> <type>" or "<handle>,<type>").
HalNetworkHandle parse_network_handle_line(const char* start, const char* end) noexcept {
    HalNetworkHandle info{};
    if (start >= end) {
        return info;
    }
    char buf[96];
    const size_t n = static_cast<size_t>(end - start);
    const size_t copy_n = (n < sizeof(buf) - 1) ? n : (sizeof(buf) - 1);
    std::memcpy(buf, start, copy_n);
    buf[copy_n] = '\0';

    char* p = buf;
    char* next = nullptr;
    errno = 0;
    const unsigned long long handle = std::strtoull(p, &next, 0);
    if (errno == 0 && next != p) {
        info.handle = static_cast<net_handle_t>(handle);
        while (*next == ' ' || *next == ',' || *next == ':' || *next == '\t') {
            ++next;
        }
        if (*next != '\0') {
            char* type_end = nullptr;
            const unsigned long type_val = std::strtoul(next, &type_end, 0);
            if (type_end != next) {
                info.type = static_cast<uint32_t>(type_val);
            }
        }
    }
    return info;
}

}  // namespace

HalIpc::~HalIpc() noexcept {
    close_socket();
}

bool HalIpc::init(const char* local_path, const char* hal_path) noexcept {
    close_socket();
    local_path_ = local_path;
    hal_path_ = hal_path;

    sock_fd_ = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sock_fd_ < 0) {
        XTRA_LOGE("HalIpc: socket(AF_UNIX) failed (errno=%d)", errno);
        return false;
    }

    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    if (local_path_.size() >= sizeof(addr.sun_path)) {
        XTRA_LOGE("HalIpc: local socket path too long");
        close_socket();
        return false;
    }
    std::memcpy(addr.sun_path, local_path_.c_str(), local_path_.size() + 1);

    ::unlink(local_path_.c_str());
    if (::bind(sock_fd_, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        XTRA_LOGE("HalIpc: bind(%s) failed (errno=%d)", local_path_.c_str(), errno);
        close_socket();
        return false;
    }

    // Best-effort permissions so loc_launcher / GNSS HAL (group gps) can send datagrams.
    (void)::chmod(local_path_.c_str(), 0660);
    XTRA_LOGI("HalIpc: bound %s -> peer %s", local_path_.c_str(), hal_path_.c_str());
    return true;
}

void HalIpc::close_socket() noexcept {
    if (sock_fd_ >= 0) {
        ::close(sock_fd_);
        sock_fd_ = -1;
    }
    if (!local_path_.empty()) {
        ::unlink(local_path_.c_str());
        local_path_.clear();
    }
}

bool HalIpc::send_datagram(const char* data, size_t len) noexcept {
    if (sock_fd_ < 0 || hal_path_.empty()) {
        return false;
    }

    struct sockaddr_un peer {};
    peer.sun_family = AF_UNIX;
    if (hal_path_.size() >= sizeof(peer.sun_path)) {
        return false;
    }
    std::memcpy(peer.sun_path, hal_path_.c_str(), hal_path_.size() + 1);

    const ssize_t rc = ::sendto(sock_fd_, data, len, MSG_DONTWAIT,
                                reinterpret_cast<const struct sockaddr*>(&peer), sizeof(peer));
    if (rc < 0) {
        if (errno != ENOENT && errno != ECONNREFUSED && errno != EAGAIN) {
            XTRA_LOGW("HalIpc: sendto(%s) failed (errno=%d)", hal_path_.c_str(), errno);
        }
        return false;
    }
    return true;
}

bool HalIpc::send_request_status(bool xtra_status_updated) noexcept {
    char msg[32];
    const int n = std::snprintf(msg, sizeof(msg), "requestStatus %d", xtra_status_updated ? 1 : 0);
    if (n <= 0) {
        return false;
    }
    XTRA_LOGD("HalIpc -> HAL: %s", msg);
    return send_datagram(msg, static_cast<size_t>(n));
}

bool HalIpc::send_xtra_status_update(bool enabled, XtraDataStatus data_status,
                                     uint32_t valid_hours, const char* server_url) noexcept {
    char msg[320];
    int n = 0;
    if (server_url != nullptr && server_url[0] != '\0') {
        n = std::snprintf(msg, sizeof(msg), "xtraStatusUpdate %d %u %u %s",
                          enabled ? 1 : 0, static_cast<unsigned>(data_status),
                          valid_hours, server_url);
    } else {
        n = std::snprintf(msg, sizeof(msg), "xtraStatusUpdate %d %u %u",
                          enabled ? 1 : 0, static_cast<unsigned>(data_status), valid_hours);
    }
    if (n <= 0) {
        return false;
    }
    const size_t len = (static_cast<size_t>(n) < sizeof(msg)) ? static_cast<size_t>(n)
                                                              : (sizeof(msg) - 1);
    XTRA_LOGD("HalIpc -> HAL: %s", msg);
    return send_datagram(msg, len);
}

HalIpcEvents HalIpc::handle_readable() noexcept {
    HalIpcEvents events{};
    if (sock_fd_ < 0) {
        return events;
    }

    char buf[2048];
    for (;;) {
        const ssize_t rc = ::recv(sock_fd_, buf, sizeof(buf) - 1, MSG_DONTWAIT);
        if (rc < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            XTRA_LOGW("HalIpc: recv failed (errno=%d)", errno);
            break;
        }
        if (rc == 0) {
            break;
        }
        buf[rc] = '\0';
        parse_message(buf, static_cast<size_t>(rc), events);
    }
    return events;
}

void HalIpc::parse_message(const char* data, size_t len, HalIpcEvents& events) noexcept {
    // Strip trailing NUL bytes if peer included them in datagram length.
    while (len > 0 && data[len - 1] == '\0') {
        --len;
    }
    if (len == 0) {
        return;
    }

    const char* end = data + len;

    if (starts_with(data, len, "halinit")) {
        XTRA_LOGI("HalIpc <- HAL: halinit");
        events.hal_restarted = true;
        send_request_status(false);
        return;
    }

    if (starts_with(data, len, "getXtraStatus")) {
        XTRA_LOGD("HalIpc <- HAL: getXtraStatus");
        events.xtra_status_requested = true;
        return;
    }

    if (starts_with(data, len, "gpslock")) {
        int32_t lock_val = 0;
        if (std::sscanf(data, "%*s %d", &lock_val) == 1) {
            status_.gps_lock = lock_val;
            events.status_updated = true;
            XTRA_LOGI("HalIpc <- HAL: gpslock=%d (gps_enabled=%d)",
                      status_.gps_lock, status_.gps_enabled() ? 1 : 0);
        }
        return;
    }

    if (starts_with(data, len, "xtrathrottle")) {
        int throttle = 0;
        if (std::sscanf(data, "%*s %d", &throttle) == 1) {
            status_.xtra_throttle = (throttle != 0);
            events.status_updated = true;
            XTRA_LOGI("HalIpc <- HAL: xtrathrottle=%d", status_.xtra_throttle ? 1 : 0);
        }
        return;
    }

    if (starts_with(data, len, "connection")) {
        const char* line_start = nullptr;
        const char* line_end = nullptr;
        const char* next = next_line(data, end, line_start, line_end);
        if (next != nullptr) {
            parse_connections_lines(next, end, /*from_respond_status=*/false);
            events.status_updated = true;
        }
        return;
    }

    if (starts_with(data, len, "respondStatus")) {
        const char* line_start = nullptr;
        const char* line_end = nullptr;
        const char* next = next_line(data, end, line_start, line_end);  // skip "respondStatus"
        if (next == nullptr) {
            return;
        }
        // Line 1: gpsLock (may be empty if unknown)
        next = next_line(next, end, line_start, line_end);
        int32_t lock_val = 0;
        if (parse_i32_line(line_start, line_end, lock_val)) {
            status_.gps_lock = lock_val;
        }
        if (next != nullptr) {
            parse_connections_lines(next, end, /*from_respond_status=*/true);
        }
        events.status_updated = true;
        XTRA_LOGI("HalIpc <- HAL: respondStatus gps_lock=%d conn=0x%llx known=%d net_handle=0x%llx",
                  status_.gps_lock, static_cast<unsigned long long>(status_.connections),
                  status_.connectivity_known ? 1 : 0,
                  static_cast<unsigned long long>(status_.preferred_net_handle));
        return;
    }

    // Intentionally ignore tac, mncmcc, ping, and DGNSS NTRIP telemetry messages.
    XTRA_LOGD("HalIpc <- HAL: ignored message (len=%zu)", len);
}

void HalIpc::parse_connections_lines(const char* ptr, const char* end,
                                     bool from_respond_status) noexcept {
    const char* line_start = nullptr;
    const char* line_end = nullptr;

    // First line: connections bitmask
    ptr = next_line(ptr, end, line_start, line_end);
    if (ptr == nullptr) {
        return;
    }
    uint64_t conn_mask = 0;
    if (parse_u64_line(line_start, line_end, conn_mask)) {
        status_.connections = conn_mask;
        if (!from_respond_status) {
            status_.connectivity_known = true;
        }
    }

    // Next 10 lines: MAX_NETWORK_HANDLES (10) entries
    for (size_t i = 0; i < status_.net_handles.size(); ++i) {
        ptr = next_line(ptr, end, line_start, line_end);
        if (ptr == nullptr) {
            status_.net_handles[i] = HalNetworkHandle{};
            continue;
        }
        status_.net_handles[i] = parse_network_handle_line(line_start, line_end);
    }

    if (from_respond_status) {
        // Skip TAC line and MCCMNC line (zero telemetry), then read isConnectivityStatusKnown
        ptr = next_line(ptr, end, line_start, line_end);  // tac (discarded)
        if (ptr != nullptr) {
            ptr = next_line(ptr, end, line_start, line_end);  // mccmnc (discarded)
        }
        if (ptr != nullptr) {
            ptr = next_line(ptr, end, line_start, line_end);  // isConnectivityStatusKnown
            int32_t known = 0;
            if (parse_i32_line(line_start, line_end, known)) {
                status_.connectivity_known = (known != 0);
            }
        }
    }

    update_preferred_net_handle();
}

void HalIpc::update_preferred_net_handle() noexcept {
    // Prefer Wi-Fi (type 100 in Loc HAL NetworkType enum) if present, else first valid handle.
    net_handle_t fallback = NETWORK_UNSPECIFIED;
    net_handle_t wifi = NETWORK_UNSPECIFIED;
    for (const auto& nh : status_.net_handles) {
        if (nh.handle == NETWORK_UNSPECIFIED) {
            continue;
        }
        if (fallback == NETWORK_UNSPECIFIED) {
            fallback = nh.handle;
        }
        if (nh.type == 100u) {
            wifi = nh.handle;
            break;
        }
    }
    status_.preferred_net_handle = (wifi != NETWORK_UNSPECIFIED) ? wifi : fallback;
}

}  // namespace yasvara::xtra
