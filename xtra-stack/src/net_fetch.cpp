// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "net_fetch.h"

#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace yasvara::xtra {

namespace {

constexpr uint64_t kNtpEpochOffsetSec = 2208988800ULL;
constexpr int kSntpTimeoutMs = 3000;
constexpr int kHttpConnectTimeoutMs = 8000;
constexpr int kHttpIoTimeoutMs = 10000;
constexpr int kMaxHttpRedirects = 2;

struct ParsedUrl {
    bool use_tls = true;
    std::string host;
    std::string port;
    std::string path;
};

bool parse_url(const std::string& url, ParsedUrl& out) noexcept {
    out = ParsedUrl{};
    size_t pos = 0;
    if (url.rfind("https://", 0) == 0) {
        out.use_tls = true;
        out.port = "443";
        pos = 8;
    } else if (url.rfind("http://", 0) == 0) {
        out.use_tls = false;
        out.port = "80";
        pos = 7;
    } else {
        return false;
    }

    size_t slash = url.find('/', pos);
    const std::string authority =
        (slash == std::string::npos) ? url.substr(pos) : url.substr(pos, slash - pos);
    out.path = (slash == std::string::npos) ? "/" : url.substr(slash);

    if (authority.empty()) {
        return false;
    }

    if (authority.front() == '[') {
        const size_t rb = authority.find(']');
        if (rb == std::string::npos) {
            return false;
        }
        out.host = authority.substr(1, rb - 1);
        if (rb + 1 < authority.size() && authority[rb + 1] == ':') {
            out.port = authority.substr(rb + 2);
        }
    } else {
        const size_t colon = authority.rfind(':');
        if (colon != std::string::npos) {
            out.host = authority.substr(0, colon);
            out.port = authority.substr(colon + 1);
        } else {
            out.host = authority;
        }
    }

    return !out.host.empty() && !out.port.empty();
}

void bind_socket_network(int fd, net_handle_t net_handle) noexcept {
    if (net_handle == NETWORK_UNSPECIFIED) {
        return;
    }
    if (android_setsocknetwork(net_handle, fd) != 0) {
        XTRA_LOGD("android_setsocknetwork(0x%llx) failed (errno=%d); using default route",
                  static_cast<unsigned long long>(net_handle), errno);
    }
}

uint32_t read_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

void write_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

int64_t ntp_timestamp_to_utc_ms(const uint8_t* ts8) noexcept {
    const uint32_t sec = read_be32(ts8);
    const uint32_t frac = read_be32(ts8 + 4);
    if (sec < kNtpEpochOffsetSec) {
        return 0;
    }
    const uint64_t unix_sec = static_cast<uint64_t>(sec) - kNtpEpochOffsetSec;
    const uint64_t ms = (static_cast<uint64_t>(frac) * 1000ULL) >> 32;
    return static_cast<int64_t>(unix_sec * 1000ULL + ms);
}

void utc_ms_to_ntp_timestamp(int64_t utc_ms, uint8_t* out8) noexcept {
    const uint64_t unix_sec = (utc_ms > 0) ? static_cast<uint64_t>(utc_ms / 1000LL) : 0ULL;
    const uint64_t rem_ms = (utc_ms > 0) ? static_cast<uint64_t>(utc_ms % 1000LL) : 0ULL;
    const uint32_t ntp_sec = static_cast<uint32_t>(unix_sec + kNtpEpochOffsetSec);
    const uint32_t ntp_frac = static_cast<uint32_t>((rem_ms << 32) / 1000ULL);
    write_be32(out8, ntp_sec);
    write_be32(out8 + 4, ntp_frac);
}

bool dir_has_entries(const char* path) noexcept {
    if (path == nullptr || path[0] == '\0') {
        return false;
    }
    DIR* dir = ::opendir(path);
    if (dir == nullptr) {
        return false;
    }
    bool found = false;
    while (struct dirent* ent = ::readdir(dir)) {
        if (ent->d_name[0] != '.') {
            found = true;
            break;
        }
    }
    ::closedir(dir);
    return found;
}

bool file_exists(const char* path) noexcept {
    struct stat st {};
    return path != nullptr && ::stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

const char* resolve_ca_dir(const std::string& configured_path) noexcept {
    if (!configured_path.empty() && dir_has_entries(configured_path.c_str())) {
        return configured_path.c_str();
    }
    if (dir_has_entries(kDefaultCaConscrypt)) {
        return kDefaultCaConscrypt;
    }
    if (dir_has_entries(kDefaultCaSystem)) {
        return kDefaultCaSystem;
    }
    return nullptr;
}

int connect_tcp_timeout(const std::string& host, const std::string& port,
                        net_handle_t net_handle) noexcept {
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* res = nullptr;
    const int gai = ::getaddrinfo(host.c_str(), port.c_str(), &hints, &res);
    if (gai != 0 || res == nullptr) {
        XTRA_LOGW("NetFetch: DNS resolve failed for %s (%s)", host.c_str(), ::gai_strerror(gai));
        return -1;
    }

    int connected_fd = -1;
    for (struct addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        const int fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                                ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        bind_socket_network(fd, net_handle);

        int rc = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            connected_fd = fd;
            break;
        }
        if (errno == EINPROGRESS) {
            struct pollfd pfd {};
            pfd.fd = fd;
            pfd.events = POLLOUT;
            const int prc = ::poll(&pfd, 1, kHttpConnectTimeoutMs);
            if (prc > 0 && (pfd.revents & POLLOUT)) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                    connected_fd = fd;
                    break;
                }
            }
        }
        ::close(fd);
    }

    ::freeaddrinfo(res);
    if (connected_fd >= 0) {
        // Switch back to blocking with explicit SO_RCVTIMEO/SO_SNDTIMEO for clean TLS I/O.
        const int flags = ::fcntl(connected_fd, F_GETFL, 0);
        if (flags >= 0) {
            (void)::fcntl(connected_fd, F_SETFL, flags & ~O_NONBLOCK);
        }
        struct timeval tv {};
        tv.tv_sec = kHttpIoTimeoutMs / 1000;
        tv.tv_usec = (kHttpIoTimeoutMs % 1000) * 1000;
        (void)::setsockopt(connected_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)::setsockopt(connected_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    return connected_fd;
}

bool iequals_prefix(const std::string& line, const char* key, std::string& out_val) noexcept {
    const size_t klen = std::strlen(key);
    if (line.size() < klen) {
        return false;
    }
    for (size_t i = 0; i < klen; ++i) {
        if (std::tolower(static_cast<unsigned char>(line[i])) !=
            std::tolower(static_cast<unsigned char>(key[i]))) {
            return false;
        }
    }
    size_t start = klen;
    while (start < line.size() && (line[start] == ' ' || line[start] == '\t')) {
        ++start;
    }
    size_t end = line.size();
    while (end > start && (line[end - 1] == '\r' || line[end - 1] == '\n' ||
                           line[end - 1] == ' ' || line[end - 1] == '\t')) {
        --end;
    }
    out_val = line.substr(start, end - start);
    return true;
}

bool decode_chunked_body(const std::vector<uint8_t>& raw, std::vector<uint8_t>& out) noexcept {
    out.clear();
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t crlf = pos;
        while (crlf + 1 < raw.size() && !(raw[crlf] == '\r' && raw[crlf + 1] == '\n')) {
            ++crlf;
        }
        if (crlf + 1 >= raw.size()) {
            return false;
        }
        char hexbuf[32];
        const size_t hlen = crlf - pos;
        if (hlen == 0 || hlen >= sizeof(hexbuf)) {
            return false;
        }
        std::memcpy(hexbuf, raw.data() + pos, hlen);
        hexbuf[hlen] = '\0';
        // Strip optional chunk extensions (;...)
        if (char* semi = std::strchr(hexbuf, ';')) {
            *semi = '\0';
        }
        char* endp = nullptr;
        const unsigned long chunk_sz = std::strtoul(hexbuf, &endp, 16);
        if (endp == hexbuf) {
            return false;
        }
        pos = crlf + 2;
        if (chunk_sz == 0) {
            return true;
        }
        if (pos + chunk_sz + 2 > raw.size() || out.size() + chunk_sz > kMaxXtraPayloadBytes) {
            return false;
        }
        out.insert(out.end(), raw.begin() + static_cast<ptrdiff_t>(pos),
                   raw.begin() + static_cast<ptrdiff_t>(pos + chunk_sz));
        pos += chunk_sz;
        if (raw[pos] != '\r' || raw[pos + 1] != '\n') {
            return false;
        }
        pos += 2;
    }
    return false;
}

struct Transport {
    int fd = -1;
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;

    ~Transport() noexcept {
        if (ssl != nullptr) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        if (ctx != nullptr) {
            SSL_CTX_free(ctx);
        }
        if (fd >= 0) {
            ::close(fd);
        }
    }

    bool write_all(const uint8_t* data, size_t len) noexcept {
        size_t sent = 0;
        while (sent < len) {
            ssize_t rc = 0;
            if (ssl != nullptr) {
                rc = SSL_write(ssl, data + sent, static_cast<int>(len - sent));
            } else {
                rc = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
            }
            if (rc <= 0) {
                if (ssl == nullptr && errno == EINTR) continue;
                return false;
            }
            sent += static_cast<size_t>(rc);
        }
        return true;
    }

    ssize_t read_some(uint8_t* buf, size_t cap) noexcept {
        for (;;) {
            if (ssl != nullptr) {
                return SSL_read(ssl, buf, static_cast<int>(cap));
            }
            const ssize_t rc = ::recv(fd, buf, cap, 0);
            if (rc < 0 && errno == EINTR) {
                continue;
            }
            return rc;
        }
    }
};

XtraFetchResult fetch_single_url(const std::string& initial_url, const Config& cfg,
                                 net_handle_t net_handle) noexcept {
    XtraFetchResult result{};
    std::string current_url = initial_url;

    for (int hop = 0; hop <= kMaxHttpRedirects; ++hop) {
        ParsedUrl parsed{};
        if (!parse_url(current_url, parsed)) {
            XTRA_LOGW("NetFetch: invalid URL %s", current_url.c_str());
            return result;
        }

        Transport tr{};
        tr.fd = connect_tcp_timeout(parsed.host, parsed.port, net_handle);
        if (tr.fd < 0) {
            XTRA_LOGW("NetFetch: TCP connect failed for %s:%s",
                      parsed.host.c_str(), parsed.port.c_str());
            return result;
        }

        if (parsed.use_tls) {
            tr.ctx = SSL_CTX_new(TLS_client_method());
            if (tr.ctx == nullptr) {
                return result;
            }
            SSL_CTX_set_min_proto_version(tr.ctx, TLS1_2_VERSION);
            SSL_CTX_set_verify(tr.ctx, SSL_VERIFY_PEER, nullptr);

            const char* ca_dir = resolve_ca_dir(cfg.ca_path);
            const char* ca_file = file_exists(kVendorXtraCert) ? kVendorXtraCert : nullptr;
            if (ca_dir == nullptr && ca_file == nullptr) {
                XTRA_LOGE("NetFetch: no CA store available (tried %s, %s, %s)",
                          cfg.ca_path.c_str(), kDefaultCaConscrypt, kDefaultCaSystem);
                return result;
            }
            if (SSL_CTX_load_verify_locations(tr.ctx, ca_file, ca_dir) != 1) {
                XTRA_LOGE("NetFetch: SSL_CTX_load_verify_locations failed (dir=%s file=%s)",
                          ca_dir ? ca_dir : "(none)", ca_file ? ca_file : "(none)");
                return result;
            }

            tr.ssl = SSL_new(tr.ctx);
            if (tr.ssl == nullptr) {
                return result;
            }
            SSL_set_fd(tr.ssl, tr.fd);
            SSL_set_tlsext_host_name(tr.ssl, parsed.host.c_str());

            X509_VERIFY_PARAM* param = SSL_get0_param(tr.ssl);
            X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if (X509_VERIFY_PARAM_set1_host(param, parsed.host.c_str(), parsed.host.size()) != 1) {
                return result;
            }

            if (SSL_connect(tr.ssl) != 1) {
                const unsigned long ssl_err = ERR_get_error();
                XTRA_LOGW("NetFetch: TLS handshake failed for %s (err=0x%lx verify=%ld)",
                          parsed.host.c_str(), ssl_err, SSL_get_verify_result(tr.ssl));
                return result;
            }
        }

        std::string req;
        req.reserve(256);
        req += "GET ";
        req += parsed.path;
        req += " HTTP/1.1\r\nHost: ";
        req += parsed.host;
        req += "\r\nUser-Agent: YasvaraXTRA/1.0\r\nAccept: application/octet-stream\r\n"
               "Connection: close\r\n\r\n";

        if (!tr.write_all(reinterpret_cast<const uint8_t*>(req.data()), req.size())) {
            XTRA_LOGW("NetFetch: HTTP request write failed for %s", parsed.host.c_str());
            return result;
        }

        std::vector<uint8_t> raw;
        raw.reserve(65536);
        uint8_t chunk[4096];
        constexpr size_t kMaxRawBytes = kMaxXtraPayloadBytes + 16384u;
        for (;;) {
            const ssize_t n = tr.read_some(chunk, sizeof(chunk));
            if (n > 0) {
                if (raw.size() + static_cast<size_t>(n) > kMaxRawBytes) {
                    XTRA_LOGW("NetFetch: response exceeded max size (%zu bytes)", kMaxRawBytes);
                    return result;
                }
                raw.insert(raw.end(), chunk, chunk + n);
            } else if (n == 0) {
                break;
            } else {
                XTRA_LOGW("NetFetch: read error from %s", parsed.host.c_str());
                return result;
            }
        }

        // Locate end of HTTP headers ("\r\n\r\n")
        size_t hdr_end = std::string::npos;
        for (size_t i = 0; i + 3 < raw.size(); ++i) {
            if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
                hdr_end = i;
                break;
            }
        }
        if (hdr_end == std::string::npos) {
            XTRA_LOGW("NetFetch: malformed HTTP response from %s", parsed.host.c_str());
            return result;
        }

        const std::string hdr_block(reinterpret_cast<const char*>(raw.data()), hdr_end);
        const size_t body_offset = hdr_end + 4;

        // Parse status line
        const size_t first_eol = hdr_block.find("\r\n");
        const std::string status_line =
            (first_eol == std::string::npos) ? hdr_block : hdr_block.substr(0, first_eol);
        int http_status = 0;
        if (std::sscanf(status_line.c_str(), "HTTP/%*d.%*d %d", &http_status) != 1) {
            XTRA_LOGW("NetFetch: invalid HTTP status line from %s", parsed.host.c_str());
            return result;
        }

        bool chunked = false;
        int64_t content_length = -1;
        uint32_t xtra_di_sec = 0;
        std::string location;

        size_t pos = (first_eol == std::string::npos) ? hdr_block.size() : (first_eol + 2);
        while (pos < hdr_block.size()) {
            const size_t eol = hdr_block.find("\r\n", pos);
            const std::string line = (eol == std::string::npos)
                                         ? hdr_block.substr(pos)
                                         : hdr_block.substr(pos, eol - pos);
            pos = (eol == std::string::npos) ? hdr_block.size() : (eol + 2);

            std::string val;
            if (iequals_prefix(line, "content-length:", val)) {
                content_length = std::strtoll(val.c_str(), nullptr, 10);
            } else if (iequals_prefix(line, "transfer-encoding:", val)) {
                if (val.find("chunked") != std::string::npos ||
                    val.find("Chunked") != std::string::npos) {
                    chunked = true;
                }
            } else if (iequals_prefix(line, "x-amz-meta-xtra-di:", val)) {
                const long hours = std::strtol(val.c_str(), nullptr, 10);
                if (hours > 0 && hours <= 168) {
                    xtra_di_sec = static_cast<uint32_t>(hours) * 3600u;
                }
            } else if (iequals_prefix(line, "location:", val)) {
                location = val;
            }
        }

        if ((http_status == 301 || http_status == 302 || http_status == 307 ||
             http_status == 308) &&
            !location.empty() && hop < kMaxHttpRedirects) {
            XTRA_LOGD("NetFetch: HTTP %d redirect -> %s", http_status, location.c_str());
            current_url = location;
            continue;
        }

        if (http_status != 200) {
            XTRA_LOGW("NetFetch: HTTP %d from %s", http_status, current_url.c_str());
            return result;
        }

        std::vector<uint8_t> body(raw.begin() + static_cast<ptrdiff_t>(body_offset), raw.end());
        if (chunked) {
            std::vector<uint8_t> decoded;
            if (!decode_chunked_body(body, decoded)) {
                XTRA_LOGW("NetFetch: chunked decode failed for %s", current_url.c_str());
                return result;
            }
            body = std::move(decoded);
        } else if (content_length >= 0 && static_cast<size_t>(content_length) < body.size()) {
            body.resize(static_cast<size_t>(content_length));
        }

        if (body.size() < kMinXtraPayloadBytes || body.size() > kMaxXtraPayloadBytes) {
            XTRA_LOGW("NetFetch: payload size %zu out of range", body.size());
            return result;
        }

        result.ok = true;
        result.payload = std::move(body);
        result.download_interval_sec = xtra_di_sec;
        result.server_url = current_url;
        XTRA_LOGI("NetFetch: downloaded %zu bytes from %s (xtra_di=%us)",
                  result.payload.size(), result.server_url.c_str(), result.download_interval_sec);
        return result;
    }

    return result;
}

}  // namespace

SntpResult fetch_sntp_time(const Config& cfg, net_handle_t net_handle) noexcept {
    SntpResult result{};

    for (const auto& server : cfg.ntp_servers) {
        struct addrinfo hints {};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;

        struct addrinfo* res = nullptr;
        const int gai = ::getaddrinfo(server.c_str(), "123", &hints, &res);
        if (gai != 0 || res == nullptr) {
            XTRA_LOGD("SNTP: DNS failed for %s (%s)", server.c_str(), ::gai_strerror(gai));
            continue;
        }

        for (struct addrinfo* ai = res; ai != nullptr && !result.ok; ai = ai->ai_next) {
            const int fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
            if (fd < 0) {
                continue;
            }
            bind_socket_network(fd, net_handle);

            uint8_t req[48]{};
            req[0] = 0x23u;  // LI=0, VN=4, Mode=3 (Client)
            const int64_t t1_utc_ms = now_utc_ms();
            const int64_t t1_mono_ms = now_mono_ms();
            utc_ms_to_ntp_timestamp(t1_utc_ms, req + 40);

            const ssize_t sent = ::sendto(fd, req, sizeof(req), 0, ai->ai_addr, ai->ai_addrlen);
            if (sent != static_cast<ssize_t>(sizeof(req))) {
                ::close(fd);
                continue;
            }

            struct pollfd pfd {};
            pfd.fd = fd;
            pfd.events = POLLIN;
            const int prc = ::poll(&pfd, 1, kSntpTimeoutMs);
            if (prc <= 0 || !(pfd.revents & POLLIN)) {
                ::close(fd);
                continue;
            }

            uint8_t resp[48]{};
            const ssize_t recvd = ::recv(fd, resp, sizeof(resp), 0);
            const int64_t t4_mono_ms = now_mono_ms();
            ::close(fd);

            if (recvd < 48) {
                continue;
            }

            const uint8_t li = (resp[0] >> 6) & 0x03u;
            const uint8_t mode = resp[0] & 0x07u;
            const uint8_t stratum = resp[1];
            if (li == 3u || (mode != 4u && mode != 5u) || stratum == 0u || stratum > 15u) {
                continue;
            }

            const int64_t t2_ms = ntp_timestamp_to_utc_ms(resp + 32);
            const int64_t t3_ms = ntp_timestamp_to_utc_ms(resp + 40);
            if (t2_ms <= 0 || t3_ms <= 0) {
                continue;
            }

            const int64_t rtt_ms = (t4_mono_ms >= t1_mono_ms) ? (t4_mono_ms - t1_mono_ms) : 0;
            const int64_t t4_utc_ms = t1_utc_ms + rtt_ms;
            const int64_t server_proc_ms = (t3_ms >= t2_ms) ? (t3_ms - t2_ms) : 0;
            const int64_t delay_ms = (rtt_ms > server_proc_ms) ? (rtt_ms - server_proc_ms) : 0;
            const int64_t offset_ms = ((t2_ms - t1_utc_ms) + (t3_ms - t4_utc_ms)) / 2LL;
            const int64_t corrected_utc_ms = t4_utc_ms + offset_ms;

            // Root dispersion is 16.16 fixed-point seconds at bytes 8..11
            const uint32_t root_disp_raw = read_be32(resp + 8);
            const uint32_t root_disp_ms =
                static_cast<uint32_t>((static_cast<uint64_t>(root_disp_raw) * 1000ULL) >> 16);
            uint32_t unc_ms = static_cast<uint32_t>(delay_ms / 2LL) + root_disp_ms;
            if (unc_ms < 10u) {
                unc_ms = 10u;
            }

            result.ok = true;
            result.utc_ms = static_cast<uint64_t>(corrected_utc_ms);
            result.uncertainty_ms = unc_ms;
            XTRA_LOGI("SNTP: synced from %s (utc=%llu ms, unc=%u ms, rtt=%lld ms)",
                      server.c_str(), static_cast<unsigned long long>(result.utc_ms),
                      result.uncertainty_ms, static_cast<long long>(rtt_ms));
        }

        ::freeaddrinfo(res);
        if (result.ok) {
            return result;
        }
    }

    XTRA_LOGW("SNTP: all %zu configured NTP servers failed", cfg.ntp_servers.size());
    return result;
}

XtraFetchResult fetch_xtra3_payload(const Config& cfg, net_handle_t net_handle) noexcept {
    for (const auto& url : cfg.xtra_servers) {
        XtraFetchResult res = fetch_single_url(url, cfg, net_handle);
        if (res.ok) {
            return res;
        }
    }
    XTRA_LOGW("NetFetch: all %zu configured XTRA3 servers failed", cfg.xtra_servers.size());
    return XtraFetchResult{};
}

}  // namespace yasvara::xtra
