// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "state.h"

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __ARM_FEATURE_CRC32
#include <arm_acle.h>
#endif

namespace yasvara::xtra {

namespace {

constexpr uint32_t kStateMagic = 0x59585452u;  // "YXTR"
constexpr uint16_t kStateVersion = 1u;

std::string trim_ascii(const char* begin, const char* end) noexcept {
    while (begin < end && std::isspace(static_cast<unsigned char>(*begin))) {
        ++begin;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(*(end - 1)))) {
        --end;
    }
    return std::string(begin, static_cast<size_t>(end - begin));
}

bool write_all(int fd, const uint8_t* buf, size_t len) noexcept {
    size_t written = 0;
    while (written < len) {
        const ssize_t rc = ::write(fd, buf + written, len - written);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        written += static_cast<size_t>(rc);
    }
    return true;
}

bool read_exact(int fd, uint8_t* buf, size_t len) noexcept {
    size_t total = 0;
    while (total < len) {
        const ssize_t rc = ::read(fd, buf + total, len - total);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (rc == 0) {
            return false;
        }
        total += static_cast<size_t>(rc);
    }
    return true;
}

}  // namespace

uint32_t compute_crc32c(const void* data, size_t len) noexcept {
    const auto* p = static_cast<const uint8_t*>(data);
    uint32_t crc = 0xFFFFFFFFu;

#ifdef __ARM_FEATURE_CRC32
    while (len >= 8) {
        uint64_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        crc = __crc32cd(crc, v);
        p += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        crc = __crc32cw(crc, v);
        p += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        crc = __crc32ch(crc, v);
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        crc = __crc32cb(crc, *p);
    }
#else
    constexpr uint32_t kCastagnoliPoly = 0x82F63B78u;
    for (size_t i = 0; i < len; ++i) {
        crc ^= p[i];
        for (int bit = 0; bit < 8; ++bit) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (kCastagnoliPoly & mask);
        }
    }
#endif

    return ~crc;
}

bool load_gps_conf(const char* path, Config& out_cfg) noexcept {
    out_cfg = Config{};
    std::string ntp1, ntp2, ntp3;
    std::string xtra1, xtra2, xtra3;

    FILE* fp = std::fopen(path, "r");
    if (fp != nullptr) {
        char line[512];
        while (std::fgets(line, sizeof(line), fp) != nullptr) {
            const char* hash = std::strchr(line, '#');
            const char* line_end = (hash != nullptr) ? hash : (line + std::strlen(line));
            const char* eq = std::strchr(line, '=');
            if (eq == nullptr || eq >= line_end) {
                continue;
            }
            const std::string key = trim_ascii(line, eq);
            const std::string val = trim_ascii(eq + 1, line_end);
            if (key.empty() || val.empty()) {
                continue;
            }

            if (key == "NTP_SERVER") {
                ntp1 = val;
            } else if (key == "NTP_SERVER_2") {
                ntp2 = val;
            } else if (key == "NTP_SERVER_3") {
                ntp3 = val;
            } else if (key == "XTRA_SERVER_1") {
                xtra1 = val;
            } else if (key == "XTRA_SERVER_2") {
                xtra2 = val;
            } else if (key == "XTRA_SERVER_3") {
                xtra3 = val;
            } else if (key == "XTRA_CA_PATH") {
                out_cfg.ca_path = val;
            } else if (key == "XTRA_SYSTEM_TIME_INJECT") {
                out_cfg.system_time_inject = (std::strtol(val.c_str(), nullptr, 0) != 0);
            } else if (key == "XTRA_THROTTLE_ENABLED") {
                out_cfg.throttle_enabled = (std::strtol(val.c_str(), nullptr, 0) != 0);
            } else if (key == "XTRA_DOWNLOAD_INTERVAL") {
                const long hours = std::strtol(val.c_str(), nullptr, 0);
                if (hours > 0 && hours <= 168) {
                    out_cfg.download_interval_sec = static_cast<uint32_t>(hours) * 3600u;
                }
            } else if (key == "DEBUG_LEVEL") {
                const long lvl = std::strtol(val.c_str(), nullptr, 0);
                if (lvl >= 0 && lvl <= 6) {
                    out_cfg.debug_level = static_cast<int>(lvl);
                }
            }
        }
        std::fclose(fp);
    } else {
        XTRA_LOGW("Could not open %s (errno=%d); using built-in defaults", path, errno);
    }

    auto push_unique = [](std::vector<std::string>& dst, const std::string& item) {
        if (item.empty()) return;
        for (const auto& existing : dst) {
            if (existing == item) return;
        }
        dst.push_back(item);
    };

    push_unique(out_cfg.ntp_servers, ntp1);
    push_unique(out_cfg.ntp_servers, ntp2);
    push_unique(out_cfg.ntp_servers, ntp3);
    if (out_cfg.ntp_servers.empty()) {
        out_cfg.ntp_servers.emplace_back("time.xtracloud.net");
        out_cfg.ntp_servers.emplace_back("asia.pool.ntp.org");
        out_cfg.ntp_servers.emplace_back("0.cn.pool.ntp.org");
    }

    push_unique(out_cfg.xtra_servers, xtra1);
    push_unique(out_cfg.xtra_servers, xtra2);
    push_unique(out_cfg.xtra_servers, xtra3);
    if (out_cfg.xtra_servers.empty()) {
        out_cfg.xtra_servers.emplace_back("https://xtrapath1.izatcloud.net/xtra3grc.bin");
        out_cfg.xtra_servers.emplace_back("https://xtrapath2.izatcloud.net/xtra3grc.bin");
        out_cfg.xtra_servers.emplace_back("https://xtrapath3.izatcloud.net/xtra3grc.bin");
    }

    g_debug_level = out_cfg.debug_level;
    return fp != nullptr;
}

StateStore::StateStore() noexcept {
    reset_defaults();
}

void StateStore::reset_defaults() noexcept {
    std::memset(&state_, 0, sizeof(state_));
    state_.magic = kStateMagic;
    state_.version = kStateVersion;
    state_.xtra_data_status = static_cast<uint8_t>(XtraDataStatus::kUnknown);
    state_.download_interval_sec = kDefaultDownloadIntervalSec;
    state_.valid_duration_hours = kDefaultValidHours;
    state_.crc32c = compute_crc32c(&state_, offsetof(PersistentState, crc32c));
}

bool StateStore::load(const char* path) noexcept {
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno != ENOENT) {
            XTRA_LOGW("Failed to open state file %s (errno=%d)", path, errno);
        }
        reset_defaults();
        return false;
    }

    PersistentState disk{};
    const bool ok = read_exact(fd, reinterpret_cast<uint8_t*>(&disk), sizeof(disk));
    ::close(fd);
    if (!ok) {
        XTRA_LOGW("State file %s truncated; resetting defaults", path);
        reset_defaults();
        return false;
    }

    if (disk.magic != kStateMagic || disk.version != kStateVersion) {
        XTRA_LOGW("State file %s header mismatch (magic=0x%08x ver=%u); resetting",
                  path, disk.magic, disk.version);
        reset_defaults();
        return false;
    }

    const uint32_t expected_crc = compute_crc32c(&disk, offsetof(PersistentState, crc32c));
    if (disk.crc32c != expected_crc) {
        XTRA_LOGW("State file %s CRC32C mismatch (got=0x%08x expected=0x%08x); resetting",
                  path, disk.crc32c, expected_crc);
        reset_defaults();
        return false;
    }

    if (disk.download_interval_sec < kMinDownloadIntervalSec ||
        disk.download_interval_sec > kMaxDownloadIntervalSec) {
        disk.download_interval_sec = kDefaultDownloadIntervalSec;
    }
    if (disk.valid_duration_hours == 0 || disk.valid_duration_hours > 168u) {
        disk.valid_duration_hours = kDefaultValidHours;
    }

    state_ = disk;
    XTRA_LOGD("Loaded state: last_xtra=%lld interval=%us failures=%u",
              static_cast<long long>(state_.last_xtra_download_utc_sec),
              state_.download_interval_sec, state_.consecutive_failures);
    return true;
}

bool StateStore::save(const char* path, const char* tmp_path) const noexcept {
    PersistentState out = state_;
    out.magic = kStateMagic;
    out.version = kStateVersion;
    out.crc32c = compute_crc32c(&out, offsetof(PersistentState, crc32c));

    const int fd = ::open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        XTRA_LOGW("Failed to open temp state file %s (errno=%d)", tmp_path, errno);
        return false;
    }

    bool ok = write_all(fd, reinterpret_cast<const uint8_t*>(&out), sizeof(out));
    if (ok && ::fdatasync(fd) != 0) {
        ok = false;
    }
    ::close(fd);

    if (!ok) {
        ::unlink(tmp_path);
        XTRA_LOGW("Failed writing state file %s (errno=%d)", tmp_path, errno);
        return false;
    }

    if (::rename(tmp_path, path) != 0) {
        ::unlink(tmp_path);
        XTRA_LOGW("Failed renaming %s -> %s (errno=%d)", tmp_path, path, errno);
        return false;
    }

    return true;
}

bool StateStore::can_download_xtra(int64_t now_sec, bool throttle_enabled) const noexcept {
    if (now_sec < state_.next_retry_utc_sec) {
        return false;
    }
    if (!throttle_enabled) {
        return true;
    }
    if (state_.last_xtra_download_utc_sec <= 0) {
        return true;
    }
    const int64_t elapsed = now_sec - state_.last_xtra_download_utc_sec;
    if (elapsed < 0) {
        // Wall clock jumped backward; allow refresh.
        return true;
    }
    const uint32_t interval = (state_.download_interval_sec >= kMinDownloadIntervalSec)
                                  ? state_.download_interval_sec
                                  : kDefaultDownloadIntervalSec;
    return static_cast<uint64_t>(elapsed) >= interval;
}

bool StateStore::is_xtra_stale(int64_t now_sec) const noexcept {
    if (state_.last_xtra_inject_utc_sec <= 0) {
        return true;
    }
    const int64_t elapsed = now_sec - state_.last_xtra_inject_utc_sec;
    if (elapsed < 0) {
        return true;
    }
    const uint32_t interval = (state_.download_interval_sec >= kMinDownloadIntervalSec)
                                  ? state_.download_interval_sec
                                  : kDefaultDownloadIntervalSec;
    return static_cast<uint64_t>(elapsed) >= interval;
}

bool StateStore::can_fetch_ntp(int64_t now_sec) const noexcept {
    if (state_.last_ntp_inject_utc_sec <= 0) {
        return true;
    }
    const int64_t elapsed = now_sec - state_.last_ntp_inject_utc_sec;
    return elapsed < 0 || static_cast<uint64_t>(elapsed) >= kMinNtpIntervalSec;
}

uint32_t StateStore::remaining_valid_hours(int64_t now_sec) const noexcept {
    if (state_.last_xtra_inject_utc_sec <= 0 ||
        state_.xtra_data_status != static_cast<uint8_t>(XtraDataStatus::kValid)) {
        return 0;
    }
    const int64_t valid_sec = static_cast<int64_t>(state_.valid_duration_hours) * 3600LL;
    const int64_t expire_sec = state_.last_xtra_inject_utc_sec + valid_sec;
    if (now_sec >= expire_sec) {
        return 0;
    }
    return static_cast<uint32_t>((expire_sec - now_sec + 3599LL) / 3600LL);
}

XtraDataStatus StateStore::current_status(int64_t now_sec) const noexcept {
    if (state_.last_xtra_inject_utc_sec <= 0) {
        return static_cast<XtraDataStatus>(state_.xtra_data_status);
    }
    return (remaining_valid_hours(now_sec) > 0) ? XtraDataStatus::kValid
                                                : XtraDataStatus::kNotValid;
}

void StateStore::record_xtra_success(int64_t now_sec, uint32_t interval_sec,
                                     uint32_t valid_hours) noexcept {
    state_.last_xtra_download_utc_sec = now_sec;
    state_.last_xtra_inject_utc_sec = now_sec;
    state_.consecutive_failures = 0;
    state_.next_retry_utc_sec = 0;
    if (interval_sec >= kMinDownloadIntervalSec && interval_sec <= kMaxDownloadIntervalSec) {
        state_.download_interval_sec = interval_sec;
    }
    if (valid_hours > 0 && valid_hours <= 168u) {
        state_.valid_duration_hours = valid_hours;
    }
    state_.xtra_data_status = static_cast<uint8_t>(XtraDataStatus::kValid);
}

void StateStore::record_xtra_failure(int64_t now_sec) noexcept {
    if (state_.consecutive_failures < 16u) {
        ++state_.consecutive_failures;
    }
    const uint32_t shift = (state_.consecutive_failures > 6u) ? 6u : (state_.consecutive_failures - 1u);
    uint32_t backoff = kMinRetryBackoffSec << shift;
    if (backoff > kMaxRetryBackoffSec) {
        backoff = kMaxRetryBackoffSec;
    }
    state_.next_retry_utc_sec = now_sec + static_cast<int64_t>(backoff);
    if (state_.last_xtra_inject_utc_sec <= 0) {
        state_.xtra_data_status = static_cast<uint8_t>(XtraDataStatus::kNotAvail);
    }
}

void StateStore::record_ntp_success(int64_t now_sec) noexcept {
    state_.last_ntp_inject_utc_sec = now_sec;
}

}  // namespace yasvara::xtra
