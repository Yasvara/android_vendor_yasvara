// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "xtra_common.h"

#include <cstddef>
#include <cstdint>

namespace yasvara::xtra {

struct __attribute__((packed)) PersistentState {
    uint32_t magic;
    uint16_t version;
    uint8_t xtra_data_status;
    uint8_t reserved0;
    int64_t last_xtra_download_utc_sec;
    int64_t last_xtra_inject_utc_sec;
    int64_t last_ntp_inject_utc_sec;
    int64_t next_retry_utc_sec;
    uint32_t download_interval_sec;
    uint32_t valid_duration_hours;
    uint32_t consecutive_failures;
    uint32_t crc32c;
};

static_assert(sizeof(PersistentState) == 56, "PersistentState ABI size check");

// Computes IEEE Castagnoli CRC32C using ARM64 hardware __crc32cd when available.
uint32_t compute_crc32c(const void* data, size_t len) noexcept;

// Parses /vendor/etc/gps.conf and populates Config with safe defaults.
bool load_gps_conf(const char* path, Config& out_cfg) noexcept;

// Manages persistent rate-limit and XTRA validity state in state.bin.
class StateStore {
  public:
    StateStore() noexcept;

    bool load(const char* path = kStateFilePath) noexcept;
    bool save(const char* path = kStateFilePath, const char* tmp_path = kStateTmpPath) const noexcept;

    [[nodiscard]] const PersistentState& data() const noexcept { return state_; }
    [[nodiscard]] PersistentState& mutable_data() noexcept { return state_; }

    [[nodiscard]] bool can_download_xtra(int64_t now_sec, bool throttle_enabled) const noexcept;
    [[nodiscard]] bool is_xtra_stale(int64_t now_sec) const noexcept;
    [[nodiscard]] bool can_fetch_ntp(int64_t now_sec) const noexcept;
    [[nodiscard]] uint32_t remaining_valid_hours(int64_t now_sec) const noexcept;
    [[nodiscard]] XtraDataStatus current_status(int64_t now_sec) const noexcept;

    void record_xtra_success(int64_t now_sec, uint32_t interval_sec,
                             uint32_t valid_hours) noexcept;
    void record_xtra_failure(int64_t now_sec) noexcept;
    void record_ntp_success(int64_t now_sec) noexcept;

  private:
    void reset_defaults() noexcept;

    PersistentState state_{};
};

}  // namespace yasvara::xtra
