// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "xtra_common.h"

#include <cstdint>
#include <string>
#include <vector>

namespace yasvara::xtra {

struct SntpResult {
    bool ok = false;
    uint64_t utc_ms = 0;
    uint32_t uncertainty_ms = 0;
};

struct XtraFetchResult {
    bool ok = false;
    std::vector<uint8_t> payload;
    uint32_t download_interval_sec = 0;  // Parsed from x-amz-meta-xtra-di (hours -> sec)
    std::string server_url;
};

// Queries SNTPv4 UDP/123 servers in priority order.
SntpResult fetch_sntp_time(const Config& cfg, net_handle_t net_handle) noexcept;

// Downloads an XTRA3 binary over HTTPS/1.1 using BoringSSL with CA auto-fallback.
XtraFetchResult fetch_xtra3_payload(const Config& cfg, net_handle_t net_handle) noexcept;

}  // namespace yasvara::xtra
