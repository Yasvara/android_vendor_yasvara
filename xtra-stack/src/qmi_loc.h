// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "xtra_common.h"

#include <cstdint>
#include <vector>

namespace yasvara::xtra {

struct QmiLocEvents {
    bool service_online = false;
    bool ssr_offline = false;
    bool inject_time_requested = false;
    bool inject_orbits_requested = false;
    bool orbits_inject_done = false;
    bool orbits_inject_ok = false;
};

// Direct AF_QIPCRTR (QRTR) QMI_LOC v02 client (service_id = 0x10).
class QmiLocClient {
  public:
    QmiLocClient() noexcept = default;
    ~QmiLocClient() noexcept;

    QmiLocClient(const QmiLocClient&) = delete;
    QmiLocClient& operator=(const QmiLocClient&) = delete;

    bool init() noexcept;
    void close_socket() noexcept;

    [[nodiscard]] int fd() const noexcept { return sock_fd_; }
    [[nodiscard]] bool is_connected() const noexcept { return connected_; }
    [[nodiscard]] bool is_registered() const noexcept { return connected_ && events_registered_; }
    [[nodiscard]] bool is_injecting_orbits() const noexcept { return orbit_tx_.active; }

    // Re-issues QRTR_TYPE_NEW_LOOKUP for QMI_LOC (0x10).
    bool send_service_lookup() noexcept;

    // Sends QMI_LOC_INJECT_UTC_TIME_REQ_V02 (0x0038).
    bool inject_utc_time(uint64_t utc_ms, uint32_t unc_ms) noexcept;

    // Starts non-blocking 1024-byte chunked QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_REQ_V02 (0x0034).
    bool start_orbits_injection(std::vector<uint8_t> payload) noexcept;

    // Checks if an in-flight chunked injection timed out.
    bool check_injection_timeout(int64_t now_mono_ms_val) noexcept;

    // Drains all pending QRTR control and QMI_LOC packets without blocking.
    QmiLocEvents handle_readable() noexcept;

  private:
    struct OrbitTxState {
        bool active = false;
        std::vector<uint8_t> payload;
        uint16_t total_parts = 0;
        uint16_t current_part = 0;  // 1-based
        int64_t last_chunk_mono_ms = 0;

        void reset() noexcept {
            active = false;
            payload.clear();
            total_parts = 0;
            current_part = 0;
            last_chunk_mono_ms = 0;
        }
    };

    bool send_reg_events() noexcept;
    bool send_next_orbit_chunk() noexcept;
    bool send_qmi_request(uint16_t msg_id, const uint8_t* tlv_data, size_t tlv_len) noexcept;
    void handle_ctrl_pkt(const uint8_t* buf, size_t len, QmiLocEvents& events) noexcept;
    void handle_qmi_pkt(const uint8_t* buf, size_t len, QmiLocEvents& events) noexcept;
    void handle_disconnect(QmiLocEvents& events) noexcept;

    int sock_fd_ = -1;
    uint32_t local_node_ = 0;
    uint32_t local_port_ = 0;
    uint32_t service_node_ = 0;
    uint32_t service_port_ = 0;
    bool connected_ = false;
    bool events_registered_ = false;
    uint16_t next_txn_id_ = 1;
    OrbitTxState orbit_tx_{};
};

}  // namespace yasvara::xtra
