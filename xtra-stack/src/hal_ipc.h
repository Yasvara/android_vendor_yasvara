// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "xtra_common.h"

#include <cstdint>
#include <string>

namespace yasvara::xtra {

struct HalIpcEvents {
    bool hal_restarted = false;
    bool status_updated = false;
    bool xtra_status_requested = false;
};

// Non-blocking AF_UNIX SOCK_DGRAM observer between socket_xtra and socket_hal.
class HalIpc {
  public:
    HalIpc() noexcept = default;
    ~HalIpc() noexcept;

    HalIpc(const HalIpc&) = delete;
    HalIpc& operator=(const HalIpc&) = delete;

    bool init(const char* local_path = kSocketXtraPath,
              const char* hal_path = kSocketHalPath) noexcept;
    void close_socket() noexcept;

    [[nodiscard]] int fd() const noexcept { return sock_fd_; }
    [[nodiscard]] const SystemStatus& status() const noexcept { return status_; }

    // Sends "requestStatus <updated>" to socket_hal.
    bool send_request_status(bool xtra_status_updated = false) noexcept;

    // Sends "xtraStatusUpdate <enabled> <dataStatus> <validHours>" to socket_hal.
    bool send_xtra_status_update(bool enabled, XtraDataStatus data_status,
                                 uint32_t valid_hours,
                                 const char* server_url = nullptr) noexcept;

    // Drains all pending datagrams from socket_xtra without blocking.
    HalIpcEvents handle_readable() noexcept;

  private:
    bool send_datagram(const char* data, size_t len) noexcept;
    void parse_message(const char* data, size_t len, HalIpcEvents& events) noexcept;
    void parse_connections_lines(const char* ptr, const char* end, bool from_respond_status) noexcept;
    void update_preferred_net_handle() noexcept;

    int sock_fd_ = -1;
    std::string local_path_;
    std::string hal_path_;
    SystemStatus status_{};
};

}  // namespace yasvara::xtra
