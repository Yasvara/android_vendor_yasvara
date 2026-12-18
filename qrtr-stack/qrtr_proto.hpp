//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

#pragma once

#include <cerrno>
#include <cstdint>
#include <cstring>

#include <linux/netlink.h>
#include <linux/qrtr.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

#ifndef QRTR_NODE_BCAST
#define QRTR_NODE_BCAST 0xffffffffu
#endif

#ifndef QRTR_PORT_CTRL
#define QRTR_PORT_CTRL 0xfffffffeu
#endif

namespace yasvara::qrtr {

[[nodiscard]] constexpr uint32_t to_le32(uint32_t v) noexcept {
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return __builtin_bswap32(v);
#else
    return v;
#endif
}

[[nodiscard]] constexpr uint32_t from_le32(uint32_t v) noexcept {
    return to_le32(v);
}

[[nodiscard]] inline sockaddr_qrtr make_addr(uint32_t node, uint32_t port) noexcept {
    sockaddr_qrtr sq{};
    sq.sq_family = AF_QIPCRTR;
    sq.sq_node = node;
    sq.sq_port = port;
    return sq;
}

[[nodiscard]] inline qrtr_ctrl_pkt make_ctrl_pkt(uint32_t cmd) noexcept {
    qrtr_ctrl_pkt pkt{};
    pkt.cmd = to_le32(cmd);
    return pkt;
}

[[nodiscard]] inline qrtr_ctrl_pkt make_server_pkt(
        uint32_t cmd, uint32_t service, uint32_t instance, uint32_t node, uint32_t port) noexcept {
    qrtr_ctrl_pkt pkt{};
    pkt.cmd = to_le32(cmd);
    pkt.server.service = to_le32(service);
    pkt.server.instance = to_le32(instance);
    pkt.server.node = to_le32(node);
    pkt.server.port = to_le32(port);
    return pkt;
}

[[nodiscard]] inline qrtr_ctrl_pkt make_client_pkt(
        uint32_t cmd, uint32_t node, uint32_t port) noexcept {
    qrtr_ctrl_pkt pkt{};
    pkt.cmd = to_le32(cmd);
    pkt.client.node = to_le32(node);
    pkt.client.port = to_le32(port);
    return pkt;
}

struct ScopedFd {
    int fd = -1;

    ScopedFd() noexcept = default;
    explicit ScopedFd(int f) noexcept : fd(f) {}
    ~ScopedFd() noexcept {
        if (fd >= 0) {
            ::close(fd);
        }
    }

    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    ScopedFd(ScopedFd&& other) noexcept : fd(other.fd) { other.fd = -1; }
    ScopedFd& operator=(ScopedFd&& other) noexcept {
        if (this != &other) {
            if (fd >= 0) {
                ::close(fd);
            }
            fd = other.fd;
            other.fd = -1;
        }
        return *this;
    }

    [[nodiscard]] int get() const noexcept { return fd; }
    [[nodiscard]] bool valid() const noexcept { return fd >= 0; }
};

// Configure local QRTR node ID via RTNETLINK RTM_NEWADDR (net/qrtr/qrtr.c).
// Returns 0 on success, -1 on failure with errno set.
[[nodiscard]] inline int configure_node_id(uint32_t node_id) noexcept {
    ScopedFd nl_fd(::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
    if (!nl_fd.valid()) {
        return -1;
    }

    struct {
        nlmsghdr nh;
        ifaddrmsg ifa;
    } req{};

    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(ifaddrmsg));
    req.nh.nlmsg_type = RTM_NEWADDR;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.nh.nlmsg_seq = 1;
    req.nh.nlmsg_pid = 0;

    req.ifa.ifa_family = AF_QIPCRTR;
    req.ifa.ifa_index = node_id;

    sockaddr_nl dst{};
    dst.nl_family = AF_NETLINK;

    ssize_t sent = ::sendto(nl_fd.get(), &req, req.nh.nlmsg_len, 0,
                            reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    if (sent < 0 || static_cast<size_t>(sent) != req.nh.nlmsg_len) {
        return -1;
    }

    alignas(4) uint8_t resp_buf[4096];
    ssize_t len = ::recvfrom(nl_fd.get(), resp_buf, sizeof(resp_buf), 0, nullptr, nullptr);
    if (len < 0) {
        return -1;
    }

    int rem = static_cast<int>(len);
    for (const auto* nh = reinterpret_cast<const nlmsghdr*>(resp_buf);
         NLMSG_OK(nh, static_cast<unsigned int>(rem));
         nh = NLMSG_NEXT(nh, rem)) {
        if (nh->nlmsg_type == NLMSG_ERROR) {
            const auto* err = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(nh));
            if (err->error == 0) {
                return 0;
            }
            errno = -err->error;
            return -1;
        }
    }

    errno = EPROTO;
    return -1;
}

}  // namespace yasvara::qrtr
