//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

#define LOG_TAG "qrtr-lookup"

#include "qrtr_proto.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <log/log.h>
#include <sys/socket.h>
#include <sys/time.h>

namespace yasvara::qrtr {

namespace {

[[nodiscard]] const char* service_name(uint32_t service) noexcept {
    switch (service) {
        case 0: return "Control service";
        case 1: return "Wireless Data Service";
        case 2: return "Device Management Service";
        case 3: return "Network Access Service";
        case 4: return "Quality Of Service service";
        case 5: return "Wireless Messaging Service";
        case 6: return "Position Determination Service";
        case 7: return "Authentication service";
        case 8: return "AT service";
        case 9: return "Voice service";
        case 10: return "Card Application Toolkit service (v2)";
        case 11: return "User Identity Module service";
        case 12: return "Phonebook Management service";
        case 13: return "QCHAT service";
        case 14: return "Remote file system access service";
        case 15: return "Test service";
        case 16: return "Location service (~ PDS v2)";
        case 17: return "Specific absorption rate service";
        case 18: return "IMS settings service";
        case 19: return "Analog to digital converter driver service";
        case 20: return "Core sound driver service";
        case 21: return "Modem embedded file system service";
        case 22: return "Time service";
        case 23: return "Thermal sensors service";
        case 24: return "Thermal mitigation device service";
        case 25: return "Service access proxy service";
        case 26: return "Wireless data administrative service";
        case 29: return "Data system determination service";
        case 30: return "IMS presence service";
        case 31: return "QTI mobile access point service";
        case 32: return "IMS videotelephony service";
        case 33: return "Subsystem control service";
        case 34: return "Coexistence service";
        case 36: return "Persistent device configuration service";
        case 38: return "Simultaneous transmit service";
        case 41: return "RF radiated performance enhancement service";
        case 42: return "Data filter service";
        case 47: return "Data Port Mapper";
        case 49: return "IPA control service";
        case 64: return "Service registry locator service";
        case 66: return "Service registry notification service";
        case 69: return "ATH10k WLAN firmware service";
        case 75: return "Subsystem Request";
        case 76: return "DIAG service";
        case 224: return "Card Application Toolkit service (v1)";
        case 225: return "Remote Management Service";
        case 226: return "Open Mobile Alliance device management service";
        case 4096: return "TFTP";
        case 4097: return "DIAG service";
        default: return "<unk>";
    }
}

[[nodiscard]] bool parse_u32(const char* s, uint32_t& out) noexcept {
    char* end = nullptr;
    errno = 0;
    unsigned long v = std::strtoul(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || v > 0xFFFFFFFFUL) {
        return false;
    }
    out = static_cast<uint32_t>(v);
    return true;
}

}  // namespace

}  // namespace yasvara::qrtr

int main(int argc, char** argv) {
    uint32_t filter_service = 0;
    uint32_t filter_instance = 0;

    if (argc >= 2 && !yasvara::qrtr::parse_u32(argv[1], filter_service)) {
        std::fprintf(stderr, "Usage: %s [service [instance]]\n", argv[0]);
        return 1;
    }
    if (argc >= 3 && !yasvara::qrtr::parse_u32(argv[2], filter_instance)) {
        std::fprintf(stderr, "Usage: %s [service [instance]]\n", argv[0]);
        return 1;
    }

    yasvara::qrtr::ScopedFd sock(::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (!sock.valid()) {
        ALOGE("socket(AF_QIPCRTR) failed: %s", std::strerror(errno));
        return 1;
    }

    timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    if (::setsockopt(sock.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        ALOGW("setsockopt(SO_RCVTIMEO) failed: %s", std::strerror(errno));
    }

    sockaddr_qrtr local{};
    socklen_t sl = sizeof(local);
    if (::getsockname(sock.get(), reinterpret_cast<sockaddr*>(&local), &sl) < 0) {
        ALOGE("getsockname() failed: %s", std::strerror(errno));
        return 1;
    }

    qrtr_ctrl_pkt req = yasvara::qrtr::make_server_pkt(
            QRTR_TYPE_NEW_LOOKUP, filter_service, filter_instance, 0, 0);
    sockaddr_qrtr ctrl = yasvara::qrtr::make_addr(local.sq_node, QRTR_PORT_CTRL);

    if (::sendto(sock.get(), &req, sizeof(req), 0, reinterpret_cast<const sockaddr*>(&ctrl),
                 sizeof(ctrl)) < 0) {
        ALOGE("sendto() failed: %s", std::strerror(errno));
        return 1;
    }

    std::printf("  Service Version Instance Node  Port\n");

    qrtr_ctrl_pkt resp{};
    for (;;) {
        ssize_t len = ::recv(sock.get(), &resp, sizeof(resp), 0);
        if (len < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            ALOGE("recv() failed: %s", std::strerror(errno));
            return 1;
        }
        if (static_cast<size_t>(len) < sizeof(resp.cmd) + sizeof(resp.server)) {
            continue;
        }
        if (yasvara::qrtr::from_le32(resp.cmd) != QRTR_TYPE_NEW_SERVER) {
            continue;
        }

        const uint32_t service = yasvara::qrtr::from_le32(resp.server.service);
        const uint32_t instance = yasvara::qrtr::from_le32(resp.server.instance);
        const uint32_t node = yasvara::qrtr::from_le32(resp.server.node);
        const uint32_t port = yasvara::qrtr::from_le32(resp.server.port);

        if (service == 0 && instance == 0 && node == 0 && port == 0) {
            break;
        }

        const uint32_t version = instance & 0xFFu;
        const uint32_t inst = instance >> 8;
        std::printf("%9u %7u %8u %4u %5u %s\n", service, version, inst, node, port,
                    yasvara::qrtr::service_name(service));
    }

    return 0;
}
