//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

#define LOG_TAG "qrtr-cfg"

#include "qrtr_proto.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <log/log.h>
#include <sys/socket.h>

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "Usage: %s <node-id>\n", argv[0]);
        return 1;
    }

    char* end = nullptr;
    errno = 0;
    unsigned long val = std::strtoul(argv[1], &end, 0);
    if (errno != 0 || end == argv[1] || *end != '\0' || val > 0xFFFFFFFFUL) {
        std::fprintf(stderr, "%s: invalid node id '%s'\n", argv[0], argv[1]);
        return 1;
    }

    // Verify AF_QIPCRTR address family is available in the kernel.
    yasvara::qrtr::ScopedFd probe(::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (!probe.valid()) {
        ALOGE("failed to create AF_QIPCRTR socket: %s", std::strerror(errno));
        std::fprintf(stderr, "%s: failed to create AF_QIPCRTR socket: %s\n", argv[0],
                     std::strerror(errno));
        return 1;
    }

    const uint32_t node_id = static_cast<uint32_t>(val);
    if (yasvara::qrtr::configure_node_id(node_id) < 0) {
        ALOGE("failed to configure node id %u: %s", node_id, std::strerror(errno));
        std::fprintf(stderr, "%s: failed to configure node id: %s\n", argv[0],
                     std::strerror(errno));
        return 1;
    }

    return 0;
}
