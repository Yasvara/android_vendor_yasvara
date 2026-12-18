// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// AF_UNIX IPC server thread ("yasvara_ims_ipc") bridging YasvaraImsService
// (NativeImsBridge.java) to the Rust OSS IMS engine (libyasvara_ims_ffi).

#include "yasvara_ims_ipc.h"

#include "yasvara_ims_ffi.h"

#include <android/log.h>
#include <cutils/sockets.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace yasvara::ims {
namespace {

constexpr const char* kIpcTag = "YasvaraImsIpc";
constexpr int kListenBacklog = 4;
constexpr int kAcceptPollTimeoutMs = 500;

struct IpcServerState {
    std::atomic<bool> running{false};
    std::mutex clientWriteMu;
    int clientFd{-1};
    int listenFd{-1};
    YasvaraImsEngine* engine{nullptr};
    std::thread worker;
};

IpcServerState gServer;

bool writeExact(int fd, const uint8_t* data, size_t len) {
    size_t offset = 0;
    while (offset < len) {
        ssize_t n = ::send(fd, data + offset, len - offset, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        offset += static_cast<size_t>(n);
    }
    return true;
}

bool readExact(int fd, uint8_t* dst, size_t len) {
    size_t offset = 0;
    while (offset < len) {
        ssize_t n = ::recv(fd, dst + offset, len - offset, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        offset += static_cast<size_t>(n);
    }
    return true;
}

void onNativeImsEvent(
        void* user_ctx,
        int32_t slot_id,
        uint32_t event_opcode,
        uint32_t token,
        const uint8_t* payload,
        size_t payload_len) {
    auto* state = static_cast<IpcServerState*>(user_ctx);
    if (state == nullptr || payload_len > YIMS_MAX_PAYLOAD_BYTES) {
        return;
    }

    std::vector<uint8_t> frame(YIMS_HEADER_SIZE + payload_len);
    const size_t encoded = yasvara_ims_encode_frame(
            slot_id, event_opcode, token, payload, payload_len, frame.data(), frame.size());
    if (encoded == 0) {
        return;
    }

    std::lock_guard<std::mutex> lock(state->clientWriteMu);
    if (state->clientFd < 0) {
        return;
    }
    if (!writeExact(state->clientFd, frame.data(), encoded)) {
        __android_log_print(ANDROID_LOG_ERROR, kIpcTag,
                            "Failed writing EVT 0x%04x to client (errno=%d)",
                            event_opcode, errno);
    }
}

int getInitControlSocket(const char* name) {
    int fd = android_get_control_socket(name);
    if (fd >= 0) {
        return fd;
    }

    std::string envKey = "ANDROID_SOCKET_";
    envKey += name;
    const char* val = ::getenv(envKey.c_str());
    if (val == nullptr || val[0] == '\0') {
        return -1;
    }
    char* end = nullptr;
    long parsed = ::strtol(val, &end, 10);
    if (end == val || *end != '\0' || parsed < 0) {
        return -1;
    }
    return static_cast<int>(parsed);
}

int openListenSocket() {
    // Prefer init.rc-provisioned /dev/socket/yasvara_ims_ipc via
    // android_get_control_socket("yasvara_ims_ipc") / ANDROID_SOCKET_yasvara_ims_ipc.
    int fd = getInitControlSocket(YIMS_SOCKET_NAME);
    if (fd >= 0) {
        if (::listen(fd, kListenBacklog) == 0) {
            __android_log_print(ANDROID_LOG_INFO, kIpcTag,
                                "Using init control socket '/dev/socket/%s' (fd=%d)",
                                YIMS_SOCKET_NAME, fd);
            return fd;
        }
        __android_log_print(ANDROID_LOG_ERROR, kIpcTag,
                            "listen() on init control socket '%s' failed (errno=%d), falling back to abstract",
                            YIMS_SOCKET_NAME, errno);
    }

    // Fallback: bind Linux abstract Unix domain socket "\0yasvara_ims_ipc".
    fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        __android_log_print(ANDROID_LOG_ERROR, kIpcTag,
                            "socket(AF_UNIX) failed (errno=%d)", errno);
        return -1;
    }

    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    const size_t nameLen = ::strlen(YIMS_SOCKET_NAME);
    if (nameLen + 1 >= sizeof(addr.sun_path)) {
        ::close(fd);
        return -1;
    }
    addr.sun_path[0] = '\0';
    ::memcpy(addr.sun_path + 1, YIMS_SOCKET_NAME, nameLen);
    const socklen_t addrLen =
            static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1 + nameLen);

    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), addrLen) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, kIpcTag,
                            "bind(@%s) failed (errno=%d)", YIMS_SOCKET_NAME, errno);
        ::close(fd);
        return -1;
    }

    if (::listen(fd, kListenBacklog) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, kIpcTag,
                            "listen(@%s) failed (errno=%d)", YIMS_SOCKET_NAME, errno);
        ::close(fd);
        return -1;
    }

    __android_log_print(ANDROID_LOG_INFO, kIpcTag,
                        "Listening on abstract AF_UNIX socket '@%s'", YIMS_SOCKET_NAME);
    return fd;
}

void serveClient(int clientFd) {
    {
        std::lock_guard<std::mutex> lock(gServer.clientWriteMu);
        gServer.clientFd = clientFd;
    }

    __android_log_print(ANDROID_LOG_INFO, kIpcTag,
                        "YasvaraImsService client connected (fd=%d)", clientFd);

    uint8_t hdr[YIMS_HEADER_SIZE];
    std::vector<uint8_t> payload;

    while (gServer.running.load(std::memory_order_acquire)) {
        if (!readExact(clientFd, hdr, sizeof(hdr))) {
            break;
        }

        int32_t slotId = 0;
        uint32_t opcode = 0;
        uint32_t token = 0;
        uint32_t payloadLen = 0;
        if (yasvara_ims_decode_header(
                    hdr, sizeof(hdr), &slotId, &opcode, &token, &payloadLen) != YIMS_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kIpcTag,
                                "Invalid YIMS header received; closing client");
            break;
        }

        payload.resize(payloadLen);
        if (payloadLen > 0 && !readExact(clientFd, payload.data(), payloadLen)) {
            break;
        }

        const int32_t rc = yasvara_ims_engine_handle_command(
                gServer.engine,
                slotId,
                opcode,
                token,
                payload.empty() ? nullptr : payload.data(),
                payload.size());
        if (rc != YIMS_OK) {
            __android_log_print(ANDROID_LOG_DEBUG, kIpcTag,
                                "Command slot=%d opcode=0x%04x token=%u returned rc=%d",
                                slotId, opcode, token, rc);
        }
    }

    {
        std::lock_guard<std::mutex> lock(gServer.clientWriteMu);
        if (gServer.clientFd == clientFd) {
            gServer.clientFd = -1;
        }
    }
    ::close(clientFd);
    __android_log_print(ANDROID_LOG_INFO, kIpcTag, "YasvaraImsService client disconnected");
}

void serverLoop() {
    gServer.engine = yasvara_ims_engine_create();
    if (gServer.engine == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kIpcTag, "Failed to create YasvaraImsEngine");
        gServer.running.store(false, std::memory_order_release);
        return;
    }
    yasvara_ims_engine_set_event_callback(gServer.engine, onNativeImsEvent, &gServer);

    gServer.listenFd = openListenSocket();
    if (gServer.listenFd < 0) {
        yasvara_ims_engine_destroy(gServer.engine);
        gServer.engine = nullptr;
        gServer.running.store(false, std::memory_order_release);
        return;
    }

    while (gServer.running.load(std::memory_order_acquire)) {
        struct pollfd pfd {};
        pfd.fd = gServer.listenFd;
        pfd.events = POLLIN;
        int ready = ::poll(&pfd, 1, kAcceptPollTimeoutMs);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            __android_log_print(ANDROID_LOG_ERROR, kIpcTag, "poll() failed (errno=%d)", errno);
            break;
        }
        if (ready == 0 || (pfd.revents & POLLIN) == 0) {
            continue;
        }

        int clientFd = ::accept4(gServer.listenFd, nullptr, nullptr, SOCK_CLOEXEC);
        if (clientFd < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            __android_log_print(ANDROID_LOG_ERROR, kIpcTag, "accept4() failed (errno=%d)", errno);
            continue;
        }

        serveClient(clientFd);
    }

    if (gServer.listenFd >= 0) {
        ::close(gServer.listenFd);
        gServer.listenFd = -1;
    }
    if (gServer.engine != nullptr) {
        yasvara_ims_engine_destroy(gServer.engine);
        gServer.engine = nullptr;
    }
}

}  // namespace

void startImsIpcServer() {
    bool expected = false;
    if (!gServer.running.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }
    gServer.worker = std::thread(serverLoop);
}

void stopImsIpcServer() {
    if (!gServer.running.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(gServer.clientWriteMu);
        if (gServer.clientFd >= 0) {
            ::shutdown(gServer.clientFd, SHUT_RDWR);
        }
    }
    if (gServer.worker.joinable()) {
        gServer.worker.join();
    }
}

}  // namespace yasvara::ims
