#include "qdcmss_socket.h"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__ANDROID__)
#include <android/log.h>
#include <cutils/sockets.h>
#endif

namespace {

using qdcmss::CommandId;
using qdcmss::ComputePayloadChecksum;
using qdcmss::CopyPayloadAndChecksum;
using qdcmss::CopySanitizeAscii;
#if defined(__ANDROID__)
using qdcmss::kControlSocketName;
#endif
using qdcmss::kDefaultSocketPath;
using qdcmss::kHeaderSize;
using qdcmss::kListenBacklog;
using qdcmss::kLogTag;
using qdcmss::kMaxClients;
using qdcmss::kMaxPacketSize;
using qdcmss::kMaxPayloadSize;
using qdcmss::kProtocolVersion;
using qdcmss::kRequestMagic;
using qdcmss::kResponseMagic;
using qdcmss::PacketHeader;
using qdcmss::ResponseHeader;
using qdcmss::StatusCode;
using qdcmss::UniqueFd;

volatile std::sig_atomic_t g_shutdown_requested = 0;
int g_signal_pipe_write_fd = -1;

#if defined(__ANDROID__)
#define LOG_INFO(...) __android_log_print(ANDROID_LOG_INFO, kLogTag, __VA_ARGS__)
#define LOG_WARN(...) __android_log_print(ANDROID_LOG_WARN, kLogTag, __VA_ARGS__)
#define LOG_ERR(...) __android_log_print(ANDROID_LOG_ERROR, kLogTag, __VA_ARGS__)
#else
#define LOG_INFO(fmt, ...) std::fprintf(stderr, "[I/%s] " fmt "\n", kLogTag, ##__VA_ARGS__)
#define LOG_WARN(fmt, ...) std::fprintf(stderr, "[W/%s] " fmt "\n", kLogTag, ##__VA_ARGS__)
#define LOG_ERR(fmt, ...) std::fprintf(stderr, "[E/%s] " fmt "\n", kLogTag, ##__VA_ARGS__)
#endif

void SignalHandler(int /*signum*/) noexcept {
    const int saved_errno = errno;
    g_shutdown_requested = 1;
    if (g_signal_pipe_write_fd >= 0) {
        const uint8_t wake = 1u;
        const ssize_t rc = ::write(g_signal_pipe_write_fd, &wake, sizeof(wake));
        (void)rc;
    }
    errno = saved_errno;
}

#if defined(__ANDROID__) || !defined(__linux__)
bool SetNonBlockingCloExec(int fd) noexcept {
    const int fd_flags = ::fcntl(fd, F_GETFD, 0);
    if (fd_flags < 0 || ::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0) {
        return false;
    }
    const int fl_flags = ::fcntl(fd, F_GETFL, 0);
    if (fl_flags < 0 || ::fcntl(fd, F_SETFL, fl_flags | O_NONBLOCK) < 0) {
        return false;
    }
    return true;
}
#endif

bool InstallSignalHandlers(UniqueFd* pipe_read, UniqueFd* pipe_write) noexcept {
    int fds[2] = {-1, -1};
    if (::pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) {
        LOG_ERR("pipe2() failed: %s", std::strerror(errno));
        return false;
    }
    pipe_read->reset(fds[0]);
    pipe_write->reset(fds[1]);
    g_signal_pipe_write_fd = pipe_write->get();

    struct sigaction sa {};
    sa.sa_handler = SignalHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (::sigaction(SIGTERM, &sa, nullptr) != 0 ||
        ::sigaction(SIGINT, &sa, nullptr) != 0) {
        LOG_ERR("sigaction() failed: %s", std::strerror(errno));
        g_signal_pipe_write_fd = -1;
        return false;
    }

    struct sigaction ignore_sa {};
    ignore_sa.sa_handler = SIG_IGN;
    sigemptyset(&ignore_sa.sa_mask);
    ignore_sa.sa_flags = 0;
    if (::sigaction(SIGPIPE, &ignore_sa, nullptr) != 0) {
        LOG_WARN("Failed to ignore SIGPIPE: %s", std::strerror(errno));
    }

    return true;
}

bool OpenListenSocket(const char* custom_path,
                      UniqueFd* out_fd,
                      bool* out_created_path,
                      const char** out_bound_path) noexcept {
    *out_created_path = false;
    *out_bound_path = nullptr;

#if defined(__ANDROID__)
    if (custom_path == nullptr) {
        const int ctrl_fd = android_get_control_socket(kControlSocketName);
        if (ctrl_fd >= 0) {
            UniqueFd fd(ctrl_fd);
            if (!SetNonBlockingCloExec(fd.get())) {
                LOG_ERR("Unable to configure control socket flags: %s", std::strerror(errno));
                return false;
            }
            if (::listen(fd.get(), kListenBacklog) != 0) {
                LOG_ERR("Unable to listen on handle %d for socket %s: %s",
                        fd.get(), kControlSocketName, std::strerror(errno));
                return false;
            }
            *out_fd = static_cast<UniqueFd&&>(fd);
            LOG_INFO("Listening on init control socket '%s' (fd=%d)",
                     kControlSocketName, out_fd->get());
            return true;
        }
        LOG_WARN("android_get_control_socket('%s') returned %d, falling back to UNIX path",
                 kControlSocketName, ctrl_fd);
    }
#endif

    const char* path = (custom_path != nullptr) ? custom_path : kDefaultSocketPath;
    const size_t path_len = std::strlen(path);
    if (path_len == 0u || path_len >= sizeof(sockaddr_un::sun_path)) {
        LOG_ERR("Socket path invalid or too long: %s", path);
        return false;
    }

    UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        LOG_ERR("Unable to open socket %s: %s", path, std::strerror(errno));
        return false;
    }

    ::unlink(path);

    sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path, path_len + 1u);

    if (::bind(fd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        LOG_ERR("Unable to bind socket %s: %s", path, std::strerror(errno));
        return false;
    }

    if (::listen(fd.get(), kListenBacklog) != 0) {
        LOG_ERR("Unable to listen on handle %d for socket %s: %s",
                fd.get(), path, std::strerror(errno));
        ::unlink(path);
        return false;
    }

    *out_fd = static_cast<UniqueFd&&>(fd);
    *out_created_path = true;
    *out_bound_path = path;
    LOG_INFO("Listening on UNIX socket '%s' (fd=%d)", path, out_fd->get());
    return true;
}

bool EpollMod(int epoll_fd, int fd, uint32_t events) noexcept {
    epoll_event ev {};
    ev.events = events;
    ev.data.fd = fd;
    return ::epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev) == 0;
}

bool EpollAdd(int epoll_fd, int fd, uint32_t events) noexcept {
    epoll_event ev {};
    ev.events = events;
    ev.data.fd = fd;
    return ::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev) == 0;
}

void EpollDel(int epoll_fd, int fd) noexcept {
    if (epoll_fd >= 0 && fd >= 0) {
        ::epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
    }
}

struct ClientSlot {
    UniqueFd fd;
    std::array<uint8_t, kMaxPacketSize> rx_buf {};
    size_t rx_len = 0u;
    std::array<uint8_t, kMaxPacketSize> tx_buf {};
    size_t tx_len = 0u;
    size_t tx_off = 0u;

    void reset() noexcept {
        fd.reset();
        rx_len = 0u;
        tx_len = 0u;
        tx_off = 0u;
    }

    bool active() const noexcept { return fd.valid(); }
};

void BuildResponse(ClientSlot* slot,
                   StatusCode status,
                   const uint8_t* payload,
                   uint32_t payload_len) noexcept {
    if (payload_len > kMaxPayloadSize) {
        payload_len = 0u;
        payload = nullptr;
        status = StatusCode::kErrBadLength;
    }

    uint32_t checksum = 0u;
    if (payload_len > 0u && payload != nullptr) {
        checksum = CopyPayloadAndChecksum(slot->tx_buf.data() + kHeaderSize, payload, payload_len);
    }

    ResponseHeader resp {};
    resp.magic = kResponseMagic;
    resp.version = kProtocolVersion;
    resp.status = static_cast<int16_t>(status);
    resp.payload_len = payload_len;
    resp.checksum = checksum;

    std::memcpy(slot->tx_buf.data(), &resp, kHeaderSize);
    slot->tx_len = kHeaderSize + static_cast<size_t>(payload_len);
    slot->tx_off = 0u;
}

void DispatchCommand(ClientSlot* slot,
                     const PacketHeader& hdr,
                     const uint8_t* payload) noexcept {
    const auto cmd = static_cast<CommandId>(hdr.command);

    switch (cmd) {
        case CommandId::kPing: {
            std::array<uint8_t, kMaxPayloadSize> sanitized {};
            if (hdr.payload_len > 0u) {
                CopySanitizeAscii(sanitized.data(), payload, hdr.payload_len);
            }
            BuildResponse(slot, StatusCode::kOk, sanitized.data(), hdr.payload_len);
            return;
        }

        case CommandId::kGetGlobalColorBalanceRange:
        case CommandId::kGetGlobalMemColorConfig:
        case CommandId::kGetGlobalMemColorConfigOffset:
        case CommandId::kGetGlobalMemColorProtection:
        case CommandId::kGetGlobalMemColorRange:
        case CommandId::kSetGlobalColorBalance:
        case CommandId::kSetGlobalColorBalanceConfig:
        case CommandId::kSetGlobalColorFillPatternConfig:
        case CommandId::kSetGlobalMemColorConfig:
        case CommandId::kSetGlobalMemColorConfigOffset:
        case CommandId::kSetGlobalMemColorProtection:
        case CommandId::kSetGlobalMemColorRange:
        case CommandId::kStartSaveMode:
        case CommandId::kStopSaveMode:
        case CommandId::kSaveQdcmMode: {
            std::array<uint8_t, kMaxPayloadSize> scratch {};
            if (hdr.payload_len > 0u) {
                (void)CopyPayloadAndChecksum(scratch.data(), payload, hdr.payload_len);
            }
            LOG_WARN("Command 0x%04x dispatched (clean-room backend stub, len=%u)",
                     static_cast<unsigned>(hdr.command),
                     static_cast<unsigned>(hdr.payload_len));
            BuildResponse(slot, StatusCode::kErrNotSupported, nullptr, 0u);
            return;
        }

        default:
            LOG_WARN("Unknown command 0x%04x", static_cast<unsigned>(hdr.command));
            BuildResponse(slot, StatusCode::kErrUnknownCommand, nullptr, 0u);
            return;
    }
}

void CloseClient(int epoll_fd, ClientSlot* slot) noexcept {
    if (slot->active()) {
        EpollDel(epoll_fd, slot->fd.get());
        slot->reset();
    }
}

bool HandleClientRead(int epoll_fd, ClientSlot* slot) noexcept {
    while (slot->rx_len < slot->rx_buf.size()) {
        const ssize_t n = ::recv(slot->fd.get(),
                                 slot->rx_buf.data() + slot->rx_len,
                                 slot->rx_buf.size() - slot->rx_len,
                                 MSG_DONTWAIT);
        if (n > 0) {
            slot->rx_len += static_cast<size_t>(n);
        } else if (n == 0) {
            return false;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            LOG_WARN("recv() failed on fd=%d: %s", slot->fd.get(), std::strerror(errno));
            return false;
        }
    }

    if (slot->rx_len < kHeaderSize || slot->tx_len > 0u) {
        return true;
    }

    PacketHeader hdr {};
    std::memcpy(&hdr, slot->rx_buf.data(), kHeaderSize);

    if (hdr.magic != kRequestMagic) {
        BuildResponse(slot, StatusCode::kErrBadMagic, nullptr, 0u);
    } else if (hdr.version != kProtocolVersion) {
        BuildResponse(slot, StatusCode::kErrBadVersion, nullptr, 0u);
    } else if (hdr.payload_len > kMaxPayloadSize) {
        BuildResponse(slot, StatusCode::kErrBadLength, nullptr, 0u);
    } else {
        const size_t full_len = kHeaderSize + static_cast<size_t>(hdr.payload_len);
        if (slot->rx_len < full_len) {
            return true;
        }

        const uint8_t* payload = slot->rx_buf.data() + kHeaderSize;
        const uint32_t expected_crc = ComputePayloadChecksum(payload, hdr.payload_len);
        if (expected_crc != hdr.checksum) {
            BuildResponse(slot, StatusCode::kErrBadChecksum, nullptr, 0u);
        } else {
            DispatchCommand(slot, hdr, payload);
        }

        const size_t remaining = slot->rx_len - full_len;
        if (remaining > 0u) {
            std::memmove(slot->rx_buf.data(), slot->rx_buf.data() + full_len, remaining);
        }
        slot->rx_len = remaining;
        return EpollMod(epoll_fd, slot->fd.get(), EPOLLIN | EPOLLOUT | EPOLLRDHUP);
    }

    slot->rx_len = 0u;
    return EpollMod(epoll_fd, slot->fd.get(), EPOLLIN | EPOLLOUT | EPOLLRDHUP);
}

bool HandleClientWrite(int epoll_fd, ClientSlot* slot) noexcept {
    while (slot->tx_off < slot->tx_len) {
        const ssize_t n = ::send(slot->fd.get(),
                                 slot->tx_buf.data() + slot->tx_off,
                                 slot->tx_len - slot->tx_off,
                                 MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            slot->tx_off += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return true;
        } else {
            LOG_WARN("Unable to write data to socket fd=%d: %s",
                     slot->fd.get(), std::strerror(errno));
            return false;
        }
    }

    slot->tx_len = 0u;
    slot->tx_off = 0u;
    return EpollMod(epoll_fd, slot->fd.get(), EPOLLIN | EPOLLRDHUP);
}

ClientSlot* FindSlotByFd(std::array<ClientSlot, kMaxClients>& clients, int fd) noexcept {
    for (ClientSlot& slot : clients) {
        if (slot.active() && slot.fd.get() == fd) {
            return &slot;
        }
    }
    return nullptr;
}

ClientSlot* FindFreeSlot(std::array<ClientSlot, kMaxClients>& clients) noexcept {
    for (ClientSlot& slot : clients) {
        if (!slot.active()) {
            return &slot;
        }
    }
    return nullptr;
}

void AcceptPendingClients(int epoll_fd,
                          int listen_fd,
                          std::array<ClientSlot, kMaxClients>& clients) noexcept {
    while (true) {
#if defined(__linux__)
        const int raw_fd = ::accept4(listen_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
#else
        const int raw_fd = ::accept(listen_fd, nullptr, nullptr);
#endif
        if (raw_fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
            if (errno == EINTR) {
                continue;
            }
            LOG_ERR("accept() failed: %s", std::strerror(errno));
            return;
        }

        UniqueFd client_fd(raw_fd);
#if !defined(__linux__)
        if (!SetNonBlockingCloExec(client_fd.get())) {
            LOG_WARN("Failed to set non-blocking flags on client fd");
            continue;
        }
#endif

        ClientSlot* slot = FindFreeSlot(clients);
        if (slot == nullptr) {
            LOG_WARN("Max clients (%zu) reached, rejecting connection", kMaxClients);
            continue;
        }

        if (!EpollAdd(epoll_fd, client_fd.get(), EPOLLIN | EPOLLRDHUP)) {
            LOG_ERR("epoll_ctl ADD client fd=%d failed: %s",
                    client_fd.get(), std::strerror(errno));
            continue;
        }

        slot->reset();
        slot->fd = static_cast<UniqueFd&&>(client_fd);
    }
}

void DrainSignalPipe(int pipe_read_fd) noexcept {
    uint8_t buf[16];
    while (::read(pipe_read_fd, buf, sizeof(buf)) > 0) {
    }
}

}  // namespace

int main(int argc, char** argv) {
    const char* custom_socket_path = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--socket") == 0 && (i + 1) < argc) {
            custom_socket_path = argv[++i];
        } else {
            LOG_ERR("Usage: %s [--socket <unix_socket_path>]", argv[0]);
            return EXIT_FAILURE;
        }
    }

    UniqueFd sig_pipe_read;
    UniqueFd sig_pipe_write;
    if (!InstallSignalHandlers(&sig_pipe_read, &sig_pipe_write)) {
        return EXIT_FAILURE;
    }

    UniqueFd listen_fd;
    bool created_socket_path = false;
    const char* bound_path = nullptr;
    if (!OpenListenSocket(custom_socket_path, &listen_fd, &created_socket_path, &bound_path)) {
        g_signal_pipe_write_fd = -1;
        return EXIT_FAILURE;
    }

    UniqueFd epoll_fd(::epoll_create1(EPOLL_CLOEXEC));
    if (!epoll_fd.valid()) {
        LOG_ERR("epoll_create1() failed: %s", std::strerror(errno));
        if (created_socket_path && bound_path != nullptr) {
            ::unlink(bound_path);
        }
        g_signal_pipe_write_fd = -1;
        return EXIT_FAILURE;
    }

    if (!EpollAdd(epoll_fd.get(), listen_fd.get(), EPOLLIN) ||
        !EpollAdd(epoll_fd.get(), sig_pipe_read.get(), EPOLLIN)) {
        LOG_ERR("epoll_ctl ADD core fds failed: %s", std::strerror(errno));
        if (created_socket_path && bound_path != nullptr) {
            ::unlink(bound_path);
        }
        g_signal_pipe_write_fd = -1;
        return EXIT_FAILURE;
    }

    std::array<ClientSlot, kMaxClients> clients {};
    std::array<epoll_event, kMaxClients + 2u> events {};

    LOG_INFO("qdcmss clean-room daemon started");

    while (g_shutdown_requested == 0) {
        const int ready = ::epoll_wait(epoll_fd.get(),
                                       events.data(),
                                       static_cast<int>(events.size()),
                                       -1);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            LOG_ERR("epoll_wait() failed: %s", std::strerror(errno));
            break;
        }

        for (int i = 0; i < ready; ++i) {
            const int fd = events[static_cast<size_t>(i)].data.fd;
            const uint32_t ev = events[static_cast<size_t>(i)].events;

            if (fd == sig_pipe_read.get()) {
                DrainSignalPipe(sig_pipe_read.get());
                g_shutdown_requested = 1;
                break;
            }

            if (fd == listen_fd.get()) {
                AcceptPendingClients(epoll_fd.get(), listen_fd.get(), clients);
                continue;
            }

            ClientSlot* slot = FindSlotByFd(clients, fd);
            if (slot == nullptr) {
                continue;
            }

            if ((ev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0u) {
                CloseClient(epoll_fd.get(), slot);
                continue;
            }

            bool alive = true;
            if ((ev & EPOLLIN) != 0u) {
                alive = HandleClientRead(epoll_fd.get(), slot);
            }
            if (alive && (ev & EPOLLOUT) != 0u) {
                alive = HandleClientWrite(epoll_fd.get(), slot);
            }
            if (!alive) {
                CloseClient(epoll_fd.get(), slot);
            }
        }
    }

    LOG_INFO("Shutting down gracefully...");

    for (ClientSlot& slot : clients) {
        CloseClient(epoll_fd.get(), &slot);
    }

    EpollDel(epoll_fd.get(), listen_fd.get());
    EpollDel(epoll_fd.get(), sig_pipe_read.get());

    if (created_socket_path && bound_path != nullptr) {
        ::unlink(bound_path);
    }

    g_signal_pipe_write_fd = -1;
    return EXIT_SUCCESS;
}
