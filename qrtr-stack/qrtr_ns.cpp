//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

#define LOG_TAG "qrtr-ns"

#include "qrtr_proto.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <log/log.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __ARM_FEATURE_CRC32
#include <arm_acle.h>
#endif

namespace yasvara::qrtr {

namespace {

constexpr uint32_t kInvalidIdx = 0xFFFFFFFFu;
constexpr uint32_t kBucketCount = 256u;
constexpr uint32_t kBucketMask = kBucketCount - 1u;
constexpr uint32_t kMaxServers = 1024u;
constexpr uint32_t kMaxLookups = 1024u;
constexpr uint32_t kMaxKnownNodes = 64u;
constexpr int kRecvBufBytes = 2 * 1024 * 1024;
constexpr int kMaxEpollEvents = 8;

[[nodiscard]] constexpr uint64_t pack_u64(uint32_t hi, uint32_t lo) noexcept {
    return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
}

[[nodiscard]] inline uint32_t hash_key64(uint64_t key) noexcept {
#ifdef __ARM_FEATURE_CRC32
    return __crc32cd(0xFFFFFFFFu, key);
#else
    key ^= key >> 30;
    key *= 0xbf58476d1ce4e5b9ULL;
    key ^= key >> 27;
    key *= 0x94d049bb133111ebULL;
    return static_cast<uint32_t>(key ^ (key >> 31));
#endif
}

[[nodiscard]] inline uint32_t hash_svc_inst(uint32_t service, uint32_t instance) noexcept {
    return hash_key64(pack_u64(service, instance));
}

[[nodiscard]] inline uint32_t hash_service(uint32_t service) noexcept {
    return hash_key64(static_cast<uint64_t>(service));
}

struct alignas(64) CacheBucket {
    uint32_t head = kInvalidIdx;
    uint32_t count = 0;
};

static_assert(sizeof(CacheBucket) == 64, "CacheBucket must occupy a full 64-byte cache line");

struct alignas(64) ServerEntry {
    uint32_t service = 0;
    uint32_t instance = 0;
    uint32_t node = 0;
    uint32_t port = 0;

    // Intrusive chains:
    // 1. Exact (service, instance) hash bucket chain
    uint32_t exact_next = kInvalidIdx;
    // 2. Service-only hash bucket chain
    uint32_t svc_next = kInvalidIdx;
    // 3. Global active list (doubly-linked for O(1) unlink)
    uint32_t all_prev = kInvalidIdx;
    uint32_t all_next = kInvalidIdx;
    // 4. Free-list pointer when inactive
    uint32_t free_next = kInvalidIdx;
    bool active = false;
};

static_assert(sizeof(ServerEntry) == 64, "ServerEntry must fit in one 64-byte cache line");

struct alignas(64) LookupEntry {
    uint32_t service = 0;
    uint32_t instance = 0;
    uint32_t client_node = 0;
    uint32_t client_port = 0;

    // Bucket chain (exact, service-wildcard, or global-wildcard)
    uint32_t bucket_next = kInvalidIdx;
    // Global active list (doubly-linked for O(1) unlink on DEL_CLIENT / BYE)
    uint32_t all_prev = kInvalidIdx;
    uint32_t all_next = kInvalidIdx;
    // Free-list pointer when inactive
    uint32_t free_next = kInvalidIdx;
    uint8_t kind = 0;  // 0 = global wildcard, 1 = service wildcard, 2 = exact
    bool active = false;
};

static_assert(sizeof(LookupEntry) == 64, "LookupEntry must fit in one 64-byte cache line");

enum LookupKind : uint8_t {
    kLookupGlobal = 0,
    kLookupService = 1,
    kLookupExact = 2,
};

class NameServer {
  public:
    NameServer() noexcept {
        for (uint32_t i = 0; i < kMaxServers; ++i) {
            servers_[i].free_next = (i + 1u < kMaxServers) ? (i + 1u) : kInvalidIdx;
        }
        server_free_head_ = 0;

        for (uint32_t i = 0; i < kMaxLookups; ++i) {
            lookups_[i].free_next = (i + 1u < kMaxLookups) ? (i + 1u) : kInvalidIdx;
        }
        lookup_free_head_ = 0;
    }

    [[nodiscard]] bool init() noexcept {
        sock_ = ScopedFd(::socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
        if (!sock_.valid()) {
            ALOGE("unable to create control socket: %s", std::strerror(errno));
            return false;
        }

        int rcvbuf = kRecvBufBytes;
        if (::setsockopt(sock_.get(), SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) < 0) {
            if (::setsockopt(sock_.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) < 0) {
                ALOGW("set rx buffer size failed: %s", std::strerror(errno));
            }
        }

        sockaddr_qrtr bind_addr = make_addr(0, QRTR_PORT_CTRL);
        if (::bind(sock_.get(), reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) <
            0) {
            ALOGE("bind control socket failed: %s", std::strerror(errno));
            return false;
        }

        sockaddr_qrtr actual{};
        socklen_t sl = sizeof(actual);
        if (::getsockname(sock_.get(), reinterpret_cast<sockaddr*>(&actual), &sl) < 0) {
            ALOGE("getsockname() failed: %s", std::strerror(errno));
            return false;
        }
        local_node_ = actual.sq_node;

        epoll_fd_ = ScopedFd(::epoll_create1(EPOLL_CLOEXEC));
        if (!epoll_fd_.valid()) {
            ALOGE("epoll_create1 failed: %s", std::strerror(errno));
            return false;
        }

        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = sock_.get();
        if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_ADD, sock_.get(), &ev) < 0) {
            ALOGE("epoll_ctl(sock) failed: %s", std::strerror(errno));
            return false;
        }

        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGTERM);
        sigaddset(&mask, SIGINT);
        if (::sigprocmask(SIG_BLOCK, &mask, nullptr) == 0) {
            sig_fd_ = ScopedFd(::signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC));
            if (sig_fd_.valid()) {
                epoll_event sig_ev{};
                sig_ev.events = EPOLLIN;
                sig_ev.data.fd = sig_fd_.get();
                (void)::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_ADD, sig_fd_.get(), &sig_ev);
            }
        }

        if (!say_hello()) {
            ALOGE("unable to say hello: %s", std::strerror(errno));
            return false;
        }

        ALOGI("qrtr-ns started on local node %u (port 0x%x)", local_node_, QRTR_PORT_CTRL);
        return true;
    }

    int run() noexcept {
        epoll_event events[kMaxEpollEvents];
        running_ = true;

        while (running_) {
            int n = ::epoll_wait(epoll_fd_.get(), events, kMaxEpollEvents, -1);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ALOGE("epoll_wait failed: %s", std::strerror(errno));
                return 1;
            }

            for (int i = 0; i < n; ++i) {
                int fd = events[i].data.fd;
                if (fd == sock_.get()) {
                    drain_control_socket();
                } else if (sig_fd_.valid() && fd == sig_fd_.get()) {
                    signalfd_siginfo info{};
                    while (::read(sig_fd_.get(), &info, sizeof(info)) > 0) {
                    }
                    ALOGI("exiting cleanly");
                    running_ = false;
                }
            }
        }

        return 0;
    }

  private:
    bool send_pkt(uint32_t node, uint32_t port, const qrtr_ctrl_pkt& pkt) const noexcept {
        sockaddr_qrtr dst = make_addr(node, port);
        ssize_t rc = ::sendto(sock_.get(), &pkt, sizeof(pkt), MSG_DONTWAIT,
                              reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        if (rc < 0) {
            if (errno != ENETUNREACH && errno != EHOSTUNREACH && errno != EAGAIN) {
                ALOGW("sendto(%u:%u) failed: %s", node, port, std::strerror(errno));
            }
            return false;
        }
        return true;
    }

    bool say_hello() const noexcept {
        qrtr_ctrl_pkt pkt = make_ctrl_pkt(QRTR_TYPE_HELLO);
        sockaddr_qrtr dst = make_addr(QRTR_NODE_BCAST, QRTR_PORT_CTRL);
        ssize_t rc = ::sendto(sock_.get(), &pkt, sizeof(pkt), 0,
                              reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        return rc == static_cast<ssize_t>(sizeof(pkt));
    }

    void drain_control_socket() noexcept {
        qrtr_ctrl_pkt pkt{};
        sockaddr_qrtr from{};
        socklen_t sl = sizeof(from);

        while (running_) {
            sl = sizeof(from);
            ssize_t len = ::recvfrom(sock_.get(), &pkt, sizeof(pkt), MSG_DONTWAIT,
                                     reinterpret_cast<sockaddr*>(&from), &sl);
            if (len < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                ALOGW("recvfrom() failed: %s", std::strerror(errno));
                break;
            }

            if (static_cast<size_t>(len) < sizeof(pkt.cmd)) {
                ALOGW("short packet from %u:%u (%zd bytes)", from.sq_node, from.sq_port, len);
                continue;
            }

            handle_packet(from, pkt, static_cast<size_t>(len));
        }
    }

    void handle_packet(const sockaddr_qrtr& from, const qrtr_ctrl_pkt& pkt, size_t len) noexcept {
        const uint32_t cmd = from_le32(pkt.cmd);

        switch (cmd) {
            case QRTR_TYPE_HELLO:
                handle_hello(from);
                break;
            case QRTR_TYPE_BYE:
                handle_bye(from);
                break;
            case QRTR_TYPE_DEL_CLIENT:
                if (len >= sizeof(pkt.cmd) + sizeof(pkt.client)) {
                    handle_del_client(from, from_le32(pkt.client.node), from_le32(pkt.client.port));
                }
                break;
            case QRTR_TYPE_NEW_SERVER:
                if (len >= sizeof(pkt.cmd) + sizeof(pkt.server)) {
                    uint32_t node = from_le32(pkt.server.node);
                    uint32_t port = from_le32(pkt.server.port);
                    if (node == 0 && port == 0) {
                        node = from.sq_node;
                        port = from.sq_port;
                    }
                    handle_new_server(from, from_le32(pkt.server.service),
                                      from_le32(pkt.server.instance), node, port);
                }
                break;
            case QRTR_TYPE_DEL_SERVER:
                if (len >= sizeof(pkt.cmd) + sizeof(pkt.server)) {
                    uint32_t node = from_le32(pkt.server.node);
                    uint32_t port = from_le32(pkt.server.port);
                    if (node == 0 && port == 0) {
                        node = from.sq_node;
                        port = from.sq_port;
                    }
                    handle_del_server(from_le32(pkt.server.service),
                                      from_le32(pkt.server.instance), node, port);
                }
                break;
            case QRTR_TYPE_NEW_LOOKUP:
                if (len >= sizeof(pkt.cmd) + sizeof(pkt.server)) {
                    handle_new_lookup(from, from_le32(pkt.server.service),
                                      from_le32(pkt.server.instance));
                }
                break;
            case QRTR_TYPE_DEL_LOOKUP:
                if (len >= sizeof(pkt.cmd) + sizeof(pkt.server)) {
                    handle_del_lookup(from, from_le32(pkt.server.service),
                                      from_le32(pkt.server.instance));
                }
                break;
            case QRTR_TYPE_RESUME_TX:
                // Flow-control resume indication; control port requires no state mutation.
                break;
            case QRTR_TYPE_PING:
                break;
            case QRTR_TYPE_EXIT:
                if (from.sq_node == local_node_) {
                    ALOGI("exiting cleanly");
                    running_ = false;
                }
                break;
            default:
                ALOGW("unhandled control cmd %u from %u:%u", cmd, from.sq_node, from.sq_port);
                break;
        }
    }

    bool mark_node_known(uint32_t node) noexcept {
        for (uint32_t i = 0; i < known_node_count_; ++i) {
            if (known_nodes_[i] == node) {
                return false;  // Already known
            }
        }
        if (known_node_count_ < kMaxKnownNodes) {
            known_nodes_[known_node_count_++] = node;
        }
        return true;
    }

    void clear_node_known(uint32_t node) noexcept {
        for (uint32_t i = 0; i < known_node_count_; ++i) {
            if (known_nodes_[i] == node) {
                known_nodes_[i] = known_nodes_[--known_node_count_];
                return;
            }
        }
    }

    void handle_hello(const sockaddr_qrtr& from) noexcept {
        if (from.sq_node == local_node_) {
            return;
        }

        if (mark_node_known(from.sq_node)) {
            qrtr_ctrl_pkt hello = make_ctrl_pkt(QRTR_TYPE_HELLO);
            (void)send_pkt(from.sq_node, from.sq_port, hello);
        }

        // Advertise all local servers to the newly greeted remote node.
        uint32_t idx = all_servers_head_;
        while (idx != kInvalidIdx) {
            const ServerEntry& srv = servers_[idx];
            if (srv.all_next != kInvalidIdx) {
                __builtin_prefetch(&servers_[srv.all_next], 0, 1);
            }
            if (srv.node == local_node_) {
                qrtr_ctrl_pkt pkt = make_server_pkt(
                        QRTR_TYPE_NEW_SERVER, srv.service, srv.instance, srv.node, srv.port);
                (void)send_pkt(from.sq_node, from.sq_port, pkt);
            }
            idx = srv.all_next;
        }
    }

    void handle_bye(const sockaddr_qrtr& from) noexcept {
        const uint32_t dead_node = from.sq_node;
        clear_node_known(dead_node);

        // Remove all servers on dead_node and notify matching local lookups.
        uint32_t idx = all_servers_head_;
        while (idx != kInvalidIdx) {
            const uint32_t next = servers_[idx].all_next;
            if (next != kInvalidIdx) {
                __builtin_prefetch(&servers_[next], 0, 1);
            }
            if (servers_[idx].node == dead_node) {
                const uint32_t service = servers_[idx].service;
                const uint32_t instance = servers_[idx].instance;
                const uint32_t node = servers_[idx].node;
                const uint32_t port = servers_[idx].port;
                unlink_and_free_server(idx);
                notify_lookups(QRTR_TYPE_DEL_SERVER, service, instance, node, port);
            }
            idx = next;
        }

        // Remove all lookups registered by clients on dead_node.
        uint32_t lidx = all_lookups_head_;
        while (lidx != kInvalidIdx) {
            const uint32_t next = lookups_[lidx].all_next;
            if (next != kInvalidIdx) {
                __builtin_prefetch(&lookups_[next], 0, 1);
            }
            if (lookups_[lidx].client_node == dead_node) {
                unlink_and_free_lookup(lidx);
            }
            lidx = next;
        }

        // Propagate BYE to local servers if a remote node disappeared.
        if (dead_node != local_node_) {
            qrtr_ctrl_pkt bye = make_ctrl_pkt(QRTR_TYPE_BYE);
            uint32_t sidx = all_servers_head_;
            while (sidx != kInvalidIdx) {
                const ServerEntry& srv = servers_[sidx];
                if (srv.all_next != kInvalidIdx) {
                    __builtin_prefetch(&servers_[srv.all_next], 0, 1);
                }
                if (srv.node == local_node_ && srv.port != QRTR_PORT_CTRL) {
                    if (!send_pkt(srv.node, srv.port, bye)) {
                        ALOGW("bye propagation failed for %u:%u", srv.node, srv.port);
                    }
                }
                sidx = srv.all_next;
            }
        }
    }

    void handle_del_client(const sockaddr_qrtr& from, uint32_t node, uint32_t port) noexcept {
        if (from.sq_node == local_node_ && from.sq_port == QRTR_PORT_CTRL) {
            return;
        }

        // Remove lookups belonging to (node, port).
        uint32_t lidx = all_lookups_head_;
        while (lidx != kInvalidIdx) {
            const uint32_t next = lookups_[lidx].all_next;
            if (next != kInvalidIdx) {
                __builtin_prefetch(&lookups_[next], 0, 1);
            }
            if (lookups_[lidx].client_node == node && lookups_[lidx].client_port == port) {
                unlink_and_free_lookup(lidx);
            }
            lidx = next;
        }

        // Remove servers hosted on (node, port) and notify lookups.
        uint32_t sidx = all_servers_head_;
        while (sidx != kInvalidIdx) {
            const uint32_t next = servers_[sidx].all_next;
            if (next != kInvalidIdx) {
                __builtin_prefetch(&servers_[next], 0, 1);
            }
            if (servers_[sidx].node == node && servers_[sidx].port == port) {
                const uint32_t service = servers_[sidx].service;
                const uint32_t instance = servers_[sidx].instance;
                unlink_and_free_server(sidx);
                notify_lookups(QRTR_TYPE_DEL_SERVER, service, instance, node, port);
            }
            sidx = next;
        }

        // Propagate local client teardown to remote nodes.
        if (node == local_node_ && from.sq_node == local_node_) {
            qrtr_ctrl_pkt pkt = make_client_pkt(QRTR_TYPE_DEL_CLIENT, node, port);
            if (!send_pkt(QRTR_NODE_BCAST, QRTR_PORT_CTRL, pkt)) {
                ALOGW("del_client propagation failed");
            }
        }
    }

    void handle_new_server(const sockaddr_qrtr& from,
                           uint32_t service,
                           uint32_t instance,
                           uint32_t node,
                           uint32_t port) noexcept {
        if (from.sq_node == local_node_ && from.sq_port == QRTR_PORT_CTRL) {
            return;
        }
        if (service == 0 && instance == 0 && node == 0 && port == 0) {
            return;
        }

        const uint32_t exact_b = hash_svc_inst(service, instance) & kBucketMask;
        // Deduplicate existing exact (service, instance, node, port).
        uint32_t cur = srv_exact_buckets_[exact_b].head;
        while (cur != kInvalidIdx) {
            const ServerEntry& e = servers_[cur];
            if (e.exact_next != kInvalidIdx) {
                __builtin_prefetch(&servers_[e.exact_next], 0, 1);
            }
            if (e.service == service && e.instance == instance && e.node == node &&
                e.port == port) {
                return;
            }
            cur = e.exact_next;
        }

        const uint32_t idx = alloc_server();
        if (idx == kInvalidIdx) {
            ALOGE("server pool exhausted (%u)", kMaxServers);
            return;
        }

        const uint32_t svc_b = hash_service(service) & kBucketMask;

        ServerEntry& e = servers_[idx];
        e.service = service;
        e.instance = instance;
        e.node = node;
        e.port = port;
        e.active = true;

        // Link into exact bucket
        e.exact_next = srv_exact_buckets_[exact_b].head;
        srv_exact_buckets_[exact_b].head = idx;
        ++srv_exact_buckets_[exact_b].count;

        // Link into service bucket
        e.svc_next = srv_svc_buckets_[svc_b].head;
        srv_svc_buckets_[svc_b].head = idx;
        ++srv_svc_buckets_[svc_b].count;

        // Link into global active list
        e.all_prev = kInvalidIdx;
        e.all_next = all_servers_head_;
        if (all_servers_head_ != kInvalidIdx) {
            servers_[all_servers_head_].all_prev = idx;
        }
        all_servers_head_ = idx;

        notify_lookups(QRTR_TYPE_NEW_SERVER, service, instance, node, port);

        // Broadcast newly registered local servers to remote nodes.
        if (node == local_node_ && from.sq_node == local_node_) {
            qrtr_ctrl_pkt pkt =
                    make_server_pkt(QRTR_TYPE_NEW_SERVER, service, instance, node, port);
            (void)send_pkt(QRTR_NODE_BCAST, QRTR_PORT_CTRL, pkt);
        }
    }

    void handle_del_server(uint32_t service,
                           uint32_t instance,
                           uint32_t node,
                           uint32_t port) noexcept {
        const uint32_t exact_b = hash_svc_inst(service, instance) & kBucketMask;
        uint32_t cur = srv_exact_buckets_[exact_b].head;
        while (cur != kInvalidIdx) {
            const uint32_t next = servers_[cur].exact_next;
            if (next != kInvalidIdx) {
                __builtin_prefetch(&servers_[next], 0, 1);
            }
            const ServerEntry& e = servers_[cur];
            if (e.service == service && e.instance == instance && e.node == node &&
                e.port == port) {
                unlink_and_free_server(cur);
                notify_lookups(QRTR_TYPE_DEL_SERVER, service, instance, node, port);
                if (node == local_node_) {
                    qrtr_ctrl_pkt pkt =
                            make_server_pkt(QRTR_TYPE_DEL_SERVER, service, instance, node, port);
                    (void)send_pkt(QRTR_NODE_BCAST, QRTR_PORT_CTRL, pkt);
                }
                return;
            }
            cur = next;
        }
    }

    void handle_new_lookup(const sockaddr_qrtr& from, uint32_t service, uint32_t instance) noexcept {
        register_lookup(from.sq_node, from.sq_port, service, instance);

        // Send all currently matching servers to the querying client.
        if (service == 0) {
            uint32_t idx = all_servers_head_;
            while (idx != kInvalidIdx) {
                const ServerEntry& e = servers_[idx];
                if (e.all_next != kInvalidIdx) {
                    __builtin_prefetch(&servers_[e.all_next], 0, 1);
                }
                send_lookup_result(from, e);
                idx = e.all_next;
            }
        } else if (instance == 0) {
            const uint32_t svc_b = hash_service(service) & kBucketMask;
            uint32_t idx = srv_svc_buckets_[svc_b].head;
            while (idx != kInvalidIdx) {
                const ServerEntry& e = servers_[idx];
                if (e.svc_next != kInvalidIdx) {
                    __builtin_prefetch(&servers_[e.svc_next], 0, 1);
                }
                if (e.service == service) {
                    send_lookup_result(from, e);
                }
                idx = e.svc_next;
            }
        } else {
            const uint32_t exact_b = hash_svc_inst(service, instance) & kBucketMask;
            uint32_t idx = srv_exact_buckets_[exact_b].head;
            while (idx != kInvalidIdx) {
                const ServerEntry& e = servers_[idx];
                if (e.exact_next != kInvalidIdx) {
                    __builtin_prefetch(&servers_[e.exact_next], 0, 1);
                }
                if (e.service == service && e.instance == instance) {
                    send_lookup_result(from, e);
                }
                idx = e.exact_next;
            }
        }

        // Terminating zero-filled NEW_SERVER sentinel marks end of initial snapshot.
        qrtr_ctrl_pkt sentinel = make_server_pkt(QRTR_TYPE_NEW_SERVER, 0, 0, 0, 0);
        if (!send_pkt(from.sq_node, from.sq_port, sentinel)) {
            ALOGW("send lookup result failed");
        }
    }

    void handle_del_lookup(const sockaddr_qrtr& from, uint32_t service, uint32_t instance) noexcept {
        uint32_t* head_ptr = lookup_bucket_head_ptr(service, instance);
        uint32_t cur = *head_ptr;
        while (cur != kInvalidIdx) {
            const uint32_t next = lookups_[cur].bucket_next;
            if (next != kInvalidIdx) {
                __builtin_prefetch(&lookups_[next], 0, 1);
            }
            const LookupEntry& l = lookups_[cur];
            if (l.client_node == from.sq_node && l.client_port == from.sq_port &&
                l.service == service && l.instance == instance) {
                unlink_and_free_lookup(cur);
                return;
            }
            cur = next;
        }
    }

    void send_lookup_result(const sockaddr_qrtr& dst, const ServerEntry& srv) const noexcept {
        qrtr_ctrl_pkt pkt =
                make_server_pkt(QRTR_TYPE_NEW_SERVER, srv.service, srv.instance, srv.node, srv.port);
        if (!send_pkt(dst.sq_node, dst.sq_port, pkt)) {
            ALOGW("send lookup result failed");
        }
    }

    void notify_lookups(uint32_t cmd,
                        uint32_t service,
                        uint32_t instance,
                        uint32_t node,
                        uint32_t port) const noexcept {
        const qrtr_ctrl_pkt pkt = make_server_pkt(cmd, service, instance, node, port);

        // 1. Exact (service, instance) lookups
        const uint32_t exact_b = hash_svc_inst(service, instance) & kBucketMask;
        uint32_t idx = lkp_exact_buckets_[exact_b].head;
        while (idx != kInvalidIdx) {
            const LookupEntry& l = lookups_[idx];
            if (l.bucket_next != kInvalidIdx) {
                __builtin_prefetch(&lookups_[l.bucket_next], 0, 1);
            }
            if (l.service == service && l.instance == instance) {
                (void)send_pkt(l.client_node, l.client_port, pkt);
            }
            idx = l.bucket_next;
        }

        // 2. Service-wildcard (service != 0, instance == 0) lookups
        const uint32_t svc_b = hash_service(service) & kBucketMask;
        idx = lkp_svc_buckets_[svc_b].head;
        while (idx != kInvalidIdx) {
            const LookupEntry& l = lookups_[idx];
            if (l.bucket_next != kInvalidIdx) {
                __builtin_prefetch(&lookups_[l.bucket_next], 0, 1);
            }
            if (l.service == service) {
                (void)send_pkt(l.client_node, l.client_port, pkt);
            }
            idx = l.bucket_next;
        }

        // 3. Global-wildcard (service == 0) lookups
        idx = lkp_global_bucket_.head;
        while (idx != kInvalidIdx) {
            const LookupEntry& l = lookups_[idx];
            if (l.bucket_next != kInvalidIdx) {
                __builtin_prefetch(&lookups_[l.bucket_next], 0, 1);
            }
            (void)send_pkt(l.client_node, l.client_port, pkt);
            idx = l.bucket_next;
        }
    }

    [[nodiscard]] uint32_t alloc_server() noexcept {
        if (server_free_head_ == kInvalidIdx) {
            return kInvalidIdx;
        }
        const uint32_t idx = server_free_head_;
        server_free_head_ = servers_[idx].free_next;
        servers_[idx].free_next = kInvalidIdx;
        return idx;
    }

    void unlink_and_free_server(uint32_t idx) noexcept {
        ServerEntry& e = servers_[idx];
        if (!e.active) {
            return;
        }

        // Unlink from exact bucket
        const uint32_t exact_b = hash_svc_inst(e.service, e.instance) & kBucketMask;
        unlink_singly(srv_exact_buckets_[exact_b].head, idx, &ServerEntry::exact_next);
        --srv_exact_buckets_[exact_b].count;

        // Unlink from service bucket
        const uint32_t svc_b = hash_service(e.service) & kBucketMask;
        unlink_singly(srv_svc_buckets_[svc_b].head, idx, &ServerEntry::svc_next);
        --srv_svc_buckets_[svc_b].count;

        // Unlink from global doubly-linked list
        if (e.all_prev != kInvalidIdx) {
            servers_[e.all_prev].all_next = e.all_next;
        } else {
            all_servers_head_ = e.all_next;
        }
        if (e.all_next != kInvalidIdx) {
            servers_[e.all_next].all_prev = e.all_prev;
        }

        e.active = false;
        e.free_next = server_free_head_;
        server_free_head_ = idx;
    }

    void unlink_singly(uint32_t& head, uint32_t target, uint32_t ServerEntry::*next_field) noexcept {
        uint32_t* pp = &head;
        while (*pp != kInvalidIdx) {
            if (*pp == target) {
                *pp = servers_[target].*next_field;
                servers_[target].*next_field = kInvalidIdx;
                return;
            }
            pp = &(servers_[*pp].*next_field);
        }
    }

    [[nodiscard]] uint32_t alloc_lookup() noexcept {
        if (lookup_free_head_ == kInvalidIdx) {
            return kInvalidIdx;
        }
        const uint32_t idx = lookup_free_head_;
        lookup_free_head_ = lookups_[idx].free_next;
        lookups_[idx].free_next = kInvalidIdx;
        return idx;
    }

    [[nodiscard]] CacheBucket& lookup_bucket(uint32_t service, uint32_t instance) noexcept {
        if (service == 0) {
            return lkp_global_bucket_;
        }
        if (instance == 0) {
            return lkp_svc_buckets_[hash_service(service) & kBucketMask];
        }
        return lkp_exact_buckets_[hash_svc_inst(service, instance) & kBucketMask];
    }

    [[nodiscard]] uint32_t* lookup_bucket_head_ptr(uint32_t service, uint32_t instance) noexcept {
        return &lookup_bucket(service, instance).head;
    }

    void register_lookup(uint32_t client_node,
                         uint32_t client_port,
                         uint32_t service,
                         uint32_t instance) noexcept {
        CacheBucket& b = lookup_bucket(service, instance);

        // Deduplicate existing subscription
        uint32_t cur = b.head;
        while (cur != kInvalidIdx) {
            const LookupEntry& l = lookups_[cur];
            if (l.bucket_next != kInvalidIdx) {
                __builtin_prefetch(&lookups_[l.bucket_next], 0, 1);
            }
            if (l.client_node == client_node && l.client_port == client_port &&
                l.service == service && l.instance == instance) {
                return;
            }
            cur = l.bucket_next;
        }

        const uint32_t idx = alloc_lookup();
        if (idx == kInvalidIdx) {
            ALOGE("lookup pool exhausted (%u)", kMaxLookups);
            return;
        }

        LookupEntry& l = lookups_[idx];
        l.service = service;
        l.instance = instance;
        l.client_node = client_node;
        l.client_port = client_port;
        l.kind = (service == 0) ? kLookupGlobal
                                : ((instance == 0) ? kLookupService : kLookupExact);
        l.active = true;

        l.bucket_next = b.head;
        b.head = idx;
        ++b.count;

        l.all_prev = kInvalidIdx;
        l.all_next = all_lookups_head_;
        if (all_lookups_head_ != kInvalidIdx) {
            lookups_[all_lookups_head_].all_prev = idx;
        }
        all_lookups_head_ = idx;
    }

    void unlink_and_free_lookup(uint32_t idx) noexcept {
        LookupEntry& l = lookups_[idx];
        if (!l.active) {
            return;
        }

        CacheBucket& b = lookup_bucket(l.service, l.instance);
        uint32_t* pp = &b.head;
        while (*pp != kInvalidIdx) {
            if (*pp == idx) {
                *pp = l.bucket_next;
                l.bucket_next = kInvalidIdx;
                --b.count;
                break;
            }
            pp = &lookups_[*pp].bucket_next;
        }

        if (l.all_prev != kInvalidIdx) {
            lookups_[l.all_prev].all_next = l.all_next;
        } else {
            all_lookups_head_ = l.all_next;
        }
        if (l.all_next != kInvalidIdx) {
            lookups_[l.all_next].all_prev = l.all_prev;
        }

        l.active = false;
        l.free_next = lookup_free_head_;
        lookup_free_head_ = idx;
    }

    ScopedFd sock_;
    ScopedFd epoll_fd_;
    ScopedFd sig_fd_;
    uint32_t local_node_ = 0;
    bool running_ = false;

    std::array<uint32_t, kMaxKnownNodes> known_nodes_{};
    uint32_t known_node_count_ = 0;

    // Cache-line aligned hash buckets and fixed-capacity slab pools (zero heap churn)
    std::array<CacheBucket, kBucketCount> srv_exact_buckets_{};
    std::array<CacheBucket, kBucketCount> srv_svc_buckets_{};
    std::array<ServerEntry, kMaxServers> servers_{};
    uint32_t all_servers_head_ = kInvalidIdx;
    uint32_t server_free_head_ = kInvalidIdx;

    std::array<CacheBucket, kBucketCount> lkp_exact_buckets_{};
    std::array<CacheBucket, kBucketCount> lkp_svc_buckets_{};
    CacheBucket lkp_global_bucket_{};
    std::array<LookupEntry, kMaxLookups> lookups_{};
    uint32_t all_lookups_head_ = kInvalidIdx;
    uint32_t lookup_free_head_ = kInvalidIdx;
};

void print_usage(const char* prog) noexcept {
    std::fprintf(stderr,
                 "Usage: %s [options]\n"
                 "\t-f,\tRun process in foreground\n"
                 "\t-i,\tConfigure local node id to <node-id>\n"
                 "\t-h,\tHelp option to print usage\n",
                 prog);
}

alignas(64) NameServer g_ns;

}  // namespace

}  // namespace yasvara::qrtr

int main(int argc, char** argv) {
    bool foreground = false;
    bool set_node_id = false;
    uint32_t node_id = 0;

    int opt = 0;
    while ((opt = ::getopt(argc, argv, "fhi:")) != -1) {
        switch (opt) {
            case 'f':
                foreground = true;
                break;
            case 'i': {
                char* end = nullptr;
                errno = 0;
                unsigned long val = std::strtoul(optarg, &end, 0);
                if (errno != 0 || end == optarg || *end != '\0' || val > 0xFFFFFFFFUL) {
                    std::fprintf(stderr, "%s: invalid node id '%s'\n", argv[0], optarg);
                    return 1;
                }
                node_id = static_cast<uint32_t>(val);
                set_node_id = true;
                break;
            }
            case 'h':
                yasvara::qrtr::print_usage(argv[0]);
                return 0;
            default:
                yasvara::qrtr::print_usage(argv[0]);
                return 1;
        }
    }

    if (set_node_id) {
        if (yasvara::qrtr::configure_node_id(node_id) < 0) {
            ALOGE("failed to configure node id %u: %s", node_id, std::strerror(errno));
            std::fprintf(stderr, "%s: failed to configure node id: %s\n", argv[0],
                         std::strerror(errno));
            return 1;
        }
    }

    if (!foreground) {
        pid_t pid = ::fork();
        if (pid < 0) {
            ALOGE("fork failed: %s", std::strerror(errno));
            return 1;
        }
        if (pid > 0) {
            return 0;
        }
        (void)::setsid();
    }

    if (!yasvara::qrtr::g_ns.init()) {
        return 1;
    }

    return yasvara::qrtr::g_ns.run();
}
