// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "hal_ipc.h"
#include "net_fetch.h"
#include "qmi_loc.h"
#include "state.h"
#include "xtra_common.h"

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <unistd.h>

namespace yasvara::xtra {

namespace {

constexpr int kMaxEpollEvents = 8;
constexpr int kTickIntervalSec = 15;
constexpr int64_t kQrtrRetryIntervalMs = 30000LL;

int g_sig_pipe_write_fd = -1;

void signal_handler(int /*signum*/) noexcept {
    if (g_sig_pipe_write_fd >= 0) {
        const uint8_t byte = 1;
        const ssize_t rc = ::write(g_sig_pipe_write_fd, &byte, sizeof(byte));
        (void)rc;
    }
}

bool add_epoll_fd(int epfd, int fd, uint32_t events) noexcept {
    if (fd < 0) {
        return false;
    }
    struct epoll_event ev {};
    ev.events = events;
    ev.data.fd = fd;
    if (::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
        XTRA_LOGE("epoll_ctl(ADD, fd=%d) failed (errno=%d)", fd, errno);
        return false;
    }
    return true;
}

bool arm_periodic_timer(int tfd, int initial_sec, int interval_sec) noexcept {
    struct itimerspec its {};
    its.it_value.tv_sec = initial_sec;
    its.it_value.tv_nsec = 0;
    its.it_interval.tv_sec = interval_sec;
    its.it_interval.tv_nsec = 0;
    if (::timerfd_settime(tfd, 0, &its, nullptr) != 0) {
        XTRA_LOGE("timerfd_settime failed (errno=%d)", errno);
        return false;
    }
    return true;
}

void drain_timerfd(int tfd) noexcept {
    uint64_t expirations = 0;
    for (;;) {
        const ssize_t rc = ::read(tfd, &expirations, sizeof(expirations));
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) break;
    }
}

void publish_hal_status(HalIpc& hal, const StateStore& store, const Config& cfg,
                        const std::string& last_server_url) noexcept {
    const int64_t now_sec = now_utc_sec();
    const XtraDataStatus st = store.current_status(now_sec);
    const uint32_t rem_hours = store.remaining_valid_hours(now_sec);
    const bool enabled = hal.status().gps_enabled();
    const char* srv = !last_server_url.empty()
                          ? last_server_url.c_str()
                          : (!cfg.xtra_servers.empty() ? cfg.xtra_servers.front().c_str() : nullptr);
    (void)hal.send_xtra_status_update(enabled, st, rem_hours, srv);
}

}  // namespace

int run_daemon() noexcept {
    // Ignore SIGPIPE so closed sockets return EPIPE instead of killing the daemon.
    ::signal(SIGPIPE, SIG_IGN);

    int sig_pipe[2] = {-1, -1};
    if (::pipe2(sig_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        XTRA_LOGE("pipe2 failed (errno=%d)", errno);
        return 1;
    }
    g_sig_pipe_write_fd = sig_pipe[1];

    struct sigaction sa {};
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    (void)::sigaction(SIGTERM, &sa, nullptr);
    (void)::sigaction(SIGINT, &sa, nullptr);

    Config cfg{};
    (void)load_gps_conf(kGpsConfPath, cfg);

    StateStore state{};
    (void)state.load(kStateFilePath);

    XTRA_LOGI("Yasvara xtra-daemon starting (ntp=%zu xtra=%zu ca=%s)",
              cfg.ntp_servers.size(), cfg.xtra_servers.size(), cfg.ca_path.c_str());

    HalIpc hal{};
    const bool hal_ok = hal.init(kSocketXtraPath, kSocketHalPath);
    if (!hal_ok) {
        XTRA_LOGW("Continuing without HAL IPC observer (socket bind failed)");
    }

    QmiLocClient qmi{};
    if (!qmi.init()) {
        XTRA_LOGE("QmiLocClient init failed; exiting");
        ::close(sig_pipe[0]);
        ::close(sig_pipe[1]);
        g_sig_pipe_write_fd = -1;
        return 1;
    }

    const int tfd = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd < 0) {
        XTRA_LOGE("timerfd_create failed (errno=%d)", errno);
        ::close(sig_pipe[0]);
        ::close(sig_pipe[1]);
        g_sig_pipe_write_fd = -1;
        return 1;
    }
    (void)arm_periodic_timer(tfd, /*initial_sec=*/2, /*interval_sec=*/kTickIntervalSec);

    const int epfd = ::epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        XTRA_LOGE("epoll_create1 failed (errno=%d)", errno);
        ::close(tfd);
        ::close(sig_pipe[0]);
        ::close(sig_pipe[1]);
        g_sig_pipe_write_fd = -1;
        return 1;
    }

    (void)add_epoll_fd(epfd, sig_pipe[0], EPOLLIN);
    (void)add_epoll_fd(epfd, tfd, EPOLLIN);
    (void)add_epoll_fd(epfd, qmi.fd(), EPOLLIN);
    if (hal.fd() >= 0) {
        (void)add_epoll_fd(epfd, hal.fd(), EPOLLIN);
        (void)hal.send_request_status(false);
    }

    bool running = true;
    bool pending_time_req = false;
    bool pending_orbits_req = false;
    uint32_t inflight_xtra_di_sec = cfg.download_interval_sec;
    std::string last_server_url;
    int64_t last_lookup_mono_ms = now_mono_ms();

    auto service_pending_work = [&]() noexcept {
        if (!qmi.is_connected()) {
            return;
        }
        const SystemStatus& sys = hal.status();
        if (!sys.gps_enabled() || !sys.has_connectivity()) {
            return;
        }

        const int64_t now_sec = now_utc_sec();

        // 1. Time injection (SNTPv4 UDP/123 -> QMI_LOC_INJECT_UTC_TIME_REQ_V02)
        if (pending_time_req || (cfg.system_time_inject && state.can_fetch_ntp(now_sec))) {
            const SntpResult ntp = fetch_sntp_time(cfg, sys.preferred_net_handle);
            if (ntp.ok) {
                if (qmi.inject_utc_time(ntp.utc_ms, ntp.uncertainty_ms)) {
                    state.record_ntp_success(now_utc_sec());
                    (void)state.save(kStateFilePath, kStateTmpPath);
                    pending_time_req = false;
                }
            } else {
                // Avoid tight-looping on failed NTP; wait for next periodic tick or modem IND.
                pending_time_req = false;
            }
        }

        // 2. XTRA3 orbit download + 1024-byte chunked QMI_LOC injection
        if (!qmi.is_injecting_orbits() && (pending_orbits_req || state.is_xtra_stale(now_sec))) {
            const bool effective_throttle = cfg.throttle_enabled || sys.xtra_throttle;
            if (!state.can_download_xtra(now_sec, effective_throttle)) {
                XTRA_LOGD("XTRA download rate-limited (next_retry=%lld last=%lld interval=%us)",
                          static_cast<long long>(state.data().next_retry_utc_sec),
                          static_cast<long long>(state.data().last_xtra_download_utc_sec),
                          state.data().download_interval_sec);
                pending_orbits_req = false;
                return;
            }

            XtraFetchResult fetched = fetch_xtra3_payload(cfg, sys.preferred_net_handle);
            if (!fetched.ok) {
                state.record_xtra_failure(now_utc_sec());
                (void)state.save(kStateFilePath, kStateTmpPath);
                pending_orbits_req = false;
                return;
            }

            inflight_xtra_di_sec = (fetched.download_interval_sec > 0)
                                       ? fetched.download_interval_sec
                                       : cfg.download_interval_sec;
            last_server_url = std::move(fetched.server_url);

            if (qmi.start_orbits_injection(std::move(fetched.payload))) {
                pending_orbits_req = false;
            } else {
                state.record_xtra_failure(now_utc_sec());
                (void)state.save(kStateFilePath, kStateTmpPath);
                pending_orbits_req = false;
            }
        }
    };

    struct epoll_event events[kMaxEpollEvents];
    while (running) {
        const int nfds = ::epoll_pwait(epfd, events, kMaxEpollEvents, -1, nullptr);
        if (nfds < 0) {
            if (errno == EINTR) {
                continue;
            }
            XTRA_LOGE("epoll_pwait failed (errno=%d)", errno);
            break;
        }

        for (int i = 0; i < nfds; ++i) {
            const int ev_fd = events[i].data.fd;

            if (ev_fd == sig_pipe[0]) {
                XTRA_LOGI("Shutdown signal received");
                running = false;
                break;
            }

            if (ev_fd == hal.fd()) {
                const HalIpcEvents hev = hal.handle_readable();
                if (hev.hal_restarted || hev.xtra_status_requested) {
                    publish_hal_status(hal, state, cfg, last_server_url);
                }
                if (hev.status_updated) {
                    service_pending_work();
                }
                continue;
            }

            if (ev_fd == qmi.fd()) {
                const QmiLocEvents qev = qmi.handle_readable();
                if (qev.ssr_offline) {
                    XTRA_LOGW("Modem SSR offline; awaiting QRTR NEW_SERVER");
                }
                if (qev.service_online) {
                    if (state.is_xtra_stale(now_utc_sec())) {
                        pending_orbits_req = true;
                    }
                    if (cfg.system_time_inject && state.can_fetch_ntp(now_utc_sec())) {
                        pending_time_req = true;
                    }
                }
                if (qev.inject_time_requested) {
                    pending_time_req = true;
                }
                if (qev.inject_orbits_requested) {
                    pending_orbits_req = true;
                }
                if (qev.orbits_inject_done) {
                    if (qev.orbits_inject_ok) {
                        state.record_xtra_success(now_utc_sec(), inflight_xtra_di_sec,
                                                  kDefaultValidHours);
                    } else {
                        state.record_xtra_failure(now_utc_sec());
                    }
                    (void)state.save(kStateFilePath, kStateTmpPath);
                    publish_hal_status(hal, state, cfg, last_server_url);
                }
                service_pending_work();
                continue;
            }

            if (ev_fd == tfd) {
                drain_timerfd(tfd);
                const int64_t mono_ms = now_mono_ms();

                if (!qmi.is_connected() && (mono_ms - last_lookup_mono_ms >= kQrtrRetryIntervalMs)) {
                    last_lookup_mono_ms = mono_ms;
                    (void)qmi.send_service_lookup();
                }

                if (qmi.check_injection_timeout(mono_ms)) {
                    state.record_xtra_failure(now_utc_sec());
                    (void)state.save(kStateFilePath, kStateTmpPath);
                    publish_hal_status(hal, state, cfg, last_server_url);
                }

                service_pending_work();
                continue;
            }
        }
    }

    (void)state.save(kStateFilePath, kStateTmpPath);
    qmi.close_socket();
    hal.close_socket();
    ::close(epfd);
    ::close(tfd);
    ::close(sig_pipe[0]);
    ::close(sig_pipe[1]);
    g_sig_pipe_write_fd = -1;
    XTRA_LOGI("Yasvara xtra-daemon exited cleanly");
    return 0;
}

}  // namespace yasvara::xtra

int main() {
    return yasvara::xtra::run_daemon();
}
