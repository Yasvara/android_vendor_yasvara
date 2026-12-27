// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "radio_services.h"
#include "yasvara_rild_ffi.h"

#include <android/binder_process.h>
#include <android/log.h>
#include <poll.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <thread>

namespace {

constexpr const char* kLogTag = "yasvara_rild";
std::atomic<bool> g_running{true};
std::atomic<int> g_shutdown_efd{-1};

// Async-signal-safe handler: sets flag and wakes main() from poll() via eventfd.
void handleSignal(int) {
    g_running.store(false, std::memory_order_relaxed);
    int fd = g_shutdown_efd.load(std::memory_order_acquire);
    if (fd >= 0) {
        uint64_t one = 1;
        ssize_t ignored = ::write(fd, &one, sizeof(one));
        (void)ignored;
    }
}

void installSignalHandlers() {
    struct sigaction sa {};
    sa.sa_handler = handleSignal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;  // Do not set SA_RESTART so blocking syscalls wake cleanly.
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
}

void drainIndications() {
    YasvaraRildIndication ind{};
    while (yasvara_rild_pop_indication(&ind) != 0) {
        switch (ind.kind) {
            case YASVARA_IND_RADIO_STATE_CHANGED:
                yasvara::rild::dispatchRadioModemIndication(ind.slot, ind.arg0);
                break;
            case YASVARA_IND_SIM_STATUS_CHANGED:
                yasvara::rild::dispatchRadioSimIndication(ind.slot);
                break;
            case YASVARA_IND_SIM_SLOT_STATUS_CHANGED:
                yasvara::rild::dispatchRadioConfigSimSlotStatusIndication();
                break;
            case YASVARA_IND_NETWORK_STATE_CHANGED:
                yasvara::rild::dispatchRadioNetworkStateIndication(ind.slot);
                break;
            case YASVARA_IND_SIGNAL_STRENGTH_CHANGED:
                yasvara::rild::dispatchRadioSignalIndication(ind.slot, ind.arg0, ind.arg1);
                break;
            case YASVARA_IND_DATA_CALL_LIST_CHANGED:
                yasvara::rild::dispatchRadioDataCallListIndication(ind.slot);
                break;
            case YASVARA_IND_CALL_STATE_CHANGED:
                yasvara::rild::dispatchRadioVoiceCallStateIndication(ind.slot);
                break;
            case YASVARA_IND_NEW_SMS:
                yasvara::rild::dispatchRadioNewSmsIndication(ind.slot);
                break;
            case YASVARA_IND_UICC_APPLICATIONS_ENABLEMENT_CHANGED:
                yasvara::rild::dispatchRadioUiccAppsEnablementIndication(ind.slot, ind.arg0 != 0);
                break;
            case YASVARA_IND_MODEM_RESET:
                yasvara::rild::dispatchRadioModemResetIndication(ind.slot, ind.arg0);
                break;
            case YASVARA_IND_USSD:
                yasvara::rild::dispatchRadioVoiceUssdIndication(ind.slot);
                break;
            case YASVARA_IND_LINK_CAPACITY_ESTIMATE_CHANGED:
                yasvara::rild::dispatchRadioLinkCapacityIndication(ind.slot, ind.arg0, ind.arg1);
                break;
            default:
                break;
        }
    }
}

}  // namespace

int main() {
    int efd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (efd < 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "eventfd() failed: %d", errno);
        return 1;
    }
    g_shutdown_efd.store(efd, std::memory_order_release);

    installSignalHandlers();

    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Starting yasvara_rild AIDL V5 daemon");

    yasvara_rild_init();

    // libbinder_ndk spawns 8 background worker threads so long SMS / network scan
    // Binder calls never starve data/voice/SIM RPCs.
    ABinderProcess_setThreadPoolMaxThreadCount(8);
    ABinderProcess_startThreadPool();

    bool ok = true;
    ok &= yasvara::rild::registerRadioModemServices();
    ok &= yasvara::rild::registerRadioSimServices();
    ok &= yasvara::rild::registerRadioConfigService();
    ok &= yasvara::rild::registerRadioNetworkServices();
    ok &= yasvara::rild::registerRadioDataServices();
    ok &= yasvara::rild::registerRadioVoiceServices();
    ok &= yasvara::rild::registerRadioMessagingServices();
    ok &= yasvara::rild::registerRadioImsServices();

    if (!ok) {
        __android_log_print(ANDROID_LOG_WARN, kLogTag,
                            "One or more AIDL V5 Radio HAL registrations returned non-OK");
    }

    std::thread qrtr_thread([]() {
        while (g_running.load(std::memory_order_relaxed)) {
            auto t0 = std::chrono::steady_clock::now();
            int32_t rc = yasvara_rild_poll_once(250);
            drainIndications();
            if (rc <= 0) {
                auto elapsed = std::chrono::steady_clock::now() - t0;
                if (elapsed < std::chrono::milliseconds(10)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
            }
        }
    });

    // Block main thread with 0% CPU until SIGTERM or SIGINT signals g_shutdown_efd.
    struct pollfd pfd {};
    pfd.fd = efd;
    pfd.events = POLLIN;
    while (g_running.load(std::memory_order_relaxed)) {
        int prc = ::poll(&pfd, 1, -1);
        if (prc > 0 && (pfd.revents & POLLIN)) {
            uint64_t val = 0;
            ssize_t ignored = ::read(efd, &val, sizeof(val));
            (void)ignored;
            break;
        }
        if (prc < 0 && errno != EINTR) {
            break;
        }
    }

    g_running.store(false, std::memory_order_relaxed);
    yasvara_rild_shutdown_notify();
    if (qrtr_thread.joinable()) {
        qrtr_thread.join();
    }

    int close_fd = g_shutdown_efd.exchange(-1, std::memory_order_acq_rel);
    if (close_fd >= 0) {
        ::close(close_fd);
    }

    __android_log_print(ANDROID_LOG_INFO, kLogTag, "yasvara_rild exiting cleanly");
    return 0;
}
