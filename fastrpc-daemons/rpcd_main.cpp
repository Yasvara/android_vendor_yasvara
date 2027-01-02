// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

#include <android/log.h>
#include <dlfcn.h>
#include <signal.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <string_view>

#ifndef RPCD_TAG
#error "RPCD_TAG must be defined"
#endif
#ifndef RPCD_LISTENER_LIB
#error "RPCD_LISTENER_LIB must be defined"
#endif
#ifndef RPCD_LISTENER_SYM
#error "RPCD_LISTENER_SYM must be defined"
#endif
#ifndef RPCD_DEV_NODE
#error "RPCD_DEV_NODE must be defined"
#endif
#ifndef RPCD_DEV_FALLBACK
#define RPCD_DEV_FALLBACK ""
#endif
#ifndef RPCD_DEV_LEGACY
#define RPCD_DEV_LEGACY ""
#endif
#ifndef RPCD_RESTART_DELAY_MS
#define RPCD_RESTART_DELAY_MS 100
#endif
#ifndef RPCD_ENABLE_WAKELOCK
#define RPCD_ENABLE_WAKELOCK 0
#endif

namespace {

using ListenerStartFn = int (*)(int argc, char* argv[]);

constexpr int kAeeEconnRefused = static_cast<int>(0x8000040dU);

constexpr auto kStableRunThreshold = std::chrono::milliseconds(1000);
constexpr auto kRestartDelay = std::chrono::milliseconds(std::min(RPCD_RESTART_DELAY_MS, 25));
constexpr auto kMaxRestartDelay = std::chrono::milliseconds(100);
constexpr auto kDevicePollDelay = std::chrono::milliseconds(20);

std::atomic<bool> g_stop_requested{false};

void handle_signal(int /*sig*/) {
    g_stop_requested.store(true, std::memory_order_relaxed);
}

void install_signal_handlers() {
    struct sigaction sa {};
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
}

class DlHandle {
  public:
    explicit DlHandle(void* handle) noexcept : handle_(handle) {}
    ~DlHandle() {
        if (handle_ != nullptr && dlclose(handle_) != 0) {
            __android_log_print(ANDROID_LOG_WARN, RPCD_TAG, "dlclose failed: %s", dlerror());
        }
    }

    DlHandle(const DlHandle&) = delete;
    DlHandle& operator=(const DlHandle&) = delete;

    [[nodiscard]] void* get() const noexcept { return handle_; }
    [[nodiscard]] explicit operator bool() const noexcept { return handle_ != nullptr; }

  private:
    void* handle_;
};

bool is_fastrpc_device_present() noexcept {
    constexpr std::string_view kNodes[] = {
            RPCD_DEV_NODE,
            RPCD_DEV_FALLBACK,
            RPCD_DEV_LEGACY,
    };
    for (const std::string_view node : kNodes) {
        if (!node.empty() && ::access(node.data(), F_OK) == 0) {
            return true;
        }
    }
    return false;
}

void sleep_interruptible(std::chrono::milliseconds duration) noexcept {
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(duration).count();
    if (us > 0 && !g_stop_requested.load(std::memory_order_relaxed)) {
        ::usleep(static_cast<useconds_t>(us));
    }
}

#if RPCD_ENABLE_WAKELOCK
using RemoteHandleControlFn = int (*)(uint32_t req, void* data, uint32_t datalen);

constexpr uint32_t kDsprpcControlWakelock = 3;
constexpr int kAeeEunsupported = 0x14;
constexpr int kAeeEunsupportedHigh = static_cast<int>(0x80000414U);
constexpr int kAeeEunsupportedApi = 0x6c;

struct RemoteRpcControlWakelock {
    uint32_t enable;
};
static_assert(sizeof(RemoteRpcControlWakelock) == 4);

void try_enable_fastrpc_wakelock(void* dl_handle) noexcept {
    dlerror();
    auto* control_fn =
            reinterpret_cast<RemoteHandleControlFn>(dlsym(dl_handle, "remote_handle_control"));
    if (control_fn == nullptr) {
        __android_log_print(ANDROID_LOG_INFO, RPCD_TAG,
                            "remote_handle_control not exported; skipping wakelock setup");
        return;
    }

    RemoteRpcControlWakelock req{.enable = 1};
    const int err = control_fn(kDsprpcControlWakelock, &req, sizeof(req));
    if (err == 0) {
        __android_log_print(ANDROID_LOG_INFO, RPCD_TAG, "FastRPC wakelock control enabled");
    } else if (err == kAeeEunsupported || err == kAeeEunsupportedHigh ||
               err == kAeeEunsupportedApi) {
        __android_log_print(ANDROID_LOG_INFO, RPCD_TAG,
                            "FastRPC wakelock control not supported by transport (0x%x)",
                            static_cast<unsigned int>(err));
    } else {
        __android_log_print(ANDROID_LOG_WARN, RPCD_TAG,
                            "FastRPC wakelock control failed (0x%x)",
                            static_cast<unsigned int>(err));
    }
}
#endif

}  // namespace

int main(int argc, char* argv[]) {
    install_signal_handlers();

    __android_log_print(ANDROID_LOG_INFO, RPCD_TAG, "Starting FastRPC daemon (%s -> %s)",
                        RPCD_LISTENER_LIB, RPCD_LISTENER_SYM);

    bool logged_waiting_for_device = false;
    auto retry_delay = kRestartDelay;

    while (!g_stop_requested.load(std::memory_order_relaxed)) {
        if (!is_fastrpc_device_present()) {
            if (!logged_waiting_for_device) {
                __android_log_print(ANDROID_LOG_INFO, RPCD_TAG,
                                    "Waiting for FastRPC device %s", RPCD_DEV_NODE);
                logged_waiting_for_device = true;
            }
            sleep_interruptible(kDevicePollDelay);
            continue;
        }
        logged_waiting_for_device = false;

        const auto attempt_start = std::chrono::steady_clock::now();
        bool device_disabled = false;

        {
            DlHandle handle(dlopen(RPCD_LISTENER_LIB, RTLD_NOW));
            if (!handle) {
                __android_log_print(ANDROID_LOG_ERROR, RPCD_TAG, "dlopen(%s) failed: %s",
                                    RPCD_LISTENER_LIB, dlerror());
            } else {
#if RPCD_ENABLE_WAKELOCK
                try_enable_fastrpc_wakelock(handle.get());
#endif
                dlerror();
                auto* listener_start =
                        reinterpret_cast<ListenerStartFn>(dlsym(handle.get(), RPCD_LISTENER_SYM));
                if (listener_start == nullptr) {
                    __android_log_print(ANDROID_LOG_ERROR, RPCD_TAG, "dlsym(%s) failed: %s",
                                        RPCD_LISTENER_SYM, dlerror());
                } else {
                    __android_log_print(ANDROID_LOG_INFO, RPCD_TAG, "Invoking %s",
                                        RPCD_LISTENER_SYM);
                    const int err = listener_start(argc, argv);
                    __android_log_print(ANDROID_LOG_WARN, RPCD_TAG, "%s exited with 0x%x",
                                        RPCD_LISTENER_SYM, static_cast<unsigned int>(err));
                    if (err == kAeeEconnRefused) {
                        device_disabled = true;
                    }
                }
            }
        }

        if (device_disabled) {
            __android_log_print(ANDROID_LOG_INFO, RPCD_TAG,
                                "FastRPC device driver disabled; exiting cleanly");
            return 0;
        }

        const auto elapsed = std::chrono::steady_clock::now() - attempt_start;
        if (elapsed >= kStableRunThreshold) {
            retry_delay = kRestartDelay;
        }

        if (!g_stop_requested.load(std::memory_order_relaxed)) {
            __android_log_print(ANDROID_LOG_INFO, RPCD_TAG, "Restarting daemon after %lldms",
                                static_cast<long long>(retry_delay.count()));
            sleep_interruptible(retry_delay);
        }

        if (elapsed < kStableRunThreshold) {
            retry_delay = std::min(retry_delay * 2, std::max(kRestartDelay, kMaxRestartDelay));
        }
    }

    __android_log_print(ANDROID_LOG_INFO, RPCD_TAG, "Received stop signal; exiting cleanly");
    return 0;
}
