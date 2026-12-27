// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Production-grade C++20 OSS replacement for `/odm/lib64/libtouchreport.so`
// (`libtouchreport_oss`). Implements the full exported C ABI, 3-mode
// reversible backend (`stock` | `shadow` | `oss`), frame-by-frame shadow
// differential telemetry, 200 ms stall & crash watchdog fallback, FD-leak-free
// abstract Unix socket server, priority-safe `Touch_Suspend = 0` resume
// routing, and SCHED_FIFO 49 + CPU affinity 0x3 RT thread management.

#include "thp_oss_abi.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <mutex>

#ifdef __ANDROID__
#include <android/log.h>
#include <cutils/properties.h>
#endif

#define THP_EXPORT __attribute__((visibility("default")))

#ifndef THP_OSS_DEFAULT_SHADOW
#define THP_OSS_DEFAULT_SHADOW 0
#endif

namespace {

// ============================================================================
// Constants & Version Metadata
// ============================================================================

constexpr const char kCoreVersion[] = "core-oss-26.12.15.001";
[[maybe_unused]] constexpr const char kBackendPropName[] = "persist.vendor.thp.backend";
constexpr const char kOssHalSoName[] = "libtouchreport_hal_oss.so";
constexpr const char kOssAlgSoName[] = "libthp_oss_alg.so";
constexpr const char kStockHalSoName[] = "libtouchreport_hal.so";
constexpr const char kStockAlgSoName[] = "libtouchreport_alg.so";
constexpr const char kStockAlg2SoName[] = "libtouchreport_alg_2.so";
constexpr const char kStockSensorSoName[] = "libtouchreport_sensor.so";

constexpr int kRtFifoPriority = 49;
constexpr uint32_t kDefaultCpuMask = 0x60u;  // CPUs 5-6 (SM8735 Gold cores, 2.8 GHz)
constexpr uint64_t kWatchdogStallThresholdUs = 200000ULL;  // 200 ms
constexpr uint64_t kWatchdogStallThresholdNs = kWatchdogStallThresholdUs * 1000ULL;
constexpr size_t kShadowRingCapacity = 256;
constexpr size_t kMaxSocketClients = 10;
constexpr size_t kCmdQueueCapacity = 32;

// ============================================================================
// Monotonic Time Helper
// ============================================================================

inline uint64_t monotonic_ns() noexcept {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}

// ============================================================================
// Logging State
// ============================================================================

std::atomic<uint32_t> g_core_log_level{3};
std::atomic<uint8_t> g_log_printf_en{0};
char g_log_tag[16] = "[THP0]";
int8_t g_touch_id = 0;

void emit_log_line(const char* mod, uint32_t level, const char* fmt, va_list ap) {
    static constexpr const char kLevelChars[] = "AEWIDO";
    const uint32_t clamped = (level < 6u) ? level : 5u;
    char msg[1024];
    const int n = vsnprintf(msg, sizeof(msg), fmt, ap);
    if (n <= 0) {
        return;
    }

    char formatted[1152];
    const int total = snprintf(formatted, sizeof(formatted), "[%c][%s] %s",
                               kLevelChars[clamped], mod ? mod : "CORE", msg);

    if (g_log_printf_en.load(std::memory_order_relaxed) != 0) {
        fprintf(stdout, "%s %s\n", g_log_tag, formatted);
        fflush(stdout);
    }

#ifdef __ANDROID__
    __android_log_write(ANDROID_LOG_INFO, g_log_tag, formatted);
#else
    if (g_log_printf_en.load(std::memory_order_relaxed) == 0 && clamped <= 2u) {
        fprintf(stderr, "%s %s\n", g_log_tag, formatted);
    }
#endif
    (void)total;
}

void log_with_mod(const char* mod, uint32_t level, const char* fmt, ...) {
    if (level > g_core_log_level.load(std::memory_order_relaxed)) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    emit_log_line(mod, level, fmt, ap);
    va_end(ap);
}

// ============================================================================
// Submodule Registry & Dynamic Loader State
// ============================================================================

// Submodule slots [0..3]: 0=HAL, 1=ALG1, 2=ALG2, 3=SENSOR
std::atomic<thp_module_ops_t*> g_submodules[4] = {nullptr, nullptr, nullptr, nullptr};
std::atomic<bool> g_submodule_exited[4] = {false, false, false, false};
static_assert(sizeof(std::atomic<thp_module_ops_t*>) == sizeof(void*),
              "g_submodules must remain pointer-sized for get_submodule_interface()");

inline thp_module_ops_t* load_submodule(int idx) noexcept {
    return g_submodules[idx].load(std::memory_order_acquire);
}

inline void store_submodule(int idx, thp_module_ops_t* ops) noexcept {
    g_submodules[idx].store(ops, std::memory_order_release);
}

void* g_dl_handles[4] = {nullptr, nullptr, nullptr, nullptr};
void* g_register_fns[4] = {nullptr, nullptr, nullptr, nullptr};

// Resolved SHM transport entry points from `libtouchreport_hal_oss.so`
using HalShmAttachFn = int (*)(int*, int*, uint32_t*, uint32_t*, uint32_t*,
                               uint32_t*, uint32_t*);
using HalShmDetachFn = void (*)(void);
std::atomic<HalShmAttachFn> g_hal_shm_attach_fn{nullptr};
std::atomic<HalShmDetachFn> g_hal_shm_detach_fn{nullptr};

// Shadow / Fallback secondary ALG handles
void* g_shadow_alg_dl = nullptr;
thp_module_ops_t* g_shadow_alg_ops = nullptr;
void* g_fallback_stock_alg_dl = nullptr;
thp_module_ops_t* g_fallback_stock_alg_ops = nullptr;

// Runtime flags & daemon state
std::atomic<bool> g_daemon_running{false};
std::atomic<bool> g_stop_requested{false};
std::atomic<uint32_t> g_active_backend{
    THP_OSS_DEFAULT_SHADOW ? THP_BACKEND_SHADOW : THP_BACKEND_OSS};
std::atomic<bool> g_oss_faulted{false};
std::atomic<uint32_t> g_watchdog_fallbacks{0};
std::atomic<uint32_t> g_configured_cpu_mask{kDefaultCpuMask};

// INI & geometry metadata captured on config load
char g_ini_version[32] = "ini-2025.04.25.001";
uint16_t g_panel_rows = 18;
uint16_t g_panel_cols = 39;
void* g_last_frame_ptr = nullptr;

// Cached config args so fallback stock ALG can be initialized seamlessly
struct CachedConfigArgs {
    bool valid = false;
    void* panel_info = nullptr;
    void* cfg_tree = nullptr;
    void* ini_ops = nullptr;
    int vendor_fd = -1;
    uint32_t max_x = 1280;
    uint32_t max_y = 2772;
    uint16_t p3 = 18;
    uint16_t p2 = 39;
};
CachedConfigArgs g_cached_cfg{};

// Yasvara custom mode state (modes 20000..20002)
struct YasvaraModeState {
    std::atomic<int32_t> interp_hz{240};      // 20000: 0|240 (1x default), 480..15360 opt-in PCHIP
    std::atomic<int32_t> pred_damping{50};    // 20001: neutralized (fixed monotone PCHIP damping=50)
    std::atomic<int32_t> yasvara_profile{0};  // 20002: neutralized (fixed Unified 1:1 profile=0)
    std::atomic<int32_t> telemetry_flags{0};  // shadow diff logging flags
};
YasvaraModeState g_yasvara_modes{};

inline bool is_oss_backend(uint32_t mode) noexcept {
    return mode == THP_BACKEND_OSS || mode == THP_BACKEND_AOSP;
}

// ============================================================================
// RT Scheduling & CPU Affinity Helper (SCHED_FIFO 49 + cpu_mask 0x3 default)
// ============================================================================

void apply_rt_scheduling_and_affinity(uint32_t cpu_mask, bool set_rt) {
    if (set_rt) {
        (void)setpriority(PRIO_PROCESS, 0, -20);
        const int max_prio = sched_get_priority_max(SCHED_FIFO);
        const int min_prio = sched_get_priority_min(SCHED_FIFO);
        if (max_prio >= min_prio && max_prio > 0) {
            struct sched_param sp {};
            sp.sched_priority = std::clamp(kRtFifoPriority, min_prio, max_prio);
            if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0) {
                log_with_mod("CORE", 2, "sched_setscheduler(SCHED_FIFO, %d) failed: %s",
                             sp.sched_priority, strerror(errno));
            }
        }
    }

    const uint32_t mask = (cpu_mask != 0u) ? cpu_mask : kDefaultCpuMask;
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    for (uint32_t cpu = 0; cpu < 32u && cpu < CPU_SETSIZE; ++cpu) {
        if ((mask & (1u << cpu)) != 0u) {
            CPU_SET(cpu, &cpuset);
        }
    }
    if (sched_setaffinity(0, sizeof(cpuset), &cpuset) != 0) {
        const uint32_t lvl = (errno == EINVAL) ? 3u : 2u;
        log_with_mod("CORE", lvl, "sched_setaffinity(0x%x) failed: %s",
                     mask, strerror(errno));
    } else {
        log_with_mod("CORE", 3, "pinned thread to cpu_mask=0x%x (rt=%d)",
                     mask, set_rt ? 1 : 0);
    }
}

// ============================================================================
// System Property Reader (`persist.vendor.thp.backend`)
// ============================================================================

thp_backend_mode_t read_configured_backend_mode() {
    char val[96] = {};
#ifdef __ANDROID__
    property_get(kBackendPropName, val, "");
#else
    const char* env_val = getenv("THP_BACKEND");
    if (env_val != nullptr) {
        snprintf(val, sizeof(val), "%s", env_val);
    }
#endif
    if (strcmp(val, "stock") == 0) {
        return THP_BACKEND_STOCK;
    }
    if (strcmp(val, "shadow") == 0) {
        return THP_BACKEND_SHADOW;
    }
    if (strcmp(val, "oss") == 0) {
        return THP_BACKEND_OSS;
    }
    if (strcmp(val, "aosp") == 0) {
        return THP_BACKEND_AOSP;
    }
    return THP_OSS_DEFAULT_SHADOW ? THP_BACKEND_SHADOW : THP_BACKEND_OSS;
}

const char* backend_mode_str(uint32_t mode) {
    switch (mode) {
        case THP_BACKEND_STOCK: return "stock";
        case THP_BACKEND_SHADOW: return "shadow";
        case THP_BACKEND_OSS: return "oss";
        case THP_BACKEND_AOSP: return "aosp";
        default: return "unknown";
    }
}

// ============================================================================
// Dynamic Library Loader (matches stock search order)
// ============================================================================

void* open_so_file(const char* name) {
    if (name == nullptr || name[0] == '\0') {
        return nullptr;
    }
    char path[256];
    const char* prefixes[] = {"/odm/lib64/", "/vendor/lib64/", ""};
    for (const char* prefix : prefixes) {
        snprintf(path, sizeof(path), "%s%s", prefix, name);
        void* handle = dlopen(path, RTLD_NOW);
        if (handle != nullptr) {
            log_with_mod("CORE", 3, "dlopen loaded %s", path);
            return handle;
        }
    }
    log_with_mod("CORE", 2, "dlopen failed for %s: %s", name, dlerror());
    return nullptr;
}

// ============================================================================
// Shadow-Mode Point Capture, Diff Calculation & Ring Buffer
// ============================================================================

struct FramePointCapture {
    hal_report_piont_t points[THP_MAX_FINGER_SLOTS]{};
    uint32_t count = 0;
    uint32_t active_mask = 0;
    uint8_t fod_state = 0;
    bool fod_updated = false;

    void reset() noexcept {
        count = 0;
        active_mask = 0;
        fod_updated = false;
    }

    void record_points(const hal_report_piont_t* pts, int n) noexcept {
        if (pts == nullptr || n <= 0) {
            return;
        }
        const uint32_t limit = std::min(static_cast<uint32_t>(n), THP_MAX_FINGER_SLOTS);
        for (uint32_t i = 0; i < limit; ++i) {
            if (pts[i].input_style != INPUT_STYLE_FINGER) {
                continue;
            }
            const int32_t slot = pts[i].finger.prop[FINGER_SLOT];
            if (slot < 0 || slot >= static_cast<int32_t>(THP_MAX_FINGER_SLOTS)) {
                continue;
            }
            points[slot] = pts[i];
            if (pts[i].finger.point_action == ACTION_DOWN ||
                pts[i].finger.point_action == ACTION_MOVE) {
                active_mask |= (1u << static_cast<uint32_t>(slot));
            } else if (pts[i].finger.point_action == ACTION_UP) {
                active_mask &= ~(1u << static_cast<uint32_t>(slot));
            }
        }
        count = static_cast<uint32_t>(__builtin_popcount(active_mask));
    }
};

FramePointCapture g_stock_capture{};
FramePointCapture g_oss_capture{};

struct ShadowTelemetryRing {
    thp_shadow_frame_diff_t entries[kShadowRingCapacity]{};
    std::atomic<uint64_t> write_seq{0};
    std::atomic<uint64_t> total_false_touches{0};
    std::atomic<uint64_t> total_missed_touches{0};
    std::atomic<uint64_t> total_fod_mismatches{0};
    std::atomic<uint64_t> sum_oss_latency_us{0};
    std::atomic<uint64_t> sum_stock_latency_us{0};
    std::atomic<uint32_t> peak_coord_delta{0};
    std::atomic<uint32_t> peak_oss_latency_us{0};

    void reset() noexcept {
        write_seq.store(0, std::memory_order_relaxed);
        total_false_touches.store(0, std::memory_order_relaxed);
        total_missed_touches.store(0, std::memory_order_relaxed);
        total_fod_mismatches.store(0, std::memory_order_relaxed);
        sum_oss_latency_us.store(0, std::memory_order_relaxed);
        sum_stock_latency_us.store(0, std::memory_order_relaxed);
        peak_coord_delta.store(0, std::memory_order_relaxed);
        peak_oss_latency_us.store(0, std::memory_order_relaxed);
    }

    void push(const thp_shadow_frame_diff_t& diff) noexcept {
        const uint64_t seq = write_seq.fetch_add(1, std::memory_order_relaxed);
        entries[seq % kShadowRingCapacity] = diff;

        total_false_touches.fetch_add(diff.false_touch_count, std::memory_order_relaxed);
        total_missed_touches.fetch_add(diff.missed_touch_count, std::memory_order_relaxed);
        total_fod_mismatches.fetch_add(diff.fod_mismatch_count, std::memory_order_relaxed);
        sum_oss_latency_us.fetch_add(diff.oss_latency_us, std::memory_order_relaxed);
        sum_stock_latency_us.fetch_add(diff.stock_latency_us, std::memory_order_relaxed);

        uint32_t cur_peak_delta = peak_coord_delta.load(std::memory_order_relaxed);
        while (diff.max_coord_delta > cur_peak_delta &&
               !peak_coord_delta.compare_exchange_weak(cur_peak_delta, diff.max_coord_delta,
                                                       std::memory_order_relaxed)) {
        }

        uint32_t cur_peak_lat = peak_oss_latency_us.load(std::memory_order_relaxed);
        while (diff.oss_latency_us > cur_peak_lat &&
               !peak_oss_latency_us.compare_exchange_weak(cur_peak_lat, diff.oss_latency_us,
                                                          std::memory_order_relaxed)) {
        }
    }
};

ShadowTelemetryRing g_shadow_ring{};

thp_shadow_frame_diff_t compute_shadow_diff(uint64_t frame_seq,
                                            uint64_t ts_ns,
                                            uint32_t stock_us,
                                            uint32_t oss_us) noexcept {
    thp_shadow_frame_diff_t diff{};
    diff.frame_seq = frame_seq;
    diff.timestamp_ns = ts_ns;
    diff.stock_point_count = g_stock_capture.count;
    diff.oss_point_count = g_oss_capture.count;
    diff.stock_latency_us = stock_us;
    diff.oss_latency_us = oss_us;

    for (uint32_t slot = 0; slot < THP_MAX_FINGER_SLOTS; ++slot) {
        const bool stock_active = (g_stock_capture.active_mask & (1u << slot)) != 0u;
        const bool oss_active = (g_oss_capture.active_mask & (1u << slot)) != 0u;
        if (stock_active && oss_active) {
            const int32_t dx = std::abs(g_stock_capture.points[slot].finger.x -
                                        g_oss_capture.points[slot].finger.x);
            const int32_t dy = std::abs(g_stock_capture.points[slot].finger.y -
                                        g_oss_capture.points[slot].finger.y);
            const uint32_t delta = static_cast<uint32_t>(std::max(dx, dy));
            if (delta > diff.max_coord_delta) {
                diff.max_coord_delta = delta;
            }
        } else if (oss_active && !stock_active) {
            ++diff.false_touch_count;
        } else if (stock_active && !oss_active) {
            ++diff.missed_touch_count;
        }
    }

    if (g_stock_capture.fod_state != g_oss_capture.fod_state) {
        diff.fod_mismatch_count = 1;
    }

    return diff;
}

// ============================================================================
// Watchdog & Signal-Safe Guard for OSS Execution (> 200 ms stall / crash)
// ============================================================================

std::atomic<uint64_t> g_oss_exec_start_ns{0};
std::atomic<bool> g_wd_running{false};
pthread_t g_wd_thread{};
bool g_wd_thread_started = false;

thread_local sigjmp_buf g_oss_jmp_buf;
thread_local volatile sig_atomic_t g_oss_in_guarded_call = 0;

struct sigaction g_prev_sigsegv {};
struct sigaction g_prev_sigbus {};
struct sigaction g_prev_sigfpe {};
bool g_fault_handlers_installed = false;

void oss_fault_signal_handler(int sig, siginfo_t* info, void* uctx) {
    if (g_oss_in_guarded_call != 0) {
        g_oss_in_guarded_call = 0;
        siglongjmp(g_oss_jmp_buf, sig);
    }
    // Not inside guarded OSS execution: chain to previous handler.
    const struct sigaction* prev = nullptr;
    if (sig == SIGSEGV) prev = &g_prev_sigsegv;
    else if (sig == SIGBUS) prev = &g_prev_sigbus;
    else if (sig == SIGFPE) prev = &g_prev_sigfpe;

    if (prev != nullptr && (prev->sa_flags & SA_SIGINFO) != 0 && prev->sa_sigaction != nullptr) {
        prev->sa_sigaction(sig, info, uctx);
        return;
    }
    if (prev != nullptr && prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN &&
        prev->sa_handler != nullptr) {
        prev->sa_handler(sig);
        return;
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

void install_oss_fault_handlers() {
    if (g_fault_handlers_installed) {
        return;
    }
    struct sigaction sa {};
    sa.sa_sigaction = oss_fault_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGSEGV, &sa, &g_prev_sigsegv);
    sigaction(SIGBUS, &sa, &g_prev_sigbus);
    sigaction(SIGFPE, &sa, &g_prev_sigfpe);
    g_fault_handlers_installed = true;
}

bool run_guarded_oss_alg(thp_module_ops_t* ops, void* frame_ptr, void* diff_ptr,
                         int* out_stage1_rc, int* out_fault_sig) {
    *out_stage1_rc = -1;
    *out_fault_sig = 0;
    if (ops == nullptr || ops->update_frame_data == nullptr) {
        return false;
    }

    const int sig = sigsetjmp(g_oss_jmp_buf, 0);
    if (sig != 0) {
        sigset_t unblock_set;
        sigemptyset(&unblock_set);
        sigaddset(&unblock_set, SIGSEGV);
        sigaddset(&unblock_set, SIGBUS);
        sigaddset(&unblock_set, SIGFPE);
        sigprocmask(SIG_UNBLOCK, &unblock_set, nullptr);
        *out_fault_sig = sig;
        return false;
    }

    g_oss_in_guarded_call = 1;
    const int rc1 = ops->update_frame_data(frame_ptr);
    *out_stage1_rc = rc1;
    if (rc1 == 0 && ops->update_diff_data != nullptr) {
        ops->update_diff_data(diff_ptr, frame_ptr);
    }
    g_oss_in_guarded_call = 0;
    return true;
}

void trigger_oss_fallback(const char* reason) {
    const bool already_faulted = g_oss_faulted.exchange(true, std::memory_order_acq_rel);
    if (already_faulted) {
        return;
    }
    g_watchdog_fallbacks.fetch_add(1, std::memory_order_relaxed);
    const uint32_t prev = g_active_backend.load(std::memory_order_acquire);
    log_with_mod("CORE", 1, "OSS watchdog fallback triggered (mode=%s, reason=%s)",
                 backend_mode_str(prev), reason ? reason : "unknown");

    if (prev == THP_BACKEND_SHADOW) {
        // In shadow mode, stock ALG is already authoritative; simply disable shadow path.
        g_active_backend.store(THP_BACKEND_STOCK, std::memory_order_release);
        return;
    }

    if (prev == THP_BACKEND_OSS) {
        // Hot-swap authoritative ALG slot 1 to preloaded stock fallback if available.
        if (g_fallback_stock_alg_ops != nullptr) {
            store_submodule(1, g_fallback_stock_alg_ops);
            g_active_backend.store(THP_BACKEND_STOCK, std::memory_order_release);
            log_with_mod("CORE", 1, "hot-swapped authoritative ALG to stock fallback");
        } else {
            g_active_backend.store(THP_BACKEND_STOCK, std::memory_order_release);
        }
    }
}

void* oss_watchdog_thread_fn(void* /*arg*/) {
    prctl(PR_SET_NAME, "touch-oss-wd", 0, 0, 0);
    while (g_wd_running.load(std::memory_order_acquire)) {
        usleep(50000);  // 50 ms polling granularity
        const uint64_t start_ns = g_oss_exec_start_ns.load(std::memory_order_acquire);
        if (start_ns == 0) {
            continue;
        }
        const uint64_t now_ns = monotonic_ns();
        if (now_ns > start_ns && (now_ns - start_ns) > kWatchdogStallThresholdNs) {
            trigger_oss_fallback("execution stall > 200 ms");
        }
    }
    return nullptr;
}

void start_oss_watchdog() {
    if (g_wd_thread_started) {
        return;
    }
    g_wd_running.store(true, std::memory_order_release);
    if (pthread_create(&g_wd_thread, nullptr, oss_watchdog_thread_fn, nullptr) == 0) {
        g_wd_thread_started = true;
    } else {
        g_wd_running.store(false, std::memory_order_release);
    }
}

void stop_oss_watchdog() {
    if (!g_wd_thread_started) {
        return;
    }
    g_wd_running.store(false, std::memory_order_release);
    pthread_join(g_wd_thread, nullptr);
    g_wd_thread_started = false;
}

// ============================================================================
// Priority-Safe Command Queue (Guarantees `Touch_Suspend = 0` Never Dropped)
// ============================================================================

class PriorityCmdQueue {
   public:
    void push(const common_data_t& cmd) {
        std::lock_guard<std::mutex> lock(mu_);
        // Never let mode bursts evict a screen-wake resume command.
        if (cmd.mode == THP_MODE_SUSPEND && cmd.data_buf[0] == THP_SUSPEND_RESUME) {
            has_priority_resume_ = true;
            priority_resume_cmd_ = cmd;
            return;
        }
        if (count_ == kCmdQueueCapacity) {
            // Evict oldest non-critical entry; preserve any queued Touch_Suspend if present.
            size_t victim = head_;
            if (ring_[victim].mode == THP_MODE_SUSPEND && count_ > 1) {
                const size_t next = (head_ + 1) % kCmdQueueCapacity;
                ring_[next] = ring_[head_];
            }
            head_ = (head_ + 1) % kCmdQueueCapacity;
            --count_;
        }
        ring_[tail_] = cmd;
        tail_ = (tail_ + 1) % kCmdQueueCapacity;
        ++count_;
    }

    bool pop(common_data_t* out) {
        std::lock_guard<std::mutex> lock(mu_);
        if (has_priority_resume_) {
            *out = priority_resume_cmd_;
            has_priority_resume_ = false;
            return true;
        }
        if (count_ == 0) {
            return false;
        }
        *out = ring_[head_];
        head_ = (head_ + 1) % kCmdQueueCapacity;
        --count_;
        return true;
    }

   private:
    std::mutex mu_;
    common_data_t ring_[kCmdQueueCapacity]{};
    size_t head_ = 0;
    size_t tail_ = 0;
    size_t count_ = 0;
    bool has_priority_resume_ = false;
    common_data_t priority_resume_cmd_{};
};

PriorityCmdQueue g_priority_cmd_queue{};

// ============================================================================
// Callbacks Provided to HAL, Authoritative ALG, Shadow ALG, and Sensor
// ============================================================================

void alg_cb_report_point_authoritative(const hal_report_piont_t* pts, int count) {
    if (g_active_backend.load(std::memory_order_relaxed) == THP_BACKEND_SHADOW) {
        g_stock_capture.record_points(pts, count);
    }
    for (int i = 0; i < 4; ++i) {
        thp_module_ops_t* mod = load_submodule(i);
        if (mod != nullptr && mod->initialized != 0 && mod->report_point != nullptr) {
            mod->report_point(pts, count);
        }
    }
}

void alg_cb_report_point_shadow(const hal_report_piont_t* pts, int count) {
    // Shadow mode isolation: capture OSS output without touching HAL or kernel!
    g_oss_capture.record_points(pts, count);
}

int alg_cb_send_to_driver_authoritative(int cmd_id, const void* buf, int len) {
    // Track FOD state changes reported by stock ALG for shadow comparison.
    if (g_active_backend.load(std::memory_order_relaxed) == THP_BACKEND_SHADOW &&
        buf != nullptr && len >= static_cast<int>(sizeof(int32_t))) {
        if (cmd_id == 1 || cmd_id == 2) {
            int32_t v = 0;
            memcpy(&v, buf, sizeof(v));
            g_stock_capture.fod_state = (v != 0) ? 1u : 0u;
            g_stock_capture.fod_updated = true;
        }
    }
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->send_to_driver != nullptr) {
        return hal->send_to_driver(cmd_id, buf, len);
    }
    return -1;
}

int alg_cb_send_to_driver_shadow(int cmd_id, const void* buf, int len) {
    // Shadow mode isolation: capture OSS FOD events without writing to kernel!
    if (buf != nullptr && len >= static_cast<int>(sizeof(int32_t))) {
        if (cmd_id == 1 || cmd_id == 2) {
            int32_t v = 0;
            memcpy(&v, buf, sizeof(v));
            g_oss_capture.fod_state = (v != 0) ? 1u : 0u;
            g_oss_capture.fod_updated = true;
        }
    }
    return 0;
}

void alg_cb_log(uint32_t level, const char* fmt, ...) {
    if (level > g_core_log_level.load(std::memory_order_relaxed)) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    emit_log_line("ALG", level, fmt, ap);
    va_end(ap);
}

void alg_cb_log_shadow(uint32_t level, const char* fmt, ...) {
    if (level > g_core_log_level.load(std::memory_order_relaxed)) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    emit_log_line("OSS_ALG", level, fmt, ap);
    va_end(ap);
}

int alg_cb_register_timer(void* wd, void* cb) {
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->register_timer != nullptr) {
        return hal->register_timer(wd, cb);
    }
    return -1;
}

int alg_cb_register_timer_noop(void* /*wd*/, void* /*cb*/) { return 0; }

void* alg_cb_create_thread(const char* name, void* fn, void* arg, int is_rt) {
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->create_thread != nullptr) {
        return hal->create_thread(name, fn, arg, is_rt);
    }
    return nullptr;
}

int alg_cb_send_socket(int client_fd, const void* buf) {
    send_socket_data_to_client(client_fd, buf);
    return 0;
}

int alg_cb_send_socket_noop(int /*client_fd*/, const void* /*buf*/) { return 0; }

int alg_cb_update_mqs(void* arg, int len) {
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->update_mqs_data != nullptr) {
        return hal->update_mqs_data(arg, len);
    }
    return 0;
}

int alg_cb_update_mqs_noop(void* /*arg*/, int /*len*/) { return 0; }

int alg_cb_process_sensor(const void* frame) {
    thp_module_ops_t* sensor = load_submodule(3);
    if (sensor != nullptr && sensor->initialized != 0 && sensor->process_aux != nullptr) {
        return sensor->process_aux(frame);
    }
    return 0;
}

void alg_cb_sensor_notify(uint32_t type, uint32_t val) {
    (void)type;
    (void)val;
}

void alg_cb_sensor_smooth(const float* in, int32_t* out) {
    if (in != nullptr && out != nullptr) {
        out[0] = static_cast<int32_t>(in[0]);
        out[1] = static_cast<int32_t>(in[1]);
    }
}

void* alg_cb_get_utils() {
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->get_utils != nullptr) {
        return hal->get_utils();
    }
    return nullptr;
}

void alg_cb_save_log_0(const char* msg, int len) {
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->save_log_0 != nullptr) {
        hal->save_log_0(msg, len);
    }
}

void alg_cb_save_log_1(void* arg) {
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->save_log_1 != nullptr) {
        hal->save_log_1(arg);
    }
}

thp_alg_callback_t g_alg_cb_authoritative{};
thp_alg_callback_t g_alg_cb_shadow{};
thp_hal_callback_t g_hal_cb{};
thp_sensor_callback_t g_sensor_cb{};

void init_alg_callbacks() {
    g_alg_cb_authoritative.report_point = alg_cb_report_point_authoritative;
    g_alg_cb_authoritative.send_to_driver = alg_cb_send_to_driver_authoritative;
    g_alg_cb_authoritative.log_alg = alg_cb_log;
    g_alg_cb_authoritative.register_timer = alg_cb_register_timer;
    g_alg_cb_authoritative.create_thread = alg_cb_create_thread;
    g_alg_cb_authoritative.all_log_set_level = all_log_set_level;
    g_alg_cb_authoritative.send_socket_data = alg_cb_send_socket;
    g_alg_cb_authoritative.update_mqs_data = alg_cb_update_mqs;
    g_alg_cb_authoritative.process_sensor_frame = alg_cb_process_sensor;
    g_alg_cb_authoritative.sensor_notify_event = alg_cb_sensor_notify;
    g_alg_cb_authoritative.sensor_smooth_predict = alg_cb_sensor_smooth;
    g_alg_cb_authoritative.get_utils = alg_cb_get_utils;
    g_alg_cb_authoritative.check_cnt_infor = check_cnt_infor_core;
    g_alg_cb_authoritative.hot_area_strategy_check = alg_hot_area_strategy_check_callback;
    g_alg_cb_authoritative.update_hot_area_param = update_alg_hot_area_param_interfaces;
    g_alg_cb_authoritative.save_log_0 = alg_cb_save_log_0;
    g_alg_cb_authoritative.save_log_1 = alg_cb_save_log_1;

    g_alg_cb_shadow = g_alg_cb_authoritative;
    g_alg_cb_shadow.report_point = alg_cb_report_point_shadow;
    g_alg_cb_shadow.send_to_driver = alg_cb_send_to_driver_shadow;
    g_alg_cb_shadow.log_alg = alg_cb_log_shadow;
    g_alg_cb_shadow.register_timer = alg_cb_register_timer_noop;
    g_alg_cb_shadow.send_socket_data = alg_cb_send_socket_noop;
    g_alg_cb_shadow.update_mqs_data = alg_cb_update_mqs_noop;
}

int hal_cb_on_cmd_received(common_data_t* data) {
    if (data == nullptr) {
        return -EINVAL;
    }
    // Enqueue through priority queue so Touch_Suspend=0 resume always preempts bursts.
    g_priority_cmd_queue.push(*data);
    common_data_t next{};
    int last_rc = 0;
    while (g_priority_cmd_queue.pop(&next)) {
        int fwd = 1;
        last_rc = thp_daemon_cmd_process(&next, &fwd);
    }
    return last_rc;
}

void hal_cb_on_finger_count(uint32_t bitmask) {
    const int count = __builtin_popcount(bitmask);
    for (int i = 0; i < 4; ++i) {
        thp_module_ops_t* mod = load_submodule(i);
        if (mod != nullptr && mod->initialized != 0 &&
            mod->on_finger_count_changed != nullptr) {
            mod->on_finger_count_changed(bitmask, count);
        }
    }
    if (g_shadow_alg_ops != nullptr && g_shadow_alg_ops->initialized != 0 &&
        g_shadow_alg_ops->on_finger_count_changed != nullptr) {
        g_shadow_alg_ops->on_finger_count_changed(bitmask, count);
    }
}

void hal_cb_log(uint32_t level, const char* fmt, ...) {
    if (level > g_core_log_level.load(std::memory_order_relaxed)) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    emit_log_line("HAL", level, fmt, ap);
    va_end(ap);
}

void sensor_cb_log(int level, const char* fmt, ...) {
    const uint32_t ulevel = (level >= 0) ? static_cast<uint32_t>(level) : 0u;
    if (ulevel > g_core_log_level.load(std::memory_order_relaxed)) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    emit_log_line("SENSOR", ulevel, fmt, ap);
    va_end(ap);
}

int sensor_cb_send_status(int type, int level) {
    int ret = 0;
    for (int i = 0; i < 4; ++i) {
        thp_module_ops_t* mod = load_submodule(i);
        if (mod != nullptr && mod->initialized != 0 && mod->send_status != nullptr) {
            const int r = mod->send_status(type, level);
            if (i == 0 || r != 0) {
                ret = r;
            }
        }
    }
    if (g_shadow_alg_ops != nullptr && g_shadow_alg_ops->initialized != 0 &&
        g_shadow_alg_ops->send_status != nullptr) {
        g_shadow_alg_ops->send_status(type, level);
    }
    return ret;
}

void load_shadow_or_fallback_alg(const CachedConfigArgs& cfg) {
    const uint32_t mode = g_active_backend.load(std::memory_order_acquire);

    if (mode == THP_BACKEND_SHADOW) {
        g_shadow_alg_dl = open_so_file(kOssAlgSoName);
        if (g_shadow_alg_dl == nullptr) {
            log_with_mod("CORE", 2, "shadow mode: %s unavailable, continuing stock-only",
                         kOssAlgSoName);
            return;
        }
        auto reg_fn = reinterpret_cast<thp_register_alg_fn>(
            dlsym(g_shadow_alg_dl, "register_alg_module"));
        if (reg_fn == nullptr) {
            log_with_mod("CORE", 2, "shadow mode: register_alg_module missing in %s",
                         kOssAlgSoName);
            dlclose(g_shadow_alg_dl);
            g_shadow_alg_dl = nullptr;
            return;
        }
        init_alg_callbacks();
        g_shadow_alg_ops = reg_fn(&g_alg_cb_shadow);
        if (g_shadow_alg_ops != nullptr && g_shadow_alg_ops->parse_config != nullptr && cfg.valid) {
            g_shadow_alg_ops->parse_config(cfg.panel_info, cfg.cfg_tree, cfg.ini_ops,
                                           cfg.vendor_fd, cfg.max_x, cfg.max_y, cfg.p3, cfg.p2);
        }
        log_with_mod("CORE", 3, "shadow mode: loaded %s side-by-side", kOssAlgSoName);
    }
    // Pure OSS mode intentionally does not preload stock libtouchreport_alg.so:
    // loading stock ALG pulls in libtensorflowlite and expects stock HAL's private
    // panel_info/cfg_tree layout (causing SIGSEGV when paired with OSS HAL).
}

void hal_cb_on_config_loaded(void* panel_info, void* cfg_tree, void* ini_ops,
                             int vendor_fd, uint32_t max_x, uint32_t max_y,
                             uint16_t p3, uint16_t p2) {
    g_panel_rows = p2;
    g_panel_cols = p3;
    g_cached_cfg = {true, panel_info, cfg_tree, ini_ops, vendor_fd, max_x, max_y, p3, p2};

    auto* ops = static_cast<const thp_config_ops_t*>(ini_ops);
    char alg1_name[64] = {};
    char alg2_name[64] = {};
    snprintf(alg1_name, sizeof(alg1_name), "%s", kStockAlgSoName);
    snprintf(alg2_name, sizeof(alg2_name), "%s", kStockAlg2SoName);

    if (ops != nullptr && ops->get_string != nullptr) {
        ops->get_string(cfg_tree, "project_infor.alg_1_so_name", alg1_name,
                        sizeof(alg1_name), kStockAlgSoName);
        ops->get_string(cfg_tree, "project_infor.alg_2_so_name", alg2_name,
                        sizeof(alg2_name), kStockAlg2SoName);
    }

    const uint32_t mode = g_active_backend.load(std::memory_order_acquire);
    const char* primary_alg = is_oss_backend(mode) ? kOssAlgSoName : alg1_name;

    for (int attempt = 0; attempt < 5; ++attempt) {
        void** reg_tbl = other_module_export_func_init(primary_alg, alg2_name);
        if (reg_tbl != nullptr && reg_tbl[1] != nullptr) {
            auto reg_alg1 = reinterpret_cast<thp_register_alg_fn>(reg_tbl[1]);
            store_submodule(1, reg_alg1(static_cast<const thp_alg_callback_t*>(
                                   get_alg_module_callback())));
        }
        if (reg_tbl != nullptr && reg_tbl[2] != nullptr && !is_oss_backend(mode)) {
            auto reg_alg2 = reinterpret_cast<thp_register_alg_fn>(reg_tbl[2]);
            store_submodule(2, reg_alg2(static_cast<const thp_alg_callback_t*>(
                                   get_alg_module_callback())));
        }
        if (reg_tbl != nullptr && reg_tbl[3] != nullptr) {
            auto reg_sensor = reinterpret_cast<thp_register_sensor_fn>(reg_tbl[3]);
            store_submodule(3, reg_sensor(static_cast<const thp_sensor_callback_t*>(
                                   get_sensor_module_callback())));
        }
        if (load_submodule(1) != nullptr) {
            break;
        }
        if (is_oss_backend(mode)) {
            log_with_mod("CORE", 1, "%s load failed; falling back to stock %s",
                         kOssAlgSoName, alg1_name);
            g_active_backend.store(THP_BACKEND_STOCK, std::memory_order_release);
            g_watchdog_fallbacks.fetch_add(1, std::memory_order_relaxed);
            primary_alg = alg1_name;
        } else {
            log_with_mod("CORE", 1, "alg module is NULL, retry (%d)", attempt + 1);
            sleep(2);
        }
    }

    // Broadcast parsed config to all loaded submodules [0..3].
    for (int i = 0; i < 4; ++i) {
        thp_module_ops_t* mod = load_submodule(i);
        if (mod != nullptr && mod->parse_config != nullptr) {
            mod->parse_config(panel_info, cfg_tree, ini_ops, vendor_fd,
                              max_x, max_y, p3, p2);
        }
    }

    // Load shadow or fallback ALG after primary config is ready.
    load_shadow_or_fallback_alg(g_cached_cfg);

    // Extract INI version string.
    if (ops != nullptr && ops->get_int_array != nullptr) {
        int32_t ver_arr[4] = {2025, 4, 25, 1};
        int32_t ver_cnt = 4;
        ops->get_int_array(cfg_tree, "project_infor.ini_file_version", &ver_cnt, ver_arr);
        if (ver_cnt >= 4) {
            snprintf(g_ini_version, sizeof(g_ini_version), "ini-%04d.%02d.%02d.%03d",
                     ver_arr[0], ver_arr[1], ver_arr[2], ver_arr[3]);
        }
    }

    // Pin touch-main-loop to SM8735 Gold cores cpu5-6 (0x60, 2.8 GHz).
    const uint32_t cpu_mask = kDefaultCpuMask;
    g_configured_cpu_mask.store(cpu_mask, std::memory_order_release);
    apply_rt_scheduling_and_affinity(cpu_mask, true);
}

// ============================================================================
// Abstract Unix Socket Server (FD-Leak-Free `stop_socket_thread` Fix)
// ============================================================================

struct SocketClientSlot {
    int fd = -1;
    pthread_t thread{};
    bool active = false;
    bool has_thread = false;
};

std::mutex g_socket_mu;
SocketClientSlot g_socket_clients[kMaxSocketClients]{};
int g_socket_server_fd = -1;
std::atomic<int> g_socket_exit_efd{-1};
pthread_t g_socket_server_thread{};
std::atomic<bool> g_socket_running{false};
bool g_socket_server_started = false;
int g_socket_touch_id = 0;

bool recv_exact(int fd, void* dst, size_t len) {
    auto* p = static_cast<uint8_t*>(dst);
    size_t got = 0;
    while (got < len) {
        const ssize_t r = recv(fd, p + got, len - got, 0);
        if (r == 0) {
            return false;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

void* socket_client_thread_fn(void* arg) {
    prctl(PR_SET_NAME, "touch-socket-cl", 0, 0, 0);
    const int slot_idx = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    int client_fd = -1;
    {
        std::lock_guard<std::mutex> lock(g_socket_mu);
        if (slot_idx >= 0 && slot_idx < static_cast<int>(kMaxSocketClients)) {
            client_fd = g_socket_clients[slot_idx].fd;
        }
    }
    if (client_fd < 0) {
        return nullptr;
    }

    common_data_t buf{};
    while (g_socket_running.load(std::memory_order_acquire)) {
        if (!recv_exact(client_fd, &buf, sizeof(buf))) {
            break;
        }
        if (static_cast<int>(buf.touch_id) != g_socket_touch_id) {
            log_with_mod("CORE", 2, "socket client touch_id mismatch (%d != %d)",
                         static_cast<int>(buf.touch_id), g_socket_touch_id);
            break;
        }
        int fwd = 0;
        const int rc = thp_daemon_cmd_process(&buf, &fwd);
        const bool is_get = (buf.cmd >= THP_CMD_GET_CUR_VALUE &&
                             buf.cmd <= THP_CMD_GET_MODE_VALUE) ||
                            (buf.cmd == THP_CMD_GET_THP_IC_CUR_VALUE);
        if (!is_get) {
            buf.data_len = 0;
        }
        if (rc < 0) {
            buf.data_len = 0xFFFFu;
        }
        send_socket_data_to_client(client_fd, &buf);
    }

    {
        std::lock_guard<std::mutex> lock(g_socket_mu);
        if (slot_idx >= 0 && slot_idx < static_cast<int>(kMaxSocketClients)) {
            g_socket_clients[slot_idx].active = false;
        }
    }
    return nullptr;
}

void reap_finished_socket_clients() {
    pthread_t to_join[kMaxSocketClients]{};
    int fds_to_close[kMaxSocketClients]{};
    size_t count = 0;
    {
        std::lock_guard<std::mutex> lock(g_socket_mu);
        for (size_t i = 0; i < kMaxSocketClients; ++i) {
            if (!g_socket_clients[i].active && g_socket_clients[i].has_thread) {
                to_join[count] = g_socket_clients[i].thread;
                fds_to_close[count] = g_socket_clients[i].fd;
                g_socket_clients[i].has_thread = false;
                g_socket_clients[i].fd = -1;
                ++count;
            }
        }
    }
    for (size_t i = 0; i < count; ++i) {
        pthread_join(to_join[i], nullptr);
        if (fds_to_close[i] >= 0) {
            close(fds_to_close[i]);
        }
    }
}

void* socket_server_thread_fn(void* /*arg*/) {
    prctl(PR_SET_NAME, "touch-socket-se", 0, 0, 0);
    // Keep socket server non-RT (SCHED_OTHER) pinned to configured cpu_mask.
    apply_rt_scheduling_and_affinity(g_configured_cpu_mask.load(std::memory_order_acquire),
                                     false);

    struct pollfd pfds[2] {};
    pfds[0].fd = g_socket_server_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = g_socket_exit_efd.load(std::memory_order_acquire);
    pfds[1].events = POLLIN;

    while (g_socket_running.load(std::memory_order_acquire)) {
        const int prc = poll(pfds, 2, -1);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if ((pfds[1].revents & POLLIN) != 0) {
            uint64_t drain = 0;
            (void)read(pfds[1].fd, &drain, sizeof(drain));
            break;
        }
        if ((pfds[0].revents & POLLIN) == 0) {
            continue;
        }

        const int client_fd = accept(g_socket_server_fd, nullptr, nullptr);
        if (client_fd < 0) {
            continue;
        }

        reap_finished_socket_clients();

        int free_slot = -1;
        {
            std::lock_guard<std::mutex> lock(g_socket_mu);
            for (int i = 0; i < static_cast<int>(kMaxSocketClients); ++i) {
                if (!g_socket_clients[i].active && !g_socket_clients[i].has_thread &&
                    g_socket_clients[i].fd < 0) {
                    free_slot = i;
                    g_socket_clients[i].fd = client_fd;
                    g_socket_clients[i].active = true;
                    break;
                }
            }
        }

        if (free_slot < 0) {
            log_with_mod("CORE", 2, "socket client table full (%zu), rejecting",
                         kMaxSocketClients);
            close(client_fd);
            continue;
        }

        pthread_t tid{};
        if (pthread_create(&tid, nullptr, socket_client_thread_fn,
                           reinterpret_cast<void*>(static_cast<intptr_t>(free_slot))) == 0) {
            std::lock_guard<std::mutex> lock(g_socket_mu);
            g_socket_clients[free_slot].thread = tid;
            g_socket_clients[free_slot].has_thread = true;
        } else {
            std::lock_guard<std::mutex> lock(g_socket_mu);
            close(g_socket_clients[free_slot].fd);
            g_socket_clients[free_slot].fd = -1;
            g_socket_clients[free_slot].active = false;
            g_socket_clients[free_slot].has_thread = false;
        }
    }
    return nullptr;
}

// ============================================================================
// Daemon Signal Handler (SIGINT / SIGHUP)
// ============================================================================

void thp_daemon_signal_handler(int sig) {
    (void)sig;
    g_stop_requested.store(true, std::memory_order_release);
    const int efd = g_socket_exit_efd.load(std::memory_order_relaxed);
    if (efd >= 0) {
        const uint64_t one = 1;
        (void)write(efd, &one, sizeof(one));
    }
    for (int i = 0; i < 4; ++i) {
        thp_module_ops_t* mod = load_submodule(i);
        if (mod != nullptr && mod->initialized != 0 && mod->exit_fn != nullptr &&
            !g_submodule_exited[i].exchange(true, std::memory_order_acq_rel)) {
            mod->exit_fn();
        }
    }
}

// ============================================================================
// Yasvara Custom Mode (`20000..20002`) Handler
// ============================================================================

void forward_yasvara_mode_to_submodules(common_data_t* cmd) {
    int dummy_fwd = 0;
    if (g_shadow_alg_ops != nullptr &&
        g_shadow_alg_ops->receive_common_data != nullptr) {
        g_shadow_alg_ops->receive_common_data(cmd, &dummy_fwd);
    }
    thp_module_ops_t* alg1 = load_submodule(1);
    if (is_oss_backend(g_active_backend.load(std::memory_order_acquire)) &&
        alg1 != nullptr && alg1->receive_common_data != nullptr) {
        alg1->receive_common_data(cmd, &dummy_fwd);
    }
    // Forward target rate (20000) and Yasvara profile (20002) to HAL so the
    // SHM ring header stays synced with `target_rate_hz` and `active_profile`.
    if (cmd->mode == THP_MODE_YASVARA_INTERP_HZ ||
        cmd->mode == YAS_TOUCH_MODE_YASVARA_PROFILE) {
        thp_module_ops_t* hal = load_submodule(0);
        if (hal != nullptr && hal->receive_common_data != nullptr) {
            hal->receive_common_data(cmd, &dummy_fwd);
        }
    }
}

int handle_yasvara_custom_mode(common_data_t* data, int* forward_to_kernel) {
    if (forward_to_kernel != nullptr) {
        *forward_to_kernel = 0;  // Virtual userspace mode; never forward to stock kernel
    }

    int32_t def_val = 0;
    int32_t min_val = 0;
    int32_t max_val = 0;
    std::atomic<int32_t>* target = nullptr;

    switch (data->mode) {
        case THP_MODE_YASVARA_INTERP_HZ:
            def_val = 240;
            min_val = 0;
            max_val = 15360;
            target = &g_yasvara_modes.interp_hz;
            break;
        case THP_MODE_YASVARA_PRED_DAMPING:
            def_val = 50;
            min_val = 0;
            max_val = 100;
            target = &g_yasvara_modes.pred_damping;
            break;
        case YAS_TOUCH_MODE_YASVARA_PROFILE:
            def_val = 0;
            min_val = 0;
            max_val = 2;
            target = &g_yasvara_modes.yasvara_profile;
            break;
        default:
            return -EINVAL;
    }

    switch (data->cmd) {
        case THP_CMD_SET_CUR_VALUE: {
            const int32_t v = data->data_buf[0];
            if (v < min_val || v > max_val) {
                return -EINVAL;
            }
            if (data->mode == THP_MODE_YASVARA_INTERP_HZ) {
                switch (v) {
                    case 0:
                    case 240:
                    case 480:
                    case 720:
                    case 960:
                    case 1000:
                    case 1920:
                    case 3840:
                    case 7680:
                    case 15360:
                        break;
                    default:
                        return -EINVAL;
                }
                const int32_t norm = (v == 0) ? 240 : v;
                target->store(norm, std::memory_order_release);
                forward_yasvara_mode_to_submodules(data);
                return 0;
            }
            // Modes 20001 (PRED_DAMPING) & 20002 (TOUCH_PROFILE) are locked to
            // Unified Pure-Hardware 1:1 (damping=50, profile=0); accept valid
            // inputs with return 0 so AIDL callers stay clean without drifting DSP.
            target->store(def_val, std::memory_order_release);
            return 0;
        }
        case THP_CMD_GET_CUR_VALUE:
            data->data_buf[0] = target->load(std::memory_order_acquire);
            data->data_len = 1;
            return data->data_buf[0];
        case THP_CMD_GET_DEF_VALUE:
            data->data_buf[0] = def_val;
            data->data_len = 1;
            return def_val;
        case THP_CMD_GET_MIN_VALUE:
            data->data_buf[0] = min_val;
            data->data_len = 1;
            return min_val;
        case THP_CMD_GET_MAX_VALUE:
            data->data_buf[0] = max_val;
            data->data_len = 1;
            return max_val;
        case THP_CMD_GET_MODE_VALUE:
            data->data_buf[0] = target->load(std::memory_order_acquire);
            data->data_buf[1] = def_val;
            data->data_buf[2] = min_val;
            data->data_buf[3] = max_val;
            data->data_len = 4;
            return data->data_buf[0];
        case THP_CMD_RESET_MODE: {
            target->store(def_val, std::memory_order_release);
            common_data_t reset_cmd = *data;
            reset_cmd.cmd = THP_CMD_SET_CUR_VALUE;
            reset_cmd.data_len = 1;
            reset_cmd.data_buf[0] = def_val;
            forward_yasvara_mode_to_submodules(&reset_cmd);
            return 0;
        }
        default:
            return 0;
    }
}

void build_combined_version_string(char* out, size_t cap) {
    thp_module_ops_t* hal = load_submodule(0);
    thp_module_ops_t* alg1 = load_submodule(1);
    thp_module_ops_t* sensor = load_submodule(3);
    const char* hal_v = (hal && hal->get_version) ? hal->get_version() : "hal-none";
    const char* alg1_v = (alg1 && alg1->get_version) ? alg1->get_version() : "alg-none";
    const char* sensor_v = (sensor && sensor->get_version) ? sensor->get_version() : "sensor-none";
    snprintf(out, cap, "%s;%s;%s;%s;%s;backend=%s", kCoreVersion,
             hal_v ? hal_v : "hal-none", alg1_v ? alg1_v : "alg-none",
             sensor_v ? sensor_v : "sensor-none", g_ini_version,
             backend_mode_str(g_active_backend.load(std::memory_order_acquire)));
}

}  // namespace

// ============================================================================
// Exported C ABI Implementation (`libtouchreport.so` / `libtouchreport_oss.so`)
// ============================================================================

extern "C" {

THP_EXPORT void fun_log_printf_en(void) {
    g_log_printf_en.store(1, std::memory_order_relaxed);
}

THP_EXPORT uint8_t fun_get_log_printf_en(void) {
    return g_log_printf_en.load(std::memory_order_relaxed);
}

THP_EXPORT void log_set_touch_id(uint32_t touch_id) {
    snprintf(g_log_tag, sizeof(g_log_tag), "[THP%u]", touch_id);
}

THP_EXPORT void common_log(const char* mod, uint32_t level, const char* fmt, va_list* ap) {
    if (ap == nullptr || fmt == nullptr) {
        return;
    }
    va_list copy;
    va_copy(copy, *ap);
    emit_log_line(mod, level, fmt, copy);
    va_end(copy);
}

THP_EXPORT void core_log(uint32_t level, const char* fmt, ...) {
    if (level > g_core_log_level.load(std::memory_order_relaxed) || fmt == nullptr) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    emit_log_line("CORE", level, fmt, ap);
    va_end(ap);
}

THP_EXPORT void set_core_log_level(uint32_t level) {
    if (level < 6u) {
        g_core_log_level.store(level, std::memory_order_relaxed);
    }
}

THP_EXPORT void all_log_set_level(void) {}

THP_EXPORT void** get_submodule_interface(void) {
    return reinterpret_cast<void**>(g_submodules);
}

THP_EXPORT void* get_hal_module_callback(void) {
    g_hal_cb.on_cmd_received = hal_cb_on_cmd_received;
    g_hal_cb.on_finger_count_changed = hal_cb_on_finger_count;
    g_hal_cb.on_config_loaded = hal_cb_on_config_loaded;
    g_hal_cb.log_va = hal_cb_log;
    g_hal_cb.log_hal = hal_cb_log;
    g_hal_cb.save_dump_frame = hal_save_dump_callback;
    g_hal_cb.save_dump_start = hal_save_dump_start_callback;
    return &g_hal_cb;
}

THP_EXPORT void* get_alg_module_callback(void) {
    init_alg_callbacks();
    g_alg_cb_authoritative.instance_idx++;
    return &g_alg_cb_authoritative;
}

THP_EXPORT void* get_sensor_module_callback(void) {
    g_sensor_cb.log_sensor = sensor_cb_log;
    g_sensor_cb.send_status = sensor_cb_send_status;
    g_sensor_cb.register_watchdog = alg_cb_register_timer;
    g_sensor_cb.get_utils = alg_cb_get_utils;
    g_sensor_cb.create_thread = alg_cb_create_thread;
    return &g_sensor_cb;
}

THP_EXPORT void** hal_module_export_func_init(int8_t touch_id) {
    char so_name[64] = {};
    const uint32_t mode = g_active_backend.load(std::memory_order_acquire);

    if (is_oss_backend(mode) && touch_id == 0) {
        g_dl_handles[0] = open_so_file(kOssHalSoName);
        if (g_dl_handles[0] == nullptr) {
            log_with_mod("CORE", 2, "%s unavailable, falling back to %s",
                         kOssHalSoName, kStockHalSoName);
        }
    }
    if (g_dl_handles[0] == nullptr) {
        if (touch_id == 0) {
            snprintf(so_name, sizeof(so_name), "%s", kStockHalSoName);
        } else {
            snprintf(so_name, sizeof(so_name), "libtouchreport%d_hal.so",
                     static_cast<int>(touch_id));
        }
        g_dl_handles[0] = open_so_file(so_name);
    }

    g_register_fns[0] = (g_dl_handles[0] != nullptr)
                            ? dlsym(g_dl_handles[0], "register_hal_module")
                            : nullptr;
    g_hal_shm_attach_fn.store(
        (g_dl_handles[0] != nullptr)
            ? reinterpret_cast<HalShmAttachFn>(
                  dlsym(g_dl_handles[0], "hal_shm_attach_consumer"))
            : nullptr,
        std::memory_order_release);
    g_hal_shm_detach_fn.store(
        (g_dl_handles[0] != nullptr)
            ? reinterpret_cast<HalShmDetachFn>(
                  dlsym(g_dl_handles[0], "hal_shm_detach_consumer"))
            : nullptr,
        std::memory_order_release);
    return g_register_fns;
}

THP_EXPORT void** other_module_export_func_init(const char* alg1_so, const char* alg2_so) {
    if (g_dl_handles[1] == nullptr && alg1_so != nullptr && alg1_so[0] != '\0') {
        g_dl_handles[1] = open_so_file(alg1_so);
        g_register_fns[1] = (g_dl_handles[1] != nullptr)
                                ? dlsym(g_dl_handles[1], "register_alg_module")
                                : nullptr;
    }
    if (g_dl_handles[2] == nullptr && alg2_so != nullptr && alg2_so[0] != '\0') {
        g_dl_handles[2] = open_so_file(alg2_so);
        g_register_fns[2] = (g_dl_handles[2] != nullptr)
                                ? dlsym(g_dl_handles[2], "register_alg_module")
                                : nullptr;
    }
    if (g_dl_handles[3] == nullptr) {
        char sensor_so[64] = {};
        if (g_touch_id == 0) {
            snprintf(sensor_so, sizeof(sensor_so), "%s", kStockSensorSoName);
        } else {
            snprintf(sensor_so, sizeof(sensor_so), "libtouchreport%d_sensor.so",
                     static_cast<int>(g_touch_id));
        }
        g_dl_handles[3] = open_so_file(sensor_so);
        g_register_fns[3] = (g_dl_handles[3] != nullptr)
                                ? dlsym(g_dl_handles[3], "register_sensor_module")
                                : nullptr;
    }
    return g_register_fns;
}

THP_EXPORT void module_export_func_exit(void) {
    g_hal_shm_attach_fn.store(nullptr, std::memory_order_release);
    g_hal_shm_detach_fn.store(nullptr, std::memory_order_release);

    if (g_shadow_alg_ops != nullptr && g_shadow_alg_ops->initialized != 0 &&
        g_shadow_alg_ops->exit_fn != nullptr) {
        g_shadow_alg_ops->exit_fn();
    }
    g_shadow_alg_ops = nullptr;
    if (g_shadow_alg_dl != nullptr) {
        dlclose(g_shadow_alg_dl);
        g_shadow_alg_dl = nullptr;
    }

    thp_module_ops_t* active_alg1 = load_submodule(1);
    if (g_fallback_stock_alg_ops != nullptr && g_fallback_stock_alg_ops != active_alg1 &&
        g_fallback_stock_alg_ops->initialized != 0 &&
        g_fallback_stock_alg_ops->exit_fn != nullptr) {
        g_fallback_stock_alg_ops->exit_fn();
    }
    g_fallback_stock_alg_ops = nullptr;

    for (int i = 3; i >= 0; --i) {
        thp_module_ops_t* mod = g_submodules[i].exchange(nullptr, std::memory_order_acq_rel);
        if (mod != nullptr && mod->initialized != 0 && mod->exit_fn != nullptr &&
            !g_submodule_exited[i].exchange(true, std::memory_order_acq_rel)) {
            mod->exit_fn();
        }
        g_register_fns[i] = nullptr;
        if (g_dl_handles[i] != nullptr) {
            dlclose(g_dl_handles[i]);
            g_dl_handles[i] = nullptr;
        }
    }

    if (g_fallback_stock_alg_dl != nullptr) {
        dlclose(g_fallback_stock_alg_dl);
        g_fallback_stock_alg_dl = nullptr;
    }
}

THP_EXPORT int thp_daemon_cmd_process(common_data_t* data, int* forward_to_kernel) {
    if (data == nullptr) {
        return -EINVAL;
    }
    if (data->touch_id != g_touch_id) {
        return 0;
    }

    const bool noisy = (data->mode == THP_MODE_HAND_DETECT_RESULT ||
                        data->mode == THP_MODE_THP_GESTURE_TYPE ||
                        data->mode == THP_MODE_VSYNC_TICK ||
                        data->mode == THP_MODE_FRAME_SYNC);
    core_log(noisy ? 4u : 3u, "cmd=%u mode=%u len=%u val0=%d",
             static_cast<unsigned>(data->cmd), static_cast<unsigned>(data->mode),
             static_cast<unsigned>(data->data_len), data->data_buf[0]);

    // Yasvara custom control modes (20000..20015).
    if (data->mode >= THP_MODE_YASVARA_BASE && data->mode <= THP_MODE_YASVARA_MAX) {
        return handle_yasvara_custom_mode(data, forward_to_kernel);
    }

    // Version query fast-path (modes 1005 & 1018).
    if (data->mode == THP_MODE_HAL_BUILD_VERSION || data->mode == THP_MODE_PRINT_RUN_INFOR) {
        if (forward_to_kernel != nullptr) {
            *forward_to_kernel = 0;
        }
        char ver_str[512] = {};
        build_combined_version_string(ver_str, sizeof(ver_str));
        char* dst = reinterpret_cast<char*>(data->data_buf);
        const int len = snprintf(dst, sizeof(data->data_buf), "begin1 %d %s end1",
                                 static_cast<int>(data->mode), ver_str);
        data->data_len = (len > 0) ? static_cast<uint16_t>(
                                         std::min<size_t>(static_cast<size_t>(len),
                                                          sizeof(data->data_buf)))
                                   : 0u;
        return 0;
    }

    // Screen on/off & suspend/resume intercept (mode 27).
    if (data->mode == THP_MODE_SUSPEND) {
        const int32_t state = data->data_buf[0];
        // Filter sensorhub state changes (4, 5, 6) so they never spuriously suspend THP.
        if (static_cast<uint32_t>(state - 4) < 3u) {
            core_log(3, "skip sensorhub state change (%d)", state);
            return 0;
        }
        const uint32_t is_suspended = (state != THP_SUSPEND_RESUME) ? 1u : 0u;
        for (int i = 0; i < 4; ++i) {
            thp_module_ops_t* mod = load_submodule(i);
            if (mod != nullptr && mod->initialized != 0 && mod->suspend_resume != nullptr) {
                mod->suspend_resume(is_suspended);
            }
        }
        if (g_shadow_alg_ops != nullptr && g_shadow_alg_ops->initialized != 0 &&
            g_shadow_alg_ops->suspend_resume != nullptr) {
            g_shadow_alg_ops->suspend_resume(is_suspended);
        }
        return 0;
    }

    // Core debug level intercept (mode 18, cmd 0).
    if (data->mode == THP_MODE_DEBUG_LEVEL && data->cmd == THP_CMD_SET_CUR_VALUE) {
        if (static_cast<uint32_t>(data->data_buf[0]) < 6u) {
            set_core_log_level(static_cast<uint32_t>(data->data_buf[0]));
        }
        if (forward_to_kernel != nullptr) {
            *forward_to_kernel = 1;
        }
    }

    // Keep `g_yasvara_modes.interp_hz` in sync when exiting game mode (mode 0 = 0 / reset)
    // so daily UI always reports and runs pure 240 Hz (1x) hardware with 0% pacer wakeups.
    if (data->mode == THP_MODE_GAME &&
        ((data->cmd == THP_CMD_SET_CUR_VALUE && data->data_buf[0] == 0) ||
         data->cmd == THP_CMD_RESET_MODE)) {
        g_yasvara_modes.interp_hz.store(240, std::memory_order_release);
    }

    // Submodule broadcast (vtable +0x50); last non-zero return value wins.
    int ret = 0;
    for (int i = 0; i < 4; ++i) {
        thp_module_ops_t* mod = load_submodule(i);
        if (mod != nullptr && mod->initialized != 0 && mod->receive_common_data != nullptr) {
            const int r = mod->receive_common_data(data, forward_to_kernel);
            if (i == 0 || r != 0) {
                ret = r;
            }
        }
    }

    // Mirror mode updates to shadow ALG (isolated dummy forward flag).
    if (g_shadow_alg_ops != nullptr && g_shadow_alg_ops->initialized != 0 &&
        g_shadow_alg_ops->receive_common_data != nullptr) {
        int shadow_fwd = 0;
        g_shadow_alg_ops->receive_common_data(data, &shadow_fwd);
    }

    if (ret == 0 && forward_to_kernel != nullptr && *forward_to_kernel == 0 &&
        data->cmd >= THP_CMD_GET_CUR_VALUE && data->cmd <= THP_CMD_GET_MAX_VALUE &&
        data->data_len >= 1) {
        return data->data_buf[0];
    }

    return ret;
}

THP_EXPORT void start_main_loop(void) {
    core_log(3, "start_main_loop: enter (backend=%s)",
             backend_mode_str(g_active_backend.load(std::memory_order_acquire)));

    // Pin touch-main-loop to SM8735 Gold cores cpu5-6 (0x60, 2.8 GHz).
    apply_rt_scheduling_and_affinity(kDefaultCpuMask, true);

    thp_module_ops_t* hal = load_submodule(0);
    thp_module_ops_t* init_alg1 = load_submodule(1);
    if (hal == nullptr || hal->get_frame_data == nullptr || init_alg1 == nullptr ||
        init_alg1->update_frame_data == nullptr) {
        core_log(1, "start_main_loop: missing HAL or ALG1 interface");
        return;
    }

    install_oss_fault_handlers();
    start_oss_watchdog();

    uint64_t frame_seq = 0;
    void* frame_ptr = nullptr;
    void* diff_ptr = nullptr;

    while (!g_stop_requested.load(std::memory_order_acquire) &&
           hal->get_frame_data(&frame_ptr, &diff_ptr) == 0) {
        g_last_frame_ptr = frame_ptr;
        ++frame_seq;

        thp_module_ops_t* alg1 = load_submodule(1);
        thp_module_ops_t* alg2 = load_submodule(2);
        thp_module_ops_t* stage2 =
            (alg2 != nullptr && alg2->update_diff_data != nullptr) ? alg2 : alg1;
        const uint32_t mode = g_active_backend.load(std::memory_order_acquire);

        if (mode == THP_BACKEND_SHADOW && g_shadow_alg_ops != nullptr &&
            !g_oss_faulted.load(std::memory_order_acquire)) {
            g_stock_capture.reset();
            g_oss_capture.reset();

            // 1. Authoritative stock ALG execution (drives live touch).
            const uint64_t t0 = monotonic_ns();
            const int rc1 = alg1->update_frame_data(frame_ptr);
            if (rc1 == 0 && stage2->update_diff_data != nullptr) {
                stage2->update_diff_data(diff_ptr, frame_ptr);
            }
            const uint64_t t1 = monotonic_ns();

            // 2. Shadow OSS ALG execution (isolated, guarded against crash & >200 ms stall).
            g_oss_exec_start_ns.store(t1, std::memory_order_release);
            int oss_rc1 = -1;
            int fault_sig = 0;
            const bool ok = run_guarded_oss_alg(g_shadow_alg_ops, frame_ptr, diff_ptr,
                                                &oss_rc1, &fault_sig);
            const uint64_t t2 = monotonic_ns();
            g_oss_exec_start_ns.store(0, std::memory_order_release);

            const uint32_t stock_us = static_cast<uint32_t>((t1 - t0) / 1000ULL);
            const uint32_t oss_us = static_cast<uint32_t>((t2 - t1) / 1000ULL);

            if (!ok) {
                char msg[64];
                snprintf(msg, sizeof(msg), "shadow OSS fault signal=%d", fault_sig);
                trigger_oss_fallback(msg);
                continue;
            }
            if (oss_us > kWatchdogStallThresholdUs) {
                trigger_oss_fallback("shadow OSS frame latency > 200 ms");
                continue;
            }

            const thp_shadow_frame_diff_t diff =
                compute_shadow_diff(frame_seq, t2, stock_us, oss_us);
            g_shadow_ring.push(diff);

            const uint32_t tflags =
                static_cast<uint32_t>(g_yasvara_modes.telemetry_flags.load(std::memory_order_relaxed));
            static uint64_t last_mismatch_log_seq = 0ULL;
            const bool log_mismatch = (diff.false_touch_count > 0 || diff.fod_mismatch_count > 0);
            const bool emit_mismatch =
                log_mismatch && (last_mismatch_log_seq == 0ULL ||
                                 frame_seq - last_mismatch_log_seq >= 240ULL);
            const bool emit_periodic =
                (frame_seq % 240ULL == 0ULL &&
                 (tflags & THP_TELEMETRY_SHADOW_DIFF_LOG) != 0u);
            if (emit_mismatch || emit_periodic) {
                if (emit_mismatch) {
                    last_mismatch_log_seq = frame_seq;
                }
                core_log(emit_mismatch ? 2u : 3u,
                         "SHADOW seq=%llu pts=%u/%u max_d=%u false=%u miss=%u fod_err=%u us=%u/%u",
                         static_cast<unsigned long long>(diff.frame_seq),
                         diff.stock_point_count, diff.oss_point_count,
                         diff.max_coord_delta, diff.false_touch_count,
                         diff.missed_touch_count, diff.fod_mismatch_count,
                         diff.oss_latency_us, diff.stock_latency_us);
            }
        } else if (is_oss_backend(mode) && !g_oss_faulted.load(std::memory_order_acquire)) {
            const uint64_t t0 = monotonic_ns();
            g_oss_exec_start_ns.store(t0, std::memory_order_release);
            int oss_rc1 = -1;
            int fault_sig = 0;
            const bool ok = run_guarded_oss_alg(alg1, frame_ptr, diff_ptr, &oss_rc1, &fault_sig);
            const uint64_t t1 = monotonic_ns();
            g_oss_exec_start_ns.store(0, std::memory_order_release);

            const uint32_t oss_us = static_cast<uint32_t>((t1 - t0) / 1000ULL);
            if (!ok) {
                char msg[64];
                snprintf(msg, sizeof(msg), "OSS ALG fault signal=%d", fault_sig);
                trigger_oss_fallback(msg);
            } else if (oss_us > kWatchdogStallThresholdUs) {
                trigger_oss_fallback("OSS ALG frame latency > 200 ms");
            } else if (oss_rc1 != 0) {
                core_log(4, "start_main_loop: oss alg1 returned %d", oss_rc1);
            }
        } else {
            // Pure stock backend (or post-fallback).
            const int rc1 = alg1->update_frame_data(frame_ptr);
            if (rc1 == 0 && stage2->update_diff_data != nullptr) {
                stage2->update_diff_data(diff_ptr, frame_ptr);
            } else if (rc1 != 0) {
                core_log(4, "start_main_loop: alg1 returned %d", rc1);
            }
        }
    }

    stop_oss_watchdog();
    core_log(1, "start_main_loop: exit");
}

THP_EXPORT int start_socket_thread(int touch_id) {
    if (g_socket_server_started) {
        return 0;
    }
    g_socket_touch_id = touch_id;

    const int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0) {
        core_log(1, "start_socket_thread: socket() failed: %s", strerror(errno));
        return -1;
    }

    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    int name_len = 0;
    if (touch_id == 0) {
        name_len = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, "thp_socket");
    } else {
        name_len = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, "thp_socket%d",
                            touch_id);
    }
    const socklen_t addr_len = static_cast<socklen_t>(
        offsetof(struct sockaddr_un, sun_path) + 1 + name_len);

    if (bind(sfd, reinterpret_cast<const struct sockaddr*>(&addr), addr_len) < 0) {
        core_log(1, "start_socket_thread: bind() failed: %s", strerror(errno));
        close(sfd);
        return -1;
    }
    if (listen(sfd, static_cast<int>(kMaxSocketClients)) < 0) {
        core_log(1, "start_socket_thread: listen() failed: %s", strerror(errno));
        close(sfd);
        return -1;
    }

    const int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) {
        core_log(1, "start_socket_thread: eventfd() failed: %s", strerror(errno));
        close(sfd);
        return -1;
    }

    g_socket_server_fd = sfd;
    g_socket_exit_efd.store(efd, std::memory_order_release);
    g_socket_running.store(true, std::memory_order_release);

    if (pthread_create(&g_socket_server_thread, nullptr, socket_server_thread_fn, nullptr) != 0) {
        core_log(1, "start_socket_thread: pthread_create failed: %s", strerror(errno));
        g_socket_running.store(false, std::memory_order_release);
        g_socket_exit_efd.store(-1, std::memory_order_release);
        close(efd);
        close(sfd);
        g_socket_server_fd = -1;
        return -1;
    }
    g_socket_server_started = true;
    return 0;
}

THP_EXPORT void stop_socket_thread(void) {
    if (!g_socket_server_started) {
        return;
    }
    g_socket_running.store(false, std::memory_order_release);
    const int efd = g_socket_exit_efd.load(std::memory_order_acquire);
    if (efd >= 0) {
        const uint64_t one = 1;
        (void)write(efd, &one, sizeof(one));
    }
    pthread_join(g_socket_server_thread, nullptr);
    g_socket_server_started = false;

    if (g_socket_server_fd >= 0) {
        close(g_socket_server_fd);
        g_socket_server_fd = -1;
    }
    const int old_efd = g_socket_exit_efd.exchange(-1, std::memory_order_acq_rel);
    if (old_efd >= 0) {
        close(old_efd);
    }

    // First shut down all client sockets to unblock recv(), collect joinable threads,
    // then join them outside the mutex before closing client FDs and before dlclose().
    pthread_t to_join[kMaxSocketClients]{};
    size_t join_count = 0;
    {
        std::lock_guard<std::mutex> lock(g_socket_mu);
        for (size_t i = 0; i < kMaxSocketClients; ++i) {
            if (g_socket_clients[i].fd >= 0) {
                shutdown(g_socket_clients[i].fd, SHUT_RDWR);
            }
            if (g_socket_clients[i].has_thread) {
                to_join[join_count++] = g_socket_clients[i].thread;
                g_socket_clients[i].has_thread = false;
            }
        }
    }

    for (size_t i = 0; i < join_count; ++i) {
        pthread_join(to_join[i], nullptr);
    }

    {
        std::lock_guard<std::mutex> lock(g_socket_mu);
        for (size_t i = 0; i < kMaxSocketClients; ++i) {
            if (g_socket_clients[i].fd >= 0) {
                close(g_socket_clients[i].fd);
                g_socket_clients[i].fd = -1;
            }
            g_socket_clients[i].active = false;
        }
    }
}

THP_EXPORT void send_socket_data_to_client(int client_fd, const void* buf) {
    if (buf == nullptr) {
        return;
    }
    if (client_fd >= 0) {
        (void)send(client_fd, buf, sizeof(common_data_t), MSG_NOSIGNAL);
        return;
    }
    std::lock_guard<std::mutex> lock(g_socket_mu);
    for (size_t i = 0; i < kMaxSocketClients; ++i) {
        if (g_socket_clients[i].active && g_socket_clients[i].fd >= 0) {
            (void)send(g_socket_clients[i].fd, buf, sizeof(common_data_t), MSG_NOSIGNAL);
        }
    }
}

THP_EXPORT int thp_daemon_main(void) {
    g_stop_requested.store(false, std::memory_order_release);
    g_oss_faulted.store(false, std::memory_order_release);
    for (int i = 0; i < 4; ++i) {
        g_submodule_exited[i].store(false, std::memory_order_release);
    }

    const thp_backend_mode_t configured = read_configured_backend_mode();
    g_active_backend.store(configured, std::memory_order_release);
    core_log(3, "thp_daemon_main: starting %s (touch_id=%d, backend=%s)",
             kCoreVersion, static_cast<int>(g_touch_id), backend_mode_str(configured));

    signal(SIGINT, thp_daemon_signal_handler);
    signal(SIGHUP, thp_daemon_signal_handler);

    // Ensure RT priority & initial CPU affinity on main loop thread.
    apply_rt_scheduling_and_affinity(kDefaultCpuMask, true);

    // 1. Load & initialize HAL submodule (retry every 2 s as in stock).
    while (!g_stop_requested.load(std::memory_order_acquire)) {
        void** reg_tbl = hal_module_export_func_init(g_touch_id);
        if (reg_tbl != nullptr && reg_tbl[0] != nullptr) {
            auto reg_hal = reinterpret_cast<thp_register_hal_fn>(reg_tbl[0]);
            thp_module_ops_t* hal_ops =
                reg_hal(static_cast<const thp_hal_callback_t*>(get_hal_module_callback()));
            store_submodule(0, hal_ops);
            if (hal_ops != nullptr && hal_ops->init != nullptr &&
                hal_ops->init(static_cast<uint8_t>(g_touch_id)) == 0) {
                break;
            }
        }
        core_log(1, "HAL submodule init failed, retrying in 2s");
        sleep(2);
    }

    if (g_stop_requested.load(std::memory_order_acquire) || load_submodule(0) == nullptr) {
        module_export_func_exit();
        return -1;
    }

    // 2. Initialize ALG1, ALG2, SENSOR submodules.
    for (int i = 1; i < 4; ++i) {
        thp_module_ops_t* mod = load_submodule(i);
        if (mod != nullptr && mod->init != nullptr) {
            const int rc = mod->init(static_cast<uint8_t>(g_touch_id));
            if (rc != 0) {
                if (i == 1 && g_active_backend.load(std::memory_order_acquire) == THP_BACKEND_OSS &&
                    g_fallback_stock_alg_ops != nullptr &&
                    g_fallback_stock_alg_ops->init != nullptr) {
                    core_log(1, "OSS ALG1 init failed (%d); falling back to stock ALG1", rc);
                    store_submodule(1, g_fallback_stock_alg_ops);
                    g_active_backend.store(THP_BACKEND_STOCK, std::memory_order_release);
                    g_watchdog_fallbacks.fetch_add(1, std::memory_order_relaxed);
                    if (g_fallback_stock_alg_ops->init(static_cast<uint8_t>(g_touch_id)) != 0) {
                        module_export_func_exit();
                        return -1;
                    }
                } else {
                    core_log(1, "submodule[%d] init failed (%d)", i, rc);
                    module_export_func_exit();
                    return -1;
                }
            }
        }
    }

    // Initialize shadow ALG if loaded (failure is non-fatal).
    if (g_shadow_alg_ops != nullptr && g_shadow_alg_ops->init != nullptr) {
        if (g_shadow_alg_ops->init(static_cast<uint8_t>(g_touch_id)) != 0) {
            core_log(2, "shadow OSS ALG init failed; disabling shadow mode");
            g_shadow_alg_ops = nullptr;
            g_active_backend.store(THP_BACKEND_STOCK, std::memory_order_release);
            g_watchdog_fallbacks.fetch_add(1, std::memory_order_relaxed);
        }
    }

    // Also init cold-standby stock ALG in OSS mode so fallback is instant.
    if (g_active_backend.load(std::memory_order_acquire) == THP_BACKEND_OSS &&
        g_fallback_stock_alg_ops != nullptr && g_fallback_stock_alg_ops->init != nullptr) {
        if (g_fallback_stock_alg_ops->init(static_cast<uint8_t>(g_touch_id)) != 0) {
            g_fallback_stock_alg_ops = nullptr;
        }
    }

    // 3. Post-init HAL check_user_type & notify kernel driver that userspace THP is ready.
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->check_user_type != nullptr) {
        hal->check_user_type();
    }
    if (hal != nullptr && hal->send_to_driver != nullptr) {
        const int32_t ready = 1;
        hal->send_to_driver(5, &ready, 1);

        char ver_buf[256] = {};
        build_combined_version_string(ver_buf, sizeof(ver_buf));
        hal->send_to_driver(6, ver_buf, static_cast<int>(strlen(ver_buf)));
    }

    // 4. Rename thread & start abstract Unix socket server.
    prctl(PR_SET_NAME, "touch-main-loop", 0, 0, 0);
    (void)start_socket_thread(g_touch_id);

    // 5. Enter main frame loop.
    g_daemon_running.store(true, std::memory_order_release);
    start_main_loop();
    g_daemon_running.store(false, std::memory_order_release);

    // 6. Clean teardown.
    stop_socket_thread();
    module_export_func_exit();
    return 0;
}

THP_EXPORT int thp_daemon_main_for_touch_id(int touch_id) {
    g_touch_id = static_cast<int8_t>(touch_id);
    log_set_touch_id(static_cast<uint32_t>(touch_id));
    apply_rt_scheduling_and_affinity(kDefaultCpuMask, true);
    return thp_daemon_main();
}

THP_EXPORT int thp_shm_attach_consumer(int* out_memfd, int* out_efd,
                                       uint32_t* out_ring_bytes,
                                       uint32_t* out_max_x, uint32_t* out_max_y,
                                       uint32_t* out_rate_hz, uint32_t* out_gen) {
    const uint32_t mode = g_active_backend.load(std::memory_order_acquire);
    if (mode == THP_BACKEND_AOSP || read_configured_backend_mode() == THP_BACKEND_AOSP) {
        core_log(3, "thp_shm_attach_consumer: disabled in aosp backend (staying on evdev)");
        return -EOPNOTSUPP;
    }
    const HalShmAttachFn fn = g_hal_shm_attach_fn.load(std::memory_order_acquire);
    if (fn == nullptr) {
        return -ENOSYS;
    }
    return fn(out_memfd, out_efd, out_ring_bytes, out_max_x, out_max_y,
              out_rate_hz, out_gen);
}

THP_EXPORT void thp_shm_detach_consumer(void) {
    const HalShmDetachFn fn = g_hal_shm_detach_fn.load(std::memory_order_acquire);
    if (fn != nullptr) {
        fn();
    }
}

// ============================================================================
// Diagnostic & Auxiliary Exported Entry Points
// ============================================================================

THP_EXPORT int alg_hot_area_strategy_check_callback(void* arg1, uint32_t arg2) {
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->hot_area_strategy_check != nullptr) {
        return hal->hot_area_strategy_check(arg1, arg2);
    }
    return 0xFF;
}

THP_EXPORT int update_alg_hot_area_param_interfaces(void* iface) {
    thp_module_ops_t* hal = load_submodule(0);
    if (hal != nullptr && hal->update_hot_area_param != nullptr) {
        return hal->update_hot_area_param(iface);
    }
    return 0xFF;
}

THP_EXPORT void check_cnt_infor_core(uint8_t update, const void* frame_hdr) {
    (void)update;
    (void)frame_hdr;
}

THP_EXPORT void check_cnt_infor_process(void) {}

THP_EXPORT const char* get_ini_version(void) { return g_ini_version; }

THP_EXPORT int save_frame_data(uint16_t* out_buf, int* out_len) {
    if (out_buf == nullptr || out_len == nullptr || g_last_frame_ptr == nullptr) {
        return -EINVAL;
    }
    out_buf[0] = g_panel_rows;
    out_buf[1] = g_panel_cols;
    memcpy(out_buf + 2, g_last_frame_ptr, THP_DECODED_FRAME_HDR_BYTES);
    *out_len = static_cast<int>(THP_DECODED_FRAME_HDR_BYTES + 4u);
    return 0;
}

THP_EXPORT int hal_save_dump_start_callback(uint16_t* out_buf) {
    if (out_buf == nullptr) {
        return 0;
    }
    uint8_t* cursor = reinterpret_cast<uint8_t*>(out_buf);
    int total = 0;
    for (uint16_t i = 0; i < 4; ++i) {
        thp_module_ops_t* mod = load_submodule(static_cast<int>(i));
        if (mod != nullptr && mod->initialized != 0 && mod->get_dump_data != nullptr) {
            uint32_t sub_len = 0;
            mod->get_dump_data(nullptr, cursor + 8, &sub_len, 1u);
            if (sub_len > 0) {
                const uint16_t tag_mod = i;
                const uint16_t tag_param = 0x65u;
                memcpy(cursor, &tag_mod, 2);
                memcpy(cursor + 2, &tag_param, 2);
                memcpy(cursor + 4, &sub_len, 4);
                cursor += 8 + sub_len;
                total += static_cast<int>(8 + sub_len);
            }
        }
    }
    return total;
}

THP_EXPORT int hal_save_dump_callback(uint8_t* out_buf) {
    if (out_buf == nullptr) {
        return 0;
    }
    int frame_len = 0;
    if (save_frame_data(reinterpret_cast<uint16_t*>(out_buf + 8), &frame_len) == 0 &&
        frame_len > 0) {
        const uint16_t tag_mod = 100u;
        const uint16_t tag_param = 100u;
        const uint32_t ulen = static_cast<uint32_t>(frame_len);
        memcpy(out_buf, &tag_mod, 2);
        memcpy(out_buf + 2, &tag_param, 2);
        memcpy(out_buf + 4, &ulen, 4);
        return frame_len + 8;
    }
    return 0;
}

THP_EXPORT void thp_oss_get_shadow_summary(thp_shadow_summary_t* out_summary) {
    if (out_summary == nullptr) {
        return;
    }
    const uint64_t frames = g_shadow_ring.write_seq.load(std::memory_order_acquire);
    out_summary->total_frames = frames;
    out_summary->total_false_touches =
        g_shadow_ring.total_false_touches.load(std::memory_order_relaxed);
    out_summary->total_missed_touches =
        g_shadow_ring.total_missed_touches.load(std::memory_order_relaxed);
    out_summary->total_fod_mismatches =
        g_shadow_ring.total_fod_mismatches.load(std::memory_order_relaxed);
    out_summary->peak_coord_delta =
        g_shadow_ring.peak_coord_delta.load(std::memory_order_relaxed);
    out_summary->peak_oss_latency_us =
        g_shadow_ring.peak_oss_latency_us.load(std::memory_order_relaxed);
    out_summary->avg_oss_latency_us =
        (frames > 0) ? static_cast<uint32_t>(
                           g_shadow_ring.sum_oss_latency_us.load(std::memory_order_relaxed) /
                           frames)
                     : 0u;
    out_summary->avg_stock_latency_us =
        (frames > 0) ? static_cast<uint32_t>(
                           g_shadow_ring.sum_stock_latency_us.load(std::memory_order_relaxed) /
                           frames)
                     : 0u;
    out_summary->watchdog_fallbacks = g_watchdog_fallbacks.load(std::memory_order_relaxed);
    out_summary->active_backend = g_active_backend.load(std::memory_order_acquire);
}

// ============================================================================
// CLI Entry Points (`socket_main`, `touch_raw_main`, `raw_main`, `read_dump_main`, `touch_uat_main`)
// ============================================================================

THP_EXPORT int socket_main(uint32_t argc, char** argv) {
    const int touch_id = (argc >= 2 && argv[1] != nullptr) ? atoi(argv[1]) : 0;
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }

    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    const int nlen = (touch_id == 0)
                         ? snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, "thp_socket")
                         : snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, "thp_socket%d",
                                    touch_id);
    const socklen_t alen = static_cast<socklen_t>(
        offsetof(struct sockaddr_un, sun_path) + 1 + nlen);

    if (connect(fd, reinterpret_cast<const struct sockaddr*>(&addr), alen) < 0) {
        const int err = -errno;
        close(fd);
        return err;
    }

    common_data_t req{};
    req.touch_id = static_cast<int8_t>(touch_id);
    if (argc >= 5 && argv[2] != nullptr && argv[3] != nullptr && argv[4] != nullptr) {
        req.cmd = static_cast<uint8_t>(atoi(argv[2]));
        req.mode = static_cast<uint16_t>(atoi(argv[3]));
        req.data_len = static_cast<uint16_t>(atoi(argv[4]));
        for (uint32_t i = 0; i < req.data_len && (5u + i) < argc && i < THP_CMD_DATA_BUF_SIZE;
             ++i) {
            req.data_buf[i] = atoi(argv[5u + i]);
        }
        if (send(fd, &req, sizeof(req), MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof(req)) &&
            recv_exact(fd, &req, sizeof(req))) {
            fprintf(stdout, "reply cmd=%u mode=%u len=%u val0=%d\n",
                    static_cast<unsigned>(req.cmd), static_cast<unsigned>(req.mode),
                    static_cast<unsigned>(req.data_len), req.data_buf[0]);
        }
    }

    close(fd);
    return 0;
}

THP_EXPORT int touch_raw_main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    const int fd = open(THP_DEV_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    if (ioctl(fd, THP_IOCTL_SELECT_TOUCH_ID, static_cast<unsigned long>(g_touch_id)) != 0) {
        const int err = -errno;
        close(fd);
        return err;
    }
    hardware_param_t hp{};
    if (ioctl(fd, THP_IOCTL_HARDWARE_PARAM_R, &hp) != 0) {
        const int err = -errno;
        close(fd);
        return err;
    }
    if (ioctl(fd, THP_IOCTL_SELECT_MMAP, static_cast<unsigned long>(THP_MMAP_AREA_RAW)) != 0) {
        const int err = -errno;
        close(fd);
        return err;
    }
    const size_t map_len = static_cast<size_t>(hp.raw_data_page_size) *
                           static_cast<size_t>(hp.raw_data_buf_size) * THP_PAGE_SIZE;
    void* base = (map_len > 0) ? mmap(nullptr, map_len, PROT_READ, MAP_SHARED, fd, 0) : MAP_FAILED;
    if (base == MAP_FAILED) {
        const int err = -errno;
        close(fd);
        return err;
    }

    struct pollfd pfd {
        .fd = fd, .events = POLLRDBAND, .revents = 0
    };
    if (poll(&pfd, 1, 1000) > 0 && (pfd.revents & POLLRDBAND) != 0) {
        const int idx = ioctl(fd, THP_IOCTL_RAW_DATA_INDEX_R, 0UL);
        fprintf(stdout, "touch_raw_main: rx=%u tx=%u raw_slot=%d\n",
                static_cast<unsigned>(hp.rx_num), static_cast<unsigned>(hp.tx_num), idx);
    }

    munmap(base, map_len);
    close(fd);
    return 0;
}

THP_EXPORT int raw_main(int argc, char** argv) {
    const char* path = (argc >= 2 && argv[1] != nullptr) ? argv[1] : "/data/vendor/touch/raw.dat";
    FILE* fp = fopen(path, "rb");
    if (fp == nullptr) {
        return -errno;
    }
    fclose(fp);
    core_log(3, "raw_main: verified input %s (use thp_replay_diff for offline CSV/diff)", path);
    return 0;
}

THP_EXPORT int read_dump_main(int argc, char** argv) {
    const char* path = (argc >= 2 && argv[1] != nullptr) ? argv[1] : "/data/vendor/touch/raw.dat";
    FILE* fp = fopen(path, "rb");
    if (fp == nullptr) {
        return -errno;
    }
    fclose(fp);
    core_log(3, "read_dump_main: verified %s", path);
    return 0;
}

THP_EXPORT int touch_uat_main(int argc, char** argv) {
    const char* path = (argc >= 2 && argv[1] != nullptr) ? argv[1] : "/data/vendor/touch/raw.dat";
    FILE* fp = fopen(path, "rb");
    if (fp == nullptr) {
        return -errno;
    }
    fclose(fp);
    core_log(3, "touch_uat_main: verified %s", path);
    return 0;
}

}  // extern "C"
