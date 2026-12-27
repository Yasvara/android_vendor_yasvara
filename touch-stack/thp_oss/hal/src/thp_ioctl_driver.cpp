// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// /dev/xiaomi-touch ioctl + mmap Areas 1..4 wrapper, scan rate controller,
// FOD AOD Slot 9 isolation, fixed stylus release, hot_area_strategy, and
// stock-compatible register_hal_module() C ABI vtable.

#include "thp_hal_novatek.h"

#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/memfd.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <mutex>

#ifdef __ANDROID__
#define LOG_TAG "thp_hal_oss"
#include <cutils/properties.h>
#include <log/log.h>
#else
#define ALOGE(fmt, ...) std::fprintf(stderr, "[E/thp_hal_oss] " fmt "\n", ##__VA_ARGS__)
#define ALOGW(fmt, ...) std::fprintf(stderr, "[W/thp_hal_oss] " fmt "\n", ##__VA_ARGS__)
#define ALOGI(fmt, ...) std::fprintf(stderr, "[I/thp_hal_oss] " fmt "\n", ##__VA_ARGS__)
#endif

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif

namespace thp::hal {
namespace {

constexpr const char* kTouchDevPath = "/dev/xiaomi-touch";
constexpr const char* kHalVersionString = "hal-26.01.28.001-oss";
constexpr const char* kTransportPropName = "vendor.thp.transport";
constexpr int32_t kV1UnsetAxis = std::numeric_limits<int32_t>::min();

std::mutex g_mmap_mutex;

inline uint64_t MonotonicNowNs() noexcept {
    struct timespec ts {};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}

void SetTransportProperty(const char* value) noexcept {
#ifdef __ANDROID__
    if (value != nullptr) {
        (void)property_set(kTransportPropName, value);
    }
#else
    (void)kTransportPropName;
    (void)value;
#endif
}

bool WriteSysfs(const char* path, const void* data, size_t len) {
    int fd = ::open(path, O_WRONLY);
    if (fd < 0) {
        return false;
    }
    ssize_t written = ::write(fd, data, len);
    ::close(fd);
    return written == static_cast<ssize_t>(len);
}

int32_t MapWidgetTypeString(std::string_view at) {
    if (at == "MM") return 1;
    if (at == "SK") return 2;
    if (at == "JY") return 3;
    if (at == "TL") return 4;
    if (at == "SF") return 5;
    return 0;
}

// Minimal, zero-dependency JSON parser for hot_area Mode 1 widget arrays:
// [{"AS": 1, "AT": "JY", "SZ": [0.0, 0.5, 0.3, 1.0]}, ...]
size_t SkipWs(std::string_view s, size_t i) {
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) {
        ++i;
    }
    return i;
}

bool ParseJsonString(std::string_view s, size_t& i, std::string& out) {
    i = SkipWs(s, i);
    if (i >= s.size() || s[i] != '"') {
        return false;
    }
    ++i;
    out.clear();
    while (i < s.size() && s[i] != '"') {
        if (s[i] == '\\' && i + 1 < s.size()) {
            ++i;
        }
        out.push_back(s[i++]);
    }
    if (i >= s.size() || s[i] != '"') {
        return false;
    }
    ++i;
    return true;
}

bool ParseJsonFloat(std::string_view s, size_t& i, float& out) {
    i = SkipWs(s, i);
    if (i >= s.size()) {
        return false;
    }
    const char* start = s.data() + i;
    char* end = nullptr;
    float v = std::strtof(start, &end);
    if (end == start) {
        return false;
    }
    out = v;
    i = static_cast<size_t>(end - s.data());
    return true;
}

void SkipJsonValue(std::string_view s, size_t& i) {
    i = SkipWs(s, i);
    if (i >= s.size()) {
        return;
    }
    if (s[i] == '"') {
        std::string dummy;
        ParseJsonString(s, i, dummy);
        return;
    }
    if (s[i] == '[' || s[i] == '{') {
        const char open_ch = s[i];
        const char close_ch = (open_ch == '[') ? ']' : '}';
        int depth = 1;
        ++i;
        bool in_str = false;
        while (i < s.size() && depth > 0) {
            if (s[i] == '"' && (i == 0 || s[i - 1] != '\\')) {
                in_str = !in_str;
            } else if (!in_str) {
                if (s[i] == open_ch) ++depth;
                else if (s[i] == close_ch) --depth;
            }
            ++i;
        }
        return;
    }
    while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']') {
        ++i;
    }
}

// Global HAL singleton state for C ABI bridge.
struct HalRuntimeState {
    hal_module_callback_t cb{};
    XiaomiTouchDriver driver{};
    ThpConfigTree config_tree{};
    HalConfigParams params{};
    ReportRateController rate_ctrl{};
    HotAreaStrategy hot_area{};
    int touch_id = 0;
    bool initialized = false;
    bool suspended = false;
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> last_frame_capture_ns{0};

    // Persistent decoded frame slot + backing buffers for HalGetFrameData().
    thp_decoded_frame_t decoded_slot{};
    bool decoded_slot_wired = false;
    alignas(16) int16_t mutual_buf[kNovaMutualNodes]{};
    alignas(16) int16_t self_buf[kNovaSelfNodes]{};
    alignas(16) int16_t self_aux_buf[kNovaSelfNodes]{};
    uint8_t status_buf[kMaxStatusBytes]{};
    int16_t nnode_buf[kNovaNoiseNodes]{};
    int16_t snode2_buf[kNovaSelfNodes]{};
    uint8_t tail_buf[kMaxTailBytes]{};
    alignas(16) int16_t diff_buf[kNovaMutualPadded]{};
};

void WireDecodedSlot(HalRuntimeState& rt) {
    if (rt.decoded_slot_wired) {
        return;
    }
    std::memset(&rt.decoded_slot, 0, sizeof(rt.decoded_slot));
    int16_t* p_mc = rt.mutual_buf;
    int16_t* p_sc = rt.self_buf;
    int16_t* p_sc_aux = rt.self_aux_buf;
    uint8_t* p_st = rt.status_buf;
    uint8_t* p_ext_sub = rt.decoded_slot.inline_scratch;
    int16_t* p_nn = rt.nnode_buf;
    int16_t* p_sc2 = rt.snode2_buf;
    uint8_t* p_tail = rt.tail_buf;
    std::memcpy(&rt.decoded_slot.mutual_buf, &p_mc, sizeof(p_mc));
    std::memcpy(&rt.decoded_slot.self_buf, &p_sc, sizeof(p_sc));
    std::memcpy(&rt.decoded_slot.self_aux_buf, &p_sc_aux, sizeof(p_sc_aux));
    std::memcpy(&rt.decoded_slot.status_buf, &p_st, sizeof(p_st));
    std::memcpy(&rt.decoded_slot.ext_sub_buf, &p_ext_sub, sizeof(p_ext_sub));
    std::memcpy(&rt.decoded_slot.nnode_buf, &p_nn, sizeof(p_nn));
    std::memcpy(&rt.decoded_slot.snode2_buf, &p_sc2, sizeof(p_sc2));
    std::memcpy(&rt.decoded_slot.tail_buf, &p_tail, sizeof(p_tail));
    rt.decoded_slot_wired = true;
}

HalRuntimeState& GetRuntime() {
    static HalRuntimeState rt;
    return rt;
}

}  // namespace

// ============================================================================
// Ioctl Encoding
// ============================================================================

uint32_t EncodeXiaomiIoctl(uint32_t cmd, int size, int dir) {
    uint32_t dir_bits = 0xC0005400U;  // _IOWR
    if (dir == 1) {
        dir_bits = 0x40005400U;       // _IOW
    } else if (dir == 2) {
        dir_bits = 0x80005400U;       // _IOR
    }
    return (cmd & 0xFFU) | ((static_cast<uint32_t>(size) & 0x3FFFU) << 16U) |
           dir_bits;
}

// ============================================================================
// ReportRateController
// ============================================================================

ReportRateController::ReportRateController(const HalConfigParams& cfg,
                                           SendRateFn sender)
    : cfg_(cfg), sender_(std::move(sender)) {
    state_.ic_rate = cfg_.ic_rate_normal;
    state_.thp_rate = cfg_.rate_normal;
}

void ReportRateController::UpdateConfig(const HalConfigParams& cfg) {
    cfg_ = cfg;
    EvaluateAndApply();
}

void ReportRateController::SetSender(SendRateFn sender) {
    sender_ = std::move(sender);
}

void ReportRateController::SetGameMode(bool enabled) {
    state_.game_mode = enabled;
    if (!enabled) {
        state_.super_report = false;
    }
    EvaluateAndApply();
}

void ReportRateController::SetSuperReport(bool enabled) {
    state_.super_report = enabled;
    EvaluateAndApply();
}

void ReportRateController::SetPowerSave(bool enabled) {
    state_.power_save = enabled;
    EvaluateAndApply();
}

void ReportRateController::SetCameraRateMode(int32_t val) {
    state_.camera_rate_active = (val == 0x101);
    EvaluateAndApply();
}

void ReportRateController::SetForceHighRate(bool enabled) {
    state_.force_high_rate = enabled;
    EvaluateAndApply();
}

void ReportRateController::SetDisplayFps(int32_t fps) {
    state_.display_fps = fps;
    EvaluateAndApply();
}

void ReportRateController::SetVsyncState(bool active, int32_t state) {
    state_.vsync_active = active;
    state_.vsync_state = state;
    EvaluateAndApply();
}

void ReportRateController::Reset() {
    state_.game_mode = false;
    state_.super_report = false;
    state_.power_save = false;
    state_.camera_rate_active = false;
    state_.force_high_rate = false;
    state_.vsync_active = false;
    state_.vsync_state = 1;
    EvaluateAndApply();
}

void ReportRateController::RetryIfFailed() {
    if (last_send_failed_) {
        EvaluateAndApply();
    }
}

ReportRateState ReportRateController::EvaluateAndApply() {
    // Unified Pure-Hardware 1:1 architecture:
    // - Hardware touch IC scan rate is ALWAYS locked to native 240 Hz across all
    //   apps and games (Novatek op_mode=2 auto-idles in 500 ms when untouched).
    //   Never downclock IC to 60/120 Hz on vsync_active, power_save, or camera.
    // - Default THP output rate is 240 Hz (1x, pacer asleep). Opt-in 480 Hz
    //   monotone PCHIP is activated only via MODE_SUPER_REPORT (202) (or higher
    //   rates via MODE_YASVARA_INTERP_HZ (20000) directly on the SHM sink).
    const int32_t ic_rate = 240;
    const int32_t thp_rate = state_.super_report ? 480 : 240;

    state_.ic_rate = ic_rate;
    state_.thp_rate = thp_rate;

    if (sender_ &&
        (ic_rate != last_sent_ic_rate_ || thp_rate != last_sent_thp_rate_ ||
         last_send_failed_)) {
        const int rc = sender_(ic_rate, thp_rate);
        last_send_failed_ = (rc != 0);
        if (!last_send_failed_) {
            last_sent_ic_rate_ = ic_rate;
            last_sent_thp_rate_ = thp_rate;
        }
    }
    return state_;
}

// ============================================================================
// ReportPointBuffer (mmap Area 4, FOD AOD Slot 9 Isolation, Stylus Bug Fix)
// ============================================================================

void ReportPointBuffer::AttachBuffer(hal_report_piont_t* base, size_t capacity,
                                     CommitFn commit_fn, FodNotifyFn fod_fn) {
    std::lock_guard<std::mutex> lock(mu_);
    buf_ = base;
    capacity_ = std::min(capacity, kMaxReportPointCount);
    commit_fn_ = std::move(commit_fn);
    fod_fn_ = std::move(fod_fn);
    active_finger_mask_ = 0;
    stylus_active_ = false;
    last_fod_suppressed_tracking_id_ = false;
    ResetFrameLocked();
}

void ReportPointBuffer::ResetFrame() {
    std::lock_guard<std::mutex> lock(mu_);
    ResetFrameLocked();
}

void ReportPointBuffer::ResetFrameLocked() {
    queued_count_ = 0;
    if (buf_ == nullptr) {
        return;
    }
    const size_t reset_slots = std::min(capacity_, kMaxFingerSlots);
    for (size_t i = 0; i < reset_slots; ++i) {
        std::memset(&buf_[i], 0, sizeof(hal_report_piont_t));
        buf_[i].input_style = INPUT_STYLE_INVALID;
        buf_[i].finger.prop[FINGER_SLOT] = -1;
    }
}

bool ReportPointBuffer::PushFinger(int32_t slot, int32_t x, int32_t y,
                                   int32_t major, int32_t minor,
                                   point_action_t action, bool fod_flag,
                                   bool fod_resume_press) {
    std::lock_guard<std::mutex> lock(mu_);
    return PushFingerLocked(slot, x, y, major, minor, action, fod_flag,
                            fod_resume_press);
}

bool ReportPointBuffer::PushFingerLocked(int32_t slot, int32_t x, int32_t y,
                                         int32_t major, int32_t minor,
                                         point_action_t action, bool fod_flag,
                                         bool fod_resume_press) {
    last_fod_suppressed_tracking_id_ = false;

    if (slot < 0 || slot >= static_cast<int32_t>(kMaxFingerSlots)) {
        return false;
    }

    // FOD AOD Slot 9 Isolation Protocol:
    // When waking from AOD/suspend (fod_resume_press == true) on reserved Slot 9
    // with no active UI fingers, notify FOD HAL immediately and suppress
    // ABS_MT_TRACKING_ID so Android InputReader never sees a spurious lockscreen tap.
    const uint16_t ui_mask =
        static_cast<uint16_t>(active_finger_mask_ & ~(1U << kFodAodReservedSlot));
    if (slot == kFodAodReservedSlot && fod_resume_press && ui_mask == 0) {
        last_fod_suppressed_tracking_id_ = true;
        if (fod_fn_) {
            fod_fn_(action != ACTION_UP);
        }
        return true;
    }

    if (fod_flag && fod_fn_) {
        fod_fn_(action != ACTION_UP);
    }

    if (buf_ == nullptr || queued_count_ >= capacity_) {
        return false;
    }

    const uint16_t bit = static_cast<uint16_t>(1U << slot);
    if (action == ACTION_UP) {
        active_finger_mask_ = static_cast<uint16_t>(active_finger_mask_ & ~bit);
    } else {
        active_finger_mask_ = static_cast<uint16_t>(active_finger_mask_ | bit);
    }

    // Coalesce if the same finger slot is already queued in this frame.
    size_t idx = queued_count_;
    for (size_t i = 0; i < queued_count_; ++i) {
        if (buf_[i].input_style == INPUT_STYLE_FINGER &&
            buf_[i].finger.prop[FINGER_SLOT] == slot) {
            idx = i;
            break;
        }
    }
    if (idx == queued_count_) {
        ++queued_count_;
    }

    hal_report_piont_t& dst = buf_[idx];
    std::memset(&dst, 0, sizeof(dst));
    dst.input_style = INPUT_STYLE_FINGER;
    dst.finger.x = x;
    dst.finger.y = y;
    dst.finger.prop[FINGER_SLOT] = slot;
    dst.finger.prop[FINGER_MAJOR] = major;
    dst.finger.prop[FINGER_MINOR] = minor;
    dst.finger.prop[FINGER_FOD_FLAG] = fod_flag ? 1 : 0;
    dst.finger.prop[FINGER_AOD_SLOT9] = fod_resume_press ? 1 : 0;
    dst.finger.point_action = action;
    return true;
}

bool ReportPointBuffer::PushStylus(int32_t slot, int32_t x, int32_t y,
                                   int32_t pressure, int32_t distance,
                                   int32_t tilt_x, int32_t tilt_y,
                                   point_action_t action) {
    std::lock_guard<std::mutex> lock(mu_);
    return PushStylusLocked(slot, x, y, pressure, distance, tilt_x, tilt_y,
                            action);
}

bool ReportPointBuffer::PushStylusLocked(int32_t slot, int32_t x, int32_t y,
                                         int32_t pressure, int32_t distance,
                                         int32_t tilt_x, int32_t tilt_y,
                                         point_action_t action) {
    if (buf_ == nullptr || queued_count_ >= capacity_) {
        return false;
    }

    if (action == ACTION_UP) {
        stylus_active_ = false;
    } else {
        stylus_active_ = true;
        last_stylus_slot_ = slot;
        last_stylus_x_ = x;
        last_stylus_y_ = y;
    }

    hal_report_piont_t& dst = buf_[queued_count_++];
    std::memset(&dst, 0, sizeof(dst));
    dst.input_style = INPUT_STYLE_STYLUS;
    dst.stylus.x = x;
    dst.stylus.y = y;
    dst.stylus.prop[STYLUS_SLOT] = slot;
    dst.stylus.prop[STYLUS_TILT_X] = tilt_x;
    dst.stylus.prop[STYLUS_TILT_Y] = tilt_y;
    dst.stylus.prop[STYLUS_DISTANCE] = distance;
    dst.stylus.prop[STYLUS_PRESSURE] = pressure;
    dst.stylus.point_action = action;
    return true;
}

int ReportPointBuffer::Commit() {
    std::lock_guard<std::mutex> lock(mu_);
    return CommitLocked();
}

int ReportPointBuffer::CommitLocked() {
    if (queued_count_ == 0) {
        return 0;
    }
    const uint8_t count = static_cast<uint8_t>(
        std::min(queued_count_, kMaxReportPointCount));
    std::atomic_thread_fence(std::memory_order_release);
    int rc = 0;
    if (commit_fn_) {
        rc = commit_fn_(count);
    }
    ResetFrameLocked();
    return rc;
}

int ReportPointBuffer::ReleaseAll(bool force) {
    std::lock_guard<std::mutex> lock(mu_);
    if (buf_ == nullptr) {
        return 0;
    }
    for (int32_t slot = 0; slot < static_cast<int32_t>(kMaxFingerSlots); ++slot) {
        const uint16_t bit = static_cast<uint16_t>(1U << slot);
        if ((active_finger_mask_ & bit) != 0U) {
            PushFingerLocked(slot, 0, 0, 0, 0, ACTION_UP, false, false);
        }
    }
    // Fix stock hal_stylus_release_all bug: enqueue stylus ACTION_UP into the
    // unified queued_count_ so UPDATE_REPORT_POINT receives the real combined
    // event count (never 0 when only stylus was active!).
    if (stylus_active_ || force) {
        if (stylus_active_) {
            PushStylusLocked(last_stylus_slot_, last_stylus_x_, last_stylus_y_,
                             0, 0, 0, 0, ACTION_UP);
        }
    }
    active_finger_mask_ = 0;
    stylus_active_ = false;
    return CommitLocked();
}

// ============================================================================
// HotAreaStrategy
// ============================================================================

HotAreaStrategy::HotAreaStrategy() {
    // Initialize 14 widget parameter level tables with default level 2.
    for (size_t w = 0; w < kNumWidgetTypes; ++w) {
        for (size_t p = 0; p < kNumParamLevels; ++p) {
            widget_levels_[w][p] = 2;
        }
    }
    // Tuned baseline levels for core gaming widget types (MM/SK/JY/TL/SF).
    widget_levels_[0][0] = 3;  // MM (minimap/movement)
    widget_levels_[1][0] = 3;  // SK (skill)
    widget_levels_[2][0] = 4;  // JY (joystick)
    widget_levels_[3][0] = 3;  // TL (aim/view)
    widget_levels_[4][0] = 4;  // SF (scope/fire)
}

void HotAreaStrategy::UpdateAlgInfo(uint8_t glove, uint8_t water,
                                    uint8_t nf, uint8_t film) {
    film_status_ = film;
    const bool should_pause = (glove != 0 || water != 0 || nf != 0);
    if (should_pause && !paused_) {
        paused_ = true;
        for (size_t s = 0; s < kMaxAdaptiveSlots; ++s) {
            if (slot_widget_[s] != 0 && apply_fn_) {
                apply_fn_(static_cast<int>(s), 0, 2);
            }
            slot_widget_[s] = 0;
            adaptive_[s] = AdaptiveSlot{};
        }
    } else if (!should_pause && paused_) {
        paused_ = false;
    }
}

bool HotAreaStrategy::ParseAppJsonAreas(std::string_view json,
                                        int32_t display_w,
                                        int32_t display_h) {
    area_count_ = 0;
    size_t i = SkipWs(json, 0);
    if (i >= json.size() || json[i] != '[') {
        return false;
    }
    ++i;

    while (i < json.size()) {
        i = SkipWs(json, i);
        if (i >= json.size()) {
            return false;
        }
        if (json[i] == ']') {
            return true;
        }
        if (json[i] != '{') {
            return false;
        }
        ++i;

        RectArea area{};
        bool has_sz = false;
        while (i < json.size()) {
            i = SkipWs(json, i);
            if (i < json.size() && json[i] == '}') {
                ++i;
                break;
            }
            std::string key;
            if (!ParseJsonString(json, i, key)) {
                return false;
            }
            i = SkipWs(json, i);
            if (i >= json.size() || json[i] != ':') {
                return false;
            }
            ++i;

            if (key == "AS") {
                float v = 0.0f;
                if (!ParseJsonFloat(json, i, v)) {
                    return false;
                }
                area.action_shape = static_cast<int32_t>(v);
            } else if (key == "AT") {
                std::string at;
                if (!ParseJsonString(json, i, at)) {
                    return false;
                }
                area.widget_type = MapWidgetTypeString(at);
            } else if (key == "SZ") {
                i = SkipWs(json, i);
                if (i >= json.size() || json[i] != '[') {
                    return false;
                }
                ++i;
                float vals[4]{0.0f, 0.0f, 0.0f, 0.0f};
                for (int k = 0; k < 4; ++k) {
                    if (!ParseJsonFloat(json, i, vals[k])) {
                        return false;
                    }
                    i = SkipWs(json, i);
                    if (k < 3) {
                        if (i >= json.size() || json[i] != ',') {
                            return false;
                        }
                        ++i;
                    }
                }
                i = SkipWs(json, i);
                if (i >= json.size() || json[i] != ']') {
                    return false;
                }
                ++i;
                // Normalized [0..1] bounds scale to display coordinates; pixel bounds kept as-is.
                const bool normalized = (vals[2] <= 1.0f && vals[3] <= 1.0f);
                const float sx = normalized ? static_cast<float>(display_w) : 1.0f;
                const float sy = normalized ? static_cast<float>(display_h) : 1.0f;
                area.x0 = vals[0] * sx;
                area.y0 = vals[1] * sy;
                area.x1 = vals[2] * sx;
                area.y1 = vals[3] * sy;
                has_sz = true;
            } else {
                SkipJsonValue(json, i);
            }

            i = SkipWs(json, i);
            if (i < json.size() && json[i] == ',') {
                ++i;
            }
        }

        if (has_sz && area.widget_type > 0 && area_count_ < kMaxRectAreas) {
            areas_[area_count_++] = area;
        }

        i = SkipWs(json, i);
        if (i < json.size() && json[i] == ',') {
            ++i;
        }
    }
    return false;
}

int HotAreaStrategy::ProcessTouch(int slot, point_action_t action,
                                  int32_t x, int32_t y, uint64_t ts_us) {
    if (!enabled_ || paused_ || slot < 0 ||
        slot >= static_cast<int>(kMaxAdaptiveSlots)) {
        return 0;
    }

    if (action == ACTION_UP) {
        adaptive_[slot].active = false;
        if (slot_widget_[slot] != 0 && apply_fn_) {
            apply_fn_(slot, 0, 2);  // Reset to default level 2
        }
        slot_widget_[slot] = 0;
        return 0;
    }

    if (mode_ == 1) {
        const float fx = static_cast<float>(x);
        const float fy = static_cast<float>(y);
        int matched_widget = 0;
        for (size_t i = 0; i < area_count_; ++i) {
            const RectArea& a = areas_[i];
            if (fx >= a.x0 && fx <= a.x1 && fy >= a.y0 && fy <= a.y1) {
                matched_widget = a.widget_type;
                break;
            }
        }
        if (matched_widget != slot_widget_[slot]) {
            slot_widget_[slot] = matched_widget;
            if (apply_fn_) {
                const int lv = (matched_widget > 0)
                                   ? GetParamLevel(matched_widget, 0)
                                   : 2;
                apply_fn_(slot, matched_widget, lv);
            }
        }
        return matched_widget;
    }

    if (mode_ == 4) {
        AdaptiveSlot& st = adaptive_[slot];
        if (action == ACTION_DOWN || !st.active) {
            st.active = true;
            st.start_x = x;
            st.start_y = y;
            st.last_x = x;
            st.last_y = y;
            st.down_ts_us = ts_us;
            st.last_ts_us = ts_us;
            st.max_displace_sq = 0.0f;
            slot_widget_[slot] = 0;
            return 0;
        }
        const float dx = static_cast<float>(x - st.start_x);
        const float dy = static_cast<float>(y - st.start_y);
        const float disp_sq = dx * dx + dy * dy;
        st.max_displace_sq = std::max(st.max_displace_sq, disp_sq);
        st.last_x = x;
        st.last_y = y;
        st.last_ts_us = ts_us;
        // Classify sustained joystick drag (>= 40 px displacement) as JY (3).
        if (st.max_displace_sq >= 1600.0f && slot_widget_[slot] == 0) {
            slot_widget_[slot] = 3;
            if (apply_fn_) {
                apply_fn_(slot, 3, GetParamLevel(3, 0));
            }
        }
        return slot_widget_[slot];
    }

    return 0;
}

int32_t HotAreaStrategy::GetParamLevel(int widget_type, size_t param_idx) const {
    if (widget_type < 1 || widget_type > static_cast<int>(kNumWidgetTypes) ||
        param_idx >= kNumParamLevels) {
        return 2;
    }
    return widget_levels_[widget_type - 1][param_idx];
}

// ============================================================================
// ThpShmSink (Lock-Free memfd + eventfd SPSC Producer Ring)
// ============================================================================

ThpShmSink::~ThpShmSink() {
    Close();
}

bool ThpShmSink::Init(uint32_t max_x, uint32_t max_y, uint32_t initial_rate_hz) {
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    return InitLocked(max_x, max_y, initial_rate_hz);
}

bool ThpShmSink::InitLocked(uint32_t max_x, uint32_t max_y,
                            uint32_t initial_rate_hz) {
    max_x_ = max_x;
    max_y_ = max_y;
    if (initial_rate_hz > 0u) {
        target_rate_hz_.store(initial_rate_hz, std::memory_order_release);
    }

    if (memfd_ >= 0 && efd_ >= 0 && ring_ != nullptr) {
        ring_->header.max_x = max_x_;
        ring_->header.max_y = max_y_;
        ring_->header.target_rate_hz =
            target_rate_hz_.load(std::memory_order_acquire);
        ring_->header.active_profile =
            active_profile_.load(std::memory_order_acquire);
        return true;
    }

    const int mfd = static_cast<int>(::syscall(
        __NR_memfd_create, "yasvara_touch_shm",
        static_cast<unsigned int>(MFD_CLOEXEC | MFD_ALLOW_SEALING)));
    if (mfd < 0) {
        const int err = errno;
        ALOGE("ThpShmSink::Init: memfd_create failed: errno=%d (%s)",
              err, std::strerror(err));
        return false;
    }

    if (::ftruncate(mfd, static_cast<off_t>(THP_SHM_MMAP_BYTES)) < 0) {
        const int err = errno;
        ALOGE("ThpShmSink::Init: ftruncate(%u) failed: errno=%d (%s)",
              THP_SHM_MMAP_BYTES, err, std::strerror(err));
        ::close(mfd);
        return false;
    }

    if (::fcntl(mfd, F_ADD_SEALS,
                F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) < 0) {
        const int err = errno;
        ALOGE("ThpShmSink::Init: F_ADD_SEALS failed: errno=%d (%s)",
              err, std::strerror(err));
        ::close(mfd);
        return false;
    }

    void* mapped = ::mmap(nullptr, THP_SHM_MMAP_BYTES,
                          PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (mapped == MAP_FAILED) {
        const int err = errno;
        ALOGE("ThpShmSink::Init: mmap(%u) failed: errno=%d (%s)",
              THP_SHM_MMAP_BYTES, err, std::strerror(err));
        ::close(mfd);
        return false;
    }

    const int efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) {
        const int err = errno;
        ALOGE("ThpShmSink::Init: eventfd failed: errno=%d (%s)",
              err, std::strerror(err));
        ::munmap(mapped, THP_SHM_MMAP_BYTES);
        ::close(mfd);
        return false;
    }

    std::memset(mapped, 0, THP_SHM_MMAP_BYTES);
    auto* ring = static_cast<ThpShmRing*>(mapped);
    thp_shm_ring_init(ring, target_rate_hz_.load(std::memory_order_acquire),
                      max_x_, max_y_, generation_);
    ring->header.active_profile = active_profile_.load(std::memory_order_acquire);

    memfd_ = mfd;
    efd_ = efd;
    ring_ = ring;
    return true;
}

void ThpShmSink::Close() {
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    const bool was_attached = attached_.exchange(false, std::memory_order_acq_rel);
    if (ring_ != nullptr) {
        ring_->header.consumer_attached.store(0u, std::memory_order_release);
        ::munmap(ring_, THP_SHM_MMAP_BYTES);
        ring_ = nullptr;
    }
    if (efd_ >= 0) {
        ::close(efd_);
        efd_ = -1;
    }
    if (memfd_ >= 0) {
        ::close(memfd_);
        memfd_ = -1;
    }
    for (size_t i = 0; i < kMaxFingerSlots; ++i) {
        tracking_ids_[i] = -1;
    }
    last_capture_ts_ns_ = 0;
    last_pushed_ts_ns_ = 0;
    substep_idx_ = 0;
    if (was_attached) {
        SetTransportProperty("evdev");
    }
}

int ThpShmSink::Attach(int* out_memfd, int* out_efd, uint32_t* out_ring_bytes,
                       uint32_t* out_max_x, uint32_t* out_max_y,
                       uint32_t* out_rate_hz, uint32_t* out_gen) {
    if (out_memfd == nullptr || out_efd == nullptr) {
        return -EINVAL;
    }
    *out_memfd = -1;
    *out_efd = -1;

    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    if (!InitLocked(max_x_, max_y_, target_rate_hz_.load(std::memory_order_acquire))) {
        return -ENOMEM;
    }

    const int dup_memfd = ::fcntl(memfd_, F_DUPFD_CLOEXEC, 0);
    if (dup_memfd < 0) {
        return -errno;
    }
    const int dup_efd = ::fcntl(efd_, F_DUPFD_CLOEXEC, 0);
    if (dup_efd < 0) {
        const int err = errno;
        ::close(dup_memfd);
        return -err;
    }

    // Drain any stale eventfd counter before handing to new consumer.
    uint64_t stale = 0;
    (void)::read(efd_, &stale, sizeof(stale));

    // Reset slot tracking IDs, reset ring indices, bump generation, mark attached.
    for (size_t i = 0; i < kMaxFingerSlots; ++i) {
        tracking_ids_[i] = -1;
    }
    last_capture_ts_ns_ = 0;
    last_pushed_ts_ns_ = 0;
    substep_idx_ = 0;
    ++generation_;
    ring_->header.generation = generation_;
    ring_->header.max_x = max_x_;
    ring_->header.max_y = max_y_;
    ring_->header.target_rate_hz = target_rate_hz_.load(std::memory_order_acquire);
    ring_->header.active_profile = active_profile_.load(std::memory_order_acquire);
    ring_->header.flags = THP_SHM_HEADER_FLAG_ACTIVE;
    ring_->header.write_seq.store(0ULL, std::memory_order_relaxed);
    ring_->header.read_seq.store(0ULL, std::memory_order_relaxed);
    ring_->header.drop_count.store(0ULL, std::memory_order_relaxed);
    ring_->header.consumer_sleeping.store(0u, std::memory_order_relaxed);
    ring_->header.consumer_attached.store(1u, std::memory_order_release);
    attached_.store(true, std::memory_order_release);

    SetTransportProperty("shm");

    *out_memfd = dup_memfd;
    *out_efd = dup_efd;
    if (out_ring_bytes != nullptr) {
        *out_ring_bytes = THP_SHM_MMAP_BYTES;
    }
    if (out_max_x != nullptr) {
        *out_max_x = ring_->header.max_x;
    }
    if (out_max_y != nullptr) {
        *out_max_y = ring_->header.max_y;
    }
    if (out_rate_hz != nullptr) {
        *out_rate_hz = ring_->header.target_rate_hz;
    }
    if (out_gen != nullptr) {
        *out_gen = generation_;
    }

    ALOGI("ThpShmSink::Attach: gen=%u ring=%u max=%ux%u rate=%uHz",
          generation_, THP_SHM_MMAP_BYTES, ring_->header.max_x, ring_->header.max_y,
          ring_->header.target_rate_hz);
    return 0;
}

void ThpShmSink::Detach() {
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    attached_.store(false, std::memory_order_release);
    if (ring_ != nullptr) {
        ring_->header.consumer_attached.store(0u, std::memory_order_release);
    }
    for (size_t i = 0; i < kMaxFingerSlots; ++i) {
        tracking_ids_[i] = -1;
    }
    last_capture_ts_ns_ = 0;
    last_pushed_ts_ns_ = 0;
    substep_idx_ = 0;
    SetTransportProperty("evdev");
    ALOGI("ThpShmSink::Detach: switched transport back to evdev");
}

int ThpShmSink::PushPoints(const hal_report_piont_t* pts, size_t count,
                           uint64_t capture_ts_ns) {
    std::unique_lock<std::mutex> lock(lifecycle_mu_, std::try_to_lock);
    if (!lock.owns_lock() || !attached_.load(std::memory_order_acquire) ||
        ring_ == nullptr) {
        return -ENODEV;
    }

    const uint64_t now_ns = MonotonicNowNs();
    uint64_t ts_ns = now_ns;
    // Prefer hardware SPI capture timestamp on real hardware frames (first push for
    // a given capture_ts_ns) so InputConsumerNoResampling sees exact hardware times.
    // When opt-in monotone PCHIP pacing is active (mult > 1), sub-steps reuse the
    // same capture_ts_ns and are paced directly from capture_ts_ns inside
    // [T_N, T_N + 4.117 ms) so a late pacer wakeup can NEVER overtake Frame N+1's
    // hardware capture_ts_ns or trigger dt == 0.
    uint64_t next_capture_ts_ns = last_capture_ts_ns_;
    uint32_t next_substep_idx = substep_idx_;
    uint16_t slot_sub_step = 0u;
    const bool valid_capture =
        (capture_ts_ns != 0ULL && capture_ts_ns <= now_ns &&
         (now_ns - capture_ts_ns) < 50000000ULL);
    if (valid_capture && capture_ts_ns != last_capture_ts_ns_) {
        ts_ns = capture_ts_ns;
        next_capture_ts_ns = capture_ts_ns;
        next_substep_idx = 0u;
        slot_sub_step = 0u;
    } else if (valid_capture && capture_ts_ns == last_capture_ts_ns_) {
        next_substep_idx = substep_idx_ + 1u;
        slot_sub_step = static_cast<uint16_t>(
            std::min<uint32_t>(next_substep_idx, 65535u));
        const uint32_t rate_hz =
            std::max<uint32_t>(240u, target_rate_hz_.load(std::memory_order_acquire));
        const uint64_t sub_tick_ns = 1000000000ULL / static_cast<uint64_t>(rate_hz);
        constexpr uint64_t kMaxSubOffsetNs = 4116667ULL;  // strictly < 4.167 ms (240 Hz period)
        const uint64_t offset_ns = std::min<uint64_t>(
            static_cast<uint64_t>(next_substep_idx) * sub_tick_ns, kMaxSubOffsetNs);
        ts_ns = std::min<uint64_t>(capture_ts_ns + offset_ns, now_ns);
    }
    if (ts_ns <= last_pushed_ts_ns_) {
        ts_ns = last_pushed_ts_ns_ + 1ULL;
    }

    // Stage tracking_ids_ locally and commit only after ring push succeeds,
    // preventing ghost-finger desync when a frame is dropped under backpressure.
    int32_t staged_tids[kMaxFingerSlots];
    std::memcpy(staged_tids, tracking_ids_, sizeof(staged_tids));
    int32_t staged_next_tid = next_tracking_id_;

    ThpShmPoint shm_pts[THP_SHM_MAX_POINTS]{};
    uint16_t slot_flags = 0u;
    uint16_t out_n = 0u;

    if (pts == nullptr || count == 0u) {
        // Release-all sync frame: emit ACTION_CANCEL for any active SHM slots.
        slot_flags |= THP_SHM_SLOT_FLAG_URGENT_EDGE;
        for (size_t s = 0; s < kMaxFingerSlots && out_n < THP_SHM_MAX_POINTS; ++s) {
            if (staged_tids[s] >= 0) {
                ThpShmPoint& dst = shm_pts[out_n++];
                dst.slot = static_cast<uint8_t>(s);
                dst.action = THP_SHM_ACTION_CANCEL;
                dst.tool_type = THP_SHM_TOOL_FINGER;
                dst.flags = 0u;
                dst.tracking_id = -1;
                staged_tids[s] = -1;
            }
        }
    } else {
        const size_t limit = std::min<size_t>(count, kMaxReportPointCount);
        for (size_t i = 0; i < limit && out_n < THP_SHM_MAX_POINTS; ++i) {
            const hal_report_piont_t& src = pts[i];
            if (src.input_style != INPUT_STYLE_FINGER) {
                continue;
            }
            const int32_t fid = src.finger.prop[FINGER_SLOT];
            if (fid < 0 || fid >= static_cast<int32_t>(kMaxFingerSlots)) {
                continue;
            }

            uint8_t shm_action = THP_SHM_ACTION_MOVE;
            const point_action_t action = src.finger.point_action;
            if (action == ACTION_DOWN) {
                shm_action = THP_SHM_ACTION_DOWN;
                slot_flags |= THP_SHM_SLOT_FLAG_URGENT_EDGE;
                if (staged_next_tid < 100 || staged_next_tid > 65535) {
                    staged_next_tid = 100;
                }
                staged_tids[fid] = staged_next_tid++;
                if (staged_next_tid > 65535) {
                    staged_next_tid = 100;
                }
            } else if (action == ACTION_MOVE) {
                shm_action = THP_SHM_ACTION_MOVE;
                if (staged_tids[fid] < 0) {
                    if (staged_next_tid < 100 || staged_next_tid > 65535) {
                        staged_next_tid = 100;
                    }
                    staged_tids[fid] = staged_next_tid++;
                    if (staged_next_tid > 65535) {
                        staged_next_tid = 100;
                    }
                }
            } else if (action == ACTION_UP) {
                shm_action = THP_SHM_ACTION_UP;
                slot_flags |= THP_SHM_SLOT_FLAG_URGENT_EDGE;
                staged_tids[fid] = -1;
            } else {
                shm_action = THP_SHM_ACTION_CANCEL;
                slot_flags |= THP_SHM_SLOT_FLAG_URGENT_EDGE;
                staged_tids[fid] = -1;
            }

            ThpShmPoint& dst = shm_pts[out_n++];
            dst.slot = static_cast<uint8_t>(fid);
            dst.action = shm_action;
            dst.tool_type = (src.finger.prop[FINGER_PALM_FLAG] != 0)
                                ? THP_SHM_TOOL_PALM
                                : THP_SHM_TOOL_FINGER;
            uint8_t pflags = 0u;
            if (src.finger.prop[FINGER_FOD_FLAG] != 0) {
                pflags |= static_cast<uint8_t>(1u << 0);
                slot_flags |= THP_SHM_SLOT_FLAG_FOD;
            }
            if (src.finger.prop[FINGER_PALM_FLAG] != 0) {
                pflags |= static_cast<uint8_t>(1u << 1);
            }
            if (src.finger.prop[FINGER_AOD_SLOT9] != 0) {
                pflags |= static_cast<uint8_t>(1u << 2);
                slot_flags |= THP_SHM_SLOT_FLAG_FOD;
            }
            dst.flags = pflags;
            dst.tracking_id = staged_tids[fid];
            dst.x = src.finger.x;
            dst.y = src.finger.y;
            dst.major = static_cast<uint16_t>(
                std::clamp(src.finger.prop[FINGER_MAJOR], 0, 65535));
            dst.minor = static_cast<uint16_t>(
                std::clamp(src.finger.prop[FINGER_MINOR], 0, 65535));
            const int32_t raw_p = src.finger.prop[FINGER_PRESSURE];
            dst.pressure = static_cast<uint16_t>(
                std::clamp(raw_p > 0 ? raw_p : 1, 0, 65535));
            dst.orientation = static_cast<int16_t>(
                std::clamp(src.finger.prop[FINGER_ORIENTATION], -32768, 32767));
            dst.reserved = 0u;
        }
    }

    if (!thp_shm_ring_try_push(ring_, ts_ns, slot_flags, slot_sub_step,
                               shm_pts, out_n)) {
        return -EAGAIN;
    }

    std::memcpy(tracking_ids_, staged_tids, sizeof(tracking_ids_));
    next_tracking_id_ = staged_next_tid;
    last_capture_ts_ns_ = next_capture_ts_ns;
    last_pushed_ts_ns_ = ts_ns;
    substep_idx_ = next_substep_idx;

    // Kick eventfd via SeqCst-fenced CAS wake check (preventing ARM64 lost-wakeup race)
    // or immediately on URGENT_EDGE (DOWN/UP/CANCEL).
    const bool should_wake = thp_shm_ring_should_wake_consumer(ring_);
    const bool urgent = (slot_flags & THP_SHM_SLOT_FLAG_URGENT_EDGE) != 0u;
    if (urgent || should_wake) {
        const uint64_t one = 1ULL;
        const ssize_t wr = ::write(efd_, &one, sizeof(one));
        (void)wr;
    }
    return 0;
}

void ThpShmSink::SetTargetRateHz(uint32_t rate_hz) {
    if (rate_hz == 0u) {
        return;
    }
    target_rate_hz_.store(rate_hz, std::memory_order_release);
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    if (ring_ != nullptr) {
        ring_->header.target_rate_hz = rate_hz;
    }
}

void ThpShmSink::SetActiveProfile(uint32_t profile) {
    active_profile_.store(profile, std::memory_order_release);
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    if (ring_ != nullptr) {
        ring_->header.active_profile = profile;
    }
}

// ============================================================================
// XiaomiTouchDriver
// ============================================================================

XiaomiTouchDriver::~XiaomiTouchDriver() {
    Close();
}

bool XiaomiTouchDriver::Open(int touch_id, int max_retries) {
    Close();
    touch_id_ = touch_id;

    int last_err = 0;
    for (int attempt = 0; attempt < std::max(1, max_retries); ++attempt) {
        if (::access(kTouchDevPath, R_OK) == 0) {
            fd_ = ::open(kTouchDevPath, O_RDWR | O_CLOEXEC);
            if (fd_ >= 0) {
                break;
            }
            last_err = errno;
        } else {
            last_err = errno;
        }
        if (attempt + 1 < max_retries) {
            ::usleep(100000);  // 100 ms stock retry cadence
        }
    }
    if (fd_ < 0) {
        ALOGE("Open(%s, touch_id=%d) failed after %d attempts: errno=%d (%s)",
              kTouchDevPath, touch_id_, std::max(1, max_retries),
              last_err, std::strerror(last_err));
        return false;
    }

    const uint32_t req = EncodeXiaomiIoctl(IOCTL_SELECT_TOUCH_ID, 0, 1);
    if (::ioctl(fd_, req, static_cast<unsigned long>(touch_id_)) < 0) {
        const int err = errno;
        ALOGE("ioctl(IOCTL_SELECT_TOUCH_ID=0x%08x, touch_id=%d) failed: errno=%d (%s)",
              req, touch_id_, err, std::strerror(err));
        Close();
        return false;
    }
    return true;
}

void XiaomiTouchDriver::Close() {
    std::lock_guard<std::mutex> lock(g_mmap_mutex);
    if (area1_frame_ != nullptr && area1_frame_ != MAP_FAILED) {
        ::munmap(area1_frame_, area1_size_);
    }
    if (area2_raw_ != nullptr && area2_raw_ != MAP_FAILED) {
        ::munmap(area2_raw_, area2_size_);
    }
    if (area3_timeline_ != nullptr && area3_timeline_ != MAP_FAILED) {
        ::munmap(area3_timeline_, area3_size_);
    }
    if (area4_report_ != nullptr && area4_report_ != MAP_FAILED) {
        ::munmap(area4_report_, area4_size_);
    }
    area1_frame_ = area2_raw_ = area3_timeline_ = area4_report_ = nullptr;
    area1_size_ = area2_size_ = area3_size_ = area4_size_ = 0;
    frame_slot_stride_ = frame_slot_count_ = 0;

    {
        std::lock_guard<std::mutex> lock(v1_evdev_mu_);
        if (v1_input_fd_ >= 0) {
            ::close(v1_input_fd_);
            v1_input_fd_ = -1;
        }
        v1_active_mask_ = 0;
        v1_logged_first_write_ = false;
        v1_write_err_count_ = 0;
        for (size_t i = 0; i < kMaxFingerSlots; ++i) {
            v1_tracking_ids_[i] = -1;
        }
        ResetV1DeltaCacheLocked();
    }

    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }

    shm_sink_.Close();
}

bool XiaomiTouchDriver::FetchHardwareParam(hardware_param_t& out_hp) {
    if (fd_ < 0) {
        ALOGE("FetchHardwareParam failed: driver fd not open");
        return false;
    }
    std::memset(&out_hp, 0, sizeof(out_hp));
    const uint32_t req =
        EncodeXiaomiIoctl(IOCTL_HARDWARE_PARAM_CMD, sizeof(hardware_param_t), 2);
    if (::ioctl(fd_, req, &out_hp) < 0) {
        const int err = errno;
        ALOGE("ioctl(IOCTL_HARDWARE_PARAM_CMD=0x%08x, size=%zu) failed: errno=%d (%s)",
              req, sizeof(hardware_param_t), err, std::strerror(err));
        return false;
    }
    hp_ = out_hp;
    return true;
}

void* XiaomiTouchDriver::MapAreaLocked(xiaomi_mmap_area area, size_t length,
                                       int prot) {
    if (fd_ < 0 || length == 0) {
        return nullptr;
    }
    const uint32_t req = EncodeXiaomiIoctl(IOCTL_SELECT_MMAP_CMD, 0, 1);
    if (::ioctl(fd_, req, static_cast<unsigned long>(area)) < 0) {
        const int err = errno;
        ALOGW("ioctl(IOCTL_SELECT_MMAP_CMD=0x%08x, area=%lu) failed: errno=%d (%s)",
              req, static_cast<unsigned long>(area), err, std::strerror(err));
        return nullptr;
    }
    void* ptr = ::mmap(nullptr, length, prot, MAP_SHARED, fd_, 0);
    if (ptr == MAP_FAILED) {
        const int err = errno;
        ALOGW("mmap(area=%lu, len=%zu, prot=0x%x) failed: errno=%d (%s)",
              static_cast<unsigned long>(area), length, prot,
              err, std::strerror(err));
        return nullptr;
    }
    return ptr;
}

void XiaomiTouchDriver::AttachV1FdForTest(int fd) {
    {
        std::lock_guard<std::mutex> lock(v1_evdev_mu_);
        if (v1_input_fd_ >= 0 && v1_input_fd_ != fd) {
            ::close(v1_input_fd_);
        }
        v1_input_fd_ = fd;
        v1_active_mask_ = 0;
        v1_next_tracking_id_ = 100;
        v1_logged_first_write_ = false;
        v1_write_err_count_ = 0;
        for (size_t i = 0; i < kMaxFingerSlots; ++i) {
            v1_tracking_ids_[i] = -1;
        }
        ResetV1DeltaCacheLocked();
    }
    report_buffer_.AttachBuffer(
        v1_report_buf_,
        kMaxReportPointCount,
        [this](uint8_t count) -> int { return CommitV1Evdev(count); },
        nullptr);
}

void XiaomiTouchDriver::SetV1NextTrackingIdForTest(int32_t next_id) {
    std::lock_guard<std::mutex> lock(v1_evdev_mu_);
    v1_next_tracking_id_ = next_id;
}

uint16_t XiaomiTouchDriver::v1_active_mask_for_test() const {
    std::lock_guard<std::mutex> lock(v1_evdev_mu_);
    return v1_active_mask_;
}

bool XiaomiTouchDriver::OpenV1InputDevice(const hardware_param_t& hp) {
    {
        std::lock_guard<std::mutex> lock(v1_evdev_mu_);
        if (v1_input_fd_ >= 0) {
            ::close(v1_input_fd_);
            v1_input_fd_ = -1;
        }
        v1_active_mask_ = 0;
        v1_next_tracking_id_ = 100;
        v1_logged_first_write_ = false;
        v1_write_err_count_ = 0;
        for (size_t i = 0; i < kMaxFingerSlots; ++i) {
            v1_tracking_ids_[i] = -1;
        }
        ResetV1DeltaCacheLocked();
    }

    DIR* dir = ::opendir("/dev/input");
    if (dir == nullptr) {
        const int err = errno;
        ALOGE("OpenV1InputDevice: opendir(/dev/input) failed: errno=%d (%s)",
              err, std::strerror(err));
        return false;
    }

    const int32_t scale =
        (hp.super_resolution_factor == 0) ? 1 : static_cast<int32_t>(hp.super_resolution_factor);
    const int32_t expected_max_x = static_cast<int32_t>(hp.x_resolution) * scale - 1;
    const int32_t expected_max_y = static_cast<int32_t>(hp.y_resolution) * scale - 1;
    const int32_t raw_max_x = static_cast<int32_t>(hp.x_resolution) - 1;
    const int32_t raw_max_y = static_cast<int32_t>(hp.y_resolution) - 1;

    int matched_fd = -1;
    int fallback_fd = -1;
    char matched_path[280]{};
    char fallback_path[280]{};
    char matched_name[128]{};
    char fallback_name[128]{};
    int32_t matched_max_x = 0;
    int32_t matched_max_y = 0;
    int32_t fallback_max_x = 0;
    int32_t fallback_max_y = 0;

    auto test_bit = [](const uint8_t* bits, size_t bit) -> bool {
        return ((bits[bit / 8U] >> (bit % 8U)) & 1U) != 0U;
    };

    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        if (std::strncmp(ent->d_name, "event", 5) != 0) {
            continue;
        }
        char path[280]{};
        std::snprintf(path, sizeof(path), "/dev/input/%s", ent->d_name);
        int fd = ::open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }

        // Match stock FUN_001209e4 capability checks:
        // 1) EVIOCGBIT(0, 8) -> EV_ABS
        // 2) EVIOCGBIT(EV_ABS, 8) -> ABS_MT_POSITION_X (53) & ABS_MT_POSITION_Y (54)
        // 3) EVIOCGBIT(EV_KEY, 0x60) -> BTN_TOOL_FINGER (0x145)
        uint8_t ev_bits[8]{};
        uint8_t abs_bits[8]{};
        uint8_t key_bits[0x60]{};
        if (::ioctl(fd, EVIOCGBIT(0, sizeof(ev_bits)), ev_bits) < 0 ||
            !test_bit(ev_bits, EV_ABS) ||
            ::ioctl(fd, EVIOCGBIT(EV_ABS, sizeof(abs_bits)), abs_bits) < 0 ||
            !test_bit(abs_bits, ABS_MT_POSITION_X) ||
            !test_bit(abs_bits, ABS_MT_POSITION_Y) ||
            ::ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(key_bits)), key_bits) < 0 ||
            !test_bit(key_bits, BTN_TOOL_FINGER)) {
            ::close(fd);
            continue;
        }

        struct input_absinfo abs_x{};
        struct input_absinfo abs_y{};
        if (::ioctl(fd, EVIOCGABS(ABS_MT_POSITION_X), &abs_x) < 0 ||
            ::ioctl(fd, EVIOCGABS(ABS_MT_POSITION_Y), &abs_y) < 0) {
            ::close(fd);
            continue;
        }

        char dev_name[128] = "unknown";
        if (::ioctl(fd, EVIOCGNAME(sizeof(dev_name)), dev_name) < 0) {
            std::snprintf(dev_name, sizeof(dev_name), "unknown");
        }
        dev_name[sizeof(dev_name) - 1] = '\0';

        if (abs_x.maximum == expected_max_x && abs_y.maximum == expected_max_y) {
            matched_fd = fd;
            std::snprintf(matched_path, sizeof(matched_path), "%s", path);
            std::snprintf(matched_name, sizeof(matched_name), "%s", dev_name);
            matched_max_x = abs_x.maximum;
            matched_max_y = abs_y.maximum;
            break;
        }
        if (fallback_fd < 0 &&
            abs_x.maximum == raw_max_x && abs_y.maximum == raw_max_y) {
            fallback_fd = fd;
            std::snprintf(fallback_path, sizeof(fallback_path), "%s", path);
            std::snprintf(fallback_name, sizeof(fallback_name), "%s", dev_name);
            fallback_max_x = abs_x.maximum;
            fallback_max_y = abs_y.maximum;
            continue;
        }
        ::close(fd);
    }
    ::closedir(dir);

    int selected_fd = -1;
    bool used_fallback = false;
    if (matched_fd >= 0) {
        if (fallback_fd >= 0) {
            ::close(fallback_fd);
        }
        selected_fd = matched_fd;
    } else if (fallback_fd >= 0) {
        selected_fd = fallback_fd;
        used_fallback = true;
        std::snprintf(matched_path, sizeof(matched_path), "%s", fallback_path);
        std::snprintf(matched_name, sizeof(matched_name), "%s", fallback_name);
        matched_max_x = fallback_max_x;
        matched_max_y = fallback_max_y;
    } else {
        ALOGE("OpenV1InputDevice: no /dev/input/event* matched max=(%d,%d) or (%d,%d)",
              expected_max_x, expected_max_y, raw_max_x, raw_max_y);
        return false;
    }

    int clk_id = CLOCK_MONOTONIC;
    if (::ioctl(selected_fd, EVIOCSCLOCKID, &clk_id) < 0) {
        const int err = errno;
        ALOGW("OpenV1InputDevice(%s): EVIOCSCLOCKID(CLOCK_MONOTONIC) failed: errno=%d (%s)",
              matched_path, err, std::strerror(err));
    }
    {
        std::lock_guard<std::mutex> lock(v1_evdev_mu_);
        v1_input_fd_ = selected_fd;
    }
    ALOGI("OpenV1InputDevice: bound V1 evdev %s name='%s' match=%s abs_max=%dx%d",
          matched_path, matched_name,
          used_fallback ? "raw-fallback" : "super-res",
          matched_max_x, matched_max_y);
    return true;
}

int XiaomiTouchDriver::WriteV1Events(const void* evs, size_t num_events,
                                     ptrdiff_t* out_write_rc,
                                     int* out_errno) {
    if (out_write_rc != nullptr) {
        *out_write_rc = 0;
    }
    if (out_errno != nullptr) {
        *out_errno = 0;
    }
    if (v1_input_fd_ < 0 || evs == nullptr || num_events == 0) {
        return (v1_input_fd_ < 0) ? -1 : 0;
    }
    const uint8_t* ptr = static_cast<const uint8_t*>(evs);
    size_t rem = num_events * sizeof(struct input_event);
    ssize_t total_written = 0;
    while (rem > 0) {
        ssize_t w = ::write(v1_input_fd_, ptr, rem);
        if (w < 0) {
            const int err = errno;
            if (err == EINTR) {
                continue;
            }
            ++v1_write_err_count_;
            if (v1_write_err_count_ == 1 || (v1_write_err_count_ % 100ULL) == 0ULL) {
                ALOGE("V1 evdev write failed: write_rc=%zd errno=%d (%s) total_errs=%llu",
                      w, err, std::strerror(err),
                      static_cast<unsigned long long>(v1_write_err_count_));
            }
            if (out_write_rc != nullptr) {
                *out_write_rc = static_cast<ptrdiff_t>(w);
            }
            if (out_errno != nullptr) {
                *out_errno = err;
            }
            return -1;
        }
        total_written += w;
        ptr += w;
        rem -= static_cast<size_t>(w);
    }
    if (out_write_rc != nullptr) {
        *out_write_rc = static_cast<ptrdiff_t>(total_written);
    }
    return 0;
}

int XiaomiTouchDriver::CommitV1EvdevPoints(const hal_report_piont_t* pts,
                                           size_t count) {
    std::lock_guard<std::mutex> lock(v1_evdev_mu_);
    if (v1_input_fd_ < 0) {
        return -1;
    }
    if (pts == nullptr || count == 0) {
        return ReleaseAllV1Locked();
    }

    // 768 events covers up to kMaxReportPointCount (73) * 9 + SYN without
    // ever splitting a SYN_REPORT frame mid-batch.
    struct input_event evs[768]{};
    size_t n = 0;
    ptrdiff_t total_write_rc = 0;
    int last_write_err = 0;

    // Stage all V1 state updates and only commit them when WriteV1Events()
    // succeeds so a failed write() never corrupts v1_active_mask_ / tracking IDs
    // or the per-slot delta cache.
    uint16_t stage_active_mask = v1_active_mask_;
    int32_t stage_tracking_ids[kMaxFingerSlots]{};
    std::memcpy(stage_tracking_ids, v1_tracking_ids_, sizeof(stage_tracking_ids));
    int32_t stage_next_tid = v1_next_tracking_id_;
    int32_t stage_last_slot = v1_last_slot_;
    int32_t stage_last_x[kMaxFingerSlots]{};
    int32_t stage_last_y[kMaxFingerSlots]{};
    int32_t stage_last_pressure[kMaxFingerSlots]{};
    int32_t stage_last_major[kMaxFingerSlots]{};
    std::memcpy(stage_last_x, v1_last_x_, sizeof(stage_last_x));
    std::memcpy(stage_last_y, v1_last_y_, sizeof(stage_last_y));
    std::memcpy(stage_last_pressure, v1_last_pressure_, sizeof(stage_last_pressure));
    std::memcpy(stage_last_major, v1_last_major_, sizeof(stage_last_major));

    auto flush_and_commit = [&]() -> int {
        if (n == 0) {
            return 0;
        }
        ptrdiff_t rc_bytes = 0;
        int err = 0;
        const int rc = WriteV1Events(evs, n, &rc_bytes, &err);
        n = 0;
        if (rc < 0) {
            total_write_rc = rc_bytes;
            last_write_err = err;
            return -1;
        }
        total_write_rc += rc_bytes;
        v1_active_mask_ = stage_active_mask;
        std::memcpy(v1_tracking_ids_, stage_tracking_ids, sizeof(v1_tracking_ids_));
        v1_next_tracking_id_ = stage_next_tid;
        v1_last_slot_ = stage_last_slot;
        std::memcpy(v1_last_x_, stage_last_x, sizeof(v1_last_x_));
        std::memcpy(v1_last_y_, stage_last_y, sizeof(v1_last_y_));
        std::memcpy(v1_last_pressure_, stage_last_pressure, sizeof(v1_last_pressure_));
        std::memcpy(v1_last_major_, stage_last_major, sizeof(v1_last_major_));
        return 0;
    };

    auto push_ev = [&](uint16_t type, uint16_t code, int32_t value) -> int {
        if (n >= sizeof(evs) / sizeof(evs[0])) {
            if (flush_and_commit() < 0) {
                return -1;
            }
        }
        evs[n].input_event_sec = 0;
        evs[n].input_event_usec = 0;
        evs[n].type = type;
        evs[n].code = code;
        evs[n].value = value;
        ++n;
        return 0;
    };

    bool dirty = false;
    bool has_first_pt = false;
    int32_t first_slot = -1;
    int32_t first_action = -1;
    int32_t first_x = 0;
    int32_t first_y = 0;

    const size_t limit = std::min<size_t>(count, kMaxReportPointCount);
    for (size_t i = 0; i < limit; ++i) {
        const hal_report_piont_t& pt = pts[i];
        if (pt.input_style != INPUT_STYLE_FINGER) {
            continue;
        }
        const int32_t slot = pt.finger.prop[FINGER_SLOT];
        if (slot < 0 || slot >= static_cast<int32_t>(kMaxFingerSlots)) {
            continue;
        }
        const point_action_t action = pt.finger.point_action;
        const uint16_t bit = static_cast<uint16_t>(1U << slot);

        if (action == ACTION_DOWN || action == ACTION_MOVE) {
            if (!has_first_pt) {
                has_first_pt = true;
                first_slot = slot;
                first_action = static_cast<int32_t>(action);
                first_x = pt.finger.x;
                first_y = pt.finger.y;
            }

            // Never swallow ACTION_DOWN on an already-active slot: emit a clean
            // close (ABS_MT_SLOT, ABS_MT_TRACKING_ID=-1, optional BTN_TOUCH=0,
            // SYN_REPORT) and commit before emitting the fresh ACTION_DOWN.
            if (action == ACTION_DOWN && (stage_active_mask & bit) != 0U) {
                if (push_ev(EV_ABS, ABS_MT_SLOT, slot) < 0 ||
                    push_ev(EV_ABS, ABS_MT_TRACKING_ID, -1) < 0) {
                    return -1;
                }
                stage_tracking_ids[slot] = -1;
                stage_active_mask = static_cast<uint16_t>(stage_active_mask & ~bit);
                stage_last_slot = -1;
                stage_last_x[slot] = kV1UnsetAxis;
                stage_last_y[slot] = kV1UnsetAxis;
                stage_last_pressure[slot] = -1;
                stage_last_major[slot] = -1;
                if (stage_active_mask == 0) {
                    if (push_ev(EV_KEY, BTN_TOUCH, 0) < 0 ||
                        push_ev(EV_KEY, BTN_TOOL_FINGER, 0) < 0) {
                        return -1;
                    }
                }
                if (push_ev(EV_SYN, SYN_REPORT, 0) < 0 ||
                    flush_and_commit() < 0) {
                    return -1;
                }
                dirty = false;
            }

            const uint16_t prev_bitmap = stage_active_mask;
            if (action == ACTION_MOVE && (prev_bitmap & bit) != 0U) {
                // Active-slot ACTION_MOVE delta compression: emit ABS_MT_SLOT,
                // ABS_MT_PRESSURE, ABS_MT_POSITION_X, and ABS_MT_POSITION_Y
                // only when changed; skip write() entirely if no axis changed.
                constexpr int32_t kV1Pressure = 1;
                const int32_t x = pt.finger.x;
                const int32_t y = pt.finger.y;
                const bool x_changed = (x != stage_last_x[slot]);
                const bool y_changed = (y != stage_last_y[slot]);
                const bool p_changed = (kV1Pressure != stage_last_pressure[slot]);
                if (!x_changed && !y_changed && !p_changed) {
                    continue;
                }
                if (slot != stage_last_slot) {
                    if (push_ev(EV_ABS, ABS_MT_SLOT, slot) < 0) {
                        return -1;
                    }
                    stage_last_slot = slot;
                }
                if (p_changed) {
                    if (push_ev(EV_ABS, ABS_MT_PRESSURE, kV1Pressure) < 0) {
                        return -1;
                    }
                    stage_last_pressure[slot] = kV1Pressure;
                }
                if (x_changed) {
                    if (push_ev(EV_ABS, ABS_MT_POSITION_X, x) < 0) {
                        return -1;
                    }
                    stage_last_x[slot] = x;
                }
                if (y_changed) {
                    if (push_ev(EV_ABS, ABS_MT_POSITION_Y, y) < 0) {
                        return -1;
                    }
                    stage_last_y[slot] = y;
                }
                stage_last_major[slot] = pt.finger.prop[FINGER_MAJOR];
                dirty = true;
                continue;
            }

            if (push_ev(EV_ABS, ABS_MT_SLOT, slot) < 0) {
                return -1;
            }
            stage_last_slot = slot;
            if (prev_bitmap == 0) {
                if (push_ev(EV_ABS, ABS_MT_TOOL_TYPE, MT_TOOL_FINGER) < 0 ||
                    push_ev(EV_KEY, BTN_TOUCH, 1) < 0 ||
                    push_ev(EV_KEY, BTN_TOOL_FINGER, 1) < 0) {
                    return -1;
                }
            }
            if ((prev_bitmap & bit) == 0U) {
                // FOD AOD resume on Slot 9 with no prior active fingers:
                // skip ONLY ABS_MT_TRACKING_ID while still emitting SLOT,
                // TOOL_TYPE, BTN_TOUCH, BTN_TOOL_FINGER, PRESSURE, X, Y.
                const bool skip_tracking_id =
                    (slot == kFodAodReservedSlot && prev_bitmap == 0);
                if (!skip_tracking_id) {
                    if (stage_next_tid < 100 || stage_next_tid > 65535) {
                        stage_next_tid = 100;
                    }
                    const int32_t tid = stage_next_tid;
                    if (++stage_next_tid > 65535 || stage_next_tid < 100) {
                        stage_next_tid = 100;
                    }
                    stage_tracking_ids[slot] = tid;
                    if (push_ev(EV_ABS, ABS_MT_TRACKING_ID, tid) < 0) {
                        return -1;
                    }
                }
                stage_active_mask = static_cast<uint16_t>(stage_active_mask | bit);
            }
            if (push_ev(EV_ABS, ABS_MT_PRESSURE, 1) < 0 ||
                push_ev(EV_ABS, ABS_MT_POSITION_X, pt.finger.x) < 0 ||
                push_ev(EV_ABS, ABS_MT_POSITION_Y, pt.finger.y) < 0) {
                return -1;
            }
            stage_last_pressure[slot] = 1;
            stage_last_x[slot] = pt.finger.x;
            stage_last_y[slot] = pt.finger.y;
            stage_last_major[slot] = pt.finger.prop[FINGER_MAJOR];
            dirty = true;
        } else if (action == ACTION_UP) {
            if (!has_first_pt) {
                has_first_pt = true;
                first_slot = slot;
                first_action = static_cast<int32_t>(action);
                first_x = pt.finger.x;
                first_y = pt.finger.y;
            }
            const uint16_t prev_bitmap = stage_active_mask;
            if (push_ev(EV_ABS, ABS_MT_SLOT, slot) < 0 ||
                push_ev(EV_ABS, ABS_MT_TRACKING_ID, -1) < 0) {
                return -1;
            }
            stage_tracking_ids[slot] = -1;
            stage_active_mask = static_cast<uint16_t>(stage_active_mask & ~bit);
            stage_last_slot = -1;
            stage_last_x[slot] = kV1UnsetAxis;
            stage_last_y[slot] = kV1UnsetAxis;
            stage_last_pressure[slot] = -1;
            stage_last_major[slot] = -1;
            if (prev_bitmap != 0 && stage_active_mask == 0) {
                if (push_ev(EV_KEY, BTN_TOUCH, 0) < 0 ||
                    push_ev(EV_KEY, BTN_TOOL_FINGER, 0) < 0) {
                    return -1;
                }
                // If another DOWN/MOVE follows in this batch, flush SYN_REPORT
                // now so BTN_TOUCH=0 and BTN_TOUCH=1 are never merged into the
                // same SYN_REPORT frame.
                bool has_later_down_or_move = false;
                for (size_t j = i + 1; j < limit; ++j) {
                    const hal_report_piont_t& nxt = pts[j];
                    if (nxt.input_style == INPUT_STYLE_FINGER) {
                        const int32_t nslot = nxt.finger.prop[FINGER_SLOT];
                        if (nslot >= 0 &&
                            nslot < static_cast<int32_t>(kMaxFingerSlots) &&
                            (nxt.finger.point_action == ACTION_DOWN ||
                             nxt.finger.point_action == ACTION_MOVE)) {
                            has_later_down_or_move = true;
                            break;
                        }
                    }
                }
                if (has_later_down_or_move) {
                    if (push_ev(EV_SYN, SYN_REPORT, 0) < 0 ||
                        flush_and_commit() < 0) {
                        return -1;
                    }
                    dirty = false;
                    continue;
                }
            }
            dirty = true;
        }
    }

    if (!dirty) {
        return 0;
    }
    if (push_ev(EV_SYN, SYN_REPORT, 0) < 0) {
        return -1;
    }
    const int rc = flush_and_commit();
    if (!v1_logged_first_write_ && has_first_pt) {
        v1_logged_first_write_ = true;
        ALOGI("CommitV1Evdev: first write slot=%d action=%d x=%d y=%d write_rc=%zd errno=%d",
              first_slot, first_action, first_x, first_y,
              static_cast<ssize_t>(total_write_rc), last_write_err);
    }
    return rc;
}

int XiaomiTouchDriver::CommitV1Evdev(uint8_t count) {
    return CommitV1EvdevPoints(v1_report_buf_, count);
}

void XiaomiTouchDriver::ResetV1DeltaCacheLocked() {
    v1_last_slot_ = -1;
    for (size_t i = 0; i < kMaxFingerSlots; ++i) {
        v1_last_x_[i] = kV1UnsetAxis;
        v1_last_y_[i] = kV1UnsetAxis;
        v1_last_pressure_[i] = -1;
        v1_last_major_[i] = -1;
    }
}

int XiaomiTouchDriver::ReleaseAllV1Locked() {
    if (v1_input_fd_ < 0 || v1_active_mask_ == 0) {
        return 0;
    }
    struct input_event evs[64]{};
    size_t n = 0;
    auto push_ev = [&](uint16_t type, uint16_t code, int32_t value) {
        if (n < sizeof(evs) / sizeof(evs[0])) {
            evs[n].input_event_sec = 0;
            evs[n].input_event_usec = 0;
            evs[n].type = type;
            evs[n].code = code;
            evs[n].value = value;
            ++n;
        }
    };
    for (int32_t slot = 0; slot < static_cast<int32_t>(kMaxFingerSlots); ++slot) {
        const uint16_t bit = static_cast<uint16_t>(1U << slot);
        if ((v1_active_mask_ & bit) != 0U) {
            push_ev(EV_ABS, ABS_MT_SLOT, slot);
            push_ev(EV_ABS, ABS_MT_TRACKING_ID, -1);
        }
    }
    push_ev(EV_KEY, BTN_TOUCH, 0);
    push_ev(EV_KEY, BTN_TOOL_FINGER, 0);
    push_ev(EV_SYN, SYN_REPORT, 0);
    const int rc = WriteV1Events(evs, n);
    if (rc < 0) {
        return -1;
    }
    v1_active_mask_ = 0;
    for (size_t i = 0; i < kMaxFingerSlots; ++i) {
        v1_tracking_ids_[i] = -1;
    }
    ResetV1DeltaCacheLocked();
    return 0;
}

int XiaomiTouchDriver::ReleaseAllV1() {
    std::lock_guard<std::mutex> lock(v1_evdev_mu_);
    return ReleaseAllV1Locked();
}

int XiaomiTouchDriver::AttachShmConsumer(int* out_memfd, int* out_efd,
                                         uint32_t* out_ring_bytes,
                                         uint32_t* out_max_x, uint32_t* out_max_y,
                                         uint32_t* out_rate_hz, uint32_t* out_gen) {
    // Release any active evdev fingers before switching transport so InputReader
    // never sees stuck touches on the evdev path.
    (void)ReleaseAllV1();

    const uint32_t scale =
        (hp_.super_resolution_factor == 0u)
            ? 1u
            : static_cast<uint32_t>(hp_.super_resolution_factor);
    const uint32_t max_x =
        (hp_.x_resolution > 0u)
            ? (static_cast<uint32_t>(hp_.x_resolution) * scale - 1u)
            : 0u;
    const uint32_t max_y =
        (hp_.y_resolution > 0u)
            ? (static_cast<uint32_t>(hp_.y_resolution) * scale - 1u)
            : 0u;

    if (!shm_sink_.Init(max_x, max_y, shm_sink_.target_rate_hz())) {
        return -ENOMEM;
    }
    return shm_sink_.Attach(out_memfd, out_efd, out_ring_bytes,
                            out_max_x, out_max_y, out_rate_hz, out_gen);
}

void XiaomiTouchDriver::DetachShmConsumer() {
    NotifyShmFingerQoS(false, 0ULL);
    shm_sink_.Detach();
    std::lock_guard<std::mutex> lock(v1_evdev_mu_);
    v1_active_mask_ = 0;
    for (size_t i = 0; i < kMaxFingerSlots; ++i) {
        v1_tracking_ids_[i] = -1;
    }
    ResetV1DeltaCacheLocked();
}

void XiaomiTouchDriver::NotifyShmFingerQoS(bool has_finger, uint64_t now_ns) {
    if (fd_ < 0) {
        shm_qos_active_ = false;
        return;
    }
    // Mirror WALT input-boost 150 ms re-trigger cadence while dragging, plus immediate
    // edge transitions on first finger down (0 -> 1) and all fingers up (1 -> 0).
    constexpr uint64_t kBoostRefreshNs = 150000000ULL;
    const bool state_changed = (has_finger != shm_qos_active_);
    const bool refresh_due =
        has_finger && now_ns > shm_last_boost_ns_ &&
        (now_ns - shm_last_boost_ns_) >= kBoostRefreshNs;
    if (!state_changed && !refresh_due) {
        return;
    }
    common_data_t pkt{};
    pkt.touch_id = static_cast<int8_t>(touch_id_);
    pkt.cmd = SET_CMD_FOR_DRIVER;
    pkt.mode = MODE_FIRST_TOUCH_DOWN;  // Touch_Boost_EN (200)
    pkt.data_len = 1;
    pkt.data_buf[0] = has_finger ? 1 : 0;
    (void)SendCommonData(pkt, false);
    shm_qos_active_ = has_finger;
    if (has_finger && now_ns != 0ULL) {
        shm_last_boost_ns_ = now_ns;
    }
}

bool XiaomiTouchDriver::MapAllAreas(const hardware_param_t& hp,
                                    bool map_timeline) {
    std::lock_guard<std::mutex> lock(g_mmap_mutex);
    hp_ = hp;

    // Area 1: Frame data ring (PROT_READ)
    frame_slot_stride_ = static_cast<size_t>(hp.frame_data_page_size) * 4096U;
    frame_slot_count_ = static_cast<size_t>(hp.frame_data_buf_size);
    area1_size_ = frame_slot_stride_ * frame_slot_count_;
    if (area1_size_ == 0) {
        ALOGE("MapAllAreas: invalid Area 1 size (page_size=%u, buf_size=%u)",
              hp.frame_data_page_size, hp.frame_data_buf_size);
        return false;
    }
    area1_frame_ = MapAreaLocked(MMAP_AREA_FRAME_DATA, area1_size_, PROT_READ);
    if (area1_frame_ == nullptr) {
        ALOGE("MapAllAreas: failed to map Area 1 (frame data, %zu bytes)", area1_size_);
        return false;
    }

    // Area 2: Raw data ring (PROT_READ | PROT_WRITE, optional if size == 0)
    area2_size_ = static_cast<size_t>(hp.raw_data_page_size) *
                  static_cast<size_t>(hp.raw_data_buf_size) * 4096U;
    if (area2_size_ > 0) {
        area2_raw_ = MapAreaLocked(MMAP_AREA_RAW_DATA, area2_size_,
                                   PROT_READ | PROT_WRITE);
    }

    // Area 3: Input event timeline (optional, 45 * 4096 B)
    if (map_timeline) {
        area3_size_ = kTimelineMmapSize;
        area3_timeline_ =
            MapAreaLocked(MMAP_AREA_INPUT_TIMELINE, area3_size_, PROT_READ);
    }

    // FOD notification callback wired to kernel sysfs (touch_finger_status)
    // so Optical FOD & AOD Slot 9 presses are delivered without touching
    // THP_LOCK_SCAN_MODE (SendToDriver(1, ...)).
    auto fod_notify = [this](bool pressed) {
        uint8_t status = pressed ? 1U : 0U;
        SendToDriver(9, &status, 1);
    };

    // Area 4: Report point v2 (4096 B, PROT_READ | PROT_WRITE).
    // Panels configured with report_version=1 (e.g., onyx o10u_nova) do not
    // register Area 4 in xiaomi_touch.ko (-EPERM); fall back to V1 evdev like
    // stock libtouchreport_hal.so.
    area4_size_ = kReportMmapSize;
    area4_report_ = MapAreaLocked(MMAP_AREA_REPORT_POINT, area4_size_,
                                  PROT_READ | PROT_WRITE);
    if (area4_report_ != nullptr) {
        report_buffer_.AttachBuffer(
            static_cast<hal_report_piont_t*>(area4_report_),
            kMaxReportPointCount,
            [this](uint8_t count) -> int {
                const uint32_t req =
                    EncodeXiaomiIoctl(IOCTL_UPDATE_REPORT_POINT, 0, 1);
                return ::ioctl(fd_, req, static_cast<unsigned long>(count));
            },
            std::move(fod_notify));
        return true;
    }

    area4_size_ = 0;
    ALOGI("MapAllAreas: Area 4 V2 mmap unavailable, falling back to V1 evdev");
    if (!OpenV1InputDevice(hp)) {
        ALOGE("MapAllAreas: V1 evdev fallback failed");
        return false;
    }
    report_buffer_.AttachBuffer(
        v1_report_buf_,
        kMaxReportPointCount,
        [this](uint8_t count) -> int { return CommitV1Evdev(count); },
        std::move(fod_notify));

    return true;
}

int XiaomiTouchDriver::DequeueFrameIndex() const {
    if (fd_ < 0) {
        return -1;
    }
    const uint32_t req = EncodeXiaomiIoctl(IOCTL_GET_FRAME_DATA_INDEX, 0, 2);
    int rc = -1;
    do {
        rc = ::ioctl(fd_, req, 0UL);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

int XiaomiTouchDriver::SendCommonData(common_data_t& data, bool is_read) const {
    if (fd_ < 0) {
        return -1;
    }
    data.touch_id = static_cast<int8_t>(touch_id_);
    const uint32_t req = EncodeXiaomiIoctl(
        IOCTL_COMMON_DATA_CMD, sizeof(common_data_t), is_read ? 2 : 1);
    return ::ioctl(fd_, req, &data);
}

int XiaomiTouchDriver::SendToDriver(int type, void* data, int len) const {
    if (type == 6) {
        return (data != nullptr && len > 0 &&
                WriteSysfs("/proc/tp_fw_version", data, static_cast<size_t>(len)))
                   ? 0
                   : -1;
    }
    if (type == 7) {
        return (data != nullptr && len > 0 &&
                WriteSysfs("/sys/class/touch/touch_dev/touch_thp_ic_cmd_data",
                           data, static_cast<size_t>(len)))
                   ? 0
                   : -1;
    }
    if (type == 8) {
        return (data != nullptr && len > 0 &&
                WriteSysfs("/sys/class/touch/touch_dev/abnormal_event",
                           data, static_cast<size_t>(len)))
                   ? 0
                   : -1;
    }
    if (type == 9) {
        char flag = (data != nullptr && *static_cast<uint8_t*>(data) != 0) ? '1' : '0';
        return WriteSysfs("/sys/class/touch/touch_dev/touch_finger_status",
                          &flag, 1)
                   ? 0
                   : -1;
    }

    common_data_t pkt{};
    pkt.touch_id = static_cast<int8_t>(touch_id_);
    pkt.cmd = SET_CUR_VALUE;
    bool is_read = false;

    switch (type) {
        case 0:
            pkt.cmd = SET_CMD_FOR_DRIVER;
            pkt.mode = MODE_PALM_SENSOR;
            break;
        case 1:
            pkt.mode = MODE_THP_HAL_MODE_1000;
            break;
        case 2:
            pkt.mode = MODE_THP_HAL_MODE_1071;
            break;
        case 3:
            pkt.mode = MODE_THP_HAL_MODE_1001;
            break;
        case 4:
            pkt.mode = MODE_THP_HAL_REPORT_RATE;  // 1011 (0x03F3)
            break;
        case 5:
            pkt.mode = MODE_THP_HAL_INIT_READY;   // 1004 (0x03EC)
            break;
        case 10:
            pkt.cmd = SET_THP_IC_CUR_VALUE;
            pkt.mode = MODE_VENDOR_IC_CMD;        // 3045 (0x0BE5)
            break;
        case 11:
            pkt.cmd = GET_THP_IC_CUR_VALUE;
            pkt.mode = MODE_VENDOR_IC_CMD;
            is_read = true;
            break;
        case 12:
            pkt.mode = MODE_THP_HAL_MODE_1016;
            break;
        case 13:
            pkt.mode = MODE_FIRST_TOUCH_DOWN;     // 200 (0x00C8)
            break;
        case 14:
            pkt.mode = MODE_GAME_IDLE_THD;        // 1084 (0x043C)
            break;
        case 15:
            pkt.mode = MODE_DUMP_STATUS;          // 1076 (0x0434)
            break;
        case 25:
            pkt.mode = MODE_STYLUS_FH;            // 22 (0x0016)
            break;
        default:
            return -1;
    }

    // Stock FUN_00123d90 ABI: len is int32_t element count (clamped to 256 ints,
    // copying len * 4 bytes) for COMMON_DATA_CMD ioctl types (type != 6).
    const size_t elem_count =
        (data != nullptr && len > 0)
            ? std::min(static_cast<size_t>(len), kCmdDataBufSize)
            : 0U;
    if (elem_count > 0) {
        std::memcpy(pkt.data_buf, data, elem_count * sizeof(int32_t));
        pkt.data_len = static_cast<uint16_t>(elem_count);
    }

    int rc = SendCommonData(pkt, is_read);
    if (rc == 0 && is_read && elem_count > 0) {
        std::memcpy(data, pkt.data_buf, elem_count * sizeof(int32_t));
    }
    return rc;
}

const uint8_t* XiaomiTouchDriver::FrameSlotPtr(int index) const {
    if (area1_frame_ == nullptr || index < 0 ||
        static_cast<size_t>(index) >= frame_slot_count_) {
        return nullptr;
    }
    return static_cast<const uint8_t*>(area1_frame_) +
           static_cast<size_t>(index) * frame_slot_stride_;
}

}  // namespace thp::hal

// ============================================================================
// Exported C ABI: xiaomi_touch_ioctl, hot_area_strategy, register_hal_module
// ============================================================================

namespace {

extern hal_module_t g_hal_module;

int HalModuleInit(uint8_t touch_id) {
    auto& rt = thp::hal::GetRuntime();
    rt.stop.store(false, std::memory_order_release);
    rt.touch_id = static_cast<int>(touch_id);
    if (!rt.driver.Open(rt.touch_id, 50)) {
        ALOGE("HalModuleInit(touch_id=%u): XiaomiTouchDriver::Open failed", touch_id);
        return -1;
    }
    hardware_param_t hp{};
    if (!rt.driver.FetchHardwareParam(hp)) {
        ALOGE("HalModuleInit(touch_id=%u): FetchHardwareParam failed", touch_id);
        rt.driver.Close();
        return -1;
    }

    int32_t last_kernel_ic_rate = 0;
    rt.rate_ctrl.SetSender([&rt, last_kernel_ic_rate](int32_t ic_rate, int32_t thp_rate) mutable {
        if (thp_rate > 0) {
            rt.driver.SetShmTargetRateHz(static_cast<uint32_t>(thp_rate));
        }
        // Avoid redundant 10-11 ms ts->lock SPI stalls when hardware IC rate is unchanged.
        if (ic_rate == last_kernel_ic_rate) {
            return 0;
        }
        const int rc = rt.driver.SendToDriver(4, &ic_rate, 1);
        if (rc == 0) {
            last_kernel_ic_rate = ic_rate;
        }
        return rc;
    });

    std::string resolved_cfg;
    std::string vendor_cfg;
    if (rt.config_tree.LoadByPanelConfigName(hp.config_file_name,
                                             &resolved_cfg, &vendor_cfg)) {
        rt.params = rt.config_tree.ExtractHalParams();
        rt.rate_ctrl.UpdateConfig(rt.params);

        int vendor_fd = -1;
        if (!vendor_cfg.empty()) {
            vendor_fd = ::open(vendor_cfg.c_str(), O_RDONLY | O_CLOEXEC);
        }
        if (rt.cb.on_config_loaded != nullptr) {
            const uint32_t scale =
                hp.super_resolution_factor == 0 ? 1U : hp.super_resolution_factor;
            rt.cb.on_config_loaded(
                &hp, const_cast<config_node_t*>(rt.config_tree.raw_root()),
                const_cast<config_file_interface_t*>(get_config_file_interface()),
                vendor_fd,
                static_cast<uint32_t>(hp.x_resolution) * scale,
                static_cast<uint32_t>(hp.y_resolution) * scale,
                hp.tx_num, hp.rx_num);
        }
        if (vendor_fd >= 0) {
            ::close(vendor_fd);
        }
    } else {
        ALOGW("HalModuleInit(touch_id=%u): config '%.64s' not found, using defaults",
              touch_id, hp.config_file_name);
    }

    if (!rt.driver.MapAllAreas(hp, false)) {
        ALOGE("HalModuleInit(touch_id=%u): MapAllAreas failed", touch_id);
        rt.driver.Close();
        return -1;
    }

    int32_t active = 0;
    rt.driver.SendToDriver(1, &active, 1);

    thp::hal::WireDecodedSlot(rt);
    rt.initialized = true;
    g_hal_module.initialized = 1U;
    ALOGI("HalModuleInit(touch_id=%u) ok: cfg='%.64s' res=%ux%u rx=%u tx=%u report=%s",
          touch_id, hp.config_file_name, hp.x_resolution, hp.y_resolution,
          hp.rx_num, hp.tx_num, rt.driver.is_report_v1() ? "V1-evdev" : "V2-mmap");
    return 0;
}

int HalModuleExit(void) {
    auto& rt = thp::hal::GetRuntime();
    rt.stop.store(true, std::memory_order_release);
    rt.driver.NotifyShmFingerQoS(false, 0ULL);
    if (rt.driver.is_report_v1()) {
        rt.driver.ReleaseAllV1();
    } else {
        rt.driver.report_buffer().ReleaseAll(true);
    }
    rt.driver.Close();
    rt.initialized = false;
    g_hal_module.initialized = 0U;
    return 0;
}

int HalSetPowerState(void* /*arg*/, int /*state*/) { return 0; }

int HalSuspendResume(uint32_t is_suspended) {
    auto& rt = thp::hal::GetRuntime();
    rt.suspended = (is_suspended != 0U);
    if (rt.suspended) {
        rt.driver.NotifyShmFingerQoS(false, 0ULL);
        if (rt.driver.IsShmConsumerAttached()) {
            (void)rt.driver.CommitShmPoints(nullptr, 0u, 0ULL);
        }
        if (rt.driver.is_report_v1()) {
            rt.driver.ReleaseAllV1();
        } else {
            rt.driver.report_buffer().ReleaseAll(true);
        }
    } else {
        int32_t active = 0;
        rt.driver.SendToDriver(1, &active, 1);
        rt.rate_ctrl.RetryIfFailed();
    }
    return 0;
}

int HalReceiveCommonData(common_data_t* data, int* /*fwd*/) {
    if (data == nullptr) {
        return -1;
    }
    auto& rt = thp::hal::GetRuntime();
    if (data->cmd == RESET_MODE) {
        switch (data->mode) {
            case MODE_GAME_MODE:
            case MODE_SUPER_REPORT:
            case MODE_POWER_SAVE:
            case MODE_IME_CAMERA:
            case MODE_THP_HAL_REPORT_RATE:
            case MODE_VSYNC_ENABLE:
            case MODE_THP_FORCE_H_REPORT_RATE:
                rt.rate_ctrl.Reset();
                break;
            default:
                break;
        }
        return 0;
    }
    if (data->cmd == SET_CUR_VALUE || data->cmd == SET_LONG_VALUE) {
        const int32_t val = data->data_buf[0];
        switch (data->mode) {
            case MODE_GAME_MODE:
                rt.rate_ctrl.SetGameMode(val != 0);
                if (val == 0) {
                    rt.driver.SetShmTargetRateHz(240u);
                }
                break;
            case MODE_SUPER_REPORT:
                rt.rate_ctrl.SetSuperReport(val != 0);
                break;
            case MODE_POWER_SAVE:
            case MODE_IME_CAMERA:
            case MODE_DISPLAY_FPS:
            case MODE_VSYNC_ENABLE:
            case MODE_THP_FORCE_H_REPORT_RATE:
                // Hardware IC rate stays locked at 240 Hz; never downclock on mode/vsync triggers.
                break;
            case MODE_GAME_IDLE_THD_CMD: {
                int32_t thd = (val != 0) ? rt.params.game_idle_thd : 0;
                rt.driver.SendToDriver(14, &thd, 1);
                break;
            }
            case MODE_YASVARA_INTERP_HZ: {
                const uint32_t rate =
                    (val > 240) ? static_cast<uint32_t>(val) : 240u;
                rt.driver.SetShmTargetRateHz(rate);
                break;
            }
            case MODE_YASVARA_PROFILE:
                // Unified 1:1 profile (always 0).
                rt.driver.SetShmActiveProfile(0u);
                break;
            default:
                break;
        }
    }
    return 0;
}

int HalParseConfig(void* /*panel_info*/, void* /*cfg_tree*/, void* /*ini_ops*/,
                   int /*vendor_fd*/, uint32_t /*max_x*/, uint32_t /*max_y*/,
                   uint16_t /*p3*/, uint16_t /*p2*/) {
    return 0;
}

int HalReportPoint(const hal_report_piont_t* pts, int count) {
    auto& rt = thp::hal::GetRuntime();

    // Always run FOD sysfs notification regardless of SHM vs evdev transport,
    // but emit only on state transitions so pressing in the FOD region does not
    // execute blocking sysfs open/write/close every frame (120-480 Hz) on the RT thread.
    int8_t cur_fod = 0;
    if (pts != nullptr && count > 0) {
        for (int i = 0; i < count; ++i) {
            if (pts[i].input_style == INPUT_STYLE_FINGER &&
                (pts[i].finger.prop[FINGER_FOD_FLAG] != 0 ||
                 pts[i].finger.prop[FINGER_AOD_SLOT9] != 0) &&
                pts[i].finger.point_action != ACTION_UP) {
                cur_fod = 1;
                break;
            }
        }
    }
    static std::atomic<int8_t> last_fod_status{-1};
    const int8_t prev_fod = last_fod_status.load(std::memory_order_relaxed);
    if (cur_fod != prev_fod && !(prev_fod == -1 && cur_fod == 0)) {
        last_fod_status.store(cur_fod, std::memory_order_relaxed);
        uint8_t status = static_cast<uint8_t>(cur_fod);
        rt.driver.SendToDriver(9, &status, 1);
    }

    // Lock-free SHM fast path: skip CommitV1EvdevPoints() while SHM consumer is attached.
    if (rt.driver.IsShmConsumerAttached()) {
        const uint64_t capture_ns =
            rt.last_frame_capture_ns.load(std::memory_order_acquire);
        const int rc = rt.driver.CommitShmPoints(
            pts, (pts != nullptr && count > 0) ? static_cast<size_t>(count) : 0U,
            capture_ns);
        if (rc == 0) {
            rt.driver.NotifyShmFingerQoS(rt.driver.shm_sink().has_active_fingers(),
                                         thp::hal::MonotonicNowNs());
        }
        return rc;
    }

    if (pts == nullptr || count <= 0) {
        if (rt.driver.is_report_v1()) {
            return rt.driver.ReleaseAllV1();
        }
        return rt.driver.report_buffer().ReleaseAll(false);
    }
    if (rt.driver.is_report_v1()) {
        return rt.driver.CommitV1EvdevPoints(pts, static_cast<size_t>(count));
    }
    for (int i = 0; i < count; ++i) {
        if (pts[i].input_style == INPUT_STYLE_FINGER) {
            rt.driver.report_buffer().PushFinger(
                pts[i].finger.prop[FINGER_SLOT], pts[i].finger.x, pts[i].finger.y,
                pts[i].finger.prop[FINGER_MAJOR], pts[i].finger.prop[FINGER_MINOR],
                pts[i].finger.point_action,
                pts[i].finger.prop[FINGER_FOD_FLAG] != 0,
                pts[i].finger.prop[FINGER_AOD_SLOT9] != 0);
        } else if (pts[i].input_style == INPUT_STYLE_STYLUS) {
            rt.driver.report_buffer().PushStylus(
                pts[i].stylus.prop[STYLUS_SLOT], pts[i].stylus.x, pts[i].stylus.y,
                pts[i].stylus.prop[STYLUS_PRESSURE],
                pts[i].stylus.prop[STYLUS_DISTANCE],
                pts[i].stylus.prop[STYLUS_TILT_X],
                pts[i].stylus.prop[STYLUS_TILT_Y],
                pts[i].stylus.point_action);
        }
    }
    return rt.driver.report_buffer().Commit();
}

const char* HalGetVersion(void) { return thp::hal::kHalVersionString; }

int HalSendToDriver(int cmd_id, const void* buf, int len) {
    return thp::hal::GetRuntime().driver.SendToDriver(
        cmd_id, const_cast<void*>(buf), len);
}

int HalGetDumpData(void* /*ctx*/, void* /*buf*/, uint32_t* out_len,
                   uint32_t /*mask*/) {
    if (out_len != nullptr) {
        *out_len = 0U;
    }
    return 0;
}

int64_t HalSendDumpData(const void* /*data*/, uint64_t /*p2*/, uint64_t /*p3*/,
                        int64_t /*p4*/, uint32_t /*mask*/) {
    return 0;
}

int HalUpdateHotAreaParam(void* /*iface*/) { return 0; }
int HalHotAreaStrategyCheck(void* /*arg1*/, uint32_t /*arg2*/) { return 0; }

// Stock libtouchreport_hal.so (0x14594) ABI:
// arg1 receives frame_ptr (&decoded_slot), arg2 receives diff_ptr (mutual_buf).
int HalGetFrameData(void** out_frame, void** out_diff) {
    if (out_frame == nullptr) {
        return -1;
    }
    auto& rt = thp::hal::GetRuntime();
    if (rt.driver.fd() < 0) {
        return -1;
    }
    thp::hal::WireDecodedSlot(rt);

    static uint64_t decode_err_count = 0;
    static std::atomic<bool> logged_first_frame{false};
    while (!rt.stop.load(std::memory_order_acquire)) {
        int idx = rt.driver.DequeueFrameIndex();
        if (idx < 0) {
            // IOCTL_GET_FRAME_DATA_INDEX is non-blocking and returns -1 when
            // the kernel frame ring is empty; block on POLLPRI to sleep on
            // poll_wait_queue_head_for_frame until the next SPI frame arrives.
            struct pollfd pfd{};
            pfd.fd = rt.driver.fd();
            pfd.events = POLLPRI;
            const int pr = ::poll(&pfd, 1, 250);
            if (pr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return -1;
            }
            if (pr == 0) {
                continue;
            }
            if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                return -1;
            }
            idx = rt.driver.DequeueFrameIndex();
            if (idx < 0) {
                continue;
            }
        }
        const uint8_t* tp_frame = rt.driver.FrameSlotPtr(idx);
        const size_t slot_stride = rt.driver.FrameSlotStride();
        if (tp_frame == nullptr || slot_stride < kKernelWrapperSize + kSpiHeaderSize) {
            return -1;
        }

        // Kernel nt36532 struct tp_frame header (+0x00..+0x17):
        //   +0x00: int64_t time_ns (CLOCK_MONOTONIC nanoseconds)
        //   +0x08: uint64_t frame_cnt
        //   +0x10: int fod_pressed / int fod_trackingId (frame_meta)
        // Unpack monotonic time_ns into decoded_slot (ts_sec, ts_nsec), falling back
        // to MonotonicNowNs() if an older kernel wrote CLOCK_REALTIME or zero.
        uint64_t raw_time_ns = 0;
        uint64_t frame_meta = 0;
        std::memcpy(&raw_time_ns, tp_frame + 0x00, sizeof(raw_time_ns));
        std::memcpy(&frame_meta, tp_frame + 0x10, sizeof(frame_meta));
        const uint64_t now_mono_ns = thp::hal::MonotonicNowNs();
        uint64_t capture_ns = raw_time_ns;
        if (capture_ns == 0ULL || capture_ns > now_mono_ns + 50000000ULL ||
            (now_mono_ns > 500000000ULL &&
             capture_ns + 500000000ULL < now_mono_ns)) {
            capture_ns = now_mono_ns;
        }
        const uint64_t ts_sec = capture_ns / 1000000000ULL;
        const uint64_t ts_nsec = capture_ns % 1000000000ULL;
        rt.last_frame_capture_ns.store(capture_ns, std::memory_order_release);
        std::memcpy(&rt.decoded_slot.ts_sec, &ts_sec, sizeof(ts_sec));
        std::memcpy(&rt.decoded_slot.ts_nsec, &ts_nsec, sizeof(ts_nsec));
        std::memcpy(&rt.decoded_slot.frame_meta, &frame_meta, sizeof(frame_meta));

        const size_t max_spi_len = std::min(slot_stride - kKernelWrapperSize,
                                            kTpFrameSize - kKernelWrapperSize);
        const thp::hal::DecodeStatus st = thp::hal::DecodeNovatekSpiFrameToSlot(
            &rt.decoded_slot, tp_frame + kKernelWrapperSize, max_spi_len,
            rt.params.dims);
        if (st != thp::hal::DecodeStatus::kOk) {
            ++decode_err_count;
            if (decode_err_count == 1 || (decode_err_count % 100ULL) == 0ULL) {
                ALOGW("HalGetFrameData: skipping transient SPI decode failure "
                      "(status=%d, idx=%d, total_drops=%llu)",
                      static_cast<int>(st), idx,
                      static_cast<unsigned long long>(decode_err_count));
            }
            continue;
        }

        if (!logged_first_frame.exchange(true, std::memory_order_relaxed)) {
            const uint8_t frame_type = rt.decoded_slot.spi_hdr[0x38];
            const unsigned valid = static_cast<unsigned>(rt.decoded_slot.is_valid_type);
            ALOGI("HalGetFrameData: first frame frame_type=0x%02x valid=%u ts=%llu.%09llu mutual[0]=%d",
                  frame_type, valid,
                  static_cast<unsigned long long>(ts_sec),
                  static_cast<unsigned long long>(ts_nsec),
                  static_cast<int>(rt.mutual_buf[0]));
        }

        *out_frame = &rt.decoded_slot;
        if (out_diff != nullptr) {
            *out_diff = rt.mutual_buf;
        }
        return 0;
    }
    return -1;
}

int HalProcessAux(const void* /*data*/) { return 0; }
int HalRegisterTimer(void* /*wd*/, void* /*cb*/) { return 0; }
void* HalCreateThread(const char* /*name*/, void* /*fn*/, void* /*arg*/,
                      int /*is_rt*/) {
    return nullptr;
}
void HalSaveLog0(const char* /*msg*/, int /*len*/) {}
void HalSaveLog1(void* /*arg*/) {}
int HalUpdateMqsData(void* arg, int len) {
    return thp::hal::GetRuntime().driver.SendToDriver(8, arg, len);
}
void* HalGetUtils(void) { return nullptr; }

hal_module_t g_hal_module = []() {
    hal_module_t m{};
    std::memcpy(m.name, "hal", 4);
    m.initialized = 0;
    m.init = HalModuleInit;
    m.exit = HalModuleExit;
    m.set_power_state = HalSetPowerState;
    m.suspend_resume = HalSuspendResume;
    m.receive_common_data = HalReceiveCommonData;
    m.process_aux = HalProcessAux;
    m.parse_config = HalParseConfig;
    m.report_point = HalReportPoint;
    m.get_version = HalGetVersion;
    m.send_to_driver = HalSendToDriver;
    m.get_dump_data = HalGetDumpData;
    m.send_dump_data = HalSendDumpData;
    m.update_hot_area_param = HalUpdateHotAreaParam;
    m.hot_area_strategy_check = HalHotAreaStrategyCheck;
    m.get_frame_data = HalGetFrameData;
    m.register_timer = HalRegisterTimer;
    m.create_thread = HalCreateThread;
    m.save_log_0 = HalSaveLog0;
    m.save_log_1 = HalSaveLog1;
    m.update_mqs_data = HalUpdateMqsData;
    m.get_utils = HalGetUtils;
    return m;
}();

}  // namespace

extern "C" int xiaomi_touch_ioctl(uint32_t cmd, int size, void* arg, int dir) {
    const int fd = thp::hal::GetRuntime().driver.fd();
    if (fd < 0) {
        return -1;
    }
    const uint32_t req = thp::hal::EncodeXiaomiIoctl(cmd, size, dir);
    return ::ioctl(fd, req, arg);
}

extern "C" int hot_area_strategy(int slot, int action, int x, int y,
                                 uint64_t ts_us) {
    return thp::hal::GetRuntime().hot_area.ProcessTouch(
        slot, static_cast<point_action_t>(action), x, y, ts_us);
}

extern "C" hal_module_t* register_hal_module(const hal_module_callback_t* cb) {
    auto& rt = thp::hal::GetRuntime();
    if (cb != nullptr) {
        rt.cb = *cb;
    }
    g_hal_module.initialized = rt.initialized ? 1U : 0U;
    return &g_hal_module;
}

extern "C" int hal_shm_attach_consumer(int* out_memfd, int* out_efd,
                                       uint32_t* out_ring_bytes,
                                       uint32_t* out_max_x, uint32_t* out_max_y,
                                       uint32_t* out_rate_hz, uint32_t* out_gen) {
    return thp::hal::GetRuntime().driver.AttachShmConsumer(
        out_memfd, out_efd, out_ring_bytes,
        out_max_x, out_max_y, out_rate_hz, out_gen);
}

extern "C" void hal_shm_detach_consumer(void) {
    thp::hal::GetRuntime().driver.DetachShmConsumer();
}
