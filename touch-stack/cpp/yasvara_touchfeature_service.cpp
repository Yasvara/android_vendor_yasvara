// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara TouchFeature AIDL HAL (`/odm/bin/hw/vendor.xiaomi.hw.touchfeature-service`).
// Ghidra-verified drop-in replacement for Xiaomi's 268 KB touchfeature-service blob.
// - Spawns the SCHED_FIFO THP host thread (`dlopen("/odm/lib64/libtouchreport.so")`)
//   so Touch Host Processing panels keep full touchscreen input & THP cmd routing.
// - Uses per-touch_id `/dev/xiaomi-touch` fds with `SELECT_TOUCH_ID` (0x40005403)
//   and `_IOWR('T', 0, common_data_t)` (0xc4085400), plus `data_len = 4` for GET_MODE_VALUE.
// - Zero-alloc hot path on `setModeValue` when no callbacks are registered (`callback_count_`).
// - Full THP string support in `getModeCurValueString` and `SET_CMD_FOR_THP` forwarding in
//   `setModePackageName` (modes 10100 / 1097).

#define LOG_TAG "yasvara-touchfeature"

#include <aidl/vendor/xiaomi/hw/touchfeature/BnTouchFeature.h>
#include <aidl/vendor/xiaomi/hw/touchfeature/ITouchFeatureCallback.h>
#include <aidl/vendor/yasvara/touch/BnTouchShm.h>
#include <aidl/vendor/yasvara/touch/TouchShmChannel.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <cutils/properties.h>
#include <log/log.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <sched.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/system_properties.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "yasvara_touch_rs.h"

namespace {

using ::aidl::vendor::xiaomi::hw::touchfeature::BnTouchFeature;
using ::aidl::vendor::xiaomi::hw::touchfeature::ITouchFeatureCallback;
using ::aidl::vendor::yasvara::touch::BnTouchShm;
using ::aidl::vendor::yasvara::touch::TouchShmChannel;
using ::ndk::ScopedAStatus;

constexpr int32_t kMaxTouchId = 2;
constexpr const char* kTouchDevPath = "/dev/xiaomi-touch";
constexpr const char* kTouchReportLibPath = "/odm/lib64/libtouchreport.so";
constexpr const char* kTouchReportOssLibPath = "/odm/lib64/libtouchreport_oss.so";
constexpr const char* kThpBackendProp = "persist.vendor.thp.backend";
std::atomic<bool> g_oss_thp_active{false};
constexpr const char* kAbnormalEventPath = "/sys/class/touch/touch_dev/abnormal_event";
constexpr const char* kGameTurboWhitelistOdmPath = "/odm/etc/touch/gameturbotool.json";
constexpr const char* kGameTurboWhitelistVendorPath = "/vendor/etc/touch/gameturbotool.json";
constexpr const char* kServiceInstance = "vendor.xiaomi.hw.touchfeature.ITouchFeature/default";
constexpr const char* kShmServiceInstance = "vendor.yasvara.touch.ITouchShm/default";
constexpr auto kThpInitTimeout = std::chrono::milliseconds(5000);
constexpr size_t kModeStringBufSize = 1024;

// Ghidra-verified ioctl codes from `xiaomi_touch_ioctl`:
//   0x40005403 = SELECT_TOUCH_ID (passes touch_id value directly, not pointer)
//   0xc4085400 = _IOWR('T', 0, common_data_t) (sizeof == 1032 == 0x408)
#define YAS_TOUCH_MAGIC 'T'
#define YAS_TOUCH_IOC_COMMON_DATA _IOWR(YAS_TOUCH_MAGIC, 0, yas_touch_common_data_t)
constexpr unsigned long kTouchIocSelectId = 0x40005403UL;

static_assert(sizeof(yas_touch_common_data_t) == 1032,
              "yas_touch_common_data_t must match kernel common_data_t (1032 bytes)");
static_assert(offsetof(yas_touch_common_data_t, data_buf) == 8,
              "yas_touch_common_data_t::data_buf must be at offset 8");
static_assert(static_cast<unsigned long>(YAS_TOUCH_IOC_COMMON_DATA) == 0xc4085400UL,
              "YAS_TOUCH_IOC_COMMON_DATA must match 0xc4085400");

constexpr int32_t kModeCloudWaterProof = 100;
constexpr int32_t kModeCloudGloveStatus = 101;
constexpr int32_t kModeAppAreaInfo = YAS_TOUCH_MODE_APP_AREA_INFO;  // 1097 (`Touch_APP_AREA_INFO`)

enum class ThpInitState : uint8_t {
    kPending = 0,
    kReady = 1,
    kUnavailable = 2,
};

using ThpCmdProcessFn = int (*)(yas_touch_common_data_t*, int*);
using ThpMainForIdFn = int (*)(int);
using ThpMainFn = int (*)();
// Optional SHM consumer hooks exported by `libtouchreport_oss.so` (`thp_oss_abi.h`).
using ThpShmAttachFn = int (*)(int* out_memfd, int* out_efd, uint32_t* out_ring_bytes,
                               uint32_t* out_max_x, uint32_t* out_max_y, uint32_t* out_rate_hz,
                               uint32_t* out_gen);
using ThpShmDetachFn = void (*)(void);

struct CallbackEntry {
    int32_t type;
    std::string name;
    std::shared_ptr<ITouchFeatureCallback> callback;
};

class TouchFeatureService final : public BnTouchFeature {
public:
    TouchFeatureService()
        : death_recipient_(AIBinder_DeathRecipient_new(&TouchFeatureService::onBinderDied)) {
        dev_fds_[0] = -1;
        dev_fds_[1] = -1;
        yas_touch_feature_reset();
    }

    ~TouchFeatureService() override {
        std::lock_guard<std::mutex> lock(dev_mu_);
        for (int i = 0; i < kMaxTouchId; ++i) {
            if (dev_fds_[i] >= 0) {
                close(dev_fds_[i]);
                dev_fds_[i] = -1;
            }
        }
    }

    void startThpHostThread() {
        // Mirror stock `touch_report_init`: spawn detached RT thread for touch_id 0,
        // and wait on the init ready-barrier before publishing the AIDL service so
        // early calls never race ahead of `dlopen`/`dlsym` of `libtouchreport.so`.
        std::thread([this]() { runThpDaemon(0); }).detach();
        waitForThpInit(kThpInitTimeout);
    }

    void bindSelfWeak(const std::shared_ptr<TouchFeatureService>& self) {
        std::lock_guard<std::mutex> lock(g_self_mu_);
        g_self_weak_ = self;
    }

    ThpShmAttachFn getThpShmAttachFn() {
        if (thp_state_.load(std::memory_order_acquire) == ThpInitState::kPending) {
            waitForThpInit(kThpInitTimeout);
        }
        return thp_shm_attach_fn_.load(std::memory_order_acquire);
    }

    ThpShmDetachFn getThpShmDetachFn() {
        if (thp_state_.load(std::memory_order_acquire) == ThpInitState::kPending) {
            waitForThpInit(kThpInitTimeout);
        }
        return thp_shm_detach_fn_.load(std::memory_order_acquire);
    }

    ScopedAStatus getModeCurValue(int32_t in_type, int32_t in_mode,
                                  int32_t* _aidl_return) override {
        yas_touch_common_data_t req{};
        if (yas_touch_build_common_req(in_type, YAS_TOUCH_CMD_GET_CUR_VALUE, in_mode, 0, &req) !=
            0) {
            *_aidl_return = -1;
            return ScopedAStatus::ok();
        }
        if (dispatchTouchIoctl(in_type, &req) >= 0) {
            *_aidl_return = req.data_buf[0];
            return ScopedAStatus::ok();
        }
        int32_t cached = -1;
        {
            std::lock_guard<std::mutex> lock(state_mu_);
            if (yas_touch_feature_lookup_mode(in_type, in_mode, &cached) == 1) {
                *_aidl_return = cached;
                return ScopedAStatus::ok();
            }
        }
        int32_t def_val = -1;
        if (g_oss_thp_active.load(std::memory_order_acquire) &&
            yas_touch_yasvara_mode_meta(in_mode, &def_val, nullptr, nullptr) == 1) {
            *_aidl_return = def_val;
        } else {
            *_aidl_return = -1;
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeDefaultValue(int32_t in_type, int32_t in_mode,
                                      int32_t* _aidl_return) override {
        int32_t val = querySingleValue(in_type, YAS_TOUCH_CMD_GET_DEF_VALUE, in_mode);
        if (val < 0 && g_oss_thp_active.load(std::memory_order_acquire)) {
            int32_t def_val = -1;
            if (yas_touch_yasvara_mode_meta(in_mode, &def_val, nullptr, nullptr) == 1) {
                val = def_val;
            }
        }
        *_aidl_return = val;
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeMaxValue(int32_t in_type, int32_t in_mode,
                                  int32_t* _aidl_return) override {
        int32_t val = querySingleValue(in_type, YAS_TOUCH_CMD_GET_MAX_VALUE, in_mode);
        if (val < 0 && g_oss_thp_active.load(std::memory_order_acquire)) {
            int32_t max_val = -1;
            if (yas_touch_yasvara_mode_meta(in_mode, nullptr, nullptr, &max_val) == 1) {
                val = max_val;
            }
        }
        *_aidl_return = val;
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeMinValue(int32_t in_type, int32_t in_mode,
                                  int32_t* _aidl_return) override {
        int32_t val = querySingleValue(in_type, YAS_TOUCH_CMD_GET_MIN_VALUE, in_mode);
        if (val < 0 && g_oss_thp_active.load(std::memory_order_acquire)) {
            int32_t min_val = -1;
            if (yas_touch_yasvara_mode_meta(in_mode, nullptr, &min_val, nullptr) == 1) {
                val = min_val;
            }
        }
        *_aidl_return = val;
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeValue(int32_t in_type, int32_t in_mode,
                               std::vector<int32_t>* _aidl_return) override {
        // Ghidra-verified: `get_mode_value` passes `data_len = 4` and returns 4 ints.
        _aidl_return->assign(4, 0);
        yas_touch_common_data_t req{};
        if (yas_touch_build_common_req(in_type, YAS_TOUCH_CMD_GET_MODE_VALUE, in_mode, 0, &req) !=
            0) {
            return ScopedAStatus::ok();
        }
        req.data_len = 4;
        if (dispatchTouchIoctl(in_type, &req) < 0) {
            int32_t def_val = 0;
            int32_t min_val = 0;
            int32_t max_val = 0;
            if (g_oss_thp_active.load(std::memory_order_acquire) &&
                yas_touch_yasvara_mode_meta(in_mode, &def_val, &min_val, &max_val) == 1) {
                int32_t cur_val = def_val;
                {
                    std::lock_guard<std::mutex> lock(state_mu_);
                    int32_t cached = 0;
                    if (yas_touch_feature_lookup_mode(in_type, in_mode, &cached) == 1) {
                        cur_val = cached;
                    }
                }
                (*_aidl_return)[0] = cur_val;
                (*_aidl_return)[1] = def_val;
                (*_aidl_return)[2] = min_val;
                (*_aidl_return)[3] = max_val;
            }
            return ScopedAStatus::ok();
        }
        int32_t out_buf[4] = {0, 0, 0, 0};
        size_t n = yas_touch_extract_mode_values(&req, out_buf, 4);
        for (size_t i = 0; i < n && i < 4; ++i) {
            (*_aidl_return)[i] = out_buf[i];
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getTouchEvent(std::string* _aidl_return) override {
        *_aidl_return = readSmallFileSanitized(kAbnormalEventPath);
        return ScopedAStatus::ok();
    }

    ScopedAStatus modeReset(int32_t in_type, int32_t in_mode, int32_t* _aidl_return) override {
        yas_touch_common_data_t req{};
        if (yas_touch_build_common_req(in_type, YAS_TOUCH_CMD_RESET_MODE, in_mode, 0, &req) != 0) {
            *_aidl_return = -EINVAL;
            return ScopedAStatus::ok();
        }
        int32_t rc = dispatchTouchIoctl(in_type, &req);
        {
            std::lock_guard<std::mutex> lock(state_mu_);
            yas_touch_feature_invalidate_mode(in_type, in_mode);
        }
        if (rc >= 0 || in_mode >= YAS_TOUCH_MODE_GAMETURBO_BASE) {
            *_aidl_return = 0;
        } else {
            *_aidl_return = rc;
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setModeLongValue(int32_t in_type, int32_t in_mode, int32_t in_len,
                                   const std::vector<int32_t>& in_values,
                                   int32_t* _aidl_return) override {
        if (yas_touch_is_yasvara_mode(in_mode) != 0 && !in_values.empty() &&
            yas_touch_validate_mode_value(in_mode, in_values[0]) == 0) {
            *_aidl_return = -EINVAL;
            return ScopedAStatus::ok();
        }
        yas_touch_common_data_t req{};
        if (yas_touch_build_long_req(in_type, in_mode, in_len, in_values.data(), in_values.size(),
                                     &req) != 0) {
            *_aidl_return = -EINVAL;
            return ScopedAStatus::ok();
        }
        int32_t rc = dispatchTouchIoctl(in_type, &req);
        if ((rc >= 0 || in_mode >= YAS_TOUCH_MODE_GAMETURBO_BASE) && !in_values.empty()) {
            std::lock_guard<std::mutex> lock(state_mu_);
            yas_touch_feature_record_mode(in_type, in_mode, in_values[0]);
            *_aidl_return = 0;
        } else {
            *_aidl_return = (rc >= 0) ? 0 : rc;
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setModeValue(int32_t in_type, int32_t in_mode, int32_t in_value,
                               int32_t* _aidl_return) override {
        if (in_mode < 0) {
            *_aidl_return = -EINVAL;
            return ScopedAStatus::ok();
        }

        if (yas_touch_validate_mode_value(in_mode, in_value) == 0) {
            *_aidl_return = -EINVAL;
            return ScopedAStatus::ok();
        }

        // Mirror `setCloudControl` property updates for waterproof (100) and glove (101).
        if (in_mode == kModeCloudWaterProof) {
            if (in_value == 100) {
                *_aidl_return = 0;
                return ScopedAStatus::ok();
            }
            property_set("persist.vendor.hostprocess.waterproof", in_value == 0 ? "0" : "1");
        } else if (in_mode == kModeCloudGloveStatus) {
            const char* prop_val = (in_value == 0) ? "0" : (in_value == 1 ? "1" : "2");
            property_set("persist.vendor.hostprocess.glovestatus", prop_val);
        }

        yas_touch_common_data_t req{};
        if (yas_touch_build_common_req(in_type, YAS_TOUCH_CMD_SET_CUR_VALUE, in_mode, in_value,
                                       &req) != 0) {
            *_aidl_return = -EINVAL;
            return ScopedAStatus::ok();
        }

        int32_t rc = dispatchTouchIoctl(in_type, &req);
        if (rc >= 0 || in_mode >= YAS_TOUCH_MODE_GAMETURBO_BASE) {
            {
                std::lock_guard<std::mutex> lock(state_mu_);
                yas_touch_feature_record_mode(in_type, in_mode, in_value);
            }
            // Zero-alloc fast path: skip vector construction & cb_mu_ lock when no listeners.
            if (callback_count_.load(std::memory_order_relaxed) != 0) {
                notifyCallbacks(in_type, in_mode, 0, {in_value}, {});
            }
            *_aidl_return = 0;
        } else {
            *_aidl_return = rc;
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeCurValueString(int32_t in_type, int32_t in_mode,
                                        std::string* _aidl_return) override {
        if (in_mode == YAS_TOUCH_MODE_GAMETURBO_PACKAGE) {
            uint8_t pkg[kModeStringBufSize];
            size_t n = 0;
            {
                std::lock_guard<std::mutex> lock(state_mu_);
                n = yas_touch_feature_get_mode_string(in_type, in_mode, pkg, sizeof(pkg));
            }
            _aidl_return->assign(reinterpret_cast<const char*>(pkg), n);
            return ScopedAStatus::ok();
        }

        // Ghidra-verified: THP writes a NUL-terminated ASCII string into `req.data_buf`
        // when `forward_to_kernel == 0`; otherwise kernel returns an int32 in `data_buf[0]`.
        yas_touch_common_data_t req{};
        if (yas_touch_build_common_req(in_type, YAS_TOUCH_CMD_GET_CUR_VALUE, in_mode, 0, &req) !=
            0) {
            *_aidl_return = "-1";
            return ScopedAStatus::ok();
        }
        req.data_len = 0;

        int forward_to_kernel = 1;
        auto cmd_fn = getThpCmdFn();
        if (in_type == 0 && cmd_fn != nullptr) {
            cmd_fn(&req, &forward_to_kernel);
        }

        if (forward_to_kernel == 0) {
            const char* str_ptr = reinterpret_cast<const char*>(req.data_buf);
            size_t len = strnlen(str_ptr, sizeof(req.data_buf));
            _aidl_return->assign(str_ptr, len);
            return ScopedAStatus::ok();
        }

        if (sendKernelIoctl(in_type, &req) == 0) {
            *_aidl_return = std::to_string(req.data_buf[0]);
            return ScopedAStatus::ok();
        }

        // Fallback to cached mode-specific string (e.g. mode 1097 APP_AREA_INFO) if stored.
        uint8_t cached_str[kModeStringBufSize];
        size_t cached_n = 0;
        {
            std::lock_guard<std::mutex> lock(state_mu_);
            cached_n =
                yas_touch_feature_get_mode_string(in_type, in_mode, cached_str, sizeof(cached_str));
        }
        if (cached_n > 0) {
            _aidl_return->assign(reinterpret_cast<const char*>(cached_str), cached_n);
        } else {
            *_aidl_return = "-1";
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeWhiteList(int32_t in_type, const std::vector<int32_t>& in_modes,
                                   std::string* _aidl_return) override {
        bool has_gameturbo_mode = false;
        for (int32_t mode : in_modes) {
            if (mode >= 0 && mode <= UINT16_MAX) {
                char odm_mode_path[128];
                std::snprintf(odm_mode_path, sizeof(odm_mode_path),
                              "/odm/etc/touch/gameturbotool_%d.json", mode);
                std::string mode_json = readFileCapped(odm_mode_path, 65536);
                if (!mode_json.empty()) {
                    *_aidl_return = std::move(mode_json);
                    return ScopedAStatus::ok();
                }

                char vendor_mode_path[128];
                std::snprintf(vendor_mode_path, sizeof(vendor_mode_path),
                              "/vendor/etc/touch/gameturbotool_%d.json", mode);
                mode_json = readFileCapped(vendor_mode_path, 65536);
                if (!mode_json.empty()) {
                    *_aidl_return = std::move(mode_json);
                    return ScopedAStatus::ok();
                }
            }
            if (mode >= YAS_TOUCH_MODE_GAMETURBO_BASE && mode < YAS_TOUCH_MODE_YASVARA_BASE) {
                has_gameturbo_mode = true;
            }
        }

        if (has_gameturbo_mode || in_modes.empty()) {
            std::string file_json = readFileCapped(kGameTurboWhitelistOdmPath, 65536);
            if (!file_json.empty()) {
                *_aidl_return = std::move(file_json);
                return ScopedAStatus::ok();
            }
            file_json = readFileCapped(kGameTurboWhitelistVendorPath, 65536);
            if (!file_json.empty()) {
                *_aidl_return = std::move(file_json);
                return ScopedAStatus::ok();
            }
        }

        uint8_t buf[kModeStringBufSize];
        size_t n = yas_touch_feature_format_whitelist(in_type, in_modes.data(), in_modes.size(),
                                                      buf, sizeof(buf));
        _aidl_return->assign(reinterpret_cast<const char*>(buf), n);
        return ScopedAStatus::ok();
    }

    ScopedAStatus registerCallback(int32_t in_type,
                                   const std::shared_ptr<ITouchFeatureCallback>& in_callback,
                                   const std::string& in_name, int32_t* _aidl_return) override {
        if (!in_callback) {
            *_aidl_return = -EINVAL;
            return ScopedAStatus::ok();
        }
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            pruneDeadCallbacksLocked();
            for (auto& entry : callbacks_) {
                if (entry.type == in_type && entry.name == in_name) {
                    if (entry.callback) {
                        AIBinder_unlinkToDeath(entry.callback->asBinder().get(),
                                               death_recipient_.get(), nullptr);
                    }
                    entry.callback = in_callback;
                    AIBinder_linkToDeath(in_callback->asBinder().get(), death_recipient_.get(),
                                         nullptr);
                    *_aidl_return = 0;
                    return ScopedAStatus::ok();
                }
            }
            callbacks_.push_back(CallbackEntry{in_type, in_name, in_callback});
            callback_count_.store(static_cast<uint32_t>(callbacks_.size()),
                                  std::memory_order_release);
            AIBinder_linkToDeath(in_callback->asBinder().get(), death_recipient_.get(), nullptr);
        }
        *_aidl_return = 0;
        return ScopedAStatus::ok();
    }

    ScopedAStatus unregisterCallback(int32_t in_type,
                                     const std::shared_ptr<ITouchFeatureCallback>& in_callback,
                                     const std::string& in_name, int32_t* _aidl_return) override {
        std::lock_guard<std::mutex> lock(cb_mu_);
        for (auto it = callbacks_.begin(); it != callbacks_.end();) {
            bool match_name = !in_name.empty() && it->name == in_name;
            bool match_cb = in_callback && it->callback &&
                            it->callback->asBinder() == in_callback->asBinder();
            if (it->type == in_type && (match_name || match_cb)) {
                if (it->callback) {
                    AIBinder_unlinkToDeath(it->callback->asBinder().get(),
                                           death_recipient_.get(), nullptr);
                }
                it = callbacks_.erase(it);
            } else {
                ++it;
            }
        }
        callback_count_.store(static_cast<uint32_t>(callbacks_.size()), std::memory_order_release);
        *_aidl_return = 0;
        return ScopedAStatus::ok();
    }

    ScopedAStatus setModePackageName(int32_t in_type, int32_t in_mode,
                                     const std::string& in_packageName,
                                     std::string* _aidl_return) override {
        uint8_t stored[kModeStringBufSize];
        size_t n = 0;
        {
            std::lock_guard<std::mutex> lock(state_mu_);
            n = yas_touch_feature_set_package(
                in_type, in_mode, reinterpret_cast<const uint8_t*>(in_packageName.data()),
                in_packageName.size(), stored, sizeof(stored));
        }

        // Ghidra-verified: forward package / app area string to THP via `SET_CMD_FOR_THP` (10).
        if (in_type == 0 &&
            (in_mode == YAS_TOUCH_MODE_GAMETURBO_PACKAGE || in_mode == kModeAppAreaInfo)) {
            auto cmd_fn = getThpCmdFn();
            if (cmd_fn != nullptr) {
                yas_touch_common_data_t req{};
                req.touch_id = static_cast<int8_t>(in_type);
                req.cmd = YAS_TOUCH_CMD_SET_CMD_FOR_THP;
                req.mode = static_cast<uint16_t>(in_mode);
                size_t copy_len = n;
                if (copy_len >= sizeof(req.data_buf)) {
                    copy_len = sizeof(req.data_buf) - 1;
                }
                req.data_len = static_cast<uint16_t>(copy_len);
                if (copy_len > 0) {
                    memcpy(req.data_buf, stored, copy_len);
                }
                int forward_to_kernel = 0;
                cmd_fn(&req, &forward_to_kernel);
            }
        }

        std::string pkg(reinterpret_cast<const char*>(stored), n);
        if (callback_count_.load(std::memory_order_relaxed) != 0) {
            notifyCallbacks(in_type, in_mode, 0, {}, {pkg});
        }
        *_aidl_return = std::move(pkg);
        return ScopedAStatus::ok();
    }

private:
    void signalThpInit(ThpInitState state) {
        {
            std::lock_guard<std::mutex> lock(thp_init_mu_);
            thp_state_.store(state, std::memory_order_release);
        }
        thp_init_cv_.notify_all();
    }

    void waitForThpInit(std::chrono::milliseconds timeout) {
        if (thp_state_.load(std::memory_order_acquire) != ThpInitState::kPending) {
            return;
        }
        std::unique_lock<std::mutex> lock(thp_init_mu_);
        bool done = thp_init_cv_.wait_for(lock, timeout, [this]() {
            return thp_state_.load(std::memory_order_acquire) != ThpInitState::kPending;
        });
        if (!done) {
            ALOGW("Timed out waiting for %s initialization; continuing", kTouchReportLibPath);
        }
    }

    ThpCmdProcessFn getThpCmdFn() {
        if (thp_state_.load(std::memory_order_acquire) == ThpInitState::kPending) {
            waitForThpInit(kThpInitTimeout);
        }
        return thp_cmd_fn_.load(std::memory_order_acquire);
    }

    void runThpDaemon(int touch_id) {
        prctl(PR_SET_NAME, "touch-report", 0, 0, 0);
        if (setpriority(PRIO_PROCESS, 0, -20) != 0) {
            ALOGW("setpriority(-20) for touch-report failed: %s", strerror(errno));
        }
        int max_prio = sched_get_priority_max(SCHED_FIFO);
        if (max_prio > 0) {
            struct sched_param sp{};
            sp.sched_priority = max_prio / 2;
            if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0) {
                ALOGW("sched_setscheduler(SCHED_FIFO) failed: %s", strerror(errno));
            }
        }

        char backend_prop[PROP_VALUE_MAX] = {};
        __system_property_get(kThpBackendProp, backend_prop);
        const bool want_oss =
            (backend_prop[0] == '\0' || strcmp(backend_prop, "oss") == 0 ||
             strcmp(backend_prop, "shadow") == 0);

        void* handle = nullptr;
        const char* loaded_path = nullptr;
        ThpCmdProcessFn cmd_fn = nullptr;
        ThpMainForIdFn main_id_fn = nullptr;
        ThpMainFn main_fn = nullptr;
        bool oss_active = false;

        auto try_load_thp = [&](const char* path) -> bool {
            void* h = dlopen(path, RTLD_NOW);
            if (!h) {
                ALOGW("dlopen(%s) unavailable (%s)", path, dlerror());
                return false;
            }
            auto c = reinterpret_cast<ThpCmdProcessFn>(dlsym(h, "thp_daemon_cmd_process"));
            auto mid =
                reinterpret_cast<ThpMainForIdFn>(dlsym(h, "thp_daemon_main_for_touch_id"));
            auto m = reinterpret_cast<ThpMainFn>(dlsym(h, "thp_daemon_main"));
            if (!c || (!mid && !m)) {
                ALOGE("%s missing required THP symbols; closing", path);
                dlclose(h);
                return false;
            }
            handle = h;
            loaded_path = path;
            cmd_fn = c;
            main_id_fn = mid;
            main_fn = m;
            return true;
        };

        if (want_oss && try_load_thp(kTouchReportOssLibPath)) {
            oss_active = true;
        } else {
            if (want_oss) {
                ALOGW("Falling back from %s to stock %s", kTouchReportOssLibPath,
                      kTouchReportLibPath);
            }
            if (!try_load_thp(kTouchReportLibPath)) {
                ALOGW("No THP library available; running kernel-ioctl-only mode");
                g_oss_thp_active.store(false, std::memory_order_release);
                signalThpInit(ThpInitState::kUnavailable);
                return;
            }
        }

        ThpShmAttachFn shm_attach_fn = nullptr;
        ThpShmDetachFn shm_detach_fn = nullptr;
        if (oss_active && handle != nullptr) {
            auto a = reinterpret_cast<ThpShmAttachFn>(dlsym(handle, "thp_shm_attach_consumer"));
            auto d = reinterpret_cast<ThpShmDetachFn>(dlsym(handle, "thp_shm_detach_consumer"));
            if (a != nullptr && d != nullptr) {
                shm_attach_fn = a;
                shm_detach_fn = d;
                ALOGI("Resolved SHM consumer symbols from %s", loaded_path);
            } else {
                ALOGI("SHM consumer symbols not exported by %s; ITouchShm will return UNSUPPORTED",
                      loaded_path);
            }
        }

        g_oss_thp_active.store(oss_active, std::memory_order_release);
        thp_shm_attach_fn_.store(shm_attach_fn, std::memory_order_release);
        thp_shm_detach_fn_.store(shm_detach_fn, std::memory_order_release);
        thp_cmd_fn_.store(cmd_fn, std::memory_order_release);
        signalThpInit(ThpInitState::kReady);
        ALOGI("Starting THP host loop (%s, oss=%d) for touch_id=%d", loaded_path,
              oss_active ? 1 : 0, touch_id);

        int rc = main_id_fn ? main_id_fn(touch_id) : main_fn();
        ALOGW("THP host loop exited with rc=%d", rc);
        g_oss_thp_active.store(false, std::memory_order_release);
        thp_shm_attach_fn_.store(nullptr, std::memory_order_release);
        thp_shm_detach_fn_.store(nullptr, std::memory_order_release);
        thp_cmd_fn_.store(nullptr, std::memory_order_release);
        signalThpInit(ThpInitState::kUnavailable);
        (void)handle;
        // Intentionally do not dlclose(handle) after publication so any concurrent
        // AIDL call already executing `cmd_fn` cannot fault on unmapped code.
    }

    int32_t querySingleValue(int32_t touch_id, uint8_t cmd, int32_t mode) {
        yas_touch_common_data_t req{};
        if (yas_touch_build_common_req(touch_id, cmd, mode, 0, &req) != 0) {
            return -1;
        }
        if (dispatchTouchIoctl(touch_id, &req) < 0) {
            return -1;
        }
        return req.data_buf[0];
    }

    int32_t ensureOpenLocked(int32_t touch_id) {
        if (touch_id < 0 || touch_id >= kMaxTouchId) {
            return -1;
        }
        if (dev_fds_[touch_id] >= 0) {
            return dev_fds_[touch_id];
        }
        int32_t fd = open(kTouchDevPath, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            ALOGE("Failed to open %s: %s", kTouchDevPath, strerror(errno));
            return -1;
        }
        if (ioctl(fd, kTouchIocSelectId, static_cast<unsigned long>(touch_id)) != 0) {
            ALOGW("SELECT_TOUCH_ID(%d) returned %s", touch_id, strerror(errno));
        }
        dev_fds_[touch_id] = fd;
        return fd;
    }

    // Mirrors stock `xiaomi_touch_ioctl`: THP hook first, then kernel ioctl if requested.
    int32_t dispatchTouchIoctl(int32_t touch_id, yas_touch_common_data_t* req) {
        if (touch_id < 0 || touch_id >= kMaxTouchId) {
            return -EINVAL;
        }

        int forward_to_kernel = 1;
        int32_t thp_rc = 0;
        auto cmd_fn = getThpCmdFn();
        if (touch_id == 0 && cmd_fn != nullptr) {
            thp_rc = cmd_fn(req, &forward_to_kernel);
        }

        bool force_kernel = (req->mode > YAS_TOUCH_MODE_GAMETURBO_BASE &&
                             req->mode < YAS_TOUCH_MODE_YASVARA_BASE &&
                             static_cast<uint32_t>(req->data_buf[0] - 101) < 26U);
        int32_t rc = thp_rc;
        if (forward_to_kernel != 0 || force_kernel) {
            rc = sendKernelIoctl(touch_id, req);
        } else if (req->cmd >= YAS_TOUCH_CMD_GET_CUR_VALUE &&
                   req->cmd <= YAS_TOUCH_CMD_GET_MAX_VALUE) {
            // Single-value getters (1..4) receive the value in `thp_rc`.
            // GET_MODE_VALUE (5) populates `req->data_buf[0..data_len]` directly;
            // do NOT clobber `data_buf[0]` with `thp_rc`.
            req->data_buf[0] = thp_rc;
        }
        return rc;
    }

    int32_t sendKernelIoctl(int32_t touch_id, yas_touch_common_data_t* req) {
        std::lock_guard<std::mutex> lock(dev_mu_);
        int32_t fd = ensureOpenLocked(touch_id);
        if (fd < 0) {
            return -ENODEV;
        }
        if (ioctl(fd, YAS_TOUCH_IOC_COMMON_DATA, req) == 0) {
            return 0;
        }
        int err = errno;
        if (err == EBADF || err == ENODEV) {
            close(dev_fds_[touch_id]);
            dev_fds_[touch_id] = -1;
            fd = ensureOpenLocked(touch_id);
            if (fd >= 0 && ioctl(fd, YAS_TOUCH_IOC_COMMON_DATA, req) == 0) {
                return 0;
            }
            err = errno;
        }
        return -err;
    }

    static std::string readFileCapped(const char* path, size_t max_bytes) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return {};
        }
        std::string out;
        out.reserve(max_bytes < 4096 ? max_bytes : 4096);
        char chunk[1024];
        while (out.size() < max_bytes) {
            size_t want = sizeof(chunk);
            if (max_bytes - out.size() < want) {
                want = max_bytes - out.size();
            }
            ssize_t r = read(fd, chunk, want);
            if (r <= 0) {
                break;
            }
            out.append(chunk, static_cast<size_t>(r));
        }
        close(fd);
        return out;
    }

    static std::string readSmallFileSanitized(const char* path) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return {};
        }
        uint8_t raw[256];
        ssize_t r = pread(fd, raw, sizeof(raw), 0);
        close(fd);
        if (r <= 0) {
            return {};
        }
        uint8_t clean[256];
        size_t n = yas_touch_sanitize_event(raw, static_cast<size_t>(r), clean, sizeof(clean));
        return std::string(reinterpret_cast<const char*>(clean), n);
    }

    void notifyCallbacks(int32_t type, int32_t mode, int32_t status,
                         const std::vector<int32_t>& int_vals,
                         const std::vector<std::string>& str_vals) {
        std::vector<std::shared_ptr<ITouchFeatureCallback>> targets;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            pruneDeadCallbacksLocked();
            for (const auto& entry : callbacks_) {
                if (entry.type == type && entry.callback) {
                    targets.push_back(entry.callback);
                }
            }
        }
        for (const auto& cb : targets) {
            int32_t ignored = 0;
            cb->callback(type, mode, status, int_vals, str_vals, &ignored);
        }
    }

    void pruneDeadCallbacksLocked() {
        for (auto it = callbacks_.begin(); it != callbacks_.end();) {
            if (!it->callback || !AIBinder_isAlive(it->callback->asBinder().get())) {
                it = callbacks_.erase(it);
            } else {
                ++it;
            }
        }
        callback_count_.store(static_cast<uint32_t>(callbacks_.size()), std::memory_order_release);
    }

    static void onBinderDied(void* /*cookie*/) {
        std::shared_ptr<TouchFeatureService> self;
        {
            std::lock_guard<std::mutex> lock(g_self_mu_);
            self = g_self_weak_.lock();
        }
        if (self) {
            std::lock_guard<std::mutex> lock(self->cb_mu_);
            self->pruneDeadCallbacksLocked();
        }
    }

    std::atomic<ThpCmdProcessFn> thp_cmd_fn_{nullptr};
    std::atomic<ThpShmAttachFn> thp_shm_attach_fn_{nullptr};
    std::atomic<ThpShmDetachFn> thp_shm_detach_fn_{nullptr};
    std::atomic<ThpInitState> thp_state_{ThpInitState::kPending};
    std::mutex thp_init_mu_;
    std::condition_variable thp_init_cv_;

    std::mutex dev_mu_;
    int32_t dev_fds_[kMaxTouchId];

    std::mutex state_mu_;

    std::atomic<uint32_t> callback_count_{0};
    std::mutex cb_mu_;
    std::vector<CallbackEntry> callbacks_;
    ndk::ScopedAIBinder_DeathRecipient death_recipient_;

    static std::mutex g_self_mu_;
    static std::weak_ptr<TouchFeatureService> g_self_weak_;
};

std::mutex TouchFeatureService::g_self_mu_;
std::weak_ptr<TouchFeatureService> TouchFeatureService::g_self_weak_;

class TouchShmService final : public BnTouchShm {
public:
    explicit TouchShmService(std::shared_ptr<TouchFeatureService> feature_service)
        : feature_service_(std::move(feature_service)),
          death_recipient_(AIBinder_DeathRecipient_new(&TouchShmService::onConsumerDied)) {}

    ~TouchShmService() override {
        std::lock_guard<std::mutex> lock(mu_);
        for (int32_t i = 0; i < kMaxTouchId; ++i) {
            if (client_tokens_[i].get() != nullptr) {
                AIBinder_unlinkToDeath(client_tokens_[i].get(), death_recipient_.get(),
                                       reinterpret_cast<void*>(static_cast<uintptr_t>(i)));
                client_tokens_[i].set(nullptr);
            }
        }
    }

    void bindSelfWeak(const std::shared_ptr<TouchShmService>& self) {
        std::lock_guard<std::mutex> lock(g_shm_self_mu_);
        g_shm_self_weak_ = self;
    }

    ScopedAStatus attachConsumer(int32_t in_touchId, const ndk::SpAIBinder& in_clientToken,
                                 TouchShmChannel* _aidl_return) override {
        if (in_touchId != 0 || in_clientToken.get() == nullptr) {
            return ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }

        auto attach_fn = feature_service_->getThpShmAttachFn();
        auto detach_fn = feature_service_->getThpShmDetachFn();
        if (!g_oss_thp_active.load(std::memory_order_acquire) || attach_fn == nullptr ||
            detach_fn == nullptr) {
            return ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
        }

        int ring_fd = -1;
        int event_fd = -1;
        uint32_t ring_size_bytes = 0;
        uint32_t max_x = 0;
        uint32_t max_y = 0;
        uint32_t target_rate_hz = 0;
        uint32_t generation = 0;

        std::lock_guard<std::mutex> lock(mu_);
        if (client_tokens_[0].get() != nullptr) {
            AIBinder_unlinkToDeath(client_tokens_[0].get(), death_recipient_.get(),
                                   reinterpret_cast<void*>(static_cast<uintptr_t>(0)));
            client_tokens_[0].set(nullptr);
        }

        int rc = attach_fn(&ring_fd, &event_fd, &ring_size_bytes, &max_x, &max_y, &target_rate_hz,
                           &generation);
        if (rc < 0 || ring_fd < 0 || event_fd < 0) {
            if (ring_fd >= 0) {
                close(ring_fd);
            }
            if (event_fd >= 0) {
                close(event_fd);
            }
            ALOGE("thp_shm_attach_consumer(touch_id=%d) failed: rc=%d", in_touchId, rc);
            return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                rc < 0 ? rc : -EIO, "thp_shm_attach_consumer failed");
        }

        binder_status_t link_status =
            AIBinder_linkToDeath(in_clientToken.get(), death_recipient_.get(),
                                 reinterpret_cast<void*>(static_cast<uintptr_t>(0)));
        if (link_status != STATUS_OK) {
            close(ring_fd);
            close(event_fd);
            detach_fn();
            ALOGW("AIBinder_linkToDeath failed for SHM consumer touch_id=%d: status=%d",
                  in_touchId, static_cast<int>(link_status));
            return ScopedAStatus::fromStatus(link_status);
        }

        client_tokens_[0] = in_clientToken;
        _aidl_return->ringMemfd = ndk::ScopedFileDescriptor(ring_fd);
        _aidl_return->notifyEventfd = ndk::ScopedFileDescriptor(event_fd);
        _aidl_return->ringSizeBytes = static_cast<int32_t>(ring_size_bytes);
        _aidl_return->maxX = static_cast<int32_t>(max_x);
        _aidl_return->maxY = static_cast<int32_t>(max_y);
        _aidl_return->superResFactor = 100;
        _aidl_return->targetRateHz = static_cast<int32_t>(target_rate_hz);
        _aidl_return->generation = static_cast<int32_t>(generation);
        ALOGI("Attached SHM consumer for touch_id=%d (gen=%u, rate=%u Hz, %ux%u, sr=100)",
              in_touchId, generation, target_rate_hz, max_x, max_y);
        return ScopedAStatus::ok();
    }

    ScopedAStatus detachConsumer(int32_t in_touchId,
                                 const ndk::SpAIBinder& in_clientToken) override {
        if (in_touchId != 0) {
            return ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        }

        auto detach_fn = feature_service_->getThpShmDetachFn();
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (in_clientToken.get() != nullptr && client_tokens_[0].get() != nullptr &&
                client_tokens_[0] != in_clientToken) {
                ALOGW("Ignoring stale detachConsumer for touch_id=%d", in_touchId);
                return ScopedAStatus::ok();
            }
            if (client_tokens_[0].get() != nullptr) {
                AIBinder_unlinkToDeath(client_tokens_[0].get(), death_recipient_.get(),
                                       reinterpret_cast<void*>(static_cast<uintptr_t>(0)));
                client_tokens_[0].set(nullptr);
            }
            if (detach_fn != nullptr) {
                detach_fn();
            }
        }
        ALOGI("Detached SHM consumer for touch_id=%d", in_touchId);
        return ScopedAStatus::ok();
    }

private:
    static void onConsumerDied(void* cookie) {
        const auto touch_id = static_cast<int32_t>(reinterpret_cast<uintptr_t>(cookie));
        std::shared_ptr<TouchShmService> self;
        {
            std::lock_guard<std::mutex> lock(g_shm_self_mu_);
            self = g_shm_self_weak_.lock();
        }
        if (!self || touch_id != 0) {
            return;
        }
        auto detach_fn = self->feature_service_->getThpShmDetachFn();
        std::lock_guard<std::mutex> lock(self->mu_);
        if (self->client_tokens_[0].get() != nullptr &&
            !AIBinder_isAlive(self->client_tokens_[0].get())) {
            self->client_tokens_[0].set(nullptr);
            if (detach_fn != nullptr) {
                detach_fn();
            }
            ALOGW("SHM consumer died for touch_id=0; detached to resume evdev");
        }
    }

    std::shared_ptr<TouchFeatureService> feature_service_;
    std::mutex mu_;
    ndk::SpAIBinder client_tokens_[kMaxTouchId];
    ndk::ScopedAIBinder_DeathRecipient death_recipient_;

    static std::mutex g_shm_self_mu_;
    static std::weak_ptr<TouchShmService> g_shm_self_weak_;
};

std::mutex TouchShmService::g_shm_self_mu_;
std::weak_ptr<TouchShmService> TouchShmService::g_shm_self_weak_;

}  // namespace

int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(4);

    auto service = ndk::SharedRefBase::make<TouchFeatureService>();
    service->bindSelfWeak(service);
    service->startThpHostThread();

    binder_status_t status =
        AServiceManager_addService(service->asBinder().get(), kServiceInstance);
    if (status != STATUS_OK) {
        ALOGE("Failed to register %s: status=%d", kServiceInstance, static_cast<int>(status));
        return 1;
    }

    ALOGI("Registered %s (Yasvara TouchFeature + THP host)", kServiceInstance);

    auto shm_service = ndk::SharedRefBase::make<TouchShmService>(service);
    shm_service->bindSelfWeak(shm_service);
    binder_status_t shm_status =
        AServiceManager_addService(shm_service->asBinder().get(), kShmServiceInstance);
    if (shm_status != STATUS_OK) {
        ALOGW("Failed to register %s: status=%d (continuing with ITouchFeature only)",
              kShmServiceInstance, static_cast<int>(shm_status));
    } else {
        ALOGI("Registered %s (Yasvara Touch SHM)", kShmServiceInstance);
    }

    ABinderProcess_joinThreadPool();
    return 0;
}
