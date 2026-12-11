// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 TouchFeature AIDL HAL (`/odm/bin/hw/vendor.xiaomi.hw.touchfeature-service`).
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
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <cutils/properties.h>
#include <log/log.h>

#include <atomic>
#include <cerrno>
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
#include <thread>
#include <unistd.h>
#include <vector>

#include "yasvara_touch_rs.h"

namespace {

using ::aidl::vendor::xiaomi::hw::touchfeature::BnTouchFeature;
using ::aidl::vendor::xiaomi::hw::touchfeature::ITouchFeatureCallback;
using ::ndk::ScopedAStatus;

constexpr int32_t kMaxTouchId = 2;
constexpr const char* kTouchDevPath = "/dev/xiaomi-touch";
constexpr const char* kTouchReportLibPath = "/odm/lib64/libtouchreport.so";
constexpr const char* kAbnormalEventPath = "/sys/class/touch/touch_dev/abnormal_event";
constexpr const char* kGameTurboWhitelistPath = "/odm/etc/touch/gameturbotool.json";
constexpr const char* kServiceInstance = "vendor.xiaomi.hw.touchfeature.ITouchFeature/default";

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
constexpr int32_t kModeAppAreaInfo = 1097;  // 0x449 (`Touch_APP_AREA_INFO`)

using ThpCmdProcessFn = int (*)(yas_touch_common_data_t*, int*);
using ThpMainForIdFn = int (*)(int);
using ThpMainFn = int (*)();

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
        // Mirror stock `touch_report_init`: spawn detached RT thread for touch_id 0.
        std::thread([this]() { runThpDaemon(0); }).detach();
    }

    void bindSelfWeak(const std::shared_ptr<TouchFeatureService>& self) {
        std::lock_guard<std::mutex> lock(g_self_mu_);
        g_self_weak_ = self;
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
        std::lock_guard<std::mutex> lock(state_mu_);
        int32_t cached = -1;
        if (yas_touch_feature_lookup_mode(in_type, in_mode, &cached) == 1) {
            *_aidl_return = cached;
        } else {
            *_aidl_return = -1;
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeDefaultValue(int32_t in_type, int32_t in_mode,
                                      int32_t* _aidl_return) override {
        *_aidl_return = querySingleValue(in_type, YAS_TOUCH_CMD_GET_DEF_VALUE, in_mode);
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeMaxValue(int32_t in_type, int32_t in_mode,
                                  int32_t* _aidl_return) override {
        *_aidl_return = querySingleValue(in_type, YAS_TOUCH_CMD_GET_MAX_VALUE, in_mode);
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeMinValue(int32_t in_type, int32_t in_mode,
                                  int32_t* _aidl_return) override {
        *_aidl_return = querySingleValue(in_type, YAS_TOUCH_CMD_GET_MIN_VALUE, in_mode);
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
        *_aidl_return = (rc >= 0) ? 0 : rc;
        return ScopedAStatus::ok();
    }

    ScopedAStatus setModeLongValue(int32_t in_type, int32_t in_mode, int32_t in_len,
                                   const std::vector<int32_t>& in_values,
                                   int32_t* _aidl_return) override {
        yas_touch_common_data_t req{};
        if (yas_touch_build_long_req(in_type, in_mode, in_len, in_values.data(), in_values.size(),
                                     &req) != 0) {
            *_aidl_return = -EINVAL;
            return ScopedAStatus::ok();
        }
        int32_t rc = dispatchTouchIoctl(in_type, &req);
        if (rc >= 0 && !in_values.empty()) {
            std::lock_guard<std::mutex> lock(state_mu_);
            yas_touch_feature_record_mode(in_type, in_mode, in_values[0]);
        }
        *_aidl_return = (rc >= 0) ? 0 : rc;
        return ScopedAStatus::ok();
    }

    ScopedAStatus setModeValue(int32_t in_type, int32_t in_mode, int32_t in_value,
                               int32_t* _aidl_return) override {
        if (in_mode < 0) {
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
            uint8_t pkg[128];
            size_t n = 0;
            {
                std::lock_guard<std::mutex> lock(state_mu_);
                n = yas_touch_feature_get_package(pkg, sizeof(pkg));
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
        auto cmd_fn = thp_cmd_fn_.load(std::memory_order_acquire);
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
        } else {
            *_aidl_return = "-1";
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModeWhiteList(int32_t in_type, const std::vector<int32_t>& in_modes,
                                   std::string* _aidl_return) override {
        if (!in_modes.empty() && in_modes[0] == YAS_TOUCH_MODE_GAMETURBO_BASE) {
            std::string file_json = readFileCapped(kGameTurboWhitelistPath, 65536);
            if (!file_json.empty()) {
                *_aidl_return = std::move(file_json);
                return ScopedAStatus::ok();
            }
        }
        uint8_t buf[512];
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
        uint8_t sanitized[128];
        size_t n = 0;
        {
            std::lock_guard<std::mutex> lock(state_mu_);
            n = yas_touch_feature_set_package(
                in_type, in_mode, reinterpret_cast<const uint8_t*>(in_packageName.data()),
                in_packageName.size(), sanitized, sizeof(sanitized));
        }

        // Ghidra-verified: forward package / app area string to THP via `SET_CMD_FOR_THP` (10).
        if (in_type == 0 &&
            (in_mode == YAS_TOUCH_MODE_GAMETURBO_PACKAGE || in_mode == kModeAppAreaInfo)) {
            auto cmd_fn = thp_cmd_fn_.load(std::memory_order_acquire);
            if (cmd_fn != nullptr) {
                yas_touch_common_data_t req{};
                req.touch_id = static_cast<int8_t>(in_type);
                req.cmd = YAS_TOUCH_CMD_SET_CMD_FOR_THP;
                req.mode = static_cast<uint16_t>(in_mode);
                size_t copy_len = in_packageName.size();
                if (copy_len >= sizeof(req.data_buf)) {
                    copy_len = sizeof(req.data_buf) - 1;
                }
                req.data_len = static_cast<uint16_t>(copy_len);
                if (copy_len > 0) {
                    memcpy(req.data_buf, in_packageName.data(), copy_len);
                }
                int forward_to_kernel = 0;
                cmd_fn(&req, &forward_to_kernel);
            }
        }

        std::string pkg(reinterpret_cast<const char*>(sanitized), n);
        if (callback_count_.load(std::memory_order_relaxed) != 0) {
            notifyCallbacks(in_type, in_mode, 0, {}, {pkg});
        }
        *_aidl_return = std::move(pkg);
        return ScopedAStatus::ok();
    }

private:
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

        void* handle = dlopen(kTouchReportLibPath, RTLD_NOW);
        if (!handle) {
            ALOGW("dlopen(%s) unavailable (%s); running kernel-ioctl-only mode",
                  kTouchReportLibPath, dlerror());
            return;
        }

        auto cmd_fn = reinterpret_cast<ThpCmdProcessFn>(dlsym(handle, "thp_daemon_cmd_process"));
        auto main_id_fn =
            reinterpret_cast<ThpMainForIdFn>(dlsym(handle, "thp_daemon_main_for_touch_id"));
        auto main_fn = reinterpret_cast<ThpMainFn>(dlsym(handle, "thp_daemon_main"));

        if (!cmd_fn || (!main_id_fn && !main_fn)) {
            ALOGE("libtouchreport.so missing required THP symbols; closing");
            dlclose(handle);
            return;
        }

        thp_cmd_fn_.store(cmd_fn, std::memory_order_release);
        ALOGI("Starting THP host loop (%s) for touch_id=%d", kTouchReportLibPath, touch_id);

        int rc = main_id_fn ? main_id_fn(touch_id) : main_fn();
        ALOGW("THP host loop exited with rc=%d", rc);
        thp_cmd_fn_.store(nullptr, std::memory_order_release);
        dlclose(handle);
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
        auto cmd_fn = thp_cmd_fn_.load(std::memory_order_acquire);
        if (touch_id == 0 && cmd_fn != nullptr) {
            thp_rc = cmd_fn(req, &forward_to_kernel);
        }

        bool force_kernel =
            (req->mode > 10000 && static_cast<uint32_t>(req->data_buf[0] - 101) < 26U);
        int32_t rc = thp_rc;
        if (forward_to_kernel != 0 || force_kernel) {
            rc = sendKernelIoctl(touch_id, req);
        } else if (req->cmd >= YAS_TOUCH_CMD_GET_CUR_VALUE &&
                   req->cmd <= YAS_TOUCH_CMD_GET_MODE_VALUE) {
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

    ALOGI("Registered %s (Yasvara Spec 0 + THP host)", kServiceInstance);
    ABinderProcess_joinThreadPool();
    return 0;
}
