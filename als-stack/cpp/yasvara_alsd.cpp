// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara Spec 0 Under-Display Ambient Light Daemon (`yasvara-alsd`).
//
// Zero-CWB, single-event-loop replacement for Xiaomi `citsensorservice` boledalgo:
// - Subscribes to `xiaomi.sensor.ambientlight.raw` (33171111) + optional `xiaomi.sensor.back_lux` (33171055)
// - Reads `/sys/class/backlight/panel0-backlight/brightness` via persistent pread() fd
// - Runs `#![no_std]` zero-alloc `libyasvara_als_rs` compensation + adaptive filtering
// - Injects compensated lux to ADSP over persistent `libqsh.so` connection (`msg_id=0x800`, `config_type=15`)

#define LOG_TAG "yasvara-alsd"

#include <aidl/android/frameworks/sensorservice/BnEventQueueCallback.h>
#include <aidl/android/frameworks/sensorservice/ISensorManager.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <log/log.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "yasvara_als_rs.h"

namespace {

using ::aidl::android::frameworks::sensorservice::BnEventQueueCallback;
using ::aidl::android::frameworks::sensorservice::IEventQueue;
using ::aidl::android::frameworks::sensorservice::ISensorManager;
using ::aidl::android::hardware::sensors::Event;
using EventPayload = ::aidl::android::hardware::sensors::Event::EventPayload;
using ::aidl::android::hardware::sensors::SensorInfo;
using ::aidl::android::hardware::sensors::SensorType;

constexpr int32_t kSensorTypeAlsRaw = 33171111;   // 0x1fa26a7: xiaomi.sensor.ambientlight.raw
constexpr int32_t kSensorTypeBackLux = 33171055;  // 0x1fa266f: xiaomi.sensor.back_lux
constexpr const char *kBacklightPath = "/sys/class/backlight/panel0-backlight/brightness";
constexpr const char *kCaliJsonPath = "/mnt/vendor/persist/sensors/lightSensorCali.json";
constexpr const char *kAlsRawSuidType = "ambient_light_raw";

std::atomic<bool> g_running{true};

void HandleSignal(int) {
  g_running.store(false, std::memory_order_release);
}

uint64_t MonotonicMs() {
  struct timespec ts = {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000ull + static_cast<uint64_t>(ts.tv_nsec) / 1000000ull;
}

// ============================================================================
// ABI-verified minimal wrapper for `/vendor/lib64/libqsh.so` (dlopen-loaded)
// ============================================================================
struct SnsUid {
  uint64_t low;
  uint64_t high;
};

using SuidCb = std::function<void(const std::string &, const std::vector<SnsUid> &)>;
using QshRespCb = std::function<void(uint32_t)>;
using QshErrCb = std::function<void(int)>;
using QshEventCb = std::function<void(const uint8_t *, size_t, uint64_t)>;

// Exact vtable layout verified from vendor.xiaomi.sensor.citsensorservice.aidl
class QshInterface {
 public:
  virtual int register_cb(SnsUid suid, QshRespCb resp_cb, QshErrCb err_cb, QshEventCb evt_cb) = 0;
  virtual int send_request(SnsUid suid, bool use_jumbo_request, std::string pb_req_msg) = 0;
  virtual ~QshInterface() = default;
};

class PersistentQshClient {
 public:
  ~PersistentQshClient() {
    delete qsh_;
    qsh_ = nullptr;
    if (dl_) {
      dlclose(dl_);
      dl_ = nullptr;
    }
  }

  bool Init() {
    dl_ = dlopen("libqsh.so", RTLD_NOW);
    if (!dl_) {
      ALOGE("dlopen(libqsh.so) failed: %s", dlerror());
      return false;
    }

    using SuidCtorFn = void (*)(void *, SuidCb);
    using SuidReqFn = void (*)(void *, std::string, bool);
    using SuidDtorFn = void (*)(void *);
    using QshCreateFn = QshInterface *(*)(int, uint64_t);

    auto suid_ctor = reinterpret_cast<SuidCtorFn>(dlsym(
        dl_,
        "_ZN11suid_lookupC1ENSt3__18functionIFvRKNS0_12basic_stringIcNS0_11char_traitsIcEENS0_"
        "9allocatorIcEEEERKNS0_6vectorI10sensor_uidNS5_ISB_EEEEEEE"));
    auto suid_req = reinterpret_cast<SuidReqFn>(dlsym(
        dl_,
        "_ZN11suid_lookup12request_suidENSt3__112basic_stringIcNS0_11char_traitsIcEENS0_"
        "9allocatorIcEEEEb"));
    auto suid_dtor = reinterpret_cast<SuidDtorFn>(dlsym(dl_, "_ZN11suid_lookupD1Ev"));
    auto qsh_create = reinterpret_cast<QshCreateFn>(
        dlsym(dl_, "_ZN13qsh_interface6createE19qsh_connection_type15qsh_conn_config"));

    if (!suid_ctor || !suid_req || !suid_dtor || !qsh_create) {
      ALOGE("Required libqsh.so symbols missing");
      return false;
    }

    // 1. Resolve ambient_light_raw SUID once at startup
    std::mutex mu;
    std::condition_variable cv;
    bool got_suid = false;
    SnsUid resolved = {0, 0};

    alignas(16) uint8_t suid_obj[256] = {};
    suid_ctor(suid_obj, [&](const std::string &, const std::vector<SnsUid> &suids) {
      std::lock_guard<std::mutex> lk(mu);
      if (!suids.empty()) {
        resolved = suids[0];
        got_suid = true;
      }
      cv.notify_one();
    });
    suid_req(suid_obj, std::string(kAlsRawSuidType), true);
    {
      std::unique_lock<std::mutex> lk(mu);
      cv.wait_for(lk, std::chrono::seconds(3), [&] { return got_suid; });
    }
    suid_dtor(suid_obj);

    if (!got_suid) {
      ALOGE("Timed out resolving SUID for %s", kAlsRawSuidType);
      return false;
    }
    suid_ = resolved;

    // 2. Open single persistent QSH connection (reused for all lux updates)
    qsh_ = qsh_create(0 /* QSH_CONN_DEFAULT */, 0);
    if (!qsh_) {
      ALOGE("qsh_interface::create failed");
      return false;
    }
    qsh_->register_cb(
        suid_,
        [](uint32_t resp) {
          if (resp != 0) ALOGW("QSH resp status=%u", resp);
        },
        [](int err) { ALOGE("QSH error callback err=%d", err); },
        nullptr);
    ALOGI("Connected to ADSP %s SUID=0x%016llx:%016llx", kAlsRawSuidType,
          static_cast<unsigned long long>(suid_.high), static_cast<unsigned long long>(suid_.low));
    return true;
  }

  int SendLux(float lux) {
    if (!qsh_) return -1;
    uint8_t buf[64];
    const size_t n = yas_als_encode_set_lux(suid_.low, suid_.high, lux, buf, sizeof(buf));
    if (n == 0) return -2;
    std::string payload(reinterpret_cast<const char *>(buf), n);
    return qsh_->send_request(suid_, false, std::move(payload));
  }

 private:
  void *dl_ = nullptr;
  QshInterface *qsh_ = nullptr;
  SnsUid suid_ = {0, 0};
};

// ============================================================================
// Persistent sysfs backlight reader (zero open/close per sample)
// ============================================================================
class BacklightReader {
 public:
  BacklightReader() : fd_(open(kBacklightPath, O_RDONLY | O_CLOEXEC)) {}
  ~BacklightReader() {
    if (fd_ >= 0) close(fd_);
  }

  float ReadDbv() {
    if (fd_ < 0) return 0.0f;
    char buf[32];
    ssize_t n = pread(fd_, buf, sizeof(buf) - 1, 0);
    if (n <= 0) return 0.0f;
    buf[n] = '\0';
    return strtof(buf, nullptr);
  }

 private:
  int fd_ = -1;
};

void LoadCalibration() {
  yas_als_init_default();
  int fd = open(kCaliJsonPath, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    ALOGW("No %s found; using Onyx TSL2522 defaults", kCaliJsonPath);
    return;
  }
  uint8_t buf[16384];
  ssize_t n = read(fd, buf, sizeof(buf));
  close(fd);
  if (n > 0) {
    YasAlsCali cali = {};
    uint8_t ok = yas_als_load_cali_json(buf, static_cast<size_t>(n), &cali);
    ALOGI("Loaded calibration valid=%u scale=%.4f lut_pts=%u max_dbv=%.0f",
          ok, cali.scale, cali.oled_lut_len, cali.max_brightness);
  }
}

class AlsEventCallback final : public BnEventQueueCallback {
 public:
  AlsEventCallback(PersistentQshClient *qsh, BacklightReader *bl,
                   int32_t raw_handle, int32_t back_handle)
      : qsh_(qsh), bl_(bl), raw_handle_(raw_handle), back_handle_(back_handle) {}

  void SetQueue(std::shared_ptr<IEventQueue> queue) {
    std::lock_guard<std::mutex> lk(queue_mu_);
    queue_ = std::move(queue);
  }

  ndk::ScopedAStatus onEvent(const Event &e) override {
    if (e.sensorHandle == back_handle_) {
      if (e.payload.getTag() == EventPayload::Tag::scalar) {
        last_back_lux_.store(e.payload.get<EventPayload::Tag::scalar>(), std::memory_order_relaxed);
        last_back_ts_.store(MonotonicMs(), std::memory_order_relaxed);
      }
      return ndk::ScopedAStatus::ok();
    }
    if (e.sensorHandle != raw_handle_) {
      return ndk::ScopedAStatus::ok();
    }

    float raw_als = 0.0f, raw_ir = 0.0f, raw_ch2 = 0.0f;
    if (e.payload.getTag() == EventPayload::Tag::data) {
      const auto &d = e.payload.get<EventPayload::Tag::data>().values;
      if (d.size() >= 1) raw_als = d[0];
      if (d.size() >= 2) raw_ir = d[1];
      if (d.size() >= 3) raw_ch2 = d[2];
    } else if (e.payload.getTag() == EventPayload::Tag::vec3) {
      const auto &v = e.payload.get<EventPayload::Tag::vec3>();
      raw_als = v.x;
      raw_ir = v.y;
      raw_ch2 = v.z;
    } else {
      return ndk::ScopedAStatus::ok();
    }

    const uint64_t now_ms = MonotonicMs();
    const float dbv = bl_->ReadDbv();
    const uint8_t screen_on = (dbv > 0.0f) ? 1u : 0u;

    // Gate rear ALS when screen is off to eliminate idle wakeups
    if (back_handle_ >= 0) {
      std::lock_guard<std::mutex> lk(queue_mu_);
      if (queue_) {
        if (!screen_on && back_enabled_) {
          queue_->disableSensor(back_handle_);
          back_enabled_ = false;
        } else if (screen_on && !back_enabled_) {
          queue_->enableSensor(back_handle_, 500 * 1000 /* 2 Hz rear anchor */, 0);
          back_enabled_ = true;
        }
      }
    }

    // Only fuse rear ALS if fresh (< 2s old)
    const uint64_t back_ts = last_back_ts_.load(std::memory_order_relaxed);
    const float back_lux =
        (back_handle_ >= 0 && back_ts > 0 && now_ms >= back_ts && (now_ms - back_ts) < 2000)
            ? last_back_lux_.load(std::memory_order_relaxed)
            : -1.0f;

    YasAlsSample sample = {};
    sample.raw_als = raw_als;
    sample.raw_ir = raw_ir;
    sample.raw_ch2 = raw_ch2;
    sample.brightness_dbv = dbv;
    sample.back_lux = back_lux;
    sample.timestamp_ms = now_ms;
    sample.screen_on = screen_on;

    YasAlsOutput out = {};
    if (yas_als_process(&sample, &out) == 0) {
      if (out.should_emit && screen_on) {
        int rc = qsh_->SendLux(out.lux);
        if (emit_log_count_ < 5 || rc != 0) {
          ALOGI("set_lux=%.2f (raw=%.1f ir=%.1f dbv=%.0f back=%.1f) rc=%d",
                out.lux, raw_als, raw_ir, dbv, back_lux, rc);
          emit_log_count_++;
        }
      }
      // Adaptive sampling rate (50ms -> 200ms -> 500ms active, 1000ms screen-off)
      const uint32_t target_ms = (out.suggested_period_ms > 0) ? out.suggested_period_ms : 1000u;
      if (target_ms != current_period_ms_) {
        std::lock_guard<std::mutex> lk(queue_mu_);
        if (queue_) {
          queue_->enableSensor(raw_handle_, static_cast<int32_t>(target_ms * 1000u), 0);
          current_period_ms_ = target_ms;
        }
      }
    }
    return ndk::ScopedAStatus::ok();
  }

 private:
  PersistentQshClient *qsh_;
  BacklightReader *bl_;
  std::mutex queue_mu_;
  std::shared_ptr<IEventQueue> queue_;
  int32_t raw_handle_;
  int32_t back_handle_;
  uint32_t current_period_ms_ = 200;
  uint32_t emit_log_count_ = 0;
  bool back_enabled_ = false;
  std::atomic<float> last_back_lux_{-1.0f};
  std::atomic<uint64_t> last_back_ts_{0};
};

}  // namespace

int main() {
  signal(SIGTERM, HandleSignal);
  signal(SIGINT, HandleSignal);

  ABinderProcess_setThreadPoolMaxThreadCount(1);
  ABinderProcess_startThreadPool();

  LoadCalibration();

  PersistentQshClient qsh;
  bool qsh_ok = false;
  for (int attempt = 0; attempt < 20 && g_running.load(); ++attempt) {
    if (qsh.Init()) {
      qsh_ok = true;
      break;
    }
    usleep(500 * 1000);
  }
  if (!qsh_ok) {
    ALOGE("Failed to initialize QSH client after 20 attempts; exiting");
    return 1;
  }

  std::string svc_name = std::string(ISensorManager::descriptor) + "/default";
  ndk::SpAIBinder binder(AServiceManager_waitForService(svc_name.c_str()));
  auto mgr = ISensorManager::fromBinder(binder);
  if (!mgr) {
    ALOGE("Failed to connect to %s", svc_name.c_str());
    return 1;
  }

  std::vector<SensorInfo> sensors;
  if (!mgr->getSensorList(&sensors).isOk()) {
    ALOGE("getSensorList failed");
    return 1;
  }

  int32_t raw_handle = -1;
  int32_t back_handle = -1;
  for (const auto &s : sensors) {
    const int32_t t = static_cast<int32_t>(s.type);
    if (t == kSensorTypeAlsRaw) raw_handle = s.sensorHandle;
    if (t == kSensorTypeBackLux) back_handle = s.sensorHandle;
  }
  if (raw_handle < 0) {
    ALOGE("xiaomi.sensor.ambientlight.raw (%d) not found", kSensorTypeAlsRaw);
    return 1;
  }

  BacklightReader bl;
  std::shared_ptr<IEventQueue> queue;
  auto cb = ndk::SharedRefBase::make<AlsEventCallback>(&qsh, &bl, raw_handle, back_handle);
  if (!mgr->createEventQueue(cb, &queue).isOk() || !queue) {
    ALOGE("createEventQueue failed");
    return 1;
  }
  cb->SetQueue(queue);

  queue->enableSensor(raw_handle, 200 * 1000 /* 5 Hz initial */, 0);

  ALOGI("yasvara-alsd active (raw=0x%x, back=0x%x, zero-CWB Spec 0)", raw_handle, back_handle);
  while (g_running.load(std::memory_order_acquire)) {
    pause();
  }

  queue->disableSensor(raw_handle);
  if (back_handle >= 0) queue->disableSensor(back_handle);
  return 0;
}
