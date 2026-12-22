// SPDX-License-Identifier: Apache-2.0
// Clean-room implementation for vendor.qti.hardware.display.color-service
// Compatible with:
//   - AIDL: vendor.qti.hardware.display.color.IDisplayColor/default
//   - AIDL: vendor.qti.hardware.display.postproc.IDisplayPostproc/default
//   - HIDL: vendor.display.color@1.0..1.5 & vendor.display.postproc@1.0

#ifndef YASVARA_DISPLAY_COLOR_IMPL_H_
#define YASVARA_DISPLAY_COLOR_IMPL_H_

#include <array>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#if defined(__ANDROID__)
#include <android/log.h>
#include <dlfcn.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#if defined(YASVARA_HAS_CUTILS_SOCKETS)
#include <cutils/sockets.h>
#endif
#elif defined(__linux__) || defined(__unix__)
#include <dlfcn.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace yasvara::display::color {

inline constexpr const char* kServiceName =
    "vendor.qti.hardware.display.color-service";
inline constexpr const char* kLogTag = "DisplayColor";
inline constexpr const char* kVendorApiLibName = "libsdm-disp-vndapis.so";
inline constexpr const char* kQdcmSocketName = "qdcmsocket";

inline constexpr const char* kAidlColorDescriptor =
    "vendor.qti.hardware.display.color.IDisplayColor";
inline constexpr const char* kAidlColorInstance =
    "vendor.qti.hardware.display.color.IDisplayColor/default";
inline constexpr const char* kAidlPostprocDescriptor =
    "vendor.qti.hardware.display.postproc.IDisplayPostproc";
inline constexpr const char* kAidlPostprocInstance =
    "vendor.qti.hardware.display.postproc.IDisplayPostproc/default";

inline constexpr std::array<const char*, 6> kHidlColorDescriptors = {{
    "vendor.display.color@1.0::IDisplayColor",
    "vendor.display.color@1.1::IDisplayColor",
    "vendor.display.color@1.2::IDisplayColor",
    "vendor.display.color@1.3::IDisplayColor",
    "vendor.display.color@1.4::IDisplayColor",
    "vendor.display.color@1.5::IDisplayColor",
}};
inline constexpr const char* kHidlPostprocDescriptor =
    "vendor.display.postproc@1.0::IDisplayPostproc";

inline constexpr std::size_t kMaxRenderIntents = 32;
inline constexpr std::size_t kRenderIntentNameMax = 64;
inline constexpr uint32_t kDefaultThreadPoolSize = 2;

#if defined(__ANDROID__)
#define YASVARA_DC_LOGI(fmt, ...) \
  __android_log_print(ANDROID_LOG_INFO, kLogTag, fmt, ##__VA_ARGS__)
#define YASVARA_DC_LOGW(fmt, ...) \
  __android_log_print(ANDROID_LOG_WARN, kLogTag, fmt, ##__VA_ARGS__)
#define YASVARA_DC_LOGE(fmt, ...) \
  __android_log_print(ANDROID_LOG_ERROR, kLogTag, fmt, ##__VA_ARGS__)
#else
#define YASVARA_DC_LOGI(fmt, ...) \
  std::fprintf(stderr, "[I][%s] " fmt "\n", kLogTag, ##__VA_ARGS__)
#define YASVARA_DC_LOGW(fmt, ...) \
  std::fprintf(stderr, "[W][%s] " fmt "\n", kLogTag, ##__VA_ARGS__)
#define YASVARA_DC_LOGE(fmt, ...) \
  std::fprintf(stderr, "[E][%s] " fmt "\n", kLogTag, ##__VA_ARGS__)
#endif

enum class ServiceStatus : int32_t {
  kOk = 0,
  kNotReady = -1,
  kInvalidArg = -2,
  kLibraryUnavailable = -3,
  kSocketError = -4,
  kUnsupported = -5,
  kInternalError = -6,
};

enum class SprMode : int32_t {
  kUnknown = -1,
  kDisabled = 0,
  kAdaptive = 1,
  kBypass = 2,
};

struct RenderIntentInfo {
  int32_t id = 0;
  char name[kRenderIntentNameMax]{};
};

struct alignas(16) ColorTransform4x4 {
  std::array<float, 16> m = {{
      1.0f, 0.0f, 0.0f, 0.0f,
      0.0f, 1.0f, 0.0f, 0.0f,
      0.0f, 0.0f, 1.0f, 0.0f,
      0.0f, 0.0f, 0.0f, 1.0f,
  }};
};

struct alignas(16) PccCoefficients {
  std::array<float, 16> c = {{
      0.0f, 0.0f, 0.0f, 0.0f,
      1.0f, 0.0f, 0.0f, 0.0f,
      0.0f, 1.0f, 0.0f, 0.0f,
      0.0f, 0.0f, 1.0f, 0.0f,
  }};
};

struct BatchValidationStats {
  std::size_t total_elements = 0;
  std::size_t invalid_elements = 0;
  std::size_t clamped_elements = 0;
  bool used_neon = false;
};

namespace simd {

inline bool IsFiniteScalar(float v) noexcept {
  uint32_t bits = 0;
  std::memcpy(&bits, &v, sizeof(bits));
  return (bits & 0x7F800000u) != 0x7F800000u;
}

inline BatchValidationStats ValidateAndClampBatch(
    const float* in,
    float* out,
    std::size_t count,
    float min_val,
    float max_val,
    float fallback_val) noexcept {
  BatchValidationStats stats{};
  stats.total_elements = count;
  if (in == nullptr || out == nullptr || count == 0) {
    return stats;
  }

  if (min_val > max_val) {
    const float tmp = min_val;
    min_val = max_val;
    max_val = tmp;
  }

  std::size_t i = 0;

#if defined(__aarch64__)
  stats.used_neon = true;
  const uint32x4_t exp_mask = vdupq_n_u32(0x7F800000u);
  const uint32x4_t ones = vdupq_n_u32(1u);
  const float32x4_t v_min = vdupq_n_f32(min_val);
  const float32x4_t v_max = vdupq_n_f32(max_val);
  const float32x4_t v_fallback = vdupq_n_f32(fallback_val);

  uint32x4_t invalid_acc = vdupq_n_u32(0u);
  uint32x4_t clamped_acc = vdupq_n_u32(0u);

  for (; i + 4 <= count; i += 4) {
    const float32x4_t v = vld1q_f32(in + i);
    const uint32x4_t bits = vreinterpretq_u32_f32(v);
    const uint32x4_t is_nonfinite = vceqq_u32(vandq_u32(bits, exp_mask), exp_mask);
    const float32x4_t v_safe = vbslq_f32(is_nonfinite, v_fallback, v);

    const uint32x4_t below_min = vcltq_f32(v_safe, v_min);
    const uint32x4_t above_max = vcgtq_f32(v_safe, v_max);
    const uint32x4_t is_clamped = vorrq_u32(below_min, above_max);

    const float32x4_t v_clamped = vminq_f32(vmaxq_f32(v_safe, v_min), v_max);
    vst1q_f32(out + i, v_clamped);

    invalid_acc = vaddq_u32(invalid_acc, vandq_u32(is_nonfinite, ones));
    clamped_acc = vaddq_u32(clamped_acc, vandq_u32(is_clamped, ones));
  }

  stats.invalid_elements += static_cast<std::size_t>(vaddvq_u32(invalid_acc));
  stats.clamped_elements += static_cast<std::size_t>(vaddvq_u32(clamped_acc));
#endif

  for (; i < count; ++i) {
    float v = in[i];
    if (!IsFiniteScalar(v)) {
      v = fallback_val;
      ++stats.invalid_elements;
    }
    if (v < min_val) {
      v = min_val;
      ++stats.clamped_elements;
    } else if (v > max_val) {
      v = max_val;
      ++stats.clamped_elements;
    }
    out[i] = v;
  }

  return stats;
}

inline BatchValidationStats ConvertBatchToQ16_16(
    const float* in,
    int32_t* out_q16,
    std::size_t count,
    float min_val,
    float max_val,
    float fallback_val) noexcept {
  BatchValidationStats stats{};
  stats.total_elements = count;
  if (in == nullptr || out_q16 == nullptr || count == 0) {
    return stats;
  }

  constexpr float kQ16Scale = 65536.0f;
  constexpr float kQ16SafeMin = -32767.0f;
  constexpr float kQ16SafeMax = 32767.0f;

  if (min_val > max_val) {
    const float tmp = min_val;
    min_val = max_val;
    max_val = tmp;
  }
  if (min_val < kQ16SafeMin) min_val = kQ16SafeMin;
  if (max_val > kQ16SafeMax) max_val = kQ16SafeMax;

  std::size_t i = 0;

#if defined(__aarch64__)
  stats.used_neon = true;
  const uint32x4_t exp_mask = vdupq_n_u32(0x7F800000u);
  const uint32x4_t ones = vdupq_n_u32(1u);
  const float32x4_t v_min = vdupq_n_f32(min_val);
  const float32x4_t v_max = vdupq_n_f32(max_val);
  const float32x4_t v_fallback = vdupq_n_f32(fallback_val);
  const float32x4_t v_scale = vdupq_n_f32(kQ16Scale);

  uint32x4_t invalid_acc = vdupq_n_u32(0u);
  uint32x4_t clamped_acc = vdupq_n_u32(0u);

  for (; i + 4 <= count; i += 4) {
    const float32x4_t v = vld1q_f32(in + i);
    const uint32x4_t bits = vreinterpretq_u32_f32(v);
    const uint32x4_t is_nonfinite = vceqq_u32(vandq_u32(bits, exp_mask), exp_mask);
    const float32x4_t v_safe = vbslq_f32(is_nonfinite, v_fallback, v);

    const uint32x4_t below_min = vcltq_f32(v_safe, v_min);
    const uint32x4_t above_max = vcgtq_f32(v_safe, v_max);
    const uint32x4_t is_clamped = vorrq_u32(below_min, above_max);

    const float32x4_t v_clamped = vminq_f32(vmaxq_f32(v_safe, v_min), v_max);
    const float32x4_t v_scaled = vmulq_f32(v_clamped, v_scale);
    const int32x4_t v_fixed = vcvtnq_s32_f32(v_scaled);
    vst1q_s32(out_q16 + i, v_fixed);

    invalid_acc = vaddq_u32(invalid_acc, vandq_u32(is_nonfinite, ones));
    clamped_acc = vaddq_u32(clamped_acc, vandq_u32(is_clamped, ones));
  }

  stats.invalid_elements += static_cast<std::size_t>(vaddvq_u32(invalid_acc));
  stats.clamped_elements += static_cast<std::size_t>(vaddvq_u32(clamped_acc));
#endif

  for (; i < count; ++i) {
    float v = in[i];
    if (!IsFiniteScalar(v)) {
      v = fallback_val;
      ++stats.invalid_elements;
    }
    if (v < min_val) {
      v = min_val;
      ++stats.clamped_elements;
    } else if (v > max_val) {
      v = max_val;
      ++stats.clamped_elements;
    }
    out_q16[i] = static_cast<int32_t>(std::lrintf(v * kQ16Scale));
  }

  return stats;
}

inline BatchValidationStats ConvertColorTransformBatchToQ16_16(
    const ColorTransform4x4* transforms,
    int32_t* out_q16_flat,
    std::size_t transform_count) noexcept {
  if (transforms == nullptr || out_q16_flat == nullptr || transform_count == 0) {
    return BatchValidationStats{};
  }
  return ConvertBatchToQ16_16(
      transforms[0].m.data(),
      out_q16_flat,
      transform_count * 16u,
      -4.0f,
      4.0f,
      0.0f);
}

inline BatchValidationStats ConvertPccBatchToQ16_16(
    const PccCoefficients* coeffs,
    int32_t* out_q16_flat,
    std::size_t coeff_count) noexcept {
  if (coeffs == nullptr || out_q16_flat == nullptr || coeff_count == 0) {
    return BatchValidationStats{};
  }
  return ConvertBatchToQ16_16(
      coeffs[0].c.data(),
      out_q16_flat,
      coeff_count * 16u,
      -2.0f,
      2.0f,
      0.0f);
}

}  // namespace simd

struct VendorDispApiTable {
  using FnInit = int32_t (*)(uint64_t* handle, uint32_t flags);
  using FnDeinit = int32_t (*)(uint64_t handle);
  using FnGetNumRenderIntents =
      int32_t (*)(uint64_t handle, int32_t display_id, uint32_t* count);
  using FnGetRenderIntents =
      int32_t (*)(uint64_t handle, int32_t display_id, RenderIntentInfo* intents, uint32_t* count);
  using FnGetSprMode =
      int32_t (*)(uint64_t handle, int32_t display_id, int32_t* mode);
  using FnSetSprMode =
      int32_t (*)(uint64_t handle, int32_t display_id, int32_t mode);

  void* dl_handle = nullptr;
  FnInit init = nullptr;
  FnDeinit deinit = nullptr;
  FnGetNumRenderIntents get_num_render_intents = nullptr;
  FnGetRenderIntents get_render_intents = nullptr;
  FnGetSprMode get_spr_mode = nullptr;
  FnSetSprMode set_spr_mode = nullptr;

  template <typename Fn>
  static void LoadSymbol(void* lib, const char* sym_name, Fn& out_fn) noexcept {
    void* raw = dlsym(lib, sym_name);
    if (raw != nullptr) {
      std::memcpy(&out_fn, &raw, sizeof(out_fn));
    }
  }

  bool Load() noexcept {
    if (dl_handle != nullptr) {
      return true;
    }
    dl_handle = dlopen(kVendorApiLibName, RTLD_NOW | RTLD_LOCAL);
    if (dl_handle == nullptr) {
      YASVARA_DC_LOGW("Unable to load %s: %s (running in safe fallback mode)",
                      kVendorApiLibName, dlerror());
      return false;
    }
    LoadSymbol(dl_handle, "disp_api_init", init);
    LoadSymbol(dl_handle, "disp_api_deinit", deinit);
    LoadSymbol(dl_handle, "disp_api_get_num_render_intents", get_num_render_intents);
    LoadSymbol(dl_handle, "disp_api_get_render_intents", get_render_intents);
    LoadSymbol(dl_handle, "disp_api_get_spr_mode", get_spr_mode);
    LoadSymbol(dl_handle, "disp_api_set_spr_mode", set_spr_mode);
    return (init != nullptr && deinit != nullptr);
  }

  void Unload() noexcept {
    init = nullptr;
    deinit = nullptr;
    get_num_render_intents = nullptr;
    get_render_intents = nullptr;
    get_spr_mode = nullptr;
    set_spr_mode = nullptr;
    if (dl_handle != nullptr) {
      dlclose(dl_handle);
      dl_handle = nullptr;
    }
  }
};

class QdcmSocketClient {
 public:
  QdcmSocketClient() noexcept = default;
  ~QdcmSocketClient() noexcept { Disconnect(); }

  QdcmSocketClient(const QdcmSocketClient&) = delete;
  QdcmSocketClient& operator=(const QdcmSocketClient&) = delete;

  ServiceStatus Connect(const char* socket_name = kQdcmSocketName) noexcept {
    if (socket_name == nullptr || socket_name[0] == '\0') {
      return ServiceStatus::kInvalidArg;
    }
    if (fd_ >= 0) {
      return ServiceStatus::kOk;
    }

#if defined(__ANDROID__) && defined(YASVARA_HAS_CUTILS_SOCKETS)
    fd_ = socket_local_client(
        socket_name, ANDROID_SOCKET_NAMESPACE_RESERVED, SOCK_STREAM);
    if (fd_ < 0) {
      YASVARA_DC_LOGE("Connecting to socket failed: %s", std::strerror(errno));
      return ServiceStatus::kSocketError;
    }
    return ServiceStatus::kOk;
#elif defined(__linux__) || defined(__unix__)
    const int sock = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0) {
      YASVARA_DC_LOGE("Connecting to socket failed: %s", std::strerror(errno));
      return ServiceStatus::kSocketError;
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const int written = std::snprintf(
        addr.sun_path, sizeof(addr.sun_path), "/dev/socket/%s", socket_name);
    if (written <= 0 ||
        static_cast<std::size_t>(written) >= sizeof(addr.sun_path)) {
      ::close(sock);
      return ServiceStatus::kInvalidArg;
    }

    if (::connect(sock, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
      YASVARA_DC_LOGE("Connecting to socket failed: %s", std::strerror(errno));
      ::close(sock);
      return ServiceStatus::kSocketError;
    }
    fd_ = sock;
    return ServiceStatus::kOk;
#else
    (void)socket_name;
    return ServiceStatus::kUnsupported;
#endif
  }

  void Disconnect() noexcept {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

  ServiceStatus SendAll(const void* data, std::size_t length) noexcept {
    if (fd_ < 0) {
      return ServiceStatus::kNotReady;
    }
    if (data == nullptr && length > 0) {
      return ServiceStatus::kInvalidArg;
    }
    const auto* ptr = static_cast<const uint8_t*>(data);
    std::size_t sent = 0;
    while (sent < length) {
      const ssize_t rc = ::write(fd_, ptr + sent, length - sent);
      if (rc < 0) {
        if (errno == EINTR) {
          continue;
        }
        YASVARA_DC_LOGE("%s: Failed to send data over socket %s",
                        __func__, kQdcmSocketName);
        return ServiceStatus::kSocketError;
      }
      if (rc == 0) {
        return ServiceStatus::kSocketError;
      }
      sent += static_cast<std::size_t>(rc);
    }
    return ServiceStatus::kOk;
  }

  ServiceStatus RecvAll(void* data, std::size_t length) noexcept {
    if (fd_ < 0) {
      return ServiceStatus::kNotReady;
    }
    if (data == nullptr && length > 0) {
      return ServiceStatus::kInvalidArg;
    }
    auto* ptr = static_cast<uint8_t*>(data);
    std::size_t received = 0;
    while (received < length) {
      const ssize_t rc = ::read(fd_, ptr + received, length - received);
      if (rc < 0) {
        if (errno == EINTR) {
          continue;
        }
        YASVARA_DC_LOGE("%s: Failed to get data over socket %s",
                        __func__, kQdcmSocketName);
        return ServiceStatus::kSocketError;
      }
      if (rc == 0) {
        YASVARA_DC_LOGE("%s: Failed to get data over socket %s",
                        __func__, kQdcmSocketName);
        return ServiceStatus::kSocketError;
      }
      received += static_cast<std::size_t>(rc);
    }
    return ServiceStatus::kOk;
  }

  bool IsConnected() const noexcept { return fd_ >= 0; }

 private:
  int fd_ = -1;
};

class DisplayColorServiceImpl {
 public:
  DisplayColorServiceImpl() noexcept = default;
  ~DisplayColorServiceImpl() noexcept { Shutdown(); }

  DisplayColorServiceImpl(const DisplayColorServiceImpl&) = delete;
  DisplayColorServiceImpl& operator=(const DisplayColorServiceImpl&) = delete;

  ServiceStatus Initialize() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (initialized_) {
      return vendor_api_ready_ ? ServiceStatus::kOk : ServiceStatus::kNotReady;
    }

    initialized_ = true;
    TryInitVendorApiLocked();
    return vendor_api_ready_ ? ServiceStatus::kOk : ServiceStatus::kNotReady;
  }

  void Shutdown() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    qdcm_socket_.Disconnect();
    if (vendor_api_ready_ && api_.deinit != nullptr && disp_handle_ != 0) {
      (void)api_.deinit(disp_handle_);
    }
    disp_handle_ = 0;
    vendor_api_ready_ = false;
    api_.Unload();
    initialized_ = false;
  }

  bool IsVendorApiReady() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return vendor_api_ready_;
  }

  ServiceStatus EnsureVendorApiReady() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_) {
      initialized_ = true;
    }
    if (!vendor_api_ready_) {
      TryInitVendorApiLocked();
    }
    return vendor_api_ready_ ? ServiceStatus::kOk : ServiceStatus::kNotReady;
  }

  ServiceStatus GetNumRenderIntents(int32_t display_id, uint32_t* out_count) noexcept {
    if (out_count == nullptr) {
      return ServiceStatus::kInvalidArg;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!vendor_api_ready_) {
      TryInitVendorApiLocked();
    }
    if (!vendor_api_ready_ || api_.get_num_render_intents == nullptr) {
      *out_count = 0;
      return ServiceStatus::kNotReady;
    }
    const int32_t rc = api_.get_num_render_intents(disp_handle_, display_id, out_count);
    return (rc == 0) ? ServiceStatus::kOk : ServiceStatus::kInternalError;
  }

  ServiceStatus GetRenderIntents(int32_t display_id,
                                 RenderIntentInfo* out_intents,
                                 uint32_t* in_out_count) noexcept {
    if (out_intents == nullptr || in_out_count == nullptr) {
      return ServiceStatus::kInvalidArg;
    }
    if (*in_out_count > kMaxRenderIntents) {
      *in_out_count = static_cast<uint32_t>(kMaxRenderIntents);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!vendor_api_ready_) {
      TryInitVendorApiLocked();
    }
    if (!vendor_api_ready_ || api_.get_render_intents == nullptr) {
      *in_out_count = 0;
      return ServiceStatus::kNotReady;
    }
    const int32_t rc = api_.get_render_intents(
        disp_handle_, display_id, out_intents, in_out_count);
    return (rc == 0) ? ServiceStatus::kOk : ServiceStatus::kInternalError;
  }

  ServiceStatus GetSprMode(int32_t display_id, SprMode* out_mode) noexcept {
    if (out_mode == nullptr) {
      return ServiceStatus::kInvalidArg;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!vendor_api_ready_) {
      TryInitVendorApiLocked();
    }
    if (!vendor_api_ready_ || api_.get_spr_mode == nullptr) {
      *out_mode = SprMode::kUnknown;
      return ServiceStatus::kNotReady;
    }
    int32_t raw_mode = static_cast<int32_t>(SprMode::kUnknown);
    const int32_t rc = api_.get_spr_mode(disp_handle_, display_id, &raw_mode);
    if (rc != 0) {
      *out_mode = SprMode::kUnknown;
      return ServiceStatus::kInternalError;
    }
    *out_mode = static_cast<SprMode>(raw_mode);
    return ServiceStatus::kOk;
  }

  ServiceStatus SetSprMode(int32_t display_id, SprMode mode) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!vendor_api_ready_) {
      TryInitVendorApiLocked();
    }
    if (!vendor_api_ready_ || api_.set_spr_mode == nullptr) {
      return ServiceStatus::kNotReady;
    }
    const int32_t rc = api_.set_spr_mode(
        disp_handle_, display_id, static_cast<int32_t>(mode));
    return (rc == 0) ? ServiceStatus::kOk : ServiceStatus::kInternalError;
  }

  ServiceStatus ValidateAndConvertColorTransforms(
      const ColorTransform4x4* transforms,
      int32_t* out_q16_flat,
      std::size_t count,
      BatchValidationStats* out_stats) noexcept {
    if (transforms == nullptr || out_q16_flat == nullptr || count == 0) {
      return ServiceStatus::kInvalidArg;
    }
    const BatchValidationStats stats =
        simd::ConvertColorTransformBatchToQ16_16(transforms, out_q16_flat, count);
    if (out_stats != nullptr) {
      *out_stats = stats;
    }
    return ServiceStatus::kOk;
  }

  ServiceStatus ValidateAndConvertPccBatch(
      const PccCoefficients* coeffs,
      int32_t* out_q16_flat,
      std::size_t count,
      BatchValidationStats* out_stats) noexcept {
    if (coeffs == nullptr || out_q16_flat == nullptr || count == 0) {
      return ServiceStatus::kInvalidArg;
    }
    const BatchValidationStats stats =
        simd::ConvertPccBatchToQ16_16(coeffs, out_q16_flat, count);
    if (out_stats != nullptr) {
      *out_stats = stats;
    }
    return ServiceStatus::kOk;
  }

  ServiceStatus ExchangeQdcmCommand(const void* tx_buf,
                                    std::size_t tx_len,
                                    void* rx_buf,
                                    std::size_t rx_len) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!qdcm_socket_.IsConnected()) {
      const ServiceStatus conn_status = qdcm_socket_.Connect(kQdcmSocketName);
      if (conn_status != ServiceStatus::kOk) {
        return conn_status;
      }
    }
    if (tx_buf != nullptr && tx_len > 0) {
      const ServiceStatus tx_status = qdcm_socket_.SendAll(tx_buf, tx_len);
      if (tx_status != ServiceStatus::kOk) {
        qdcm_socket_.Disconnect();
        return tx_status;
      }
    }
    if (rx_buf != nullptr && rx_len > 0) {
      const ServiceStatus rx_status = qdcm_socket_.RecvAll(rx_buf, rx_len);
      if (rx_status != ServiceStatus::kOk) {
        qdcm_socket_.Disconnect();
        return rx_status;
      }
    }
    return ServiceStatus::kOk;
  }

 private:
  void TryInitVendorApiLocked() noexcept {
    if (vendor_api_ready_) {
      return;
    }
    if (!api_.Load()) {
      return;
    }
    uint64_t handle = 0;
    const int32_t rc = api_.init(&handle, 0u);
    if (rc != 0 || handle == 0) {
      YASVARA_DC_LOGW("disp_api_init returned %d (panel not ready yet)", rc);
      return;
    }
    disp_handle_ = handle;
    vendor_api_ready_ = true;
    YASVARA_DC_LOGI("libsdm-disp-vndapis initialized successfully");
  }

  mutable std::mutex mutex_;
  VendorDispApiTable api_{};
  QdcmSocketClient qdcm_socket_{};
  uint64_t disp_handle_ = 0;
  bool initialized_ = false;
  bool vendor_api_ready_ = false;
};

}  // namespace yasvara::display::color

#endif  // YASVARA_DISPLAY_COLOR_IMPL_H_
