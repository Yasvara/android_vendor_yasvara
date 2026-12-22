// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Clean-room C++ rewrite of libqdcm-mode-parser.so (ABI parity).

#define LOG_TAG "QdcmModeParser"

#include "qdcm_mode_parser.h"

#include <dlfcn.h>

#if defined(__ANDROID__)
#include <cutils/properties.h>
#include <log/log.h>
#else
#include <cstdio>
#define ALOGE(fmt, ...) std::fprintf(stderr, "E/" LOG_TAG ": " fmt "\n", ##__VA_ARGS__)
#define ALOGW(fmt, ...) std::fprintf(stderr, "W/" LOG_TAG ": " fmt "\n", ##__VA_ARGS__)
#define ALOGI(fmt, ...) std::fprintf(stdout, "I/" LOG_TAG ": " fmt "\n", ##__VA_ARGS__)
#define ALOGD(fmt, ...) ((void)0)
#endif

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <new>

namespace qdcm {

namespace {

constexpr uint32_t kAssetIdPcc = 1U;
constexpr uint32_t kAssetIdPa = 2U;
constexpr uint32_t kAssetIdGc = 3U;
constexpr uint32_t kAssetIdIgc = 4U;
constexpr uint32_t kAssetId3DLut = 5U;
constexpr uint32_t kAssetIdDither = 6U;
constexpr uint32_t kAssetIdPaDither = 7U;
constexpr uint32_t kAssetIdDe = 8U;
constexpr uint32_t kAssetIdHdrBlob = 9U;
constexpr uint32_t kAssetIdGameBlob = 10U;

constexpr uint32_t kDefaultLutMax10Bit = 0x3FFU;
constexpr uint32_t kDefaultLutMax12Bit = 0xFFFU;
constexpr uint32_t kDefaultLutMax16Bit = 0xFFFFU;

constexpr double kPccMinCoeff = -16.0;
constexpr double kPccMaxCoeff = 16.0;
constexpr float kGamutMinCoeff = -8.0F;
constexpr float kGamutMaxCoeff = 8.0F;

inline double ClampFiniteDoubleScalar(double v, double lo, double hi) {
  if (!std::isfinite(v)) {
    return 0.0;
  }
  return std::max(lo, std::min(hi, v));
}

inline float ClampFiniteFloatScalar(float v, float lo, float hi) {
  if (!std::isfinite(v)) {
    return 0.0F;
  }
  return std::max(lo, std::min(hi, v));
}

// Handwritten AArch64 NEON hot-path: copy/sanitize/clamp double PCC coefficients.
// Strictly NO SVE/SVE2.
void CopyAndClampDoubleArray(const double* src, double* dst, size_t count,
                             double lo, double hi) {
  if (!src || !dst || count == 0U) {
    return;
  }
  size_t i = 0U;
#if defined(__aarch64__)
  const float64x2_t vlo = vdupq_n_f64(lo);
  const float64x2_t vhi = vdupq_n_f64(hi);
  const float64x2_t vzero = vdupq_n_f64(0.0);
  const uint64x2_t vexp_inf = vdupq_n_u64(0x7FF0000000000000ULL);
  for (; i + 2U <= count; i += 2U) {
    const float64x2_t v = vld1q_f64(src + i);
    const uint64x2_t abs_bits = vreinterpretq_u64_f64(vabsq_f64(v));
    const uint64x2_t finite_mask = vcltq_u64(abs_bits, vexp_inf);
    const float64x2_t clamped = vmaxnmq_f64(vlo, vminnmq_f64(vhi, v));
    vst1q_f64(dst + i, vbslq_f64(finite_mask, clamped, vzero));
  }
#endif
  for (; i < count; ++i) {
    dst[i] = ClampFiniteDoubleScalar(src[i], lo, hi);
  }
}

// Handwritten AArch64 NEON hot-path: copy/sanitize/clamp float gamut matrix.
// Strictly NO SVE/SVE2.
void CopyAndClampFloatArray(const float* src, float* dst, size_t count,
                            float lo, float hi) {
  if (!src || !dst || count == 0U) {
    return;
  }
  size_t i = 0U;
#if defined(__aarch64__)
  const float32x4_t vlo = vdupq_n_f32(lo);
  const float32x4_t vhi = vdupq_n_f32(hi);
  const float32x4_t vzero = vdupq_n_f32(0.0F);
  const uint32x4_t vexp_inf = vdupq_n_u32(0x7F800000U);
  for (; i + 4U <= count; i += 4U) {
    const float32x4_t v = vld1q_f32(src + i);
    const uint32x4_t abs_bits = vreinterpretq_u32_f32(vabsq_f32(v));
    const uint32x4_t finite_mask = vcltq_u32(abs_bits, vexp_inf);
    const float32x4_t clamped = vmaxnmq_f32(vlo, vminnmq_f32(vhi, v));
    vst1q_f32(dst + i, vbslq_f32(finite_mask, clamped, vzero));
  }
#endif
  for (; i < count; ++i) {
    dst[i] = ClampFiniteFloatScalar(src[i], lo, hi);
  }
}

// Handwritten AArch64 NEON hot-path: copy & clamp uint32_t LUT entries.
// Strictly NO SVE/SVE2.
void CopyAndClampU32Lut(const uint32_t* src, uint32_t* dst, size_t count,
                        uint32_t max_val) {
  if (!src || !dst || count == 0U) {
    return;
  }
  size_t i = 0U;
#if defined(__aarch64__)
  const uint32x4_t vmax = vdupq_n_u32(max_val);
  for (; i + 4U <= count; i += 4U) {
    const uint32x4_t v = vld1q_u32(src + i);
    vst1q_u32(dst + i, vminq_u32(v, vmax));
  }
#endif
  for (; i < count; ++i) {
    dst[i] = std::min(src[i], max_val);
  }
}

// Handwritten AArch64 NEON hot-path: 16-byte chunked blob copy.
// Strictly NO SVE/SVE2.
void CopyByteBuffer(const uint8_t* src, uint8_t* dst, size_t count) {
  if (!src || !dst || count == 0U) {
    return;
  }
  size_t i = 0U;
#if defined(__aarch64__)
  for (; i + 16U <= count; i += 16U) {
    vst1q_u8(dst + i, vld1q_u8(src + i));
  }
#endif
  if (i < count) {
    std::memcpy(dst + i, src + i, count - i);
  }
}

int32_t ReadLogLevelProperty(const char* prop_name) {
#if defined(__ANDROID__)
  char buf[PROPERTY_VALUE_MAX] = {};
  if (property_get(prop_name, buf, "0") > 0) {
    return static_cast<int32_t>(std::atoi(buf));
  }
  return 0;
#else
  (void)prop_name;
  return 0;
#endif
}

bool CheckPayloadHeader(const QdcmStcPayload* payload, const char* fn) {
  if (!payload) {
    ALOGE("%s: null payload", fn);
    return false;
  }
  if (payload->version != kExpectedStcPayloadSize) {
    ALOGW("%s: payload version mismatch actual=0x%x expected=0x%x",
          fn, payload->version, kExpectedStcPayloadSize);
    return false;
  }
  return true;
}

}  // namespace

ScopedDlHandle::~ScopedDlHandle() {
  Reset();
}

ScopedDlHandle::ScopedDlHandle(ScopedDlHandle&& other) noexcept
    : handle_(other.handle_) {
  other.handle_ = nullptr;
}

ScopedDlHandle& ScopedDlHandle::operator=(ScopedDlHandle&& other) noexcept {
  if (this != &other) {
    Reset();
    handle_ = other.handle_;
    other.handle_ = nullptr;
  }
  return *this;
}

bool ScopedDlHandle::Open(const char* path) {
  Reset();
  if (!path || path[0] == '\0') {
    return false;
  }
  handle_ = ::dlopen(path, RTLD_NOW | RTLD_LOCAL);
  return handle_ != nullptr;
}

void ScopedDlHandle::Reset() {
  if (handle_ != nullptr) {
    ::dlclose(handle_);
    handle_ = nullptr;
  }
}

void* ScopedDlHandle::Sym(const char* symbol) const {
  if (!handle_ || !symbol) {
    return nullptr;
  }
  return ::dlsym(handle_, symbol);
}

QdcmModeParser::QdcmModeParser() = default;

QdcmModeParser::~QdcmModeParser() {
  DeInit();
}

int QdcmModeParser::Init(const std::string& panel_name) {
  std::lock_guard<std::mutex> guard(mutex_);
  if (initialized_) {
    return 0;
  }

  log_level_ = ReadLogLevelProperty(kLogLevelProp);
  panel_name_ = panel_name;

  disp_modes_.reset(new (std::nothrow) sdm::DispModes());
  if (!disp_modes_) {
    ALOGE("%s::%s():%d Failed to instantiate database_interfaces",
          LOG_TAG, __func__, __LINE__);
    return -ENOMEM;
  }

  color_mode_descs_.clear();
  mode_id_index_.clear();
  curr_mode_id_ = -1;
  initialized_ = true;

  ALOGI("%s: initialized for panel '%s' (log_level=%d)",
        __func__, panel_name_.c_str(), log_level_);
  return 0;
}

int QdcmModeParser::DeInit() {
  std::lock_guard<std::mutex> guard(mutex_);
  disp_modes_.reset();
  color_mode_descs_.clear();
  mode_id_index_.clear();
  curr_mode_id_ = -1;

  inv_gamma_cache_ = {};
  gamma_cache_ = {};
  gamut_cache_ = {};
  pb_dither_cfg_ = {};
  pb_dither_bytes_.clear();
  pcc_scratch_ = {};
  lut_scratch_.clear();
  blob_scratch_.clear();

  combine_mode_lib_.Reset();
  panel_name_.clear();
  initialized_ = false;
  return 0;
}

int QdcmModeParser::SetProperty(const QdcmStcPayload& payload) {
  if (!CheckPayloadHeader(&payload, __func__)) {
    return -EINVAL;
  }

  switch (payload.prop) {
    case kPropPbInvGammaHwConfig:
      return SetPostBlendInvGammaConfig(payload);
    case kPropPbGammaHwConfig:
      return SetPostBlendGammaConfig(payload);
    case kPropPbGamutHwConfig:
      return SetPostBlendGamutConfig(payload);
    default:
      ALOGW("%s: unsupported SetProperty id=%u", __func__, payload.prop);
      return -ENOTSUP;
  }
}

int QdcmModeParser::GetProperty(QdcmStcPayload* payload) {
  if (!CheckPayloadHeader(payload, __func__)) {
    return -EINVAL;
  }

  switch (payload->prop) {
    case kPropModeList:
      return GetModesList(payload);
    case kPropPbDitherHwConfig:
      return GetPbDitheHwConfig(payload);
    default:
      ALOGW("%s: unsupported GetProperty id=%u", __func__, payload->prop);
      return -ENOTSUP;
  }
}

int QdcmModeParser::ProcessOps(QdcmStcOps op, const QdcmStcPayload& input,
                               QdcmStcPayload* output) {
  switch (op) {
    case kOpModeRender:
      return ProcessModeRenderIntent(input, output);
    case kOpModeSwAssets:
      return ProcessModeSwAssets(input, output);
    case kOpNone:
    default:
      ALOGW("%s: unsupported op=%u", __func__, static_cast<uint32_t>(op));
      return -ENOTSUP;
  }
}

int QdcmModeParser::GetModesList(QdcmStcPayload* payload) {
  if (!CheckPayloadHeader(payload, __func__) || !payload->payload) {
    return -EINVAL;
  }
  if (payload->len < sizeof(ModeListHeader)) {
    return -EINVAL;
  }

  std::lock_guard<std::mutex> guard(mutex_);
  if (!initialized_) {
    return -ENODEV;
  }

  auto* header = static_cast<ModeListHeader*>(payload->payload);
  header->version = kExpectedColorModeListVersion;
  header->count = static_cast<uint32_t>(color_mode_descs_.size());
  header->items = color_mode_descs_.empty() ? nullptr : color_mode_descs_.data();
  return 0;
}

int QdcmModeParser::GetPbDitheHwConfig(QdcmStcPayload* payload) {
  if (!CheckPayloadHeader(payload, __func__) || !payload->payload) {
    return -EINVAL;
  }
  if (payload->len < sizeof(PbDitherHwConfig)) {
    return -EINVAL;
  }

  std::lock_guard<std::mutex> guard(mutex_);
  if (!initialized_) {
    return -ENODEV;
  }

  auto* out = static_cast<PbDitherHwConfig*>(payload->payload);
  *out = pb_dither_cfg_;
  out->dither_data = pb_dither_bytes_.empty() ? nullptr : pb_dither_bytes_.data();
  out->dither_len = static_cast<uint32_t>(pb_dither_bytes_.size());
  return 0;
}

int QdcmModeParser::SetPostBlendGammaConfig(const QdcmStcPayload& payload) {
  if (!CheckPayloadHeader(&payload, __func__)) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> guard(mutex_);
  if (!initialized_) {
    return -ENODEV;
  }

  if (!payload.payload || payload.len == 0U) {
    gamma_cache_.configured = false;
    gamma_cache_.entries.clear();
    return 0;
  }

  const size_t count = static_cast<size_t>(payload.len / sizeof(uint32_t));
  if (count == 0U) {
    return -EINVAL;
  }
  gamma_cache_.entries.resize(count);
  gamma_cache_.max_value = kDefaultLutMax12Bit;
  CopyAndClampU32Lut(static_cast<const uint32_t*>(payload.payload),
                     gamma_cache_.entries.data(), count,
                     gamma_cache_.max_value);
  gamma_cache_.configured = true;
  return 0;
}

int QdcmModeParser::SetPostBlendInvGammaConfig(const QdcmStcPayload& payload) {
  if (!CheckPayloadHeader(&payload, __func__)) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> guard(mutex_);
  if (!initialized_) {
    return -ENODEV;
  }

  if (!payload.payload || payload.len == 0U) {
    inv_gamma_cache_.configured = false;
    inv_gamma_cache_.entries.clear();
    return 0;
  }

  const size_t count = static_cast<size_t>(payload.len / sizeof(uint32_t));
  if (count == 0U) {
    return -EINVAL;
  }
  inv_gamma_cache_.entries.resize(count);
  inv_gamma_cache_.max_value = kDefaultLutMax12Bit;
  CopyAndClampU32Lut(static_cast<const uint32_t*>(payload.payload),
                     inv_gamma_cache_.entries.data(), count,
                     inv_gamma_cache_.max_value);
  inv_gamma_cache_.configured = true;
  return 0;
}

int QdcmModeParser::SetPostBlendGamutConfig(const QdcmStcPayload& payload) {
  if (!CheckPayloadHeader(&payload, __func__)) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> guard(mutex_);
  if (!initialized_) {
    return -ENODEV;
  }

  if (!payload.payload || payload.len == 0U) {
    gamut_cache_.configured = false;
    gamut_cache_.matrix.clear();
    gamut_cache_.lut_entries.clear();
    return 0;
  }

  const size_t count = static_cast<size_t>(payload.len / sizeof(float));
  if (count == 0U) {
    return -EINVAL;
  }
  gamut_cache_.matrix.resize(count);
  CopyAndClampFloatArray(static_cast<const float*>(payload.payload),
                         gamut_cache_.matrix.data(), count,
                         kGamutMinCoeff, kGamutMaxCoeff);
  gamut_cache_.configured = true;
  return 0;
}

int QdcmModeParser::ProcessModeRenderIntent(const QdcmStcPayload& input,
                                            QdcmStcPayload* output) {
  if (!CheckPayloadHeader(&input, __func__) || !output ||
      !CheckPayloadHeader(output, __func__)) {
    return -EINVAL;
  }

  std::lock_guard<std::mutex> guard(mutex_);
  if (!initialized_) {
    return -ENODEV;
  }

  if (!input.payload || input.len < sizeof(uint32_t)) {
    if (curr_mode_id_ < 0) {
      ALOGW("%s::%s():%d curr_mode_ is not set, no color mode is applied",
            LOG_TAG, __func__, __LINE__);
      return -ENOENT;
    }
  } else {
    uint32_t mode_type = 0U;
    std::memcpy(&mode_type, input.payload, sizeof(mode_type));
    const sdm::DispMode* mode = FindModeByTypeLocked(mode_type);
    if (!mode) {
      ALOGW("%s::%s():%d Color mode is not present for type %u",
            LOG_TAG, __func__, __LINE__, mode_type);
      return -ENOENT;
    }
    curr_mode_id_ = mode->id;
  }

  if (output->payload && output->len >= sizeof(int32_t)) {
    std::memcpy(output->payload, &curr_mode_id_, sizeof(curr_mode_id_));
  }
  return 0;
}

int QdcmModeParser::ProcessModeSwAssets(const QdcmStcPayload& input,
                                        QdcmStcPayload* output) {
  if (!CheckPayloadHeader(&input, __func__) || !output ||
      !CheckPayloadHeader(output, __func__)) {
    return -EINVAL;
  }

  std::lock_guard<std::mutex> guard(mutex_);
  if (!initialized_) {
    return -ENODEV;
  }

  const sdm::DispMode* mode = FindModeByIdLocked(curr_mode_id_);
  if (!mode) {
    ALOGW("%s::%s():%d curr_mode_ is not set, no color mode is applied",
          LOG_TAG, __func__, __LINE__);
    return -ENOENT;
  }

  if (output->payload && output->len >= sizeof(HwConfigPayload)) {
    auto* hw_out = static_cast<HwConfigPayload*>(output->payload);
    hw_out->version = kExpectedHwConfigPayloadSize;
    hw_out->flags = static_cast<uint32_t>(mode->features.size());
  }
  return 0;
}

int QdcmModeParser::CombineQdcmMode(sdm::DispModes* base,
                                    sdm::DispModes* override_modes) {
  if (!base || !override_modes) {
    return -EINVAL;
  }

  std::lock_guard<std::mutex> guard(mutex_);
  for (const sdm::DispMode& ov : override_modes->modes) {
    bool merged = false;
    for (sdm::DispMode& dst : base->modes) {
      if (dst.id == ov.id || (!ov.name.empty() && dst.name == ov.name)) {
        const std::string base_name = dst.name;
        dst.features = ov.features;
        dst.intent = ov.intent;
        dst.gamut = ov.gamut;
        dst.gamma = ov.gamma;
        dst.mode_type = ov.mode_type;
        ALOGI("%s::%s():%d Successful to merge color mode: %s with %s",
              LOG_TAG, __func__, __LINE__,
              base_name.c_str(), ov.name.c_str());
        merged = true;
        break;
      }
    }
    if (!merged) {
      base->modes.push_back(ov);
    }
  }
  return 0;
}

int QdcmModeParser::CreateColorModeFromQdcmMode(sdm::DispMode& disp_mode) {
  std::lock_guard<std::mutex> guard(mutex_);
  if (!initialized_) {
    return -ENODEV;
  }
  if (disp_mode.id < 0) {
    ALOGE("%s::%s():%d Failed to create stc mode base on qdcm mode id: %d",
          LOG_TAG, __func__, __LINE__, disp_mode.id);
    return -EINVAL;
  }

  ColorModeDesc desc = {};
  desc.id = disp_mode.id;
  desc.intent = disp_mode.intent;
  desc.gamut = disp_mode.gamut;
  desc.gamma = disp_mode.gamma;
  desc.mode_type = disp_mode.mode_type;
  desc.name = disp_mode.name;

  auto it = mode_id_index_.find(disp_mode.id);
  if (it != mode_id_index_.end()) {
    color_mode_descs_[it->second] = desc;
    disp_modes_->modes[it->second] = disp_mode;
  } else {
    const size_t idx = color_mode_descs_.size();
    color_mode_descs_.push_back(desc);
    disp_modes_->modes.push_back(disp_mode);
    mode_id_index_[disp_mode.id] = idx;
  }
  return 0;
}

int QdcmModeParser::SetLutAssetLocked(sdm::DispFeature* feature,
                                      HwConfigPayload* out,
                                      uint32_t asset_id,
                                      uint32_t default_max) {
  if (!feature || !out) {
    return -EINVAL;
  }
  if (!feature->enabled || feature->lut_u32.empty()) {
    out->version = kExpectedHwConfigPayloadSize;
    out->hw_asset_id = asset_id;
    out->len = 0U;
    out->hw_payload = nullptr;
    return 0;
  }

  const uint32_t max_val = feature->max_value > 0U ? feature->max_value : default_max;
  lut_scratch_.resize(feature->lut_u32.size());
  CopyAndClampU32Lut(feature->lut_u32.data(), lut_scratch_.data(),
                     feature->lut_u32.size(), max_val);

  out->version = kExpectedHwConfigPayloadSize;
  out->hw_asset_id = asset_id;
  out->len = static_cast<uint32_t>(lut_scratch_.size() * sizeof(uint32_t));
  out->flags = feature->flags;
  out->hw_payload = lut_scratch_.data();
  return 0;
}

int QdcmModeParser::SetBlobAssetLocked(sdm::DispFeature* feature,
                                       HwConfigPayload* out,
                                       uint32_t asset_id) {
  if (!feature || !out) {
    return -EINVAL;
  }
  if (!feature->enabled || feature->blob.empty()) {
    out->version = kExpectedHwConfigPayloadSize;
    out->hw_asset_id = asset_id;
    out->len = 0U;
    out->hw_payload = nullptr;
    return 0;
  }

  blob_scratch_.resize(feature->blob.size());
  CopyByteBuffer(feature->blob.data(), blob_scratch_.data(), feature->blob.size());

  out->version = kExpectedHwConfigPayloadSize;
  out->hw_asset_id = asset_id;
  out->len = static_cast<uint32_t>(blob_scratch_.size());
  out->flags = feature->flags;
  out->hw_payload = blob_scratch_.data();
  return 0;
}

int QdcmModeParser::SetHDRBlobAsset(sdm::DispFeature* feature,
                                    HwConfigPayload* out) {
  std::lock_guard<std::mutex> guard(mutex_);
  return SetBlobAssetLocked(feature, out, kAssetIdHdrBlob);
}

int QdcmModeParser::SetGameBlobAsset(sdm::DispFeature* feature,
                                     HwConfigPayload* out) {
  std::lock_guard<std::mutex> guard(mutex_);
  return SetBlobAssetLocked(feature, out, kAssetIdGameBlob);
}

int QdcmModeParser::SetGlobalDEAsset(sdm::DispFeature* feature,
                                     HwConfigPayload* out) {
  std::lock_guard<std::mutex> guard(mutex_);
  return SetLutAssetLocked(feature, out, kAssetIdDe, kDefaultLutMax10Bit);
}

int QdcmModeParser::SetGlobalGcAsset(sdm::DispFeature* feature,
                                     HwConfigPayload* out) {
  std::lock_guard<std::mutex> guard(mutex_);
  return SetLutAssetLocked(feature, out, kAssetIdGc, kDefaultLutMax12Bit);
}

int QdcmModeParser::SetGlobalPaAsset(sdm::DispFeature* feature,
                                     HwConfigPayload* out) {
  std::lock_guard<std::mutex> guard(mutex_);
  return SetBlobAssetLocked(feature, out, kAssetIdPa);
}

int QdcmModeParser::SetGlobalIgcAsset(sdm::DispFeature* feature,
                                      HwConfigPayload* out) {
  std::lock_guard<std::mutex> guard(mutex_);
  return SetLutAssetLocked(feature, out, kAssetIdIgc, kDefaultLutMax12Bit);
}

int QdcmModeParser::SetGlobalPccAsset(sdm::DispFeature* feature,
                                      HwConfigPayload* out) {
  if (!feature || !out) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> guard(mutex_);
  pcc_scratch_ = {};
  pcc_scratch_.version = kExpectedPccCoeffDataSize;
  pcc_scratch_.enabled = feature->enabled ? 1U : 0U;

  if (feature->enabled && !feature->coeffs_f64.empty()) {
    const size_t n = std::min<size_t>(feature->coeffs_f64.size(), kPccCoeffCount);
    CopyAndClampDoubleArray(feature->coeffs_f64.data(), pcc_scratch_.coeffs, n,
                            kPccMinCoeff, kPccMaxCoeff);
  }

  out->version = kExpectedHwConfigPayloadSize;
  out->hw_asset_id = kAssetIdPcc;
  out->len = static_cast<uint32_t>(sizeof(pcc_scratch_));
  out->flags = feature->flags;
  out->hw_payload = &pcc_scratch_;
  return 0;
}

int QdcmModeParser::SetGlobal3DLutAsset(sdm::DispFeature* feature,
                                        HwConfigPayload* out) {
  std::lock_guard<std::mutex> guard(mutex_);
  return SetLutAssetLocked(feature, out, kAssetId3DLut, kDefaultLutMax16Bit);
}

int QdcmModeParser::SetGlobalDitherAsset(sdm::DispFeature* feature,
                                         HwConfigPayload* out) {
  std::lock_guard<std::mutex> guard(mutex_);
  return SetBlobAssetLocked(feature, out, kAssetIdDither);
}

int QdcmModeParser::SetGlobalPaDitherAsset(sdm::DispFeature* feature,
                                           HwConfigPayload* out) {
  std::lock_guard<std::mutex> guard(mutex_);
  return SetBlobAssetLocked(feature, out, kAssetIdPaDither);
}

const sdm::DispMode* QdcmModeParser::FindModeByIdLocked(int32_t mode_id) const {
  if (!disp_modes_) {
    return nullptr;
  }
  auto it = mode_id_index_.find(mode_id);
  if (it == mode_id_index_.end() || it->second >= disp_modes_->modes.size()) {
    return nullptr;
  }
  return &disp_modes_->modes[it->second];
}

const sdm::DispMode* QdcmModeParser::FindModeByTypeLocked(uint32_t mode_type) const {
  if (!disp_modes_) {
    return nullptr;
  }
  for (const sdm::DispMode& mode : disp_modes_->modes) {
    if (mode.mode_type == mode_type) {
      return &mode;
    }
  }
  return nullptr;
}

}  // namespace qdcm

extern "C" __attribute__((visibility("default"))) qdcm::QdcmModeParser*
GetQdcmStcInterface(uint32_t major_version, uint32_t minor_version) {
  if (major_version != qdcm::kQdcmStcMajorVersion) {
    ALOGW("GetQdcmStcInterface: unsupported major=%u (minor=%u, expected=%u)",
          major_version, minor_version, qdcm::kQdcmStcMajorVersion);
    return nullptr;
  }
  return new (std::nothrow) qdcm::QdcmModeParser();
}
