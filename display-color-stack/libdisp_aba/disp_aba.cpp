/*
 * Copyright (C) 2026 Yasvara OS Project
 * SPDX-License-Identifier: Apache-2.0
 *
 * Clean-room implementation of libdisp-aba.so (ABA / CABL / FOSS / SVI)
 * for Yasvara OS 17 on SM8735 (Cortex-A720 + Cortex-X4, ARMv9.2-A NEON only,
 * strictly NO SVE/SVE2) with scalar fallback, RAII session management,
 * and 100% C ABI symbol parity (208 exported symbols).
 */

#include "disp_aba.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#if defined(__ANDROID__)
#include <log/log.h>
#define ABA_LOGD(...) do { if (DISP_OSAL_LOG_LEVEL >= 3) ALOGD(__VA_ARGS__); } while (0)
#define ABA_LOGW(...) do { if (DISP_OSAL_LOG_LEVEL >= 2) ALOGW(__VA_ARGS__); } while (0)
#define ABA_LOGE(...) do { if (DISP_OSAL_LOG_LEVEL >= 1) ALOGE(__VA_ARGS__); } while (0)
#else
#define ABA_LOGD(...) do {} while (0)
#define ABA_LOGW(...) do {} while (0)
#define ABA_LOGE(...) do {} while (0)
#endif

/* =========================================================================
 * Global OSAL Log Level & Optional Weak CFI Stub
 * ========================================================================= */

ABA_EXPORT int32_t DISP_OSAL_LOG_LEVEL = 1;

#if !defined(LIBDISP_ABA_USE_CLANG_CFI)
extern "C" __attribute__((weak, visibility("default")))
void __cfi_check(uint64_t call_site_type_id, void* target_addr, void* diag_data) {
  (void)call_site_type_id;
  (void)target_addr;
  (void)diag_data;
}
#endif

/* =========================================================================
 * Internal NEON / Scalar Kernels (ARMv9.2-A NEON, NO SVE/SVE2)
 * ========================================================================= */

namespace {

constexpr uint32_t kQ10One = 1024U;
constexpr uint32_t kVersionMajor = 4U;
constexpr uint32_t kVersionMinor = 2U;
constexpr uint32_t kVersionPatch = 0U;
constexpr uint32_t kVersionBuild = 20261219U;

inline uint32_t ClampU32(uint32_t v, uint32_t lo, uint32_t hi) {
  return (v < lo) ? lo : ((v > hi) ? hi : v);
}

inline uint32_t NeonHistAbsDeltaU32(const uint32_t* a, const uint32_t* b, uint32_t len) {
  if (!a || !b || len == 0U) {
    return 0U;
  }
  uint64_t total = 0U;
  uint32_t i = 0U;
#if defined(__aarch64__)
  uint64x2_t acc = vdupq_n_u64(0U);
  for (; i + 4U <= len; i += 4U) {
    uint32x4_t va = vld1q_u32(a + i);
    uint32x4_t vb = vld1q_u32(b + i);
    uint32x4_t vdiff = vabdq_u32(va, vb);
    acc = vpadalq_u32(acc, vdiff);
  }
  total = vgetq_lane_u64(acc, 0) + vgetq_lane_u64(acc, 1);
#endif
  for (; i < len; ++i) {
    total += (a[i] >= b[i]) ? static_cast<uint64_t>(a[i] - b[i])
                            : static_cast<uint64_t>(b[i] - a[i]);
  }
  return (total > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : static_cast<uint32_t>(total);
}

inline uint64_t NeonSumU32(const uint32_t* data, uint32_t len) {
  if (!data || len == 0U) {
    return 0ULL;
  }
  uint64_t total = 0ULL;
  uint32_t i = 0U;
#if defined(__aarch64__)
  uint64x2_t acc = vdupq_n_u64(0U);
  for (; i + 4U <= len; i += 4U) {
    uint32x4_t v = vld1q_u32(data + i);
    acc = vpadalq_u32(acc, v);
  }
  total = vgetq_lane_u64(acc, 0) + vgetq_lane_u64(acc, 1);
#endif
  for (; i < len; ++i) {
    total += data[i];
  }
  return total;
}

inline void NeonScaleU32Clamp(const uint32_t* in, uint32_t* out, uint32_t len,
                              float scale, uint32_t max_val) {
  if (!in || !out || len == 0U) {
    return;
  }
  uint32_t i = 0U;
#if defined(__aarch64__)
  const float32x4_t vscale = vdupq_n_f32(scale);
  const float32x4_t vhalf = vdupq_n_f32(0.5f);
  const float32x4_t vzero = vdupq_n_f32(0.0f);
  const float32x4_t vmax = vdupq_n_f32(static_cast<float>(max_val));
  for (; i + 4U <= len; i += 4U) {
    uint32x4_t vin = vld1q_u32(in + i);
    float32x4_t vf = vcvtq_f32_u32(vin);
    float32x4_t vs = vmlaq_f32(vhalf, vf, vscale);
    vs = vminq_f32(vmaxq_f32(vs, vzero), vmax);
    vst1q_u32(out + i, vcvtq_u32_f32(vs));
  }
#endif
  for (; i < len; ++i) {
    float v = static_cast<float>(in[i]) * scale + 0.5f;
    if (v < 0.0f) {
      v = 0.0f;
    } else if (v > static_cast<float>(max_val)) {
      v = static_cast<float>(max_val);
    }
    out[i] = static_cast<uint32_t>(v);
  }
}

inline void NeonLerpLutU32(const uint32_t* a, const uint32_t* b, uint32_t* out,
                           uint32_t len, uint32_t alpha_q10, uint32_t max_val) {
  if (!a || !b || !out || len == 0U) {
    return;
  }
  const float alpha = static_cast<float>(ClampU32(alpha_q10, 0U, kQ10One)) / 1024.0f;
  const float inv_alpha = 1.0f - alpha;
  uint32_t i = 0U;
#if defined(__aarch64__)
  const float32x4_t va = vdupq_n_f32(alpha);
  const float32x4_t vib = vdupq_n_f32(inv_alpha);
  const float32x4_t vhalf = vdupq_n_f32(0.5f);
  const float32x4_t vzero = vdupq_n_f32(0.0f);
  const float32x4_t vmax = vdupq_n_f32(static_cast<float>(max_val));
  for (; i + 4U <= len; i += 4U) {
    float32x4_t fa = vcvtq_f32_u32(vld1q_u32(a + i));
    float32x4_t fb = vcvtq_f32_u32(vld1q_u32(b + i));
    float32x4_t res = vmlaq_f32(vmlaq_f32(vhalf, fa, va), fb, vib);
    res = vminq_f32(vmaxq_f32(res, vzero), vmax);
    vst1q_u32(out + i, vcvtq_u32_f32(res));
  }
#endif
  for (; i < len; ++i) {
    float v = static_cast<float>(a[i]) * alpha + static_cast<float>(b[i]) * inv_alpha + 0.5f;
    if (v < 0.0f) {
      v = 0.0f;
    } else if (v > static_cast<float>(max_val)) {
      v = static_cast<float>(max_val);
    }
    out[i] = static_cast<uint32_t>(v);
  }
}

inline uint32_t NeonMaxAbsDiffU32(const uint32_t* a, const uint32_t* b, uint32_t len) {
  if (!a || !b || len == 0U) {
    return 0U;
  }
  uint32_t max_diff = 0U;
  uint32_t i = 0U;
#if defined(__aarch64__)
  uint32x4_t vmax_v = vdupq_n_u32(0U);
  for (; i + 4U <= len; i += 4U) {
    uint32x4_t vdiff = vabdq_u32(vld1q_u32(a + i), vld1q_u32(b + i));
    vmax_v = vmaxq_u32(vmax_v, vdiff);
  }
  max_diff = vmaxvq_u32(vmax_v);
#endif
  for (; i < len; ++i) {
    uint32_t d = (a[i] >= b[i]) ? (a[i] - b[i]) : (b[i] - a[i]);
    if (d > max_diff) {
      max_diff = d;
    }
  }
  return max_diff;
}

inline void NeonRgbHistComposeU32(const uint32_t* r, const uint32_t* g, const uint32_t* b,
                                  uint32_t* out, uint32_t bins,
                                  uint32_t wr_q10, uint32_t wg_q10, uint32_t wb_q10) {
  if (!out || bins == 0U) {
    return;
  }
  const float wr = static_cast<float>(wr_q10) / 1024.0f;
  const float wg = static_cast<float>(wg_q10) / 1024.0f;
  const float wb = static_cast<float>(wb_q10) / 1024.0f;
  uint32_t i = 0U;
#if defined(__aarch64__)
  if (r && g && b) {
    const float32x4_t vwr = vdupq_n_f32(wr);
    const float32x4_t vwg = vdupq_n_f32(wg);
    const float32x4_t vwb = vdupq_n_f32(wb);
    const float32x4_t vhalf = vdupq_n_f32(0.5f);
    for (; i + 4U <= bins; i += 4U) {
      float32x4_t acc = vmlaq_f32(vhalf, vcvtq_f32_u32(vld1q_u32(r + i)), vwr);
      acc = vmlaq_f32(acc, vcvtq_f32_u32(vld1q_u32(g + i)), vwg);
      acc = vmlaq_f32(acc, vcvtq_f32_u32(vld1q_u32(b + i)), vwb);
      vst1q_u32(out + i, vcvtq_u32_f32(acc));
    }
  }
#endif
  for (; i < bins; ++i) {
    float rv = r ? static_cast<float>(r[i]) * wr : 0.0f;
    float gv = g ? static_cast<float>(g[i]) * wg : 0.0f;
    float bv = b ? static_cast<float>(b[i]) * wb : 0.0f;
    out[i] = static_cast<uint32_t>(rv + gv + bv + 0.5f);
  }
}

/* =========================================================================
 * Internal ABA Session Context (RAII + Thread-Safe)
 * ========================================================================= */

struct AbaSessionContext {
  std::mutex mtx;
  uint32_t magic = 0x41424131U;  /* 'ABA1' */

  uint32_t hist_bins = ABA_HIST_BINS_DEFAULT;
  uint32_t lut_len = ABA_LUT_LEN_DEFAULT;
  uint32_t lut_max_val = ABA_LUT_MAX_VAL_10BIT;
  uint32_t max_backlight = ABA_BL_MAX_DEFAULT;

  uint32_t active_features = ABA_FEATURE_NONE;
  uint32_t pending_switch_mask = 0U;

  AbaStateType cabl_state = ABA_STATE_INACTIVE;
  AbaStateType foss_state = ABA_STATE_INACTIVE;
  AbaStateType svi_state = ABA_STATE_INACTIVE;

  CablInitialConfigType cabl_cfg{};
  FossInitialConfigType foss_cfg{};
  SviInitialConfigType svi_cfg{};

  uint32_t orig_backlight = ABA_BL_MAX_DEFAULT;
  uint32_t cabl_backlight = ABA_BL_MAX_DEFAULT;
  uint32_t foss_backlight = ABA_BL_MAX_DEFAULT;
  uint32_t svi_backlight = ABA_BL_MAX_DEFAULT;
  uint32_t out_backlight = ABA_BL_MAX_DEFAULT;

  uint32_t ambient_lux = 100U;
  uint32_t ambient_threshold = 50U;
  uint32_t quality_level = ABA_QUALITY_MEDIUM;
  uint32_t filter_level = ABA_FILTER_SPEED_MEDIUM;

  uint32_t cabl_converged = 1U;
  uint32_t foss_converged = 1U;
  uint32_t svi_converged = 1U;

  uint32_t last_hist_delta = 0U;
  uint32_t last_gradient_score = 0U;
  uint32_t last_centroid = 128U;
  uint32_t last_median_bin = 128U;
  uint32_t frame_count = 0U;

  AbaProcessInfoType cabl_info{};
  AbaProcessInfoType foss_info{};
  AbaProcessInfoType svi_info{};

  std::vector<uint32_t> prev_hist;
  std::vector<uint32_t> work_hist;
  std::vector<uint32_t> cabl_lut;
  std::vector<uint32_t> foss_lut;
  std::vector<uint32_t> svi_lut;
  std::vector<uint32_t> combined_lut;
  std::vector<uint32_t> unity_lut;

  AbaSessionContext() {
    IntializeDefaultCablParameters(&cabl_cfg);
    InitializeDefaultFOSSParameters(&foss_cfg);
    IntializeDefaultSVIParameters(&svi_cfg);
    AllocateBuffersLocked(ABA_HIST_BINS_DEFAULT, ABA_LUT_LEN_DEFAULT);
    InitializeStatusInfo(&cabl_info);
    InitializeStatusInfo(&foss_info);
    InitializeStatusInfo(&svi_info);
  }

  void AllocateBuffersLocked(uint32_t bins, uint32_t llen) {
    hist_bins = (bins > 0U) ? bins : ABA_HIST_BINS_DEFAULT;
    lut_len = (llen > 0U) ? llen : ABA_LUT_LEN_DEFAULT;
    prev_hist.assign(hist_bins, 0U);
    work_hist.assign(hist_bins, 0U);
    cabl_lut.resize(lut_len);
    foss_lut.resize(lut_len);
    svi_lut.resize(lut_len);
    combined_lut.resize(lut_len);
    unity_lut.resize(lut_len);
    WriteUnityLut(unity_lut.data(), lut_len, lut_max_val);
    cabl_lut = unity_lut;
    foss_lut = unity_lut;
    svi_lut = unity_lut;
    combined_lut = unity_lut;
  }
};

inline AbaSessionContext* ToCtx(void* handle) {
  if (!handle) {
    return nullptr;
  }
  auto* ctx = static_cast<AbaSessionContext*>(handle);
  if (ctx->magic != 0x41424131U) {
    return nullptr;
  }
  return ctx;
}

inline uint32_t SmoothBacklightStep(uint32_t curr, uint32_t target, uint32_t alpha_q10) {
  if (curr == target) {
    return target;
  }
  int64_t diff = static_cast<int64_t>(target) - static_cast<int64_t>(curr);
  int64_t step = (diff * static_cast<int64_t>(ClampU32(alpha_q10, 64U, kQ10One))) / 1024;
  if (step == 0) {
    step = (diff > 0) ? 1 : -1;
  }
  int64_t next = static_cast<int64_t>(curr) + step;
  if ((diff > 0 && next > static_cast<int64_t>(target)) ||
      (diff < 0 && next < static_cast<int64_t>(target))) {
    return target;
  }
  return static_cast<uint32_t>(next < 0 ? 0 : next);
}

inline AbaStatusType StepTowardUnityLocked(std::vector<uint32_t>& lut,
                                           const std::vector<uint32_t>& unity,
                                           uint32_t& curr_bl, uint32_t orig_bl,
                                           uint32_t alpha_q10, uint32_t max_val,
                                           uint32_t* out_lut, uint32_t out_len,
                                           uint32_t* out_bl, AbaStateType& state,
                                           uint32_t& converged) {
  NeonLerpLutU32(unity.data(), lut.data(), lut.data(),
                 static_cast<uint32_t>(lut.size()), alpha_q10, max_val);
  curr_bl = SmoothBacklightStep(curr_bl, orig_bl, alpha_q10);
  uint32_t delta = NeonMaxAbsDiffU32(lut.data(), unity.data(), static_cast<uint32_t>(lut.size()));
  if (delta <= 2U && curr_bl == orig_bl) {
    lut = unity;
    state = ABA_STATE_INACTIVE;
    converged = 1U;
  } else {
    converged = 0U;
  }
  if (out_lut && out_len > 0U) {
    MapLUT(lut.data(), static_cast<uint32_t>(lut.size()), out_lut, out_len, max_val);
  }
  if (out_bl) {
    *out_bl = curr_bl;
  }
  return ABA_STATUS_SUCCESS;
}

}  // namespace

/* =========================================================================
 * OSAL Implementation (10 functions)
 * ========================================================================= */

extern "C" {

ABA_EXPORT void* DISP_OSAL_Malloc(size_t size) {
  if (size == 0U) {
    return nullptr;
  }
  return std::calloc(1U, size);
}

ABA_EXPORT void DISP_OSAL_Free(void* ptr) {
  std::free(ptr);
}

ABA_EXPORT void* DISP_OSAL_MemCpy(void* dst, const void* src, size_t size) {
  if (!dst || !src || size == 0U) {
    return dst;
  }
  return std::memcpy(dst, src, size);
}

ABA_EXPORT size_t DISP_OSAL_MemCpyEx(void* dst, size_t dst_size, const void* src, size_t copy_size) {
  return memscpy(dst, dst_size, src, copy_size);
}

ABA_EXPORT void* DISP_OSAL_MemSet(void* dst, int value, size_t size) {
  if (!dst || size == 0U) {
    return dst;
  }
  return std::memset(dst, value, size);
}

ABA_EXPORT void* DISP_OSAL_MemZero(void* dst, size_t size) {
  if (!dst || size == 0U) {
    return dst;
  }
  return std::memset(dst, 0, size);
}

ABA_EXPORT int DISP_OSAL_StrCmp(const char* s1, const char* s2) {
  if (s1 == s2) return 0;
  if (!s1) return -1;
  if (!s2) return 1;
  return std::strcmp(s1, s2);
}

ABA_EXPORT int DISP_OSAL_StrCmpSb(const char* s1, const char* s2, size_t max_len) {
  if (s1 == s2 || max_len == 0U) return 0;
  if (!s1) return -1;
  if (!s2) return 1;
  return std::strncmp(s1, s2, max_len);
}

ABA_EXPORT char* DISP_OSAL_StrCpy(char* dst, const char* src, size_t dst_size) {
  if (!dst || dst_size == 0U) {
    return dst;
  }
  if (!src) {
    dst[0] = '\0';
    return dst;
  }
  size_t len = std::strlen(src);
  size_t to_copy = (len < dst_size - 1U) ? len : (dst_size - 1U);
  if (to_copy > 0U) {
    std::memcpy(dst, src, to_copy);
  }
  dst[to_copy] = '\0';
  return dst;
}

ABA_EXPORT size_t memscpy(void* dst, size_t dst_size, const void* src, size_t copy_size) {
  if (!dst || !src || dst_size == 0U || copy_size == 0U) {
    return 0U;
  }
  size_t actual = (copy_size < dst_size) ? copy_size : dst_size;
  std::memcpy(dst, src, actual);
  return actual;
}

/* =========================================================================
 * Shared Histogram / Curve / LUT / Temporal Helpers (53 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType WriteUnityLut(uint32_t* pOutLut, uint32_t uLutLen, uint32_t uMaxVal) {
  if (!pOutLut || uLutLen == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  if (uLutLen == 1U) {
    pOutLut[0] = uMaxVal;
    return ABA_STATUS_SUCCESS;
  }
  const uint32_t denom = uLutLen - 1U;
  for (uint32_t i = 0U; i < uLutLen; ++i) {
    pOutLut[i] = static_cast<uint32_t>((static_cast<uint64_t>(i) * uMaxVal + denom / 2U) / denom);
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType InitializeTables(uint32_t* pLut, uint32_t uLutLen, uint32_t uMaxVal) {
  return WriteUnityLut(pLut, uLutLen, uMaxVal);
}

ABA_EXPORT AbaStatusType InitializeStatusInfo(AbaProcessInfoType* pInfo) {
  if (!pInfo) {
    return ABA_STATUS_BAD_PARAM;
  }
  std::memset(pInfo, 0, sizeof(*pInfo));
  pInfo->uState = ABA_STATE_INACTIVE;
  pInfo->uOriginalBacklight = ABA_BL_MAX_DEFAULT;
  pInfo->uOutputBacklight = ABA_BL_MAX_DEFAULT;
  pInfo->uBacklightScaleRatio = kQ10One;
  pInfo->bConverged = 1U;
  pInfo->uPowerSaveRatio = kQ10One;
  pInfo->uFidelityScore = kQ10One;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType CopyConfig(void* pDst, const void* pSrc, size_t uSize) {
  if (!pDst || !pSrc || uSize == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  std::memcpy(pDst, pSrc, uSize);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t GetInterpolateData(uint32_t uX, uint32_t uX0, uint32_t uY0,
                                       uint32_t uX1, uint32_t uY1) {
  if (uX1 <= uX0 || uX <= uX0) {
    return uY0;
  }
  if (uX >= uX1) {
    return uY1;
  }
  uint64_t dx = static_cast<uint64_t>(uX - uX0);
  uint64_t span = static_cast<uint64_t>(uX1 - uX0);
  if (uY1 >= uY0) {
    return uY0 + static_cast<uint32_t>((dx * static_cast<uint64_t>(uY1 - uY0) + span / 2U) / span);
  }
  return uY0 - static_cast<uint32_t>((dx * static_cast<uint64_t>(uY0 - uY1) + span / 2U) / span);
}

ABA_EXPORT AbaStatusType LutScale(const uint32_t* pInLut, uint32_t* pOutLut, uint32_t uLen,
                                  uint32_t uScaleQ10, uint32_t uMaxVal) {
  if (!pInLut || !pOutLut || uLen == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  NeonScaleU32Clamp(pInLut, pOutLut, uLen, static_cast<float>(uScaleQ10) / 1024.0f, uMaxVal);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType MapLUT(const uint32_t* pInLut, uint32_t uInLen,
                                uint32_t* pOutLut, uint32_t uOutLen, uint32_t uMaxVal) {
  if (!pInLut || !pOutLut || uInLen == 0U || uOutLen == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  if (uInLen == uOutLen) {
    for (uint32_t i = 0U; i < uOutLen; ++i) {
      pOutLut[i] = ClampU32(pInLut[i], 0U, uMaxVal);
    }
    return ABA_STATUS_SUCCESS;
  }
  if (uOutLen == 1U) {
    pOutLut[0] = ClampU32(pInLut[0], 0U, uMaxVal);
    return ABA_STATUS_SUCCESS;
  }
  const float ratio = static_cast<float>(uInLen - 1U) / static_cast<float>(uOutLen - 1U);
  for (uint32_t i = 0U; i < uOutLen; ++i) {
    float pos = static_cast<float>(i) * ratio;
    uint32_t idx0 = static_cast<uint32_t>(pos);
    uint32_t idx1 = (idx0 + 1U < uInLen) ? (idx0 + 1U) : (uInLen - 1U);
    float frac = pos - static_cast<float>(idx0);
    float v = static_cast<float>(pInLut[idx0]) * (1.0f - frac) +
              static_cast<float>(pInLut[idx1]) * frac + 0.5f;
    pOutLut[i] = ClampU32(static_cast<uint32_t>(v < 0.0f ? 0.0f : v), 0U, uMaxVal);
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType InterpolateGammaLUTFixPt(const uint32_t* pInLut, uint32_t uInLen,
                                                  uint32_t* pOutLut, uint32_t uOutLen,
                                                  uint32_t uMaxVal) {
  return MapLUT(pInLut, uInLen, pOutLut, uOutLen, uMaxVal);
}

ABA_EXPORT AbaStatusType CombineAbaLuts(const uint32_t* pLutA, const uint32_t* pLutB,
                                        uint32_t* pOutLut, uint32_t uLen, uint32_t uMaxVal) {
  if (!pLutA || !pLutB || !pOutLut || uLen == 0U || uMaxVal == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  /* Compose LUT B(LUT A(x)) with linear interpolation */
  const float inv_max = static_cast<float>(uLen - 1U) / static_cast<float>(uMaxVal);
  for (uint32_t i = 0U; i < uLen; ++i) {
    float pos = static_cast<float>(ClampU32(pLutA[i], 0U, uMaxVal)) * inv_max;
    uint32_t idx0 = static_cast<uint32_t>(pos);
    uint32_t idx1 = (idx0 + 1U < uLen) ? (idx0 + 1U) : (uLen - 1U);
    float frac = pos - static_cast<float>(idx0);
    float v = static_cast<float>(pLutB[idx0]) * (1.0f - frac) +
              static_cast<float>(pLutB[idx1]) * frac + 0.5f;
    pOutLut[i] = ClampU32(static_cast<uint32_t>(v < 0.0f ? 0.0f : v), 0U, uMaxVal);
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType FilterLut(const uint32_t* pCurrLut, uint32_t* pPrevLut, uint32_t uLen,
                                   uint32_t uAlphaQ10, uint32_t uMaxVal) {
  if (!pCurrLut || !pPrevLut || uLen == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  NeonLerpLutU32(pCurrLut, pPrevLut, pPrevLut, uLen, uAlphaQ10, uMaxVal);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t CalculateHistAbsErr(const uint32_t* pHistA, const uint32_t* pHistB, uint32_t uBins) {
  return NeonHistAbsDeltaU32(pHistA, pHistB, uBins);
}

ABA_EXPORT AbaStatusType PreprocessHistogram(const uint32_t* pInHist, uint32_t* pOutHist,
                                             uint32_t uBins, uint32_t uScaleFactor) {
  if (!pInHist || !pOutHist || uBins == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  float scale = (uScaleFactor == 0U) ? 1.0f : (static_cast<float>(uScaleFactor) / 1024.0f);
  NeonScaleU32Clamp(pInHist, pOutHist, uBins, scale, 0x7FFFFFFFU);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SceneChangeScaleHistogram(const uint32_t* pInHist, uint32_t* pOutHist,
                                                   uint32_t uBins, uint32_t uTargetSum) {
  if (!pInHist || !pOutHist || uBins == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  uint64_t sum = NeonSumU32(pInHist, uBins);
  if (sum == 0ULL || uTargetSum == 0U) {
    std::memset(pOutHist, 0, sizeof(uint32_t) * uBins);
    return ABA_STATUS_SUCCESS;
  }
  float scale = static_cast<float>(uTargetSum) / static_cast<float>(sum);
  NeonScaleU32Clamp(pInHist, pOutHist, uBins, scale, uTargetSum);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SceneChangeHistPreprocessFlexibleBin(const uint32_t* pInHist, uint32_t* pOutHist,
                                                              uint32_t uInBins, uint32_t uOutBins) {
  if (!pInHist || !pOutHist || uInBins == 0U || uOutBins == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  std::memset(pOutHist, 0, sizeof(uint32_t) * uOutBins);
  for (uint32_t i = 0U; i < uInBins; ++i) {
    uint32_t dst = static_cast<uint32_t>((static_cast<uint64_t>(i) * uOutBins) / uInBins);
    if (dst >= uOutBins) dst = uOutBins - 1U;
    pOutHist[dst] += pInHist[i];
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t HistSceneChangeDetectionFlexibleInput(const uint32_t* pCurrHist,
                                                          const uint32_t* pPrevHist,
                                                          uint32_t uBins, uint32_t uThresholdQ10) {
  if (!pCurrHist || !pPrevHist || uBins == 0U) {
    return 0U;
  }
  uint64_t sum = NeonSumU32(pCurrHist, uBins);
  if (sum == 0ULL) {
    return 0U;
  }
  uint32_t diff = NeonHistAbsDeltaU32(pCurrHist, pPrevHist, uBins);
  uint64_t norm_q10 = (static_cast<uint64_t>(diff) * kQ10One) / sum;
  return (norm_q10 >= uThresholdQ10) ? 1U : 0U;
}

ABA_EXPORT AbaStatusType MedianFilter(const uint32_t* pIn, uint32_t* pOut, uint32_t uLen, uint32_t uWindow) {
  if (!pIn || !pOut || uLen == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  uint32_t win = (uWindow < 3U) ? 3U : (uWindow | 1U);
  if (win > 15U) win = 15U;
  uint32_t half = win / 2U;
  uint32_t buf[15];
  for (uint32_t i = 0U; i < uLen; ++i) {
    uint32_t count = 0U;
    for (int32_t k = -static_cast<int32_t>(half); k <= static_cast<int32_t>(half); ++k) {
      int32_t idx = static_cast<int32_t>(i) + k;
      if (idx < 0) idx = 0;
      if (idx >= static_cast<int32_t>(uLen)) idx = static_cast<int32_t>(uLen - 1U);
      buf[count++] = pIn[static_cast<uint32_t>(idx)];
    }
    std::sort(buf, buf + count);
    pOut[i] = buf[count / 2U];
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType GetMedianHistInfo(const uint32_t* pHistogram, uint32_t uBins,
                                           AbaMedianStatType* pStats) {
  if (!pHistogram || uBins == 0U || !pStats) {
    return ABA_STATUS_BAD_PARAM;
  }
  std::memset(pStats, 0, sizeof(*pStats));
  uint64_t total = NeonSumU32(pHistogram, uBins);
  pStats->uTotalCount = (total > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : static_cast<uint32_t>(total);
  if (total == 0ULL) {
    pStats->uMedianBin = uBins / 2U;
    pStats->uMeanBin = uBins / 2U;
    return ABA_STATUS_SUCCESS;
  }
  uint64_t q25 = total / 4ULL;
  uint64_t q50 = total / 2ULL;
  uint64_t q75 = (total * 3ULL) / 4ULL;
  uint64_t cdf = 0ULL;
  uint64_t weighted = 0ULL;
  bool got25 = false, got50 = false, got75 = false;
  for (uint32_t i = 0U; i < uBins; ++i) {
    cdf += pHistogram[i];
    weighted += static_cast<uint64_t>(i) * pHistogram[i];
    if (!got25 && cdf >= q25) { pStats->uLowQuartileBin = i; got25 = true; }
    if (!got50 && cdf >= q50) { pStats->uMedianBin = i; got50 = true; }
    if (!got75 && cdf >= q75) { pStats->uHighQuartileBin = i; got75 = true; }
  }
  pStats->uMeanBin = static_cast<uint32_t>(weighted / total);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t GetMedianHistStatistic(const uint32_t* pHistogram, uint32_t uBins) {
  AbaMedianStatType stats{};
  if (GetMedianHistInfo(pHistogram, uBins, &stats) != ABA_STATUS_SUCCESS) {
    return 0U;
  }
  return stats.uMedianBin;
}

ABA_EXPORT uint32_t GetMedianHistStatistic32(const uint32_t* pHistogram, uint32_t uBins) {
  return GetMedianHistStatistic(pHistogram, uBins);
}

ABA_EXPORT uint32_t CentroidCalculation(const uint32_t* pHistogram, uint32_t uStartBin, uint32_t uEndBin) {
  if (!pHistogram || uEndBin < uStartBin) {
    return uStartBin;
  }
  uint64_t sum = 0ULL;
  uint64_t weighted = 0ULL;
  for (uint32_t i = uStartBin; i <= uEndBin; ++i) {
    sum += pHistogram[i];
    weighted += static_cast<uint64_t>(i) * pHistogram[i];
  }
  return (sum > 0ULL) ? static_cast<uint32_t>(weighted / sum) : ((uStartBin + uEndBin) / 2U);
}

ABA_EXPORT uint32_t GetSubCentroid(const uint32_t* pHistogram, uint32_t uStartBin, uint32_t uEndBin) {
  return CentroidCalculation(pHistogram, uStartBin, uEndBin);
}

ABA_EXPORT uint32_t HistogramRegionCentroid(const uint32_t* pHistogram, uint32_t uStartBin, uint32_t uEndBin) {
  return CentroidCalculation(pHistogram, uStartBin, uEndBin);
}

ABA_EXPORT uint32_t PercentTileMean(const uint32_t* pHistogram, uint32_t uBins,
                                    uint32_t uLowPct, uint32_t uHighPct) {
  if (!pHistogram || uBins == 0U || uHighPct <= uLowPct) {
    return 0U;
  }
  uint64_t total = NeonSumU32(pHistogram, uBins);
  if (total == 0ULL) {
    return 0U;
  }
  uint64_t low_cnt = (total * ClampU32(uLowPct, 0U, 100U)) / 100ULL;
  uint64_t high_cnt = (total * ClampU32(uHighPct, 0U, 100U)) / 100ULL;
  uint64_t cdf = 0ULL;
  uint64_t wsum = 0ULL;
  uint64_t csum = 0ULL;
  for (uint32_t i = 0U; i < uBins; ++i) {
    cdf += pHistogram[i];
    if (cdf >= low_cnt && cdf <= high_cnt) {
      wsum += static_cast<uint64_t>(i) * pHistogram[i];
      csum += pHistogram[i];
    }
  }
  return (csum > 0ULL) ? static_cast<uint32_t>(wsum / csum) : (uBins / 2U);
}

ABA_EXPORT AbaStatusType ApplyLutToHistogram(const uint32_t* pInHist, const uint32_t* pLut,
                                             uint32_t* pOutHist, uint32_t uLen, uint32_t uMaxVal) {
  if (!pInHist || !pLut || !pOutHist || uLen == 0U || uMaxVal == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  std::memset(pOutHist, 0, sizeof(uint32_t) * uLen);
  for (uint32_t i = 0U; i < uLen; ++i) {
    uint32_t mapped = static_cast<uint32_t>(
        (static_cast<uint64_t>(ClampU32(pLut[i], 0U, uMaxVal)) * (uLen - 1U)) / uMaxVal);
    pOutHist[mapped] += pInHist[i];
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t AssignInitialGammaValCRCurveFixPt(uint32_t uMeanBin, uint32_t uBins) {
  if (uBins == 0U) return kQ10One;
  uint32_t norm = (uMeanBin * kQ10One) / uBins;
  /* Dark scenes get slight lift (<1.0 gamma), bright scenes stay near 1.0 */
  return ClampU32(820U + (norm / 4U), 768U, 1280U);
}

ABA_EXPORT uint32_t GetLowCentroidGammaValCRCurveFixPt(uint32_t uLowCentroid, uint32_t uBins) {
  if (uBins == 0U) return kQ10One;
  uint32_t norm = (uLowCentroid * kQ10One) / uBins;
  return ClampU32(768U + (norm / 3U), 700U, 1152U);
}

ABA_EXPORT AbaStatusType InitialCurveSegFixPt(uint32_t* pCurve, uint32_t uLen,
                                              uint32_t uGammaQ10, uint32_t uMaxVal) {
  if (!pCurve || uLen == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  float gamma = static_cast<float>(ClampU32(uGammaQ10, 256U, 4096U)) / 1024.0f;
  const float denom = (uLen > 1U) ? static_cast<float>(uLen - 1U) : 1.0f;
  for (uint32_t i = 0U; i < uLen; ++i) {
    float x = static_cast<float>(i) / denom;
    float y = std::pow(x, gamma) * static_cast<float>(uMaxVal) + 0.5f;
    pCurve[i] = ClampU32(static_cast<uint32_t>(y), 0U, uMaxVal);
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType HighCentroidGammaCurveAdjustmentFixPt(uint32_t* pLut, uint32_t uLen,
                                                               uint32_t uCentroid, uint32_t uMaxVal) {
  if (!pLut || uLen == 0U) return ABA_STATUS_BAD_PARAM;
  uint32_t scale_q10 = ClampU32(kQ10One - (uCentroid / 8U), 896U, kQ10One);
  NeonScaleU32Clamp(pLut, pLut, uLen, static_cast<float>(scale_q10) / 1024.0f, uMaxVal);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType LowCentroidGammaCurveAdjustmentFixPt(uint32_t* pLut, uint32_t uLen,
                                                              uint32_t uCentroid, uint32_t uMaxVal) {
  if (!pLut || uLen == 0U) return ABA_STATUS_BAD_PARAM;
  uint32_t boost_q10 = ClampU32(kQ10One + ((256U > uCentroid) ? (256U - uCentroid) / 4U : 0U),
                                kQ10One, 1280U);
  NeonScaleU32Clamp(pLut, pLut, uLen, static_cast<float>(boost_q10) / 1024.0f, uMaxVal);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType CalContrastMapLutFixPt(const uint32_t* pHistogram, uint32_t uBins,
                                                uint32_t uGainQ10, uint32_t* pOutLut,
                                                uint32_t uLutLen, uint32_t uMaxVal) {
  if (!pHistogram || uBins == 0U || !pOutLut || uLutLen == 0U) {
    return ABA_STATUS_BAD_PARAM;
  }
  uint64_t total = NeonSumU32(pHistogram, uBins);
  if (total == 0ULL) {
    return WriteUnityLut(pOutLut, uLutLen, uMaxVal);
  }
  std::vector<uint32_t> cdf_lut(uBins, 0U);
  uint64_t acc = 0ULL;
  for (uint32_t i = 0U; i < uBins; ++i) {
    acc += pHistogram[i];
    cdf_lut[i] = static_cast<uint32_t>((acc * uMaxVal) / total);
  }
  std::vector<uint32_t> mapped_cdf(uLutLen, 0U);
  std::vector<uint32_t> unity(uLutLen, 0U);
  MapLUT(cdf_lut.data(), uBins, mapped_cdf.data(), uLutLen, uMaxVal);
  WriteUnityLut(unity.data(), uLutLen, uMaxVal);
  uint32_t blend_q10 = ClampU32(uGainQ10 / 2U, 0U, 512U);
  NeonLerpLutU32(mapped_cdf.data(), unity.data(), pOutLut, uLutLen, blend_q10, uMaxVal);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t CalculateMinBacklightRatio(const uint32_t* pHistogram, uint32_t uBins,
                                               uint32_t uDistortionLimitQ10, uint32_t uFloorRatioQ10) {
  if (!pHistogram || uBins == 0U) {
    return kQ10One;
  }
  uint64_t total = NeonSumU32(pHistogram, uBins);
  if (total == 0ULL) {
    return kQ10One;
  }
  uint64_t clip_budget = (total * ClampU32(uDistortionLimitQ10, 1U, 256U)) / kQ10One;
  uint64_t tail = 0ULL;
  uint32_t cutoff = uBins - 1U;
  for (uint32_t i = uBins; i-- > 0U;) {
    tail += pHistogram[i];
    if (tail > clip_budget) {
      cutoff = i;
      break;
    }
  }
  uint32_t ratio = static_cast<uint32_t>((static_cast<uint64_t>(cutoff + 1U) * kQ10One) / uBins);
  return ClampU32(ratio, ClampU32(uFloorRatioQ10, 256U, kQ10One), kQ10One);
}

ABA_EXPORT AbaStatusType CalculateRGBChannelWeight(const uint32_t* pHistR, const uint32_t* pHistG,
                                                   const uint32_t* pHistB, uint32_t uBins,
                                                   uint32_t* pWeightRQ10, uint32_t* pWeightGQ10,
                                                   uint32_t* pWeightBQ10) {
  if (!pWeightRQ10 || !pWeightGQ10 || !pWeightBQ10) {
    return ABA_STATUS_BAD_PARAM;
  }
  /* BT.709 luminance weights in Q10, nudged by channel energy if histograms provided */
  uint32_t wr = 218U, wg = 732U, wb = 74U;
  if (pHistR && pHistG && pHistB && uBins > 0U) {
    uint64_t sr = NeonSumU32(pHistR, uBins);
    uint64_t sg = NeonSumU32(pHistG, uBins);
    uint64_t sb = NeonSumU32(pHistB, uBins);
    uint64_t st = sr + sg + sb;
    if (st > 0ULL) {
      wr = static_cast<uint32_t>((wr + (sr * kQ10One) / st) / 2U);
      wg = static_cast<uint32_t>((wg + (sg * kQ10One) / st) / 2U);
      wb = (wr + wg < kQ10One) ? (kQ10One - wr - wg) : 0U;
    }
  }
  *pWeightRQ10 = wr;
  *pWeightGQ10 = wg;
  *pWeightBQ10 = wb;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t CalHistogramSlopeGainFixPt(const uint32_t* pHistogram, uint32_t uBins,
                                               uint32_t uStrengthQ10) {
  if (!pHistogram || uBins == 0U) {
    return kQ10One;
  }
  AbaMedianStatType stats{};
  GetMedianHistInfo(pHistogram, uBins, &stats);
  uint32_t iqr = (stats.uHighQuartileBin > stats.uLowQuartileBin)
                     ? (stats.uHighQuartileBin - stats.uLowQuartileBin)
                     : 1U;
  uint32_t spread_q10 = (iqr * kQ10One) / uBins;
  uint32_t gain = kQ10One + ((kQ10One > spread_q10) ? ((kQ10One - spread_q10) * uStrengthQ10) / (2U * kQ10One) : 0U);
  return ClampU32(gain, kQ10One, 2048U);
}

ABA_EXPORT uint32_t ContrastGainProcessBasedOnAmbientInput(uint32_t uAmbientLux, uint32_t uBaseGainQ10) {
  uint32_t lux_boost = ClampU32(uAmbientLux / 20U, 0U, 512U);
  return ClampU32(uBaseGainQ10 + lux_boost, kQ10One, 2048U);
}

ABA_EXPORT AbaStatusType FinishABLProc(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->frame_count++;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t GetInterpPowerSaveRatio(uint32_t uBacklightRatioQ10, uint32_t uLutPowerQ10) {
  return ClampU32((uBacklightRatioQ10 * uLutPowerQ10) / kQ10One, 256U, kQ10One);
}

ABA_EXPORT uint32_t GetLowpassLinearPowerLutVal(uint32_t uIndex, uint32_t uLen,
                                                uint32_t uScaleQ10, uint32_t uMaxVal) {
  if (uLen <= 1U) return uMaxVal;
  uint64_t lin = (static_cast<uint64_t>(uIndex) * uMaxVal) / (uLen - 1U);
  uint64_t scaled = (lin * uScaleQ10) / kQ10One;
  return ClampU32(static_cast<uint32_t>(scaled), 0U, uMaxVal);
}

ABA_EXPORT AbaStatusType GetPrevAndCurrHistStart(const uint32_t* pPrevHist, const uint32_t* pCurrHist,
                                                 uint32_t uBins, uint32_t* pPrevStart, uint32_t* pCurrStart) {
  if (!pPrevHist || !pCurrHist || uBins == 0U || !pPrevStart || !pCurrStart) {
    return ABA_STATUS_BAD_PARAM;
  }
  uint32_t ps = 0U, cs = 0U;
  for (uint32_t i = 0U; i < uBins; ++i) {
    if (pPrevHist[i] > 0U) { ps = i; break; }
  }
  for (uint32_t i = 0U; i < uBins; ++i) {
    if (pCurrHist[i] > 0U) { cs = i; break; }
  }
  *pPrevStart = ps;
  *pCurrStart = cs;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t GetRgbHistogramComposeWeightBrightRegion(const uint32_t* pHistogram, uint32_t uBins) {
  if (!pHistogram || uBins < 4U) return 512U;
  uint64_t total = NeonSumU32(pHistogram, uBins);
  if (total == 0ULL) return 512U;
  uint32_t start = (uBins * 3U) / 4U;
  uint64_t bright = NeonSumU32(pHistogram + start, uBins - start);
  return ClampU32(static_cast<uint32_t>((bright * kQ10One) / total), 0U, kQ10One);
}

ABA_EXPORT uint32_t GetTemporalFilterCoefficient(uint32_t uDeltaQ10, uint32_t uBaseAlphaQ10) {
  uint32_t base = ClampU32(uBaseAlphaQ10, 64U, kQ10One);
  if (uDeltaQ10 > 512U) {
    return ClampU32(base * 2U, base, kQ10One);
  }
  return base;
}

ABA_EXPORT uint32_t GetTemporalFilterLutDelta(const uint32_t* pCurrLut, const uint32_t* pPrevLut, uint32_t uLen) {
  return NeonMaxAbsDiffU32(pCurrLut, pPrevLut, uLen);
}

ABA_EXPORT uint32_t GetTemporalVariousSpeedSize(uint32_t uFilterLevel, uint32_t uDeltaQ10) {
  uint32_t base = (uFilterLevel == ABA_FILTER_SPEED_HIGH) ? 384U
                  : (uFilterLevel == ABA_FILTER_SPEED_LOW ? 96U : 192U);
  return GetTemporalFilterCoefficient(uDeltaQ10, base);
}

ABA_EXPORT uint32_t GradientFactorCalculate(const uint32_t* pHistogram, uint32_t uBins) {
  if (!pHistogram || uBins < 2U) return 0U;
  uint64_t total = NeonSumU32(pHistogram, uBins);
  if (total == 0ULL) return 0U;
  uint64_t tv = 0ULL;
  for (uint32_t i = 1U; i < uBins; ++i) {
    tv += (pHistogram[i] >= pHistogram[i - 1U]) ? (pHistogram[i] - pHistogram[i - 1U])
                                                : (pHistogram[i - 1U] - pHistogram[i]);
  }
  return ClampU32(static_cast<uint32_t>((tv * kQ10One) / total), 0U, kQ10One);
}

ABA_EXPORT uint32_t GradientScoreCalculate(const uint32_t* pHistogram, uint32_t uBins) {
  return GradientFactorCalculate(pHistogram, uBins);
}

ABA_EXPORT AbaStatusType InitHistSegBinMerge(AbaHistSegStateType* pSegState, uint32_t uBins,
                                             uint32_t uInitSegments) {
  if (!pSegState || uBins == 0U) return ABA_STATUS_BAD_PARAM;
  std::memset(pSegState, 0, sizeof(*pSegState));
  uint32_t segs = ClampU32(uInitSegments, 1U, ABA_MAX_SEGMENTS);
  if (segs > uBins) segs = uBins;
  pSegState->uNumSegments = segs;
  for (uint32_t s = 0U; s < segs; ++s) {
    uint32_t start = (s * uBins) / segs;
    uint32_t end = ((s + 1U) * uBins) / segs;
    if (end > start) end -= 1U;
    pSegState->uSegStart[s] = start;
    pSegState->uSegEnd[s] = end;
    pSegState->uSegCentroid[s] = (start + end) / 2U;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType HistSegBinMerge(AbaHistSegStateType* pSegState, uint32_t uTargetSegments) {
  if (!pSegState || pSegState->uNumSegments == 0U) return ABA_STATUS_BAD_PARAM;
  uint32_t target = ClampU32(uTargetSegments, 1U, ABA_MAX_SEGMENTS);
  while (pSegState->uNumSegments > target && pSegState->uNumSegments > 1U) {
    uint32_t best_idx = 0U;
    uint32_t best_dist = 0xFFFFFFFFU;
    for (uint32_t i = 0U; i + 1U < pSegState->uNumSegments; ++i) {
      uint32_t d = (pSegState->uSegCentroid[i + 1U] >= pSegState->uSegCentroid[i])
                       ? (pSegState->uSegCentroid[i + 1U] - pSegState->uSegCentroid[i])
                       : (pSegState->uSegCentroid[i] - pSegState->uSegCentroid[i + 1U]);
      if (d < best_dist) {
        best_dist = d;
        best_idx = i;
      }
    }
    pSegState->uSegEnd[best_idx] = pSegState->uSegEnd[best_idx + 1U];
    uint64_t w0 = pSegState->uSegWeight[best_idx];
    uint64_t w1 = pSegState->uSegWeight[best_idx + 1U];
    if (w0 + w1 > 0ULL) {
      pSegState->uSegCentroid[best_idx] = static_cast<uint32_t>(
          (w0 * pSegState->uSegCentroid[best_idx] + w1 * pSegState->uSegCentroid[best_idx + 1U]) /
          (w0 + w1));
    } else {
      pSegState->uSegCentroid[best_idx] =
          (pSegState->uSegStart[best_idx] + pSegState->uSegEnd[best_idx]) / 2U;
    }
    pSegState->uSegWeight[best_idx] = static_cast<uint32_t>(w0 + w1);
    for (uint32_t j = best_idx + 1U; j + 1U < pSegState->uNumSegments; ++j) {
      pSegState->uSegStart[j] = pSegState->uSegStart[j + 1U];
      pSegState->uSegEnd[j] = pSegState->uSegEnd[j + 1U];
      pSegState->uSegCentroid[j] = pSegState->uSegCentroid[j + 1U];
      pSegState->uSegWeight[j] = pSegState->uSegWeight[j + 1U];
    }
    pSegState->uNumSegments--;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType HistCentroidMergeProcess(const uint32_t* pHistogram, uint32_t uBins,
                                                  AbaHistSegStateType* pSegState) {
  if (!pHistogram || uBins == 0U || !pSegState) return ABA_STATUS_BAD_PARAM;
  InitHistSegBinMerge(pSegState, uBins, 8U);
  for (uint32_t s = 0U; s < pSegState->uNumSegments; ++s) {
    pSegState->uSegCentroid[s] =
        CentroidCalculation(pHistogram, pSegState->uSegStart[s], pSegState->uSegEnd[s]);
    uint64_t w = 0ULL;
    for (uint32_t i = pSegState->uSegStart[s]; i <= pSegState->uSegEnd[s]; ++i) {
      w += pHistogram[i];
    }
    pSegState->uSegWeight[s] = (w > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : static_cast<uint32_t>(w);
  }
  return HistSegBinMerge(pSegState, 4U);
}

ABA_EXPORT uint32_t HistLowCentroidVarianceMedianFixPt(const uint32_t* pHistogram, uint32_t uBins) {
  if (!pHistogram || uBins < 2U) return 0U;
  uint32_t half = uBins / 2U;
  uint32_t c = CentroidCalculation(pHistogram, 0U, half - 1U);
  uint64_t sum = 0ULL;
  uint64_t var = 0ULL;
  for (uint32_t i = 0U; i < half; ++i) {
    int64_t d = static_cast<int64_t>(i) - static_cast<int64_t>(c);
    var += static_cast<uint64_t>(d * d) * pHistogram[i];
    sum += pHistogram[i];
  }
  return (sum > 0ULL) ? static_cast<uint32_t>(var / sum) : 0U;
}

ABA_EXPORT void LogHistOrLUT(const char* pTag, const uint32_t* pData, uint32_t uLen) {
  if (!pTag || !pData || uLen == 0U) return;
  ABA_LOGD("%s: len=%u [0]=%u [mid]=%u [last]=%u", pTag, uLen,
           pData[0], pData[uLen / 2U], pData[uLen - 1U]);
}

ABA_EXPORT AbaStatusType ProcessBacklightAndCutoff(const uint32_t* pHistogram, uint32_t uBins,
                                                   uint32_t uOrigBacklight, uint32_t uMinRatioQ10,
                                                   uint32_t* pOutBacklight, uint32_t* pCutoffBin) {
  if (!pHistogram || uBins == 0U) return ABA_STATUS_BAD_PARAM;
  uint32_t ratio = CalculateMinBacklightRatio(pHistogram, uBins, 24U, uMinRatioQ10);
  if (pOutBacklight) {
    *pOutBacklight = static_cast<uint32_t>((static_cast<uint64_t>(uOrigBacklight) * ratio) / kQ10One);
  }
  if (pCutoffBin) {
    *pCutoffBin = ClampU32((ratio * uBins) / kQ10One, 1U, uBins - 1U);
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType RearrangeGammaCurveBasedOnTheContrastGird(uint32_t* pLut, uint32_t uLen,
                                                                   uint32_t uGridSteps, uint32_t uMaxVal) {
  if (!pLut || uLen < 2U) return ABA_STATUS_BAD_PARAM;
  uint32_t steps = ClampU32(uGridSteps, 2U, uLen);
  (void)steps;
  /* Enforce monotonicity across LUT entries */
  pLut[0] = ClampU32(pLut[0], 0U, uMaxVal);
  for (uint32_t i = 1U; i < uLen; ++i) {
    uint32_t v = ClampU32(pLut[i], 0U, uMaxVal);
    if (v < pLut[i - 1U]) {
      v = pLut[i - 1U];
    }
    pLut[i] = v;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType RgbHistogramCompose(const uint32_t* pHistR, const uint32_t* pHistG,
                                             const uint32_t* pHistB, uint32_t* pOutHist, uint32_t uBins,
                                             uint32_t uWeightRQ10, uint32_t uWeightGQ10, uint32_t uWeightBQ10) {
  if (!pOutHist || uBins == 0U) return ABA_STATUS_BAD_PARAM;
  NeonRgbHistComposeU32(pHistR, pHistG, pHistB, pOutHist, uBins,
                        uWeightRQ10, uWeightGQ10, uWeightBQ10);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT const uint32_t* SelectHistogramChannel(const uint32_t* pHistR, const uint32_t* pHistG,
                                                  const uint32_t* pHistB, uint32_t uChannelIndex) {
  switch (uChannelIndex) {
    case 0U: return pHistR;
    case 1U: return pHistG;
    case 2U: return pHistB;
    default: return pHistG ? pHistG : pHistR;
  }
}

/* =========================================================================
 * CABL Implementation (23 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType IntializeDefaultCablParameters(CablInitialConfigType* pConfig) {
  if (!pConfig) return ABA_STATUS_BAD_PARAM;
  std::memset(pConfig, 0, sizeof(*pConfig));
  pConfig->uQualityLevel = ABA_QUALITY_MEDIUM;
  pConfig->uFilterStepSize = 192U;
  pConfig->uMinBacklightRatio = 512U;
  pConfig->uMaxBacklightRatio = kQ10One;
  pConfig->uPixelDistortionRate = 32U;
  pConfig->uSceneChangeThreshold = 256U;
  pConfig->uAmbientLightThreshold = 50U;
  pConfig->uSoftClippingSlope = 256U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType InitCablContext(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->cabl_state = ABA_STATE_INACTIVE;
  ctx->cabl_backlight = ctx->orig_backlight;
  ctx->cabl_converged = 1U;
  ctx->cabl_lut = ctx->unity_lut;
  InitializeStatusInfo(&ctx->cabl_info);
  ctx->cabl_info.uFeatureMask = ABA_FEATURE_CABL;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType InitializeCabl(void* pHandle, const CablInitialConfigType* pConfig) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  {
    std::lock_guard<std::mutex> lock(ctx->mtx);
    if (pConfig) {
      ctx->cabl_cfg = *pConfig;
    } else {
      IntializeDefaultCablParameters(&ctx->cabl_cfg);
    }
    ctx->quality_level = ctx->cabl_cfg.uQualityLevel;
  }
  return InitCablContext(pHandle);
}

ABA_EXPORT AbaStatusType CABLDeinit(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->cabl_state = ABA_STATE_INACTIVE;
  ctx->active_features &= ~static_cast<uint32_t>(ABA_FEATURE_CABL);
  ctx->cabl_lut = ctx->unity_lut;
  ctx->cabl_backlight = ctx->orig_backlight;
  ctx->cabl_converged = 1U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType ActivateCABL(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->cabl_state = ABA_STATE_ACTIVE;
  ctx->active_features |= ABA_FEATURE_CABL;
  ctx->cabl_converged = 0U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType DeactivateCABL(void* pHandle) {
  return DeactivateCABL2(pHandle, 0U);
}

ABA_EXPORT AbaStatusType DeactivateCABL2(void* pHandle, uint32_t bImmediate) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (bImmediate) {
    ctx->cabl_state = ABA_STATE_INACTIVE;
    ctx->cabl_lut = ctx->unity_lut;
    ctx->cabl_backlight = ctx->orig_backlight;
    ctx->cabl_converged = 1U;
    ctx->active_features &= ~static_cast<uint32_t>(ABA_FEATURE_CABL);
  } else {
    ctx->cabl_state = ABA_STATE_DISABLING;
    ctx->cabl_converged = 0U;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType DisableCABL(void* pHandle) {
  return DeactivateCABL2(pHandle, 1U);
}

ABA_EXPORT AbaStatusType GetCABLState(void* pHandle, AbaStateType* peState) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !peState) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *peState = ctx->cabl_state;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType IsCABLConverged(void* pHandle, uint32_t* pbConverged) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pbConverged) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *pbConverged = ctx->cabl_converged;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SetCablOriginalLevel(void* pHandle, uint32_t uLevel) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->orig_backlight = ClampU32(uLevel, 0U, ctx->max_backlight);
  if (ctx->cabl_state == ABA_STATE_INACTIVE) {
    ctx->cabl_backlight = ctx->orig_backlight;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SetCablQualityLevel(void* pHandle, uint32_t uQualityLevel) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->quality_level = uQualityLevel;
  ctx->cabl_cfg.uQualityLevel = uQualityLevel;
  switch (uQualityLevel) {
    case ABA_QUALITY_LOW:
      ctx->cabl_cfg.uMinBacklightRatio = 410U;
      ctx->cabl_cfg.uPixelDistortionRate = 64U;
      break;
    case ABA_QUALITY_HIGH:
      ctx->cabl_cfg.uMinBacklightRatio = 716U;
      ctx->cabl_cfg.uPixelDistortionRate = 16U;
      break;
    default:
      ctx->cabl_cfg.uMinBacklightRatio = 512U;
      ctx->cabl_cfg.uPixelDistortionRate = 32U;
      break;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType CABLSetAmbientLightLevel(void* pHandle, uint32_t uAmbientLevel) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->ambient_lux = uAmbientLevel;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType GetCablProcessingInfo(void* pHandle, AbaProcessInfoType* pInfo) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pInfo) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *pInfo = ctx->cabl_info;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType GetCablDebugInfo(void* pHandle, AbaDebugInfoType* pDebugInfo) {
  return AbaGetDebugInfo(pHandle, pDebugInfo);
}

ABA_EXPORT uint32_t GetCablSwitchPoint(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return 0U;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  return ctx->cabl_cfg.uAmbientLightThreshold;
}

ABA_EXPORT uint32_t CablCalculateHistAbsDelta(const uint32_t* pCurrHist, const uint32_t* pPrevHist, uint32_t uBins) {
  return NeonHistAbsDeltaU32(pCurrHist, pPrevHist, uBins);
}

ABA_EXPORT AbaStatusType CablMapLUT(const uint32_t* pInLut, uint32_t uInLen,
                                    uint32_t* pOutLut, uint32_t uOutLen, uint32_t uMaxVal) {
  return MapLUT(pInLut, uInLen, pOutLut, uOutLen, uMaxVal);
}

ABA_EXPORT AbaStatusType CablMedianFilter(const uint32_t* pIn, uint32_t* pOut, uint32_t uLen, uint32_t uWindow) {
  return MedianFilter(pIn, pOut, uLen, uWindow);
}

ABA_EXPORT AbaStatusType ProcessCablForInactiveState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                     uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->cabl_backlight = ctx->orig_backlight;
  ctx->cabl_converged = 1U;
  if (pOutLut && uLutLen > 0U) {
    WriteUnityLut(pOutLut, uLutLen, ctx->lut_max_val);
  }
  if (pOutBacklight) {
    *pOutBacklight = ctx->orig_backlight;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType ProcessCablForDisablingState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                      uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  AbaStatusType st = StepTowardUnityLocked(
      ctx->cabl_lut, ctx->unity_lut, ctx->cabl_backlight, ctx->orig_backlight,
      ctx->cabl_cfg.uFilterStepSize, ctx->lut_max_val,
      pOutLut, uLutLen, pOutBacklight, ctx->cabl_state, ctx->cabl_converged);
  if (ctx->cabl_state == ABA_STATE_INACTIVE) {
    ctx->active_features &= ~static_cast<uint32_t>(ABA_FEATURE_CABL);
  }
  return st;
}

ABA_EXPORT AbaStatusType ProcessCablForActiveState(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                                   uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pHistogram || uBins == 0U) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (ctx->prev_hist.size() != uBins) {
    ctx->prev_hist.assign(uBins, 0U);
  }
  uint32_t delta = NeonHistAbsDeltaU32(pHistogram, ctx->prev_hist.data(), uBins);
  uint64_t sum = NeonSumU32(pHistogram, uBins);
  uint32_t delta_q10 = (sum > 0ULL) ? static_cast<uint32_t>((static_cast<uint64_t>(delta) * kQ10One) / sum) : 0U;
  uint32_t scene_changed = (delta_q10 >= ctx->cabl_cfg.uSceneChangeThreshold) ? 1U : 0U;

  uint32_t ratio_q10 = CalculateMinBacklightRatio(
      pHistogram, uBins, ctx->cabl_cfg.uPixelDistortionRate, ctx->cabl_cfg.uMinBacklightRatio);
  uint32_t target_bl = static_cast<uint32_t>((static_cast<uint64_t>(ctx->orig_backlight) * ratio_q10) / kQ10One);

  /* Compensation gain = 1 / ratio_q10 in Q10 */
  uint32_t gain_q10 = (ratio_q10 > 0U) ? static_cast<uint32_t>((static_cast<uint64_t>(kQ10One) * kQ10One) / ratio_q10)
                                       : kQ10One;
  std::vector<uint32_t> target_lut(ctx->lut_len, 0U);
  NeonScaleU32Clamp(ctx->unity_lut.data(), target_lut.data(), ctx->lut_len,
                    static_cast<float>(gain_q10) / 1024.0f, ctx->lut_max_val);

  uint32_t alpha_q10 = GetTemporalFilterCoefficient(delta_q10, ctx->cabl_cfg.uFilterStepSize);
  if (scene_changed) {
    alpha_q10 = ClampU32(alpha_q10 * 2U, 256U, kQ10One);
  }
  NeonLerpLutU32(target_lut.data(), ctx->cabl_lut.data(), ctx->cabl_lut.data(),
                 ctx->lut_len, alpha_q10, ctx->lut_max_val);
  ctx->cabl_backlight = SmoothBacklightStep(ctx->cabl_backlight, target_bl, alpha_q10);

  uint32_t lut_delta = NeonMaxAbsDiffU32(target_lut.data(), ctx->cabl_lut.data(), ctx->lut_len);
  ctx->cabl_converged = (lut_delta <= 2U && ctx->cabl_backlight == target_bl) ? 1U : 0U;
  ctx->last_hist_delta = delta;
  std::memcpy(ctx->prev_hist.data(), pHistogram, sizeof(uint32_t) * uBins);

  ctx->cabl_info.uFeatureMask = ABA_FEATURE_CABL;
  ctx->cabl_info.uState = ctx->cabl_state;
  ctx->cabl_info.uOriginalBacklight = ctx->orig_backlight;
  ctx->cabl_info.uOutputBacklight = ctx->cabl_backlight;
  ctx->cabl_info.uBacklightScaleRatio = ratio_q10;
  ctx->cabl_info.uAmbientLightLevel = ctx->ambient_lux;
  ctx->cabl_info.bConverged = ctx->cabl_converged;
  ctx->cabl_info.bSceneChanged = scene_changed;
  ctx->cabl_info.uLutDelta = lut_delta;
  ctx->cabl_info.uPowerSaveRatio = ratio_q10;
  ctx->cabl_info.uFrameCount++;

  if (pOutLut && uLutLen > 0U) {
    MapLUT(ctx->cabl_lut.data(), ctx->lut_len, pOutLut, uLutLen, ctx->lut_max_val);
  }
  if (pOutBacklight) {
    *pOutBacklight = ctx->cabl_backlight;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType CablProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                     uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight) {
  AbaStateType state = ABA_STATE_INACTIVE;
  if (GetCABLState(pHandle, &state) != ABA_STATUS_SUCCESS) {
    return ABA_STATUS_BAD_PARAM;
  }
  switch (state) {
    case ABA_STATE_ACTIVE:
      return ProcessCablForActiveState(pHandle, pHistogram, uBins, pOutLut, uLutLen, pOutBacklight);
    case ABA_STATE_DISABLING:
      return ProcessCablForDisablingState(pHandle, pOutLut, uLutLen, pOutBacklight);
    default:
      return ProcessCablForInactiveState(pHandle, pOutLut, uLutLen, pOutBacklight);
  }
}

/* =========================================================================
 * FOSS Implementation (48 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType InitializeDefaultFOSSParameters(FossInitialConfigType* pConfig) {
  if (!pConfig) return ABA_STATUS_BAD_PARAM;
  std::memset(pConfig, 0, sizeof(*pConfig));
  pConfig->uPowerSaveTarget = 768U;
  pConfig->uFidelityTarget = 896U;
  pConfig->uMaxSlopeInc = 384U;
  pConfig->uBoostSlopeLimit = 512U;
  pConfig->uTemporalAlpha = 192U;
  pConfig->uSceneChangeThreshold = 256U;
  pConfig->uGradientThreshold = 320U;
  pConfig->uAmbientLightThreshold = 80U;
  pConfig->uContrastStrength = 384U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT void FOSSConfigParamLog(const FossInitialConfigType* pConfig) {
  if (!pConfig) return;
  ABA_LOGD("FOSS cfg: power=%u fidelity=%u maxSlope=%u alpha=%u contrast=%u",
           pConfig->uPowerSaveTarget, pConfig->uFidelityTarget,
           pConfig->uMaxSlopeInc, pConfig->uTemporalAlpha, pConfig->uContrastStrength);
}

ABA_EXPORT AbaStatusType FOSSConfigParamRangeCheck(const FossInitialConfigType* pConfig) {
  if (!pConfig) return ABA_STATUS_BAD_PARAM;
  if (pConfig->uPowerSaveTarget > kQ10One || pConfig->uFidelityTarget > kQ10One ||
      pConfig->uTemporalAlpha > kQ10One) {
    return ABA_STATUS_BAD_PARAM;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType FossCopyConfigTables(FossInitialConfigType* pDst, const FossInitialConfigType* pSrc) {
  return CopyConfig(pDst, pSrc, sizeof(FossInitialConfigType));
}

ABA_EXPORT AbaStatusType FossDynamicConfigValidate(const FossInitialConfigType* pConfig) {
  return FOSSConfigParamRangeCheck(pConfig);
}

ABA_EXPORT AbaStatusType FossDynamicConfigUpdate(void* pHandle, const FossInitialConfigType* pConfig) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pConfig) return ABA_STATUS_BAD_PARAM;
  if (FOSSConfigParamRangeCheck(pConfig) != ABA_STATUS_SUCCESS) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->foss_cfg = *pConfig;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType InitializeFOSS(void* pHandle, const FossInitialConfigType* pConfig) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (pConfig && FOSSConfigParamRangeCheck(pConfig) == ABA_STATUS_SUCCESS) {
    ctx->foss_cfg = *pConfig;
  } else {
    InitializeDefaultFOSSParameters(&ctx->foss_cfg);
  }
  ctx->foss_state = ABA_STATE_INACTIVE;
  ctx->foss_backlight = ctx->orig_backlight;
  ctx->foss_converged = 1U;
  ctx->foss_lut = ctx->unity_lut;
  InitializeStatusInfo(&ctx->foss_info);
  ctx->foss_info.uFeatureMask = ABA_FEATURE_FOSS;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType FOSSDeinit(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->foss_state = ABA_STATE_INACTIVE;
  ctx->active_features &= ~static_cast<uint32_t>(ABA_FEATURE_FOSS);
  ctx->foss_lut = ctx->unity_lut;
  ctx->foss_backlight = ctx->orig_backlight;
  ctx->foss_converged = 1U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType ActivateFOSS(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->foss_state = ABA_STATE_ACTIVE;
  ctx->active_features |= ABA_FEATURE_FOSS;
  ctx->foss_converged = 0U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType DeactivateFOSS(void* pHandle) {
  return DeactivateFOSS2(pHandle, 0U);
}

ABA_EXPORT AbaStatusType DeactivateFOSS2(void* pHandle, uint32_t bImmediate) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (bImmediate) {
    ctx->foss_state = ABA_STATE_INACTIVE;
    ctx->foss_lut = ctx->unity_lut;
    ctx->foss_backlight = ctx->orig_backlight;
    ctx->foss_converged = 1U;
    ctx->active_features &= ~static_cast<uint32_t>(ABA_FEATURE_FOSS);
  } else {
    ctx->foss_state = ABA_STATE_DISABLING;
    ctx->foss_converged = 0U;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType DisableFOSS(void* pHandle) {
  return DeactivateFOSS2(pHandle, 1U);
}

ABA_EXPORT AbaStatusType FOSSGetState(void* pHandle, AbaStateType* peState) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !peState) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *peState = ctx->foss_state;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType IsFOSSConverged(void* pHandle, uint32_t* pbConverged) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pbConverged) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *pbConverged = ctx->foss_converged;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SetFOSSOriginalLevel(void* pHandle, uint32_t uLevel) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->orig_backlight = ClampU32(uLevel, 0U, ctx->max_backlight);
  if (ctx->foss_state == ABA_STATE_INACTIVE) {
    ctx->foss_backlight = ctx->orig_backlight;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType FOSSSetAmbientLightLevel(void* pHandle, uint32_t uAmbientLevel) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->ambient_lux = uAmbientLevel;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType GetFossProcessingInfo(void* pHandle, AbaProcessInfoType* pInfo) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pInfo) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *pInfo = ctx->foss_info;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t GetFOSSSwitchPoint(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return 0U;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  return ctx->foss_cfg.uAmbientLightThreshold;
}

ABA_EXPORT AbaStatusType FOSSFrameStatistics(const uint32_t* pHistogram, uint32_t uBins,
                                             AbaMedianStatType* pStats) {
  return GetMedianHistInfo(pHistogram, uBins, pStats);
}

ABA_EXPORT uint32_t FOSSImageClassify(const uint32_t* pHistogram, uint32_t uBins) {
  AbaMedianStatType stats{};
  if (GetMedianHistInfo(pHistogram, uBins, &stats) != ABA_STATUS_SUCCESS) {
    return 0U;
  }
  /* 0=dark, 1=normal, 2=bright, 3=high-contrast */
  if (stats.uMeanBin < uBins / 4U) return 0U;
  if (stats.uMeanBin > (uBins * 3U) / 4U) return 2U;
  if (stats.uHighQuartileBin > stats.uLowQuartileBin + uBins / 2U) return 3U;
  return 1U;
}

ABA_EXPORT uint32_t FossCalculateBoostingSlopeTotalInc(const uint32_t* pLut, uint32_t uLutLen) {
  if (!pLut || uLutLen < 2U) return 0U;
  uint32_t inc = 0U;
  for (uint32_t i = 1U; i < uLutLen; ++i) {
    if (pLut[i] > pLut[i - 1U]) {
      inc += (pLut[i] - pLut[i - 1U]);
    }
  }
  return inc;
}

ABA_EXPORT AbaStatusType FossCalculateBoostRegion(const uint32_t* pHistogram, uint32_t uBins,
                                                  uint32_t* pStartBin, uint32_t* pEndBin) {
  if (!pHistogram || uBins == 0U || !pStartBin || !pEndBin) return ABA_STATUS_BAD_PARAM;
  AbaMedianStatType stats{};
  GetMedianHistInfo(pHistogram, uBins, &stats);
  *pStartBin = stats.uLowQuartileBin;
  *pEndBin = stats.uHighQuartileBin;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t FossCalculateBoostSlopeAdjust(uint32_t uBaseSlopeQ10, uint32_t uGradientScoreQ10,
                                                  uint32_t uMaxSlopeIncQ10) {
  uint32_t damp = (uGradientScoreQ10 > 512U) ? 512U : (kQ10One - uGradientScoreQ10 / 2U);
  uint32_t adj = (uBaseSlopeQ10 * damp) / kQ10One;
  return ClampU32(adj, kQ10One, kQ10One + uMaxSlopeIncQ10);
}

ABA_EXPORT uint32_t FossCalculateHistBaseSlopeGain(const uint32_t* pHistogram, uint32_t uBins) {
  return CalHistogramSlopeGainFixPt(pHistogram, uBins, 512U);
}

ABA_EXPORT uint32_t FossCalculateHistPerctTile(const uint32_t* pHistogram, uint32_t uBins, uint32_t uPercentile) {
  if (!pHistogram || uBins == 0U) return 0U;
  uint64_t total = NeonSumU32(pHistogram, uBins);
  if (total == 0ULL) return 0U;
  uint64_t target = (total * ClampU32(uPercentile, 0U, 100U)) / 100ULL;
  uint64_t cdf = 0ULL;
  for (uint32_t i = 0U; i < uBins; ++i) {
    cdf += pHistogram[i];
    if (cdf >= target) return i;
  }
  return uBins - 1U;
}

ABA_EXPORT uint32_t FossCalculateHistSlopeGain(const uint32_t* pHistogram, uint32_t uBins, uint32_t uContrastQ10) {
  return CalHistogramSlopeGainFixPt(pHistogram, uBins, uContrastQ10);
}

ABA_EXPORT AbaStatusType FossGenerateContrastLut(const uint32_t* pHistogram, uint32_t uBins,
                                                 uint32_t* pOutLut, uint32_t uLutLen,
                                                 uint32_t uContrastQ10, uint32_t uMaxVal) {
  return CalContrastMapLutFixPt(pHistogram, uBins, uContrastQ10, pOutLut, uLutLen, uMaxVal);
}

ABA_EXPORT AbaStatusType FossGenerateLinearLut(uint32_t* pOutLut, uint32_t uLutLen,
                                               uint32_t uScaleQ10, uint32_t uMaxVal) {
  if (!pOutLut || uLutLen == 0U) return ABA_STATUS_BAD_PARAM;
  WriteUnityLut(pOutLut, uLutLen, uMaxVal);
  return LutScale(pOutLut, pOutLut, uLutLen, uScaleQ10, uMaxVal);
}

ABA_EXPORT uint32_t FossGetApproxBoostPower(const uint32_t* pHistogram, const uint32_t* pLut,
                                            uint32_t uLen, uint32_t uMaxVal) {
  if (!pHistogram || !pLut || uLen == 0U || uMaxVal == 0U) return kQ10One;
  uint64_t orig_e = 0ULL;
  uint64_t lut_e = 0ULL;
  for (uint32_t i = 0U; i < uLen; ++i) {
    uint64_t w = pHistogram[i];
    uint64_t ref = (static_cast<uint64_t>(i) * uMaxVal) / (uLen > 1U ? (uLen - 1U) : 1U);
    orig_e += w * ref;
    lut_e += w * pLut[i];
  }
  if (orig_e == 0ULL) return kQ10One;
  return ClampU32(static_cast<uint32_t>((lut_e * kQ10One) / orig_e), 128U, 2048U);
}

ABA_EXPORT uint32_t FossGetMaxSlopeIncThreshold(const FossInitialConfigType* pConfig, uint32_t uImageClass) {
  uint32_t base = pConfig ? pConfig->uMaxSlopeInc : 384U;
  if (uImageClass == 0U) return base / 2U;
  if (uImageClass == 3U) return (base * 3U) / 4U;
  return base;
}

ABA_EXPORT AbaStatusType FossGetPowerAndFidelity(const uint32_t* pHistogram, const uint32_t* pLut,
                                                 uint32_t uLen, uint32_t uMaxVal,
                                                 uint32_t* pPowerQ10, uint32_t* pFidelityQ10) {
  if (!pHistogram || !pLut || uLen == 0U || uMaxVal == 0U) return ABA_STATUS_BAD_PARAM;
  uint32_t power = FossGetApproxBoostPower(pHistogram, pLut, uLen, uMaxVal);
  uint64_t err_sum = 0ULL;
  uint64_t total = NeonSumU32(pHistogram, uLen);
  for (uint32_t i = 0U; i < uLen; ++i) {
    uint32_t ref = static_cast<uint32_t>((static_cast<uint64_t>(i) * uMaxVal) / (uLen > 1U ? (uLen - 1U) : 1U));
    uint32_t d = (pLut[i] >= ref) ? (pLut[i] - ref) : (ref - pLut[i]);
    err_sum += static_cast<uint64_t>(d) * pHistogram[i];
  }
  uint32_t norm_err = (total > 0ULL) ? static_cast<uint32_t>((err_sum * kQ10One) / (total * uMaxVal)) : 0U;
  uint32_t fidelity = (kQ10One > norm_err) ? (kQ10One - norm_err) : 0U;
  if (pPowerQ10) *pPowerQ10 = power;
  if (pFidelityQ10) *pFidelityQ10 = fidelity;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType FossGetPowerAndFidelity10(const uint32_t* pHistogram, const uint32_t* pLut,
                                                   uint32_t uLen, uint32_t* pPowerQ10, uint32_t* pFidelityQ10) {
  return FossGetPowerAndFidelity(pHistogram, pLut, uLen, ABA_LUT_MAX_VAL_10BIT, pPowerQ10, pFidelityQ10);
}

ABA_EXPORT AbaStatusType FossGetPowerInterpolateLut(const uint32_t* pLutA, const uint32_t* pLutB,
                                                    uint32_t* pOutLut, uint32_t uLen, uint32_t uAlphaQ10) {
  if (!pLutA || !pLutB || !pOutLut || uLen == 0U) return ABA_STATUS_BAD_PARAM;
  NeonLerpLutU32(pLutA, pLutB, pOutLut, uLen, uAlphaQ10, ABA_LUT_MAX_VAL_10BIT);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t FossGetTemporalFilterCoefficient(uint32_t uHistDeltaQ10, uint32_t uBaseAlphaQ10) {
  return GetTemporalFilterCoefficient(uHistDeltaQ10, uBaseAlphaQ10);
}

ABA_EXPORT uint32_t FossGetTemporalFilterLutDelta(const uint32_t* pCurrLut, const uint32_t* pPrevLut, uint32_t uLen) {
  return GetTemporalFilterLutDelta(pCurrLut, pPrevLut, uLen);
}

ABA_EXPORT uint32_t FossGradientDetection(const uint32_t* pHistogram, uint32_t uBins) {
  return GradientScoreCalculate(pHistogram, uBins);
}

ABA_EXPORT AbaStatusType FossHistCentroidMergeProcess(const uint32_t* pHistogram, uint32_t uBins,
                                                      AbaHistSegStateType* pSegState) {
  return HistCentroidMergeProcess(pHistogram, uBins, pSegState);
}

ABA_EXPORT uint32_t FossHistLowCentroidVarianceMedianFixPt(const uint32_t* pHistogram, uint32_t uBins) {
  return HistLowCentroidVarianceMedianFixPt(pHistogram, uBins);
}

ABA_EXPORT AbaStatusType FossHistSegBinMerge(AbaHistSegStateType* pSegState, uint32_t uTargetSegments) {
  return HistSegBinMerge(pSegState, uTargetSegments);
}

ABA_EXPORT AbaStatusType FossInitHistSegBinMerge(AbaHistSegStateType* pSegState, uint32_t uBins, uint32_t uInitSegments) {
  return InitHistSegBinMerge(pSegState, uBins, uInitSegments);
}

ABA_EXPORT AbaStatusType FossLutPowerLinearRefinement(const uint32_t* pHistogram, uint32_t* pLut,
                                                      uint32_t uLen, uint32_t uTargetPowerQ10, uint32_t uMaxVal) {
  if (!pHistogram || !pLut || uLen == 0U) return ABA_STATUS_BAD_PARAM;
  uint32_t cur_power = FossGetApproxBoostPower(pHistogram, pLut, uLen, uMaxVal);
  if (cur_power > uTargetPowerQ10 && cur_power > 0U) {
    uint32_t scale_q10 = static_cast<uint32_t>((static_cast<uint64_t>(uTargetPowerQ10) * kQ10One) / cur_power);
    NeonScaleU32Clamp(pLut, pLut, uLen, static_cast<float>(scale_q10) / 1024.0f, uMaxVal);
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType FossLutPowerRefinement(const uint32_t* pHistogram, uint32_t* pLut,
                                                uint32_t uLen, uint32_t uTargetPowerQ10, uint32_t uMaxVal) {
  return FossLutPowerLinearRefinement(pHistogram, pLut, uLen, uTargetPowerQ10, uMaxVal);
}

ABA_EXPORT uint32_t FossSceneChangeDetection(const uint32_t* pCurrHist, const uint32_t* pPrevHist,
                                             uint32_t uBins, uint32_t uThresholdQ10) {
  return HistSceneChangeDetectionFlexibleInput(pCurrHist, pPrevHist, uBins, uThresholdQ10);
}

ABA_EXPORT AbaStatusType ProcessFOSSForInactiveState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                     uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->foss_backlight = ctx->orig_backlight;
  ctx->foss_converged = 1U;
  if (pOutLut && uLutLen > 0U) {
    WriteUnityLut(pOutLut, uLutLen, ctx->lut_max_val);
  }
  if (pOutBacklight) {
    *pOutBacklight = ctx->orig_backlight;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType ProcessFOSSForDisablingState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                      uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  AbaStatusType st = StepTowardUnityLocked(
      ctx->foss_lut, ctx->unity_lut, ctx->foss_backlight, ctx->orig_backlight,
      ctx->foss_cfg.uTemporalAlpha, ctx->lut_max_val,
      pOutLut, uLutLen, pOutBacklight, ctx->foss_state, ctx->foss_converged);
  if (ctx->foss_state == ABA_STATE_INACTIVE) {
    ctx->active_features &= ~static_cast<uint32_t>(ABA_FEATURE_FOSS);
  }
  return st;
}

ABA_EXPORT AbaStatusType FossCoreProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                         uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pHistogram || uBins == 0U) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (ctx->prev_hist.size() != uBins) {
    ctx->prev_hist.assign(uBins, 0U);
  }
  uint32_t grad = GradientScoreCalculate(pHistogram, uBins);
  uint32_t scene_changed = FossSceneChangeDetection(pHistogram, ctx->prev_hist.data(),
                                                    uBins, ctx->foss_cfg.uSceneChangeThreshold);
  std::vector<uint32_t> target_lut(ctx->lut_len, 0U);
  FossGenerateContrastLut(pHistogram, uBins, target_lut.data(), ctx->lut_len,
                          ctx->foss_cfg.uContrastStrength, ctx->lut_max_val);
  FossLutPowerRefinement(pHistogram, target_lut.data(), ctx->lut_len,
                         ctx->foss_cfg.uPowerSaveTarget, ctx->lut_max_val);
  RearrangeGammaCurveBasedOnTheContrastGird(target_lut.data(), ctx->lut_len, 16U, ctx->lut_max_val);

  uint32_t delta = NeonHistAbsDeltaU32(pHistogram, ctx->prev_hist.data(), uBins);
  uint64_t sum = NeonSumU32(pHistogram, uBins);
  uint32_t delta_q10 = (sum > 0ULL) ? static_cast<uint32_t>((static_cast<uint64_t>(delta) * kQ10One) / sum) : 0U;
  uint32_t alpha_q10 = FossGetTemporalFilterCoefficient(delta_q10, ctx->foss_cfg.uTemporalAlpha);
  if (scene_changed) {
    alpha_q10 = ClampU32(alpha_q10 * 2U, 256U, kQ10One);
  }
  NeonLerpLutU32(target_lut.data(), ctx->foss_lut.data(), ctx->foss_lut.data(),
                 ctx->lut_len, alpha_q10, ctx->lut_max_val);

  uint32_t power_q10 = kQ10One, fidelity_q10 = kQ10One;
  FossGetPowerAndFidelity(pHistogram, ctx->foss_lut.data(),
                          (uBins < ctx->lut_len ? uBins : ctx->lut_len),
                          ctx->lut_max_val, &power_q10, &fidelity_q10);
  uint32_t lut_delta = NeonMaxAbsDiffU32(target_lut.data(), ctx->foss_lut.data(), ctx->lut_len);
  ctx->foss_converged = (lut_delta <= 2U) ? 1U : 0U;
  ctx->foss_backlight = ctx->orig_backlight;
  ctx->last_gradient_score = grad;
  ctx->last_hist_delta = delta;
  std::memcpy(ctx->prev_hist.data(), pHistogram, sizeof(uint32_t) * uBins);

  ctx->foss_info.uFeatureMask = ABA_FEATURE_FOSS;
  ctx->foss_info.uState = ctx->foss_state;
  ctx->foss_info.uOriginalBacklight = ctx->orig_backlight;
  ctx->foss_info.uOutputBacklight = ctx->foss_backlight;
  ctx->foss_info.uBacklightScaleRatio = kQ10One;
  ctx->foss_info.uAmbientLightLevel = ctx->ambient_lux;
  ctx->foss_info.bConverged = ctx->foss_converged;
  ctx->foss_info.bSceneChanged = scene_changed;
  ctx->foss_info.uLutDelta = lut_delta;
  ctx->foss_info.uPowerSaveRatio = power_q10;
  ctx->foss_info.uFidelityScore = fidelity_q10;
  ctx->foss_info.uFrameCount++;

  if (pOutLut && uLutLen > 0U) {
    MapLUT(ctx->foss_lut.data(), ctx->lut_len, pOutLut, uLutLen, ctx->lut_max_val);
  }
  if (pOutBacklight) {
    *pOutBacklight = ctx->foss_backlight;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType ProcessFOSSForActiveState(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                                   uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight) {
  return FossCoreProcess(pHandle, pHistogram, uBins, pOutLut, uLutLen, pOutBacklight);
}

ABA_EXPORT AbaStatusType FOSSProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                     uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight) {
  AbaStateType state = ABA_STATE_INACTIVE;
  if (FOSSGetState(pHandle, &state) != ABA_STATUS_SUCCESS) {
    return ABA_STATUS_BAD_PARAM;
  }
  switch (state) {
    case ABA_STATE_ACTIVE:
      return ProcessFOSSForActiveState(pHandle, pHistogram, uBins, pOutLut, uLutLen, pOutBacklight);
    case ABA_STATE_DISABLING:
      return ProcessFOSSForDisablingState(pHandle, pOutLut, uLutLen, pOutBacklight);
    default:
      return ProcessFOSSForInactiveState(pHandle, pOutLut, uLutLen, pOutBacklight);
  }
}

/* =========================================================================
 * SVI Implementation (31 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType IntializeDefaultSVIParameters(SviInitialConfigType* pConfig) {
  if (!pConfig) return ABA_STATUS_BAD_PARAM;
  std::memset(pConfig, 0, sizeof(*pConfig));
  pConfig->uBrightnessStrength = 512U;
  pConfig->uContrastStrength = 512U;
  pConfig->uSensorFilterSpeed = ABA_FILTER_SPEED_MEDIUM;
  pConfig->uAmbientLightMin = 1000U;
  pConfig->uAmbientLightMax = 50000U;
  pConfig->uBacklightMinRatio = 768U;
  pConfig->uTemporalAlpha = 192U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SVIConfigParamRangeCheck(const SviInitialConfigType* pConfig) {
  if (!pConfig) return ABA_STATUS_BAD_PARAM;
  if (pConfig->uTemporalAlpha > kQ10One || pConfig->uAmbientLightMax < pConfig->uAmbientLightMin) {
    return ABA_STATUS_BAD_PARAM;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SviDynamicConfigUpdate(void* pHandle, const SviInitialConfigType* pConfig) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pConfig) return ABA_STATUS_BAD_PARAM;
  if (SVIConfigParamRangeCheck(pConfig) != ABA_STATUS_SUCCESS) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->svi_cfg = *pConfig;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType InitializeSVI(void* pHandle, const SviInitialConfigType* pConfig) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (pConfig && SVIConfigParamRangeCheck(pConfig) == ABA_STATUS_SUCCESS) {
    ctx->svi_cfg = *pConfig;
  } else {
    IntializeDefaultSVIParameters(&ctx->svi_cfg);
  }
  ctx->svi_state = ABA_STATE_INACTIVE;
  ctx->svi_backlight = ctx->orig_backlight;
  ctx->svi_converged = 1U;
  ctx->svi_lut = ctx->unity_lut;
  InitializeStatusInfo(&ctx->svi_info);
  ctx->svi_info.uFeatureMask = ABA_FEATURE_SVI;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SVIDeinit(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->svi_state = ABA_STATE_INACTIVE;
  ctx->active_features &= ~static_cast<uint32_t>(ABA_FEATURE_SVI);
  ctx->svi_lut = ctx->unity_lut;
  ctx->svi_backlight = ctx->orig_backlight;
  ctx->svi_converged = 1U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType ActivateSVI(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->svi_state = ABA_STATE_ACTIVE;
  ctx->active_features |= ABA_FEATURE_SVI;
  ctx->svi_converged = 0U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType DeactivateSVI(void* pHandle) {
  return DeactivateSVI2(pHandle, 0U);
}

ABA_EXPORT AbaStatusType DeactivateSVI2(void* pHandle, uint32_t bImmediate) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (bImmediate) {
    ctx->svi_state = ABA_STATE_INACTIVE;
    ctx->svi_lut = ctx->unity_lut;
    ctx->svi_backlight = ctx->orig_backlight;
    ctx->svi_converged = 1U;
    ctx->active_features &= ~static_cast<uint32_t>(ABA_FEATURE_SVI);
  } else {
    ctx->svi_state = ABA_STATE_DISABLING;
    ctx->svi_converged = 0U;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType DisableSVI(void* pHandle) {
  return DeactivateSVI2(pHandle, 1U);
}

ABA_EXPORT AbaStatusType SVIGetState(void* pHandle, AbaStateType* peState) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !peState) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *peState = ctx->svi_state;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType IsSVIConverged(void* pHandle, uint32_t* pbConverged) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pbConverged) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *pbConverged = ctx->svi_converged;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SetSviOriginalLevel(void* pHandle, uint32_t uLevel) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->orig_backlight = ClampU32(uLevel, 0U, ctx->max_backlight);
  if (ctx->svi_state == ABA_STATE_INACTIVE) {
    ctx->svi_backlight = ctx->orig_backlight;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SVISetAmbientLightLevel(void* pHandle, uint32_t uAmbientLevel) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->ambient_lux = uAmbientLevel;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SVISetFilterLevel(void* pHandle, uint32_t uFilterLevel) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->filter_level = uFilterLevel;
  ctx->svi_cfg.uSensorFilterSpeed = uFilterLevel;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType GetSviProcessingInfo(void* pHandle, AbaProcessInfoType* pInfo) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pInfo) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *pInfo = ctx->svi_info;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT uint32_t GetSviSwitchPoint(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return 0U;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  return ctx->svi_cfg.uAmbientLightMin;
}

ABA_EXPORT AbaStatusType GenerateProcessHistogramForSVI(const uint32_t* pInHist, uint32_t* pOutHist, uint32_t uBins) {
  return SVIHistogramMedianFiltered(pInHist, pOutHist, uBins);
}

ABA_EXPORT AbaStatusType SVIHistogramMedianFiltered(const uint32_t* pInHist, uint32_t* pOutHist, uint32_t uBins) {
  return MedianFilter(pInHist, pOutHist, uBins, 3U);
}

ABA_EXPORT AbaStatusType SviMedianFilter(const uint32_t* pIn, uint32_t* pOut, uint32_t uLen, uint32_t uWindow) {
  return MedianFilter(pIn, pOut, uLen, uWindow);
}

ABA_EXPORT AbaStatusType SVIFrameStatistics(const uint32_t* pHistogram, uint32_t uBins, AbaMedianStatType* pStats) {
  return GetMedianHistInfo(pHistogram, uBins, pStats);
}

ABA_EXPORT uint32_t SviGetTemporalVariousSpeedSize(uint32_t uFilterLevel, uint32_t uDeltaQ10) {
  return GetTemporalVariousSpeedSize(uFilterLevel, uDeltaQ10);
}

ABA_EXPORT AbaStatusType SVIHistogramAdpativeSegmentation(const uint32_t* pHistogram, uint32_t uBins,
                                                          AbaHistSegStateType* pSegState) {
  return HistCentroidMergeProcess(pHistogram, uBins, pSegState);
}

ABA_EXPORT AbaStatusType SVIScaleLutForRgbHistogram(const uint32_t* pInLut, uint32_t* pOutLut,
                                                    uint32_t uLen, uint32_t uWeightQ10, uint32_t uMaxVal) {
  return LutScale(pInLut, pOutLut, uLen, uWeightQ10, uMaxVal);
}

ABA_EXPORT AbaStatusType SVIBrightnessAdjustMedianMainFixPt(const uint32_t* pHistogram, uint32_t uBins,
                                                            uint32_t uAmbientLux, uint32_t* pBrightnessGainQ10) {
  if (!pHistogram || uBins == 0U || !pBrightnessGainQ10) return ABA_STATUS_BAD_PARAM;
  uint32_t median = GetMedianHistStatistic(pHistogram, uBins);
  uint32_t lux_factor = ClampU32(uAmbientLux / 100U, 0U, 512U);
  uint32_t dark_boost = (median < uBins / 2U) ? ((uBins / 2U - median) * 256U) / (uBins / 2U) : 0U;
  *pBrightnessGainQ10 = ClampU32(kQ10One + (lux_factor * (256U + dark_boost)) / 512U, kQ10One, 1792U);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SVIContrastAdjustMainFixPt(const uint32_t* pHistogram, uint32_t uBins,
                                                    uint32_t uContrastStrengthQ10,
                                                    uint32_t* pOutLut, uint32_t uLutLen, uint32_t uMaxVal) {
  return CalContrastMapLutFixPt(pHistogram, uBins, uContrastStrengthQ10, pOutLut, uLutLen, uMaxVal);
}

ABA_EXPORT AbaStatusType SVIBrightnessContrastProcessFixPt(const uint32_t* pHistogram, uint32_t uBins,
                                                           uint32_t uAmbientLux, uint32_t uBrightnessStrengthQ10,
                                                           uint32_t uContrastStrengthQ10,
                                                           uint32_t* pOutLut, uint32_t uLutLen, uint32_t uMaxVal) {
  if (!pHistogram || uBins == 0U || !pOutLut || uLutLen == 0U) return ABA_STATUS_BAD_PARAM;
  uint32_t bright_gain_q10 = kQ10One;
  SVIBrightnessAdjustMedianMainFixPt(pHistogram, uBins, uAmbientLux, &bright_gain_q10);
  uint32_t eff_gain = kQ10One + (((bright_gain_q10 - kQ10One) * uBrightnessStrengthQ10) / kQ10One);
  uint32_t eff_contrast = ContrastGainProcessBasedOnAmbientInput(uAmbientLux, uContrastStrengthQ10);
  SVIContrastAdjustMainFixPt(pHistogram, uBins, eff_contrast, pOutLut, uLutLen, uMaxVal);
  LutScale(pOutLut, pOutLut, uLutLen, eff_gain, uMaxVal);
  return RearrangeGammaCurveBasedOnTheContrastGird(pOutLut, uLutLen, 16U, uMaxVal);
}

ABA_EXPORT uint32_t SVICablProcessBacklight(uint32_t uOrigBacklight, uint32_t uCablRatioQ10,
                                            uint32_t uAmbientLux, uint32_t uMaxBacklight) {
  uint32_t base = static_cast<uint32_t>((static_cast<uint64_t>(uOrigBacklight) * uCablRatioQ10) / kQ10One);
  uint32_t lux_boost = ClampU32(uAmbientLux / 25U, 0U, uMaxBacklight / 4U);
  return ClampU32(base + lux_boost, 0U, uMaxBacklight);
}

ABA_EXPORT AbaStatusType ProcessSVIForInactiveState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                    uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->svi_backlight = ctx->orig_backlight;
  ctx->svi_converged = 1U;
  if (pOutLut && uLutLen > 0U) {
    WriteUnityLut(pOutLut, uLutLen, ctx->lut_max_val);
  }
  if (pOutBacklight) {
    *pOutBacklight = ctx->orig_backlight;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType ProcessSVIForDisablingState(void* pHandle, uint32_t* pOutLut, uint32_t uLutLen,
                                                     uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  AbaStatusType st = StepTowardUnityLocked(
      ctx->svi_lut, ctx->unity_lut, ctx->svi_backlight, ctx->orig_backlight,
      ctx->svi_cfg.uTemporalAlpha, ctx->lut_max_val,
      pOutLut, uLutLen, pOutBacklight, ctx->svi_state, ctx->svi_converged);
  if (ctx->svi_state == ABA_STATE_INACTIVE) {
    ctx->active_features &= ~static_cast<uint32_t>(ABA_FEATURE_SVI);
  }
  return st;
}

ABA_EXPORT AbaStatusType ProcessSVIForActiveState(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                                  uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pHistogram || uBins == 0U) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  std::vector<uint32_t> filt_hist(uBins, 0U);
  GenerateProcessHistogramForSVI(pHistogram, filt_hist.data(), uBins);

  std::vector<uint32_t> target_lut(ctx->lut_len, 0U);
  if (ctx->ambient_lux >= ctx->svi_cfg.uAmbientLightMin) {
    SVIBrightnessContrastProcessFixPt(filt_hist.data(), uBins, ctx->ambient_lux,
                                      ctx->svi_cfg.uBrightnessStrength,
                                      ctx->svi_cfg.uContrastStrength,
                                      target_lut.data(), ctx->lut_len, ctx->lut_max_val);
  } else {
    target_lut = ctx->unity_lut;
  }

  uint32_t alpha_q10 = SviGetTemporalVariousSpeedSize(ctx->filter_level, 256U);
  NeonLerpLutU32(target_lut.data(), ctx->svi_lut.data(), ctx->svi_lut.data(),
                 ctx->lut_len, alpha_q10, ctx->lut_max_val);

  uint32_t target_bl = SVICablProcessBacklight(ctx->orig_backlight, kQ10One,
                                               ctx->ambient_lux, ctx->max_backlight);
  ctx->svi_backlight = SmoothBacklightStep(ctx->svi_backlight, target_bl, alpha_q10);

  uint32_t lut_delta = NeonMaxAbsDiffU32(target_lut.data(), ctx->svi_lut.data(), ctx->lut_len);
  ctx->svi_converged = (lut_delta <= 2U && ctx->svi_backlight == target_bl) ? 1U : 0U;

  ctx->svi_info.uFeatureMask = ABA_FEATURE_SVI;
  ctx->svi_info.uState = ctx->svi_state;
  ctx->svi_info.uOriginalBacklight = ctx->orig_backlight;
  ctx->svi_info.uOutputBacklight = ctx->svi_backlight;
  ctx->svi_info.uBacklightScaleRatio = kQ10One;
  ctx->svi_info.uAmbientLightLevel = ctx->ambient_lux;
  ctx->svi_info.bConverged = ctx->svi_converged;
  ctx->svi_info.uLutDelta = lut_delta;
  ctx->svi_info.uFrameCount++;

  if (pOutLut && uLutLen > 0U) {
    MapLUT(ctx->svi_lut.data(), ctx->lut_len, pOutLut, uLutLen, ctx->lut_max_val);
  }
  if (pOutBacklight) {
    *pOutBacklight = ctx->svi_backlight;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType SVIProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uBins,
                                    uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight) {
  AbaStateType state = ABA_STATE_INACTIVE;
  if (SVIGetState(pHandle, &state) != ABA_STATUS_SUCCESS) {
    return ABA_STATUS_BAD_PARAM;
  }
  switch (state) {
    case ABA_STATE_ACTIVE:
      return ProcessSVIForActiveState(pHandle, pHistogram, uBins, pOutLut, uLutLen, pOutBacklight);
    case ABA_STATE_DISABLING:
      return ProcessSVIForDisablingState(pHandle, pOutLut, uLutLen, pOutBacklight);
    default:
      return ProcessSVIForInactiveState(pHandle, pOutLut, uLutLen, pOutBacklight);
  }
}

/* =========================================================================
 * ABA Top-Level Orchestration API (40 symbols)
 * ========================================================================= */

ABA_EXPORT AbaStatusType AbaCreateSession(void** ppHandle) {
  if (!ppHandle) return ABA_STATUS_BAD_PARAM;
  auto* ctx = new (std::nothrow) AbaSessionContext();
  if (!ctx) return ABA_STATUS_NO_MEMORY;
  *ppHandle = ctx;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaInit(AbaConfigInfoType* pConfigInfo, void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  if (!pConfigInfo) {
    InitializeCabl(pHandle, nullptr);
    InitializeFOSS(pHandle, nullptr);
    InitializeSVI(pHandle, nullptr);
    return ABA_STATUS_SUCCESS;
  }
  if (pConfigInfo->eFeature & ABA_FEATURE_CABL) {
    const auto* cfg = (pConfigInfo->uConfigSize >= sizeof(CablInitialConfigType))
                          ? static_cast<const CablInitialConfigType*>(pConfigInfo->pConfigParameters)
                          : nullptr;
    InitializeCabl(pHandle, cfg);
  }
  if (pConfigInfo->eFeature & ABA_FEATURE_FOSS) {
    const auto* cfg = (pConfigInfo->uConfigSize >= sizeof(FossInitialConfigType))
                          ? static_cast<const FossInitialConfigType*>(pConfigInfo->pConfigParameters)
                          : nullptr;
    InitializeFOSS(pHandle, cfg);
  }
  if (pConfigInfo->eFeature & ABA_FEATURE_SVI) {
    const auto* cfg = (pConfigInfo->uConfigSize >= sizeof(SviInitialConfigType))
                          ? static_cast<const SviInitialConfigType*>(pConfigInfo->pConfigParameters)
                          : nullptr;
    InitializeSVI(pHandle, cfg);
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaDeinit(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  ctx->magic = 0U;
  delete ctx;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaActivate(void* pHandle, uint32_t eFeature) {
  if (!ToCtx(pHandle)) return ABA_STATUS_BAD_PARAM;
  if (eFeature & ABA_FEATURE_CABL) ActivateCABL(pHandle);
  if (eFeature & ABA_FEATURE_FOSS) ActivateFOSS(pHandle);
  if (eFeature & ABA_FEATURE_SVI) ActivateSVI(pHandle);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaDeactivate(void* pHandle, uint32_t eFeature) {
  return AbaDeactivate2(pHandle, eFeature, 0U);
}

ABA_EXPORT AbaStatusType AbaDeactivate2(void* pHandle, uint32_t eFeature, uint32_t bImmediate) {
  if (!ToCtx(pHandle)) return ABA_STATUS_BAD_PARAM;
  if (eFeature & ABA_FEATURE_CABL) DeactivateCABL2(pHandle, bImmediate);
  if (eFeature & ABA_FEATURE_FOSS) DeactivateFOSS2(pHandle, bImmediate);
  if (eFeature & ABA_FEATURE_SVI) DeactivateSVI2(pHandle, bImmediate);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaDisable(void* pHandle, uint32_t eFeature) {
  return AbaDeactivate2(pHandle, eFeature, 1U);
}

ABA_EXPORT AbaStatusType AbaSuspend(void* pHandle, uint32_t eFeature) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (eFeature & ABA_FEATURE_CABL) ctx->cabl_state = ABA_STATE_SUSPENDED;
  if (eFeature & ABA_FEATURE_FOSS) ctx->foss_state = ABA_STATE_SUSPENDED;
  if (eFeature & ABA_FEATURE_SVI) ctx->svi_state = ABA_STATE_SUSPENDED;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaProcessRunningFeatures(void* pHandle, const uint32_t* pHistogram,
                                                   uint32_t uHistLen, uint32_t* pOutLut,
                                                   uint32_t uLutLen, uint32_t* pOutBacklight) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;

  uint32_t llen = (uLutLen > 0U) ? uLutLen : ctx->lut_len;
  std::vector<uint32_t> accum_lut(llen, 0U);
  std::vector<uint32_t> feat_lut(llen, 0U);
  WriteUnityLut(accum_lut.data(), llen, ctx->lut_max_val);

  uint32_t final_bl = ctx->orig_backlight;
  bool any_active = false;

  AbaStateType st = ABA_STATE_INACTIVE;
  if (GetCABLState(pHandle, &st) == ABA_STATUS_SUCCESS &&
      (st == ABA_STATE_ACTIVE || st == ABA_STATE_DISABLING)) {
    uint32_t bl = final_bl;
    CablProcess(pHandle, pHistogram, uHistLen, feat_lut.data(), llen, &bl);
    CombineAbaLuts(accum_lut.data(), feat_lut.data(), accum_lut.data(), llen, ctx->lut_max_val);
    final_bl = bl;
    any_active = true;
  }
  if (FOSSGetState(pHandle, &st) == ABA_STATUS_SUCCESS &&
      (st == ABA_STATE_ACTIVE || st == ABA_STATE_DISABLING)) {
    uint32_t bl = final_bl;
    FOSSProcess(pHandle, pHistogram, uHistLen, feat_lut.data(), llen, &bl);
    CombineAbaLuts(accum_lut.data(), feat_lut.data(), accum_lut.data(), llen, ctx->lut_max_val);
    any_active = true;
  }
  if (SVIGetState(pHandle, &st) == ABA_STATUS_SUCCESS &&
      (st == ABA_STATE_ACTIVE || st == ABA_STATE_DISABLING)) {
    uint32_t bl = final_bl;
    SVIProcess(pHandle, pHistogram, uHistLen, feat_lut.data(), llen, &bl);
    CombineAbaLuts(accum_lut.data(), feat_lut.data(), accum_lut.data(), llen, ctx->lut_max_val);
    if (bl > final_bl) final_bl = bl;
    any_active = true;
  }

  {
    std::lock_guard<std::mutex> lock(ctx->mtx);
    ctx->out_backlight = final_bl;
    if (any_active && pHistogram && uHistLen > 0U) {
      AbaMedianStatType ms{};
      GetMedianHistInfo(pHistogram, uHistLen, &ms);
      ctx->last_median_bin = ms.uMedianBin;
      ctx->last_centroid = ms.uMeanBin;
    }
    ctx->frame_count++;
  }

  if (pOutLut && uLutLen > 0U) {
    std::memcpy(pOutLut, accum_lut.data(), sizeof(uint32_t) * uLutLen);
  }
  if (pOutBacklight) {
    *pOutBacklight = final_bl;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaProcess(void* pHandle, const uint32_t* pHistogram, uint32_t uHistLen,
                                    uint32_t* pOutLut, uint32_t uLutLen, uint32_t* pOutBacklight) {
  return AbaProcessRunningFeatures(pHandle, pHistogram, uHistLen, pOutLut, uLutLen, pOutBacklight);
}

ABA_EXPORT AbaStatusType AbaDeferredProcess(void* pHandle, const uint32_t* pHistogram,
                                            uint32_t uHistLen, uint32_t* pOutLut, uint32_t uLutLen) {
  uint32_t bl = 0U;
  return AbaProcessRunningFeatures(pHandle, pHistogram, uHistLen, pOutLut, uLutLen, &bl);
}

ABA_EXPORT AbaStatusType AbaGetState(void* pHandle, uint32_t eFeature, AbaStateType* peState) {
  if (!peState) return ABA_STATUS_BAD_PARAM;
  if (eFeature == ABA_FEATURE_CABL) return GetCABLState(pHandle, peState);
  if (eFeature == ABA_FEATURE_FOSS) return FOSSGetState(pHandle, peState);
  if (eFeature == ABA_FEATURE_SVI) return SVIGetState(pHandle, peState);
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *peState = (ctx->active_features != ABA_FEATURE_NONE) ? ABA_STATE_ACTIVE : ABA_STATE_INACTIVE;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaGetVersion(AbaVersionType* pVersion) {
  if (!pVersion) return ABA_STATUS_BAD_PARAM;
  pVersion->uMajor = kVersionMajor;
  pVersion->uMinor = kVersionMinor;
  pVersion->uPatch = kVersionPatch;
  pVersion->uBuild = kVersionBuild;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaGetDefaultParams(AbaConfigInfoType* pConfigInfo) {
  if (!pConfigInfo || !pConfigInfo->pConfigParameters) return ABA_STATUS_BAD_PARAM;
  if (pConfigInfo->eFeature == ABA_FEATURE_CABL && pConfigInfo->uConfigSize >= sizeof(CablInitialConfigType)) {
    return IntializeDefaultCablParameters(static_cast<CablInitialConfigType*>(pConfigInfo->pConfigParameters));
  }
  if (pConfigInfo->eFeature == ABA_FEATURE_FOSS && pConfigInfo->uConfigSize >= sizeof(FossInitialConfigType)) {
    return InitializeDefaultFOSSParameters(static_cast<FossInitialConfigType*>(pConfigInfo->pConfigParameters));
  }
  if (pConfigInfo->eFeature == ABA_FEATURE_SVI && pConfigInfo->uConfigSize >= sizeof(SviInitialConfigType)) {
    return IntializeDefaultSVIParameters(static_cast<SviInitialConfigType*>(pConfigInfo->pConfigParameters));
  }
  return ABA_STATUS_BAD_PARAM;
}

ABA_EXPORT AbaStatusType AbaGetProcessInfo(void* pHandle, uint32_t eFeature, AbaProcessInfoType* pInfo) {
  if (eFeature == ABA_FEATURE_CABL) return GetCablProcessingInfo(pHandle, pInfo);
  if (eFeature == ABA_FEATURE_FOSS) return GetFossProcessingInfo(pHandle, pInfo);
  if (eFeature == ABA_FEATURE_SVI) return GetSviProcessingInfo(pHandle, pInfo);
  return GetCablProcessingInfo(pHandle, pInfo);
}

ABA_EXPORT AbaStatusType AbaGetDebugInfo(void* pHandle, AbaDebugInfoType* pDebugInfo) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx || !pDebugInfo) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  std::memset(pDebugInfo, 0, sizeof(*pDebugInfo));
  pDebugInfo->uVersionMajor = kVersionMajor;
  pDebugInfo->uVersionMinor = kVersionMinor;
  pDebugInfo->uActiveFeatures = ctx->active_features;
  pDebugInfo->uCablState = ctx->cabl_state;
  pDebugInfo->uFossState = ctx->foss_state;
  pDebugInfo->uSviState = ctx->svi_state;
  pDebugInfo->uHistAbsDelta = ctx->last_hist_delta;
  pDebugInfo->uGradientScore = ctx->last_gradient_score;
  pDebugInfo->uCentroidMean = ctx->last_centroid;
  pDebugInfo->uMedianBin = ctx->last_median_bin;
  pDebugInfo->uLastBacklightIn = ctx->orig_backlight;
  pDebugInfo->uLastBacklightOut = ctx->out_backlight;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaIsConverged(void* pHandle, uint32_t eFeature, uint32_t* pbConverged) {
  if (!pbConverged) return ABA_STATUS_BAD_PARAM;
  if (eFeature == ABA_FEATURE_CABL) return IsCABLConverged(pHandle, pbConverged);
  if (eFeature == ABA_FEATURE_FOSS) return IsFOSSConverged(pHandle, pbConverged);
  if (eFeature == ABA_FEATURE_SVI) return IsSVIConverged(pHandle, pbConverged);
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  *pbConverged = (ctx->cabl_converged && ctx->foss_converged && ctx->svi_converged) ? 1U : 0U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaSetOriginalBacklightLevel(void* pHandle, uint32_t uBacklightLevel) {
  SetCablOriginalLevel(pHandle, uBacklightLevel);
  SetFOSSOriginalLevel(pHandle, uBacklightLevel);
  return SetSviOriginalLevel(pHandle, uBacklightLevel);
}

ABA_EXPORT AbaStatusType AbaSetQualityLevel(void* pHandle, uint32_t uQualityLevel) {
  return SetCablQualityLevel(pHandle, uQualityLevel);
}

ABA_EXPORT AbaStatusType AbaSetAmbientLightLevel(void* pHandle, uint32_t uAmbientLightLevel) {
  CABLSetAmbientLightLevel(pHandle, uAmbientLightLevel);
  FOSSSetAmbientLightLevel(pHandle, uAmbientLightLevel);
  return SVISetAmbientLightLevel(pHandle, uAmbientLightLevel);
}

ABA_EXPORT AbaStatusType AbaSetAmbientLightThreshold(void* pHandle, uint32_t uThreshold) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->ambient_threshold = uThreshold;
  ctx->cabl_cfg.uAmbientLightThreshold = uThreshold;
  ctx->foss_cfg.uAmbientLightThreshold = uThreshold;
  ctx->svi_cfg.uAmbientLightMin = uThreshold;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaSetFilterLevel(void* pHandle, uint32_t uFilterLevel) {
  return SVISetFilterLevel(pHandle, uFilterLevel);
}

ABA_EXPORT AbaStatusType AbaDynamicConfigValidate(const AbaConfigInfoType* pConfigInfo) {
  if (!pConfigInfo || !pConfigInfo->pConfigParameters) return ABA_STATUS_BAD_PARAM;
  if (pConfigInfo->eFeature == ABA_FEATURE_FOSS && pConfigInfo->uConfigSize >= sizeof(FossInitialConfigType)) {
    return FossDynamicConfigValidate(static_cast<const FossInitialConfigType*>(pConfigInfo->pConfigParameters));
  }
  if (pConfigInfo->eFeature == ABA_FEATURE_SVI && pConfigInfo->uConfigSize >= sizeof(SviInitialConfigType)) {
    return SVIConfigParamRangeCheck(static_cast<const SviInitialConfigType*>(pConfigInfo->pConfigParameters));
  }
  if (pConfigInfo->eFeature == ABA_FEATURE_CABL && pConfigInfo->uConfigSize >= sizeof(CablInitialConfigType)) {
    return ABA_STATUS_SUCCESS;
  }
  return ABA_STATUS_BAD_PARAM;
}

ABA_EXPORT AbaStatusType AbaDynamicConfigUpdate(void* pHandle, const AbaConfigInfoType* pConfigInfo) {
  if (AbaDynamicConfigValidate(pConfigInfo) != ABA_STATUS_SUCCESS) return ABA_STATUS_BAD_PARAM;
  if (pConfigInfo->eFeature == ABA_FEATURE_FOSS) {
    return FossDynamicConfigUpdate(pHandle, static_cast<const FossInitialConfigType*>(pConfigInfo->pConfigParameters));
  }
  if (pConfigInfo->eFeature == ABA_FEATURE_SVI) {
    return SviDynamicConfigUpdate(pHandle, static_cast<const SviInitialConfigType*>(pConfigInfo->pConfigParameters));
  }
  if (pConfigInfo->eFeature == ABA_FEATURE_CABL) {
    AbaSessionContext* ctx = ToCtx(pHandle);
    if (!ctx) return ABA_STATUS_BAD_PARAM;
    std::lock_guard<std::mutex> lock(ctx->mtx);
    ctx->cabl_cfg = *static_cast<const CablInitialConfigType*>(pConfigInfo->pConfigParameters);
    return ABA_STATUS_SUCCESS;
  }
  return ABA_STATUS_BAD_PARAM;
}

ABA_EXPORT AbaStatusType AbaAllocateTables(void* pHandle, uint32_t uHistBins, uint32_t uLutLen) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->AllocateBuffersLocked(uHistBins, uLutLen);
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaFreeTables(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->prev_hist.clear();
  ctx->work_hist.clear();
  ctx->cabl_lut.clear();
  ctx->foss_lut.clear();
  ctx->svi_lut.clear();
  ctx->combined_lut.clear();
  ctx->unity_lut.clear();
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaInitForCabl(void* pHandle, const CablInitialConfigType* pConfig) {
  return InitializeCabl(pHandle, pConfig);
}

ABA_EXPORT AbaStatusType AbaInitForFoss(void* pHandle, const FossInitialConfigType* pConfig) {
  return InitializeFOSS(pHandle, pConfig);
}

ABA_EXPORT AbaStatusType AbaInitForSVI(void* pHandle, const SviInitialConfigType* pConfig) {
  return InitializeSVI(pHandle, pConfig);
}

ABA_EXPORT AbaStatusType AbaInitStateTransition(void* pHandle, uint32_t eFeature, AbaStateType eTargetState) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (eFeature & ABA_FEATURE_CABL) ctx->cabl_state = eTargetState;
  if (eFeature & ABA_FEATURE_FOSS) ctx->foss_state = eTargetState;
  if (eFeature & ABA_FEATURE_SVI) ctx->svi_state = eTargetState;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaInitTransitionContextForCabl(void* pHandle) {
  return InitCablContext(pHandle);
}

ABA_EXPORT AbaStatusType AbaInitTransitionContextForFoss(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->foss_lut = ctx->unity_lut;
  ctx->foss_converged = 1U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaInitTransitionContextForSvi(void* pHandle) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  ctx->svi_lut = ctx->unity_lut;
  ctx->svi_converged = 1U;
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT AbaStatusType AbaUpdateTransitionPendingSwitch(void* pHandle, uint32_t eFeature, uint32_t bPending) {
  AbaSessionContext* ctx = ToCtx(pHandle);
  if (!ctx) return ABA_STATUS_BAD_PARAM;
  std::lock_guard<std::mutex> lock(ctx->mtx);
  if (bPending) {
    ctx->pending_switch_mask |= eFeature;
  } else {
    ctx->pending_switch_mask &= ~eFeature;
  }
  return ABA_STATUS_SUCCESS;
}

ABA_EXPORT void AbaLogIntList(const char* pTag, const uint32_t* pList, uint32_t uLen) {
  LogHistOrLUT(pTag, pList, uLen);
}

ABA_EXPORT AbaStatusType AbaLutScale(const uint32_t* pInLut, uint32_t* pOutLut, uint32_t uLen,
                                     uint32_t uScaleQ10, uint32_t uMaxVal) {
  return LutScale(pInLut, pOutLut, uLen, uScaleQ10, uMaxVal);
}

ABA_EXPORT AbaStatusType AbaMapLut(const uint32_t* pInLut, uint32_t uInLen,
                                   uint32_t* pOutLut, uint32_t uOutLen, uint32_t uMaxVal) {
  return MapLUT(pInLut, uInLen, pOutLut, uOutLen, uMaxVal);
}

ABA_EXPORT AbaStatusType AbaMapLUT(const uint32_t* pInLut, uint32_t uInLen,
                                   uint32_t* pOutLut, uint32_t uOutLen, uint32_t uMaxVal) {
  return MapLUT(pInLut, uInLen, pOutLut, uOutLen, uMaxVal);
}

ABA_EXPORT AbaStatusType AbaPreprocessHistogram(const uint32_t* pInHist, uint32_t* pOutHist,
                                                uint32_t uBins, uint32_t uScaleFactor) {
  return PreprocessHistogram(pInHist, pOutHist, uBins, uScaleFactor);
}

ABA_EXPORT AbaStatusType AbaScaleHistogram(const uint32_t* pInHist, uint32_t* pOutHist,
                                           uint32_t uBins, uint32_t uTargetSum) {
  return SceneChangeScaleHistogram(pInHist, pOutHist, uBins, uTargetSum);
}

}  /* extern "C" */
