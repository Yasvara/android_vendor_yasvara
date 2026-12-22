// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Clean-room C++ implementation of libqdcm-algo.so (AArch64 LP64).
// Handwritten AArch64 NEON (<arm_neon.h>) hot-paths with scalar fallback.
// STRICTLY NO SVE / SVE2. Zero exceptions (-fno-exceptions).

#include "qdcm_algo.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#if defined(__ANDROID__)
#include <android/log.h>
#include <cutils/properties.h>
#define QDCM_LOGE(fmt, ...) __android_log_print(ANDROID_LOG_ERROR, "QDCM-ALGO", fmt, ##__VA_ARGS__)
#define QDCM_LOGW(fmt, ...) __android_log_print(ANDROID_LOG_WARN, "QDCM-ALGO", fmt, ##__VA_ARGS__)
#define QDCM_LOGD(fmt, ...) __android_log_print(ANDROID_LOG_DEBUG, "QDCM-ALGO", fmt, ##__VA_ARGS__)
#else
#define QDCM_LOGE(fmt, ...) ((void)0)
#define QDCM_LOGW(fmt, ...) ((void)0)
#define QDCM_LOGD(fmt, ...) ((void)0)
#endif

namespace {

constexpr uint32_t kMaxLutBitWidth = 16U;
constexpr uint32_t kMinLutBitWidth = 8U;
constexpr uint32_t kMaxLutEntries = 17U * 17U * 17U;  // 4913
constexpr size_t kPccCoeffCount = 34U;
constexpr size_t kPccMatrixCount = 9U;
constexpr uint32_t kPropVersion = 0x01U;
constexpr uint32_t kPropLogLevel = 0x02U;
constexpr uint32_t kPropDimmingFactor = 0x03U;
constexpr uint32_t kQdcmAlgoVersionMajor = 2U;

inline double GuardFiniteF64(double v, double fallback) {
    return std::isfinite(v) ? v : fallback;
}

inline float GuardFiniteF32(float v, float fallback) {
    return std::isfinite(v) ? v : fallback;
}

inline double ClampFiniteF64(double v, double lo, double hi, double fallback) {
    if (!std::isfinite(v)) {
        return fallback;
    }
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

inline float ClampFiniteF32(float v, float lo, float hi, float fallback) {
    if (!std::isfinite(v)) {
        return fallback;
    }
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

inline uint16_t MaxValueForBitWidth(uint32_t bit_width) {
    const uint32_t clamped = std::clamp(bit_width, kMinLutBitWidth, kMaxLutBitWidth);
    if (clamped >= 16U) {
        return static_cast<uint16_t>(0xFFFFU);
    }
    return static_cast<uint16_t>((1U << clamped) - 1U);
}

inline bool ValidateLut(const lut3d_info* lut) {
    if (lut == nullptr || lut->r == nullptr || lut->g == nullptr || lut->b == nullptr) {
        return false;
    }
    if (lut->num_entries == 0U || lut->num_entries > kMaxLutEntries) {
        return false;
    }
    return lut->bit_width >= kMinLutBitWidth && lut->bit_width <= kMaxLutBitWidth;
}

inline uint32_t ReadStcLogLevel() {
#if defined(__ANDROID__)
    char value[PROPERTY_VALUE_MAX] = {};
    if (property_get("vendor.display.stcloglevel", value, "0") > 0) {
        const long parsed = std::strtol(value, nullptr, 10);
        if (parsed >= 0L && parsed <= 16L) {
            return static_cast<uint32_t>(parsed);
        }
    }
#endif
    return 0U;
}

// =============================================================================
// Handwritten AArch64 NEON Kernels (+ scalar fallback). STRICTLY NO SVE/SVE2.
// =============================================================================

#if defined(__aarch64__)

inline float64x2_t GuardFiniteF64x2(float64x2_t v, float64x2_t fallback) {
    const float64x2_t inf = vdupq_n_f64(std::numeric_limits<double>::infinity());
    const uint64x2_t is_finite = vcltq_f64(vabsq_f64(v), inf);
    return vbslq_f64(is_finite, v, fallback);
}

inline float32x4_t GuardFiniteF32x4(float32x4_t v, float32x4_t fallback) {
    const float32x4_t inf = vdupq_n_f32(std::numeric_limits<float>::infinity());
    const uint32x4_t is_finite = vcltq_f32(vabsq_f32(v), inf);
    return vbslq_f32(is_finite, v, fallback);
}

inline float32x4_t ClampFiniteF32x4(float32x4_t v, float32x4_t lo, float32x4_t hi,
                                    float32x4_t fallback) {
    const float32x4_t safe = GuardFiniteF32x4(v, fallback);
    return vminq_f32(vmaxq_f32(safe, lo), hi);
}

void PccMatMul3x3F64(const double a[kPccMatrixCount],
                     const double b[kPccMatrixCount],
                     double out[kPccMatrixCount]) {
    const float64x2_t b0_01 = GuardFiniteF64x2(vld1q_f64(&b[0]), vdupq_n_f64(0.0));
    const float64x2_t b1_01 = GuardFiniteF64x2(vld1q_f64(&b[3]), vdupq_n_f64(0.0));
    const float64x2_t b2_01 = GuardFiniteF64x2(vld1q_f64(&b[6]), vdupq_n_f64(0.0));

    const double b0_2 = GuardFiniteF64(b[2], 0.0);
    const double b1_2 = GuardFiniteF64(b[5], 0.0);
    const double b2_2 = GuardFiniteF64(b[8], 0.0);

    const float64x2_t zero = vdupq_n_f64(0.0);

    for (size_t r = 0U; r < 3U; ++r) {
        const double a0 = GuardFiniteF64(a[r * 3U + 0U], (r == 0U) ? 1.0 : 0.0);
        const double a1 = GuardFiniteF64(a[r * 3U + 1U], (r == 1U) ? 1.0 : 0.0);
        const double a2 = GuardFiniteF64(a[r * 3U + 2U], (r == 2U) ? 1.0 : 0.0);

        float64x2_t acc01 = vmulq_f64(vdupq_n_f64(a0), b0_01);
        acc01 = vfmaq_f64(acc01, vdupq_n_f64(a1), b1_01);
        acc01 = vfmaq_f64(acc01, vdupq_n_f64(a2), b2_01);
        acc01 = GuardFiniteF64x2(acc01, zero);
        vst1q_f64(&out[r * 3U], acc01);

        const double acc2 = a0 * b0_2 + a1 * b1_2 + a2 * b2_2;
        out[r * 3U + 2U] = GuardFiniteF64(acc2, 0.0);
    }
}

void PccAttenuateF64(const double in[kPccCoeffCount], double attenuation,
                     double out[kPccCoeffCount]) {
    const double alpha = ClampFiniteF64(attenuation, 0.0, 1.0, 1.0);
    const float64x2_t v_alpha = vdupq_n_f64(alpha);
    const float64x2_t v_one_minus = vdupq_n_f64(1.0 - alpha);
    const float64x2_t zero = vdupq_n_f64(0.0);

    static const double kIdentity[kPccCoeffCount] = {
        1.0, 0.0, 0.0,
        0.0, 1.0, 0.0,
        0.0, 0.0, 1.0,
        0.0, 0.0, 0.0,
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
    };

    for (size_t i = 0U; i < kPccCoeffCount; i += 2U) {
        const float64x2_t v_id = vld1q_f64(&kIdentity[i]);
        const float64x2_t v_in = GuardFiniteF64x2(vld1q_f64(&in[i]), v_id);
        float64x2_t v_out = vfmaq_f64(vmulq_f64(v_id, v_one_minus), v_in, v_alpha);
        v_out = GuardFiniteF64x2(v_out, zero);
        vst1q_f64(&out[i], v_out);
    }
}

void PccWeightedAccumF64(const double src[kPccCoeffCount], double weight,
                         double dst[kPccCoeffCount]) {
    const double safe_w = GuardFiniteF64(weight, 0.0);
    const float64x2_t v_w = vdupq_n_f64(safe_w);
    const float64x2_t zero = vdupq_n_f64(0.0);

    for (size_t i = 0U; i < kPccCoeffCount; i += 2U) {
        const float64x2_t v_src = GuardFiniteF64x2(vld1q_f64(&src[i]), zero);
        const float64x2_t v_dst = GuardFiniteF64x2(vld1q_f64(&dst[i]), zero);
        const float64x2_t res = GuardFiniteF64x2(vfmaq_f64(v_dst, v_src, v_w), zero);
        vst1q_f64(&dst[i], res);
    }
}

[[maybe_unused]] void PccApply3x3BatchF32(const float m[kPccMatrixCount],
                                          const float* r_in, const float* g_in, const float* b_in,
                                          float* r_out, float* g_out, float* b_out,
                                          size_t count) {
    const float32x4_t m00 = vdupq_n_f32(GuardFiniteF32(m[0], 1.0f));
    const float32x4_t m01 = vdupq_n_f32(GuardFiniteF32(m[1], 0.0f));
    const float32x4_t m02 = vdupq_n_f32(GuardFiniteF32(m[2], 0.0f));
    const float32x4_t m10 = vdupq_n_f32(GuardFiniteF32(m[3], 0.0f));
    const float32x4_t m11 = vdupq_n_f32(GuardFiniteF32(m[4], 1.0f));
    const float32x4_t m12 = vdupq_n_f32(GuardFiniteF32(m[5], 0.0f));
    const float32x4_t m20 = vdupq_n_f32(GuardFiniteF32(m[6], 0.0f));
    const float32x4_t m21 = vdupq_n_f32(GuardFiniteF32(m[7], 0.0f));
    const float32x4_t m22 = vdupq_n_f32(GuardFiniteF32(m[8], 1.0f));
    const float32x4_t zero = vdupq_n_f32(0.0f);
    const float32x4_t one = vdupq_n_f32(1.0f);

    size_t i = 0U;
    for (; i + 4U <= count; i += 4U) {
        const float32x4_t r = ClampFiniteF32x4(vld1q_f32(&r_in[i]), zero, one, zero);
        const float32x4_t g = ClampFiniteF32x4(vld1q_f32(&g_in[i]), zero, one, zero);
        const float32x4_t b = ClampFiniteF32x4(vld1q_f32(&b_in[i]), zero, one, zero);

        float32x4_t ro = vfmaq_f32(vfmaq_f32(vmulq_f32(m00, r), m01, g), m02, b);
        float32x4_t go = vfmaq_f32(vfmaq_f32(vmulq_f32(m10, r), m11, g), m12, b);
        float32x4_t bo = vfmaq_f32(vfmaq_f32(vmulq_f32(m20, r), m21, g), m22, b);

        vst1q_f32(&r_out[i], ClampFiniteF32x4(ro, zero, one, zero));
        vst1q_f32(&g_out[i], ClampFiniteF32x4(go, zero, one, zero));
        vst1q_f32(&b_out[i], ClampFiniteF32x4(bo, zero, one, zero));
    }
    for (; i < count; ++i) {
        const float r = ClampFiniteF32(r_in[i], 0.0f, 1.0f, 0.0f);
        const float g = ClampFiniteF32(g_in[i], 0.0f, 1.0f, 0.0f);
        const float b = ClampFiniteF32(b_in[i], 0.0f, 1.0f, 0.0f);
        r_out[i] = ClampFiniteF32(m[0] * r + m[1] * g + m[2] * b, 0.0f, 1.0f, 0.0f);
        g_out[i] = ClampFiniteF32(m[3] * r + m[4] * g + m[5] * b, 0.0f, 1.0f, 0.0f);
        b_out[i] = ClampFiniteF32(m[6] * r + m[7] * g + m[8] * b, 0.0f, 1.0f, 0.0f);
    }
}

void LutInterpolateChannel(const uint16_t* a, const uint16_t* b, uint16_t* out,
                           size_t count, float t, uint16_t max_val) {
    const float safe_t = ClampFiniteF32(t, 0.0f, 1.0f, 0.0f);
    const float max_f = static_cast<float>(max_val);
    const float32x4_t v_t = vdupq_n_f32(safe_t);
    const float32x4_t v_zero = vdupq_n_f32(0.0f);
    const float32x4_t v_max = vdupq_n_f32(max_f);

    size_t i = 0U;
    for (; i + 4U <= count; i += 4U) {
        const uint16x4_t ua = vld1_u16(&a[i]);
        const uint16x4_t ub = vld1_u16(&b[i]);
        const float32x4_t fa = vcvtq_f32_u32(vmovl_u16(ua));
        const float32x4_t fb = vcvtq_f32_u32(vmovl_u16(ub));

        const float32x4_t diff = vsubq_f32(fb, fa);
        const float32x4_t lerp = vfmaq_f32(fa, diff, v_t);
        const float32x4_t clamped = ClampFiniteF32x4(lerp, v_zero, v_max, v_zero);
        const uint32x4_t rounded = vcvtnq_u32_f32(clamped);
        vst1_u16(&out[i], vqmovn_u32(rounded));
    }
    for (; i < count; ++i) {
        const float fa = static_cast<float>(a[i]);
        const float fb = static_cast<float>(b[i]);
        const float val = ClampFiniteF32(fa + (fb - fa) * safe_t, 0.0f, max_f, 0.0f);
        out[i] = static_cast<uint16_t>(std::lrintf(val));
    }
}

float EvalBrightnessDimmingCurveF32(float x) {
    const float32x4_t v_zero = vdupq_n_f32(0.0f);
    const float32x4_t v_one = vdupq_n_f32(1.0f);
    const float32x4_t v_x = ClampFiniteF32x4(vdupq_n_f32(x), v_zero, v_one, v_zero);
    const float32x4_t x2 = vmulq_f32(v_x, v_x);
    const float32x4_t term = vfmsq_f32(vdupq_n_f32(3.0f), vdupq_n_f32(2.0f), v_x);
    const float32x4_t y = ClampFiniteF32x4(vmulq_f32(x2, term), v_zero, v_one, v_zero);
    return vgetq_lane_f32(y, 0);
}

#else

void PccMatMul3x3F64(const double a[kPccMatrixCount],
                     const double b[kPccMatrixCount],
                     double out[kPccMatrixCount]) {
    for (size_t r = 0U; r < 3U; ++r) {
        const double a0 = GuardFiniteF64(a[r * 3U + 0U], (r == 0U) ? 1.0 : 0.0);
        const double a1 = GuardFiniteF64(a[r * 3U + 1U], (r == 1U) ? 1.0 : 0.0);
        const double a2 = GuardFiniteF64(a[r * 3U + 2U], (r == 2U) ? 1.0 : 0.0);
        for (size_t c = 0U; c < 3U; ++c) {
            const double b0 = GuardFiniteF64(b[0U * 3U + c], 0.0);
            const double b1 = GuardFiniteF64(b[1U * 3U + c], 0.0);
            const double b2 = GuardFiniteF64(b[2U * 3U + c], 0.0);
            out[r * 3U + c] = GuardFiniteF64(a0 * b0 + a1 * b1 + a2 * b2, 0.0);
        }
    }
}

void PccAttenuateF64(const double in[kPccCoeffCount], double attenuation,
                     double out[kPccCoeffCount]) {
    const double alpha = ClampFiniteF64(attenuation, 0.0, 1.0, 1.0);
    const double one_minus = 1.0 - alpha;
    static const double kIdentity[kPccCoeffCount] = {
        1.0, 0.0, 0.0,
        0.0, 1.0, 0.0,
        0.0, 0.0, 1.0,
        0.0, 0.0, 0.0,
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
    };
    for (size_t i = 0U; i < kPccCoeffCount; ++i) {
        const double v_in = GuardFiniteF64(in[i], kIdentity[i]);
        out[i] = GuardFiniteF64(kIdentity[i] * one_minus + v_in * alpha, 0.0);
    }
}

void PccWeightedAccumF64(const double src[kPccCoeffCount], double weight,
                         double dst[kPccCoeffCount]) {
    const double safe_w = GuardFiniteF64(weight, 0.0);
    for (size_t i = 0U; i < kPccCoeffCount; ++i) {
        const double v_src = GuardFiniteF64(src[i], 0.0);
        const double v_dst = GuardFiniteF64(dst[i], 0.0);
        dst[i] = GuardFiniteF64(v_dst + v_src * safe_w, 0.0);
    }
}

void LutInterpolateChannel(const uint16_t* a, const uint16_t* b, uint16_t* out,
                           size_t count, float t, uint16_t max_val) {
    const float safe_t = ClampFiniteF32(t, 0.0f, 1.0f, 0.0f);
    const float max_f = static_cast<float>(max_val);
    for (size_t i = 0U; i < count; ++i) {
        const float fa = static_cast<float>(a[i]);
        const float fb = static_cast<float>(b[i]);
        const float val = ClampFiniteF32(fa + (fb - fa) * safe_t, 0.0f, max_f, 0.0f);
        out[i] = static_cast<uint16_t>(std::lrintf(val));
    }
}

float EvalBrightnessDimmingCurveF32(float x) {
    const float clamped = ClampFiniteF32(x, 0.0f, 1.0f, 0.0f);
    const float y = clamped * clamped * (3.0f - 2.0f * clamped);
    return ClampFiniteF32(y, 0.0f, 1.0f, 0.0f);
}

#endif  // defined(__aarch64__)

inline void InitIdentityPcc(pcc_coeff_data& out) {
    std::memset(&out, 0, sizeof(out));
    out.version = static_cast<uint32_t>(sizeof(pcc_coeff_data));
    out.enabled = 1U;
    out.coeffs[0] = 1.0;
    out.coeffs[4] = 1.0;
    out.coeffs[8] = 1.0;
}

}  // namespace

// =============================================================================
// GamutMerge Implementation
// =============================================================================

int GamutMerge::Lut3DMerge(lut3d_info& base_lut, lut3d_info& overlay_lut, lut3d_info* out_lut) {
    return MapOutputs(base_lut, overlay_lut, out_lut, 1.0);
}

int GamutMerge::MapOutputs(lut3d_info& base_lut, lut3d_info& overlay_lut, lut3d_info* out_lut) {
    return MapOutputs(base_lut, overlay_lut, out_lut, 1.0);
}

int GamutMerge::MapOutputs(lut3d_info& base_lut, lut3d_info& overlay_lut, lut3d_info* out_lut,
                           double blend_factor) {
    if (!ValidateLut(&base_lut) || !ValidateLut(&overlay_lut) || !ValidateLut(out_lut)) {
        return -EINVAL;
    }
    const uint32_t count = std::min({base_lut.num_entries,
                                     overlay_lut.num_entries,
                                     out_lut->num_entries});
    const double safe_blend = ClampFiniteF64(blend_factor, 0.0, 1.0, 0.0);
    const float t = static_cast<float>(safe_blend);
    const uint16_t max_val = MaxValueForBitWidth(out_lut->bit_width);

    LutInterpolateChannel(base_lut.r, overlay_lut.r, out_lut->r, count, t, max_val);
    LutInterpolateChannel(base_lut.g, overlay_lut.g, out_lut->g, count, t, max_val);
    LutInterpolateChannel(base_lut.b, overlay_lut.b, out_lut->b, count, t, max_val);
    return 0;
}

int GamutMerge::Lut3DInterpolate(lut3d_info& lut_a, lut3d_info& lut_b, lut3d_info* out_lut,
                                 double t) {
    return MapOutputs(lut_a, lut_b, out_lut, t);
}

uint16_t GamutMerge::Lut3D(float norm_input, lut3d_info* lut, unsigned short channel) {
    if (!ValidateLut(lut)) {
        return 0U;
    }
    const uint16_t* table = nullptr;
    switch (channel) {
        case 0U:
            table = lut->r;
            break;
        case 1U:
            table = lut->g;
            break;
        case 2U:
            table = lut->b;
            break;
        default:
            return 0U;
    }

    const float shaped = EvalBrightnessDimmingCurveF32(norm_input);
    const float max_idx = static_cast<float>(lut->num_entries - 1U);
    const float fidx = ClampFiniteF32(shaped * max_idx, 0.0f, max_idx, 0.0f);
    const uint32_t idx0 = static_cast<uint32_t>(std::floor(fidx));
    const uint32_t idx1 = std::min(idx0 + 1U, lut->num_entries - 1U);
    const float frac = fidx - static_cast<float>(idx0);

    const float v0 = static_cast<float>(table[idx0]);
    const float v1 = static_cast<float>(table[idx1]);
    const float max_f = static_cast<float>(MaxValueForBitWidth(lut->bit_width));
    const float res = ClampFiniteF32(v0 + (v1 - v0) * frac, 0.0f, max_f, 0.0f);
    return static_cast<uint16_t>(std::lrintf(res));
}

// =============================================================================
// PCCAssimilate Implementation
// =============================================================================

int PCCAssimilate::FillRHS(const pcc_coeff_data& lhs, const pcc_coeff_data& rhs) {
    PccMatMul3x3F64(lhs.coeffs, rhs.coeffs, rhs_matrix_);
    for (size_t i = 0U; i < 3U; ++i) {
        const double l_off = GuardFiniteF64(lhs.coeffs[9U + i], 0.0);
        const double r_off = GuardFiniteF64(rhs.coeffs[9U + i], 0.0);
        rhs_offset_[i] = GuardFiniteF64(l_off + r_off, 0.0);
    }
    return 0;
}

int PCCAssimilate::AssimilatePair(const pcc_coeff_data& primary,
                                  const pcc_coeff_data& secondary,
                                  pcc_coeff_data& out_pcc) {
    if (primary.enabled == 0U && secondary.enabled == 0U) {
        InitIdentityPcc(out_pcc);
        out_pcc.enabled = 0U;
        return 0;
    }
    if (primary.enabled == 0U) {
        out_pcc = secondary;
        PccAttenuateF64(secondary.coeffs, 1.0, out_pcc.coeffs);
        return 0;
    }
    if (secondary.enabled == 0U) {
        out_pcc = primary;
        PccAttenuateF64(primary.coeffs, 1.0, out_pcc.coeffs);
        return 0;
    }

    InitIdentityPcc(out_pcc);
    PccMatMul3x3F64(primary.coeffs, secondary.coeffs, out_pcc.coeffs);
    for (size_t i = 0U; i < 3U; ++i) {
        const double p_off = GuardFiniteF64(primary.coeffs[9U + i], 0.0);
        const double s_off = GuardFiniteF64(secondary.coeffs[9U + i], 0.0);
        out_pcc.coeffs[9U + i] = GuardFiniteF64(p_off + s_off, 0.0);
    }
    for (size_t i = 12U; i < kPccCoeffCount; ++i) {
        const double p_ext = GuardFiniteF64(primary.coeffs[i], 0.0);
        const double s_ext = GuardFiniteF64(secondary.coeffs[i], 0.0);
        out_pcc.coeffs[i] = GuardFiniteF64(p_ext + s_ext, 0.0);
    }
    return 0;
}

int PCCAssimilate::AssimilateSet(const pcc_coeff_data* pcc_a,
                                 const pcc_coeff_data* pcc_b,
                                 const pcc_coeff_data* pcc_c,
                                 const double* weights,
                                 double attenuation,
                                 pcc_coeff_data& out_pcc) {
    InitIdentityPcc(out_pcc);
    const pcc_coeff_data* inputs[3] = {pcc_a, pcc_b, pcc_c};
    double accum[kPccCoeffCount] = {};
    double weight_sum = 0.0;
    bool any_enabled = false;

    for (size_t idx = 0U; idx < 3U; ++idx) {
        if (inputs[idx] == nullptr || inputs[idx]->enabled == 0U) {
            continue;
        }
        any_enabled = true;
        const double w = (weights != nullptr) ? ClampFiniteF64(weights[idx], 0.0, 1.0, 1.0) : 1.0;
        PccWeightedAccumF64(inputs[idx]->coeffs, w, accum);
        weight_sum += w;
    }

    if (!any_enabled) {
        out_pcc.enabled = 0U;
        return 0;
    }
    if (weight_sum > 1e-9) {
        const double inv = 1.0 / weight_sum;
        for (size_t i = 0U; i < kPccCoeffCount; ++i) {
            accum[i] = GuardFiniteF64(accum[i] * inv, 0.0);
        }
    }
    PccAttenuateF64(accum, attenuation, out_pcc.coeffs);
    out_pcc.enabled = 1U;
    return 0;
}

// =============================================================================
// qdcm::QdcmAlgo Implementation
// =============================================================================

namespace qdcm {

QdcmAlgo::QdcmAlgo() = default;

int QdcmAlgo::Init(const std::string& panel_name) {
    std::lock_guard<std::mutex> lock(mutex_);
    panel_name_ = panel_name;
    log_level_ = ReadStcLogLevel();
    dimming_factor_ = 1.0;
    initialized_ = true;
    QDCM_LOGD("QdcmAlgo initialized for panel '%s'", panel_name_.c_str());
    return 0;
}

int QdcmAlgo::DeInit() {
    std::lock_guard<std::mutex> lock(mutex_);
    panel_name_.clear();
    initialized_ = false;
    return 0;
}

int QdcmAlgo::SetProperty(const QdcmStcPayload& in) {
    if (in.payload == nullptr || in.size == 0U) {
        return -EINVAL;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    switch (in.prop_id) {
        case kPropLogLevel:
            if (in.size < sizeof(uint32_t)) return -EINVAL;
            std::memcpy(&log_level_, in.payload, sizeof(uint32_t));
            return 0;
        case kPropDimmingFactor:
            if (in.size < sizeof(double)) return -EINVAL;
            {
                double val = 1.0;
                std::memcpy(&val, in.payload, sizeof(double));
                dimming_factor_ = ClampFiniteF64(val, 0.0, 1.0, 1.0);
            }
            return 0;
        default:
            return -ENOTSUP;
    }
}

int QdcmAlgo::GetProperty(QdcmStcPayload* out) {
    if (out == nullptr || out->payload == nullptr || out->size == 0U) {
        return -EINVAL;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    switch (out->prop_id) {
        case kPropVersion:
            if (out->size < sizeof(uint32_t)) return -EINVAL;
            {
                const uint32_t ver = (kQdcmAlgoVersionMajor << 16U);
                std::memcpy(out->payload, &ver, sizeof(uint32_t));
            }
            return 0;
        case kPropLogLevel:
            if (out->size < sizeof(uint32_t)) return -EINVAL;
            std::memcpy(out->payload, &log_level_, sizeof(uint32_t));
            return 0;
        case kPropDimmingFactor:
            if (out->size < sizeof(double)) return -EINVAL;
            std::memcpy(out->payload, &dimming_factor_, sizeof(double));
            return 0;
        default:
            return -ENOTSUP;
    }
}

int QdcmAlgo::ProcessOps(QdcmStcOps op, const QdcmStcPayload& in, QdcmStcPayload* out) {
    switch (op) {
        case QdcmStcOps::kStcOpPccMerge:
            return ProcessPccMerge(in, out);
        case QdcmStcOps::kStcOpGamutMerge:
            return ProcessGamutMerge(in, out);
        case QdcmStcOps::kStcOpGamutInterpolate:
            return ProcessGamutInterpolate(in, out);
        case QdcmStcOps::kStcOpMax:
        default:
            return -ENOTSUP;
    }
}

int QdcmAlgo::ProcessPccMerge(const QdcmStcPayload& in, QdcmStcPayload* out) {
    if (in.payload == nullptr || in.size < sizeof(PccMergeInPayload) ||
        out == nullptr || out->payload == nullptr || out->size < sizeof(pcc_coeff_data)) {
        return -EINVAL;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto* req = static_cast<const PccMergeInPayload*>(in.payload);
    auto* dst = static_cast<pcc_coeff_data*>(out->payload);
    const double eff_atten = ClampFiniteF64(req->attenuation * dimming_factor_, 0.0, 1.0, 1.0);
    if (req->tertiary == nullptr && req->weights == nullptr &&
        req->primary != nullptr && req->secondary != nullptr) {
        pcc_coeff_data merged = {};
        const int rc = pcc_assimilate_.AssimilatePair(*req->primary, *req->secondary, merged);
        if (rc != 0) return rc;
        *dst = merged;
        PccAttenuateF64(merged.coeffs, eff_atten, dst->coeffs);
        return 0;
    }
    return pcc_assimilate_.AssimilateSet(
        req->primary, req->secondary, req->tertiary, req->weights, eff_atten, *dst);
}

int QdcmAlgo::ProcessGamutMerge(const QdcmStcPayload& in, QdcmStcPayload* out) {
    if (in.payload == nullptr || in.size < sizeof(GamutMergeInPayload) ||
        out == nullptr || out->payload == nullptr || out->size < sizeof(lut3d_info)) {
        return -EINVAL;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto* req = static_cast<const GamutMergeInPayload*>(in.payload);
    if (req->base_lut == nullptr || req->overlay_lut == nullptr) {
        return -EINVAL;
    }
    return gamut_merge_.MapOutputs(*req->base_lut, *req->overlay_lut,
                                   static_cast<lut3d_info*>(out->payload),
                                   req->blend_factor);
}

int QdcmAlgo::ProcessGamutInterpolate(const QdcmStcPayload& in, QdcmStcPayload* out) {
    if (in.payload == nullptr || in.size < sizeof(GamutInterpolateInPayload) ||
        out == nullptr || out->payload == nullptr || out->size < sizeof(lut3d_info)) {
        return -EINVAL;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto* req = static_cast<const GamutInterpolateInPayload*>(in.payload);
    if (req->lut_a == nullptr || req->lut_b == nullptr) {
        return -EINVAL;
    }
    return gamut_merge_.Lut3DInterpolate(*req->lut_a, *req->lut_b,
                                         static_cast<lut3d_info*>(out->payload),
                                         req->t);
}

// =============================================================================
// qdcm::QdcmAlgoWrapper Implementation
// =============================================================================

QdcmAlgoWrapper::QdcmAlgoWrapper() = default;

QdcmAlgoWrapper::~QdcmAlgoWrapper() {
    Deinit();
}

int QdcmAlgoWrapper::Init() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (initialized_) {
        return 0;
    }
    impl_.reset(new (std::nothrow) QdcmAlgo());
    if (!impl_) {
        return -ENOMEM;
    }
    const int rc = impl_->Init("default");
    if (rc != 0) {
        impl_.reset();
        return rc;
    }
    log_level_ = ReadStcLogLevel();
    initialized_ = true;
    return 0;
}

int QdcmAlgoWrapper::Deinit() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (impl_) {
        impl_->DeInit();
        impl_.reset();
    }
    initialized_ = false;
    return 0;
}

int QdcmAlgoWrapper::SetParameter(QdcmAlgoParams param, const sdm::GenericPayload& in) {
    if (in.payload == nullptr || in.size == 0U) {
        return -EINVAL;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    switch (param) {
        case QdcmAlgoParams::kParamLogLevel:
            if (in.size < sizeof(uint32_t)) return -EINVAL;
            std::memcpy(&log_level_, in.payload, sizeof(uint32_t));
            return 0;
        case QdcmAlgoParams::kParamDimmingFactor:
            if (in.size < sizeof(double)) return -EINVAL;
            {
                double v = 1.0;
                std::memcpy(&v, in.payload, sizeof(double));
                dimming_factor_ = ClampFiniteF64(v, 0.0, 1.0, 1.0);
            }
            return 0;
        default:
            return -ENOTSUP;
    }
}

int QdcmAlgoWrapper::GetParameter(QdcmAlgoParams param, sdm::GenericPayload* out) {
    if (out == nullptr || out->payload == nullptr || out->size == 0U) {
        return -EINVAL;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    switch (param) {
        case QdcmAlgoParams::kParamVersion:
            if (out->size < sizeof(uint32_t)) return -EINVAL;
            std::memcpy(out->payload, &version_, sizeof(uint32_t));
            return 0;
        case QdcmAlgoParams::kParamLogLevel:
            if (out->size < sizeof(uint32_t)) return -EINVAL;
            std::memcpy(out->payload, &log_level_, sizeof(uint32_t));
            return 0;
        case QdcmAlgoParams::kParamDimmingFactor:
            if (out->size < sizeof(double)) return -EINVAL;
            std::memcpy(out->payload, &dimming_factor_, sizeof(double));
            return 0;
        default:
            return -ENOTSUP;
    }
}

int QdcmAlgoWrapper::ProcessOps(QdcmAlgoOps op, const sdm::GenericPayload& in,
                                sdm::GenericPayload* out) {
    switch (op) {
        case QdcmAlgoOps::kOpPccMerge:
            return ProcessPccMerge(in, out);
        case QdcmAlgoOps::kOpGamutMerge:
            return ProcessGamutMerge(in, out);
        case QdcmAlgoOps::kOpGamutInterpolate:
            return ProcessGamutInterpolate(in, out);
        case QdcmAlgoOps::kOpMax:
        default:
            return -ENOTSUP;
    }
}

int QdcmAlgoWrapper::ProcessPccMerge(const sdm::GenericPayload& in, sdm::GenericPayload* out) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || !impl_ || out == nullptr) {
        return -ENODEV;
    }
    const QdcmStcPayload stc_in{in.version, 0U, in.size, in.payload};
    QdcmStcPayload stc_out{out->version, 0U, out->size, out->payload};
    return impl_->ProcessPccMerge(stc_in, &stc_out);
}

int QdcmAlgoWrapper::ProcessGamutMerge(const sdm::GenericPayload& in, sdm::GenericPayload* out) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || !impl_ || out == nullptr) {
        return -ENODEV;
    }
    const QdcmStcPayload stc_in{in.version, 0U, in.size, in.payload};
    QdcmStcPayload stc_out{out->version, 0U, out->size, out->payload};
    return impl_->ProcessGamutMerge(stc_in, &stc_out);
}

int QdcmAlgoWrapper::ProcessGamutInterpolate(const sdm::GenericPayload& in,
                                             sdm::GenericPayload* out) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || !impl_ || out == nullptr) {
        return -ENODEV;
    }
    const QdcmStcPayload stc_in{in.version, 0U, in.size, in.payload};
    QdcmStcPayload stc_out{out->version, 0U, out->size, out->payload};
    return impl_->ProcessGamutInterpolate(stc_in, &stc_out);
}

}  // namespace qdcm

extern "C" {

__attribute__((visibility("default")))
qdcm::QdcmAlgo* GetQdcmAlgoInterface(uint32_t major, uint32_t minor) {
    (void)minor;
    if (major != kQdcmAlgoVersionMajor) {
        QDCM_LOGW("GetQdcmAlgoInterface: unsupported major=%u", major);
        return nullptr;
    }
    return new (std::nothrow) qdcm::QdcmAlgo();
}

__attribute__((visibility("default")))
qdcm::QdcmAlgoWrapper* GetQdcmAlgoIntf() {
    return new (std::nothrow) qdcm::QdcmAlgoWrapper();
}

}  // extern "C"
