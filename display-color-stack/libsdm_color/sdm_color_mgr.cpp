// SPDX-License-Identifier: Apache-2.0
// Clean-room C++ implementation for libsdm-color.so (AArch64 NEON + scalar fallback, NO SVE/SVE2).

#include "sdm_color_mgr.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <new>
#include <tuple>
#include <utility>
#include <sys/time.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace sdm {

namespace {

// Exact ABI match for sdm::PPFeatureInfo (hw_info_types.h)
constexpr uint32_t kAbiOpsEnable = (1u << 0) | (1u << 2);   // kOpsEnable | kOpsWrite (0x5)
constexpr uint32_t kAbiOpsDisable = (1u << 3) | (1u << 2);  // kOpsDisable | kOpsWrite (0xc)
constexpr uint32_t kAbiIgcDitherEn = 1u << 0;
constexpr uint32_t kAbiIgcHighPrecEn = 1u << 1;
constexpr uint32_t kAbiPgcHighPrecMode = 1u << 0;

constexpr uint32_t kAbiVerSDEPccV6 = 23u;
constexpr uint32_t kAbiVerSDEIgcV50 = 24u;
constexpr uint32_t kAbiVerSDEPgcV2 = 6u;
constexpr uint32_t kAbiVerSDEGamutV4 = 18u;
constexpr uint32_t kAbiVerSDEDitherV17 = 7u;
constexpr uint32_t kAbiVerSDEPaV2 = 22u;
constexpr uint32_t kAbiPaHueEnable = 1u << 4;
constexpr uint32_t kAbiPaSatEnable = 1u << 5;
constexpr uint32_t kAbiPaValEnable = 1u << 6;
constexpr uint32_t kAbiPaContEnable = 1u << 7;
constexpr uint32_t kAbiPaSixZoneEnable = 1u << 8;
constexpr uint32_t kAbiPAHueMask = 1u << 12;
constexpr uint32_t kAbiPASatMask = 1u << 13;
constexpr uint32_t kAbiPAValMask = 1u << 14;
constexpr uint32_t kAbiPAContrastMask = 1u << 15;

constexpr size_t kAbiPPFeaturesConfigArrayOffset = 0x70u;
constexpr uint32_t kAbiMaxNumPPFeatures = 9u;

class AbiPPFeatureInfo {
 public:
  uint32_t enable_flags_ = 0u;
  uint32_t feature_version_ = 0u;
  uint32_t feature_id_ = 0u;
  uint32_t disp_id_ = 0u;
  uint32_t pipe_id_ = 0u;
  virtual ~AbiPPFeatureInfo() = default;
  virtual void* GetConfigData() const = 0;
};

struct AbiSDEPccV4Coeff {
  uint32_t c = 0u;
  uint32_t r = 0u;
  uint32_t g = 0u;
  uint32_t b = 0u;
  uint32_t rg = 0u;
  uint32_t gb = 0u;
  uint32_t rb = 0u;
  uint32_t rgb = 0u;
  uint32_t rr = 0u;
  uint32_t gg = 0u;
  uint32_t bb = 0u;
};

struct AbiSDEPccV4Cfg {
  AbiSDEPccV4Coeff red;
  AbiSDEPccV4Coeff green;
  AbiSDEPccV4Coeff blue;
  uint64_t flags = 0u;
};

struct AbiSDEIgcV50LUTData {
  uint32_t table_fmt = 0u;
  uint32_t len = 0u;
  uint64_t c0_c1_data = 0u;
  uint64_t c2_data = 0u;
  uint32_t strength = 0u;
  uint64_t flags = 0u;
};

struct AbiSDEPgcLUTData {
  uint32_t len = 0u;
  uint32_t* c0_data = nullptr;
  uint32_t* c1_data = nullptr;
  uint32_t* c2_data = nullptr;
  uint64_t flags = 0u;
};

struct AbiSDEGamutCfg {
  uint32_t mode = 0u;
  uint32_t map_en = 0u;
  uint32_t tbl_size[4] = {};
  uint32_t* c0_data[4] = {};
  uint32_t* c1_c2_data[4] = {};
  uint32_t tbl_scale_off_sz[3] = {};
  uint32_t* scale_off_data[3] = {};
};

struct AbiSDEDitherCfg {
  uint32_t g_y_depth = 0u;
  uint32_t r_cr_depth = 0u;
  uint32_t b_cb_depth = 0u;
  uint32_t length = 0u;
  uint32_t dither_matrix[16] = {};
  uint32_t temporal_en = 0u;
  uint32_t flags = 0u;
};

class PccFeatureNode final : public AbiPPFeatureInfo {
 public:
  AbiSDEPccV4Cfg cfg{};
  void* GetConfigData() const override { return const_cast<AbiSDEPccV4Cfg*>(&cfg); }
};

class IgcV50FeatureNode final : public AbiPPFeatureInfo {
 public:
  AbiSDEIgcV50LUTData cfg{};
  std::vector<uint32_t> c0_c1_buf;
  std::vector<uint32_t> c2_buf;
  void* GetConfigData() const override { return const_cast<AbiSDEIgcV50LUTData*>(&cfg); }
};

class PgcFeatureNode final : public AbiPPFeatureInfo {
 public:
  AbiSDEPgcLUTData cfg{};
  std::vector<uint32_t> c0_buf;
  std::vector<uint32_t> c1_buf;
  std::vector<uint32_t> c2_buf;
  void* GetConfigData() const override { return const_cast<AbiSDEPgcLUTData*>(&cfg); }
};

class GamutFeatureNode final : public AbiPPFeatureInfo {
 public:
  AbiSDEGamutCfg cfg{};
  std::vector<uint32_t> c0_buf[4];
  std::vector<uint32_t> c1_c2_buf[4];
  uint32_t scale_off_buf[3][16] = {};
  void* GetConfigData() const override { return const_cast<AbiSDEGamutCfg*>(&cfg); }
};

class DitherFeatureNode final : public AbiPPFeatureInfo {
 public:
  AbiSDEDitherCfg cfg{};
  void* GetConfigData() const override { return const_cast<AbiSDEDitherCfg*>(&cfg); }
};

struct AbiSDEPaMemColorData {
  uint32_t adjust_p0 = 0u;
  uint32_t adjust_p1 = 0u;
  uint32_t adjust_p2 = 0u;
  uint32_t blend_gain = 0u;
  uint8_t sat_hold = 0u;
  uint8_t val_hold = 0u;
  uint32_t hue_region = 0u;
  uint32_t sat_region = 0u;
  uint32_t val_region = 0u;
};

struct AbiSDEPaData {
  uint32_t mode = 0u;
  uint32_t hue_adj = 0u;
  uint32_t sat_adj = 0u;
  uint32_t val_adj = 0u;
  uint32_t cont_adj = 0u;
  AbiSDEPaMemColorData skin;
  AbiSDEPaMemColorData sky;
  AbiSDEPaMemColorData foliage;
  uint32_t six_zone_thresh = 0u;
  uint32_t six_zone_adj_p0 = 0u;
  uint32_t six_zone_adj_p1 = 0u;
  uint8_t six_zone_sat_hold = 0u;
  uint8_t six_zone_val_hold = 0u;
  uint32_t six_zone_len = 0u;
  uint32_t* six_zone_curve_p0 = nullptr;
  uint32_t* six_zone_curve_p1 = nullptr;
  uint32_t six_zone_sat_adj_p0 = 0u;
  uint32_t six_zone_sat_adj_p1 = 0u;
  uint32_t* six_zone_curve_p2 = nullptr;
  uint32_t six_zone_sv_enable = 0u;
};

class PaFeatureNode final : public AbiPPFeatureInfo {
 public:
  AbiSDEPaData cfg{};
  void* GetConfigData() const override { return const_cast<AbiSDEPaData*>(&cfg); }
};

// Exact STC HwConfigPayload structs (matching snapdragon_color_intf.h & stock libsdm-color.so)
struct StcPccCoeff {
  double c = 0.0;
  double r = 0.0;
  double g = 0.0;
  double b = 0.0;
  double rr = 0.0;
  double gg = 0.0;
  double bb = 0.0;
  double rg = 0.0;
  double gb = 0.0;
  double rb = 0.0;
  double rgb = 0.0;
};

struct StcPccCoeffData {
  uint64_t ops = 0u;
  StcPccCoeff r;
  StcPccCoeff g;
  StcPccCoeff b;
};

struct StcPccConfig {
  uint32_t version = 0x118u;
  bool enabled = false;
  StcPccCoeffData pcc_info;
};
static_assert(sizeof(StcPccConfig) == 0x118u, "StcPccConfig must be 0x118 bytes");

using StcHwCapsType = std::tuple<std::string, bool, std::pair<int64_t, int64_t>>;

struct StcGammaPostBlendConfig {
  uint32_t version = 0x88u;
  bool enabled = false;
  std::vector<uint32_t> r;
  std::vector<uint32_t> g;
  std::vector<uint32_t> b;
  bool dither_en = false;
  uint32_t dither_strength = 0u;
  StcHwCapsType config_type;
};
static_assert(sizeof(StcGammaPostBlendConfig) == 0x88u, "StcGammaPostBlendConfig must be 0x88 bytes");

struct StcRgb {
  uint32_t r;
  uint32_t g;
  uint32_t b;
};

struct StcRgbEntry {
  StcRgb in;
  StcRgb out;
};

struct StcLut3dInfo {
  uint32_t flags;
  uint32_t lut3d_id;
  uint32_t uniform;
  uint32_t num_entries;
  StcRgbEntry entries[4913];
};

struct StcGamutConfig {
  uint32_t version = 0x1ccb0u;
  bool enabled = false;
  StcLut3dInfo gamut_info;
};
static_assert(sizeof(StcGamutConfig) == 0x1ccb0u, "StcGamutConfig must be 0x1ccb0 bytes");

struct StcDitherConfig {
  uint32_t version = 0x60u;
  bool enabled = false;
  uint32_t g_y_depth = 8u;
  uint32_t r_cr_depth = 8u;
  uint32_t b_cb_depth = 8u;
  uint32_t temp_md = 0u;
  uint32_t matrix[16] = {};
  uint64_t flags = 0u;
};
static_assert(sizeof(StcDitherConfig) == 0x60u, "StcDitherConfig must be 0x60 bytes");

struct StcPaGlobalConfig {
  uint32_t flags = 0u;
  int32_t hue = 0;
  float sat = 0.0f;
  float val = 0.0f;
  float cont = 0.0f;
  float sat_thresh = 0.0f;
};

struct StcPaConfig {
  uint32_t version = 0x3d88u;
  bool enabled = false;
  uint8_t pad0[3] = {};
  uint64_t feature_flags = 0u;
  StcPaGlobalConfig global_pa;
  uint8_t reserved1[0x150] = {};
  uint8_t six_zone_blob[0x3c10] = {};
};
static_assert(offsetof(StcPaConfig, feature_flags) == 0x08u, "StcPaConfig::feature_flags must be at 0x08");
static_assert(offsetof(StcPaConfig, global_pa) == 0x10u, "StcPaConfig::global_pa must be at 0x10");
static_assert(sizeof(StcPaConfig) == 0x3d88u, "StcPaConfig must be 0x3d88 bytes");

inline uint32_t EncodePccV6Const(double val) noexcept {
  if (!std::isfinite(val)) return 0u;
  const double scaled = std::clamp(val * 256.0, -65535.0, 65535.0);
  return static_cast<uint32_t>(static_cast<int32_t>(scaled)) & 0xFFFFFu;
}

inline uint32_t EncodePccS3_15(double val) noexcept {
  if (!std::isfinite(val)) return 0u;
  const long long q = std::clamp<long long>(std::llround(val * 32768.0), -131072LL, 131071LL);
  return static_cast<uint32_t>(static_cast<int32_t>(q)) & 0x3ffffu;
}

inline void ConvertStcPccChannel(const StcPccCoeff& src, AbiSDEPccV4Coeff* dst) noexcept {
  dst->c = EncodePccV6Const(src.c);
  dst->r = EncodePccS3_15(src.r);
  dst->g = EncodePccS3_15(src.g);
  dst->b = EncodePccS3_15(src.b);
  dst->rg = EncodePccS3_15(src.rg);
  dst->gb = EncodePccS3_15(src.gb);
  dst->rb = EncodePccS3_15(src.rb);
  dst->rgb = EncodePccS3_15(src.rgb);
  dst->rr = EncodePccS3_15(src.rr);
  dst->gg = EncodePccS3_15(src.gg);
  dst->bb = EncodePccS3_15(src.bb);
}

inline DisplayError InstallRealPPFeature(PPFeaturesConfig* out_cfg,
                                         uint32_t feature_id,
                                         AbiPPFeatureInfo* feature) noexcept {
  if (!out_cfg || !feature || feature_id >= kAbiMaxNumPPFeatures) {
    delete feature;
    return kErrorParameters;
  }
  auto** slots = reinterpret_cast<AbiPPFeatureInfo**>(
      reinterpret_cast<uint8_t*>(out_cfg) + kAbiPPFeaturesConfigArrayOffset);
  if (slots[feature_id] != nullptr) {
    delete slots[feature_id];
  }
  slots[feature_id] = feature;
  return kErrorNone;
}

}  // namespace

// ============================================================================
// Handwritten AArch64 NEON Kernels (+ scalar fallback, STRICTLY NO SVE/SVE2)
// ============================================================================
namespace simd {

void FastCopy64B(void* dst, const void* src, size_t bytes) noexcept {
  if (dst == nullptr || src == nullptr || bytes == 0u || dst == src) {
    return;
  }
  auto* d = static_cast<uint8_t*>(dst);
  const auto* s = static_cast<const uint8_t*>(src);
  const uintptr_t d_addr = reinterpret_cast<uintptr_t>(d);
  const uintptr_t s_addr = reinterpret_cast<uintptr_t>(s);
  if ((d_addr < s_addr + bytes) && (s_addr < d_addr + bytes)) {
    std::memmove(d, s, bytes);
    return;
  }

  size_t i = 0u;
#if defined(__aarch64__)
  for (; i + 64u <= bytes; i += 64u) {
    const uint8x16_t v0 = vld1q_u8(s + i);
    const uint8x16_t v1 = vld1q_u8(s + i + 16u);
    const uint8x16_t v2 = vld1q_u8(s + i + 32u);
    const uint8x16_t v3 = vld1q_u8(s + i + 48u);
    vst1q_u8(d + i, v0);
    vst1q_u8(d + i + 16u, v1);
    vst1q_u8(d + i + 32u, v2);
    vst1q_u8(d + i + 48u, v3);
  }
#endif
  if (i < bytes) {
    std::memcpy(d + i, s + i, bytes - i);
  }
}

bool ValidateAllFiniteF32(const float* data, size_t count) noexcept {
  if (data == nullptr) return false;
  size_t i = 0u;
#if defined(__aarch64__)
  const uint32x4_t exp_mask = vdupq_n_u32(0x7F800000u);
  for (; i + 4u <= count; i += 4u) {
    const uint32x4_t bits = vreinterpretq_u32_f32(vld1q_f32(data + i));
    const uint32x4_t nonfin = vceqq_u32(vandq_u32(bits, exp_mask), exp_mask);
    if (vmaxvq_u32(nonfin) != 0u) {
      return false;
    }
  }
#endif
  for (; i < count; ++i) {
    if (!std::isfinite(data[i])) return false;
  }
  return true;
}

bool ValidateAllFiniteF64(const double* data, size_t count) noexcept {
  if (data == nullptr) return false;
  size_t i = 0u;
#if defined(__aarch64__)
  const uint64x2_t exp_inf = vdupq_n_u64(0x7FF0000000000000ULL);
  for (; i + 2u <= count; i += 2u) {
    const float64x2_t v = vld1q_f64(data + i);
    const uint64x2_t abs_bits = vreinterpretq_u64_f64(vabsq_f64(v));
    const uint64x2_t is_fin = vcltq_u64(abs_bits, exp_inf);
    if ((vgetq_lane_u64(is_fin, 0) & vgetq_lane_u64(is_fin, 1)) == 0u) {
      return false;
    }
  }
#endif
  for (; i < count; ++i) {
    if (!std::isfinite(data[i])) return false;
  }
  return true;
}

bool ClampAndSanitizeF32(float* data,
                         size_t count,
                         float min_val,
                         float max_val,
                         float fallback_val) noexcept {
  if (data == nullptr) return false;
  bool all_finite = true;
  size_t i = 0u;
#if defined(__aarch64__)
  const uint32x4_t exp_mask = vdupq_n_u32(0x7F800000u);
  const float32x4_t v_min = vdupq_n_f32(min_val);
  const float32x4_t v_max = vdupq_n_f32(max_val);
  const float32x4_t v_fb = vdupq_n_f32(fallback_val);
  for (; i + 4u <= count; i += 4u) {
    const float32x4_t v = vld1q_f32(data + i);
    const uint32x4_t nonfin = vceqq_u32(vandq_u32(vreinterpretq_u32_f32(v), exp_mask), exp_mask);
    if (vmaxvq_u32(nonfin) != 0u) all_finite = false;
    const float32x4_t safe = vbslq_f32(nonfin, v_fb, v);
    vst1q_f32(data + i, vminq_f32(vmaxq_f32(safe, v_min), v_max));
  }
#endif
  for (; i < count; ++i) {
    float v = data[i];
    if (!std::isfinite(v)) {
      all_finite = false;
      v = fallback_val;
    }
    data[i] = std::clamp(v, min_val, max_val);
  }
  return all_finite;
}

bool ConvertF32ToSFixed(const float* src,
                        int32_t* dst,
                        size_t count,
                        uint32_t frac_bits,
                        int32_t min_fixed,
                        int32_t max_fixed) noexcept {
  if (src == nullptr || dst == nullptr) return false;
  const float scale = static_cast<float>(1u << frac_bits);
  bool all_finite = true;
  size_t i = 0u;
#if defined(__aarch64__)
  const uint32x4_t exp_mask = vdupq_n_u32(0x7F800000u);
  const float32x4_t v_scale = vdupq_n_f32(scale);
  const float32x4_t v_zero = vdupq_n_f32(0.0f);
  const int32x4_t v_min = vdupq_n_s32(min_fixed);
  const int32x4_t v_max = vdupq_n_s32(max_fixed);
  for (; i + 4u <= count; i += 4u) {
    const float32x4_t v = vld1q_f32(src + i);
    const uint32x4_t nonfin = vceqq_u32(vandq_u32(vreinterpretq_u32_f32(v), exp_mask), exp_mask);
    if (vmaxvq_u32(nonfin) != 0u) all_finite = false;
    const float32x4_t safe = vbslq_f32(nonfin, v_zero, v);
    const int32x4_t q = vcvtnq_s32_f32(vmulq_f32(safe, v_scale));
    vst1q_s32(dst + i, vminq_s32(vmaxq_s32(q, v_min), v_max));
  }
#endif
  for (; i < count; ++i) {
    float v = src[i];
    if (!std::isfinite(v)) {
      all_finite = false;
      v = 0.0f;
    }
    const long q = std::lrintf(v * scale);
    dst[i] = static_cast<int32_t>(std::clamp<long>(q, min_fixed, max_fixed));
  }
  return all_finite;
}

void ClampLutU32(const uint32_t* src,
                 uint32_t* dst,
                 size_t count,
                 uint32_t min_val,
                 uint32_t max_val) noexcept {
  if (src == nullptr || dst == nullptr) return;
  size_t i = 0u;
#if defined(__aarch64__)
  const uint32x4_t v_min = vdupq_n_u32(min_val);
  const uint32x4_t v_max = vdupq_n_u32(max_val);
  for (; i + 4u <= count; i += 4u) {
    const uint32x4_t v = vld1q_u32(src + i);
    vst1q_u32(dst + i, vminq_u32(vmaxq_u32(v, v_min), v_max));
  }
#endif
  for (; i < count; ++i) {
    dst[i] = std::clamp(src[i], min_val, max_val);
  }
}

void ClampGamutEntries(const rgb_entry* src,
                       rgb_entry* dst,
                       size_t count,
                       uint32_t max_channel_val) noexcept {
  if (src == nullptr || dst == nullptr || count == 0u) return;
  ClampLutU32(reinterpret_cast<const uint32_t*>(src),
              reinterpret_cast<uint32_t*>(dst),
              count * 3u,
              0u,
              max_channel_val);
}

bool ClampPaLtmPayload(float* dst,
                       const float* src,
                       size_t count,
                       float min_val,
                       float max_val) noexcept {
  if (dst == nullptr || src == nullptr) return false;
  if (dst != src) {
    FastCopy64B(dst, src, count * sizeof(float));
  }
  return ClampAndSanitizeF32(dst, count, min_val, max_val, min_val);
}

}  // namespace simd

// ============================================================================
// Struct Initializers & Static Constants
// ============================================================================
void SDEPccCfg::Init(uint32_t ver) {
  std::memset(this, 0, sizeof(*this));
  version = ver;
}
void SDEPccV4Cfg::Init(uint32_t ver) {
  std::memset(this, 0, sizeof(*this));
  version = ver;
}
void SDEDitherCfg::Init(uint32_t ver) {
  std::memset(this, 0, sizeof(*this));
  version = ver;
}

const uint32_t ColorAPIVersioning::kSDEColorFeatureV17 = 17u;
const uint32_t ColorAPIVersioning::kUnsupportedFeature = 0xFFFFFFFFu;
const version_info ColorAPIVersioning::kColorAPIVersionInfo = {1u, 7u, 0u};

DisplayError ColorAPIVersioning::GetAPIBlobVersion(uint32_t feature_id, version_info* info) {
  if (info == nullptr) return kErrorParameters;
  if (feature_id >= kGlobalColorFeatureMax) return kErrorNotSupported;
  *info = kColorAPIVersionInfo;
  return kErrorNone;
}

int32_t PPAlgorithm::kMCHueSkin = 0;
int32_t PPAlgorithm::kMCHueSky = 0;
int32_t PPAlgorithm::kMCHueFoliage = 0;
float PPAlgorithm::kSaturation = 0.0f;
float PPAlgorithm::kContrast = 0.0f;
float PPAlgorithm::kBright = 0.0f;
float PPAlgorithm::kHue = 0.0f;
float PPAlgorithm::kSatThreshold = 0.0f;
float PPAlgorithm::kMemColorHue = 0.0f;
float PPAlgorithm::kMemColorSat = 0.0f;
float PPAlgorithm::kMemColorBright = 0.0f;
float PPAlgorithm::kSZThreshold = 0.0f;
float PPAlgorithm::kBRScale = 1.0f;
float PPAlgorithm::kCONScale = 1.0f;
float PPAlgorithm::kSATScale = 1.0f;
int32_t PPAlgorithm::kHueConstraints[2] = {-180, 180};
int32_t PPAlgorithm::kMCHueConstraints[2] = {-180, 180};
float PPAlgorithm::kMCSatValConstraints[2] = {-1.0f, 1.0f};
float PPAlgorithm::kSZThresholdConstraints[2] = {0.0f, 1.0f};

float PPAlgorithm::Degree2Radian(float deg) noexcept { return deg * 0.017453292519943295f; }
int32_t PPAlgorithm::CapS88AndS16(bool is_s88, int32_t value) noexcept {
  return is_s88 ? std::clamp(value, -32768, 32767) : std::clamp(value, -65536, 65535);
}
int32_t PPAlgorithm::FloatToS4_9(float val) noexcept {
  return std::isfinite(val) ? static_cast<int32_t>(std::lrintf(val * 512.0f)) : 0;
}
int32_t PPAlgorithm::FloatToS8_8(float val) noexcept {
  return std::isfinite(val) ? static_cast<int32_t>(std::lrintf(val * 256.0f)) : 0;
}
int32_t PPAlgorithm::FloatToS2_10(float val) noexcept {
  return std::isfinite(val) ? static_cast<int32_t>(std::lrintf(val * 1024.0f)) : 0;
}
uint32_t PPAlgorithm::DoubleToS13_3(double val) noexcept {
  return std::isfinite(val) ? static_cast<uint32_t>(static_cast<int32_t>(std::llround(val * 8.0))) : 0u;
}
uint32_t PPAlgorithm::DoubleToS17_3(double val) noexcept {
  return std::isfinite(val) ? static_cast<uint32_t>(static_cast<int32_t>(std::llround(val * 8.0))) : 0u;
}
uint32_t PPAlgorithm::DoubleToS3_15(double val) noexcept {
  return std::isfinite(val) ? static_cast<uint32_t>(static_cast<int32_t>(std::llround(val * 32768.0))) : 0u;
}
double PPAlgorithm::S13_3ToDouble(uint32_t val) noexcept { return static_cast<double>(static_cast<int32_t>(val)) / 8.0; }
double PPAlgorithm::S3_15ToDouble(uint32_t val) noexcept { return static_cast<double>(static_cast<int32_t>(val)) / 32768.0; }
void PPAlgorithm::TwosCompliment(unsigned long* val) noexcept {
  if (val != nullptr) *val = (~(*val)) + 1ul;
}

int32_t PPAlgorithm::ConvertHue(int32_t hue) noexcept { return std::clamp(hue, kHueConstraints[0], kHueConstraints[1]); }
int32_t PPAlgorithm::ConvertSat(float sat) noexcept { return FloatToS8_8(sat); }
int32_t PPAlgorithm::ConvertVal(float val) noexcept { return FloatToS8_8(val); }
int32_t PPAlgorithm::ConvertCont(float cont) noexcept { return FloatToS8_8(cont); }
int32_t PPAlgorithm::ConvertSatThreshold(float thresh) noexcept { return FloatToS2_10(thresh); }
float PPAlgorithm::ComputeBlendGain(int32_t p0, int32_t p1, int32_t p2) noexcept {
  const int32_t denom = p2 - p0;
  return (denom == 0) ? 0.0f : static_cast<float>(p1 - p0) / static_cast<float>(denom);
}
int32_t PPAlgorithm::ComputeSatValGain(float val, int32_t scale) noexcept {
  return std::isfinite(val) ? static_cast<int32_t>(std::lrintf(val * static_cast<float>(scale))) : 0;
}
DisplayError PPAlgorithm::SatConvertUI2Raw(int32_t ui_val, double* out) noexcept {
  if (!out) return kErrorParameters;
  *out = static_cast<double>(ui_val) * static_cast<double>(kSATScale);
  return kErrorNone;
}
DisplayError PPAlgorithm::BrightConvertUI2Raw(int32_t ui_val, int32_t* out) noexcept {
  if (!out) return kErrorParameters;
  *out = static_cast<int32_t>(std::lrintf(static_cast<float>(ui_val) * kBRScale));
  return kErrorNone;
}
DisplayError PPAlgorithm::ContrastConvertUI2Raw(int32_t ui_val, double* out) noexcept {
  if (!out) return kErrorParameters;
  *out = static_cast<double>(ui_val) * static_cast<double>(kCONScale);
  return kErrorNone;
}
DisplayError PPAlgorithm::GetPaRange(uint32_t pa_version, disp_pa_range* range) noexcept {
  (void)pa_version;
  if (!range) return kErrorParameters;
  *range = disp_pa_range{};
  return kErrorNone;
}
DisplayError PPAlgorithm::GetMemColorUserAdjustableRange(disp_mem_color_range* range) noexcept {
  if (!range) return kErrorParameters;
  *range = disp_mem_color_range{};
  return kErrorNone;
}

DisplayError PPAlgorithm::ConvertPccCoeff(const pcc_coeff_data* in, SDEPccCfg* out) noexcept {
  if (!in || !out) return kErrorParameters;
  if (!simd::ValidateAllFiniteF64(in->r_coeff, 11u) ||
      !simd::ValidateAllFiniteF64(in->g_coeff, 11u) ||
      !simd::ValidateAllFiniteF64(in->b_coeff, 11u)) {
    return kErrorParameters;
  }
  out->enable = 1u;
  for (size_t i = 0; i < 11u; ++i) {
    out->r[i] = static_cast<int32_t>(DoubleToS3_15(in->r_coeff[i]));
    out->g[i] = static_cast<int32_t>(DoubleToS3_15(in->g_coeff[i]));
    out->b[i] = static_cast<int32_t>(DoubleToS3_15(in->b_coeff[i]));
  }
  return kErrorNone;
}

DisplayError PPAlgorithm::ConvertPccCoeffCommon(const pcc_coeff_data* in, SDEPccV4Cfg* out) noexcept {
  if (!in || !out) return kErrorParameters;
  if (!simd::ValidateAllFiniteF64(in->r_coeff, 11u) ||
      !simd::ValidateAllFiniteF64(in->g_coeff, 11u) ||
      !simd::ValidateAllFiniteF64(in->b_coeff, 11u)) {
    return kErrorParameters;
  }
  out->enable = 1u;
  for (size_t i = 0; i < 11u; ++i) {
    out->r[i] = static_cast<int32_t>(DoubleToS3_15(in->r_coeff[i]));
    out->g[i] = static_cast<int32_t>(DoubleToS3_15(in->g_coeff[i]));
    out->b[i] = static_cast<int32_t>(DoubleToS3_15(in->b_coeff[i]));
  }
  return kErrorNone;
}

DisplayError PPAlgorithm::ConvertPccV4Coeff(const pcc_coeff_data* in, SDEPccV4Cfg* out) noexcept {
  if (out) out->Init(4u);
  return ConvertPccCoeffCommon(in, out);
}

DisplayError PPAlgorithm::ConvertPccV6Coeff(const pcc_coeff_data* in, SDEPccV4Cfg* out) noexcept {
  if (out) out->Init(6u);
  return ConvertPccCoeffCommon(in, out);
}

DisplayError PPAlgorithm::ConvertGcCoeff(const lut_info* in, SDEPgcLUTData* out) noexcept {
  if (!in || !out || in->num_entries == 0u || !in->r || !in->g || !in->b) return kErrorParameters;
  out->enable = 1u;
  out->r.resize(in->num_entries);
  out->g.resize(in->num_entries);
  out->b.resize(in->num_entries);
  simd::ClampLutU32(in->r, out->r.data(), in->num_entries, 0u, 0x3FFFu);
  simd::ClampLutU32(in->g, out->g.data(), in->num_entries, 0u, 0x3FFFu);
  simd::ClampLutU32(in->b, out->b.data(), in->num_entries, 0u, 0x3FFFu);
  return kErrorNone;
}

DisplayError PPAlgorithm::ConvertIgcCoeff(const lut_info* in, SDEIgcLUTData* out) noexcept {
  if (!in || !out || in->num_entries == 0u || !in->r || !in->g || !in->b) return kErrorParameters;
  out->enable = 1u;
  out->r.resize(in->num_entries);
  out->g.resize(in->num_entries);
  out->b.resize(in->num_entries);
  simd::ClampLutU32(in->r, out->r.data(), in->num_entries, 0u, 0xFFFu);
  simd::ClampLutU32(in->g, out->g.data(), in->num_entries, 0u, 0xFFFu);
  simd::ClampLutU32(in->b, out->b.data(), in->num_entries, 0u, 0xFFFu);
  return kErrorNone;
}

DisplayError PPAlgorithm::ConvertIgcV30Coeff(const lut_info* in, SDEIgcV30LUTData* out) noexcept {
  if (out) out->version = 30u;
  return ConvertIgcCoeff(in, out);
}

DisplayError PPAlgorithm::ConvertIgcV50Coeff(const lut_info* in, SDEIgcV50LUTData* out) noexcept {
  if (out) out->version = 50u;
  return ConvertIgcCoeff(in, out);
}

DisplayError PPAlgorithm::ConvertGamutCoeff(lut3d_info* in, SDEGamutCfg* out) noexcept {
  if (!in || !out || in->num_entries == 0u || !in->entries) return kErrorParameters;
  out->enable = 1u;
  out->dim = in->lut3d_dim;
  out->entries.resize(in->num_entries);
  simd::ClampGamutEntries(in->entries, out->entries.data(), in->num_entries, 0xFFFu);
  return kErrorNone;
}

DisplayError PPAlgorithm::ConvertGamutCoarseCoeff(lut3d_info_coarse* in, SDEGamutCfg* out) noexcept {
  if (!in || !out || in->num_entries == 0u || !in->entries) return kErrorParameters;
  out->enable = 1u;
  out->dim = in->lut3d_dim;
  out->entries.resize(in->num_entries);
  simd::ClampGamutEntries(in->entries, out->entries.data(), in->num_entries, 0xFFFu);
  return kErrorNone;
}

DisplayError PPAlgorithm::ConvertDitherCoeff(const dither_coeff_data* in, SDEDitherCfg* out) noexcept {
  if (!in || !out) return kErrorParameters;
  out->enable = 1u;
  out->g_y_depth = in->g_y_depth;
  out->r_cr_depth = in->r_cr_depth;
  out->b_cb_depth = in->b_cb_depth;
  out->temporal_en = in->temporal_en;
  simd::FastCopy64B(out->matrix, in->matrix, sizeof(out->matrix));
  return kErrorNone;
}

DisplayError PPAlgorithm::ConvertPADitherCoeff(const pa_dither_cfg_data* in, SDEPADitherData* out) noexcept {
  if (!in || !out) return kErrorParameters;
  out->enable = 1u;
  out->strength = in->strength;
  out->offset_en = in->offset_en;
  simd::FastCopy64B(out->matrix, in->matrix, sizeof(out->matrix));
  return kErrorNone;
}

bool GamutLutCompare(rgb_entry a, rgb_entry b) noexcept {
  if (a.r != b.r) return a.r < b.r;
  if (a.g != b.g) return a.g < b.g;
  return a.b < b.b;
}

void GamutMergeSort(rgb_entry* entries, rgb_entry* temp, int32_t left, uint32_t right, uint32_t dim) noexcept {
  (void)temp;
  (void)dim;
  if (!entries || left < 0 || static_cast<uint32_t>(left) >= right) return;
  std::stable_sort(entries + left, entries + right, GamutLutCompare);
}

int32_t GamutGetDimFromNumEntries(int32_t num_entries, int32_t fallback_dim) noexcept {
  if (num_entries == 4913) return 17;
  if (num_entries == 729) return 9;
  if (num_entries == 125) return 5;
  return fallback_dim;
}

DispFeature::DispFeature(bool enable, uint32_t id, uint32_t size, uint8_t* data)
    : enabled_(enable), feature_id_(id) {
  if (size > 0u && data != nullptr) {
    data_.resize(size);
    simd::FastCopy64B(data_.data(), data, size);
  }
}

DisplayError DispFeature::Init(uint32_t id, int32_t size, bool enable) {
  if (size < 0) return kErrorParameters;
  feature_id_ = id;
  enabled_ = enable;
  data_.assign(static_cast<size_t>(size), 0u);
  return kErrorNone;
}

DisplayError DispFeature::CopyFeature(DispFeature* dst) {
  if (!dst) return kErrorParameters;
  dst->enabled_ = enabled_;
  dst->feature_id_ = feature_id_;
  dst->data_.resize(data_.size());
  simd::FastCopy64B(dst->data_.data(), data_.data(), data_.size());
  return kErrorNone;
}

DisplayError PccLut::Init(int32_t size) {
  if (size < 0) return kErrorParameters;
  entries_.assign(static_cast<size_t>(size), pcc_coeff_data{});
  return kErrorNone;
}

DisplayError PccLut::CopyData(PccLut* dst) {
  if (!dst) return kErrorParameters;
  dst->entries_ = entries_;
  return kErrorNone;
}

DisplayError CombineModeImp::CombineMode(DispMode* dst, const DispMode& src) {
  if (!dst) return kErrorParameters;
  for (const auto& f : src.features) {
    dst->features.push_back(f);
  }
  return kErrorNone;
}

DisplayError CombineModeImp::MergeMode(DispMode* dst, const DispMode& src) {
  return CombineMode(dst, src);
}

bool CombineModeImp::ModeIdInvalid(uint32_t mode_type, int32_t mode_id) {
  (void)mode_type;
  return mode_id < 0;
}

bool CombineModeImp::CheckFeatureOfModeInvalid(uint32_t feature_id, const DispMode& mode) {
  for (const auto& f : mode.features) {
    if (f.feature_id_ == feature_id) return false;
  }
  return true;
}

DisplayError ColorPAConfigWrapper::Init(uint8_t* storage) {
  cache_ = storage;
  return storage ? kErrorNone : kErrorParameters;
}
void ColorPAConfigWrapper::PopulatePAConfigWithDefault() { enable_flags_ = 0u; prot_level_ = 0u; }
DisplayError ColorPAConfigWrapper::UpdateConfigAndStatusIntoCache(void* cfg, uint32_t flags) {
  if (!cfg) return kErrorParameters;
  enable_flags_ = flags;
  return kErrorNone;
}
DisplayError ColorPAConfigWrapper::UpdateConfigAndStatusIntoCache(void* cfg, uint32_t flags, uint32_t enable_mask, uint32_t prot_level) {
  if (!cfg) return kErrorParameters;
  enable_flags_ = flags & enable_mask;
  prot_level_ = prot_level;
  return kErrorNone;
}
DisplayError ColorPAConfigWrapper::UpdateConfigAndEnableBitsIntoCache(void* cfg, uint32_t size, DisplayPAEnableFlags flags, bool enable) {
  if (!cfg || size == 0u) return kErrorParameters;
  if (cache_) simd::FastCopy64B(cache_, cfg, size);
  if (enable) enable_flags_ |= static_cast<uint32_t>(flags);
  else enable_flags_ &= ~static_cast<uint32_t>(flags);
  return kErrorNone;
}
ColorPAConfigWrapper::ActionType ColorPAConfigWrapper::QueryWhatActionTBD(DisplayPAEnableFlags flags) const {
  return (enable_flags_ & static_cast<uint32_t>(flags)) ? kActionUpdate : kActionEnable;
}
ColorPAConfigWrapper::ActionType ColorPAConfigWrapper::QueryWhatActionTBD(DisplayPAEnableFlags flags, bool enable) const {
  (void)flags;
  return enable ? kActionEnable : kActionDisable;
}
DisplayError ColorPAConfigWrapper::GetEnableFlagsAndIndex(ActionType action, uint32_t cfg_type, uint32_t* out_index) const {
  (void)action;
  if (!out_index) return kErrorParameters;
  *out_index = cfg_type;
  return kErrorNone;
}
DisplayError ColorPAConfigWrapper::ResolvePAColorProtLevel(uint32_t req_flags, uint32_t current_flags, uint32_t requested_level, uint32_t* out_level) const {
  (void)req_flags;
  (void)current_flags;
  if (!out_level) return kErrorParameters;
  *out_level = requested_level;
  return kErrorNone;
}
DisplayError ColorPAConfigWrapper::ResolveEnableFlagsAndIndex(uint32_t flags, ActionType action, uint32_t* out_index) const {
  (void)action;
  if (!out_index) return kErrorParameters;
  *out_index = flags;
  return kErrorNone;
}
DisplayError ColorPAConfigWrapper::MapEnableFlag2ClientProtLevel(uint32_t flag, uint32_t* out_level) const {
  if (!out_level) return kErrorParameters;
  *out_level = flag ? 1u : 0u;
  return kErrorNone;
}
DisplayError ColorPAConfigWrapper::ResolveMCDataTypeAndEnableMask(uint32_t col_type, uint32_t flags, PAConfigType* out_type, DisplayPAEnableFlags* out_mask) const {
  (void)flags;
  if (!out_type || !out_mask) return kErrorParameters;
  switch (col_type) {
    case 1u: *out_type = kPAConfigMemColorSkin; *out_mask = kPAEnableMemColorSkin; break;
    case 2u: *out_type = kPAConfigMemColorSky; *out_mask = kPAEnableMemColorSky; break;
    case 3u: *out_type = kPAConfigMemColorFoliage; *out_mask = kPAEnableMemColorFoliage; break;
    default: *out_type = kPAConfigGlobal; *out_mask = kPAEnableGlobal; break;
  }
  return kErrorNone;
}

// ============================================================================
// ColorManager Implementation
// ============================================================================
const uint32_t ColorManager::ClientContext::kPredefinedID = 0x1000u;
ColorManager* ColorManager::color_mgr_ = nullptr;
std::mutex ColorManager::api_locker_;
std::unordered_map<int32_t, int32_t> ColorManager::active_displays_;
uint32_t ColorManager::pa_sub_block_config_ = 0u;

ColorManager::~ColorManager() = default;

ColorManager* ColorManager::AcquireColorManager(int32_t display_id, SDMDisplayType type, const PPHWAttributes& hw_attr) {
  std::lock_guard<std::mutex> guard(api_locker_);
  if (color_mgr_ == nullptr) {
    color_mgr_ = new (std::nothrow) ColorManager();
    if (!color_mgr_) return nullptr;
    (void)color_mgr_->Init(hw_attr);
  }
  (void)color_mgr_->RegisterDisplay(display_id, type, hw_attr);
  return color_mgr_;
}

DisplayError ColorManager::ReleaseColorManager(int32_t display_id) {
  std::lock_guard<std::mutex> guard(api_locker_);
  active_displays_.erase(display_id);
  if (active_displays_.empty() && color_mgr_ != nullptr) {
    delete color_mgr_;
    color_mgr_ = nullptr;
  }
  return kErrorNone;
}

DisplayError ColorManager::Init(const PPHWAttributes& hw_attr) {
  std::lock_guard<std::mutex> guard(lock_);
  hw_attr_ = hw_attr;
  initialized_ = true;
  return kErrorNone;
}

DisplayError ColorManager::RegisterDisplay(int32_t display_id, SDMDisplayType type, const PPHWAttributes& hw_attr) {
  std::lock_guard<std::mutex> guard(lock_);
  hw_attr_ = hw_attr;
  active_displays_[display_id] = static_cast<int32_t>(type);
  return kErrorNone;
}

DisplayError ColorManager::UnRegisterDisplay(int32_t display_id) {
  std::lock_guard<std::mutex> guard(lock_);
  active_displays_.erase(display_id);
  return kErrorNone;
}

DisplayError ColorManager::RegisterClient(uint32_t display_id, uint32_t* client_id) {
  if (!client_id) return kErrorParameters;
  std::lock_guard<std::mutex> guard(lock_);
  const uint32_t id = next_client_id_++;
  clients_[id] = ClientContext{id, display_id, true};
  *client_id = id;
  return kErrorNone;
}

DisplayError ColorManager::UnRegisterClient(uint32_t client_id) {
  std::lock_guard<std::mutex> guard(lock_);
  clients_.erase(client_id);
  return kErrorNone;
}

bool ColorManager::CheckIfValidClient(uint32_t client_id) {
  std::lock_guard<std::mutex> guard(lock_);
  auto it = clients_.find(client_id);
  return it != clients_.end() && it->second.active;
}

bool ColorManager::CheckIfValidClient(uint32_t client_id, ClientContext* out_ctx) {
  std::lock_guard<std::mutex> guard(lock_);
  auto it = clients_.find(client_id);
  if (it == clients_.end() || !it->second.active) return false;
  if (out_ctx) *out_ctx = it->second;
  return true;
}

DisplayError ColorManager::ColorIntfSetDisplayMode(PPFeaturesConfig* out_cfg, uint32_t flags, int32_t mode_id) {
  (void)out_cfg; (void)flags;
  std::lock_guard<std::mutex> guard(lock_);
  active_mode_id_ = mode_id;
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfGetNumDisplayModes(PPFeaturesConfig* out_cfg, uint32_t flags, uint32_t* mode_cnt) {
  (void)out_cfg; (void)flags;
  if (!mode_cnt) return kErrorParameters;
  std::lock_guard<std::mutex> guard(lock_);
  *mode_cnt = static_cast<uint32_t>(modes_.size());
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfEnumerateDisplayModes(PPFeaturesConfig* out_cfg, uint32_t flags, SDEDisplayMode* modes, uint32_t* mode_cnt) {
  (void)out_cfg; (void)flags;
  if (!modes || !mode_cnt) return kErrorParameters;
  std::lock_guard<std::mutex> guard(lock_);
  const uint32_t n = std::min<uint32_t>(*mode_cnt, static_cast<uint32_t>(modes_.size()));
  for (uint32_t i = 0; i < n; ++i) {
    modes[i].mode_id = modes_[i].info.id;
    modes[i].mode_type = modes_[i].info.type;
    modes[i].name = modes_[i].info.name;
    modes[i].attributes = modes_[i].attributes;
  }
  *mode_cnt = n;
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfGetModeID(PPFeaturesConfig* out_cfg, uint32_t flags,
                                              const std::vector<std::pair<std::string, std::string>>& attrs,
                                              int32_t* mode_id, bool* is_exact) {
  (void)out_cfg; (void)flags; (void)attrs;
  if (!mode_id || !is_exact) return kErrorParameters;
  std::lock_guard<std::mutex> guard(lock_);
  *mode_id = default_mode_id_;
  *is_exact = false;
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfGetModeInfo(PPFeaturesConfig* out_cfg, uint32_t flags, int32_t mode_id,
                                                std::vector<std::pair<std::string, std::string>>* attrs) {
  (void)out_cfg; (void)flags;
  if (!attrs) return kErrorParameters;
  std::lock_guard<std::mutex> guard(lock_);
  for (const auto& m : modes_) {
    if (m.info.id == mode_id) {
      *attrs = m.attributes;
      return kErrorNone;
    }
  }
  return kErrorParameters;
}

DisplayError ColorManager::ColorIntfGetDefaultModeID(PPFeaturesConfig* out_cfg, uint32_t flags, int32_t* mode_id) {
  (void)out_cfg; (void)flags;
  if (!mode_id) return kErrorParameters;
  std::lock_guard<std::mutex> guard(lock_);
  *mode_id = default_mode_id_;
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfGetActiveModeInfo(int32_t disp_id, disp_mode_info* info) {
  if (!info) return kErrorParameters;
  std::lock_guard<std::mutex> guard(lock_);
  info->mode_id = active_mode_id_;
  info->disp_id = static_cast<uint32_t>(disp_id);
  info->mode_type = 0u;
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfSetColorTransform(PPFeaturesConfig* out_cfg, uint32_t flags,
                                                      uint32_t length, const double* matrix) {
  if (!out_cfg || !matrix || length < 9u || !simd::ValidateAllFiniteF64(matrix, length)) {
    return kErrorParameters;
  }
  auto* node = new (std::nothrow) PccFeatureNode();
  if (!node) return kErrorMemory;
  node->feature_version_ = kAbiVerSDEPccV6;
  node->feature_id_ = kGlobalColorFeaturePcc;
  node->disp_id_ = flags;

  StcPccCoeff r{};
  StcPccCoeff g{};
  StcPccCoeff b{};
  if (length >= 16u) {
    // Android HWC / SurfaceFlinger 4x4 column-major color transform matrix.
    r.r = matrix[0];  r.g = matrix[4];  r.b = matrix[8];  r.c = matrix[12];
    g.r = matrix[1];  g.g = matrix[5];  g.b = matrix[9];  g.c = matrix[13];
    b.r = matrix[2];  b.g = matrix[6];  b.b = matrix[10]; b.c = matrix[14];
  } else {
    r.r = matrix[0];  r.g = matrix[1];  r.b = matrix[2];
    g.r = matrix[3];  g.g = matrix[4];  g.b = matrix[5];
    b.r = matrix[6];  b.g = matrix[7];  b.b = matrix[8];
  }

  constexpr double kEps = 1e-6;
  const bool is_identity =
      std::fabs(r.r - 1.0) < kEps && std::fabs(g.g - 1.0) < kEps && std::fabs(b.b - 1.0) < kEps &&
      std::fabs(r.g) < kEps && std::fabs(r.b) < kEps && std::fabs(r.c) < kEps &&
      std::fabs(g.r) < kEps && std::fabs(g.b) < kEps && std::fabs(g.c) < kEps &&
      std::fabs(b.r) < kEps && std::fabs(b.g) < kEps && std::fabs(b.c) < kEps;

  node->enable_flags_ = is_identity ? kAbiOpsDisable : kAbiOpsEnable;
  ConvertStcPccChannel(r, &node->cfg.red);
  ConvertStcPccChannel(g, &node->cfg.green);
  ConvertStcPccChannel(b, &node->cfg.blue);
  node->cfg.flags = 0u;
  return InstallRealPPFeature(out_cfg, kGlobalColorFeaturePcc, node);
}

DisplayError ColorManager::ColorIntfConvertFeature(uint32_t display_id,
                                                   const snapdragoncolor::HwConfigPayload& payload,
                                                   PPFeaturesConfig* out_cfg) {
  if (!out_cfg) return kErrorParameters;
  const std::string& asset = payload.hw_asset;
  if (asset == "PostBlendPCC") {
    return ConvertPCCToPPFeature(display_id, payload, out_cfg);
  }
  if (asset == "PostBlendIGC") {
    return ConvertIGCToPPFeature(display_id, payload, out_cfg);
  }
  if (asset == "PostBlendGC") {
    return ConvertGCToPPFeature(display_id, payload, out_cfg);
  }
  if (asset == "PostBlendGamut") {
    return ConvertGamutToPPFeature(display_id, payload, out_cfg);
  }
  if (asset == "PostBlendPa") {
    return ConvertPAToPPFeature(display_id, payload, out_cfg);
  }
  if (asset == "PostBlendDither") {
    return ConvertDitherToPPFeature(display_id, payload, out_cfg);
  }
  // Optional/vendor-only post-blend assets (PostBlendHdrBlob, PostBlendDE,
  // PostBlendGameBlob, PostBlendCWBDither, PostBlendPaDither): return kErrorNone cleanly
  // so SDM ApplySwAssets / ConvertToPPFeatures does not abort the commit.
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfPCCMultiply(pcc_coeff_data* a, pcc_coeff_data* b, pcc_coeff_data* out) {
  if (!a || !b || !out) return kErrorParameters;
  pcc_coeff_data res{};
  // 3x3 linear matrix multiply (indices 1=r, 2=g, 3=b) + affine offset (index 0=c)
  const double* ar = a->r_coeff;
  const double* ag = a->g_coeff;
  const double* ab = a->b_coeff;
  const double* br = b->r_coeff;
  const double* bg = b->g_coeff;
  const double* bb = b->b_coeff;
  res.r_coeff[0] = ar[0] + ar[1] * br[0] + ar[2] * bg[0] + ar[3] * bb[0];
  res.g_coeff[0] = ag[0] + ag[1] * br[0] + ag[2] * bg[0] + ag[3] * bb[0];
  res.b_coeff[0] = ab[0] + ab[1] * br[0] + ab[2] * bg[0] + ab[3] * bb[0];
  for (size_t j = 1u; j <= 3u; ++j) {
    res.r_coeff[j] = ar[1] * br[j] + ar[2] * bg[j] + ar[3] * bb[j];
    res.g_coeff[j] = ag[1] * br[j] + ag[2] * bg[j] + ag[3] * bb[j];
    res.b_coeff[j] = ab[1] * br[j] + ab[2] * bg[j] + ab[3] * bb[j];
  }
  *out = res;
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfCombineColorModes() { return kErrorNone; }

DisplayError ColorManager::ColorIntfGameEnhancementSupported(bool* supported) {
  if (!supported) return kErrorParameters;
  *supported = true;
  return kErrorNone;
}

DisplayError ColorManager::ColorSVCRequestRoute(const PPDisplayAPIPayload& in_payload,
                                                PPDisplayAPIPayload* out_payload,
                                                PPFeaturesConfig* out_cfg,
                                                PPPendingParams* pending) {
  (void)in_payload; (void)out_payload; (void)out_cfg; (void)pending;
  return kErrorNone;
}

DisplayError ColorManager::ApplyDefaultDisplayMode(PPFeaturesConfig* out_cfg) {
  (void)out_cfg;
  std::lock_guard<std::mutex> guard(lock_);
  active_mode_id_ = default_mode_id_;
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfSetSprInterface(std::shared_ptr<SPRIntf> spr_intf) {
  std::lock_guard<std::mutex> guard(lock_);
  spr_intf_ = std::move(spr_intf);
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfSetHdrInterface(void* hdr_intf) {
  std::lock_guard<std::mutex> guard(lock_);
  hdr_intf_ = hdr_intf;
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfGetActiveColorParam(uint32_t param_id, uint32_t size, void* out) {
  if (!out || size == 0u) return kErrorParameters;
  std::lock_guard<std::mutex> guard(lock_);
  auto it = active_params_.find(param_id);
  if (it == active_params_.end() || it->second.size() > size) return kErrorParameters;
  simd::FastCopy64B(out, it->second.data(), it->second.size());
  return kErrorNone;
}

DisplayError ColorManager::ColorIntfSetActiveColorParam(uint32_t param_id, uint32_t size, void* in) {
  if (!in || size == 0u) return kErrorParameters;
  std::lock_guard<std::mutex> guard(lock_);
  auto& buf = active_params_[param_id];
  buf.resize(size);
  simd::FastCopy64B(buf.data(), in, size);
  return kErrorNone;
}

DisplayError ColorManager::ConvertPCCToPPFeature(uint32_t display_id, const snapdragoncolor::HwConfigPayload& payload, PPFeaturesConfig* out_cfg) {
  const void* raw = payload.hw_payload.get();
  if (!out_cfg || !raw || payload.hw_payload_len < sizeof(StcPccConfig)) return kErrorParameters;
  const auto* stc = static_cast<const StcPccConfig*>(raw);
  auto* node = new (std::nothrow) PccFeatureNode();
  if (!node) return kErrorMemory;
  node->feature_version_ = kAbiVerSDEPccV6;
  node->feature_id_ = kGlobalColorFeaturePcc;
  node->disp_id_ = display_id;
  const bool degenerate_zero =
      std::fabs(stc->pcc_info.r.r) < 1e-6 && std::fabs(stc->pcc_info.g.g) < 1e-6 &&
      std::fabs(stc->pcc_info.b.b) < 1e-6 && std::fabs(stc->pcc_info.r.g) < 1e-6 &&
      std::fabs(stc->pcc_info.r.b) < 1e-6 && std::fabs(stc->pcc_info.g.r) < 1e-6 &&
      std::fabs(stc->pcc_info.g.b) < 1e-6 && std::fabs(stc->pcc_info.b.r) < 1e-6 &&
      std::fabs(stc->pcc_info.b.g) < 1e-6;
  if (stc->enabled && !degenerate_zero) {
    node->enable_flags_ = kAbiOpsEnable;
    ConvertStcPccChannel(stc->pcc_info.r, &node->cfg.red);
    ConvertStcPccChannel(stc->pcc_info.g, &node->cfg.green);
    ConvertStcPccChannel(stc->pcc_info.b, &node->cfg.blue);
    node->cfg.flags = 0u;
  } else {
    node->enable_flags_ = kAbiOpsDisable;
  }
  return InstallRealPPFeature(out_cfg, kGlobalColorFeaturePcc, node);
}

DisplayError ColorManager::ConvertIGCToPPFeature(uint32_t display_id, const snapdragoncolor::HwConfigPayload& payload, PPFeaturesConfig* out_cfg) {
  const void* raw = payload.hw_payload.get();
  if (!out_cfg || !raw || payload.hw_payload_len < sizeof(StcGammaPostBlendConfig)) return kErrorParameters;
  const auto* stc = static_cast<const StcGammaPostBlendConfig*>(raw);
  auto* node = new (std::nothrow) IgcV50FeatureNode();
  if (!node) return kErrorMemory;
  node->feature_version_ = kAbiVerSDEIgcV50;
  node->feature_id_ = kGlobalColorFeatureIgc;
  node->disp_id_ = display_id;
  const size_t n = std::min({stc->r.size(), stc->g.size(), stc->b.size()});
  if (stc->enabled && (n == 256u || n == 257u || n == 385u)) {
    const size_t out_n = (n == 256u) ? 257u : n;
    node->enable_flags_ = kAbiOpsEnable;
    node->c0_c1_buf.resize(out_n);
    node->c2_buf.resize(out_n);
    for (size_t i = 0; i < n; ++i) {
      const uint32_t g = stc->g[i] & 0xFFFFu;
      const uint32_t b = stc->b[i] & 0xFFFFu;
      const uint32_t r = stc->r[i] & 0xFFFFu;
      node->c0_c1_buf[i] = g | (b << 16);
      node->c2_buf[i] = r;
    }
    if (n == 256u) {
      node->c0_c1_buf[256] = node->c0_c1_buf[255];
      node->c2_buf[256] = node->c2_buf[255];
    }
    node->cfg.table_fmt = 0u;
    node->cfg.len = static_cast<uint32_t>(out_n);
    node->cfg.c0_c1_data = reinterpret_cast<uint64_t>(node->c0_c1_buf.data());
    node->cfg.c2_data = reinterpret_cast<uint64_t>(node->c2_buf.data());
    node->cfg.strength = stc->dither_strength;
    node->cfg.flags = (stc->dither_en ? kAbiIgcDitherEn : 0u) |
                      (out_n == 385u ? kAbiIgcHighPrecEn : 0u);
  } else {
    node->enable_flags_ = kAbiOpsDisable;
  }
  return InstallRealPPFeature(out_cfg, kGlobalColorFeatureIgc, node);
}

DisplayError ColorManager::ConvertGCToPPFeature(uint32_t display_id, const snapdragoncolor::HwConfigPayload& payload, PPFeaturesConfig* out_cfg) {
  const void* raw = payload.hw_payload.get();
  if (!out_cfg || !raw || payload.hw_payload_len < sizeof(StcGammaPostBlendConfig)) return kErrorParameters;
  const auto* stc = static_cast<const StcGammaPostBlendConfig*>(raw);
  auto* node = new (std::nothrow) PgcFeatureNode();
  if (!node) return kErrorMemory;
  node->feature_version_ = kAbiVerSDEPgcV2;
  node->feature_id_ = kGlobalColorFeaturePgc;
  node->disp_id_ = display_id;
  const size_t n = std::min({stc->r.size(), stc->g.size(), stc->b.size()});
  if (stc->enabled && (n == 1024u || n == 1280u)) {
    node->enable_flags_ = kAbiOpsEnable;
    node->c0_buf.resize(n);
    node->c1_buf.resize(n);
    node->c2_buf.resize(n);
    simd::ClampLutU32(stc->g.data(), node->c0_buf.data(), n, 0u, 0x3FFu);
    simd::ClampLutU32(stc->b.data(), node->c1_buf.data(), n, 0u, 0x3FFu);
    simd::ClampLutU32(stc->r.data(), node->c2_buf.data(), n, 0u, 0x3FFu);
    node->cfg.len = static_cast<uint32_t>(n);
    node->cfg.c0_data = node->c0_buf.data();
    node->cfg.c1_data = node->c1_buf.data();
    node->cfg.c2_data = node->c2_buf.data();
    node->cfg.flags = (n == 1280u) ? kAbiPgcHighPrecMode : 0u;
  } else {
    node->enable_flags_ = kAbiOpsDisable;
  }
  return InstallRealPPFeature(out_cfg, kGlobalColorFeaturePgc, node);
}

DisplayError ColorManager::ConvertGamutToPPFeature(uint32_t display_id, const snapdragoncolor::HwConfigPayload& payload, PPFeaturesConfig* out_cfg) {
  const void* raw = payload.hw_payload.get();
  if (!out_cfg || !raw || payload.hw_payload_len < sizeof(StcGamutConfig)) return kErrorParameters;
  const auto* stc = static_cast<const StcGamutConfig*>(raw);
  auto* node = new (std::nothrow) GamutFeatureNode();
  if (!node) return kErrorMemory;
  node->feature_version_ = kAbiVerSDEGamutV4;
  node->feature_id_ = kGlobalColorFeatureGamut;
  node->disp_id_ = display_id;
  const uint32_t n = std::min<uint32_t>(stc->gamut_info.num_entries, 4913u);
  if (stc->enabled && (n == 4913u || n == 2197u || n == 125u)) {
    node->enable_flags_ = kAbiOpsEnable;
    const uint32_t fine_sizes[4] = {1229u, 1228u, 1228u, 1228u};
    const uint32_t coarse13_sizes[4] = {550u, 549u, 549u, 549u};
    const uint32_t coarse5_sizes[4] = {32u, 31u, 31u, 31u};
    const uint32_t* sizes = (n == 4913u) ? fine_sizes : ((n == 2197u) ? coarse13_sizes : coarse5_sizes);
    // GAMUT_FINE_MODE=1 (17x17x17), GAMUT_COARSE_MODE=2 (5x5x5), GAMUT_COARSE_13_MODE=3 (13x13x13)
    const uint32_t dim = (n == 4913u) ? 17u : ((n == 2197u) ? 13u : 5u);
    node->cfg.mode = (n == 4913u) ? 1u : ((n == 2197u) ? 3u : 2u);
    node->cfg.map_en = 0u;
    const uint32_t alloc_stride = (n == 4913u) ? 1229u : ((n == 2197u) ? 550u : 32u);
    for (uint32_t t = 0; t < 4u; ++t) {
      node->c0_buf[t].resize(alloc_stride, 0u);
      node->c1_c2_buf[t].resize(alloc_stride, 0u);
      node->cfg.tbl_size[t] = sizes[t];
      node->cfg.c0_data[t] = node->c0_buf[t].data();
      node->cfg.c1_c2_data[t] = node->c1_c2_buf[t].data();
    }
    // Stock PPAlgorithm::ConvertGamutCoeff channel packing:
    // c0 = out.r, c1 = out.b (low 12b), c2 = out.g (high 12b << 16).
    for (uint32_t i = 0; i < n; ++i) {
      const uint32_t row = i & 3u;
      const uint32_t col = i >> 2u;
      const auto& out_rgb = stc->gamut_info.entries[i].out;
      node->c0_buf[row][col] = std::min<uint32_t>(out_rgb.r, 0xFFFu);
      node->c1_c2_buf[row][col] =
          std::min<uint32_t>(out_rgb.b, 0xFFFu) |
          (std::min<uint32_t>(out_rgb.g, 0xFFFu) << 16);
    }
    if (stc->gamut_info.uniform == 0u) {
      const uint32_t segs = dim - 1u;
      const auto& ents = stc->gamut_info.entries;
      const bool r_fastest = (ents[1].in.r > ents[0].in.r);
      const uint32_t r_stride = r_fastest ? 1u : (dim * dim);
      const uint32_t g_stride = dim;
      const uint32_t b_stride = r_fastest ? (dim * dim) : 1u;
      bool valid_map = true;
      for (uint32_t k = 0; k < segs && k < 16u; ++k) {
        const uint32_t r0 = ents[k * r_stride].in.r;
        const uint32_t r1 = ents[(k + 1u) * r_stride].in.r;
        const uint32_t g0 = ents[k * g_stride].in.g;
        const uint32_t g1 = ents[(k + 1u) * g_stride].in.g;
        const uint32_t b0 = ents[k * b_stride].in.b;
        const uint32_t b1 = ents[(k + 1u) * b_stride].in.b;
        if (r1 <= r0 || g1 <= g0 || b1 <= b0 ||
            r0 > 0xFFFu || g0 > 0xFFFu || b0 > 0xFFFu ||
            (r1 - r0) < 9u || (g1 - g0) < 9u || (b1 - b0) < 9u) {
          valid_map = false;
          break;
        }
        const uint32_t sr = (0x100000u / (r1 - r0)) & 0x1FFFFu;
        const uint32_t sg = (0x100000u / (g1 - g0)) & 0x1FFFFu;
        const uint32_t sb = (0x100000u / (b1 - b0)) & 0x1FFFFu;
        node->scale_off_buf[0][k] = (sr << 12) | (r0 & 0xFFFu);
        node->scale_off_buf[1][k] = (sg << 12) | (g0 & 0xFFFu);
        node->scale_off_buf[2][k] = (sb << 12) | (b0 & 0xFFFu);
      }
      if (valid_map) {
        for (uint32_t k = segs; k < 16u; ++k) {
          node->scale_off_buf[0][k] = 0xFFFu;
          node->scale_off_buf[1][k] = 0xFFFu;
          node->scale_off_buf[2][k] = 0xFFFu;
        }
        node->cfg.map_en = 1u;
        for (uint32_t c = 0; c < 3u; ++c) {
          node->cfg.tbl_scale_off_sz[c] = 16u;
          node->cfg.scale_off_data[c] = node->scale_off_buf[c];
        }
      }
    }
  } else {
    node->enable_flags_ = kAbiOpsDisable;
  }
  return InstallRealPPFeature(out_cfg, kGlobalColorFeatureGamut, node);
}

DisplayError ColorManager::ConvertPAToPPFeature(uint32_t display_id, const snapdragoncolor::HwConfigPayload& payload, PPFeaturesConfig* out_cfg) {
  const void* raw = payload.hw_payload.get();
  if (!out_cfg || !raw || payload.hw_payload_len < sizeof(StcPaConfig)) return kErrorParameters;
  const auto* stc = static_cast<const StcPaConfig*>(raw);
  auto* node = new (std::nothrow) PaFeatureNode();
  if (!node) return kErrorMemory;
  node->feature_version_ = kAbiVerSDEPaV2;
  node->feature_id_ = kGlobalColorFeaturePaV2;
  node->disp_id_ = display_id;
  const bool has_hsic = stc->enabled && ((stc->feature_flags & 0x1ULL) != 0ULL);
  if (has_hsic) {
    const auto& g = stc->global_pa;
    const int32_t hue_clamped = std::clamp(g.hue, -180, 180);
    const float sat_clamped = std::isfinite(g.sat) ? std::clamp(g.sat, -1.0f, 1.0f) : 0.0f;
    const float val_clamped = std::isfinite(g.val) ? std::clamp(g.val, -255.0f, 255.0f) : 0.0f;
    const float cont_clamped = std::isfinite(g.cont) ? std::clamp(g.cont, -1.0f, 1.0f) : 0.0f;
    const float thresh_clamped = std::isfinite(g.sat_thresh) ? std::clamp(g.sat_thresh, 0.0f, 1.0f) : 0.0f;

    const uint32_t hw_hue = static_cast<uint32_t>((hue_clamped * 768) / 180) & 0xFFFu;
    const uint32_t hw_sat = static_cast<uint32_t>(static_cast<int32_t>(sat_clamped * 65.0f)) & 0xFFu;
    const uint32_t hw_sat_thresh = static_cast<uint32_t>(static_cast<int32_t>(thresh_clamped * 255.0f)) & 0xFFu;
    const uint32_t hw_val = static_cast<uint32_t>(static_cast<int32_t>((val_clamped / 255.0f) * 65.0f)) & 0xFFu;
    const uint32_t hw_cont = static_cast<uint32_t>(static_cast<int32_t>(cont_clamped * 65.0f)) & 0xFFu;

    node->enable_flags_ = kAbiOpsEnable | kAbiPaHueEnable | kAbiPaSatEnable |
                          kAbiPaValEnable | kAbiPaContEnable;
    node->cfg.mode = kAbiPAHueMask | kAbiPASatMask | kAbiPAValMask | kAbiPAContrastMask;
    node->cfg.hue_adj = hw_hue;
    node->cfg.sat_adj = hw_sat | (hw_sat_thresh << 8);
    node->cfg.val_adj = hw_val;
    node->cfg.cont_adj = hw_cont;
  } else {
    node->enable_flags_ = kAbiOpsDisable;
  }
  return InstallRealPPFeature(out_cfg, kGlobalColorFeaturePaV2, node);
}

DisplayError ColorManager::ConvertDitherToPPFeature(uint32_t display_id, const snapdragoncolor::HwConfigPayload& payload, PPFeaturesConfig* out_cfg) {
  const void* raw = payload.hw_payload.get();
  if (!out_cfg || !raw || payload.hw_payload_len < sizeof(StcDitherConfig)) return kErrorParameters;
  const auto* stc = static_cast<const StcDitherConfig*>(raw);
  auto* node = new (std::nothrow) DitherFeatureNode();
  if (!node) return kErrorMemory;
  node->feature_version_ = kAbiVerSDEDitherV17;
  node->feature_id_ = kGlobalColorFeatureDither;
  node->disp_id_ = display_id;
  node->enable_flags_ = stc->enabled ? kAbiOpsEnable : kAbiOpsDisable;
  if (stc->enabled) {
    node->cfg.g_y_depth = stc->g_y_depth;
    node->cfg.r_cr_depth = stc->r_cr_depth;
    node->cfg.b_cb_depth = stc->b_cb_depth;
    node->cfg.length = 16u;
    simd::FastCopy64B(node->cfg.dither_matrix, stc->matrix, sizeof(node->cfg.dither_matrix));
    node->cfg.temporal_en = stc->temp_md;
    node->cfg.flags = stc->flags;
  }
  return InstallRealPPFeature(out_cfg, kGlobalColorFeatureDither, node);
}

DisplayError ColorManager::ConvertPaDitherToPPFeature(uint32_t display_id, const snapdragoncolor::HwConfigPayload& payload, PPFeaturesConfig* out_cfg) {
  (void)display_id;
  (void)payload;
  (void)out_cfg;
  return kErrorNone;
}

DisplayError ColorManager::AddFeature(PPFeaturesConfig* out_cfg, uint32_t feature_id, PPFeatureInfo* info, uint32_t flags) {
  (void)flags;
  if (!out_cfg || !info || feature_id >= kGlobalColorFeatureMax) return kErrorParameters;
  // Note: Caller's PPFeaturesConfig (from libsdmcore.so) embeds Locker (pthread_mutex_t) at +8.
  // Do not overwrite out_cfg with a local layout; cache payload internally instead.
  std::lock_guard<std::mutex> guard(lock_);
  if (!info->payload.empty()) {
    active_params_[feature_id] = info->payload;
  }
  return kErrorNone;
}

DisplayError ColorManager::GetPPFeatureVersion(PPGlobalColorFeatureID feature_id, uint32_t* version) {
  if (!version || feature_id >= kGlobalColorFeatureMax) return kErrorParameters;
  *version = ColorAPIVersioning::kSDEColorFeatureV17;
  return kErrorNone;
}

DisplayError ColorManager::GetHWFeatureVersionInfo(uint32_t feature_id, version_info* info) {
  return ColorAPIVersioning::GetAPIBlobVersion(feature_id, info);
}

uint64_t ColorManager::GetTimeOfDayMs() noexcept {
  struct timeval tv{};
  if (::gettimeofday(&tv, nullptr) != 0) return 0u;
  return static_cast<uint64_t>(tv.tv_sec) * 1000ull + static_cast<uint64_t>(tv.tv_usec / 1000);
}

}  // namespace sdm

extern "C" {

SDM_COLOR_EXPORT sdm::DisplayError CreateColorInterface(
    uint16_t version,
    int32_t display_id,
    sdm::SDMDisplayType type,
    const sdm::PPHWAttributes& hw_attr,
    sdm::ColorInterface** interface) {
  (void)version;
  if (!interface) return sdm::kErrorParameters;
  sdm::ColorManager* mgr = sdm::ColorManager::AcquireColorManager(display_id, type, hw_attr);
  if (!mgr) return sdm::kErrorMemory;
  *interface = mgr;
  return sdm::kErrorNone;
}

SDM_COLOR_EXPORT sdm::DisplayError DestroyColorInterface(int32_t display_id) {
  return sdm::ColorManager::ReleaseColorManager(display_id);
}

SDM_COLOR_EXPORT sdm::ColorModeInterface* GetColorModeInterface(
    int32_t display_id,
    sdm::SDMDisplayType type) {
  sdm::PPHWAttributes default_attr{};
  return sdm::ColorManager::AcquireColorManager(display_id, type, default_attr);
}

SDM_COLOR_EXPORT sdm::CombineModeInterface* GetCombineModeInterface() {
  static sdm::CombineModeImp instance;
  return &instance;
}

SDM_COLOR_EXPORT void ReleaseColorModeInterface(int32_t display_id) {
  (void)display_id;
}

}  // extern "C"
