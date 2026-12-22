#include "qdcm_json_mode_parser.h"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <new>
#include <sys/stat.h>
#include <tuple>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace {

constexpr double kPccCoeffMin = -32.0;
constexpr double kPccCoeffMax = 32.0;
constexpr uint32_t kMaxLutValueU32 = 0x3FFFu;
constexpr uint32_t kMaxGamutEntries = 17u * 17u * 17u;
constexpr uint32_t kMergeRuleVersionMajor = 1u;
constexpr uint32_t kMergeRuleVersionMinor = 0u;

struct FileCloser {
  void operator()(FILE* fp) const noexcept {
    if (fp != nullptr) {
      std::fclose(fp);
    }
  }
};

// Handwritten AArch64 NEON hot-path helpers (STRICTLY NO SVE/SVE2)
[[maybe_unused]] void FastCopy64B(void* dst, const void* src, size_t bytes) noexcept {
  if (dst == nullptr || src == nullptr || bytes == 0) {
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
#if defined(__aarch64__)
  size_t offset = 0;
  while (offset + 64u <= bytes) {
    const uint8x16_t v0 = vld1q_u8(s + offset + 0u);
    const uint8x16_t v1 = vld1q_u8(s + offset + 16u);
    const uint8x16_t v2 = vld1q_u8(s + offset + 32u);
    const uint8x16_t v3 = vld1q_u8(s + offset + 48u);
    vst1q_u8(d + offset + 0u, v0);
    vst1q_u8(d + offset + 16u, v1);
    vst1q_u8(d + offset + 32u, v2);
    vst1q_u8(d + offset + 48u, v3);
    offset += 64u;
  }
  if (offset < bytes) {
    std::memcpy(d + offset, s + offset, bytes - offset);
  }
#else
  std::memcpy(d, s, bytes);
#endif
}

[[maybe_unused]] size_t ValidateFiniteAndClamp4Wide(float* dst,
                                                    const float* src,
                                                    size_t count,
                                                    float lo,
                                                    float hi,
                                                    float fallback) noexcept {
  if (dst == nullptr || src == nullptr || count == 0) {
    return 0;
  }
  size_t sanitized = 0;
  size_t i = 0;
#if defined(__aarch64__)
  const float32x4_t v_lo = vdupq_n_f32(lo);
  const float32x4_t v_hi = vdupq_n_f32(hi);
  const float32x4_t v_fb = vdupq_n_f32(fallback);
  const uint32x4_t v_exp_mask = vdupq_n_u32(0x7F800000u);

  for (; i + 4u <= count; i += 4u) {
    const float32x4_t v = vld1q_f32(src + i);
    const uint32x4_t bits = vreinterpretq_u32_f32(v);
    const uint32x4_t is_nonfinite = vceqq_u32(vandq_u32(bits, v_exp_mask), v_exp_mask);
    const float32x4_t clean = vbslq_f32(is_nonfinite, v_fb, v);
    const float32x4_t clamped = vmaxq_f32(vminq_f32(clean, v_hi), v_lo);
    vst1q_f32(dst + i, clamped);

    uint32_t lane_mask[4] = {0, 0, 0, 0};
    vst1q_u32(lane_mask, is_nonfinite);
    for (int k = 0; k < 4; ++k) {
      if (lane_mask[k] != 0u) {
        ++sanitized;
      }
    }
  }
#endif
  for (; i < count; ++i) {
    float v = src[i];
    if (!std::isfinite(v)) {
      v = fallback;
      ++sanitized;
    }
    if (v < lo) v = lo;
    else if (v > hi) v = hi;
    dst[i] = v;
  }
  return sanitized;
}

void ValidateAndClampLutU32(uint32_t* dst,
                            const uint32_t* src,
                            size_t count,
                            uint32_t max_val) noexcept {
  if (dst == nullptr || src == nullptr || count == 0) {
    return;
  }
  size_t i = 0;
#if defined(__aarch64__)
  const uint32x4_t v_max = vdupq_n_u32(max_val);
  for (; i + 4u <= count; i += 4u) {
    const uint32x4_t v = vld1q_u32(src + i);
    vst1q_u32(dst + i, vminq_u32(v, v_max));
  }
#endif
  for (; i < count; ++i) {
    dst[i] = (src[i] > max_val) ? max_val : src[i];
  }
}

double ClampFiniteDouble(double v, double lo, double hi) noexcept {
  if (!std::isfinite(v)) {
    return 0.0;
  }
  if (v < lo) return lo;
  if (v > hi) return hi;
  return v;
}

std::vector<uint32_t> ParseU32Array(const Json::Value& arr, size_t cap, uint32_t max_val) {
  std::vector<uint32_t> out;
  if (!arr.isArray()) {
    return out;
  }
  const size_t n = std::min<size_t>(arr.size(), cap);
  out.resize(n);
  for (size_t i = 0; i < n; ++i) {
    out[i] = arr[static_cast<Json::ArrayIndex>(i)].asUInt();
  }
  ValidateAndClampLutU32(out.data(), out.data(), out.size(), max_val);
  return out;
}

}  // namespace

namespace qdcm {

size_t HwAssetIGC::size_ = kDefaultIgcSize;
size_t HwAssetGC::size_ = kDefaultGcSize;

namespace stc_mode_merge_caps {

uint32_t GetMergeables(uint16_t mask) { return static_cast<uint32_t>(mask); }
uint32_t GetPostBlendDEMergeOps(uint16_t mask) { return (mask & 0x1u) ? kDEMergeOverride : kDEMergeNone; }
uint32_t GetPostBlendGCMergeOps(uint16_t mask) { return (mask & 0x2u) ? kGCMergeOverride : kGCMergeNone; }
uint32_t GetPostBlendIGCMergeOps(uint16_t mask) { return (mask & 0x4u) ? kIGCMergeOverride : kIGCMergeNone; }
uint32_t GetPostBlendPCCMergeOps(uint16_t mask) { return (mask & 0x8u) ? kPCCMergeMultiply : kPCCMergeNone; }
uint32_t GetPostBlendGamutMergeOps(uint16_t mask) { return (mask & 0x10u) ? kGamutMergeOverride : kGamutMergeNone; }
uint32_t GetPostBlendDitherMergeOps(uint16_t mask) { return (mask & 0x20u) ? kDitherMergeOverride : kDitherMergeNone; }
uint32_t GetPostBlendHdrBlobMergeOps(uint16_t mask) { return (mask & 0x40u) ? kHdrBlobMergeOverride : kHdrBlobMergeNone; }
uint32_t GetPostBlendGameBlobMergeOps(uint16_t mask) { return (mask & 0x80u) ? kGameBlobMergeOverride : kGameBlobMergeNone; }
uint32_t GetPostBlendPaDitherMergeOps(uint16_t mask) { return (mask & 0x100u) ? kPaDitherMergeOverride : kPaDitherMergeNone; }
uint32_t GetPostBlendPaGlobalMergeOps(uint16_t mask) { return (mask & 0x200u) ? kPaGlobalMergeOverride : kPaGlobalMergeNone; }
uint32_t GetPostBlendPaMultiZoneMergeOps(uint16_t mask) { return (mask & 0x400u) ? kPaMultiZoneMergeOverride : kPaMultiZoneMergeNone; }
uint32_t GetPostBlendPaMemoryColorsMergeOps(uint16_t mask) { return (mask & 0x800u) ? kPaMemoryColorsMergeOverride : kPaMemoryColorsMergeNone; }

}  // namespace stc_mode_merge_caps

HwAssetsCommonData::HwAssetsCommonData(Json::Value& root) {
  if (!root.isObject()) {
    return;
  }
  const auto load_map = [](const Json::Value& obj,
                           std::unordered_map<std::string, Json::Value>& dst) {
    if (!obj.isObject()) return;
    for (const auto& name : obj.getMemberNames()) {
      dst[name] = obj[name];
    }
  };
  load_map(root["gc"], gc_map_);
  load_map(root["igc"], igc_map_);
  load_map(root["gamut"], gamut_map_);
}

Json::Value HwAssetsCommonData::GetGc(std::string key) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = gc_map_.find(key);
  return (it != gc_map_.end()) ? it->second : Json::Value();
}

Json::Value HwAssetsCommonData::GetIgc(std::string key) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = igc_map_.find(key);
  return (it != igc_map_.end()) ? it->second : Json::Value();
}

Json::Value HwAssetsCommonData::GetGamut(std::string key) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = gamut_map_.find(key);
  return (it != gamut_map_.end()) ? it->second : Json::Value();
}

// HwAssetHDR
HwAssetHDR::HwAssetHDR(stc_mode_merge_caps::StcPostBlendHdrBlobMergeOp op,
                       std::shared_ptr<HwAssetHDR> left,
                       std::shared_ptr<HwAssetHDR> right)
    : merge_op_(op) {
  if (op == stc_mode_merge_caps::kHdrBlobMergeOverride && right) {
    cfg_ = right->cfg_;
  } else if (left) {
    cfg_ = left->cfg_;
  }
}
void HwAssetHDR::SetIdentity() { cfg_ = HdrConfig{}; }
Json::Value HwAssetHDR::AsJV() {
  Json::Value v(Json::objectValue);
  v["enabled"] = cfg_.enabled;
  v["version"] = cfg_.version;
  return v;
}
void HwAssetHDR::SetConfig(const Json::Value& jv) {
  if (!jv.isObject()) return;
  cfg_.enabled = jv.get("enabled", false).asBool();
  cfg_.version = jv.get("version", 1u).asUInt();
}
void HwAssetHDR::SetConfig(const HdrConfig& cfg) { cfg_ = cfg; }
QdcmStcPayload HwAssetHDR::AsPayload() const {
  QdcmStcPayload p{};
  p.len = static_cast<uint32_t>(cfg_.blob.size());
  p.payload = reinterpret_cast<uint64_t>(cfg_.blob.data());
  return p;
}

// HwAssetIGC
HwAssetIGC::HwAssetIGC(stc_mode_merge_caps::StcPostBlendIGCMergeOp op,
                       std::shared_ptr<HwAssetIGC> left,
                       std::shared_ptr<HwAssetIGC> right)
    : merge_op_(op) {
  if (op == stc_mode_merge_caps::kIGCMergeOverride && right) {
    cfg_ = right->cfg_;
  } else if (left) {
    cfg_ = left->cfg_;
  }
}
void HwAssetIGC::SetIdentity() {
  cfg_ = GammaPostBlendConfig{};
  cfg_.r.resize(size_, 0u);
  cfg_.g.resize(size_, 0u);
  cfg_.b.resize(size_, 0u);
}
Json::Value HwAssetIGC::AsJV() {
  Json::Value v(Json::objectValue);
  v["enabled"] = cfg_.enabled;
  v["version"] = cfg_.version;
  return v;
}
void HwAssetIGC::SetConfig(const Json::Value& jv) {
  if (!jv.isObject()) return;
  cfg_.enabled = jv.get("enabled", false).asBool();
  cfg_.version = jv.get("version", 1u).asUInt();
  cfg_.r = ParseU32Array(jv["r"], kMaxLutEntries, kMaxLutValueU32);
  cfg_.g = ParseU32Array(jv["g"], kMaxLutEntries, kMaxLutValueU32);
  cfg_.b = ParseU32Array(jv["b"], kMaxLutEntries, kMaxLutValueU32);
}
void HwAssetIGC::SetConfig(const GammaPostBlendConfig& cfg) {
  cfg_ = cfg;
  ValidateAndClampLutU32(cfg_.r.data(), cfg_.r.data(), cfg_.r.size(), kMaxLutValueU32);
  ValidateAndClampLutU32(cfg_.g.data(), cfg_.g.data(), cfg_.g.size(), kMaxLutValueU32);
  ValidateAndClampLutU32(cfg_.b.data(), cfg_.b.data(), cfg_.b.size(), kMaxLutValueU32);
}
QdcmStcPayload HwAssetIGC::AsPayload() const {
  QdcmStcPayload p{};
  p.len = static_cast<uint32_t>(
      (cfg_.r.size() + cfg_.g.size() + cfg_.b.size()) * sizeof(uint32_t));
  p.payload = reinterpret_cast<uint64_t>(cfg_.r.data());
  return p;
}

// HwAssetGC
HwAssetGC::HwAssetGC(stc_mode_merge_caps::StcPostBlendGCMergeOp op,
                     std::shared_ptr<HwAssetGC> left,
                     std::shared_ptr<HwAssetGC> right)
    : merge_op_(op) {
  if (op == stc_mode_merge_caps::kGCMergeOverride && right) {
    cfg_ = right->cfg_;
  } else if (left) {
    cfg_ = left->cfg_;
  }
}
void HwAssetGC::SetIdentity() {
  cfg_ = GammaPostBlendConfig{};
  cfg_.r.resize(size_, 0u);
  cfg_.g.resize(size_, 0u);
  cfg_.b.resize(size_, 0u);
}
Json::Value HwAssetGC::AsJV() {
  Json::Value v(Json::objectValue);
  v["enabled"] = cfg_.enabled;
  v["version"] = cfg_.version;
  return v;
}
void HwAssetGC::SetConfig(const Json::Value& jv) {
  if (!jv.isObject()) return;
  cfg_.enabled = jv.get("enabled", false).asBool();
  cfg_.version = jv.get("version", 1u).asUInt();
  cfg_.r = ParseU32Array(jv["r"], kMaxLutEntries, kMaxLutValueU32);
  cfg_.g = ParseU32Array(jv["g"], kMaxLutEntries, kMaxLutValueU32);
  cfg_.b = ParseU32Array(jv["b"], kMaxLutEntries, kMaxLutValueU32);
}
void HwAssetGC::SetConfig(const GammaPostBlendConfig& cfg) {
  cfg_ = cfg;
  ValidateAndClampLutU32(cfg_.r.data(), cfg_.r.data(), cfg_.r.size(), kMaxLutValueU32);
  ValidateAndClampLutU32(cfg_.g.data(), cfg_.g.data(), cfg_.g.size(), kMaxLutValueU32);
  ValidateAndClampLutU32(cfg_.b.data(), cfg_.b.data(), cfg_.b.size(), kMaxLutValueU32);
}
QdcmStcPayload HwAssetGC::AsPayload() const {
  QdcmStcPayload p{};
  p.len = static_cast<uint32_t>(
      (cfg_.r.size() + cfg_.g.size() + cfg_.b.size()) * sizeof(uint32_t));
  p.payload = reinterpret_cast<uint64_t>(cfg_.r.data());
  return p;
}

// HwAssetPCC
HwAssetPCC::HwAssetPCC(QdcmStcInterface* intf,
                       stc_mode_merge_caps::StcPostBlendPCCMergeOp op,
                       std::shared_ptr<HwAssetPCC> left,
                       std::shared_ptr<HwAssetPCC> right)
    : intf_(intf), merge_op_(op) {
  if (op == stc_mode_merge_caps::kPCCMergeOverride && right) {
    cfg_ = right->cfg_;
  } else if (op == stc_mode_merge_caps::kPCCMergeMultiply && left && right) {
    PccConfig l = left->cfg_;
    PccConfig r = right->cfg_;
    (void)Merge(intf, l, r);
  } else if (left) {
    cfg_ = left->cfg_;
  }
}
void HwAssetPCC::SetIdentity() {
  cfg_ = PccConfig{};
  cfg_.coeffs.r.r = 1.0;
  cfg_.coeffs.g.g = 1.0;
  cfg_.coeffs.b.b = 1.0;
}
Json::Value HwAssetPCC::AsJV() {
  Json::Value v(Json::objectValue);
  v["enabled"] = cfg_.enabled;
  v["version"] = cfg_.version;
  return v;
}
void HwAssetPCC::SetConfig(const Json::Value& jv) {
  if (!jv.isObject()) return;
  cfg_.enabled = jv.get("enabled", false).asBool();
  cfg_.version = jv.get("version", 1u).asUInt();
  ClipPccCoeffData(cfg_.coeffs);
}
void HwAssetPCC::SetConfig(const PccConfig& cfg) {
  cfg_ = cfg;
  ClipPccCoeffData(cfg_.coeffs);
}
void HwAssetPCC::SetTuningConfig(const PccConfig& cfg) { SetConfig(cfg); }
void HwAssetPCC::ClipPccCoeffs(pcc_coeff& coeff) {
  coeff.c = ClampFiniteDouble(coeff.c, kPccCoeffMin, kPccCoeffMax);
  coeff.r = ClampFiniteDouble(coeff.r, kPccCoeffMin, kPccCoeffMax);
  coeff.g = ClampFiniteDouble(coeff.g, kPccCoeffMin, kPccCoeffMax);
  coeff.b = ClampFiniteDouble(coeff.b, kPccCoeffMin, kPccCoeffMax);
  coeff.rr = ClampFiniteDouble(coeff.rr, kPccCoeffMin, kPccCoeffMax);
  coeff.gg = ClampFiniteDouble(coeff.gg, kPccCoeffMin, kPccCoeffMax);
  coeff.bb = ClampFiniteDouble(coeff.bb, kPccCoeffMin, kPccCoeffMax);
  coeff.rg = ClampFiniteDouble(coeff.rg, kPccCoeffMin, kPccCoeffMax);
  coeff.gb = ClampFiniteDouble(coeff.gb, kPccCoeffMin, kPccCoeffMax);
  coeff.rb = ClampFiniteDouble(coeff.rb, kPccCoeffMin, kPccCoeffMax);
  coeff.rgb = ClampFiniteDouble(coeff.rgb, kPccCoeffMin, kPccCoeffMax);
}
void HwAssetPCC::ClipPccCoeffData(pcc_coeff_data& data) {
  ClipPccCoeffs(data.r);
  ClipPccCoeffs(data.g);
  ClipPccCoeffs(data.b);
}
int HwAssetPCC::Merge(QdcmStcInterface* intf, PccConfig& left, PccConfig& right) {
  (void)intf;
  cfg_.enabled = left.enabled || right.enabled;
  cfg_.version = std::max(left.version, right.version);
  cfg_.coeffs.r.r = ClampFiniteDouble(left.coeffs.r.r * right.coeffs.r.r +
                                      left.coeffs.r.g * right.coeffs.g.r +
                                      left.coeffs.r.b * right.coeffs.b.r, kPccCoeffMin, kPccCoeffMax);
  cfg_.coeffs.r.g = ClampFiniteDouble(left.coeffs.r.r * right.coeffs.r.g +
                                      left.coeffs.r.g * right.coeffs.g.g +
                                      left.coeffs.r.b * right.coeffs.b.g, kPccCoeffMin, kPccCoeffMax);
  cfg_.coeffs.r.b = ClampFiniteDouble(left.coeffs.r.r * right.coeffs.r.b +
                                      left.coeffs.r.g * right.coeffs.g.b +
                                      left.coeffs.r.b * right.coeffs.b.b, kPccCoeffMin, kPccCoeffMax);
  cfg_.coeffs.g.r = ClampFiniteDouble(left.coeffs.g.r * right.coeffs.r.r +
                                      left.coeffs.g.g * right.coeffs.g.r +
                                      left.coeffs.g.b * right.coeffs.b.r, kPccCoeffMin, kPccCoeffMax);
  cfg_.coeffs.g.g = ClampFiniteDouble(left.coeffs.g.r * right.coeffs.r.g +
                                      left.coeffs.g.g * right.coeffs.g.g +
                                      left.coeffs.g.b * right.coeffs.b.g, kPccCoeffMin, kPccCoeffMax);
  cfg_.coeffs.g.b = ClampFiniteDouble(left.coeffs.g.r * right.coeffs.r.b +
                                      left.coeffs.g.g * right.coeffs.g.b +
                                      left.coeffs.g.b * right.coeffs.b.b, kPccCoeffMin, kPccCoeffMax);
  cfg_.coeffs.b.r = ClampFiniteDouble(left.coeffs.b.r * right.coeffs.r.r +
                                      left.coeffs.b.g * right.coeffs.g.r +
                                      left.coeffs.b.b * right.coeffs.b.r, kPccCoeffMin, kPccCoeffMax);
  cfg_.coeffs.b.g = ClampFiniteDouble(left.coeffs.b.r * right.coeffs.r.g +
                                      left.coeffs.b.g * right.coeffs.g.g +
                                      left.coeffs.b.b * right.coeffs.b.g, kPccCoeffMin, kPccCoeffMax);
  cfg_.coeffs.b.b = ClampFiniteDouble(left.coeffs.b.r * right.coeffs.r.b +
                                      left.coeffs.b.g * right.coeffs.g.b +
                                      left.coeffs.b.b * right.coeffs.b.b, kPccCoeffMin, kPccCoeffMax);
  ClipPccCoeffData(cfg_.coeffs);
  return 0;
}
QdcmStcPayload HwAssetPCC::AsPayload() const {
  QdcmStcPayload p{};
  p.len = static_cast<uint32_t>(sizeof(pcc_coeff_data));
  p.payload = reinterpret_cast<uint64_t>(&cfg_.coeffs);
  return p;
}

// HwAssetGamut
HwAssetGamut::HwAssetGamut(QdcmStcInterface* intf,
                           stc_mode_merge_caps::StcPostBlendGamutMergeOp op,
                           std::shared_ptr<HwAssetGamut> left,
                           std::shared_ptr<HwAssetGamut> right)
    : intf_(intf), merge_op_(op) {
  if (op == stc_mode_merge_caps::kGamutMergeOverride && right) {
    cfg_ = right->cfg_;
  } else if (left) {
    cfg_ = left->cfg_;
  }
}
void HwAssetGamut::SetIdentity() { cfg_ = GamutConfig{}; }
Json::Value HwAssetGamut::AsJV() {
  Json::Value v(Json::objectValue);
  v["enabled"] = cfg_.enabled;
  v["version"] = cfg_.version;
  v["table_size"] = cfg_.table_size;
  return v;
}
void HwAssetGamut::SetConfig(const Json::Value& jv) {
  if (!jv.isObject()) return;
  cfg_.enabled = jv.get("enabled", false).asBool();
  cfg_.version = jv.get("version", 1u).asUInt();
  cfg_.c0 = ParseU32Array(jv["c0"], kMaxGamutEntries, kMaxLutValueU32);
  cfg_.c1 = ParseU32Array(jv["c1"], kMaxGamutEntries, kMaxLutValueU32);
  cfg_.c2 = ParseU32Array(jv["c2"], kMaxGamutEntries, kMaxLutValueU32);
  cfg_.c3 = ParseU32Array(jv["c3"], kMaxGamutEntries, kMaxLutValueU32);
  cfg_.table_size = static_cast<uint32_t>(cfg_.c0.size());
  FillRgbInEntries(&cfg_);
}
void HwAssetGamut::SetConfig(const GamutConfig& cfg) {
  cfg_ = cfg;
  ValidateAndClampLutU32(cfg_.c0.data(), cfg_.c0.data(), cfg_.c0.size(), kMaxLutValueU32);
  ValidateAndClampLutU32(cfg_.c1.data(), cfg_.c1.data(), cfg_.c1.size(), kMaxLutValueU32);
  ValidateAndClampLutU32(cfg_.c2.data(), cfg_.c2.data(), cfg_.c2.size(), kMaxLutValueU32);
  ValidateAndClampLutU32(cfg_.c3.data(), cfg_.c3.data(), cfg_.c3.size(), kMaxLutValueU32);
}
void HwAssetGamut::SetTuningConfig(const GamutConfig& cfg) { SetConfig(cfg); }
void HwAssetGamut::FillRgbInEntries(GamutConfig* cfg) {
  if (cfg == nullptr) return;
  const uint32_t n = std::min<uint32_t>(cfg->table_size, kMaxGamutEntries);
  cfg->rgb_in.resize(n);
  for (uint32_t i = 0; i < n; ++i) {
    cfg->rgb_in[i] = i;
  }
}
int HwAssetGamut::Merge(QdcmStcInterface* intf, GamutConfig& left, GamutConfig& right) {
  (void)intf;
  cfg_ = right.enabled ? right : left;
  return 0;
}
QdcmStcPayload HwAssetGamut::AsPayload() const {
  QdcmStcPayload p{};
  p.len = static_cast<uint32_t>(cfg_.c0.size() * sizeof(uint32_t));
  p.payload = reinterpret_cast<uint64_t>(cfg_.c0.data());
  return p;
}

// HwAssetDither / GameBlob / PADither / DE / PA
HwAssetDither::HwAssetDither(stc_mode_merge_caps::StcPostBlendDitherMergeOp op,
                             std::shared_ptr<HwAssetDither> left,
                             std::shared_ptr<HwAssetDither> right) : merge_op_(op) {
  if (op == stc_mode_merge_caps::kDitherMergeOverride && right) cfg_ = right->cfg_;
  else if (left) cfg_ = left->cfg_;
}
void HwAssetDither::SetIdentity() { cfg_ = DitherConfig{}; }
Json::Value HwAssetDither::AsJV() { Json::Value v(Json::objectValue); v["enabled"] = cfg_.enabled; return v; }
void HwAssetDither::SetConfig(const Json::Value& jv) { if (jv.isObject()) cfg_.enabled = jv.get("enabled", false).asBool(); }
void HwAssetDither::SetConfig(const DitherConfig& cfg) { cfg_ = cfg; }
QdcmStcPayload HwAssetDither::AsPayload() const { QdcmStcPayload p{}; p.version = cfg_.version; return p; }

HwAssetGameBlob::HwAssetGameBlob(stc_mode_merge_caps::StcPostBlendGameBlobMergeOp op,
                                 std::shared_ptr<HwAssetGameBlob> left,
                                 std::shared_ptr<HwAssetGameBlob> right) : merge_op_(op) {
  if (op == stc_mode_merge_caps::kGameBlobMergeOverride && right) cfg_ = right->cfg_;
  else if (left) cfg_ = left->cfg_;
}
void HwAssetGameBlob::SetIdentity() { cfg_ = GameConfig{}; }
Json::Value HwAssetGameBlob::AsJV() { Json::Value v(Json::objectValue); v["enabled"] = cfg_.enabled; return v; }
void HwAssetGameBlob::SetConfig(const Json::Value& jv) { if (jv.isObject()) cfg_.enabled = jv.get("enabled", false).asBool(); }
void HwAssetGameBlob::SetConfig(const GameConfig& cfg) { cfg_ = cfg; }
QdcmStcPayload HwAssetGameBlob::AsPayload() const {
  QdcmStcPayload p{};
  p.len = static_cast<uint32_t>(cfg_.blob.size());
  p.payload = reinterpret_cast<uint64_t>(cfg_.blob.data());
  return p;
}

HwAssetPADither::HwAssetPADither(stc_mode_merge_caps::StcPostBlendPaDitherMergeOp op,
                                 std::shared_ptr<HwAssetPADither> left,
                                 std::shared_ptr<HwAssetPADither> right) : merge_op_(op) {
  if (op == stc_mode_merge_caps::kPaDitherMergeOverride && right) cfg_ = right->cfg_;
  else if (left) cfg_ = left->cfg_;
}
void HwAssetPADither::SetIdentity() { cfg_ = PaDitherConfig{}; }
Json::Value HwAssetPADither::AsJV() { Json::Value v(Json::objectValue); v["enabled"] = cfg_.enabled; return v; }
void HwAssetPADither::SetConfig(const Json::Value& jv) { if (jv.isObject()) cfg_.enabled = jv.get("enabled", false).asBool(); }
void HwAssetPADither::SetConfig(const PaDitherConfig& cfg) { cfg_ = cfg; }
QdcmStcPayload HwAssetPADither::AsPayload() const { QdcmStcPayload p{}; p.version = cfg_.version; return p; }

HwAssetDE::HwAssetDE(stc_mode_merge_caps::StcPostBlendDEMergeOp op,
                     std::shared_ptr<HwAssetDE> left,
                     std::shared_ptr<HwAssetDE> right) : merge_op_(op) {
  if (op == stc_mode_merge_caps::kDEMergeOverride && right) cfg_ = right->cfg_;
  else if (left) cfg_ = left->cfg_;
}
void HwAssetDE::SetIdentity() { cfg_ = DETuningConfig{}; }
Json::Value HwAssetDE::AsJV() { Json::Value v(Json::objectValue); v["enabled"] = cfg_.enabled; return v; }
void HwAssetDE::SetConfig(const Json::Value& jv) { if (jv.isObject()) cfg_.enabled = jv.get("enabled", false).asBool(); }
void HwAssetDE::SetConfig(const DETuningConfig& cfg) { cfg_ = cfg; }
QdcmStcPayload HwAssetDE::AsPayload() const { QdcmStcPayload p{}; p.version = cfg_.version; return p; }

HwAssetPA::HwAssetPA(stc_mode_merge_caps::StcPostBlendPaGlobalMergeOp op,
                     std::shared_ptr<HwAssetPA> left,
                     std::shared_ptr<HwAssetPA> right)
    : global_op_(op),
      multizone_op_(stc_mode_merge_caps::kPaMultiZoneMergeNone),
      memcolors_op_(stc_mode_merge_caps::kPaMemoryColorsMergeNone) {
  if (op == stc_mode_merge_caps::kPaGlobalMergeOverride && right) cfg_ = right->cfg_;
  else if (left) cfg_ = left->cfg_;
}
HwAssetPA::HwAssetPA(stc_mode_merge_caps::StcPostBlendPaMultiZoneMergeOp op,
                     std::shared_ptr<HwAssetPA> left,
                     std::shared_ptr<HwAssetPA> right)
    : global_op_(stc_mode_merge_caps::kPaGlobalMergeNone),
      multizone_op_(op),
      memcolors_op_(stc_mode_merge_caps::kPaMemoryColorsMergeNone) {
  if (op == stc_mode_merge_caps::kPaMultiZoneMergeOverride && right) cfg_ = right->cfg_;
  else if (left) cfg_ = left->cfg_;
}
HwAssetPA::HwAssetPA(stc_mode_merge_caps::StcPostBlendPaMemoryColorsMergeOp op,
                     std::shared_ptr<HwAssetPA> left,
                     std::shared_ptr<HwAssetPA> right)
    : global_op_(stc_mode_merge_caps::kPaGlobalMergeNone),
      multizone_op_(stc_mode_merge_caps::kPaMultiZoneMergeNone),
      memcolors_op_(op) {
  if (op == stc_mode_merge_caps::kPaMemoryColorsMergeOverride && right) cfg_ = right->cfg_;
  else if (left) cfg_ = left->cfg_;
}
void HwAssetPA::SetIdentity() { cfg_ = PaConfig{}; }
Json::Value HwAssetPA::AsJV() { Json::Value v(Json::objectValue); v["enabled"] = cfg_.enabled; return v; }
void HwAssetPA::SetConfig(const Json::Value& jv) { if (jv.isObject()) cfg_.enabled = jv.get("enabled", false).asBool(); }
void HwAssetPA::SetConfig(const PaConfig& cfg) { cfg_ = cfg; }
QdcmStcPayload HwAssetPA::AsPayload() const {
  QdcmStcPayload p{};
  p.len = static_cast<uint32_t>(cfg_.blob.size());
  p.payload = reinterpret_cast<uint64_t>(cfg_.blob.data());
  return p;
}

// StcMode
StcMode::StcMode(std::shared_ptr<StcModeDef> def,
                 std::shared_ptr<HwAssetsCommonData> common_data)
    : common_data_(std::move(common_data)) {
  if (def) {
    id_ = def->id;
    name_ = def->name;
    descr_ = def->descr;
  }
}

StcMode::StcMode(QdcmStcInterface* intf,
                 std::shared_ptr<StcModeMergeDef> merge_def,
                 std::shared_ptr<StcMode> left,
                 std::shared_ptr<StcMode> right) {
  if (merge_def) {
    name_ = merge_def->name;
  }
  if (left) {
    id_ = left->id_;
    descr_ = left->descr_;
  }
  const uint16_t mask = merge_def ? merge_def->merge_mask : 0u;
  de_ = std::make_shared<HwAssetDE>(
      static_cast<stc_mode_merge_caps::StcPostBlendDEMergeOp>(
          stc_mode_merge_caps::GetPostBlendDEMergeOps(mask)),
      left ? left->GetDe() : nullptr, right ? right->GetDe() : nullptr);
  gc_ = std::make_shared<HwAssetGC>(
      static_cast<stc_mode_merge_caps::StcPostBlendGCMergeOp>(
          stc_mode_merge_caps::GetPostBlendGCMergeOps(mask)),
      left ? left->GetGc() : nullptr, right ? right->GetGc() : nullptr);
  igc_ = std::make_shared<HwAssetIGC>(
      static_cast<stc_mode_merge_caps::StcPostBlendIGCMergeOp>(
          stc_mode_merge_caps::GetPostBlendIGCMergeOps(mask)),
      left ? left->GetIgc() : nullptr, right ? right->GetIgc() : nullptr);
  pcc_ = std::make_shared<HwAssetPCC>(
      intf,
      static_cast<stc_mode_merge_caps::StcPostBlendPCCMergeOp>(
          stc_mode_merge_caps::GetPostBlendPCCMergeOps(mask)),
      left ? left->GetPcc() : nullptr, right ? right->GetPcc() : nullptr);
  gamut_ = std::make_shared<HwAssetGamut>(
      intf,
      static_cast<stc_mode_merge_caps::StcPostBlendGamutMergeOp>(
          stc_mode_merge_caps::GetPostBlendGamutMergeOps(mask)),
      left ? left->GetGamut() : nullptr, right ? right->GetGamut() : nullptr);
}

void StcMode::SetHwAsset(std::string name, Json::Value& jv) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (name == "gc" && gc_) gc_->SetConfig(jv);
  else if (name == "igc" && igc_) igc_->SetConfig(jv);
  else if (name == "pcc" && pcc_) pcc_->SetConfig(jv);
  else if (name == "gamut" && gamut_) gamut_->SetConfig(jv);
  else if (name == "de" && de_) de_->SetConfig(jv);
  else if (name == "pa" && pa_) pa_->SetConfig(jv);
  else if (name == "hdr" && hdr_) hdr_->SetConfig(jv);
  else if (name == "dither" && dither_) dither_->SetConfig(jv);
  else if (name == "game_blob" && game_blob_) game_blob_->SetConfig(jv);
  else if (name == "pa_dither" && pa_dither_) pa_dither_->SetConfig(jv);
}

void StcMode::MakeHwAsset(std::string name) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (name == "gc" && !gc_) gc_ = std::make_shared<HwAssetGC>(stc_mode_merge_caps::kGCMergeNone, nullptr, nullptr);
  else if (name == "igc" && !igc_) igc_ = std::make_shared<HwAssetIGC>(stc_mode_merge_caps::kIGCMergeNone, nullptr, nullptr);
  else if (name == "pcc" && !pcc_) pcc_ = std::make_shared<HwAssetPCC>(nullptr, stc_mode_merge_caps::kPCCMergeNone, nullptr, nullptr);
  else if (name == "gamut" && !gamut_) gamut_ = std::make_shared<HwAssetGamut>(nullptr, stc_mode_merge_caps::kGamutMergeNone, nullptr, nullptr);
  else if (name == "de" && !de_) de_ = std::make_shared<HwAssetDE>(stc_mode_merge_caps::kDEMergeNone, nullptr, nullptr);
  else if (name == "pa" && !pa_) pa_ = std::make_shared<HwAssetPA>(stc_mode_merge_caps::kPaGlobalMergeNone, nullptr, nullptr);
  else if (name == "hdr" && !hdr_) hdr_ = std::make_shared<HwAssetHDR>(stc_mode_merge_caps::kHdrBlobMergeNone, nullptr, nullptr);
  else if (name == "dither" && !dither_) dither_ = std::make_shared<HwAssetDither>(stc_mode_merge_caps::kDitherMergeNone, nullptr, nullptr);
  else if (name == "game_blob" && !game_blob_) game_blob_ = std::make_shared<HwAssetGameBlob>(stc_mode_merge_caps::kGameBlobMergeNone, nullptr, nullptr);
  else if (name == "pa_dither" && !pa_dither_) pa_dither_ = std::make_shared<HwAssetPADither>(stc_mode_merge_caps::kPaDitherMergeNone, nullptr, nullptr);
}

Json::Value StcMode::GetHwAssetsJV() {
  std::lock_guard<std::mutex> lock(mutex_);
  Json::Value root(Json::objectValue);
  if (gc_) root["gc"] = gc_->AsJV();
  if (igc_) root["igc"] = igc_->AsJV();
  if (pcc_) root["pcc"] = pcc_->AsJV();
  if (gamut_) root["gamut"] = gamut_->AsJV();
  return root;
}

std::vector<QdcmStcPayload> StcMode::GetPayloads() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<QdcmStcPayload> out;
  if (gc_) out.push_back(gc_->AsPayload());
  if (igc_) out.push_back(igc_->AsPayload());
  if (pcc_) out.push_back(pcc_->AsPayload());
  if (gamut_) out.push_back(gamut_->AsPayload());
  return out;
}

void StcMode::SetDe(std::shared_ptr<HwAssetDE> asset) { std::lock_guard<std::mutex> l(mutex_); de_ = std::move(asset); }
void StcMode::SetGc(std::shared_ptr<HwAssetGC> asset) { std::lock_guard<std::mutex> l(mutex_); gc_ = std::move(asset); }
void StcMode::SetPa(std::shared_ptr<HwAssetPA> asset) { std::lock_guard<std::mutex> l(mutex_); pa_ = std::move(asset); }
void StcMode::SetHdr(std::shared_ptr<HwAssetHDR> asset) { std::lock_guard<std::mutex> l(mutex_); hdr_ = std::move(asset); }
void StcMode::SetIgc(std::shared_ptr<HwAssetIGC> asset) { std::lock_guard<std::mutex> l(mutex_); igc_ = std::move(asset); }
void StcMode::SetPcc(std::shared_ptr<HwAssetPCC> asset) { std::lock_guard<std::mutex> l(mutex_); pcc_ = std::move(asset); }
void StcMode::SetGamut(std::shared_ptr<HwAssetGamut> asset) { std::lock_guard<std::mutex> l(mutex_); gamut_ = std::move(asset); }
void StcMode::SetDither(std::shared_ptr<HwAssetDither> asset) { std::lock_guard<std::mutex> l(mutex_); dither_ = std::move(asset); }
void StcMode::SetGameBlob(std::shared_ptr<HwAssetGameBlob> asset) { std::lock_guard<std::mutex> l(mutex_); game_blob_ = std::move(asset); }
void StcMode::SetPaDither(std::shared_ptr<HwAssetPADither> asset) { std::lock_guard<std::mutex> l(mutex_); pa_dither_ = std::move(asset); }

std::shared_ptr<HwAssetDE> StcMode::GetDe() const { std::lock_guard<std::mutex> l(mutex_); return de_; }
std::shared_ptr<HwAssetGC> StcMode::GetGc() const { std::lock_guard<std::mutex> l(mutex_); return gc_; }
std::shared_ptr<HwAssetPA> StcMode::GetPa() const { std::lock_guard<std::mutex> l(mutex_); return pa_; }
std::shared_ptr<HwAssetHDR> StcMode::GetHdr() const { std::lock_guard<std::mutex> l(mutex_); return hdr_; }
std::shared_ptr<HwAssetIGC> StcMode::GetIgc() const { std::lock_guard<std::mutex> l(mutex_); return igc_; }
std::shared_ptr<HwAssetPCC> StcMode::GetPcc() const { std::lock_guard<std::mutex> l(mutex_); return pcc_; }
std::shared_ptr<HwAssetGamut> StcMode::GetGamut() const { std::lock_guard<std::mutex> l(mutex_); return gamut_; }
std::shared_ptr<HwAssetDither> StcMode::GetDither() const { std::lock_guard<std::mutex> l(mutex_); return dither_; }
std::shared_ptr<HwAssetGameBlob> StcMode::GetGameBlob() const { std::lock_guard<std::mutex> l(mutex_); return game_blob_; }
std::shared_ptr<HwAssetPADither> StcMode::GetPaDither() const { std::lock_guard<std::mutex> l(mutex_); return pa_dither_; }

// StcModesManager
StcModesManager::StcModesManager(std::string panel_name) : panel_name_(std::move(panel_name)) {}

void StcModesManager::AddModeToList(std::shared_ptr<StcMode> mode, bool replace) {
  if (!mode) return;
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto& existing : modes_) {
    if (existing && existing->GetName() == mode->GetName()) {
      if (replace) existing = std::move(mode);
      return;
    }
  }
  modes_.push_back(std::move(mode));
}

Json::Value StcModesManager::GetModeListJV() {
  std::lock_guard<std::mutex> lock(mutex_);
  Json::Value arr(Json::arrayValue);
  for (const auto& m : modes_) {
    if (!m) continue;
    Json::Value entry(Json::objectValue);
    entry["id"] = m->GetId();
    entry["name"] = m->GetName();
    arr.append(entry);
  }
  return arr;
}

std::vector<std::shared_ptr<StcMode>> StcModesManager::MergeModesFromList(
    QdcmStcInterface* intf,
    std::shared_ptr<StcModeMergeDef> merge_def,
    std::vector<std::shared_ptr<StcMode>> left_list,
    std::vector<std::shared_ptr<StcMode>> right_list) {
  std::vector<std::shared_ptr<StcMode>> out;
  for (const auto& l : left_list) {
    for (const auto& r : right_list) {
      if (l && r) {
        out.push_back(std::make_shared<StcMode>(intf, merge_def, l, r));
      }
    }
  }
  return out;
}

bool StcModesManager::StcModeDescrCompare(const StcModeDescr& a, const StcModeDescr& b) {
  return a.color_primaries == b.color_primaries &&
         a.gamma == b.gamma &&
         a.dynamic_range == b.dynamic_range &&
         a.intent == b.intent;
}

void StcModesManager::SetFactoryFloorModeAsDefault(
    std::vector<std::shared_ptr<StcMode>>& modes) {
  if (modes.empty()) return;
  std::lock_guard<std::mutex> lock(mutex_);
  modes_ = modes;
}

// QdcmJsonModeParser
void QdcmJsonModeParser::DlCloser::operator()(void* handle) const noexcept {
  if (handle != nullptr) {
    ::dlclose(handle);
  }
}

QdcmJsonModeParser::QdcmJsonModeParser() = default;
QdcmJsonModeParser::~QdcmJsonModeParser() { DeInit(); }

namespace {

struct ScColorModeAbi {
  int32_t gamut = 0xFFFF;
  int32_t gamma = 0xFFFF;
  int32_t intent = 0xFFFF;
  std::vector<std::string> hw_assets;
  std::string intent_name = "standard";
};
static_assert(sizeof(ScColorModeAbi) == 0x40u, "ScColorModeAbi must be 0x40");

struct ScColorModeListAbi {
  uint32_t version = 0x60u;
  std::vector<ScColorModeAbi> list;
};
static_assert(sizeof(ScColorModeListAbi) == 0x20u, "ScColorModeListAbi must be 0x20");

struct ScHwConfigPayloadAbi {
  uint32_t version = 0x38u;
  std::string hw_asset;
  std::shared_ptr<void> hw_payload;
  uint32_t hw_payload_len = 0u;
};
static_assert(sizeof(ScHwConfigPayloadAbi) == 0x38u, "ScHwConfigPayloadAbi must be 0x38");

struct ScHwConfigOutputParamsAbi {
  uint32_t version = 0x20u;
  std::vector<ScHwConfigPayloadAbi> payload;
};
static_assert(sizeof(ScHwConfigOutputParamsAbi) == 0x20u,
              "ScHwConfigOutputParamsAbi must be 0x20");

struct ScModeRenderInputParamsAbi {
  uint32_t version = 0u;
  std::vector<std::string> hw_assets_for_mode;
  ScColorModeAbi color_mode;
};
static_assert(offsetof(ScModeRenderInputParamsAbi, color_mode) == 0x20u,
              "ScModeRenderInputParamsAbi::color_mode must be at 0x20");

// Exact STC HwConfigPayload ABI structs shared with libsdm-color.so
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
static_assert(sizeof(StcGammaPostBlendConfig) == 0x88u,
              "StcGammaPostBlendConfig must be 0x88 bytes");

struct StcRgb {
  uint32_t r = 0u;
  uint32_t g = 0u;
  uint32_t b = 0u;
};

struct StcRgbEntry {
  StcRgb in;
  StcRgb out;
};

struct StcLut3dInfo {
  uint32_t flags = 0u;
  uint32_t lut3d_id = 0u;
  uint32_t uniform = 0u;
  uint32_t num_entries = 0u;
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

struct StcPaConfig {
  uint32_t version = 0x3d88u;
  bool enabled = false;
  uint8_t pad0[3] = {};
  uint32_t flags = 0u;
  uint32_t reserved0[2] = {};
  uint32_t hue_adj = 0u;
  uint32_t sat_adj = 0u;
  uint32_t val_adj = 0u;
  uint32_t cont_adj = 0u;
  uint32_t sat_thresh = 0u;
  uint8_t reserved1[0x158] = {};
  uint8_t six_zone_blob[0x3c08] = {};
};
static_assert(sizeof(StcPaConfig) == 0x3d88u, "StcPaConfig must be 0x3d88 bytes");

int32_t MapQtiColorPrimaries(const std::string& s) {
  if (s == "sRGB" || s == "BT709" || s == "BT709_5") return 1;
  if (s == "BT601_6_625") return 5;
  if (s == "BT601_6_525") return 6;
  if (s == "SMPTE_240M") return 7;
  if (s == "BT2020") return 9;
  if (s == "SMPTE_ST428") return 10;
  if (s == "AdobeRGB") return 11;
  if (s == "P3" || s == "DCIP3" || s == "DisplayP3") return 12;
  if (s == "ColorPrimaries_MAX" || s == "MAX" || s.empty()) return 0xFFFF;
  return 1;
}

int32_t MapQtiGammaTransfer(const std::string& s) {
  if (s == "sRGB") return 1;
  if (s == "Gamma2_2" || s == "2.2") return 4;
  if (s == "Linear") return 8;
  if (s == "PQ" || s == "ST2084" || s == "SMPTE_ST2084") return 16;
  if (s == "HLG") return 18;
  if (s == "Transfer_MAX" || s == "MAX" || s.empty()) return 0xFFFF;
  return 1;
}

int HexNibble(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

std::string DecodeQdcmHexString(const std::string& raw) {
  if (raw.size() < 4u || (raw.size() & 1u) != 0u) return raw;
  const int b0h = HexNibble(raw[0]), b0l = HexNibble(raw[1]);
  const int b1h = HexNibble(raw[2]), b1l = HexNibble(raw[3]);
  if (b0h < 0 || b0l < 0 || b1h < 0 || b1l < 0) return raw;
  const uint8_t b0 = static_cast<uint8_t>((b0h << 4) | b0l);
  const uint8_t b1 = static_cast<uint8_t>((b1h << 4) | b1l);
  uint8_t b2 = 0u;
  if (raw.size() >= 6u) {
    const int b2h = HexNibble(raw[4]), b2l = HexNibble(raw[5]);
    if (b2h >= 0 && b2l >= 0) b2 = static_cast<uint8_t>((b2h << 4) | b2l);
  }
  const bool is_swap_even = (b0 == 0x22u && b1 == 0x7bu);
  const bool is_swap_odd = (b0 == 0x7bu && b2 == 0x22u);
  const bool is_plain_hex = (b0 == 0x7bu && b1 == 0x22u);
  if (!is_swap_even && !is_swap_odd && !is_plain_hex) return raw;

  std::string decoded;
  decoded.reserve(raw.size() / 2u);
  for (size_t i = 0; i + 1u < raw.size(); i += 2u) {
    const int hi = HexNibble(raw[i]);
    const int lo = HexNibble(raw[i + 1u]);
    if (hi < 0 || lo < 0) return raw;
    decoded.push_back(static_cast<char>((hi << 4) | lo));
  }
  if (is_swap_even) {
    for (size_t i = 0; i + 1u < decoded.size(); i += 2u) {
      std::swap(decoded[i], decoded[i + 1u]);
    }
  } else if (is_swap_odd) {
    for (size_t i = 1u; i + 1u < decoded.size(); i += 2u) {
      std::swap(decoded[i], decoded[i + 1u]);
    }
  }
  return decoded;
}

bool ParseDecodedJsonObject(const Json::Value& v, Json::Value& out) {
  if (v.isObject()) {
    out = v;
    return true;
  }
  if (!v.isString()) return false;
  const std::string decoded = DecodeQdcmHexString(v.asString());
  return PopulateJsonValue(decoded, out) == 0 && out.isObject();
}

std::vector<uint32_t> ParseCsvU32(const std::string& csv, size_t max_count) {
  std::vector<uint32_t> out;
  out.reserve(max_count);
  const char* p = csv.c_str();
  while (*p != '\0' && out.size() < max_count) {
    while (*p == ' ' || *p == ',' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    if (*p == '\0') break;
    char* end = nullptr;
    const unsigned long val = std::strtoul(p, &end, 10);
    if (end == p) break;
    out.push_back(static_cast<uint32_t>(val));
    p = end;
  }
  return out;
}

struct ParsedLutRgb {
  std::vector<uint32_t> r;
  std::vector<uint32_t> g;
  std::vector<uint32_t> b;
};

struct ParsedModeAssets {
  int32_t gamut = 1;
  int32_t gamma = 1;
  int32_t intent = 0;
  bool is_hdr = false;
  std::string intent_name;
  std::string mode_key;
  std::shared_ptr<StcPccConfig> pcc;
  std::shared_ptr<StcGammaPostBlendConfig> gc;
  std::shared_ptr<StcGammaPostBlendConfig> igc;
  std::shared_ptr<StcGamutConfig> gamut_cfg;
  std::shared_ptr<StcDitherConfig> dither;
  std::shared_ptr<StcPaConfig> pa;
};

struct ParsedCalibStore {
  std::unordered_map<std::string, ParsedLutRgb> common_gc_custom;
  std::unordered_map<std::string, std::vector<uint32_t>> common_gc_predef;
  std::unordered_map<std::string, ParsedLutRgb> common_igc_custom;
  std::unordered_map<std::string, std::vector<uint32_t>> common_igc_predef;
  std::unordered_map<std::string, std::shared_ptr<StcGamutConfig>> common_gamut_custom;
  std::vector<ParsedModeAssets> modes;
};

std::mutex g_calib_store_mutex;
std::unordered_map<const QdcmJsonModeParser*, ParsedCalibStore> g_calib_stores;

void LoadCommonTables(const Json::Value& root, ParsedCalibStore& store) {
  if (!root.isMember("Common") || !root["Common"].isObject()) return;
  const Json::Value& common = root["Common"];

  // Common.PostBlendGC
  Json::Value gc_obj;
  if (common.isMember("PostBlendGC") && ParseDecodedJsonObject(common["PostBlendGC"], gc_obj)) {
    const size_t num = gc_obj.get("numEntries", 1280u).asUInt();
    if (gc_obj.isMember("Custom") && gc_obj["Custom"].isObject()) {
      for (const auto& k : gc_obj["Custom"].getMemberNames()) {
        const Json::Value& entry = gc_obj["Custom"][k];
        if (!entry.isObject()) continue;
        ParsedLutRgb lut;
        lut.r = ParseCsvU32(entry.get("lutR", "").asString(), num);
        lut.g = ParseCsvU32(entry.get("lutG", "").asString(), num);
        lut.b = ParseCsvU32(entry.get("lutB", "").asString(), num);
        if (!lut.r.empty() && !lut.g.empty() && !lut.b.empty()) {
          store.common_gc_custom[k] = std::move(lut);
        }
      }
    }
    if (gc_obj.isMember("Predefined") && gc_obj["Predefined"].isObject()) {
      for (const auto& k : gc_obj["Predefined"].getMemberNames()) {
        if (gc_obj["Predefined"][k].isString()) {
          auto lut = ParseCsvU32(gc_obj["Predefined"][k].asString(), num);
          if (!lut.empty()) store.common_gc_predef[k] = std::move(lut);
        }
      }
    }
  }

  // Common.PostBlendIGC
  Json::Value igc_obj;
  if (common.isMember("PostBlendIGC") && ParseDecodedJsonObject(common["PostBlendIGC"], igc_obj)) {
    const size_t num = igc_obj.get("numEntries", 385u).asUInt();
    if (igc_obj.isMember("Custom") && igc_obj["Custom"].isObject()) {
      for (const auto& k : igc_obj["Custom"].getMemberNames()) {
        const Json::Value& entry = igc_obj["Custom"][k];
        if (!entry.isObject()) continue;
        ParsedLutRgb lut;
        lut.r = ParseCsvU32(entry.get("lutR", "").asString(), num);
        lut.g = ParseCsvU32(entry.get("lutG", "").asString(), num);
        lut.b = ParseCsvU32(entry.get("lutB", "").asString(), num);
        if (!lut.r.empty() && !lut.g.empty() && !lut.b.empty()) {
          store.common_igc_custom[k] = std::move(lut);
        }
      }
    }
    if (igc_obj.isMember("Predefined") && igc_obj["Predefined"].isObject()) {
      for (const auto& k : igc_obj["Predefined"].getMemberNames()) {
        if (igc_obj["Predefined"][k].isString()) {
          auto lut = ParseCsvU32(igc_obj["Predefined"][k].asString(), num);
          if (!lut.empty()) store.common_igc_predef[k] = std::move(lut);
        }
      }
    }
  }

  // Common.PostBlendGamut
  Json::Value gamut_obj;
  if (common.isMember("PostBlendGamut") && ParseDecodedJsonObject(common["PostBlendGamut"], gamut_obj)) {
    const size_t num = std::min<size_t>(gamut_obj.get("numEntries", 4913u).asUInt(), 4913u);
    if (gamut_obj.isMember("Custom") && gamut_obj["Custom"].isObject()) {
      for (const auto& k : gamut_obj["Custom"].getMemberNames()) {
        if (!gamut_obj["Custom"][k].isString()) continue;
        auto vals = ParseCsvU32(gamut_obj["Custom"][k].asString(), num * 3u);
        if (vals.size() < num * 3u) continue;
        auto cfg = std::make_shared<StcGamutConfig>();
        cfg->enabled = true;
        cfg->gamut_info.num_entries = static_cast<uint32_t>(num);
        cfg->gamut_info.uniform = 1u;
        for (size_t i = 0; i < num; ++i) {
          cfg->gamut_info.entries[i].out.r = vals[i * 3u + 0u];
          cfg->gamut_info.entries[i].out.g = vals[i * 3u + 1u];
          cfg->gamut_info.entries[i].out.b = vals[i * 3u + 2u];
        }
        store.common_gamut_custom[k] = std::move(cfg);
      }
    }
  }
}

std::string JsonKeyString(const Json::Value& v) {
  if (v.isString()) return v.asString();
  if (v.isInt()) return std::to_string(v.asInt());
  if (v.isUInt()) return std::to_string(v.asUInt());
  return {};
}

ParsedModeAssets ParseSingleModeAssets(const std::string& mode_key,
                                       const Json::Value& mv,
                                       const ScColorModeAbi& desc,
                                       const ParsedCalibStore& store) {
  ParsedModeAssets out;
  out.gamut = desc.gamut;
  out.gamma = desc.gamma;
  out.intent = desc.intent;
  out.intent_name = desc.intent_name;
  out.mode_key = mode_key;

  // PostBlendPCC (always initialize to identity so downstream MiStcImpl PCC multiply never sees 0.0!)
  out.pcc = std::make_shared<StcPccConfig>();
  out.pcc->pcc_info.r.r = 1.0;
  out.pcc->pcc_info.g.g = 1.0;
  out.pcc->pcc_info.b.b = 1.0;
  Json::Value pcc_jv;
  if (mv.isMember("PostBlendPCC") && ParseDecodedJsonObject(mv["PostBlendPCC"], pcc_jv)) {
    out.pcc->enabled = pcc_jv.get("enable", false).asBool();
    if (out.pcc->enabled) {
      auto read_ch = [](const Json::Value& obj, StcPccCoeff& c) {
        if (!obj.isObject()) return;
        c.c = obj.get("c", 0.0).asDouble();
        c.r = obj.get("r", 0.0).asDouble();
        c.g = obj.get("g", 0.0).asDouble();
        c.b = obj.get("b", 0.0).asDouble();
        c.rr = obj.get("rr", 0.0).asDouble();
        c.gg = obj.get("gg", 0.0).asDouble();
        c.bb = obj.get("bb", 0.0).asDouble();
        c.rg = obj.get("rg", 0.0).asDouble();
        c.gb = obj.get("gb", 0.0).asDouble();
        c.rb = obj.get("rb", 0.0).asDouble();
        c.rgb = obj.get("rgb", 0.0).asDouble();
      };
      read_ch(pcc_jv["r"], out.pcc->pcc_info.r);
      read_ch(pcc_jv["g"], out.pcc->pcc_info.g);
      read_ch(pcc_jv["b"], out.pcc->pcc_info.b);
    }
  }

  // PostBlendGC
  out.gc = std::make_shared<StcGammaPostBlendConfig>();
  Json::Value gc_jv;
  if (mv.isMember("PostBlendGC") && ParseDecodedJsonObject(mv["PostBlendGC"], gc_jv)) {
    out.gc->enabled = gc_jv.get("enable", false).asBool();
    if (out.gc->enabled) {
      if (gc_jv.isMember("Custom")) {
        auto it = store.common_gc_custom.find(JsonKeyString(gc_jv["Custom"]));
        if (it != store.common_gc_custom.end()) {
          out.gc->r = it->second.r;
          out.gc->g = it->second.g;
          out.gc->b = it->second.b;
        }
      } else if (gc_jv.isMember("Predefined")) {
        std::string predef_key = JsonKeyString(gc_jv["Predefined"]);
        auto it = store.common_gc_predef.find(predef_key);
        if (it == store.common_gc_predef.end() && predef_key == "2p2") {
          it = store.common_gc_predef.find("p22");
        } else if (it == store.common_gc_predef.end() && predef_key == "p22") {
          it = store.common_gc_predef.find("2p2");
        }
        if (it != store.common_gc_predef.end()) {
          out.gc->r = it->second;
          out.gc->g = it->second;
          out.gc->b = it->second;
        }
      }
      if (out.gc->r.empty()) out.gc->enabled = false;
    }
  }

  // PostBlendIGC
  out.igc = std::make_shared<StcGammaPostBlendConfig>();
  Json::Value igc_jv;
  if (mv.isMember("PostBlendIGC") && ParseDecodedJsonObject(mv["PostBlendIGC"], igc_jv)) {
    out.igc->enabled = igc_jv.get("enable", false).asBool();
    out.igc->dither_en = igc_jv.get("ditherEnable", false).asBool();
    out.igc->dither_strength = igc_jv.get("ditherStrength", 0u).asUInt();
    if (out.igc->enabled) {
      if (igc_jv.isMember("Custom")) {
        auto it = store.common_igc_custom.find(JsonKeyString(igc_jv["Custom"]));
        if (it != store.common_igc_custom.end()) {
          out.igc->r = it->second.r;
          out.igc->g = it->second.g;
          out.igc->b = it->second.b;
        }
      } else if (igc_jv.isMember("Predefined")) {
        auto it = store.common_igc_predef.find(JsonKeyString(igc_jv["Predefined"]));
        if (it != store.common_igc_predef.end()) {
          out.igc->r = it->second;
          out.igc->g = it->second;
          out.igc->b = it->second;
        }
      }
      if (out.igc->r.empty()) out.igc->enabled = false;
    }
  }

  // PostBlendGamut
  Json::Value gamut_jv;
  if (mv.isMember("PostBlendGamut") && ParseDecodedJsonObject(mv["PostBlendGamut"], gamut_jv) &&
      gamut_jv.get("enable", false).asBool() && gamut_jv.isMember("Custom")) {
    auto it = store.common_gamut_custom.find(JsonKeyString(gamut_jv["Custom"]));
    if (it != store.common_gamut_custom.end()) {
      out.gamut_cfg = it->second;
    }
  }
  if (!out.gamut_cfg) {
    out.gamut_cfg = std::make_shared<StcGamutConfig>();
    out.gamut_cfg->enabled = false;
  }

  // PostBlendDither
  out.dither = std::make_shared<StcDitherConfig>();
  Json::Value dither_jv;
  if (mv.isMember("PostBlendDither") && ParseDecodedJsonObject(mv["PostBlendDither"], dither_jv)) {
    out.dither->enabled = dither_jv.get("enable", false).asBool();
  }

  // PostBlendPa (always allocate valid 0x3d88 StcPaConfig so MiStcImpl can modulate in-place)
  out.pa = std::make_shared<StcPaConfig>();
  Json::Value pa_jv;
  if (mv.isMember("PostBlendPa") && ParseDecodedJsonObject(mv["PostBlendPa"], pa_jv)) {
    const double hue = pa_jv.get("hue", 0.0).asDouble();
    const double sat = pa_jv.get("sat", 0.0).asDouble();
    const double val = pa_jv.get("val", 0.0).asDouble();
    const double cont = pa_jv.get("cont", 0.0).asDouble();
    const double sat_t = pa_jv.get("satThresh", 0.0).asDouble();
    const bool hsic_nonzero = (std::fabs(hue) > 1e-6 || std::fabs(sat) > 1e-6 ||
                               std::fabs(val) > 1e-6 || std::fabs(cont) > 1e-6);
    if (hsic_nonzero) {
      out.pa->enabled = true;
      out.pa->flags |= 0x1u;
      out.pa->hue_adj = static_cast<uint32_t>(std::llround(hue));
      out.pa->sat_adj = static_cast<uint32_t>(std::llround(sat * 128.0));
      out.pa->val_adj = static_cast<uint32_t>(std::llround(val * 128.0));
      out.pa->cont_adj = static_cast<uint32_t>(std::llround(cont * 128.0));
      out.pa->sat_thresh = static_cast<uint32_t>(std::llround(sat_t * 128.0));
    }
  }

  return out;
}

}  // namespace

int QdcmJsonModeParser::Init(const std::string& panel_name) {
  std::lock_guard<std::mutex> lock(mutex_);
  panel_name_ = panel_name;
  modes_mgr_ = std::make_shared<StcModesManager>(panel_name_);
  modes_list_.clear();

  const std::string fname = "qdcm_calib_data_" + panel_name_ + ".json";
  const char* kSearchDirs[] = {
      "/odm/etc/display/",
      "/vendor/etc/display/",
      "/data/vendor/display/",
  };
  std::string content;
  for (const char* dir : kSearchDirs) {
    const std::string full = std::string(dir) + fname;
    if (Exists(full)) {
      content = ReadFromFile(full);
      if (!content.empty()) {
        properties_["calib_file"] = full;
        break;
      }
    }
  }

  ParsedCalibStore store;
  if (!content.empty()) {
    Json::Value root;
    if (PopulateJsonValue(content, root) == 0 && root.isObject()) {
      LoadCommonTables(root, store);
      const Json::Value* modes_obj = nullptr;
      if (root.isMember(panel_name_) && root[panel_name_].isObject()) {
        modes_obj = &root[panel_name_];
      } else if (root.isMember("Modes") && root["Modes"].isObject()) {
        modes_obj = &root["Modes"];
      }
      if (modes_obj != nullptr) {
        auto common = std::make_shared<HwAssetsCommonData>(root);
        for (const auto& name : modes_obj->getMemberNames()) {
          const Json::Value& mv = (*modes_obj)[name];
          if (!mv.isObject()) continue;
          auto def = std::make_shared<StcModeDef>();
          def->name = name;
          ScColorModeAbi desc{};
          desc.gamut = 1;
          desc.gamma = 1;
          desc.intent = 1;
          desc.intent_name = name;
          if (mv.isMember("Applicability") && mv["Applicability"].isObject()) {
            const Json::Value& app = mv["Applicability"];
            desc.gamut = MapQtiColorPrimaries(app.get("ColorPrimaries", "sRGB").asString());
            desc.gamma = MapQtiGammaTransfer(app.get("GammaTransfer", "sRGB").asString());
            desc.intent = app.get("RenderIntent", 1).asInt();
            const std::string rname = app.get("RenderIntentName", name).asString();
            if (!rname.empty()) {
              def->name = rname;
              desc.intent_name = rname;
            }
          }
          def->descr.color_primaries = static_cast<ColorPrimaries>(desc.gamut);
          def->descr.gamma = static_cast<GammaTransfer>(desc.gamma);
          def->descr.intent = desc.intent;
          def->descr.dynamic_range = GetDynamicRange(mv.get("DynamicRange", "SDR").asString());
          auto stc_mode = std::make_shared<StcMode>(def, common);
          modes_list_.push_back(stc_mode);
          modes_mgr_->AddModeToList(stc_mode, true);
          auto parsed_mode = ParseSingleModeAssets(name, mv, desc, store);
          parsed_mode.is_hdr = (def->descr.dynamic_range == kHdr);
          store.modes.push_back(std::move(parsed_mode));
        }
      }
    }
  }

  {
    std::lock_guard<std::mutex> slock(g_calib_store_mutex);
    g_calib_stores[this] = std::move(store);
  }

  initialized_ = true;
  return 0;
}

int QdcmJsonModeParser::DeInit() {
  std::lock_guard<std::mutex> lock(mutex_);
  {
    std::lock_guard<std::mutex> slock(g_calib_store_mutex);
    g_calib_stores.erase(this);
  }
  curr_mode_.reset();
  modes_list_.clear();
  modes_mgr_.reset();
  algo_intf_ = nullptr;
  algo_lib_handle_.reset();
  properties_.clear();
  initialized_ = false;
  return 0;
}

int QdcmJsonModeParser::ProcessOps(QdcmStcOps op, const QdcmStcPayload& in, QdcmStcPayload* out) {
  switch (static_cast<int32_t>(op)) {
    case 0:  // snapdragoncolor::kScModeRenderIntent
      return ProcessModeRenderIntent(in, out);
    case 1:  // snapdragoncolor::kScModeSwAssets
      return ProcessModeSwAssets(in, out);
    default:
      return 0;
  }
}

int QdcmJsonModeParser::GetProperty(QdcmStcPayload* out) {
  if (!out || out->payload == 0u) return -EINVAL;
  switch (out->prop) {
    case 1u:   // snapdragoncolor::kModeList
      return GetModesList(out);
    case 14u:  // snapdragoncolor::kGetGlobalDitherHwConfig
      return GetPbDitheHwConfig(out);
    default:
      return 0;
  }
}

int QdcmJsonModeParser::SetProperty(const QdcmStcPayload& in) {
  switch (in.prop) {
    case 6u:  // snapdragoncolor::kPostBlendGamutHwConfig
      return SetPostBlendGamutConfig(in);
    case 7u:  // snapdragoncolor::kPostBlendGammaHwConfig
      return SetPostBlendGammaConfig(in);
    case 8u:  // snapdragoncolor::kPostBlendInverseGammaHwConfig
      return SetPostBlendInvGammaConfig(in);
    default:
      return 0;
  }
}

int QdcmJsonModeParser::GetModesList(QdcmStcPayload* out) {
  if (!out || out->payload == 0u || out->len < sizeof(ScColorModeListAbi)) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto* mode_list = reinterpret_cast<ScColorModeListAbi*>(out->payload);
  mode_list->list.clear();

  for (const auto& m : modes_list_) {
    if (!m) continue;
    const auto& descr = m->GetDescr();
    ScColorModeAbi cm{};
    cm.gamut = static_cast<int32_t>(descr.color_primaries);
    cm.gamma = static_cast<int32_t>(descr.gamma);
    cm.intent = descr.intent;
    cm.hw_assets = {"PostBlendPCC", "PostBlendGC", "PostBlendIGC",
                    "PostBlendGamut", "PostBlendPa", "PostBlendDither"};
    cm.intent_name = m->GetName();
    mode_list->list.push_back(std::move(cm));
  }

  if (mode_list->list.empty()) {
    ScColorModeAbi native_mode{};
    native_mode.gamut = 1;
    native_mode.gamma = 1;
    native_mode.intent = 0;
    native_mode.intent_name = "hal_native";
    mode_list->list.push_back(std::move(native_mode));

    ScColorModeAbi srgb_mode{};
    srgb_mode.gamut = 1;
    srgb_mode.gamma = 1;
    srgb_mode.intent = 1;
    srgb_mode.intent_name = "hal_srgb";
    mode_list->list.push_back(std::move(srgb_mode));

    ScColorModeAbi p3_mode{};
    p3_mode.gamut = 12;
    p3_mode.gamma = 1;
    p3_mode.intent = 1;
    p3_mode.intent_name = "hal_p3";
    mode_list->list.push_back(std::move(p3_mode));
  }
  return 0;
}

int QdcmJsonModeParser::ParseModesFile(
    std::string file_path,
    std::shared_ptr<std::vector<std::shared_ptr<StcMode>>>& out_modes) {
  out_modes = json_parser::parse_modes(file_path, panel_name_);
  return out_modes ? 0 : -ENOENT;
}

int QdcmJsonModeParser::LoadQdcmAlgoLib(const std::string& lib_name) {
  std::lock_guard<std::mutex> lock(mutex_);
  void* h = ::dlopen(lib_name.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!h) return -ENOENT;
  algo_lib_handle_.reset(h);
  return 0;
}

int QdcmJsonModeParser::GetPbDitheHwConfig(QdcmStcPayload* out) {
  if (!out || out->payload == 0u) return -EINVAL;
  return 0;
}

int QdcmJsonModeParser::ParseMergeRulesFile(
    std::string file_path,
    std::shared_ptr<StcModeMergeDefList>& out_rules) {
  out_rules = json_parser::parse_mode_merge_rules(file_path, panel_name_);
  return out_rules ? 0 : -ENOENT;
}

int QdcmJsonModeParser::ProcessModeSwAssets(const QdcmStcPayload& in, QdcmStcPayload* out) {
  (void)in;
  if (!out || out->payload == 0u) return -EINVAL;
  return 0;
}

int QdcmJsonModeParser::WriteModesListToFile() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!modes_mgr_) return -ENODEV;
  return 0;
}

int QdcmJsonModeParser::ProcessModeRenderIntent(const QdcmStcPayload& in, QdcmStcPayload* out) {
  if (!out || out->payload == 0u || out->len < sizeof(ScHwConfigOutputParamsAbi)) {
    return -EINVAL;
  }
  auto* out_params = reinterpret_cast<ScHwConfigOutputParamsAbi*>(out->payload);
  out_params->payload.clear();

  ScColorModeAbi req{};
  bool has_req = false;
  if (in.payload != 0u && in.len >= sizeof(ScModeRenderInputParamsAbi)) {
    const auto* in_params = reinterpret_cast<const ScModeRenderInputParamsAbi*>(in.payload);
    req = in_params->color_mode;
    has_req = true;
  }

  std::lock_guard<std::mutex> slock(g_calib_store_mutex);
  auto store_it = g_calib_stores.find(this);
  if (store_it == g_calib_stores.end() || store_it->second.modes.empty()) {
    return 0;
  }
  const auto& modes = store_it->second.modes;
  const ParsedModeAssets* best = nullptr;

  if (has_req) {
    const bool req_is_hdr = (req.gamma == 16 || req.gamma == 18);
    // Pass 1: exact gamut + gamma + intent (+ intent_name if provided), preferring matching SDR/HDR
    for (const auto& m : modes) {
      if (m.gamut == req.gamut && m.gamma == req.gamma && m.intent == req.intent) {
        const bool name_ok = req.intent_name.empty() || m.intent_name == req.intent_name ||
                             m.mode_key == req.intent_name;
        if (name_ok && m.is_hdr == req_is_hdr) {
          best = &m;
          break;
        }
        if (!best || (name_ok && !best->is_hdr && !req_is_hdr)) best = &m;
      }
    }
    // Pass 2: exact intent_name or mode_key match
    if (!best && !req.intent_name.empty()) {
      for (const auto& m : modes) {
        if (m.intent_name == req.intent_name || m.mode_key == req.intent_name) {
          best = &m;
          break;
        }
      }
    }
    // Pass 3: gamut + intent match (preferring SDR/HDR match)
    if (!best) {
      for (const auto& m : modes) {
        if (m.gamut == req.gamut && m.intent == req.intent) {
          if (m.is_hdr == req_is_hdr) { best = &m; break; }
          if (!best) best = &m;
        }
      }
    }
    // Pass 4: intent match (preferring SDR/HDR match)
    if (!best) {
      for (const auto& m : modes) {
        if (m.intent == req.intent) {
          if (m.is_hdr == req_is_hdr) { best = &m; break; }
          if (!best) best = &m;
        }
      }
    }
  }
  if (!best) {
    best = &modes.front();
  }

  auto emit = [&](const char* asset_name, std::shared_ptr<void> ptr, uint32_t len) {
    if (!ptr) return;
    ScHwConfigPayloadAbi p{};
    p.version = sizeof(ScHwConfigPayloadAbi);
    p.hw_asset = asset_name;
    p.hw_payload = std::move(ptr);
    p.hw_payload_len = len;
    out_params->payload.push_back(std::move(p));
  };

  // Return fresh copies of all mutable assets so downstream MiStcImpl in-place modulation
  // never corrupts cached mode tables.
  if (best->pcc) {
    emit("PostBlendPCC", std::make_shared<StcPccConfig>(*best->pcc), sizeof(StcPccConfig));
  }
  if (best->gc) {
    emit("PostBlendGC", std::make_shared<StcGammaPostBlendConfig>(*best->gc), sizeof(StcGammaPostBlendConfig));
  }
  if (best->igc) {
    emit("PostBlendIGC", std::make_shared<StcGammaPostBlendConfig>(*best->igc), sizeof(StcGammaPostBlendConfig));
  }
  if (best->gamut_cfg) {
    emit("PostBlendGamut", std::make_shared<StcGamutConfig>(*best->gamut_cfg), sizeof(StcGamutConfig));
  }
  if (best->pa) {
    emit("PostBlendPa", std::make_shared<StcPaConfig>(*best->pa), sizeof(StcPaConfig));
  }
  if (best->dither) {
    emit("PostBlendDither", std::make_shared<StcDitherConfig>(*best->dither), sizeof(StcDitherConfig));
  }
  return 0;
}

int QdcmJsonModeParser::SetPostBlendGammaConfig(const QdcmStcPayload& in) { (void)in; return 0; }
int QdcmJsonModeParser::SetPostBlendGamutConfig(const QdcmStcPayload& in) { (void)in; return 0; }
int QdcmJsonModeParser::SetPostBlendInvGammaConfig(const QdcmStcPayload& in) { (void)in; return 0; }

void QdcmJsonModeParser::PushMode(std::shared_ptr<StcMode> mode) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (mode) {
    modes_list_.push_back(mode);
    if (modes_mgr_) modes_mgr_->AddModeToList(mode, true);
  }
}

// Free helpers (decodes Qualcomm pairwise-byte-swapped hex JSON strings)
int DecodeData(Json::Value& jv, std::string& out_data) {
  if (!jv.isString()) return -EINVAL;
  out_data = DecodeQdcmHexString(jv.asString());
  return 0;
}

int EncodeData(std::string& in_data, std::string& out_encoded) {
  out_encoded = in_data;
  return 0;
}

int WriteToFile(std::string path, std::shared_ptr<std::string> content) {
  if (!content || content->size() > kMaxQdcmFileSizeBytes) return -EINVAL;
  std::unique_ptr<FILE, FileCloser> fp(std::fopen(path.c_str(), "wb"));
  if (!fp) return -ENOENT;
  const size_t written = std::fwrite(content->data(), 1, content->size(), fp.get());
  return (written == content->size()) ? 0 : -EIO;
}

std::string ReadFromFile(const std::string& path) {
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0 || st.st_size <= 0 ||
      static_cast<size_t>(st.st_size) > kMaxQdcmFileSizeBytes) {
    return {};
  }
  std::unique_ptr<FILE, FileCloser> fp(std::fopen(path.c_str(), "rb"));
  if (!fp) return {};
  std::string out(static_cast<size_t>(st.st_size), '\0');
  const size_t n = std::fread(out.data(), 1, out.size(), fp.get());
  out.resize(n);
  return out;
}

bool Exists(std::string path) {
  struct stat st{};
  return ::stat(path.c_str(), &st) == 0;
}

int PopulateJsonValue(const std::string& content, Json::Value& out_jv) {
  if (content.empty() || content.size() > kMaxQdcmFileSizeBytes) return -EINVAL;
  Json::CharReaderBuilder builder;
  std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
  std::string errs;
  return reader->parse(content.data(), content.data() + content.size(), &out_jv, &errs) ? 0 : -EINVAL;
}

std::string jsonWriteString(std::shared_ptr<Json::Value> jv) {
  if (!jv) return "{}";
  Json::StreamWriterBuilder builder;
  builder["indentation"] = "";
  return Json::writeString(builder, *jv);
}

std::string FlagToString(uint32_t flag) { return std::to_string(flag); }
uint32_t StringToFlag(std::string s) { return static_cast<uint32_t>(std::strtoul(s.c_str(), nullptr, 0)); }
std::string ColorPrimaryStr(ColorPrimaries cp) { return std::to_string(static_cast<int>(cp)); }
ColorPrimaries GetColorPrimary(std::string s) {
  if (s == "BT2020") return ColorPrimaries_BT2020;
  if (s == "DCIP3") return ColorPrimaries_DCIP3;
  if (s == "DisplayP3") return ColorPrimaries_DisplayP3;
  return ColorPrimaries_BT709_5;
}
std::string DynamicRangeStr(DynamicRange dr) { return (dr == kHdr) ? "HDR" : "SDR"; }
DynamicRange GetDynamicRange(std::string s) { return (s == "HDR" || s == "hdr") ? kHdr : kSdr; }
std::string GammaTransferStr(GammaTransfer gt) { return std::to_string(static_cast<int>(gt)); }
GammaTransfer GetGammaTransfer(std::string s) {
  if (s == "ST2084" || s == "PQ") return Transfer_SMPTE_ST2084;
  if (s == "HLG") return Transfer_HLG;
  return Transfer_sRGB;
}
int MapQuality(PPDEContentQualLevel level, PPDEContentType type) { return static_cast<int>(level) * 10 + static_cast<int>(type); }
PPDEContentQualLevel StringToQuality(std::string s) {
  if (s == "high") return PPDE_CONTENT_QUAL_HIGH;
  if (s == "medium") return PPDE_CONTENT_QUAL_MEDIUM;
  return PPDE_CONTENT_QUAL_LOW;
}
PPDEContentType MapContentType(std::string s) {
  if (s == "video") return PPDE_CONTENT_TYPE_VIDEO;
  if (s == "game") return PPDE_CONTENT_TYPE_GAME;
  if (s == "photo") return PPDE_CONTENT_TYPE_PHOTO;
  if (s == "graphics") return PPDE_CONTENT_TYPE_GRAPHICS;
  return PPDE_CONTENT_TYPE_UNKNOWN;
}
int MapLeftEdge(trapezoid_edge_type edge) { return static_cast<int>(edge); }
int MapRightEdge(trapezoid_edge_type edge) { return static_cast<int>(edge); }
std::string Map(std::string key, std::string fallback) { return key.empty() ? fallback : key; }

stc_mode_merge_caps::StcPostBlendDEMergeOp GetDEMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kDEMergeOverride : stc_mode_merge_caps::kDEMergeNone; }
stc_mode_merge_caps::StcPostBlendGCMergeOp GetGCMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kGCMergeOverride : stc_mode_merge_caps::kGCMergeNone; }
stc_mode_merge_caps::StcPostBlendIGCMergeOp GetIGCMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kIGCMergeOverride : stc_mode_merge_caps::kIGCMergeNone; }
stc_mode_merge_caps::StcPostBlendPCCMergeOp GetPCCMergeOp(std::string s) {
  if (s == "multiply") return stc_mode_merge_caps::kPCCMergeMultiply;
  if (s == "override") return stc_mode_merge_caps::kPCCMergeOverride;
  return stc_mode_merge_caps::kPCCMergeNone;
}
stc_mode_merge_caps::StcPostBlendGamutMergeOp GetGamutMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kGamutMergeOverride : stc_mode_merge_caps::kGamutMergeNone; }
stc_mode_merge_caps::StcPostBlendDitherMergeOp GetDitherMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kDitherMergeOverride : stc_mode_merge_caps::kDitherMergeNone; }
stc_mode_merge_caps::StcPostBlendHdrBlobMergeOp GetHdrBlobMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kHdrBlobMergeOverride : stc_mode_merge_caps::kHdrBlobMergeNone; }
stc_mode_merge_caps::StcPostBlendGameBlobMergeOp GetGameBlobMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kGameBlobMergeOverride : stc_mode_merge_caps::kGameBlobMergeNone; }
stc_mode_merge_caps::StcPostBlendPaDitherMergeOp GetPaDitherMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kPaDitherMergeOverride : stc_mode_merge_caps::kPaDitherMergeNone; }
stc_mode_merge_caps::StcPostBlendPaGlobalMergeOp GetPaGlobalMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kPaGlobalMergeOverride : stc_mode_merge_caps::kPaGlobalMergeNone; }
stc_mode_merge_caps::StcPostBlendPaMultiZoneMergeOp GetPaMultiZoneMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kPaMultiZoneMergeOverride : stc_mode_merge_caps::kPaMultiZoneMergeNone; }
stc_mode_merge_caps::StcPostBlendPaMemoryColorsMergeOp GetPaMemoryColorsMergeOp(std::string s) { return (s == "override") ? stc_mode_merge_caps::kPaMemoryColorsMergeOverride : stc_mode_merge_caps::kPaMemoryColorsMergeNone; }

std::shared_ptr<StcModeMergeVersionContext> GetModeMergeVersionContext(Json::Value jv) {
  auto ctx = std::make_shared<StcModeMergeVersionContext>();
  if (jv.isObject()) {
    ctx->major = jv.get("major", kMergeRuleVersionMajor).asUInt();
    ctx->minor = jv.get("minor", kMergeRuleVersionMinor).asUInt();
  }
  ctx->version_str = std::to_string(ctx->major) + "." + std::to_string(ctx->minor);
  return ctx;
}

bool MergeVersionCheck(std::shared_ptr<StcModeMergeVersionContext> ctx) {
  return ctx && ctx->major == kMergeRuleVersionMajor;
}

int GenerateModeMergeVersionFile(std::string path) {
  auto content = std::make_shared<std::string>("{\"major\":1,\"minor\":0}\n");
  return WriteToFile(std::move(path), std::move(content));
}

namespace json_parser {

std::shared_ptr<StcMode> parse_mode(
    Json::Value& jv,
    const std::string& panel_name,
    const std::string& mode_name,
    const uint32_t& flags,
    std::shared_ptr<HwAssetsCommonData> common_data) {
  (void)panel_name;
  auto def = std::make_shared<StcModeDef>();
  def->name = mode_name;
  def->descr.flags = flags;
  if (jv.isObject()) {
    def->id = jv.get("id", 0u).asUInt();
    def->hw_assets_jv = jv["hw_assets"];
  }
  return std::make_shared<StcMode>(def, std::move(common_data));
}

std::shared_ptr<std::vector<std::shared_ptr<StcMode>>> parse_modes(
    const std::string& file_path,
    const std::string& panel_name) {
  const std::string raw = ReadFromFile(file_path);
  Json::Value root;
  if (PopulateJsonValue(raw, root) != 0 || !root.isObject()) {
    return nullptr;
  }
  auto common = std::make_shared<HwAssetsCommonData>(root);
  auto out = std::make_shared<std::vector<std::shared_ptr<StcMode>>>();
  Json::Value modes = root["modes"];
  if (modes.isArray()) {
    for (Json::ArrayIndex i = 0; i < modes.size(); ++i) {
      Json::Value m = modes[i];
      const std::string name = m.get("name", "mode_" + std::to_string(i)).asString();
      out->push_back(parse_mode(m, panel_name, name, 0u, common));
    }
  }
  return out;
}

std::shared_ptr<StcModeMergeDef> parse_merge_rule(
    const Json::Value& rule_jv,
    const std::string& rule_name,
    const Json::Value& defaults_jv) {
  (void)defaults_jv;
  auto def = std::make_shared<StcModeMergeDef>();
  def->name = rule_name;
  def->rule_jv = rule_jv;
  if (rule_jv.isObject()) {
    def->base_mode = rule_jv.get("base", "").asString();
    def->overlay_mode = rule_jv.get("overlay", "").asString();
    def->merge_mask = static_cast<uint16_t>(rule_jv.get("mask", 0u).asUInt());
  }
  return def;
}

std::shared_ptr<StcModeMergeDefList> parse_mode_merge_rules(
    const std::string& file_path,
    const std::string& panel_name) {
  (void)panel_name;
  const std::string raw = ReadFromFile(file_path);
  Json::Value root;
  if (PopulateJsonValue(raw, root) != 0 || !root.isObject()) {
    return nullptr;
  }
  auto list = std::make_shared<StcModeMergeDefList>();
  Json::Value rules = root["rules"];
  if (rules.isArray()) {
    for (Json::ArrayIndex i = 0; i < rules.size(); ++i) {
      list->defs.push_back(parse_merge_rule(rules[i], "rule_" + std::to_string(i), Json::Value()));
    }
  }
  return list;
}

}  // namespace json_parser

}  // namespace qdcm

extern "C" __attribute__((visibility("default"))) qdcm::QdcmStcInterface*
GetQdcmStcInterface(void) {
  return new (std::nothrow) qdcm::QdcmJsonModeParser();
}
