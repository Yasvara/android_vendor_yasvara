// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear

#define LOG_TAG "StcQdcmImpl"

#include "stc_qdcm_impl.h"

#include <dlfcn.h>
#include <log/log.h>
#include <yasvara_display_vendor_rs.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstddef>
#include <cstring>
#include <new>

namespace snapdragoncolor {

namespace {

using GetScIntfFn = ScPostBlendInterface* (*)(uint32_t, uint32_t);
using GetBaFactoryFn = void* (*)();

inline double ClampFiniteDouble(double v, double lo, double hi) {
  if (!std::isfinite(v)) return 0.0;
  return std::max(lo, std::min(hi, v));
}

}  // namespace

ScopedDlHandle::~ScopedDlHandle() {
  Reset();
}

ScopedDlHandle::ScopedDlHandle(ScopedDlHandle&& other) noexcept : handle_(other.handle_) {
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
  if (!path || path[0] == '\0') return false;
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
  if (!handle_ || !symbol) return nullptr;
  return ::dlsym(handle_, symbol);
}

StcQdcmImpl::StcQdcmImpl() = default;

StcQdcmImpl::~StcQdcmImpl() {
  DeInit();
}

bool StcQdcmImpl::VersionCheck(const void* ptr, uint32_t expected, const char* fn) {
  if (!ptr) {
    ALOGE("%s: null pointer", fn ? fn : "VersionCheck");
    return false;
  }
  uint32_t actual = 0;
  std::memcpy(&actual, ptr, sizeof(actual));
  if (actual != expected) {
    ALOGW("%s: version/size mismatch actual=0x%x expected=0x%x",
          fn ? fn : "VersionCheck", actual, expected);
    return false;
  }
  return true;
}

bool StcQdcmImpl::CompareColorModes(const ColorMode& a, const ColorMode& b) {
  return a.intent == b.intent && a.gamut == b.gamut && a.gamma == b.gamma;
}

int StcQdcmImpl::LoadQdcmAlgoLib(const std::string& panel_name) {
  if (!qdcm_algo_lib_.Open(kQdcmAlgoLib)) {
    return -ENOENT;
  }
  auto fn = reinterpret_cast<GetScIntfFn>(qdcm_algo_lib_.Sym(kQdcmAlgoSym));
  if (!fn) {
    qdcm_algo_lib_.Reset();
    return -ENOENT;
  }
  qdcm_algo_intf_ = fn(2, 0);
  if (!qdcm_algo_intf_ || qdcm_algo_intf_->Init(panel_name) != 0) {
    delete qdcm_algo_intf_;
    qdcm_algo_intf_ = nullptr;
    qdcm_algo_lib_.Reset();
    return -EIO;
  }
  qdcm_algo_ready_ = true;
  return 0;
}

int StcQdcmImpl::LoadBrightnessAwareParserLib(const std::string& /*panel_name*/) {
  if (!ba_parser_lib_.Open(kBaParserLib)) {
    return -ENOENT;
  }
  auto fn = reinterpret_cast<GetBaFactoryFn>(ba_parser_lib_.Sym(kBaParserSym));
  if (!fn) {
    ba_parser_lib_.Reset();
    return -ENOENT;
  }
  ba_parser_intf_ = fn();
  ba_parser_ready_ = (ba_parser_intf_ != nullptr);
  return ba_parser_ready_ ? 0 : -EIO;
}

int StcQdcmImpl::Init(const std::string& panel_name) {
  std::lock_guard<std::mutex> guard(lock_);
  if (init_done_) return 0;

  int rc = 0;
  if (mode_parser_lib_.Open(kModeParserLib)) {
    auto fn = reinterpret_cast<GetScIntfFn>(mode_parser_lib_.Sym(kModeParserSym));
    if (fn) {
      mode_parser_intf_ = fn(2, 0);
      if (mode_parser_intf_) {
        rc = mode_parser_intf_->Init(panel_name);
        if (rc != 0) {
          delete mode_parser_intf_;
          mode_parser_intf_ = nullptr;
        }
      }
    }
  } else {
    ALOGW("Optional %s not found; running standalone QDCM fallback", kModeParserLib);
  }

  (void)LoadQdcmAlgoLib(panel_name);
  (void)LoadBrightnessAwareParserLib(panel_name);

  init_done_ = (rc == 0);
  return rc;
}

int StcQdcmImpl::DeInit() {
  DimmingBlSubject* subject_to_unreg = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    if (backlight_registered_ && backlight_subject_) {
      subject_to_unreg = backlight_subject_;
      backlight_registered_ = false;
    }
    backlight_subject_ = nullptr;
  }
  if (subject_to_unreg) {
    subject_to_unreg->UnregisterObserver(kObserverName, this);
  }

  std::lock_guard<std::mutex> guard(lock_);
  if (mode_parser_intf_) {
    mode_parser_intf_->DeInit();
    delete mode_parser_intf_;
    mode_parser_intf_ = nullptr;
  }
  if (qdcm_algo_intf_) {
    qdcm_algo_intf_->DeInit();
    delete qdcm_algo_intf_;
    qdcm_algo_intf_ = nullptr;
  }
  ba_parser_intf_ = nullptr;

  mode_parser_lib_.Reset();
  qdcm_algo_lib_.Reset();
  ba_parser_lib_.Reset();

  init_done_ = false;
  qdcm_algo_ready_ = false;
  ba_parser_ready_ = false;
  needs_update_.store(false, std::memory_order_relaxed);
  return 0;
}

int StcQdcmImpl::Notify(const DimmingBlInfo& info) {
  std::lock_guard<std::mutex> guard(lock_);
  notified_bl_info_ = info;
  if (info.brightness != last_bl_info_.brightness) {
    last_bl_info_ = info;
    needs_update_.store(true, std::memory_order_release);
  }
  return 0;
}

int StcQdcmImpl::SetProperty(const ScPayload& payload) {
  switch (static_cast<uint32_t>(payload.prop)) {
    case kCustomPropSetBacklightIntf:
      return SetBacklightIntf(payload);
    case kPostBlendInverseGammaHwConfig:
      return SetPostBlendInvGammaConfig(payload);
    case kPostBlendGammaHwConfig:
      return SetPostBlendGammaConfig(payload);
    case kPostBlendGamutHwConfig:
      return SetPostBlendGamutConfig(payload);
    case kSetColorTransform:
      return SetColorTransform(payload);
    case kNotifyDisplayCalibrationMode:
      return NotifyDisplayCalibrationMode(payload);
    case kCustomPropSetDimmingPcc:
      return SetDimmingPcc(payload);
    default: {
      ScPostBlendInterface* parser = nullptr;
      {
        std::lock_guard<std::mutex> guard(lock_);
        parser = mode_parser_intf_;
      }
      return parser ? parser->SetProperty(payload) : 0;
    }
  }
}

int StcQdcmImpl::GetProperty(ScPayload* payload) {
  if (!payload) return -EINVAL;
  switch (static_cast<uint32_t>(payload->prop)) {
    case kModeList:
      return GetModesList(payload);
    case kNeedsUpdate:
      return GetNeedsUpdate(payload);
    case kSupportToneMap:
      return GetSupportTonemap(payload);
    case kCustomPropGetSupportHwAssets:
      return GetSupportHwAssets(payload);
    case kGetGlobalDitherHwConfig:
      return GetPbDitheHwConfig(payload);
    case kCustomPropGetDimmingSupport:
      return GetDimmingSupport(payload);
    default: {
      ScPostBlendInterface* parser = nullptr;
      {
        std::lock_guard<std::mutex> guard(lock_);
        parser = mode_parser_intf_;
      }
      return parser ? parser->GetProperty(payload) : -ENOTSUP;
    }
  }
}

int StcQdcmImpl::ProcessOps(ScOps op, const ScPayload& input, ScPayload* output) {
  switch (static_cast<uint32_t>(op)) {
    case kScModeRenderIntent:
      return ProcessModeRenderIntent(input, output);
    case kScModeSwAssets:
      return ProcessModeSwAssets(input, output);
    default: {
      ScPostBlendInterface* parser = nullptr;
      {
        std::lock_guard<std::mutex> guard(lock_);
        parser = mode_parser_intf_;
      }
      return parser ? parser->ProcessOps(op, input, output) : -ENOTSUP;
    }
  }
}

int StcQdcmImpl::SetPostBlendInvGammaConfig(const ScPayload& payload) {
  if (!payload.payload || payload.len < sizeof(PostBlendInverseGammaHwConfig)) return -EINVAL;
  ScPostBlendInterface* parser = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    std::memcpy(&inv_gamma_cfg_, reinterpret_cast<const void*>(payload.payload),
                sizeof(inv_gamma_cfg_));
    parser = mode_parser_intf_;
  }
  return parser ? parser->SetProperty(payload) : 0;
}

int StcQdcmImpl::SetPostBlendGammaConfig(const ScPayload& payload) {
  if (!payload.payload || payload.len < sizeof(PostBlendGammaHwConfig)) return -EINVAL;
  ScPostBlendInterface* parser = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    std::memcpy(&gamma_cfg_, reinterpret_cast<const void*>(payload.payload), sizeof(gamma_cfg_));
    parser = mode_parser_intf_;
  }
  return parser ? parser->SetProperty(payload) : 0;
}

int StcQdcmImpl::SetPostBlendGamutConfig(const ScPayload& payload) {
  if (!payload.payload || payload.len < sizeof(PostBlendGamutHwConfig)) return -EINVAL;
  ScPostBlendInterface* parser = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    std::memcpy(&gamut_cfg_, reinterpret_cast<const void*>(payload.payload), sizeof(gamut_cfg_));
    parser = mode_parser_intf_;
  }
  return parser ? parser->SetProperty(payload) : 0;
}

int StcQdcmImpl::SetColorTransform(const ScPayload& payload) {
  if (!payload.payload || payload.len < sizeof(ColorTransform)) return -EINVAL;
  float m[16] = {};
  std::memcpy(m,
              reinterpret_cast<const uint8_t*>(payload.payload) +
                  offsetof(ColorTransform, coeff_array),
              sizeof(m));

  // Android HWC / SurfaceFlinger passes a 4x4 column-major color transform matrix.
  constexpr float kEps = 1e-6f;
  const bool is_identity =
      std::fabs(m[0] - 1.0f) < kEps && std::fabs(m[5] - 1.0f) < kEps &&
      std::fabs(m[10] - 1.0f) < kEps &&
      std::fabs(m[1]) < kEps && std::fabs(m[2]) < kEps &&
      std::fabs(m[4]) < kEps && std::fabs(m[6]) < kEps &&
      std::fabs(m[8]) < kEps && std::fabs(m[9]) < kEps &&
      std::fabs(m[12]) < kEps && std::fabs(m[13]) < kEps && std::fabs(m[14]) < kEps;

  float row_major[16] = {
      m[0], m[4], m[8],  m[12],
      m[1], m[5], m[9],  m[13],
      m[2], m[6], m[10], m[14],
      m[3], m[7], m[11], m[15],
  };

  QdcmPccCoeffData next_pcc{};
  next_pcc.enabled = is_identity ? 0 : 1;
  (void)yas_dv_qdcm_load_color_transform_f32_to_f64(row_major, next_pcc.coeffs);
  next_pcc.coeffs[1]  = ClampFiniteDouble(static_cast<double>(m[12]), -1.0, 1.0);
  next_pcc.coeffs[12] = ClampFiniteDouble(static_cast<double>(m[13]), -1.0, 1.0);
  next_pcc.coeffs[23] = ClampFiniteDouble(static_cast<double>(m[14]), -1.0, 1.0);

  std::lock_guard<std::mutex> guard(lock_);
  color_transform_pcc_ = next_pcc;
  color_transform_active_ = !is_identity;
  needs_update_.store(true, std::memory_order_release);
  return 0;
}

int StcQdcmImpl::NotifyDisplayCalibrationMode(const ScPayload& payload) {
  ScPostBlendInterface* parser = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    parser = mode_parser_intf_;
  }
  return parser ? parser->SetProperty(payload) : 0;
}

int StcQdcmImpl::SetLtmPccConfig(const ScPayload& payload) {
  if (!payload.payload || payload.len < sizeof(QdcmPccCoeffData)) return -EINVAL;
  std::lock_guard<std::mutex> guard(lock_);
  std::memcpy(&ltm_pcc_, reinterpret_cast<const void*>(payload.payload), sizeof(ltm_pcc_));
  ltm_pcc_prev_enabled_ = ltm_pcc_enabled_;
  ltm_pcc_enabled_ = (ltm_pcc_.enabled != 0);
  needs_update_.store(true, std::memory_order_release);
  return 0;
}

int StcQdcmImpl::SetDimmingPcc(const ScPayload& payload) {
  if (!payload.payload || payload.len < sizeof(double)) return -EINVAL;
  double factor = 1.0;
  std::memcpy(&factor, reinterpret_cast<const void*>(payload.payload), sizeof(double));
  std::lock_guard<std::mutex> guard(lock_);
  pcc_attenuation_factor_ = ClampFiniteDouble(factor, 0.0, 2.0);
  needs_update_.store(true, std::memory_order_release);
  return 0;
}

int StcQdcmImpl::SetBacklightIntf(const ScPayload& payload) {
  if (!payload.payload || payload.len < sizeof(void*)) return -EINVAL;
  DimmingBlSubject* new_subject = nullptr;
  std::memcpy(&new_subject, reinterpret_cast<const void*>(payload.payload), sizeof(new_subject));

  // Release lock_ before calling UnregisterObserver/RegisterObserver to avoid
  // re-entrant deadlock if subject invokes Notify() synchronously.
  DimmingBlSubject* old_subject = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    if (backlight_registered_ && backlight_subject_) {
      old_subject = backlight_subject_;
      backlight_registered_ = false;
    }
    backlight_subject_ = new_subject;
  }
  if (old_subject) {
    old_subject->UnregisterObserver(kObserverName, this);
  }
  if (new_subject) {
    const bool reg_ok = (new_subject->RegisterObserver(kObserverName, this) == 0);
    std::lock_guard<std::mutex> guard(lock_);
    if (backlight_subject_ == new_subject) {
      backlight_registered_ = reg_ok;
    }
  }
  return 0;
}

int StcQdcmImpl::GetModesList(ScPayload* payload) {
  if (!payload || !payload->payload || payload->len < sizeof(ColorModeList)) return -EINVAL;
  ScPostBlendInterface* parser = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    parser = mode_parser_intf_;
  }
  if (parser) {
    return parser->GetProperty(payload);
  }
  auto* list = reinterpret_cast<ColorModeList*>(payload->payload);
  list->list.clear();
  return 0;
}

int StcQdcmImpl::GetNeedsUpdate(ScPayload* payload) {
  if (!payload || !payload->payload || payload->len < sizeof(bool)) return -EINVAL;
  bool val = needs_update_.exchange(false, std::memory_order_acq_rel);
  std::memcpy(reinterpret_cast<void*>(payload->payload), &val, sizeof(val));
  return 0;
}

int StcQdcmImpl::GetSupportTonemap(ScPayload* payload) {
  if (!payload || !payload->payload || payload->len < sizeof(bool)) return -EINVAL;
  ScPostBlendInterface* parser = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    parser = mode_parser_intf_;
  }
  if (parser) {
    return parser->GetProperty(payload);
  }
  const bool supported = false;
  std::memcpy(reinterpret_cast<void*>(payload->payload), &supported, sizeof(supported));
  return 0;
}

int StcQdcmImpl::GetSupportHwAssets(ScPayload* payload) {
  ScPostBlendInterface* parser = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    parser = mode_parser_intf_;
  }
  return parser ? parser->GetProperty(payload) : 0;
}

int StcQdcmImpl::GetPbDitheHwConfig(ScPayload* payload) {
  ScPostBlendInterface* parser = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    parser = mode_parser_intf_;
  }
  return parser ? parser->GetProperty(payload) : -ENOTSUP;
}

int StcQdcmImpl::GetDimmingSupport(ScPayload* payload) {
  if (!payload || !payload->payload || payload->len < sizeof(bool)) return -EINVAL;
  std::lock_guard<std::mutex> guard(lock_);
  const bool ready = ba_parser_ready_;
  std::memcpy(reinterpret_cast<void*>(payload->payload), &ready, sizeof(ready));
  return 0;
}

int StcQdcmImpl::ProcessModeRenderIntent(const ScPayload& input, ScPayload* output) {
  if (!output || !output->payload || output->len < sizeof(HwConfigOutputParams)) return -EINVAL;
  ScPostBlendInterface* parser = nullptr;
  bool ct_active = false;
  QdcmPccCoeffData ct_pcc{};
  double atten = 1.0;
  {
    std::lock_guard<std::mutex> guard(lock_);
    parser = mode_parser_intf_;
    ct_active = color_transform_active_;
    ct_pcc = color_transform_pcc_;
    atten = pcc_attenuation_factor_;
  }

  if (parser) {
    int rc = parser->ProcessOps(kScModeRenderIntent, input, output);
    if (rc != 0) return rc;
  }

  auto* hw_out = reinterpret_cast<HwConfigOutputParams*>(output->payload);
  if (ct_active) {
    (void)ApplyColorTransform(true, &ct_pcc, hw_out);
  }
  if (std::fabs(atten - 1.0) > 1e-6) {
    std::lock_guard<std::mutex> guard(lock_);
    (void)ApplyPccAttenuationFactor(hw_out);
  }
  return 0;
}

int StcQdcmImpl::ProcessModeSwAssets(const ScPayload& input, ScPayload* output) {
  ScPostBlendInterface* parser = nullptr;
  {
    std::lock_guard<std::mutex> guard(lock_);
    parser = mode_parser_intf_;
  }
  return parser ? parser->ProcessOps(kScModeSwAssets, input, output) : 0;
}

int StcQdcmImpl::ConvertHwConfigOutputParams(const HwConfigOutputParams& in,
                                             HwConfigOutputParams* out) {
  if (!out) return -EINVAL;
  out->payload.clear();
  out->payload.reserve(in.payload.size());
  for (const auto& item : in.payload) {
    HwConfigPayload converted{};
    if (ConvertPassthroughPayload(item, &converted) == 0) {
      out->payload.push_back(std::move(converted));
    }
  }
  return 0;
}

int StcQdcmImpl::ConvertPassthroughPayload(const HwConfigPayload& in, HwConfigPayload* out) {
  if (!out) return -EINVAL;
  out->hw_asset = in.hw_asset;
  out->hw_payload = in.hw_payload;
  out->hw_payload_len = in.hw_payload_len;
  return 0;
}

namespace {

// Exact StcPccCoeffData 3x3 linear matrix offsets inside QdcmPccCoeffData::coeffs[34]:
//   coeffs[0]      = ops
//   coeffs[1..12]  = r { c=1,  r=2,  g=3,  b=4,  ... }
//   coeffs[12..23] = g { c=12, r=13, g=14, b=15, ... }
//   coeffs[23..34] = b { c=23, r=24, g=25, b=26, ... }
inline void GatherPcc3x3(const QdcmPccCoeffData& src, double out[9]) {
  out[0] = src.coeffs[2];  out[1] = src.coeffs[3];  out[2] = src.coeffs[4];
  out[3] = src.coeffs[13]; out[4] = src.coeffs[14]; out[5] = src.coeffs[15];
  out[6] = src.coeffs[24]; out[7] = src.coeffs[25]; out[8] = src.coeffs[26];
}

inline void ScatterPcc3x3(const double in[9], QdcmPccCoeffData& dst) {
  dst.coeffs[2]  = in[0]; dst.coeffs[3]  = in[1]; dst.coeffs[4]  = in[2];
  dst.coeffs[13] = in[3]; dst.coeffs[14] = in[4]; dst.coeffs[15] = in[5];
  dst.coeffs[24] = in[6]; dst.coeffs[25] = in[7]; dst.coeffs[26] = in[8];
}

}  // namespace

bool StcQdcmImpl::Color3x3PCCMultiply(const QdcmPccCoeffData* pcc_trans,
                                      const QdcmPccCoeffData* pcc_active,
                                      QdcmPccCoeffData* pcc_out) {
  if (!pcc_trans || !pcc_active || !pcc_out) return false;
  if (pcc_active->enabled == 0 ||
      (std::fabs(pcc_active->coeffs[2]) < 1e-9 &&
       std::fabs(pcc_active->coeffs[14]) < 1e-9 &&
       std::fabs(pcc_active->coeffs[26]) < 1e-9)) {
    // Active PCC is disabled or uninitialized: treat active matrix as identity.
    QdcmPccCoeffData result = *pcc_trans;
    result.version = pcc_active->version ? pcc_active->version : kExpectedPccCoeffDataSize;
    result.enabled = 1;
    *pcc_out = result;
    return true;
  }
  QdcmPccCoeffData result = *pcc_active;
  double a[9] = {};
  double b[9] = {};
  double prod[9] = {};
  GatherPcc3x3(*pcc_trans, a);
  GatherPcc3x3(*pcc_active, b);
  if (yas_dv_qdcm_pcc3x3_mul_f64(a, b, prod) != YAS_DV_OK) {
    return false;
  }
  ScatterPcc3x3(prod, result);
  result.coeffs[1]  = ClampFiniteDouble(pcc_trans->coeffs[1]  + pcc_active->coeffs[1],  -1.0, 1.0);
  result.coeffs[12] = ClampFiniteDouble(pcc_trans->coeffs[12] + pcc_active->coeffs[12], -1.0, 1.0);
  result.coeffs[23] = ClampFiniteDouble(pcc_trans->coeffs[23] + pcc_active->coeffs[23], -1.0, 1.0);
  result.enabled = 1;
  *pcc_out = result;
  return true;
}

bool StcQdcmImpl::ColorIntfPCCMultiply(const QdcmPccCoeffData* pcc_trans,
                                       const QdcmPccCoeffData* pcc_active,
                                       QdcmPccCoeffData* pcc_out) {
  return Color3x3PCCMultiply(pcc_trans, pcc_active, pcc_out);
}

int StcQdcmImpl::ApplyColorTransform(bool enable, const QdcmPccCoeffData* pcc,
                                     HwConfigOutputParams* out) {
  if (!enable || !pcc || !out) return 0;
  for (auto& item : out->payload) {
    if (item.hw_asset == "PostBlendPCC" && item.hw_payload &&
        item.hw_payload_len >= sizeof(QdcmPccCoeffData)) {
      QdcmPccCoeffData active{};
      std::memcpy(&active, item.hw_payload.get(), sizeof(active));
      QdcmPccCoeffData merged{};
      if (ColorIntfPCCMultiply(pcc, &active, &merged)) {
        std::memcpy(item.hw_payload.get(), &merged, sizeof(merged));
      }
    }
  }
  return 0;
}

int StcQdcmImpl::ApplyPccAttenuationFactor(HwConfigOutputParams* out) {
  if (!out) return 0;
  for (auto& item : out->payload) {
    if (item.hw_asset == "PostBlendPCC" && item.hw_payload &&
        item.hw_payload_len >= sizeof(QdcmPccCoeffData)) {
      QdcmPccCoeffData active{};
      std::memcpy(&active, item.hw_payload.get(), sizeof(active));
      double m[9] = {};
      GatherPcc3x3(active, m);
      (void)yas_dv_qdcm_pcc3x3_scale_f64(m, pcc_attenuation_factor_);
      ScatterPcc3x3(m, active);
      std::memcpy(item.hw_payload.get(), &active, sizeof(active));
    }
  }
  return 0;
}

}  // namespace snapdragoncolor

extern "C" __attribute__((visibility("default")))
snapdragoncolor::ScPostBlendInterface* GetScPostBlendInterface(uint32_t major_version,
                                                               uint32_t minor_version) {
  if (major_version != 2 || minor_version != 0) {
    ALOGE("Unsupported StcQdcmImpl ABI version %u.%u", major_version, minor_version);
    return nullptr;
  }
  return new (std::nothrow) snapdragoncolor::StcQdcmImpl();
}
