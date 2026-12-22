// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear

#define LOG_TAG "DigitalDimming"

#include "digital_dimming.h"

#include <cutils/properties.h>
#include <log/log.h>
#include <yasvara_display_vendor_rs.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <new>

namespace digitaldimming {

const std::string DigitalDimming::kClientName = "DigitalDimming";
const std::string DigitalDimmingDefault::kClientName = "DigitalDimmingDefault";

namespace {

constexpr uint32_t kPropSetDimmingPcc = 0x807u;

inline double Clamp01(double v) {
  if (!std::isfinite(v) || v < 0.0) return 0.0;
  return (v > 1.0) ? 1.0 : v;
}

}  // namespace

void Dimming(const double& gamma,
             const double& bl_in,
             const double& min_bl,
             const double& pcc_thresh,
             double* bl_linear,
             double* pcc_gain) {
  const double bl = Clamp01(bl_in);
  const double m = Clamp01(min_bl);
  if (!bl_linear || !pcc_gain || !std::isfinite(gamma) || gamma == 0.0) {
    ALOGE("DigitalDimming::Dimming: Invalid input param(s) bl_linear %p pcc_gain %p gamma %f",
          static_cast<void*>(bl_linear), static_cast<void*>(pcc_gain), gamma);
    return;
  }

  const double thresh = Clamp01(pcc_thresh);
  const double t = std::pow(thresh, 1.0 / gamma);
  double pcc_gain_seg1 = 1.0;
  if (t != 0.0) {
    const double seg = bl * (0.5 / t) + 0.5;
    pcc_gain_seg1 = (seg > 1.0) ? 1.0 : seg;
    if (pcc_gain_seg1 == 0.0) {
      ALOGE("DigitalDimming::Dimming: Invalid pcc_gain_seg1 %f", pcc_gain_seg1);
      return;
    }
  }

  const double bl_pow = std::pow(bl, gamma);
  const double lin = bl_pow / pcc_gain_seg1;
  *bl_linear = (lin < m) ? m : lin;

  if (m == 0.0) {
    *pcc_gain = pcc_gain_seg1;
  } else {
    const double g = bl_pow / m;
    *pcc_gain = (g < pcc_gain_seg1) ? g : pcc_gain_seg1;
  }
}

DigitalDimming::DigitalDimming(
    std::shared_ptr<SubjectInterface<std::string, DimmingBlInfo>> bl_subject,
    std::shared_ptr<sdm::GenericIntf<DimmingBlParams, DimmingBlOps, sdm::GenericPayload>> bl_scale,
    std::shared_ptr<snapdragoncolor::ScPostBlendInterface> stc_intf,
    const std::string& panel_name)
    : bl_subject_(std::move(bl_subject)),
      bl_scale_(std::move(bl_scale)),
      stc_intf_(std::move(stc_intf)),
      panel_name_(panel_name) {}

DigitalDimming::~DigitalDimming() {
  Deinit();
}

int DigitalDimming::Init() {
  std::lock_guard<std::mutex> guard(lock_);
  if (init_done_) {
    return 0;
  }
  if (bl_subject_) {
    int rc = bl_subject_->RegisterObserver(kClientName, this);
    if (rc != 0) {
      ALOGW("DigitalDimming::Init: Failed to register to backlight subject ret %d", rc);
    }
  }
  init_done_ = true;
  return 0;
}

int DigitalDimming::Deinit() {
  std::shared_ptr<SubjectInterface<std::string, DimmingBlInfo>> subj;
  {
    std::lock_guard<std::mutex> guard(lock_);
    if (!init_done_) return 0;
    subj = bl_subject_;
    init_done_ = false;
  }
  if (subj) {
    subj->UnregisterObserver(kClientName, this);
  }
  return 0;
}

int DigitalDimming::SetParameter(DigitalDimmingParams /*param*/, const sdm::GenericPayload& /*in*/) {
  return 0;
}

int DigitalDimming::GetParameter(DigitalDimmingParams /*param*/, sdm::GenericPayload* /*out*/) {
  return 0;
}

int DigitalDimming::ProcessOps(DigitalDimmingOps /*op*/, const sdm::GenericPayload& /*in*/,
                               sdm::GenericPayload* /*out*/) {
  return 0;
}

int DigitalDimming::Notify(const DimmingBlInfo& info) {
  QueuePayload cmd{info};
  return ProcessBackLightCmd(cmd);
}

int DigitalDimming::Process() {
  return 0;
}

int DigitalDimming::ProcessBackLightCmd(const QueuePayload& cmd) {
  std::lock_guard<std::mutex> guard(lock_);
  if (!init_done_) return -EINVAL;

  const uint32_t max_bl = cmd.info.max_brightness;
  if (max_bl == 0) return -EINVAL;

  const double bl_norm = static_cast<double>(cmd.info.brightness) / static_cast<double>(max_bl);
  const double min_norm = static_cast<double>(cmd.info.min_brightness) / static_cast<double>(max_bl);
  double bl_linear = 0.0;
  double pcc_gain = 1.0;
  Dimming(gamma_, bl_norm, min_norm, pcc_thresh_, &bl_linear, &pcc_gain);
  return SetPccAttn(pcc_gain);
}

int DigitalDimming::SetPccAttn(const double& atten) {
  if (std::fabs(atten - last_pcc_atten_) <= 1e-6) {
    return 0;
  }
  last_pcc_atten_ = atten;
  if (!stc_intf_) return 0;

  double val = atten;
  snapdragoncolor::ScPayload payload{};
  payload.prop = static_cast<snapdragoncolor::ScProperty>(kPropSetDimmingPcc);
  payload.len = sizeof(double);
  payload.payload = reinterpret_cast<uint64_t>(&val);
  int rc = stc_intf_->SetProperty(payload);
  if (rc != 0) {
    ALOGW("DigitalDimming::SetPccAttn: Failed to set pcc_atten ret %d", rc);
  }
  return rc;
}

int DigitalDimming::SetDimmingLuts() { return 0; }
int DigitalDimming::SetDimmingScale() { return 0; }
int DigitalDimming::SetDimmingStatus() { return 0; }

int DigitalDimming::CalculateDimmingLuts(
    const double& gamma,
    const uint32_t& min_bl,
    const uint32_t& panel_bl_max,
    const uint32_t& os_bl_max,
    const std::vector<std::pair<uint32_t, uint32_t>>& /*ranges*/) {
  if (panel_bl_max == 0 || os_bl_max == 0 || !std::isfinite(gamma) || gamma <= 0.0) {
    return -EINVAL;
  }
  pcc_atten_values_.resize(static_cast<size_t>(os_bl_max) + 1u, 1.0);
  const double min_norm = static_cast<double>(min_bl) / static_cast<double>(panel_bl_max);
  std::vector<float> bl_linear_f(pcc_atten_values_.size(), 0.0f);
  std::vector<uint32_t> bl_quantized(pcc_atten_values_.size(), 0u);
  for (uint32_t i = 0; i <= os_bl_max; ++i) {
    const double bl_norm = static_cast<double>(i) / static_cast<double>(os_bl_max);
    double bl_lin = 0.0;
    double pcc_gain = 1.0;
    Dimming(gamma, bl_norm, min_norm, pcc_thresh_, &bl_lin, &pcc_gain);
    pcc_atten_values_[i] = pcc_gain;
    bl_linear_f[i] = static_cast<float>(bl_lin);
  }
  // Vectorized NEON128 scale + round to panel backlight domain.
  (void)yas_dv_dimming_scale_round_f32_to_u32(
      bl_linear_f.data(), bl_quantized.data(), bl_linear_f.size(),
      static_cast<float>(panel_bl_max), panel_bl_max);
  return 0;
}

DigitalDimmingDefault::DigitalDimmingDefault(
    std::shared_ptr<SubjectInterface<std::string, DimmingBlInfo>> bl_subject,
    std::shared_ptr<sdm::GenericIntf<DimmingBlParams, DimmingBlOps, sdm::GenericPayload>> bl_scale,
    std::shared_ptr<snapdragoncolor::ScPostBlendInterface> stc_intf,
    const std::string& panel_name)
    : bl_subject_(std::move(bl_subject)),
      bl_scale_(std::move(bl_scale)),
      stc_intf_(std::move(stc_intf)),
      panel_name_(panel_name) {}

DigitalDimmingDefault::~DigitalDimmingDefault() { Deinit(); }
int DigitalDimmingDefault::Init() { init_done_ = true; return 0; }
int DigitalDimmingDefault::Deinit() { init_done_ = false; return 0; }
int DigitalDimmingDefault::SetParameter(DigitalDimmingParams, const sdm::GenericPayload&) { return 0; }
int DigitalDimmingDefault::GetParameter(DigitalDimmingParams, sdm::GenericPayload*) { return 0; }
int DigitalDimmingDefault::ProcessOps(DigitalDimmingOps, const sdm::GenericPayload&, sdm::GenericPayload*) { return 0; }
int DigitalDimmingDefault::Notify(const DimmingBlInfo&) { return 0; }

}  // namespace digitaldimming

extern "C" digitaldimming::DigitalDimmingInterface* GetDigitalDimmingInterface(
    std::shared_ptr<SubjectInterface<std::string, DimmingBlInfo>> bl_subject,
    std::shared_ptr<sdm::GenericIntf<DimmingBlParams, DimmingBlOps, sdm::GenericPayload>> bl_scale,
    std::shared_ptr<snapdragoncolor::ScPostBlendInterface> stc_intf,
    const std::string& panel_name) {
  if (property_get_bool("vendor.display.disable_stc_dimming", false)) {
    return new (std::nothrow) digitaldimming::DigitalDimmingDefault(
        std::move(bl_subject), std::move(bl_scale), std::move(stc_intf), panel_name);
  }
  return new (std::nothrow) digitaldimming::DigitalDimming(
      std::move(bl_subject), std::move(bl_scale), std::move(stc_intf), panel_name);
}
