/*
 * Copyright (c) 2020, The Linux Foundation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *     * Redistributions of source code must retain the above copyright
 *       notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above
 *       copyright notice, this list of conditions and the following
 *       disclaimer in the documentation and/or other materials provided
 *       with the distribution.
 *     * Neither the name of The Linux Foundation nor the names of its
 *       contributors may be used to endorse or promote products derived
 *       from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/*
 * Changes from Qualcomm Innovation Center, Inc. are provided under the
 * following license:
 *
 * Copyright (c) 2022-2024 Qualcomm Innovation Center, Inc. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 */
#include <stdarg.h>
#include <sys/mman.h>
#include <utils/constants.h>
#include <utils/debug.h>
#include <utils/utils.h>

#include <map>
#include <string>
#include <vector>
#include <iomanip>

#include "concurrency_mgr.h"
#include <time.h>
#include "sdm_color_mode_stc.h"

#define __CLASS__ "SDMColorModeStc"

namespace sdm {

static SDMColorMode GetColorModeFromBlendSpace(const ColorPrimaries &gamut,
                                               const GammaTransfer &transfer) {
  if (gamut == ColorPrimaries_BT709_5 && transfer == Transfer_sRGB) {
    return SDMColorMode::COLOR_MODE_SRGB;
  }
  if (gamut == ColorPrimaries_DCIP3 && transfer == Transfer_sRGB) {
    return SDMColorMode::COLOR_MODE_DISPLAY_P3;
  }
  if (gamut == ColorPrimaries_BT2020 && transfer == Transfer_SMPTE_ST2084) {
    return SDMColorMode::COLOR_MODE_BT2100_PQ;
  }
  if (gamut == ColorPrimaries_BT2020 && transfer == Transfer_HLG) {
    return SDMColorMode::COLOR_MODE_BT2100_HLG;
  }
  return SDMColorMode::COLOR_MODE_NATIVE;
}

static SDMRenderIntent
GetSDMRenderIntentFromStcIntent(const snapdragoncolor::RenderIntent &intent) {
  if (intent == snapdragoncolor::RenderIntent::kNative) {
    return SDMRenderIntent::COLORIMETRIC;
  } else if (intent < snapdragoncolor::RenderIntent::kOemCustomStart) {
    return static_cast<SDMRenderIntent>(intent - 1);
  } else {
    return static_cast<SDMRenderIntent>(intent);
  }
}

SDMColorModeStc::SDMColorModeStc(DisplayInterface *display_intf)
    : SDMColorModeMgr(display_intf) {}

DisplayError SDMColorModeStc::Init() {
  DisplayError error = display_intf_->GetStcColorModes(&stc_mode_list_);
  if (error != kErrorNone) {
    DLOGW("Failed to get Stc color modes, error %d", error);
    stc_mode_list_.list.clear();
  } else {
    DLOGI("Stc mode count %zu", stc_mode_list_.list.size());
  }

  PopulateColorModes();
  display_feature_intf_ = new DisplayFeatureIntf();
  return kErrorNone;
}

DisplayError SDMColorModeStc::DeInit() {
  stc_mode_list_.list.clear();
  color_mode_map_.clear();
  last_df_synced_intent_ = -1;
  return kErrorNone;
}

void SDMColorModeStc::SyncDisplayFeatureColorMode(bool hdr_present) {
  if (hdr_present || display_feature_intf_ == nullptr || display_intf_ == nullptr) {
    return;
  }
  SDMDisplayType disp_type = kDisplayMax;
  if (display_intf_->GetDisplayType(&disp_type) != kErrorNone || disp_type != kBuiltIn) {
    return;
  }
  const int32_t intent = static_cast<int32_t>(current_render_intent_);
  if (intent == last_df_synced_intent_) {
    return;
  }

  // Exact mapping verified against Onyx displayfeature.default.so
  // (DisplayFeatureHal::setFeatureEnable / DisplayEffectBase::Handle*):
  //   258 (Vivid)    -> case 0 (AUTO_COLOR), mode 2, cookie 0 (ACNormal -> 0x2a / ppMode 258, LUT=0)
  //   256 (Saturated)-> case 1 (INCREASED_CONTRAST), mode 1, cookie 0 (-> 0x02 / ppMode 256)
  //   257 (Standard) -> case 2 (STANDARD), mode 2, cookie 0 (-> 0x04 / ppMode 257)
  //   NOTE: For case 26 (EXPERT_STATE), HandleExpert(case=cookie, value=mode_id):
  //   266 (Exp Nat)  -> case 26 (EXPERT), mode 0, cookie 0 (-> 0x33 / ppMode 266)
  //   269 (Original) -> case 26 (EXPERT), mode 1, cookie 0 (-> 0x36 / ppMode 269)
  //   268 (P3)       -> case 26 (EXPERT), mode 2, cookie 0 (-> 0x35 / ppMode 268)
  //   267 (sRGB)     -> case 26 (EXPERT), mode 3, cookie 0 (-> 0x34 / ppMode 267)
  int case_id = -1;
  int mode_id = 0;
  int cookie = 0;
  switch (intent) {
    case 258:
      case_id = 0;
      mode_id = 2;
      cookie = 0;
      break;
    case 256:
      case_id = 1;
      mode_id = 1;
      cookie = 0;
      break;
    case 257:
      case_id = 2;
      mode_id = 2;
      cookie = 0;
      break;
    case 266:
      case_id = 26;
      mode_id = 0;
      cookie = 0;
      break;
    case 269:
      case_id = 26;
      mode_id = 1;
      cookie = 0;
      break;
    case 268:
      case_id = 26;
      mode_id = 2;
      cookie = 0;
      break;
    case 267:
      case_id = 26;
      mode_id = 3;
      cookie = 0;
      break;
    default:
      return;
  }

  const int disp_idx = display_intf_->IsPrimaryDisplay() ? 0 : 1;
  DLOGI("Sync DisplayFeatureHal color mode: intent=%d -> setFeature(disp=%d, case=%d, mode=%d, cookie=%d)",
        intent, disp_idx, case_id, mode_id, cookie);
  display_feature_intf_->setFeature(disp_idx, case_id, mode_id, cookie);
  last_df_synced_intent_ = intent;
}

void SDMColorModeStc::PopulateColorModes() {
  if (!stc_mode_list_.list.size()) {
    snapdragoncolor::ColorMode color_mode = {};
    color_mode.intent = snapdragoncolor::kNative;
    color_mode_map_[SDMColorMode::COLOR_MODE_NATIVE]
                   [SDMRenderIntent::COLORIMETRIC][kSdrType] = color_mode;
    DLOGI("No color mode supported, add Native mode");
    return;
  }

  for (uint32_t i = 0; i < stc_mode_list_.list.size(); i++) {
    snapdragoncolor::ColorMode stc_mode = stc_mode_list_.list[i];
    if (stc_mode.intent == snapdragoncolor::kNative) {
      // Setting Max for native mode gamut and gamma
      stc_mode.gamut = ColorPrimaries_Max;
      stc_mode.gamma = Transfer_Max;
      color_mode_map_[SDMColorMode::COLOR_MODE_NATIVE]
                     [SDMRenderIntent::COLORIMETRIC][kSdrType] = stc_mode;
      DLOGI("Color mode NATIVE supported");
    } else {
      SDMColorMode mode =
          GetColorModeFromBlendSpace(stc_mode.gamut, stc_mode.gamma);
      SDMRenderIntent render_intent =
          GetSDMRenderIntentFromStcIntent(stc_mode.intent);
      DynamicRangeType dynamic_range = kSdrType;
      if (std::find(stc_mode.hw_assets.begin(), stc_mode.hw_assets.end(),
                    snapdragoncolor::kPbHdrBlob) != stc_mode.hw_assets.end()) {
        dynamic_range = kHdrType;
      }
      if (mode == SDMColorMode::COLOR_MODE_BT2100_PQ ||
          mode == SDMColorMode::COLOR_MODE_BT2100_HLG) {
        dynamic_range = kHdrType;
      }
      color_mode_map_[mode][render_intent][dynamic_range] = stc_mode;
      DLOGI("Add into map: mode %d, render_intent %d, dynamic_range %d", mode,
            render_intent, dynamic_range);
    }
  }
}

int32_t
SDMColorModeStc::GetStcColorModeFromMap(const SDMColorMode &mode,
                                        const SDMRenderIntent &intent,
                                        const DynamicRangeType &dynamic_range,
                                        snapdragoncolor::ColorMode *out_mode) {
  if (!out_mode) {
    DLOGE("Invalid parameters : out_mode %pK", out_mode);
    return -EINVAL;
  }

  if (color_mode_map_.find(mode) == color_mode_map_.end()) {
    DLOGE("Color mode = %d is not supported", mode);
    return -EINVAL;
  }

  if (color_mode_map_[mode].find(intent) == color_mode_map_[mode].end()) {
    DLOGE("Render intent = %d is not supported", intent);
    return -EINVAL;
  }

  auto iter = color_mode_map_[mode][intent].find(dynamic_range);
  if (iter != color_mode_map_[mode][intent].end()) {
    // Found the mode
    *out_mode = iter->second;
    return 0;
  }

  // Fall back to colormetric mode if current render intent is not support
  iter =
      color_mode_map_[mode][SDMRenderIntent::COLORIMETRIC].find(dynamic_range);
  if (iter != color_mode_map_[mode][SDMRenderIntent::COLORIMETRIC].end()) {
    *out_mode = iter->second;
    DLOGW("Fall back to colormetric mode since render intent %d is not support",
          intent);
    return 0;
  }

  if (dynamic_range == kHdrType) {
    // Fall back to SDR mode if current render intent is not support in hdr
    // modes.
    iter = color_mode_map_[mode][intent].find(kSdrType);
    if (iter != color_mode_map_[mode][intent].end()) {
      *out_mode = iter->second;
      DLOGW(
          "Fall back to sdr mode since render intent %d is not support in hdr",
          intent);
      return 0;
    }

    // Fall back to SDR colormetric mode if no hdr mode support.
    iter = color_mode_map_[mode][SDMRenderIntent::COLORIMETRIC].find(kSdrType);
    if (iter != color_mode_map_[mode][SDMRenderIntent::COLORIMETRIC].end()) {
      *out_mode = iter->second;
      DLOGW("Fall back to sdr colormetric mode if no hdr mode support");
      return 0;
    }
  }
  DLOGW("Can't find color mode %d intent %d range %d", mode, intent,
        dynamic_range);

  return -EINVAL;
}

uint32_t SDMColorModeStc::GetColorModeCount() {
  uint32_t count = UINT32(color_mode_map_.size());
  DLOGI("Supported color mode count = %d", count);
  return std::max(1U, count);
}

DisplayError SDMColorModeStc::GetColorModes(uint32_t *out_num_modes,
                                            SDMColorMode *out_modes) {
  if (!out_num_modes || !out_modes) {
    DLOGE("Invalid parameters : out_num_modes %pK out_mode %pK", out_num_modes,
          out_modes);
    return kErrorParameters;
  }
  auto it = color_mode_map_.begin();
  *out_num_modes = std::min(*out_num_modes, UINT32(color_mode_map_.size()));
  for (uint32_t i = 0; i < *out_num_modes; it++, i++) {
    out_modes[i] = it->first;
    DLOGI("Color mode = %d is supported", out_modes[i]);
  }
  return kErrorNone;
}

uint32_t SDMColorModeStc::GetRenderIntentCount(SDMColorMode mode) {
  uint32_t count = UINT32(color_mode_map_[mode].size());
  DLOGI("mode: %d supported rendering intent count = %d", mode, count);
  return std::max(1U, count);
}

DisplayError SDMColorModeStc::GetRenderIntents(SDMColorMode mode,
                                               uint32_t *out_num_intents,
                                               SDMRenderIntent *out_intents) {
  if (!out_num_intents || !out_intents) {
    DLOGE("Invalid parameters : out_num_intents %pK out_intents %pK",
          out_num_intents, out_intents);
    return kErrorParameters;
  }
  if (color_mode_map_.find(mode) == color_mode_map_.end()) {
    DLOGE("Color mode = %d is not supported", mode);
    return kErrorParameters;
  }
  auto it = color_mode_map_[mode].begin();
  *out_num_intents =
      std::min(*out_num_intents, UINT32(color_mode_map_[mode].size()));
  for (uint32_t i = 0; i < *out_num_intents; it++, i++) {
    out_intents[i] = it->first;
    DLOGI("Color mode = %d is supported with render intent = %d", mode,
          out_intents[i]);
  }
  return kErrorNone;
}

DisplayError SDMColorModeStc::SetColorTransform(const float *matrix, SDMColorTransform hint) {
  if (!matrix) {
    DLOGE("Invalid parameters : matrix %pK", matrix);
    return kErrorParameters;
  }
  auto status = kErrorNone;
  double color_matrix[kColorTransformMatrixCount] = {0};
  CopyColorTransformMatrix(matrix, color_matrix);

  DisplayError error = display_intf_->SetColorTransform(
      kColorTransformMatrixCount, color_matrix);
  if (error != kErrorNone) {
    DLOGE("Failed to set Color Transform Matrix");
    status = kErrorNotSupported;
  }
  CopyColorTransformMatrix(matrix, color_matrix_);
  return status;
}

DisplayError
SDMColorModeStc::CacheColorModeWithRenderIntent(SDMColorMode mode,
                                                SDMRenderIntent intent) {
  if (current_color_mode_ == mode && current_render_intent_ == intent) {
    return kErrorNone;
  }

  current_color_mode_ = mode;
  current_render_intent_ = intent;
  apply_mode_ = true;
  return kErrorNone;
}

DisplayError
SDMColorModeStc::ApplyCurrentColorModeWithRenderIntent(bool hdr_present) {
  DisplayError error = kErrorNone;

  if (color_mode_map_.empty()) {
    return kErrorNone;
  }

  const bool range_changed =
      (hdr_present && curr_dynamic_range_ != kHdrType) ||
      (!hdr_present && curr_dynamic_range_ != kSdrType);

  if (!apply_mode_ && !hdr_type_changed_ && !range_changed) {
    return kErrorNone;
  }

  SDMDisplayType disp_type = kDisplayMax;
  const bool is_builtin =
      (display_intf_ && display_intf_->GetDisplayType(&disp_type) == kErrorNone &&
       disp_type == kBuiltIn);

  // On HDR -> SDR exit, ALWAYS notify DisplayFeatureHal(10, 0) immediately so
  // HandleHDR exits mode:77 even if GetHdrType(0) was skipped (e.g. screenshot/scrcpy),
  // and invalidate last_df_synced_intent_ so SyncDisplayFeatureColorMode restores SDR mode.
  if (!hdr_present && (range_changed || hdr_type_changed_)) {
    last_df_synced_intent_ = -1;
    if (is_builtin && display_feature_intf_ != nullptr) {
      int disp_idx = display_intf_->IsPrimaryDisplay() ? 0 : 1;
      DLOGI("Exiting HDR -> SDR: handleDisplayRequest(disp=%d, 10, 0)", disp_idx);
      display_feature_intf_->handleDisplayRequest(disp_idx, 10, 0);
    }
    hdr_type_ = 0;
    hdr_type_changed_ = false;
  } else if (hdr_present) {
    last_df_synced_intent_ = -1;
  }

  curr_dynamic_range_ = (hdr_present) ? kHdrType : kSdrType;
  int32_t ret = 0;
  snapdragoncolor::ColorMode mode;
  ret = GetStcColorModeFromMap(current_color_mode_, current_render_intent_,
                               curr_dynamic_range_, &mode);
  if (ret) {
    DLOGW("Cannot find mode for current_color_mode_ %d, current_render_intent_ "
          "%d, hdr_present %d",
          current_color_mode_, current_render_intent_, hdr_present);
    return kErrorNone;
  }

  static_assert(sizeof(YasColorModeDebounce) == 32, "YasColorModeDebounce ABI mismatch");
  static_assert(sizeof(YasColorModeDebounceIn) == 24, "YasColorModeDebounceIn ABI mismatch");
  static_assert(sizeof(YasColorModeDebounceOut) == 4, "YasColorModeDebounceOut ABI mismatch");
  struct timespec deb_ts = {};
  clock_gettime(CLOCK_MONOTONIC_COARSE, &deb_ts);
  YasColorModeDebounceIn deb_in = {};
  deb_in.now_ms = static_cast<uint64_t>(deb_ts.tv_sec) * 1000ULL +
                  static_cast<uint64_t>(deb_ts.tv_nsec) / 1000000ULL;
  deb_in.target_mode = static_cast<int32_t>(current_color_mode_);
  deb_in.target_intent = static_cast<int32_t>(current_render_intent_);
  deb_in.hdr_present = hdr_present ? 1u : 0u;
  YasColorModeDebounceOut deb_out = {};
  if (!range_changed && !hdr_type_changed_ &&
      yas_color_mode_debounce_eval(&mode_debounce_, &deb_in, &deb_out) && !deb_out.apply) {
    if (deb_out.clear_apply_mode) {
      apply_mode_ = false;
    }
    return kErrorNone;
  }

  DLOGI("Applying Stc mode (gamut %d gamma %d intent %d), curr mode %d, render "
        "intent %d, hdr "
        "present %d",
        mode.gamut, mode.gamma, mode.intent, current_color_mode_,
        current_render_intent_, hdr_present);
  error = display_intf_->SetStcColorMode(mode);
  if (error != kErrorNone) {
    DLOGE("Failed to apply Stc color mode: gamma %d gamut %d intent %d err %d",
          mode.gamma, mode.gamut, mode.intent, error);
    return kErrorNotSupported;
  }

  apply_mode_ = false;

  // On HDR entry/update, notify DisplayFeatureHal AFTER SetStcColorMode so HandleHDR
  // has the final word on DSPP LUT/PA/PCC (preventing SDR LUT fallback from crushing blacks).
  if (hdr_present && (range_changed || hdr_type_changed_)) {
    if (is_builtin && display_feature_intf_ != nullptr) {
      static_assert(sizeof(YasDppsGate) == 40, "YasDppsGate ABI mismatch");
      struct timespec ts = {};
      clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
      YasDppsGateInput df_in = {};
      df_in.now_ms = static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
                     static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
      df_in.color_mode = static_cast<uint32_t>(current_color_mode_);
      df_in.render_intent = static_cast<uint32_t>(current_render_intent_);
      const int effective_hdr_type = hdr_type_ ? hdr_type_ : 1;
      df_in.hdr_type = effective_hdr_type;
      df_in.hdr_present = 1;
      df_in.want_dpps_enable = 0;
      YasDppsGateDecision df_out = {};
      if (range_changed || (yas_dpps_gate_eval(&df_hdr_gate_, &df_in, &df_out) && df_out.emit_df_hdr)) {
        int disp_idx = display_intf_->IsPrimaryDisplay() ? 0 : 1;
        DLOGI("Entering HDR: handleDisplayRequest(disp=%d, 10, %d)", disp_idx, effective_hdr_type);
        display_feature_intf_->handleDisplayRequest(disp_idx, 10, effective_hdr_type);
      }
    }
    hdr_type_changed_ = false;
  }

  SyncDisplayFeatureColorMode(hdr_present);

  DLOGV_IF(kTagQDCM, "Successfully applied mode = %d, intent = %d, range = %d",
           current_color_mode_, current_render_intent_, curr_dynamic_range_);
  return kErrorNone;
}

DisplayError
SDMColorModeStc::NotifyDisplayCalibrationMode(bool in_calibration) {
  DisplayError error = kErrorNone;
  error = display_intf_->NotifyDisplayCalibrationMode(in_calibration);
  if (error != kErrorNone) {
    return kErrorNotSupported;
  }
  return kErrorNone;
}

int SDMColorModeStc::GetHdrType(int hdr_type) {
  if (hdr_type_ != hdr_type) {
    hdr_type_ = hdr_type;
    hdr_type_changed_ = true;
  }
  return hdr_type;
}

void SDMColorModeStc::Dump(std::ostringstream *os) {
  *os << "color modes supported: \n";
  for (auto it : color_mode_map_) {
    *os << "mode: " << static_cast<int32_t>(it.first) << " RIs { ";
    for (auto render_intent_it : it.second) {
      *os << static_cast<int32_t>(render_intent_it.first) << " ";
    }
    *os << "} \n";
  }
  *os << "current mode: " << static_cast<uint32_t>(current_color_mode_)
      << std::endl;
  *os << "current render_intent: "
      << static_cast<uint32_t>(current_render_intent_) << std::endl;
  if (curr_dynamic_range_ == kHdrType) {
    *os << "current dynamic_range: HDR" << std::endl;
  } else {
    *os << "current dynamic_range: SDR" << std::endl;
  }
  *os << "current transform: ";
  for (uint32_t i = 0; i < kColorTransformMatrixCount; i++) {
    if (i % 4 == 0) {
      *os << std::endl;
    }
    *os << std::fixed << std::setprecision(2) << std::setw(6)
        << std::setfill(' ') << color_matrix_[i] << " ";
  }
  *os << std::endl;
}

} // namespace sdm
