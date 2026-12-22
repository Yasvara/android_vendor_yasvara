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
#ifndef __SDM_COLOR_MODE_STC_H__
#define __SDM_COLOR_MODE_STC_H__

#include <mutex>
#include <string>
#include <vector>

#include "mi_vendor_intf.h"
#include "sdm_display.h"
#include "yasvara_sdm_stack_rs.h"

namespace sdm {

class SDMColorModeStc : public SDMColorModeMgr {
public:
  explicit SDMColorModeStc(DisplayInterface *display_intf);
  ~SDMColorModeStc() {}
  DisplayError Init();
  DisplayError DeInit();
  void Dump(std::ostringstream *os);
  uint32_t GetColorModeCount();
  uint32_t GetRenderIntentCount(SDMColorMode mode);
  DisplayError GetColorModes(uint32_t *out_num_modes, SDMColorMode *out_modes);
  DisplayError GetRenderIntents(SDMColorMode mode, uint32_t *out_num_intents,
                                SDMRenderIntent *out_intents);
  DisplayError SetColorTransform(const float *matrix, SDMColorTransform hint);
  DisplayError ApplyCurrentColorModeWithRenderIntent(bool hdr_present);
  DisplayError CacheColorModeWithRenderIntent(SDMColorMode mode,
                                              SDMRenderIntent intent);
  SDMColorMode GetCurrentColorMode() { return current_color_mode_; }
  DisplayError NotifyDisplayCalibrationMode(bool in_calibration);
  int GetHdrType(int hdr_type) override;

private:
  android::sp<DisplayFeatureIntf> display_feature_intf_;
  int hdr_type_ = 0;
  bool hdr_type_changed_ = false;
  int32_t last_df_synced_intent_ = -1;
  YasDppsGate df_hdr_gate_ = {};
  YasColorModeDebounce mode_debounce_ = {};
  snapdragoncolor::ColorModeList stc_mode_list_;
  typedef std::map<DynamicRangeType, snapdragoncolor::ColorMode>
      DynamicRangeMap;
  typedef std::map<SDMRenderIntent, DynamicRangeMap> RenderIntentMap;
  std::map<SDMColorMode, RenderIntentMap> color_mode_map_ = {};

  void PopulateColorModes();
  void SyncDisplayFeatureColorMode(bool hdr_present);
  int32_t GetStcColorModeFromMap(const SDMColorMode &mode,
                                 const SDMRenderIntent &intent,
                                 const DynamicRangeType &dynamic_range,
                                 snapdragoncolor::ColorMode *out_mode);
};

} // namespace sdm

#endif // __SDM_COLOR_MODE_STC_H__
