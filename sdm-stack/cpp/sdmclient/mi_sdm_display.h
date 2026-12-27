// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <core/display_interface.h>
#include <core/sdm_types.h>
#include <utils/RefBase.h>

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

#include "mi_display_base.h"
#include "mi_hw_types.h"
#include "mi_vendor_intf.h"

namespace sdm {

class SDMDisplay;

class MiSDMDisplay {
 public:
  MiSDMDisplay(void *sdm_display, SDMDisplayType type, Display id);
  ~MiSDMDisplay();

  static MiSDMDisplay *GetInstance(Display id);

  void UpdateConfigs(bool is_duplicate, uint32_t config_index,
                     DisplayConfigVariableInfo variable_info);
  void PopulateSDMExtendedDisplayResolution(
      std::vector<std::pair<uint32_t, uint32_t>> *ext_res, uint32_t native_x, uint32_t native_y);
  int GetDisplayConfigMIGroup(uint32_t config_id, int group_id);
  int GetDisplayConfigGroup(int config_id, DisplayConfigGroupInfo variable_config);
  uint32_t GetDisplayConfigVsync(int config_id, DisplayConfigVariableInfo variable_config);
  void GetVsyncPeriodByActiveConfig(uint32_t config_id, uint32_t *vsync_period);
  bool Vsync(uint32_t *vsync_period);
  void SetTeMultiples(uint32_t config_id);
  bool ForbidFpsSwitch(uint32_t config, const SDMVsyncPeriodChangeConstraints *constraints,
                       SDMVsyncPeriodChangeTimeline *out_timeline);
  bool TakeDeferredConfig(uint32_t *out_config);
  void updateActiveConfigByResolution(uint32_t *x_pixels, uint32_t *y_pixels);
  DisplayError SetDisplayDppsProp(uint32_t prop_id, uint32_t unused, uint32_t prop_val);
  DisplayError SetDisplayedHistogramSamplingEnabled(bool enable);
  DisplayError SetDisplayMafrState(int state);
  DisplayError SendEmvInfo(const std::vector<float> &info);
  DisplayError SetQsyncModeTimer();
  void SetMiDualDpuMode(int mode);
  DisplayError GetPanelBrightness(int *brightness);

  android::sp<DisplayFeatureIntf> GetDisplayFeatureIntf() const { return display_feature_intf_; }
  MiDisplayBase *GetMiDisplayBase() const { return mi_display_base_; }

  static std::mutex s_lock;
  static std::map<Display, MiSDMDisplay *> s_instance;

 private:
  bool support_video_mode_30hz_aod_ = false;
  bool has_deferred_config_ = false;
  uint32_t deferred_config_ = 0;
  std::map<uint32_t, MiDisplayConfigVariableInfo> mi_variable_config_map_;
  std::atomic<uint32_t> te_div_{1};
  std::atomic<uint32_t> te_epoch_{0};
  uint32_t te_countdown_ = 1;
  uint32_t te_last_epoch_ = 0;
  android::sp<DisplayFeatureIntf> display_feature_intf_;
  SDMDisplay *sdm_display_ = nullptr;
  MiDisplayBase *mi_display_base_ = nullptr;
  SDMDisplayType type_ = kDisplayMax;
  Display id_ = 0;
};

}  // namespace sdm
