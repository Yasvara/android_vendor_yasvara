// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <core/display_interface.h>
#include <core/layer_stack.h>
#include <core/sdm_types.h>
#include <utils/RefBase.h>

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "mi_hw_device_drm.h"
#include "mi_hw_types.h"
#include "mi_vendor_intf.h"
#include "utils/one_shot_timer.h"

namespace sdm {

class DisplayPlugManager;

inline constexpr uint32_t kQSyncModeTimerOffVal = 4;
inline QSyncMode MakeQSyncModeTimerOff() {
  uint32_t v = kQSyncModeTimerOffVal;
  return static_cast<QSyncMode>(v);
}
inline bool IsQSyncModeTimerOff(QSyncMode mode) {
  return static_cast<uint32_t>(mode) == kQSyncModeTimerOffVal;
}

class MiDisplayBase {
 public:
  MiDisplayBase(DisplayInterface *disp_intf, SDMDisplayType display_type, int display_id);
  ~MiDisplayBase();

  static MiDisplayBase *GetInstance(int display_id);

  void DualDpuInit();
  void qsync_timer_callback();
  DisplayError SetQsyncModeTimer();
  void SetDisplayState(DisplayState state);
  float GetTUIPanelMaxBrightness();
  bool NeedSampleHistogram();
  void PreCommit();
  DisplayError histogramSamplingOn();
  DisplayError histogramSamplingOff();
  DisplayError SetDisplayDppsProp(void *payload);
  DisplayError SendEmvInfo(const std::vector<float> &emv_info);
  DisplayError SetDisplayMafrState(int state);
  void EnableDemuraTn(bool enable);
  DisplayError GetDemuraCloudData();
  bool MiConfigChanged(uint32_t config_index);
  void UpdateMiConfig(uint32_t config_index);
  DisplayError GetMiConfig(uint32_t config_index, MiDisplayConfigVariableInfo *info);
  DisplayError CheckDisplayState();
  void RegisterDisplayPlugManager(uint32_t client_id);
  void UnregisterDisplayPlugManager();
  void UpdateDisplayFps(uint32_t fps);
  bool PlugDropFrame();
  void SetMiLayerFlags(LayerStack *layer_stack);
  void ProcessFingerPrintEvent(unsigned long fp_status);
  void ProcessLocalHbmValue(unsigned long lhbm_value);
  void GetPanelBrightness(int *brightness);
  void setDualDPUState(int state);
  bool getDualDPUState();

  MiHwDeviceDrm *GetMiHwDeviceDrm() const { return mi_hw_device_drm_; }

  static std::mutex s_lock;
  static std::map<int, MiDisplayBase *> s_instance;

 private:
  int getStoredPanelCellId();
  int getPanelCellId();
  int storePanelCellId();
  static void FrameMasterCallbackFunc(void *user_data, int p1, int p2, int p3,
                                      const std::string &str);
  void HandleFrameMasterCallback(int event_type, int value, int p3, const std::string &str);

  android::sp<DisplayFeatureIntf> df_intf_;
  android::sp<android::FrameMasterIntf> fm_intf_;
  DisplayInterface *display_intf_ = nullptr;
  SDMDisplayType display_type_ = kDisplayMax;
  int display_id_ = -1;
  MiHwDeviceDrm *mi_hw_device_drm_ = nullptr;
  uint64_t last_hist_sample_ms_ = 0;
  bool hist_sampling_enabled_ = false;
  bool hist_sampling_pending_ = false;
  std::optional<OneShotTimer> qsync_timer_;
  bool qsync_timer_active_ = false;
  bool qsync_timer_first_ = false;
  float tui_panel_max_brightness_ = 255.0f;
  char cell_id_buffer_[256] = {};
  char vendor_cell_id_buffer_[256] = {};
  bool first_demuratn_enable_ = true;
  MiDisplayConfigVariableInfo cached_mi_config_ = {};
  DisplayPlugManager *plug_mgr_ = nullptr;
  uint32_t plug_client_id_ = 0;
  bool framemaster_support_ = false;
  bool dualdpu_support_ = false;
  bool fm_cb_registered_ = false;
  std::atomic<bool> dual_dpu_state_{false};
};

}  // namespace sdm
