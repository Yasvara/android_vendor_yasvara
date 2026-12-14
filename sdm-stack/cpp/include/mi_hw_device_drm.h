// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <core/sdm_types.h>
#include <drm_interface.h>
#include <private/hw_info_types.h>
#include <private/hw_interface.h>
#include <time.h>
#include <utils/RefBase.h>

#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "mi_hw_types.h"
#include "mi_vendor_intf.h"
#include "utils/one_shot_timer.h"

namespace sdm {

class HWDeviceDRM;

class MiHwDeviceDrm {
 public:
  MiHwDeviceDrm(HWInterface *hw_intf, sde_drm::DRMDisplayType disp_type);
  ~MiHwDeviceDrm();

  static MiHwDeviceDrm *GetInstance(int display_id);

  void InitializeConfigs();
  DisplayError PopulateMiDisplayConfig(uint32_t index);
  DisplayError GetDisplayMiConfig(uint32_t index, MiDisplayConfigVariableInfo *config);
  void PowerOff();
  DisplayError SetDisplayDppsProp(void *payload);
  float GetTUIPanelMaxBrightness();
  DisplayError SetPanelBrightness(int level);
  void CheckMafrBlFpsStatus(int brightness);
  DisplayError GetPanelBrightness(int *level);
  void GetHWPanelMaxBrightness(float *max_brightness);
  DisplayError SetDisplayMafrState(int state);
  void CommitMafrState();
  DisplayError SetMiSurfaceViewLayerRect(LayerRect rect);
  DisplayError GetMiSurfaceViewLayerRect(LayerRect *rect);
  void UpdateMafrbyPowerMode(int is_screen_on);
  bool IsResetMafrDayTime();
  DisplayError changeFpsinPoweMode(sde_drm::DRMPowerMode power_mode);
  uint32_t getModeIndexByFps(int fps);
  bool IsVideoMode30HzAodSupported() const { return support_video_mode_30hz_aod_; }
  void ClearVideoAodForDeferredPowerOn();
  bool ShouldSwitchTo30HzAod(uint32_t *target_mode_index);
  bool updateQOSDatabyPowerOn();
  bool updateQOSDatabySetupAtomic();
  void updateQOSDataCached(const HWQosData &qos_data);
  void changeFpsbyVideoAOD();
  DisplayError SetMiLayerFlags(MiLayerFlags &flags);
  DisplayError SetFingerPrintStatus(bool auth_succeed);
  void SendEmvInfo(const std::vector<float> &emv_data);
  void CommitEmvInfo();

  static std::mutex s_lock;
  static std::map<int, MiHwDeviceDrm *> s_instance;

 private:
  void InitBrightness();
  void SaveNormalModeIndex();
  void BrightnessThread();
  void InitMafrTimer();
  void CheckMafrTimeExpiredCallBack(int check_time);
  bool IsMafrFlagsValidate();
  long CheckTimeValidate(timespec start_time);
  void CalculateMafrOnTime(int mafr_state, int reason);

  HWDeviceDRM *hw_device_ = nullptr;
  sde_drm::DRMDisplayType disp_type_ = sde_drm::DRMDisplayType::PERIPHERAL;
  int display_id_ = -1;
  uint32_t connector_type_ = 0;

  bool support_mafr_feature_ = false;
  bool support_video_mode_30hz_aod_ = false;
  bool hwc_set_backlight_ = false;
  uint32_t saved_mode_index_ = 0;
  int video_aod_state_ = 0;
  HWQosData cached_qos_data_ = {};
  MiLayerFlags mi_layer_flags_ = {};
  bool has_gxzw_anim_ = false;
  bool fp_auth_succeed_ = false;

  // DPPS cached prop
  uint32_t dpps_prop_val_ = 0;

  // Mi display configs
  std::vector<MiDisplayConfigVariableInfo> mi_configs_;

  // Brightness management
  std::string mi_brightness_base_path_;
  std::string bl_brightness_base_path_;
  int brightness_clone_fd_ = -1;
  int current_brightness_ = -1;
  float max_brightness_ = 0.0f;
  int same_bl_repeat_cnt_ = 3;
  android::sp<DisplayFeatureIntf> df_intf_;
  android::sp<BrightnessAlgo> bl_algo_;
  std::thread bl_thread_;
  std::mutex bl_mutex_;
  std::condition_variable bl_cv_;
  int pending_remapped_bl_ = 0;
  bool bl_thread_exit_ = false;

  // MAFR timer & state
  std::optional<OneShotTimer> mafr_timer_;
  LayerRect surface_view_rect_ = {};
  bool surface_view_rect_valid_ = false;
  int mi_mafr_brightness_ = -1;
  bool mafr_cloud_app_state_ = false;
  bool mafr_bl_fps_check_flags_ = false;
  bool mafr_panelon_expired_ = false;
  bool mafr_dailyon_expired_ = false;
  long mafr_panel_on_duration_min_ = 0;
  long mafr_daily_on_duration_min_ = 0;
  timespec mafr_day_start_time_ = {};
  timespec mafr_on_start_time_ = {};
  bool mafr_commit_pending_ = false;
  bool mafr_enable_ = false;

  // EMV payload
  std::mutex emv_mutex_;
  bool emv_dirty_ = false;
  std::vector<float> emv_float_buf_;
  MiEmvPayload emv_payload_ = {};
};

}  // namespace sdm
