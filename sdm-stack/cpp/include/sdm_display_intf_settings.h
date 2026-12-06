// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
// Extends CAF sdm_display_intf_settings.h with Xiaomi SDMDisplaySettingsIntf methods.
#ifndef __SDM_DISPLAY_INTF_SETTINGS_H__
#define __SDM_DISPLAY_INTF_SETTINGS_H__

#include <core/display_interface.h>
#include <core/sdm_types.h>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace sdm {

enum SDMDisplayCapability {
  SDM_CAPS_SKIP_CLIENT_COLOR_TRANSFORM,
  SDM_CAPS_DOZE,
  SDM_CAPS_BRIGHTNESS,
  SDM_CAPS_PROTECTED_CONTENTS,
};

class SDMDisplaySettingsIntf {
 public:
  virtual ~SDMDisplaySettingsIntf() {}

  virtual DisplayError SetBacklightScale(uint64_t display_id, int32_t in_level) = 0;
  virtual DisplayError SetBlendSpace(uint64_t display_id,
                                     const PrimariesTransfer &in_blend_space) = 0;
  virtual DisplayError SetVSyncState(uint64_t display_id, bool in_enabled) = 0;
  virtual DisplayError SetAutoRefresh(uint64_t display_id, bool in_enable) = 0;
  virtual DisplayError SetNoisePlugInOverride(uint64_t display_id, bool in_override_en,
                                              int32_t in_attn, int32_t in_noise_zpos) = 0;
  virtual DisplayError SetColorMode(uint64_t display_id, const std::string &in_color_mode) = 0;
  virtual DisplayError SetVariableVSyncMode(uint64_t display_id,
                                            const VariableVSync &in_vsync_mode) = 0;
  virtual DisplayError SetJitterConfig(uint64_t display_id, int32_t in_jitter_type, float in_value,
                                       int32_t in_time) = 0;
  virtual DisplayError SetPanelLuminanceAttributes(uint64_t display_id, float in_min_lum,
                                                   float in_max_lum) = 0;
  virtual DisplayError SetExtendedColorMode(uint64_t display_id,
                                            const ColorModeInfo &in_color_mode) = 0;
  virtual DisplayError GetColorModes(uint64_t display_id, uint32_t *out_num_modes,
                                     int32_t *int_out_modes) = 0;
  virtual DisplayError SetDimmingEnable(uint64_t display_id, int32_t in_int_enabled) = 0;
  virtual DisplayError SetDimmingMinBacklight(uint64_t display_id, int32_t in_min_bl) = 0;
  virtual DisplayError GetPanelBrightness(uint64_t display_id, float *ret) = 0;
  virtual DisplayError SetPanelBrightness(uint64_t display_id, float in_brightness) = 0;
  virtual DisplayError GetRefreshRate(uint64_t display_id, int32_t *ret) = 0;
  virtual DisplayError SetRefreshRate(uint64_t display_id, int32_t in_refresh_rate,
                                      bool in_final_rate, bool in_idle_screen) = 0;
  virtual DisplayError SetActiveConfig(uint64_t display_id, int32_t config) = 0;
  virtual DisplayError GetActiveConfig(uint64_t display_id, Config *ret) = 0;
  virtual DisplayError GetAllDisplayAttributes(
      uint64_t display_id, std::map<uint32_t, DisplayConfigVariableInfo> *info) = 0;
  virtual DisplayError GetDisplayAttributes(uint64_t display_id, int32_t in_index,
                                            DisplayConfigVariableInfo *ret) = 0;
  virtual DisplayError GetVSyncState(uint64_t display_id, bool *ret) = 0;
  virtual DisplayError GetDataspaceSaturationMatrix(int32_t dataspace, float *out_matrix) = 0;
  virtual DisplayError GetDisplayVsyncPeriod(uint64_t display,
                                             VsyncPeriodNanos *out_vsync_period) = 0;
  virtual DisplayError GetReadbackBufferAttributes(uint64_t display, int32_t *format,
                                                   int32_t *dataspace) = 0;
  virtual DisplayError GetRenderIntents(uint64_t display, int32_t color_mode,
                                        uint32_t *out_num_intents, int32_t *int_out_intents) = 0;
  virtual DisplayError GetReadbackBufferFence(uint64_t display,
                                              shared_ptr<Fence> *release_fence) = 0;
  virtual DisplayError SetColorModeWithRenderIntent(uint64_t display, int32_t mode,
                                                    int32_t intent) = 0;
  virtual DisplayError SetReadbackBuffer(uint64_t display, void *buffer,
                                         const shared_ptr<Fence> &acquire_fence) = 0;
  virtual DisplayError SetColorTransform(uint64_t display, const std::vector<float> &matrix) = 0;
  virtual DisplayError SetDisplayBrightness(Display display, float brightness,
                                            bool performing_commit = false) = 0;
  virtual DisplayError SetCursorPosition(Display display, LayerId layer, int32_t x, int32_t y) = 0;
  virtual DisplayError GetDisplayName(Display display, uint32_t *out_size, char *out_name) = 0;
  virtual DisplayError getDisplayDecorationSupport(Display display, uint32_t *format,
                                                   uint32_t *alpha) = 0;
  virtual DisplayError SetActiveConfigWithConstraints(
      Display display, Config config,
      const SDMVsyncPeriodChangeConstraints *vsync_period_change_constraints,
      SDMVsyncPeriodChangeTimeline *out_timeline) = 0;
  virtual DisplayError GetClientTargetProperty(
      Display display, SDMClientTargetProperty *outClientTargetProperty) = 0;
  virtual bool IsHDRDisplay(uint64_t display) = 0;
  virtual DisplayError ConfigureDynRefreshRate(SDMBuiltInDisplayOps ops, int refresh_rate) = 0;
  virtual DisplayError GetDisplayBrightness(uint64_t display, float *brightness) = 0;
  virtual DisplayError ControlPartialUpdate(uint64_t disp_id, bool enable) = 0;
  virtual DisplayError ToggleScreenUpdate(bool on) = 0;
  virtual DisplayError SetIdleTimeout(uint32_t value) = 0;
  virtual DisplayError SetDisplayDppsAdROI(uint64_t display_id, uint32_t h_start, uint32_t h_end,
                                           uint32_t v_start, uint32_t v_end, uint32_t factor_in,
                                           uint32_t factor_out) = 0;
  virtual void UpdateVSyncSourceOnPowerModeOff() = 0;
  virtual void UpdateVSyncSourceOnPowerModeDoze() = 0;
  virtual DisplayError GetDSIClk(uint64_t disp_id, uint64_t *bit_clk) = 0;
  virtual DisplayError SetDSIClk(uint64_t disp_id, uint64_t bit_clk) = 0;
  virtual DisplayError SetQsyncMode(uint64_t disp_id, QSyncMode mode) = 0;
  virtual DisplayError GetActiveBuiltinDisplay(uint64_t *disp_id) = 0;
  virtual int GetDisplayConfigGroup(uint64_t display, DisplayConfigGroupInfo variable_config) = 0;
  virtual DisplayError SetupVRRConfig(uint64_t display_id) = 0;
  virtual int GetNotifyEptConfig(uint64_t display) = 0;
  // Xiaomi extensions (slots 54..59)
  virtual int GetDisplayConfigGroup(Display display, int config_id,
                                    DisplayConfigGroupInfo variable_config) = 0;
  virtual uint32_t GetDisplayConfigVsync(Display display, int config_id,
                                         DisplayConfigVariableInfo variable_config) = 0;
  virtual DisplayError SetDisplayMafrState(Display display, int state) = 0;
  virtual DisplayError SetFpDetectState(Display display, int state) = 0;
  virtual int GetDisplayIndex(int dpy) = 0;
  virtual DisplayError SendEmvInfo(Display display, const std::vector<float> &info) = 0;
  virtual DisplayError PerformCacConfig(uint64_t disp_id, CacConfig cac_config, bool enable) = 0;
};

}  // namespace sdm

#endif  // __SDM_DISPLAY_INTF_SETTINGS_H__
