// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
// Extends CAF private/hw_interface.h with Xiaomi HWEventHandler fingerprint/LHBM callbacks
// while preserving 100% identical HWInterface vtable layout for libsdmextension_orig.so.
#ifndef __HW_INTERFACE_H__
#define __HW_INTERFACE_H__

#include <core/buffer_allocator.h>
#include <core/display_interface.h>
#include <drm_interface.h>
#include <private/color_interface.h>
#include <private/hw_info_types.h>
#include <private/panel_feature_property_intf.h>
#include <utils/constants.h>
#include <string>
#include <vector>

#include <private/hw_info_interface.h>

namespace sdm {

enum HWScanSupport {
  kScanNotSupported,
  kScanAlwaysOverscanned,
  kScanAlwaysUnderscanned,
  kScanBoth,
};

struct HWScanInfo {
  HWScanSupport pt_scan_support;
  HWScanSupport it_scan_support;
  HWScanSupport cea_scan_support;

  HWScanInfo()
      : pt_scan_support(kScanNotSupported),
        it_scan_support(kScanNotSupported),
        cea_scan_support(kScanNotSupported) {}
  bool operator!=(const HWScanInfo &hw_scan_info) {
    return pt_scan_support != hw_scan_info.pt_scan_support ||
           it_scan_support != hw_scan_info.it_scan_support ||
           cea_scan_support != hw_scan_info.cea_scan_support;
  }

  bool operator==(const HWScanInfo &hw_scan_info) { return !(operator!=(hw_scan_info)); }
};

enum HWFeature {
  kAllowedModeSwitch,
  kHasCwbCrop,
  kHasDedicatedCwb,
  kMaxSupportedCwb,
};

class HWEventHandler {
 public:
  virtual DisplayError VSync(int64_t timestamp) = 0;
  virtual DisplayError Blank(bool blank) = 0;
  virtual void CECMessage(char *message) = 0;
  virtual void IdlePowerCollapse() = 0;
  virtual void PingPongTimeout() = 0;
  virtual void PanelDead() = 0;
  virtual void HwRecovery(const HWRecoveryEvent sdm_event_code) = 0;
  virtual void Histogram(int histogram_fd, uint32_t blob_id) = 0;
  virtual void HandleBacklightEvent(float brightness_level) = 0;
  virtual void MMRMEvent(uint32_t clk) = 0;
  virtual void HandlePowerEvent() = 0;
  virtual void HandleVmReleaseEvent() = 0;
  virtual void GetDRMDisplayToken(uint32_t core_id, sde_drm::DRMDisplayToken *token) = 0;
  virtual bool IsPrimaryDisplay() = 0;
  virtual DisplayError GetPanelBrightnessBasePath(std::string *base_path) = 0;
  // Xiaomi UDFPS / Local HBM event callbacks (vtable +0x78 / +0x80 matching stock libsdmdal.so).
  virtual void HandleFingerPrintEvent(unsigned long /*fp_event*/) {}
  virtual void HandleLocalHbmValue(unsigned long /*lhbm_val*/) {}

 protected:
  virtual ~HWEventHandler() {}
};

class HWInterface {
 public:
  static DisplayError Create(int32_t display_id, SDMDisplayType type, HWInfoInterface *hw_info_intf,
                             BufferAllocator *buffer_allocator, HWInterface **intf);
  static DisplayError Destroy(HWInterface *intf);

  virtual DisplayError Init() = 0;
  virtual DisplayError Deinit() = 0;
  virtual DisplayError GetDisplayId(int32_t *display_id) = 0;
  virtual DisplayError GetActiveConfig(uint32_t *active_config) = 0;
  virtual DisplayError GetDefaultConfig(uint32_t *default_config) = 0;
  virtual DisplayError GetNumDisplayAttributes(uint32_t *count) = 0;
  virtual DisplayError GetDisplayAttributes(uint32_t index,
                                            HWDisplayAttributes *display_attributes) = 0;
  virtual DisplayError GetHWPanelInfo(HWPanelInfo *panel_info) = 0;
  virtual DisplayError SetDisplayAttributes(uint32_t index) = 0;
  virtual DisplayError SetDisplayAttributes(const HWDisplayAttributes &display_attributes) = 0;
  virtual DisplayError GetConfigIndex(char *mode, uint32_t *index) = 0;
  virtual DisplayError PowerOn(const HWQosData &qos_data, SyncPoints *sync_points) = 0;
  virtual DisplayError PowerOff(bool teardown, SyncPoints *sync_points) = 0;
  virtual DisplayError Doze(const HWQosData &qos_data, SyncPoints *sync_points) = 0;
  virtual DisplayError DozeSuspend(const HWQosData &qos_data, SyncPoints *sync_points) = 0;
  virtual DisplayError Standby(SyncPoints *sync_points) = 0;
  virtual DisplayError Validate(HWLayersInfo *hw_layers_info) = 0;
  virtual DisplayError Commit(HWLayersInfo *hw_layers_info) = 0;
  virtual DisplayError Flush(HWLayersInfo *hw_layers_info) = 0;
  virtual DisplayError GetPPFeaturesVersion(PPFeatureVersion *vers) = 0;
  virtual DisplayError SetPPFeature(PPFeatureInfo *feature) = 0;
  virtual DisplayError SetVSyncState(bool enable) = 0;
  virtual void SetIdleTimeoutMs(uint32_t timeout_ms) = 0;
  virtual DisplayError SetDisplayMode(const HWDisplayMode hw_display_mode) = 0;
  virtual DisplayError SetBppMode(uint32_t bpp) = 0;
  virtual DisplayError SetRefreshRate(uint32_t refresh_rate) = 0;
  virtual DisplayError SetPanelBrightness(int level) = 0;
  virtual DisplayError GetHWScanInfo(HWScanInfo *scan_info) = 0;
  virtual DisplayError GetVideoFormat(uint32_t config_index, uint32_t *video_format) = 0;
  virtual DisplayError GetMaxCEAFormat(uint32_t *max_cea_format) = 0;
  virtual DisplayError SetCursorPosition(HWLayersInfo *hw_layers_info, int x, int y) = 0;
  virtual DisplayError OnMinHdcpEncryptionLevelChange(uint32_t min_enc_level) = 0;
  virtual DisplayError GetPanelBrightness(int *level) = 0;
  virtual DisplayError SetAutoRefresh(bool enable) = 0;
  virtual DisplayError SetScaleLutConfig(HWScaleLutInfo *lut_info) = 0;
  virtual DisplayError UnsetScaleLutConfig() = 0;
  virtual DisplayError SetMixerAttributes(const HWMixerAttributes &mixer_attributes) = 0;
  virtual DisplayError GetMixerAttributes(HWMixerAttributes *mixer_attributes) = 0;
  virtual DisplayError DumpDebugData() = 0;
  virtual DisplayError SetDppsFeature(void *payload, size_t size) = 0;
  virtual DisplayError GetDppsFeatureInfo(void *payload, size_t size) = 0;
  virtual DisplayError HandleSecureEvent(SecureEvent secure_event, const HWQosData &qos_data) = 0;
  virtual DisplayError ControlIdlePowerCollapse(bool enable, bool synchronous) = 0;
  virtual DisplayError SetDisplayDppsAdROI(void *payload) = 0;
  virtual DisplayError SetJitterConfig(uint32_t jitter_type, float value, uint32_t time) = 0;
  virtual DisplayError SetDynamicDSIClock(uint64_t bit_clk_rate) = 0;
  virtual DisplayError GetDynamicDSIClock(uint64_t *bit_clk_rate) = 0;
  virtual DisplayError GetSupportedDSIClock(std::vector<uint64_t> *bit_clk_rates) = 0;
  virtual DisplayError GetDisplayIdentificationData(uint8_t *out_port, uint32_t *out_data_size,
                                                    uint8_t *out_data) = 0;
  virtual DisplayError SetFrameTrigger(FrameTriggerMode mode) = 0;
  virtual DisplayError SetBLScale(uint32_t level) = 0;
  virtual DisplayError GetPanelBlMaxLvl(uint32_t *max_bl) = 0;
  virtual DisplayError SetPPConfig(void *payload, size_t size) = 0;
  virtual DisplayError GetPanelBrightnessBasePath(std::string *base_path) const = 0;
  virtual DisplayError SetBlendSpace(const PrimariesTransfer &blend_space) = 0;
  virtual DisplayError EnableSelfRefresh(SelfRefreshState self_refresh_state) = 0;
  virtual PanelFeaturePropertyIntf *GetPanelFeaturePropertyIntf() = 0;
  virtual DisplayError GetFeatureSupportStatus(const HWFeature feature, uint32_t *status) = 0;
  virtual void FlushConcurrentWriteback() = 0;
  virtual DisplayError SetAlternateDisplayConfig(uint32_t *alt_config) = 0;
  virtual DisplayError GetQsyncFps(uint32_t *qsync_fps) = 0;
  virtual DisplayError UpdateTransferTime(uint32_t transfer_time) = 0;
  virtual DisplayError CancelDeferredPowerMode() = 0;
  virtual void HandleCwbTeardown(bool sync_teardown) = 0;
  virtual void SetDestScalarData(const HWLayersInfo &hw_layer_info) = 0;
  virtual void GetDRMDisplayToken(sde_drm::DRMDisplayToken *token) const = 0;
  virtual uint32_t GetAVRStep(uint32_t config_index) = 0;
  virtual DisplayError NotifyExpectedPresent(uint64_t expected_present_time,
                                             uint32_t frame_interval_ns) = 0;
  virtual bool IsVRRSupported() = 0;
  virtual void DisplayEarlyWakeUp() = 0;

 protected:
  virtual ~HWInterface() {}
};

}  // namespace sdm

#endif  // __HW_INTERFACE_H__
