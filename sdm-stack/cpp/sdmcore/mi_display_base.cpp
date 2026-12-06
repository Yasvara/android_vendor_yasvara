// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "mi_display_base.h"

#include <android/binder_manager.h>
#include <cutils/properties.h>
#include <drm_interface.h>
#include <fcntl.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <utils/debug.h>

#include <cstring>
#include <thread>

#include "display_base.h"
#include "display_builtin.h"
#include "display_plug_manager.h"
#include "display_pluggable.h"
#include "utils/hwc_function_timer.h"
#include "yasvara_sdm_stack_rs.h"

#define __CLASS__ "MiDisplayBase"

namespace sdm {

std::mutex MiDisplayBase::s_lock;
std::map<int, MiDisplayBase *> MiDisplayBase::s_instance;

namespace {
constexpr int kMiEventCellIdMismatch = 0x364cc5bc;
constexpr int kDfCmdDisplayState = 13;
}  // namespace

MiDisplayBase *MiDisplayBase::GetInstance(int display_id) {
  std::lock_guard<std::mutex> lock(s_lock);
  auto it = s_instance.find(display_id);
  return (it != s_instance.end()) ? it->second : nullptr;
}

MiDisplayBase::MiDisplayBase(DisplayInterface *disp_intf, SDMDisplayType display_type,
                             int display_id)
    : display_intf_(disp_intf), display_type_(display_type), display_id_(display_id) {
  int32_t conn_id = -1;
  if (display_intf_ && display_intf_->GetConnectorId(&conn_id) == kErrorNone) {
    mi_hw_device_drm_ = MiHwDeviceDrm::GetInstance(conn_id);
  }
  df_intf_ = new DisplayFeatureIntf();
  DualDpuInit();

  if (display_type_ == kBuiltIn) {
    int enable_qsync_timer = 0;
    Debug::GetProperty("vendor.display.enable_qsync_timer", &enable_qsync_timer);
    if (enable_qsync_timer != 0) {
      qsync_timer_.emplace(
          "qsync_timer", OneShotTimer::Interval(5000), []() {},
          [this]() { qsync_timer_callback(); }, std::make_unique<OneShotSteadyClock>());
      qsync_timer_->start();
      qsync_timer_first_ = true;
    }
    if (mi_hw_device_drm_) {
      tui_panel_max_brightness_ = mi_hw_device_drm_->GetTUIPanelMaxBrightness();
    }
  }

  std::lock_guard<std::mutex> lock(s_lock);
  if (s_instance.find(display_id_) != s_instance.end()) {
    DLOGE("MiDisplayBase instance of display %d already exists", display_id_);
  } else {
    s_instance[display_id_] = this;
  }
}

MiDisplayBase::~MiDisplayBase() {
  UnregisterDisplayPlugManager();
  {
    std::lock_guard<std::mutex> lock(s_lock);
    auto it = s_instance.find(display_id_);
    if (it != s_instance.end() && it->second == this) {
      s_instance.erase(it);
    }
  }
  qsync_timer_.reset();
}

void MiDisplayBase::DualDpuInit() {
  framemaster_support_ = property_get_bool("ro.vendor.display.framemaster.enable", false);
  char buf[PROPERTY_VALUE_MAX] = {};
  property_get("ro.vendor.display.dualDPU.support", buf, "unknown");
  dualdpu_support_ = (strcasecmp(buf, "nt72336") == 0);
  if (framemaster_support_ && dualdpu_support_) {
    fm_intf_ = new android::FrameMasterIntf();
  }
}

void MiDisplayBase::qsync_timer_callback() {
  qsync_timer_active_ = false;
  if (display_type_ != kBuiltIn || !display_intf_) return;
  auto *disp = static_cast<DisplayBuiltIn *>(display_intf_);
  if (!qsync_timer_first_ && IsQSyncModeTimerOff(disp->qsync_mode_)) {
    disp->qsync_mode_ = kQSyncModeContinuous;
    disp->SetQSyncMode(kQSyncModeContinuous);
  } else {
    DLOGI("qsync had been disabled by SF or first!");
  }
}

DisplayError MiDisplayBase::SetQsyncModeTimer() {
  if (display_type_ != kBuiltIn || !display_intf_) {
    return kErrorNone;
  }
  if (!qsync_timer_.has_value()) {
    return kErrorResources;
  }
  auto *disp = static_cast<DisplayBuiltIn *>(display_intf_);
  DisplayBase::ClientLock lock(disp->disp_mutex_);
  if (disp->qsync_mode_ == kQSyncModeNone || IsQSyncModeTimerOff(disp->qsync_mode_)) {
    if (qsync_timer_active_) {
      qsync_timer_->reset();
    }
  } else {
    disp->SetQSyncMode(MakeQSyncModeTimerOff());
    disp->qsync_mode_ = MakeQSyncModeTimerOff();
    qsync_timer_->reset();
    qsync_timer_active_ = true;
    qsync_timer_first_ = false;
  }
  return kErrorNone;
}

void MiDisplayBase::SetDisplayState(DisplayState state) {
  if (!df_intf_ || display_type_ != kBuiltIn || !display_intf_) {
    return;
  }
  auto *disp = static_cast<DisplayBase *>(display_intf_);
  int disp_idx = disp->client_ctx_.hw_panel_info.is_primary_panel ? 0 : 1;
  df_intf_->handleDisplayRequest(disp_idx, kDfCmdDisplayState, static_cast<int>(state));
}

float MiDisplayBase::GetTUIPanelMaxBrightness() {
  return tui_panel_max_brightness_;
}

bool MiDisplayBase::NeedSampleHistogram() {
  if (!hist_sampling_enabled_) {
    return false;
  }
  timespec ts = {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  uint64_t now_ms =
      static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec + 500000L) / 1000000ULL;
  if (now_ms - last_hist_sample_ms_ > 150ULL) {
    last_hist_sample_ms_ = now_ms;
    return true;
  }
  return false;
}

void MiDisplayBase::PreCommit() {
  if (display_type_ != kBuiltIn || !display_intf_) return;
  auto *disp = static_cast<DisplayBuiltIn *>(display_intf_);
  bool need = NeedSampleHistogram();
  if (hist_sampling_pending_) {
    hist_sampling_pending_ = false;
    disp->DisablePartialUpdateOneFrameInternal();
    if (disp->dpu_core_mux_) {
      disp->dpu_core_mux_->SetDppsFeature(&disp->histogramIRQ, sizeof(disp->histogramIRQ));
    }
  }
  if (disp->histogramSetup || need) {
    hist_sampling_pending_ = true;
    disp->DisablePartialUpdateOneFrameInternal();
  }
}

DisplayError MiDisplayBase::histogramSamplingOn() {
  if (display_type_ != kBuiltIn || !display_intf_) return kErrorNone;
  auto *disp = static_cast<DisplayBuiltIn *>(display_intf_);
  hist_sampling_enabled_ = true;
  disp->histogramIRQ.object_type = DRM_MODE_OBJECT_CRTC;
  disp->histogramIRQ.feature_id = sde_drm::kFeatureAbaHistIRQ;
  disp->histogramIRQ.value = 1;
  return kErrorNone;
}

DisplayError MiDisplayBase::histogramSamplingOff() {
  if (display_type_ != kBuiltIn || !display_intf_) return kErrorNone;
  auto *disp = static_cast<DisplayBuiltIn *>(display_intf_);
  hist_sampling_enabled_ = false;
  disp->histogramIRQ.object_type = DRM_MODE_OBJECT_CRTC;
  disp->histogramIRQ.feature_id = sde_drm::kFeatureAbaHistIRQ;
  disp->histogramIRQ.value = 0;
  return kErrorNone;
}

DisplayError MiDisplayBase::SetDisplayDppsProp(void *payload) {
  if (!display_intf_ || !mi_hw_device_drm_) return kErrorUndefined;
  auto *disp = static_cast<DisplayBase *>(display_intf_);
  DisplayBase::ClientLock lock(disp->disp_mutex_);
  return mi_hw_device_drm_->SetDisplayDppsProp(payload);
}

DisplayError MiDisplayBase::SendEmvInfo(const std::vector<float> &emv_info) {
  if (emv_info.empty()) return kErrorParameters;
  if (mi_hw_device_drm_) {
    mi_hw_device_drm_->SendEmvInfo(emv_info);
  }
  return kErrorNone;
}

DisplayError MiDisplayBase::SetDisplayMafrState(int state) {
  if (mi_hw_device_drm_) {
    return mi_hw_device_drm_->SetDisplayMafrState(state);
  }
  return kErrorNone;
}

void MiDisplayBase::EnableDemuraTn(bool /*enable*/) {
  if (display_type_ == kBuiltIn && first_demuratn_enable_) {
    first_demuratn_enable_ = false;
    std::thread(&MiDisplayBase::GetDemuraCloudData, this).detach();
  }
}

DisplayError MiDisplayBase::GetDemuraCloudData() {
  if (display_type_ != kBuiltIn || !display_intf_) return kErrorNone;
  auto *disp = static_cast<DisplayBuiltIn *>(display_intf_);
  int demura_mode = 0;
  int cwb_mode = 0;
  Debug::GetProperty("persist.vendor.display.dbi_enable", &demura_mode);
  Debug::GetProperty("persist.vendor.display.cwb_enable", &cwb_mode);

  uint32_t cwb_period_ms = 0;
  if (cwb_mode > 0) {
    cwb_period_ms = static_cast<uint32_t>(cwb_mode) * 1000u;
    cwb_mode = 1;
  }
  if (demura_mode == 0) {
    if (disp->SetDemuraTnEventsCtrl(&cwb_mode) != 0) {
      return kErrorUndefined;
    }
    return disp->SetDemuraState(0);
  }
  DisplayError err = disp->SetDemuraState(demura_mode);
  if (err != kErrorNone) {
    return err;
  }
  if (disp->SetDemuraTnEventsCtrl(&cwb_mode) != 0) {
    return kErrorUndefined;
  }
  if (disp->SetDemuraTnCWBSamplingPeriod(&cwb_period_ms) != 0) {
    return kErrorUndefined;
  }
  return kErrorNone;
}

bool MiDisplayBase::MiConfigChanged(uint32_t config_index) {
  if (!mi_hw_device_drm_) return false;
  MiDisplayConfigVariableInfo cfg = {};
  if (mi_hw_device_drm_->GetDisplayMiConfig(config_index, &cfg) != kErrorNone) {
    return false;
  }
  return cfg.ddic_mode != cached_mi_config_.ddic_mode ||
         cfg.timing_fps != cached_mi_config_.timing_fps ||
         cfg.sf_fps != cached_mi_config_.sf_fps ||
         cfg.ddic_min_fps != cached_mi_config_.ddic_min_fps ||
         cfg.ddic_mode_mask != cached_mi_config_.ddic_mode_mask;
}

void MiDisplayBase::UpdateMiConfig(uint32_t config_index) {
  if (!mi_hw_device_drm_) return;
  MiDisplayConfigVariableInfo cfg = {};
  if (mi_hw_device_drm_->GetDisplayMiConfig(config_index, &cfg) == kErrorNone) {
    cached_mi_config_ = cfg;
  }
}

DisplayError MiDisplayBase::GetMiConfig(uint32_t config_index, MiDisplayConfigVariableInfo *info) {
  if (display_type_ != kBuiltIn || !info || !mi_hw_device_drm_) {
    return kErrorNotSupported;
  }
  MiDisplayConfigVariableInfo tmp = {};
  if (mi_hw_device_drm_->GetDisplayMiConfig(config_index, &tmp) == kErrorNone) {
    *info = tmp;
    return kErrorNone;
  }
  return kErrorNotSupported;
}

int MiDisplayBase::getStoredPanelCellId() {
  if (!display_intf_) return -1;
  auto *disp = static_cast<DisplayBase *>(display_intf_);
  const char *path = disp->client_ctx_.hw_panel_info.is_primary_panel
                         ? "/mnt/vendor/persist/display/cell_id_0.txt"
                         : "/mnt/vendor/persist/display/cell_id_1.txt";
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  std::memset(vendor_cell_id_buffer_, 0, sizeof(vendor_cell_id_buffer_));
  ssize_t n = read(fd, vendor_cell_id_buffer_, sizeof(vendor_cell_id_buffer_) - 1);
  close(fd);
  return (n > 0) ? 0 : -1;
}

int MiDisplayBase::getPanelCellId() {
  if (!display_intf_) return -1;
  auto *disp = static_cast<DisplayBase *>(display_intf_);
  const char *path = disp->client_ctx_.hw_panel_info.is_primary_panel
                         ? "/sys/class/mi_display/disp-DSI-0/cell_id"
                         : "/sys/class/mi_display/disp-DSI-1/cell_id";
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  std::memset(cell_id_buffer_, 0, sizeof(cell_id_buffer_));
  ssize_t n = read(fd, cell_id_buffer_, sizeof(cell_id_buffer_) - 1);
  close(fd);
  return (n > 0) ? 0 : -1;
}

int MiDisplayBase::storePanelCellId() {
  if (!display_intf_) return -1;
  auto *disp = static_cast<DisplayBase *>(display_intf_);
  const char *path = disp->client_ctx_.hw_panel_info.is_primary_panel
                         ? "/mnt/vendor/persist/display/cell_id_0.txt"
                         : "/mnt/vendor/persist/display/cell_id_1.txt";
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) return -1;
  ssize_t n = write(fd, cell_id_buffer_, std::strlen(cell_id_buffer_));
  close(fd);
  return (n >= 0) ? 0 : -1;
}

DisplayError MiDisplayBase::CheckDisplayState() {
  if (display_type_ != kBuiltIn || !display_intf_) return kErrorNone;
  getStoredPanelCellId();
  if (getPanelCellId() != 0 || cell_id_buffer_[0] == '\0') {
    return kErrorNone;
  }
  if (std::strcmp(vendor_cell_id_buffer_, cell_id_buffer_) == 0) {
    return kErrorNone;
  }
  if (vendor_cell_id_buffer_[0] == '\0') {
    storePanelCellId();
    return kErrorNone;
  }
  storePanelCellId();
  ReportMievent(kMiEventCellIdMismatch, 1);
  return kErrorNone;
}

void MiDisplayBase::RegisterDisplayPlugManager(uint32_t client_id) {
  if (display_type_ != kBuiltIn && display_type_ != kPluggable) return;
  int val = 0;
  if (Debug::GetProperty("vendor.display.support_builtin_high_fps_when_pluggable_connected", &val) !=
          kErrorNone ||
      val != 1) {
    return;
  }
  plug_client_id_ = client_id;
  plug_mgr_ = GetDisplayPlugManager();
  if (!plug_mgr_ || !display_intf_) return;
  if (display_type_ == kBuiltIn) {
    auto *disp = static_cast<DisplayBase *>(display_intf_);
    plug_mgr_->RegisterDisplay(client_id, kBuiltIn, disp->active_refresh_rate_, kStateOff);
  } else {
    auto *disp = static_cast<DisplayPluggable *>(display_intf_);
    plug_mgr_->RegisterDisplay(client_id, kPluggable, disp->active_refresh_rate_, kStateOff);
  }
}

void MiDisplayBase::UnregisterDisplayPlugManager() {
  if (plug_mgr_) {
    plug_mgr_->UnregisterDisplay(plug_client_id_);
  }
}

void MiDisplayBase::UpdateDisplayFps(uint32_t fps) {
  if (plug_mgr_) {
    plug_mgr_->UpdateDisplayFps(plug_client_id_, fps);
  }
}

bool MiDisplayBase::PlugDropFrame() {
  return (display_type_ == kPluggable && plug_mgr_) ? plug_mgr_->PlugDropFrame(plug_client_id_)
                                                    : false;
}

void MiDisplayBase::SetMiLayerFlags(LayerStack *layer_stack) {
  MiLayerFlags flags = {};
  if (display_type_ == kBuiltIn && layer_stack && display_intf_) {
    auto *disp = static_cast<DisplayBase *>(display_intf_);
    bool is_on = (disp->state_ == kStateOn);
    for (const auto *layer : layer_stack->layers) {
      if (!layer) continue;
      uint32_t mask = yas_scan_mi_layer_name(
          reinterpret_cast<const uint8_t *>(layer->layer_name.data()), layer->layer_name.size());
      bool is_udfps_pressed =
#ifdef UDFPS_ZPOS
          layer->flags.fod_pressed ||
#endif
          (layer->layer_name.find("SurfaceView[UdfpsControllerOverlay]") != std::string::npos);
      if ((mask & YAS_MI_LAYER_GXZW_ANIM) || is_udfps_pressed) {
        flags.flags |= 0x1u;
        continue;
      }
      if ((mask & YAS_MI_LAYER_COLOR_FADE) || is_on) {
        flags.flags |= 0x2u;
      }
    }
  }
  if (mi_hw_device_drm_) {
    mi_hw_device_drm_->SetMiLayerFlags(flags);
  }
}

void MiDisplayBase::ProcessFingerPrintEvent(unsigned long fp_status) {
  DTRACE_SCOPED();
  if (mi_hw_device_drm_) {
    mi_hw_device_drm_->SetFingerPrintStatus(fp_status == 4);
  }
}

void MiDisplayBase::ProcessLocalHbmValue(unsigned long lhbm_value) {
  DTRACE_SCOPED();
  if (mi_hw_device_drm_) {
    mi_hw_device_drm_->SetFingerPrintStatus(lhbm_value == 1);
  }
}

void MiDisplayBase::GetPanelBrightness(int *brightness) {
  DTRACE_SCOPED();
  if (mi_hw_device_drm_) {
    mi_hw_device_drm_->GetPanelBrightness(brightness);
  }
}

void MiDisplayBase::FrameMasterCallbackFunc(void *user_data, int p1, int p2, int p3,
                                            const std::string &str) {
  if (user_data) {
    static_cast<MiDisplayBase *>(user_data)->HandleFrameMasterCallback(p1, p2, p3, str);
  }
}

void MiDisplayBase::HandleFrameMasterCallback(int event_type, int value, int /*p3*/,
                                              const std::string & /*str*/) {
  if (event_type == 11) {
    setDualDPUState(value);
  }
}

void MiDisplayBase::setDualDPUState(int state) {
  dual_dpu_state_.store(state != 0, std::memory_order_release);
}

bool MiDisplayBase::getDualDPUState() {
  if (!framemaster_support_ || !dualdpu_support_) {
    return false;
  }
  if (!fm_cb_registered_ && fm_intf_ != nullptr) {
    AIBinder *b = AServiceManager_checkService("vendor.xiaomi.hardware.framemaster.IFrameMaster/default");
    if (b != nullptr) {
      auto cb = ndk::SharedRefBase::make<android::FrameMasterCallbackHandler>(
          FrameMasterCallbackFunc, this);
      fm_intf_->registerCallback(cb);
      fm_cb_registered_ = true;
      AIBinder_decStrong(b);
    }
  }
  return dual_dpu_state_.load(std::memory_order_acquire);
}

}  // namespace sdm
