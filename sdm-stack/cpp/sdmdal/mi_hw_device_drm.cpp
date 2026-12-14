// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "mi_hw_device_drm.h"

#include <cutils/properties.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <utils/debug.h>
#include <utils/sys.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hw_device_drm.h"
#include "yasvara_sdm_stack_rs.h"

#define __CLASS__ "MiHwDeviceDrm"

namespace sdm {

std::mutex MiHwDeviceDrm::s_lock;
std::map<int, MiHwDeviceDrm *> MiHwDeviceDrm::s_instance;

namespace {

constexpr uint32_t kDrmConnectorDsi = 16;  // DRM_MODE_CONNECTOR_DSI
constexpr size_t kEmvElemCount = 1644;     // 0x66c floats == 0x19b0 bytes

const char *DdicModeName(uint32_t mode) {
  switch (mode) {
    case 0: return "NORMAL";
    case 1: return "IDLE";
    case 2: return "AUTO";
    case 3: return "QSYNC";
    case 4: return "ACTIVE";
    case 5: return "AOD";
    default: return "Unknown";
  }
}

const char *MafrReasonName(int reason) {
  static constexpr const char *kNames[6] = {
      "mafr on", "cloud off", "bl/fps invalid", "screen off", "panel on expired", "daily expired",
  };
  if (reason < 0 || reason >= 6) return "unknown";
  return kNames[reason];
}

bool IsHaotianDevice() {
  static const bool cached = []() {
    char prop[PROPERTY_VALUE_MAX] = {};
    property_get("ro.product.name", prop, "");
    return std::strcmp(prop, "haotian") == 0;
  }();
  return cached;
}

}  // namespace

MiHwDeviceDrm *MiHwDeviceDrm::GetInstance(int display_id) {
  std::lock_guard<std::mutex> lock(s_lock);
  auto it = s_instance.find(display_id);
  return (it != s_instance.end()) ? it->second : nullptr;
}

MiHwDeviceDrm::MiHwDeviceDrm(HWInterface *hw_intf, sde_drm::DRMDisplayType disp_type)
    : hw_device_(static_cast<HWDeviceDRM *>(hw_intf)), disp_type_(disp_type) {
  if (hw_device_) {
    display_id_ = hw_device_->display_id_;
    connector_type_ = hw_device_->connector_info_.type;
  }

  int val = 0;
  if (Debug::GetProperty("vendor.display.support_video_mode_30hz_aod", &val) == kErrorNone) {
    support_video_mode_30hz_aod_ = (val == 1);
    DLOGI("support_video_mode_30hz_aod_: %d", support_video_mode_30hz_aod_);
  }

  if (disp_type_ == sde_drm::DRMDisplayType::PERIPHERAL) {
    val = 0;
    Debug::GetProperty("ro.vendor.display.hwc_set_backlight", &val);
    hwc_set_backlight_ = (val == 1);

    InitBrightness();
    df_intf_ = new DisplayFeatureIntf();
    int disp_idx = (hw_device_ && hw_device_->connector_info_.is_primary) ? 0 : 1;
    bl_algo_ = new BrightnessAlgo(disp_idx);

    if (hwc_set_backlight_) {
      bl_thread_ = std::thread(&MiHwDeviceDrm::BrightnessThread, this);
    }
    InitMafrTimer();
  }

  std::lock_guard<std::mutex> lock(s_lock);
  if (s_instance.find(display_id_) != s_instance.end()) {
    DLOGE("MiHwDeviceDrm instance of display %d already exist, unexpected!!!", display_id_);
  } else {
    s_instance[display_id_] = this;
    DLOGI("add MiHwDeviceDrm of display id %d", display_id_);
  }
}

MiHwDeviceDrm::~MiHwDeviceDrm() {
  if (hwc_set_backlight_) {
    {
      std::lock_guard<std::mutex> lk(bl_mutex_);
      bl_thread_exit_ = true;
    }
    bl_cv_.notify_one();
    if (bl_thread_.joinable()) {
      bl_thread_.join();
    }
  }

  if (brightness_clone_fd_ >= 0) {
    Sys::close_(brightness_clone_fd_);
    brightness_clone_fd_ = -1;
  }

  {
    std::lock_guard<std::mutex> lock(s_lock);
    auto it = s_instance.find(display_id_);
    if (it != s_instance.end() && it->second == this) {
      DLOGW("delete MiHwDeviceDrm of display id %d", display_id_);
      s_instance.erase(it);
    }
  }
  mafr_timer_.reset();
}

void MiHwDeviceDrm::InitBrightness() {
  int panel_idx = 0;
  if (hw_device_ && hw_device_->connector_info_.type_id > 0) {
    panel_idx = static_cast<int>(hw_device_->connector_info_.type_id - 1);
  }
  char path[256] = {};
  std::snprintf(path, sizeof(path), "/sys/class/mi_display/disp-DSI-%d/", panel_idx);
  mi_brightness_base_path_.assign(path);

  std::string clone_node = mi_brightness_base_path_ + "brightness_clone";
  brightness_clone_fd_ = Sys::open_(clone_node.c_str(), O_RDWR);
  if (brightness_clone_fd_ < 0) {
    DLOGE("Failed to open brightness node = %s, error = %s", clone_node.c_str(), strerror(errno));
  }
}

void MiHwDeviceDrm::BrightnessThread() {
  pthread_setname_np(pthread_self(), "BrightnessT");
  int panel_idx = 0;
  if (hw_device_ && hw_device_->connector_info_.type_id > 0) {
    panel_idx = static_cast<int>(hw_device_->connector_info_.type_id - 1);
  }
  char path[256] = {};
  std::snprintf(path, sizeof(path), "/sys/class/backlight/panel%d-backlight/", panel_idx);
  bl_brightness_base_path_.assign(path);

  std::string bl_node = bl_brightness_base_path_ + "brightness";
  int fd = Sys::open_(bl_node.c_str(), O_RDWR);
  if (fd < 0) {
    DLOGE("Failed to open brightness node = %s, error = %s", bl_node.c_str(), strerror(errno));
  }

  std::unique_lock<std::mutex> lk(bl_mutex_);
  while (true) {
    bl_cv_.wait(lk);
    if (bl_thread_exit_) {
      break;
    }
    int level = pending_remapped_bl_;
    if (fd < 0) {
      fd = Sys::open_(bl_node.c_str(), O_RDWR);
      if (fd < 0) {
        DLOGE("Failed to open brightness node = %s, error = %s", bl_node.c_str(), strerror(errno));
        continue;
      }
    }
    char buf[16] = {};
    int len = std::snprintf(buf, sizeof(buf), "%d", level);
    if (fd > 0 && len > 0) {
      ssize_t written = Sys::pwrite_(fd, buf, static_cast<size_t>(len), 0);
      if (written <= 0) {
        DLOGE("Failed to write brightness %d, error = %s", level, strerror(errno));
      }
    }
  }
  if (fd >= 0) {
    Sys::close_(fd);
  }
}

void MiHwDeviceDrm::InitMafrTimer() {
  int val = 0;
  if (Debug::GetProperty("vendor.display.support_mafr_feature", &val) == kErrorNone) {
    support_mafr_feature_ = (val == 1);
    if (!support_mafr_feature_) {
      return;
    }
    DLOGW("support mafr feature!");
  } else {
    return;
  }

  mafr_timer_.emplace(
      "mafr_on_timer", OneShotTimer::Interval(180000), []() {},
      [this]() { CheckMafrTimeExpiredCallBack(1); }, std::make_unique<OneShotSteadyClock>());
  mafr_timer_->start();
  if (clock_gettime(CLOCK_MONOTONIC, &mafr_day_start_time_) != 0) {
    DLOGE("Error getting system start time");
  }
}

long MiHwDeviceDrm::CheckTimeValidate(timespec start_time) {
  if (start_time.tv_sec == 0) {
    DLOGE("start_time is not initialized.");
    return 0;
  }
  timespec now = {};
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
    DLOGE("clock_gettime failed!");
    return 0;
  }
  long diff = now.tv_sec - start_time.tv_sec;
  if (diff <= -60) {
    DLOGW("Possible time jump detected!");
    return 0;
  }
  return diff / 60;
}

bool MiHwDeviceDrm::IsMafrFlagsValidate() {
  if (!support_mafr_feature_ || mafr_panelon_expired_ || mafr_dailyon_expired_) {
    return false;
  }
  if (hw_device_ && !hw_device_->display_attributes_.empty() &&
      hw_device_->current_mode_index_ < hw_device_->display_attributes_.size()) {
    const auto &attr = hw_device_->display_attributes_[hw_device_->current_mode_index_];
    if (attr.x_pixels > hw_device_->mixer_attributes_.width ||
        attr.y_pixels > hw_device_->mixer_attributes_.height) {
      return false;
    }
  }
  return true;
}

void MiHwDeviceDrm::CalculateMafrOnTime(int mafr_state, int reason) {
  if (reason < 0 || reason > 5) {
    DLOGE("Invalid type: %d", reason);
    return;
  }
  if (mafr_state == 1) {
    clock_gettime(CLOCK_MONOTONIC, &mafr_on_start_time_);
  } else {
    long elapsed = CheckTimeValidate(mafr_on_start_time_);
    mafr_panel_on_duration_min_ += elapsed;
    mafr_daily_on_duration_min_ += elapsed;
    if (mafr_daily_on_duration_min_ >= 180) {
      mafr_commit_pending_ = true;
      mafr_enable_ = false;
      mafr_dailyon_expired_ = true;
      mafr_bl_fps_check_flags_ = false;
      mafr_panelon_expired_ = true;
    } else if (mafr_panel_on_duration_min_ >= 60) {
      mafr_commit_pending_ = true;
      mafr_enable_ = false;
      mafr_bl_fps_check_flags_ = false;
      mafr_panelon_expired_ = true;
    }
  }
  DLOGW("mafr_state: %d, reason=[%s], panel_on=%ld min, daily=%ld min, expired=%d, bl=%d",
        mafr_state, MafrReasonName(reason), mafr_panel_on_duration_min_,
        mafr_daily_on_duration_min_, mafr_panelon_expired_, mi_mafr_brightness_);
}

void MiHwDeviceDrm::CheckMafrTimeExpiredCallBack(int check_time) {
  if (!IsMafrFlagsValidate() || !mafr_cloud_app_state_ || !mafr_bl_fps_check_flags_) {
    DLOGW("NOT enable timerCheck! cloud=%d expired=%d bl_fps=%d", mafr_cloud_app_state_,
          mafr_panelon_expired_, mafr_bl_fps_check_flags_);
    return;
  }
  if (check_time != 0) {
    long elapsed = CheckTimeValidate(mafr_on_start_time_);
    if (elapsed + mafr_daily_on_duration_min_ >= 180) {
      CalculateMafrOnTime(0, 5);
    } else if (elapsed + mafr_panel_on_duration_min_ >= 60) {
      CalculateMafrOnTime(0, 4);
    }
  }
  if (!mafr_panelon_expired_ && !mafr_dailyon_expired_ && mafr_cloud_app_state_ &&
      mafr_bl_fps_check_flags_ && mafr_timer_.has_value()) {
    mafr_timer_->reset();
  }
}

void MiHwDeviceDrm::InitializeConfigs() {
  if (!hw_device_) return;
  if (disp_type_ == sde_drm::DRMDisplayType::PERIPHERAL) {
    size_t n = hw_device_->connector_info_.modes.size();
    mi_configs_.resize(n);
    for (uint32_t i = 0; i < n; ++i) {
      PopulateMiDisplayConfig(i);
    }
  } else if (disp_type_ == sde_drm::DRMDisplayType::TV) {
    uint32_t best_w = 0, best_h = 0, best_fps = 0;
    for (uint32_t i = 0; i < hw_device_->connector_info_.modes.size(); ++i) {
      const auto &m = hw_device_->connector_info_.modes[i].mode;
      if (m.hdisplay >= 3600 && m.hdisplay <= 4200) {
        if (m.vrefresh == 60) {
          hw_device_->current_mode_index_ = i;
          DLOGW("Updating current mode: index=%u, width=%u, height=%u, vrefresh=%u", i,
                m.hdisplay, m.vdisplay, m.vrefresh);
          return;
        }
      } else if (m.vrefresh <= 60 && m.hdisplay >= best_w && m.vdisplay >= best_h &&
                 m.vrefresh >= best_fps) {
        hw_device_->current_mode_index_ = i;
        best_w = m.hdisplay;
        best_h = m.vdisplay;
        best_fps = m.vrefresh;
      }
    }
  }
}

DisplayError MiHwDeviceDrm::PopulateMiDisplayConfig(uint32_t index) {
  if (!hw_device_ || index >= hw_device_->connector_info_.modes.size() ||
      index >= mi_configs_.size()) {
    return kErrorParameters;
  }
  const auto &m = hw_device_->connector_info_.modes[index];
  auto &cfg = mi_configs_[index];
  cfg.ddic_mode = m.ddic_mode;
  cfg.timing_fps = m.timing_refresh_rate;
  cfg.sf_fps = m.sf_refresh_rate;
  cfg.ddic_min_fps = m.ddic_min_refresh_rate;
  cfg.ddic_mode_mask = 1u << (cfg.ddic_mode & 31u);
  DLOGW("mi attributes[%u]: ddic_mode: %s, timing_fps: %u, sf_fps: %u, ddic_min_fps: %u", index,
        DdicModeName(cfg.ddic_mode), cfg.timing_fps, cfg.sf_fps, cfg.ddic_min_fps);
  return kErrorNone;
}

DisplayError MiHwDeviceDrm::GetDisplayMiConfig(uint32_t index,
                                               MiDisplayConfigVariableInfo *config) {
  if (!config) return kErrorParameters;
  if (disp_type_ != sde_drm::DRMDisplayType::PERIPHERAL || connector_type_ != kDrmConnectorDsi) {
    return kErrorNotSupported;
  }
  if (index >= mi_configs_.size()) {
    return kErrorParameters;
  }
  *config = mi_configs_[index];
  return kErrorNone;
}

void MiHwDeviceDrm::PowerOff() {
  current_brightness_ = -1;
}

DisplayError MiHwDeviceDrm::SetDisplayDppsProp(void *payload) {
  if (!payload) {
    DLOGE("Invalid payload parameter");
    return kErrorParameters;
  }
  if (!hw_device_ || !hw_device_->drm_atomic_intf_) {
    DLOGE("DRM Atomic Interface is null!");
    return kErrorUndefined;
  }
  uint32_t raw = *reinterpret_cast<uint32_t *>(payload);
  uint32_t crtc_id = hw_device_->token_.crtc_id;
  if ((raw & 0xffffff00u) == 0x900u) {
    hw_device_->drm_atomic_intf_->Perform(sde_drm::DRMOps::DPPS_CACHE_FEATURE, crtc_id, 9u,
                                          static_cast<uint64_t>(1));
  } else {
    uint32_t val = raw & 0xffu;
    if (dpps_prop_val_ == val) {
      return kErrorNone;
    }
    dpps_prop_val_ = val;
    hw_device_->drm_atomic_intf_->Perform(sde_drm::DRMOps::DPPS_CACHE_FEATURE, crtc_id, 8u,
                                          static_cast<uint64_t>(val));
  }
  hw_device_->drm_atomic_intf_->Perform(sde_drm::DRMOps::DPPS_COMMIT_FEATURE, crtc_id);
  return kErrorNone;
}

float MiHwDeviceDrm::GetTUIPanelMaxBrightness() {
  int panel_idx = 0;
  if (hw_device_ && hw_device_->connector_info_.type_id > 0) {
    panel_idx = static_cast<int>(hw_device_->connector_info_.type_id - 1);
  }
  char path[256] = {};
  std::snprintf(path, sizeof(path), "/sys/class/backlight/panel%d-backlight/max_brightness",
                panel_idx);
  int fd = Sys::open_(path, O_RDONLY);
  if (fd < 0) {
    DLOGE("Failed to open max brightness node = %s, error = %s", path, strerror(errno));
    return 255.0f;
  }
  char buf[64] = {};
  float max_bl = 255.0f;
  if (Sys::pread_(fd, buf, sizeof(buf) - 1, 0) > 0) {
    max_bl = static_cast<float>(std::atof(buf));
  }
  Sys::close_(fd);
  return max_bl;
}

DisplayError MiHwDeviceDrm::SetPanelBrightness(int level) {
  if (current_brightness_ == level) {
    if (--same_bl_repeat_cnt_ < 0) {
      return kErrorNone;
    }
  } else {
    same_bl_repeat_cnt_ = 3;
  }

  if (df_intf_ != nullptr) {
    int disp_idx = (hw_device_ && hw_device_->connector_info_.is_primary) ? 0 : 1;
    df_intf_->handleDisplayRequest(disp_idx, 5, level);
  }

  char buf[16] = {};
  int bytes = std::snprintf(buf, sizeof(buf), "%d", level);
  if (brightness_clone_fd_ < 0) {
    std::string clone_node = mi_brightness_base_path_ + "brightness_clone";
    brightness_clone_fd_ = Sys::open_(clone_node.c_str(), O_RDWR);
    if (brightness_clone_fd_ < 0) {
      DLOGE("Failed to open brightness node = %s, error = %s", clone_node.c_str(), strerror(errno));
    }
  }
  if (brightness_clone_fd_ >= 0 && bytes > 0) {
    ssize_t written = Sys::pwrite_(brightness_clone_fd_, buf, static_cast<size_t>(bytes), 0);
    if (written <= 0) {
      DLOGE("Failed to write brightness, error = %s", strerror(errno));
      return kErrorHardware;
    }
    current_brightness_ = level;
  }

  int effective_level = level;
  if (hwc_set_backlight_ && bl_algo_ != nullptr) {
    effective_level = bl_algo_->getRemapBrightness(level);
    {
      std::lock_guard<std::mutex> lk(bl_mutex_);
      pending_remapped_bl_ = effective_level;
    }
    bl_cv_.notify_one();
  }

  if (IsHaotianDevice()) {
    CheckMafrBlFpsStatus(effective_level);
  }
  return kErrorNone;
}

void MiHwDeviceDrm::CheckMafrBlFpsStatus(int brightness) {
  if (!support_mafr_feature_) return;
  if (brightness == -1 && hw_device_) {
    hw_device_->GetPanelBrightness(&mi_mafr_brightness_);
    brightness = mi_mafr_brightness_;
  }
  if (!IsMafrFlagsValidate() || !mafr_cloud_app_state_) return;

  // Ghidra: brightness in [207..4095] (0xcf..0xfff) enables MAFR.
  bool in_range = (brightness >= 207 && brightness <= 4095);
  if (!in_range) {
    if (mafr_bl_fps_check_flags_ && brightness > 0) {
      mafr_bl_fps_check_flags_ = false;
      mi_mafr_brightness_ = brightness;
      mafr_commit_pending_ = true;
      mafr_enable_ = false;
      CalculateMafrOnTime(0, 2);
    }
  } else if (!mafr_bl_fps_check_flags_) {
    mi_mafr_brightness_ = brightness;
    mafr_commit_pending_ = true;
    mafr_enable_ = true;
    mafr_bl_fps_check_flags_ = true;
    CalculateMafrOnTime(1, 0);
    CheckMafrTimeExpiredCallBack(1);
  }
}

DisplayError MiHwDeviceDrm::GetPanelBrightness(int *level) {
  if (!level) return kErrorParameters;
  if (current_brightness_ > 0) {
    *level = current_brightness_;
    return kErrorNone;
  }
  std::string clone_node = mi_brightness_base_path_ + "brightness_clone";
  int fd = Sys::open_(clone_node.c_str(), O_RDWR);
  if (fd < 0) {
    DLOGW("Failed to open brightness node = %s, error = %s", clone_node.c_str(), strerror(errno));
    return kErrorFileDescriptor;
  }
  char buf[64] = {};
  ssize_t n = Sys::pread_(fd, buf, sizeof(buf) - 1, 0);
  Sys::close_(fd);
  if (n <= 0) {
    DLOGE("Failed to read panel brightness");
    return kErrorHardware;
  }
  *level = std::atoi(buf);
  return kErrorNone;
}

void MiHwDeviceDrm::GetHWPanelMaxBrightness(float *max_brightness) {
  if (!max_brightness) return;
  if (max_brightness_ > 0.0f) {
    *max_brightness = max_brightness_;
    return;
  }
  int panel_idx = 0;
  if (hw_device_ && hw_device_->connector_info_.type_id > 0) {
    panel_idx = static_cast<int>(hw_device_->connector_info_.type_id - 1);
  }
  char path[256] = {};
  std::snprintf(path, sizeof(path), "/sys/class/mi_display/disp-DSI-%d/", panel_idx);
  mi_brightness_base_path_.assign(path);
  std::string max_node = mi_brightness_base_path_ + "max_brightness_clone";
  int fd = Sys::open_(max_node.c_str(), O_RDONLY);
  if (fd < 0) {
    DLOGE("Failed to open max brightness node = %s, error = %s", max_node.c_str(), strerror(errno));
    return;
  }
  char buf[64] = {};
  if (Sys::pread_(fd, buf, sizeof(buf) - 1, 0) > 0) {
    max_brightness_ = static_cast<float>(std::atof(buf));
    *max_brightness = max_brightness_;
    DLOGW("Max brightness = %f", *max_brightness);
  }
  Sys::close_(fd);
}

DisplayError MiHwDeviceDrm::SetDisplayMafrState(int state) {
  DLOGW("app cloudservice state change from %d -> %d!", mafr_cloud_app_state_, state);
  mafr_cloud_app_state_ = (state != 0);
  if (IsMafrFlagsValidate()) {
    if (state == 1) {
      CheckMafrBlFpsStatus(-1);
    } else if (mafr_bl_fps_check_flags_) {
      mafr_bl_fps_check_flags_ = false;
      mafr_commit_pending_ = true;
      mafr_enable_ = false;
      CalculateMafrOnTime(0, 1);
    }
  }
  return kErrorNone;
}

void MiHwDeviceDrm::CommitMafrState() {
  if (!mafr_commit_pending_ || !hw_device_ || !hw_device_->drm_atomic_intf_) {
    return;
  }
  mafr_commit_pending_ = false;
  DLOGW("Update the mafr config, set mafr enable = %d", mafr_enable_);
  hw_device_->drm_atomic_intf_->Perform(sde_drm::DRMOps::CONNECTOR_SET_MAFR_STATE,
                                        hw_device_->token_.conn_id,
                                        static_cast<uint32_t>(mafr_enable_ ? 1 : 0));
}

DisplayError MiHwDeviceDrm::SetMiSurfaceViewLayerRect(LayerRect rect) {
  if (mafr_cloud_app_state_) {
    surface_view_rect_ = rect;
    surface_view_rect_valid_ = true;
  }
  return kErrorNone;
}

DisplayError MiHwDeviceDrm::GetMiSurfaceViewLayerRect(LayerRect *rect) {
  if (rect) {
    *rect = surface_view_rect_;
  }
  return kErrorNone;
}

void MiHwDeviceDrm::UpdateMafrbyPowerMode(int is_screen_on) {
  if (!support_mafr_feature_ || !hw_device_) return;
  if (is_screen_on == 1) {
    mafr_commit_pending_ = false;
  } else {
    if (mafr_enable_ && hw_device_->drm_atomic_intf_) {
      mafr_enable_ = false;
      DLOGW("Update the mafr config, set mafr enable = 0");
      hw_device_->drm_atomic_intf_->Perform(sde_drm::DRMOps::CONNECTOR_SET_MAFR_STATE,
                                            hw_device_->token_.conn_id, 0u);
    }
    if (!IsResetMafrDayTime()) {
      if (mafr_cloud_app_state_ && mafr_bl_fps_check_flags_ && !mafr_panelon_expired_) {
        CalculateMafrOnTime(0, 3);
      }
      mafr_panel_on_duration_min_ = 0;
      mafr_bl_fps_check_flags_ = false;
      mafr_panelon_expired_ = false;
    }
  }
}

bool MiHwDeviceDrm::IsResetMafrDayTime() {
  long elapsed = CheckTimeValidate(mafr_day_start_time_);
  if (elapsed >= 1440) {
    if (clock_gettime(CLOCK_MONOTONIC, &mafr_day_start_time_) == 0) {
      mafr_dailyon_expired_ = false;
      mafr_commit_pending_ = false;
      mafr_enable_ = false;
      mafr_bl_fps_check_flags_ = false;
      mafr_panelon_expired_ = false;
      mafr_daily_on_duration_min_ = 0;
      mafr_panel_on_duration_min_ = 0;
      DLOGW("mafr reset the day time as timeout : %ld hours.", elapsed / 60);
      return true;
    }
    DLOGE("Error getting system start time");
  }
  return false;
}

uint32_t MiHwDeviceDrm::getModeIndexByFps(int fps) {
  if (!hw_device_) return 0;
  const auto &modes = hw_device_->connector_info_.modes;
  if (hw_device_->current_mode_index_ >= modes.size()) return static_cast<uint32_t>(modes.size());
  const auto &cur = modes[hw_device_->current_mode_index_].mode;
  for (uint32_t i = 0; i < modes.size(); ++i) {
    if (modes[i].mode.vdisplay == cur.vdisplay && modes[i].mode.hdisplay == cur.hdisplay &&
        static_cast<int>(modes[i].mode.vrefresh) == fps) {
      return i;
    }
  }
  return static_cast<uint32_t>(modes.size());
}

void MiHwDeviceDrm::SaveNormalModeIndex() {
  if (!hw_device_) return;
  const auto &modes = hw_device_->connector_info_.modes;
  uint32_t cur = hw_device_->current_mode_index_;
  if (cur < modes.size() && modes[cur].mode.vrefresh != 30) {
    saved_mode_index_ = cur;
    return;
  }
  uint32_t idx120 = getModeIndexByFps(120);
  if (idx120 < modes.size()) {
    saved_mode_index_ = idx120;
  }
}

bool MiHwDeviceDrm::ShouldSwitchTo30HzAod(uint32_t *target_mode_index) {
  if (!support_video_mode_30hz_aod_ || !hw_device_ || !target_mode_index) {
    return false;
  }
  has_gxzw_anim_ = (mi_layer_flags_.gxzw_anim != 0);
  if (has_gxzw_anim_ || fp_auth_succeed_) {
    return false;
  }
  uint32_t idx30 = getModeIndexByFps(30);
  if (idx30 >= hw_device_->connector_info_.modes.size()) {
    return false;
  }
  *target_mode_index = idx30;
  return true;
}

DisplayError MiHwDeviceDrm::changeFpsinPoweMode(sde_drm::DRMPowerMode power_mode) {
  video_aod_state_ = 0;
  if (!support_video_mode_30hz_aod_ || !hw_device_) {
    return kErrorNone;
  }
  uint32_t target_idx = hw_device_->current_mode_index_;
  if (power_mode == sde_drm::DRMPowerMode::OFF) {
    if (hw_device_->last_power_mode_ == sde_drm::DRMPowerMode::ON) {
      SaveNormalModeIndex();
      return kErrorNone;
    }
    target_idx = saved_mode_index_;
    if (cached_qos_data_.valid) {
      hw_device_->SetQOSData(cached_qos_data_);
    }
  } else if (power_mode == sde_drm::DRMPowerMode::DOZE ||
             power_mode == sde_drm::DRMPowerMode::DOZE_SUSPEND) {
    if (hw_device_->last_power_mode_ == sde_drm::DRMPowerMode::ON) {
      SaveNormalModeIndex();
    }
    video_aod_state_ = 1;
    return kErrorNone;
  } else if (power_mode == sde_drm::DRMPowerMode::ON) {
    if (hw_device_->vrefresh_ != 0 && hw_device_->vrefresh_ != 30) {
      uint32_t req_idx = getModeIndexByFps(static_cast<int>(hw_device_->vrefresh_));
      if (req_idx < hw_device_->connector_info_.modes.size()) {
        saved_mode_index_ = req_idx;
      }
    }
    target_idx = saved_mode_index_;
  } else {
    return kErrorNone;
  }

  const auto &modes = hw_device_->connector_info_.modes;
  if (target_idx >= modes.size() || modes[target_idx].mode.vrefresh == 30) {
    target_idx = getModeIndexByFps(120);
  }
  if (target_idx >= modes.size()) {
    return kErrorNone;
  }
  if (target_idx == hw_device_->current_mode_index_ && !hw_device_->update_mode_) {
    return kErrorNone;
  }

  drmModeModeInfo mode = modes[target_idx].mode;
  DLOGW("Setting tmp_mode_info: WxH: %ux%u, vrefresh: %u, current=%u, target=%u", mode.hdisplay,
        mode.vdisplay, mode.vrefresh, hw_device_->current_mode_index_, target_idx);
  hw_device_->drm_atomic_intf_->Perform(sde_drm::DRMOps::CRTC_SET_MODE, hw_device_->token_.crtc_id,
                                        &mode);
  hw_device_->drm_atomic_intf_->Perform(sde_drm::DRMOps::CONNECTOR_SET_DSC_MODE,
                                        hw_device_->token_.conn_id,
                                        modes[target_idx].curr_compression_mode);
  // Synchronous NullCommit prevents -EBUSY against an in-flight 30Hz UDFPS/AOD commit
  // and ensures the panel exits 30Hz before PowerOn/PowerOff's own NullCommit.
  int ret = hw_device_->NullCommit(true, true);
  if (ret == 0) {
    hw_device_->current_mode_index_ = target_idx;
    hw_device_->update_mode_ = false;
    if (hw_device_->vrefresh_ == mode.vrefresh) {
      hw_device_->vrefresh_ = 0;
    }
    return kErrorNone;
  }
  DLOGE("Failed with error: %d; deferring mode restore to next commit", ret);
  hw_device_->current_mode_index_ = target_idx;
  hw_device_->update_mode_ = true;
  return kErrorHardware;
}

bool MiHwDeviceDrm::updateQOSDatabyPowerOn() {
  if (!support_video_mode_30hz_aod_ || !hw_device_ || !cached_qos_data_.valid) return false;
  uint32_t idx30 = getModeIndexByFps(30);
  uint32_t idx120 = getModeIndexByFps(120);
  if (hw_device_->current_mode_index_ != idx30 && hw_device_->current_mode_index_ != idx120) {
    return false;
  }
  if (hw_device_->last_power_mode_ != sde_drm::DRMPowerMode::DOZE &&
      hw_device_->last_power_mode_ != sde_drm::DRMPowerMode::DOZE_SUSPEND) {
    return false;
  }
  hw_device_->SetQOSData(cached_qos_data_);
  return true;
}

bool MiHwDeviceDrm::updateQOSDatabySetupAtomic() {
  if (!support_video_mode_30hz_aod_ || !hw_device_ || !cached_qos_data_.valid) return false;
  if (has_gxzw_anim_ && video_aod_state_ != 0) {
    hw_device_->SetQOSData(cached_qos_data_);
    return true;
  }
  return false;
}

void MiHwDeviceDrm::updateQOSDataCached(const HWQosData &qos_data) {
  if (!support_video_mode_30hz_aod_ || !hw_device_) return;
  if (hw_device_->current_mode_index_ == saved_mode_index_ &&
      yas_qos_should_update(cached_qos_data_.core_ab_bps, qos_data.core_ab_bps)) {
    cached_qos_data_ = qos_data;
  }
}

void MiHwDeviceDrm::ClearVideoAodForDeferredPowerOn() {
  video_aod_state_ = 0;
  if (!support_video_mode_30hz_aod_ || !hw_device_) {
    return;
  }
  const auto &modes = hw_device_->connector_info_.modes;
  uint32_t cur = hw_device_->current_mode_index_;
  if (cur < modes.size() && modes[cur].mode.vrefresh == 30) {
    uint32_t target_idx = saved_mode_index_;
    if (hw_device_->vrefresh_ != 0 && hw_device_->vrefresh_ != 30) {
      uint32_t req_idx = getModeIndexByFps(static_cast<int>(hw_device_->vrefresh_));
      if (req_idx < modes.size()) {
        target_idx = req_idx;
      }
    }
    if (target_idx >= modes.size() || modes[target_idx].mode.vrefresh == 30) {
      target_idx = getModeIndexByFps(120);
    }
    if (target_idx < modes.size()) {
      DLOGW("Deferred PowerOn exiting 30Hz AOD mode: %u -> %u", cur, target_idx);
      hw_device_->current_mode_index_ = target_idx;
      hw_device_->update_mode_ = true;
    }
  }
}

void MiHwDeviceDrm::changeFpsbyVideoAOD() {
  has_gxzw_anim_ = (mi_layer_flags_.gxzw_anim != 0);
  if (!support_video_mode_30hz_aod_ || !hw_device_) {
    return;
  }
  if (video_aod_state_ != 0 &&
      hw_device_->last_power_mode_ == sde_drm::DRMPowerMode::ON &&
      hw_device_->pending_power_state_ != kPowerStateDoze &&
      hw_device_->pending_power_state_ != kPowerStateDozeSuspend) {
    video_aod_state_ = 0;
  }
  const auto &modes = hw_device_->connector_info_.modes;
  if (video_aod_state_ == 0) {
    // Hard invariant: never allow the internal 30Hz AOD-only mode to leak into ON state.
    uint32_t cur = hw_device_->current_mode_index_;
    if (cur < modes.size() && modes[cur].mode.vrefresh == 30) {
      uint32_t target_idx = saved_mode_index_;
      if (hw_device_->vrefresh_ != 0 && hw_device_->vrefresh_ != 30) {
        uint32_t req_idx = getModeIndexByFps(static_cast<int>(hw_device_->vrefresh_));
        if (req_idx < modes.size()) {
          target_idx = req_idx;
        }
      }
      if (target_idx >= modes.size() || modes[target_idx].mode.vrefresh == 30) {
        target_idx = getModeIndexByFps(120);
      }
      if (target_idx < modes.size()) {
        DLOGW("Recovering leaked 30Hz mode in non-AOD state: %u -> %u", cur, target_idx);
        hw_device_->current_mode_index_ = target_idx;
        hw_device_->update_mode_ = true;
      }
    }
    return;
  }

  // Keep saved_mode_index_ synced with SF's latest normal-mode request while in DOZE.
  if (hw_device_->vrefresh_ != 0 && hw_device_->vrefresh_ != 30) {
    uint32_t req_idx = getModeIndexByFps(static_cast<int>(hw_device_->vrefresh_));
    if (req_idx < modes.size()) {
      saved_mode_index_ = req_idx;
    }
  } else {
    SaveNormalModeIndex();
  }

  uint32_t target_idx = static_cast<uint32_t>(modes.size());
  if (!has_gxzw_anim_ && !fp_auth_succeed_) {
    hw_device_->vrefresh_ = 0;
    target_idx = getModeIndexByFps(30);
  } else if (has_gxzw_anim_) {
    hw_device_->vrefresh_ = 0;
    target_idx = getModeIndexByFps(120);
  } else {
    return;
  }
  if (target_idx < modes.size() && hw_device_->current_mode_index_ != target_idx) {
    hw_device_->current_mode_index_ = target_idx;
    hw_device_->update_mode_ = true;
  }
}

DisplayError MiHwDeviceDrm::SetMiLayerFlags(MiLayerFlags &flags) {
  if (disp_type_ == sde_drm::DRMDisplayType::PERIPHERAL && connector_type_ == kDrmConnectorDsi) {
    mi_layer_flags_ = flags;
    return kErrorNone;
  }
  return kErrorNotSupported;
}

DisplayError MiHwDeviceDrm::SetFingerPrintStatus(bool auth_succeed) {
  if (disp_type_ == sde_drm::DRMDisplayType::PERIPHERAL && connector_type_ == kDrmConnectorDsi) {
    fp_auth_succeed_ = auth_succeed;
    DLOGI("is_auth_succeed: %s", auth_succeed ? "true" : "false");
    return kErrorNone;
  }
  return kErrorNotSupported;
}

void MiHwDeviceDrm::SendEmvInfo(const std::vector<float> &emv_data) {
  DTRACE_SCOPED();
  if (emv_data.size() != kEmvElemCount) {
    DLOGE("Emv buffer is invalid (size=%zu)", emv_data.size());
    return;
  }
  std::lock_guard<std::mutex> lock(emv_mutex_);
  emv_float_buf_ = emv_data;
  emv_dirty_ = true;
}

void MiHwDeviceDrm::CommitEmvInfo() {
  DTRACE_SCOPED();
  if (!hw_device_ || !hw_device_->drm_atomic_intf_) return;
  std::lock_guard<std::mutex> lock(emv_mutex_);
  if (emv_dirty_ && emv_float_buf_.size() == kEmvElemCount) {
    emv_payload_.enable = 1;
    emv_payload_.len = static_cast<uint32_t>(kEmvElemCount);
    yas_dal_pack_emv_f32_to_i32(emv_float_buf_.data(), emv_payload_.data, kEmvElemCount);
    emv_dirty_ = false;
    hw_device_->drm_atomic_intf_->Perform(sde_drm::DRMOps::CONNECTOR_SET_EMV_INFO,
                                          hw_device_->token_.conn_id, &emv_payload_);
  }
}

}  // namespace sdm
