// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "mi_sdm_display.h"

#include <cutils/properties.h>
#include <strings.h>
#include <utils/debug.h>

#include "sdm_debugger.h"
#include "sdm_display.h"

#define __CLASS__ "MiSDMDisplay"

namespace sdm {

std::mutex MiSDMDisplay::s_lock;
std::map<Display, MiSDMDisplay *> MiSDMDisplay::s_instance;

namespace {
bool IsGsiAndroidManufacturer() {
  static const bool cached = []() {
    char prop[PROPERTY_VALUE_MAX] = {};
    property_get("ro.product.system.manufacturer", prop, "unknown");
    return strcasecmp(prop, "Android") == 0;
  }();
  return cached;
}
}  // namespace

MiSDMDisplay *MiSDMDisplay::GetInstance(Display id) {
  std::lock_guard<std::mutex> lock(s_lock);
  auto it = s_instance.find(id);
  return (it != s_instance.end()) ? it->second : nullptr;
}

MiSDMDisplay::MiSDMDisplay(void *sdm_display, SDMDisplayType type, Display id)
    : sdm_display_(static_cast<SDMDisplay *>(sdm_display)), type_(type), id_(id) {
  if (sdm_display_) {
    mi_display_base_ = MiDisplayBase::GetInstance(sdm_display_->sdm_id_);
  }
  if (mi_display_base_) {
    mi_display_base_->RegisterDisplayPlugManager(static_cast<uint32_t>(id_));
  }
  display_feature_intf_ = new DisplayFeatureIntf();

  {
    std::lock_guard<std::mutex> lock(s_lock);
    if (s_instance.find(id_) != s_instance.end()) {
      DLOGE("MiSDMDisplay instance of display %" PRIu64 " already exists", id_);
    } else {
      s_instance[id_] = this;
    }
  }

  int val = 0;
  SDMDebugHandler::Get()->GetProperty("vendor.display.support_video_mode_30hz_aod", &val);
  support_video_mode_30hz_aod_ = (val == 1);
}

MiSDMDisplay::~MiSDMDisplay() {
  std::lock_guard<std::mutex> lock(s_lock);
  auto it = s_instance.find(id_);
  if (it != s_instance.end() && it->second == this) {
    s_instance.erase(it);
  }
}

void MiSDMDisplay::UpdateConfigs(bool is_duplicate, uint32_t config_index,
                                 DisplayConfigVariableInfo variable_info) {
  if (!sdm_display_) return;
  if (type_ == kBuiltIn && support_video_mode_30hz_aod_ && variable_info.fps == 30) {
    // 30Hz on video-mode O10U panels is AOD-only (no normal-mode 0x2F gamma bank;
    // requires MIPI 0x39 idle mode). Keep it hidden from SurfaceFlinger so normal ON
    // transitions never scan out at 30Hz in 0x38 mode; MiHwDeviceDrm switches to 30Hz
    // internally on DOZE/DOZE_SUSPEND.
    return;
  }
  bool is_mi_builtin = (type_ == kBuiltIn && !IsGsiAndroidManufacturer());
  if (!is_mi_builtin && variable_info.fps == 24) {
    return;
  }
  MiDisplayConfigVariableInfo mi_cfg = {};
  if (mi_display_base_) {
    mi_display_base_->GetMiConfig(config_index, &mi_cfg);
  }
  if (is_mi_builtin || !is_duplicate) {
    sdm_display_->variable_config_map_[config_index] = variable_info;
    mi_variable_config_map_[config_index] = mi_cfg;
    if (config_index < sdm_display_->sdm_config_map_.size()) {
      sdm_display_->sdm_config_map_.at(config_index) = config_index;
    }
  }
}

void MiSDMDisplay::PopulateSDMExtendedDisplayResolution(
    std::vector<std::pair<uint32_t, uint32_t>> *ext_res, uint32_t native_x, uint32_t native_y) {
  if (!sdm_display_ || !ext_res || native_x == 0 || native_y == 0) return;
  uint32_t base_count = static_cast<uint32_t>(sdm_display_->variable_config_map_.size());
  uint32_t next_idx = base_count;
  for (const auto &res : *ext_res) {
    if (sdm_display_->IsPanelConfig(res.first, res.second)) {
      continue;
    }
    for (uint32_t i = 0; i < base_count; ++i) {
      auto it = sdm_display_->variable_config_map_.find(i);
      if (it == sdm_display_->variable_config_map_.end()) continue;
      if (it->second.x_pixels == native_x && it->second.y_pixels == native_y) {
        DisplayConfigVariableInfo info = it->second;
        info.x_pixels = res.first;
        info.y_pixels = res.second;
        info.x_dpi *= static_cast<float>(res.first) / static_cast<float>(native_x);
        info.y_dpi *= static_cast<float>(res.second) / static_cast<float>(native_y);
        info.h_total -= (native_x - res.first);
        info.v_total -= (native_y - res.second);
        info.is_virtual_config = true;
        info.parent_config_index = i;
        sdm_display_->variable_config_map_[next_idx] = info;
        auto mi_it = mi_variable_config_map_.find(i);
        if (mi_it != mi_variable_config_map_.end()) {
          mi_variable_config_map_[next_idx] = mi_it->second;
        }
        sdm_display_->sdm_config_map_.push_back(next_idx);
        next_idx++;
      }
    }
  }
  sdm_display_->num_configs_ = static_cast<uint32_t>(sdm_display_->variable_config_map_.size());
}

int MiSDMDisplay::GetDisplayConfigMIGroup(uint32_t config_id, int group_id) {
  auto it = mi_variable_config_map_.find(config_id);
  if (type_ == kBuiltIn && it != mi_variable_config_map_.end() && it->second.ddic_mode != 0) {
    const auto &mi = it->second;
    uint32_t mode = (mi.ddic_mode == 4) ? 1u : mi.ddic_mode;
    return static_cast<int>((static_cast<uint32_t>(group_id) & 0xffu) |
                            ((mi.ddic_min_fps & 0xffu) << 8) | ((mi.sf_fps & 0xffu) << 16) |
                            ((mode & 0xffu) << 24));
  }
  return group_id;
}

int MiSDMDisplay::GetDisplayConfigGroup(int config_id, DisplayConfigGroupInfo variable_config) {
  if (!sdm_display_) return -1;
  int g = sdm_display_->GetDisplayConfigGroup(variable_config);
  if (g < 0) return g;
  return GetDisplayConfigMIGroup(static_cast<uint32_t>(config_id), g);
}

uint32_t MiSDMDisplay::GetDisplayConfigVsync(int config_id,
                                             DisplayConfigVariableInfo variable_config) {
  auto it = mi_variable_config_map_.find(static_cast<uint32_t>(config_id));
  if (it != mi_variable_config_map_.end()) {
    const auto &mi = it->second;
    if (mi.ddic_mode != 0 && mi.sf_fps != 0 && mi.timing_fps != mi.sf_fps) {
      return 1000000000u / mi.sf_fps;
    }
  }
  return variable_config.vsync_period_ns;
}

void MiSDMDisplay::GetVsyncPeriodByActiveConfig(uint32_t config_id, uint32_t *vsync_period) {
  if (!vsync_period) return;
  auto it = mi_variable_config_map_.find(config_id);
  if (it != mi_variable_config_map_.end()) {
    const auto &mi = it->second;
    if (mi.ddic_mode != 0 && mi.sf_fps != 0 && mi.timing_fps != mi.sf_fps) {
      *vsync_period = 1000000000u / mi.sf_fps;
    }
  }
}

bool MiSDMDisplay::Vsync(uint32_t *vsync_period) {
  if (!sdm_display_) return true;
  Config cfg = 0;
  sdm_display_->GetActiveConfig(true, &cfg);
  auto it = mi_variable_config_map_.find(cfg);
  if (it != mi_variable_config_map_.end()) {
    const auto &mi = it->second;
    if (mi.ddic_mode != 0 && mi.timing_fps != mi.sf_fps) {
      const uint32_t epoch = te_epoch_.load(std::memory_order_acquire);
      if (epoch != te_last_epoch_) {
        te_last_epoch_ = epoch;
        const uint32_t div = te_div_.load(std::memory_order_relaxed);
        te_countdown_ = (div > 0u) ? div : 1u;
      }
      if (te_countdown_ == 0u || --te_countdown_ == 0u) {
        uint32_t next_div = mi.sf_fps ? (mi.timing_fps / mi.sf_fps) : 1u;
        te_countdown_ = (next_div > 0u) ? next_div : 1u;
        uint32_t fps = mi.sf_fps ? mi.sf_fps : mi.timing_fps;
        if (vsync_period) {
          *vsync_period = fps ? (1000000000u / fps) : 0u;
        }
        return true;
      }
      return false;
    }
  }
  return true;
}

void MiSDMDisplay::SetTeMultiples(uint32_t config_id) {
  uint32_t div = 1u;
  auto it = mi_variable_config_map_.find(config_id);
  if (it != mi_variable_config_map_.end()) {
    const auto &mi = it->second;
    if (mi.sf_fps != 0 && mi.timing_fps >= mi.sf_fps) {
      div = mi.timing_fps / mi.sf_fps;
    }
  }
  te_div_.store((div > 0u) ? div : 1u, std::memory_order_relaxed);
  te_epoch_.fetch_add(1u, std::memory_order_release);
}

bool MiSDMDisplay::ForbidFpsSwitch(uint32_t config,
                                   const SDMVsyncPeriodChangeConstraints * /*constraints*/,
                                   SDMVsyncPeriodChangeTimeline *out_timeline) {
  if (!sdm_display_ || !support_video_mode_30hz_aod_) return false;
  int pm = static_cast<int>(sdm_display_->current_power_mode_);
  if (pm >= 0 && pm < 4 && pm != static_cast<int>(SDMPowerMode::POWER_MODE_ON)) {
    // Defer the requested config instead of silently dropping it, so when
    // SetPowerMode(POWER_MODE_ON) completes, SDM applies SurfaceFlinger's
    // target refresh rate and avoids permanent SF/SDM desync.
    deferred_config_ = config;
    has_deferred_config_ = true;
    if (out_timeline) {
      out_timeline->newVsyncAppliedTimeNanos = 0;
      out_timeline->refreshRequired = false;
      out_timeline->refreshTimeNanos = 0;
    }
    return true;
  }
  return false;
}

bool MiSDMDisplay::TakeDeferredConfig(uint32_t *out_config) {
  if (!has_deferred_config_) return false;
  has_deferred_config_ = false;
  if (out_config) {
    *out_config = deferred_config_;
  }
  return true;
}

void MiSDMDisplay::updateActiveConfigByResolution(uint32_t *x_pixels, uint32_t *y_pixels) {
  if (!sdm_display_ || !x_pixels || !y_pixels) return;
  if (type_ != kBuiltIn || IsGsiAndroidManufacturer()) return;
  uint32_t mx = 0, my = 0;
  if (Debug::GetMixerResolution(&mx, &my) != 0 || mx == 0 || my == 0) return;
  if (mx == *x_pixels && my == *y_pixels) return;

  uint32_t count = 0;
  if (!sdm_display_->display_intf_ ||
      sdm_display_->display_intf_->GetNumVariableInfoConfigs(&count) != kErrorNone || count == 0) {
    return;
  }
  Config cfg = sdm_display_->sdm_config_map_.empty() ? 0 : sdm_display_->sdm_config_map_.at(0);
  sdm_display_->GetActiveConfig(true, &cfg);
  for (uint32_t c = cfg; c < sdm_display_->num_configs_; c += count) {
    auto it = sdm_display_->variable_config_map_.find(c);
    if (it != sdm_display_->variable_config_map_.end() && it->second.x_pixels == mx &&
        it->second.y_pixels == my) {
      sdm_display_->SetActiveConfigIndex(static_cast<int>(c));
      *x_pixels = mx;
      *y_pixels = my;
      break;
    }
  }
}

DisplayError MiSDMDisplay::SetDisplayDppsProp(uint32_t prop_id, uint32_t /*unused*/,
                                              uint32_t prop_val) {
  if (type_ != kBuiltIn) return kErrorNone;
  uint32_t payload = (prop_id << 8) | (prop_val & 0xffu);
  if (mi_display_base_) {
    mi_display_base_->SetDisplayDppsProp(&payload);
  }
  if (sdm_display_ && sdm_display_->callbacks_) {
    sdm_display_->callbacks_->OnRefresh(id_);
  }
  return kErrorNone;
}

DisplayError MiSDMDisplay::SetDisplayedHistogramSamplingEnabled(bool enable) {
  if (type_ == kBuiltIn && mi_display_base_) {
    if (enable) {
      mi_display_base_->histogramSamplingOn();
    } else {
      mi_display_base_->histogramSamplingOff();
    }
  }
  return kErrorNone;
}

DisplayError MiSDMDisplay::SetDisplayMafrState(int state) {
  if (type_ == kBuiltIn && mi_display_base_) {
    return mi_display_base_->SetDisplayMafrState(state);
  }
  return kErrorNone;
}

DisplayError MiSDMDisplay::SendEmvInfo(const std::vector<float> &info) {
  if (type_ == kBuiltIn && mi_display_base_) {
    return mi_display_base_->SendEmvInfo(info);
  }
  return kErrorNone;
}

DisplayError MiSDMDisplay::SetQsyncModeTimer() {
  if (type_ == kBuiltIn && mi_display_base_) {
    return (mi_display_base_->SetQsyncModeTimer() != kErrorNone) ? kErrorResources : kErrorNone;
  }
  return kErrorNone;
}

void MiSDMDisplay::SetMiDualDpuMode(int mode) {
  if (mi_display_base_) {
    mi_display_base_->setDualDPUState(mode);
  }
}

DisplayError MiSDMDisplay::GetPanelBrightness(int *brightness) {
  if (type_ == kBuiltIn && mi_display_base_) {
    mi_display_base_->GetPanelBrightness(brightness);
  }
  return kErrorNone;
}

}  // namespace sdm
