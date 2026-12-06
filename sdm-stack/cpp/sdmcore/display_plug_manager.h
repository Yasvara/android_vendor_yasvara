// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <core/display_interface.h>
#include <core/sdm_types.h>

#include <cstdint>
#include <map>
#include <mutex>

namespace sdm {

struct DisplayPlugInfo {
  uint32_t fps = 0;
  int32_t frame_count = 0;
  int32_t ratio = 0;
  uint32_t frame_period_ns = 0;
  int64_t last_time_ns = 0;
  SDMDisplayType display_type = kDisplayMax;
  DisplayState state = kStateOff;
};

class DisplayPlugManager {
 public:
  void RegisterDisplay(uint32_t client_id, SDMDisplayType type, uint32_t fps, DisplayState state);
  void UnregisterDisplay(uint32_t client_id);
  void UpdateDisplayFps(uint32_t client_id, uint32_t fps);
  bool PlugDropFrame(uint32_t client_id);

 private:
  uint32_t built_in_0_fps_ = 0;
  uint32_t built_in_3_fps_ = 0;
  uint32_t plug_1_fps_ = 0;
  uint32_t plug_2_fps_ = 0;
  uint32_t plug_1_frame_count_ = 0;
  bool plug_2_sync_flag_ = false;
  std::mutex mutex_;
  std::map<int, DisplayPlugInfo> display_map_;
};

extern DisplayPlugManager *mDisplayPlugManager;
DisplayPlugManager *GetDisplayPlugManager();

}  // namespace sdm
