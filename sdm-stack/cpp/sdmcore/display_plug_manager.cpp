// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "display_plug_manager.h"

#include <utils/Timers.h>

namespace sdm {

DisplayPlugManager *mDisplayPlugManager = nullptr;

DisplayPlugManager *GetDisplayPlugManager() {
  if (!mDisplayPlugManager) {
    mDisplayPlugManager = new DisplayPlugManager();
  }
  return mDisplayPlugManager;
}

void DisplayPlugManager::RegisterDisplay(uint32_t client_id, SDMDisplayType type, uint32_t fps,
                                         DisplayState state) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto &info = display_map_[static_cast<int>(client_id)];
  info.fps = fps;
  info.display_type = type;
  info.state = state;
  switch (client_id) {
    case 0:
      built_in_0_fps_ = fps;
      break;
    case 3:
      built_in_3_fps_ = fps;
      break;
    case 1:
      plug_1_fps_ = fps;
      info.frame_period_ns = fps ? (1000000000u / fps) : 0u;
      break;
    case 2:
      plug_2_fps_ = fps;
      info.frame_period_ns = fps ? (1000000000u / fps) : 0u;
      plug_2_sync_flag_ = true;
      break;
    default:
      break;
  }
}

void DisplayPlugManager::UnregisterDisplay(uint32_t client_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  display_map_.erase(static_cast<int>(client_id));
}

void DisplayPlugManager::UpdateDisplayFps(uint32_t client_id, uint32_t fps) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = display_map_.find(static_cast<int>(client_id));
  if (it == display_map_.end()) {
    return;
  }
  auto &info = it->second;
  info.fps = fps;
  switch (client_id) {
    case 0:
      built_in_0_fps_ = fps;
      break;
    case 3:
      built_in_3_fps_ = fps;
      break;
    case 1:
      plug_1_fps_ = fps;
      info.frame_period_ns = fps ? (1000000000u / fps) : 0u;
      break;
    case 2:
      plug_2_fps_ = fps;
      info.frame_period_ns = fps ? (1000000000u / fps) : 0u;
      plug_2_sync_flag_ = true;
      break;
    default:
      break;
  }
}

bool DisplayPlugManager::PlugDropFrame(uint32_t client_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  int64_t now = systemTime(SYSTEM_TIME_MONOTONIC);
  auto it = display_map_.find(static_cast<int>(client_id));
  if (it == display_map_.end()) {
    return false;
  }
  auto &info = it->second;
  bool drop = false;
  if ((built_in_0_fps_ > 60 || built_in_3_fps_ > 60) &&
      (plug_1_fps_ == 60 || plug_2_fps_ == 60) && plug_1_fps_ != 0 &&
      ((built_in_0_fps_ % plug_1_fps_ == 0) || (built_in_3_fps_ % plug_1_fps_ == 0))) {
    int32_t ratio = static_cast<int32_t>((built_in_0_fps_ == 60 && built_in_3_fps_ > 60)
                                             ? (built_in_3_fps_ / plug_1_fps_)
                                             : (built_in_0_fps_ / plug_1_fps_));
    if (ratio > 0) {
      info.ratio = ratio;
      info.frame_count %= ratio;
      if (client_id == 1) {
        plug_1_frame_count_ = static_cast<uint32_t>(info.frame_count);
      } else if (client_id == 2 && plug_2_sync_flag_) {
        info.frame_count = static_cast<int32_t>(plug_1_frame_count_);
        plug_2_sync_flag_ = false;
      }
      if (info.frame_count != 0 &&
          (now - info.last_time_ns) <= static_cast<int64_t>(info.frame_period_ns)) {
        drop = true;
      } else {
        info.frame_count = 0;
        drop = false;
      }
      info.frame_count++;
    }
  }
  info.last_time_ns = now;
  return drop;
}

}  // namespace sdm
