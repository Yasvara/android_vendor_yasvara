// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "yas_cwb.h"

#include <log/log.h>

#ifndef LOG_TAG
#define LOG_TAG "YasvaraSDM"
#endif

namespace yasvara_sdm {

YasCwbManager::YasCwbManager(sdm::CwbCallback *callback,
                             const std::vector<sdm::HWResourceInfo> &hw_res_info)
    : default_cb_(callback) {
  int32_t wb_ids[2] = {-1, -1};
  uint32_t wb_count = 0;
  for (const auto &hw : hw_res_info) {
    if (hw.writeback_index >= 0 && wb_count < 2) {
      wb_ids[wb_count++] = static_cast<int32_t>(hw.writeback_index);
    }
  }
  if (wb_count == 0) {
    // Default single WB connector index 0 on SM8735/SM8750 when writeback_index is unset
    wb_ids[0] = 0;
    wb_count = 1;
  }
  yas_sdm_cwb_init(wb_ids, wb_count);
}

YasCwbManager::~YasCwbManager() {
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto &r : rings_) {
    if (r.active) {
      yas_sdm_cwb_unregister_display(r.display_id);
      r.active = false;
    }
  }
}

YasCwbManager::DisplayRing *YasCwbManager::FindOrAllocRingLocked(uint32_t display_id) {
  for (auto &r : rings_) {
    if (r.active && r.display_id == display_id) return &r;
  }
  for (auto &r : rings_) {
    if (!r.active) {
      r.active = true;
      r.display_id = display_id;
      for (auto &s : r.slots) s.active = false;
      return &r;
    }
  }
  return nullptr;
}

sdm::DisplayError YasCwbManager::CaptureCwb(uint32_t display_id, sdm::CwbClient client,
                                            const sdm::LayerBuffer &output_buffer,
                                            const sdm::CwbConfig &cwb_config,
                                            sdm::CwbCallback *callback) {
  std::lock_guard<std::mutex> lock(mutex_);

  const uint64_t req_id = next_req_id_++;
  YasCwbRequest req = {};
  req.req_id = req_id;
  req.display_id = display_id;
  req.client = (client == sdm::kCwbClientExternal) ? 2u : 3u;
  req.tap_point = static_cast<uint8_t>(cwb_config.tap_point);
  req.dither_en = (cwb_config.dither_info != nullptr) ? 1u : 0u;
  req.secure = output_buffer.flags.secure ? 1u : 0u;
  req.pu_as_cwb_roi = cwb_config.pu_as_cwb_roi ? 1u : 0u;
  req.roi_left = cwb_config.cwb_roi.left;
  req.roi_top = cwb_config.cwb_roi.top;
  req.roi_right = cwb_config.cwb_roi.right;
  req.roi_bottom = cwb_config.cwb_roi.bottom;

  const int32_t err = yas_sdm_cwb_enqueue(&req);
  if (err != sdm::kErrorNone) {
    return static_cast<sdm::DisplayError>(err);
  }

  if (DisplayRing *ring = FindOrAllocRingLocked(display_id)) {
    bool placed = false;
    for (auto &s : ring->slots) {
      if (!s.active) {
        s.req_id = req_id;
        s.buffer = output_buffer;
        s.config = cwb_config;
        s.cb = callback ? callback : default_cb_;
        s.active = true;
        placed = true;
        break;
      }
    }
    if (!placed) {
      // Evict the oldest slot (lowest req_id) so the ring cannot permanently saturate.
      size_t oldest = 0;
      const size_t n_slots = sizeof(ring->slots) / sizeof(ring->slots[0]);
      for (size_t i = 1; i < n_slots; ++i) {
        if (ring->slots[i].req_id < ring->slots[oldest].req_id) {
          oldest = i;
        }
      }
      auto &s = ring->slots[oldest];
      s.req_id = req_id;
      s.buffer = output_buffer;
      s.config = cwb_config;
      s.cb = callback ? callback : default_cb_;
      s.active = true;
    }
  }

  return sdm::kErrorNone;
}

bool YasCwbManager::HasPendingCwbRequest(uint32_t display_id) {
  return yas_sdm_cwb_has_pending(display_id) != 0;
}

sdm::DisplayError YasCwbManager::RegisterDisplay(uint32_t display_id, sdm::SDMDisplayType type) {
  std::lock_guard<std::mutex> lock(mutex_);
  FindOrAllocRingLocked(display_id);
  return static_cast<sdm::DisplayError>(
      yas_sdm_cwb_register_display(display_id, static_cast<uint8_t>(type)));
}

sdm::DisplayError YasCwbManager::UnRegisterDisplay(uint32_t display_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto &r : rings_) {
    if (r.active && r.display_id == display_id) {
      for (auto &s : r.slots) s.active = false;
      r.active = false;
      break;
    }
  }
  return static_cast<sdm::DisplayError>(yas_sdm_cwb_unregister_display(display_id));
}

void YasCwbManager::TeardownCwb(uint32_t display_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto &r : rings_) {
    if (r.active && r.display_id == display_id) {
      for (auto &s : r.slots) s.active = false;
      break;
    }
  }
  (void)yas_sdm_cwb_teardown(display_id);
}

int32_t YasCwbManager::GetWbAttachedWithDisplay(uint32_t display_id) const {
  return yas_sdm_cwb_get_wb_attached(display_id);
}

sdm::DisplayError YasCwbManager::SetSecureCameraMode(bool enabled, uint32_t display_id) {
  yas_sdm_cwb_set_secure_camera(display_id, enabled ? 1u : 0u);
  return sdm::kErrorNone;
}

}  // namespace yasvara_sdm
