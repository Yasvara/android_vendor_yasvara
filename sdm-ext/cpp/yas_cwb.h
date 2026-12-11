// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <private/extension_interface.h>
#include <stdint.h>

#include <memory>
#include <mutex>
#include <vector>

#include "yasvara_sdm_rs.h"

namespace yasvara_sdm {

// 100% open-source `#![no_std]` Rust-backed replacement for Qualcomm `sdm::CwbManagerImpl`.
// Uses fixed-size 8x4 ring buffers (zero heap allocation on enqueue/dequeue) and delegates
// WB connector priority arbitration & queue state to `sdm-ext/rust/src/cwb.rs`.
class YasCwbManager final : public sdm::CwbManagerInterface {
 public:
  YasCwbManager(sdm::CwbCallback *callback, const std::vector<sdm::HWResourceInfo> &hw_res_info);
  ~YasCwbManager() override;

  sdm::DisplayError CaptureCwb(uint32_t display_id, sdm::CwbClient client,
                               const sdm::LayerBuffer &output_buffer,
                               const sdm::CwbConfig &cwb_config,
                               sdm::CwbCallback *callback) override;
  bool HasPendingCwbRequest(uint32_t display_id) override;

  // Extended lifecycle helpers matching CwbManagerImpl semantics
  sdm::DisplayError RegisterDisplay(uint32_t display_id, sdm::SDMDisplayType type);
  sdm::DisplayError UnRegisterDisplay(uint32_t display_id);
  void TeardownCwb(uint32_t display_id) override;
  int32_t GetWbAttachedWithDisplay(uint32_t display_id) const;
  sdm::DisplayError SetSecureCameraMode(bool enabled, uint32_t display_id);

 private:
  static constexpr size_t kMaxDisplays = 8;
  static constexpr size_t kQueueCap = 4;

  struct PendingPayload {
    uint64_t req_id = 0;
    sdm::LayerBuffer buffer = {};
    sdm::CwbConfig config = {};
    sdm::CwbCallback *cb = nullptr;
    bool active = false;
  };

  struct DisplayRing {
    uint32_t display_id = 0;
    bool active = false;
    PendingPayload slots[kQueueCap] = {};
  };

  DisplayRing *FindOrAllocRingLocked(uint32_t display_id);

  mutable std::mutex mutex_;
  sdm::CwbCallback *default_cb_ = nullptr;
  uint64_t next_req_id_ = 1;
  DisplayRing rings_[kMaxDisplays] = {};
};

}  // namespace yasvara_sdm
