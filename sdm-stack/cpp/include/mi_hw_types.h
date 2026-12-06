// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>

struct MiDisplayConfigVariableInfo {
  uint32_t ddic_mode = 0;
  uint32_t timing_fps = 0;
  uint32_t sf_fps = 0;
  uint32_t ddic_min_fps = 0;
  uint32_t reserved = 0;
  uint32_t ddic_mode_mask = 0;
};

static_assert(sizeof(MiDisplayConfigVariableInfo) == 0x18,
              "MiDisplayConfigVariableInfo sizeof mismatch");

union MiLayerFlags {
  struct {
    uint32_t gxzw_anim : 1;
    uint32_t color_fade : 1;
    uint32_t reserved : 30;
  };
  uint32_t flags = 0;
};

static_assert(sizeof(MiLayerFlags) == 4, "MiLayerFlags sizeof mismatch");

struct MiEmvPayload {
  uint32_t enable = 0;
  int32_t data[1644] = {};
  uint32_t len = 0;
};

static_assert(sizeof(MiEmvPayload) == 4 + 1644 * 4 + 4, "MiEmvPayload sizeof mismatch");

struct MiDispEventReq {
  uint32_t disp_id = 0;
  uint32_t flags = 0;
  uint32_t type = 0;
};

static_assert(sizeof(MiDispEventReq) == 0x0c, "MiDispEventReq sizeof mismatch");

constexpr uint32_t kMiDispEventFp = 0x0d;
constexpr uint32_t kMiDispEventLocalHbmValue = 0x0e;
constexpr unsigned long kMiDispIoctlRegEvent = 0x400c4407UL;
constexpr unsigned long kMiDispIoctlUnregEvent = 0x400c4408UL;
