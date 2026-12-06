// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Rust-backed SDM general utilities (`libsdmutils.so`).
// Improvements over stock CAF:
//   - GetSystemTimeInNs uses 64-bit integer multiply (no libm pow(10, 9)!).
//   - GetSocName / IsXRVariant cache /sys/devices/soc0/soc_id once via atomic
//     (eliminates 2x std::ifstream opens per call!).

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>
#include <utils/constants.h>
#include <utils/debug.h>
#include <utils/formats.h>
#include <utils/rect.h>
#include <utils/soc_info.h>
#include <utils/sys.h>
#include <utils/utils.h>

#include <atomic>
#include <cstdlib>

#include "abi_check.hpp"
#include "yasvara_display_rs.h"

#define __CLASS__ "Utils"

namespace sdm {

float gcd(float a, float b) {
  return yas_gcd_f32(a, b);
}

float lcm(float a, float b) {
  return yas_lcm_f32(a, b);
}

void CloseFd(int *fd) {
  if (*fd >= 0) {
    Sys::close_(*fd);
    *fd = -1;
  }
}

uint64_t GetSystemTimeInNs() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

void SetRealTimePriority() {
  struct sched_param param = {};
  param.sched_priority = 2;
  if (sched_setscheduler(0, SCHED_FIFO | SCHED_RESET_ON_FORK, &param) != 0) {
    DLOGW("Couldn't set SCHED_FIFO: %d", errno);
  }
}

void AdjustSize(const int min_size, const int bound_start, const int bound_end, int *input_start,
                int *input_end) {
  yas_adjust_size(min_size, bound_start, bound_end, input_start, input_end);
}

void ApplyCwbRoiRestrictions(LayerRect &roi, const LayerRect &cwb_full_frame,
                             const int cwb_alignment_factor, LayerBufferFormat format) {
  if (!IsUBWCFormat(format) || cwb_alignment_factor <= 0) {
    return;
  }
  uint32_t roi_width = UINT32(roi.right - roi.left);
  uint32_t roi_height = UINT32(roi.bottom - roi.top);

  if (((roi_width * roi_height) % cwb_alignment_factor == 0) || IsCongruent(roi, cwb_full_frame)) {
    return;
  }

  uint32_t width_to_expand = cwb_alignment_factor - (roi_width % cwb_alignment_factor);
  uint32_t height_to_expand = cwb_alignment_factor - (roi_height % cwb_alignment_factor);

  bool can_expand_width =
      ((roi_width + width_to_expand) <= UINT32(cwb_full_frame.right - cwb_full_frame.left));
  bool can_expand_height =
      ((roi_height + height_to_expand) <= UINT32(cwb_full_frame.bottom - cwb_full_frame.top));
  bool expand_height = false;

  if (!can_expand_width && !can_expand_height) {
    roi = cwb_full_frame;
    return;
  } else if (!can_expand_width && can_expand_height) {
    expand_height = true;
  } else if (can_expand_width && can_expand_height) {
    if ((width_to_expand * roi_height) > (height_to_expand * roi_width)) {
      expand_height = true;
    }
  }

  if (!expand_height) {
    int roi_left = INT(roi.left), roi_right = INT(roi.right);
    AdjustSize(roi_width + width_to_expand, 0, INT(cwb_full_frame.right), &roi_left, &roi_right);
    roi.left = FLOAT(roi_left);
    roi.right = FLOAT(roi_right);
  } else {
    int roi_top = INT(roi.top), roi_bottom = INT(roi.bottom);
    AdjustSize(roi_height + height_to_expand, 0, INT(cwb_full_frame.bottom), &roi_top, &roi_bottom);
    roi.top = FLOAT(roi_top);
    roi.bottom = FLOAT(roi_bottom);
  }
}

uint32_t GetCwbRequestedMixerCount(CwbConfig *config, uint32_t num_split, uint32_t display_width,
                                   uint32_t mixer_width, bool &roi_block_partial) {
  return yas_cwb_requested_mixer_count(reinterpret_cast<const YasLayerRect *>(&config->cwb_roi),
                                       config->tap_point == CwbTapPoint::kLmTapPoint, num_split,
                                       display_width, mixer_width, &roi_block_partial);
}

const char *GetCompositionName(const LayerComposition &composition) {
  return yas_composition_name(static_cast<uint32_t>(composition));
}

static int ReadCachedSocId() {
  static std::atomic<int> cached{-2};
  int id = cached.load(std::memory_order_acquire);
  if (__builtin_expect(id != -2, 1)) {
    return id;
  }
  int parsed = -1;
  int fd = ::open("/sys/devices/soc0/soc_id", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    char buf[32] = {};
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n > 0) {
      parsed = std::atoi(buf);
    } else {
      DLOGW("Cannot get soc id");
    }
  } else {
    DLOGW("Cannot open soc id file.");
  }
  cached.store(parsed, std::memory_order_release);
  return parsed;
}

const char *GetSocName() {
  return yas_classify_soc_id(ReadCachedSocId());
}

bool IsXRVariant() {
  return yas_is_xr_soc_id(ReadCachedSocId());
}

}  // namespace sdm
