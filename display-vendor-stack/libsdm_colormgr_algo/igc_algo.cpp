// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "igc_algo.h"

#include <algorithm>
#include <cstddef>
#include <type_traits>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#define __CLASS__ "IgcAlgo"

namespace sdm {

std::vector<uint32_t> IgcAlgo::supported_versions_;

IgcAlgo::IgcAlgo() {
  DLOGI("%s::%s: IgcAlgo allocated", __CLASS__, __FUNCTION__);
}

IgcAlgo::~IgcAlgo() {
  DLOGI("%s::%s: IgcAlgo de-allocated", __CLASS__, __FUNCTION__);
}

bool IgcAlgo::IsVersionSupported(uint32_t version) const {
  return version == PPFeatureVersion::kSDEIgcV30 ||
         version == PPFeatureVersion::kSDEIgcV40 ||
         version == PPFeatureVersion::kSDEIgcV50;
}

DisplayError IgcAlgo::Init(uint32_t version) {
  if (!IsVersionSupported(version)) return kErrorParameters;
  version_ = version;
  initialized_ = true;
  DLOGI("%s::%s: IgcAlgo initialized for version:%d", __CLASS__, __FUNCTION__, version);
  return kErrorNone;
}

DisplayError IgcAlgo::SetProp(ColorMgrAlgoPropPayload *payload) {
  if (!payload || !initialized_) {
    DLOGE("%s::%s: Failed to GetPayload()", __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }
  return kErrorNone;
}

DisplayError IgcAlgo::GetProp(ColorMgrAlgoPropPayload *payload) {
  if (!payload || !initialized_) {
    DLOGE("%s::%s: Failed to GetPayload()", __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }
  return kErrorNone;
}

DisplayError IgcAlgo::ProcessIgcV3(const lut1d_info *in_lut, SDEIgcV30LUTData *out_lut) {
  if (!in_lut || !out_lut) return kErrorParameters;

  if (!IsValidLutBitWidth(in_lut->bit_width)) {
    DLOGE("%s::%s: Invalid IGC 1dlut bit_width:%d", __CLASS__, __FUNCTION__, in_lut->bit_width);
    return kErrorParameters;
  }

  if (in_lut->num_entries == 0 || in_lut->num_entries > LUT1D_ENTRIES_SIZE) {
    DLOGE("%s::%s: Invalid IGC 1dlut entries in:%d, expected:%d",
          __CLASS__, __FUNCTION__, in_lut->num_entries, LUT1D_ENTRIES_SIZE);
    return kErrorParameters;
  }

  auto *c0_c1 = reinterpret_cast<uint32_t *>(out_lut->c0_c1_data);
  auto *c2 = reinterpret_cast<uint32_t *>(out_lut->c2_data);
  if (!c0_c1 || !c2) return kErrorParameters;

  const uint32_t count = std::min<uint32_t>(in_lut->num_entries, LUT1D_ENTRIES_SIZE);

#if defined(__aarch64__)
  using EntryType = std::remove_cv_t<std::remove_reference_t<decltype(in_lut->entries[0])>>;
  const uint32_t max_val = (1U << in_lut->bit_width) - 1U;
  const uint32x4_t vmax = vdupq_n_u32(max_val);
  uint32_t i = 0;

  if constexpr (sizeof(EntryType) == 12U &&
                std::is_standard_layout_v<EntryType> &&
                std::is_same_v<decltype(EntryType::r), uint32_t> &&
                std::is_same_v<decltype(EntryType::g), uint32_t> &&
                std::is_same_v<decltype(EntryType::b), uint32_t> &&
                offsetof(EntryType, r) == 0U &&
                offsetof(EntryType, g) == 4U &&
                offsetof(EntryType, b) == 8U) {
    for (; i + 4U <= count; i += 4U) {
      const auto *src = reinterpret_cast<const uint32_t *>(&in_lut->entries[i]);
      const uint32x4x3_t rgb = vld3q_u32(src);
      const uint32x4_t r = vminq_u32(rgb.val[0], vmax);
      const uint32x4_t g = vminq_u32(rgb.val[1], vmax);
      const uint32x4_t b = vminq_u32(rgb.val[2], vmax);
      const uint32x4_t rg = vorrq_u32(vshlq_n_u32(g, 16), r);
      vst1q_u32(&c0_c1[i], rg);
      vst1q_u32(&c2[i], b);
    }
  } else {
    for (; i + 4U <= count; i += 4U) {
      const uint32x4_t raw_r = {
          static_cast<uint32_t>(in_lut->entries[i + 0U].r),
          static_cast<uint32_t>(in_lut->entries[i + 1U].r),
          static_cast<uint32_t>(in_lut->entries[i + 2U].r),
          static_cast<uint32_t>(in_lut->entries[i + 3U].r),
      };
      const uint32x4_t raw_g = {
          static_cast<uint32_t>(in_lut->entries[i + 0U].g),
          static_cast<uint32_t>(in_lut->entries[i + 1U].g),
          static_cast<uint32_t>(in_lut->entries[i + 2U].g),
          static_cast<uint32_t>(in_lut->entries[i + 3U].g),
      };
      const uint32x4_t raw_b = {
          static_cast<uint32_t>(in_lut->entries[i + 0U].b),
          static_cast<uint32_t>(in_lut->entries[i + 1U].b),
          static_cast<uint32_t>(in_lut->entries[i + 2U].b),
          static_cast<uint32_t>(in_lut->entries[i + 3U].b),
      };
      const uint32x4_t r = vminq_u32(raw_r, vmax);
      const uint32x4_t g = vminq_u32(raw_g, vmax);
      const uint32x4_t b = vminq_u32(raw_b, vmax);
      const uint32x4_t rg = vorrq_u32(vshlq_n_u32(g, 16), r);
      vst1q_u32(&c0_c1[i], rg);
      vst1q_u32(&c2[i], b);
    }
  }

  for (; i < count; ++i) {
    const uint32_t r = ClampChannelToWidth(in_lut->entries[i].r, in_lut->bit_width);
    const uint32_t g = ClampChannelToWidth(in_lut->entries[i].g, in_lut->bit_width);
    const uint32_t b = ClampChannelToWidth(in_lut->entries[i].b, in_lut->bit_width);
    c0_c1[i] = (g << 16) | r;
    c2[i] = b;
  }
#else
  for (uint32_t i = 0; i < count; ++i) {
    const uint32_t r = ClampChannelToWidth(in_lut->entries[i].r, in_lut->bit_width);
    const uint32_t g = ClampChannelToWidth(in_lut->entries[i].g, in_lut->bit_width);
    const uint32_t b = ClampChannelToWidth(in_lut->entries[i].b, in_lut->bit_width);
    c0_c1[i] = (g << 16) | r;
    c2[i] = b;
  }
#endif

  if (count < static_cast<uint32_t>(SDEIgcV30LUTData::kMaxIgcLUTEntries)) {
    const uint32_t last = count - 1U;
    c0_c1[count] = c0_c1[last];
    c2[count] = c2[last];
    out_lut->len = count + 1U;
  } else {
    out_lut->len = count;
  }

  out_lut->table_fmt = 0;
  out_lut->strength = in_lut->strength;
  out_lut->flags = in_lut->flags;
  return kErrorNone;
}

DisplayError IgcAlgo::Execute(AlgoDataPayload *payload) {
  if (!payload || !initialized_) {
    DLOGE("%s::%s: Failed to GetPayload()", __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }

  if (!ValidatePointerAndSize(payload->in_data, payload->in_size, sizeof(lut1d_info)) ||
      !ValidatePointerAndSize(payload->out_data, payload->out_size, sizeof(SDEIgcV30LUTData))) {
    return kErrorParameters;
  }

  return ProcessIgcV3(static_cast<const lut1d_info *>(payload->in_data),
                      static_cast<SDEIgcV30LUTData *>(payload->out_data));
}

}  // namespace sdm
