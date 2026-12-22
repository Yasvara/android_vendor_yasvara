// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "gc_algo.h"

#include <algorithm>
#include <cstddef>
#include <type_traits>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#define __CLASS__ "GcAlgo"

namespace sdm {

std::vector<uint32_t> GcAlgo::supported_versions_;

GcAlgo::GcAlgo() {
  DLOGI("%s::%s: GcAlgo allocated", __CLASS__, __FUNCTION__);
}

GcAlgo::~GcAlgo() {
  DLOGI("%s::%s: GcAlgo de-allocated", __CLASS__, __FUNCTION__);
}

bool GcAlgo::IsVersionSupported(uint32_t version) const {
  return version == PPFeatureVersion::kSDEPgcV17 ||
         version == PPFeatureVersion::kSDEPgcV2;
}

DisplayError GcAlgo::Init(uint32_t version) {
  if (!IsVersionSupported(version)) return kErrorParameters;
  version_ = version;
  initialized_ = true;
  DLOGI("%s::%s: GcAlgo initialized for version:%d", __CLASS__, __FUNCTION__, version);
  return kErrorNone;
}

DisplayError GcAlgo::SetProp(ColorMgrAlgoPropPayload *payload) {
  if (!payload || !initialized_) {
    DLOGE("%s::%s: Failed to GetPayload()", __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }
  return kErrorNone;
}

DisplayError GcAlgo::GetProp(ColorMgrAlgoPropPayload *payload) {
  if (!payload || !initialized_) {
    DLOGE("%s::%s: Failed to GetPayload()", __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }
  return kErrorNone;
}

DisplayError GcAlgo::ConvertGcCoeff(const lut1d_info *in_lut, SDEPgcLUTData *out_lut) {
  if (!in_lut || !out_lut) return kErrorParameters;

  if (!IsValidLutBitWidth(in_lut->bit_width)) {
    DLOGE("%s::%s: Invalid GC 1dlut bit_width:%d", __CLASS__, __FUNCTION__, in_lut->bit_width);
    return kErrorParameters;
  }

  if (in_lut->num_entries == 0 || in_lut->num_entries > LUT1D_ENTRIES_SIZE) {
    DLOGE("%s::%s: GC Entries size %d exceeds input buffer size %d",
          __CLASS__, __FUNCTION__, in_lut->num_entries, LUT1D_ENTRIES_SIZE);
    return kErrorParameters;
  }

  if (!out_lut->c0_data || !out_lut->c1_data || !out_lut->c2_data) return kErrorParameters;

  const uint32_t max_out = std::min<uint32_t>(
      out_lut->len > 0 ? out_lut->len : static_cast<uint32_t>(SDEPgcLUTData::kPgcLUTEntries),
      static_cast<uint32_t>(SDEPgcLUTData::kPgcV2LUTEntries));
  const uint32_t count = std::min(in_lut->num_entries, max_out);

#if defined(__aarch64__)
  using EntryType = std::remove_cv_t<std::remove_reference_t<decltype(in_lut->entries[0])>>;
  const uint32_t max_val = (1U << in_lut->bit_width) - 1U;
  const uint32x4_t max_vec = vdupq_n_u32(max_val);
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
      const uint32x4x3_t rgb =
          vld3q_u32(reinterpret_cast<const uint32_t *>(&in_lut->entries[i]));
      vst1q_u32(out_lut->c0_data + i, vminq_u32(rgb.val[0], max_vec));
      vst1q_u32(out_lut->c1_data + i, vminq_u32(rgb.val[1], max_vec));
      vst1q_u32(out_lut->c2_data + i, vminq_u32(rgb.val[2], max_vec));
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
      vst1q_u32(out_lut->c0_data + i, vminq_u32(raw_r, max_vec));
      vst1q_u32(out_lut->c1_data + i, vminq_u32(raw_g, max_vec));
      vst1q_u32(out_lut->c2_data + i, vminq_u32(raw_b, max_vec));
    }
  }

  for (; i < count; ++i) {
    out_lut->c0_data[i] = ClampChannelToWidth(in_lut->entries[i].r, in_lut->bit_width);
    out_lut->c1_data[i] = ClampChannelToWidth(in_lut->entries[i].g, in_lut->bit_width);
    out_lut->c2_data[i] = ClampChannelToWidth(in_lut->entries[i].b, in_lut->bit_width);
  }
#else
  for (uint32_t i = 0; i < count; ++i) {
    out_lut->c0_data[i] = ClampChannelToWidth(in_lut->entries[i].r, in_lut->bit_width);
    out_lut->c1_data[i] = ClampChannelToWidth(in_lut->entries[i].g, in_lut->bit_width);
    out_lut->c2_data[i] = ClampChannelToWidth(in_lut->entries[i].b, in_lut->bit_width);
  }
#endif

  out_lut->len = count;
  out_lut->flags = in_lut->flags;
  return kErrorNone;
}

DisplayError GcAlgo::Execute(AlgoDataPayload *payload) {
  if (!payload || !initialized_) {
    DLOGE("%s::%s: Failed to GetPayload()", __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }

  if (!ValidatePointerAndSize(payload->in_data, payload->in_size, sizeof(lut1d_info)) ||
      !ValidatePointerAndSize(payload->out_data, payload->out_size, sizeof(SDEPgcLUTData))) {
    return kErrorParameters;
  }

  return ConvertGcCoeff(static_cast<const lut1d_info *>(payload->in_data),
                        static_cast<SDEPgcLUTData *>(payload->out_data));
}

}  // namespace sdm
