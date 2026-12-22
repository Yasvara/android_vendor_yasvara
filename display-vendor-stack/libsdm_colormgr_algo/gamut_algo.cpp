// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "gamut_algo.h"

#include <algorithm>
#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#define __CLASS__ "GamutAlgo"

namespace sdm {

namespace {

constexpr uint32_t kGamutFineEntries = 17U * 17U * 17U;
constexpr uint32_t kGamutCoarse13Entries = 13U * 13U * 13U;
constexpr uint32_t kGamutCoarse5Entries = 5U * 5U * 5U;
constexpr uint32_t kGamutFineDim = 17U;
constexpr uint32_t kGamutCoarse13Dim = 13U;
constexpr uint32_t kGamutCoarse5Dim = 5U;
constexpr uint32_t kMaxChannelVal12Bit = (1U << 12) - 1U;
constexpr double kMaxScaleOffset = 65535.0;
constexpr double kScaleFixedShift = 4096.0;

inline void ZeroU32Buffer(uint32_t *dst, uint32_t count) {
#if defined(__aarch64__)
  const uint32x4_t zero = vdupq_n_u32(0U);
  uint32_t i = 0;
  for (; i + 16U <= count; i += 16U) {
    vst1q_u32(dst + i, zero);
    vst1q_u32(dst + i + 4U, zero);
    vst1q_u32(dst + i + 8U, zero);
    vst1q_u32(dst + i + 12U, zero);
  }
  for (; i + 4U <= count; i += 4U) {
    vst1q_u32(dst + i, zero);
  }
  for (; i < count; ++i) {
    dst[i] = 0U;
  }
#else
  std::memset(dst, 0, static_cast<size_t>(count) * sizeof(uint32_t));
#endif
}

}  // namespace

std::vector<uint32_t> GamutAlgo::supported_versions_;

GamutAlgo::GamutAlgo() {
  DLOGI("%s::%s: GamutAlgo allocated", __CLASS__, __FUNCTION__);
}

GamutAlgo::~GamutAlgo() {
  DLOGI("%s::%s: GamutAlgo de-allocated", __CLASS__, __FUNCTION__);
}

bool GamutAlgo::IsVersionSupported(uint32_t version) const {
  return version == PPFeatureVersion::kSDEGamutV17 ||
         version == PPFeatureVersion::kSDEGamutV4;
}

DisplayError GamutAlgo::Init(uint32_t version) {
  if (!IsVersionSupported(version)) {
    DLOGE("%s::%s: Invalid version, not able to get the Gamut hw constraints",
          __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }

  version_ = version;
  max_c_entries_ = SDEGamutCfg::kGamutTableSize;
  initialized_ = true;

  DLOGI("%s::%s: GamutAlgo initialized for version:%d", __CLASS__, __FUNCTION__, version);
  return kErrorNone;
}

DisplayError GamutAlgo::SetProp(ColorMgrAlgoPropPayload *payload) {
  if (!payload || !initialized_) {
    DLOGE("%s::%s: Failed to GetPayload()", __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }
  return kErrorNone;
}

DisplayError GamutAlgo::GetProp(ColorMgrAlgoPropPayload *payload) {
  if (!payload || !initialized_) {
    DLOGE("%s::%s: Failed to GetPayload()", __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }
  return kErrorNone;
}

DisplayError GamutAlgo::ConvertGamutHelper(const lut3d_info *in_lut, SDEGamutCfg *out_cfg) {
  if (!in_lut || !out_cfg) return kErrorParameters;

  uint32_t dim = 0;
  uint32_t mode = 0;
  uint32_t expected_entries = 0;
  uint32_t max_tbl_sz = 0;

  switch (in_lut->num_entries) {
    case kGamutFineEntries:
      dim = kGamutFineDim;
      mode = SDEGamutCfgWrapper::GAMUT_FINE_MODE;
      expected_entries = kGamutFineEntries;
      max_tbl_sz = SDEGamutCfg::kGamutTableSize;
      break;
    case kGamutCoarse13Entries:
      dim = kGamutCoarse13Dim;
      mode = SDEGamutCfgWrapper::GAMUT_COARSE_MODE_13;
      expected_entries = kGamutCoarse13Entries;
      max_tbl_sz = SDEGamutCfg::kGamutTableCoarse13Size;
      break;
    case kGamutCoarse5Entries:
      dim = kGamutCoarse5Dim;
      mode = SDEGamutCfgWrapper::GAMUT_COARSE_MODE;
      expected_entries = kGamutCoarse5Entries;
      max_tbl_sz = SDEGamutCfg::kGamutTableCoarseSize;
      break;
    default:
      DLOGE("%s::%s: Invalid LUT dimension, num entries=%d",
            __CLASS__, __FUNCTION__, in_lut->num_entries);
      return kErrorParameters;
  }

  if (expected_entries > LUT3D_ENTRIES_SIZE) return kErrorParameters;

  for (int bank = 0; bank < SDEGamutCfg::kGamutTableNum; ++bank) {
    if (!out_cfg->c0_data[bank] || !out_cfg->c1_c2_data[bank]) return kErrorParameters;
    ZeroU32Buffer(out_cfg->c0_data[bank], max_tbl_sz);
    ZeroU32Buffer(out_cfg->c1_c2_data[bank], max_tbl_sz);
    out_cfg->tbl_size[bank] = max_tbl_sz;
  }

  out_cfg->mode = mode;
  out_cfg->map_en = (in_lut->uniform == 0U) ? 1U : 0U;

  if (out_cfg->map_en) {
    for (int ch = 0; ch < SDEGamutCfg::kGamutScaleoffTableNum; ++ch) {
      if (!out_cfg->scale_off_data[ch]) return kErrorParameters;
      ZeroU32Buffer(out_cfg->scale_off_data[ch], SDEGamutCfg::kGamutScaleoffSize);
      out_cfg->tbl_scale_off_sz[ch] = SDEGamutCfg::kGamutScaleoffSize;
    }

    const uint32_t segments = std::min<uint32_t>(dim - 1U, SDEGamutCfg::kGamutScaleoffSize);
    for (uint32_t i = 0; i < segments; ++i) {
      const uint32_t idx0 = i;
      const uint32_t idx1 = i + 1U;
      if (idx1 >= expected_entries) return kErrorParameters;

      const uint32_t in0[3] = {in_lut->entries[idx0 * dim * dim].in.r,
                               in_lut->entries[idx0 * dim].in.g,
                               in_lut->entries[idx0].in.b};
      const uint32_t in1[3] = {in_lut->entries[idx1 * dim * dim].in.r,
                               in_lut->entries[idx1 * dim].in.g,
                               in_lut->entries[idx1].in.b};

      for (int ch = 0; ch < SDEGamutCfg::kGamutScaleoffTableNum; ++ch) {
        const double delta = static_cast<double>(in1[ch]) - static_cast<double>(in0[ch]);
        if (!IsFinitePositive(delta)) {
          DLOGE("%s::%s: Scale between channel values is 0, index=%d",
                __CLASS__, __FUNCTION__, i);
          return kErrorParameters;
        }
        const double scale = (static_cast<double>(kMaxChannelVal12Bit) / delta) * kScaleFixedShift;
        const double offset = -static_cast<double>(in0[ch]) * (scale / kScaleFixedShift);
        if (!std::isfinite(scale) || !std::isfinite(offset) ||
            scale > kMaxScaleOffset || std::fabs(offset) > kMaxScaleOffset) {
          DLOGE("%s::%s: Scale or offset too large, index=%d", __CLASS__, __FUNCTION__, i);
          return kErrorParameters;
        }
        const uint32_t q_scale = ClampToU32(scale, 0xFFFFU);
        const uint32_t q_off = ClampToU32(std::max(0.0, offset), 0xFFFFU);
        out_cfg->scale_off_data[ch][i] = (q_off << 16) | q_scale;
      }
    }
  }

#if defined(__aarch64__)
  static_assert(SDEGamutCfg::kGamutTableNum == 4, "NEON path requires 4 gamut banks");
  uint32_t * __restrict c0_b0 = out_cfg->c0_data[0];
  uint32_t * __restrict c0_b1 = out_cfg->c0_data[1];
  uint32_t * __restrict c0_b2 = out_cfg->c0_data[2];
  uint32_t * __restrict c0_b3 = out_cfg->c0_data[3];
  uint32_t * __restrict c12_b0 = out_cfg->c1_c2_data[0];
  uint32_t * __restrict c12_b1 = out_cfg->c1_c2_data[1];
  uint32_t * __restrict c12_b2 = out_cfg->c1_c2_data[2];
  uint32_t * __restrict c12_b3 = out_cfg->c1_c2_data[3];

  const uint32x4_t v_max = vdupq_n_u32(kMaxChannelVal12Bit);
  const uint32_t max_full_groups = std::min(expected_entries >> 2, max_tbl_sz);

  uint32_t dst = 0;
  for (; dst < max_full_groups; ++dst) {
    const uint32_t base = dst << 2;
    const rgb &o0 = in_lut->entries[base].out;
    const rgb &o1 = in_lut->entries[base + 1U].out;
    const rgb &o2 = in_lut->entries[base + 2U].out;
    const rgb &o3 = in_lut->entries[base + 3U].out;

    const uint32_t r_tmp[4] = {o0.r, o1.r, o2.r, o3.r};
    const uint32_t g_tmp[4] = {o0.g, o1.g, o2.g, o3.g};
    const uint32_t b_tmp[4] = {o0.b, o1.b, o2.b, o3.b};

    const uint32x4_t vr = vminq_u32(vld1q_u32(r_tmp), v_max);
    const uint32x4_t vg = vminq_u32(vld1q_u32(g_tmp), v_max);
    const uint32x4_t vb = vminq_u32(vld1q_u32(b_tmp), v_max);
    const uint32x4_t vpacked = vorrq_u32(vshlq_n_u32(vb, 16), vg);

    c0_b0[dst] = vgetq_lane_u32(vr, 0);
    c0_b1[dst] = vgetq_lane_u32(vr, 1);
    c0_b2[dst] = vgetq_lane_u32(vr, 2);
    c0_b3[dst] = vgetq_lane_u32(vr, 3);

    c12_b0[dst] = vgetq_lane_u32(vpacked, 0);
    c12_b1[dst] = vgetq_lane_u32(vpacked, 1);
    c12_b2[dst] = vgetq_lane_u32(vpacked, 2);
    c12_b3[dst] = vgetq_lane_u32(vpacked, 3);
  }

  const uint32_t tail_start = max_full_groups << 2;
  if (dst < max_tbl_sz) {
    for (uint32_t i = tail_start; i < expected_entries; ++i) {
      const uint32_t bank = i & 0x3U;
      const rgb &out = in_lut->entries[i].out;
      const uint32_t c0 = std::min(out.r, kMaxChannelVal12Bit);
      const uint32_t c1 = std::min(out.g, kMaxChannelVal12Bit);
      const uint32_t c2 = std::min(out.b, kMaxChannelVal12Bit);
      out_cfg->c0_data[bank][dst] = c0;
      out_cfg->c1_c2_data[bank][dst] = (c2 << 16) | c1;
    }
  }
#else
  uint32_t bank_idx[SDEGamutCfg::kGamutTableNum] = {0, 0, 0, 0};
  for (uint32_t i = 0; i < expected_entries; ++i) {
    const uint32_t bank = i & 0x3U;
    const uint32_t dst = bank_idx[bank];
    if (dst >= max_tbl_sz) break;
    const rgb &out = in_lut->entries[i].out;
    const uint32_t c0 = std::min(out.r, kMaxChannelVal12Bit);
    const uint32_t c1 = std::min(out.g, kMaxChannelVal12Bit);
    const uint32_t c2 = std::min(out.b, kMaxChannelVal12Bit);
    out_cfg->c0_data[bank][dst] = c0;
    out_cfg->c1_c2_data[bank][dst] = (c2 << 16) | c1;
    bank_idx[bank]++;
  }
#endif

  return kErrorNone;
}

DisplayError GamutAlgo::Execute(AlgoDataPayload *payload) {
  if (!payload || !initialized_) {
    DLOGE("%s::%s: Failed to GetPayload()", __CLASS__, __FUNCTION__);
    return kErrorParameters;
  }

  if (!ValidatePointerAndSize(payload->in_data, payload->in_size, sizeof(lut3d_info)) ||
      !ValidatePointerAndSize(payload->out_data, payload->out_size, sizeof(SDEGamutCfg))) {
    return kErrorParameters;
  }

  return ConvertGamutHelper(static_cast<const lut3d_info *>(payload->in_data),
                            static_cast<SDEGamutCfg *>(payload->out_data));
}

}  // namespace sdm
