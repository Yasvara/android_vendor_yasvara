// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "display_qos.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <new>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

unsigned int QOSImpl::kMaxPipes = 16;
unsigned int QOSImpl::kMaxPipesPerLayer = 4;

namespace {
constexpr float kDefaultClkFudge = 1.05f;
constexpr float kDefaultIbFudge = 1.25f;
constexpr float kBytesPerPixelRgba = 4.0f;
constexpr float kBytesPerPixelYuv10 = 2.0f;
constexpr float kBytesPerPixelNv12 = 1.5f;
constexpr float kBytesPerPixelFp16 = 8.0f;

float FormatBpp(PipeFormat fmt) {
  switch (fmt) {
    case kPipeFormatFP16: return kBytesPerPixelFp16;
    case kPipeFormatRGBA8888: return kBytesPerPixelRgba;
    case kPipeFormatP010:
    case kPipeFormatTP10: return kBytesPerPixelYuv10;
    case kPipeFormatNV12:
    case kPipeFormatYUV420Planar: return kBytesPerPixelNv12;
    default: return kBytesPerPixelRgba;
  }
}

float SafeDiv(float num, float den, float fallback = 0.0f) {
  return (std::isfinite(den) && den > 0.0f) ? (num / den) : fallback;
}

float CalcPipeBwScalar(QOSImpl *self, const PipeConfig &pipe, float fps, float limit) {
  if (pipe.src_w <= 0.0f || pipe.src_h <= 0.0f) return 0.0f;
  const float bpp = FormatBpp(pipe.src_format);
  const float raw_mbps = (pipe.src_w * pipe.src_h * bpp * fps) / 1.0e6f;
  const float bw = raw_mbps * self->GetHorizontalRate(pipe.src_format, pipe.is_compressed);
  return std::min(bw, limit);
}

#if defined(__aarch64__)
float32x4_t CalcPipeBwBatch4Neon(QOSImpl *self, const PipeConfig *pipes,
                                 float32x4_t v_fps, float32x4_t v_limit) {
  alignas(16) const float w[4] = {pipes[0].src_w, pipes[1].src_w,
                                  pipes[2].src_w, pipes[3].src_w};
  alignas(16) const float h[4] = {pipes[0].src_h, pipes[1].src_h,
                                  pipes[2].src_h, pipes[3].src_h};
  alignas(16) const float bpp[4] = {
      FormatBpp(pipes[0].src_format), FormatBpp(pipes[1].src_format),
      FormatBpp(pipes[2].src_format), FormatBpp(pipes[3].src_format)};
  alignas(16) const float hrate[4] = {
      self->GetHorizontalRate(pipes[0].src_format, pipes[0].is_compressed),
      self->GetHorizontalRate(pipes[1].src_format, pipes[1].is_compressed),
      self->GetHorizontalRate(pipes[2].src_format, pipes[2].is_compressed),
      self->GetHorizontalRate(pipes[3].src_format, pipes[3].is_compressed)};

  const float32x4_t v_zero = vdupq_n_f32(0.0f);
  const float32x4_t v_1e6 = vdupq_n_f32(1.0e6f);
  const float32x4_t v_w = vld1q_f32(w);
  const float32x4_t v_h = vld1q_f32(h);
  const float32x4_t v_bpp = vld1q_f32(bpp);
  const float32x4_t v_hrate = vld1q_f32(hrate);

  const uint32x4_t v_invalid = vorrq_u32(vcleq_f32(v_w, v_zero), vcleq_f32(v_h, v_zero));
  const uint32x4_t v_valid = vmvnq_u32(v_invalid);

  const float32x4_t v_raw = vmulq_f32(vmulq_f32(vmulq_f32(v_w, v_h), v_bpp), v_fps);
  const float32x4_t v_bw = vmulq_f32(vdivq_f32(v_raw, v_1e6), v_hrate);
  const float32x4_t v_clamped = vminnmq_f32(v_bw, v_limit);
  return vbslq_f32(v_valid, v_clamped, v_zero);
}
#endif

float AggregatePipeBwByType(QOSImpl *self, const PipeConfig *pipes, uint32_t count,
                            int expected_type, float fps, float limit) {
  float total = 0.0f;
  uint32_t i = 0;
#if defined(__aarch64__)
  const float32x4_t v_zero = vdupq_n_f32(0.0f);
  const float32x4_t v_fps = vdupq_n_f32(fps);
  const float32x4_t v_limit = vdupq_n_f32(limit);
  const int32x4_t v_expected = vdupq_n_s32(expected_type);
  float32x4_t v_acc = vdupq_n_f32(0.0f);

  for (; i + 4 <= count; i += 4) {
    alignas(16) const int32_t types[4] = {pipes[i].pipe_type, pipes[i + 1].pipe_type,
                                          pipes[i + 2].pipe_type, pipes[i + 3].pipe_type};
    const uint32x4_t v_mask = vceqq_s32(vld1q_s32(types), v_expected);
    const float32x4_t v_bw = CalcPipeBwBatch4Neon(self, &pipes[i], v_fps, v_limit);
    v_acc = vaddq_f32(v_acc, vbslq_f32(v_mask, v_bw, v_zero));
  }
  total = vaddvq_f32(v_acc);
#endif
  for (; i < count; ++i) {
    if (pipes[i].pipe_type == expected_type) {
      total += CalcPipeBwScalar(self, pipes[i], fps, limit);
    }
  }
  return total;
}
}  // namespace

int QOSImpl::Init() {
  std::lock_guard<std::mutex> guard(lock_);
  if (initialized_) return 0;
  if (!QOSParserImpl::GetInstance()) return -1;
  parser_intf_.hw_version = hw_cfg_.hw_version;
  (void)QOSParserImpl::Parse(hw_cfg_.hw_version);
  CalcFudgeFactors();
  initialized_ = true;
  return 0;
}

int QOSImpl::Deinit() {
  std::lock_guard<std::mutex> guard(lock_);
  if (!initialized_) return 0;
  pipe_pair_bw_map_.clear();
  QOSParserImpl::DeleteInstance();
  initialized_ = false;
  return 0;
}

int QOSImpl::CalcFudgeFactors() {
  float v = 0.0f;
  clk_fudge_ = (QOSParserImpl::GetParam(&parser_intf_, 9, &v) == 0 && v > 0.0f) ? v : kDefaultClkFudge;
  ib_fudge_ = (QOSParserImpl::GetParam(&parser_intf_, 15, &v) == 0 && v > 0.0f) ? v : kDefaultIbFudge;
  return 0;
}

int QOSImpl::Reconfigure(const HWConfig &cfg) {
  std::lock_guard<std::mutex> guard(lock_);
  hw_cfg_ = cfg;
  parser_intf_.hw_version = cfg.hw_version;
  pipe_pair_bw_map_.clear();
  if (initialized_) {
    (void)QOSParserImpl::Parse(cfg.hw_version);
    CalcFudgeFactors();
  }
  return 0;
}

float QOSImpl::GetFps() {
  return (hw_cfg_.panel.fps > 0.0f) ? hw_cfg_.panel.fps : 60.0f;
}

float QOSImpl::GetPixelClock(const PanelConfig &panel) {
  const float ht = panel.h_total ? static_cast<float>(panel.h_total) : static_cast<float>(panel.width);
  const float vt = panel.v_total ? static_cast<float>(panel.v_total) : static_cast<float>(panel.height);
  const float fps = (panel.fps > 0.0f) ? panel.fps : 60.0f;
  return (ht * vt * fps) / 1.0e6f;
}

float QOSImpl::GetLineTimeSec() {
  const float vt = hw_cfg_.panel.v_total ? static_cast<float>(hw_cfg_.panel.v_total)
                                         : static_cast<float>(hw_cfg_.panel.height);
  return SafeDiv(1.0f, vt * GetFps(), 1.0f / (1080.0f * 60.0f));
}

bool QOSImpl::IsDSCInUse() { return hw_cfg_.panel.dsc_enabled; }
bool QOSImpl::IsVDCInUse() { return hw_cfg_.panel.vdc_enabled; }
bool QOSImpl::IsDualLayerMixer() { return hw_cfg_.panel.lm_count == 2; }
bool QOSImpl::IsQuadLayerMixer() { return hw_cfg_.panel.lm_count >= 4; }
uint32_t QOSImpl::GetLayerMixerCount() { return hw_cfg_.panel.lm_count ? hw_cfg_.panel.lm_count : 1; }
uint32_t QOSImpl::GetLayerMixerWidth() { return hw_cfg_.panel.lm_width; }
bool QOSImpl::IsUbwcBwCalcReqd() { return true; }

bool QOSImpl::IsSupportedForInlineRotation(PipeFormat fmt) {
  return fmt == kPipeFormatNV12 || fmt == kPipeFormatP010 || fmt == kPipeFormatTP10 ||
         fmt == kPipeFormatRGBA8888 || fmt == kPipeFormatFP16;
}

uint32_t QOSImpl::GetTileWidth(PipeFormat fmt) {
  switch (fmt) {
    case kPipeFormatNV12:
    case kPipeFormatP010:
    case kPipeFormatTP10: return 32;
    case kPipeFormatFP16: return 16;
    default: return 32;
  }
}

float QOSImpl::GetHorizontalRate(PipeFormat fmt, bool is_compressed) {
  if (fmt == kPipeFormatTP10 || fmt == kPipeFormatP010) return is_compressed ? 1.25f : 1.0f;
  return is_compressed ? 1.15f : 1.0f;
}

float QOSImpl::GetClockFudgeFactor() { return clk_fudge_; }

float QOSImpl::GetClockFudgeFactorBubble(float src_h, float dst_h) {
  const float scale = SafeDiv(src_h, dst_h, 1.0f);
  return (scale > 1.0f) ? (clk_fudge_ * scale) : clk_fudge_;
}

float QOSImpl::GetPerPipeBWLimit(unsigned int ddr_type) {
  float v = 0.0f;
  if (QOSParserImpl::GetParam(&parser_intf_, 11, &v) == 0 && v > 0.0f) return v;
  return (ddr_type >= 5) ? 5100.0f : 4300.0f;
}

float QOSImpl::GetCameraEfficiencyFactor(unsigned int /*ddr_type*/) {
  float v = 0.0f;
  return (QOSParserImpl::GetParam(&parser_intf_, 61, &v) == 0 && v > 0.0f) ? v : 0.64f;
}

float QOSImpl::GetSbLutDmaPrefillBw() {
  float lut_bytes = 0.0f;
  (void)QOSParserImpl::GetParam(&parser_intf_, 34, &lut_bytes);
  return SafeDiv(lut_bytes * 1.0e-6f, GetLineTimeSec());
}

float QOSImpl::GetBwInlineYPlane(PipeFormat fmt, float width, float height) {
  return (width * height * FormatBpp(fmt) * GetFps()) / 1.0e6f;
}

float QOSImpl::GetInlinePrefillBpp(PipeConfig *pipe) {
  if (!pipe) return 0.0f;
  return FormatBpp(pipe->src_format) * (pipe->flip_horizontal ? 1.2f : 1.0f);
}

bool QOSImpl::IsBottomRectInSerialFetch(PipeConfig *pipe) {
  return pipe && pipe->multirect_mode == 2 && pipe->dst_y > 0;
}

double QOSImpl::GetClockFactor(PipeConfig *pipe) {
  if (!pipe) return 1.0;
  const float scale_h = SafeDiv(pipe->src_h, pipe->dst_h, 1.0f);
  const float scale_w = SafeDiv(pipe->src_w, pipe->dst_w, 1.0f);
  return std::max(1.0, static_cast<double>(std::max(scale_h, scale_w) * clk_fudge_));
}

float QOSImpl::GetPipeBw(PipeConfig *pipe) {
  if (!pipe || pipe->src_w <= 0.0f || pipe->src_h <= 0.0f) return 0.0f;
  const float bpp = FormatBpp(pipe->src_format);
  const float raw_mbps = (pipe->src_w * pipe->src_h * bpp * GetFps()) / 1.0e6f;
  const float limit = GetPerPipeBWLimit(hw_cfg_.ddr_type);
  const float bw = raw_mbps * GetHorizontalRate(pipe->src_format, pipe->is_compressed);
  return std::min(bw, limit);
}

float QOSImpl::GetPrefillBw(PipeConfig *pipe) {
  if (!pipe || pipe->src_w <= 0.0f) return 0.0f;
  return SafeDiv((pipe->src_w * GetInlinePrefillBpp(pipe)) * 1.0e-6f, GetLineTimeSec());
}

float QOSImpl::CalcPipePairBw(PipeConfig *pipe) {
  if (!pipe) return 0.0f;
  return GetPipeBw(pipe) + GetPrefillBw(pipe);
}

int QOSImpl::PopulatePipePairMap(PipeList *list) {
  if (!list || !list->pipes || list->count > kMaxPipes) return -1;
  pipe_pair_bw_map_.clear();
  for (uint32_t i = 0; i < list->count; ++i) {
    pipe_pair_bw_map_[list->pipes[i].group_id] += CalcPipePairBw(&list->pipes[i]);
  }
  return 0;
}

float QOSImpl::GetClockForPipe(PipeConfig *pipe, float line_time_sec) {
  if (!pipe || line_time_sec <= 0.0f) return 0.0f;
  const float eff_w = std::max(pipe->src_w, pipe->dst_w);
  return (SafeDiv(eff_w, line_time_sec) / 1.0e6f) * GetClockFudgeFactorBubble(pipe->src_h, pipe->dst_h);
}

float QOSImpl::GetLayerMixerClock() {
  const float split = static_cast<float>(GetLayerMixerCount());
  return SafeDiv(GetPixelClock(hw_cfg_.panel), split) * clk_fudge_;
}

float QOSImpl::GetDestinationScalerClock() { return GetLayerMixerClock(); }

float QOSImpl::CalculateUbwcClock(double aggregated_read_ab) {
  if (aggregated_read_ab <= 0.0) return 0.0f;
  float core_bus_w = 0.0f;
  float mnoc_ports = 0.0f;
  float ubwc_fudge = 0.0f;
  const double bw_per_clk =
      ((QOSParserImpl::GetParam(&parser_intf_, 34, &core_bus_w) == 0 && core_bus_w > 0.0f) ? core_bus_w : 64.0f) *
      ((QOSParserImpl::GetParam(&parser_intf_, 36, &mnoc_ports) == 0 && mnoc_ports > 0.0f) ? mnoc_ports : 2.0f);
  const double fudge =
      (QOSParserImpl::GetParam(&parser_intf_, 28, &ubwc_fudge) == 0 && ubwc_fudge > 0.0f) ? ubwc_fudge : 1.1;
  return static_cast<float>((aggregated_read_ab * fudge) / std::max(1.0, bw_per_clk));
}

int QOSImpl::GetOverlapBw(PipeList *list, std::vector<float> &overlap_bw) {
  overlap_bw.clear();
  if (!list || !list->pipes || list->count > kMaxPipes) return -1;

  const uint32_t count = list->count;
  const float fps = GetFps();
  const float limit = GetPerPipeBWLimit(hw_cfg_.ddr_type);
  overlap_bw.resize(count);

  uint32_t i = 0;
#if defined(__aarch64__)
  const float32x4_t v_fps = vdupq_n_f32(fps);
  const float32x4_t v_limit = vdupq_n_f32(limit);
  for (; i + 4 <= count; i += 4) {
    vst1q_f32(overlap_bw.data() + i,
              CalcPipeBwBatch4Neon(this, &list->pipes[i], v_fps, v_limit));
  }
#endif
  for (; i < count; ++i) {
    overlap_bw[i] = CalcPipeBwScalar(this, list->pipes[i], fps, limit);
  }
  return 0;
}

int QOSImpl::GetReadAB(PipeList *list, float *ab_mbps, float *aab_nocr_mbps) {
  if (!list || !list->pipes || !ab_mbps || list->count > kMaxPipes) return -1;
  const float total = AggregatePipeBwByType(this, list->pipes, list->count, 0,
                                            GetFps(), GetPerPipeBWLimit(hw_cfg_.ddr_type));
  *ab_mbps = total;
  if (aab_nocr_mbps) *aab_nocr_mbps = total;
  return 0;
}

int QOSImpl::GetWriteAB(PipeList *list, float *ab_mbps, float *aab_nocr_mbps) {
  if (!list || !list->pipes || !ab_mbps || list->count > kMaxPipes) return -1;
  const float total = AggregatePipeBwByType(this, list->pipes, list->count, 1,
                                            GetFps(), GetPerPipeBWLimit(hw_cfg_.ddr_type));
  *ab_mbps = total;
  if (aab_nocr_mbps) *aab_nocr_mbps = total;
  return 0;
}

int QOSImpl::GetCoreAB(PipeList *list, float *ab_mbps, float *aab_nocr_mbps) {
  float rd = 0.0f, wr = 0.0f;
  if (GetReadAB(list, &rd, nullptr) != 0 || GetWriteAB(list, &wr, nullptr) != 0) return -1;
  if (!ab_mbps) return -1;
  *ab_mbps = rd + wr;
  if (aab_nocr_mbps) *aab_nocr_mbps = rd + wr;
  return 0;
}

int QOSImpl::GetDramAB(PipeList *list, float *ab_mbps, float *aab_nocr_mbps) {
  return GetCoreAB(list, ab_mbps, aab_nocr_mbps);
}

int QOSImpl::GetReadIB(PipeList *list, float *ib_mbps) {
  float ab = 0.0f;
  if (!ib_mbps || GetReadAB(list, &ab, nullptr) != 0) return -1;
  *ib_mbps = ab * ib_fudge_;
  return 0;
}

int QOSImpl::GetWriteIB(PipeList *list, float *ib_mbps) {
  float ab = 0.0f;
  if (!ib_mbps || GetWriteAB(list, &ab, nullptr) != 0) return -1;
  *ib_mbps = ab * ib_fudge_;
  return 0;
}

int QOSImpl::GetCoreIB(PipeList *list, float *ib_mbps) {
  float ab = 0.0f;
  if (!ib_mbps || GetCoreAB(list, &ab, nullptr) != 0) return -1;
  *ib_mbps = ab * ib_fudge_;
  return 0;
}

int QOSImpl::GetABFlooredIB(PipeList *list, float *ib_mbps) {
  float ab = 0.0f, ib = 0.0f;
  if (!ib_mbps || GetCoreAB(list, &ab, nullptr) != 0 || GetCoreIB(list, &ib) != 0) return -1;
  *ib_mbps = std::max(ab, ib);
  return 0;
}

int QOSImpl::GetDRAMIB(QOSDevice *dev, PipeList *list, float *ib_mbps) {
  (void)dev;
  return GetABFlooredIB(list, ib_mbps);
}

int QOSImpl::GetLLCCIB(QOSDevice *dev, PipeList *list, float *ib_mbps) {
  (void)dev;
  return GetABFlooredIB(list, ib_mbps);
}

int QOSImpl::GetAB(QOSDevice *dev, PipeList *list, unsigned int /*bus_type*/, ABVotingInfo *info) {
  if (!dev || !list || !info) return -1;
  std::lock_guard<std::mutex> guard(dev->impl.lock_);
  if (dev->impl.GetReadAB(list, &info->read_ab_mbps, &info->aab_nocr_mbps) != 0) return -1;
  if (dev->impl.GetWriteAB(list, &info->write_ab_mbps, nullptr) != 0) return -1;
  info->core_ab_mbps = info->read_ab_mbps + info->write_ab_mbps;
  info->dram_ab_mbps = info->core_ab_mbps;
  info->llcc_ab_mbps = info->core_ab_mbps;
  return 0;
}

int QOSImpl::GetIB(QOSDevice *dev, PipeList *list, unsigned int /*bus_type*/, IBVotingInfo *info) {
  if (!dev || !list || !info) return -1;
  std::lock_guard<std::mutex> guard(dev->impl.lock_);
  if (dev->impl.GetReadIB(list, &info->read_ib_mbps) != 0) return -1;
  if (dev->impl.GetWriteIB(list, &info->write_ib_mbps) != 0) return -1;
  if (dev->impl.GetCoreIB(list, &info->core_ib_mbps) != 0) return -1;
  info->dram_ib_mbps = info->core_ib_mbps;
  info->llcc_ib_mbps = info->core_ib_mbps;
  return 0;
}

int QOSImpl::GetClock(QOSDevice *dev, PipeList *list, float *clock_mhz) {
  if (!dev || !list || !clock_mhz || !list->pipes || list->count > kMaxPipes) return -1;
  std::lock_guard<std::mutex> guard(dev->impl.lock_);
  const float line_time = dev->impl.GetLineTimeSec();
  float max_clk = dev->impl.GetLayerMixerClock();
  const PipeConfig *pipes = list->pipes;
  const uint32_t count = list->count;

  if (std::isfinite(line_time) && line_time > 0.0f) {
    uint32_t i = 0;
#if defined(__aarch64__)
    const float32x4_t v_zero = vdupq_n_f32(0.0f);
    const float32x4_t v_one = vdupq_n_f32(1.0f);
    const float32x4_t v_flt_max = vdupq_n_f32(std::numeric_limits<float>::max());
    const float32x4_t v_line_time = vdupq_n_f32(line_time);
    const float32x4_t v_1e6 = vdupq_n_f32(1.0e6f);
    const float32x4_t v_clk_fudge = vdupq_n_f32(dev->impl.clk_fudge_);
    float32x4_t v_max_clk = vdupq_n_f32(max_clk);

    for (; i + 4 <= count; i += 4) {
      alignas(16) const float src_w[4] = {pipes[i].src_w, pipes[i + 1].src_w,
                                          pipes[i + 2].src_w, pipes[i + 3].src_w};
      alignas(16) const float dst_w[4] = {pipes[i].dst_w, pipes[i + 1].dst_w,
                                          pipes[i + 2].dst_w, pipes[i + 3].dst_w};
      alignas(16) const float src_h[4] = {pipes[i].src_h, pipes[i + 1].src_h,
                                          pipes[i + 2].src_h, pipes[i + 3].src_h};
      alignas(16) const float dst_h[4] = {pipes[i].dst_h, pipes[i + 1].dst_h,
                                          pipes[i + 2].dst_h, pipes[i + 3].dst_h};

      const float32x4_t v_src_w = vld1q_f32(src_w);
      const float32x4_t v_dst_w = vld1q_f32(dst_w);
      const float32x4_t v_src_h = vld1q_f32(src_h);
      const float32x4_t v_dst_h = vld1q_f32(dst_h);

      const float32x4_t v_eff_w = vmaxnmq_f32(v_src_w, v_dst_w);
      const float32x4_t v_base_clk = vdivq_f32(vdivq_f32(v_eff_w, v_line_time), v_1e6);

      const uint32x4_t v_dst_h_valid =
          vandq_u32(vcleq_f32(vabsq_f32(v_dst_h), v_flt_max), vcgtq_f32(v_dst_h, v_zero));
      const float32x4_t v_scale =
          vbslq_f32(v_dst_h_valid, vdivq_f32(v_src_h, v_dst_h), v_one);
      const float32x4_t v_fudge =
          vmulq_f32(v_clk_fudge, vmaxnmq_f32(v_scale, v_one));

      const float32x4_t v_pipe_clk = vmulq_f32(v_base_clk, v_fudge);
      v_max_clk = vmaxnmq_f32(v_max_clk, v_pipe_clk);
    }
    max_clk = vmaxvq_f32(v_max_clk);
#endif
    for (; i < count; ++i) {
      max_clk = std::max(max_clk, dev->impl.GetClockForPipe(&list->pipes[i], line_time));
    }
  } else {
    for (uint32_t i = 0; i < count; ++i) {
      max_clk = std::max(max_clk, dev->impl.GetClockForPipe(&list->pipes[i], line_time));
    }
  }
  *clock_mhz = max_clk;
  return 0;
}

int QOSImpl::GetDefaultClock(QOSDevice *dev, float *clock_mhz) {
  if (!dev || !clock_mhz) return -1;
  std::lock_guard<std::mutex> guard(dev->impl.lock_);
  *clock_mhz = dev->impl.GetLayerMixerClock();
  return 0;
}

int QOSImpl::GetDisplayPixelClock(QOSDevice *dev, float *clock_mhz) {
  if (!dev || !clock_mhz) return -1;
  std::lock_guard<std::mutex> guard(dev->impl.lock_);
  *clock_mhz = dev->impl.GetPixelClock(dev->impl.hw_cfg_.panel);
  return 0;
}

int QOSImpl::GetClockFactor(QOSDevice *dev, PipeConfig *pipe, double *factor) {
  if (!dev || !pipe || !factor) return -1;
  std::lock_guard<std::mutex> guard(dev->impl.lock_);
  *factor = dev->impl.GetClockFactor(pipe);
  return 0;
}

int QOSImpl::GetPipeBw(QOSDevice *dev, PipeConfig *pipe, float *bw_mbps) {
  if (!dev || !pipe || !bw_mbps) return -1;
  std::lock_guard<std::mutex> guard(dev->impl.lock_);
  *bw_mbps = dev->impl.GetPipeBw(pipe);
  return 0;
}

int QOSImpl::Reconfigure(QOSDevice *dev, HWConfig cfg) {
  if (!dev) return -1;
  return dev->impl.Reconfigure(cfg);
}

int QOSImpl::GetUbwcClock(QOSDevice *dev, double aggregated_read_ab, float *clock_mhz) {
  if (!dev || !clock_mhz) return -1;
  std::lock_guard<std::mutex> guard(dev->impl.lock_);
  *clock_mhz = dev->impl.CalculateUbwcClock(aggregated_read_ab);
  return 0;
}

extern "C" {
int QosOpen(QOSDevice **device, const HWConfig *cfg) {
  if (!device) return -1;
  auto *dev = new (std::nothrow) QOSDevice();
  if (!dev) return -1;
  if (cfg) {
    dev->impl.hw_cfg_ = *cfg;
  }
  if (dev->impl.Init() != 0) {
    delete dev;
    return -1;
  }
  *device = dev;
  return 0;
}

int QosClose(QOSDevice *device) {
  if (!device) return -1;
  device->impl.Deinit();
  delete device;
  return 0;
}
}
