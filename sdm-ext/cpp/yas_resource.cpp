#include "yas_resource.h"
#include "orig_loader.h"

#include <log/log.h>
#include <stdarg.h>

#include <algorithm>
#include <bitset>

#ifndef LOG_TAG
#define LOG_TAG "YasvaraSDM"
#endif

namespace yasvara_sdm {

namespace {

inline void InsertFmt(YasFmtMask *m, sdm::LayerBufferFormat fmt) {
  const uint32_t v = static_cast<uint32_t>(fmt);
  const uint32_t bank = v >> 8;
  const uint32_t bit = v & 0xffu;
  if (bank < 4u && bit < 64u) {
    m->banks[bank] |= (1ULL << bit);
  }
}

uint8_t MapQseed3Version(sdm::HWQseedStepVersion ver) {
  switch (ver) {
    case sdm::kQseed3v2: return YAS_QSEED3_VER_V2;
    case sdm::kQseed3v3: return YAS_QSEED3_VER_V3;
    case sdm::kQseed3v4: return YAS_QSEED3_VER_V4;
    case sdm::kQseed3litev4: return YAS_QSEED3_VER_V3LITE_V4;
    case sdm::kQseed3litev5: return YAS_QSEED3_VER_V3LITE_V5;
    case sdm::kQseed3litev7: return YAS_QSEED3_VER_V3LITE_V7;
    case sdm::kQseed3litev8: return YAS_QSEED3_VER_V3LITE_V8;
    case sdm::kQseed3litev9: return YAS_QSEED3_VER_V3LITE_V9;
    case sdm::kQseed3litev10: return YAS_QSEED3_VER_V3LITE_V10;
    default: return YAS_QSEED3_VER_AUTO;
  }
}

YasHwCoreCaps PackHwCoreCaps(const sdm::HWResourceInfo &hw) {
  YasHwCoreCaps c = {};
  c.core_id = hw.core_id;
  c.num_vig_pipe = hw.num_vig_pipe;
  c.num_dma_pipe = hw.num_dma_pipe;
  c.num_rgb_pipe = hw.num_rgb_pipe;
  c.num_blending_stages = hw.num_blending_stages;
  c.max_scale_up = hw.max_scale_up;
  c.max_scale_down = hw.max_scale_down;
  c.max_pipe_width = hw.max_pipe_width;
  c.max_pipe_width_dma = hw.max_pipe_width_dma;
  c.max_scaler_pipe_width = hw.max_scaler_pipe_width;
  c.max_mixer_width = hw.max_mixer_width;
  c.max_rotation_pipe_width = hw.max_rotation_pipe_width;
  c.inrot_max_downscale = hw.inline_rot_info.max_downscale_rt;
  c.is_src_split = hw.is_src_split ? 1 : 0;
  c.has_qseed3 = hw.has_qseed3 ? 1 : 0;
  c.has_decimation = hw.has_decimation ? 1 : 0;
  c.has_inline_rot = (hw.inline_rot_info.inrot_version != sdm::kInlineRotationNone) ? 1 : 0;
  c.has_rotator = (hw.hw_rot_info.num_rotator > 0) ? 1 : 0;
  c.has_multirect = (hw.smart_dma_rev != sdm::SmartDMARevision::V1) ? 1 : 0;
  c.has_hdr = hw.has_hdr ? 1 : 0;
  c.qseed3_version = MapQseed3Version(hw.pipe_qseed3_version);

  auto fill_block = [&](sdm::HWSubBlockType blk, YasFmtMask *dst) {
    auto it = hw.supported_formats_map.find(blk);
    if (it != hw.supported_formats_map.end()) {
      for (sdm::LayerBufferFormat fmt : it->second) {
        InsertFmt(dst, fmt);
      }
    }
  };
  fill_block(sdm::kHWVIGPipe, &c.vig_fmts);
  fill_block(sdm::kHWDMAPipe, &c.dma_fmts);
  fill_block(sdm::kHWRGBPipe, &c.rgb_fmts);
  fill_block(sdm::kHWRotatorInput, &c.rot_fmts);
  for (sdm::LayerBufferFormat fmt : hw.inline_rot_info.inrot_fmts_supported) {
    InsertFmt(&c.inrot_fmts, fmt);
  }
  return c;
}

YasPipeTable PackPipeTable(const sdm::HWResourceInfo &hw) {
  YasPipeTable pt = {};
  uint32_t out_n = 0;
  // Pack all real (non-virtual) pipes first so YAS_SDM_MAX_HW_PIPES never truncates real pipes.
  for (const sdm::HWPipeCaps &src : hw.hw_pipes) {
    if (src.master_pipe_id != 0) continue;
    if (out_n >= YAS_SDM_MAX_HW_PIPES) break;
    YasHwPipeCap &dst = pt.pipes[out_n++];
    dst.pipe_id = src.id;
    dst.pipe_idx = src.pipe_idx;
    dst.pipe_type = static_cast<uint8_t>(src.type);
    switch (src.type) {
      case sdm::kPipeTypeVIG: dst.sub_block_type = static_cast<uint8_t>(sdm::kHWVIGPipe); break;
      case sdm::kPipeTypeRGB: dst.sub_block_type = static_cast<uint8_t>(sdm::kHWRGBPipe); break;
      case sdm::kPipeTypeDMA: dst.sub_block_type = static_cast<uint8_t>(sdm::kHWDMAPipe); break;
      case sdm::kPipeTypeCursor: dst.sub_block_type = static_cast<uint8_t>(sdm::kHWCursorPipe); break;
      default: dst.sub_block_type = static_cast<uint8_t>(sdm::kHWDMAPipe); break;
    }
    dst.is_virtual = 0;
    dst.block_sec_ui = src.block_sec_ui ? 1 : 0;
  }
  pt.count = out_n;
  return pt;
}

inline uint8_t FormatBppX2(sdm::LayerBufferFormat fmt) {
  switch (fmt) {
    case sdm::kFormatRGB565:
    case sdm::kFormatBGR565:
    case sdm::kFormatBGR565Ubwc:
      return 4;
    case sdm::kFormatRGB888:
    case sdm::kFormatBGR888:
      return 6;
    case sdm::kFormatRGBA16161616F:
    case sdm::kFormatRGBA16161616FUbwc:
      return 16;
    case sdm::kFormatYCbCr420Planar:
    case sdm::kFormatYCrCb420Planar:
    case sdm::kFormatYCbCr420SemiPlanar:
    case sdm::kFormatYCrCb420SemiPlanar:
    case sdm::kFormatYCbCr420SemiPlanarVenus:
    case sdm::kFormatYCrCb420SemiPlanarVenus:
    case sdm::kFormatYCbCr420SPVenusUbwc:
      return 3;
    case sdm::kFormatYCbCr420TP10Ubwc:
      return 4;  // 2.0 Bpp (10-bit packed TP10 UBWC)
    case sdm::kFormatYCbCr420P010:
    case sdm::kFormatYCbCr420P010Ubwc:
    case sdm::kFormatYCbCr420P010Venus:
      return 6;
    case sdm::kFormatA8:
      return 2;
    default:
      return 8;  // RGBA8888 / RGBX8888 / RGBA1010102 (4 Bpp)
  }
}

inline bool IsUbwcFormat(sdm::LayerBufferFormat fmt) {
  switch (fmt) {
    case sdm::kFormatRGBA8888Ubwc:
    case sdm::kFormatRGBX8888Ubwc:
    case sdm::kFormatBGR565Ubwc:
    case sdm::kFormatRGBA1010102Ubwc:
    case sdm::kFormatRGBX1010102Ubwc:
    case sdm::kFormatRGBA16161616FUbwc:
    case sdm::kFormatYCbCr420SPVenusUbwc:
    case sdm::kFormatYCbCr420TP10Ubwc:
    case sdm::kFormatYCbCr420P010Ubwc:
      return true;
    default:
      return false;
  }
}

inline bool IsHighBitDepthFormat(sdm::LayerBufferFormat fmt) {
  // Formats requiring a high-bit-depth / floating-point / 10-bit YUV SSPP color pipeline.
  // Pure SDR 10-bit UNORM RGB (RGBA1010102/RGBX1010102, linear or UBWC) is natively fetched
  // into SM8735's 10-bit LayerMixer without 3D-LUT when primaries/transfer match blend_cs
  // (HDR, wide-gamut mismatch, extended range, dimming, and color_transform are checked
  // separately by classify_color_pipeline).
  switch (fmt) {
    case sdm::kFormatRGBA16161616F:
    case sdm::kFormatRGBA16161616FUbwc:
    case sdm::kFormatYCbCr420TP10Ubwc:
    case sdm::kFormatYCbCr420P010:
    case sdm::kFormatYCbCr420P010Ubwc:
    case sdm::kFormatYCbCr420P010Venus:
      return true;
    default:
      return false;
  }
}

inline bool IsBlendSpaceHdr(const sdm::PrimariesTransfer &bs) {
  return bs.primaries == QtiColorPrimaries_BT2020 ||
         bs.transfer == QtiTransfer_SMPTE_ST2084 ||
         bs.transfer == QtiTransfer_HLG ||
         bs.transfer == QtiTransfer_Linear;
}

inline bool LayerNeedsColorPipeline(const sdm::Layer &l, const sdm::PrimariesTransfer &bs) {
  const sdm::LayerBuffer &buf = l.input_buffer;
  const auto &ds = buf.dataspace;
  YasColorLayerIn ci = {};
  ci.layer_id = l.layer_id;
  ci.src_primaries = static_cast<uint32_t>(ds.colorPrimaries);
  ci.src_transfer = static_cast<uint32_t>(ds.transfer);
  ci.src_range = static_cast<uint32_t>(ds.range);
  ci.blend_primaries = static_cast<uint32_t>(bs.primaries);
  ci.blend_transfer = static_cast<uint32_t>(bs.transfer);
  ci.layer_brightness = l.layer_brightness;
  ci.is_yuv = (buf.flags.video || static_cast<uint32_t>(buf.format) >= 0x100u) ? 1u : 0u;
  ci.is_high_bit_depth = IsHighBitDepthFormat(buf.format) ? 1u : 0u;
  ci.is_hdr = buf.flags.hdr ? 1u : 0u;
  ci.is_solid_fill = l.flags.solid_fill ? 1u : 0u;
  ci.has_color_transform = l.flags.color_transform ? 1u : 0u;
  ci.has_tonemap_req = l.request.flags.tone_map ? 1u : 0u;
  ci.has_hdr_metadata = (buf.dynamicMetadata.dynamicMetaDataValid ||
                         buf.masteringDisplayInfo.colorVolumeSEIEnabled ||
                         buf.contentLightLevel.lightLevelSEIEnabled)
                            ? 1u
                            : 0u;
  return yas_sdm_classify_color_pipeline(&ci) != 0;
}

inline void ApplyScaleOut(const YasScaleOut &src, sdm::HWScaleData *dst) {
  if (!dst) return;
  *dst = {};  // zero stale lut_flag/lut_idx/dir_weight/cac_cfg from previous frames
  dst->enable.scale = src.enable_scale;
  dst->enable.direction_detection = src.enable_dir;
  dst->enable.detail_enhance = 0;
  dst->enable.dyn_exp_disable = 0;
  if (!src.enable_scale) return;
  dst->dst_width = src.dst_width;
  dst->dst_height = src.dst_height;
  dst->y_rgb_filter_cfg = static_cast<sdm::ScalingFilterConfig>(src.y_rgb_filter);
  dst->uv_filter_cfg = static_cast<sdm::ScalingFilterConfig>(src.uv_filter);
  dst->alpha_filter_cfg = static_cast<sdm::HWAlphaInterpolation>(src.alpha_filter);
  dst->blend_cfg = static_cast<sdm::HWBlendingFilter>(src.blend_cfg);
  for (int p = 0; p < YAS_QSEED3_MAX_PLANES; p++) {
    const YasScalePlaneOut &sp = src.planes[p];
    sdm::HWPlane &dp = dst->plane[p];
    dp.init_phase_x = sp.init_phase_x;
    dp.phase_step_x = sp.phase_step_x;
    dp.init_phase_y = sp.init_phase_y;
    dp.phase_step_y = sp.phase_step_y;
    dp.preload_x = sp.preload_x;
    dp.preload_y = sp.preload_y;
    dp.src_width = sp.src_width;
    dp.src_height = sp.src_height;
    dp.left.extension = sp.left_ext;
    dp.top.extension = sp.top_ext;
    dp.left.repeat = sp.left_rpt;
    dp.top.repeat = sp.top_rpt;
    dp.right.repeat = sp.right_rpt;
    dp.bottom.repeat = sp.btm_rpt;
    dp.left.overfetch = sp.left_ftch;
    dp.top.overfetch = sp.top_ftch;
    dp.right.overfetch = sp.right_ftch;
    dp.bottom.overfetch = sp.btm_ftch;
  }
}

}  // namespace

YasResourceProxy::YasResourceProxy(const std::vector<sdm::HWResourceInfo> &hw_res_info,
                                   sdm::ExtensionInterface *orig_ext,
                                   sdm::ResourceInterface *orig_resource)
    : orig_ext_(orig_ext), orig_res_(orig_resource) {
  core_count_ = std::min(hw_res_info.size(), kMaxCores);
  for (size_t i = 0; i < core_count_; i++) {
    cores_[i] = PackHwCoreCaps(hw_res_info[i]);
    pipe_tables_[i] = PackPipeTable(hw_res_info[i]);
    const float fudge = hw_res_info[i].ib_fudge_factor;
    ib_fudge_x100_[i] = (fudge >= 1.0f && fudge < 10.0f) ? static_cast<uint32_t>(fudge * 100.0f) : 125u;
    max_sde_clk_[i] = hw_res_info[i].max_sde_clk;
    ubwc_v4_[i] = (hw_res_info[i].ubwc_version != 1u);
    if (hw_res_info[i].cac_version != sdm::kCacVersionNone) {
      cac_supported_ = true;
    }
    ALOGI("YasResourceProxy core[%u] vig=%u dma=%u pipes=%u stages=%u fudge=%u max_clk=%u ubwc_v=%u cac=%d",
          cores_[i].core_id, cores_[i].num_vig_pipe, cores_[i].num_dma_pipe,
          pipe_tables_[i].count, cores_[i].num_blending_stages, ib_fudge_x100_[i],
          max_sde_clk_[i], hw_res_info[i].ubwc_version, cac_supported_ ? 1 : 0);
  }
}

YasResourceProxy::~YasResourceProxy() {
  if (orig_res_ && orig_ext_) {
    orig_ext_->DestroyResourceExtn(orig_res_);
    orig_res_ = nullptr;
  }
}

const YasHwCoreCaps *YasResourceProxy::FindCore(uint32_t core_id) const {
  for (size_t i = 0; i < core_count_; i++) {
    if (cores_[i].core_id == core_id) return &cores_[i];
  }
  return core_count_ > 0 ? &cores_[0] : nullptr;
}

const YasPipeTable *YasResourceProxy::FindPipeTable(uint32_t core_id) const {
  for (size_t i = 0; i < core_count_; i++) {
    if (cores_[i].core_id == core_id) return &pipe_tables_[i];
  }
  return core_count_ > 0 ? &pipe_tables_[0] : nullptr;
}

bool YasResourceProxy::IsUbwcV4(uint32_t core_id) const {
  for (size_t i = 0; i < core_count_; i++) {
    if (cores_[i].core_id == core_id) return ubwc_v4_[i];
  }
  return core_count_ > 0 ? ubwc_v4_[0] : true;
}

uint32_t YasResourceProxy::ActiveDisplayCount() const {
  uint32_t cnt = 0;
  for (const auto &d : displays_) {
    if (d.active) cnt++;
  }
  return cnt;
}

bool YasResourceProxy::CanUseM2c(const DispEntry *disp) const {
  return (GetRustMask() & 0x80u) != 0 && disp != nullptr && disp->active &&
         disp->type == sdm::kBuiltIn && disp->core_count == 1 && !disp->orig_sync_needed &&
         disp->cwb_cooldown == 0 && disp->color_cooldown == 0 &&
         !HasPendingCwbForDisplay(disp->display_id) && ActiveDisplayCount() == 1;
}

void YasResourceProxy::FillQosFromYas(const YasQosData &src, sdm::HWQosData *dst) const {
  if (!dst) return;
  dst->valid = (src.valid != 0);
  dst->clock_hz = src.clock_hz;
  dst->rot_clock_hz = src.rot_clock_hz;
  dst->ubwc_clock_hz = src.ubwc_clock_hz;
  dst->core_ab_bps = src.core_ab_bps;
  dst->core_ib_bps = src.core_ib_bps;
  dst->llcc_ab_bps = src.llcc_ab_bps;
  dst->llcc_ib_bps = src.llcc_ib_bps;
  dst->dram_ab_bps = src.dram_ab_bps;
  dst->dram_ib_bps = src.dram_ib_bps;
  dst->rot_prefill_bw_bps = src.rot_prefill_bw_bps;
}

void YasResourceProxy::SpecFenceClear(DispEntry *disp) {
  if (!disp) return;
  for (auto &slot : disp->release_fences) {
    slot.active = false;
    slot.layer_id = 0;
    slot.fence.reset();
  }
  disp->cached_retire_fence.reset();
  disp->last_commit_release_fence.reset();
}

void YasResourceProxy::SpecFenceStart(DispEntry *disp, sdm::LayerStack *stack) {
  if (!disp || !stack) return;
  const auto &layers = stack->layers;
  // Prune layer_ids no longer present in current LayerStack (matches SpecFenceMgr::Start)
  for (auto &slot : disp->release_fences) {
    if (!slot.active) continue;
    bool found = false;
    for (const sdm::Layer *l : layers) {
      if (l && l->layer_id == slot.layer_id) {
        found = true;
        break;
      }
    }
    if (!found) {
      slot.active = false;
      slot.layer_id = 0;
      slot.fence.reset();
    }
  }
  // Insert any newly seen layer_ids with nullptr fence; preserve cached fences for existing ones
  for (const sdm::Layer *l : layers) {
    if (!l) continue;
    const uint64_t lid = l->layer_id;
    bool exists = false;
    FenceSlot *free_slot = nullptr;
    for (auto &slot : disp->release_fences) {
      if (slot.active) {
        if (slot.layer_id == lid) {
          exists = true;
          break;
        }
      } else if (!free_slot) {
        free_slot = &slot;
      }
    }
    if (!exists && free_slot) {
      free_slot->active = true;
      free_slot->layer_id = lid;
      free_slot->fence.reset();
    }
  }
}

void YasResourceProxy::SpecFenceGetReleaseFences(DispEntry *disp, sdm::LayerStack *stack) {
  if (!disp || !stack) return;
  const bool unified = (disp->draw_method != sdm::kDrawDefault);
  std::shared_ptr<sdm::Fence> fallback_fence;
  if (unified && disp->type != sdm::kVirtual) {
    // All planes on the same CRTC share the same K-1 output_fence. Use only the latest
    // commit's release fence as the fallback for newly added / GPU->SDE-transitioning layers —
    // never fall back to cached_retire_fence (retire fence signals at present start V_K,
    // not scanout end V_{K+1}).
    fallback_fence = disp->last_commit_release_fence;
  }
  for (sdm::Layer *l : stack->layers) {
    if (!l) continue;
    if (l->composition == sdm::kCompositionNone) {
      l->input_buffer.release_fence.reset();
      continue;
    }
    std::shared_ptr<sdm::Fence> f;
    for (const auto &slot : disp->release_fences) {
      if (slot.active && slot.layer_id == l->layer_id) {
        f = slot.fence;
        break;
      }
    }
    // Only use CRTC fallback_fence for buffered SDE-composed layers; GPU-composed and
    // solid_fill layers still inherit any cached slot.fence from Frame K-1 once (e.g.
    // SDE -> GPU or SDE -> solid_fill transition) without picking up a speculative fallback.
    if (!f && fallback_fence && !l->flags.solid_fill && l->composition != sdm::kCompositionGPU) {
      f = fallback_fence;
    }
    l->input_buffer.release_fence = std::move(f);
  }
}

void YasResourceProxy::SpecFenceApplyStartFences(DispEntry *disp, sdm::LayerStack *stack) {
  if (!disp || !stack) return;
  if (disp->draw_method != sdm::kDrawDefault) {
    if (disp->type != sdm::kVirtual) {
      stack->retire_fence = disp->cached_retire_fence;
    }
    SpecFenceGetReleaseFences(disp, stack);
  }
}

void YasResourceProxy::SpecFenceCacheReleaseFences(
    DispEntry *disp, const std::map<uint32_t, sdm::HWLayersInfo> &info) {
  if (!disp) return;
  std::shared_ptr<sdm::Fence> latest_fence;
  for (const auto &kv : info) {
    if (kv.second.sync_handle) {
      latest_fence = kv.second.sync_handle;
      break;
    }
    for (const sdm::Layer &hl : kv.second.hw_layers) {
      if (hl.input_buffer.release_fence) {
        latest_fence = hl.input_buffer.release_fence;
        break;
      }
    }
    if (latest_fence) break;
  }
  if (latest_fence) {
    disp->last_commit_release_fence = latest_fence;
  } else {
    // Commit dropped/failed with no new release fences; clear stale fence so subsequent
    // frames never inherit an already-signaled release fence from an earlier commit.
    disp->last_commit_release_fence.reset();
  }

  for (auto &slot : disp->release_fences) {
    if (!slot.active) continue;
    bool updated = false;
    for (const auto &kv : info) {
      for (const sdm::Layer &hl : kv.second.hw_layers) {
        if (hl.layer_id == slot.layer_id) {
          if (hl.flags.solid_fill) {
            slot.fence.reset();
          } else {
            slot.fence = hl.input_buffer.release_fence;
          }
          updated = true;
          break;
        }
      }
      if (updated) break;
    }
    if (!updated) {
      // Layer was GPU-composed or off-SDE in this commit; clear its cached SDE fence
      // so Frame K+1 does not stall a non-SDE layer on a CRTC release fence.
      slot.fence.reset();
    }
  }
}

void YasResourceProxy::SpecFencePostCommit(DispEntry *disp, sdm::DispLayerStack *dls) {
  if (!disp || !dls) return;
  if (disp->draw_method == sdm::kDrawDefault) {
    // HWC2/Composer3 attaches presentDisplay(K)'s release fences to B_{K-1}.
    // On video-mode panels, Commit K's kernel output_fence signals at V_{K+1} (offset=2),
    // so we MUST retrieve Commit K-1's cached release fence BEFORE overwriting with Commit K's
    // to prevent a circular kgsl <-> sde_crtc deadlock on Commit K+1.
    if (dls->stack) {
      SpecFenceGetReleaseFences(disp, dls->stack);
    }
    SpecFenceCacheReleaseFences(disp, dls->info);
    disp->cached_retire_fence = dls->stack_info.common_info.retire_fence;
    if (dls->stack) {
      dls->stack->retire_fence = disp->cached_retire_fence;
    }
  } else {
    if (disp->type != sdm::kVirtual) {
      disp->cached_retire_fence = dls->stack_info.common_info.retire_fence;
    }
    SpecFenceCacheReleaseFences(disp, dls->info);
  }
}

YasResourceProxy::DispEntry *YasResourceProxy::FindDisplay(sdm::Handle handle) {
  for (auto &d : displays_) {
    if (d.active && d.handle == handle) return &d;
  }
  return nullptr;
}

const YasResourceProxy::DispEntry *YasResourceProxy::FindDisplay(sdm::Handle handle) const {
  for (const auto &d : displays_) {
    if (d.active && d.handle == handle) return &d;
  }
  return nullptr;
}

void YasResourceProxy::UpdateDispEntry(DispEntry *e, sdm::DisplayId display_id,
                                       sdm::SDMDisplayType type,
                                       const sdm::DisplayDeviceContext &device_ctx,
                                       const sdm::DisplayClientContext &client_ctx) {
  e->type = type;
  std::bitset<8> cmap = display_id.GetCoreIdMap();
  e->core_count = static_cast<uint8_t>(cmap.count());
  e->core_id = 0;
  for (uint32_t c = 0; c < 8; c++) {
    if (cmap[c]) {
      e->core_id = c;
      break;
    }
  }
  e->caps.mixer_w = client_ctx.mixer_attributes.width;
  e->caps.mixer_h = client_ctx.mixer_attributes.height;
  e->caps.fb_w = client_ctx.fb_config.x_pixels;
  e->caps.fb_h = client_ctx.fb_config.y_pixels;
  if (e->caps.mixer_w == 0 && !device_ctx.empty()) {
    e->caps.mixer_w = device_ctx.begin()->second.mixer_attributes.width;
    e->caps.mixer_h = device_ctx.begin()->second.mixer_attributes.height;
  }
  const YasHwCoreCaps *hc = FindCore(e->core_id);
  if (e->caps.max_mixer_stages == 0) {
    e->caps.max_mixer_stages = hc ? hc->num_blending_stages : 11u;
  }
  e->caps.is_video_mode = (client_ctx.hw_panel_info.mode == sdm::kModeVideo) ? 1 : 0;
  e->caps.is_primary = client_ctx.hw_panel_info.is_primary_panel ? 1 : 0;
  e->panel_w = client_ctx.display_attributes.x_pixels;
  e->panel_h = client_ctx.display_attributes.y_pixels;
  e->fps = client_ctx.display_attributes.fps > 0 ? client_ctx.display_attributes.fps : 120u;
  e->v_total = client_ctx.display_attributes.v_total;
  e->h_total = client_ctx.display_attributes.h_total;
  e->lm_split = (client_ctx.hw_panel_info.split_info.right_split > 0);
  if (e->max_sde_clk == 0) {
    for (size_t i = 0; i < core_count_; i++) {
      if (cores_[i].core_id == e->core_id && max_sde_clk_[i] > 0) {
        e->max_sde_clk = max_sde_clk_[i];
        break;
      }
    }
  }
}

void YasResourceProxy::FetchDefaultQos(DispEntry *e) {
  if (!e) return;
  uint32_t fudge = 125u;
  for (size_t i = 0; i < core_count_; i++) {
    if (cores_[i].core_id == e->core_id) {
      fudge = ib_fudge_x100_[i];
      break;
    }
  }
  const uint32_t pw = e->panel_w > 0 ? e->panel_w : e->caps.mixer_w;
  const uint32_t ph = e->panel_h > 0 ? e->panel_h : e->caps.mixer_h;
  if (yas_sdm_compute_default_qos(pw, ph, e->fps, e->v_total, e->h_total, e->max_sde_clk, fudge,
                                  &e->default_qos) == sdm::kErrorNone &&
      e->default_qos.valid) {
    return;
  }
  if (!orig_res_) return;
  std::map<uint32_t, sdm::HWQosData> qos_map;
  if (orig_res_->GetDefaultQoSData(e->handle, &qos_map) == sdm::kErrorNone && !qos_map.empty()) {
    auto it = qos_map.find(e->core_id);
    const sdm::HWQosData &q = (it != qos_map.end()) ? it->second : qos_map.begin()->second;
    e->default_qos.valid = q.valid ? 1 : 0;
    e->default_qos.clock_hz = q.clock_hz;
    e->default_qos.rot_clock_hz = q.rot_clock_hz;
    e->default_qos.ubwc_clock_hz = q.ubwc_clock_hz;
    e->default_qos.core_ab_bps = q.core_ab_bps;
    e->default_qos.core_ib_bps = q.core_ib_bps;
    e->default_qos.llcc_ab_bps = q.llcc_ab_bps;
    e->default_qos.llcc_ib_bps = q.llcc_ib_bps;
    e->default_qos.dram_ab_bps = q.dram_ab_bps;
    e->default_qos.dram_ib_bps = q.dram_ib_bps;
    e->default_qos.rot_prefill_bw_bps = q.rot_prefill_bw_bps;
  }
}

bool YasResourceProxy::StackNeedsColorPipeline(const DispEntry *disp,
                                               const sdm::DispLayerStack *dls) const {
  if (!disp || !dls || !dls->stack) return false;
  const sdm::LayerStack *stack = dls->stack;
  if (stack->flags.hdr_present || stack->tonemapper_active) return true;
  if (IsBlendSpaceHdr(disp->blend_space) || IsBlendSpaceHdr(stack->blend_cs)) return true;

  const sdm::PrimariesTransfer &bs =
      (disp->blend_space.primaries != 0 || disp->blend_space.transfer != 0) ? disp->blend_space
                                                                            : stack->blend_cs;
  const size_t n = std::min<size_t>(
      dls->stack_info.app_layer_count,
      std::min<size_t>(stack->layers.size(), YAS_SDM_MAX_LAYERS));
  for (size_t i = 0; i < n; i++) {
    const sdm::Layer *l = stack->layers[i];
    if (l && LayerNeedsColorPipeline(*l, bs)) return true;
  }
  const int32_t fbt_idx = dls->stack_info.gpu_target_index;
  if (fbt_idx >= 0 && static_cast<size_t>(fbt_idx) < stack->layers.size()) {
    const sdm::Layer *fbt = stack->layers[static_cast<size_t>(fbt_idx)];
    if (fbt && LayerNeedsColorPipeline(*fbt, bs)) return true;
  }
  return false;
}

bool YasResourceProxy::CanUseRustPrepare(const DispEntry *disp,
                                         const sdm::DispLayerStack *dls) const {
  if (!CanUseRustPrecheck(disp, dls)) return false;
  if (disp->orig_sync_needed) return false;
  if (disp->lm_split) return false;
  if (disp->panel_w != disp->caps.mixer_w || disp->panel_h != disp->caps.mixer_h) return false;
  if (dls->stack->flags.noise_present || dls->stack->flags.secure_present) return false;
  if (dls->stack_info.comp_stack != nullptr) return false;
  auto it = dls->info.find(disp->core_id);
  if (it == dls->info.end()) return false;
  const sdm::HWLayersInfo &hw = it->second;
  if (hw.hw_layers.empty() || hw.hw_layers.size() > YAS_SDM_MAX_HW_LAYERS) return false;
  if (IsBlendSpaceHdr(hw.blend_cs)) return false;
  for (const sdm::Layer &l : hw.hw_layers) {
    if (LayerNeedsColorPipeline(l, hw.blend_cs)) return false;
    if (l.flags.solid_fill && l.solid_fill_info.bit_depth != 0) return false;
  }
  if (hw.left_frame_roi.size() > 1) return false;
  if (hw.right_frame_roi.size() > 1) return false;
  if (hw.right_frame_roi.size() == 1 &&
      (hw.right_frame_roi[0].right > hw.right_frame_roi[0].left &&
       hw.right_frame_roi[0].bottom > hw.right_frame_roi[0].top)) {
    return false;
  }
  return true;
}

void YasResourceProxy::PackPrepareInput(const DispEntry *disp, const sdm::HWLayersInfo &hw,
                                        YasResPrepareIn *out) const {
  *out = {};
  const size_t n = std::min<size_t>(hw.hw_layers.size(), YAS_SDM_MAX_HW_LAYERS);
  out->hw_layer_count = static_cast<uint32_t>(n);
  out->mixer_w = disp->caps.mixer_w;
  out->mixer_h = disp->caps.mixer_h;
  out->fps = disp->fps;
  out->v_total = disp->v_total;
  out->h_total = disp->h_total;
  uint32_t fudge = 125u;
  uint32_t hw_max_clk = 0u;
  for (size_t c = 0; c < core_count_; c++) {
    if (cores_[c].core_id == disp->core_id) {
      fudge = ib_fudge_x100_[c];
      hw_max_clk = max_sde_clk_[c];
      break;
    }
  }
  out->max_sde_clk = disp->max_sde_clk > 0 ? disp->max_sde_clk : hw_max_clk;
  out->ib_fudge_x100 = fudge;
  out->default_qos = disp->default_qos;

  for (size_t i = 0; i < n; i++) {
    const sdm::Layer &l = hw.hw_layers[i];
    YasResLayerIn &dst = out->layers[i];
    dst.src_rect = {l.src_rect.left, l.src_rect.top, l.src_rect.right, l.src_rect.bottom};
    dst.dst_rect = {l.dst_rect.left, l.dst_rect.top, l.dst_rect.right, l.dst_rect.bottom};
    dst.format = static_cast<uint32_t>(l.input_buffer.format);
    dst.solid_fill_color = l.solid_fill_color;
    dst.blending = static_cast<int32_t>(l.blending);
    dst.plane_alpha = l.plane_alpha;
    dst.bpp_x2 = FormatBppX2(l.input_buffer.format);
    dst.is_ubwc = IsUbwcFormat(l.input_buffer.format) ? 1 : 0;
    dst.is_fbt = (l.composition == sdm::kCompositionGPUTarget) ? 1 : 0;
    dst.buf_w = (l.input_buffer.unaligned_width > 0) ? l.input_buffer.unaligned_width
                                                     : l.input_buffer.width;
    dst.buf_h = (l.input_buffer.unaligned_height > 0) ? l.input_buffer.unaligned_height
                                                      : l.input_buffer.height;

    uint16_t tb = 0;
    if (l.transform.flip_horizontal) tb |= 1u;
    if (l.transform.flip_vertical) tb |= 2u;
    if (l.transform.rotation == 90.0f || l.transform.rotation == 270.0f) tb |= 4u;
    dst.transform_bits = tb;

    uint32_t lf = 0;
    if (l.flags.solid_fill) lf |= YAS_LFLAG_SOLID_FILL;
    if (l.flags.is_noise) lf |= YAS_LFLAG_IS_NOISE;
    if (l.flags.updating) lf |= YAS_LFLAG_UPDATING;
    if (l.flags.color_transform) lf |= YAS_LFLAG_COLOR_TRANSFORM;
    if (l.input_buffer.flags.hdr) lf |= YAS_LFLAG_HDR;
    if (l.input_buffer.flags.video) lf |= YAS_LFLAG_YUV;
    dst.flags = lf;
  }
}

void YasResourceProxy::ApplyPrepareOutput(DispEntry *disp, const YasResPrepareOut &pout,
                                          sdm::HWLayersInfo *hw) const {
  uint64_t inflight_reset = 0;
  if (!hw->dest_scale_info_map.empty()) {
    hw->dest_scale_info_map.clear();
  }
  if (hw->left_frame_roi.empty() && !hw->hw_layers.empty()) {
    hw->left_frame_roi.push_back({0.0f, 0.0f, 0.0f, 0.0f});
  }
  while (hw->right_frame_roi.size() < hw->left_frame_roi.size()) {
    hw->right_frame_roi.push_back({0.0f, 0.0f, 0.0f, 0.0f});
  }
  const uint8_t ubwc_v4 = (disp && IsUbwcV4(disp->core_id)) ? 1u : 0u;
  const size_t n = std::min<size_t>(pout.count, YAS_SDM_MAX_HW_LAYERS);
  for (size_t i = 0; i < n; i++) {
    const YasResPipeOut &po = pout.pipes[i];
    sdm::HWLayerConfig &cfg = hw->config[i];
    cfg.use_inline_rot = false;
    cfg.hw_rotator_session.mode = sdm::kRotatorNone;
    cfg.hw_noise_layer_cfg.enable = false;
    cfg.tunnel_pipes.clear();
    if (i < hw->hw_layers.size() && !po.use_solidfill) {
      const sdm::Layer &l = hw->hw_layers[i];
      const uint8_t is_solid_ubwc =
          (l.input_buffer.flags.mask_layer && IsUbwcFormat(l.input_buffer.format)) ? 1u : 0u;
      cfg.compression = yas_sdm_compression_ratio(
          static_cast<uint32_t>(l.input_buffer.format), is_solid_ubwc, 0u, ubwc_v4);
    } else {
      cfg.compression = 1.0f;
    }
    if (po.use_solidfill) {
      cfg.use_solidfill_stage = true;
      cfg.hw_pipes.clear();
      cfg.hw_solidfill_stage.z_order = po.z_order;
      cfg.hw_solidfill_stage.color = po.solid_fill_color;
      cfg.hw_solidfill_stage.roi = {po.dst_roi.left, po.dst_roi.top,
                                    po.dst_roi.right, po.dst_roi.bottom};
      cfg.hw_solidfill_stage.is_exclusion_rect = false;
    } else {
      cfg.use_solidfill_stage = false;
      cfg.use_inline_rot = (po.use_inline_rot != 0);
      const size_t pipe_cnt = (po.has_right_pipe != 0) ? 2u : 1u;
      if (cfg.hw_pipes.size() != pipe_cnt) {
        cfg.hw_pipes.resize(pipe_cnt);
      }
      auto fill_pipe = [&](sdm::HWPipeInfo &pi, uint32_t pid, int32_t pidx, uint8_t sb,
                           const YasRect &sroi, const YasRect &droi, uint8_t sc_valid,
                           const YasScaleOut &sc) {
        pi.pair = nullptr;
        pi.rect = 255;
        pi.pipe_id = pid;
        pi.pipe_idx = pidx;
        pi.sub_block_type = static_cast<sdm::HWSubBlockType>(sb);
        pi.src_roi = {sroi.left, sroi.top, sroi.right, sroi.bottom};
        pi.dst_roi = {droi.left, droi.top, droi.right, droi.bottom};
        pi.ext_src_roi = {};
        pi.ext_dst_roi = {};
        pi.img_roi = {};
        pi.excl_rect = {};
        pi.horizontal_decimation = 0;
        pi.vertical_decimation = 0;
        if (sc_valid != 0) {
          ApplyScaleOut(sc, &pi.scale_data);
        } else {
          pi.scale_data = {};
        }
        pi.z_order = po.z_order;
        pi.flags = po.flags | ((i < hw->hw_layers.size() && hw->hw_layers[i].flags.updating)
                                   ? static_cast<uint32_t>(sdm::kUpdating)
                                   : 0u);
        pi.valid = (po.valid != 0);
        pi.is_virtual = false;
        pi.cac_mode = sdm::kModeDisabled;
        pi.cac_color = sdm::kCacNone;
        pi.tonemap = sdm::kSrcTonemapNone;
        pi.is_solid_fill = false;
        if (!pi.lut_info.empty()) pi.lut_info.clear();
        // One-shot reset of color blocks left sticky by orig_res_/MiClstc during HDR:
        // kernel plane props are sticky across commits, so an explicit kReset is the
        // only way to clear them once the Rust path takes over (zero churn afterwards).
        const uint64_t pbit =
            (pidx >= 0 && pidx < 64) ? (1ull << static_cast<uint32_t>(pidx)) : 0ull;
        if (disp != nullptr && pbit != 0 && (disp->sspp_color_reset_mask & pbit) != 0) {
          pi.dgm_csc_info = {};
          pi.dgm_csc_info.op = sdm::kReset;
          pi.inverse_pma_info = {};
          pi.inverse_pma_info.inverse_pma = false;
          pi.inverse_pma_info.op = sdm::kReset;
          pi.ucsc_config = {};
          pi.ucsc_write_op[sdm::kUcscUnmult] = sdm::kReset;
          pi.ucsc_write_op[sdm::kUcscIgc] = sdm::kReset;
          pi.ucsc_write_op[sdm::kUcscCsc] = sdm::kReset;
          pi.ucsc_write_op[sdm::kUcscGc] = sdm::kReset;
          pi.ucsc_write_op[sdm::kUcscAlphaDither] = sdm::kReset;
          inflight_reset |= pbit;
        } else {
          pi.dgm_csc_info = {};
          pi.inverse_pma_info = {};
          pi.ucsc_config = {};
          if (!pi.ucsc_write_op.empty()) pi.ucsc_write_op.clear();
        }
        if (i < hw->hw_layers.size()) {
          pi.transform = hw->hw_layers[i].transform;
          pi.format = hw->hw_layers[i].input_buffer.format;
        }
      };
      fill_pipe(cfg.hw_pipes[0], po.pipe_id, po.pipe_idx, po.sub_block_type, po.src_roi,
                po.dst_roi, po.scale_valid, po.scale);
      if (pipe_cnt == 2u) {
        fill_pipe(cfg.hw_pipes[1], po.right_pipe_id, po.right_pipe_idx, po.right_sub_block_type,
                  po.right_src_roi, po.right_dst_roi, po.right_scale_valid, po.right_scale);
      }
    }
  }
  for (size_t i = n; i < sdm::kMaxSDELayers; i++) {
    hw->config[i].use_solidfill_stage = false;
    hw->config[i].hw_pipes.clear();
    hw->config[i].tunnel_pipes.clear();
  }

  hw->qos_data.valid = (pout.qos.valid != 0);
  hw->qos_data.clock_hz = pout.qos.clock_hz;
  hw->qos_data.rot_clock_hz = pout.qos.rot_clock_hz;
  hw->qos_data.ubwc_clock_hz = pout.qos.ubwc_clock_hz;
  hw->qos_data.core_ab_bps = pout.qos.core_ab_bps;
  hw->qos_data.core_ib_bps = pout.qos.core_ib_bps;
  hw->qos_data.llcc_ab_bps = pout.qos.llcc_ab_bps;
  hw->qos_data.llcc_ib_bps = pout.qos.llcc_ib_bps;
  hw->qos_data.dram_ab_bps = pout.qos.dram_ab_bps;
  hw->qos_data.dram_ib_bps = pout.qos.dram_ib_bps;
  hw->qos_data.rot_prefill_bw_bps = pout.qos.rot_prefill_bw_bps;
  if (disp != nullptr) {
    disp->sspp_color_reset_inflight = inflight_reset;
  }
}

bool YasResourceProxy::CanUseRustPrecheck(const DispEntry *disp,
                                          const sdm::DispLayerStack *dls) const {
  if (!disp || !dls || !dls->stack) return false;
  if (disp->type == sdm::kVirtual) return false;
  if (disp->core_count != 1 || dls->info.size() != 1) return false;
  if (dls->stack->output_buffer != nullptr) return false;
  if (dls->stack->flags.hdr_present || dls->stack->flags.stitch_present ||
      dls->stack->flags.demura_present || dls->stack->flags.s3d_mode_present) {
    return false;
  }
  if (dls->stack_info.cwb_present || dls->stack_info.stitch_present ||
      dls->stack_info.demura_present || dls->stack_info.iwe_target_index >= 0 ||
      dls->stack_info.enable_cac) {
    return false;
  }
  if (disp->cwb_cooldown > 0 || disp->color_cooldown > 0 ||
      HasPendingCwbForDisplay(disp->display_id)) {
    return false;
  }
  if (StackNeedsColorPipeline(disp, dls)) {
    return false;
  }
  if (dls->stack_info.app_layer_count > YAS_SDM_MAX_LAYERS) return false;
  return true;
}

sdm::DisplayError YasResourceProxy::RegisterDisplay(sdm::DisplayId display_id,
                                                    sdm::SDMDisplayType type,
                                                    sdm::DisplayDeviceContext &device_ctx,
                                                    sdm::DisplayClientContext &client_ctx,
                                                    sdm::Handle *display_ctx) {
  if (!display_ctx) return sdm::kErrorParameters;
  sdm::DisplayError err = sdm::kErrorNone;
  if (orig_res_) {
    err = orig_res_->RegisterDisplay(display_id, type, device_ctx, client_ctx, display_ctx);
    if (err != sdm::kErrorNone || !*display_ctx) return err;
  }
  DispEntry *slot = orig_res_ ? FindDisplay(*display_ctx) : nullptr;
  if (!slot) {
    for (auto &d : displays_) {
      if (!d.active) {
        slot = &d;
        break;
      }
    }
  }
  if (!slot) return sdm::kErrorResources;
  *slot = {};
  if (!orig_res_) {
    *display_ctx = static_cast<sdm::Handle>(slot);
  }
  slot->handle = *display_ctx;
  slot->display_id = display_id.GetDisplayId();
  slot->active = true;
  slot->needs_validate = true;
  UpdateDispEntry(slot, display_id, type, device_ctx, client_ctx);
  FetchDefaultQos(slot);
  // Rust default QoS + pipe allocator ready immediately; skip orig sync when standalone or QoS valid
  slot->orig_sync_needed = (orig_res_ != nullptr && !slot->default_qos.valid);
  return err;
}

sdm::DisplayError YasResourceProxy::UnregisterDisplay(sdm::Handle display_ctx) {
  if (DispEntry *e = FindDisplay(display_ctx)) {
    *e = {};
  }
  return orig_res_ ? orig_res_->UnregisterDisplay(display_ctx) : sdm::kErrorNone;
}

sdm::DisplayError YasResourceProxy::ReconfigureDisplay(sdm::Handle display_ctx,
                                                       sdm::DisplayDeviceContext &device_ctx,
                                                       sdm::DisplayClientContext &client_ctx) {
  sdm::DisplayError err =
      orig_res_ ? orig_res_->ReconfigureDisplay(display_ctx, device_ctx, client_ctx)
                : sdm::kErrorNone;
  if (err == sdm::kErrorNone) {
    if (DispEntry *e = FindDisplay(display_ctx)) {
      e->caps.mixer_w = client_ctx.mixer_attributes.width;
      e->caps.mixer_h = client_ctx.mixer_attributes.height;
      if (e->caps.mixer_w == 0 && !device_ctx.empty()) {
        e->caps.mixer_w = device_ctx.begin()->second.mixer_attributes.width;
        e->caps.mixer_h = device_ctx.begin()->second.mixer_attributes.height;
      }
      e->caps.fb_w = client_ctx.fb_config.x_pixels;
      e->caps.fb_h = client_ctx.fb_config.y_pixels;
      e->caps.is_video_mode = (client_ctx.hw_panel_info.mode == sdm::kModeVideo) ? 1 : 0;
      e->caps.is_primary = client_ctx.hw_panel_info.is_primary_panel ? 1 : 0;
      e->panel_w = client_ctx.display_attributes.x_pixels;
      e->panel_h = client_ctx.display_attributes.y_pixels;
      if (e->panel_w == 0 && !device_ctx.empty()) {
        e->panel_w = device_ctx.begin()->second.display_attributes.x_pixels;
        e->panel_h = device_ctx.begin()->second.display_attributes.y_pixels;
      }
      e->fps = client_ctx.display_attributes.fps > 0 ? client_ctx.display_attributes.fps : 120u;
      e->v_total = client_ctx.display_attributes.v_total;
      e->h_total = client_ctx.display_attributes.h_total;
      e->lm_split = (client_ctx.hw_panel_info.split_info.right_split > 0);
      e->needs_validate = true;
      FetchDefaultQos(e);
      e->orig_sync_needed = (orig_res_ != nullptr && !e->default_qos.valid);
    }
  }
  return err;
}

sdm::DisplayError YasResourceProxy::Precheck(sdm::Handle display_ctx,
                                             sdm::DispLayerStack *disp_layer_stack,
                                             sdm::LayerFeedback *feedback) {
  if (!disp_layer_stack || !feedback) return sdm::kErrorParameters;

  const uint32_t mask = GetRustMask();
  const DispEntry *disp = FindDisplay(display_ctx);
  const bool standalone_rust =
      (!orig_res_ && disp != nullptr && disp_layer_stack->stack != nullptr);
  if (!standalone_rust && ((mask & 0x4u) == 0 || !CanUseRustPrecheck(disp, disp_layer_stack))) {
    return orig_res_ ? orig_res_->Precheck(display_ctx, disp_layer_stack, feedback)
                     : sdm::kErrorNone;
  }

  const YasHwCoreCaps *hw = FindCore(disp->core_id);
  if (!hw) {
    return orig_res_ ? orig_res_->Precheck(display_ctx, disp_layer_stack, feedback)
                     : sdm::kErrorNone;
  }

  const sdm::LayerStack *stack = disp_layer_stack->stack;
  const sdm::LayerStackInfo &si = disp_layer_stack->stack_info;
  uint32_t n = std::min<uint32_t>(
      si.app_layer_count,
      std::min<uint32_t>(static_cast<uint32_t>(stack->layers.size()), YAS_SDM_MAX_LAYERS));

  YasPrecheckIn pin = {};
  pin.app_layer_count = n;
  for (uint32_t i = 0; i < n; i++) {
    const sdm::Layer *l = stack->layers[i];
    if (!l) continue;
    YasPrecheckLayerIn &dst = pin.layers[i];
    dst.src_rect = {l->src_rect.left, l->src_rect.top, l->src_rect.right, l->src_rect.bottom};
    dst.dst_rect = {l->dst_rect.left, l->dst_rect.top, l->dst_rect.right, l->dst_rect.bottom};
    dst.format = static_cast<uint32_t>(l->input_buffer.format);
    dst.solid_fill_color = l->solid_fill_color;
    dst.buf_w = l->input_buffer.width;
    dst.buf_h = l->input_buffer.height;
    dst.plane_alpha = l->plane_alpha;

    uint16_t tb = 0;
    if (l->transform.flip_horizontal) tb |= 1u;
    if (l->transform.flip_vertical) tb |= 2u;
    if (l->transform.rotation == 90.0f || l->transform.rotation == 270.0f) tb |= 4u;
    dst.transform_bits = tb;

    uint32_t lf = 0;
    if (l->flags.skip) lf |= YAS_LFLAG_SKIP;
    if (l->flags.updating) lf |= YAS_LFLAG_UPDATING;
    if (l->flags.solid_fill) lf |= YAS_LFLAG_SOLID_FILL;
    if (l->flags.cursor) lf |= YAS_LFLAG_CURSOR;
    if (l->flags.color_transform) lf |= YAS_LFLAG_COLOR_TRANSFORM;
    if (l->flags.is_game || l->input_buffer.flags.game) lf |= YAS_LFLAG_IS_GAME;
    if (l->flags.sde_preferred) lf |= YAS_LFLAG_SDE_PREFERRED;
    if (l->flags.is_noise) lf |= YAS_LFLAG_IS_NOISE;
    if (l->input_buffer.flags.secure || l->input_buffer.flags.secure_display ||
        l->input_buffer.flags.secure_camera) {
      lf |= YAS_LFLAG_SECURE;
    }
    if (l->input_buffer.flags.hdr) lf |= YAS_LFLAG_HDR;
    if (l->input_buffer.flags.video) lf |= YAS_LFLAG_YUV;
    if (l->input_buffer.flags.mask_layer) lf |= YAS_LFLAG_MASK_LAYER;
    if (l->request.flags.rc) lf |= YAS_LFLAG_RC_HANDLED;
    dst.flags = lf;
  }

  YasPrecheckOut pout = {};
  yas_sdm_precheck_run(hw, &disp->caps, &pin, &pout);

  // Write results into SDM LayerFeedback (avoiding Qualcomm's SplitLayerStack + unordered_map churn)
  if (feedback->unsupported_list_.size() < n) {
    feedback->unsupported_list_.resize(n, false);
  }
  const sdm::PrimariesTransfer &bs =
      (disp->blend_space.primaries != 0 || disp->blend_space.transfer != 0) ? disp->blend_space
                                                                            : stack->blend_cs;
  for (uint32_t i = 0; i < n; i++) {
    bool unsup = ((pout.unsupported_mask & (1u << i)) != 0);
    if (standalone_rust && !unsup) {
      const sdm::Layer *l = stack->layers[i];
      if (l) {
        const bool is_secure = l->input_buffer.flags.secure ||
                               l->input_buffer.flags.secure_display ||
                               l->input_buffer.flags.secure_camera;
        if (!is_secure && (l->flags.is_noise || LayerNeedsColorPipeline(*l, bs))) {
          unsup = true;
        }
      }
    }
    feedback->unsupported_list_[i] = unsup;
  }
  feedback->contention_list_.clear();
  if (pout.contention_len > 0) {
    feedback->contention_list_.reserve(pout.contention_len);
    for (uint8_t k = 0; k < pout.contention_len && k < YAS_SDM_MAX_LAYERS; k++) {
      feedback->contention_list_.push_back(pout.contention_list[k]);
    }
  }
  feedback->contention_count_ = pout.contention_count;

  precheck_rust_calls_++;

  // Optional live shadow-diff verification against Qualcomm orig_res_->Precheck (rust_mask bit 4 = 0x10)
  if ((mask & 0x10u) != 0 && orig_res_) {
    sdm::LayerFeedback orig_fb(n);
    orig_res_->Precheck(display_ctx, disp_layer_stack, &orig_fb);
    uint32_t orig_unsup = 0;
    for (uint32_t i = 0; i < n && i < orig_fb.unsupported_list_.size(); i++) {
      if (orig_fb.unsupported_list_[i]) orig_unsup |= (1u << i);
    }
    if (orig_unsup != pout.unsupported_mask || orig_fb.contention_count_ != pout.contention_count) {
      precheck_shadow_mismatches_++;
      if (precheck_shadow_mismatches_ <= 20) {
        ALOGW("Precheck SHADOW MISMATCH #%llu: n=%u rust_unsup=0x%x orig_unsup=0x%x rust_cont=%u orig_cont=%u",
              static_cast<unsigned long long>(precheck_shadow_mismatches_), n,
              pout.unsupported_mask, orig_unsup, pout.contention_count, orig_fb.contention_count_);
        for (uint32_t i = 0; i < n; i++) {
          bool ru = (pout.unsupported_mask & (1u << i)) != 0;
          bool ou = (orig_unsup & (1u << i)) != 0;
          if (ru != ou) {
            const sdm::Layer *l = stack->layers[i];
            if (!l) continue;
            ALOGW("  diff L[%u] fmt=0x%x lf=0x%x bf=0x%x rot=%.0f src=[%.0f,%.0f,%.0f,%.0f] dst=[%.0f,%.0f,%.0f,%.0f] rust=%d orig=%d",
                  i, static_cast<unsigned>(l->input_buffer.format), l->flags.flags,
                  l->input_buffer.flags.flags, l->transform.rotation,
                  l->src_rect.left, l->src_rect.top, l->src_rect.right, l->src_rect.bottom,
                  l->dst_rect.left, l->dst_rect.top, l->dst_rect.right, l->dst_rect.bottom,
                  ru ? 1 : 0, ou ? 1 : 0);
          }
        }
      }
    } else if ((precheck_rust_calls_ % 240u) == 0u) {
      ALOGW("Precheck SHADOW OK: calls=%llu mismatches=%llu",
            static_cast<unsigned long long>(precheck_rust_calls_),
            static_cast<unsigned long long>(precheck_shadow_mismatches_));
    }
  } else if ((mask & 0x8u) != 0 && (precheck_rust_calls_ % 240u) == 0u) {
    ALOGW("RustPrecheck calls=%llu last_unsup=0x%x cont=%u/%u",
          static_cast<unsigned long long>(precheck_rust_calls_),
          pout.unsupported_mask, pout.contention_count, pout.contention_len);
  }

  return sdm::kErrorNone;
}

sdm::DisplayError YasResourceProxy::SetMaxMixerStages(sdm::Handle display_ctx,
                                                      uint32_t max_mixer_stages) {
  if (DispEntry *e = FindDisplay(display_ctx)) {
    e->caps.max_mixer_stages = max_mixer_stages;
  }
  return orig_res_ ? orig_res_->SetMaxMixerStages(display_ctx, max_mixer_stages) : sdm::kErrorNone;
}

sdm::DisplayError YasResourceProxy::Perform(int cmd, ...) {
  va_list args;
  va_start(args, cmd);
  sdm::DisplayError err = sdm::kErrorNotSupported;
  switch (cmd) {
    case kCmdResetLUT:
    case kCmdDisableRotatorOneFrame:
    case kCmdDedicatePipes: {
      void *a0 = va_arg(args, void *);
      err = orig_res_ ? orig_res_->Perform(cmd, a0) : sdm::kErrorNone;
      break;
    }
    case kCmdSetCacMode: {
      void *a0 = va_arg(args, void *);
      bool *enable_cac = va_arg(args, bool *);
      if ((!cac_supported_ || !orig_res_) && enable_cac) {
        *enable_cac = false;
        err = sdm::kErrorNone;
      } else {
        err = orig_res_ ? orig_res_->Perform(cmd, a0, enable_cac) : sdm::kErrorNone;
      }
      break;
    }
    case kCmdGetDefaultQosData: {
      void *a0 = va_arg(args, void *);
      auto *qos = va_arg(args, sdm::HWQosData *);
      const DispEntry *disp = FindDisplay(a0);
      if (qos && disp && disp->default_qos.valid && (CanUseM2c(disp) || !orig_res_)) {
        FillQosFromYas(disp->default_qos, qos);
        err = sdm::kErrorNone;
      } else {
        err = orig_res_ ? orig_res_->Perform(cmd, a0, qos) : sdm::kErrorNotSupported;
      }
      break;
    }
    case kCmdUpdateSyncHandle: {
      void *a0 = va_arg(args, void *);
      auto *sp = va_arg(args, const sdm::SyncPoints *);
      if (DispEntry *disp = FindDisplay(a0)) {
        if (sp) {
          if (sp->release_fence) {
            disp->last_commit_release_fence = sp->release_fence;
            for (auto &slot : disp->release_fences) {
              if (slot.active) slot.fence = sp->release_fence;
            }
          }
          if (sp->retire_fence) {
            disp->cached_retire_fence = sp->retire_fence;
          }
        }
      }
      err = orig_res_ ? orig_res_->Perform(cmd, a0, sp) : sdm::kErrorNone;
      break;
    }
    case kCmdGetRetireFence: {
      void *a0 = va_arg(args, void *);
      auto *rf = va_arg(args, std::shared_ptr<sdm::Fence> *);
      const DispEntry *disp = FindDisplay(a0);
      if (rf && disp && (CanUseM2c(disp) || !orig_res_)) {
        *rf = disp->cached_retire_fence;
        err = sdm::kErrorNone;
      } else {
        err = orig_res_ ? orig_res_->Perform(cmd, a0, rf) : sdm::kErrorNotSupported;
      }
      break;
    }
    case kCmdNeedsValidate: {
      void *a0 = va_arg(args, void *);
      bool *nv = va_arg(args, bool *);
      const DispEntry *disp = FindDisplay(a0);
      if (nv && CanUseM2c(disp) && !disp->needs_validate && !disp->iwe_seen &&
          !disp->orig_needs_commit_sync) {
        *nv = false;
        err = sdm::kErrorNone;
      } else if (!orig_res_) {
        if (nv) *nv = (!disp || disp->needs_validate);
        err = sdm::kErrorNone;
      } else {
        err = orig_res_->Perform(cmd, a0, nv);
      }
      break;
    }
    case kCmdSetDisplayState: {
      void *a0 = va_arg(args, void *);
      int a1 = va_arg(args, int);
      if (DispEntry *disp = FindDisplay(a0)) {
        disp->orig_sync_needed = (orig_res_ != nullptr);
        disp->needs_validate = true;
      }
      err = orig_res_ ? orig_res_->Perform(cmd, a0, a1) : sdm::kErrorNone;
      break;
    }
    case kCmdCheckEnforceSplit:
    case kCmdSetBacklightLevel: {
      void *a0 = va_arg(args, void *);
      uint32_t a1 = va_arg(args, uint32_t);
      err = orig_res_ ? orig_res_->Perform(cmd, a0, a1) : sdm::kErrorNone;
      break;
    }
    case kCmdGetResourceStatus: {
      void *a0 = va_arg(args, void *);
      void *a1 = va_arg(args, void *);
      void *a2 = va_arg(args, void *);
      void *a3 = va_arg(args, void *);
      if (orig_res_) {
        err = orig_res_->Perform(cmd, a0, a1, a2, a3);
      } else {
        if (a3) *static_cast<bool *>(a3) = false;
        err = sdm::kErrorNone;
      }
      break;
    }
    case kCmdSetCwbBoost: {
      void *a0 = va_arg(args, void *);
      err = orig_res_ ? orig_res_->Perform(cmd, a0) : sdm::kErrorNone;
      break;
    }
    case kCmdGetMirrorSource: {
      int32_t a0 = va_arg(args, int32_t);
      void *a1 = va_arg(args, void *);
      void *a2 = va_arg(args, void *);
      err = orig_res_ ? orig_res_->Perform(cmd, a0, a1, a2) : sdm::kErrorNotSupported;
      break;
    }
    default: {
      ALOGW("YasResourceProxy::Perform unknown cmd=%d", cmd);
      err = sdm::kErrorNotSupported;
      break;
    }
  }
  va_end(args);
  return err;
}

// M2c zero-alloc hot lifecycle methods (gated by rust_mask bit 7 = 0x80)
sdm::DisplayError YasResourceProxy::Start(sdm::Handle display_ctx, sdm::LayerStack *layer_stack) {
  DispEntry *disp = FindDisplay(display_ctx);
  const bool stack_fits = (!layer_stack || layer_stack->layers.size() <= kMaxFenceSlots);
  if (disp && layer_stack && (stack_fits || !orig_res_)) {
    SpecFenceStart(disp, layer_stack);
  }
  if ((CanUseM2c(disp) && stack_fits) || (!orig_res_ && disp != nullptr)) {
    disp->orig_started_this_frame = false;
    disp->orig_needs_commit_sync = false;
    disp->was_m2c_last_start = true;
    SpecFenceApplyStartFences(disp, layer_stack);
    m2c_start_calls_++;
    return sdm::kErrorNone;
  }
  sdm::DisplayError err =
      orig_res_ ? orig_res_->Start(display_ctx, layer_stack) : sdm::kErrorNone;
  if (disp) {
    if (disp->was_m2c_last_start && disp->draw_method != sdm::kDrawDefault && layer_stack &&
        stack_fits) {
      // Preserve fresh M2c cached fences on single transition frame back to orig_res_
      SpecFenceApplyStartFences(disp, layer_stack);
    }
    disp->was_m2c_last_start = false;
    disp->orig_started_this_frame = true;
    disp->orig_needs_commit_sync = true;
  }
  return err;
}
void YasResourceProxy::UpdateWBstatus(sdm::Handle display_resource_ctx,
                                      sdm::LayerFeedback *feedback) {
  const DispEntry *disp = FindDisplay(display_resource_ctx);
  if (feedback && CanUseM2c(disp) && disp->cwb_cooldown == 0) {
    feedback->wfd_in_use_ = false;
    feedback->cwb_in_use_ = false;
    return;
  }
  if (orig_res_) orig_res_->UpdateWBstatus(display_resource_ctx, feedback);
}
sdm::DisplayError YasResourceProxy::Stop(sdm::Handle display_ctx,
                                         sdm::DispLayerStack *disp_layer_stack) {
  const DispEntry *disp = FindDisplay(display_ctx);
  if (CanUseM2c(disp) && !disp->orig_needs_commit_sync) {
    return sdm::kErrorNone;
  }
  return orig_res_ ? orig_res_->Stop(display_ctx, disp_layer_stack) : sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::SetDrawMethod(sdm::Handle display_ctx,
                                                  const sdm::DisplayDrawMethod &draw_method) {
  if (DispEntry *disp = FindDisplay(display_ctx)) {
    if (disp->draw_method != draw_method) {
      SpecFenceClear(disp);
      disp->draw_method = draw_method;
    }
  }
  return orig_res_ ? orig_res_->SetDrawMethod(display_ctx, draw_method) : sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::Prepare(sdm::Handle display_ctx,
                                            sdm::DispLayerStack *disp_layer_stack,
                                            sdm::LayerFeedback *feedback) {
  if (!disp_layer_stack || !disp_layer_stack->stack) return sdm::kErrorParameters;

  DispEntry *disp = FindDisplay(display_ctx);
  if (disp) {
    if (StackNeedsColorPipeline(disp, disp_layer_stack)) {
      disp->hdr_seen = true;
      disp->sspp_color_reset_mask = ~0ull;
      if (orig_res_) {
        disp->color_cooldown = 2u;
        SetColorCooldownForDisplay(disp->display_id, 2u);
      }
    }
    if (disp_layer_stack->stack_info.iwe_target_index >= 0) {
      disp->iwe_seen = true;
    }
  }

  const uint32_t mask = GetRustMask();
  const bool live_rust = (mask & 0x40u) != 0;
  const bool shadow_diff = (mask & 0x20u) != 0;

  const bool standalone_rust = (!orig_res_ && disp != nullptr);
  if ((live_rust || shadow_diff || standalone_rust) &&
      (CanUseRustPrepare(disp, disp_layer_stack) || standalone_rust)) {
    const YasHwCoreCaps *hw_caps = FindCore(disp->core_id);
    const YasPipeTable *pt = FindPipeTable(disp->core_id);
    auto it = disp_layer_stack->info.find(disp->core_id);
    if (hw_caps && pt && it != disp_layer_stack->info.end() &&
        !it->second.hw_layers.empty() && it->second.hw_layers.size() <= YAS_SDM_MAX_HW_LAYERS) {
      sdm::HWLayersInfo &hw_info = it->second;
      if (standalone_rust) {
        for (const sdm::Layer &l : hw_info.hw_layers) {
          if (l.composition == sdm::kCompositionGPUTarget) continue;
          const bool is_secure = l.input_buffer.flags.secure ||
                                 l.input_buffer.flags.secure_display ||
                                 l.input_buffer.flags.secure_camera;
          if (!is_secure &&
              (LayerNeedsColorPipeline(l, hw_info.blend_cs) ||
               (l.flags.solid_fill && l.solid_fill_info.bit_depth != 0))) {
            return sdm::kErrorNotSupported;
          }
        }
      }
      YasResPrepareIn pin;
      PackPrepareInput(disp, hw_info, &pin);
      YasResPrepareOut pout = {};
      int32_t rerr = yas_sdm_resource_prepare(hw_caps, pt, &pin, &pout);

      if ((live_rust || standalone_rust) && rerr == sdm::kErrorNone) {
        ApplyPrepareOutput(disp, pout, &hw_info);
        if (hw_info.left_frame_roi.size() == 1 && hw_info.left_frame_roi[0].right == 0.0f) {
          hw_info.left_frame_roi[0] = {0.0f, 0.0f, static_cast<float>(disp->caps.mixer_w),
                                       static_cast<float>(disp->caps.mixer_h)};
        }
        if (feedback) {
          feedback->contention_list_.clear();
          feedback->contention_count_ = 0;
        }
        disp->orig_needs_commit_sync = false;
        prepare_rust_calls_++;
        if ((mask & 0x8u) != 0 && (prepare_rust_calls_ % 240u) == 0u) {
          ALOGW("RustPrepare calls=%llu layers=%u clk=%u core_ab=%llu core_ib=%llu m2c=%llu/%llu",
                static_cast<unsigned long long>(prepare_rust_calls_), pout.count,
                pout.qos.clock_hz, static_cast<unsigned long long>(pout.qos.core_ab_bps),
                static_cast<unsigned long long>(pout.qos.core_ib_bps),
                static_cast<unsigned long long>(m2c_start_calls_),
                static_cast<unsigned long long>(m2c_postcommit_calls_));
        }
        return sdm::kErrorNone;
      }
      if (standalone_rust) {
        return static_cast<sdm::DisplayError>(rerr);
      }

      if (shadow_diff && orig_res_) {
        if (disp && !disp->orig_started_this_frame) {
          orig_res_->Start(display_ctx, disp_layer_stack->stack);
          if (disp->draw_method != sdm::kDrawDefault) {
            SpecFenceApplyStartFences(disp, disp_layer_stack->stack);
          }
          disp->orig_started_this_frame = true;
        }
        if (disp) {
          disp->orig_needs_commit_sync = true;
          if (disp->hdr_seen || disp->color_cooldown > 0) {
            disp->sspp_color_reset_mask = ~0ull;
          }
        }
        sdm::DisplayError oerr = orig_res_->Prepare(display_ctx, disp_layer_stack, feedback);
        if (prepare_shadow_logs_ < 8) {
          prepare_shadow_logs_++;
          if (oerr != sdm::kErrorNone || rerr != sdm::kErrorNone) {
            ALOGW("Prepare SHADOW #%llu SKIP oerr=%d rerr=%d pipes=%u hwl=%zu",
                  static_cast<unsigned long long>(prepare_shadow_logs_), oerr, rerr,
                  pt->count, hw_info.hw_layers.size());
          } else {
            const sdm::HWQosData &oq = hw_info.qos_data;
            ALOGW("Prepare SHADOW #%llu n=%u ds_map=%zu | ORIG clk=%u ab=%llu ib=%llu llcc=%llu/%llu dram=%llu/%llu | RUST clk=%u ab=%llu ib=%llu",
                  static_cast<unsigned long long>(prepare_shadow_logs_), pout.count,
                  hw_info.dest_scale_info_map.size(),
                  oq.clock_hz, static_cast<unsigned long long>(oq.core_ab_bps),
                  static_cast<unsigned long long>(oq.core_ib_bps),
                  static_cast<unsigned long long>(oq.llcc_ab_bps),
                  static_cast<unsigned long long>(oq.llcc_ib_bps),
                  static_cast<unsigned long long>(oq.dram_ab_bps),
                  static_cast<unsigned long long>(oq.dram_ib_bps),
                  pout.qos.clock_hz, static_cast<unsigned long long>(pout.qos.core_ab_bps),
                  static_cast<unsigned long long>(pout.qos.core_ib_bps));
            for (uint8_t i = 0; i < pout.count && i < sdm::kMaxSDELayers; i++) {
              uint32_t opid = hw_info.config[i].hw_pipes.empty() ? 0 : hw_info.config[i].hw_pipes[0].pipe_id;
              uint32_t oflg = hw_info.config[i].hw_pipes.empty() ? 0 : hw_info.config[i].hw_pipes[0].flags;
              uint32_t oz = hw_info.config[i].hw_pipes.empty() ? 0 : hw_info.config[i].hw_pipes[0].z_order;
              ALOGW("  P[%u] orig=(id=%u z=%u flg=0x%x np=%zu sf=%d) rust=(id=%u z=%u sf=%d)",
                    i, opid, oz, oflg, hw_info.config[i].hw_pipes.size(),
                    hw_info.config[i].use_solidfill_stage ? 1 : 0,
                    pout.pipes[i].pipe_id, pout.pipes[i].z_order, pout.pipes[i].use_solidfill);
            }
          }
        }
        return oerr;
      }
    }
  } else if (shadow_diff && disp && prepare_shadow_logs_ < 4) {
    prepare_shadow_logs_++;
    ALOGW("Prepare SHADOW GATE FALSE: panel=%ux%u mixer=%ux%u lm_split=%d comp_stack=%p precheck_ok=%d",
          disp->panel_w, disp->panel_h, disp->caps.mixer_w, disp->caps.mixer_h,
          disp->lm_split ? 1 : 0, disp_layer_stack->stack_info.comp_stack,
          CanUseRustPrecheck(disp, disp_layer_stack) ? 1 : 0);
  }

  if (orig_res_) {
    // CRITICAL M2c INVARIANT: Prime orig_res_->Start() whenever M2c skipped it earlier this frame
    if (disp && !disp->orig_started_this_frame) {
      orig_res_->Start(display_ctx, disp_layer_stack->stack);
      if (disp->draw_method != sdm::kDrawDefault &&
          disp_layer_stack->stack->layers.size() <= kMaxFenceSlots) {
        SpecFenceApplyStartFences(disp, disp_layer_stack->stack);
      }
      disp->orig_started_this_frame = true;
    }
    if (disp) {
      disp->orig_needs_commit_sync = true;
      if (disp->hdr_seen || disp->color_cooldown > 0) {
        disp->sspp_color_reset_mask = ~0ull;
      }
    }
    return orig_res_->Prepare(display_ctx, disp_layer_stack, feedback);
  }
  return sdm::kErrorNotSupported;
}
sdm::DisplayError YasResourceProxy::PostPrepare(sdm::Handle display_ctx,
                                                sdm::DispLayerStack *disp_layer_stack) {
  const DispEntry *disp = FindDisplay(display_ctx);
  if (CanUseM2c(disp) && !disp->orig_needs_commit_sync) {
    return sdm::kErrorNone;
  }
  return orig_res_ ? orig_res_->PostPrepare(display_ctx, disp_layer_stack) : sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::Commit(sdm::Handle display_ctx,
                                           sdm::DispLayerStack *disp_layer_stack) {
  DispEntry *disp = FindDisplay(display_ctx);
  if (disp && (CanUseM2c(disp) || !orig_res_) && disp->draw_method != sdm::kDrawDefault &&
      disp_layer_stack && disp_layer_stack->stack &&
      (disp_layer_stack->stack->layers.size() <= kMaxFenceSlots || !orig_res_)) {
    SpecFenceStart(disp, disp_layer_stack->stack);
    SpecFenceApplyStartFences(disp, disp_layer_stack->stack);
  }
  if (CanUseM2c(disp) && !disp->orig_needs_commit_sync) {
    return sdm::kErrorNone;
  }
  return orig_res_ ? orig_res_->Commit(display_ctx, disp_layer_stack) : sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::PostCommit(sdm::Handle display_ctx,
                                               sdm::DispLayerStack *disp_layer_stack) {
  DispEntry *disp = FindDisplay(display_ctx);
  bool cwb_now = false;
  if (disp_layer_stack) {
    cwb_now = disp_layer_stack->stack_info.cwb_present ||
              disp_layer_stack->stack_info.hw_cwb_config != nullptr;
    if (!cwb_now) {
      for (const auto &kv : disp_layer_stack->info) {
        if (kv.second.cwb_present || kv.second.hw_cwb_config != nullptr) {
          cwb_now = true;
          break;
        }
      }
    }
  }
  if (disp && !cwb_now && HasPendingCwbForDisplay(disp->display_id)) {
    cwb_now = true;
  }
  if (disp && cwb_now) {
    disp->cwb_cooldown = 2u;
    SetCwbCooldownForDisplay(disp->display_id, 2u);
  }

  const bool stack_fits = (!disp_layer_stack || !disp_layer_stack->stack ||
                           disp_layer_stack->stack->layers.size() <= kMaxFenceSlots);
  if (disp && CanUseM2c(disp) && !disp->orig_needs_commit_sync && !cwb_now &&
      disp->cwb_cooldown == 0 && disp_layer_stack && stack_fits) {
    SpecFencePostCommit(disp, disp_layer_stack);
    if (disp->sspp_color_reset_inflight != 0) {
      disp->sspp_color_reset_mask &= ~disp->sspp_color_reset_inflight;
      disp->sspp_color_reset_inflight = 0;
    }
    disp->needs_validate = false;
    disp->orig_started_this_frame = false;
    m2c_postcommit_calls_++;
    NotifyDisplayCommitted(disp->display_id);
    return sdm::kErrorNone;
  }

  sdm::DisplayError err =
      orig_res_ ? orig_res_->PostCommit(display_ctx, disp_layer_stack) : sdm::kErrorNone;
  if (disp) {
    if (disp_layer_stack && (stack_fits || !orig_res_)) {
      // Keep inline SpecFenceMgr mirrored (and propagate kDrawDefault fences in zero-blob mode)
      if (!orig_res_) {
        SpecFencePostCommit(disp, disp_layer_stack);
      } else {
        SpecFenceCacheReleaseFences(disp, disp_layer_stack->info);
        if (disp->draw_method == sdm::kDrawDefault || disp->type != sdm::kVirtual) {
          disp->cached_retire_fence = disp_layer_stack->stack_info.common_info.retire_fence;
        }
      }
    }
    if (!cwb_now && disp->cwb_cooldown > 0) {
      disp->cwb_cooldown--;
      SetCwbCooldownForDisplay(disp->display_id, disp->cwb_cooldown);
    }
    const bool color_now = disp_layer_stack && StackNeedsColorPipeline(disp, disp_layer_stack);
    if (color_now) {
      disp->hdr_seen = true;
      disp->sspp_color_reset_mask = ~0ull;
      if (orig_res_) {
        disp->color_cooldown = 2u;
        SetColorCooldownForDisplay(disp->display_id, 2u);
      }
    } else if (disp->color_cooldown > 0) {
      disp->color_cooldown--;
      SetColorCooldownForDisplay(disp->display_id, disp->color_cooldown);
    }
    if (err == sdm::kErrorNone) {
      if (disp->sspp_color_reset_inflight != 0) {
        disp->sspp_color_reset_mask &= ~disp->sspp_color_reset_inflight;
        disp->sspp_color_reset_inflight = 0;
      }
      if (disp->cwb_cooldown == 0 && disp->color_cooldown == 0) {
        disp->orig_sync_needed = false;
        disp->needs_validate = false;
      }
      NotifyDisplayCommitted(disp->display_id);
    }
    disp->orig_started_this_frame = false;
    disp->orig_needs_commit_sync = false;
  }
  return err;
}
void YasResourceProxy::Purge(sdm::Handle display_ctx) {
  if (DispEntry *disp = FindDisplay(display_ctx)) {
    SpecFenceClear(disp);
    disp->orig_sync_needed = (orig_res_ != nullptr);
    disp->sspp_color_reset_mask = ~0ull;
    disp->sspp_color_reset_inflight = 0;
    disp->needs_validate = true;
    disp->orig_started_this_frame = false;
    disp->orig_needs_commit_sync = false;
  }
  if (orig_res_) orig_res_->Purge(display_ctx);
}
sdm::DisplayError YasResourceProxy::ValidateScaling(const sdm::LayerRect &crop,
                                                    const sdm::LayerRect &dst, bool rotate90,
                                                    sdm::BufferLayout layout,
                                                    bool use_rotator_downscale) {
  if ((GetRustMask() & 0x80u) != 0 && core_count_ > 0) {
    const float src_w = crop.right - crop.left;
    const float src_h = crop.bottom - crop.top;
    const float dst_w = dst.right - dst.left;
    const float dst_h = dst.bottom - dst.top;
    const uint8_t is_ubwc = (layout == sdm::kUBWC) ? 1u : 0u;
    for (size_t i = 0; i < core_count_; i++) {
      int32_t rerr = yas_sdm_validate_scaling(&cores_[i], src_w, src_h, dst_w, dst_h,
                                              rotate90 ? 1u : 0u, is_ubwc,
                                              use_rotator_downscale ? 1u : 0u);
      if (rerr != sdm::kErrorNone) {
        return static_cast<sdm::DisplayError>(rerr);
      }
    }
    return sdm::kErrorNone;
  }
  return orig_res_
             ? orig_res_->ValidateScaling(crop, dst, rotate90, layout, use_rotator_downscale)
             : sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::ValidateAndSetCursorPosition(
    sdm::Handle display_ctx, sdm::DispLayerStack *disp_layer_stack, int x, int y,
    sdm::DisplayConfigVariableInfo *fb_config) {
  return orig_res_ ? orig_res_->ValidateAndSetCursorPosition(display_ctx, disp_layer_stack, x, y,
                                                             fb_config)
                   : sdm::kErrorNotSupported;
}
sdm::DisplayError YasResourceProxy::SetMaxBandwidthMode(sdm::HWBwModes mode) {
  return orig_res_ ? orig_res_->SetMaxBandwidthMode(mode) : sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::GetScaleLutConfig(sdm::HWScaleLutInfo *lut_info) {
  if (orig_res_) {
    return orig_res_->GetScaleLutConfig(lut_info);
  }
  if (!lut_info) {
    return sdm::kErrorParameters;
  }
  const uint8_t qver = (core_count_ > 0) ? cores_[0].qseed3_version : YAS_QSEED3_VER_AUTO;
  YasScaleLutOut out = {};
  if (yas_sdm_qseed3_get_lut_config(qver, &out) != 0) {
    return sdm::kErrorNotSupported;
  }
  lut_info->dir_lut = out.dir_lut;
  lut_info->cir_lut = out.cir_lut;
  lut_info->sep_lut = out.sep_lut;
  lut_info->dir_lut_size = out.dir_lut_size;
  lut_info->cir_lut_size = out.cir_lut_size;
  lut_info->sep_lut_size = out.sep_lut_size;
  return sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::SetDetailEnhancerData(
    sdm::Handle display_ctx, const sdm::DisplayDetailEnhancerData &de_data) {
  return orig_res_ ? orig_res_->SetDetailEnhancerData(display_ctx, de_data) : sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::UpdateSyncHandle(sdm::Handle display_ctx,
                                                     const sdm::SyncPoints &sync_points) {
  if (DispEntry *disp = FindDisplay(display_ctx)) {
    if (sync_points.release_fence) {
      disp->last_commit_release_fence = sync_points.release_fence;
      for (auto &slot : disp->release_fences) {
        if (slot.active) slot.fence = sync_points.release_fence;
      }
    }
    if (sync_points.retire_fence) {
      disp->cached_retire_fence = sync_points.retire_fence;
    }
  }
  return orig_res_ ? orig_res_->UpdateSyncHandle(display_ctx, sync_points) : sdm::kErrorNone;
}
bool YasResourceProxy::IsRotatorSupportedFormat(sdm::LayerBufferFormat format) {
  const uint32_t fmt = static_cast<uint32_t>(format);
  for (size_t i = 0; i < core_count_; i++) {
    if (yas_sdm_is_rotator_format(&cores_[i], fmt) != 0) {
      return true;
    }
  }
  return false;
}
sdm::DisplayError YasResourceProxy::FreeDemuraFetchResources(const int32_t &display_id) {
  return orig_res_ ? orig_res_->FreeDemuraFetchResources(display_id) : sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::GetDemuraFetchResourceCount(
    sdm::MultiDpuDemuraMap *fetch_resource_cnt) {
  return orig_res_ ? orig_res_->GetDemuraFetchResourceCount(fetch_resource_cnt)
                   : sdm::kErrorNotSupported;
}
sdm::DisplayError YasResourceProxy::ReserveDemuraFetchResources(const int32_t &display_id,
                                                                const int8_t &preferred_rect) {
  return orig_res_ ? orig_res_->ReserveDemuraFetchResources(display_id, preferred_rect)
                   : sdm::kErrorNotSupported;
}
sdm::DisplayError YasResourceProxy::GetDemuraFetchResources(
    sdm::Handle display_ctx, std::vector<sdm::FetchResourceList> *frl) {
  return orig_res_ ? orig_res_->GetDemuraFetchResources(display_ctx, frl)
                   : sdm::kErrorNotSupported;
}
sdm::DisplayError YasResourceProxy::ReserveABCFetchResources(const uint32_t &display_id,
                                                             bool is_primary,
                                                             const int8_t &req_cnt) {
  return orig_res_ ? orig_res_->ReserveABCFetchResources(display_id, is_primary, req_cnt)
                   : sdm::kErrorNotSupported;
}
sdm::DisplayError YasResourceProxy::SetMaxSDEClk(sdm::Handle display_ctx, uint32_t clk) {
  if (DispEntry *e = FindDisplay(display_ctx)) {
    e->max_sde_clk = clk;
  }
  return orig_res_ ? orig_res_->SetMaxSDEClk(display_ctx, clk) : sdm::kErrorNone;
}
sdm::DisplayError YasResourceProxy::ForceToneMapConfigure(sdm::Handle display_ctx,
                                                          sdm::DispLayerStack *disp_layer_stack) {
  if (DispEntry *e = FindDisplay(display_ctx)) {
    e->hdr_seen = true;
    e->sspp_color_reset_mask = ~0ull;
    if (orig_res_) {
      e->color_cooldown = 4u;
      SetColorCooldownForDisplay(e->display_id, 4u);
    }
  }
  return orig_res_ ? orig_res_->ForceToneMapConfigure(display_ctx, disp_layer_stack)
                   : sdm::kErrorNone;
}
bool YasResourceProxy::ToneMapQueryRequested(sdm::Handle display_ctx) {
  const DispEntry *disp = FindDisplay(display_ctx);
  if (disp && !disp->hdr_seen && (GetRustMask() & 0x40u) != 0) {
    return false;
  }
  return orig_res_ ? orig_res_->ToneMapQueryRequested(display_ctx) : false;
}
sdm::DisplayError YasResourceProxy::PreCommit(sdm::Handle display_ctx) {
  const DispEntry *disp = FindDisplay(display_ctx);
  if (CanUseM2c(disp) && !disp->orig_needs_commit_sync && !disp->iwe_seen) {
    return sdm::kErrorNone;
  }
  return orig_res_ ? orig_res_->PreCommit(display_ctx) : sdm::kErrorNone;
}
bool YasResourceProxy::HandleCwbTeardown(sdm::Handle display_ctx) {
  if (DispEntry *disp = FindDisplay(display_ctx)) {
    disp->cwb_cooldown = 2u;
    SetCwbCooldownForDisplay(disp->display_id, 2u);
  }
  return orig_res_ ? orig_res_->HandleCwbTeardown(display_ctx) : false;
}
sdm::DisplayError YasResourceProxy::RequestVirtualDisplayId(int32_t *vdisp_id) {
  return orig_res_ ? orig_res_->RequestVirtualDisplayId(vdisp_id) : sdm::kErrorNotSupported;
}
sdm::DisplayError YasResourceProxy::AllocateVirtualDisplayId(int32_t *vdisp_id) {
  return orig_res_ ? orig_res_->AllocateVirtualDisplayId(vdisp_id) : sdm::kErrorNotSupported;
}
sdm::DisplayError YasResourceProxy::DeallocateVirtualDisplayId(int32_t vdisp_id) {
  return orig_res_ ? orig_res_->DeallocateVirtualDisplayId(vdisp_id) : sdm::kErrorNone;
}
void YasResourceProxy::HandleSkipValidate(sdm::Handle display_ctx) {
  const DispEntry *disp = FindDisplay(display_ctx);
  if (CanUseM2c(disp) && !disp->iwe_seen && !disp->orig_needs_commit_sync) {
    return;
  }
  if (orig_res_) orig_res_->HandleSkipValidate(display_ctx);
}
sdm::DisplayError YasResourceProxy::ValidateQoS(sdm::Handle display_ctx,
                                                sdm::DispLayerStack *disp_layer_stack) {
  const DispEntry *disp = FindDisplay(display_ctx);
  if (disp && CanUseM2c(disp) && !disp->orig_needs_commit_sync) {
    return sdm::kErrorNone;
  }
  return orig_res_ ? orig_res_->ValidateQoS(display_ctx, disp_layer_stack) : sdm::kErrorNone;
}
std::string YasResourceProxy::Dump(sdm::Handle display_ctx) {
  return orig_res_ ? orig_res_->Dump(display_ctx) : std::string();
}
uint32_t YasResourceProxy::GetMixerCount(sdm::DisplayId display_id) {
  if (orig_res_) return orig_res_->GetMixerCount(display_id);
  for (uint32_t i = 0; i < kMaxDisplays; i++) {
    if (displays_[i].active &&
        static_cast<int64_t>(displays_[i].display_id) ==
            static_cast<int64_t>(display_id.GetDisplayId())) {
      return displays_[i].lm_split ? 2u : 1u;
    }
  }
  return 1u;
}
sdm::DisplayError YasResourceProxy::SetBlendSpace(sdm::Handle display_ctx,
                                                  const sdm::PrimariesTransfer &blend_space) {
  if (DispEntry *disp = FindDisplay(display_ctx)) {
    disp->blend_space = blend_space;
    if (IsBlendSpaceHdr(blend_space)) {
      disp->hdr_seen = true;
      disp->sspp_color_reset_mask = ~0ull;
      if (orig_res_) {
        disp->color_cooldown = 2u;
        SetColorCooldownForDisplay(disp->display_id, 2u);
      }
    }
  }
  return orig_res_ ? orig_res_->SetBlendSpace(display_ctx, blend_space) : sdm::kErrorNone;
}
void YasResourceProxy::HandleTUITransition(sdm::Handle display_ctx, bool tui_active) {
  if (orig_res_) orig_res_->HandleTUITransition(display_ctx, tui_active);
}
void YasResourceProxy::GetDSConfig(sdm::Handle display_ctx, sdm::HWLayersInfo *hw_layers_info) {
  if (orig_res_) orig_res_->GetDSConfig(display_ctx, hw_layers_info);
}
bool YasResourceProxy::IsDisplayHWAvailable() {
  return orig_res_ ? orig_res_->IsDisplayHWAvailable() : true;
}
sdm::DisplayError YasResourceProxy::GetDefaultQoSData(
    sdm::Handle display_ctx, std::map<uint32_t, sdm::HWQosData> *default_qos_data) {
  const DispEntry *disp = FindDisplay(display_ctx);
  if (default_qos_data && disp && disp->default_qos.valid && (CanUseM2c(disp) || !orig_res_)) {
    sdm::HWQosData q = {};
    FillQosFromYas(disp->default_qos, &q);
    (*default_qos_data)[disp->core_id] = q;
    return sdm::kErrorNone;
  }
  return orig_res_ ? orig_res_->GetDefaultQoSData(display_ctx, default_qos_data)
                   : sdm::kErrorNotSupported;
}
bool YasResourceProxy::IsGPUHWAvailable() {
  return orig_res_ ? orig_res_->IsGPUHWAvailable() : true;
}

}  // namespace yasvara_sdm
