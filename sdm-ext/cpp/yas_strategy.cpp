#include "yas_strategy.h"
#include "orig_loader.h"

#include <log/log.h>
#include <utils/rect.h>

#include <algorithm>
#include <bitset>

#ifndef LOG_TAG
#define LOG_TAG "YasvaraSDM"
#endif

namespace yasvara_sdm {

namespace {

uint32_t ComputeMinBlendingStages(sdm::DisplayId display_id,
                                  const std::vector<sdm::HWResourceInfo> &hw_res_info) {
  uint32_t stages = 11;
  bool found = false;
  std::bitset<8> core_map = display_id.GetCoreIdMap();
  for (const auto &res : hw_res_info) {
    if (res.core_id < 8 && core_map[res.core_id]) {
      stages = found ? std::min(stages, res.num_blending_stages) : res.num_blending_stages;
      found = true;
    }
  }
  return stages > 0 ? stages : 8;
}

YasStrategyConfig BuildStrategyConfig(sdm::DisplayId display_id, sdm::SDMDisplayType type,
                                      const std::vector<sdm::HWResourceInfo> &hw_res_info,
                                      const sdm::DisplayInfoContext &info_ctx,
                                      uint32_t idle_policy) {
  YasStrategyConfig cfg = {};
  cfg.display_id = display_id.GetDisplayId();
  cfg.display_type = static_cast<int32_t>(type);
  cfg.mixer_w = info_ctx.mixer_attributes.width;
  cfg.mixer_h = info_ctx.mixer_attributes.height;
  cfg.fb_w = info_ctx.fb_config.x_pixels;
  cfg.fb_h = info_ctx.fb_config.y_pixels;
  cfg.max_blending_stages = ComputeMinBlendingStages(display_id, hw_res_info);
  cfg.is_video_mode = (info_ctx.hw_panel_info.mode == sdm::kModeVideo) ? 1 : 0;
  cfg.is_primary = info_ctx.hw_panel_info.is_primary_panel ? 1 : 0;
  cfg.idle_fallback_policy = static_cast<uint8_t>(idle_policy & 0xffu);
  cfg.idle_min_layers = 6;
  cfg.panel_flip_h = info_ctx.hw_panel_info.panel_orientation.flip_horizontal ? 1 : 0;
  cfg.panel_flip_v = info_ctx.hw_panel_info.panel_orientation.flip_vertical ? 1 : 0;
  return cfg;
}

void CalculateDstRect(uint32_t dpu_offset, float mixer_width,
                      const sdm::LayerRect &in_rect, sdm::LayerRect *out_rect) {
  float left = (in_rect.left > static_cast<float>(dpu_offset))
                   ? in_rect.left
                   : static_cast<float>(dpu_offset);
  float right = (in_rect.right > static_cast<float>(dpu_offset) + mixer_width)
                    ? static_cast<float>(dpu_offset) + mixer_width
                    : in_rect.right;
  *out_rect = {left - static_cast<float>(dpu_offset), in_rect.top,
               right - static_cast<float>(dpu_offset), in_rect.bottom};
}

// Mirrors SdmPropUtils::CalculateCut (Ghidra 0x2456c8)
void CalculateCut(const sdm::LayerTransform &transform, float *left_cut, float *top_cut,
                  float *right_cut, float *bottom_cut) {
  const int rot = static_cast<int>(transform.rotation);
  if (rot == 90 || rot == 270) {
    float tmp = *left_cut;
    *left_cut = *top_cut;
    *top_cut = *right_cut;
    *right_cut = *bottom_cut;
    *bottom_cut = tmp;
  }
  if (transform.flip_horizontal) {
    std::swap(*left_cut, *right_cut);
  }
  if (transform.flip_vertical) {
    std::swap(*top_cut, *bottom_cut);
  }
}

// Mirrors SdmPropUtils::CalculateCropRects (Ghidra 0x245748):
// Clips dst_rect to scissor bounds and proportionally crops src_rect (accounting for transform).
void CalculateCropRects(const sdm::LayerRect &scissor, sdm::Layer *layer) {
  if (!layer || layer->flags.is_demura || layer->flags.is_abc) return;
  sdm::LayerRect &dst = layer->dst_rect;
  sdm::LayerRect &src = layer->src_rect;
  const float orig_l = dst.left;
  const float orig_t = dst.top;
  const float orig_r = dst.right;
  const float orig_b = dst.bottom;
  const float dst_w = orig_r - orig_l;
  const float dst_h = orig_b - orig_t;
  if (dst_w <= 0.0f || dst_h <= 0.0f) return;

  float left_cut = 0.0f, right_cut = 0.0f, top_cut = 0.0f, bottom_cut = 0.0f;
  bool clipped = false;
  if (orig_l < scissor.left) {
    dst.left = scissor.left;
    left_cut = (scissor.left - orig_l) / dst_w;
    clipped = true;
  }
  if (orig_r > scissor.right) {
    dst.right = scissor.right;
    right_cut = (orig_r - scissor.right) / dst_w;
    clipped = true;
  }
  if (orig_t < scissor.top) {
    dst.top = scissor.top;
    top_cut = (scissor.top - orig_t) / dst_h;
    clipped = true;
  }
  if (orig_b > scissor.bottom) {
    dst.bottom = scissor.bottom;
    bottom_cut = (orig_b - scissor.bottom) / dst_h;
    clipped = true;
  }
  if (!clipped) return;

  if (!layer->flags.solid_fill && sdm::IsValid(src)) {
    const float src_w = src.right - src.left;
    const float src_h = src.bottom - src.top;
    CalculateCut(layer->transform, &left_cut, &top_cut, &right_cut, &bottom_cut);
    src.left += src_w * left_cut;
    src.right -= src_w * right_cut;
    src.top += src_h * top_cut;
    src.bottom -= src_h * bottom_cut;
    const uint32_t align = 1;
    sdm::Normalize(align, align, &src);
  }
  const uint32_t align = 1;
  sdm::Normalize(align, align, &dst);
}

// Mirrors StrategyImpl::UpdateBlendType (Ghidra 0x1d8528):
// Upgrades Premultiplied full-alpha layers to Opaque when no lower hw_layer overlaps them.
void UpdateBlendType(std::vector<sdm::Layer> *hw_layers) {
  if (!hw_layers || hw_layers->empty()) return;
  for (int i = static_cast<int>(hw_layers->size()) - 1; i >= 0; i--) {
    sdm::Layer &cur = (*hw_layers)[static_cast<size_t>(i)];
    if (!cur.flags.solid_fill && !cur.flags.is_noise && cur.plane_alpha == 0xffff &&
        cur.blending == sdm::kBlendingPremultiplied) {
      bool overlaps_below = false;
      for (int j = i - 1; j >= 0; j--) {
        sdm::LayerRect inter = sdm::Intersection(cur.dst_rect, (*hw_layers)[static_cast<size_t>(j)].dst_rect);
        if (sdm::IsValid(inter)) {
          overlaps_below = true;
          break;
        }
      }
      if (!overlaps_below) {
        cur.blending = sdm::kBlendingOpaque;
      }
    }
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

}  // namespace

YasStrategy::YasStrategy(sdm::DisplayId display_id, sdm::SDMDisplayType type,
                         const std::vector<sdm::HWResourceInfo> &hw_res_info,
                         const sdm::DisplayInfoContext &info_ctx,
                         const sdm::DisplayDeviceContext &device_ctx,
                         sdm::ExtensionInterface *orig_ext,
                         sdm::StrategyInterface *orig_strategy)
    : display_id_(display_id),
      display_type_(type),
      info_ctx_(info_ctx),
      device_ctx_(device_ctx),
      hw_res_info_(hw_res_info),
      orig_ext_(orig_ext),
      orig_strategy_(orig_strategy),
      last_idle_policy_(GetIdlePolicy()) {
  YasStrategyConfig cfg = BuildStrategyConfig(display_id_, display_type_, hw_res_info_,
                                              info_ctx_, last_idle_policy_);
  rust_handle_ = yas_sdm_strategy_create(&cfg);
  ALOGI("YasStrategy created disp=%d type=%d rust_handle=%d orig=%p mixer=%ux%u vid=%u",
        cfg.display_id, cfg.display_type, rust_handle_, orig_strategy_,
        cfg.mixer_w, cfg.mixer_h, cfg.is_video_mode);
}

YasStrategy::~YasStrategy() {
  if (rust_handle_ >= 0) {
    yas_sdm_strategy_destroy(rust_handle_);
    rust_handle_ = -1;
  }
  if (orig_strategy_ && orig_ext_) {
    orig_ext_->DestroyStrategyExtn(orig_strategy_);
    orig_strategy_ = nullptr;
  }
}

void YasStrategy::RefreshConfig(const sdm::DisplayInfoContext &info_ctx,
                                const sdm::DisplayDeviceContext &device_ctx,
                                const std::vector<sdm::HWResourceInfo> &hw_res_info) {
  info_ctx_ = info_ctx;
  device_ctx_ = device_ctx;
  hw_res_info_ = hw_res_info;
  last_idle_policy_ = GetIdlePolicy();
  if (rust_handle_ >= 0) {
    YasStrategyConfig cfg = BuildStrategyConfig(display_id_, display_type_, hw_res_info_,
                                                info_ctx_, last_idle_policy_);
    yas_sdm_strategy_reconfigure(rust_handle_, &cfg);
  }
}

bool YasStrategy::ShouldUseRustForFrame(const sdm::DispLayerStack *dls,
                                        uint32_t *reason_out) const {
  auto fail = [&](uint32_t bit) -> bool {
    if (reason_out) *reason_out = bit;
    return false;
  };
  if (rust_handle_ < 0 || !dls || !dls->stack) return fail(1u << 0);
  const uint32_t mask = GetRustMask();
  if ((mask & 0x2u) == 0) return fail(1u << 1);

  // For single-DPU physical displays, handle standard UI/scroll/shade/blur/game/FOD frames in Rust.
  // Delegate rare/specialized paths (HDR tonemapping, CWB, virtual display, stitch, demura, IWE,
  // multi-DPU split, >32 layers) to orig_strategy_ when available.
  if (orig_strategy_) {
    if (display_type_ == sdm::kVirtual) return fail(1u << 2);
    if (dls->info.size() != 1) return fail(1u << 3);
    if (dls->stack->output_buffer != nullptr) return fail(1u << 4);
    if (dls->stack->flags.hdr_present || dls->stack->tonemapper_active) return fail(1u << 5);
    if (IsBlendSpaceHdr(blend_space_) || IsBlendSpaceHdr(dls->stack->blend_cs)) return fail(1u << 5);
    if (dls->stack->flags.stitch_present || dls->stack->flags.demura_present ||
        dls->stack->flags.noise_present || dls->stack->flags.s3d_mode_present) {
      return fail(1u << 6);
    }
    if (dls->stack_info.cwb_present || dls->stack_info.stitch_present ||
        dls->stack_info.demura_present || dls->stack_info.iwe_target_index >= 0 ||
        dls->stack_info.enable_cac) {
      return fail(1u << 7);
    }
    sdm::DisplayId did = display_id_;
    const int32_t raw_id = did.GetDisplayId();
    if (HasPendingCwbForDisplay(raw_id)) return fail(1u << 8);
    if (IsCwbCoolingDownForDisplay(raw_id)) return fail(1u << 9);
    if (IsColorCoolingDownForDisplay(raw_id)) return fail(1u << 11);
    if (dls->stack_info.app_layer_count > YAS_SDM_MAX_LAYERS) return fail(1u << 10);
    const sdm::PrimariesTransfer &bs =
        (blend_space_.primaries != 0 || blend_space_.transfer != 0) ? blend_space_
                                                                    : dls->stack->blend_cs;
    const size_t n = std::min<size_t>(
        dls->stack_info.app_layer_count,
        std::min<size_t>(dls->stack->layers.size(), YAS_SDM_MAX_LAYERS));
    for (size_t i = 0; i < n; i++) {
      const sdm::Layer *l = dls->stack->layers[i];
      if (l && LayerNeedsColorPipeline(*l, bs)) return fail(1u << 12);
    }
    const int32_t fbt_idx = dls->stack_info.gpu_target_index;
    if (fbt_idx >= 0 && static_cast<size_t>(fbt_idx) < dls->stack->layers.size()) {
      const sdm::Layer *fbt = dls->stack->layers[static_cast<size_t>(fbt_idx)];
      if (fbt && LayerNeedsColorPipeline(*fbt, bs)) return fail(1u << 12);
    }
  }
  if (reason_out) *reason_out = 0;
  return true;
}

void YasStrategy::PackFrameInput(YasStrategyFrameIn *out) const {
  *out = {};
  if (!cur_stack_ || !cur_stack_->stack) return;
  const sdm::LayerStack *stack = cur_stack_->stack;
  const sdm::LayerStackInfo &si = cur_stack_->stack_info;

  uint32_t n = si.app_layer_count;
  if (n > stack->layers.size()) n = static_cast<uint32_t>(stack->layers.size());
  if (n > YAS_SDM_MAX_LAYERS) n = YAS_SDM_MAX_LAYERS;

  out->app_layer_count = n;
  out->gpu_target_index = si.gpu_target_index;
  out->max_layers = cur_constraints_ ? cur_constraints_->max_layers : 11;

  uint32_t sf = 0;
  if (stack->flags.geometry_changed) sf |= YAS_SFLAG_GEOMETRY_CHANGED;
  if (stack->flags.attributes_changed) sf |= YAS_SFLAG_ATTRIBUTES_CHANGED;
  if (stack->needs_validate) sf |= YAS_SFLAG_NEEDS_VALIDATE;
  if (stack->flags.hdr_present) sf |= YAS_SFLAG_HDR_PRESENT;
  if (si.cwb_present) sf |= YAS_SFLAG_CWB_PRESENT;
  if (si.stitch_present) sf |= YAS_SFLAG_STITCH_PRESENT;
  if (si.demura_present) sf |= YAS_SFLAG_DEMURA_PRESENT;
  if (stack->flags.secure_present) sf |= YAS_SFLAG_SECURE_PRESENT;
  if (stack->validate_only) sf |= YAS_SFLAG_VALIDATE_ONLY;
  if (stack->client_incompatible) sf |= YAS_SFLAG_CLIENT_INCOMPATIBLE;
  if (stack->flags.skip_present) sf |= YAS_SFLAG_SKIP_PRESENT;
  if (stack->flags.animating) sf |= YAS_SFLAG_ANIMATING;
  if (stack->flags.advance_fb_present) sf |= YAS_SFLAG_ADVANCE_FB_PRESENT;
  if (stack->flags.single_buffered_layer_present) sf |= YAS_SFLAG_SINGLE_BUF_PRESENT;
  if (stack->solid_fill_enabled) sf |= YAS_SFLAG_SOLID_FILL_ENABLED;
  if (stack->tonemapper_active) sf |= YAS_SFLAG_TONEMAPPER_ACTIVE;
  if (draw_method_ != sdm::kDrawDefault && last_trigger_async_commit_) {
    sf |= YAS_SFLAG_ALLOW_SKIP_VALIDATE;
  }
  {
    sdm::DisplayId did = display_id_;
    const uint64_t cur_seq = GetDisplayCommitSeq(did.GetDisplayId());
    if (cached_fb_ready_ && has_committed_stop_ && cur_seq != last_stop_commit_seq_) {
      sf |= YAS_SFLAG_CACHED_FB_READY;
    }
  }
  if (si.gpu_target_index >= 0 &&
      static_cast<size_t>(si.gpu_target_index) < stack->layers.size()) {
    const sdm::Layer *fbt = stack->layers[static_cast<size_t>(si.gpu_target_index)];
    if (fbt) {
      if (fbt->geometry_changes != 0) {
        sf |= YAS_SFLAG_FBT_NEEDS_VALIDATE;
      }
      const uint32_t fbt_um = static_cast<uint32_t>(fbt->update_mask.to_ulong()) & 0x7fu;
      if (fbt_um != 0) {
        const bool is_vid = (info_ctx_.hw_panel_info.mode == sdm::kModeVideo);
        if (fbt_um == (1u << 6)) {
          sf |= YAS_SFLAG_FBT_CONTENT_META;
        } else if (!(is_vid && fbt_um == (1u << 2))) {
          sf |= YAS_SFLAG_FBT_NEEDS_VALIDATE;
        }
      }
      if (fbt->input_buffer.width > 0 && fbt->input_buffer.height > 0 &&
          fbt->input_buffer.buffer_id != 0 && fbt->input_buffer.planes[0].fd >= 0) {
        sf |= YAS_SFLAG_FBT_VALID;
        uint64_t sig = static_cast<uint64_t>(fbt->input_buffer.format) + 1u;
        sig = (sig * 1315423911ULL) ^ (static_cast<uint64_t>(fbt->input_buffer.width) << 16) ^
              static_cast<uint64_t>(fbt->input_buffer.height);
        sig = (sig * 1315423911ULL) ^
              (static_cast<uint64_t>(fbt->input_buffer.dataspace.colorPrimaries) << 24) ^
              (static_cast<uint64_t>(fbt->input_buffer.dataspace.transfer) << 8) ^
              static_cast<uint64_t>(fbt->input_buffer.dataspace.range);
        // A different buffer slot with the same geometry is still a different framebuffer.
        sig = (sig * 1315423911ULL) ^ static_cast<uint64_t>(fbt->input_buffer.handle_id);
        out->fbt_sig = sig ? sig : 1ULL;
      }
    }
  }
  out->stack_flags = sf;

  if (cur_constraints_) {
    out->safe_mode = cur_constraints_->safe_mode ? 1 : 0;
    out->idle_timeout = cur_constraints_->idle_timeout ? 1 : 0;
    out->gpu_fallback_mode = cur_constraints_->gpu_fallback_mode ? 1 : 0;
    out->tonemapping_query_mandatory = cur_constraints_->tonemapping_query_mandatory ? 1 : 0;
    out->contention_count = cur_constraints_->feedback.contention_count_;
    const auto &clist = cur_constraints_->feedback.contention_list_;
    uint8_t clen = static_cast<uint8_t>(std::min<size_t>(clist.size(), YAS_SDM_MAX_LAYERS));
    out->contention_len = clen;
    for (uint8_t k = 0; k < clen; k++) {
      out->contention_list[k] = clist[k];
    }
  }

  for (uint32_t i = 0; i < n; i++) {
    const sdm::Layer *l = stack->layers[i];
    if (!l) continue;
    YasLayerIn &dst = out->layers[i];
    dst.layer_id = l->layer_id;
    dst.src_rect = {l->src_rect.left, l->src_rect.top, l->src_rect.right, l->src_rect.bottom};
    dst.dst_rect = {l->dst_rect.left, l->dst_rect.top, l->dst_rect.right, l->dst_rect.bottom};
    dst.blending = static_cast<int32_t>(l->blending);
    dst.plane_alpha = l->plane_alpha;
    dst.solid_fill_color = l->solid_fill_color;
    dst.geometry_changes = l->geometry_changes;
    dst.update_mask = static_cast<uint32_t>(l->update_mask.to_ulong());
    dst.initial_comp = static_cast<int32_t>(l->composition);
    dst.frame_rate = l->frame_rate;
    dst.buffer_id = l->input_buffer.buffer_id;
    dst.handle_id = l->input_buffer.handle_id;
    dst.format = static_cast<uint32_t>(l->input_buffer.format);
    dst.buf_w = l->input_buffer.width;
    dst.buf_h = l->input_buffer.height;
    dst._pad_l = 0;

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
    if (l->flags.single_buffer) lf |= YAS_LFLAG_SINGLE_BUFFER;
    if (l->flags.color_transform) lf |= YAS_LFLAG_COLOR_TRANSFORM;
    if (l->flags.is_game || l->input_buffer.flags.game) lf |= YAS_LFLAG_IS_GAME;
    if (l->flags.sde_preferred) lf |= YAS_LFLAG_SDE_PREFERRED;
    if (l->flags.is_demura || l->input_buffer.flags.demura) lf |= YAS_LFLAG_IS_DEMURA;
    if (l->flags.is_abc) lf |= YAS_LFLAG_IS_ABC;
    if (l->flags.compatible) lf |= YAS_LFLAG_COMPATIBLE;
    if (l->flags.is_noise) lf |= YAS_LFLAG_IS_NOISE;
    if (l->flags.is_cwb) lf |= YAS_LFLAG_IS_CWB;
    if (l->flags.front_buffer) lf |= YAS_LFLAG_FRONT_BUFFER;
    if (l->input_buffer.flags.secure || l->input_buffer.flags.secure_display ||
        l->input_buffer.flags.secure_camera) {
      lf |= YAS_LFLAG_SECURE;
    }
    if (l->input_buffer.flags.hdr) lf |= YAS_LFLAG_HDR;
    if (l->input_buffer.flags.video) lf |= YAS_LFLAG_YUV;
    if (l->input_buffer.flags.mask_layer) lf |= YAS_LFLAG_MASK_LAYER;
    if (l->input_buffer.planes[0].fd >= 0) lf |= YAS_LFLAG_VALID_FD;
    if (l->input_buffer.flags.secure_camera) lf |= YAS_LFLAG_SECURE_CAMERA;
    bool is_rc_handled = l->request.flags.rc;
    if (!is_rc_handled && si.rc_config && l->input_buffer.flags.mask_layer) {
      const uint32_t lid32 = static_cast<uint32_t>(l->layer_id);
      for (uint32_t rc_id : si.rc_layers_info.rc_hw_layer_idx) {
        if (rc_id == lid32) {
          is_rc_handled = true;
          break;
        }
      }
    }
    if (is_rc_handled) {
      lf |= YAS_LFLAG_RC_HANDLED;
    } else if (l->input_buffer.format == sdm::kFormatA8 || l->input_buffer.flags.mask_layer) {
      // A8 / display decoration mask without RC HW must not be routed to SSPP SDE pipes.
      lf |= YAS_LFLAG_UNSUPPORTED_PRECHECK;
    }
    if (!is_rc_handled && cur_constraints_ &&
        i < cur_constraints_->feedback.unsupported_list_.size() &&
        cur_constraints_->feedback.unsupported_list_[i]) {
      lf |= YAS_LFLAG_UNSUPPORTED_PRECHECK;
    }
    dst.flags = lf;
  }
}

void YasStrategy::ApplyPlanToStack(const YasStrategyPlanOut &plan) {
  sdm::LayerStack *stack = cur_stack_->stack;
  const uint32_t app_cnt = std::min<uint32_t>(
      cur_stack_->stack_info.app_layer_count,
      std::min<uint32_t>(static_cast<uint32_t>(stack->layers.size()), YAS_SDM_MAX_LAYERS));

  // 1. Write per-layer composition decisions (preserving RC mask request flag).
  for (uint32_t i = 0; i < app_cnt; i++) {
    sdm::Layer *l = stack->layers[i];
    if (!l) continue;
    l->composition = static_cast<sdm::LayerComposition>(plan.layer_comp[i]);
    if (!l->request.flags.rc) {
      l->request.flags.request_flags = 0;
    }
  }

  // 2. Populate HWLayersInfo directly and keep comp_stack = nullptr so ResourceImpl::Prepare
  //    skips Qualcomm's 12.6 KB/layer SplitCompStack double-copy path completely!
  //    CRITICAL (StrategyImpl::GetNextStrategy:1453): do_hw_validate MUST be false when
  //    draw_method != kDrawDefault (UnifiedDraw / UnifiedWithGPUTarget), otherwise DisplayBase::Prepare
  //    runs HWDeviceDRM::Validate() on pre-commit buffers every frame and corrupts DRM plane state!
  cur_stack_->stack_info.comp_stack = nullptr;
  cur_stack_->stack_info.do_hw_validate = (draw_method_ == sdm::kDrawDefault);
  cur_stack_->stack_info.common_info.blend_cs = blend_space_;
  stack->blend_cs = blend_space_;

  const float mixer_w = static_cast<float>(info_ctx_.mixer_attributes.width);
  const float mixer_h = static_cast<float>(info_ctx_.mixer_attributes.height);
  const float fb_w = static_cast<float>(info_ctx_.fb_config.x_pixels);
  const float fb_h = static_cast<float>(info_ctx_.fb_config.y_pixels);
  const bool need_scale = (fb_w > 0.0f && fb_h > 0.0f && (fb_w != mixer_w || fb_h != mixer_h));
  const bool flip_h = info_ctx_.hw_panel_info.panel_orientation.flip_horizontal;
  const bool flip_v = info_ctx_.hw_panel_info.panel_orientation.flip_vertical;
  const sdm::LayerRect src_domain{0.0f, 0.0f, fb_w, fb_h};
  const sdm::LayerRect dst_domain{0.0f, 0.0f, mixer_w, mixer_h};

  for (auto &entry : cur_stack_->info) {
    sdm::HWLayersInfo &hw = entry.second;
    hw.hw_layers.clear();
    hw.layer_exts.clear();
    hw.index.clear();
    hw.roi_index.clear();
    for (uint32_t c = 0; c < sdm::kMaxSDELayers; c++) {
      hw.config[c] = {};
    }
    hw.common_info = &cur_stack_->stack_info.common_info;
    hw.flags = stack->flags;
    hw.blend_cs = blend_space_;

    const auto dev_it = device_ctx_.find(entry.first);
    const float dpu_lm_w = (dev_it != device_ctx_.end())
                               ? static_cast<float>(dev_it->second.mixer_attributes.width)
                               : mixer_w;
    const uint32_t dpu_offset = entry.first * static_cast<uint32_t>(dpu_lm_w);
    const sdm::LayerRect scissor{0.0f, 0.0f, dpu_lm_w, mixer_h};

    for (uint8_t h = 0; h < plan.hw_count && h < YAS_SDM_MAX_LAYERS; h++) {
      const int32_t idx = plan.hw_indices[h];
      if (idx < 0 || static_cast<size_t>(idx) >= stack->layers.size()) continue;
      const sdm::Layer *src_layer = stack->layers[static_cast<size_t>(idx)];
      if (!src_layer) continue;

      hw.hw_layers.emplace_back(*src_layer);
      sdm::Layer &dst_layer = hw.hw_layers.back();
      // Mirrors StrategyImpl::UpdateHWLayersInfo:8105-8119 & SdmPropUtils:2936-2940
      dst_layer.flags.updating =
          (src_layer->flags.single_buffer || src_layer->flags.front_buffer ||
           stack->flags.geometry_changed || src_layer->flags.updating)
              ? 1
              : 0;
      if (flip_h || flip_v) {
        dst_layer.transform.flip_horizontal ^= flip_h;
        dst_layer.transform.flip_vertical ^= flip_v;
        sdm::TransformHV(src_domain, dst_layer.dst_rect, dst_layer.transform, &dst_layer.dst_rect);
      }
      if (need_scale) {
        sdm::MapRect(src_domain, dst_domain, dst_layer.dst_rect, &dst_layer.dst_rect);
      }
      if (dpu_offset > 0 || dpu_lm_w != mixer_w) {
        CalculateDstRect(dpu_offset, dpu_lm_w, dst_layer.dst_rect, &dst_layer.dst_rect);
      }
      CalculateCropRects(scissor, &dst_layer);
      hw.layer_exts.emplace_back();
      hw.index.push_back(static_cast<uint32_t>(idx));
      hw.roi_index.push_back(0);
    }
    UpdateBlendType(&hw.hw_layers);
  }
}

sdm::DisplayError YasStrategy::Start(sdm::DispLayerStack *disp_layer_stack, uint32_t *max_attempts,
                                     sdm::StrategyConstraints *constraints) {
  if (!disp_layer_stack || !max_attempts || !constraints) {
    return sdm::kErrorParameters;
  }
  cur_stack_ = disp_layer_stack;
  cur_constraints_ = constraints;

  // Live idle policy refresh (lock-free property serial check)
  const uint32_t cur_idle = GetIdlePolicy();
  if (cur_idle != last_idle_policy_) {
    last_idle_policy_ = cur_idle;
    YasStrategyConfig cfg = BuildStrategyConfig(display_id_, display_type_, hw_res_info_,
                                                info_ctx_, last_idle_policy_);
    if (rust_handle_ >= 0) {
      yas_sdm_strategy_reconfigure(rust_handle_, &cfg);
    }
  }

  uint32_t fallback_reason = 0;
  const bool use_rust = ShouldUseRustForFrame(disp_layer_stack, &fallback_reason);
  if (!use_rust) {
    if (cycle_using_rust_) {
      // CRITICAL (Ghidra StrategyImpl::NeedsFrameBufferRefresh:10104):
      // orig_strategy_'s CacheManager is NOT cleared by Purge()! If we transition Rust -> orig
      // (e.g. on RegionSamplingThread CWB) with geometry_changed == 0, orig_strategy_ reads stale
      // CacheManager state and fires cached_fbt (async=1) using YasStrategy's cached_framebuffer_
      // which may not contain StatusBar/Taskbar/UI — causing a 1-frame UI vanish/flicker!
      // Setting geometry_changed=1 & client_incompatible=true on the transition frame forces
      // orig_strategy_ to full-validate, refresh FBT, and overwrite CacheManager cleanly.
      if (rust_handle_ >= 0) {
        yas_sdm_strategy_purge(rust_handle_);
      }
      if (orig_strategy_) {
        orig_strategy_->Purge();
      }
      if (disp_layer_stack->stack) {
        disp_layer_stack->stack->flags.geometry_changed = 1;
        disp_layer_stack->stack->client_incompatible = true;
      }
    }
    cycle_using_rust_ = false;
    has_committed_stop_ = false;
    cached_fb_ready_ = false;
    last_trigger_async_commit_ = false;
    has_prev_gpu_count_ = false;
    return orig_strategy_ ? orig_strategy_->Start(disp_layer_stack, max_attempts, constraints)
                          : sdm::kErrorNotSupported;
  }

  if (!cycle_using_rust_) {
    // Switching from orig -> Rust: force full validate on transition frame
    yas_sdm_strategy_purge(rust_handle_);
    has_committed_stop_ = false;
    cached_fb_ready_ = false;
    last_trigger_async_commit_ = false;
    has_prev_gpu_count_ = false;
    if (orig_strategy_) orig_strategy_->Purge();
  }
  cycle_using_rust_ = true;
  cycle_attempt_ = 0;

  YasStrategyFrameIn fin;
  PackFrameInput(&fin);
  int32_t err = yas_sdm_strategy_start(rust_handle_, &fin, max_attempts);
  if (err == sdm::kErrorNone) {
    disp_layer_stack->stack_info.common_info.updates_mask.set(sdm::kSwapBuffers);
  } else if (err == sdm::kErrorNeedsValidate) {
    disp_layer_stack->stack_info.common_info.updates_mask.set(sdm::kUpdateResources);
  }
  return static_cast<sdm::DisplayError>(err);
}

sdm::DisplayError YasStrategy::GetNextStrategy() {
  if (!cycle_using_rust_) {
    return orig_strategy_ ? orig_strategy_->GetNextStrategy() : sdm::kErrorNotSupported;
  }
  if (!cur_stack_ || !cur_stack_->stack) {
    return sdm::kErrorParameters;
  }

  YasStrategyFrameIn fin;
  PackFrameInput(&fin);
  YasStrategyPlanOut plan = {};
  int32_t err = yas_sdm_strategy_next(rust_handle_, &fin, &plan);
  if ((GetRustMask() & 0x8u) != 0 && (cycle_attempt_ > 0 || (log_counter_ % 120u) == 0u)) {
    uint32_t unsup = 0, skips = 0;
    for (uint32_t i = 0; i < fin.app_layer_count; i++) {
      if (fin.layers[i].flags & YAS_LFLAG_UNSUPPORTED_PRECHECK) unsup |= (1u << i);
      if (fin.layers[i].flags & YAS_LFLAG_SKIP) skips |= (1u << i);
    }
    ALOGW("YasStrategy[%d] att=%u err=%d kind=%u hw=%u gpu=%u app=%u max=%u sf=0x%x fbt=0x%llx safe=%u idle=%u gpufb=%u skip=0x%x unsup=0x%x cont=%u/%u rc_cfg=%d rc_n=%zu",
          display_id_.GetDisplayId(), cycle_attempt_, err, plan.strategy_kind, plan.hw_count,
          plan.has_gpu_layers, fin.app_layer_count, fin.max_layers, fin.stack_flags,
          static_cast<unsigned long long>(fin.fbt_sig), fin.safe_mode,
          fin.idle_timeout, fin.gpu_fallback_mode, skips, unsup,
          fin.contention_count, fin.contention_len,
          cur_stack_->stack_info.rc_config ? 1 : 0,
          cur_stack_->stack_info.rc_layers_info.rc_hw_layer_idx.size());
    if ((log_counter_ % 120u) == 0u) {
      for (uint32_t i = 0; i < fin.app_layer_count; i++) {
        const sdm::Layer *l = cur_stack_->stack->layers[i];
        if (!l) continue;
        ALOGW("  L[%u] id=%llu fmt=%d bflags=0x%x lflags=0x%x req=0x%x gc=0x%x um=0x%x comp=%d->%d dst=[%.0f,%.0f,%.0f,%.0f]",
              i, static_cast<unsigned long long>(l->layer_id),
              static_cast<int>(l->input_buffer.format), l->input_buffer.flags.flags,
              l->flags.flags, l->request.flags.request_flags, l->geometry_changes,
              fin.layers[i].update_mask, fin.layers[i].initial_comp,
              plan.layer_comp[i], l->dst_rect.left, l->dst_rect.top,
              l->dst_rect.right, l->dst_rect.bottom);
      }
    }
  }
  cycle_attempt_++;
  if (err != sdm::kErrorNone) {
    return static_cast<sdm::DisplayError>(err);
  }
  last_plan_has_gpu_ = (plan.has_gpu_layers != 0);
  ApplyPlanToStack(plan);
  return sdm::kErrorNone;
}

sdm::DisplayError YasStrategy::Stop() {
  if (!cycle_using_rust_) {
    return orig_strategy_ ? orig_strategy_->Stop() : sdm::kErrorNone;
  }
  YasStrategyFrameIn fin;
  PackFrameInput(&fin);
  const int32_t raw_id = display_id_.GetDisplayId();
  const uint64_t cur_commit_seq = GetDisplayCommitSeq(raw_id);
  const bool committed_since_last_stop =
      has_committed_stop_ && (cur_commit_seq != last_stop_commit_seq_);
  uint8_t cached_fbt_bits = 0;
  int32_t err = yas_sdm_strategy_stop(rust_handle_, &fin, &cached_fbt_bits);
  const bool validate_only = cur_stack_ && cur_stack_->stack && cur_stack_->stack->validate_only;
  const bool geom_changed =
      cur_stack_ && cur_stack_->stack && cur_stack_->stack->flags.geometry_changed;
  const uint8_t cfbt_reason = static_cast<uint8_t>(cached_fbt_bits >> 1);
  const bool cached_fbt = (draw_method_ == sdm::kDrawUnifiedWithGPUTarget) &&
                          ((cached_fbt_bits & 1u) != 0) && cached_fb_ready_ &&
                          committed_since_last_stop && !validate_only && !geom_changed;
  if (cached_fbt) {
    ALOGV("cfbt_hit: reason=%u dm=%d ready=%d comm=%d sf=0x%x",
          static_cast<unsigned>(cfbt_reason),
          static_cast<int>(draw_method_), cached_fb_ready_, committed_since_last_stop,
          fin.stack_flags);
  }
  if (!validate_only) {
    last_stop_commit_seq_ = cur_commit_seq;
    has_committed_stop_ = true;
  }

  if (cur_stack_ && cur_stack_->stack) {
    sdm::LayerStack *stack = cur_stack_->stack;
    const uint32_t app_cnt = std::min<uint32_t>(
        cur_stack_->stack_info.app_layer_count,
        static_cast<uint32_t>(stack->layers.size()));

    // 1. Apply cached_fbt flip and secure_camera GPU drop (StrategyImpl::Stop:1518-1540)
    for (uint32_t i = 0; i < app_cnt; i++) {
      sdm::Layer *l = stack->layers[i];
      if (!l) continue;
      if (l->input_buffer.flags.secure_camera) {
        if (l->composition == sdm::kCompositionGPU) {
          l->composition = sdm::kCompositionNone;
        }
      } else if (cached_fbt && l->composition == sdm::kCompositionGPU) {
        l->composition = sdm::kCompositionSDE;
      }
    }

    // 2. Sync hw_layers[h].composition from stack->layers (StrategyImpl::Stop:1547-1565)
    for (auto &entry : cur_stack_->info) {
      sdm::HWLayersInfo &hw = entry.second;
      const size_t hcount = std::min(hw.hw_layers.size(), hw.index.size());
      for (size_t h = 0; h < hcount; h++) {
        const uint32_t sidx = hw.index[h];
        if (sidx < stack->layers.size() && stack->layers[sidx]) {
          hw.hw_layers[h].composition = stack->layers[sidx]->composition;
        }
      }
    }

    // 3. Exact StrategyImpl::SetDrawOutcome() (Ghidra 0x1d556c..0x1d58f4)
    cur_stack_->stack_info.common_info.set_idle_time_ms = 0;
    uint32_t gpu_comp_count = 0;
    bool all_gpu_compatible = true;
    for (uint32_t i = 0; i < app_cnt; i++) {
      const sdm::Layer *l = stack->layers[i];
      if (l && l->composition == sdm::kCompositionGPU) {
        gpu_comp_count++;
        all_gpu_compatible = all_gpu_compatible && l->flags.compatible;
      }
    }
    if (!validate_only) {
      if (gpu_comp_count > 0) {
        cached_fb_ready_ = true;
      } else if (!cached_fbt) {
        cached_fb_ready_ = false;
      }
    }

    bool async_ok = false;
    if (draw_method_ != sdm::kDrawDefault && !stack->validate_only) {
      bool valid_buffers = true;
      for (const auto &entry : cur_stack_->info) {
        for (const sdm::Layer &hl : entry.second.hw_layers) {
          if (hl.input_buffer.planes[0].fd < 0 && !hl.flags.solid_fill) {
            valid_buffers = false;
            break;
          }
        }
        if (!valid_buffers) break;
      }

      if (valid_buffers) {
        if (has_prev_gpu_count_ && prev_gpu_comp_count_ != gpu_comp_count) {
          stack->client_incompatible = true;
        }
        prev_gpu_comp_count_ = gpu_comp_count;
        has_prev_gpu_count_ = true;

        if (!(stack->client_incompatible && gpu_comp_count > 0)) {
          if (draw_method_ == sdm::kDrawUnified) {
            async_ok = (gpu_comp_count == 0);
          } else {
            async_ok = (gpu_comp_count == 0) ||
                       (all_gpu_compatible && stack->flags.advance_fb_present);
          }
        }
      }
    }
    cur_stack_->stack_info.trigger_async_commit = async_ok;
    last_trigger_async_commit_ = async_ok;
  }

  if ((GetRustMask() & 0x8u) != 0 && (++log_counter_ % 120u) == 0u) {
    YasStrategyStats st = {};
    yas_sdm_strategy_get_stats(rust_handle_, &st);
    ALOGW("RustStrategy disp=%d frames=%llu skip=%llu cfbt=%llu(r=%u) sde=%llu mixed=%llu safe=%llu gpu=%llu idle_sup=%llu culled=%llu retries=%llu",
          display_id_.GetDisplayId(),
          static_cast<unsigned long long>(st.frames_total),
          static_cast<unsigned long long>(st.skip_validate_hits),
          static_cast<unsigned long long>(st.cached_fbt_hits),
          static_cast<unsigned>(cfbt_reason),
          static_cast<unsigned long long>(st.sde_only_frames),
          static_cast<unsigned long long>(st.mixed_frames),
          static_cast<unsigned long long>(st.safe_mode_frames),
          static_cast<unsigned long long>(st.gpu_only_frames),
          static_cast<unsigned long long>(st.idle_suppressed),
          static_cast<unsigned long long>(st.occluded_layers_culled),
          static_cast<unsigned long long>(st.retry_attempts));
  }
  return static_cast<sdm::DisplayError>(err);
}

sdm::DisplayError YasStrategy::SetDrawMethod(const sdm::DisplayDrawMethod &draw_method) {
  draw_method_ = draw_method;
  if (orig_strategy_) orig_strategy_->SetDrawMethod(draw_method);
  return sdm::kErrorNone;
}

sdm::DisplayError YasStrategy::Reconfigure(sdm::DisplayInfoContext &info_ctx,
                                           sdm::DisplayDeviceContext &device_ctx,
                                           const std::vector<sdm::HWResourceInfo> &hw_res_info) {
  RefreshConfig(info_ctx, device_ctx, hw_res_info);
  if (orig_strategy_) {
    return orig_strategy_->Reconfigure(info_ctx, device_ctx, hw_res_info);
  }
  return sdm::kErrorNone;
}

sdm::DisplayError YasStrategy::SetCompositionState(sdm::LayerComposition composition_type,
                                                   bool enable) {
  sdm::DisplayError err = sdm::kErrorNone;
  if (rust_handle_ >= 0) {
    err = static_cast<sdm::DisplayError>(
        yas_sdm_strategy_set_comp_state(rust_handle_, static_cast<int32_t>(composition_type),
                                        enable ? 1 : 0));
  }
  if (orig_strategy_) {
    orig_strategy_->SetCompositionState(composition_type, enable);
  }
  return err;
}

sdm::DisplayError YasStrategy::Purge() {
  has_committed_stop_ = false;
  cached_fb_ready_ = false;
  last_trigger_async_commit_ = false;
  has_prev_gpu_count_ = false;
  prev_gpu_comp_count_ = 0;
  if (rust_handle_ >= 0) yas_sdm_strategy_purge(rust_handle_);
  if (orig_strategy_) orig_strategy_->Purge();
  return sdm::kErrorNone;
}

void YasStrategy::ResetStrategy(uint32_t *max_attempts) {
  if (cycle_using_rust_ && rust_handle_ >= 0) {
    yas_sdm_strategy_reset(rust_handle_, max_attempts);
  } else if (orig_strategy_) {
    orig_strategy_->ResetStrategy(max_attempts);
  } else if (max_attempts) {
    *max_attempts = 1;
  }
}

sdm::DisplayError YasStrategy::SetIdleTimeoutMs(uint32_t active_ms, uint32_t inactive_ms) {
  if (rust_handle_ >= 0) {
    yas_sdm_strategy_set_idle_timeout(rust_handle_, active_ms, inactive_ms);
  }
  if (orig_strategy_) {
    return orig_strategy_->SetIdleTimeoutMs(active_ms, inactive_ms);
  }
  return sdm::kErrorNone;
}

sdm::DisplayError YasStrategy::SetColorModesInfo(
    const std::vector<sdm::PrimariesTransfer> &colormodes_cs) {
  if (orig_strategy_) {
    return orig_strategy_->SetColorModesInfo(colormodes_cs);
  }
  return sdm::kErrorNone;
}

sdm::DisplayError YasStrategy::SetBlendSpace(const sdm::PrimariesTransfer &blend_space) {
  blend_space_ = blend_space;
  if (orig_strategy_) {
    return orig_strategy_->SetBlendSpace(blend_space);
  }
  return sdm::kErrorNone;
}

void YasStrategy::SetDisplayLayerStack(sdm::DispLayerStack *disp_layer_stack) {
  cur_stack_ = disp_layer_stack;
  if (orig_strategy_) {
    orig_strategy_->SetDisplayLayerStack(disp_layer_stack);
  }
}

}  // namespace yasvara_sdm
