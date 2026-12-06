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

bool YasStrategy::ShouldUseRustForFrame(const sdm::DispLayerStack *dls) const {
  if (rust_handle_ < 0 || !dls || !dls->stack) return false;
  const uint32_t mask = GetRustMask();
  if ((mask & 0x2u) == 0) return false;

  // For single-DPU physical displays, handle standard UI/scroll/shade/blur/game/FOD frames in Rust.
  // Delegate rare/specialized paths (HDR tonemapping, CWB, virtual display, stitch, demura, IWE,
  // multi-DPU split, >32 layers) to orig_strategy_ when available.
  if (orig_strategy_) {
    if (display_type_ == sdm::kVirtual) return false;
    if (dls->info.size() != 1) return false;
    if (dls->stack->output_buffer != nullptr) return false;
    if (dls->stack->flags.hdr_present || dls->stack->flags.stitch_present ||
        dls->stack->flags.demura_present || dls->stack->flags.noise_present ||
        dls->stack->flags.s3d_mode_present) {
      return false;
    }
    if (dls->stack_info.cwb_present || dls->stack_info.stitch_present ||
        dls->stack_info.demura_present || dls->stack_info.iwe_target_index >= 0 ||
        dls->stack_info.enable_cac) {
      return false;
    }
    sdm::DisplayId did = display_id_;
    if (HasPendingCwbForDisplay(did.GetDisplayId())) {
      return false;
    }
    if (dls->stack_info.app_layer_count > YAS_SDM_MAX_LAYERS) return false;
  }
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
  if (si.gpu_target_index >= 0 &&
      static_cast<size_t>(si.gpu_target_index) < stack->layers.size()) {
    const sdm::Layer *fbt = stack->layers[static_cast<size_t>(si.gpu_target_index)];
    if (fbt && fbt->input_buffer.width > 0 && fbt->input_buffer.height > 0 &&
        fbt->input_buffer.buffer_id != 0) {
      sf |= YAS_SFLAG_FBT_VALID;
      uint64_t sig = static_cast<uint64_t>(fbt->input_buffer.format) + 1u;
      sig = (sig * 1315423911ULL) ^ (static_cast<uint64_t>(fbt->input_buffer.width) << 16) ^
            static_cast<uint64_t>(fbt->input_buffer.height);
      sig = (sig * 1315423911ULL) ^
            (static_cast<uint64_t>(fbt->input_buffer.dataspace.colorPrimaries) << 24) ^
            (static_cast<uint64_t>(fbt->input_buffer.dataspace.transfer) << 8) ^
            static_cast<uint64_t>(fbt->input_buffer.dataspace.range);
      out->fbt_sig = sig ? sig : 1ULL;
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
  cur_stack_->stack_info.comp_stack = nullptr;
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
    hw.common_info = &cur_stack_->stack_info.common_info;

    const auto dev_it = device_ctx_.find(entry.first);
    const float dpu_lm_w = (dev_it != device_ctx_.end())
                               ? static_cast<float>(dev_it->second.mixer_attributes.width)
                               : mixer_w;
    const uint32_t dpu_offset = entry.first * static_cast<uint32_t>(dpu_lm_w);

    for (uint8_t h = 0; h < plan.hw_count && h < YAS_SDM_MAX_LAYERS; h++) {
      const int32_t idx = plan.hw_indices[h];
      if (idx < 0 || static_cast<size_t>(idx) >= stack->layers.size()) continue;
      const sdm::Layer *src_layer = stack->layers[static_cast<size_t>(idx)];
      if (!src_layer) continue;

      hw.hw_layers.emplace_back(*src_layer);
      sdm::Layer &dst_layer = hw.hw_layers.back();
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
      hw.layer_exts.emplace_back();
      hw.index.push_back(static_cast<uint32_t>(idx));
      hw.roi_index.push_back(0);
    }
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

  const bool use_rust = ShouldUseRustForFrame(disp_layer_stack);
  if (!use_rust) {
    if (cycle_using_rust_ && rust_handle_ >= 0) {
      // Switching to orig: invalidate Rust skip-validate cache for next transition back
      yas_sdm_strategy_purge(rust_handle_);
    }
    cycle_using_rust_ = false;
    return orig_strategy_ ? orig_strategy_->Start(disp_layer_stack, max_attempts, constraints)
                          : sdm::kErrorNotSupported;
  }

  if (!cycle_using_rust_) {
    // Switching from orig -> Rust: force full validate on transition frame
    yas_sdm_strategy_purge(rust_handle_);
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
  uint8_t cached_fbt_bits = 0;
  int32_t err = yas_sdm_strategy_stop(rust_handle_, &fin, &cached_fbt_bits);
  const bool cached_fbt = (cached_fbt_bits & 1u) != 0;
  const uint8_t cfbt_reason = static_cast<uint8_t>(cached_fbt_bits >> 1);

  if (cur_stack_ && cur_stack_->stack) {
    if (cached_fbt) {
      // Cached FBT hit: keep GPU_TARGET in hw_layers, flip static GPU app layers to kCompositionSDE
      // so SurfaceFlinger skips RenderEngine GPU draw (0% GPU) and maps mask layers to 6/6.
      const uint32_t app_cnt = std::min<uint32_t>(
          cur_stack_->stack_info.app_layer_count,
          static_cast<uint32_t>(cur_stack_->stack->layers.size()));
      for (uint32_t i = 0; i < app_cnt; i++) {
        sdm::Layer *l = cur_stack_->stack->layers[i];
        if (l && l->composition == sdm::kCompositionGPU) {
          l->composition = sdm::kCompositionSDE;
        }
      }
    }
    cur_stack_->stack_info.common_info.set_idle_time_ms = 0;
    bool async_ok = (draw_method_ != sdm::kDrawDefault) && !cur_stack_->stack->validate_only &&
                    (!last_plan_has_gpu_ || cached_fbt);
    cur_stack_->stack_info.trigger_async_commit = async_ok;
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
