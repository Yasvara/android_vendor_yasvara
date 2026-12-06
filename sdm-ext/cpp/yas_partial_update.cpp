#include "yas_partial_update.h"
#include "orig_loader.h"
#include "yasvara_sdm_rs.h"

#include <bitset>

namespace yasvara_sdm {

namespace {
YasPuConfig BuildPuConfig(sdm::DisplayId display_id,
                          const std::vector<sdm::HWResourceInfo> &hw_res_info,
                          const sdm::DisplayInfoContext &info_ctx) {
  YasPuConfig cfg = {};
  cfg.mixer_w = info_ctx.mixer_attributes.width;
  cfg.mixer_h = info_ctx.mixer_attributes.height;
  cfg.panel_w = info_ctx.display_attributes.x_pixels;
  cfg.panel_h = info_ctx.display_attributes.y_pixels;
  cfg.fb_w = info_ctx.fb_config.x_pixels;
  cfg.fb_h = info_ctx.fb_config.y_pixels;
  cfg.split_left = info_ctx.mixer_attributes.split_left;
  cfg.min_roi_w = info_ctx.hw_panel_info.min_roi_width;
  cfg.min_roi_h = info_ctx.hw_panel_info.min_roi_height;
  cfg.left_align = info_ctx.hw_panel_info.left_align;
  cfg.width_align = info_ctx.hw_panel_info.width_align;
  cfg.top_align = info_ctx.hw_panel_info.top_align;
  cfg.height_align = info_ctx.hw_panel_info.height_align;
  cfg.max_roi_count = info_ctx.hw_panel_info.left_roi_count;
  cfg.is_device_split = info_ctx.display_attributes.is_device_split ? 1 : 0;
  cfg.is_video_mode = (info_ctx.hw_panel_info.mode == sdm::kModeVideo) ? 1 : 0;
  cfg.partial_update_supported = info_ctx.hw_panel_info.partial_update ? 1 : 0;
  cfg.needs_roi_merge = info_ctx.hw_panel_info.needs_roi_merge ? 1 : 0;
  cfg.flip_h = info_ctx.hw_panel_info.panel_orientation.flip_horizontal ? 1 : 0;
  cfg.flip_v = info_ctx.hw_panel_info.panel_orientation.flip_vertical ? 1 : 0;

  bool is_src_split = true;
  std::bitset<8> core_map = display_id.GetCoreIdMap();
  for (const auto &res : hw_res_info) {
    if (res.core_id < 8 && core_map[res.core_id]) {
      is_src_split &= res.is_src_split;
    }
  }
  cfg.is_src_split = is_src_split ? 1 : 0;
  return cfg;
}
}  // namespace

YasPartialUpdate::YasPartialUpdate(sdm::DisplayId display_id, sdm::SDMDisplayType /*type*/,
                                   const std::vector<sdm::HWResourceInfo> &hw_res_info,
                                   const sdm::DisplayInfoContext &info_ctx,
                                   sdm::ExtensionInterface *orig_ext,
                                   sdm::PartialUpdateInterface *orig_pu)
    : orig_ext_(orig_ext), orig_pu_(orig_pu) {
  YasPuConfig cfg = BuildPuConfig(display_id, hw_res_info, info_ctx);
  rust_handle_ = yas_sdm_pu_create(&cfg);
}

YasPartialUpdate::~YasPartialUpdate() {
  if (rust_handle_ >= 0) {
    yas_sdm_pu_destroy(rust_handle_);
    rust_handle_ = -1;
  }
  if (orig_pu_ && orig_ext_) {
    orig_ext_->DestroyPartialUpdate(orig_pu_);
    orig_pu_ = nullptr;
  }
}

sdm::DisplayError YasPartialUpdate::Start(const sdm::PUConstraints &pu_constraints) {
  pu_enabled_ = pu_constraints.enable;
  if (rust_handle_ >= 0) {
    yas_sdm_pu_start(rust_handle_, pu_constraints.enable ? 1 : 0);
  }
  if (orig_pu_) {
    orig_pu_->Start(pu_constraints);
  }
  return sdm::kErrorNone;
}

sdm::DisplayError YasPartialUpdate::GenerateROI(sdm::DispLayerStack *disp_layer_stack) {
  if (!disp_layer_stack || !disp_layer_stack->stack) {
    return sdm::kErrorParameters;
  }
  const uint32_t mask = GetRustMask();
  if ((mask & 0x1u) == 0 || rust_handle_ < 0) {
    return orig_pu_ ? orig_pu_->GenerateROI(disp_layer_stack) : sdm::kErrorNotSupported;
  }
  // Delegate CWB or dest-scaler edge cases cleanly to orig if present.
  if ((disp_layer_stack->stack_info.cwb_present || disp_layer_stack->stack->output_buffer != nullptr) &&
      orig_pu_) {
    return orig_pu_->GenerateROI(disp_layer_stack);
  }

  YasPuFrameIn inp = {};
  inp.enable = pu_enabled_ ? 1 : 0;
  inp.geometry_changed = disp_layer_stack->stack->flags.geometry_changed ? 1 : 0;
  inp.hdr_present = disp_layer_stack->stack->flags.hdr_present ? 1 : 0;
  inp.cwb_present = disp_layer_stack->stack_info.cwb_present ? 1 : 0;
  inp.needs_full_roi = disp_layer_stack->stack->needs_validate ? 1 : 0;

  const auto &layers = disp_layer_stack->stack->layers;
  uint32_t app_cnt = disp_layer_stack->stack_info.app_layer_count;
  if (app_cnt > layers.size()) app_cnt = static_cast<uint32_t>(layers.size());
  if (app_cnt > YAS_SDM_MAX_LAYERS) app_cnt = YAS_SDM_MAX_LAYERS;
  inp.app_layer_count = app_cnt;

  for (uint32_t i = 0; i < app_cnt; i++) {
    const sdm::Layer *l = layers[i];
    if (!l) continue;
    YasPuLayerIn &dst = inp.layers[i];
    dst.dst_rect = {l->dst_rect.left, l->dst_rect.top, l->dst_rect.right, l->dst_rect.bottom};
    dst.flags = l->flags.flags;
    dst.updating = l->flags.updating ? 1 : 0;
    dst.skip = l->flags.skip ? 1 : 0;
    dst.is_cursor = l->flags.cursor ? 1 : 0;
    if (!l->dirty_regions.empty()) {
      dst.has_dirty_rect = 1;
      sdm::LayerRect u = l->dirty_regions[0];
      for (size_t k = 1; k < l->dirty_regions.size(); k++) {
        const auto &dr = l->dirty_regions[k];
        if (dr.left < u.left) u.left = dr.left;
        if (dr.top < u.top) u.top = dr.top;
        if (dr.right > u.right) u.right = dr.right;
        if (dr.bottom > u.bottom) u.bottom = dr.bottom;
      }
      dst.dirty_union = {u.left, u.top, u.right, u.bottom};
    }
  }

  YasPuOut out = {};
  int32_t err = yas_sdm_pu_generate_roi(rust_handle_, &inp, &out);
  if (err != sdm::kErrorNone) {
    return static_cast<sdm::DisplayError>(err);
  }

  auto &si = disp_layer_stack->stack_info;
  si.roi_split = (out.roi_split != 0);
  si.left_frame_roi.clear();
  si.right_frame_roi.clear();
  for (uint8_t i = 0; i < out.left_count && i < YAS_SDM_MAX_ROIS; i++) {
    si.left_frame_roi.push_back(sdm::LayerRect(
        out.left_rois[i].left, out.left_rois[i].top,
        out.left_rois[i].right, out.left_rois[i].bottom));
  }
  for (uint8_t i = 0; i < out.right_count && i < YAS_SDM_MAX_ROIS; i++) {
    si.right_frame_roi.push_back(sdm::LayerRect(
        out.right_rois[i].left, out.right_rois[i].top,
        out.right_rois[i].right, out.right_rois[i].bottom));
  }
  return sdm::kErrorNone;
}

sdm::DisplayError YasPartialUpdate::Stop() {
  if (orig_pu_) orig_pu_->Stop();
  return sdm::kErrorNone;
}

sdm::DisplayError YasPartialUpdate::SetSprIntf(std::shared_ptr<sdm::SPRIntf> intf) {
  return orig_pu_ ? orig_pu_->SetSprIntf(std::move(intf)) : sdm::kErrorNone;
}

sdm::DisplayError YasPartialUpdate::SetDetailEnhancerData(
    const sdm::DisplayDetailEnhancerData &de_data) {
  return orig_pu_ ? orig_pu_->SetDetailEnhancerData(de_data) : sdm::kErrorNone;
}

}  // namespace yasvara_sdm
