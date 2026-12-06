#pragma once

#include <private/extension_interface.h>
#include <private/strategy_interface.h>
#include <vector>

#include "yasvara_sdm_rs.h"

namespace yasvara_sdm {

class YasStrategy final : public sdm::StrategyInterface {
 public:
  YasStrategy(sdm::DisplayId display_id, sdm::SDMDisplayType type,
              const std::vector<sdm::HWResourceInfo> &hw_res_info,
              const sdm::DisplayInfoContext &info_ctx,
              const sdm::DisplayDeviceContext &device_ctx,
              sdm::ExtensionInterface *orig_ext,
              sdm::StrategyInterface *orig_strategy);
  ~YasStrategy() override;

  sdm::DisplayError Start(sdm::DispLayerStack *disp_layer_stack, uint32_t *max_attempts,
                          sdm::StrategyConstraints *constraints) override;
  sdm::DisplayError GetNextStrategy() override;
  sdm::DisplayError Stop() override;
  sdm::DisplayError SetDrawMethod(const sdm::DisplayDrawMethod &draw_method) override;
  sdm::DisplayError Reconfigure(sdm::DisplayInfoContext &info_ctx,
                                sdm::DisplayDeviceContext &device_ctx,
                                const std::vector<sdm::HWResourceInfo> &hw_res_info) override;
  sdm::DisplayError SetCompositionState(sdm::LayerComposition composition_type,
                                        bool enable) override;
  sdm::DisplayError Purge() override;
  void ResetStrategy(uint32_t *max_attempts) override;
  sdm::DisplayError SetIdleTimeoutMs(uint32_t active_ms, uint32_t inactive_ms) override;
  sdm::DisplayError SetColorModesInfo(
      const std::vector<sdm::PrimariesTransfer> &colormodes_cs) override;
  sdm::DisplayError SetBlendSpace(const sdm::PrimariesTransfer &blend_space) override;
  void SetDisplayLayerStack(sdm::DispLayerStack *disp_layer_stack) override;

 private:
  bool ShouldUseRustForFrame(const sdm::DispLayerStack *dls, uint32_t *reason_out = nullptr) const;
  void PackFrameInput(YasStrategyFrameIn *out) const;
  void ApplyPlanToStack(const YasStrategyPlanOut &plan);
  void RefreshConfig(const sdm::DisplayInfoContext &info_ctx,
                     const sdm::DisplayDeviceContext &device_ctx,
                     const std::vector<sdm::HWResourceInfo> &hw_res_info);

  sdm::DisplayId display_id_;
  sdm::SDMDisplayType display_type_;
  sdm::DisplayInfoContext info_ctx_;
  sdm::DisplayDeviceContext device_ctx_;
  std::vector<sdm::HWResourceInfo> hw_res_info_;
  sdm::PrimariesTransfer blend_space_ = {};

  int32_t rust_handle_ = -1;
  sdm::ExtensionInterface *orig_ext_ = nullptr;
  sdm::StrategyInterface *orig_strategy_ = nullptr;

  sdm::DispLayerStack *cur_stack_ = nullptr;
  sdm::StrategyConstraints *cur_constraints_ = nullptr;
  sdm::DisplayDrawMethod draw_method_ = sdm::kDrawDefault;
  bool cycle_using_rust_ = false;
  bool last_plan_has_gpu_ = false;
  uint32_t cycle_attempt_ = 0;
  uint32_t last_idle_policy_ = 1u;
  uint64_t last_stop_commit_seq_ = 0;
  bool has_committed_stop_ = false;
  bool cached_fb_ready_ = false;
  bool last_trigger_async_commit_ = false;
  bool has_prev_gpu_count_ = false;
  uint32_t prev_gpu_comp_count_ = 0;
  uint64_t log_counter_ = 0;
};

}  // namespace yasvara_sdm
