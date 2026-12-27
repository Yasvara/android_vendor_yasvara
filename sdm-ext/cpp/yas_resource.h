#pragma once

#include <private/extension_interface.h>
#include <private/resource_interface.h>

#include <atomic>
#include <vector>

#include "yasvara_sdm_rs.h"

namespace yasvara_sdm {

class YasResourceProxy final : public sdm::ResourceInterface {
 public:
  YasResourceProxy(const std::vector<sdm::HWResourceInfo> &hw_res_info,
                   sdm::ExtensionInterface *orig_ext,
                   sdm::ResourceInterface *orig_resource);
  ~YasResourceProxy() override;

  sdm::DisplayError RegisterDisplay(sdm::DisplayId display_id, sdm::SDMDisplayType type,
                                    sdm::DisplayDeviceContext &device_ctx,
                                    sdm::DisplayClientContext &client_ctx,
                                    sdm::Handle *display_ctx) override;
  sdm::DisplayError UnregisterDisplay(sdm::Handle display_ctx) override;
  sdm::DisplayError ReconfigureDisplay(sdm::Handle display_ctx,
                                       sdm::DisplayDeviceContext &device_ctx,
                                       sdm::DisplayClientContext &client_ctx) override;
  sdm::DisplayError Start(sdm::Handle display_ctx, sdm::LayerStack *layer_stack) override;
  void UpdateWBstatus(sdm::Handle display_resource_ctx, sdm::LayerFeedback *feedback) override;
  sdm::DisplayError Precheck(sdm::Handle display_ctx, sdm::DispLayerStack *disp_layer_stack,
                             sdm::LayerFeedback *feedback) override;
  sdm::DisplayError Stop(sdm::Handle display_ctx, sdm::DispLayerStack *disp_layer_stack) override;
  sdm::DisplayError SetDrawMethod(sdm::Handle display_ctx,
                                  const sdm::DisplayDrawMethod &draw_method) override;
  sdm::DisplayError Prepare(sdm::Handle display_ctx, sdm::DispLayerStack *disp_layer_stack,
                            sdm::LayerFeedback *feedback) override;
  sdm::DisplayError PostPrepare(sdm::Handle display_ctx,
                                sdm::DispLayerStack *disp_layer_stack) override;
  sdm::DisplayError Commit(sdm::Handle display_ctx, sdm::DispLayerStack *disp_layer_stack) override;
  sdm::DisplayError PostCommit(sdm::Handle display_ctx,
                               sdm::DispLayerStack *disp_layer_stack) override;
  void Purge(sdm::Handle display_ctx) override;
  sdm::DisplayError SetMaxMixerStages(sdm::Handle display_ctx, uint32_t max_mixer_stages) override;
  sdm::DisplayError ValidateScaling(const sdm::LayerRect &crop, const sdm::LayerRect &dst,
                                    bool rotate90, sdm::BufferLayout layout,
                                    bool use_rotator_downscale) override;
  sdm::DisplayError ValidateAndSetCursorPosition(sdm::Handle display_ctx,
                                                 sdm::DispLayerStack *disp_layer_stack, int x,
                                                 int y,
                                                 sdm::DisplayConfigVariableInfo *fb_config) override;
  sdm::DisplayError SetMaxBandwidthMode(sdm::HWBwModes mode) override;
  sdm::DisplayError GetScaleLutConfig(sdm::HWScaleLutInfo *lut_info) override;
  sdm::DisplayError SetDetailEnhancerData(sdm::Handle display_ctx,
                                          const sdm::DisplayDetailEnhancerData &de_data) override;
  sdm::DisplayError UpdateSyncHandle(sdm::Handle display_ctx,
                                     const sdm::SyncPoints &sync_points) override;
  sdm::DisplayError Perform(int cmd, ...) override;
  bool IsRotatorSupportedFormat(sdm::LayerBufferFormat format) override;
  sdm::DisplayError FreeDemuraFetchResources(const int32_t &display_id) override;
  sdm::DisplayError GetDemuraFetchResourceCount(
      sdm::MultiDpuDemuraMap *fetch_resource_cnt) override;
  sdm::DisplayError ReserveDemuraFetchResources(const int32_t &display_id,
                                                const int8_t &preferred_rect) override;
  sdm::DisplayError GetDemuraFetchResources(sdm::Handle display_ctx,
                                            std::vector<sdm::FetchResourceList> *frl) override;
  sdm::DisplayError ReserveABCFetchResources(const uint32_t &display_id, bool is_primary,
                                             const int8_t &req_cnt) override;
  sdm::DisplayError SetMaxSDEClk(sdm::Handle display_ctx, uint32_t clk) override;
  sdm::DisplayError ForceToneMapConfigure(sdm::Handle display_ctx,
                                          sdm::DispLayerStack *disp_layer_stack) override;
  bool ToneMapQueryRequested(sdm::Handle display_ctx) override;
  sdm::DisplayError PreCommit(sdm::Handle display_ctx) override;
  bool HandleCwbTeardown(sdm::Handle display_ctx) override;
  sdm::DisplayError RequestVirtualDisplayId(int32_t *vdisp_id) override;
  sdm::DisplayError AllocateVirtualDisplayId(int32_t *vdisp_id) override;
  sdm::DisplayError DeallocateVirtualDisplayId(int32_t vdisp_id) override;
  void HandleSkipValidate(sdm::Handle display_ctx) override;
  sdm::DisplayError ValidateQoS(sdm::Handle display_ctx,
                                sdm::DispLayerStack *disp_layer_stack) override;
  std::string Dump(sdm::Handle display_ctx) override;
  uint32_t GetMixerCount(sdm::DisplayId display_id) override;
  sdm::DisplayError SetBlendSpace(sdm::Handle display_ctx,
                                  const sdm::PrimariesTransfer &blend_space) override;
  void HandleTUITransition(sdm::Handle display_ctx, bool tui_active) override;
  void GetDSConfig(sdm::Handle display_ctx, sdm::HWLayersInfo *hw_layers_info) override;
  bool IsDisplayHWAvailable() override;
  sdm::DisplayError GetDefaultQoSData(
      sdm::Handle display_ctx, std::map<uint32_t, sdm::HWQosData> *default_qos_data) override;
  bool IsGPUHWAvailable() override;

 private:
  static constexpr size_t kMaxCores = 4;
  static constexpr size_t kMaxDisplays = 8;
  static constexpr size_t kMaxFenceSlots = 128;

  struct FenceSlot {
    uint64_t layer_id = 0;
    std::shared_ptr<sdm::Fence> fence;
    bool active = false;
  };

  struct DispEntry {
    sdm::Handle handle = nullptr;
    int32_t display_id = -1;
    sdm::SDMDisplayType type = sdm::kBuiltIn;
    uint32_t core_id = 0;
    uint8_t core_count = 0;
    bool active = false;
    bool lm_split = false;
    bool hdr_seen = false;
    bool iwe_seen = false;
    bool orig_started_this_frame = false;
    bool orig_needs_commit_sync = false;
    bool orig_sync_needed = true;
    bool needs_validate = true;
    bool was_m2c_last_start = false;
    uint32_t cwb_cooldown = 0;
    uint32_t color_cooldown = 0;
    uint64_t sspp_color_reset_mask = 0;      // bit pipe_idx perlu 1x kReset DGM/InvPMA/UCSC
    uint64_t sspp_color_reset_inflight = 0;  // bit yang dikirim pada Prepare terakhir
    sdm::PrimariesTransfer blend_space = {};
    sdm::DisplayDrawMethod draw_method = sdm::kDrawDefault;
    uint32_t panel_w = 0;
    uint32_t panel_h = 0;
    uint32_t fps = 120;
    uint32_t v_total = 0;
    uint32_t h_total = 0;
    uint32_t max_sde_clk = 0;
    YasDispCaps caps = {};
    YasQosData default_qos = {};
    FenceSlot release_fences[kMaxFenceSlots] = {};
    std::shared_ptr<sdm::Fence> cached_retire_fence;
    std::shared_ptr<sdm::Fence> last_commit_release_fence;
  };

  const YasHwCoreCaps *FindCore(uint32_t core_id) const;
  const YasPipeTable *FindPipeTable(uint32_t core_id) const;
  bool IsUbwcV4(uint32_t core_id) const;
  DispEntry *FindDisplay(sdm::Handle handle);
  const DispEntry *FindDisplay(sdm::Handle handle) const;
  uint32_t ActiveDisplayCount() const;
  bool CanUseM2c(const DispEntry *disp) const;
  void UpdateDispEntry(DispEntry *e, sdm::DisplayId display_id, sdm::SDMDisplayType type,
                       const sdm::DisplayDeviceContext &device_ctx,
                       const sdm::DisplayClientContext &client_ctx);
  void FetchDefaultQos(DispEntry *e);
  void FillQosFromYas(const YasQosData &src, sdm::HWQosData *dst) const;
  void SpecFenceStart(DispEntry *disp, sdm::LayerStack *stack);
  void SpecFenceGetReleaseFences(DispEntry *disp, sdm::LayerStack *stack);
  void SpecFenceApplyStartFences(DispEntry *disp, sdm::LayerStack *stack);
  void SpecFenceCacheReleaseFences(DispEntry *disp,
                                   const std::map<uint32_t, sdm::HWLayersInfo> &info);
  void SpecFencePostCommit(DispEntry *disp, sdm::DispLayerStack *dls);
  void SpecFenceClear(DispEntry *disp);
  bool CanUseRustPrecheck(const DispEntry *disp, const sdm::DispLayerStack *dls) const;
  bool CanUseRustPrepare(const DispEntry *disp, const sdm::DispLayerStack *dls) const;
  bool StackNeedsColorPipeline(const DispEntry *disp, const sdm::DispLayerStack *dls) const;
  void PackPrepareInput(const DispEntry *disp, const sdm::HWLayersInfo &hw,
                        YasResPrepareIn *out) const;
  void ApplyPrepareOutput(DispEntry *disp, const YasResPrepareOut &pout,
                          sdm::HWLayersInfo *hw) const;

  sdm::ExtensionInterface *orig_ext_ = nullptr;
  sdm::ResourceInterface *orig_res_ = nullptr;
  YasHwCoreCaps cores_[kMaxCores] = {};
  YasPipeTable pipe_tables_[kMaxCores] = {};
  uint32_t ib_fudge_x100_[kMaxCores] = {};
  uint32_t max_sde_clk_[kMaxCores] = {};
  bool ubwc_v4_[kMaxCores] = {};
  bool cac_supported_ = false;
  size_t core_count_ = 0;
  DispEntry displays_[kMaxDisplays] = {};
  uint64_t precheck_rust_calls_ = 0;
  uint64_t precheck_shadow_mismatches_ = 0;
  uint64_t prepare_rust_calls_ = 0;
  uint64_t prepare_shadow_logs_ = 0;
  uint64_t m2c_start_calls_ = 0;
  uint64_t m2c_postcommit_calls_ = 0;
};

}  // namespace yasvara_sdm
