#pragma once

#include <private/extension_interface.h>
#include <private/partial_update_interface.h>
#include <vector>

namespace yasvara_sdm {

class YasPartialUpdate final : public sdm::PartialUpdateInterface {
 public:
  YasPartialUpdate(sdm::DisplayId display_id, sdm::SDMDisplayType type,
                   const std::vector<sdm::HWResourceInfo> &hw_res_info,
                   const sdm::DisplayInfoContext &info_ctx,
                   sdm::ExtensionInterface *orig_ext,
                   sdm::PartialUpdateInterface *orig_pu);
  ~YasPartialUpdate() override;

  sdm::DisplayError Start(const sdm::PUConstraints &pu_constraints) override;
  sdm::DisplayError GenerateROI(sdm::DispLayerStack *disp_layer_stack) override;
  sdm::DisplayError Stop() override;
  sdm::DisplayError SetSprIntf(std::shared_ptr<sdm::SPRIntf> intf) override;
  sdm::DisplayError SetDetailEnhancerData(const sdm::DisplayDetailEnhancerData &de_data) override;

 private:
  int32_t rust_handle_ = -1;
  sdm::ExtensionInterface *orig_ext_ = nullptr;
  sdm::PartialUpdateInterface *orig_pu_ = nullptr;
  bool pu_enabled_ = true;
};

}  // namespace yasvara_sdm
