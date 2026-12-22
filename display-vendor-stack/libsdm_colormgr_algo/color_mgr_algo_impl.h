// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __COLOR_MGR_ALGO_IMPL_H__
#define __COLOR_MGR_ALGO_IMPL_H__

#include <map>
#include <mutex>
#include "color_mgr_algo_types.h"

namespace sdm {

class ColorMgrAlgoImpl : public ColorMgrAlgoIntf {
 public:
  ColorMgrAlgoImpl();
  ~ColorMgrAlgoImpl() override;

  static ColorMgrAlgoIntf *GetInstance();
  static void ReleaseInstance();

  DisplayError Init(std::list<std::pair<ColorMgrAlgoTypes, uint32_t>> algos) override;
  DisplayError DeInit() override;
  DisplayError SetProp(ColorMgrAlgoPropPayload *payload) override;
  DisplayError GetProp(ColorMgrAlgoPropPayload *payload) override;
  DisplayError EnumerateCaps(ColorMgrAlgoCaps *caps) override;
  DisplayError Execute(ColorMgrAlgoInput *in) override;

  DisplayError InitAlgos(std::list<std::pair<ColorMgrAlgoTypes, uint32_t>> algos);
  bool IsDuplicateInitRequest(std::list<std::pair<ColorMgrAlgoTypes, uint32_t>> algos);
  DisplayError SetupPayload(ColorMgrAlgoInput *in, AlgoDataPayload &payload);
  DisplayError InitFeature(ColorMgrAlgoTypes type, PPFeatureInfo *feature);
  DisplayError GetVersion(ColorMgrAlgoTypes type, uint32_t &version);

  static ColorMgrAlgoImpl *instance_;
  static std::mutex mlock_;
  static uint32_t ref_cnt_;

 private:
  std::map<ColorMgrAlgoTypes, std::unique_ptr<ColorAlgoBase>> algos_;
  std::map<ColorMgrAlgoTypes, uint32_t> active_versions_;
  std::mutex algo_lock_;
};

}  // namespace sdm

extern "C" {
sdm::ColorMgrAlgoIntf *GetColorMgrAlgoInterface();
void ReleaseColorMgrAlgoInterface();
}

#endif  // __COLOR_MGR_ALGO_IMPL_H__
