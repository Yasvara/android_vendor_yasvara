// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __GAMUT_ALGO_H__
#define __GAMUT_ALGO_H__

#include <vector>
#include "color_mgr_algo_types.h"

namespace sdm {

class GamutAlgo : public ColorAlgoBase {
 public:
  GamutAlgo();
  ~GamutAlgo() override;

  DisplayError Init(uint32_t version) override;
  DisplayError SetProp(ColorMgrAlgoPropPayload *payload) override;
  DisplayError GetProp(ColorMgrAlgoPropPayload *payload) override;
  DisplayError Execute(AlgoDataPayload *payload) override;

  static std::vector<uint32_t> supported_versions_;

 private:
  DisplayError ConvertGamutHelper(const lut3d_info *in_lut, SDEGamutCfg *out_cfg);
  bool IsVersionSupported(uint32_t version) const;

  uint32_t version_ = 0;
  bool initialized_ = false;
  uint32_t max_c_entries_ = 0;
};

}  // namespace sdm

#endif  // __GAMUT_ALGO_H__
