// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __IGC_ALGO_H__
#define __IGC_ALGO_H__

#include <vector>
#include "color_mgr_algo_types.h"

namespace sdm {

class IgcAlgo : public ColorAlgoBase {
 public:
  IgcAlgo();
  ~IgcAlgo() override;

  DisplayError Init(uint32_t version) override;
  DisplayError SetProp(ColorMgrAlgoPropPayload *payload) override;
  DisplayError GetProp(ColorMgrAlgoPropPayload *payload) override;
  DisplayError Execute(AlgoDataPayload *payload) override;

  DisplayError ProcessIgcV3(const lut1d_info *in_lut, SDEIgcV30LUTData *out_lut);

  static std::vector<uint32_t> supported_versions_;

 private:
  bool IsVersionSupported(uint32_t version) const;

  uint32_t version_ = 0;
  bool initialized_ = false;
};

}  // namespace sdm

#endif  // __IGC_ALGO_H__
