// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <private/utils_factory_intf.h>

#include <vector>

namespace yasvara_sdm {

// 100% open-source `#![no_std]` Rust-backed replacement for Qualcomm `UtilsFactoryImpl`
// (`GetUtilsFactoryIntf` -> `CreateSDMPropUtils` called once at boot by `CoreImpl::InitializeSDMUtils`).
class YasUtilsFactory final : public sdm::UtilsFactoryIntf {
 public:
  YasUtilsFactory() = default;
  ~YasUtilsFactory() override = default;

  void CreateSDMPropUtils(const std::vector<sdm::HWResourceInfo> &hw_res_info) override;
};

sdm::UtilsFactoryIntf *GetYasUtilsFactoryIntf();

}  // namespace yasvara_sdm
