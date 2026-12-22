// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "color_mgr_algo_impl.h"

#include <new>
#include "gamut_algo.h"
#include "gc_algo.h"
#include "igc_algo.h"

#define __CLASS__ "ColorMgrAlgoImpl"

namespace sdm {

ColorMgrAlgoImpl *ColorMgrAlgoImpl::instance_ = nullptr;
std::mutex ColorMgrAlgoImpl::mlock_;
uint32_t ColorMgrAlgoImpl::ref_cnt_ = 0;

SDEGamutCfgWrapper *SDEGamutCfgWrapper::Init(uint32_t arg) {
  auto *obj = new (std::nothrow) SDEGamutCfgWrapper();
  if (!obj) return nullptr;

  const uint32_t tbl_sz = (arg == GAMUT_COARSE_MODE)
                              ? SDEGamutCfg::kGamutTableCoarseSize
                              : (arg == GAMUT_COARSE_MODE_13)
                                    ? SDEGamutCfg::kGamutTableCoarse13Size
                                    : SDEGamutCfg::kGamutTableSize;
  const size_t total_u32 =
      static_cast<size_t>(SDEGamutCfg::kGamutTableNum) * 2U * tbl_sz +
      static_cast<size_t>(SDEGamutCfg::kGamutScaleoffTableNum) *
          SDEGamutCfg::kGamutScaleoffSize;
  obj->buffer_ = new (std::nothrow) uint32_t[total_u32]();
  if (!obj->buffer_) {
    delete obj;
    return nullptr;
  }
  uint32_t *cursor = obj->buffer_;
  for (int i = 0; i < SDEGamutCfg::kGamutTableNum; ++i) {
    obj->tbl_size[i] = tbl_sz;
    obj->c0_data[i] = cursor;
    cursor += tbl_sz;
    obj->c1_c2_data[i] = cursor;
    cursor += tbl_sz;
  }
  for (int i = 0; i < SDEGamutCfg::kGamutScaleoffTableNum; ++i) {
    obj->tbl_scale_off_sz[i] = SDEGamutCfg::kGamutScaleoffSize;
    obj->scale_off_data[i] = cursor;
    cursor += SDEGamutCfg::kGamutScaleoffSize;
  }
  obj->mode = arg;
  return obj;
}

SDEIgcV30LUTWrapper *SDEIgcV30LUTWrapper::Init(uint32_t /*arg*/) {
  auto *obj = new (std::nothrow) SDEIgcV30LUTWrapper();
  if (!obj) return nullptr;

  const size_t entries = static_cast<size_t>(SDEIgcV30LUTData::kMaxIgcLUTEntries);
  obj->buffer_ = new (std::nothrow) uint32_t[entries * 2U]();
  if (!obj->buffer_) {
    delete obj;
    return nullptr;
  }
  obj->len = static_cast<uint32_t>(entries);
  obj->c0_c1_data = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(obj->buffer_));
  obj->c2_data = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(obj->buffer_ + entries));
  return obj;
}

SDEPgcLUTWrapper *SDEPgcLUTWrapper::Init(uint32_t arg) {
  auto *obj = new (std::nothrow) SDEPgcLUTWrapper();
  if (!obj) return nullptr;

  const size_t entries = (arg == PPFeatureVersion::kSDEPgcV2)
                             ? static_cast<size_t>(SDEPgcLUTData::kPgcV2LUTEntries)
                             : static_cast<size_t>(SDEPgcLUTData::kPgcLUTEntries);
  obj->buffer_ = new (std::nothrow) uint32_t[entries * 3U]();
  if (!obj->buffer_) {
    delete obj;
    return nullptr;
  }
  obj->len = static_cast<uint32_t>(entries);
  obj->c0_data = obj->buffer_;
  obj->c1_data = obj->buffer_ + entries;
  obj->c2_data = obj->buffer_ + (entries * 2U);
  return obj;
}

ColorMgrAlgoImpl::ColorMgrAlgoImpl() {
  GamutAlgo::supported_versions_ = {PPFeatureVersion::kSDEGamutV17,
                                    PPFeatureVersion::kSDEGamutV4};
  IgcAlgo::supported_versions_ = {PPFeatureVersion::kSDEIgcV30,
                                  PPFeatureVersion::kSDEIgcV40,
                                  PPFeatureVersion::kSDEIgcV50};
  GcAlgo::supported_versions_ = {PPFeatureVersion::kSDEPgcV17,
                                 PPFeatureVersion::kSDEPgcV2};
}

ColorMgrAlgoImpl::~ColorMgrAlgoImpl() {
  DeInit();
}

ColorMgrAlgoIntf *ColorMgrAlgoImpl::GetInstance() {
  std::lock_guard<std::mutex> guard(mlock_);
  if (!instance_) {
    instance_ = new (std::nothrow) ColorMgrAlgoImpl();
    if (!instance_) return nullptr;
  }
  ++ref_cnt_;
  return instance_;
}

void ColorMgrAlgoImpl::ReleaseInstance() {
  std::lock_guard<std::mutex> guard(mlock_);
  if (ref_cnt_ == 0 || !instance_) return;
  if (--ref_cnt_ == 0) {
    delete instance_;
    instance_ = nullptr;
  }
}

bool ColorMgrAlgoImpl::IsDuplicateInitRequest(
    std::list<std::pair<ColorMgrAlgoTypes, uint32_t>> algos) {
  if (algos.size() != active_versions_.size()) return false;
  for (const auto &entry : algos) {
    auto it = active_versions_.find(entry.first);
    if (it == active_versions_.end() || it->second != entry.second) {
      return false;
    }
  }
  return !active_versions_.empty();
}

DisplayError ColorMgrAlgoImpl::InitAlgos(
    std::list<std::pair<ColorMgrAlgoTypes, uint32_t>> algos) {
  for (const auto &entry : algos) {
    const ColorMgrAlgoTypes type = entry.first;
    const uint32_t ver = entry.second;
    std::unique_ptr<ColorAlgoBase> algo;
    switch (type) {
      case kColorMgrAlgoGamut:
        algo = std::make_unique<GamutAlgo>();
        break;
      case kColorMgrAlgoIgc:
        algo = std::make_unique<IgcAlgo>();
        break;
      case kColorMgrAlgoGc:
        algo = std::make_unique<GcAlgo>();
        break;
      default:
        return kErrorParameters;
    }
    DisplayError err = algo->Init(ver);
    if (err != kErrorNone) return err;
    algos_[type] = std::move(algo);
    active_versions_[type] = ver;
  }
  return kErrorNone;
}

DisplayError ColorMgrAlgoImpl::Init(
    std::list<std::pair<ColorMgrAlgoTypes, uint32_t>> algos) {
  std::lock_guard<std::mutex> guard(algo_lock_);
  if (IsDuplicateInitRequest(algos)) {
    return kErrorNone;
  }
  algos_.clear();
  active_versions_.clear();
  return InitAlgos(algos);
}

DisplayError ColorMgrAlgoImpl::DeInit() {
  std::lock_guard<std::mutex> guard(algo_lock_);
  algos_.clear();
  active_versions_.clear();
  return kErrorNone;
}

DisplayError ColorMgrAlgoImpl::SetProp(ColorMgrAlgoPropPayload *payload) {
  if (!payload) return kErrorParameters;
  std::lock_guard<std::mutex> guard(algo_lock_);
  auto it = algos_.find(payload->type);
  if (it == algos_.end() || !it->second) return kErrorParameters;
  return it->second->SetProp(payload);
}

DisplayError ColorMgrAlgoImpl::GetProp(ColorMgrAlgoPropPayload *payload) {
  if (!payload) return kErrorParameters;
  std::lock_guard<std::mutex> guard(algo_lock_);
  auto it = algos_.find(payload->type);
  if (it == algos_.end() || !it->second) return kErrorParameters;
  return it->second->GetProp(payload);
}

DisplayError ColorMgrAlgoImpl::EnumerateCaps(ColorMgrAlgoCaps *caps) {
  if (!caps) return kErrorParameters;
  std::lock_guard<std::mutex> guard(algo_lock_);
  caps->caps.clear();
  for (uint32_t v : GamutAlgo::supported_versions_) {
    caps->caps.push_back({kColorMgrAlgoGamut, v, 0});
  }
  for (uint32_t v : IgcAlgo::supported_versions_) {
    caps->caps.push_back({kColorMgrAlgoIgc, v, 0});
  }
  for (uint32_t v : GcAlgo::supported_versions_) {
    caps->caps.push_back({kColorMgrAlgoGc, v, 0});
  }
  caps->num_caps = static_cast<uint32_t>(caps->caps.size());
  return kErrorNone;
}

DisplayError ColorMgrAlgoImpl::GetVersion(ColorMgrAlgoTypes type, uint32_t &version) {
  auto it = active_versions_.find(type);
  if (it == active_versions_.end()) return kErrorParameters;
  version = it->second;
  return kErrorNone;
}

DisplayError ColorMgrAlgoImpl::InitFeature(ColorMgrAlgoTypes type, PPFeatureInfo *feature) {
  if (!feature) return kErrorParameters;
  uint32_t version = 0;
  DisplayError err = GetVersion(type, version);
  if (err != kErrorNone) return err;

  feature->feature_version_ = version;
  feature->enable_flags_ = kOpsEnable;
  return kErrorNone;
}

DisplayError ColorMgrAlgoImpl::SetupPayload(ColorMgrAlgoInput *in, AlgoDataPayload &payload) {
  if (!in || !in->feature_info) return kErrorParameters;
  payload.version = in->version;
  payload.in_size = in->in_size;
  payload.in_data = in->in_data;
  payload.out_data = in->feature_info->GetConfigData();
  switch (in->type) {
    case kColorMgrAlgoGamut:
      payload.out_size = sizeof(SDEGamutCfg);
      break;
    case kColorMgrAlgoIgc:
      payload.out_size = sizeof(SDEIgcV30LUTData);
      break;
    case kColorMgrAlgoGc:
      payload.out_size = sizeof(SDEPgcLUTData);
      break;
    default:
      payload.out_size = 0;
      break;
  }
  payload.flags = in->feature_info->enable_flags_;
  return kErrorNone;
}

DisplayError ColorMgrAlgoImpl::Execute(ColorMgrAlgoInput *in) {
  if (!in || !in->feature_info) return kErrorParameters;
  std::lock_guard<std::mutex> guard(algo_lock_);
  auto it = algos_.find(in->type);
  if (it == algos_.end() || !it->second) return kErrorParameters;

  DisplayError err = InitFeature(in->type, in->feature_info);
  if (err != kErrorNone) return err;

  AlgoDataPayload payload{};
  err = SetupPayload(in, payload);
  if (err != kErrorNone) return err;

  return it->second->Execute(&payload);
}

}  // namespace sdm

extern "C" {
sdm::ColorMgrAlgoIntf *GetColorMgrAlgoInterface() {
  return sdm::ColorMgrAlgoImpl::GetInstance();
}

void ReleaseColorMgrAlgoInterface() {
  sdm::ColorMgrAlgoImpl::ReleaseInstance();
}
}
