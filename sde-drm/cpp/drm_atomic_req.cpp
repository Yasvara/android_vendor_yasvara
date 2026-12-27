/*
* Copyright (c) 2019-2021, The Linux Foundation. All rights reserved.
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are
* met:
*    * Redistributions of source code must retain the above copyright
*      notice, this list of conditions and the following disclaimer.
*    * Redistributions in binary form must reproduce the above
*      copyright notice, this list of conditions and the following
*      disclaimer in the documentation and/or other materials provided
*      with the distribution.
*    * Neither the name of The Linux Foundation nor the names of its
*      contributors may be used to endorse or promote products derived
*      from this software without specific prior written permission.

* THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
* WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
* MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
* ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
* BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
* CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
* SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
* BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
* WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
* OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
* IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
* Changes from Qualcomm Innovation Center are provided under the following license:
*
* Copyright (c) 2022-2023 Qualcomm Innovation Center, Inc. All rights reserved.
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted (subject to the limitations in the
* disclaimer below) provided that the following conditions are met:
*
*    * Redistributions of source code must retain the above copyright
*      notice, this list of conditions and the following disclaimer.
*
*    * Redistributions in binary form must reproduce the above
*      copyright notice, this list of conditions and the following
*      disclaimer in the documentation and/or other materials provided
*      with the distribution.
*
*    * Neither the name of Qualcomm Innovation Center, Inc. nor the names of its
*      contributors may be used to endorse or promote products derived
*      from this software without specific prior written permission.
*
* NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE
* GRANTED BY THIS LICENSE. THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT
* HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
* WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
* MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
* IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
* ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
* INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
* IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
* OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
* IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

/*
 * Changes from Qualcomm Innovation Center are provided under the following license:
 *
 * Copyright (c) 2024 Qualcomm Innovation Center, Inc. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 */

#include <cutils/properties.h>
#include <drm_logger.h>
#include <errno.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

#include "drm_atomic_req.h"
#include "drm_connector.h"
#include "drm_crtc.h"
#include "drm_manager.h"
#include "drm_panel_feature_mgr.h"
#include "drm_plane.h"
#include "string.h"

#define __CLASS__ "DRMAtomicReq"

namespace sde_drm {

DRMAtomicReq::DRMAtomicReq(int fd, DRMManager *drm_mgr) : drm_mgr_(drm_mgr), fd_(fd) {}

DRMAtomicReq::~DRMAtomicReq() {
  if (drm_atomic_req_) {
    drmModeAtomicFree(drm_atomic_req_);
    drm_atomic_req_ = nullptr;
  }
}

int DRMAtomicReq::Init(const DRMDisplayToken &tok) {
  token_ = tok;
  drm_atomic_req_ = drmModeAtomicAlloc();
  if (!drm_atomic_req_) {
    return -ENOMEM;
  }

  yas_atomic_batch_init(&atomic_batch_);
  prop_stats_enabled_ = property_get_bool("vendor.display.yasvara_prop_stats", false);
  return 0;
}

namespace {

enum PropObjBucket : uint8_t {
  kBucketPlane = 0,
  kBucketCrtc = 1,
  kBucketConnector = 2,
  kBucketOther = 3,
};

uint8_t DRMOpsBucket(DRMOps op) {
  switch (op) {
    case DRMOps::PLANE_SET_SRC_RECT:
    case DRMOps::PLANE_SET_DST_RECT:
    case DRMOps::PLANE_SET_ZORDER:
    case DRMOps::PLANE_SET_ROTATION:
    case DRMOps::PLANE_SET_ALPHA:
    case DRMOps::PLANE_SET_BLEND_TYPE:
    case DRMOps::PLANE_SET_H_DECIMATION:
    case DRMOps::PLANE_SET_V_DECIMATION:
    case DRMOps::PLANE_SET_FB_ID:
    case DRMOps::PLANE_SET_ROT_FB_ID:
    case DRMOps::PLANE_SET_CRTC:
    case DRMOps::PLANE_SET_SRC_CONFIG:
    case DRMOps::PLANE_SET_INPUT_FENCE:
    case DRMOps::PLANE_SET_SCALER_CONFIG:
    case DRMOps::PLANE_SET_FB_SECURE_MODE:
    case DRMOps::PLANE_SET_CSC_CONFIG:
    case DRMOps::PLANE_SET_MULTIRECT_MODE:
    case DRMOps::PLANE_SET_EXCL_RECT:
    case DRMOps::PLANE_SET_INVERSE_PMA:
    case DRMOps::PLANE_SET_DGM_CSC_CONFIG:
    case DRMOps::PLANE_SET_POST_PROC:
    case DRMOps::PLANE_SET_CAC_TYPE:
    case DRMOps::PLANE_SET_SRC_RECT_EXT:
    case DRMOps::PLANE_SET_DST_RECT_EXT:
    case DRMOps::PLANE_SET_BG_ALPHA:
    case DRMOps::PLANE_SET_IMG_SIZE_RECT:
    case DRMOps::PLANE_SET_FP16_CSC_CONFIG:
    case DRMOps::PLANE_SET_FP16_IGC_CONFIG:
    case DRMOps::PLANE_SET_FP16_UNMULT_CONFIG:
    case DRMOps::PLANE_SET_FP16_GC_CONFIG:
    case DRMOps::PLANE_SET_UCSC_UNMULT_CONFIG:
    case DRMOps::PLANE_SET_UCSC_IGC_CONFIG:
    case DRMOps::PLANE_SET_UCSC_CSC_CONFIG:
    case DRMOps::PLANE_SET_UCSC_GC_CONFIG:
    case DRMOps::PLANE_SET_UCSC_ALPHA_DITHER_CONFIG:
      return kBucketPlane;
    case DRMOps::CRTC_SET_POST_PROC:
    case DRMOps::CRTC_SET_MODE:
    case DRMOps::CRTC_SET_ACTIVE:
    case DRMOps::CRTC_SET_OUTPUT_FENCE_OFFSET:
    case DRMOps::CRTC_SET_CORE_CLK:
    case DRMOps::CRTC_SET_CORE_AB:
    case DRMOps::CRTC_SET_CORE_IB:
    case DRMOps::CRTC_SET_LLCC_AB:
    case DRMOps::CRTC_SET_LLCC_IB:
    case DRMOps::CRTC_SET_DRAM_AB:
    case DRMOps::CRTC_SET_DRAM_IB:
    case DRMOps::CRTC_SET_ROT_PREFILL_BW:
    case DRMOps::CRTC_SET_ROT_CLK:
    case DRMOps::CRTC_GET_RELEASE_FENCE:
    case DRMOps::CRTC_SET_ROI:
    case DRMOps::CRTC_SET_SECURITY_LEVEL:
    case DRMOps::CRTC_SET_SOLIDFILL_STAGES:
    case DRMOps::CRTC_SET_IDLE_TIMEOUT:
    case DRMOps::CRTC_SET_DEST_SCALER_CONFIG:
    case DRMOps::CRTC_SET_CAPTURE_MODE:
    case DRMOps::CRTC_SET_IDLE_PC_STATE:
    case DRMOps::CRTC_SET_CACHE_STATE:
    case DRMOps::CRTC_SET_VM_REQ_STATE:
    case DRMOps::CRTC_RESET_CACHE:
    case DRMOps::CRTC_SET_NOISELAYER_CONFIG:
    case DRMOps::CRTC_SET_UBWC_CLK:
      return kBucketCrtc;
    case DRMOps::CONNECTOR_SET_CRTC:
    case DRMOps::CONNECTOR_GET_RETIRE_FENCE:
    case DRMOps::CONNECTOR_SET_RETIRE_FENCE_OFFSET:
    case DRMOps::CONNECTOR_SET_OUTPUT_RECT:
    case DRMOps::CONNECTOR_SET_OUTPUT_FB_ID:
    case DRMOps::CONNECTOR_SET_POWER_MODE:
    case DRMOps::CONNECTOR_SET_ROI:
    case DRMOps::CONNECTOR_SET_BRIGHTNESS:
    case DRMOps::CONNECTOR_SET_AUTOREFRESH:
    case DRMOps::CONNECTOR_SET_FB_SECURE_MODE:
    case DRMOps::CONNECTOR_SET_POST_PROC:
    case DRMOps::CONNECTOR_SET_HDR_METADATA:
    case DRMOps::CONNECTOR_SET_QSYNC_MODE:
    case DRMOps::CONNECTOR_SET_TOPOLOGY_CONTROL:
    case DRMOps::CONNECTOR_SET_FRAME_TRIGGER:
    case DRMOps::CONNECTOR_SET_COLORSPACE:
    case DRMOps::CONNECTOR_SET_PANEL_MODE:
    case DRMOps::CONNECTOR_SET_DYN_BIT_CLK:
    case DRMOps::CONNECTOR_SET_DSC_MODE:
    case DRMOps::CONNECTOR_SET_TRANSFER_TIME:
    case DRMOps::CONNECTOR_GET_TRANSFER_TIME:
    case DRMOps::CONNECTOR_SET_JITTER_CONFIG:
    case DRMOps::CONNECTOR_CACHE_STATE:
    case DRMOps::CONNECTOR_EARLY_FENCE_LINE:
    case DRMOps::CONNECTOR_DNSC_BLR:
    case DRMOps::CONNECTOR_WB_USAGE_TYPE:
    case DRMOps::CONNECTOR_WCM_MODE:
    case DRMOps::CONNECTOR_SET_CACHE_STATE:
    case DRMOps::CONNECTOR_SET_EPT:
    case DRMOps::CONNECTOR_SET_BPP_MODE:
    case DRMOps::CONNECTOR_SET_AVR_STEP_STATE:
    case DRMOps::CONNECTOR_SET_FRAME_INTERVAL:
    case DRMOps::CONNECTOR_SET_USECASE_IDX:
    case DRMOps::CONNECTOR_SET_MAFR_STATE:
    case DRMOps::CONNECTOR_SET_EMV_INFO:
      return kBucketConnector;
    default:
      return kBucketOther;
  }
}

const char *DRMOpsPropName(DRMOps op) {
  switch (op) {
    case DRMOps::PLANE_SET_SRC_RECT: return "plane.SRC_RECT";
    case DRMOps::PLANE_SET_DST_RECT: return "plane.DST_RECT";
    case DRMOps::PLANE_SET_EXCL_RECT: return "plane.EXCL_RECT";
    case DRMOps::PLANE_SET_ZORDER: return "plane.ZPOS";
    case DRMOps::PLANE_SET_ROTATION: return "plane.ROTATION";
    case DRMOps::PLANE_SET_ALPHA: return "plane.ALPHA";
    case DRMOps::PLANE_SET_BLEND_TYPE: return "plane.BLEND_OP";
    case DRMOps::PLANE_SET_H_DECIMATION: return "plane.H_DECIMATE";
    case DRMOps::PLANE_SET_V_DECIMATION: return "plane.V_DECIMATE";
    case DRMOps::PLANE_SET_SRC_CONFIG: return "plane.SRC_CONFIG";
    case DRMOps::PLANE_SET_FB_ID: return "plane.FB_ID";
    case DRMOps::PLANE_SET_CRTC: return "plane.CRTC_ID";
    case DRMOps::PLANE_SET_INPUT_FENCE: return "plane.INPUT_FENCE";
    case DRMOps::PLANE_SET_SCALER_CONFIG: return "plane.SCALER_V2";
    case DRMOps::PLANE_SET_FB_SECURE_MODE: return "plane.FB_TRANSLATION_MODE";
    case DRMOps::PLANE_SET_CSC_CONFIG: return "plane.CSC_V1";
    case DRMOps::PLANE_SET_MULTIRECT_MODE: return "plane.MULTIRECT_MODE";
    case DRMOps::PLANE_SET_ROT_FB_ID: return "plane.ROT_FB_ID";
    case DRMOps::PLANE_SET_INVERSE_PMA: return "plane.INVERSE_PMA";
    case DRMOps::PLANE_SET_DGM_CSC_CONFIG: return "plane.CSC_DMA_V1";
    case DRMOps::PLANE_SET_POST_PROC: return "plane.POST_PROC";
    case DRMOps::PLANE_SET_FP16_CSC_CONFIG: return "plane.FP16_CSC";
    case DRMOps::PLANE_SET_FP16_IGC_CONFIG: return "plane.FP16_IGC";
    case DRMOps::PLANE_SET_FP16_UNMULT_CONFIG: return "plane.FP16_UNMULT";
    case DRMOps::PLANE_SET_FP16_GC_CONFIG: return "plane.FP16_GC";
    case DRMOps::PLANE_SET_UCSC_UNMULT_CONFIG: return "plane.UCSC_UNMULT";
    case DRMOps::PLANE_SET_UCSC_IGC_CONFIG: return "plane.UCSC_IGC";
    case DRMOps::PLANE_SET_UCSC_CSC_CONFIG: return "plane.UCSC_CSC";
    case DRMOps::PLANE_SET_UCSC_GC_CONFIG: return "plane.UCSC_GC";
    case DRMOps::PLANE_SET_UCSC_ALPHA_DITHER_CONFIG: return "plane.UCSC_ALPHA_DITHER";
    case DRMOps::PLANE_SET_CAC_TYPE: return "plane.CAC_TYPE";
    case DRMOps::PLANE_SET_SRC_RECT_EXT: return "plane.SRC_RECT_EXT";
    case DRMOps::PLANE_SET_DST_RECT_EXT: return "plane.DST_RECT_EXT";
    case DRMOps::PLANE_SET_BG_ALPHA: return "plane.BG_ALPHA";
    case DRMOps::PLANE_SET_IMG_SIZE_RECT: return "plane.IMG_SIZE_RECT";
    case DRMOps::CRTC_SET_ACTIVE: return "crtc.ACTIVE";
    case DRMOps::CRTC_SET_MODE: return "crtc.MODE_ID";
    case DRMOps::CRTC_SET_OUTPUT_FENCE_OFFSET: return "crtc.OUTPUT_FENCE_OFFSET";
    case DRMOps::CRTC_SET_CORE_CLK: return "crtc.CORE_CLK";
    case DRMOps::CRTC_SET_CORE_AB: return "crtc.CORE_AB";
    case DRMOps::CRTC_SET_CORE_IB: return "crtc.CORE_IB";
    case DRMOps::CRTC_SET_LLCC_AB: return "crtc.LLCC_AB";
    case DRMOps::CRTC_SET_LLCC_IB: return "crtc.LLCC_IB";
    case DRMOps::CRTC_SET_DRAM_AB: return "crtc.DRAM_AB";
    case DRMOps::CRTC_SET_DRAM_IB: return "crtc.DRAM_IB";
    case DRMOps::CRTC_SET_ROT_PREFILL_BW: return "crtc.ROT_PREFILL_BW";
    case DRMOps::CRTC_SET_ROT_CLK: return "crtc.ROT_CLK";
    case DRMOps::CRTC_SET_DEST_SCALER_CONFIG: return "crtc.DEST_SCALER";
    case DRMOps::CRTC_GET_RELEASE_FENCE: return "crtc.OUTPUT_FENCE";
    case DRMOps::CRTC_SET_POST_PROC: return "crtc.POST_PROC";
    case DRMOps::CRTC_SET_ROI: return "crtc.ROI_V1";
    case DRMOps::CRTC_SET_SECURITY_LEVEL: return "crtc.SECURITY_LEVEL";
    case DRMOps::CRTC_SET_SOLIDFILL_STAGES: return "crtc.DIM_STAGES_V1";
    case DRMOps::CRTC_SET_NOISELAYER_CONFIG: return "crtc.NOISE_LAYER_V1";
    case DRMOps::CRTC_SET_IDLE_TIMEOUT: return "crtc.IDLE_TIME";
    case DRMOps::CRTC_SET_CAPTURE_MODE: return "crtc.CAPTURE_MODE";
    case DRMOps::CRTC_SET_IDLE_PC_STATE: return "crtc.IDLE_PC_STATE";
    case DRMOps::CRTC_SET_CACHE_STATE: return "crtc.CACHE_STATE";
    case DRMOps::CRTC_SET_VM_REQ_STATE: return "crtc.VM_REQ_STATE";
    case DRMOps::CRTC_SET_UBWC_CLK: return "crtc.UBWC_CLK";
    case DRMOps::CONNECTOR_GET_RETIRE_FENCE: return "conn.RETIRE_FENCE";
    case DRMOps::CONNECTOR_SET_RETIRE_FENCE_OFFSET: return "conn.RETIRE_FENCE_OFFSET";
    case DRMOps::CONNECTOR_SET_OUTPUT_RECT: return "conn.DST_RECT";
    case DRMOps::CONNECTOR_SET_OUTPUT_FB_ID: return "conn.FB_ID";
    case DRMOps::CONNECTOR_SET_POWER_MODE: return "conn.LP";
    case DRMOps::CONNECTOR_SET_ROI: return "conn.ROI_V1";
    case DRMOps::CONNECTOR_SET_AUTOREFRESH: return "conn.AUTOREFRESH";
    case DRMOps::CONNECTOR_SET_FB_SECURE_MODE: return "conn.FB_TRANSLATION_MODE";
    case DRMOps::CONNECTOR_SET_CRTC: return "conn.CRTC_ID";
    case DRMOps::CONNECTOR_SET_POST_PROC: return "conn.POST_PROC";
    case DRMOps::CONNECTOR_SET_HDR_METADATA: return "conn.HDR_METADATA";
    case DRMOps::CONNECTOR_SET_QSYNC_MODE: return "conn.QSYNC_MODE";
    case DRMOps::CONNECTOR_SET_TOPOLOGY_CONTROL: return "conn.TOPOLOGY_CONTROL";
    case DRMOps::CONNECTOR_SET_FRAME_TRIGGER: return "conn.FRAME_TRIGGER";
    case DRMOps::CONNECTOR_SET_COLORSPACE: return "conn.COLORSPACE";
    case DRMOps::CONNECTOR_SET_PANEL_MODE: return "conn.PANEL_MODE";
    case DRMOps::CONNECTOR_SET_DYN_BIT_CLK: return "conn.DYN_BIT_CLK";
    case DRMOps::CONNECTOR_SET_DSC_MODE: return "conn.DSC_MODE";
    case DRMOps::CONNECTOR_SET_TRANSFER_TIME: return "conn.DYN_TRANSFER_TIME";
    case DRMOps::CONNECTOR_GET_TRANSFER_TIME: return "conn.TRANSFER_TIME";
    case DRMOps::CONNECTOR_SET_JITTER_CONFIG: return "conn.JITTER_CONFIG";
    case DRMOps::CONNECTOR_CACHE_STATE: return "conn.CACHE_STATE";
    case DRMOps::CONNECTOR_EARLY_FENCE_LINE: return "conn.EARLY_FENCE_LINE";
    case DRMOps::CONNECTOR_DNSC_BLR: return "conn.DNSC_BLR";
    case DRMOps::CONNECTOR_WB_USAGE_TYPE: return "conn.WB_USAGE_TYPE";
    case DRMOps::CONNECTOR_WCM_MODE: return "conn.WCM_MODE";
    case DRMOps::CONNECTOR_SET_CACHE_STATE: return "conn.SET_CACHE_STATE";
    case DRMOps::CONNECTOR_SET_EPT: return "conn.EPT";
    case DRMOps::CONNECTOR_SET_BPP_MODE: return "conn.BPP_MODE";
    case DRMOps::CONNECTOR_SET_AVR_STEP_STATE: return "conn.AVR_STEP_STATE";
    case DRMOps::CONNECTOR_SET_FRAME_INTERVAL: return "conn.FRAME_INTERVAL";
    case DRMOps::CONNECTOR_SET_USECASE_IDX: return "conn.USECASE_IDX";
    case DRMOps::CONNECTOR_SET_BRIGHTNESS: return "conn.BRIGHTNESS";
    case DRMOps::CONNECTOR_SET_MAFR_STATE: return "conn.MI_MAFR_INFO";
    case DRMOps::CONNECTOR_SET_EMV_INFO: return "conn.MI_EMV_INFO";
    case DRMOps::DPPS_COMMIT_FEATURE: return "dpps.COMMIT_FEATURE";
    case DRMOps::COMMIT_PANEL_FEATURES: return "panel.COMMIT_FEATURES";
    default: return "other";
  }
}

}  // namespace

void DRMAtomicReq::RecordPropStats(DRMOps opcode, int delta) {
  if (delta <= 0) {
    return;
  }
  const uint32_t d = static_cast<uint32_t>(delta);
  prop_stats_obj_[DRMOpsBucket(opcode)] += d;
  const size_t idx = static_cast<size_t>(opcode);
  if (idx < kPropStatsOpCount) {
    prop_stats_by_op_[idx] += d;
  }
}

void DRMAtomicReq::FlushPropStats(int commit_props) {
  if (commit_props > 0) {
    prop_stats_commit_props_ += static_cast<uint32_t>(commit_props);
  }
  prop_stats_frames_++;
  if (prop_stats_frames_ < 60) {
    return;
  }

  char detail[512];
  size_t pos = 0;
  detail[0] = '\0';
  for (size_t i = 0; i < kPropStatsOpCount && pos + 32 < sizeof(detail); ++i) {
    if (prop_stats_by_op_[i] == 0) {
      continue;
    }
    int n = std::snprintf(detail + pos, sizeof(detail) - pos, "%s%s=%u",
                          pos ? " " : "", DRMOpsPropName(static_cast<DRMOps>(i)),
                          prop_stats_by_op_[i]);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(detail) - pos) {
      break;
    }
    pos += static_cast<size_t>(n);
  }

  DRM_LOGI("prop_stats crtc=%u frames=%u validate_props=%u commit_props=%u "
           "plane=%u crtc_obj=%u conn=%u other=%u unset=%u [%s]",
           token_.crtc_id, prop_stats_frames_, prop_stats_validate_props_,
           prop_stats_commit_props_, prop_stats_obj_[kBucketPlane],
           prop_stats_obj_[kBucketCrtc], prop_stats_obj_[kBucketConnector],
           prop_stats_obj_[kBucketOther], prop_stats_unset_props_, detail);

  prop_stats_frames_ = 0;
  prop_stats_validate_props_ = 0;
  prop_stats_commit_props_ = 0;
  prop_stats_unset_props_ = 0;
  std::memset(prop_stats_obj_, 0, sizeof(prop_stats_obj_));
  std::memset(prop_stats_by_op_, 0, sizeof(prop_stats_by_op_));
  prop_stats_enabled_ = property_get_bool("vendor.display.yasvara_prop_stats", false);
}

int DRMAtomicReq::Perform(DRMOps opcode, uint32_t obj_id, ...) {
  const int cursor_before =
      __builtin_expect(prop_stats_enabled_, 0) ? drmModeAtomicGetCursor(drm_atomic_req_) : 0;
  va_list args;
  va_start(args, obj_id);
  switch (opcode) {
    case DRMOps::PLANE_SET_SRC_RECT:
    case DRMOps::PLANE_SET_DST_RECT:
    case DRMOps::PLANE_SET_ZORDER:
    case DRMOps::PLANE_SET_ROTATION:
    case DRMOps::PLANE_SET_ALPHA:
    case DRMOps::PLANE_SET_BLEND_TYPE:
    case DRMOps::PLANE_SET_H_DECIMATION:
    case DRMOps::PLANE_SET_V_DECIMATION:
    case DRMOps::PLANE_SET_FB_ID:
    case DRMOps::PLANE_SET_ROT_FB_ID:
    case DRMOps::PLANE_SET_CRTC:
    case DRMOps::PLANE_SET_SRC_CONFIG:
    case DRMOps::PLANE_SET_INPUT_FENCE:
    case DRMOps::PLANE_SET_SCALER_CONFIG:
    case DRMOps::PLANE_SET_FB_SECURE_MODE:
    case DRMOps::PLANE_SET_CSC_CONFIG:
    case DRMOps::PLANE_SET_MULTIRECT_MODE:
    case DRMOps::PLANE_SET_EXCL_RECT:
    case DRMOps::PLANE_SET_INVERSE_PMA:
    case DRMOps::PLANE_SET_DGM_CSC_CONFIG:
    case DRMOps::PLANE_SET_POST_PROC:
    case DRMOps::PLANE_SET_CAC_TYPE:
    case DRMOps::PLANE_SET_SRC_RECT_EXT:
    case DRMOps::PLANE_SET_DST_RECT_EXT:
    case DRMOps::PLANE_SET_BG_ALPHA:
    case DRMOps::PLANE_SET_IMG_SIZE_RECT: {
      drm_mgr_->GetPlaneMgr()->Perform(opcode, obj_id, drm_atomic_req_, args);
    } break;
    case DRMOps::PLANE_SET_FP16_CSC_CONFIG:
    case DRMOps::PLANE_SET_FP16_IGC_CONFIG:
    case DRMOps::PLANE_SET_FP16_UNMULT_CONFIG:
    case DRMOps::PLANE_SET_FP16_GC_CONFIG:
    case DRMOps::PLANE_SET_UCSC_UNMULT_CONFIG:
    case DRMOps::PLANE_SET_UCSC_IGC_CONFIG:
    case DRMOps::PLANE_SET_UCSC_CSC_CONFIG:
    case DRMOps::PLANE_SET_UCSC_GC_CONFIG:
    case DRMOps::PLANE_SET_UCSC_ALPHA_DITHER_CONFIG: {
      drm_mgr_->GetPlaneMgr()->Perform(opcode, obj_id, drm_atomic_req_, args);
    } break;
    case DRMOps::CRTC_SET_POST_PROC:
    case DRMOps::CRTC_SET_MODE:
    case DRMOps::CRTC_SET_ACTIVE:
    case DRMOps::CRTC_SET_OUTPUT_FENCE_OFFSET:
    case DRMOps::CRTC_SET_CORE_CLK:
    case DRMOps::CRTC_SET_CORE_AB:
    case DRMOps::CRTC_SET_CORE_IB:
    case DRMOps::CRTC_SET_LLCC_AB:
    case DRMOps::CRTC_SET_LLCC_IB:
    case DRMOps::CRTC_SET_DRAM_AB:
    case DRMOps::CRTC_SET_DRAM_IB:
    case DRMOps::CRTC_SET_ROT_PREFILL_BW:
    case DRMOps::CRTC_SET_ROT_CLK:
    case DRMOps::CRTC_GET_RELEASE_FENCE:
    case DRMOps::CRTC_SET_ROI:
    case DRMOps::CRTC_SET_SECURITY_LEVEL:
    case DRMOps::CRTC_SET_SOLIDFILL_STAGES:
    case DRMOps::CRTC_SET_IDLE_TIMEOUT:
    case DRMOps::CRTC_SET_DEST_SCALER_CONFIG:
    case DRMOps::CRTC_SET_CAPTURE_MODE:
    case DRMOps::CRTC_SET_IDLE_PC_STATE:
    case DRMOps::CRTC_SET_CACHE_STATE:
    case DRMOps::CRTC_SET_VM_REQ_STATE:
    case DRMOps::CRTC_RESET_CACHE:
    case DRMOps::CRTC_SET_NOISELAYER_CONFIG:
    case DRMOps::CRTC_SET_UBWC_CLK: {
      drm_mgr_->GetCrtcMgr()->Perform(opcode, obj_id, drm_atomic_req_, args);
    } break;
    case DRMOps::CONNECTOR_SET_CRTC:
    case DRMOps::CONNECTOR_GET_RETIRE_FENCE:
    case DRMOps::CONNECTOR_SET_RETIRE_FENCE_OFFSET:
    case DRMOps::CONNECTOR_SET_OUTPUT_RECT:
    case DRMOps::CONNECTOR_SET_OUTPUT_FB_ID:
    case DRMOps::CONNECTOR_SET_POWER_MODE:
    case DRMOps::CONNECTOR_SET_ROI:
    case DRMOps::CONNECTOR_SET_BRIGHTNESS:
    case DRMOps::CONNECTOR_SET_AUTOREFRESH:
    case DRMOps::CONNECTOR_SET_FB_SECURE_MODE:
    case DRMOps::CONNECTOR_SET_POST_PROC:
    case DRMOps::CONNECTOR_SET_HDR_METADATA:
    case DRMOps::CONNECTOR_SET_QSYNC_MODE:
    case DRMOps::CONNECTOR_SET_TOPOLOGY_CONTROL:
    case DRMOps::CONNECTOR_SET_FRAME_TRIGGER:
    case DRMOps::CONNECTOR_SET_COLORSPACE:
    case DRMOps::CONNECTOR_SET_PANEL_MODE:
    case DRMOps::CONNECTOR_SET_DYN_BIT_CLK:
    case DRMOps::CONNECTOR_SET_DSC_MODE:
    case DRMOps::CONNECTOR_SET_TRANSFER_TIME:
    case DRMOps::CONNECTOR_GET_TRANSFER_TIME:
    case DRMOps::CONNECTOR_SET_JITTER_CONFIG:
    case DRMOps::CONNECTOR_CACHE_STATE:
    case DRMOps::CONNECTOR_EARLY_FENCE_LINE:
    case DRMOps::CONNECTOR_DNSC_BLR:
    case DRMOps::CONNECTOR_WB_USAGE_TYPE:
    case DRMOps::CONNECTOR_WCM_MODE:
    case DRMOps::CONNECTOR_SET_CACHE_STATE:
    case DRMOps::CONNECTOR_SET_EPT:
    case DRMOps::CONNECTOR_SET_BPP_MODE:
    case DRMOps::CONNECTOR_SET_AVR_STEP_STATE:
    case DRMOps::CONNECTOR_SET_FRAME_INTERVAL:
    case DRMOps::CONNECTOR_SET_USECASE_IDX:
    case DRMOps::CONNECTOR_SET_MAFR_STATE:
    case DRMOps::CONNECTOR_SET_EMV_INFO: {
      drm_mgr_->GetConnectorMgr()->Perform(opcode, obj_id, drm_atomic_req_, args);
    } break;
    case DRMOps::DPPS_CACHE_FEATURE: {
      drm_mgr_->GetDppsMgrIntf()->CacheDppsFeature(obj_id, args);
    } break;
    case DRMOps::DPPS_COMMIT_FEATURE: {
      uint32_t validate_only = va_arg(args, uint32_t);
      drm_mgr_->GetDppsMgrIntf()->CommitDppsFeatures(drm_atomic_req_, token_, validate_only);
    } break;
    case DRMOps::PLANES_RESET_CACHE: {
      yas_atomic_batch_reset(&atomic_batch_);
      drm_mgr_->GetPlaneMgr()->ResetCache(drm_atomic_req_, obj_id);
    } break;
    case DRMOps::PLANES_RESET_LUT: {
      drm_mgr_->GetPlaneMgr()->ResetPlanesLUT(drm_atomic_req_);
    } break;
    case DRMOps::COMMIT_PANEL_FEATURES: {
      drm_mgr_->GetPanelFeatureMgrIntf()->CommitPanelFeatures(drm_atomic_req_, token_);
    } break;
    case DRMOps::NULL_COMMIT_PANEL_FEATURES: {
      drm_mgr_->GetPanelFeatureMgrIntf()->NullCommitPanelFeatures(drm_atomic_req_, token_);
    } break;
    case DRMOps::RESET_PANEL_FEATURES: {
      drm_mgr_->GetPanelFeatureMgrIntf()->ResetPanelFeatures(drm_atomic_req_, token_);
    } break;
    default:
      DRM_LOGE("Invalid opcode %d", opcode);
  }
  va_end(args);
  if (__builtin_expect(prop_stats_enabled_, 0)) {
    RecordPropStats(opcode, drmModeAtomicGetCursor(drm_atomic_req_) - cursor_before);
  }
  return 0;
}

void DRMAtomicReq::StageProperty(uint32_t obj_id, uint32_t prop_id, uint64_t value,
                                 bool dedup_committed) {
  if (__builtin_expect(
          yas_atomic_batch_stage(&atomic_batch_, obj_id, prop_id, value,
                                 dedup_committed ? 1u : 0u) == 2u,
          0)) {
    drmModeAtomicAddProperty(drm_atomic_req_, obj_id, prop_id, value);
  }
}

void DRMAtomicReq::FlushStagedBatch() {
  if (__builtin_expect((atomic_batch_.dirty_mask[0] | atomic_batch_.dirty_mask[1] |
                        atomic_batch_.dirty_mask[2] | atomic_batch_.dirty_mask[3]) == 0,
                       1)) {
    return;
  }
  YasAtomicEntry entries[YAS_ATOMIC_BATCH_CAP];
  const uint32_t n = yas_atomic_batch_flush(&atomic_batch_, entries, YAS_ATOMIC_BATCH_CAP);
  for (uint32_t i = 0; i < n; i++) {
    drmModeAtomicAddProperty(drm_atomic_req_, entries[i].obj_id, entries[i].prop_id,
                             entries[i].value);
  }
}

int DRMAtomicReq::Validate() {
  const int unset_before =
      __builtin_expect(prop_stats_enabled_, 0) ? drmModeAtomicGetCursor(drm_atomic_req_) : 0;
  // Call UnsetUnusedPlanes to find planes that need to be unset. Do not call CommitPlaneState,
  // because we just want to validate, not actually mark planes as removed
  drm_mgr_->GetPlaneMgr()->UnsetUnusedResources(token_.crtc_id, false/*is_commit*/,
                                                drm_atomic_req_);
  if (__builtin_expect(prop_stats_enabled_, 0)) {
    const int cursor_now = drmModeAtomicGetCursor(drm_atomic_req_);
    if (cursor_now > unset_before) {
      prop_stats_unset_props_ += static_cast<uint32_t>(cursor_now - unset_before);
    }
    if (cursor_now > 0) {
      prop_stats_validate_props_ += static_cast<uint32_t>(cursor_now);
    }
  }
  FlushStagedBatch();
  int ret = drmModeAtomicCommit(fd_, drm_atomic_req_,
                                DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_ATOMIC_TEST_ONLY, nullptr);
  if (ret) {
    DRM_LOGE("drmModeAtomicCommit failed with error %d (%s).", errno, strerror(errno));
  }

  drm_mgr_->GetPlaneMgr()->PostValidate(token_.crtc_id, !ret);
  drm_mgr_->GetCrtcMgr()->PostValidate(token_.crtc_id, !ret);
  yas_atomic_batch_rollback(&atomic_batch_);
  drmModeAtomicSetCursor(drm_atomic_req_, 0);

  return ret;
}

int DRMAtomicReq::Commit(bool synchronous, bool retain_planes) {
  DTRACE_SCOPED();
  if (retain_planes) {
    // It is not enough to simply avoid calling UnsetUnusedPlanes, since state transitons have to
    // be correct when CommitPlaneState is called
    drm_mgr_->GetPlaneMgr()->RetainPlanes(token_.crtc_id);
  }

  const int unset_before =
      __builtin_expect(prop_stats_enabled_, 0) ? drmModeAtomicGetCursor(drm_atomic_req_) : 0;
  drm_mgr_->GetPlaneMgr()->UnsetUnusedResources(token_.crtc_id, true/*is_commit*/, drm_atomic_req_);
  if (__builtin_expect(prop_stats_enabled_, 0)) {
    const int cursor_now = drmModeAtomicGetCursor(drm_atomic_req_);
    if (cursor_now > unset_before) {
      prop_stats_unset_props_ += static_cast<uint32_t>(cursor_now - unset_before);
    }
    FlushPropStats(cursor_now);
  } else if (++prop_stats_frames_ >= 60) {
    prop_stats_frames_ = 0;
    prop_stats_enabled_ = property_get_bool("vendor.display.yasvara_prop_stats", false);
  }

  uint32_t flags = DRM_MODE_ATOMIC_ALLOW_MODESET;

  if (!synchronous) {
    flags |= DRM_MODE_ATOMIC_NONBLOCK;
  }

  FlushStagedBatch();
  int ret = drmModeAtomicCommit(fd_, drm_atomic_req_, flags, nullptr);
  if (ret && !synchronous && errno == EBUSY) {
    // Keep drm_atomic_req_ intact across bounded retries: kernel output_fence/retire_fence
    // properties check prev_user_fd == -1 and safely reuse already-created fence FDs.
    static constexpr uint32_t kRetryBackoffUs[3] = {500, 1000, 2000};
    for (uint32_t delay_us : kRetryBackoffUs) {
      usleep(delay_us);
      ret = drmModeAtomicCommit(fd_, drm_atomic_req_, flags, nullptr);
      if (!ret || errno != EBUSY) {
        break;
      }
    }
    if (ret && errno == EBUSY) {
      DRM_LOGW("drmModeAtomicCommit EBUSY after retries; falling back to sync commit. crtc=%u",
               token_.crtc_id);
      ret = drmModeAtomicCommit(fd_, drm_atomic_req_, DRM_MODE_ATOMIC_ALLOW_MODESET, nullptr);
    }
  }
  if (ret) {
    DRM_LOGE("drmModeAtomicCommit failed with error %d (%s). crtc=%u", errno, strerror(errno), token_.crtc_id);
  }

  drm_mgr_->GetPlaneMgr()->PostCommit(token_.crtc_id, !ret);
  drm_mgr_->GetCrtcMgr()->PostCommit(token_.crtc_id, !ret);
  NotifyPanelFeaturePostCommit(token_, !ret);
  if (!ret) {
    yas_atomic_batch_commit(&atomic_batch_);
  } else {
    yas_atomic_batch_rollback(&atomic_batch_);
  }
  drmModeAtomicSetCursor(drm_atomic_req_, 0);

  return ret;
}

}  // namespace sde_drm
