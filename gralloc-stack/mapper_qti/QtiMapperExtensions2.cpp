/*
 * Copyright (c) 2024 Qualcomm Innovation Center, Inc. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 */

#include <cutils/properties.h>
#include <cutils/trace.h>
#include <yasvara_mapper4_ext_rs.h>

#include "QtiMapperExtensions2.h"

static bool enable_logs = true;

namespace stablec {
namespace vendor {
namespace qti {
namespace hardware {
namespace display {
namespace mapperextensions2 {

extern "C" uint32_t QTI_MAPPER_EXTENSION_VERSION = IQTIMAPPEREXT_VERSION_2;
extern "C" Error IQtiMapperExt_loadIMapperExt(
    IQtiMapperExt *_Nullable *_Nonnull outImplementation) {
  ALOGD_IF(enable_logs, "Fetching IQtiMapperExt from QtiMapperExtensions2");
  auto *snap_helper = gralloc::GrallocSnapHelper::GetInstance();
  if (snap_helper && snap_helper->IsSnapAllocEnabled()) {
    static ::vendor::qtimapperext::IQtiMapperExtProvider<QtiMapperExtensions2> provider;
    return provider.load(outImplementation);
  }

  ALOGE("Enable SnapAlloc to use stable-c IQtiMapperExtV2");
  return IQTIMAPPEREXT_ERROR_UNSUPPORTED;
}

QtiMapperExtensions2::QtiMapperExtensions2() {
  enable_logs = property_get_bool(ENABLE_LOGS_PROP, 0);
  ALOGD_IF(enable_logs, "Created QtiMapperExtensions2 instance");
  snap_helper_ = gralloc::GrallocSnapHelper::GetInstance();
  if (snap_helper_) {
    snap_alloc_enable_ = snap_helper_->IsSnapAllocEnabled();
  }
}

Error QtiMapperExtensions2::getMultiViewInfo(buffer_handle_t _Nonnull buffer,
                                             uint32_t *_Nonnull views) {
  if (!snap_helper_ || !snap_alloc_enable_) {
    return IQTIMAPPEREXT_ERROR_NO_RESOURCES;
  }
  if (!buffer || !views) {
    return static_cast<Error>(YAS_M4_ERR_BAD_BUFFER);
  }
  auto snap_error = snap_helper_->GetMetadata(const_cast<native_handle_t *>(buffer),
                                              SnapMetadataType::MULTI_VIEW_INFO, views, false,
                                              false, false, nullptr);
  return static_cast<Error>(yas_m4_map_ext2_error(static_cast<int32_t>(snap_error)));
}

Error QtiMapperExtensions2::getBaseView(buffer_handle_t _Nonnull buffer, uint32_t *_Nonnull view) {
  if (!snap_helper_ || !snap_alloc_enable_) {
    return IQTIMAPPEREXT_ERROR_NO_RESOURCES;
  }
  if (!buffer || !view) {
    return static_cast<Error>(YAS_M4_ERR_BAD_BUFFER);
  }
  auto snap_error =
      snap_helper_->GetMetadata(const_cast<native_handle_t *>(buffer), SnapMetadataType::BASE_VIEW,
                                view, false, false, false, nullptr);
  return static_cast<Error>(yas_m4_map_ext2_error(static_cast<int32_t>(snap_error)));
}

Error QtiMapperExtensions2::importViewBuffer(buffer_handle_t _Nonnull metaHandle, uint32_t view,
                                             buffer_handle_t _Nullable *_Nonnull outBufferHandle) {
  if (!snap_helper_ || !snap_alloc_enable_) {
    return IQTIMAPPEREXT_ERROR_NO_RESOURCES;
  }
  if (!metaHandle || !outBufferHandle) {
    return static_cast<Error>(YAS_M4_ERR_BAD_BUFFER);
  }
  ALOGD_IF(enable_logs && !yas_m4_validate_multiview_mask(view),
           "importViewBuffer: non-standard view mask 0x%x", view);
  native_handle_t *meta_handle = const_cast<native_handle_t *>(metaHandle);
  auto snap_error = snap_helper_->ImportViewBuffer(meta_handle, view, outBufferHandle);
  return static_cast<Error>(yas_m4_map_ext2_error(static_cast<int32_t>(snap_error)));
}

}  // namespace mapperextensions2
}  // namespace display
}  // namespace hardware
}  // namespace qti
}  // namespace vendor
}  // namespace stablec
