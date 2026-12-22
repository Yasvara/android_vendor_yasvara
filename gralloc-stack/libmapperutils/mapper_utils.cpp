// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "gr_snap_helper.h"
#include "mapper_utils.h"

#include <yasvara_mapper5_rs.h>

namespace mapper {

gralloc::GrallocSnapHelper *snap_helper_ = nullptr;

AIMapper_Error LazyInit() {
  if (snap_helper_ == nullptr) {
    snap_helper_ = gralloc::GrallocSnapHelper::GetInstance();
    if (snap_helper_ == nullptr) {
      ALOGW("Unable to get snap helper");
      return AIMAPPER_ERROR_NO_RESOURCES;
    }
  }
  return AIMAPPER_ERROR_NONE;
}

AIMapper_Error GetMetadataState(buffer_handle_t buffer_handle, SnapMetadataType metadata_type,
                                bool *out) {
  if (!out) {
    return AIMAPPER_ERROR_BAD_VALUE;
  }
  AIMapper_Error error = LazyInit();
  if (error == AIMAPPER_ERROR_NONE) {
    return static_cast<AIMapper_Error>(snap_helper_->GetMetadataState(
        const_cast<native_handle_t *>(buffer_handle), metadata_type, out));
  }
  return error;
}

gralloc::BufferDescriptor ConvertAidlToGrallocDescriptor(const BufferDescriptorInfo &info) {
  gralloc::BufferDescriptor desc;

  const size_t name_len = yasvara_mapper5_strnlen_bounded(info.name.data(), info.name.size());
  desc.SetName(std::string(reinterpret_cast<const char *>(info.name.data()), name_len));
  desc.SetDimensions(static_cast<int>(info.width), static_cast<int>(info.height));
  desc.SetLayerCount(static_cast<uint32_t>(info.layerCount));
  desc.SetColorFormat(static_cast<int>(info.format));
  desc.SetUsage(static_cast<uint64_t>(info.usage));
  desc.SetReservedSize(static_cast<uint64_t>(info.reservedSize));

  return desc;
}

BufferDescriptorInfo ConvertGrallocToAidlDescriptor(const gralloc::BufferDescriptor &info) {
  BufferDescriptorInfo desc{
      .width = info.GetWidth(),
      .height = info.GetHeight(),
      .layerCount = static_cast<int>(info.GetLayerCount()),
      .format = static_cast<GrallocPixelFormat>(info.GetFormat()),
      .usage = static_cast<GrallocBufferUsage>(info.GetUsage()),
      .reservedSize = static_cast<int64_t>(info.GetReservedSize()),
  };
  const std::string name = info.GetName();
  yasvara_mapper5_copy_name_bounded(desc.name.data(), desc.name.size(),
                                    reinterpret_cast<const uint8_t *>(name.data()),
                                    name.size());

  return desc;
}

AIMapper_Error GetFromBufferDescriptor(BufferDescriptorInfo aidl_desc,
                                       SnapMetadataType metadata_type, void *out,
                                       bool convert_to_hidl_bytestream) {
  AIMapper_Error error = LazyInit();
  if (error == AIMAPPER_ERROR_NONE) {
    return static_cast<AIMapper_Error>(snap_helper_->GetFromBufferDescriptor(
        ConvertAidlToGrallocDescriptor(aidl_desc), static_cast<uint64_t>(metadata_type), out,
        convert_to_hidl_bytestream));
  }
  return error;
}

}  // namespace mapper
