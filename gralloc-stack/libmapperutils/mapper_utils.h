// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <android/binder_manager.h>
#include <android/hardware/graphics/mapper/IMapper.h>
#include <android/hardware/graphics/mapper/utils/IMapperMetadataTypes.h>
#include <aidl/android/hardware/graphics/allocator/BufferDescriptorInfo.h>
#include <aidl/android/hardware/graphics/allocator/IAllocator.h>
#include <MetadataType.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <log/log.h>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>
#include <vndksupport/linker.h>
#include <yasvara_mapper5_rs.h>

#include "gr_buf_descriptor.h"

#define VENDOR_QTI_METADATA(type) \
  { mapper::VENDOR_QTI_METADATA_NAME, static_cast<int64_t>(type) }
#define STANDARD_METADATA(type) \
  { mapper::STANDARD_METADATA_NAME, static_cast<int64_t>(type) }
#define STABLEMAPPER(mapperptr) mapperptr->v5

// When support for explicit UBWC formats is deprecated in gralloc, remove the macro.
#define SNAP_SUPPORTS_EXPLICIT_UBWC_FORMATS 1

using aidl::android::hardware::graphics::allocator::BufferDescriptorInfo;
using android::hardware::graphics::mapper::StandardMetadata;

using SnapMetadataType = vendor_qti_hardware_display_common_MetadataType;

typedef AIMapper_Error (*AIMapper_loadIMapperFn)(AIMapper *_Nullable *_Nonnull outImplementation);

namespace gralloc {
class GrallocSnapHelper;
}

namespace mapper {

// Exported global pointer (ABI: _ZN6mapper12snap_helper_E)
extern gralloc::GrallocSnapHelper *_Nullable snap_helper_;

constexpr const char *_Nonnull STANDARD_METADATA_NAME =
    "android.hardware.graphics.common.StandardMetadataType";
constexpr const char *_Nonnull VENDOR_QTI_METADATA_NAME = "QTI";

static inline bool isStandardMetadata(AIMapper_MetadataType metadataType) {
  return yasvara_mapper5_is_standard_metadata(metadataType.name);
}

static inline bool isVendorMetadata(AIMapper_MetadataType metadataType) {
  return yasvara_mapper5_is_vendor_qti_metadata(metadataType.name);
}

AIMapper_Error LazyInit();
AIMapper_Error GetMetadataState(buffer_handle_t _Nonnull buffer_handle,
                                SnapMetadataType metadata_type, bool *_Nonnull out);
gralloc::BufferDescriptor ConvertAidlToGrallocDescriptor(const BufferDescriptorInfo &info);
BufferDescriptorInfo ConvertGrallocToAidlDescriptor(const gralloc::BufferDescriptor &info);
AIMapper_Error GetFromBufferDescriptor(BufferDescriptorInfo aidl_desc,
                                       SnapMetadataType metadata_type, void *_Nonnull out,
                                       bool convert_to_hidl_bytestream);

static inline AIMapper *_Nullable GetMapperInstance() {
  static std::once_flag init_flag;
  static AIMapper *mapper = nullptr;
  std::call_once(init_flag, []() {
    std::string suffix = "qti";
    auto allocator =
        aidl::android::hardware::graphics::allocator::IAllocator::fromBinder(ndk::SpAIBinder(
            AServiceManager_checkService("android.hardware.graphics.allocator.IAllocator/default")));
    if (allocator == nullptr) {
      ALOGW("Unable to get allocator, using previously known IMapper library suffix 'qti'");
    } else {
      allocator->getIMapperLibrarySuffix(&suffix);
    }
    std::string lib_name = "mapper." + suffix + ".so";

    void *so = android_load_sphal_library(lib_name.c_str(), RTLD_LOCAL | RTLD_NOW);
    if (!so) {
      ALOGE("Failed to load %s", lib_name.c_str());
      return;
    }

    auto loadIMapper = reinterpret_cast<AIMapper_loadIMapperFn>(dlsym(so, "AIMapper_loadIMapper"));
    if (!loadIMapper) {
      ALOGE("Missing AIMapper_loadIMapper in %s", lib_name.c_str());
      return;
    }

    AIMapper *loaded_mapper = nullptr;
    AIMapper_Error error = loadIMapper(&loaded_mapper);
    if (error != AIMAPPER_ERROR_NONE || !loaded_mapper) {
      ALOGE("AIMapper_loadIMapper failed %d", error);
      dlclose(so);
      return;
    }

    auto mapper_version = reinterpret_cast<int32_t *>(dlsym(so, "ANDROID_HAL_MAPPER_VERSION"));
    if (mapper_version &&
        (*mapper_version != AIMAPPER_VERSION_5 ||
         *mapper_version != static_cast<int32_t>(loaded_mapper->version))) {
      ALOGE("IMapper version %d not equal to last known stable version %d, aborting IMapper init.",
            *mapper_version, AIMAPPER_VERSION_5);
      dlclose(so);
      return;
    }
    mapper = loaded_mapper;
  });
  return mapper;
}

static inline bool IsSettable(AIMapper *_Nonnull mapper_, SnapMetadataType type) {
  static std::once_flag init_flag;
  static uint64_t settable_mask_lo = 0;
  static uint64_t known_mask_lo = 0;
  static std::unordered_map<int64_t, bool> isSettable;

  std::call_once(init_flag, [mapper_]() {
    const AIMapper_MetadataTypeDescription *descriptions = nullptr;
    size_t description_count = 0;
    AIMapper_Error err =
        STABLEMAPPER(mapper_).listSupportedMetadataTypes(&descriptions, &description_count);
    if (err == AIMAPPER_ERROR_NONE && descriptions != nullptr) {
      for (size_t i = 0; i < description_count; i++) {
        if (isVendorMetadata(descriptions[i].metadataType)) {
          const int64_t val = static_cast<int64_t>(descriptions[i].metadataType.value);
          if (val >= 0 && val < 64) {
            const uint64_t bit = 1ULL << static_cast<uint32_t>(val);
            known_mask_lo |= bit;
            if (descriptions[i].isSettable) {
              settable_mask_lo |= bit;
            }
          } else {
            isSettable.emplace(val, descriptions[i].isSettable);
          }
        }
      }
    }
  });

  const int64_t key = static_cast<int64_t>(type);
  if (key >= 0 && key < 64) {
    const uint64_t bit = 1ULL << static_cast<uint32_t>(key);
    if (known_mask_lo & bit) {
      return (settable_mask_lo & bit) != 0;
    }
  } else {
    auto it = isSettable.find(key);
    if (it != isSettable.end()) {
      return it->second;
    }
  }
  ALOGW("%s: Couldn't find provided type %d in list!", __FUNCTION__, type);
  return false;
}

static inline AIMapper_Error GetVendorMetadata(AIMapper *_Nonnull mapper_,
                                               buffer_handle_t _Nonnull buf_hnd,
                                               SnapMetadataType type,
                                               void *_Nonnull dest, size_t dest_size) {
  auto size_required =
      STABLEMAPPER(mapper_).getMetadata(buf_hnd, VENDOR_QTI_METADATA(type), dest, dest_size);

  if (size_required < 0) {
    ALOGW_IF(-AIMAPPER_ERROR_UNSUPPORTED != size_required,
             "%s: Unexpected error %d from valid getMetadata (%" PRId64 ") call", __FUNCTION__,
             -size_required, static_cast<int64_t>(type));
    ALOGW("Failed to get Metadata - %d", static_cast<int>(type));
    return static_cast<AIMapper_Error>(-size_required);
  }

  if (static_cast<size_t>(size_required) != dest_size) {
    ALOGW("getMetadata failed, received %d with buffer size %zd", size_required, dest_size);
    return AIMAPPER_ERROR_BAD_VALUE;
  }
  return AIMAPPER_ERROR_NONE;
}

template <aidl::android::hardware::graphics::common::StandardMetadataType T>
auto GetStandardMetadata(AIMapper *_Nonnull mapper_, buffer_handle_t _Nonnull buf_hnd)
    -> decltype(StandardMetadata<T>::value::decode(nullptr, 0)) {
  using Value = typename StandardMetadata<T>::value;
  uint8_t stack_buf[128];

  auto size_required = STABLEMAPPER(mapper_).getStandardMetadata(
      buf_hnd, static_cast<int64_t>(T), stack_buf, sizeof(stack_buf));
  if (size_required < 0) {
    ALOGW_IF(-AIMAPPER_ERROR_UNSUPPORTED != size_required,
             "%s: Unexpected error %d from valid getMetadata (%" PRId64 ") call", __FUNCTION__,
             -size_required, static_cast<int64_t>(T));
    return std::nullopt;
  }
  if (static_cast<size_t>(size_required) <= sizeof(stack_buf)) {
    return Value::decode(stack_buf, size_required);
  }

  std::vector<uint8_t> bytestream(static_cast<size_t>(size_required));
  size_required = STABLEMAPPER(mapper_).getStandardMetadata(
      buf_hnd, static_cast<int64_t>(T), bytestream.data(), bytestream.size());
  if (size_required < 0 || static_cast<size_t>(size_required) > bytestream.size()) {
    ALOGW("getMetadata (%" PRId64 ") failed, received %d with buffer size %zd",
          static_cast<int64_t>(T), size_required, bytestream.size());
    return std::nullopt;
  }
  return Value::decode(bytestream.data(), size_required);
}

template <aidl::android::hardware::graphics::common::StandardMetadataType T>
AIMapper_Error SetStandardMetadata(AIMapper *_Nonnull mapper_, buffer_handle_t _Nonnull buf_hnd,
                                   const typename StandardMetadata<T>::value_type &value) {
  using Value = typename StandardMetadata<T>::value;
  uint8_t stack_buf[128];

  auto size_required = Value::encode(value, stack_buf, sizeof(stack_buf));
  if (size_required < 0) {
    ALOGW_IF(-AIMAPPER_ERROR_UNSUPPORTED != size_required,
             "%s: Unexpected error %d during size calculation for setMetadata (%" PRId64 ") call",
             __FUNCTION__, -size_required, static_cast<int64_t>(T));
    return static_cast<AIMapper_Error>(-size_required);
  }
  if (static_cast<size_t>(size_required) <= sizeof(stack_buf)) {
    return STABLEMAPPER(mapper_).setStandardMetadata(buf_hnd, static_cast<int64_t>(T),
                                                     stack_buf, size_required);
  }

  std::vector<uint8_t> bytestream(static_cast<size_t>(size_required));
  size_required = Value::encode(value, bytestream.data(), bytestream.size());
  if (size_required < 0) {
    ALOGW("setMetadata (%" PRId64 ") failed with error %d",
          static_cast<int64_t>(T), -size_required);
    return static_cast<AIMapper_Error>(-size_required);
  }
  if (static_cast<size_t>(size_required) > bytestream.size()) {
    ALOGW("setMetadata (%" PRId64 ") failed, calculated size %d with buffer size %zd",
          static_cast<int64_t>(T), size_required, bytestream.size());
    return AIMAPPER_ERROR_BAD_VALUE;
  }
  return STABLEMAPPER(mapper_).setStandardMetadata(buf_hnd, static_cast<int64_t>(T),
                                                   bytestream.data(), size_required);
}

}  // namespace mapper
