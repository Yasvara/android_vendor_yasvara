// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "QtiGralloc.h"

#include <color_extensions.h>
#include <log/log.h>

#include <cstring>
#include <string>

namespace qtigralloc {

using android::hardware::graphics::mapper::V4_0::IMapper;

namespace {

static_assert(METADATA_SET_SIZE == 512, "Onyx ABI mismatch: METADATA_SET_SIZE != 512");
static_assert(sizeof(bool) * METADATA_SET_SIZE == 0x200,
              "Onyx ABI mismatch: metadata state array != 0x200");
static_assert(sizeof(ColorMetaData) == 0xaf4, "Onyx ABI mismatch: ColorMetaData != 0xaf4");
static_assert(GRAPHICS_METADATA_SIZE_IN_BYTES == 0x4000,
              "Onyx ABI mismatch: GRAPHICS_METADATA_SIZE_IN_BYTES != 0x4000");
static_assert(UBWC_STATS_ARRAY_SIZE * sizeof(UBWCStats) == 0x110,
              "Onyx ABI mismatch: UBWCStats[2] != 0x110");
static_assert(sizeof(CVPMetadata) == 0x430, "Onyx ABI mismatch: CVPMetadata != 0x430");
static_assert(sizeof(VideoHistogramMetadata) == 0x1048,
              "Onyx ABI mismatch: VideoHistogramMetadata != 0x1048");
static_assert(sizeof(VideoTranscodeStatsMetadata) == 0x84,
              "Onyx ABI mismatch: VideoTranscodeStatsMetadata != 0x84");
static_assert(sizeof(VideoTimestampInfo) == 0x10,
              "Onyx ABI mismatch: VideoTimestampInfo != 0x10");
static_assert(YCBCR_LAYOUT_ARRAY_SIZE * sizeof(qti_ycbcr) == 0x50,
              "Onyx ABI mismatch: qti_ycbcr[2] != 0x50");
static_assert(sizeof(CustomContentMetadata) == 0xa808,
              "Onyx ABI mismatch: CustomContentMetadata != 0xa808");
static_assert(CUSTOM_METADATA_SIZE_BYTES == 0xa800,
              "Onyx ABI mismatch: CUSTOM_METADATA_SIZE_BYTES != 0xa800");

inline sp<IMapper> getMapperInstance() {
  ALOGE(
      "QtiGralloc uses the deprecated QtiMapper4, please switch to using QtiMapper5 supported "
      "API.");
  static sp<IMapper> mapper = IMapper::getService();
  return mapper;
}

template <typename T>
inline Error decodeFixedBlob(const hidl_vec<uint8_t> &in, T *out, size_t byte_count) {
  if (!out || in.size() < byte_count) {
    return Error::BAD_VALUE;
  }
  std::memcpy(out, in.data(), byte_count);
  return Error::NONE;
}

inline Error encodeFixedBlob(const void *in, size_t byte_count, hidl_vec<uint8_t> *out) {
  if (!in || !out) {
    return Error::BAD_VALUE;
  }
  out->resize(byte_count);
  std::memcpy(out->data(), in, byte_count);
  return Error::NONE;
}

}  // namespace

Error decodeMetadataState(hidl_vec<uint8_t> &in, bool *out) {
  return decodeFixedBlob(in, out, sizeof(bool) * METADATA_SET_SIZE);
}

Error encodeMetadataState(bool *in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(in, sizeof(bool) * METADATA_SET_SIZE, out);
}

Error decodeColorMetadata(hidl_vec<uint8_t> &in, ColorMetaData *out) {
  return decodeFixedBlob(in, out, sizeof(ColorMetaData));
}

Error encodeColorMetadata(ColorMetaData &in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(&in, sizeof(ColorMetaData), out);
}

Error decodeGraphicsMetadata(hidl_vec<uint8_t> &in, GraphicsMetadata *out) {
  if (!out || in.size() < GRAPHICS_METADATA_SIZE_IN_BYTES) {
    return Error::BAD_VALUE;
  }
  std::memcpy(&(out->data), in.data(), GRAPHICS_METADATA_SIZE_IN_BYTES);
  return Error::NONE;
}

Error encodeGraphicsMetadata(GraphicsMetadata &in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(&(in.data), GRAPHICS_METADATA_SIZE_IN_BYTES, out);
}

Error decodeGraphicsMetadataRaw(hidl_vec<uint8_t> &in, void *out) {
  return decodeFixedBlob(in, out, GRAPHICS_METADATA_SIZE_IN_BYTES);
}

Error encodeGraphicsMetadataRaw(void *in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(in, GRAPHICS_METADATA_SIZE_IN_BYTES, out);
}

Error decodeUBWCStats(hidl_vec<uint8_t> &in, UBWCStats *out) {
  return decodeFixedBlob(in, out, UBWC_STATS_ARRAY_SIZE * sizeof(UBWCStats));
}

Error encodeUBWCStats(UBWCStats *in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(in, UBWC_STATS_ARRAY_SIZE * sizeof(UBWCStats), out);
}

Error decodeCVPMetadata(hidl_vec<uint8_t> &in, CVPMetadata *out) {
  return decodeFixedBlob(in, out, sizeof(CVPMetadata));
}

Error encodeCVPMetadata(CVPMetadata &in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(&in, sizeof(CVPMetadata), out);
}

Error decodeVideoHistogramMetadata(hidl_vec<uint8_t> &in, VideoHistogramMetadata *out) {
  return decodeFixedBlob(in, out, sizeof(VideoHistogramMetadata));
}

Error encodeVideoHistogramMetadata(VideoHistogramMetadata &in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(&in, sizeof(VideoHistogramMetadata), out);
}

#ifdef QTI_VIDEO_TRANSCODE_STATS
Error decodeVideoTranscodeStatsMetadata(hidl_vec<uint8_t> &in, VideoTranscodeStatsMetadata *out) {
  return decodeFixedBlob(in, out, sizeof(VideoTranscodeStatsMetadata));
}

Error encodeVideoTranscodeStatsMetadata(VideoTranscodeStatsMetadata &in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(&in, sizeof(VideoTranscodeStatsMetadata), out);
}
#endif

Error decodeVideoTimestampInfo(hidl_vec<uint8_t> &in, VideoTimestampInfo *out) {
  return decodeFixedBlob(in, out, sizeof(VideoTimestampInfo));
}

Error encodeVideoTimestampInfo(VideoTimestampInfo &in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(&in, sizeof(VideoTimestampInfo), out);
}

Error decodeYUVPlaneInfoMetadata(hidl_vec<uint8_t> &in, qti_ycbcr *out) {
  return decodeFixedBlob(in, out, YCBCR_LAYOUT_ARRAY_SIZE * sizeof(qti_ycbcr));
}

Error encodeYUVPlaneInfoMetadata(qti_ycbcr *in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(in, YCBCR_LAYOUT_ARRAY_SIZE * sizeof(qti_ycbcr), out);
}

Error decodeBufferPermission(hidl_vec<uint8_t> &in, BufferPermission *out) {
  return decodeFixedBlob(in, out, BUFFER_CLIENT_MAX * sizeof(BufferPermission));
}

Error encodeBufferPermission(BufferPermission *in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(in, BUFFER_CLIENT_MAX * sizeof(BufferPermission), out);
}

Error decodeCustomContentMetadata(hidl_vec<uint8_t> &in, void *out) {
  constexpr size_t kTargetSize = sizeof(CustomContentMetadata);
  if (in.size() != kTargetSize || !out) {
    return Error::BAD_VALUE;
  }

  const auto *src = reinterpret_cast<const CustomContentMetadata *>(in.data());
  if (src->size > CUSTOM_METADATA_SIZE_BYTES) {
    return Error::BAD_VALUE;
  }

  auto *dst = reinterpret_cast<CustomContentMetadata *>(out);
  dst->size = src->size;
  std::memcpy(dst->metadataPayload, src->metadataPayload, src->size);
  return Error::NONE;
}

Error encodeCustomContentMetadata(const void *in, hidl_vec<uint8_t> *out) {
  return encodeFixedBlob(in, sizeof(CustomContentMetadata), out);
}

MetadataType getMetadataType(uint32_t in) {
  switch (in) {
    case QTI_VT_TIMESTAMP:
      return MetadataType_VTTimestamp;
    case QTI_VIDEO_PERF_MODE:
      return MetadataType_VideoPerfMode;
    case QTI_LINEAR_FORMAT:
      return MetadataType_LinearFormat;
    case QTI_SINGLE_BUFFER_MODE:
      return MetadataType_SingleBufferMode;
    case QTI_PP_PARAM_INTERLACED:
      return MetadataType_PPParamInterlaced;
    case QTI_MAP_SECURE_BUFFER:
      return MetadataType_MapSecureBuffer;
    case QTI_COLOR_METADATA:
      return MetadataType_ColorMetadata;
    case QTI_GRAPHICS_METADATA:
      return MetadataType_GraphicsMetadata;
    case QTI_UBWC_CR_STATS_INFO:
      return MetadataType_UBWCCRStatsInfo;
    case QTI_REFRESH_RATE:
      return MetadataType_RefreshRate;
    case QTI_CVP_METADATA:
      return MetadataType_CVPMetadata;
    case QTI_VIDEO_HISTOGRAM_STATS:
      return MetadataType_VideoHistogramStats;
#ifdef QTI_VIDEO_TRANSCODE_STATS
    case QTI_VIDEO_TRANSCODE_STATS:
      return MetadataType_VideoTranscodeStats;
#endif
    case QTI_VIDEO_TS_INFO:
      return MetadataType_VideoTimestampInfo;
    case QTI_FD:
      return MetadataType_FD;
    case QTI_PRIVATE_FLAGS:
      return MetadataType_PrivateFlags;
    case QTI_ALIGNED_WIDTH_IN_PIXELS:
      return MetadataType_AlignedWidthInPixels;
    case QTI_ALIGNED_HEIGHT_IN_PIXELS:
      return MetadataType_AlignedHeightInPixels;
    case QTI_STANDARD_METADATA_STATUS:
      return MetadataType_StandardMetadataStatus;
    case QTI_VENDOR_METADATA_STATUS:
      return MetadataType_VendorMetadataStatus;
    case QTI_BUFFER_TYPE:
      return MetadataType_BufferType;
    case QTI_CUSTOM_DIMENSIONS_STRIDE:
      return MetadataType_CustomDimensionsStride;
    case QTI_CUSTOM_DIMENSIONS_HEIGHT:
      return MetadataType_CustomDimensionsHeight;
    case QTI_RGB_DATA_ADDRESS:
      return MetadataType_RgbDataAddress;
    case QTI_COLORSPACE:
      return MetadataType_ColorSpace;
    case QTI_YUV_PLANE_INFO:
      return MetadataType_YuvPlaneInfo;
#ifdef QTI_HEAP_NAME
    case QTI_HEAP_NAME:
      return MetadataType_HeapName;
#endif
#ifdef QTI_BUFFER_PERMISSION
    case QTI_BUFFER_PERMISSION:
      return MetadataType_BufferPermission;
#endif
#ifdef QTI_MEM_HANDLE
    case QTI_MEM_HANDLE:
      return MetadataType_MemHandle;
#endif
#ifdef QTI_TIMED_RENDERING
    case QTI_TIMED_RENDERING:
      return MetadataType_TimedRendering;
#endif
#ifdef QTI_CUSTOM_CONTENT_METADATA
    case QTI_CUSTOM_CONTENT_METADATA:
      return MetadataType_CustomContentMetadata;
#endif
    default:
      return MetadataType_Invalid;
  }
}

Error get(void *buffer, uint32_t type, void *param) {
  if (!param) {
    return Error::BAD_VALUE;
  }

  sp<IMapper> mapper = getMapperInstance();
  if (!mapper) {
    return Error::NO_RESOURCES;
  }

  MetadataType metadata_type = getMetadataType(type);
  if (metadata_type == MetadataType_Invalid) {
    return Error::UNSUPPORTED;
  }

  hidl_vec<uint8_t> bytestream;
  Error err = Error::UNSUPPORTED;
  mapper->get(buffer, metadata_type, [&](const auto &tmpError, const auto &tmpByteStream) {
    err = tmpError;
    bytestream = tmpByteStream;
  });

  if (err != Error::NONE) {
    return err;
  }

  switch (type) {
    case QTI_VT_TIMESTAMP:
      return static_cast<Error>(android::gralloc4::decodeUint64(
          MetadataType_VTTimestamp, bytestream, reinterpret_cast<uint64_t *>(param)));
    case QTI_VIDEO_PERF_MODE:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_VideoPerfMode, bytestream, reinterpret_cast<uint32_t *>(param)));
    case QTI_LINEAR_FORMAT:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_LinearFormat, bytestream, reinterpret_cast<uint32_t *>(param)));
    case QTI_SINGLE_BUFFER_MODE:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_SingleBufferMode, bytestream, reinterpret_cast<uint32_t *>(param)));
    case QTI_PP_PARAM_INTERLACED:
      return static_cast<Error>(android::gralloc4::decodeInt32(
          MetadataType_PPParamInterlaced, bytestream, reinterpret_cast<int32_t *>(param)));
    case QTI_MAP_SECURE_BUFFER:
      return static_cast<Error>(android::gralloc4::decodeInt32(
          MetadataType_MapSecureBuffer, bytestream, reinterpret_cast<int32_t *>(param)));
    case QTI_COLOR_METADATA:
      return decodeColorMetadata(bytestream, reinterpret_cast<ColorMetaData *>(param));
    case QTI_GRAPHICS_METADATA:
      return decodeGraphicsMetadataRaw(bytestream, param);
    case QTI_UBWC_CR_STATS_INFO:
      return decodeUBWCStats(bytestream, reinterpret_cast<UBWCStats *>(param));
    case QTI_REFRESH_RATE:
      return static_cast<Error>(android::gralloc4::decodeFloat(
          MetadataType_RefreshRate, bytestream, reinterpret_cast<float *>(param)));
    case QTI_CVP_METADATA:
      return decodeCVPMetadata(bytestream, reinterpret_cast<CVPMetadata *>(param));
    case QTI_VIDEO_HISTOGRAM_STATS:
      return decodeVideoHistogramMetadata(bytestream,
                                          reinterpret_cast<VideoHistogramMetadata *>(param));
#ifdef QTI_VIDEO_TRANSCODE_STATS
    case QTI_VIDEO_TRANSCODE_STATS:
      return decodeVideoTranscodeStatsMetadata(
          bytestream, reinterpret_cast<VideoTranscodeStatsMetadata *>(param));
#endif
    case QTI_VIDEO_TS_INFO:
      return decodeVideoTimestampInfo(bytestream, reinterpret_cast<VideoTimestampInfo *>(param));
    case QTI_FD:
      return static_cast<Error>(android::gralloc4::decodeInt32(
          MetadataType_FD, bytestream, reinterpret_cast<int32_t *>(param)));
    case QTI_PRIVATE_FLAGS:
      return static_cast<Error>(android::gralloc4::decodeInt32(
          MetadataType_PrivateFlags, bytestream, reinterpret_cast<int32_t *>(param)));
    case QTI_ALIGNED_WIDTH_IN_PIXELS:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_AlignedWidthInPixels, bytestream, reinterpret_cast<uint32_t *>(param)));
    case QTI_ALIGNED_HEIGHT_IN_PIXELS:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_AlignedHeightInPixels, bytestream, reinterpret_cast<uint32_t *>(param)));
    case QTI_STANDARD_METADATA_STATUS:
    case QTI_VENDOR_METADATA_STATUS:
      return decodeMetadataState(bytestream, reinterpret_cast<bool *>(param));
    case QTI_BUFFER_TYPE:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_BufferType, bytestream, reinterpret_cast<uint32_t *>(param)));
    case QTI_CUSTOM_DIMENSIONS_STRIDE:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_CustomDimensionsStride, bytestream, reinterpret_cast<uint32_t *>(param)));
    case QTI_CUSTOM_DIMENSIONS_HEIGHT:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_CustomDimensionsHeight, bytestream, reinterpret_cast<uint32_t *>(param)));
    case QTI_RGB_DATA_ADDRESS:
      return static_cast<Error>(android::gralloc4::decodeUint64(
          MetadataType_RgbDataAddress, bytestream, reinterpret_cast<uint64_t *>(param)));
    case QTI_COLORSPACE:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_ColorSpace, bytestream, reinterpret_cast<uint32_t *>(param)));
    case QTI_YUV_PLANE_INFO:
      return decodeYUVPlaneInfoMetadata(bytestream, reinterpret_cast<qti_ycbcr *>(param));
#ifdef QTI_HEAP_NAME
    case QTI_HEAP_NAME:
      return static_cast<Error>(android::gralloc4::decodeString(
          MetadataType_HeapName, bytestream, reinterpret_cast<std::string *>(param)));
#endif
#ifdef QTI_BUFFER_PERMISSION
    case QTI_BUFFER_PERMISSION:
      return decodeBufferPermission(bytestream, reinterpret_cast<BufferPermission *>(param));
#endif
#ifdef QTI_MEM_HANDLE
    case QTI_MEM_HANDLE:
      return static_cast<Error>(android::gralloc4::decodeInt64(
          MetadataType_MemHandle, bytestream, reinterpret_cast<int64_t *>(param)));
#endif
#ifdef QTI_TIMED_RENDERING
    case QTI_TIMED_RENDERING:
      return static_cast<Error>(android::gralloc4::decodeUint32(
          MetadataType_TimedRendering, bytestream, reinterpret_cast<uint32_t *>(param)));
#endif
#ifdef QTI_CUSTOM_CONTENT_METADATA
    case QTI_CUSTOM_CONTENT_METADATA:
      return decodeCustomContentMetadata(bytestream, param);
#endif
    default:
      return Error::UNSUPPORTED;
  }
}

Error set(void *buffer, uint32_t type, void *param) {
  if (!param) {
    return Error::BAD_VALUE;
  }

  sp<IMapper> mapper = getMapperInstance();
  if (!mapper) {
    return Error::NO_RESOURCES;
  }

  MetadataType metadata_type = getMetadataType(type);
  if (metadata_type == MetadataType_Invalid) {
    return Error::UNSUPPORTED;
  }

  hidl_vec<uint8_t> bytestream;
  Error err = Error::UNSUPPORTED;

  switch (type) {
    case QTI_VT_TIMESTAMP:
      err = static_cast<Error>(android::gralloc4::encodeUint64(
          MetadataType_VTTimestamp, *reinterpret_cast<uint64_t *>(param), &bytestream));
      break;
    case QTI_VIDEO_PERF_MODE:
      err = static_cast<Error>(android::gralloc4::encodeUint32(
          MetadataType_VideoPerfMode, *reinterpret_cast<uint32_t *>(param), &bytestream));
      break;
    case QTI_LINEAR_FORMAT:
      err = static_cast<Error>(android::gralloc4::encodeUint32(
          MetadataType_LinearFormat, *reinterpret_cast<uint32_t *>(param), &bytestream));
      break;
    case QTI_SINGLE_BUFFER_MODE:
      err = static_cast<Error>(android::gralloc4::encodeUint32(
          MetadataType_SingleBufferMode, *reinterpret_cast<uint32_t *>(param), &bytestream));
      break;
    case QTI_PP_PARAM_INTERLACED:
      err = static_cast<Error>(android::gralloc4::encodeInt32(
          MetadataType_PPParamInterlaced, *reinterpret_cast<int32_t *>(param), &bytestream));
      break;
    case QTI_MAP_SECURE_BUFFER:
      err = static_cast<Error>(android::gralloc4::encodeInt32(
          MetadataType_MapSecureBuffer, *reinterpret_cast<int32_t *>(param), &bytestream));
      break;
    case QTI_COLOR_METADATA:
      err = encodeColorMetadata(*reinterpret_cast<ColorMetaData *>(param), &bytestream);
      break;
    case QTI_GRAPHICS_METADATA:
      err = encodeGraphicsMetadataRaw(param, &bytestream);
      break;
    case QTI_UBWC_CR_STATS_INFO:
      err = encodeUBWCStats(reinterpret_cast<UBWCStats *>(param), &bytestream);
      break;
    case QTI_REFRESH_RATE:
      err = static_cast<Error>(android::gralloc4::encodeFloat(
          MetadataType_RefreshRate, *reinterpret_cast<float *>(param), &bytestream));
      break;
    case QTI_CVP_METADATA:
      err = encodeCVPMetadata(*reinterpret_cast<CVPMetadata *>(param), &bytestream);
      break;
    case QTI_VIDEO_HISTOGRAM_STATS:
      err = encodeVideoHistogramMetadata(*reinterpret_cast<VideoHistogramMetadata *>(param),
                                         &bytestream);
      break;
#ifdef QTI_VIDEO_TRANSCODE_STATS
    case QTI_VIDEO_TRANSCODE_STATS:
      err = encodeVideoTranscodeStatsMetadata(
          *reinterpret_cast<VideoTranscodeStatsMetadata *>(param), &bytestream);
      break;
#endif
    case QTI_VIDEO_TS_INFO:
      err = encodeVideoTimestampInfo(*reinterpret_cast<VideoTimestampInfo *>(param), &bytestream);
      break;
#ifdef QTI_BUFFER_PERMISSION
    case QTI_BUFFER_PERMISSION:
      err = encodeBufferPermission(reinterpret_cast<BufferPermission *>(param), &bytestream);
      break;
#endif
#ifdef QTI_TIMED_RENDERING
    case QTI_TIMED_RENDERING:
      err = static_cast<Error>(android::gralloc4::encodeUint32(
          MetadataType_TimedRendering, *reinterpret_cast<uint32_t *>(param), &bytestream));
      break;
#endif
#ifdef QTI_CUSTOM_CONTENT_METADATA
    case QTI_CUSTOM_CONTENT_METADATA:
      err = encodeCustomContentMetadata(param, &bytestream);
      break;
#endif
    default:
      return Error::UNSUPPORTED;
  }

  if (err != Error::NONE) {
    return err;
  }

  return mapper->set(buffer, metadata_type, bytestream);
}

int getMetadataState(void *buffer, uint32_t type) {
  bool metadata_set[METADATA_SET_SIZE] = {};
  const bool is_vendor = IS_VENDOR_METADATA_TYPE(type);
  Error err = get(buffer, is_vendor ? QTI_VENDOR_METADATA_STATUS : QTI_STANDARD_METADATA_STATUS,
                  metadata_set);
  if (err != Error::NONE) {
    ALOGE("Unable to get metadata state");
    return -1;
  }

  const uint32_t idx = is_vendor ? GET_VENDOR_METADATA_STATUS_INDEX(type)
                                 : GET_STANDARD_METADATA_STATUS_INDEX(type);
  if (idx >= METADATA_SET_SIZE) {
    return -1;
  }
  return metadata_set[idx];
}

}  // namespace qtigralloc
