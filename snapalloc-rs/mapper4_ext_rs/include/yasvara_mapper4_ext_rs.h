// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// Constants & Enums (ABI-locked to QtiGralloc / Gralloc4 / HIDL Mapper 4.0)
// ---------------------------------------------------------------------------

#define YAS_M4_DESCRIPTOR_SIZE_V4 42u
#define YAS_M4_DESCRIPTOR_MAGIC_V1_0 0x76312E30u

enum {
  YAS_META_NS_UNKNOWN = 0,
  YAS_META_NS_STANDARD = 1,
  YAS_META_NS_VENDOR_QTI = 2,
};

enum {
  YAS_M4_ERR_NONE = 0,
  YAS_M4_ERR_BAD_DESCRIPTOR = 1,
  YAS_M4_ERR_BAD_BUFFER = 2,
  YAS_M4_ERR_BAD_VALUE = 3,
  YAS_M4_ERR_NO_RESOURCES = 5,
  YAS_M4_ERR_UNSUPPORTED = 7,
};

enum {
  YAS_CUSTOM_DIM_RESOLVED = 0,
  YAS_CUSTOM_DIM_NEEDS_INTERLACED_UBWC_ALIGN = 1,
};

// ---------------------------------------------------------------------------
// ABI-locked POD structs
// ---------------------------------------------------------------------------

typedef struct YasDescriptorFields {
  uint32_t width;
  uint32_t height;
  uint32_t layer_count;
  uint32_t format;
  uint64_t usage;
  uint64_t reserved_size;
} YasDescriptorFields;

// Matches gralloc::PlaneLayoutInfo and vendor::qti::...::mapperextensions::V1_0::PlaneLayout
typedef struct YasPlaneLayoutInfo {
  int32_t component;
  uint32_t h_subsampling;
  uint32_t v_subsampling;
  uint32_t offset;
  int32_t pixel_increment;
  int32_t stride;
  int32_t stride_bytes;
  int32_t scanlines;
  uint32_t size;
} YasPlaneLayoutInfo;

typedef struct YasYCbCrLayout {
  void *y;
  void *cb;
  void *cr;
  uint32_t y_stride;
  uint32_t c_stride;
  uint32_t chroma_step;
} YasYCbCrLayout;

typedef struct YasYuvPlaneMath {
  uint32_t y_offset;
  uint32_t cb_offset;
  uint32_t cr_offset;
  uint32_t y_stride;
  uint32_t c_stride;
  uint32_t chroma_step;
  uint32_t total_size;
} YasYuvPlaneMath;

// ---------------------------------------------------------------------------
// 1. HW CRC32C & Metadata Namespace / Type Classification
// ---------------------------------------------------------------------------

uint32_t yas_m4_crc32c(uint32_t seed, const uint8_t *data, size_t len);

// Classifies metadata namespace string:
//   YAS_META_NS_STANDARD   ("android.hardware.graphics.common.StandardMetadataType")
//   YAS_META_NS_VENDOR_QTI ("QTI")
//   YAS_META_NS_UNKNOWN    (anything else)
uint8_t yas_m4_classify_metadata_ns(const uint8_t *name, size_t len);

// Returns true if (name, len) is Standard or Vendor QTI.
bool yas_m4_is_supported_metadata_ns(const uint8_t *name, size_t len);

// ---------------------------------------------------------------------------
// 2. Descriptor Encode / Decode / Validation (Zero-Alloc + NEON Copy)
// ---------------------------------------------------------------------------

bool yas_m4_validate_descriptor_info(uint32_t width, uint32_t height, uint32_t layer_count,
                                     int32_t format, int32_t bpp);

// Returns exact V4 packet size (42 + 8 + name_len), or 0 on overflow.
size_t yas_m4_descriptor_encoded_size(size_t name_len);

// Encodes V4 descriptor into caller-owned out_buf[0..out_cap].
bool yas_m4_encode_descriptor(const YasDescriptorFields *fields, const uint8_t *name_ptr,
                              size_t name_len, uint8_t *out_buf, size_t out_cap);

// Validates and decodes V4 descriptor packet in-place without heap allocation.
// Returns YAS_M4_ERR_NONE (0) or YAS_M4_ERR_BAD_DESCRIPTOR (1).
int32_t yas_m4_decode_descriptor(const uint8_t *in_buf, size_t in_len,
                                 YasDescriptorFields *out_fields, const uint8_t **out_name_ptr,
                                 size_t *out_name_len);

bool yas_m4_validate_access_region(int32_t left, int32_t top, int32_t width, int32_t height,
                                   int32_t buf_width, int32_t buf_height);

uint64_t yas_m4_is_protected_content(uint64_t usage);

// ---------------------------------------------------------------------------
// 3. UBWC & ColorSpace Classification
// ---------------------------------------------------------------------------

bool yas_m4_is_ubwc_format(int32_t format);
bool yas_m4_is_ubwc_supported_format(int32_t format);
bool yas_m4_is_ubwc_from_priv_flags(int32_t priv_flags);
bool yas_m4_classify_ubwc(int32_t format, uint64_t usage, bool gpu_supports_ubwc,
                          bool ubwcp_enabled);

// Maps ColorPrimaries + range to HAL_CSC_*; returns fallback_csc if unknown.
int32_t yas_m4_classify_color_space(int32_t color_primaries, int32_t range, int32_t fallback_csc);

// ---------------------------------------------------------------------------
// 4. Custom Dimensions, YUV Plane Math & NEON Layout Packing
// ---------------------------------------------------------------------------

uint8_t yas_m4_resolve_custom_dimensions(int32_t width, int32_t height, bool has_crop,
                                         int32_t crop_right, int32_t crop_bottom, bool interlaced,
                                         int32_t format, int32_t *out_stride, int32_t *out_height,
                                         int32_t *out_field_height);

// Computes linear YUV plane offsets/strides for NV12/NV21/YV12/P010/YCbCr_420_888.
bool yas_m4_compute_yuv_plane_layout(int32_t format, uint32_t aligned_w, uint32_t aligned_h,
                                     bool interlaced, YasYuvPlaneMath *out);

// Copies and validates an array of PlaneLayoutInfo entries using NEON 128-bit lanes.
bool yas_m4_copy_plane_layouts(const YasPlaneLayoutInfo *src, YasPlaneLayoutInfo *dst, size_t count,
                               uint32_t total_size);

// Fast zero-alloc copy of 2 YCbCrLayout entries from raw field pointers.
void yas_m4_pack_ycbcr_entry(void *y, void *cb, void *cr, uint32_t y_stride, uint32_t c_stride,
                             uint32_t chroma_step, YasYCbCrLayout *dst);

// ---------------------------------------------------------------------------
// 5. QtiMapperExtensions2 Helpers (Multi-View Validation & Error Mapping)
// ---------------------------------------------------------------------------

bool yas_m4_validate_multiview_mask(uint32_t view_mask);
int32_t yas_m4_map_ext2_error(int32_t snap_error);

#ifdef __cplusplus
}
#endif
