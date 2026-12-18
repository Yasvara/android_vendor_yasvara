/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* AIMapper_Error mirror values (stable-c IMapper.h ABI). */
#define YASVARA_AIMAPPER_ERROR_NONE 0
#define YASVARA_AIMAPPER_ERROR_BAD_DESCRIPTOR 1
#define YASVARA_AIMAPPER_ERROR_BAD_BUFFER 2
#define YASVARA_AIMAPPER_ERROR_BAD_VALUE 3
#define YASVARA_AIMAPPER_ERROR_NO_RESOURCES 5
#define YASVARA_AIMAPPER_ERROR_UNSUPPORTED 7

/* Metadata namespace classification returned by yasvara_mapper5_classify_metadata_type. */
typedef enum YasvaraMetadataDomain {
    YASVARA_META_DOMAIN_UNKNOWN = 0,
    YASVARA_META_DOMAIN_STANDARD = 1,
    YASVARA_META_DOMAIN_VENDOR_QTI = 2,
} YasvaraMetadataDomain;

/* Wire-compatible Rect for StandardMetadataType::CROP. */
typedef struct YasvaraMapperRect {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
} YasvaraMapperRect;

/* Wire-compatible PlaneLayoutComponent for StandardMetadataType::PLANE_LAYOUTS. */
typedef struct YasvaraPlaneLayoutComponent {
    const uint8_t *type_name;
    size_t type_name_len;
    int64_t type_value;
    int64_t offset_in_bits;
    int64_t size_in_bits;
} YasvaraPlaneLayoutComponent;

/* Wire-compatible PlaneLayout for StandardMetadataType::PLANE_LAYOUTS. */
typedef struct YasvaraPlaneLayout {
    const YasvaraPlaneLayoutComponent *components;
    size_t num_components;
    int64_t offset_in_bytes;
    int64_t sample_increment_in_bits;
    int64_t stride_in_bytes;
    int64_t width_in_samples;
    int64_t height_in_samples;
    int64_t total_size_in_bytes;
    int64_t horizontal_subsampling;
    int64_t vertical_subsampling;
} YasvaraPlaneLayout;

/* -------------------------------------------------------------------------
 * HW CRC32C & O(1) AIMapper_MetadataType Dispatch
 * ------------------------------------------------------------------------- */

/* Computes Castagnoli CRC32C using ARMv8 HW __crc32c* (scalar fallback on host). */
uint32_t yasvara_mapper5_crc32c(const uint8_t *data, size_t len);

/* Computes a 64-bit O(1) dispatch key from (name, value) via HW CRC32C. */
uint64_t yasvara_mapper5_dispatch_key(const char *name, int64_t value);

/* Classifies AIMapper_MetadataType.name into Standard, Vendor QTI, or Unknown in O(1). */
uint32_t yasvara_mapper5_classify_metadata_type(const char *name, int64_t value);

/* Fast CRC32C + NEON predicate for StandardMetadataType namespace. */
bool yasvara_mapper5_is_standard_metadata(const char *name);

/* Fast CRC32C + NEON predicate for Vendor "QTI" metadata namespace. */
bool yasvara_mapper5_is_vendor_qti_metadata(const char *name);

/* Returns true if `standard_type` is a valid StandardMetadataType (1..=24). */
bool yasvara_mapper5_is_supported_standard_type(int64_t standard_type);

/* -------------------------------------------------------------------------
 * ARM64 NEON String Compare & Bounded Payload Copy
 * ------------------------------------------------------------------------- */

/* NEON-accelerated exact byte comparison of two buffers of equal length `len`. */
bool yasvara_mapper5_neon_streq(const uint8_t *a, const uint8_t *b, size_t len);

/* NEON-accelerated non-overlapping memory copy. Returns bytes copied. */
size_t yasvara_mapper5_neon_memcpy(uint8_t *dst, const uint8_t *src, size_t len);

/* Strict AIMapper v5 bounded copy: returns required size without overflow on short buffers. */
int32_t yasvara_mapper5_copy_bounded(uint8_t *dst, size_t dst_cap, const uint8_t *src,
                                     size_t src_len);

/* Bounded NEON name copy with guaranteed NUL termination (returns bytes written excluding NUL). */
size_t yasvara_mapper5_copy_name_bounded(uint8_t *dst, size_t dst_cap, const uint8_t *src,
                                         size_t src_len);

/* Bounded strnlen for fixed-size AIDL descriptor name buffers. */
size_t yasvara_mapper5_strnlen_bounded(const uint8_t *buf, size_t max_len);

/* -------------------------------------------------------------------------
 * Metadata Request Validation & Bounds Checking
 * ------------------------------------------------------------------------- */

/*
 * Validates vendor getMetadata output buffer size.
 * Returns:
 *   0  -> exact match, safe to fetch into out_data
 *  >0  -> required size (short/mismatched buffer query)
 *  <0  -> -AIMAPPER_ERROR_* (UNSUPPORTED or BAD_VALUE)
 */
int32_t yasvara_mapper5_check_vendor_get_size(size_t expected_size, size_t out_data_size,
                                              const void *out_data);

/*
 * Validates vendor setMetadata input buffer size.
 * Returns AIMAPPER_ERROR_NONE (0), UNSUPPORTED (7), or BAD_VALUE (3).
 */
int32_t yasvara_mapper5_check_vendor_set_size(size_t expected_size, size_t metadata_size,
                                              const void *metadata);

/*
 * Pre-validates setStandardMetadata (read-only rejection + 69-byte AIMapper header check).
 * Returns AIMAPPER_ERROR_NONE (0), UNSUPPORTED (7), or BAD_VALUE (3).
 */
int32_t yasvara_mapper5_validate_standard_set(int64_t standard_type, const uint8_t *metadata,
                                              size_t metadata_size);

/* Validates ARect ordering (non-negative, left <= right, top <= bottom). */
int32_t yasvara_mapper5_validate_rect_order(int32_t left, int32_t top, int32_t right,
                                            int32_t bottom);

/* Validates ARect access region against buffer dimensions (width x height). */
int32_t yasvara_mapper5_validate_lock_region(int32_t left, int32_t top, int32_t right,
                                             int32_t bottom, int32_t buf_width,
                                             int32_t buf_height);

/* Validates a crop rectangle against plane sample dimensions [0, 0, plane_w, plane_h]. */
int32_t yasvara_mapper5_validate_crop_rect(int32_t left, int32_t top, int32_t right,
                                           int32_t bottom, int64_t plane_w, int64_t plane_h);

/* -------------------------------------------------------------------------
 * Zero-Alloc StandardMetadata Binary Wire Encode / Decode (AIMapper v5 ABI)
 * ------------------------------------------------------------------------- */

/* Encodes u64 standard metadata (BUFFER_ID, WIDTH, HEIGHT, LAYER_COUNT, USAGE, etc.). */
int32_t yasvara_mapper5_encode_u64(int64_t standard_type, uint64_t value, uint8_t *dest,
                                   size_t dest_size);

/* Decodes u64 standard metadata. Returns AIMAPPER_ERROR_NONE or BAD_VALUE. */
int32_t yasvara_mapper5_decode_u64(int64_t expected_standard_type, const uint8_t *src,
                                   size_t src_size, uint64_t *out_value);

/* Encodes i32 standard metadata (PIXEL_FORMAT_REQUESTED, DATASPACE, BLEND_MODE). */
int32_t yasvara_mapper5_encode_i32(int64_t standard_type, int32_t value, uint8_t *dest,
                                   size_t dest_size);

/* Decodes i32 standard metadata. Returns AIMAPPER_ERROR_NONE or BAD_VALUE. */
int32_t yasvara_mapper5_decode_i32(int64_t expected_standard_type, const uint8_t *src,
                                   size_t src_size, int32_t *out_value);

/* Encodes u32 standard metadata (PIXEL_FORMAT_FOURCC, STRIDE). */
int32_t yasvara_mapper5_encode_u32(int64_t standard_type, uint32_t value, uint8_t *dest,
                                   size_t dest_size);

/* Decodes u32 standard metadata. Returns AIMAPPER_ERROR_NONE or BAD_VALUE. */
int32_t yasvara_mapper5_decode_u32(int64_t expected_standard_type, const uint8_t *src,
                                   size_t src_size, uint32_t *out_value);

/* Encodes StandardMetadataType::CROP (rect array). */
int32_t yasvara_mapper5_encode_crop(const YasvaraMapperRect *rects, size_t num_rects,
                                    uint8_t *dest, size_t dest_size);

/* Decodes StandardMetadataType::CROP into caller-provided rect buffer. */
int32_t yasvara_mapper5_decode_crop(const uint8_t *src, size_t src_size,
                                    YasvaraMapperRect *out_rects, size_t max_rects,
                                    size_t *out_num_rects);

/* Encodes StandardMetadataType::PLANE_LAYOUTS. */
int32_t yasvara_mapper5_encode_plane_layouts(const YasvaraPlaneLayout *planes, size_t num_planes,
                                             uint8_t *dest, size_t dest_size);

/* Validates StandardMetadataType::PLANE_LAYOUTS wire payload and returns plane count. */
int32_t yasvara_mapper5_validate_plane_layouts(const uint8_t *src, size_t src_size,
                                               size_t *out_num_planes);

#ifdef __cplusplus
}
#endif
