// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_SNAP_META_RS_H
#define YASVARA_SNAP_META_RS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Status codes matching `vendor::qti::hardware::display::snapalloc::Error`.
#define YAS_SNAP_META_OK 0
#define YAS_SNAP_META_ERR_BAD_DESCRIPTOR 1
#define YAS_SNAP_META_ERR_BAD_BUFFER 2
#define YAS_SNAP_META_ERR_BAD_VALUE 3
#define YAS_SNAP_META_ERR_NO_RESOURCES 5
#define YAS_SNAP_META_ERR_UNSUPPORTED 7
#define YAS_SNAP_META_ERR_METADATA_NOT_SET 9

// Metadata table dimensions.
#define YAS_SNAP_META_SLOT_COUNT 65u
#define YAS_SNAP_META_SET_SIZE 512u
#define YAS_SNAP_META_VENDOR_BASE 10000
#define YAS_SNAP_META_MAX_BLOCK_BYTES (64u * 1024u)

// Dense O(1) dispatch slot indices returned by `yasvara_snap_meta_dispatch_slot`.
// Order is ABI-locked with `SnapMetadataManager.cpp`'s static helper table.
enum YasSnapMetaSlot {
  YAS_META_SLOT_BUFFER_ID = 0,
  YAS_META_SLOT_NAME = 1,
  YAS_META_SLOT_WIDTH = 2,
  YAS_META_SLOT_HEIGHT = 3,
  YAS_META_SLOT_LAYER_COUNT = 4,
  YAS_META_SLOT_PIXEL_FORMAT_REQUESTED = 5,
  YAS_META_SLOT_PIXEL_FORMAT_FOURCC = 6,
  YAS_META_SLOT_DRM_PIXEL_FORMAT_MODIFIER = 7,
  YAS_META_SLOT_USAGE = 8,
  YAS_META_SLOT_ALLOCATION_SIZE = 9,
  YAS_META_SLOT_PROTECTED_CONTENT = 10,
  YAS_META_SLOT_COMPRESSION = 11,
  YAS_META_SLOT_INTERLACED = 12,
  YAS_META_SLOT_CHROMA_SITING = 13,
  YAS_META_SLOT_PLANE_LAYOUTS = 14,
  YAS_META_SLOT_CROP = 15,
  YAS_META_SLOT_DATASPACE = 16,
  YAS_META_SLOT_BLEND_MODE = 17,
  YAS_META_SLOT_STRIDE = 18,
  YAS_META_SLOT_VT_TIMESTAMP = 19,
  YAS_META_SLOT_PP_PARAM_INTERLACED = 20,
  YAS_META_SLOT_VIDEO_PERF_MODE = 21,
  YAS_META_SLOT_GRAPHICS_METADATA = 22,
  YAS_META_SLOT_UBWC_CR_STATS_INFO = 23,
  YAS_META_SLOT_REFRESH_RATE = 24,
  YAS_META_SLOT_MAP_SECURE_BUFFER = 25,
  YAS_META_SLOT_LINEAR_FORMAT = 26,
  YAS_META_SLOT_SINGLE_BUFFER_MODE = 27,
  YAS_META_SLOT_CVP_METADATA = 28,
  YAS_META_SLOT_VIDEO_HISTOGRAM_STATS = 29,
  YAS_META_SLOT_FD = 30,
  YAS_META_SLOT_ALIGNED_WIDTH_IN_PIXELS = 31,
  YAS_META_SLOT_ALIGNED_HEIGHT_IN_PIXELS = 32,
  YAS_META_SLOT_STANDARD_METADATA_STATUS = 33,
  YAS_META_SLOT_VENDOR_METADATA_STATUS = 34,
  YAS_META_SLOT_BUFFER_TYPE = 35,
  YAS_META_SLOT_VIDEO_TS_INFO = 36,
  YAS_META_SLOT_CUSTOM_DIMENSIONS_STRIDE = 37,
  YAS_META_SLOT_CUSTOM_DIMENSIONS_HEIGHT = 38,
  YAS_META_SLOT_RGB_DATA_ADDRESS = 39,
  YAS_META_SLOT_BUFFER_PERMISSION = 40,
  YAS_META_SLOT_MEM_HANDLE = 41,
  YAS_META_SLOT_TIMED_RENDERING = 42,
  YAS_META_SLOT_CUSTOM_CONTENT_METADATA = 43,
  YAS_META_SLOT_VIDEO_TRANSCODE_STATS = 44,
  YAS_META_SLOT_EARLYNOTIFY_LINECOUNT = 45,
  YAS_META_SLOT_RESERVED_REGION = 46,
  YAS_META_SLOT_FORMAT_MODIFIER = 47,
  YAS_META_SLOT_MASTERING_DISPLAY = 48,
  YAS_META_SLOT_CONTENT_LIGHT_LEVEL = 49,
  YAS_META_SLOT_DYNAMIC_METADATA = 50,
  YAS_META_SLOT_MATRIX_COEFFICIENTS = 51,
  YAS_META_SLOT_COLOR_REMAPPING_INFO = 52,
  YAS_META_SLOT_BASE_ADDRESS = 53,
  YAS_META_SLOT_IS_UBWC = 54,
  YAS_META_SLOT_IS_TILE_RENDERED = 55,
  YAS_META_SLOT_IS_CACHED = 56,
  YAS_META_SLOT_HEAP_NAME = 57,
  YAS_META_SLOT_PIXEL_FORMAT_ALLOCATED = 58,
  YAS_META_SLOT_BUFFER_DEQUEUE_DURATION = 59,
  YAS_META_SLOT_ANAMORPHIC_COMPRESSION_METADATA = 60,
  YAS_META_SLOT_BASE_VIEW = 61,
  YAS_META_SLOT_MULTI_VIEW_INFO = 62,
  YAS_META_SLOT_THREE_DIMENSIONAL_REF_INFO = 63,
  YAS_META_SLOT_SMPTE2094_10 = 64,
};

// O(1) metadata type dispatch slot lookup.
// Returns `0..64` if supported, or `-1` if unsupported.
int32_t yasvara_snap_meta_dispatch_slot(int32_t metadata_type);

// Returns 1 if `metadata_type` is supported, 0 otherwise.
int32_t yasvara_snap_meta_is_supported(int32_t metadata_type);

// Checks whether `metadata_type` is settable.
// Returns `YAS_SNAP_META_OK` if known (writing 0/1 to `*out_is_settable`),
// or `YAS_SNAP_META_ERR_BAD_VALUE` if unknown or `out_is_settable == NULL`.
int32_t yasvara_snap_meta_is_settable(int32_t metadata_type, uint8_t *out_is_settable);

// Bounds-checked update of `isStandardMetadataSet` / `isVendorMetadataSet`
// (including SMPTE2094_10 -> CUSTOM_CONTENT_METADATA mirror flag).
int32_t yasvara_snap_meta_set_state(uint8_t *std_flags, size_t std_len,
                                    uint8_t *vendor_flags, size_t vendor_len,
                                    int32_t metadata_type, uint8_t state);

// Bounds-checked raw state query (equivalent to `GetMetadataStateInternal`).
uint8_t yasvara_snap_meta_get_state_raw(const uint8_t *std_flags, size_t std_len,
                                        const uint8_t *vendor_flags, size_t vendor_len,
                                        int32_t metadata_type);

// Full `GetMetadataState` hotpath combining `IsMetadataTypeSettable` and state flag lookup.
int32_t yasvara_snap_meta_get_state(const uint8_t *std_flags, size_t std_len,
                                    const uint8_t *vendor_flags, size_t vendor_len,
                                    int32_t metadata_type, uint8_t *out_state);

// ARM64 HW CRC32C (`__crc32cw`) key hash for metadata type dispatch / tagging.
uint32_t yasvara_snap_meta_type_crc32c(int32_t metadata_type);

// ARM64 HW CRC32C (`__crc32cd`/`__crc32cw`/`__crc32ch`/`__crc32cb`) payload checksum.
uint32_t yasvara_snap_meta_payload_crc32c(const uint8_t *data, size_t len, uint32_t seed);

// Combines `metadata_type` and payload bytes into a deterministic 32-bit CRC32C tag.
uint32_t yasvara_snap_meta_tag_key_payload(int32_t metadata_type,
                                           const uint8_t *payload,
                                           size_t len);

// ARM64 NEON fast block copy with strict null + bounds checks.
int32_t yasvara_snap_meta_copy_block(uint8_t *dst, const uint8_t *src, size_t len);

// ARM64 NEON fast block zeroing with strict null + bounds checks.
int32_t yasvara_snap_meta_zero_block(uint8_t *dst, size_t len);

// ARM64 NEON fast block equality check.
// Returns 1 if equal, 0 if different, -1 on invalid arguments / out-of-bounds length.
int32_t yasvara_snap_meta_compare_block(const uint8_t *a, const uint8_t *b, size_t len);

// ARM64 NEON 16-byte single-vector copy for `vendor_qti_hardware_display_common_Rect`.
int32_t yasvara_snap_meta_copy_rect16(int32_t *dst_ltrb, const int32_t *src_ltrb);

// Fast 12-byte copy for `vendor_qti_hardware_display_common_Dataspace`.
int32_t yasvara_snap_meta_copy_dataspace(int32_t *dst3, const int32_t *src3);

// Bounds-checked NUL-terminated string copy for `name` / `heapName`.
int32_t yasvara_snap_meta_copy_cstr(char *dst, size_t dst_cap, const char *src, size_t src_len);

// Overflow-checked page-aligned total metadata mmap size calculation.
int32_t yasvara_snap_meta_calc_total_size(uint64_t struct_size,
                                          uint64_t reserved_region_size,
                                          uint64_t custom_content_md_region_size,
                                          uint64_t page_size,
                                          uint64_t *out_size);

// Validates custom content metadata region pointer and reserved size.
int32_t yasvara_snap_meta_validate_custom_region(uint64_t region_base,
                                                 uint64_t reserved_size,
                                                 size_t expected_size);

// Validates crop rect (`left <= right`, `top <= bottom`, non-negative).
int32_t yasvara_snap_meta_validate_crop(const int32_t *ltrb);

// Validates HDR10+ dynamic metadata length against payload capacity.
int32_t yasvara_snap_meta_validate_dynamic_hdr(uint8_t valid, uint32_t len, uint32_t max_len);

// Validates CVP metadata payload size against capacity.
int32_t yasvara_snap_meta_validate_cvp(uint32_t size, uint32_t max_size);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_SNAP_META_RS_H
