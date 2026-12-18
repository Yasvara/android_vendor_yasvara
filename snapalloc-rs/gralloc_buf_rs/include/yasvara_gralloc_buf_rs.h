// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_GRALLOC_BUF_RS_H_
#define YASVARA_GRALLOC_BUF_RS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Error codes returned by translation & validation helpers.
#define YAS_GRALLOC_OK 0
#define YAS_GRALLOC_ERR_UNSUPPORTED (-1)
#define YAS_GRALLOC_ERR_BAD_VALUE (-2)
#define YAS_GRALLOC_ERR_BAD_DESCRIPTOR (-3)

// Flat POD representation of a SnapAlloc plane layout for NEON batch conversion.
typedef struct YasSnapPlaneIn {
    int32_t offset_in_bytes;
    int32_t sample_increment_bits;
    int32_t horizontal_stride_in_bytes;
    int32_t scanlines;
    int32_t size_in_bytes;
    int32_t horizontal_subsampling;
    int32_t vertical_subsampling;
    int32_t component_count;
} YasSnapPlaneIn;

// Flat POD output for Gralloc/AIDL PlaneLayout fields computed via ARM64 NEON.
typedef struct YasGrallocPlaneOut {
    int64_t offset_in_bytes;
    int64_t sample_increment_in_bits;
    int64_t stride_in_bytes;
    int64_t total_size_in_bytes;
    int64_t horizontal_subsampling;
    int64_t vertical_subsampling;
    int64_t width_in_samples;
    int64_t height_in_samples;
} YasGrallocPlaneOut;

// Flat POD output for gralloc::PlaneLayoutInfo fields in GetFormatLayout.
typedef struct YasFormatLayoutPlaneOut {
    uint32_t h_subsampling;
    uint32_t v_subsampling;
    uint32_t offset;
    int32_t step;
    int32_t stride;
    int32_t stride_bytes;
    int32_t scanlines;
    uint32_t size;
} YasFormatLayoutPlaneOut;

// Allocator AIDL descriptor for single or NEON batch validation.
typedef struct YasAllocDescriptor {
    uint32_t width;
    uint32_t height;
    uint32_t layer_count;
    int32_t format;
    uint64_t usage;
    uint64_t reserved_size;
    uint32_t additional_options_count;
    int32_t count;
} YasAllocDescriptor;

// -----------------------------------------------------------------------------
// 1. HW CRC32C Hashing (ARMv8/ARMv9 `crc32cx`/`crc32cw` + Castagnoli fallback)
// -----------------------------------------------------------------------------
uint32_t yas_gralloc_crc32c_u32(uint32_t seed, uint32_t val);
uint32_t yas_gralloc_crc32c_u64(uint32_t seed, uint64_t val);
size_t yas_gralloc_hash_handle_ptr(uintptr_t handle_ptr);
uint64_t yas_gralloc_hash_handle_id(uintptr_t handle_ptr, uint64_t buffer_id);
size_t yas_gralloc_hash_format_desc(uint32_t snap_format, uint32_t modifier);

// -----------------------------------------------------------------------------
// 2. O(1) Format Classification & Usage Helpers (`gr_utils.cpp`)
// -----------------------------------------------------------------------------
bool yas_gralloc_is_yuv_format(int32_t format);
bool yas_gralloc_is_uncompressed_rgb_format(int32_t format);
bool yas_gralloc_is_compressed_rgb_format(int32_t format);
bool yas_gralloc_is_gpu_depth_stencil_format(int32_t format);
bool yas_gralloc_is_ubwc_format(int32_t format);
bool yas_gralloc_is_ubwc_supported(int32_t format);
bool yas_gralloc_is_ubwc_flex_format(int32_t format);
uint32_t yas_gralloc_get_batch_size(int32_t format);
uint32_t yas_gralloc_get_bpp_uncompressed_rgb(int32_t format);
bool yas_gralloc_has_alpha_component(int32_t format);
bool yas_gralloc_is_only_gpu_usage(uint64_t usage);
bool yas_gralloc_adreno_alignment_required(uint64_t usage);

// -----------------------------------------------------------------------------
// 3. O(1) Dataspace <-> ColorMetaData / SnapDataspace / ColorSpace
// -----------------------------------------------------------------------------
int32_t yas_gralloc_color_metadata_to_dataspace(int32_t primaries,
                                                int32_t transfer,
                                                int32_t range,
                                                bool allow_st2084,
                                                uint32_t *out_dataspace);

int32_t yas_gralloc_dataspace_to_color_metadata(uint32_t dataspace,
                                                bool allow_st2084,
                                                int32_t *out_primaries,
                                                int32_t *out_transfer,
                                                int32_t *out_range);

int32_t yas_gralloc_dataspace_to_colorspace(int32_t primaries,
                                            int32_t range,
                                            uint32_t *out_colorspace);

int32_t yas_gralloc_colorspace_to_dataspace(uint32_t color_space,
                                            int32_t *out_primaries,
                                            int32_t *out_transfer,
                                            int32_t *out_range);

// -----------------------------------------------------------------------------
// 4. O(1) Gralloc <-> SnapAlloc Format, Usage, UBWC Version & PlaneComponent
// -----------------------------------------------------------------------------
int32_t yas_gralloc_to_snap_format(int32_t hal_format,
                                   uint32_t *out_snap_format,
                                   uint32_t *out_modifier,
                                   bool *out_is_explicit_ubwc);

int32_t yas_snap_to_gralloc_format(uint32_t snap_format,
                                   uint32_t modifier,
                                   uint64_t snap_usage,
                                   bool prefer_ubwc_map,
                                   int32_t *out_hal_format);

int32_t yas_snap_to_flat_format(uint32_t snap_format,
                                uint32_t modifier,
                                uint64_t snap_usage,
                                uint32_t *out_flat_format);

uint64_t yas_gralloc_to_snap_usage(uint64_t gralloc_usage, int32_t hal_format);
uint64_t yas_snap_to_gralloc_usage(uint64_t snap_usage);
int32_t yas_validate_gralloc_usage(uint64_t gralloc_usage);
uint32_t yas_gralloc_to_snap_ubwc_version(uint32_t gralloc_version);
uint32_t yas_snap_to_gralloc_ubwc_version(uint32_t snap_version);
int32_t yas_snap_plane_component_to_gralloc_mask(const uint32_t *component_types, size_t count);

// -----------------------------------------------------------------------------
// 5. ARM64 NEON PlaneLayout Conversion & Allocator Descriptor Batch Validation
// -----------------------------------------------------------------------------
bool yas_snap_format_is_raw_unpacked(uint32_t snap_pixel_format);

void yas_convert_snap_planes_neon(const YasSnapPlaneIn *in_planes,
                                  YasGrallocPlaneOut *out_planes,
                                  size_t plane_count,
                                  uint64_t width,
                                  uint64_t height,
                                  bool raw_not_individually_packed);

void yas_convert_format_layout_planes_neon(const YasSnapPlaneIn *in_planes,
                                           YasFormatLayoutPlaneOut *out_planes,
                                           size_t plane_count);

int32_t yas_validate_alloc_descriptor(const YasAllocDescriptor *desc);

size_t yas_validate_alloc_descriptors_batch_neon(const YasAllocDescriptor *descs,
                                                 size_t len,
                                                 int32_t *out_status);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_GRALLOC_BUF_RS_H_
