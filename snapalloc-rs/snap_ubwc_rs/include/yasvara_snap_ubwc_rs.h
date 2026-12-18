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
// Status & Decision Codes
// ---------------------------------------------------------------------------

enum YasUbwcAllocDecision {
  YAS_UBWC_ALLOC_DENY = 0,
  YAS_UBWC_ALLOC_ALLOW = 1,
  YAS_UBWC_ALLOC_NEED_GPU_CHECK = 2,
};

enum YasUbwcLayoutStatus {
  YAS_UBWC_LAYOUT_OK = 0,
  YAS_UBWC_LAYOUT_UNSUPPORTED = 1,
  YAS_UBWC_LAYOUT_BAD_VALUE = 2,
  YAS_UBWC_LAYOUT_OVERFLOW = 3,
  YAS_UBWC_LAYOUT_FALLBACK_GPU = 4,
};

// Matches UBWCPLib_Image_Format in hardware/qcom-caf/sm8750/display/hal/libubwcp/UBWCPLib.h
enum YasUbwcpImageFormat {
  YAS_UBWCP_FMT_RGBA8888 = 0,
  YAS_UBWCP_FMT_NV12 = 1,
  YAS_UBWCP_FMT_TP10 = 2,
  YAS_UBWCP_FMT_P010 = 3,
  YAS_UBWCP_FMT_RGB = 4,
  YAS_UBWCP_FMT_YUV = 5,
  YAS_UBWCP_FMT_UNKNOWN = 6,
  YAS_UBWCP_FMT_NUM_FORMATS = 7,
};

// ---------------------------------------------------------------------------
// Data Structures (C ABI, zero heap allocation)
// ---------------------------------------------------------------------------

typedef struct YasUbwcTileSpec {
  uint32_t data_stride_align;
  uint32_t data_scanline_align;
  uint32_t uv_stride_align;
  uint32_t uv_scanline_align;
  uint32_t tile_width;
  uint32_t tile_height;
  uint32_t uv_tile_width;
  uint32_t uv_tile_height;
  uint32_t meta_stride_align;
  uint32_t meta_scanline_align;
  uint32_t size_align;
  uint8_t bpp;
  uint8_t is_yuv;
  uint8_t is_ubwc;
  uint8_t _pad;
} YasUbwcTileSpec;

typedef struct YasUbwcPlaneMetrics {
  uint32_t data_stride_bytes;
  uint32_t data_scanlines;
  uint32_t data_size_bytes;
  uint32_t data_offset_bytes;
  uint32_t meta_stride_bytes;
  uint32_t meta_scanlines;
  uint32_t meta_size_bytes;
  uint32_t meta_offset_bytes;
} YasUbwcPlaneMetrics;

typedef struct YasUbwcLayoutResult {
  int32_t mmm_color_format;
  uint32_t base_plane_count;
  uint32_t alloc_size_bytes;
  uint32_t layout_size_bytes;
  uint32_t aligned_width_bytes;
  uint32_t aligned_height;
  uint32_t effective_height;
  uint32_t batch_size;
  YasUbwcPlaneMetrics planes[2];
} YasUbwcLayoutResult;

// ---------------------------------------------------------------------------
// SnapAlloc UBWCPolicy Hotpath FFI
// ---------------------------------------------------------------------------

/// Hardware-CRC32C-cached O(1) UBWC eligibility pre-check.
/// Returns `YasUbwcAllocDecision`:
/// - `YAS_UBWC_ALLOC_DENY` (0): definitely not UBWC
/// - `YAS_UBWC_ALLOC_ALLOW` (1): definitely UBWC (no GPU check required)
/// - `YAS_UBWC_ALLOC_NEED_GPU_CHECK` (2): caller must query GPU support
uint32_t yas_ubwc_check_alloc(uint32_t format, uint64_t usage, uint32_t modifier,
                              bool ubwc_disabled);

/// Resolves the `vendor_qti_hardware_display_common_Compression` scheme.
uint32_t yas_ubwc_get_scheme(uint32_t format, uint64_t usage, bool lossy_supported);

/// Returns batch multiplier for UBWC_FLEX* modifiers (1, 2, 4, 8, or 16).
int32_t yas_ubwc_get_batch_size(uint32_t modifier);

/// Overflow-safe UBWC metadata plane size calculation.
/// Returns 0 on overflow or zero block/alignment parameter.
uint64_t yas_ubwc_meta_plane_size(uint64_t width, uint64_t height, uint32_t block_width,
                                  uint32_t block_height, uint64_t stride_align,
                                  uint64_t scanline_align, uint64_t size_align);

/// Looks up static SM8735 UBWC v4/v5 tile & alignment spec for `(format, modifier)`.
/// Returns true if a UBWC spec exists and writes `*out_spec`.
bool yas_ubwc_get_tile_spec(uint32_t format, uint32_t modifier, YasUbwcTileSpec *out_spec);

/// Computes full UBWC plane & metadata layout (NEON-accelerated on AArch64) with
/// overflow-checked arithmetic matching SM8735 `mmm_color_fmt.h` bit-for-bit.
/// Returns `YasUbwcLayoutStatus`.
int32_t yas_ubwc_compute_layout(uint32_t format, uint64_t usage, uint32_t modifier,
                                uint32_t width, uint32_t height, uint32_t bpp,
                                bool interlaced, bool lossy_supported,
                                bool include_4r, YasUbwcLayoutResult *out_result);

/// Overflow-safe generic plane size: `align(align(width * bpp, stride_align) *
/// align(height, scanline_align), size_align)`. Returns 0 on overflow/invalid input.
uint64_t yas_ubwc_align_plane_size(uint64_t width, uint64_t height, uint32_t bpp,
                                   uint64_t stride_align, uint64_t scanline_align,
                                   uint64_t size_align);

/// Invalidates the lock-free CRC32C policy cache (mainly for testing).
void yas_ubwc_cache_invalidate(void);

// ---------------------------------------------------------------------------
// Gralloc UBWCP Hotpath FFI (`gr_ubwcp_utils.cpp`)
// ---------------------------------------------------------------------------

/// Maps a HAL pixel format to `UBWCPLib_Image_Format` (returns `YAS_UBWCP_FMT_NUM_FORMATS` if none).
int32_t yas_ubwcp_map_hal_format(int32_t hal_format);

/// Checks if `width` is non-zero and aligned to `stride_req` (overflow-safe, guards 0).
bool yas_ubwcp_is_stride_aligned(int32_t width, size_t stride_req);

/// Checks UBWCP eligibility for `(hal_format, usage, target_supports_ubwcp)`.
bool yas_ubwcp_is_eligible(int32_t hal_format, uint64_t usage, bool target_supports_ubwcp);

/// Computes `planar_padding` and `linear_size` for `UBWCPLib_buf_attrs` with
/// overflow/underflow safety. Returns false on invalid/overflowing offsets.
bool yas_ubwcp_compute_planar_attrs(int32_t hal_format, bool is_yuv, uint32_t p0_offset,
                                    uint32_t p0_size, uint32_t p1_offset, uint32_t p1_size,
                                    uint32_t p3_offset, uint32_t *out_planar_padding,
                                    uint32_t *out_linear_size);

#ifdef __cplusplus
}  // extern "C"
#endif
