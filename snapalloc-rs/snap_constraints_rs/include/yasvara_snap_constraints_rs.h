// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_SNAP_MAX_PLANES 8u
#define YAS_SNAP_MAX_COMPONENTS 5u
#define YAS_SNAP_CACHE_SETS 64u
#define YAS_SNAP_CACHE_WAYS 2u
#define YAS_SNAP_CACHE_SLOTS (YAS_SNAP_CACHE_SETS * YAS_SNAP_CACHE_WAYS)

#define YAS_SNAP_OK 0
#define YAS_SNAP_ERR_BAD_VALUE (-1)
#define YAS_SNAP_ERR_UNSUPPORTED (-2)
#define YAS_SNAP_ERR_OVERFLOW (-3)

// ---------------------------------------------------------------------------
// 1. Constraint Merging (NEON vmaxq_u32 + LCM size_align)
// ---------------------------------------------------------------------------

typedef struct YasSnapPlaneConstraint {
  uint64_t horizontal_stride;
  uint64_t scanline;
  uint64_t size_align;
} YasSnapPlaneConstraint;

typedef struct YasSnapConstraintSet {
  YasSnapPlaneConstraint planes[YAS_SNAP_MAX_PLANES];
  uint32_t plane_count;
  uint32_t size_align_bytes;
} YasSnapConstraintSet;

int32_t yas_snap_merge_constraints(const YasSnapConstraintSet *sets, size_t set_count,
                                   YasSnapConstraintSet *out_merged);

// ---------------------------------------------------------------------------
// 2. Alignment -> Aligned Constraints (stride/scanline rounding per plane)
// ---------------------------------------------------------------------------

typedef struct YasSnapAlignPlaneIn {
  uint64_t stride_align;
  uint64_t scanline_align;
  uint64_t size_align;
  uint64_t vertical_subsampling;
  uint32_t first_component_type;
  uint32_t _pad;
} YasSnapAlignPlaneIn;

typedef struct YasSnapAlignRequest {
  uint32_t format;
  int32_t width;
  int32_t height;
  uint32_t bits_per_pixel;
  uint32_t plane0_sample_inc_bits;
  uint32_t plane_count;
  uint32_t size_align_bytes;
  uint8_t is_yuv;
  uint8_t _pad[3];
  YasSnapAlignPlaneIn planes[YAS_SNAP_MAX_PLANES];
} YasSnapAlignRequest;

int32_t yas_snap_align_constraints(const YasSnapAlignRequest *req,
                                   YasSnapConstraintSet *out_aligned);

// ---------------------------------------------------------------------------
// 3. Constraints -> BufferLayout Plane Offsets & Sizes
// ---------------------------------------------------------------------------

typedef struct YasSnapLayoutPlaneIn {
  uint64_t horizontal_stride;
  uint64_t scanline;
  uint64_t size_align;
  uint64_t horizontal_subsampling;
  uint64_t vertical_subsampling;
  int32_t first_comp_offset_bits;
  int32_t _pad;
} YasSnapLayoutPlaneIn;

typedef struct YasSnapLayoutCalcPlaneOut {
  int32_t horizontal_stride_in_bytes;
  int32_t scanlines;
  int32_t size_in_bytes;
  int32_t offset_in_bytes;
  uint8_t clear_comp0_offset;
  uint8_t _pad[3];
} YasSnapLayoutCalcPlaneOut;

typedef struct YasSnapLayoutCalcOut {
  YasSnapLayoutCalcPlaneOut planes[YAS_SNAP_MAX_PLANES];
  int32_t aligned_width_in_bytes;
  int32_t aligned_height;
  int32_t total_size_in_bytes;
} YasSnapLayoutCalcOut;

int32_t yas_snap_compute_buffer_layout(uint32_t format, uint32_t plane_count,
                                       uint32_t size_align_bytes,
                                       const YasSnapLayoutPlaneIn *planes,
                                       YasSnapLayoutCalcOut *out_calc);

// ---------------------------------------------------------------------------
// 4. O(1) HW CRC32C 2-way Set-Associative Descriptor -> Layout Cache
// ---------------------------------------------------------------------------

typedef struct YasSnapLayoutKey {
  uint64_t usage;
  uint64_t modifier;
  uint32_t format;
  int32_t width;
  int32_t height;
  int32_t layer_count;
  uint8_t ubwc_disabled;
  uint8_t _pad[3];
} YasSnapLayoutKey;

typedef struct YasSnapCachedComponent {
  uint32_t type;
  int32_t offset_in_bits;
  int32_t size_in_bits;
} YasSnapCachedComponent;

typedef struct YasSnapCachedPlane {
  int32_t offset_in_bytes;
  int32_t sample_increment_bits;
  YasSnapCachedComponent components[YAS_SNAP_MAX_COMPONENTS];
  int32_t component_count;
  int32_t horizontal_stride_in_bytes;
  int32_t scanlines;
  int32_t size_in_bytes;
  int32_t horizontal_subsampling;
  int32_t vertical_subsampling;
} YasSnapCachedPlane;

typedef struct YasSnapLayoutValue {
  YasSnapCachedPlane planes[YAS_SNAP_MAX_PLANES];
  int32_t plane_count;
  int32_t size_in_bytes;
  int32_t bpp;
  int32_t aligned_width_in_bytes;
  int32_t aligned_height;
  uint32_t alloc_size;
  uint32_t resolved_format;
  uint64_t resolved_usage;
  uint64_t resolved_modifier;
  int32_t priv_flags_mask;
  uint8_t uncached;
  uint8_t has_modifier_update;
  uint8_t _pad[2];
} YasSnapLayoutValue;

typedef struct YasSnapLayoutCacheSlot {
  YasSnapLayoutKey key;
  YasSnapLayoutValue value;
  uint32_t hash;
  uint32_t epoch;
  uint8_t valid;
  uint8_t _pad[3];
} YasSnapLayoutCacheSlot;

typedef struct YasSnapLayoutCache {
  YasSnapLayoutCacheSlot slots[YAS_SNAP_CACHE_SLOTS];
  uint32_t clock;
  uint32_t hits;
  uint32_t misses;
  uint32_t evictions;
} YasSnapLayoutCache;

void yas_snap_layout_cache_init(YasSnapLayoutCache *cache);
uint32_t yas_snap_layout_key_hash(const YasSnapLayoutKey *key);
bool yas_snap_layout_cache_get(YasSnapLayoutCache *cache, const YasSnapLayoutKey *key,
                               YasSnapLayoutValue *out_val);
void yas_snap_layout_cache_put(YasSnapLayoutCache *cache, const YasSnapLayoutKey *key,
                               const YasSnapLayoutValue *val);
void yas_snap_layout_cache_clear(YasSnapLayoutCache *cache);

// ---------------------------------------------------------------------------
// 5. Zero-Alloc Parser String -> Enum Lookups (HW CRC32C accelerated)
// ---------------------------------------------------------------------------

bool yas_snap_parse_pixel_format(const uint8_t *name, size_t len, uint32_t *out_format);
bool yas_snap_parse_component_type(const uint8_t *name, size_t len, uint32_t *out_type);

// ---------------------------------------------------------------------------
// 6. Scalar Alignment & Math Helpers
// ---------------------------------------------------------------------------

int32_t yas_snap_align_i32(int32_t operand, int32_t alignment);
uint64_t yas_snap_lcm_u64(uint64_t a, uint64_t b);

#ifdef __cplusplus
}  // extern "C"
#endif
