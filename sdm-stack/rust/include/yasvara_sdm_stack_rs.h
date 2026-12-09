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
// 1. libsdmdal — Open-addressed FB-ID cache, EMV f32->i32 pack, QoS dominance
// ---------------------------------------------------------------------------

#define YAS_FB_CACHE_CAP 64

typedef struct YasFbCacheEntry {
  uint64_t key;
  uint32_t fb_id;
  uint32_t epoch;
} YasFbCacheEntry;

typedef struct YasFbIdCache {
  YasFbCacheEntry slots[YAS_FB_CACHE_CAP];
  uint32_t clock;
  uint32_t count;
} YasFbIdCache;

void yas_fb_cache_init(YasFbIdCache *c);
uint32_t yas_fb_cache_get(YasFbIdCache *c, uint64_t key);
void yas_fb_cache_put(YasFbIdCache *c, uint64_t key, uint32_t fb_id);
void yas_fb_cache_evict(YasFbIdCache *c, uint64_t key);
void yas_fb_cache_clear(YasFbIdCache *c);

// Vectorizable f32->i32 EMV conversion (1644 elements).
void yas_dal_pack_emv_f32_to_i32(const float *src, int32_t *dst, size_t count);

// Returns true if candidate_core_ab > cached_core_ab.
bool yas_qos_should_update(uint64_t cached_core_ab, uint64_t candidate_core_ab);

// ---------------------------------------------------------------------------
// 2. libsdmcore — Single-pass Xiaomi layer scanner + O(1) CompManager table
// ---------------------------------------------------------------------------

// Bit 0: "[gxzw_anim]" (UDFPS animation), Bit 1: "ColorFade"
#define YAS_MI_LAYER_GXZW_ANIM (1u << 0)
#define YAS_MI_LAYER_COLOR_FADE (1u << 1)

uint32_t yas_scan_mi_layer_name(const uint8_t *name, size_t len);

#define YAS_COMP_DISPLAY_CAP 16

typedef struct YasCompDisplayTable {
  uintptr_t ptrs[YAS_COMP_DISPLAY_CAP];
} YasCompDisplayTable;

void yas_comp_table_init(YasCompDisplayTable *t);
void yas_comp_table_set(YasCompDisplayTable *t, uint32_t display_id, uintptr_t ctx);
uintptr_t yas_comp_table_get(const YasCompDisplayTable *t, uint32_t display_id);
void yas_comp_table_remove(YasCompDisplayTable *t, uint32_t display_id);

// ---------------------------------------------------------------------------
// 3. libsdmclient — Flat O(1)/cache-line LayerId table + linear Z-sort
// ---------------------------------------------------------------------------

#define YAS_LAYER_TABLE_CAP 64

typedef struct YasLayerIndexTable {
  uint64_t ids[YAS_LAYER_TABLE_CAP];
  uintptr_t ptrs[YAS_LAYER_TABLE_CAP];
  uint32_t count;
} YasLayerIndexTable;

typedef struct YasLayerZPair {
  uint32_t z;
  uint16_t idx;
  uint16_t pad;
} YasLayerZPair;

void yas_layer_table_init(YasLayerIndexTable *t);
bool yas_layer_table_insert(YasLayerIndexTable *t, uint64_t id, uintptr_t ptr);
uintptr_t yas_layer_table_find(const YasLayerIndexTable *t, uint64_t id);
bool yas_layer_table_remove(YasLayerIndexTable *t, uint64_t id);
void yas_layer_table_clear(YasLayerIndexTable *t);

// Insertion sort on (z, idx) pairs — O(N) on already-sorted frames.
void yas_sort_z_pairs(YasLayerZPair *pairs, size_t len);

// Per-SDMLayer 4-slot FIFO ring cache for immutable SnapAlloc buffer metadata.
#define YAS_SNAP_META_CACHE_CAP 4
#define YAS_SNAP_META_NAME_CAP 256
#define YAS_SNAP_META_UBWC_TILES 7

#define YAS_SNAP_META_FLAG_VIDEO (1u << 0)
#define YAS_SNAP_META_FLAG_SECURE (1u << 1)
#define YAS_SNAP_META_FLAG_SECURE_CAMERA (1u << 2)
#define YAS_SNAP_META_FLAG_SECURE_DISPLAY (1u << 3)
#define YAS_SNAP_META_FLAG_INTERLACE (1u << 4)
#define YAS_SNAP_META_FLAG_SINGLE_BUFFER (1u << 5)
#define YAS_SNAP_META_FLAG_HAS_REFRESH_RATE (1u << 6)
#define YAS_SNAP_META_FLAG_UBWC_VALID (1u << 7)
#define YAS_SNAP_META_FLAG_NAME_OVERFLOW (1u << 8)
#define YAS_SNAP_META_FLAG_FD_IS_DATA0 (1u << 9)

#define YAS_SNAP_META_MISS 0u
#define YAS_SNAP_META_HIT 1u
#define YAS_SNAP_META_DYNAMIC 2u

typedef struct YasSnapMetaSlot {
  uintptr_t handle_ptr;
  uint64_t buffer_id;
  uint64_t usage;
  int32_t base_format;
  int32_t format;
  uint32_t aligned_width;
  uint32_t aligned_height;
  uint32_t unaligned_width;
  uint32_t unaligned_height;
  uint32_t stride;
  uint32_t size;
  uint32_t frame_rate;
  uint32_t flags;
  uint32_t ubwc_tiles[YAS_SNAP_META_UBWC_TILES];
  uint16_t name_len;
  uint8_t dynamic_md;
  uint8_t valid;
  uint8_t name[YAS_SNAP_META_NAME_CAP];
} YasSnapMetaSlot;

typedef struct YasSnapMetaLookup {
  const YasSnapMetaSlot *slot;
  uint32_t index;
  uint8_t status;
  uint8_t _pad[3];
} YasSnapMetaLookup;

typedef struct YasSnapMetaCache {
  YasSnapMetaSlot slots[YAS_SNAP_META_CACHE_CAP];
  uint32_t next_slot;
} YasSnapMetaCache;

void yas_snap_meta_cache_init(YasSnapMetaCache *c);
YasSnapMetaLookup yas_snap_meta_cache_lookup_ptr(const YasSnapMetaCache *c,
                                                 uintptr_t handle_ptr);
YasSnapMetaLookup yas_snap_meta_cache_lookup_id(YasSnapMetaCache *c,
                                                uint64_t buffer_id,
                                                uintptr_t new_handle_ptr);
uint32_t yas_snap_meta_cache_put(YasSnapMetaCache *c, const YasSnapMetaSlot *entry);

// ---------------------------------------------------------------------------
// 4. composer-service — Flat 2D BufferSlotCache + MiHwcExtension helpers
// ---------------------------------------------------------------------------

#define YAS_BUF_CACHE_DISPLAYS 4
#define YAS_BUF_CACHE_LAYERS 64

typedef struct YasBufferSlotKey {
  uint64_t layer_id;
  uintptr_t entry_ptr;
} YasBufferSlotKey;

typedef struct YasBufferSlotCache {
  YasBufferSlotKey table[YAS_BUF_CACHE_DISPLAYS][YAS_BUF_CACHE_LAYERS];
  uint32_t counts[YAS_BUF_CACHE_DISPLAYS];
} YasBufferSlotCache;

void yas_buf_cache_init(YasBufferSlotCache *c);
uintptr_t yas_buf_cache_find(const YasBufferSlotCache *c, uint32_t disp_idx, uint64_t layer_id);
bool yas_buf_cache_put(YasBufferSlotCache *c, uint32_t disp_idx, uint64_t layer_id,
                       uintptr_t entry_ptr);
void yas_buf_cache_remove(YasBufferSlotCache *c, uint32_t disp_idx, uint64_t layer_id);
void yas_buf_cache_clear_display(YasBufferSlotCache *c, uint32_t disp_idx);

// Xiaomi IMiHwcExtension brightness/qsync mapping (matches Ghidra MiHwcExtensionAIDL).
bool yas_mi_brightness_to_float(int32_t level, float *out_f);
int32_t yas_mi_float_to_brightness(float val);
uint32_t yas_mi_qsync_to_sdm(int32_t mi_qsync_mode);

#ifdef __cplusplus
}
#endif
