// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_DRM_RS_H_
#define YASVARA_DRM_RS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_PROP_CACHE_CAP 128

struct YasPropCache {
  uint32_t keys[YAS_PROP_CACHE_CAP];
  uint64_t staging_vals[YAS_PROP_CACHE_CAP];
  uint64_t committed_vals[YAS_PROP_CACHE_CAP];
  uint64_t occupied_mask[2];
  uint64_t staging_mask[2];
  uint64_t committed_mask[2];
  uint64_t dirty_mask[2];
};

struct YasDrmFormat {
  uint32_t fourcc;
  uint64_t modifier;
};

void yas_prop_cache_init(struct YasPropCache *cache);
uint8_t yas_prop_cache_check_and_set(struct YasPropCache *cache, uint32_t prop_id, uint64_t val,
                                     uint8_t do_cache);
uint8_t yas_prop_cache_batch_rect(struct YasPropCache *cache, const uint32_t *prop_ids,
                                  const uint64_t *vals);
void yas_prop_cache_commit(struct YasPropCache *cache);
void yas_prop_cache_rollback(struct YasPropCache *cache);
void yas_prop_cache_erase_staging(struct YasPropCache *cache, uint32_t prop_id);
void yas_prop_cache_clear(struct YasPropCache *cache);

uint32_t yas_drm_property_from_name(const uint8_t *name, size_t len);
size_t yas_parse_formats(const uint8_t *line, size_t len, struct YasDrmFormat *out, size_t cap);

bool yas_parse_i32(const uint8_t *s, size_t len, int32_t *out);
bool yas_parse_u64(const uint8_t *s, size_t len, uint64_t *out);
bool yas_parse_f32(const uint8_t *s, size_t len, float *out);


#define YAS_ATOMIC_BATCH_CAP 256

struct YasAtomicEntry {
  uint32_t obj_id;
  uint32_t prop_id;
  uint64_t value;
};

struct YasAtomicBatch {
  uint32_t obj_ids[YAS_ATOMIC_BATCH_CAP];
  uint32_t prop_ids[YAS_ATOMIC_BATCH_CAP];
  uint64_t staging_vals[YAS_ATOMIC_BATCH_CAP];
  uint64_t committed_vals[YAS_ATOMIC_BATCH_CAP];
  uint64_t occupied_mask[4];
  uint64_t committed_mask[4];
  uint64_t dirty_mask[4];
};

void yas_atomic_batch_init(struct YasAtomicBatch *batch);
uint8_t yas_atomic_batch_stage(struct YasAtomicBatch *batch, uint32_t obj_id, uint32_t prop_id,
                               uint64_t value, uint8_t dedup_committed);
uint32_t yas_atomic_batch_flush(const struct YasAtomicBatch *batch, struct YasAtomicEntry *out,
                                uint32_t cap);
void yas_atomic_batch_commit(struct YasAtomicBatch *batch);
void yas_atomic_batch_rollback(struct YasAtomicBatch *batch);
void yas_atomic_batch_reset(struct YasAtomicBatch *batch);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_DRM_RS_H_
