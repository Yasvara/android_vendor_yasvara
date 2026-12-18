// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_SNAP_CORE_RS_H_
#define YASVARA_SNAP_CORE_RS_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Sharded SwissTable geometry (32 cache-line-aligned shards x 256 slots = 8192 slots).
#define YASVARA_SNAP_CORE_NUM_SHARDS 32u
#define YASVARA_SNAP_CORE_SLOTS_PER_SHARD 256u
#define YASVARA_SNAP_CORE_CAPACITY 8192u

// Status codes returned by registry operations.
#define YASVARA_SNAP_CORE_OK 0
#define YASVARA_SNAP_CORE_NOT_FOUND 1
#define YASVARA_SNAP_CORE_OVERFLOW 2
#define YASVARA_SNAP_CORE_RELEASE_FREE 3
#define YASVARA_SNAP_CORE_RELEASE_KEEP 4
#define YASVARA_SNAP_CORE_BAD_ARG (-1)
#define YASVARA_SNAP_CORE_BAD_STATE (-2)

// Entry flag bits.
#define YASVARA_SNAP_CORE_FLAG_FLUSH_PENDING 0x1u

// Cache maintenance op returned by `yasvara_snap_core_unlock_check`.
#define YASVARA_SNAP_CORE_CACHE_OP_NONE 0
#define YASVARA_SNAP_CORE_CACHE_OP_CLEAN 1
#define YASVARA_SNAP_CORE_CACHE_OP_READ_DONE 2

typedef struct YasvaraSnapCoreEntry {
    uint64_t internal_handle;
    int32_t ref_count;
    int32_t lock_count;
    uint32_t flags;
    uint32_t _reserved;
} YasvaraSnapCoreEntry;

// HW CRC32C handle hash & deterministic shard index in [0, YASVARA_SNAP_CORE_NUM_SHARDS).
uint64_t yasvara_snap_core_hash_handle(uint64_t public_handle);
uint32_t yasvara_snap_core_shard_for_handle(uint64_t public_handle);

// Registry lifecycle & telemetry.
void yasvara_snap_core_registry_reset(void);
uint32_t yasvara_snap_core_registry_len(void);

// O(1) NEON 16-way parallel tag-probed handle registry operations.
int32_t yasvara_snap_core_lookup(uint64_t public_handle, YasvaraSnapCoreEntry *out_entry);
int32_t yasvara_snap_core_register(uint64_t public_handle,
                                   uint64_t internal_handle,
                                   int32_t initial_ref_count);
int32_t yasvara_snap_core_retain_existing(uint64_t public_handle,
                                          YasvaraSnapCoreEntry *out_entry);
int32_t yasvara_snap_core_release_dec(uint64_t public_handle,
                                      YasvaraSnapCoreEntry *out_entry);
int32_t yasvara_snap_core_evict(uint64_t public_handle);

// Lock / Unlock / Flush / Reread state transitions.
int32_t yasvara_snap_core_lock_commit(uint64_t public_handle,
                                      int32_t mark_flush,
                                      int32_t *out_lock_count);
int32_t yasvara_snap_core_unlock_check(uint64_t public_handle,
                                       YasvaraSnapCoreEntry *out_entry,
                                       int32_t *out_cache_op);
int32_t yasvara_snap_core_unlock_commit(uint64_t public_handle,
                                        int32_t clear_flush,
                                        int32_t decrement_lock);
int32_t yasvara_snap_core_check_locked(uint64_t public_handle,
                                       YasvaraSnapCoreEntry *out_entry);

// Fast zero-branch / overflow-safe validation helpers.
int32_t yasvara_snap_core_is_handle_valid(int32_t num_fds, int32_t num_ints);
int32_t yasvara_snap_core_validate_access_region(int32_t left,
                                                 int32_t top,
                                                 int32_t right,
                                                 int32_t bottom,
                                                 int32_t aligned_width_px,
                                                 int32_t aligned_height);
int32_t yasvara_snap_core_validate_buffer_size(int32_t aligned_width_px,
                                               int32_t aligned_height,
                                               int64_t fd_size,
                                               uint64_t expected_size);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_SNAP_CORE_RS_H_
