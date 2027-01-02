// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Policy flags passed to `yasvara_c2video_classify_codec`.
#define YASVARA_C2VIDEO_POLICY_FILTER_YASVARA_OVERLAP (1u << 0)

// Codec decision actions (`C2VideoCodecDecision::action`).
#define YASVARA_C2VIDEO_ACTION_ALLOW 0u
#define YASVARA_C2VIDEO_ACTION_REJECT_FILTERED 1u
#define YASVARA_C2VIDEO_ACTION_REJECT_INVALID 2u

// Codec classification flags (`C2VideoCodecDecision::flags`).
#define YASVARA_C2VIDEO_FLAG_SECURE (1u << 0)
#define YASVARA_C2VIDEO_FLAG_LOW_LATENCY (1u << 1)
#define YASVARA_C2VIDEO_FLAG_DOLBY_VISION (1u << 2)
#define YASVARA_C2VIDEO_FLAG_ENCODER (1u << 3)
#define YASVARA_C2VIDEO_FLAG_OVERLAPS_YASVARA (1u << 4)

// Seccomp path validation verdicts (`C2SeccompCheckResult::verdict`).
#define YASVARA_C2VIDEO_SECCOMP_VALID 0u
#define YASVARA_C2VIDEO_SECCOMP_INVALID_BASE 1u
#define YASVARA_C2VIDEO_SECCOMP_INVALID_EXT 2u
#define YASVARA_C2VIDEO_SECCOMP_INVALID_BOTH 3u

// Watchdog actions (`C2WatchdogPlan::action`).
#define YASVARA_C2VIDEO_WATCHDOG_KEEP_ALIVE 0u
#define YASVARA_C2VIDEO_WATCHDOG_WAIT_GRACE 1u
#define YASVARA_C2VIDEO_WATCHDOG_TRY_EXIT 2u

#define YASVARA_C2VIDEO_ABI_SIZES_COUNT 8u

typedef struct C2VideoCodecDecision {
    uint8_t action;
    uint8_t kind;
    uint8_t flags;
    uint8_t _reserved;
    uint32_t name_crc32c;
    uint32_t normalized_len;
    uint32_t _pad;
} C2VideoCodecDecision;

typedef struct C2SeccompCheckResult {
    uint8_t verdict;
    uint8_t base_valid;
    uint8_t ext_valid;
    uint8_t _reserved;
    uint32_t base_crc32c;
    uint32_t ext_crc32c;
} C2SeccompCheckResult;

typedef struct __attribute__((aligned(64))) YasvaraC2LazyState {
    uint64_t packed;
} YasvaraC2LazyState;

typedef struct C2WatchdogPlan {
    uint8_t action;
    uint8_t has_clients;
    uint8_t _pad[2];
    uint32_t active_instances;
    uint64_t observed_token;
    uint32_t grace_secs;
    uint32_t _pad2;
} C2WatchdogPlan;

C2VideoCodecDecision yasvara_c2video_classify_codec(const uint8_t* name, size_t name_len,
                                                    uint32_t policy_flags);
bool yasvara_c2video_parse_bool_prop(const uint8_t* val, size_t len);
C2SeccompCheckResult yasvara_c2video_validate_seccomp_paths(const uint8_t* base_path,
                                                            size_t base_len,
                                                            const uint8_t* ext_path,
                                                            size_t ext_len,
                                                            bool allow_empty_ext);
bool yasvara_c2video_validate_instance(const uint8_t* instance, size_t len);

void yasvara_c2video_lazy_init(YasvaraC2LazyState* state);
uint64_t yasvara_c2video_lazy_on_clients(const YasvaraC2LazyState* state, bool has_clients);
uint64_t yasvara_c2video_lazy_on_instance_acquired(const YasvaraC2LazyState* state);
uint64_t yasvara_c2video_lazy_on_instance_released(const YasvaraC2LazyState* state);
uint64_t yasvara_c2video_lazy_snapshot(const YasvaraC2LazyState* state);
bool yasvara_c2video_lazy_is_idle(const YasvaraC2LazyState* state);
C2WatchdogPlan yasvara_c2video_lazy_evaluate(const YasvaraC2LazyState* state,
                                             uint64_t prev_idle_token, uint32_t grace_secs);
uint32_t yasvara_c2video_parse_grace_secs(const uint8_t* val, size_t len);
uint32_t yasvara_c2video_crc32c(const uint8_t* data, size_t len, uint32_t init);
bool yasvara_c2video_abi_sizes(size_t* out, size_t count);

#ifdef __cplusplus
}  // extern "C"
#endif
