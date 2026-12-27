// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_POWER_NODE_COUNT 40
#define YAS_POWER_MAX_SESSIONS 64

// Must match `NodeId` in `rust/src/config.rs`.
enum YasPowerNodeId {
    YAS_NODE_POLICY0_ADAPTIVE_HIGH = 0,
    YAS_NODE_POLICY0_ADAPTIVE_LOW = 1,
    YAS_NODE_POLICY0_ADAPTIVE_LEVEL1 = 2,
    YAS_NODE_POLICY2_ADAPTIVE_HIGH = 3,
    YAS_NODE_POLICY2_ADAPTIVE_LOW = 4,
    YAS_NODE_POLICY2_ADAPTIVE_LEVEL1 = 5,
    YAS_NODE_POLICY5_ADAPTIVE_HIGH = 6,
    YAS_NODE_POLICY5_ADAPTIVE_LOW = 7,
    YAS_NODE_POLICY5_ADAPTIVE_LEVEL1 = 8,
    YAS_NODE_WALT_SCHED_BOOST = 9,
    YAS_NODE_WALT_BUSY_HYST_ENABLE_CPUS = 10,
    YAS_NODE_WALT_BUSY_HYST_NS = 11,
    YAS_NODE_WALT_SCHED_UPMIGRATE = 12,
    YAS_NODE_WALT_SCHED_DOWNMIGRATE = 13,
    YAS_NODE_WALT_SCHED_IDLE_ENOUGH = 14,
    YAS_NODE_CPU0_CORECTL_MIN_CPUS = 15,
    YAS_NODE_CPU0_CORECTL_ENABLE = 16,
    YAS_NODE_CPU2_CORECTL_ENABLE = 17,
    YAS_NODE_CPU5_CORECTL_ENABLE = 18,
    YAS_NODE_CPU0_CORECTL_MIN_PARTIAL_CPUS = 19,
    YAS_NODE_CPU0_CORECTL_OFFLINE_DELAY_MS = 20,
    YAS_NODE_CPU0_WALT_PL = 21,
    YAS_NODE_CPU2_WALT_PL = 22,
    YAS_NODE_CPU0_WALT_HISPEED_LOAD = 23,
    YAS_NODE_CPU2_WALT_HISPEED_FREQ = 24,
    YAS_NODE_CPU0_WALT_RTG_BOOST_FREQ = 25,
    YAS_NODE_CPU2_WALT_RTG_BOOST_FREQ = 26,
    YAS_NODE_CPU7_WALT_RTG_BOOST_FREQ = 27,
    YAS_NODE_LLCC_MAX_FREQ = 28,
    YAS_NODE_LLCC_SAMPLE_MS = 29,
    YAS_NODE_LLCC_IO_PERCENT = 30,
    YAS_NODE_LLCC_HYST_LENGTH = 31,
    YAS_NODE_LLCC_HIST_MEMORY = 32,
    YAS_NODE_LLCC_HYST_TRIGGER_COUNT = 33,
    YAS_NODE_CPU_DMA_LATENCY = 34,
    YAS_NODE_MSM_PERF_CPU_MAX_FREQ = 35,
    YAS_NODE_MSM_PERF_CPU_MIN_FREQ = 36,
    YAS_NODE_PROP_POWERHAL_INTERACTION = 37,
    YAS_NODE_NOC_BW_CPU = 38,
    YAS_NODE_NOC_BW_GPU = 39,
};

// Must match `HintId` in `rust/src/modes.rs`.
enum YasPowerHintId {
    YAS_HINT_INTERACTION = 0,
    YAS_HINT_LAUNCH = 1,
    YAS_HINT_CAMERA_STREAMING_LOW = 2,
    YAS_HINT_CAMERA_STREAMING_MID = 3,
    YAS_HINT_CAMERA_STREAMING_HIGH = 4,
    YAS_HINT_CAMERA_LAUNCH = 5,
    YAS_HINT_SUSTAINED_PERFORMANCE = 6,
    YAS_HINT_FIXED_PERFORMANCE = 7,
    YAS_HINT_LOW_POWER = 8,
    YAS_HINT_EXPENSIVE_RENDERING = 9,
    YAS_HINT_DISPLAY_INACTIVE = 10,
    YAS_HINT_GAME = 11,
    YAS_HINT_GAME_LOADING = 12,
    YAS_HINT_DOUBLE_TAP_TO_WAKE = 13,
    YAS_HINT_AUDIO_STREAMING_LOW_LATENCY = 14,
    YAS_HINT_DEVICE_IDLE = 15,
    YAS_HINT_INTERACTIVE = 16,
};

typedef struct YasNodeWriteOp {
    uint8_t node_id;
    uint8_t len;
    uint8_t payload[96];
} YasNodeWriteOp;

typedef struct YasWorkDuration {
    int64_t timestamp_ns;
    int64_t duration_ns;
    int64_t cpu_duration_ns;
    int64_t gpu_duration_ns;
} YasWorkDuration;

typedef struct YasAdpfVoteResult {
    uint16_t uclamp_min;
    uint16_t uclamp_max;
    uint8_t janky_level;
    uint8_t valid;
    int64_t stale_deadline_ns;
} YasAdpfVoteResult;

void yas_power_init(void);
int64_t yas_power_preferred_rate_ns(void);

void yas_power_update_ceilings(const uint32_t* sysfs_max_4,
                               const uint8_t* pentas_caps_ptr,
                               size_t pentas_caps_len,
                               uint32_t gpu_max_hz);

int32_t yas_power_lookup_hint(const uint8_t* name, size_t len);

size_t yas_power_set_hint(uint8_t hint_id,
                          uint8_t enabled,
                          int32_t duration_ms,
                          int64_t now_ms,
                          YasNodeWriteOp* out_ops,
                          size_t out_cap,
                          int64_t* out_next_deadline_ms);

size_t yas_power_tick(int64_t now_ms,
                      YasNodeWriteOp* out_ops,
                      size_t out_cap,
                      int64_t* out_next_deadline_ms);

uint32_t yas_power_active_mode_mask(void);

int32_t yas_adpf_create_session(uint8_t tag,
                                int64_t target_ns,
                                int64_t now_ns,
                                YasAdpfVoteResult* out_vote);
uint8_t yas_adpf_close_session(int32_t handle);
uint8_t yas_adpf_pause_session(int32_t handle);
uint8_t yas_adpf_resume_session(int32_t handle, int64_t now_ns, YasAdpfVoteResult* out_vote);
uint8_t yas_adpf_update_target(int32_t handle, int64_t target_ns);
uint8_t yas_adpf_report_actual(int32_t handle,
                               const YasWorkDuration* durations,
                               size_t count,
                               int64_t now_ns,
                               YasAdpfVoteResult* out_vote);
uint8_t yas_adpf_send_hint(int32_t handle,
                           uint8_t hint,
                           int64_t now_ns,
                           YasAdpfVoteResult* out_vote);
void yas_adpf_aggregate_handles(const int32_t* handles,
                                size_t count,
                                int64_t now_ns,
                                uint16_t* out_min,
                                uint16_t* out_max);
uint64_t yas_adpf_expire_stale(int64_t now_ns, int64_t* out_next_deadline_ns);
uint32_t yas_adpf_active_count(void);

size_t yas_power_fmt_u32(uint32_t val, uint8_t* buf, size_t cap);

#ifdef __cplusplus
}
#endif
