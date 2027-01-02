// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// QshEventPod::kind discriminants
#define YAS_QSH_EVENT_DATA_F32        ((uint8_t)0)
#define YAS_QSH_EVENT_VEC3            ((uint8_t)1)
#define YAS_QSH_EVENT_VEC4            ((uint8_t)2)
#define YAS_QSH_EVENT_UNCAL           ((uint8_t)3)
#define YAS_QSH_EVENT_SCALAR          ((uint8_t)4)
#define YAS_QSH_EVENT_STEP_COUNTER    ((uint8_t)5)
#define YAS_QSH_EVENT_META_FLUSH      ((uint8_t)6)
#define YAS_QSH_EVENT_ADDITIONAL_INFO ((uint8_t)7)

typedef struct QshSuidPod {
    uint64_t low;
    uint64_t high;
} QshSuidPod;

typedef struct QshSensorInfoPod {
    int32_t handle;
    int32_t sensor_type;
    int32_t version;
    int32_t min_delay;
    int32_t max_delay;
    uint32_t fifo_reserved_event_count;
    uint32_t fifo_max_event_count;
    uint32_t flags;
    float max_range;
    float resolution;
    float power;
    uint32_t _pad;
    char name[96];
    char vendor[64];
    char type_as_string[64];
    char required_permission[64];
} QshSensorInfoPod;

typedef struct QshEventPod {
    int64_t timestamp;
    int32_t sensor_handle;
    int32_t sensor_type;
    float data[16];
    uint64_t step_count;
    uint32_t aux_u32;
    uint8_t kind;
    int8_t status;
    uint8_t is_wakeup;
    uint8_t data_len;
} QshEventPod;

typedef struct QshAbiSizes {
    size_t sensor_info_size;
    size_t event_size;
    size_t suid_size;
} QshAbiSizes;

typedef struct QshSubHalHandle QshSubHalHandle;
typedef struct QshClientHandle QshClientHandle;

typedef void (*YasQshSubHalPostEventsFn)(void* ctx,
                                         const QshEventPod* events,
                                         size_t count,
                                         uint8_t wakeup);

typedef void (*YasQshRespCbFn)(void* ctx, uint32_t resp_val, uint64_t cookie);
typedef void (*YasQshErrCbFn)(void* ctx, int32_t err);
typedef void (*YasQshEvtCbFn)(void* ctx, const uint8_t* data, size_t len, uint64_t cookie);
typedef void (*YasQshSuidVisitFn)(void* ctx,
                                  const uint8_t* data_type_ptr,
                                  size_t data_type_len,
                                  const QshSuidPod* suids_ptr,
                                  size_t suids_len);

void yasvara_qsh_abi_sizes(QshAbiSizes* out);

// SubHAL V2.1 (`sensors.qsh.so`)
QshSubHalHandle* yasvara_qsh_subhal_create(void);
void yasvara_qsh_subhal_destroy(QshSubHalHandle* handle);
int32_t yasvara_qsh_subhal_initialize(QshSubHalHandle* handle,
                                      YasQshSubHalPostEventsFn post_cb,
                                      void* user_ctx);
size_t yasvara_qsh_subhal_get_sensors_count(const QshSubHalHandle* handle);
size_t yasvara_qsh_subhal_get_sensors_list(const QshSubHalHandle* handle,
                                           QshSensorInfoPod* out_buf,
                                           size_t cap);
int32_t yasvara_qsh_subhal_activate(QshSubHalHandle* handle,
                                    int32_t sensor_handle,
                                    uint8_t enabled);
int32_t yasvara_qsh_subhal_batch(QshSubHalHandle* handle,
                                 int32_t sensor_handle,
                                 int64_t sampling_period_ns,
                                 int64_t max_report_latency_ns);
int32_t yasvara_qsh_subhal_flush(QshSubHalHandle* handle, int32_t sensor_handle);
size_t yasvara_qsh_subhal_debug(const QshSubHalHandle* handle,
                                const uint8_t* arg_ptr,
                                size_t arg_len,
                                uint8_t* out_buf,
                                size_t out_cap);

// `libqsh.so` client & SUID codec
QshClientHandle* yasvara_qsh_client_create(void);
void yasvara_qsh_client_destroy(QshClientHandle* handle);
int32_t yasvara_qsh_client_register_cb(QshClientHandle* handle,
                                       uint64_t suid_low,
                                       uint64_t suid_high,
                                       YasQshRespCbFn resp_cb,
                                       YasQshErrCbFn err_cb,
                                       YasQshEvtCbFn evt_cb,
                                       void* user_ctx);
int32_t yasvara_qsh_client_send_request(QshClientHandle* handle,
                                        uint64_t suid_low,
                                        uint64_t suid_high,
                                        uint8_t use_jumbo,
                                        const uint8_t* pb_ptr,
                                        size_t pb_len);
size_t yasvara_qsh_encode_suid_req(const uint8_t* dt_ptr,
                                   size_t dt_len,
                                   uint8_t default_only,
                                   uint8_t* out_buf,
                                   size_t out_cap);
int32_t yasvara_qsh_decode_suid_event(const uint8_t* pb_ptr,
                                      size_t pb_len,
                                      YasQshSuidVisitFn cb,
                                      void* user_ctx);
uint8_t yasvara_qsh_is_glink_supported(void);

#ifdef __cplusplus
}  // extern "C"
#endif
