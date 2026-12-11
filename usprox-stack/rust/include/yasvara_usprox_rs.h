// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Wire protocol constants verified from Onyx `sensors.ultrasoundproximity.so`
// (`sns_handle_aud_client_sock` over `audio_us_socket_1`).
#define YAS_USPROX_PACKET_SIZE 72U
#define YAS_USPROX_MIN_PACKET_SIZE 9U
#define YAS_USPROX_CMD_EVENT 0xA2U
#define YAS_USPROX_DISTANCE_OFFSET 8U

// SensorInfo timing bounds (microseconds -> nanoseconds).
#define YAS_USPROX_MIN_DELAY_US 200000
#define YAS_USPROX_MAX_DELAY_US 1000000
#define YAS_USPROX_FIFO_RESERVED 100U
#define YAS_USPROX_FIFO_MAX 40960U

// Return codes for `yas_usprox_parse_packet`.
#define YAS_USPROX_EMIT 1
#define YAS_USPROX_DUPLICATE 0
#define YAS_USPROX_ERR_SHORT -1
#define YAS_USPROX_ERR_CMD -2
#define YAS_USPROX_ERR_DIST -3

typedef struct YasUsProxState {
    uint8_t has_last;
    uint8_t last_code;
} YasUsProxState;

void yas_usprox_reset(YasUsProxState* state);

int32_t yas_usprox_parse_packet(YasUsProxState* state,
                                const uint8_t* buf,
                                size_t len,
                                float* out_distance);

int64_t yas_usprox_clamp_period_ns(int64_t period_ns);

#ifdef __cplusplus
}
#endif
