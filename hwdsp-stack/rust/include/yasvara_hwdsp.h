/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YASVARA_HWDSP_AR_BUF_CAP 0x1930u

/* Audio output route identifiers. */
#define YASVARA_HWDSP_ROUTE_SPEAKER_LANDSCAPE 0u
#define YASVARA_HWDSP_ROUTE_SPEAKER_PORTRAIT  1u
#define YASVARA_HWDSP_ROUTE_HEADPHONE         2u
#define YASVARA_HWDSP_ROUTE_BLUETOOTH         3u
#define YASVARA_HWDSP_ROUTE_USB               4u

/* Opaque fixed-size state storage (4096 bytes, 8-byte aligned). */
typedef struct YasvaraHwDspStorage {
    uint64_t opaque[512];
} YasvaraHwDspStorage;

void yasvara_hwdsp_init(YasvaraHwDspStorage* ctx);
int32_t yasvara_hwdsp_set_route(YasvaraHwDspStorage* ctx, uint32_t route_id);
int32_t yasvara_hwdsp_set_enabled(YasvaraHwDspStorage* ctx, bool enabled);
bool yasvara_hwdsp_is_enabled(const YasvaraHwDspStorage* ctx);
int32_t yasvara_hwdsp_set_volume_q4(YasvaraHwDspStorage* ctx, int32_t vol_q4);

int32_t yasvara_hwdsp_apply_payload(YasvaraHwDspStorage* ctx, const uint8_t* data, size_t len);
size_t yasvara_hwdsp_build_enable_pkt(bool enabled, uint8_t* out, size_t out_cap);
size_t yasvara_hwdsp_build_volume_pkt(int32_t vol_q4, uint8_t* out, size_t out_cap);
size_t yasvara_hwdsp_build_commit_pkt(const YasvaraHwDspStorage* ctx, uint8_t* out, size_t out_cap);
size_t yasvara_hwdsp_live_to_cache_pkt(uint8_t* buf, size_t buf_cap, size_t live_len);
size_t yasvara_hwdsp_dump_state(const YasvaraHwDspStorage* ctx, uint8_t* out, size_t out_cap);

#ifdef __cplusplus
}
#endif
