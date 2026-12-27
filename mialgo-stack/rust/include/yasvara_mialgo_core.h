// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MiaPaddingInfo {
    uint32_t width_align;
    uint32_t height_align;
    uint32_t plane_align;
} MiaPaddingInfo;

typedef struct MiaLenOffsetInfo {
    uint32_t num_planes;
    uint32_t stride;
    uint32_t scanline;
    uint32_t plane_len[3];
    uint32_t total_size;
} MiaLenOffsetInfo;

int32_t yasvara_mialgo_calc_offset(uint32_t format,
                                   uint32_t width,
                                   uint32_t height,
                                   uint32_t blob_size,
                                   const MiaPaddingInfo* pad,
                                   MiaLenOffsetInfo* out);

uint16_t yasvara_mialgo_float_to_half(float x);

uint32_t yasvara_mialgo_uf_find(uint32_t* parent, size_t len, uint32_t idx);

void yasvara_mialgo_uf_splice(uint32_t* parent,
                              size_t len,
                              uint32_t up_idx,
                              uint32_t down_idx,
                              uint32_t new_idx);

uint64_t yasvara_mialgo_qtimer_to_us(uint64_t ticks);

int32_t yasvara_mialgo_copy_plane_2d(uint8_t* dst,
                                     size_t dst_stride,
                                     const uint8_t* src,
                                     size_t src_stride,
                                     size_t width,
                                     size_t height);

void yasvara_mialgo_float_to_half_slice(const float* src, uint16_t* dst, size_t len);

uint32_t yasvara_mialgo_clamp_face_count(uint32_t count);

bool yasvara_mialgo_is_custom_format_supported(uint32_t format, bool debug_enabled);

bool yasvara_mialgo_concurrency_allowed(uint32_t op_mode, uint32_t format, bool meta_allows);

#ifdef __cplusplus
}
#endif
