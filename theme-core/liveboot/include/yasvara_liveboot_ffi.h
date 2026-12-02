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

/** Opaque fixed-size LiveBoot console ring buffer (~12 KiB, zero heap allocations). */
typedef struct YasLiveBootState YasLiveBootState;

/** Returns exact byte size required for `YasLiveBootState`. */
size_t yas_liveboot_state_size(void);

/** Initializes a caller-owned `YasLiveBootState` buffer. */
void yas_liveboot_init(uint8_t* state_buf, size_t state_len, bool color_coded);

/**
 * Pushes a single raw log line (`dmesg` or `logcat`) into the ring buffer.
 * `is_kernel == true` classifies `<0>..<7>` kernel priority prefixes;
 * `is_kernel == false` classifies `E/`, `W/`, `I/`, `D/`, `V/` logcat tags.
 */
void yas_liveboot_push_line(
    uint8_t* state_buf,
    size_t state_len,
    const uint8_t* line,
    size_t line_len,
    bool is_kernel);

/**
 * Renders the scrolling monospace LiveBoot console into an RGBA8888 pixel buffer
 * (`width * height * 4` bytes). Zero heap allocations; safe for 30-60 Hz boot rendering.
 */
void yas_liveboot_render_rgba(
    const uint8_t* state_buf,
    size_t state_len,
    uint8_t* rgba_out,
    uint32_t width,
    uint32_t height,
    uint32_t scale);

#ifdef __cplusplus
}
#endif
