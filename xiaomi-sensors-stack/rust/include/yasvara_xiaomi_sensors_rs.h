// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_XS_MAX_SENSORS 3u

#define YAS_XS_KIND_TAP 0u
#define YAS_XS_KIND_UDFPS 1u

#define YAS_XS_TYPE_DOUBLE_TAP 0x10001u
#define YAS_XS_TYPE_SINGLE_TAP 0x10002u
#define YAS_XS_TYPE_UDFPS 0x10003u

typedef struct YasXsParsedEvent {
    uint8_t triggered;
    uint8_t reserved[3];
    float x;
    float y;
} YasXsParsedEvent;

YasXsParsedEvent yas_xs_parse_tap(const uint8_t* buf, size_t len);
YasXsParsedEvent yas_xs_parse_udfps(const uint8_t* buf, size_t len);
uint8_t yas_xs_should_write_enable(uint8_t kind, uint8_t enable);

#ifdef __cplusplus
}
#endif
