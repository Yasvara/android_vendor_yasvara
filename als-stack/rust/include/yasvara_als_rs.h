// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_ALS_MAX_OLED_LUT 32

typedef struct YasAlsCali {
  float coefs[7];
  float scale;
  float max_brightness;
  float oled_als_max;
  float oled_ir_max;
  float oled_gamma;
  float oled_lut_dbv[YAS_ALS_MAX_OLED_LUT];
  float oled_lut_als[YAS_ALS_MAX_OLED_LUT];
  float oled_lut_ir[YAS_ALS_MAX_OLED_LUT];
  uint8_t oled_lut_len;
  uint8_t valid;
} YasAlsCali;

typedef struct YasAlsSample {
  float raw_als;
  float raw_ir;
  float raw_ch2;
  float brightness_dbv;
  float back_lux;
  uint64_t timestamp_ms;
  uint8_t screen_on;
} YasAlsSample;

typedef struct YasAlsOutput {
  float lux;
  uint8_t should_emit;
  uint32_t suggested_period_ms;
} YasAlsOutput;

void yas_als_init_default(void);
uint8_t yas_als_load_cali_json(const uint8_t *json_ptr, size_t json_len, YasAlsCali *out_cali);
void yas_als_reset(void);
int32_t yas_als_process(const YasAlsSample *sample, YasAlsOutput *out);
size_t yas_als_encode_set_lux(uint64_t suid_low, uint64_t suid_high, float lux,
                              uint8_t *out_buf, size_t out_cap);
size_t yas_als_encode_set_backlight(uint64_t suid_low, uint64_t suid_high, uint32_t backlight,
                                    uint8_t *out_buf, size_t out_cap);

#ifdef __cplusplus
}
#endif
