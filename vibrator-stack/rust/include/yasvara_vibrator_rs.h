// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// /dev/si_haptic kernel mmap ABI
#define YAS_SIH_BUF_VALID 0x55u
#define YAS_SIH_BUF_COUNT 16
#define YAS_SIH_BUF_DATA 1000
#define YAS_SIH_UNITY_GAIN 0x80u
#define YAS_SIH_SAMPLE_RATE 24000
#define YAS_SIH_FOLLOW_CHUNK 120

// Chip RAM & Yasvara private channels
#define YAS_VIB_RAM_WAVES 10
#define YAS_VIB_RAM_HEAVY_CLICK 5
#define YAS_VIB_DRIVE_CHANNEL_ID 0x4D
#define YAS_VIB_TEXTURE_BASE_ID 0x100
#define YAS_VIB_RESKIN_BASE_ID 0x5200
#define YAS_VIB_BOOST_CHANNEL_ID 0x5300
#define YAS_VIB_RESKIN_COUNT 9
#define YAS_VIB_MAX_COMPOSE_STEPS 256

#define YAS_VIB_KNEE_NORMAL 0.28f
#define YAS_VIB_KNEE_FIRM 0.40f
#define YAS_VIB_KNEE_STRONG 0.55f

#pragma pack(push, 4)
typedef struct YasSihMmapBuf {
    volatile uint8_t status;
    uint8_t bit;
    int16_t length;
    uint32_t reserve;
    uint64_t kernel_next;
    uint64_t user_next;
    uint8_t data[YAS_SIH_BUF_DATA];
} YasSihMmapBuf;
#pragma pack(pop)

typedef struct YasComposeStep {
    int32_t delay_ms;
    int32_t primitive;
    float scale;
} YasComposeStep;

typedef struct YasCompositionCursor {
    YasComposeStep steps[YAS_VIB_MAX_COMPOSE_STEPS];
    size_t step_count;
    size_t step_idx;
    size_t delay_rem;
    size_t wave_pos;
    float knee;
    float effective_boost;
    uint8_t stock_only;
} YasCompositionCursor;

typedef struct YasFollowState {
    float phase;
    float wanted;
    int32_t kick_left;
    int32_t brake_left;
    float kick_amp;
    float brake_amp;
    int64_t silent_ns;
} YasFollowState;

typedef struct YasRingWatch {
    int64_t stall_ns;
    int64_t since_ns;
    int32_t queued;
} YasRingWatch;

typedef struct YasHentakHitDetector {
    float last_level;
    int64_t last_hit_ns;
} YasHentakHitDetector;

void yas_vib_init(uint32_t f0_tenths, const uint8_t* boost_raw, size_t boost_len, int64_t now_ns);
float yas_vib_get_f0(void);
float yas_vib_get_boost_volts(void);

int32_t yas_vib_load_bank(const uint8_t* data, size_t len);
int32_t yas_vib_bank_count(void);
uint32_t yas_vib_bank_crc32c(void);
int32_t yas_vib_bank_duration_ms(int32_t wave);

float yas_vib_coil_rise_c(int64_t now_ns);
float yas_vib_coil_boost_keep(int64_t now_ns);

int32_t yas_vib_strength_to_ff_mag(int32_t strength);
float yas_vib_strength_to_scale(int32_t strength);
int16_t yas_vib_amplitude_to_ff_gain(float amplitude);
int16_t yas_vib_scale_to_ff_mag(float scale);
int32_t yas_vib_ram_id_for_primitive(int32_t primitive, const int32_t* reskin);
int32_t yas_vib_primitive_duration_ms(int32_t primitive, const int32_t* reskin, float boost,
                                      int64_t now_ns);

void yas_vib_compose_init(YasCompositionCursor* cursor, const YasComposeStep* steps,
                          size_t step_count, float knee, float boost, int64_t now_ns,
                          const int32_t* reskin);
size_t yas_vib_compose_render_chunk(YasCompositionCursor* cursor, const int32_t* reskin,
                                    int64_t now_ns, int8_t* dst_i8, size_t max_samples);

void yas_vib_follow_reset(YasFollowState* state);
int32_t yas_vib_follow_render_chunk(YasFollowState* state, float level, float knee, int64_t now_ns,
                                    int8_t* dst_i8);

void yas_vib_ring_watch_reset(YasRingWatch* w, int64_t stall_ns, int64_t now_ns);
int32_t yas_vib_ring_watch_stalled(YasRingWatch* w, int32_t pending, int64_t now_ns);
void yas_vib_ring_watch_queued(YasRingWatch* w);

void yas_vib_hit_detector_reset(YasHentakHitDetector* d);
int32_t yas_vib_hit_detector_update(YasHentakHitDetector* d, float level, int64_t now_ns);

uint32_t yas_vib_crc32c(uint32_t init, const uint8_t* data, size_t len);
void yas_vib_quantize_f32_to_i8(const float* src, size_t len, float gain, int8_t* dst);
void yas_vib_scale_clamp_f32(float* buf, size_t len, float gain);
float yas_vib_sum_squares_f32(const float* src, size_t len);

#ifdef __cplusplus
}
#endif
