/* SPDX-FileCopyrightText: The Yasvara Project */
/* SPDX-License-Identifier: Apache-2.0 */

#ifndef THP_OSS_ALG_H
#define THP_OSS_ALG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define THP_OSS_ROWS        18
#define THP_OSS_COLS        39
#define THP_OSS_STRIDE      40
#define THP_OSS_SELF_LEN    57
#define THP_OSS_MAX_FINGERS 10
#define THP_OSS_MAX_SLOTS   12
#define THP_OSS_SCREEN_W    1280
#define THP_OSS_SCREEN_H    2772
#define THP_OSS_SUPER_RES   100

/* Panel IDs for thp_oss_alg_configure() */
#define THP_OSS_PANEL_TIANMA 25
#define THP_OSS_PANEL_CSOT   5

/* HalReportPoint::point_action values */
#define THP_OSS_ACTION_NONE (-1)
#define THP_OSS_ACTION_DOWN 0
#define THP_OSS_ACTION_MOVE 1
#define THP_OSS_ACTION_UP   2

/* Yasvara custom mode IDs for thp_oss_alg_set_mode() */
#define THP_OSS_MODE_INTERP_TARGET_HZ 20000
#define THP_OSS_MODE_PRED_DAMPING     20001
#define THP_OSS_MODE_TOUCH_PROFILE    20002
#define THP_OSS_MODE_TELEMETRY_FLAGS  THP_OSS_MODE_TOUCH_PROFILE

/* Touch DSP profile values for THP_OSS_MODE_TOUCH_PROFILE (20002) */
#define THP_OSS_TOUCH_PROFILE_BALANCED 0
#define THP_OSS_TOUCH_PROFILE_FPS      1
#define THP_OSS_TOUCH_PROFILE_MOBA     2

/* Exact 56-byte HAL report point layout matching libtouchreport_hal.so */
typedef struct HalReportPoint {
    int32_t input_style;   /* +0x00: 0 = finger, 1 = stylus */
    int32_t x;             /* +0x04: 0..127999 (px * 100) */
    int32_t y;             /* +0x08: 0..277199 (px * 100) */
    int32_t prop[10];      /* +0x0c: [0]=slot_id [1]=major [2]=minor [3]=orient
                            *        [4]=pressure [5]=area [6]=fod_flag
                            *        [7]=palm_flag [8]=aod_slot9_isolated [9]=rsv */
    int32_t point_action;  /* +0x34: 0=DOWN, 1=MOVE, 2=UP, -1=NONE */
} HalReportPoint;

#if defined(__cplusplus)
static_assert(sizeof(HalReportPoint) == 56, "HalReportPoint must be 56 bytes");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(HalReportPoint) == 56, "HalReportPoint must be 56 bytes");
#endif

typedef struct ThpOssAlgContext ThpOssAlgContext;

/*
 * Acquire a static zero-allocation algorithm instance (slot pool).
 * Returns NULL if no static context slot is available.
 */
ThpOssAlgContext *thp_oss_alg_create(void);

/*
 * Release an algorithm instance previously acquired via thp_oss_alg_create().
 */
void thp_oss_alg_destroy(ThpOssAlgContext *ctx);

/*
 * Configure panel profile (THP_OSS_PANEL_TIANMA = 25, THP_OSS_PANEL_CSOT = 5)
 * and reset internal baseline/tracking/edge/FOD/interpolator state.
 * Returns 0 on success, negative errno on error.
 */
int32_t thp_oss_alg_configure(ThpOssAlgContext *ctx, uint32_t panel_vendor_id);

/*
 * Dispatch stock Xiaomi THP modes (0, 2..8, 10, 202, 203, 1011, 1051..1055,
 * 1085, 10100) and Yasvara custom modes (20000, 20001, 20002).
 * Returns >= 0 on success (1 if command should also be forwarded to IC),
 * or negative errno on error.
 */
int32_t thp_oss_alg_set_mode(ThpOssAlgContext *ctx, int32_t mode, int32_t value);

/*
 * Process one raw mutual-cap (18*39 = 702 int16s) + self-cap (57 int16s) frame.
 * - now_us: monotonic timestamp in microseconds.
 * - is_resume_aod: non-zero during AOD/suspend wake (enables Slot 9 FOD isolation).
 * - out_points: caller buffer of at least max_out (typically 10) HalReportPoint entries.
 * - out_fod_status: optional pointer receiving current FOD status (0 or 1).
 * - out_bypass_interp: optional pointer set to 1 when DOWN/UP/FOD requires immediate flush.
 * Returns number of reported points (0..10), or negative errno on error.
 */
int32_t thp_oss_alg_process_frame(
    ThpOssAlgContext *ctx,
    const int16_t *mc_raw_18x39,
    size_t mc_len,
    const int16_t *sc_raw_57,
    size_t sc_len,
    uint64_t now_us,
    uint32_t is_resume_aod,
    HalReportPoint *out_points,
    size_t max_out,
    int32_t *out_fod_status,
    int32_t *out_bypass_interp);

/*
 * Evaluate zero-overshoot adaptive PCHIP interpolator at sub-tick index
 * `sub_step` in [1 .. multiplier] (e.g. 1..2 for 480Hz, 1..8 for 1920Hz).
 * Returns number of interpolated points written to `out_points`, or negative errno.
 */
int32_t thp_oss_alg_interpolate_step(
    const ThpOssAlgContext *ctx,
    uint32_t sub_step,
    HalReportPoint *out_points,
    size_t max_out);

/*
 * Returns the last recorded per-frame processing duration in nanoseconds
 * (or 0 if host timing hooks are not provided in no_std mode).
 */
uint64_t thp_oss_alg_last_timing_ns(const ThpOssAlgContext *ctx);

#ifdef __cplusplus
}
#endif

#endif /* THP_OSS_ALG_H */
