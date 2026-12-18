// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_TOUCH_CMD_DATA_BUF_SIZE 256

// Mirrors Linux UAPI `struct common_data` in `uapi/touch/xiaomi_touch.h`.
// Layout: touch_id(0), cmd(1), mode(2..4), data_len(4..6), pad(6..8), data_buf(8..1032).
typedef struct yas_touch_common_data {
    int8_t touch_id;
    uint8_t cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t data_buf[YAS_TOUCH_CMD_DATA_BUF_SIZE];
} yas_touch_common_data_t;

// `enum common_data_cmd` from `uapi/touch/xiaomi_touch.h`.
enum yas_touch_common_cmd {
    YAS_TOUCH_CMD_SET_CUR_VALUE = 0,
    YAS_TOUCH_CMD_GET_CUR_VALUE = 1,
    YAS_TOUCH_CMD_GET_DEF_VALUE = 2,
    YAS_TOUCH_CMD_GET_MIN_VALUE = 3,
    YAS_TOUCH_CMD_GET_MAX_VALUE = 4,
    YAS_TOUCH_CMD_GET_MODE_VALUE = 5,
    YAS_TOUCH_CMD_RESET_MODE = 6,
    YAS_TOUCH_CMD_SET_LONG_VALUE = 7,
    YAS_TOUCH_CMD_SET_THP_IC_CUR_VALUE = 8,
    YAS_TOUCH_CMD_GET_THP_IC_CUR_VALUE = 9,
    YAS_TOUCH_CMD_SET_CMD_FOR_THP = 10,
    YAS_TOUCH_CMD_SET_CMD_FOR_DRIVER = 11,
};

// Key `enum common_data_mode` values from `uapi/touch/xiaomi_touch.h`.
enum yas_touch_mode {
    YAS_TOUCH_MODE_GAME = 0,
    YAS_TOUCH_MODE_ACTIVE = 1,
    YAS_TOUCH_MODE_UP_THRESHOLD = 2,
    YAS_TOUCH_MODE_TOLERANCE = 3,
    YAS_TOUCH_MODE_AIM_SENSITIVITY = 4,
    YAS_TOUCH_MODE_TAP_STABILITY = 5,
    YAS_TOUCH_MODE_EXPERT = 6,
    YAS_TOUCH_MODE_EDGE_FILTER = 7,
    YAS_TOUCH_MODE_PANEL_ORIENTATION = 8,
    YAS_TOUCH_MODE_REPORT_RATE = 9,
    YAS_TOUCH_MODE_FOD_ENABLE = 10,
    YAS_TOUCH_MODE_AOD_ENABLE = 11,
    YAS_TOUCH_MODE_DOUBLETAP = 14,
    YAS_TOUCH_MODE_GRIP = 15,
    YAS_TOUCH_MODE_NONUI = 17,
    YAS_TOUCH_MODE_PALM_SENSOR = 26,
    YAS_TOUCH_MODE_APP_AREA_INFO = 1097,
    YAS_TOUCH_MODE_GAMETURBO_BASE = 10000,
    YAS_TOUCH_MODE_GAMETURBO_PACKAGE = 10100,
    YAS_TOUCH_MODE_GAMETURBO_GAME_START = 10101,
    YAS_TOUCH_MODE_GAMETURBO_FOLLOWUP_LEVEL = 10102,
    // Reserved custom Yasvara THP control modes (non-colliding with stock 0..10102).
    YAS_TOUCH_MODE_YASVARA_BASE = 20000,
    YAS_TOUCH_MODE_YASVARA_INTERP_HZ = 20000,
    YAS_TOUCH_MODE_YASVARA_PRED_DAMPING = 20001,
    YAS_TOUCH_MODE_YASVARA_TELEMETRY_FLAGS = 20002,
    YAS_TOUCH_MODE_YASVARA_PROFILE = 20002,
    YAS_TOUCH_MODE_YASVARA_MAX = 20015,
};

// --- TouchFeature UAPI Builders ---

// Build a single-value common_data_t ioctl payload (SET_CUR_VALUE / GET_* / RESET_MODE).
// Returns 0 on success, negative errno (-EINVAL) on out-of-range arguments.
int32_t yas_touch_build_common_req(
    int32_t touch_id,
    uint8_t cmd,
    int32_t mode,
    int32_t value,
    yas_touch_common_data_t* out_req);

// Build a multi-value SET_LONG_VALUE common_data_t ioctl payload.
// Returns 0 on success, negative errno on invalid arguments.
int32_t yas_touch_build_long_req(
    int32_t touch_id,
    int32_t mode,
    int32_t len,
    const int32_t* values,
    size_t values_count,
    yas_touch_common_data_t* out_req);

// Extract valid length of `data_buf` returned by GET_MODE_VALUE (clamped to 256).
size_t yas_touch_extract_mode_values(
    const yas_touch_common_data_t* resp,
    int32_t* out_values,
    size_t max_out);

// --- Yasvara Custom THP Control Mode Helpers ---

// Returns 1 if `mode` is in the reserved Yasvara range (20000..=20015), 0 otherwise.
int32_t yas_touch_is_yasvara_mode(int32_t mode);

// Returns 1 if `value` is valid for `mode` (always 1 for non-Yasvara stock modes), 0 otherwise.
int32_t yas_touch_validate_mode_value(int32_t mode, int32_t value);

// Query (default, min, max) metadata for a reserved Yasvara mode.
// Returns 1 if `mode` is a Yasvara mode, 0 otherwise.
int32_t yas_touch_yasvara_mode_meta(
    int32_t mode,
    int32_t* out_def,
    int32_t* out_min,
    int32_t* out_max);

// --- TouchFeature State Engine (GameTurbo / Shadow Cache / Whitelist) ---

void yas_touch_feature_reset(void);

// Invalidate cached integer and string entries for (touch_id, mode) on modeReset.
void yas_touch_feature_invalidate_mode(int32_t touch_id, int32_t mode);

// Record a successfully set mode value in the zero-alloc shadow cache.
void yas_touch_feature_record_mode(int32_t touch_id, int32_t mode, int32_t value);

// Lookup cached value (used as fallback when kernel rejects virtual modes).
// Returns 1 if found (writes *out_value), 0 if not cached.
int32_t yas_touch_feature_lookup_mode(int32_t touch_id, int32_t mode, int32_t* out_value);

// Store per-(touch_id, mode) string payload. Applies package-name sanitization only
// for mode 10100 (GAMETURBO_PACKAGE); preserves structured payloads verbatim for other modes.
// Returns bytes written to out_buf (excluding NUL terminator).
size_t yas_touch_feature_set_package(
    int32_t touch_id,
    int32_t mode,
    const uint8_t* pkg_ptr,
    size_t pkg_len,
    uint8_t* out_buf,
    size_t out_cap);

// Retrieve current active package name (touch_id 0, mode 10100). Returns bytes written.
size_t yas_touch_feature_get_package(uint8_t* out_buf, size_t out_cap);

// Retrieve stored string payload for a specific (touch_id, mode). Returns bytes written.
size_t yas_touch_feature_get_mode_string(
    int32_t touch_id,
    int32_t mode,
    uint8_t* out_buf,
    size_t out_cap);

// Build a compact JSON whitelist string for the requested modes (fallback when
// `/odm/etc/touch/gameturbotool*.json` is absent). Returns bytes written.
size_t yas_touch_feature_format_whitelist(
    int32_t touch_id,
    const int32_t* modes,
    size_t modes_len,
    uint8_t* out_buf,
    size_t out_cap);

// Trim & sanitize raw `/sys/class/touch/touch_dev/abnormal_event` bytes.
// Returns bytes written (excluding NUL).
size_t yas_touch_sanitize_event(
    const uint8_t* raw_ptr,
    size_t raw_len,
    uint8_t* out_buf,
    size_t out_cap);

// --- Palm / Large-Area Detect Sensor Engine ---

void yas_touch_palm_reset(void);

// Feed raw bytes read from `/sys/class/touch/touch_dev/palm_sensor`.
// Returns 1 if a new on-change event should be emitted (writing *out_val),
// 0 if unchanged or unparseable.
int32_t yas_touch_palm_parse(
    const uint8_t* buf,
    size_t len,
    float* out_val);

#ifdef __cplusplus
}
#endif
