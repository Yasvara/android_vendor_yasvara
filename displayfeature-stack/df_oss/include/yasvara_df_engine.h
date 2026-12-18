// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Public C ABI for `libyasvara_df_engine` (DisplayFeature OSS Engine).

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "yasvara_df_dsp_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

// System property controlling DisplayFeature execution backend:
//   "oss"    -> compute & apply via OSS mi_disp + mistcservice/qservice
//   "shadow" -> compute OSS outputs & log diffs without touching hardware
//   "stock"  -> bypass OSS writes (legacy fallback)
#define YAS_DF_BACKEND_PROP "persist.vendor.df.backend"

typedef enum YasvaraDfBackendMode {
    YAS_DF_BACKEND_STOCK = 0,
    YAS_DF_BACKEND_SHADOW = 1,
    YAS_DF_BACKEND_OSS = 2,
} YasvaraDfBackendMode;

// Feature case IDs matching stock `DisplayFeatureHal::setFeatureEnable`
// and `yasvara_displayfeature_rs`.
typedef enum YasvaraDfCaseId {
    YAS_DF_CASE_AUTO_COLOR = 0,
    YAS_DF_CASE_INCREASED_CONTRAST = 1,
    YAS_DF_CASE_STANDARD = 2,
    YAS_DF_CASE_EYECARE = 3,
    YAS_DF_CASE_NIGHT_MODE = 9,
    YAS_DF_CASE_SUNLIGHT = 10,
    YAS_DF_CASE_DC_BACKLIGHT = 20,
    YAS_DF_CASE_EXPERT = 26,
    YAS_DF_CASE_TRUE_TONE = 32,
    YAS_DF_CASE_SDR2HDR = 38,
    YAS_DF_CASE_GAME_CONTRAST = 0x46,
    YAS_DF_CASE_KELIR_LUT = 0x53,
} YasvaraDfCaseId;

// Message index values for `sendMessage` (matching `DisplayFeatureHal::sendMessage`).
typedef enum YasvaraDfMsgIndex {
    YAS_DF_MSG_BRIGHTNESS = 5,
    YAS_DF_MSG_HDR = 10,
    YAS_DF_MSG_DISPLAY_STATE = 13,
    YAS_DF_MSG_10BIT = 0x21,
    YAS_DF_MSG_DITHER = 0x29,
    YAS_DF_MSG_LHBM_STATE = 0xF0,  // Internal/callback FOD LHBM active notification
} YasvaraDfMsgIndex;

// Callback listener signature matching `displayfeature.default.so` / AIDL service.
typedef void (*YasvaraDfListenerFn)(int32_t case_id,
                                    int32_t value,
                                    float red,
                                    float green,
                                    float blue);

// Opaque engine instance handle.
typedef struct YasvaraDfEngine YasvaraDfEngine;

// Primary C ABI singleton accessor.
YasvaraDfEngine* getDisplayFeatureInstance(void);

// Backend mode selection (parses `persist.vendor.df.backend` on init).
YasvaraDfBackendMode yasvara_df_parse_backend_mode(const char* value);
YasvaraDfBackendMode yasvara_df_get_backend_mode(const YasvaraDfEngine* engine);
void yasvara_df_set_backend_mode(YasvaraDfEngine* engine, YasvaraDfBackendMode mode);

// Core DisplayFeature C hooks (drop-in entry points for displayfeature.default.so).
int32_t yasvara_df_set_feature(YasvaraDfEngine* engine,
                               int32_t display_id,
                               int32_t case_id,
                               int32_t mode_id,
                               int32_t cookie);

int32_t yasvara_df_set_function(YasvaraDfEngine* engine,
                                int32_t display_id,
                                int32_t case_id,
                                int32_t mode_id,
                                int32_t cookie);

int32_t yasvara_df_send_message(YasvaraDfEngine* engine,
                                int32_t index,
                                int32_t value,
                                const char* cmd);

int32_t yasvara_df_set_game_name(YasvaraDfEngine* engine,
                                 int32_t display_id,
                                 int32_t case_id,
                                 int32_t mode_id,
                                 const char* pkg_name);

void yasvara_df_set_listener(YasvaraDfEngine* engine, YasvaraDfListenerFn listener);

// Explicit FOD/LHBM isolation hook (never issues MI_DISP_IOCTL_SET_LOCAL_HBM).
int32_t yasvara_df_notify_lhbm_state(YasvaraDfEngine* engine, bool lhbm_active);
bool yasvara_df_is_lhbm_active(const YasvaraDfEngine* engine);

// Maps DisplayFeature mode ID to SDE/DSPP PP mode ID (matches libmi_dspp::setColorMode).
uint32_t yasvara_df_map_color_mode_to_pp(int32_t color_mode);

// Formats diagnostic state dump into `out_buf`, returning bytes written.
size_t yasvara_df_dump(const YasvaraDfEngine* engine,
                       bool dump_all,
                       char* out_buf,
                       size_t out_buf_len);

#ifdef __cplusplus
}  // extern "C"
#endif
