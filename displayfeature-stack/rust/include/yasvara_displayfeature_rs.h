// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Binder transaction classification for `BnDisplayFeatureControl::onTransact`.
#define YAS_DF_TX_UNKNOWN 0
#define YAS_DF_TX_SET_FUNCTION 1
#define YAS_DF_TX_NOTIFY 2
#define YAS_DF_TX_SET_FEATURE 3

// Feature dispatch actions returned by `yas_df_map_feature`.
#define YAS_DF_ACT_DROP 0
#define YAS_DF_ACT_FORWARD 1

typedef struct YasDfFeatureCmd {
    int32_t display_id;
    int32_t case_id;
    int32_t mode_id;
    int32_t cookie;
    uint32_t status_mask;
    uint8_t update_status;
} YasDfFeatureCmd;

bool yas_df_is_allowed_uid(int32_t uid);
int32_t yas_df_classify_tx(uint32_t code);
int32_t yas_df_map_feature(int32_t display_id,
                           int32_t case_id,
                           int32_t mode_id,
                           int32_t cookie,
                           YasDfFeatureCmd* out_cmd);

#ifdef __cplusplus
}
#endif
