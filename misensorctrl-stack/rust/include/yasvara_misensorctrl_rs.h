// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_MSC_MAX_SLOTS 5U
#define YAS_MSC_MAX_DISPLAYS 2U
#define YAS_MSC_MAX_USERS 6U
#define YAS_MSC_MAX_CALLBACKS 20U

// Ghidra-verified Xiaomi custom Android sensor types.
#define YAS_MSC_SENSOR_LIGHT 5
#define YAS_MSC_SENSOR_SLOT3 0x1FA266F
#define YAS_MSC_SENSOR_SLOT4 0x1FA2672
#define YAS_MSC_SENSOR_SEC_LIGHT_DEFAULT 0x1FA2689
#define YAS_MSC_SENSOR_FOLD 0x1FA268F
#define YAS_MSC_SENSOR_CCT_FALLBACK 0x1FA2690
#define YAS_MSC_SENSOR_CCT_PRIMARY 0x1FA26A4

// Transition action returned by `yas_msc_apply_op`.
#define YAS_MSC_TRANS_NONE 0
#define YAS_MSC_TRANS_START 1
#define YAS_MSC_TRANS_STOP 2

typedef struct YasMscSensorSpec {
    int32_t primary_type;
    int32_t fallback_type;
    uint8_t wakeup;
    uint8_t valid;
} YasMscSensorSpec;

typedef struct YasMscTracker {
    uint8_t running[YAS_MSC_MAX_SLOTS][YAS_MSC_MAX_DISPLAYS];
    int32_t refcount[YAS_MSC_MAX_SLOTS][YAS_MSC_MAX_DISPLAYS];
    uint8_t active_users[YAS_MSC_MAX_SLOTS][YAS_MSC_MAX_USERS];
} YasMscTracker;

void yas_msc_tracker_init(YasMscTracker* tracker);
bool yas_msc_is_accepted_event_type(int32_t sensor_type);
YasMscSensorSpec yas_msc_resolve_slot(int32_t slot, int32_t display_id, int32_t sec_light_type);
int32_t yas_msc_update_user(YasMscTracker* tracker,
                            int32_t op,
                            int32_t slot,
                            int32_t display_id,
                            uint32_t user);
int32_t yas_msc_plan_transition(const YasMscTracker* tracker,
                                int32_t op,
                                int32_t slot,
                                int32_t display_id);
void yas_msc_set_running(YasMscTracker* tracker, int32_t slot, int32_t display_id, uint8_t running);
int32_t yas_msc_is_running(const YasMscTracker* tracker, uint32_t slot, int32_t display_id);
int32_t yas_msc_check_user(const YasMscTracker* tracker, int32_t slot, uint32_t user);
void yas_msc_set_user(YasMscTracker* tracker, int32_t slot, uint32_t user, uint8_t active);

#ifdef __cplusplus
}
#endif
