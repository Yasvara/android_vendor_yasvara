// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// 1. libsdmdal — Open-addressed FB-ID cache, EMV f32->i32 pack, QoS dominance
// ---------------------------------------------------------------------------

#define YAS_FB_CACHE_CAP 64

typedef struct YasFbIdCache {
  uint64_t keys[YAS_FB_CACHE_CAP];
  uint32_t fb_ids[YAS_FB_CACHE_CAP];
  uint32_t epochs[YAS_FB_CACHE_CAP];
  uint32_t clock;
  uint32_t count;
} YasFbIdCache;

uint64_t yas_fb_cache_make_key(uint64_t handle_id, uint64_t generation_id, uint32_t core_id);
void yas_fb_cache_init(YasFbIdCache *c);
uint32_t yas_fb_cache_get(YasFbIdCache *c, uint64_t key);
void yas_fb_cache_put(YasFbIdCache *c, uint64_t key, uint32_t fb_id);
void yas_fb_cache_evict(YasFbIdCache *c, uint64_t key);
void yas_fb_cache_clear(YasFbIdCache *c);

// Vectorizable f32->i32 EMV conversion (1644 elements).
void yas_dal_pack_emv_f32_to_i32(const float *src, int32_t *dst, size_t count);

// Returns true if candidate_core_ab > cached_core_ab.
bool yas_qos_should_update(uint64_t cached_core_ab, uint64_t candidate_core_ab);

// ---------------------------------------------------------------------------
// 2. libsdmcore — Single-pass Xiaomi layer scanner + O(1) CompManager table
// ---------------------------------------------------------------------------

// Bit 0: "[gxzw_anim]" (UDFPS animation), Bit 1: "ColorFade"
#define YAS_MI_LAYER_GXZW_ANIM (1u << 0)
#define YAS_MI_LAYER_COLOR_FADE (1u << 1)

uint32_t yas_scan_mi_layer_name(const uint8_t *name, size_t len);

#define YAS_COMP_DISPLAY_CAP 16

typedef struct YasCompDisplayTable {
  uintptr_t ptrs[YAS_COMP_DISPLAY_CAP];
} YasCompDisplayTable;

void yas_comp_table_init(YasCompDisplayTable *t);
void yas_comp_table_set(YasCompDisplayTable *t, uint32_t display_id, uintptr_t ctx);
uintptr_t yas_comp_table_get(const YasCompDisplayTable *t, uint32_t display_id);
void yas_comp_table_remove(YasCompDisplayTable *t, uint32_t display_id);

// ---------------------------------------------------------------------------
// 3. libsdmclient — Flat O(1)/cache-line LayerId table + linear Z-sort
// ---------------------------------------------------------------------------

#define YAS_LAYER_TABLE_CAP 64

typedef struct YasLayerIndexTable {
  uint64_t ids[YAS_LAYER_TABLE_CAP];
  uintptr_t ptrs[YAS_LAYER_TABLE_CAP];
  uint32_t count;
} YasLayerIndexTable;

typedef struct YasLayerZPair {
  uint32_t z;
  uint16_t idx;
  uint16_t pad;
} YasLayerZPair;

void yas_layer_table_init(YasLayerIndexTable *t);
bool yas_layer_table_insert(YasLayerIndexTable *t, uint64_t id, uintptr_t ptr);
uintptr_t yas_layer_table_find(const YasLayerIndexTable *t, uint64_t id);
bool yas_layer_table_remove(YasLayerIndexTable *t, uint64_t id);
void yas_layer_table_clear(YasLayerIndexTable *t);

// Insertion sort on (z, idx) pairs — O(N) on already-sorted frames.
void yas_sort_z_pairs(YasLayerZPair *pairs, size_t len);

// Per-SDMLayer 4-slot FIFO ring cache for immutable SnapAlloc buffer metadata.
#define YAS_SNAP_META_CACHE_CAP 4
#define YAS_SNAP_META_NAME_CAP 256
#define YAS_SNAP_META_UBWC_TILES 7

#define YAS_SNAP_META_FLAG_VIDEO (1u << 0)
#define YAS_SNAP_META_FLAG_SECURE (1u << 1)
#define YAS_SNAP_META_FLAG_SECURE_CAMERA (1u << 2)
#define YAS_SNAP_META_FLAG_SECURE_DISPLAY (1u << 3)
#define YAS_SNAP_META_FLAG_INTERLACE (1u << 4)
#define YAS_SNAP_META_FLAG_SINGLE_BUFFER (1u << 5)
#define YAS_SNAP_META_FLAG_HAS_REFRESH_RATE (1u << 6)
#define YAS_SNAP_META_FLAG_UBWC_VALID (1u << 7)
#define YAS_SNAP_META_FLAG_NAME_OVERFLOW (1u << 8)
#define YAS_SNAP_META_FLAG_FD_IS_DATA0 (1u << 9)

#define YAS_SNAP_META_MISS 0u
#define YAS_SNAP_META_HIT 1u
#define YAS_SNAP_META_DYNAMIC 2u

typedef struct YasSnapMetaSlot {
  uintptr_t handle_ptr;
  uint64_t buffer_id;
  uint64_t usage;
  int32_t base_format;
  int32_t format;
  uint32_t aligned_width;
  uint32_t aligned_height;
  uint32_t unaligned_width;
  uint32_t unaligned_height;
  uint32_t stride;
  uint32_t size;
  uint32_t frame_rate;
  uint32_t flags;
  uint32_t ubwc_tiles[YAS_SNAP_META_UBWC_TILES];
  uint16_t name_len;
  uint8_t dynamic_md;
  uint8_t valid;
  uint8_t name[YAS_SNAP_META_NAME_CAP];
} YasSnapMetaSlot;

typedef struct YasSnapMetaLookup {
  const YasSnapMetaSlot *slot;
  uint32_t index;
  uint8_t status;
  uint8_t _pad[3];
} YasSnapMetaLookup;

typedef struct YasSnapMetaCache {
  YasSnapMetaSlot slots[YAS_SNAP_META_CACHE_CAP];
  uint32_t next_slot;
} YasSnapMetaCache;

void yas_snap_meta_cache_init(YasSnapMetaCache *c);
YasSnapMetaLookup yas_snap_meta_cache_lookup_ptr(const YasSnapMetaCache *c,
                                                 uintptr_t handle_ptr);
YasSnapMetaLookup yas_snap_meta_cache_lookup_id(YasSnapMetaCache *c,
                                                uint64_t buffer_id,
                                                uintptr_t new_handle_ptr);
uint32_t yas_snap_meta_cache_put(YasSnapMetaCache *c, const YasSnapMetaSlot *entry);

// ---------------------------------------------------------------------------
// 4. composer-service — Flat 2D BufferSlotCache + MiHwcExtension helpers
// ---------------------------------------------------------------------------

#define YAS_BUF_CACHE_DISPLAYS 4
#define YAS_BUF_CACHE_LAYERS 64

typedef struct YasBufferSlotKey {
  uint64_t layer_id;
  uintptr_t entry_ptr;
} YasBufferSlotKey;

typedef struct YasBufferSlotCache {
  YasBufferSlotKey table[YAS_BUF_CACHE_DISPLAYS][YAS_BUF_CACHE_LAYERS];
  uint32_t counts[YAS_BUF_CACHE_DISPLAYS];
} YasBufferSlotCache;

void yas_buf_cache_init(YasBufferSlotCache *c);
uintptr_t yas_buf_cache_find(const YasBufferSlotCache *c, uint32_t disp_idx, uint64_t layer_id);
bool yas_buf_cache_put(YasBufferSlotCache *c, uint32_t disp_idx, uint64_t layer_id,
                       uintptr_t entry_ptr);
void yas_buf_cache_remove(YasBufferSlotCache *c, uint32_t disp_idx, uint64_t layer_id);
void yas_buf_cache_clear_display(YasBufferSlotCache *c, uint32_t disp_idx);

// Xiaomi IMiHwcExtension brightness/qsync mapping (matches Ghidra MiHwcExtensionAIDL).
bool yas_mi_brightness_to_float(int32_t level, float *out_f);
int32_t yas_mi_float_to_brightness(float val);
uint32_t yas_mi_qsync_to_sdm(int32_t mi_qsync_mode);


// ---------------------------------------------------------------------------
// 5. libsdmcore / libsdmclient — DPPS & DisplayFeature debounce gate +
//    STC 3D-LUT / PCC coherence guard (white-flash mitigation)
// ---------------------------------------------------------------------------

#define YAS_DPPS_DEFAULT_DEBOUNCE_MS 750u
#define YAS_COLOR_MODE_SRGB 7u
#define YAS_COLOR_MODE_DISPLAY_P3 9u

typedef struct YasDppsGate {
  uint64_t last_transition_ms;
  uint64_t debounce_ms;
  uint32_t last_color_mode;
  uint32_t last_render_intent;
  int32_t last_hdr_type;
  uint32_t suppressed_dpps_count;
  uint32_t suppressed_df_count;
  uint8_t last_hdr_present;
  uint8_t last_dpps_enabled;
  uint8_t initialized;
  uint8_t _pad;
} YasDppsGate;

typedef struct YasDppsGateInput {
  uint64_t now_ms;
  uint32_t color_mode;
  uint32_t render_intent;
  int32_t hdr_type;
  uint8_t hdr_present;
  uint8_t want_dpps_enable;
  uint8_t force_flush;
  uint8_t _pad;
} YasDppsGateInput;

typedef struct YasDppsGateDecision {
  uint8_t emit_dpps_ctrl;
  uint8_t dpps_enable;
  uint8_t emit_df_hdr;
  uint8_t suppressed_bounce;
} YasDppsGateDecision;

void yas_dpps_gate_init(YasDppsGate *gate, uint64_t debounce_ms);
bool yas_dpps_gate_eval(YasDppsGate *gate,
                        const YasDppsGateInput *inp,
                        YasDppsGateDecision *out);

#define YAS_STC_ACTION_COMMIT 0u
#define YAS_STC_ACTION_HOLD_LAST_GOOD_LUT 1u
#define YAS_STC_ACTION_REJECT_PCC 2u
#define YAS_STC_ACTION_HOLD_BOTH 3u
#define YAS_STC_MAX_HOLD_FRAMES 4u

typedef struct YasStcLutGuard {
  uint64_t last_good_lut_hash;
  uint64_t last_good_mode_key;
  uint32_t held_lut_count;
  uint32_t rejected_pcc_count;
  uint32_t consecutive_missing;
  uint8_t has_valid_lut;
  uint8_t in_calibration_mode;
  uint8_t _pad[2];
} YasStcLutGuard;

typedef struct YasStcFrameObs {
  uint64_t mode_key;
  uint64_t lut_hash;
  float pcc_r;
  float pcc_g;
  float pcc_b;
  uint8_t gamut_present;
  uint8_t gamut_enabled;
  uint8_t pcc_present;
  uint8_t is_native_mode;
} YasStcFrameObs;

void yas_stc_guard_init(YasStcLutGuard *guard);
void yas_stc_guard_set_calibration(YasStcLutGuard *guard, bool in_calibration);
uint64_t yas_stc_hash_lut(const uint8_t *data, size_t len);
uint8_t yas_stc_guard_eval(YasStcLutGuard *guard, const YasStcFrameObs *obs);


// ============================================================================
// Draw-Method & Fence-Offset Policy (cold-path only, 0 ns/frame)
// ============================================================================
#define YAS_DISP_TYPE_BUILTIN 0u
#define YAS_DISP_TYPE_PLUGGABLE 1u
#define YAS_DISP_TYPE_VIRTUAL 2u

#define YAS_DRAW_DEFAULT 0u
#define YAS_DRAW_UNIFIED 1u
#define YAS_DRAW_UNIFIED_GPU_TARGET 2u

#define YAS_PROP_UNSET (-1)

typedef struct YasDrawPolicyIn {
  int32_t prop_override;
  uint8_t is_video_mode;
  uint8_t display_type;
  uint8_t client_req_method;
  uint8_t power_transition;
  uint8_t _pad[4];
} YasDrawPolicyIn;

typedef struct YasDrawPolicyOut {
  uint8_t unified_draw_supported;
  uint8_t draw_method;
  uint8_t retire_fence_offset;
  uint8_t force_sync_commit;
} YasDrawPolicyOut;

int32_t yas_draw_policy_eval(const YasDrawPolicyIn *inp, YasDrawPolicyOut *out);

// ============================================================================
// Upstream Color-Mode Ping-Pong Debouncer + Post-Blend Asset Classifier
// ============================================================================
#define YAS_DEFAULT_DOWNGRADE_DWELL_MS 1500ULL

#define YAS_PP_BIT_GAMUT (1u << 0)
#define YAS_PP_BIT_IGC (1u << 1)
#define YAS_PP_BIT_GC (1u << 2)
#define YAS_PP_BIT_PCC (1u << 3)
#define YAS_PP_BIT_PA_6ZONE (1u << 4)
#define YAS_PP_MASK_ALL_LUT \
  (YAS_PP_BIT_GAMUT | YAS_PP_BIT_IGC | YAS_PP_BIT_GC | YAS_PP_BIT_PCC | YAS_PP_BIT_PA_6ZONE)

typedef struct YasColorModeDebounce {
  uint64_t pending_since_ms;
  uint64_t dwell_ms;
  int32_t active_mode;
  int32_t active_intent;
  uint32_t suppressed_count;
  uint8_t active_hdr;
  uint8_t initialized;
  uint8_t pending_downgrade;
  uint8_t _pad;
} YasColorModeDebounce;

typedef struct YasColorModeDebounceIn {
  uint64_t now_ms;
  int32_t target_mode;
  int32_t target_intent;
  uint8_t hdr_present;
  uint8_t force_apply;
  uint8_t _pad[6];
} YasColorModeDebounceIn;

typedef struct YasColorModeDebounceOut {
  uint8_t apply;
  uint8_t clear_apply_mode;
  uint8_t suppressed;
  uint8_t _pad;
} YasColorModeDebounceOut;

void yas_color_mode_debounce_init(YasColorModeDebounce *state, uint64_t dwell_ms);
int32_t yas_color_mode_debounce_eval(YasColorModeDebounce *state,
                                     const YasColorModeDebounceIn *inp,
                                     YasColorModeDebounceOut *out);
uint32_t yas_stc_classify_asset(const uint8_t *ptr, size_t len);


// ============================================================================
// Refresh-Rate & Smart-Idle Timeout State Machine (display_builtin.cpp)
// ============================================================================
#define YAS_RR_STATE_ACTIVE 0u
#define YAS_RR_STATE_IDLE_ARMED 1u
#define YAS_RR_STATE_IDLE_LOWERED 2u
#define YAS_RR_STATE_CONFIG_SWITCHING 3u
#define YAS_DEFAULT_IDLE_TIMEOUT_MS 70u

typedef struct YasRefreshState {
  uint64_t idle_armed_since_ms;
  uint64_t last_switch_ms;
  uint32_t current_fps;
  uint32_t min_fps;
  uint32_t max_fps;
  uint32_t idle_timeout_ms;
  uint32_t poms_pending_cycles;
  uint8_t state;
  uint8_t enhance_idle_time;
  uint8_t handle_idle_timeout;
  uint8_t _pad;
} YasRefreshState;

typedef struct YasRefreshEvalIn {
  uint64_t now_ms;
  uint32_t req_fps;
  uint8_t active;
  uint8_t dynamic_fps;
  uint8_t qsync_active;
  uint8_t disable_dyn_fps;
  uint8_t final_rate;
  uint8_t idle_screen;
  uint8_t enable_qsync_idle;
  uint8_t _pad;
} YasRefreshEvalIn;

typedef struct YasRefreshEvalOut {
  int32_t error;
  uint32_t target_fps;
  uint8_t apply_hw;
  uint8_t process_idle_safe_mode;
  uint8_t _pad[2];
} YasRefreshEvalOut;

typedef struct YasIdleTimeoutOut {
  uint8_t accepted;
  uint8_t process_comp_idle;
  uint8_t request_refresh;
  uint8_t clear_poms;
} YasIdleTimeoutOut;

typedef struct YasActiveConfigOut {
  uint8_t set_qsync_continuous;
  uint8_t set_avr_step;
  uint8_t needs_power_cycle;
  uint8_t _pad;
  uint32_t poms_cycles;
} YasActiveConfigOut;

void yas_rr_init(YasRefreshState *st, uint32_t min_fps, uint32_t max_fps, uint32_t current_fps,
                 uint32_t idle_timeout_ms, uint8_t enhance_idle);
void yas_rr_set_idle_timeout(YasRefreshState *st, uint32_t idle_timeout_ms);
uint8_t yas_rr_can_lower_fps(const YasRefreshState *st, uint64_t now_ms, uint8_t idle_screen);
void yas_rr_on_idle_timeout(YasRefreshState *st, uint64_t now_ms, uint8_t display_on,
                            uint8_t avr_step_enabled, uint8_t pending_commit,
                            YasIdleTimeoutOut *out);
void yas_rr_eval_set_fps(YasRefreshState *st, const YasRefreshEvalIn *inp, YasRefreshEvalOut *out);
void yas_rr_on_hw_fps_result(YasRefreshState *st, uint32_t applied_fps, uint8_t success,
                             uint64_t now_ms);
void yas_rr_on_active_config(YasRefreshState *st, uint32_t new_fps, uint8_t vrr_enabled,
                             uint32_t avr_step, uint8_t dms_non_seamless, YasActiveConfigOut *out);

#ifdef __cplusplus
}
#endif
