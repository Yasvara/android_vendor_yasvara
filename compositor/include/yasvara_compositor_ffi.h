/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ── 1. Kaca-RT Static-Backdrop Zero-Pass Blur Planner ────────────────────────

enum YasBlurCacheAction : uint32_t {
    YAS_BLUR_ACTION_REGENERATE = 0,
    YAS_BLUR_ACTION_REUSE = 1,
};

// Compact POD describing one layer strictly below the blur layer.
typedef struct YasBackdropLayerDigest {
    uint64_t buffer_id;
    uint64_t content_tag;      // frame_number / solid color / generation
    float bounds_l;
    float bounds_t;
    float bounds_r;
    float bounds_b;
    float alpha;
    uint32_t dataspace;
    uint32_t flags;            // bit 0: has_color_transform, bit 1: is_protected
    uint32_t transform_hash;   // 32-bit hash of layer geometry transform
} YasBackdropLayerDigest;

typedef struct YasBackdropQuery {
    uint32_t blur_radius;
    uint32_t kaca_cfg_hash;
    int32_t blur_rect_l;
    int32_t blur_rect_t;
    int32_t blur_rect_r;
    int32_t blur_rect_b;
    uint32_t output_dataspace;
    uint32_t enabled;          // 0 = kill switch (always REGENERATE)
} YasBackdropQuery;

#define YAS_BACKDROP_CACHE_SLOTS 1

typedef struct YasBackdropCacheSlot {
    uint64_t fingerprint;
    uint32_t blur_radius;
    uint32_t valid;
    int32_t blur_rect_l;
    int32_t blur_rect_t;
    int32_t blur_rect_r;
    int32_t blur_rect_b;
} YasBackdropCacheSlot;

typedef struct YasBackdropCacheState {
    YasBackdropCacheSlot slots[YAS_BACKDROP_CACHE_SLOTS];
    uint32_t next_victim;
    uint32_t _pad;
    uint64_t hits;
    uint64_t misses;
} YasBackdropCacheState;

typedef struct YasBlurCacheDecision {
    uint32_t action;           // YasBlurCacheAction
    uint32_t slot_index;       // 0..YAS_BACKDROP_CACHE_SLOTS-1
    uint64_t fingerprint;
} YasBlurCacheDecision;

void yasvara_backdrop_cache_init(YasBackdropCacheState* state);
void yasvara_backdrop_cache_invalidate(YasBackdropCacheState* state);
void yasvara_backdrop_cache_plan(YasBackdropCacheState* state,
                                 const YasBackdropQuery* query,
                                 const YasBackdropLayerDigest* layers,
                                 size_t layer_count,
                                 YasBlurCacheDecision* out);

// ── 2. O(active) LayerHistory Dirty-Inactive Gate ────────────────────────────

typedef struct YasLayerDirtyGate {
    uint64_t inactive_generation;
    uint64_t last_partition_generation;
    uint64_t skips;
    uint64_t scans;
} YasLayerDirtyGate;

void yasvara_layer_gate_init(YasLayerDirtyGate* gate);
void yasvara_layer_gate_mark_inactive_dirty(YasLayerDirtyGate* gate);
uint32_t yasvara_layer_gate_should_scan_inactive(YasLayerDirtyGate* gate,
                                                 uint32_t inactive_count,
                                                 uint32_t force_scan);

// ── 3. Topology-Invariant FastFlip Planner ───────────────────────────────────

typedef struct YasTopologyLayerPod {
    int32_t layer_id;
    int32_t parent_id;
    int32_t z_order;
    uint32_t flags;            // visible, opaque, secure, has_blur, etc.
    int32_t bounds_l;
    int32_t bounds_t;
    int32_t bounds_r;
    int32_t bounds_b;
    float alpha;
    uint32_t blur_radius;
} YasTopologyLayerPod;

typedef struct YasFastFlipState {
    uint64_t last_topology_hash;
    uint32_t last_layer_count;
    uint32_t steady_streak;
    uint64_t fast_frames;
    uint64_t full_frames;
} YasFastFlipState;

typedef struct YasFastFlipDecision {
    uint32_t is_topology_invariant; // 1 = buffer-only fast-path safe
    uint32_t steady_streak;
    uint64_t topology_hash;
} YasFastFlipDecision;

void yasvara_fastflip_init(YasFastFlipState* state);
void yasvara_fastflip_eval(YasFastFlipState* state,
                           const YasTopologyLayerPod* layers,
                           size_t layer_count,
                           uint32_t has_structural_change,
                           YasFastFlipDecision* out);

// ── 4. Yasvara-Pace Velocity-Driven Mid-Scroll LTPO Governor ─────────────────

typedef struct YasPaceState {
    uint32_t current_hz;
    uint32_t hold_frames;
    float smoothed_vel_px_s;
    uint32_t _pad;
} YasPaceState;

typedef struct YasPaceInput {
    float velocity_px_s;       // absolute fling/scroll speed in px/s
    float dpi;                 // display DPI (e.g. 447.0 on onyx)
    uint32_t touch_down;       // 1 while finger touching screen
    uint32_t max_hz;           // e.g. 120
    uint32_t min_hz;           // e.g. 60 (or 30)
    uint32_t has_90hz_mode;    // 1 if panel supports 90Hz
} YasPaceInput;

void yasvara_pace_init(YasPaceState* state, uint32_t initial_hz);
uint32_t yasvara_pace_step(YasPaceState* state, const YasPaceInput* input);

// ── 5. Stage 2 re-vk Direct Vulkan 1.3 Dual-Kawase Pass Planner ──────────────

#define YAS_VK_BLUR_MAX_PASSES 10
#define YAS_VK_BLUR_MAX_SLOTS  4
#define YAS_VK_BLUR_SRC_INPUT  255

enum YasVkBlurShader : uint8_t {
    YAS_VK_BLUR_SHADER_QUARTER_DOWN = 0,
    YAS_VK_BLUR_SHADER_HALF_DOWN = 1,
    YAS_VK_BLUR_SHADER_STOCK_UP = 2,
    YAS_VK_BLUR_SHADER_KACA_UP = 3,
};

typedef struct YasVkBlurStockQuery {
    uint32_t blur_radius;
    int32_t target_w;
    int32_t target_h;
    int32_t target_left;
    int32_t target_top;
    float blur_rect_left;
    float blur_rect_top;
    uint8_t clamp_edges;
    uint8_t _pad[3];
} YasVkBlurStockQuery;

typedef struct YasVkBlurKacaQuery {
    uint32_t src_w;
    uint32_t src_h;
    float blur_rect_left;
    float blur_rect_top;
    uint32_t level_low;
    uint32_t level_high;
    float offset_low;
    float offset_high;
    float octave_blend_weight;
    uint32_t level_width[YAS_VK_BLUR_MAX_SLOTS];
    uint32_t level_height[YAS_VK_BLUR_MAX_SLOTS];
    float level_clamp_max_x[YAS_VK_BLUR_MAX_SLOTS];
    float level_clamp_max_y[YAS_VK_BLUR_MAX_SLOTS];
} YasVkBlurKacaQuery;

typedef struct YasVkBlurPass {
    uint8_t src_slot;
    uint8_t dst_slot;
    uint8_t shader;
    uint8_t blend_src_over;
    uint32_t dst_w;
    uint32_t dst_h;
    float uv_scale_x;
    float uv_scale_y;
    float uv_bias_x;
    float uv_bias_y;
    float clamp_min_x;
    float clamp_min_y;
    float clamp_max_x;
    float clamp_max_y;
    float step_scale_x;
    float step_scale_y;
    float cross_fade;
    float weighted_cross_fade;
} YasVkBlurPass;

typedef struct YasVkBlurPlan {
    uint8_t pass_count;
    uint8_t max_slot;
    uint8_t valid;
    uint8_t _pad;
    float output_inv_scale;
    YasVkBlurPass passes[YAS_VK_BLUR_MAX_PASSES];
} YasVkBlurPlan;

void yasvara_vk_blur_plan_stock(const YasVkBlurStockQuery* query, YasVkBlurPlan* out);
void yasvara_vk_blur_plan_kaca(const YasVkBlurKacaQuery* query, YasVkBlurPlan* out);

// ── 6. Wave 1 RenderEngine NEON128 Hot-Path Kernels ──────────────────────────

typedef struct YasBorderMeshCounts {
    uint32_t vertex_count;
    uint32_t index_count;
} YasBorderMeshCounts;

void yasvara_lut_pack_1d_f32_to_rgba_f16(const float* src, size_t len, uint16_t* dst);
void yasvara_lut_pack_3d_f32_to_rgba_f16(const float* src_r, const float* src_g,
                                         const float* src_b, size_t len, uint16_t* dst);
YasBorderMeshCounts yasvara_renderengine_build_border_mesh(
        float left, float top, float right, float bottom, float corner_radius, float border_width,
        uint32_t color_opaque, uint32_t color_transparent, float* out_pos_xy, uint32_t* out_colors,
        uint16_t* out_indices);
uint32_t yasvara_fnv1a_mix_f32_batch(uint32_t seed, const float* vals, size_t count);

// ABI layout verification helper: fills out[0..7] with Rust sizeof() of key PODs.
void yasvara_compositor_abi_sizes(size_t out_sizes[8]);

#ifdef __cplusplus
}
#endif
