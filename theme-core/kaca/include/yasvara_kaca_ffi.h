/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Kaca blur & optical surface archetype IDs (wire-compatible with persist.yasvara.kaca.*). */
enum YasKacaArchetype : uint32_t {
    YAS_KACA_OFF                  = 0, /* Bypass / solid scrim (0 ms GPU) */
    YAS_KACA_STOCK_AOSP           = 1, /* Stock AOSP KawaseBlurDualFilterV2 (0 overhead) */
    YAS_KACA_FROSTED_HAZE         = 2, /* R8 pyramid + BT.709 vibrancy + Soft-Knee + IGN+R2 */
    YAS_KACA_HYPER_FROST          = 3, /* R8 pyramid + HyperOS 4 LINEAR_LIGHT + LAB L-clamp */
    YAS_KACA_LIQUID_GLASS_REGULAR = 4, /* Analytical L4 squircle + Crystal Rim + 3x3 CIE */
    YAS_KACA_LIQUID_GLASS_CLEAR   = 5, /* High-clarity bevel capsule (media / shortcuts) */
    YAS_KACA_FLUENT_ACRYLIC       = 6, /* Deep acrylic (dialogs / popups, WCAG 6.62:1) */
    YAS_KACA_PRISMATIC_CROWN      = 7, /* High-dispersion interactive press / morph */
    YAS_KACA_CUSTOM               = 8, /* Studio custom parameters */
    YAS_KACA_IOS27_GLASS          = 9, /* iOS 27.2.1 CoreMaterial Liquid Glass */
    YAS_KACA_IOS27_PASSCODE       = 10, /* iOS 27.2.1 CoverSheet Passcode backdrop (r=20, t=0.15) */
    YAS_KACA_MAX_ARCHETYPE        = 10,
};

/* Shader dispatch class returned by yasvara_kaca_solve_region(). */
enum YasKacaShaderPath : uint32_t {
    YAS_KACA_PATH_STOCK        = 0, /* Use stock BlurFilter draw (0 overhead) */
    YAS_KACA_PATH_FROST        = 1, /* 1-tap branchless FP16 KacaSurface_FrostEffect */
    YAS_KACA_PATH_LIQUID_GLASS = 2, /* Early-interior 1-tap / bevel 4-tap LiquidGlassEffect */
};

/* Device GPU tier for automatic budget clamping. */
enum YasKacaGpuTier : uint32_t {
    YAS_KACA_TIER_LOW  = 0, /* e.g. SDM710 / grus (L_max=3, frost-only fallback) */
    YAS_KACA_TIER_HIGH = 1, /* e.g. SM8735 / onyx (L_max=4, full Liquid Glass) */
};

/* Live runtime configuration parsed once per property serial update. */
typedef struct YasKacaConfig {
    uint32_t backdrop_archetype; /* Rectangular full-screen blur archetype (YasKacaArchetype) */
    uint32_t surface_archetype;  /* Rounded BlurRegion archetype (YasKacaArchetype) */
    uint32_t gpu_tier;           /* YasKacaGpuTier */
    uint32_t flags;              /* bit 0: dark_mode */
    /* Optional Studio custom overrides (active when archetype == YAS_KACA_CUSTOM). */
    float custom_vibrancy;       /* [0.80, 1.80] */
    float custom_bevel_scale;    /* [0.00, 1.50] */
    float custom_dispersion;     /* [0.00, 0.10] */
    float custom_rim_intensity;  /* [0.00, 1.00] */
    float custom_luma_ceiling;   /* [0.14, 0.40] */
    float custom_tint_alpha;     /* [0.00, 0.60] */
    float custom_squircle_n;     /* [2.00, 4.00] */
    float custom_radius_scale;   /* [0.25, 2.00] */
} YasKacaConfig;

/* Zero-drift ceil-halved Dual-Kawase R8 pyramid plan ending at half-res L=1 (0.5x). */
typedef struct YasKacaPyramidPlan {
    uint32_t level_low;            /* Lower active octave in [1, 3] */
    uint32_t level_high;           /* Upper active octave in [2, 4] (clamped by GPU tier) */
    float offset_low;              /* Exact R8 texel offset d_low for level_low */
    float offset_high;             /* Exact R8 texel offset d_high for level_high */
    float octave_blend_weight;     /* Hermite C1 weight w(f) = f^2 * (3 - 2f) in [0, 1] */
    float output_inv_scale;        /* Inverse scale from output surface to source (2.0 for L=1) */
    uint32_t level_width[4];       /* Zero-drift ceil-halved widths  [L1, L2, L3, L4] */
    uint32_t level_height[4];      /* Zero-drift ceil-halved heights [L1, L2, L3, L4] */
    float level_clamp_max_x[4];    /* Sub-texel clamp max X = (W0 - 0.5) / 2^l */
    float level_clamp_max_y[4];    /* Sub-texel clamp max Y = (H0 - 0.5) / 2^l */
} YasKacaPyramidPlan;

/* Precomputed GPU uniforms for KacaSurface_FrostEffect / KacaSurface_LiquidGlassEffect. */
typedef struct YasKacaSurfaceUniforms {
    uint32_t shader_path;          /* YasKacaShaderPath */
    uint32_t needs_sharp_backdrop; /* 1 if shader reads originalInput, else 0 */
    float mix_factor;              /* Cross-fade factor in [0, 1] */
    float corner_extent;           /* Continuous superellipse extent e */
    float corner_exponent;         /* Superellipse exponent n in [2, 4] */
    float bevel_width;             /* Bevel width in px */
    float inv_bevel_k;             /* Precomputed 1.0 / max(bevel_width * 0.25, 0.5) */
    float refraction_px;           /* Normal-aligned refraction magnitude in px */
    float falloff_p;               /* Inverse-power bevel exponent p */
    float end_p;                   /* Precomputed pow(5.0, -falloff_p) */
    float inv_one_minus_end_p;     /* Precomputed 1.0 / (1.0 - end_p) */
    float inv_medial_denom;        /* Precomputed 1.0 / max(0.35 * min(w,h), 1.0) */
    float rim_sharp_mix;           /* Sharp Crystal Rim mixing ratio [0, 0.60] */
    float dispersion;              /* Chromatic dispersion strength along normal */
    float saturation;              /* BT.709 luma-preserving vibrancy gain */
    float rim_intensity;           /* Dual-lobe specular rim intensity */
    float luma_floor;              /* LAB / perceptual floor L_min */
    float luma_ceiling;            /* Soft-knee / LAB ceiling L_max */
    float lab_clamp_mix;           /* 0.0 = Kaca soft-knee, 1.0 = HyperOS 4 LAB clamp */
    float linear_light_r;          /* HyperOS 4 LINEAR_LIGHT tint R */
    float linear_light_g;          /* HyperOS 4 LINEAR_LIGHT tint G */
    float linear_light_b;          /* HyperOS 4 LINEAR_LIGHT tint B */
    float linear_light_a;          /* HyperOS 4 LINEAR_LIGHT alpha (0 disables) */
    float tint_r;                  /* Surface tint R */
    float tint_g;                  /* Surface tint G */
    float tint_b;                  /* Surface tint B */
    float tint_a;                  /* Surface tint alpha */
    float dither_lsb;              /* Sub-LSB orthogonal TPDF dither amplitude */
    float optical_strength;        /* Smooth C1 ramp [0, 1] for governor/lens/rim fade-in */
} YasKacaSurfaceUniforms;

/* Returns default stock-safe configuration (YAS_KACA_STOCK_AOSP). */
void yasvara_kaca_default_config(YasKacaConfig* out_cfg);

/* Parses a compact comma-separated Studio custom string into out_cfg (safe on invalid input). */
void yasvara_kaca_parse_custom(const uint8_t* data, size_t len, YasKacaConfig* out_cfg);

/* Returns true iff the given config activates the R8 Kaca pyramid (false for OFF/STOCK_AOSP). */
bool yasvara_kaca_uses_r8_pyramid(const YasKacaConfig* cfg);

/* Returns true iff drawing a layer with these flags requires an isolated sharp backdrop copy. */
bool yasvara_kaca_needs_sharp_backdrop(
    const YasKacaConfig* cfg,
    uint32_t bg_blur_radius,
    bool has_rounded_regions,
    uint32_t min_region_radius,
    float max_crossfade_radius);

/* Solves the zero-drift ceil-halved C1 Dual-Kawase R8 pyramid plan (1 call per blurred layer). */
void yasvara_kaca_plan_pyramid(
    uint32_t src_width,
    uint32_t src_height,
    uint32_t blur_radius_px,
    const YasKacaConfig* cfg,
    YasKacaPyramidPlan* out_plan);

/* Solves all GPU uniforms + CPU-precomputed reciprocals for one drawBlurRegion() call. */
void yasvara_kaca_solve_region(
    float rect_w,
    float rect_h,
    float corner_radius,
    uint32_t blur_radius_px,
    float max_crossfade_radius,
    bool is_rounded_region,
    const YasKacaConfig* cfg,
    YasKacaSurfaceUniforms* out_uniforms);

/* ── Pure-Rust Direct Vulkan 1.3 Dual-Output Kaca Blur & Optical Glass Engine ── */

#define YAS_KACA_VK_MAX_PASSES 12u
#define YAS_KACA_VK_MAX_SLOTS  5u
#define YAS_KACA_VK_CRISP_SLOT 4u
#define YAS_KACA_VK_SRC_INPUT  255u
#define YAS_KACA_NUM_PIPES     5u

enum YasKacaSpvShaderId : uint32_t {
    YAS_KACA_SPV_FULLSCREEN_VERT   = 0,
    YAS_KACA_SPV_QUARTER_DOWN_FRAG = 1,
    YAS_KACA_SPV_HALF_DOWN_FRAG    = 2,
    YAS_KACA_SPV_STOCK_UP_FRAG     = 3,
    YAS_KACA_SPV_KACA_UP_FRAG      = 4,
    YAS_KACA_SPV_CRISP_GLASS_FRAG  = 5,
};

enum YasKacaVkPipeId : uint8_t {
    YAS_KACA_PIPE_QUARTER_DOWN = 0,
    YAS_KACA_PIPE_HALF_DOWN    = 1,
    YAS_KACA_PIPE_STOCK_UP     = 2,
    YAS_KACA_PIPE_KACA_UP      = 3,
    YAS_KACA_PIPE_CRISP_GLASS  = 4,
};

typedef struct YasKacaVkQuery {
    uint32_t src_w;
    uint32_t src_h;
    float blur_rect_left;
    float blur_rect_top;
    uint32_t level_low;
    uint32_t level_high;
    float offset_low;
    float offset_high;
    float octave_blend_weight;
    uint32_t want_crisp_glass;
    float crisp_step_px;
    uint32_t _pad;
    uint32_t level_width[4];
    uint32_t level_height[4];
    float level_clamp_max_x[4];
    float level_clamp_max_y[4];
} YasKacaVkQuery;

typedef struct YasKacaVkPass {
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
} YasKacaVkPass;

typedef struct YasKacaVkPlan {
    uint8_t pass_count;
    uint8_t max_slot;
    uint8_t has_crisp_glass;
    uint8_t valid;
    float output_inv_scale;
    YasKacaVkPass passes[YAS_KACA_VK_MAX_PASSES];
} YasKacaVkPlan;

typedef struct YasKacaVkSlotBinding {
    uint64_t framebuffer;
    uint64_t desc_set;
    uint32_t width;
    uint32_t height;
} YasKacaVkSlotBinding;

typedef void (*YasKacaPfnCmdBeginRenderPass)(void* cmd, const void* begin_info, uint32_t contents);
typedef void (*YasKacaPfnCmdEndRenderPass)(void* cmd);
typedef void (*YasKacaPfnCmdBindPipeline)(void* cmd, uint32_t bind_point, uint64_t pipeline);
typedef void (*YasKacaPfnCmdSetViewport)(void* cmd, uint32_t first, uint32_t count, const void* vp);
typedef void (*YasKacaPfnCmdSetScissor)(void* cmd, uint32_t first, uint32_t count, const void* sc);
typedef void (*YasKacaPfnCmdBindDescriptorSets)(void* cmd, uint32_t bind_point, uint64_t layout,
                                                uint32_t first_set, uint32_t set_count,
                                                const uint64_t* sets, uint32_t dyn_count,
                                                const uint32_t* dyn_offsets);
typedef void (*YasKacaPfnCmdPushConstants)(void* cmd, uint64_t layout, uint32_t stage_flags,
                                           uint32_t offset, uint32_t size, const void* values);
typedef void (*YasKacaPfnCmdDraw)(void* cmd, uint32_t vertex_count, uint32_t instance_count,
                                  uint32_t first_vertex, uint32_t first_instance);

typedef struct YasKacaVkExecCtx {
    void* cmd;
    uint64_t pipeline_layout;
    uint64_t render_pass_discard;
    uint64_t render_pass_load;
    uint64_t pipelines_src[YAS_KACA_NUM_PIPES];
    uint64_t pipelines_over[YAS_KACA_NUM_PIPES];
    uint64_t input_desc_set;
    uint32_t input_width;
    uint32_t input_height;
    uint32_t slot_count;
    uint32_t _pad;
    YasKacaVkSlotBinding slots[YAS_KACA_VK_MAX_SLOTS];
    YasKacaPfnCmdBeginRenderPass cmd_begin_render_pass;
    YasKacaPfnCmdEndRenderPass cmd_end_render_pass;
    YasKacaPfnCmdBindPipeline cmd_bind_pipeline;
    YasKacaPfnCmdSetViewport cmd_set_viewport;
    YasKacaPfnCmdSetScissor cmd_set_scissor;
    YasKacaPfnCmdBindDescriptorSets cmd_bind_descriptor_sets;
    YasKacaPfnCmdPushConstants cmd_push_constants;
    YasKacaPfnCmdDraw cmd_draw;
} YasKacaVkExecCtx;

const uint32_t* yasvara_kaca_get_spv(uint32_t shader_id, size_t* out_byte_len);
void yasvara_kaca_plan_vk_pyramid(const YasKacaVkQuery* query, YasKacaVkPlan* out_plan);
uint32_t yasvara_kaca_vk_record_passes(const YasKacaVkExecCtx* ctx, const YasKacaVkPlan* plan);

#ifdef __cplusplus
} // extern "C"
#endif
