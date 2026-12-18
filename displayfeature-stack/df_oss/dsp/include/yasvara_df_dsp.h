// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================================
// Constants
// ============================================================================

#define DF_DSP_OK 0
#define DF_DSP_ERR_NULL -1
#define DF_DSP_ERR_INVALID -2

// SDE_DSPP_PCC_V6 fixed-point scale (S16.15: 1.0 == 32768).
#define DF_PCC_Q15_ONE 32768

// PA_HSIC_V1 enable bitmask flags.
#define DF_HSIC_FLAG_HUE_EN (1u << 0)
#define DF_HSIC_FLAG_SAT_EN (1u << 1)
#define DF_HSIC_FLAG_VAL_EN (1u << 2)
#define DF_HSIC_FLAG_CONT_EN (1u << 3)

// SDR2HDR adaptive IGC LUT dimensions (3 active levels + 1 identity bypass).
#define DF_IGC_LEVELS 4u
#define DF_IGC_ENTRIES 385u

// Kelir 17^3 3D LUT dimensions (drm_msm_3d_gamut: 17 * 17 * 17 = 4913).
#define DF_KELIR_LUT_EDGE 17u
#define DF_KELIR_LUT_ENTRIES 4913u
#define DF_KELIR_MAX_PARAMS 8u
#define DF_KELIR_MAX_STEPS 8u

// Kelir primaries (mirrors framefx::kelir::Primaries).
#define DF_KELIR_PRIMARIES_SRGB 0u
#define DF_KELIR_PRIMARIES_P3 1u

// Kelir colour-band step kinds (mirrors framefx::kelir::Kind).
#define DF_KELIR_KIND_BRIGHTNESS_CONTRAST 0u
#define DF_KELIR_KIND_COLOR 1u
#define DF_KELIR_KIND_LEVELS 2u
#define DF_KELIR_KIND_BLACK_WHITE 3u
#define DF_KELIR_KIND_SEPIA 4u
#define DF_KELIR_KIND_NIGHT_MODE 5u
#define DF_KELIR_KIND_COLORBLIND 6u

// ============================================================================
// 1. SDE_DSPP_PCC_V6
// ============================================================================

typedef struct DfPccParams {
    // Factory/panel white point reference RGB (e.g. 4095, 4095, 4095; 0 = unity).
    float wp_ref_rgb[3];
    // Target color-mode white point RGB (0 = unity).
    float wp_target_rgb[3];
    // Expert user RGB channel gains (1.0 = neutral; clamped to [0.0, 2.0]).
    float expert_rgb_gain[3];
    // Optional RGB constant offset in normalized [-0.25, 0.25] units.
    float rgb_offset[3];
    // Optional 3x3 base gamut/color matrix (row-major; all-zero = identity).
    float base_matrix[9];
    // Correlated color temperature in Kelvin (0.0 or 6500.0 = D65 neutral; [2000, 12000]).
    float color_temp_kelvin;
    // Fine warm/cool shift in [-1.0, 1.0] (positive = warmer, negative = cooler).
    float color_temp_shift;
    // Paper / EyeCare warm shift strength in [0.0, 1.0].
    float eyecare_strength;
    // Paper mode subtle desaturation blend in [0.0, 1.0] (0.0 = off).
    float paper_desat;
    // Non-zero to normalize matrix rows so max row sum <= 1.0 (prevents white clipping).
    uint8_t normalize_max_row;
    uint8_t _pad[3];
} DfPccParams;

typedef struct DfPccResult {
    // Row-major 3x3 PCC matrix in IEEE-754 double precision (HWC / STC format).
    double matrix[9];
    // RGB constant offset in double precision.
    double offset[3];
    // Quantized SDE_DSPP_PCC_V6 S16.15 fixed-point 3x3 matrix.
    int32_t matrix_q15[9];
    // Quantized SDE_DSPP_PCC_V6 S16.15 fixed-point RGB offset.
    int32_t offset_q15[3];
    // Non-zero when the resulting transform is exact identity.
    uint8_t is_identity;
    uint8_t _pad[3];
} DfPccResult;

// Computes SDE_DSPP_PCC_V6 3x3 matrix and RGB offset.
// Hard invariant: when `lhbm_active == true`, ALWAYS writes exact identity
// diag(1.0, 1.0, 1.0) with zero offset regardless of `params`.
int32_t df_dsp_compute_pcc(const DfPccParams* params,
                           bool lhbm_active,
                           DfPccResult* out);

// ============================================================================
// 2. PA_HSIC_V1
// ============================================================================

typedef struct DfHsicParams {
    // Expert HSV hue rotation in degrees [-180.0, 180.0].
    float expert_hue_deg;
    // Expert saturation delta in [-1.0, 1.0] (0.0 = neutral).
    float expert_saturation;
    // Expert value/intensity delta in [-1.0, 1.0] (0.0 = neutral).
    float expert_value;
    // Expert contrast delta in [-1.0, 1.0] (0.0 = neutral).
    float expert_contrast;
    // GameContrast enhancement strength in [0.0, 1.0].
    float game_contrast;
    // SRE sunlight readability boost strength in [0.0, 1.0].
    float sre_strength;
    // Ambient illuminance in lux (used to modulate SRE when >= 0; < 0 uses sre_strength directly).
    float ambient_lux;
    // When non-zero, forces neutral/bypass HSIC output (e.g. LHBM or calibration mode).
    uint8_t bypass;
    uint8_t _pad[3];
} DfHsicParams;

typedef struct DfHsicResult {
    // Effective combined hue in degrees [-180.0, 180.0].
    float hue_deg;
    // Effective combined saturation in [-1.0, 1.0].
    float saturation;
    // Effective combined value/intensity in [-1.0, 1.0].
    float value;
    // Effective combined contrast in [-1.0, 1.0].
    float contrast;
    // SDE PA_HSIC_V1 quantized hardware registers.
    int32_t hw_hue;       // [-1536, 1536]
    int32_t hw_sat;       // [-255, 255]
    int32_t hw_val;       // [-128, 127] (8-bit signed, PA_VAL_MASK = 0xFF)
    int32_t hw_contrast;  // [-128, 127] (8-bit signed, PA_CONT_MASK = 0xFF)
    // Active channel bitmask (DF_HSIC_FLAG_*).
    uint32_t flags;
} DfHsicResult;

// Computes PA_HSIC_V1 parameters for Expert HSV, GameContrast, and SRE sunlight boost.
int32_t df_dsp_compute_pa_hsic(const DfHsicParams* params, DfHsicResult* out);

// ============================================================================
// 3. Adaptive SDR2HDR IGC LUT (4 x 385 uint32)
// ============================================================================

typedef struct DfSdr2HdrParams {
    // Master SDR2HDR effect strength in [0.0, 1.0] (0.0 -> linear identity for all levels).
    float strength;
    // Shadow lift factor in [0.0, 1.0] (default ~0.25).
    float shadow_lift;
    // Highlight expansion factor in [0.0, 1.0] (default ~0.35).
    float highlight_boost;
    // Output LUT bit depth (8..=16; 0 defaults to 16 -> max 65535 for SM8735 IGC_V5;
    // explicit 10 -> max 1023 or 12 -> max 4095 are also supported).
    uint32_t bit_depth;
} DfSdr2HdrParams;

// Computes 3 adaptive SDR2HDR IGC levels (indices 0, 1, 2) + linear bypass (index 3),
// each with 385 monotonically non-decreasing entries spanning [0, (1<<bit_depth)-1].
int32_t df_dsp_compute_sdr2hdr_igc(const DfSdr2HdrParams* params,
                                   uint32_t out_igc_lut[DF_IGC_LEVELS][DF_IGC_ENTRIES]);

// ============================================================================
// 4. Kelir 17^3 3D LUT Baker (drm_msm_3d_gamut: 4913 x 3 uint32)
// ============================================================================

typedef struct DfKelirStep {
    // Step kind (DF_KELIR_KIND_*).
    uint8_t kind;
    uint8_t _pad[3];
    // Blend intensity in [0.0, 1.0].
    float intensity;
    // Step parameters (mirrors framefx::kelir::Step::v[8]).
    float v[DF_KELIR_MAX_PARAMS];
} DfKelirStep;

typedef struct DfKelirParams {
    // Colour primaries (DF_KELIR_PRIMARIES_SRGB or DF_KELIR_PRIMARIES_P3).
    uint8_t primaries;
    // Output bit depth (12 -> 0..4095, 10 -> 0..1023; 0 defaults to 12).
    uint8_t bit_depth;
    // Number of active steps in `steps` (0..=DF_KELIR_MAX_STEPS).
    uint8_t step_count;
    // When non-zero, bypasses grading and bakes exact identity 17^3 cube.
    uint8_t bypass;
    // Ordered colour-band steps to evaluate.
    DfKelirStep steps[DF_KELIR_MAX_STEPS];
} DfKelirParams;

// Bakes a 17x17x17 (4913-entry, R-fastest: idx = (b*17 + g)*17 + r) 3D LUT
// for Qualcomm drm_msm_3d_gamut using ARM64 NEON SIMD (with scalar fallback).
int32_t df_dsp_bake_kelir_lut17(const DfKelirParams* params,
                                uint32_t out_lut17[DF_KELIR_LUT_ENTRIES][3]);

#ifdef __cplusplus
}
#endif
