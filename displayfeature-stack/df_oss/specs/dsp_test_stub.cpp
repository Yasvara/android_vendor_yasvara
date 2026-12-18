// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Deterministic host-test stub matching `df_oss/dsp/include/yasvara_df_dsp.h`.
// Device builds link against Subagent 6's `libyasvara_df_dsp` instead of this file.

#include "yasvara_df_dsp_abi.h"

#include <algorithm>
#include <cmath>
#include <cstring>

extern "C" {

int32_t df_dsp_compute_pcc(const DfPccParams* params, bool lhbm_active, DfPccResult* out) {
    if (out == nullptr) {
        return DF_DSP_ERR_NULL;
    }
    std::memset(out, 0, sizeof(*out));
    if (lhbm_active || params == nullptr) {
        out->matrix[0] = 1.0;
        out->matrix[4] = 1.0;
        out->matrix[8] = 1.0;
        out->matrix_q15[0] = DF_PCC_Q15_ONE;
        out->matrix_q15[4] = DF_PCC_Q15_ONE;
        out->matrix_q15[8] = DF_PCC_Q15_ONE;
        out->is_identity = 1u;
        return DF_DSP_OK;
    }

    double r = (params->expert_rgb_gain[0] > 0.0f) ? params->expert_rgb_gain[0] : 1.0;
    double g = (params->expert_rgb_gain[1] > 0.0f) ? params->expert_rgb_gain[1] : 1.0;
    double b = (params->expert_rgb_gain[2] > 0.0f) ? params->expert_rgb_gain[2] : 1.0;

    if (params->color_temp_kelvin > 0.0f && params->color_temp_kelvin < 6500.0f) {
        b *= 0.90;
        g *= 0.96;
    } else if (params->color_temp_kelvin > 6500.0f) {
        r *= 0.92;
        g *= 0.97;
    }

    const double warm = std::clamp(static_cast<double>(params->eyecare_strength), 0.0, 1.0);
    g *= (1.0 - 0.15 * warm);
    b *= (1.0 - 0.40 * warm);

    out->matrix[0] = r;
    out->matrix[4] = g;
    out->matrix[8] = b;
    out->matrix_q15[0] = static_cast<int32_t>(std::lround(r * DF_PCC_Q15_ONE));
    out->matrix_q15[4] = static_cast<int32_t>(std::lround(g * DF_PCC_Q15_ONE));
    out->matrix_q15[8] = static_cast<int32_t>(std::lround(b * DF_PCC_Q15_ONE));
    out->is_identity = (std::fabs(r - 1.0) < 1e-6 && std::fabs(g - 1.0) < 1e-6 &&
                        std::fabs(b - 1.0) < 1e-6)
                           ? 1u
                           : 0u;
    return DF_DSP_OK;
}

int32_t df_dsp_compute_pa_hsic(const DfHsicParams* params, DfHsicResult* out) {
    if (out == nullptr) {
        return DF_DSP_ERR_NULL;
    }
    std::memset(out, 0, sizeof(*out));
    if (params == nullptr || params->bypass != 0u) {
        return DF_DSP_OK;
    }
    out->hue_deg = std::clamp(params->expert_hue_deg, -180.0f, 180.0f);
    out->saturation = std::clamp(params->expert_saturation, -1.0f, 1.0f);
    out->value = std::clamp(params->expert_value, -1.0f, 1.0f);
    out->contrast = std::clamp(params->expert_contrast + params->game_contrast, -1.0f, 1.0f);
    out->hw_hue = static_cast<int32_t>(std::lround((out->hue_deg / 180.0f) * 1536.0f));
    out->hw_sat = static_cast<int32_t>(std::lround(out->saturation * 255.0f));
    out->hw_val = static_cast<int32_t>(std::lround(out->value * 255.0f));
    out->hw_contrast = static_cast<int32_t>(std::lround(out->contrast * 255.0f));
    if (out->hw_hue != 0) out->flags |= DF_HSIC_FLAG_HUE_EN;
    if (out->hw_sat != 0) out->flags |= DF_HSIC_FLAG_SAT_EN;
    if (out->hw_val != 0) out->flags |= DF_HSIC_FLAG_VAL_EN;
    if (out->hw_contrast != 0) out->flags |= DF_HSIC_FLAG_CONT_EN;
    return DF_DSP_OK;
}

int32_t df_dsp_compute_sdr2hdr_igc(const DfSdr2HdrParams* params,
                                   uint32_t out_igc_lut[DF_IGC_LEVELS][DF_IGC_ENTRIES]) {
    if (out_igc_lut == nullptr) {
        return DF_DSP_ERR_NULL;
    }
    const uint32_t bits = (params != nullptr && params->bit_depth == 10u) ? 10u : 12u;
    const float max_val = static_cast<float>((1u << bits) - 1u);
    for (uint32_t lvl = 0; lvl < DF_IGC_LEVELS; ++lvl) {
        for (uint32_t i = 0; i < DF_IGC_ENTRIES; ++i) {
            const float x = static_cast<float>(i) / static_cast<float>(DF_IGC_ENTRIES - 1u);
            out_igc_lut[lvl][i] = static_cast<uint32_t>(std::lround(x * max_val));
        }
    }
    return DF_DSP_OK;
}

int32_t df_dsp_bake_kelir_lut17(const DfKelirParams* params,
                                uint32_t out_lut17[DF_KELIR_LUT_ENTRIES][3]) {
    if (out_lut17 == nullptr) {
        return DF_DSP_ERR_NULL;
    }
    const uint32_t bits = (params != nullptr && params->bit_depth == 10u) ? 10u : 12u;
    const float max_val = static_cast<float>((1u << bits) - 1u);
    uint32_t idx = 0;
    for (uint32_t b = 0; b < DF_KELIR_LUT_EDGE; ++b) {
        for (uint32_t g = 0; g < DF_KELIR_LUT_EDGE; ++g) {
            for (uint32_t r = 0; r < DF_KELIR_LUT_EDGE; ++r) {
                out_lut17[idx][0] = static_cast<uint32_t>(std::lround((r / 16.0f) * max_val));
                out_lut17[idx][1] = static_cast<uint32_t>(std::lround((g / 16.0f) * max_val));
                out_lut17[idx][2] = static_cast<uint32_t>(std::lround((b / 16.0f) * max_val));
                ++idx;
            }
        }
    }
    return DF_DSP_OK;
}

}  // extern "C"
