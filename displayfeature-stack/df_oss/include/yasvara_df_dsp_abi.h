// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Shared C ABI bridge between `libyasvara_df_engine` (df_oss/core) and
// `libyasvara_df_dsp` (df_oss/dsp). Includes the canonical Rust FFI header from
// `df_oss/dsp/include/yasvara_df_dsp.h` so both crates share the exact ABI.

#pragma once

#include "../dsp/include/yasvara_df_dsp.h"

#ifdef __cplusplus
extern "C" {
#endif

#define YAS_DF_DSP_ABI_VERSION 1u

// Helper to expand a 3x3 row-major PCC matrix + optional offset into the
// 4x4 homogeneous double matrix expected by `display.mistcservice` code 3.
static inline void df_pcc_result_to_4x4(const DfPccResult* res, double out_4x4[16]) {
    if (res == 0 || out_4x4 == 0) {
        return;
    }
    out_4x4[0] = res->matrix[0];
    out_4x4[1] = res->matrix[1];
    out_4x4[2] = res->matrix[2];
    out_4x4[3] = res->offset[0];
    out_4x4[4] = res->matrix[3];
    out_4x4[5] = res->matrix[4];
    out_4x4[6] = res->matrix[5];
    out_4x4[7] = res->offset[1];
    out_4x4[8] = res->matrix[6];
    out_4x4[9] = res->matrix[7];
    out_4x4[10] = res->matrix[8];
    out_4x4[11] = res->offset[2];
    out_4x4[12] = 0.0;
    out_4x4[13] = 0.0;
    out_4x4[14] = 0.0;
    out_4x4[15] = 1.0;
}

#ifdef __cplusplus
}  // extern "C"
#endif
