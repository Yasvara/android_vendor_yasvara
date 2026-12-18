// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! C-ABI structs and constants for `libyasvara_df_dsp`.

pub const DF_DSP_OK: i32 = 0;
pub const DF_DSP_ERR_NULL: i32 = -1;
pub const DF_DSP_ERR_INVALID: i32 = -2;

/// SDE_DSPP_PCC_V6 fixed-point scale (S16.15: 1.0 == 32768).
pub const DF_PCC_Q15_ONE: i32 = 32768;

/// PA_HSIC_V1 enable bitmask flags.
pub const DF_HSIC_FLAG_HUE_EN: u32 = 1 << 0;
pub const DF_HSIC_FLAG_SAT_EN: u32 = 1 << 1;
pub const DF_HSIC_FLAG_VAL_EN: u32 = 1 << 2;
pub const DF_HSIC_FLAG_CONT_EN: u32 = 1 << 3;

/// SDR2HDR adaptive IGC LUT dimensions.
pub const DF_IGC_LEVELS: usize = 4;
pub const DF_IGC_ENTRIES: usize = 385;

/// Kelir 17^3 3D LUT dimensions (drm_msm_3d_gamut).
pub const DF_KELIR_LUT_EDGE: usize = 17;
pub const DF_KELIR_LUT_ENTRIES: usize = 17 * 17 * 17; // 4913
pub const DF_KELIR_MAX_PARAMS: usize = 8;
pub const DF_KELIR_MAX_STEPS: usize = 8;

/// Kelir primaries (mirrors `framefx::kelir::Primaries`).
pub const DF_KELIR_PRIMARIES_SRGB: u8 = 0;
pub const DF_KELIR_PRIMARIES_P3: u8 = 1;

/// Kelir colour-band step kinds (mirrors `framefx::kelir::Kind`).
pub const DF_KELIR_KIND_BRIGHTNESS_CONTRAST: u8 = 0;
pub const DF_KELIR_KIND_COLOR: u8 = 1;
pub const DF_KELIR_KIND_LEVELS: u8 = 2;
pub const DF_KELIR_KIND_BLACK_WHITE: u8 = 3;
pub const DF_KELIR_KIND_SEPIA: u8 = 4;
pub const DF_KELIR_KIND_NIGHT_MODE: u8 = 5;
pub const DF_KELIR_KIND_COLORBLIND: u8 = 6;

/// Parameter indices inside `DfKelirStep::v` (mirrors `framefx::kelir::params::p`).
pub mod kelir_p {
    pub const EXPOSURE: usize = 0;
    pub const CONTRAST: usize = 1;
    pub const HIGHLIGHTS: usize = 2;
    pub const SHADOWS: usize = 3;
    pub const GAMMA: usize = 4;

    pub const TEMPERATURE: usize = 0;
    pub const TINT: usize = 1;
    pub const HUE: usize = 2;
    pub const SATURATION: usize = 3;
    pub const VIBRANCE: usize = 4;
    pub const TINT_COLOUR: usize = 5;
    pub const TINT_INTENSITY: usize = 6;

    pub const BLACK: usize = 0;
    pub const WHITE: usize = 1;
    pub const MIDTONES: usize = 2;
    pub const BRIGHTNESS: usize = 3;

    pub const TYPE: usize = 0;
    pub const TRITAN: i32 = 2;
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DfPccParams {
    pub wp_ref_rgb: [f32; 3],
    pub wp_target_rgb: [f32; 3],
    pub expert_rgb_gain: [f32; 3],
    pub rgb_offset: [f32; 3],
    pub base_matrix: [f32; 9],
    pub color_temp_kelvin: f32,
    pub color_temp_shift: f32,
    pub eyecare_strength: f32,
    pub paper_desat: f32,
    pub normalize_max_row: u8,
    pub _pad: [u8; 3],
}

impl Default for DfPccParams {
    fn default() -> Self {
        Self {
            wp_ref_rgb: [4095.0, 4095.0, 4095.0],
            wp_target_rgb: [4095.0, 4095.0, 4095.0],
            expert_rgb_gain: [1.0, 1.0, 1.0],
            rgb_offset: [0.0, 0.0, 0.0],
            base_matrix: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
            color_temp_kelvin: 6500.0,
            color_temp_shift: 0.0,
            eyecare_strength: 0.0,
            paper_desat: 0.0,
            normalize_max_row: 1,
            _pad: [0; 3],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DfPccResult {
    pub matrix: [f64; 9],
    pub offset: [f64; 3],
    pub matrix_q15: [i32; 9],
    pub offset_q15: [i32; 3],
    pub is_identity: u8,
    pub _pad: [u8; 3],
}

impl DfPccResult {
    pub const fn identity() -> Self {
        Self {
            matrix: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
            offset: [0.0, 0.0, 0.0],
            matrix_q15: [
                DF_PCC_Q15_ONE,
                0,
                0,
                0,
                DF_PCC_Q15_ONE,
                0,
                0,
                0,
                DF_PCC_Q15_ONE,
            ],
            offset_q15: [0, 0, 0],
            is_identity: 1,
            _pad: [0; 3],
        }
    }
}

impl Default for DfPccResult {
    fn default() -> Self {
        Self::identity()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DfHsicParams {
    pub expert_hue_deg: f32,
    pub expert_saturation: f32,
    pub expert_value: f32,
    pub expert_contrast: f32,
    pub game_contrast: f32,
    pub sre_strength: f32,
    pub ambient_lux: f32,
    pub bypass: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DfHsicResult {
    pub hue_deg: f32,
    pub saturation: f32,
    pub value: f32,
    pub contrast: f32,
    pub hw_hue: i32,
    pub hw_sat: i32,
    pub hw_val: i32,
    pub hw_contrast: i32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DfSdr2HdrParams {
    pub strength: f32,
    pub shadow_lift: f32,
    pub highlight_boost: f32,
    pub bit_depth: u32,
}

impl Default for DfSdr2HdrParams {
    fn default() -> Self {
        Self {
            strength: 1.0,
            shadow_lift: 0.25,
            highlight_boost: 0.35,
            bit_depth: 16,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DfKelirStep {
    pub kind: u8,
    pub _pad: [u8; 3],
    pub intensity: f32,
    pub v: [f32; DF_KELIR_MAX_PARAMS],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DfKelirParams {
    pub primaries: u8,
    pub bit_depth: u8,
    pub step_count: u8,
    pub bypass: u8,
    pub steps: [DfKelirStep; DF_KELIR_MAX_STEPS],
}

impl Default for DfKelirParams {
    fn default() -> Self {
        Self {
            primaries: DF_KELIR_PRIMARIES_SRGB,
            bit_depth: 12,
            step_count: 0,
            bypass: 0,
            steps: [DfKelirStep {
                kind: 0,
                _pad: [0; 3],
                intensity: 0.0,
                v: [0.0; DF_KELIR_MAX_PARAMS],
            }; DF_KELIR_MAX_STEPS],
        }
    }
}
