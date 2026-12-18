// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Static SM8735 (onyx / `o10u`) acoustic baseline calibration baked from
//! `odm/etc/dolby/dax-default.xml`.

pub const NUM_OPT_BANDS: usize = 20;
pub const NUM_REG_BANDS: usize = 20;
pub const NUM_MBDRC_VALS: usize = 80;
pub const NUM_CEQT_VALS: usize = 155;
pub const NUM_RSSA_BANDS: usize = 6;
pub const NUM_IEQ_BANDS: usize = 20;

#[derive(Clone, Copy)]
pub struct RouteTuning {
    pub aob_enable: i32,
    pub aob_freq: [i32; NUM_OPT_BANDS],
    pub aob_gain_l: [i32; NUM_OPT_BANDS],
    pub aob_gain_r: [i32; NUM_OPT_BANDS],
    pub reg_enable: i32,
    pub reg_spk_dist: i32,
    pub reg_freq: [i32; NUM_REG_BANDS],
    pub reg_thresh_lo: [i32; NUM_REG_BANDS],
    pub reg_thresh_hi: [i32; NUM_REG_BANDS],
    pub reg_isolated: [i32; NUM_REG_BANDS],
    pub reg_overdrive: i32,
    pub reg_timbre: i32,
    pub reg_dist_slope: i32,
    pub reg_stress: [i32; 4],
    pub be_boost: i32,
    pub be_cutoff: i32,
    pub be_width: i32,
    pub vb_mode: i32,
    pub vb_overall_gain: i32,
    pub vb_slope_gain: i32,
    pub vb_mix_freqs: [i32; 2],
    pub vb_src_freqs: [i32; 2],
    pub vb_subgains: [i32; 3],
    pub vb_harmgains: [i32; 4],
    pub vb_hybgains: [i32; 6],
    pub vb_rolloff_gain: i32,
    pub vb_blend_gain: i32,
    pub vb_comp: [i32; 7],
    pub mbdrc_enable: i32,
    pub mbdrc_tuning: [i32; NUM_MBDRC_VALS],
    pub height_filter_mode: i32,
    pub spk_virt_mode: i32,
    pub asv_start_bin: i32,
    pub asv_cfg: [i32; 8],
    pub vol_modeler_cal: i32,
    pub ceq_enable: i32,
}

/// Primary internal speaker calibration (`speaker_landscape`, also bound to
/// `default_internal_speaker` in `odm/etc/dolby/dax-default.xml`).
pub const ONYX_SPEAKER_LANDSCAPE: RouteTuning = RouteTuning {
    aob_enable: 1,
    aob_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    aob_gain_l: [-161, -16, 4, -9, -85, -161, -61, -27, -25, -20, -67, -65, -85, -174, -123, -15, -36, -124, -53, -24],
    aob_gain_r: [-159, -16, 4, -27, -111, -161, -61, -27, -25, -20, 8, -25, -104, -123, -94, -1, -16, -42, -43, -24],
    reg_enable: 1,
    reg_spk_dist: 1,
    reg_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    reg_thresh_lo: [-669, -192, -192, -325, -404, -384, -388, -410, -400, -348, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192],
    reg_thresh_hi: [-477, 0, 0, -133, -212, -192, -196, -218, -208, -156, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_isolated: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
    reg_overdrive: 0,
    reg_timbre: 12,
    reg_dist_slope: 16,
    reg_stress: [240, 240, 96, 96],
    be_boost: 84,
    be_cutoff: 457,
    be_width: 16,
    vb_mode: 3,
    vb_overall_gain: 0,
    vb_slope_gain: 0,
    vb_mix_freqs: [94, 469],
    vb_src_freqs: [35, 160],
    vb_subgains: [-32, -144, -192],
    vb_harmgains: [-160, 64, 96, 48],
    vb_hybgains: [32, -192, -192, -320, -320, -320],
    vb_rolloff_gain: -3,
    vb_blend_gain: -20,
    vb_comp: [1, 64, -320, 128, 32, 28, 53],
    mbdrc_enable: 1,
    mbdrc_tuning: [1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -400, 0, -400, -400, -288, -80, 25, 57, 64, 1, -400, 0, -400, -400, -280, -80, 25, 57, 80, 1, -400, 0, -400, -400, -288, -80, 38, 59, 48, 1, -400, 0, -400, -400, -240, -48, 41, 71, 64, 1, -400, 0, -400, -400, -240, -64, 40, 70, 64, 1, -448, 0, -432, -400, -240, -32, 40, 61, 16, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0],
    height_filter_mode: 1,
    spk_virt_mode: 2,
    asv_start_bin: 16,
    asv_cfg: [16, 32603, 11305, 5079, 1, 3, 0, 1],
    vol_modeler_cal: 0,
    ceq_enable: 1,
};

/// Portrait speaker calibration (`speaker_portrait` in `odm/etc/dolby/dax-default.xml`).
/// Note: Xiaomi ODM ships flat `0` AOB gains, `ceq_enable = 0`, and default regulator
/// thresholds for `speaker_portrait` while routing `default_internal_speaker` to
/// `speaker_landscape`.
pub const ONYX_SPEAKER_PORTRAIT: RouteTuning = RouteTuning {
    aob_enable: 1,
    aob_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    aob_gain_l: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    aob_gain_r: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_enable: 1,
    reg_spk_dist: 1,
    reg_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    reg_thresh_lo: [-192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192],
    reg_thresh_hi: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_isolated: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_overdrive: 0,
    reg_timbre: 12,
    reg_dist_slope: 16,
    reg_stress: [96, 96, 96, 96],
    be_boost: 192,
    be_cutoff: 200,
    be_width: 16,
    vb_mode: 3,
    vb_overall_gain: 0,
    vb_slope_gain: 0,
    vb_mix_freqs: [94, 469],
    vb_src_freqs: [35, 160],
    vb_subgains: [-32, -144, -192],
    vb_harmgains: [-2080, 48, 48, 48],
    vb_hybgains: [0, 0, 0, 0, 0, 0],
    vb_rolloff_gain: 0,
    vb_blend_gain: 10,
    vb_comp: [0, 0, -320, 96, 32, 50, 50],
    mbdrc_enable: 1,
    mbdrc_tuning: [1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0],
    height_filter_mode: 1,
    spk_virt_mode: 2,
    asv_start_bin: 22,
    asv_cfg: [16, 32603, 11305, 5079, 1, 3, 0, 1],
    vol_modeler_cal: 0,
    ceq_enable: 0,
};

/// Speaker spatializer calibration (`speaker_spatilizer_90` / `speaker_spatilizer_270`
/// in `odm/etc/dolby/dax-default.xml`; both orientations share identical curves).
pub const ONYX_SPEAKER_SPATIALIZER: RouteTuning = RouteTuning {
    aob_enable: 1,
    aob_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    aob_gain_l: [-241, 0, 4, 0, -26, -28, -43, -50, -13, 0, -17, -67, -98, -180, 0, -8, -18, -50, 0, 0],
    aob_gain_r: [-241, 0, 4, 0, -26, -28, -89, -60, -13, 0, -75, -125, -141, -103, 0, 0, -22, -62, 0, 0],
    reg_enable: 1,
    reg_spk_dist: 1,
    reg_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    reg_thresh_lo: [-672, -192, -192, -192, -192, -360, -380, -364, -344, -295, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192],
    reg_thresh_hi: [-480, 0, 0, 0, 0, -168, -188, -172, -152, -103, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_isolated: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0],
    reg_overdrive: 0,
    reg_timbre: 12,
    reg_dist_slope: 16,
    reg_stress: [217, 159, 96, 96],
    be_boost: 192,
    be_cutoff: 200,
    be_width: 16,
    vb_mode: 3,
    vb_overall_gain: 0,
    vb_slope_gain: 0,
    vb_mix_freqs: [94, 469],
    vb_src_freqs: [35, 160],
    vb_subgains: [-32, -144, -192],
    vb_harmgains: [-132, 64, 64, 64],
    vb_hybgains: [51, -288, -288, -252, -320, -320],
    vb_rolloff_gain: -8,
    vb_blend_gain: -20,
    vb_comp: [1, 79, -169, 64, 32, 50, 50],
    mbdrc_enable: 1,
    mbdrc_tuning: [0, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -80, 0, -48, 50, 50, 48, 1, -1600, 0, -1120, -80, 0, -48, 50, 50, 48, 1, -1600, 0, -1120, -128, 0, -48, 50, 50, 48, 1, -1600, 0, -1120, -128, 0, -32, 50, 50, 32, 1, -1600, 0, -1120, -128, 0, 0, 50, 50, 0, 1, -1600, 0, -1120, -128, 0, 0, 50, 50, 16, 1, -1600, 0, -1120, -128, -80, -32, 50, 50, 16],
    height_filter_mode: 1,
    spk_virt_mode: 2,
    asv_start_bin: 22,
    asv_cfg: [16, 32603, 11305, 5079, 1, 3, 0, 1],
    vol_modeler_cal: 0,
    ceq_enable: 0,
};

/// Default headphone / Bluetooth / USB calibration (`headphone` in
/// `odm/etc/dolby/dax-default.xml`).
pub const ONYX_HEADPHONE: RouteTuning = RouteTuning {
    aob_enable: 0,
    aob_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    aob_gain_l: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    aob_gain_r: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_enable: 1,
    reg_spk_dist: 0,
    reg_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    reg_thresh_lo: [-192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192],
    reg_thresh_hi: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_isolated: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_overdrive: 0,
    reg_timbre: 12,
    reg_dist_slope: 16,
    reg_stress: [96, 96, 96, 96],
    be_boost: 96,
    be_cutoff: 160,
    be_width: 16,
    vb_mode: 3,
    vb_overall_gain: 0,
    vb_slope_gain: 0,
    vb_mix_freqs: [99, 281],
    vb_src_freqs: [30, 90],
    vb_subgains: [-48, -480, -240],
    vb_harmgains: [-2080, 48, 48, 48],
    vb_hybgains: [0, 0, 0, 0, 0, 0],
    vb_rolloff_gain: 0,
    vb_blend_gain: 10,
    vb_comp: [0, 0, -320, 96, 32, 50, 50],
    mbdrc_enable: 0,
    mbdrc_tuning: [1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0],
    height_filter_mode: 0,
    spk_virt_mode: 2,
    asv_start_bin: 22,
    asv_cfg: [16, 32603, 11305, 5079, 1, 3, 0, 1],
    vol_modeler_cal: 160,
    ceq_enable: 0,
};

/// Headphone / Bluetooth / USB spatializer calibration (`headphone_spatializer` in
/// `odm/etc/dolby/dax-default.xml`).
pub const ONYX_HEADPHONE_SPATIALIZER: RouteTuning = RouteTuning {
    aob_enable: 1,
    aob_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    aob_gain_l: [48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 42, 20, 23, 16, 12, 16, 28, 38, 44],
    aob_gain_r: [48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 42, 20, 23, 16, 12, 16, 28, 38, 44],
    reg_enable: 1,
    reg_spk_dist: 0,
    reg_freq: [47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000, 11250, 13875, 19688],
    reg_thresh_lo: [-192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192, -192],
    reg_thresh_hi: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_isolated: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    reg_overdrive: 0,
    reg_timbre: 12,
    reg_dist_slope: 16,
    reg_stress: [96, 96, 96, 96],
    be_boost: 96,
    be_cutoff: 160,
    be_width: 16,
    vb_mode: 3,
    vb_overall_gain: 0,
    vb_slope_gain: 0,
    vb_mix_freqs: [99, 281],
    vb_src_freqs: [30, 90],
    vb_subgains: [-48, -480, -240],
    vb_harmgains: [-2080, 48, 48, 48],
    vb_hybgains: [0, 0, 0, 0, 0, 0],
    vb_rolloff_gain: 0,
    vb_blend_gain: 10,
    vb_comp: [0, 0, -320, 96, 32, 50, 50],
    mbdrc_enable: 0,
    mbdrc_tuning: [1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0, 1, -1600, 0, -1120, -400, -240, 0, 5, 10, 0],
    height_filter_mode: 0,
    spk_virt_mode: 2,
    asv_start_bin: 22,
    asv_cfg: [16, 32603, 11305, 5079, 1, 3, 0, 1],
    vol_modeler_cal: 160,
    ceq_enable: 0,
};

/// Complex equalizer (`CEQT`, QDSP `0x108E0`) left-channel filter taps for
/// `speaker_landscape` (155 values from `complex-equalizer-tuning-left`).
pub const ONYX_SPEAKER_LANDSCAPE_CEQT_L: [i32; NUM_CEQT_VALS] = [
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 20970, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 28834, 0, 23592,
    0, 21626, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0,
];

/// Complex equalizer (`CEQT`, QDSP `0x108E0`) right-channel filter taps for
/// `speaker_landscape` (155 values from `complex-equalizer-tuning-right`).
pub const ONYX_SPEAKER_LANDSCAPE_CEQT_R: [i32; NUM_CEQT_VALS] = [
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 20315, 0, 32767, 0, 32767, 0, 14417,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 25558, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767,
    0, 32767, 0, 32767, 0, 32767, 0, 32767, 0, 32767, 0,
];

/// 6-band L/R regulator sibilance suppressor amounts (`[left, right]`) for
/// `speaker_landscape` (`regulator-sibilance-suppress-amounts-left/right`).
pub const ONYX_SPEAKER_LANDSCAPE_RSSA: [[i32; NUM_RSSA_BANDS]; 2] = [
    [-471, -492, -488, -468, -505, -465],
    [-458, -492, -491, -468, -505, -461],
];

/// 6-band L/R regulator sibilance suppressor amounts (`[left, right]`) for
/// `speaker_spatilizer_90` / `speaker_spatilizer_270`.
pub const ONYX_SPEAKER_SPATIALIZER_RSSA: [[i32; NUM_RSSA_BANDS]; 2] = [
    [-375, -444, -440, -436, -393, -433],
    [-378, -444, -440, -436, -393, -429],
];

/// 20-band Intelligent Equalizer (`IEBS`, QDSP `0x108EA`) center frequencies (Hz).
pub const ONYX_IEQ_FREQS: [i32; NUM_IEQ_BANDS] = [
    47, 141, 234, 328, 469, 656, 844, 1031, 1313, 1688, 2250, 3000, 3750, 4688, 5813, 7125, 9000,
    11250, 13875, 19688,
];

/// 20-band IEQ target curve for preset `balanced` (`preset id="2"`).
pub const ONYX_IEQ_BALANCED: [i32; NUM_IEQ_BANDS] = [
    157, 167, 218, 218, 203, 188, 192, 192, 205, 213, 218, 209, 193, 159, 134, 97, 71, 22, -90,
    -283,
];

/// 20-band IEQ target curve for preset `detailed` (`preset id="1"`).
pub const ONYX_IEQ_DETAILED: [i32; NUM_IEQ_BANDS] = [
    150, 142, 188, 216, 189, 195, 202, 199, 210, 225, 230, 236, 235, 235, 214, 165, 112, 49, -24,
    -217,
];

/// 20-band IEQ target curve for preset `warm` (`preset id="3"`).
pub const ONYX_IEQ_WARM: [i32; NUM_IEQ_BANDS] = [
    114, 146, 183, 169, 170, 128, 103, 90, 98, 126, 127, 140, 96, 85, 80, 66, 38, -32, -132, -275,
];

/// Volume leveler baseline parameters from `odm/etc/dolby/dax-default.xml` (Q4 dB).
pub const DVLI: i32 = -256; // volume-leveler-in-target (-16.0 dB)
pub const DVLO: i32 = -256; // volume-leveler-out-target (-16.0 dB)
pub const DVLC: i32 = 0; // volume-leveler-compressor-enable (false)
pub const DVLA: i32 = 0; // volume-leveler-amount

/// Per-profile speaker `volmax-boost` values (Q4 dB) from `odm/etc/dolby/dax-default.xml`.
pub const VMB_DYNAMIC: i32 = 88; // Profile 0 (Dynamic), speaker (+5.5 dB)
pub const VMB_MOVIE: i32 = 40; // Profile 1 (Movie), speaker (+2.5 dB)
pub const VMB_MUSIC: i32 = 16; // Profile 2 (Music), speaker (+1.0 dB)
pub const VMB_CUSTOM: i32 = 32; // Profile 3 (Custom), speaker (+2.0 dB)
pub const VMB_VOICE: i32 = 29; // Profile 8 (Voice), speaker (+1.8125 dB)

/// Per-profile headphone `volmax-boost` values (Q4 dB) from `odm/etc/dolby/dax-default.xml`.
pub const VMB_HEADPHONE_DYNAMIC: i32 = 40; // Profile 0 (Dynamic), headphone (+2.5 dB)
pub const VMB_HEADPHONE_MOVIE: i32 = 40; // Profile 1 (Movie), headphone (+2.5 dB)
pub const VMB_HEADPHONE_MUSIC: i32 = 16; // Profile 2 (Music), headphone (+1.0 dB)
pub const VMB_HEADPHONE_CUSTOM: i32 = 32; // Profile 3 (Custom), headphone (+2.0 dB)
pub const VMB_HEADPHONE_VOICE: i32 = 32; // Profile 8 (Voice), headphone (+2.0 dB)
