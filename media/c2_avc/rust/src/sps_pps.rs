// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Complete H.264 / AVC SPS, PPS, and VUI parser (ITU-T H.264 §7.3.2.1 & Annex E).

use crate::nal_neon::strip_epb;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VuiParameters {
    pub video_full_range_flag: bool,
    pub colour_description_present: bool,
    pub colour_primaries: u8,
    pub transfer_characteristics: u8,
    pub matrix_coefficients: u8,
    pub timing_info_present: bool,
    pub num_units_in_tick: u32,
    pub time_scale: u32,
    pub fixed_frame_rate_flag: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpsInfo {
    pub profile_idc: u8,
    pub constraint_flags: u8,
    pub level_idc: u8,
    pub sps_id: u32,
    pub chroma_format_idc: u32,
    pub bit_depth_luma: u8,
    pub bit_depth_chroma: u8,
    pub max_num_ref_frames: u32,
    pub coded_width: u32,
    pub coded_height: u32,
    pub crop_left: u32,
    pub crop_right: u32,
    pub crop_top: u32,
    pub crop_bottom: u32,
    pub display_width: u32,
    pub display_height: u32,
    pub frame_mbs_only: bool,
    pub vui: Option<VuiParameters>,
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn bits_left(&self) -> usize {
        self.data.len().saturating_mul(8).saturating_sub(self.bit_pos)
    }

    fn read_bit(&mut self) -> Option<u32> {
        if self.bits_left() == 0 {
            return None;
        }
        let byte = self.data[self.bit_pos >> 3];
        let shift = 7 - (self.bit_pos & 7);
        self.bit_pos += 1;
        Some(((byte >> shift) & 1) as u32)
    }

    fn read_bits(&mut self, n: usize) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        if n > 32 || self.bits_left() < n {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.read_bit()?;
        }
        Some(v)
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut zeros = 0usize;
        while self.read_bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        if zeros == 0 {
            return Some(0);
        }
        let suffix = self.read_bits(zeros)?;
        Some(((1u32 << zeros) - 1).checked_add(suffix)?)
    }

    fn read_se(&mut self) -> Option<i32> {
        let code = self.read_ue()?;
        let mag = ((code + 1) >> 1) as i32;
        if (code & 1) == 1 { Some(mag) } else { Some(-mag) }
    }

    fn skip_scaling_list(&mut self, size: usize) -> Option<()> {
        let mut last_scale = 8i32;
        let mut next_scale = 8i32;
        for _ in 0..size {
            if next_scale != 0 {
                let delta = self.read_se()?;
                next_scale = (last_scale + delta + 256) % 256;
            }
            last_scale = if next_scale == 0 { last_scale } else { next_scale };
        }
        Some(())
    }
}

/// Parse an H.264 SPS NAL unit (including the 1-byte NAL header `0x67`/`0x27`).
pub fn parse_sps_nal(nal_ebsp: &[u8]) -> Option<SpsInfo> {
    if nal_ebsp.len() < 4 || (nal_ebsp[0] & 0x1F) != 7 {
        return None;
    }
    let mut rbsp = Vec::new();
    strip_epb(&nal_ebsp[1..], &mut rbsp);
    let mut br = BitReader::new(&rbsp);

    let profile_idc = br.read_bits(8)? as u8;
    let constraint_flags = br.read_bits(8)? as u8;
    let level_idc = br.read_bits(8)? as u8;
    let sps_id = br.read_ue()?;

    let mut chroma_format_idc = 1u32;
    let mut bit_depth_luma = 8u8;
    let mut bit_depth_chroma = 8u8;

    let is_high_profile = matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    );
    if is_high_profile {
        chroma_format_idc = br.read_ue()?;
        if chroma_format_idc == 3 {
            let _separate_colour_plane_flag = br.read_bit()?;
        }
        bit_depth_luma = (br.read_ue()? + 8).min(14) as u8;
        bit_depth_chroma = (br.read_ue()? + 8).min(14) as u8;
        let _qpprime_y_zero_transform_bypass = br.read_bit()?;
        let seq_scaling_matrix_present = br.read_bit()? != 0;
        if seq_scaling_matrix_present {
            let count = if chroma_format_idc != 3 { 8 } else { 12 };
            for i in 0..count {
                if br.read_bit()? != 0 {
                    br.skip_scaling_list(if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }

    let _log2_max_frame_num_minus4 = br.read_ue()?;
    let pic_order_cnt_type = br.read_ue()?;
    if pic_order_cnt_type == 0 {
        let _log2_max_pic_order_cnt_lsb_minus4 = br.read_ue()?;
    } else if pic_order_cnt_type == 1 {
        let _delta_pic_order_always_zero = br.read_bit()?;
        let _offset_for_non_ref_pic = br.read_se()?;
        let _offset_for_top_to_bottom_field = br.read_se()?;
        let num_ref_frames_in_poc_cycle = br.read_ue()?;
        for _ in 0..num_ref_frames_in_poc_cycle {
            let _offset = br.read_se()?;
        }
    }

    let max_num_ref_frames = br.read_ue()?;
    let _gaps_in_frame_num_value_allowed = br.read_bit()?;
    let pic_width_in_mbs_minus1 = br.read_ue()?;
    let pic_height_in_map_units_minus1 = br.read_ue()?;
    let frame_mbs_only = br.read_bit()? != 0;
    if !frame_mbs_only {
        let _mb_adaptive_frame_field = br.read_bit()?;
    }
    let _direct_8x8_inference = br.read_bit()?;

    let mut crop_left = 0u32;
    let mut crop_right = 0u32;
    let mut crop_top = 0u32;
    let mut crop_bottom = 0u32;
    if br.read_bit()? != 0 {
        crop_left = br.read_ue()?;
        crop_right = br.read_ue()?;
        crop_top = br.read_ue()?;
        crop_bottom = br.read_ue()?;
    }

    let coded_width = (pic_width_in_mbs_minus1 + 1).checked_mul(16)?;
    let coded_height = (2 - u32::from(frame_mbs_only))
        .checked_mul(pic_height_in_map_units_minus1 + 1)?
        .checked_mul(16)?;

    let (sub_width_c, sub_height_c) = match chroma_format_idc {
        0 => (1u32, 1u32),
        1 => (2u32, 2u32),
        2 => (2u32, 1u32),
        _ => (1u32, 1u32),
    };
    let crop_unit_x = sub_width_c;
    let crop_unit_y = sub_height_c * (2 - u32::from(frame_mbs_only));

    let px_crop_left = crop_left.saturating_mul(crop_unit_x);
    let px_crop_right = crop_right.saturating_mul(crop_unit_x);
    let px_crop_top = crop_top.saturating_mul(crop_unit_y);
    let px_crop_bottom = crop_bottom.saturating_mul(crop_unit_y);

    let display_width = coded_width.saturating_sub(px_crop_left + px_crop_right);
    let display_height = coded_height.saturating_sub(px_crop_top + px_crop_bottom);
    if display_width == 0 || display_height == 0 {
        return None;
    }

    let vui = if br.read_bit().unwrap_or(0) != 0 {
        parse_vui(&mut br)
    } else {
        None
    };

    Some(SpsInfo {
        profile_idc,
        constraint_flags,
        level_idc,
        sps_id,
        chroma_format_idc,
        bit_depth_luma,
        bit_depth_chroma,
        max_num_ref_frames,
        coded_width,
        coded_height,
        crop_left: px_crop_left,
        crop_right: px_crop_right,
        crop_top: px_crop_top,
        crop_bottom: px_crop_bottom,
        display_width,
        display_height,
        frame_mbs_only,
        vui,
    })
}

fn parse_vui(br: &mut BitReader<'_>) -> Option<VuiParameters> {
    let mut vui = VuiParameters {
        colour_primaries: 2,
        transfer_characteristics: 2,
        matrix_coefficients: 2,
        ..Default::default()
    };
    if br.read_bit()? != 0 {
        let aspect_ratio_idc = br.read_bits(8)?;
        if aspect_ratio_idc == 255 {
            let _sar_w = br.read_bits(16)?;
            let _sar_h = br.read_bits(16)?;
        }
    }
    if br.read_bit()? != 0 {
        let _overscan_appropriate = br.read_bit()?;
    }
    if br.read_bit()? != 0 {
        let _video_format = br.read_bits(3)?;
        vui.video_full_range_flag = br.read_bit()? != 0;
        if br.read_bit()? != 0 {
            vui.colour_description_present = true;
            vui.colour_primaries = br.read_bits(8)? as u8;
            vui.transfer_characteristics = br.read_bits(8)? as u8;
            vui.matrix_coefficients = br.read_bits(8)? as u8;
        }
    }
    if br.read_bit()? != 0 {
        let _chroma_top = br.read_ue()?;
        let _chroma_bot = br.read_ue()?;
    }
    if br.read_bit()? != 0 {
        vui.timing_info_present = true;
        vui.num_units_in_tick = br.read_bits(32)?;
        vui.time_scale = br.read_bits(32)?;
        vui.fixed_frame_rate_flag = br.read_bit()? != 0;
    }
    Some(vui)
}
