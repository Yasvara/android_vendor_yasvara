// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact `#[repr(C)]` Qualcomm PAL BT codec configuration structs for SM8735 (`onyx`).
//!
//! Verified against `src/hardware/qcom-caf/sm8750/audio/pal/plugins/codecs/{bt_intf.h,bt_bundle.h,bt_aptx.h,bt_ble.h}`
//! and Ghidra headless decompilations of `btaudio_offload_if.so`, `lib_bt_lhdc.so`, and `lib_bt_mihc.so`.

use core::mem::{offset_of, size_of};

/// PAL `codec_format_t` identifiers (`bt_intf.h` + `lib_bt_lhdc.so` / `lib_bt_mihc.so`).
pub const CODEC_TYPE_INVALID: u32 = 0xFFFF_FFFF;
pub const CODEC_TYPE_AAC: u32 = 0x0400_0000;
pub const CODEC_TYPE_SBC: u32 = 0x1F00_0000;
pub const CODEC_TYPE_APTX: u32 = 0x2000_0000;
pub const CODEC_TYPE_APTX_HD: u32 = 0x2100_0000;
pub const CODEC_TYPE_LDAC: u32 = 0x2300_0000;
pub const CODEC_TYPE_APTX_AD: u32 = 0x2500_0000;
pub const CODEC_TYPE_LHDC: u32 = 0x2800_0000;
pub const CODEC_TYPE_LC3: u32 = 0x2B00_0000;
pub const CODEC_TYPE_APTX_AD_QLEA: u32 = 0x3000_0000;
pub const CODEC_TYPE_APTX_AD_R4: u32 = 0x3100_0000;
pub const CODEC_TYPE_MIHC: u32 = 0x3400_0000;

/// Maximum number of LC3 stream map entries stored inline in `PalCodecStorage`.
pub const MAX_LC3_STREAM_MAP: usize = 8;

/// `audio_sbc_encoder_config_t` (24 bytes, `bt_bundle.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioSbcEncoderConfig {
    pub subband: u32,
    pub blk_len: u32,
    pub sampling_rate: u16,
    /// `0 = MONO, 1 = DUAL, 2 = STEREO, 3 = JOINT_STEREO` (`bt_bundle.c`).
    pub channels: u8,
    /// `0 = SNR, 1 = LOUDNESS` (`bt_bundle.c: if (sbc_bt_cfg->alloc) LOUDNESS else SNR`).
    pub alloc: u8,
    pub min_bitpool: u8,
    pub max_bitpool: u8,
    pub _pad0: [u8; 2],
    pub bitrate: u32,
    pub bits_per_sample: u32,
}

/// `aac_frame_size_control_t` (8 bytes, `bt_bundle.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AacFrameSizeControl {
    /// `0 = MTU_SIZE, 1 = PEAK_BIT_RATE, 2 = BIT_RATE_MODE`
    pub ctl_type: u32,
    pub ctl_value: u32,
}

/// `bit_rate_level_map_t` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BitrateLevelEntry {
    pub link_quality_level: u32,
    pub bitrate: u32,
}

/// `bitrate_level_map_t` with 5 ABR levels (44 bytes, `bt_bundle.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BitrateMap5 {
    pub num_levels: u32,
    pub levels: [BitrateLevelEntry; 5],
}

/// `bitrate_level_map_t` with 6 ABR levels (52 bytes, `lib_bt_lhdc.so` / `lib_bt_mihc.so`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BitrateMap6 {
    pub num_levels: u32,
    pub levels: [BitrateLevelEntry; 6],
}

/// `aac_abr_control_t` (48 bytes, `bt_bundle.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AacAbrControl {
    pub is_abr_enabled: bool,
    pub _pad0: [u8; 3],
    pub level_to_bitrate_map: BitrateMap5,
}

/// `audio_aac_encoder_config_t` (56 bytes on LP64, `bt_bundle.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AudioAacEncoderConfig {
    /// `0 = AAC_LC`
    pub enc_mode: u32,
    /// `4 = LATM/LOAS` (`AAC_FORMAT_FLAG_LATM`)
    pub format_flag: u16,
    /// `1 = Mono, 2 = Stereo`
    pub channels: u16,
    pub sampling_rate: u32,
    pub bitrate: u32,
    pub bits_per_sample: u32,
    pub frame_ctl: AacFrameSizeControl,
    pub size_control_struct: u8,
    pub _pad0: [u8; 3],
    pub frame_ctl_ptr: *mut AacFrameSizeControl,
    pub abr_size_control_struct: u8,
    pub _pad1: [u8; 7],
    pub abr_ctl_ptr: *mut AacAbrControl,
}

impl Default for AudioAacEncoderConfig {
    fn default() -> Self {
        Self {
            enc_mode: 0,
            format_flag: 4,
            channels: 2,
            sampling_rate: 44_100,
            bitrate: 0,
            bits_per_sample: 16,
            frame_ctl: AacFrameSizeControl::default(),
            size_control_struct: 0,
            _pad0: [0; 3],
            frame_ctl_ptr: core::ptr::null_mut(),
            abr_size_control_struct: 0,
            _pad1: [0; 7],
            abr_ctl_ptr: core::ptr::null_mut(),
        }
    }
}

/// `audio_ldac_encoder_config_t` (64 bytes, `bt_bundle.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioLdacEncoderConfig {
    pub sampling_rate: u32,
    pub bit_rate: u32,
    /// `1 = STEREO, 2 = DUAL, 4 = MONO`
    pub channel_mode: u16,
    pub mtu: u16,
    pub bits_per_sample: u32,
    pub is_abr_enabled: bool,
    pub _pad0: [u8; 3],
    pub level_to_bitrate_map: BitrateMap5,
}

/// `audio_aptx_encoder_config_t` / `audio_aptx_hd_encoder_config_t` (12 bytes, `bt_aptx.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioAptxEncoderConfig {
    pub sampling_rate: u16,
    pub channels: u8,
    pub _pad0: u8,
    pub bitrate: u32,
    pub bits_per_sample: u32,
}

/// `audio_aptx_ad_encoder_config_t` (72 bytes, `bt_aptx.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioAptxAdEncoderConfig {
    /// `1 = 48k, 2 = 44.1k, 3 = 96k`
    pub sampling_rate: u32,
    pub mtu: u32,
    /// `0 = JOINT_STEREO, 1 = MONO, 2 = DUAL_MONO, 4 = TWS_STEREO`
    pub channel_mode: i32,
    pub min_sink_mode_a: u32,
    pub max_sink_mode_a: u32,
    pub min_sink_mode_b: u32,
    pub max_sink_mode_b: u32,
    pub min_sink_mode_c: u32,
    pub max_sink_mode_c: u32,
    pub encoder_mode: u32,
    pub ttp_ll_0: u8,
    pub ttp_ll_1: u8,
    pub ttp_hq_0: u8,
    pub ttp_hq_1: u8,
    pub ttp_tws_0: u8,
    pub ttp_tws_1: u8,
    pub _pad0: [u8; 2],
    pub bits_per_sample: u32,
    pub input_mode: u32,
    pub fade_duration: u32,
    pub sink_cap: [u8; 11],
    pub _pad1: u8,
}

/// `lc3_cfg_t` (48 bytes, `bt_ble.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lc3Cfg {
    pub api_version: u32,
    pub sampling_freq: u32,
    pub max_octets_per_frame: u32,
    pub frame_duration: u32,
    pub bit_depth: u32,
    pub num_blocks: u32,
    pub default_q_level: u8,
    pub vendor_specific: [u8; 16],
    pub _pad0: [u8; 3],
    pub mode: u32,
}

/// `lc3_stream_map_t` (8 bytes, `bt_ble.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lc3StreamMap {
    pub audio_location: u32,
    pub stream_id: u8,
    /// `0 = TO_AIR, 1 = FROM_AIR`
    pub direction: u8,
    pub _pad0: [u8; 2],
}

/// `lc3_encoder_cfg_t` (64 bytes on LP64, `bt_ble.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Lc3EncoderCfg {
    pub to_air_config: Lc3Cfg,
    pub stream_map_size: u8,
    pub _pad0: [u8; 7],
    pub stream_map_out: *mut Lc3StreamMap,
}

impl Default for Lc3EncoderCfg {
    fn default() -> Self {
        Self {
            to_air_config: Lc3Cfg::default(),
            stream_map_size: 0,
            _pad0: [0; 7],
            stream_map_out: core::ptr::null_mut(),
        }
    }
}

/// `lc3_decoder_cfg_t` (64 bytes on LP64, `bt_ble.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Lc3DecoderCfg {
    pub from_air_config: Lc3Cfg,
    pub decoder_output_channel: u32,
    pub stream_map_size: u8,
    pub _pad0: [u8; 3],
    pub stream_map_in: *mut Lc3StreamMap,
}

impl Default for Lc3DecoderCfg {
    fn default() -> Self {
        Self {
            from_air_config: Lc3Cfg::default(),
            decoder_output_channel: 0,
            stream_map_size: 0,
            _pad0: [0; 3],
            stream_map_in: core::ptr::null_mut(),
        }
    }
}

/// `audio_lc3_codec_cfg_t` (136 bytes on LP64, `bt_ble.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AudioLc3CodecCfg {
    pub enc_cfg: Lc3EncoderCfg,
    pub dec_cfg: Lc3DecoderCfg,
    pub is_enc_config_set: bool,
    pub is_dec_config_set: bool,
    pub _pad0: [u8; 6],
}

/// `audio_lhdc_encoder_config_t` (148 bytes = `0x94`, verified from `lib_bt_lhdc.so`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioLhdcEncoderConfig {
    pub sampling_rate: u32,
    pub bitrate: u32,
    pub bits_per_sample: u32,
    pub channel_mode: u16,
    pub mtu: u16,
    pub is_ll_supported: bool,
    pub is_abr_enabled: bool,
    pub is_ar_enabled: bool,
    pub is_meta_enabled: bool,
    pub is_llac_enabled: bool,
    pub is_jas_enabled: bool,
    pub _pad0: u8,
    pub is_lossless_enabled: bool,
    pub enable_embed_meta: bool,
    pub _pad1: [u8; 3],
    pub lhdc_abr_map: BitrateMap6,
    pub llac_abr_map: BitrateMap6,
    pub version: u8,
    pub _pad2: [u8; 3],
    pub min_target_bitrate: u32,
    pub max_target_bitrate: u32,
    pub channel_split_mode: u32,
}

/// `audio_mihc_encoder_config_t` (144 bytes = `0x90`, verified from `lib_bt_mihc.so`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioMihcEncoderConfig {
    pub sampling_rate: u32,
    pub bitrate: u32,
    pub bits_per_sample: u32,
    pub channel_mode: u16,
    pub mtu: u16,
    pub is_ll_supported: bool,
    pub is_abr_enabled: bool,
    pub is_ar_enabled: bool,
    pub is_meta_enabled: bool,
    pub is_llac_enabled: bool,
    pub is_jas_enabled: bool,
    pub _pad0: u8,
    pub is_lossless_enabled: bool,
    pub mihc_abr_map: BitrateMap6,
    pub llac_abr_map: BitrateMap6,
    pub version: u8,
    pub _pad1: [u8; 3],
    pub min_target_bitrate: u32,
    pub max_target_bitrate: u32,
    pub channel_split_mode: u32,
}

// Compile-time ABI layout assertions on 64-bit targets (aarch64 + x86_64 host).
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<AudioSbcEncoderConfig>() == 24);
    assert!(offset_of!(AudioSbcEncoderConfig, sampling_rate) == 0x08);
    assert!(offset_of!(AudioSbcEncoderConfig, channels) == 0x0A);
    assert!(offset_of!(AudioSbcEncoderConfig, alloc) == 0x0B);
    assert!(offset_of!(AudioSbcEncoderConfig, bitrate) == 0x10);
    assert!(offset_of!(AudioSbcEncoderConfig, bits_per_sample) == 0x14);

    assert!(size_of::<AacFrameSizeControl>() == 8);
    assert!(size_of::<BitrateMap5>() == 44);
    assert!(size_of::<AacAbrControl>() == 48);
    assert!(size_of::<AudioAacEncoderConfig>() == 56);
    assert!(offset_of!(AudioAacEncoderConfig, frame_ctl) == 0x14);
    assert!(offset_of!(AudioAacEncoderConfig, size_control_struct) == 0x1C);
    assert!(offset_of!(AudioAacEncoderConfig, frame_ctl_ptr) == 0x20);
    assert!(offset_of!(AudioAacEncoderConfig, abr_size_control_struct) == 0x28);
    assert!(offset_of!(AudioAacEncoderConfig, abr_ctl_ptr) == 0x30);

    assert!(size_of::<AudioLdacEncoderConfig>() == 64);
    assert!(offset_of!(AudioLdacEncoderConfig, channel_mode) == 0x08);
    assert!(offset_of!(AudioLdacEncoderConfig, mtu) == 0x0A);
    assert!(offset_of!(AudioLdacEncoderConfig, bits_per_sample) == 0x0C);
    assert!(offset_of!(AudioLdacEncoderConfig, is_abr_enabled) == 0x10);
    assert!(offset_of!(AudioLdacEncoderConfig, level_to_bitrate_map) == 0x14);

    assert!(size_of::<AudioAptxEncoderConfig>() == 12);
    assert!(offset_of!(AudioAptxEncoderConfig, bitrate) == 0x04);
    assert!(offset_of!(AudioAptxEncoderConfig, bits_per_sample) == 0x08);

    assert!(size_of::<AudioAptxAdEncoderConfig>() == 72);
    assert!(offset_of!(AudioAptxAdEncoderConfig, encoder_mode) == 0x24);
    assert!(offset_of!(AudioAptxAdEncoderConfig, ttp_ll_0) == 0x28);
    assert!(offset_of!(AudioAptxAdEncoderConfig, bits_per_sample) == 0x30);
    assert!(offset_of!(AudioAptxAdEncoderConfig, sink_cap) == 0x3C);

    assert!(size_of::<Lc3Cfg>() == 48);
    assert!(offset_of!(Lc3Cfg, default_q_level) == 0x18);
    assert!(offset_of!(Lc3Cfg, vendor_specific) == 0x19);
    assert!(offset_of!(Lc3Cfg, mode) == 0x2C);
    assert!(size_of::<Lc3StreamMap>() == 8);
    assert!(size_of::<Lc3EncoderCfg>() == 64);
    assert!(offset_of!(Lc3EncoderCfg, stream_map_size) == 0x30);
    assert!(offset_of!(Lc3EncoderCfg, stream_map_out) == 0x38);
    assert!(size_of::<Lc3DecoderCfg>() == 64);
    assert!(offset_of!(Lc3DecoderCfg, decoder_output_channel) == 0x30);
    assert!(offset_of!(Lc3DecoderCfg, stream_map_size) == 0x34);
    assert!(offset_of!(Lc3DecoderCfg, stream_map_in) == 0x38);
    assert!(size_of::<AudioLc3CodecCfg>() == 136);
    assert!(offset_of!(AudioLc3CodecCfg, dec_cfg) == 0x40);
    assert!(offset_of!(AudioLc3CodecCfg, is_enc_config_set) == 0x80);
    assert!(offset_of!(AudioLc3CodecCfg, is_dec_config_set) == 0x81);

    assert!(size_of::<AudioLhdcEncoderConfig>() == 148);
    assert!(offset_of!(AudioLhdcEncoderConfig, mtu) == 0x0E);
    assert!(offset_of!(AudioLhdcEncoderConfig, is_abr_enabled) == 0x11);
    assert!(offset_of!(AudioLhdcEncoderConfig, is_llac_enabled) == 0x14);
    assert!(offset_of!(AudioLhdcEncoderConfig, enable_embed_meta) == 0x18);
    assert!(offset_of!(AudioLhdcEncoderConfig, lhdc_abr_map) == 0x1C);
    assert!(offset_of!(AudioLhdcEncoderConfig, llac_abr_map) == 0x50);
    assert!(offset_of!(AudioLhdcEncoderConfig, version) == 0x84);
    assert!(offset_of!(AudioLhdcEncoderConfig, min_target_bitrate) == 0x88);
    assert!(offset_of!(AudioLhdcEncoderConfig, max_target_bitrate) == 0x8C);
    assert!(offset_of!(AudioLhdcEncoderConfig, channel_split_mode) == 0x90);

    assert!(size_of::<AudioMihcEncoderConfig>() == 144);
    assert!(offset_of!(AudioMihcEncoderConfig, mihc_abr_map) == 0x18);
    assert!(offset_of!(AudioMihcEncoderConfig, llac_abr_map) == 0x4C);
    assert!(offset_of!(AudioMihcEncoderConfig, version) == 0x80);
    assert!(offset_of!(AudioMihcEncoderConfig, min_target_bitrate) == 0x84);
    assert!(offset_of!(AudioMihcEncoderConfig, max_target_bitrate) == 0x88);
    assert!(offset_of!(AudioMihcEncoderConfig, channel_split_mode) == 0x8C);
};

/// Standard stock 5-level LDAC ABR map for 48 / 96 kHz (`bt_bundle.c` & `btaudio_offload_if.c`).
pub const LDAC_ABR_MAP_48K: BitrateMap5 = BitrateMap5 {
    num_levels: 5,
    levels: [
        BitrateLevelEntry { link_quality_level: 5, bitrate: 990_000 },
        BitrateLevelEntry { link_quality_level: 4, bitrate: 660_000 },
        BitrateLevelEntry { link_quality_level: 3, bitrate: 492_000 },
        BitrateLevelEntry { link_quality_level: 2, bitrate: 396_000 },
        BitrateLevelEntry { link_quality_level: 1, bitrate: 330_000 },
    ],
};

/// Standard stock 5-level LDAC ABR map for 44.1 / 88.2 kHz.
pub const LDAC_ABR_MAP_44K1: BitrateMap5 = BitrateMap5 {
    num_levels: 5,
    levels: [
        BitrateLevelEntry { link_quality_level: 5, bitrate: 909_000 },
        BitrateLevelEntry { link_quality_level: 4, bitrate: 606_000 },
        BitrateLevelEntry { link_quality_level: 3, bitrate: 452_000 },
        BitrateLevelEntry { link_quality_level: 2, bitrate: 363_000 },
        BitrateLevelEntry { link_quality_level: 1, bitrate: 303_000 },
    ],
};

/// Valid Sony LDAC EQMID bitrates (bps) for 48 / 96 kHz, high -> low
/// (`libldac` `tbl_ldacbt_qmode_config`: HQ, SQ, Q0, Q1, MQ = 2..6 frames per 2-DH5 packet).
///
/// LDAC frame lengths are discrete (165/110/82/66/55 bytes per channel). The ADSP
/// `MODULE_ID_LDAC_ENC` and the sink decoder only handle these EQMID rates; any other value
/// in the ABR map (e.g. 800k / 560k) silences the stream once ABR steps onto that level.
pub const LDAC_VALID_BITRATES_48K: [u32; 5] = [990_000, 660_000, 492_000, 396_000, 330_000];

/// Valid Sony LDAC EQMID bitrates (bps) for 44.1 / 88.2 kHz, high -> low.
pub const LDAC_VALID_BITRATES_44K1: [u32; 5] = [909_000, 606_000, 452_000, 363_000, 303_000];

/// Snap an arbitrary LDAC bitrate down to the nearest valid EQMID rate (floor = MQ).
pub fn snap_ldac_bitrate(bitrate: u32, is_44k_family: bool) -> u32 {
    let table = if is_44k_family { &LDAC_VALID_BITRATES_44K1 } else { &LDAC_VALID_BITRATES_48K };
    let mut i = 0usize;
    while i < table.len() {
        if bitrate >= table[i] {
            return table[i];
        }
        i += 1;
    }
    table[table.len() - 1]
}

/// Selectable LDAC ABR tuning profile (`persist.yasvara.bt.ldac_abr_profile`).
///
/// All profiles share the stock EQMID-only ladder (the only bitrates the ADSP LDAC encoder
/// accepts); they differ only in the cold-start bitrate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LdacAbrProfile {
    /// Stock ladder `[990, 660, 492, 396, 330]` starting at SQ 660 kbps (no cold-start stall).
    Balanced,
    /// Stock ladder `[990, 660, 492, 396, 330]` starting immediately at HQ 990 kbps.
    Hq,
    /// Exact stock QTI ladder `[990, 660, 492, 396, 330]` starting at 990 kbps.
    Stock,
}

impl LdacAbrProfile {
    pub fn from_prop(val: &str) -> Self {
        match val.trim().to_ascii_lowercase().as_str() {
            "hq" | "high" => Self::Hq,
            "stock" => Self::Stock,
            _ => Self::Balanced,
        }
    }
}

/// Compute exact A2DP SBC spec bitrate (bps) from negotiated frame parameters when the host
/// stack leaves `encoded_bitrate == 0` (offload SBC-XQ Dual Channel 48 kHz -> 492,000 bps).
pub fn compute_sbc_spec_bitrate(
    sample_rate_hz: u32,
    subbands: u32,
    blocks: u32,
    pal_channels: u8,
    max_bitpool: u8,
) -> u32 {
    if sample_rate_hz == 0 || subbands == 0 || blocks == 0 {
        return 328_000;
    }
    let bp = u32::from(max_bitpool);
    // A2DP Spec v1.3 §12.9 frame_length formula (in bytes):
    let frame_len = match pal_channels {
        0 => 4 + (4 * subbands) / 8 + (blocks * bp).div_ceil(8),                 // MONO
        1 => 4 + (4 * subbands * 2) / 8 + (blocks * 2 * bp).div_ceil(8),         // DUAL (SBC-XQ)
        2 => 4 + (4 * subbands * 2) / 8 + (blocks * bp).div_ceil(8),             // STEREO
        _ => 4 + (4 * subbands * 2) / 8 + (subbands + blocks * bp).div_ceil(8),  // JOINT_STEREO
    };
    let frames_per_sec_num = u64::from(frame_len) * 8 * u64::from(sample_rate_hz);
    let denom = u64::from(subbands) * u64::from(blocks);
    (frames_per_sec_num / denom) as u32
}

/// Build dynamic 5-level AAC ABR bitrate map matching QTI `btaudio_offload_if.so`:
/// levels 1..=5 scale `(2 * level) * bitrate / 10`, clamped to `[32_000, 165_000]`.
pub fn build_aac_abr_map(bitrate: u32) -> BitrateMap5 {
    const MIN_AAC_ABR_BITRATE: u32 = 32_000;
    const MAX_AAC_ABR_BITRATE: u32 = 165_000;
    let mut levels = [BitrateLevelEntry::default(); 5];
    let mut i = 0usize;
    while i < 5 {
        let lvl = (i as u32) + 1;
        let scaled = ((2 * lvl) as u64).saturating_mul(bitrate as u64) / 10;
        let clamped = (scaled.min(u32::MAX as u64) as u32)
            .clamp(MIN_AAC_ABR_BITRATE, MAX_AAC_ABR_BITRATE);
        levels[i] = BitrateLevelEntry { link_quality_level: lvl, bitrate: clamped };
        i += 1;
    }
    BitrateMap5 { num_levels: 5, levels }
}

/// Pre-allocated, pinned per-session codec config storage.
///
/// Allocated once per session slot (`Box<PalCodecStorage>`) so `audio_get_codec_config_api()`
/// performs **zero heap allocations** and always returns stable, valid pointers (including
/// internal sub-pointers for AAC and LC3).
#[repr(C)]
pub struct PalCodecStorage {
    pub active_format: u32,
    pub sbc: AudioSbcEncoderConfig,
    pub aac: AudioAacEncoderConfig,
    pub aac_vbr_ctl: AacFrameSizeControl,
    pub aac_abr_ctl: AacAbrControl,
    pub ldac: AudioLdacEncoderConfig,
    pub aptx: AudioAptxEncoderConfig,
    pub aptx_hd: AudioAptxEncoderConfig,
    pub aptx_ad: AudioAptxAdEncoderConfig,
    pub lc3: AudioLc3CodecCfg,
    pub lc3_map_out: [Lc3StreamMap; MAX_LC3_STREAM_MAP],
    pub lc3_map_in: [Lc3StreamMap; MAX_LC3_STREAM_MAP],
    pub lhdc: AudioLhdcEncoderConfig,
    pub mihc: AudioMihcEncoderConfig,
}

// SAFETY: `PalCodecStorage` is always accessed under its owning session's `Mutex`, and
// its raw pointers (`aac.frame_ctl_ptr`, `aac.abr_ctl_ptr`, `lc3.*.stream_map_*`) only ever
// point to sibling fields inside the same heap-pinned `Box<PalCodecStorage>`.
unsafe impl Send for PalCodecStorage {}

impl Default for PalCodecStorage {
    fn default() -> Self {
        Self {
            active_format: CODEC_TYPE_INVALID,
            sbc: AudioSbcEncoderConfig::default(),
            aac: AudioAacEncoderConfig::default(),
            aac_vbr_ctl: AacFrameSizeControl::default(),
            aac_abr_ctl: AacAbrControl::default(),
            ldac: AudioLdacEncoderConfig::default(),
            aptx: AudioAptxEncoderConfig::default(),
            aptx_hd: AudioAptxEncoderConfig::default(),
            aptx_ad: AudioAptxAdEncoderConfig::default(),
            lc3: AudioLc3CodecCfg::default(),
            lc3_map_out: [Lc3StreamMap::default(); MAX_LC3_STREAM_MAP],
            lc3_map_in: [Lc3StreamMap::default(); MAX_LC3_STREAM_MAP],
            lhdc: AudioLhdcEncoderConfig::default(),
            mihc: AudioMihcEncoderConfig::default(),
        }
    }
}

impl PalCodecStorage {
    /// Populate SBC config from AIDL parameters.
    ///
    /// `aidl_channel_mode`: `1=JOINT_STEREO, 2=STEREO, 3=DUAL, 4=MONO`.
    /// `aidl_alloc`: `0=ALLOC_MD_S (SNR), 1=ALLOC_MD_L (LOUDNESS)`.
    #[allow(clippy::too_many_arguments)]
    pub fn set_sbc(
        &mut self,
        sample_rate_hz: u32,
        aidl_channel_mode: i8,
        block_length: u8,
        num_subbands: u8,
        aidl_alloc: i8,
        bits_per_sample: u8,
        min_bitpool: u8,
        max_bitpool: u8,
        encoded_bitrate: u32,
    ) {
        let channels = match aidl_channel_mode {
            1 => 3, // JOINT_STEREO
            2 => 2, // STEREO
            3 => 1, // DUAL
            4 => 0, // MONO
            _ => 3,
        };
        let alloc = if aidl_alloc == 0 { 0 } else { 1 };
        let subband = u32::from(num_subbands);
        let blk_len = u32::from(block_length);
        let bitrate = if encoded_bitrate == 0 {
            compute_sbc_spec_bitrate(sample_rate_hz, subband, blk_len, channels, max_bitpool)
        } else {
            encoded_bitrate
        };
        self.sbc = AudioSbcEncoderConfig {
            subband,
            blk_len,
            sampling_rate: sample_rate_hz as u16,
            channels,
            alloc,
            min_bitpool,
            max_bitpool,
            _pad0: [0; 2],
            bitrate,
            bits_per_sample: u32::from(bits_per_sample.max(16)),
        };
        self.active_format = CODEC_TYPE_SBC;
    }

    /// Populate AAC config from AIDL parameters and wire internal sub-pointers.
    #[allow(clippy::too_many_arguments)]
    pub fn set_aac(
        &mut self,
        sample_rate_hz: u32,
        channels: u16,
        bits_per_sample: u8,
        encoded_bitrate: u32,
        peer_mtu: u32,
        vbr_enabled: bool,
        abr_enabled: bool,
    ) {
        let mtu = if peer_mtu == 0 { 1005 } else { peer_mtu.min(1005) };
        let max_mtu_bitrate = mtu.saturating_sub(12).saturating_mul(sample_rate_hz >> 7);
        let mut bitrate = if encoded_bitrate == 0 { 256_000 } else { encoded_bitrate };
        if max_mtu_bitrate > 0 && bitrate > max_mtu_bitrate {
            bitrate = max_mtu_bitrate;
        }
        self.aac_vbr_ctl = AacFrameSizeControl {
            ctl_type: 2, // AAC_BIT_RATE_MODE
            ctl_value: u32::from(vbr_enabled),
        };
        self.aac_abr_ctl = AacAbrControl {
            is_abr_enabled: abr_enabled,
            _pad0: [0; 3],
            level_to_bitrate_map: build_aac_abr_map(bitrate),
        };
        let vbr_ptr: *mut AacFrameSizeControl = &mut self.aac_vbr_ctl;
        let abr_ptr: *mut AacAbrControl = &mut self.aac_abr_ctl;
        self.aac = AudioAacEncoderConfig {
            enc_mode: 0,    // AAC_LC
            format_flag: 4, // LATM/LOAS
            channels: channels.clamp(1, 2),
            sampling_rate: sample_rate_hz,
            bitrate,
            bits_per_sample: u32::from(bits_per_sample.max(16)),
            frame_ctl: AacFrameSizeControl {
                ctl_type: 0, // MTU_SIZE
                ctl_value: mtu,
            },
            size_control_struct: 1,
            _pad0: [0; 3],
            frame_ctl_ptr: vbr_ptr,
            abr_size_control_struct: 1,
            _pad1: [0; 7],
            abr_ctl_ptr: abr_ptr,
        };
        self.active_format = CODEC_TYPE_AAC;
    }

    /// Populate LDAC config from AIDL parameters using the stock ABR profile.
    #[allow(clippy::too_many_arguments)]
    pub fn set_ldac(
        &mut self,
        sample_rate_hz: u32,
        aidl_channel_mode: i8,
        aidl_quality_index: i8,
        bits_per_sample: u8,
        encoded_bitrate: u32,
        peer_mtu: u32,
    ) {
        self.set_ldac_with_profile(
            sample_rate_hz,
            aidl_channel_mode,
            aidl_quality_index,
            bits_per_sample,
            encoded_bitrate,
            peer_mtu,
            LdacAbrProfile::Stock,
        );
    }

    /// Populate LDAC config from AIDL parameters with selectable ABR profile tuning.
    ///
    /// `aidl_channel_mode`: `1=STEREO, 2=DUAL, 3=MONO`.
    /// `aidl_quality_index`: `0=HIGH, 1=MID, 2=LOW, 3=ABR`.
    #[allow(clippy::too_many_arguments)]
    pub fn set_ldac_with_profile(
        &mut self,
        sample_rate_hz: u32,
        aidl_channel_mode: i8,
        aidl_quality_index: i8,
        bits_per_sample: u8,
        encoded_bitrate: u32,
        peer_mtu: u32,
        abr_profile: LdacAbrProfile,
    ) {
        let is_44k_family = matches!(sample_rate_hz, 44_100 | 88_200 | 176_400);
        let is_abr = aidl_quality_index == 3;
        let bit_rate = if is_abr {
            match abr_profile {
                LdacAbrProfile::Balanced => if is_44k_family { 606_000 } else { 660_000 },
                LdacAbrProfile::Hq | LdacAbrProfile::Stock => {
                    if is_44k_family { 909_000 } else { 990_000 }
                }
            }
        } else if encoded_bitrate != 0 && (encoded_bitrate >> 24) == 0 {
            snap_ldac_bitrate(encoded_bitrate, is_44k_family)
        } else {
            match aidl_quality_index {
                1 => if is_44k_family { 606_000 } else { 660_000 },
                2 => if is_44k_family { 303_000 } else { 330_000 },
                _ => if is_44k_family { 909_000 } else { 990_000 },
            }
        };
        let channel_mode = match aidl_channel_mode {
            1 => 1, // STEREO
            2 => 2, // DUAL
            3 => 4, // MONO
            _ => 1,
        };
        let mtu = if peer_mtu == 0 { 663 } else { peer_mtu.min(663) } as u16;
        let map = if is_44k_family { LDAC_ABR_MAP_44K1 } else { LDAC_ABR_MAP_48K };
        self.ldac = AudioLdacEncoderConfig {
            sampling_rate: sample_rate_hz,
            bit_rate,
            channel_mode,
            mtu,
            bits_per_sample: u32::from(bits_per_sample.max(16)),
            is_abr_enabled: is_abr,
            _pad0: [0; 3],
            level_to_bitrate_map: map,
        };
        self.active_format = CODEC_TYPE_LDAC;
    }

    /// Populate aptX or aptX HD config from AIDL parameters.
    pub fn set_aptx(
        &mut self,
        is_hd: bool,
        sample_rate_hz: u32,
        channels: u8,
        bits_per_sample: u8,
        encoded_bitrate: u32,
    ) {
        let default_br = if is_hd { 576_000 } else { 352_000 };
        let cfg = AudioAptxEncoderConfig {
            sampling_rate: sample_rate_hz as u16,
            channels: channels.clamp(1, 2),
            _pad0: 0,
            bitrate: if encoded_bitrate == 0 { default_br } else { encoded_bitrate },
            bits_per_sample: u32::from(bits_per_sample.max(if is_hd { 24 } else { 16 })),
        };
        if is_hd {
            self.aptx_hd = cfg;
            self.active_format = CODEC_TYPE_APTX_HD;
        } else {
            self.aptx = cfg;
            self.active_format = CODEC_TYPE_APTX;
        }
    }

    /// Populate aptX Adaptive config from AIDL parameters (including R2.1 scaling & TTP^0x80).
    #[allow(clippy::too_many_arguments)]
    pub fn set_aptx_adaptive(
        &mut self,
        sample_rate_hz: u32,
        mtu: u32,
        channel_mode: i32,
        sink_buf: [u8; 6],
        aptx_mode: u32,
        ttp: [u8; 6],
        bits_per_sample: u8,
        input_mode: u32,
        fade_duration: u32,
        config_stream: &[u8],
        r2_1_enabled: bool,
    ) {
        let sr_code = match sample_rate_hz {
            44_100 => 2,
            96_000 => 3,
            _ => 1, // 48 kHz
        };
        let mut sink_cap = [0u8; 11];
        let copy_len = config_stream.len().min(sink_cap.len());
        sink_cap[..copy_len].copy_from_slice(&config_stream[..copy_len]);

        let max_shift = u32::from(r2_1_enabled);
        let mut encoder_mode = aptx_mode;
        if r2_1_enabled {
            encoder_mode |= (u32::from(sink_cap[0]) << 8) | u32::from(sink_cap[1]);
        }

        self.aptx_ad = AudioAptxAdEncoderConfig {
            sampling_rate: sr_code,
            mtu,
            channel_mode,
            min_sink_mode_a: u32::from(sink_buf[0]),
            max_sink_mode_a: u32::from(sink_buf[1]) << max_shift,
            min_sink_mode_b: u32::from(sink_buf[2]),
            max_sink_mode_b: u32::from(sink_buf[3]) << max_shift,
            min_sink_mode_c: u32::from(sink_buf[4]),
            max_sink_mode_c: u32::from(sink_buf[5]) << max_shift,
            encoder_mode,
            ttp_ll_0: ttp[0] ^ 0x80,
            ttp_ll_1: ttp[1] ^ 0x80,
            ttp_hq_0: ttp[2] ^ 0x80,
            ttp_hq_1: ttp[3] ^ 0x80,
            ttp_tws_0: ttp[4] ^ 0x80,
            ttp_tws_1: ttp[5] ^ 0x80,
            _pad0: [0; 2],
            bits_per_sample: u32::from(bits_per_sample.max(16)),
            input_mode,
            fade_duration,
            sink_cap,
            _pad1: 0,
        };
        self.active_format = CODEC_TYPE_APTX_AD;
    }

    /// Populate LC3 encoder (TO_AIR) config inside `AudioLc3CodecCfg`.
    pub fn set_lc3_encoder(
        &mut self,
        cfg: Lc3Cfg,
        stream_map: &[Lc3StreamMap],
        codec_format: u32,
    ) {
        let count = stream_map.len().min(MAX_LC3_STREAM_MAP);
        self.lc3_map_out[..count].copy_from_slice(&stream_map[..count]);
        let ptr = self.lc3_map_out.as_mut_ptr();
        self.lc3.enc_cfg = Lc3EncoderCfg {
            to_air_config: cfg,
            stream_map_size: count as u8,
            _pad0: [0; 7],
            stream_map_out: ptr,
        };
        self.lc3.is_enc_config_set = true;
        self.active_format = codec_format;
    }

    /// Populate LC3 decoder (FROM_AIR) config inside `AudioLc3CodecCfg`.
    pub fn set_lc3_decoder(
        &mut self,
        cfg: Lc3Cfg,
        decoder_output_channel: u32,
        stream_map: &[Lc3StreamMap],
        codec_format: u32,
    ) {
        let count = stream_map.len().min(MAX_LC3_STREAM_MAP);
        self.lc3_map_in[..count].copy_from_slice(&stream_map[..count]);
        let ptr = self.lc3_map_in.as_mut_ptr();
        self.lc3.dec_cfg = Lc3DecoderCfg {
            from_air_config: cfg,
            decoder_output_channel,
            stream_map_size: count as u8,
            _pad0: [0; 3],
            stream_map_in: ptr,
        };
        self.lc3.is_dec_config_set = true;
        self.active_format = codec_format;
    }

    /// Re-bind internal self-referential pointers and return the raw PAL config pointer.
    pub fn as_pal_ptr(&mut self) -> (*mut core::ffi::c_void, u32) {
        match self.active_format {
            CODEC_TYPE_SBC => ((&mut self.sbc as *mut AudioSbcEncoderConfig).cast(), CODEC_TYPE_SBC),
            CODEC_TYPE_AAC => {
                self.aac.frame_ctl_ptr = &mut self.aac_vbr_ctl;
                self.aac.abr_ctl_ptr = &mut self.aac_abr_ctl;
                ((&mut self.aac as *mut AudioAacEncoderConfig).cast(), CODEC_TYPE_AAC)
            }
            CODEC_TYPE_LDAC => {
                ((&mut self.ldac as *mut AudioLdacEncoderConfig).cast(), CODEC_TYPE_LDAC)
            }
            CODEC_TYPE_APTX => {
                ((&mut self.aptx as *mut AudioAptxEncoderConfig).cast(), CODEC_TYPE_APTX)
            }
            CODEC_TYPE_APTX_HD => {
                ((&mut self.aptx_hd as *mut AudioAptxEncoderConfig).cast(), CODEC_TYPE_APTX_HD)
            }
            CODEC_TYPE_APTX_AD => {
                ((&mut self.aptx_ad as *mut AudioAptxAdEncoderConfig).cast(), CODEC_TYPE_APTX_AD)
            }
            CODEC_TYPE_LC3 | CODEC_TYPE_APTX_AD_QLEA | CODEC_TYPE_APTX_AD_R4 => {
                if self.lc3.is_enc_config_set {
                    self.lc3.enc_cfg.stream_map_out = self.lc3_map_out.as_mut_ptr();
                }
                if self.lc3.is_dec_config_set {
                    self.lc3.dec_cfg.stream_map_in = self.lc3_map_in.as_mut_ptr();
                }
                ((&mut self.lc3 as *mut AudioLc3CodecCfg).cast(), self.active_format)
            }
            CODEC_TYPE_LHDC => {
                ((&mut self.lhdc as *mut AudioLhdcEncoderConfig).cast(), CODEC_TYPE_LHDC)
            }
            CODEC_TYPE_MIHC => {
                ((&mut self.mihc as *mut AudioMihcEncoderConfig).cast(), CODEC_TYPE_MIHC)
            }
            _ => (core::ptr::null_mut(), CODEC_TYPE_INVALID),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sbc_and_aac_storage() {
        let mut storage = Box::new(PalCodecStorage::default());
        storage.set_sbc(48_000, 1, 16, 8, 1, 16, 2, 53, 0);
        let (ptr, fmt) = storage.as_pal_ptr();
        assert_eq!(fmt, CODEC_TYPE_SBC);
        assert!(!ptr.is_null());
        assert_eq!(storage.sbc.channels, 3); // JOINT_STEREO
        assert_eq!(storage.sbc.alloc, 1); // LOUDNESS
        assert_eq!(storage.sbc.bitrate, 357_000); // 48 kHz Joint Stereo bp 53

        // SBC-XQ Dual Channel 48 kHz bp 38 -> exact 492,000 bps
        storage.set_sbc(48_000, 3, 16, 8, 1, 16, 2, 38, 0);
        assert_eq!(storage.sbc.channels, 1); // DUAL
        assert_eq!(storage.sbc.bitrate, 492_000);

        // SBC-XQ Dual Channel 44.1 kHz bp 38 -> exact 452,025 bps
        storage.set_sbc(44_100, 3, 16, 8, 1, 16, 2, 38, 0);
        assert_eq!(storage.sbc.bitrate, 452_025);

        storage.set_aac(48_000, 2, 16, 320_000, 672, true, false);
        let (ptr, fmt) = storage.as_pal_ptr();
        assert_eq!(fmt, CODEC_TYPE_AAC);
        assert!(!ptr.is_null());
        assert_eq!(storage.aac.enc_mode, 0);
        assert_eq!(storage.aac.format_flag, 4);
        assert_eq!(storage.aac.frame_ctl.ctl_value, 672);
        // Clamped by (672 - 12) * (48000 >> 7) = 660 * 375 = 247500
        assert_eq!(storage.aac.bitrate, 247_500);
        assert!(!storage.aac.frame_ctl_ptr.is_null());
        assert!(!storage.aac.abr_ctl_ptr.is_null());
        unsafe {
            assert_eq!((*storage.aac.frame_ctl_ptr).ctl_type, 2);
            assert_eq!((*storage.aac.frame_ctl_ptr).ctl_value, 1);
            assert!(!(*storage.aac.abr_ctl_ptr).is_abr_enabled);
            let map = &(*storage.aac.abr_ctl_ptr).level_to_bitrate_map;
            assert_eq!(map.num_levels, 5);
            // Dynamic QTI formula: level i = clamp((2*i * 247500)/10, 32000, 165000)
            assert_eq!(map.levels[0], BitrateLevelEntry { link_quality_level: 1, bitrate: 49_500 });
            assert_eq!(map.levels[1], BitrateLevelEntry { link_quality_level: 2, bitrate: 99_000 });
            assert_eq!(map.levels[2], BitrateLevelEntry { link_quality_level: 3, bitrate: 148_500 });
            assert_eq!(map.levels[3], BitrateLevelEntry { link_quality_level: 4, bitrate: 165_000 });
            assert_eq!(map.levels[4], BitrateLevelEntry { link_quality_level: 5, bitrate: 165_000 });
        }

        // Verify ABR enabled flag & low-bitrate floor (32 kbps)
        storage.set_aac(44_100, 2, 16, 100_000, 667, false, true);
        unsafe {
            assert!((*storage.aac.abr_ctl_ptr).is_abr_enabled);
            let map = &(*storage.aac.abr_ctl_ptr).level_to_bitrate_map;
            assert_eq!(map.levels[0].bitrate, 32_000); // 20000 clamped to 32000
            assert_eq!(map.levels[4].bitrate, 100_000);
        }
    }

    #[test]
    fn test_ldac_and_aptx_ad_storage() {
        let mut storage = Box::new(PalCodecStorage::default());
        storage.set_ldac(44_100, 1, 3, 24, 0, 990);
        assert_eq!(storage.ldac.bit_rate, 909_000);
        assert_eq!(storage.ldac.mtu, 663);
        assert!(storage.ldac.is_abr_enabled);
        assert_eq!(storage.ldac.level_to_bitrate_map.levels[0].bitrate, 909_000);

        // Balanced ABR profile: starts at SQ 660k on 48k, EQMID-only stock ladder.
        storage.set_ldac_with_profile(48_000, 1, 3, 24, 0, 667, LdacAbrProfile::Balanced);
        assert_eq!(storage.ldac.bit_rate, 660_000);
        assert_eq!(storage.ldac.level_to_bitrate_map.levels[1].bitrate, 660_000);
        assert_eq!(storage.ldac.level_to_bitrate_map.levels[4].bitrate, 330_000);

        // Regression: every ABR level of every profile/rate must be a valid LDAC EQMID rate.
        for profile in [LdacAbrProfile::Balanced, LdacAbrProfile::Hq, LdacAbrProfile::Stock] {
            for (sr, valid) in [
                (44_100u32, &LDAC_VALID_BITRATES_44K1),
                (48_000, &LDAC_VALID_BITRATES_48K),
                (88_200, &LDAC_VALID_BITRATES_44K1),
                (96_000, &LDAC_VALID_BITRATES_48K),
            ] {
                storage.set_ldac_with_profile(sr, 1, 3, 24, 0, 667, profile);
                assert!(valid.contains(&storage.ldac.bit_rate));
                for lvl in storage.ldac.level_to_bitrate_map.levels.iter() {
                    assert!(valid.contains(&lvl.bitrate), "invalid LDAC ABR rate {}", lvl.bitrate);
                }
            }
        }

        // Non-ABR arbitrary bitrates snap down to the nearest EQMID rate.
        assert_eq!(snap_ldac_bitrate(800_000, false), 660_000);
        assert_eq!(snap_ldac_bitrate(560_000, false), 492_000);
        assert_eq!(snap_ldac_bitrate(736_000, true), 606_000);
        assert_eq!(snap_ldac_bitrate(100_000, false), 330_000);
        assert_eq!(snap_ldac_bitrate(1_200_000, false), 990_000);

        storage.set_aptx_adaptive(
            96_000,
            668,
            0,
            [10, 20, 30, 40, 50, 60],
            0x1000,
            [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
            24,
            0,
            255,
            &[0x02, 0x01, 0xAA],
            true,
        );
        assert_eq!(storage.aptx_ad.sampling_rate, 3);
        assert_eq!(storage.aptx_ad.max_sink_mode_a, 40); // 20 << 1
        assert_eq!(storage.aptx_ad.encoder_mode, 0x1201); // 0x1000 | 0x0201
        assert_eq!(storage.aptx_ad.ttp_ll_0, 0x90); // 0x10 ^ 0x80
        assert_eq!(storage.aptx_ad.sink_cap[2], 0xAA);
    }

    #[test]
    fn test_lc3_storage_pointers() {
        let mut storage = Box::new(PalCodecStorage::default());
        let cfg = Lc3Cfg {
            api_version: 0x21,
            sampling_freq: 48_000,
            max_octets_per_frame: 100,
            frame_duration: 10_000,
            bit_depth: 24,
            num_blocks: 1,
            default_q_level: 0,
            vendor_specific: [0; 16],
            _pad0: [0; 3],
            mode: 1,
        };
        let maps = [
            Lc3StreamMap { audio_location: 1, stream_id: 0, direction: 0, _pad0: [0; 2] },
            Lc3StreamMap { audio_location: 2, stream_id: 1, direction: 0, _pad0: [0; 2] },
        ];
        storage.set_lc3_encoder(cfg, &maps, CODEC_TYPE_LC3);
        let (ptr, fmt) = storage.as_pal_ptr();
        assert_eq!(fmt, CODEC_TYPE_LC3);
        assert!(!ptr.is_null());
        assert!(storage.lc3.is_enc_config_set);
        assert_eq!(storage.lc3.enc_cfg.stream_map_size, 2);
        unsafe {
            assert_eq!((*storage.lc3.enc_cfg.stream_map_out).audio_location, 1);
            assert_eq!((*storage.lc3.enc_cfg.stream_map_out.add(1)).audio_location, 2);
        }
    }
}
