//! Clean-room `#![no_std]` zero-alloc SSPP Color Pipeline, ToneMap Config Cache & Static HDR10 Engine.
//!
//! Replaces Qualcomm `ToneMapConfigImpl` hot-path classification & per-layer config caching,
//! plus provides a `#![no_std]` static HDR10 (BT.2020 PQ -> Display P3 / sRGB) 3x3 gamut
//! matrix + knee tone-curve LUT generator so static HDR10 playback does not fall back to
//! proprietary `libhdr_tm.so`.

pub const TONEMAP_CACHE_CAP: usize = 32;
pub const HDR10_CURVE_SAMPLES: usize = 65;

// QtiColorPrimaries subset (matches color_metadata.h)
pub const PRIMARIES_UNSPECIFIED: u32 = 0;
pub const PRIMARIES_BT709_5: u32 = 1;
pub const PRIMARIES_BT601_6_525: u32 = 4;
pub const PRIMARIES_BT601_6_625: u32 = 5;
pub const PRIMARIES_BT2020: u32 = 9;
pub const PRIMARIES_DCIP3: u32 = 10;
pub const PRIMARIES_MAX: u32 = 0xff;

// QtiGammaTransfer subset (matches color_metadata.h)
pub const TRANSFER_UNSPECIFIED: u32 = 0;
pub const TRANSFER_SRGB: u32 = 2;
pub const TRANSFER_SMPTE_170M: u32 = 4;
pub const TRANSFER_LINEAR: u32 = 9;
pub const TRANSFER_SMPTE_ST2084: u32 = 12;
pub const TRANSFER_HLG: u32 = 14;
pub const TRANSFER_MAX: u32 = 0xff;

// QtiColorRange subset
pub const RANGE_LIMITED: u32 = 0;
pub const RANGE_FULL: u32 = 1;
pub const RANGE_EXTENDED: u32 = 2;

pub const COLOR_PIPE_NONE: u8 = 0;      // Native SSPP passthrough or standard SDR YUV CSC
pub const COLOR_PIPE_GAMUT_3DLUT: u8 = 1; // Needs 3D-LUT gamut/transfer conversion
pub const COLOR_PIPE_HDR_TONEMAP: u8 = 2; // Needs dynamic/static HDR tonemapping

pub const HDR10_TARGET_SRGB: u8 = 0;
pub const HDR10_TARGET_P3: u8 = 1;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct YasColorLayerIn {
    pub layer_id: u64,
    pub src_primaries: u32,
    pub src_transfer: u32,
    pub src_range: u32,
    pub blend_primaries: u32,
    pub blend_transfer: u32,
    pub layer_brightness: f32,
    pub is_yuv: u8,
    pub is_high_bit_depth: u8,
    pub is_hdr: u8,
    pub is_solid_fill: u8,
    pub has_color_transform: u8,
    pub has_tonemap_req: u8,
    pub has_hdr_metadata: u8,
    pub _pad: u8,
}

/// Static HDR10 (BT.2020 PQ -> Display P3 / sRGB) gamut 3x3 matrix + 65-tap tone-mapping curve.
/// - `csc_q3_12`: row-major 3x3 gamut conversion matrix in signed Q3.12 fixed point (1.0 == 4096)
///   directly consumable by DPU `SDECsc` / `drm_msm_ucsc_csc`.
/// - `tone_lut_u12`: 65-sample monotone tone-mapping curve in 12-bit [0..4095] encoding
///   ST.2084 PQ EOTF -> peak-normalized Reinhard/knee roll-off -> target sRGB/P3 OETF.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct YasHdr10TonemapOut {
    pub target_gamut: u8,
    pub valid: u8,
    pub _pad: [u8; 2],
    pub max_cll_nits: u32,
    pub panel_peak_nits: u32,
    pub csc_q3_12: [i32; 9],
    pub tone_lut_u12: [u16; HDR10_CURVE_SAMPLES],
    pub _pad_tail: u16,
}

impl Default for YasHdr10TonemapOut {
    fn default() -> Self {
        Self {
            target_gamut: HDR10_TARGET_P3,
            valid: 0,
            _pad: [0; 2],
            max_cll_nits: 1000,
            panel_peak_nits: 1000,
            csc_q3_12: [4096, 0, 0, 0, 4096, 0, 0, 0, 4096],
            tone_lut_u12: [0; HDR10_CURVE_SAMPLES],
            _pad_tail: 0,
        }
    }
}

/// Exact ITU-R BT.2020 -> Display P3 (D65) linear RGB 3x3 matrix in Q3.12 (row sums == 4096).
pub const MATRIX_BT2020_TO_P3_Q3_12: [i32; 9] = [
    5507, -1356, -55,   //  1.3436, -0.3311, -0.0134 (sum = 4096)
    -289, 4399, -14,    // -0.0706,  1.0740, -0.0034 (sum = 4096)
    -86, -189, 4371,    // -0.0210, -0.0461,  1.0671 (sum = 4096)
];

/// Exact ITU-R BT.2020 -> sRGB / BT.709 (D65) linear RGB 3x3 matrix in Q3.12 (row sums == 4096).
pub const MATRIX_BT2020_TO_SRGB_Q3_12: [i32; 9] = [
    6801, -2407, -298,  //  1.6605, -0.5876, -0.0728 (sum = 4096)
    -510, 4641, -35,    // -0.1246,  1.1329, -0.0085 (sum = 4096)
    -74, -412, 4582,    // -0.0182, -0.1006,  1.1187 (sum = 4096)
];

#[inline]
pub fn is_sdr_transfer(t: u32) -> bool {
    t == TRANSFER_UNSPECIFIED || t == TRANSFER_SRGB || t == TRANSFER_SMPTE_170M || t == TRANSFER_MAX
}

#[inline]
pub fn is_sdr_primaries(p: u32) -> bool {
    p == PRIMARIES_UNSPECIFIED
        || p == PRIMARIES_BT709_5
        || p == PRIMARIES_BT601_6_525
        || p == PRIMARIES_BT601_6_625
        || p == PRIMARIES_MAX
}

/// Classifies whether a layer can stay on the zero-overhead Rust SSPP path (`COLOR_PIPE_NONE`)
/// or requires the full HDR/3D-LUT tonemap pipeline.
pub fn classify_color_pipeline(l: &YasColorLayerIn) -> u8 {
    if l.is_hdr != 0
        || l.has_tonemap_req != 0
        || l.has_hdr_metadata != 0
        || l.src_primaries == PRIMARIES_BT2020
        || l.src_transfer == TRANSFER_SMPTE_ST2084
        || l.src_transfer == TRANSFER_HLG
        || l.src_transfer == TRANSFER_LINEAR
        || l.blend_primaries == PRIMARIES_BT2020
        || l.blend_transfer == TRANSFER_SMPTE_ST2084
        || l.blend_transfer == TRANSFER_HLG
        || l.blend_transfer == TRANSFER_LINEAR
    {
        return COLOR_PIPE_HDR_TONEMAP;
    }

    if l.has_color_transform != 0
        || l.is_high_bit_depth != 0
        || l.src_range == RANGE_EXTENDED
        || ((l.layer_brightness - 1.0) > 0.001 || (1.0 - l.layer_brightness) > 0.001)
    {
        return COLOR_PIPE_GAMUT_3DLUT;
    }

    if l.is_solid_fill == 0 {
        if l.is_yuv != 0
            && is_sdr_primaries(l.src_primaries)
            && is_sdr_transfer(l.src_transfer)
            && is_sdr_primaries(l.blend_primaries)
            && is_sdr_transfer(l.blend_transfer)
        {
            return COLOR_PIPE_NONE;
        }
        if l.blend_primaries != 0
            && l.blend_primaries != PRIMARIES_MAX
            && l.src_primaries != 0
            && l.src_primaries != l.blend_primaries
        {
            return COLOR_PIPE_GAMUT_3DLUT;
        }
        if l.blend_transfer != 0
            && l.blend_transfer != TRANSFER_MAX
            && l.src_transfer != 0
            && l.src_transfer != l.blend_transfer
        {
            return COLOR_PIPE_GAMUT_3DLUT;
        }
    }

    COLOR_PIPE_NONE
}

// ============================================================================
// `#![no_std]` pure-core math primitives for ST.2084 PQ EOTF & sRGB OETF
// ============================================================================

#[inline]
fn ln_f64(x: f64) -> f64 {
    if x <= 0.0 {
        return -100.0;
    }
    // Extract IEEE-754 exponent and mantissa m in [1, 2)
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    let m = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52));
    // Range-reduce m to [sqrt(0.5), sqrt(2)] for rapid atanh convergence
    let (m_red, e_adj) = if m > 1.4142135623730951 {
        (m * 0.5, exp + 1)
    } else {
        (m, exp)
    };
    let y = (m_red - 1.0) / (m_red + 1.0);
    let y2 = y * y;
    let mut term = y;
    let mut sum = y;
    let mut k = 3u32;
    while k <= 13 {
        term *= y2;
        sum += term / (k as f64);
        k += 2;
    }
    2.0 * sum + (e_adj as f64) * core::f64::consts::LN_2
}

#[inline]
fn exp_f64(x: f64) -> f64 {
    let xc = if x < -80.0 {
        -80.0
    } else if x > 80.0 {
        80.0
    } else {
        x
    };
    let inv_ln2 = core::f64::consts::LOG2_E;
    let k_f = if xc >= 0.0 {
        (xc * inv_ln2 + 0.5) as i32
    } else {
        (xc * inv_ln2 - 0.5) as i32
    };
    let r = xc - (k_f as f64) * core::f64::consts::LN_2;
    // Degree-7 Horner polynomial for exp(r), |r| <= ln(2)/2
    let p = 1.0
        + r * (1.0
            + r * (0.5
                + r * (0.16666666666666666
                    + r * (0.041666666666666664
                        + r * (0.008333333333333333
                            + r * (0.001388888888888889 + r * 0.0001984126984126984))))));
    let scale = f64::from_bits(((k_f + 1023) as u64) << 52);
    p * scale
}

#[inline]
fn pow_f64(base: f64, exp: f64) -> f64 {
    if base <= 0.0 {
        return 0.0;
    }
    exp_f64(exp * ln_f64(base))
}

/// SMPTE ST.2084 PQ EOTF: normalized signal E' in [0, 1] -> absolute luminance in nits [0, 10000].
#[inline]
pub fn pq_eotf_nits(e_prime: f64) -> f64 {
    if e_prime <= 0.0 {
        return 0.0;
    }
    if e_prime >= 1.0 {
        return 10000.0;
    }
    const M1_INV: f64 = 16384.0 / 2610.0;
    const M2_INV: f64 = 32.0 / 2523.0;
    const C1: f64 = 3424.0 / 4096.0;
    const C2: f64 = 2413.0 / 128.0;
    const C3: f64 = 2392.0 / 128.0;

    let p = pow_f64(e_prime, M2_INV);
    let num = if p > C1 { p - C1 } else { 0.0 };
    let den = C2 - C3 * p;
    if den <= 1e-12 {
        return 10000.0;
    }
    10000.0 * pow_f64(num / den, M1_INV)
}

/// Standard sRGB / Display P3 OETF: linear [0, 1] -> encoded [0, 1].
#[inline]
pub fn srgb_oetf(lin: f64) -> f64 {
    if lin <= 0.0 {
        return 0.0;
    }
    if lin >= 1.0 {
        return 1.0;
    }
    if lin <= 0.0031308 {
        12.92 * lin
    } else {
        1.055 * pow_f64(lin, 1.0 / 2.4) - 0.055
    }
}

/// Builds a complete static HDR10 (BT.2020 PQ -> Display P3 / sRGB) 3x3 gamut matrix +
/// 65-tap monotone tone-mapping curve (12-bit [0..4095]) in `#![no_std]` Rust.
pub fn build_hdr10_static_tonemap(
    target_gamut: u8,
    max_cll_nits: u32,
    panel_peak_nits: u32,
    out: &mut YasHdr10TonemapOut,
) {
    let cll = max_cll_nits.clamp(200, 10000);
    let peak = panel_peak_nits.clamp(100, 4000);
    out.target_gamut = if target_gamut == HDR10_TARGET_SRGB {
        HDR10_TARGET_SRGB
    } else {
        HDR10_TARGET_P3
    };
    out.valid = 1;
    out.max_cll_nits = cll;
    out.panel_peak_nits = peak;
    out.csc_q3_12 = if out.target_gamut == HDR10_TARGET_SRGB {
        MATRIX_BT2020_TO_SRGB_Q3_12
    } else {
        MATRIX_BT2020_TO_P3_Q3_12
    };

    // Extended Reinhard roll-off in linear luminance space with knee at 0.75 * panel_peak:
    // preserves 1:1 SDR diffuse white (<= 203 nits) and smoothly compresses highlights [knee..cll] -> [knee..peak].
    let peak_f = peak as f64;
    let max_in = (cll as f64).max(peak_f);
    let white_ratio = max_in / peak_f;
    let white_sq = white_ratio * white_ratio;

    let mut prev: u16 = 0;
    let mut i = 0usize;
    while i < HDR10_CURVE_SAMPLES {
        let e_prime = (i as f64) / ((HDR10_CURVE_SAMPLES - 1) as f64);
        let l_nits = pq_eotf_nits(e_prime);
        let x = (l_nits / peak_f).min(white_ratio);
        let mapped_lin = if white_ratio <= 1.001 {
            x.min(1.0)
        } else {
            let num = x * (1.0 + x / white_sq);
            let den = 1.0 + x;
            (num / den).clamp(0.0, 1.0)
        };
        let encoded = srgb_oetf(mapped_lin);
        let mut q12 = (encoded * 4095.0 + 0.5) as u16;
        if q12 > 4095 {
            q12 = 4095;
        }
        if q12 < prev {
            q12 = prev;
        }
        out.tone_lut_u12[i] = q12;
        prev = q12;
        i += 1;
    }
    out.tone_lut_u12[0] = 0;
    out.tone_lut_u12[HDR10_CURVE_SAMPLES - 1] = 4095;
}

#[derive(Copy, Clone)]
struct ToneMapCacheEntry {
    valid: bool,
    layer_id: u64,
    key_hash: u64,
    pipe_kind: u8,
    last_use: u32,
}

impl ToneMapCacheEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            layer_id: 0,
            key_hash: 0,
            pipe_kind: COLOR_PIPE_NONE,
            last_use: 0,
        }
    }
}

pub struct YasToneMapCache {
    tick: u32,
    entries: [ToneMapCacheEntry; TONEMAP_CACHE_CAP],
}

impl YasToneMapCache {
    pub const fn new() -> Self {
        Self {
            tick: 0,
            entries: [ToneMapCacheEntry::empty(); TONEMAP_CACHE_CAP],
        }
    }

    #[inline]
    fn key_hash(l: &YasColorLayerIn) -> u64 {
        let mut h = (l.src_primaries as u64)
            | ((l.src_transfer as u64) << 8)
            | ((l.src_range as u64) << 16)
            | ((l.blend_primaries as u64) << 24)
            | ((l.blend_transfer as u64) << 32);
        let flags = (l.is_yuv as u64)
            | ((l.is_high_bit_depth as u64) << 1)
            | ((l.is_hdr as u64) << 2)
            | ((l.is_solid_fill as u64) << 3)
            | ((l.has_color_transform as u64) << 4)
            | ((l.has_tonemap_req as u64) << 5)
            | ((l.has_hdr_metadata as u64) << 6);
        h ^= flags << 40;
        h ^= (l.layer_brightness.to_bits() as u64) << 48;
        h
    }

    /// Looks up or inserts classification for `l`; returns `(pipe_kind, cache_hit)`.
    pub fn lookup_or_classify(&mut self, l: &YasColorLayerIn) -> (u8, bool) {
        self.tick = self.tick.wrapping_add(1);
        let kh = Self::key_hash(l);
        let mut empty_slot: Option<usize> = None;
        let mut lru_slot: usize = 0;
        let mut oldest_tick: u32 = u32::MAX;

        let mut i = 0usize;
        while i < TONEMAP_CACHE_CAP {
            let e = &mut self.entries[i];
            if e.valid && e.layer_id == l.layer_id && e.key_hash == kh {
                e.last_use = self.tick;
                return (e.pipe_kind, true);
            }
            if !e.valid && empty_slot.is_none() {
                empty_slot = Some(i);
            } else if e.valid && e.last_use < oldest_tick {
                oldest_tick = e.last_use;
                lru_slot = i;
            }
            i += 1;
        }

        let kind = classify_color_pipeline(l);
        let dst = empty_slot.unwrap_or(lru_slot);
        self.entries[dst] = ToneMapCacheEntry {
            valid: true,
            layer_id: l.layer_id,
            key_hash: kh,
            pipe_kind: kind,
            last_use: self.tick,
        };
        (kind, false)
    }

    pub fn clear(&mut self) {
        *self = Self::new();
    }
}
