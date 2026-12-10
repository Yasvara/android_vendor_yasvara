//! Clean-room `#![no_std]` zero-alloc SSPP Color Pipeline & ToneMap Config Cache.
//!
//! Replaces Qualcomm `ToneMapConfigImpl` hot-path classification & per-layer config caching:
//!   - Fast O(1) classification of whether a layer needs a 3D-LUT HDR tonemapper vs
//!     native DPU SSPP CSC (e.g. SDR BT.601/BT.709 YUV video -> handled natively by HWDeviceDRM).
//!   - Fixed-size 32-entry LRU config cache keyed by `(layer_id, primaries, transfer, range)`
//!     with zero heap allocations.

pub const TONEMAP_CACHE_CAP: usize = 32;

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
///
/// Key optimization over legacy `LayerNeedsColorPipeline`:
/// Standard SDR YUV video (NV12/UBWC BT.601 or BT.709, SMPTE_170M/sRGB transfer, limited/full
/// range, brightness == 1.0) is converted natively in DPU VIG SSPP CSC by `HWDeviceDRM::SelectCscType`
/// without needing `ToneMapConfigImpl` 3D-LUTs.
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
        // Allow standard SDR YUV (BT.601/BT.709 + SMPTE_170M/sRGB) directly on VIG CSC when blend is SDR.
        if l.is_yuv != 0 && is_sdr_primaries(l.src_primaries) && is_sdr_transfer(l.src_transfer)
            && is_sdr_primaries(l.blend_primaries) && is_sdr_transfer(l.blend_transfer)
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
