// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `sih688x` (`/dev/si_haptic` + `si_haptic` EV_FF) hardware constants,
//! ABI-verified `MmapBuf` layout, RAM-bank mapping, and sysfs parsers.

use crate::math::clamp_f32;
use crate::simd::crc32c;

// ---------------------------------------------------------------------------
// /dev/si_haptic kernel mmap & ioctl ABI
// ---------------------------------------------------------------------------

pub const SIH_IOCTL_GROUP: u32 = 0x52;
/// `_IO(0x52, 0x05)`
pub const SIH_IOCTL_SET_GAIN: u32 = (SIH_IOCTL_GROUP << 8) | 0x05;
/// `_IO(0x52, 0x0A)`
pub const SIH_IOCTL_STREAM: u32 = (SIH_IOCTL_GROUP << 8) | 0x0A;
/// `_IO(0x52, 0x11)`
pub const SIH_IOCTL_GET_F0: u32 = (SIH_IOCTL_GROUP << 8) | 0x11;
/// `_IO(0x52, 0x12)`
pub const SIH_IOCTL_STOP: u32 = (SIH_IOCTL_GROUP << 8) | 0x12;

pub const SIH_BUF_VALID: u8 = 0x55;
pub const SIH_BUF_COUNT: usize = 16;
pub const SIH_BUF_DATA: usize = 1000;
pub const SIH_UNITY_GAIN: u32 = 0x80;

/// Exact 1024-byte kernel ring buffer descriptor (`#pragma pack(4)`).
#[repr(C, packed(4))]
#[derive(Copy, Clone)]
pub struct SihMmapBuf {
    pub status: u8,
    pub bit: u8,
    pub length: i16,
    pub reserve: u32,
    pub kernel_next: u64,
    pub user_next: u64,
    pub data: [u8; SIH_BUF_DATA],
}

const _: () = assert!(core::mem::size_of::<SihMmapBuf>() == 1024);

// ---------------------------------------------------------------------------
// Chip RAM bank & Effect / Primitive constants
// ---------------------------------------------------------------------------

pub const RAM_WAVES: i32 = 10;
pub const RAM_CLICK: i32 = 0;
pub const RAM_TICK: i32 = 2;
pub const RAM_THUD: i32 = 3;
pub const RAM_HEAVY_CLICK: i32 = 5;

pub const STRONG_MAGNITUDE: i16 = 0x7FFF;
pub const MEDIUM_MAGNITUDE: i16 = 0x5FFF;
pub const LIGHT_MAGNITUDE: i16 = 0x3FFF;

/// Android `Effect` enum values (AIDL V2).
pub const EFFECT_CLICK: i32 = 0;
pub const EFFECT_DOUBLE_CLICK: i32 = 1;
pub const EFFECT_TICK: i32 = 2;
pub const EFFECT_THUD: i32 = 3;
pub const EFFECT_POP: i32 = 4;
pub const EFFECT_HEAVY_CLICK: i32 = 5;
pub const EFFECT_RINGTONE_1: i32 = 6;
pub const EFFECT_RINGTONE_5: i32 = 10;

/// Android `EffectStrength` enum values (AIDL V2).
pub const STRENGTH_LIGHT: i32 = 0;
pub const STRENGTH_MEDIUM: i32 = 1;
pub const STRENGTH_STRONG: i32 = 2;

/// Android `CompositePrimitive` enum values (AIDL V2).
pub const PRIM_NOOP: i32 = 0;
pub const PRIM_CLICK: i32 = 1;
pub const PRIM_THUD: i32 = 2;
pub const PRIM_SPIN: i32 = 3;
pub const PRIM_QUICK_RISE: i32 = 4;
pub const PRIM_SLOW_RISE: i32 = 5;
pub const PRIM_QUICK_FALL: i32 = 6;
pub const PRIM_LIGHT_TICK: i32 = 7;
pub const PRIM_LOW_TICK: i32 = 8;
pub const PRIM_RESKIN_COUNT: usize = 9;

/// Yasvara private channels via `alwaysOnEnable`/`alwaysOnDisable`.
pub const DRIVE_CHANNEL_ID: i32 = 0x4D;
pub const TEXTURE_BASE_ID: i32 = 0x100;
pub const RESKIN_BASE_ID: i32 = 0x5200;
pub const BOOST_CHANNEL_ID: i32 = 0x5300;

/// Maps `EffectStrength` to EV_FF magnitude (matching Pentas 4-tier + AOSP V2).
/// Returns `-1` for unsupported strength values.
#[inline]
pub const fn strength_to_ff_magnitude(strength: i32) -> i32 {
    match strength {
        STRENGTH_LIGHT => LIGHT_MAGNITUDE as i32,
        STRENGTH_MEDIUM => MEDIUM_MAGNITUDE as i32,
        STRENGTH_STRONG => STRONG_MAGNITUDE as i32,
        _ => -1,
    }
}

/// Maps `EffectStrength` to streaming texture scale `[0.5, 0.75, 1.0]`.
#[inline]
pub const fn strength_to_scale(strength: i32) -> f32 {
    match strength {
        STRENGTH_LIGHT => 0.5,
        STRENGTH_MEDIUM => 0.75,
        STRENGTH_STRONG => 1.0,
        _ => -1.0,
    }
}

/// Converts normalized amplitude `0.0..=1.0` to EV_FF gain (`0..=0x7FFF`).
#[inline]
pub fn amplitude_to_ff_gain(amplitude: f32) -> i16 {
    let clamped = clamp_f32(amplitude, 0.0, 1.0);
    let byte = (clamped * 255.0) as i32;
    ((byte * (STRONG_MAGNITUDE as i32)) / 255) as i16
}

/// Converts normalized scale `0.0..=1.0` to RAM wave magnitude (`0..=0x7FFF`).
#[inline]
pub fn scale_to_ff_magnitude(scale: f32) -> i16 {
    (clamp_f32(scale, 0.0, 1.0) * (STRONG_MAGNITUDE as f32)) as i16
}

/// Parses `/sys/bus/i2c/drivers/sih_haptic_688X/5-006b/drv_vboost` content
/// (e.g. `"drv_vboost = 92\n"` or `"92"`) into volts. Falls back to `9.2`.
pub fn parse_boost_volts(raw: &[u8]) -> f32 {
    let mut start = 0usize;
    for (i, &b) in raw.iter().enumerate() {
        if b == b'=' {
            start = i + 1;
            break;
        }
    }
    let mut i = start;
    while i < raw.len() && (raw[i] == b' ' || raw[i] == b'\t') {
        i += 1;
    }
    let mut val: u32 = 0;
    let mut digits = 0usize;
    while i < raw.len() && raw[i].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add((raw[i] - b'0') as u32);
        digits += 1;
        i += 1;
    }
    if digits > 0 && (60..=110).contains(&val) {
        (val as f32) / 10.0
    } else {
        9.2
    }
}

/// Validates and converts kernel `SIH_IOCTL_GET_F0` raw value (in tenths of Hz,
/// valid range `1500..=1900`) into Hz. Falls back to `170.0`.
#[inline]
pub const fn parse_f0_tenths(raw_tenths: u32) -> f32 {
    if raw_tenths >= 1500 && raw_tenths <= 1900 {
        (raw_tenths as f32) / 10.0
    } else {
        170.0
    }
}

/// Resolves the chip RAM wave ID (`0..=9`) for a primitive, or `-1` if it must
/// stream through `/dev/si_haptic`.
#[inline]
pub fn ram_id_for_primitive(primitive: i32, reskin: &[i32; PRIM_RESKIN_COUNT]) -> i32 {
    let wave = if primitive > TEXTURE_BASE_ID {
        primitive - TEXTURE_BASE_ID
    } else if primitive > 0 && (primitive as usize) < PRIM_RESKIN_COUNT {
        reskin[primitive as usize]
    } else {
        0
    };

    if wave == 0 {
        match primitive {
            PRIM_CLICK => RAM_CLICK,
            PRIM_LIGHT_TICK | PRIM_LOW_TICK => RAM_TICK,
            PRIM_THUD => RAM_THUD,
            PRIM_QUICK_FALL => RAM_HEAVY_CLICK,
            _ => -1,
        }
    } else if (1..=RAM_WAVES).contains(&wave) {
        wave - 1
    } else {
        -1
    }
}

/// Computes a hardware CRC32C lookup key for an effect/primitive cache entry.
#[inline]
pub fn hash_effect_key(effect_id: i32, param: i32, boost_q8: u8, f0_tenths: u16) -> u32 {
    let mut buf = [0u8; 11];
    buf[0..4].copy_from_slice(&effect_id.to_le_bytes());
    buf[4..8].copy_from_slice(&param.to_le_bytes());
    buf[8] = boost_q8;
    buf[9..11].copy_from_slice(&f0_tenths.to_le_bytes());
    crc32c(0, &buf)
}

// ---------------------------------------------------------------------------
// Direct-mapped CRC32C Effect Duration Cache (zero-heap, O(1))
// ---------------------------------------------------------------------------

const CACHE_SLOTS: usize = 64;

#[repr(C)]
#[derive(Copy, Clone)]
struct CacheEntry {
    key_hash: u32,
    duration_ms: i32,
    valid: u8,
    _pad: [u8; 3],
}

impl CacheEntry {
    const EMPTY: Self = Self {
        key_hash: 0,
        duration_ms: 0,
        valid: 0,
        _pad: [0; 3],
    };
}

#[repr(C)]
pub struct EffectDurationCache {
    slots: [CacheEntry; CACHE_SLOTS],
}

impl EffectDurationCache {
    pub const fn new() -> Self {
        Self {
            slots: [CacheEntry::EMPTY; CACHE_SLOTS],
        }
    }

    #[inline]
    pub fn invalidate(&mut self) {
        for slot in self.slots.iter_mut() {
            slot.valid = 0;
        }
    }

    #[inline]
    pub fn get(&self, key_hash: u32) -> Option<i32> {
        let slot = &self.slots[(key_hash as usize) & (CACHE_SLOTS - 1)];
        if slot.valid != 0 && slot.key_hash == key_hash {
            Some(slot.duration_ms)
        } else {
            None
        }
    }

    #[inline]
    pub fn put(&mut self, key_hash: u32, duration_ms: i32) {
        let slot = &mut self.slots[(key_hash as usize) & (CACHE_SLOTS - 1)];
        slot.key_hash = key_hash;
        slot.duration_ms = duration_ms;
        slot.valid = 1;
    }
}
