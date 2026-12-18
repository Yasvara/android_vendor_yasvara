// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation Rust hotpath for SnapAlloc Handle & Utility
//! (`SnapHandleInternal.cpp` and `SnapUtils.cpp`) targeting SM8735 / ARMv9.2-A.
//!
//! Design invariants:
//! - Strictly `#![no_std]` in non-test builds, zero heap allocations, zero UB.
//! - Strictly 0 SVE/SVE2, 0 runtime `getauxval` (compile-time `target_feature` gates only).
//! - HW CRC32C (`__crc32cd`/`w`/`h`/`b`) for handle/descriptor fingerprinting and O(1)
//!   compile-time-constructed format lookup table.
//! - ARM64 NEON (`core::arch::aarch64`) for fixed-size handle header/properties copy,
//!   zeroing, and descriptor option key matching, with bit-exact scalar fallbacks.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::c_void;
use core::ptr;

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// Constants & ABI types
// ---------------------------------------------------------------------------

pub const SNAP_HANDLE_MAX_FDS: i32 = 1024;
pub const SNAP_HANDLE_MAX_INTS: i32 = 1024;
pub const SNAP_HANDLE_EXPECTED_VERSION: i32 = 12; // sizeof(SnapHandle) == 3 * sizeof(int)

pub const SNAP_VIEW_MASK_PRIMARY: u32 = 0x0000_0001;
pub const SNAP_VIEW_MASK_SECONDARY: u32 = 0x0000_0002;
pub const SNAP_VIEW_MASK_PRIMARY_DEPTH: u32 = 0x0000_0004;
pub const SNAP_VIEW_MASK_SECONDARY_DEPTH: u32 = 0x0000_0008;

pub const YAS_SNAP_HANDLE_ERR_NULL: i32 = -1;
pub const YAS_SNAP_HANDLE_ERR_BAD_MAGIC: i32 = -2;
pub const YAS_SNAP_HANDLE_ERR_BAD_FDS: i32 = -3;
pub const YAS_SNAP_HANDLE_ERR_BAD_INTS: i32 = -4;
pub const YAS_SNAP_HANDLE_ERR_BOUNDS: i32 = -5;
pub const YAS_SNAP_HANDLE_ERR_BAD_FD_VALUE: i32 = -6;
pub const YAS_SNAP_HANDLE_ERR_BAD_SIZE: i32 = -7;

// Format trait & classification bitflags.
pub const YAS_SNAP_FMT_RGB: u16 = 1 << 0;
pub const YAS_SNAP_FMT_YUV: u16 = 1 << 1;
pub const YAS_SNAP_FMT_TILE_RENDERED: u16 = 1 << 2;
pub const YAS_SNAP_FMT_GPU_DEPTH_STENCIL: u16 = 1 << 3;
pub const YAS_SNAP_FMT_ASTC: u16 = 1 << 4;
pub const YAS_SNAP_FMT_UBWC_SUPPORTED: u16 = 1 << 5;
pub const YAS_SNAP_FMT_WIDTH_EVEN: u16 = 1 << 6;
pub const YAS_SNAP_FMT_HEIGHT_EVEN: u16 = 1 << 7;
pub const YAS_SNAP_FMT_TEN_BIT: u16 = 1 << 8;
pub const YAS_SNAP_FMT_FP16: u16 = 1 << 9;
pub const YAS_SNAP_FMT_COMPRESSED: u16 = 1 << 10;
pub const YAS_SNAP_FMT_IN_TRAITS_MAP: u16 = 1 << 11;

pub const YAS_SNAP_SUBSAMPLING_NONE: u8 = 0;
pub const YAS_SNAP_SUBSAMPLING_420: u8 = 1;
pub const YAS_SNAP_SUBSAMPLING_422: u8 = 2;
pub const YAS_SNAP_SUBSAMPLING_444: u8 = 3;

// BufferUsage bit definitions (from BufferUsage.h).
pub const USAGE_CPU_READ_MASK: u64 = 0xF;
pub const USAGE_CPU_WRITE_MASK: u64 = 0xF << 4;
pub const USAGE_GPU_TEXTURE: u64 = 1 << 8;
pub const USAGE_GPU_RENDER_TARGET: u64 = 1 << 9;
pub const USAGE_COMPOSER_OVERLAY: u64 = 1 << 11;
pub const USAGE_COMPOSER_CLIENT_TARGET: u64 = 1 << 12;
pub const USAGE_PROTECTED: u64 = 1 << 14;
pub const USAGE_VIDEO_ENCODER: u64 = 1 << 16;
pub const USAGE_CAMERA_OUTPUT: u64 = 1 << 17;
pub const USAGE_CAMERA_INPUT: u64 = 1 << 18;
pub const USAGE_VIDEO_DECODER: u64 = 1 << 22;
pub const USAGE_HW_IMAGE_ENCODER: u64 = 1 << 27;
pub const USAGE_QTI_ALLOC_UBWC: u64 = 1 << 28;
pub const USAGE_QTI_PRIVATE_UNCACHED: u64 = 1 << 29;
pub const USAGE_QTI_PRIVATE_10BIT: u64 = 1 << 30;
pub const USAGE_QTI_PRIVATE_SECURE_DISPLAY: u64 = 1u64 << 31;
pub const USAGE_FRONT_BUFFER: u64 = 1u64 << 32;
pub const USAGE_QTI_PRIVATE_ALLOC_UBWC_PI: u64 = 1u64 << 49;
pub const USAGE_QTI_PRIVATE_CDSP: u64 = 1u64 << 50;
pub const USAGE_QTI_PRIVATE_WFD: u64 = 1u64 << 51;
pub const USAGE_QTI_PRIVATE_VIDEO_HW: u64 = 1u64 << 52;
pub const USAGE_QTI_PRIVATE_TRUSTED_VM: u64 = 1u64 << 53;
pub const USAGE_QTI_ALLOC_UBWC_4R: u64 = 1u64 << 55;
pub const USAGE_QTI_ALLOC_UBWC_L_2_TO_1: u64 = 1u64 << 57;
pub const USAGE_QTI_PRIVATE_MULTI_VIEW_INFO: u64 = 1u64 << 58;
pub const USAGE_QTI_ALLOC_UBWC_L_8_TO_5: u64 = 1u64 << 59;

// Semantic usage classification output bits.
pub const YAS_SNAP_USAGE_CPU_READ: u32 = 1 << 0;
pub const YAS_SNAP_USAGE_CPU_WRITE: u32 = 1 << 1;
pub const YAS_SNAP_USAGE_GPU_TEXTURE: u32 = 1 << 2;
pub const YAS_SNAP_USAGE_GPU_RENDER_TARGET: u32 = 1 << 3;
pub const YAS_SNAP_USAGE_COMPOSER_OVERLAY: u32 = 1 << 4;
pub const YAS_SNAP_USAGE_COMPOSER_CLIENT: u32 = 1 << 5;
pub const YAS_SNAP_USAGE_PROTECTED: u32 = 1 << 6;
pub const YAS_SNAP_USAGE_VIDEO_ENCODER: u32 = 1 << 7;
pub const YAS_SNAP_USAGE_VIDEO_DECODER: u32 = 1 << 8;
pub const YAS_SNAP_USAGE_CAMERA_OUTPUT: u32 = 1 << 9;
pub const YAS_SNAP_USAGE_CAMERA_INPUT: u32 = 1 << 10;
pub const YAS_SNAP_USAGE_HW_IMAGE_ENCODER: u32 = 1 << 11;
pub const YAS_SNAP_USAGE_UBWC: u32 = 1 << 12;
pub const YAS_SNAP_USAGE_UNCACHED: u32 = 1 << 13;
pub const YAS_SNAP_USAGE_TEN_BIT: u32 = 1 << 14;
pub const YAS_SNAP_USAGE_SECURE_DISPLAY: u32 = 1 << 15;
pub const YAS_SNAP_USAGE_FRONT_BUFFER: u32 = 1 << 16;
pub const YAS_SNAP_USAGE_UBWC_PI: u32 = 1 << 17;
pub const YAS_SNAP_USAGE_CDSP: u32 = 1 << 18;
pub const YAS_SNAP_USAGE_WFD: u32 = 1 << 19;
pub const YAS_SNAP_USAGE_VIDEO_HW: u32 = 1 << 20;
pub const YAS_SNAP_USAGE_TRUSTED_VM: u32 = 1 << 21;
pub const YAS_SNAP_USAGE_UBWC_4R: u32 = 1 << 22;
pub const YAS_SNAP_USAGE_UBWC_L_2_TO_1: u32 = 1 << 23;
pub const YAS_SNAP_USAGE_MULTI_VIEW: u32 = 1 << 24;
pub const YAS_SNAP_USAGE_UBWC_L_8_TO_5: u32 = 1 << 25;

// Private handle flags (from SnapTypes.h).
pub const PRIV_FLAGS_CACHED: u32 = 0x0000_0200;
pub const PRIV_FLAGS_TILE_RENDERED: u32 = 0x0200_0000;
pub const PRIV_FLAGS_UBWC_ALIGNED: u32 = 0x0800_0000;
pub const PRIV_FLAGS_UBWC_ALIGNED_PI: u32 = 0x4000_0000;

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct YasSnapHandleHeader {
    pub version: i32,
    pub num_fds: i32,
    pub num_ints: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct YasSnapHandleSanity {
    pub fd: i32,
    pub fd_metadata: i32,
    pub aligned_width_in_bytes: i32,
    pub aligned_width_in_pixels: i32,
    pub aligned_height: i32,
    pub unaligned_width: i32,
    pub unaligned_height: i32,
    pub format: u32,
    pub layer_count: u32,
    pub size: u32,
    pub reserved_size: u32,
    pub custom_content_md_reserved_size: u32,
    pub id: u64,
    pub usage: u64,
    pub pixel_format_modifier: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct YasSnapKeyValuePair {
    pub key: [u8; 256],
    pub value: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct YasSnapFormatInfo {
    pub format: u32,
    pub flags: u16,
    pub subsampling: u8,
    pub bpp_bits: u8,
}

impl YasSnapFormatInfo {
    const EMPTY: Self = Self {
        format: 0,
        flags: 0,
        subsampling: 0,
        bpp_bits: 0,
    };
}

// ---------------------------------------------------------------------------
// HW CRC32C (Castagnoli, 0x82F63B78) — 0 getauxval, 0 SVE/SVE2
// ---------------------------------------------------------------------------

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Compile-time exact Castagnoli CRC32C of a single `u32` (little-endian).
#[inline(always)]
pub const fn crc32c_u32_const(v: u32) -> u32 {
    let bytes = v.to_le_bytes();
    let mut crc = 0xFFFF_FFFFu32;
    crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ bytes[0] as u32) & 0xFF) as usize];
    crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ bytes[1] as u32) & 0xFF) as usize];
    crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ bytes[2] as u32) & 0xFF) as usize];
    crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ bytes[3] as u32) & 0xFF) as usize];
    !crc
}

/// Fast single-`u32` CRC32C: 1 ARMv8 `__crc32cw` instruction on AArch64, exact scalar parity elsewhere.
#[inline(always)]
pub fn crc32c_u32_fast(v: u32) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `target_feature = "crc"` is statically enabled at compile time.
        !unsafe { core::arch::aarch64::__crc32cw(0xFFFF_FFFF, v) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_u32_const(v)
    }
}

/// Scalar Castagnoli CRC32C over an arbitrary byte slice.
#[inline]
pub fn crc32c_scalar(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ b as u32) & 0xFF) as usize];
    }
    !crc
}

/// Hardware-accelerated Castagnoli CRC32C (`__crc32cd`/`w`/`h`/`b`) with exact scalar fallback.
#[inline]
pub fn crc32c_hw(seed: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `target_feature = "crc"` is statically enabled at compile time.
        unsafe { crc32c_aarch64(seed, data) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_scalar(seed, data)
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
#[inline]
unsafe fn crc32c_aarch64(seed: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

    let mut crc = !seed;
    let ptr = data.as_ptr();
    let len = data.len();
    let mut i = 0usize;

    while i + 8 <= len {
        let chunk = ptr::read_unaligned(ptr.add(i).cast::<u64>()).to_le();
        crc = __crc32cd(crc, chunk);
        i += 8;
    }
    if i + 4 <= len {
        let chunk = ptr::read_unaligned(ptr.add(i).cast::<u32>()).to_le();
        crc = __crc32cw(crc, chunk);
        i += 4;
    }
    if i + 2 <= len {
        let chunk = ptr::read_unaligned(ptr.add(i).cast::<u16>()).to_le();
        crc = __crc32ch(crc, chunk);
        i += 2;
    }
    if i < len {
        crc = __crc32cb(crc, *ptr.add(i));
    }
    !crc
}

/// Dual-lane 64-bit HW CRC32C fold of a `u64` word into `(lo, hi)`.
#[inline(always)]
fn crc32c_fold64(lo: u32, hi: u32, word: u64) -> (u32, u32) {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `target_feature = "crc"` is statically enabled at compile time.
        unsafe {
            let nlo = core::arch::aarch64::__crc32cd(lo, word);
            let nhi = core::arch::aarch64::__crc32cd(hi, word.rotate_right(32));
            (nlo, nhi)
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        let nlo = !crc32c_scalar(!lo, &word.to_le_bytes());
        let nhi = !crc32c_scalar(!hi, &word.rotate_right(32).to_le_bytes());
        (nlo, nhi)
    }
}

// ---------------------------------------------------------------------------
// ARM64 NEON fixed-size copy, zero, and key comparison
// ---------------------------------------------------------------------------

/// Fast NEON-accelerated non-overlapping copy for fixed-size handle headers & properties.
#[inline]
pub unsafe fn copy_bytes_neon(dst: *mut u8, src: *const u8, len: usize) {
    if dst.is_null() || src.is_null() || len == 0 || dst == src as *mut u8 {
        return;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vld1q_u8, vst1q_u8};
        let mut i = 0usize;
        while i + 64 <= len {
            let v0 = vld1q_u8(src.add(i));
            let v1 = vld1q_u8(src.add(i + 16));
            let v2 = vld1q_u8(src.add(i + 32));
            let v3 = vld1q_u8(src.add(i + 48));
            vst1q_u8(dst.add(i), v0);
            vst1q_u8(dst.add(i + 16), v1);
            vst1q_u8(dst.add(i + 32), v2);
            vst1q_u8(dst.add(i + 48), v3);
            i += 64;
        }
        while i + 16 <= len {
            let v = vld1q_u8(src.add(i));
            vst1q_u8(dst.add(i), v);
            i += 16;
        }
        if i < len {
            ptr::copy_nonoverlapping(src.add(i), dst.add(i), len - i);
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        ptr::copy_nonoverlapping(src, dst, len);
    }
}

/// Fast NEON-accelerated zeroing for handle headers & properties.
#[inline]
pub unsafe fn zero_bytes_neon(dst: *mut u8, len: usize) {
    if dst.is_null() || len == 0 {
        return;
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vdupq_n_u8, vst1q_u8};
        let zero = vdupq_n_u8(0);
        let mut i = 0usize;
        while i + 64 <= len {
            vst1q_u8(dst.add(i), zero);
            vst1q_u8(dst.add(i + 16), zero);
            vst1q_u8(dst.add(i + 32), zero);
            vst1q_u8(dst.add(i + 48), zero);
            i += 64;
        }
        while i + 16 <= len {
            vst1q_u8(dst.add(i), zero);
            i += 16;
        }
        if i < len {
            ptr::write_bytes(dst.add(i), 0, len - i);
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        ptr::write_bytes(dst, 0, len);
    }
}

const PIXEL_FORMAT_MODIFIER_KEY: &[u8; 22] = b"pixel_format_modifier\0";

/// Compares a 256-byte C string key against `"pixel_format_modifier\0"` using
/// ARM64 NEON 16-byte vector compare + 6-byte tail (or scalar slice compare on host).
#[inline]
fn key_is_pixel_format_modifier(key: &[u8; 256]) -> bool {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vceqq_u8, vld1q_u8, vminvq_u8};
        // SAFETY: Both `key` (256 B) and `PIXEL_FORMAT_MODIFIER_KEY` (22 B) have >= 16 bytes.
        let head_eq = unsafe {
            let a = vld1q_u8(key.as_ptr());
            let b = vld1q_u8(PIXEL_FORMAT_MODIFIER_KEY.as_ptr());
            vminvq_u8(vceqq_u8(a, b)) == 0xFF
        };
        if !head_eq {
            return false;
        }
        key[16..22] == PIXEL_FORMAT_MODIFIER_KEY[16..22]
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        key[..22] == PIXEL_FORMAT_MODIFIER_KEY[..]
    }
}

// ---------------------------------------------------------------------------
// O(1) HW-CRC32C Format Classification Table (compile-time constructed)
// ---------------------------------------------------------------------------

const FMT_TABLE_SIZE: usize = 256;
const FMT_TABLE_MASK: usize = FMT_TABLE_SIZE - 1;

const fn fmt_entry(
    format: u32,
    flags: u16,
    subsampling: u8,
    bpp_bits: u8,
) -> YasSnapFormatInfo {
    YasSnapFormatInfo {
        format,
        flags,
        subsampling,
        bpp_bits,
    }
}

const F_RGB: u16 = YAS_SNAP_FMT_RGB;
const F_YUV: u16 = YAS_SNAP_FMT_YUV;
const F_TILE: u16 = YAS_SNAP_FMT_TILE_RENDERED;
const F_DS: u16 = YAS_SNAP_FMT_GPU_DEPTH_STENCIL;
const F_ASTC: u16 = YAS_SNAP_FMT_ASTC;
const F_UBWC: u16 = YAS_SNAP_FMT_UBWC_SUPPORTED;
const F_WEVEN: u16 = YAS_SNAP_FMT_WIDTH_EVEN;
const F_HEVEN: u16 = YAS_SNAP_FMT_HEIGHT_EVEN;
const F_10B: u16 = YAS_SNAP_FMT_TEN_BIT;
const F_FP16: u16 = YAS_SNAP_FMT_FP16;
const F_COMP: u16 = YAS_SNAP_FMT_COMPRESSED;
const F_MAP: u16 = YAS_SNAP_FMT_IN_TRAITS_MAP;

const S_NONE: u8 = YAS_SNAP_SUBSAMPLING_NONE;
const S_420: u8 = YAS_SNAP_SUBSAMPLING_420;
const S_422: u8 = YAS_SNAP_SUBSAMPLING_422;
const S_444: u8 = YAS_SNAP_SUBSAMPLING_444;

/// All 65 entries from `SnapUtils.cpp`'s `format_traits_map` (with `F_MAP` set)
/// plus additional formats from `PixelFormat.h` (without `F_MAP`) for rich BPP/classification.
const FORMAT_LIST: &[YasSnapFormatInfo] = &[
    // --- 65 formats from SnapUtils.cpp format_traits_map ---
    fmt_entry(0x0001, F_MAP | F_RGB | F_UBWC, S_NONE, 32), // RGBA_8888
    fmt_entry(0x0002, F_MAP | F_RGB | F_UBWC, S_NONE, 32), // RGBX_8888
    fmt_entry(0x0016, F_MAP | F_RGB | F_UBWC | F_FP16, S_NONE, 64), // RGBA_FP16
    fmt_entry(0x0036, F_MAP | F_YUV | F_UBWC | F_10B, S_420, 24), // YCBCR_P010
    fmt_entry(0x0005, F_MAP | F_RGB, S_NONE, 32), // BGRA_8888
    fmt_entry(0x0003, F_MAP | F_RGB, S_NONE, 24), // RGB_888
    fmt_entry(0x0109, F_MAP | F_YUV | F_UBWC, S_420, 12), // YCbCr_420_SP
    fmt_entry(0x0113, F_MAP | F_YUV, S_420, 12), // NV21_ZSL
    fmt_entry(0x0011, F_MAP | F_YUV | F_UBWC, S_420, 12), // YCrCb_420_SP
    fmt_entry(0x7FA3_0C09, F_MAP | F_YUV | F_UBWC | F_10B | F_COMP, S_420, 15), // TP10
    fmt_entry(0x0004, F_MAP | F_RGB, S_NONE, 16), // RGB_565
    fmt_entry(0x3231_5659, F_MAP | F_YUV | F_WEVEN | F_HEVEN, S_420, 12), // YV12
    fmt_entry(0x0038, F_MAP | F_RGB, S_NONE, 8), // R_8
    fmt_entry(0x002B, F_MAP | F_RGB | F_UBWC | F_10B, S_NONE, 32), // RGBA_1010102
    fmt_entry(0x0115, F_MAP | F_RGB | F_UBWC, S_NONE, 16), // BGR_565
    fmt_entry(0x010E, F_MAP | F_RGB, S_NONE, 16), // RG_88
    fmt_entry(0x0123, F_MAP, S_NONE, 8), // RAW8
    fmt_entry(0x0025, F_MAP | F_10B, S_NONE, 10), // RAW10
    fmt_entry(0x0026, F_MAP, S_NONE, 12), // RAW12
    fmt_entry(0x0144, F_MAP, S_NONE, 14), // RAW14
    fmt_entry(0x0020, F_MAP, S_NONE, 16), // RAW16
    fmt_entry(0x0030, F_MAP | F_TILE | F_DS | F_UBWC, S_NONE, 16), // DEPTH_16
    fmt_entry(0x0031, F_MAP | F_TILE | F_DS | F_UBWC, S_NONE, 24), // DEPTH_24
    fmt_entry(0x0032, F_MAP | F_TILE | F_DS, S_NONE, 32), // DEPTH_24_STENCIL_8
    fmt_entry(0x0033, F_MAP | F_TILE | F_DS | F_UBWC, S_NONE, 32), // DEPTH_32F
    fmt_entry(0x0034, F_MAP | F_TILE | F_DS | F_UBWC, S_NONE, 40), // DEPTH_32F_STENCIL_8
    fmt_entry(0x0035, F_MAP | F_TILE | F_DS | F_UBWC, S_NONE, 8), // STENCIL_8
    fmt_entry(0x0021, F_MAP, S_NONE, 8), // BLOB
    fmt_entry(0x0010, F_MAP | F_YUV | F_WEVEN, S_422, 16), // YCBCR_422_SP
    fmt_entry(0x0014, F_MAP | F_YUV | F_WEVEN, S_422, 16), // YCBCR_422_I
    fmt_entry(0x0120, F_MAP | F_YUV | F_WEVEN, S_422, 16), // CbYCrY_422_I
    fmt_entry(0x010B, F_MAP | F_YUV | F_WEVEN, S_422, 16), // YCrCb_422_SP
    fmt_entry(0x0023, F_MAP | F_YUV, S_420, 12), // YCBCR_420_888
    fmt_entry(0x0111, F_MAP | F_YUV | F_WEVEN, S_422, 16), // YCrCb_422_I
    // Khronos ASTC RGBA (0x93B0..=0x93BD)
    fmt_entry(0x93B0, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93B1, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93B2, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93B3, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93B4, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93B5, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93B6, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93B7, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93B8, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93B9, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93BA, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93BB, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93BC, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93BD, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    // Khronos ASTC SRGB8_ALPHA8 (0x93D0..=0x93DD)
    fmt_entry(0x93D0, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93D1, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93D2, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93D3, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93D4, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93D5, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93D6, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93D7, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93D8, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93D9, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93DA, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93DB, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93DC, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x93DD, F_MAP | F_RGB | F_ASTC | F_COMP, S_NONE, 0),
    fmt_entry(0x0007, F_MAP | F_RGB, S_NONE, 16), // RGBA_4444
    fmt_entry(0x0006, F_MAP | F_RGB, S_NONE, 16), // RGBA_5551
    fmt_entry(0x2036_3159, F_MAP | F_YUV, S_NONE, 16), // Y16
    // --- Additional PixelFormat.h formats (not in SnapUtils.cpp traits map) ---
    fmt_entry(0x2020_3859, F_YUV, S_NONE, 8), // Y8
    fmt_entry(0x0037, F_RGB, S_NONE, 24), // HSV_888
    fmt_entry(0x010F, F_YUV, S_444, 24), // YCbCr_444_SP
    fmt_entry(0x0110, F_YUV, S_444, 24), // YCrCb_444_SP
    fmt_entry(0x0112, F_RGB, S_NONE, 32), // BGRX_8888
    fmt_entry(0x0121, F_RGB, S_NONE, 24), // BGR_888
    fmt_entry(0x0117, F_RGB | F_10B, S_NONE, 32), // ARGB_2101010
    fmt_entry(0x0118, F_RGB | F_10B, S_NONE, 32), // RGBX_1010102
    fmt_entry(0x0119, F_RGB | F_10B, S_NONE, 32), // XRGB_2101010
    fmt_entry(0x011A, F_RGB | F_10B, S_NONE, 32), // BGRA_1010102
    fmt_entry(0x011B, F_RGB | F_10B, S_NONE, 32), // ABGR_2101010
    fmt_entry(0x011C, F_RGB | F_10B, S_NONE, 32), // BGRX_1010102
    fmt_entry(0x011D, F_RGB | F_10B, S_NONE, 32), // XBGR_2101010
    fmt_entry(0x003C, F_YUV | F_10B | F_WEVEN, S_422, 32), // YCBCR_P210
    fmt_entry(0x0102, F_YUV, S_420, 12), // NV12_ENCODEABLE
    fmt_entry(0x7FA3_0C00, F_YUV, S_420, 12), // NV21_ENCODEABLE
    fmt_entry(0x7FA3_0C04, F_YUV | F_UBWC, S_420, 12), // YCbCr_420_SP_VENUS
    fmt_entry(0x7FA3_0C03, F_YUV | F_TILE, S_420, 12), // YCbCr_420_SP_TILED
    fmt_entry(0x7FA3_0C01, F_YUV, S_420, 12), // YCrCb_420_SP_ADRENO
    fmt_entry(0x0114, F_YUV | F_UBWC, S_420, 12), // YCrCb_420_SP_VENUS
    fmt_entry(0x7FA3_0C0A, F_YUV | F_UBWC | F_10B, S_420, 24), // YCbCr_420_P010_VENUS
    fmt_entry(0x0116, F_YUV, S_420, 12), // NV12_HEIF
    fmt_entry(0x0125, F_YUV, S_420, 12), // NV12_LINEAR_FLEX
    fmt_entry(0x0126, F_YUV | F_UBWC, S_420, 12), // NV12_UBWC_FLEX
    fmt_entry(0x0128, F_YUV | F_UBWC, S_420, 12), // NV12_UBWC_FLEX_2_BATCH
    fmt_entry(0x0129, F_YUV | F_UBWC, S_420, 12), // NV12_UBWC_FLEX_4_BATCH
    fmt_entry(0x0130, F_YUV | F_UBWC, S_420, 12), // NV12_UBWC_FLEX_8_BATCH
    fmt_entry(0x0223, F_YUV | F_UBWC, S_420, 12), // NV12_UBWC_MIPMAP
    fmt_entry(0x0224, F_YUV, S_420, 12), // NV12_MIPMAP
    fmt_entry(0x0225, F_YUV | F_UBWC | F_10B | F_COMP, S_420, 15), // TP10_UBWC_MIPMAP
    fmt_entry(0x0226, F_YUV | F_10B, S_420, 24), // P010_MIPMAP
    fmt_entry(0x0151, F_YUV | F_10B, S_420, 24), // YCBCR_P010_HEIF
    fmt_entry(0x0152, F_YUV | F_10B, S_420, 24), // YCBCR_P010_1024
    fmt_entry(0x0153, F_YUV, S_420, 12), // NV12_1024
];

const fn build_format_table() -> [YasSnapFormatInfo; FMT_TABLE_SIZE] {
    let mut table = [YasSnapFormatInfo::EMPTY; FMT_TABLE_SIZE];
    let mut i = 0usize;
    while i < FORMAT_LIST.len() {
        let entry = FORMAT_LIST[i];
        let mut slot = (crc32c_u32_const(entry.format) as usize) & FMT_TABLE_MASK;
        while table[slot].format != 0 {
            if table[slot].format == entry.format {
                panic!("duplicate format in FORMAT_LIST");
            }
            slot = (slot + 1) & FMT_TABLE_MASK;
        }
        table[slot] = entry;
        i += 1;
    }
    table
}

static FORMAT_HASH_TABLE: [YasSnapFormatInfo; FMT_TABLE_SIZE] = build_format_table();

/// O(1) HW-CRC32C-indexed format lookup in the compile-time static table.
#[inline]
pub fn lookup_format_info(format: u32) -> Option<YasSnapFormatInfo> {
    if format == 0 {
        return None;
    }
    let mut slot = (crc32c_u32_fast(format) as usize) & FMT_TABLE_MASK;
    loop {
        let entry = FORMAT_HASH_TABLE[slot];
        if entry.format == format {
            return Some(entry);
        }
        if entry.format == 0 {
            return None;
        }
        slot = (slot + 1) & FMT_TABLE_MASK;
    }
}

#[inline]
fn lookup_traits_map_flags(format: u32) -> Option<u16> {
    let info = lookup_format_info(format)?;
    if (info.flags & YAS_SNAP_FMT_IN_TRAITS_MAP) != 0 {
        Some(info.flags)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Core Rust logic: handle validation, view resolution, usage mapping, hashing
// ---------------------------------------------------------------------------

#[inline]
pub fn validate_header_core(
    hdr: &YasSnapHandleHeader,
    expected_version: i32,
    expected_fds_per_view: i32,
    expected_ints_per_view: i32,
    check_version: bool,
) -> i32 {
    if expected_fds_per_view <= 0 || expected_ints_per_view <= 0 {
        return YAS_SNAP_HANDLE_ERR_BOUNDS;
    }
    if check_version && hdr.version != expected_version {
        return YAS_SNAP_HANDLE_ERR_BAD_MAGIC;
    }
    if hdr.num_fds < 0
        || hdr.num_ints < 0
        || hdr.num_fds > SNAP_HANDLE_MAX_FDS
        || hdr.num_ints > SNAP_HANDLE_MAX_INTS
    {
        return YAS_SNAP_HANDLE_ERR_BOUNDS;
    }
    let n = hdr.num_fds / expected_fds_per_view;
    if n != 1 && n != 2 {
        return YAS_SNAP_HANDLE_ERR_BAD_FDS;
    }
    let expected_fds = match expected_fds_per_view.checked_mul(n) {
        Some(v) => v,
        None => return YAS_SNAP_HANDLE_ERR_BOUNDS,
    };
    if hdr.num_fds != expected_fds {
        return YAS_SNAP_HANDLE_ERR_BAD_FDS;
    }
    let expected_ints = match expected_ints_per_view.checked_mul(n) {
        Some(v) => v,
        None => return YAS_SNAP_HANDLE_ERR_BOUNDS,
    };
    if hdr.num_ints != expected_ints {
        return YAS_SNAP_HANDLE_ERR_BAD_INTS;
    }
    n
}

#[inline]
pub fn validate_full_core(
    hdr: &YasSnapHandleHeader,
    expected_version: i32,
    expected_fds_per_view: i32,
    expected_ints_per_view: i32,
    sanity: &YasSnapHandleSanity,
) -> i32 {
    let n = validate_header_core(
        hdr,
        expected_version,
        expected_fds_per_view,
        expected_ints_per_view,
        true,
    );
    if n < 0 {
        return n;
    }
    if sanity.fd < 0 || sanity.fd_metadata < -1 {
        return YAS_SNAP_HANDLE_ERR_BAD_FD_VALUE;
    }
    if sanity.size == 0
        || sanity.layer_count == 0
        || sanity.aligned_width_in_bytes < 0
        || sanity.aligned_width_in_pixels < 0
        || sanity.aligned_height < 0
        || sanity.unaligned_width < 0
        || sanity.unaligned_height < 0
    {
        return YAS_SNAP_HANDLE_ERR_BAD_SIZE;
    }
    n
}

#[inline]
pub fn fingerprint_handle_core(hdr: &YasSnapHandleHeader, sanity: &YasSnapHandleSanity) -> u64 {
    let mut lo = 0x9E37_79B9u32;
    let mut hi = 0x85EB_CA6Bu32;

    let w0 = (hdr.version as u32 as u64) | ((hdr.num_fds as u32 as u64) << 32);
    let w1 = (hdr.num_ints as u32 as u64) | ((sanity.format as u64) << 32);
    let w2 = (sanity.aligned_width_in_bytes as u32 as u64)
        | ((sanity.aligned_width_in_pixels as u32 as u64) << 32);
    let w3 = (sanity.aligned_height as u32 as u64) | ((sanity.unaligned_width as u32 as u64) << 32);
    let w4 = (sanity.unaligned_height as u32 as u64) | ((sanity.layer_count as u64) << 32);
    let w5 = (sanity.size as u64) | ((sanity.reserved_size as u64) << 32);
    let w6 = (sanity.custom_content_md_reserved_size as u64) | ((sanity.fd as u32 as u64) << 32);

    (lo, hi) = crc32c_fold64(lo, hi, w0);
    (lo, hi) = crc32c_fold64(lo, hi, w1);
    (lo, hi) = crc32c_fold64(lo, hi, w2);
    (lo, hi) = crc32c_fold64(lo, hi, w3);
    (lo, hi) = crc32c_fold64(lo, hi, w4);
    (lo, hi) = crc32c_fold64(lo, hi, w5);
    (lo, hi) = crc32c_fold64(lo, hi, w6);
    (lo, hi) = crc32c_fold64(lo, hi, sanity.id);
    (lo, hi) = crc32c_fold64(lo, hi, sanity.usage);
    (lo, hi) = crc32c_fold64(lo, hi, sanity.pixel_format_modifier);

    (lo as u64) | ((hi as u64) << 32)
}

#[inline]
pub fn classify_usage_core(usage: u64) -> u32 {
    let mut out = 0u32;
    if (usage & USAGE_CPU_READ_MASK) != 0 {
        out |= YAS_SNAP_USAGE_CPU_READ;
    }
    if (usage & USAGE_CPU_WRITE_MASK) != 0 {
        out |= YAS_SNAP_USAGE_CPU_WRITE;
    }
    if (usage & USAGE_GPU_TEXTURE) != 0 {
        out |= YAS_SNAP_USAGE_GPU_TEXTURE;
    }
    if (usage & USAGE_GPU_RENDER_TARGET) != 0 {
        out |= YAS_SNAP_USAGE_GPU_RENDER_TARGET;
    }
    if (usage & USAGE_COMPOSER_OVERLAY) != 0 {
        out |= YAS_SNAP_USAGE_COMPOSER_OVERLAY;
    }
    if (usage & USAGE_COMPOSER_CLIENT_TARGET) != 0 {
        out |= YAS_SNAP_USAGE_COMPOSER_CLIENT;
    }
    if (usage & USAGE_PROTECTED) != 0 {
        out |= YAS_SNAP_USAGE_PROTECTED;
    }
    if (usage & USAGE_VIDEO_ENCODER) != 0 {
        out |= YAS_SNAP_USAGE_VIDEO_ENCODER;
    }
    if (usage & USAGE_VIDEO_DECODER) != 0 {
        out |= YAS_SNAP_USAGE_VIDEO_DECODER;
    }
    if (usage & USAGE_CAMERA_OUTPUT) != 0 {
        out |= YAS_SNAP_USAGE_CAMERA_OUTPUT;
    }
    if (usage & USAGE_CAMERA_INPUT) != 0 {
        out |= YAS_SNAP_USAGE_CAMERA_INPUT;
    }
    if (usage & USAGE_HW_IMAGE_ENCODER) != 0 {
        out |= YAS_SNAP_USAGE_HW_IMAGE_ENCODER;
    }
    if (usage & USAGE_QTI_ALLOC_UBWC) != 0 {
        out |= YAS_SNAP_USAGE_UBWC;
    }
    if (usage & USAGE_QTI_PRIVATE_UNCACHED) != 0 {
        out |= YAS_SNAP_USAGE_UNCACHED;
    }
    if (usage & USAGE_QTI_PRIVATE_10BIT) != 0 {
        out |= YAS_SNAP_USAGE_TEN_BIT;
    }
    if (usage & USAGE_QTI_PRIVATE_SECURE_DISPLAY) != 0 {
        out |= YAS_SNAP_USAGE_SECURE_DISPLAY;
    }
    if (usage & USAGE_FRONT_BUFFER) != 0 {
        out |= YAS_SNAP_USAGE_FRONT_BUFFER;
    }
    if (usage & USAGE_QTI_PRIVATE_ALLOC_UBWC_PI) != 0 {
        out |= YAS_SNAP_USAGE_UBWC_PI;
    }
    if (usage & USAGE_QTI_PRIVATE_CDSP) != 0 {
        out |= YAS_SNAP_USAGE_CDSP;
    }
    if (usage & USAGE_QTI_PRIVATE_WFD) != 0 {
        out |= YAS_SNAP_USAGE_WFD;
    }
    if (usage & USAGE_QTI_PRIVATE_VIDEO_HW) != 0 {
        out |= YAS_SNAP_USAGE_VIDEO_HW;
    }
    if (usage & USAGE_QTI_PRIVATE_TRUSTED_VM) != 0 {
        out |= YAS_SNAP_USAGE_TRUSTED_VM;
    }
    if (usage & USAGE_QTI_ALLOC_UBWC_4R) != 0 {
        out |= YAS_SNAP_USAGE_UBWC_4R;
    }
    if (usage & USAGE_QTI_ALLOC_UBWC_L_2_TO_1) != 0 {
        out |= YAS_SNAP_USAGE_UBWC_L_2_TO_1;
    }
    if (usage & USAGE_QTI_PRIVATE_MULTI_VIEW_INFO) != 0 {
        out |= YAS_SNAP_USAGE_MULTI_VIEW;
    }
    if (usage & USAGE_QTI_ALLOC_UBWC_L_8_TO_5) != 0 {
        out |= YAS_SNAP_USAGE_UBWC_L_8_TO_5;
    }
    out
}

#[inline]
pub fn usage_to_priv_flags_core(usage: u64, format: u32, ubwc_enabled: bool) -> u32 {
    let mut flags = 0u32;
    let cpu_access = (usage & (USAGE_CPU_READ_MASK | USAGE_CPU_WRITE_MASK)) != 0;
    if cpu_access && (usage & USAGE_QTI_PRIVATE_UNCACHED) == 0 && (usage & USAGE_PROTECTED) == 0 {
        flags |= PRIV_FLAGS_CACHED;
    }
    if ubwc_enabled {
        flags |= PRIV_FLAGS_UBWC_ALIGNED;
        if (usage & USAGE_QTI_PRIVATE_ALLOC_UBWC_PI) != 0 {
            flags |= PRIV_FLAGS_UBWC_ALIGNED_PI;
        }
    }
    if let Some(info) = lookup_format_info(format) {
        if (info.flags & YAS_SNAP_FMT_TILE_RENDERED) != 0 {
            flags |= PRIV_FLAGS_TILE_RENDERED;
        }
    }
    flags
}

// ---------------------------------------------------------------------------
// extern "C" FFI exports
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn yas_snap_handle_validate_header(
    hdr: *const YasSnapHandleHeader,
    expected_version: i32,
    expected_fds_per_view: i32,
    expected_ints_per_view: i32,
    check_version: bool,
) -> i32 {
    if hdr.is_null() {
        return YAS_SNAP_HANDLE_ERR_NULL;
    }
    let h = &*hdr;
    validate_header_core(
        h,
        expected_version,
        expected_fds_per_view,
        expected_ints_per_view,
        check_version,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_handle_validate_full(
    hdr: *const YasSnapHandleHeader,
    expected_version: i32,
    expected_fds_per_view: i32,
    expected_ints_per_view: i32,
    sanity: *const YasSnapHandleSanity,
) -> i32 {
    if hdr.is_null() || sanity.is_null() {
        return YAS_SNAP_HANDLE_ERR_NULL;
    }
    validate_full_core(
        &*hdr,
        expected_version,
        expected_fds_per_view,
        expected_ints_per_view,
        &*sanity,
    )
}

#[no_mangle]
pub extern "C" fn yas_snap_handle_get_n(num_fds: i32, fds_per_view: i32) -> i32 {
    if fds_per_view <= 0 || num_fds < 0 {
        return 0;
    }
    num_fds / fds_per_view
}

#[no_mangle]
pub extern "C" fn yas_snap_handle_resolve_view(
    num_fds: i32,
    fds_per_view: i32,
    view_mask: u32,
) -> i32 {
    if fds_per_view <= 0 || num_fds <= 0 {
        return -1;
    }
    let n = num_fds / fds_per_view;
    if n <= 0 || n > 2 || num_fds != n * fds_per_view {
        return -1;
    }
    let view_index = match view_mask {
        SNAP_VIEW_MASK_PRIMARY => 0,
        SNAP_VIEW_MASK_SECONDARY => 1,
        _ => return -1,
    };
    if view_index >= n {
        return -1;
    }
    view_index
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_handle_init_header(
    hdr: *mut YasSnapHandleHeader,
    version: i32,
    num_fds: i32,
    num_ints: i32,
) -> bool {
    if hdr.is_null()
        || version <= 0
        || num_fds < 0
        || num_ints < 0
        || num_fds > SNAP_HANDLE_MAX_FDS
        || num_ints > SNAP_HANDLE_MAX_INTS
    {
        return false;
    }
    (*hdr).version = version;
    (*hdr).num_fds = num_fds;
    (*hdr).num_ints = num_ints;
    true
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_handle_copy_neon(
    dst: *mut c_void,
    src: *const c_void,
    len: usize,
) {
    copy_bytes_neon(dst.cast::<u8>(), src.cast::<u8>(), len);
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_handle_zero_neon(dst: *mut c_void, len: usize) {
    zero_bytes_neon(dst.cast::<u8>(), len);
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_crc32c(seed: u32, data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return seed;
    }
    let slice = core::slice::from_raw_parts(data, len);
    crc32c_hw(seed, slice)
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_handle_fingerprint(
    hdr: *const YasSnapHandleHeader,
    sanity: *const YasSnapHandleSanity,
) -> u64 {
    if hdr.is_null() || sanity.is_null() {
        return 0;
    }
    fingerprint_handle_core(&*hdr, &*sanity)
}

#[no_mangle]
pub extern "C" fn yas_snap_hash_format_descriptor(format: u32, modifier: u32) -> usize {
    let packed = (format as u64) | ((modifier as u64) << 32);
    let (lo, hi) = crc32c_fold64(0x9E37_79B9, 0x85EB_CA6B, packed);
    ((lo as u64) | ((hi as u64) << 32)) as usize
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_format_classify(
    format: u32,
    out: *mut YasSnapFormatInfo,
) -> bool {
    if out.is_null() {
        return false;
    }
    match lookup_format_info(format) {
        Some(info) => {
            *out = info;
            true
        }
        None => {
            *out = YasSnapFormatInfo::EMPTY;
            false
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_format_lookup_traits(
    format: u32,
    out_flags: *mut u16,
) -> bool {
    if out_flags.is_null() {
        return false;
    }
    match lookup_traits_map_flags(format) {
        Some(flags) => {
            *out_flags = flags;
            true
        }
        None => {
            *out_flags = 0;
            false
        }
    }
}

#[inline]
fn tri_flag(format: u32, bit: u16) -> i32 {
    match lookup_traits_map_flags(format) {
        Some(flags) => i32::from((flags & bit) != 0),
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn yas_snap_format_is_ubwc_supported(format: u32) -> i32 {
    tri_flag(format, YAS_SNAP_FMT_UBWC_SUPPORTED)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_is_tile_rendered(format: u32) -> i32 {
    tri_flag(format, YAS_SNAP_FMT_TILE_RENDERED)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_is_astc(format: u32) -> i32 {
    tri_flag(format, YAS_SNAP_FMT_ASTC)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_is_rgb(format: u32) -> i32 {
    tri_flag(format, YAS_SNAP_FMT_RGB)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_is_yuv(format: u32) -> i32 {
    tri_flag(format, YAS_SNAP_FMT_YUV)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_is_gpu_depth_stencil(format: u32) -> i32 {
    tri_flag(format, YAS_SNAP_FMT_GPU_DEPTH_STENCIL)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_is_10bit(format: u32) -> bool {
    lookup_format_info(format)
        .map(|i| (i.flags & YAS_SNAP_FMT_TEN_BIT) != 0)
        .unwrap_or(false)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_is_fp16(format: u32) -> bool {
    lookup_format_info(format)
        .map(|i| (i.flags & YAS_SNAP_FMT_FP16) != 0)
        .unwrap_or(false)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_is_compressed(format: u32) -> bool {
    lookup_format_info(format)
        .map(|i| (i.flags & YAS_SNAP_FMT_COMPRESSED) != 0)
        .unwrap_or(false)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_bpp_bits(format: u32) -> u8 {
    lookup_format_info(format).map(|i| i.bpp_bits).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn yas_snap_format_subsampling(format: u32) -> u8 {
    lookup_format_info(format)
        .map(|i| i.subsampling)
        .unwrap_or(YAS_SNAP_SUBSAMPLING_NONE)
}

#[no_mangle]
pub extern "C" fn yas_snap_check_width_constraints(format: u32, width: i32) -> i32 {
    match lookup_traits_map_flags(format) {
        Some(flags) => {
            if (flags & YAS_SNAP_FMT_WIDTH_EVEN) != 0 && (width & 1) != 0 {
                0
            } else {
                1
            }
        }
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn yas_snap_check_height_constraints(format: u32, height: i32) -> i32 {
    match lookup_traits_map_flags(format) {
        Some(flags) => {
            if (flags & YAS_SNAP_FMT_HEIGHT_EVEN) != 0 && (height & 1) != 0 {
                0
            } else {
                1
            }
        }
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn yas_snap_usage_cpu_can_read(usage: u64) -> bool {
    (usage & USAGE_CPU_READ_MASK) != 0
}

#[no_mangle]
pub extern "C" fn yas_snap_usage_cpu_can_write(usage: u64) -> bool {
    (usage & USAGE_CPU_WRITE_MASK) != 0
}

#[no_mangle]
pub extern "C" fn yas_snap_usage_cpu_can_access(usage: u64) -> bool {
    (usage & (USAGE_CPU_READ_MASK | USAGE_CPU_WRITE_MASK)) != 0
}

#[no_mangle]
pub extern "C" fn yas_snap_usage_classify(usage: u64) -> u32 {
    classify_usage_core(usage)
}

#[no_mangle]
pub extern "C" fn yas_snap_usage_to_priv_flags(
    usage: u64,
    format: u32,
    ubwc_enabled: bool,
) -> u32 {
    usage_to_priv_flags_core(usage, format, ubwc_enabled)
}

#[no_mangle]
pub unsafe extern "C" fn yas_snap_find_pixel_format_modifier(
    opts: *const YasSnapKeyValuePair,
    count: usize,
) -> u64 {
    if opts.is_null() || count == 0 {
        return 0;
    }
    let slice = core::slice::from_raw_parts(opts, count);
    for kv in slice {
        if key_is_pixel_format_modifier(&kv.key) {
            return kv.value;
        }
    }
    0
}

// ---------------------------------------------------------------------------
// Host unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sanity() -> YasSnapHandleSanity {
        YasSnapHandleSanity {
            fd: 42,
            fd_metadata: 43,
            aligned_width_in_bytes: 4096,
            aligned_width_in_pixels: 1024,
            aligned_height: 1080,
            unaligned_width: 1024,
            unaligned_height: 1080,
            format: 0x1, // RGBA_8888
            layer_count: 1,
            size: 4096 * 1080,
            reserved_size: 4096,
            custom_content_md_reserved_size: 0,
            id: 0xDEAD_BEEF_CAFE_0001,
            usage: USAGE_GPU_TEXTURE | USAGE_COMPOSER_OVERLAY | USAGE_QTI_ALLOC_UBWC,
            pixel_format_modifier: 13,
        }
    }

    #[test]
    fn crc32c_standard_castagnoli_vector_and_incremental() {
        // RFC 3720 / Castagnoli check value for "123456789" is 0xE3069283.
        assert_eq!(crc32c_scalar(0, b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_hw(0, b"123456789"), 0xE306_9283);

        let part1 = crc32c_hw(0, b"1234");
        let combined = crc32c_hw(part1, b"56789");
        assert_eq!(combined, 0xE306_9283);

        // Single-u32 fast helper matches scalar slice helper across patterns.
        for &v in &[0u32, 1, 0x0001, 0x7FA3_0C09, 0x3231_5659, 0x93BD, u32::MAX] {
            assert_eq!(crc32c_u32_fast(v), crc32c_u32_const(v));
            assert_eq!(crc32c_u32_fast(v), crc32c_scalar(0, &v.to_le_bytes()));
        }

        // Empty / null FFI safety preserves seed.
        unsafe {
            assert_eq!(yas_snap_crc32c(0x1234_5678, ptr::null(), 16), 0x1234_5678);
            assert_eq!(
                yas_snap_crc32c(0, b"123456789".as_ptr(), 9),
                0xE306_9283
            );
        }
    }

    #[test]
    fn handle_header_validation_single_and_multiview() {
        let single = YasSnapHandleHeader {
            version: SNAP_HANDLE_EXPECTED_VERSION,
            num_fds: 2,
            num_ints: 40,
        };
        let multi = YasSnapHandleHeader {
            version: SNAP_HANDLE_EXPECTED_VERSION,
            num_fds: 4,
            num_ints: 80,
        };
        unsafe {
            assert_eq!(
                yas_snap_handle_validate_header(&single, 12, 2, 40, true),
                1
            );
            assert_eq!(
                yas_snap_handle_validate_header(&multi, 12, 2, 40, true),
                2
            );
        }
    }

    #[test]
    fn handle_validation_rejects_corrupted_magic_and_bounds() {
        let bad_magic = YasSnapHandleHeader {
            version: 0xBAD,
            num_fds: 2,
            num_ints: 40,
        };
        let odd_fds = YasSnapHandleHeader {
            version: 12,
            num_fds: 3,
            num_ints: 40,
        };
        let zero_fds = YasSnapHandleHeader {
            version: 12,
            num_fds: 0,
            num_ints: 40,
        };
        let n_three = YasSnapHandleHeader {
            version: 12,
            num_fds: 6,
            num_ints: 120,
        };
        let bad_ints = YasSnapHandleHeader {
            version: 12,
            num_fds: 2,
            num_ints: 39,
        };
        let overflow_fds = YasSnapHandleHeader {
            version: 12,
            num_fds: SNAP_HANDLE_MAX_FDS + 1,
            num_ints: 40,
        };
        let neg_ints = YasSnapHandleHeader {
            version: 12,
            num_fds: 2,
            num_ints: -4,
        };

        unsafe {
            assert_eq!(
                yas_snap_handle_validate_header(ptr::null(), 12, 2, 40, true),
                YAS_SNAP_HANDLE_ERR_NULL
            );
            assert_eq!(
                yas_snap_handle_validate_header(&bad_magic, 12, 2, 40, true),
                YAS_SNAP_HANDLE_ERR_BAD_MAGIC
            );
            assert_eq!(
                yas_snap_handle_validate_header(&odd_fds, 12, 2, 40, true),
                YAS_SNAP_HANDLE_ERR_BAD_FDS
            );
            assert_eq!(
                yas_snap_handle_validate_header(&zero_fds, 12, 2, 40, true),
                YAS_SNAP_HANDLE_ERR_BAD_FDS
            );
            assert_eq!(
                yas_snap_handle_validate_header(&n_three, 12, 2, 40, true),
                YAS_SNAP_HANDLE_ERR_BAD_FDS
            );
            assert_eq!(
                yas_snap_handle_validate_header(&bad_ints, 12, 2, 40, true),
                YAS_SNAP_HANDLE_ERR_BAD_INTS
            );
            assert_eq!(
                yas_snap_handle_validate_header(&overflow_fds, 12, 2, 40, true),
                YAS_SNAP_HANDLE_ERR_BOUNDS
            );
            assert_eq!(
                yas_snap_handle_validate_header(&neg_ints, 12, 2, 40, true),
                YAS_SNAP_HANDLE_ERR_BOUNDS
            );
        }
    }

    #[test]
    fn handle_full_validation_fd_and_size_sanity() {
        let hdr = YasSnapHandleHeader {
            version: 12,
            num_fds: 2,
            num_ints: 40,
        };
        let good = sample_sanity();
        let mut bad_fd = good;
        bad_fd.fd = -1;
        let mut bad_meta_fd = good;
        bad_meta_fd.fd_metadata = -2;
        let mut bad_size = good;
        bad_size.size = 0;
        let mut bad_layers = good;
        bad_layers.layer_count = 0;
        let mut neg_width = good;
        neg_width.aligned_width_in_pixels = -16;

        unsafe {
            assert_eq!(yas_snap_handle_validate_full(&hdr, 12, 2, 40, &good), 1);
            assert_eq!(
                yas_snap_handle_validate_full(&hdr, 12, 2, 40, &bad_fd),
                YAS_SNAP_HANDLE_ERR_BAD_FD_VALUE
            );
            assert_eq!(
                yas_snap_handle_validate_full(&hdr, 12, 2, 40, &bad_meta_fd),
                YAS_SNAP_HANDLE_ERR_BAD_FD_VALUE
            );
            assert_eq!(
                yas_snap_handle_validate_full(&hdr, 12, 2, 40, &bad_size),
                YAS_SNAP_HANDLE_ERR_BAD_SIZE
            );
            assert_eq!(
                yas_snap_handle_validate_full(&hdr, 12, 2, 40, &bad_layers),
                YAS_SNAP_HANDLE_ERR_BAD_SIZE
            );
            assert_eq!(
                yas_snap_handle_validate_full(&hdr, 12, 2, 40, &neg_width),
                YAS_SNAP_HANDLE_ERR_BAD_SIZE
            );
        }
    }

    #[test]
    fn view_resolution_and_neon_copy_zero() {
        assert_eq!(yas_snap_handle_resolve_view(4, 2, SNAP_VIEW_MASK_PRIMARY), 0);
        assert_eq!(
            yas_snap_handle_resolve_view(4, 2, SNAP_VIEW_MASK_SECONDARY),
            1
        );
        assert_eq!(
            yas_snap_handle_resolve_view(2, 2, SNAP_VIEW_MASK_SECONDARY),
            -1
        );
        assert_eq!(yas_snap_handle_resolve_view(6, 2, SNAP_VIEW_MASK_PRIMARY), -1);
        assert_eq!(yas_snap_handle_resolve_view(4, 2, 0x99), -1);

        // Test copy/zero across tail, 16B, and >64B sizes.
        for &len in &[1usize, 7, 16, 31, 64, 152, 255] {
            let mut src = [0u8; 256];
            let mut dst = [0xAAu8; 256];
            for (i, b) in src[..len].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(37).wrapping_add(11);
            }
            unsafe {
                yas_snap_handle_copy_neon(
                    dst.as_mut_ptr().cast::<c_void>(),
                    src.as_ptr().cast::<c_void>(),
                    len,
                );
            }
            assert_eq!(&dst[..len], &src[..len]);
            assert_eq!(dst[len], 0xAA);

            unsafe {
                yas_snap_handle_zero_neon(dst.as_mut_ptr().cast::<c_void>(), len);
            }
            assert!(dst[..len].iter().all(|&b| b == 0));
            assert_eq!(dst[len], 0xAA);
        }
    }

    #[test]
    fn format_table_all_entries_lookup_and_classification() {
        // Every entry in FORMAT_LIST must resolve identically in O(1).
        for &expected in FORMAT_LIST {
            let got = lookup_format_info(expected.format).expect("format must exist");
            assert_eq!(got, expected);
        }

        // Key classification checks.
        assert_eq!(yas_snap_format_is_rgb(0x1), 1); // RGBA_8888
        assert_eq!(yas_snap_format_is_ubwc_supported(0x1), 1);
        assert_eq!(yas_snap_format_bpp_bits(0x1), 32);

        assert_eq!(yas_snap_format_is_rgb(0x16), 1); // RGBA_FP16
        assert!(yas_snap_format_is_fp16(0x16));
        assert_eq!(yas_snap_format_bpp_bits(0x16), 64);

        assert_eq!(yas_snap_format_is_yuv(0x36), 1); // YCBCR_P010
        assert!(yas_snap_format_is_10bit(0x36));
        assert_eq!(yas_snap_format_subsampling(0x36), YAS_SNAP_SUBSAMPLING_420);
        assert_eq!(yas_snap_format_bpp_bits(0x36), 24);

        assert_eq!(yas_snap_format_is_yuv(0x7FA3_0C09), 1); // TP10
        assert!(yas_snap_format_is_10bit(0x7FA3_0C09));
        assert!(yas_snap_format_is_compressed(0x7FA3_0C09));
        assert_eq!(yas_snap_format_bpp_bits(0x7FA3_0C09), 15);

        assert_eq!(yas_snap_format_is_astc(0x93B0), 1); // ASTC 4x4
        assert!(yas_snap_format_is_compressed(0x93B0));
        assert_eq!(yas_snap_format_is_astc(0x93DD), 1); // ASTC SRGB 12x12

        assert_eq!(yas_snap_format_is_gpu_depth_stencil(0x32), 1); // DEPTH_24_STENCIL_8
        assert_eq!(yas_snap_format_is_ubwc_supported(0x32), 0);
        assert_eq!(yas_snap_format_is_tile_rendered(0x32), 1);

        // Even-dimension constraints.
        assert_eq!(yas_snap_check_width_constraints(0x3231_5659, 1920), 1); // YV12 even
        assert_eq!(yas_snap_check_width_constraints(0x3231_5659, 1921), 0); // YV12 odd
        assert_eq!(yas_snap_check_height_constraints(0x3231_5659, 1081), 0); // YV12 odd height
        assert_eq!(yas_snap_check_width_constraints(0x10, 101), 0); // YCBCR_422_SP odd width
        assert_eq!(yas_snap_check_height_constraints(0x10, 101), 1); // YCBCR_422_SP odd height ok

        // Unknown format returns -1 for tri-state traits lookup.
        assert_eq!(yas_snap_format_is_rgb(0xDEAD_BEEF), -1);
        assert_eq!(yas_snap_format_bpp_bits(0xDEAD_BEEF), 0);
        assert_eq!(yas_snap_check_width_constraints(0xDEAD_BEEF, 100), -1);
    }

    #[test]
    fn usage_mapping_and_descriptor_option_lookup() {
        assert!(!yas_snap_usage_cpu_can_read(0));
        assert!(yas_snap_usage_cpu_can_read(2));
        assert!(yas_snap_usage_cpu_can_write(2 << 4));
        assert!(yas_snap_usage_cpu_can_access(3));
        assert!(!yas_snap_usage_cpu_can_access(USAGE_GPU_TEXTURE));

        let flags = yas_snap_usage_to_priv_flags(
            3 | USAGE_QTI_ALLOC_UBWC | USAGE_QTI_PRIVATE_ALLOC_UBWC_PI,
            0x32, // DEPTH_24_STENCIL_8 (tile rendered)
            true,
        );
        assert_eq!(
            flags,
            PRIV_FLAGS_CACHED
                | PRIV_FLAGS_UBWC_ALIGNED
                | PRIV_FLAGS_UBWC_ALIGNED_PI
                | PRIV_FLAGS_TILE_RENDERED
        );

        let mut opts = [
            YasSnapKeyValuePair {
                key: [0u8; 256],
                value: 99,
            },
            YasSnapKeyValuePair {
                key: [0u8; 256],
                value: 13,
            },
        ];
        opts[0].key[..5].copy_from_slice(b"other");
        opts[1].key[..22].copy_from_slice(b"pixel_format_modifier\0");

        unsafe {
            assert_eq!(yas_snap_find_pixel_format_modifier(opts.as_ptr(), 2), 13);
            assert_eq!(yas_snap_find_pixel_format_modifier(opts.as_ptr(), 1), 0);
            assert_eq!(yas_snap_find_pixel_format_modifier(ptr::null(), 2), 0);
        }
    }

    #[test]
    fn handle_fingerprint_and_format_descriptor_hash_sensitivity() {
        let hdr = YasSnapHandleHeader {
            version: 12,
            num_fds: 2,
            num_ints: 40,
        };
        let s1 = sample_sanity();
        let mut s2 = s1;
        s2.id ^= 1;

        unsafe {
            let fp1 = yas_snap_handle_fingerprint(&hdr, &s1);
            let fp1_repeat = yas_snap_handle_fingerprint(&hdr, &s1);
            let fp2 = yas_snap_handle_fingerprint(&hdr, &s2);
            assert_ne!(fp1, 0);
            assert_eq!(fp1, fp1_repeat);
            assert_ne!(fp1, fp2);
        }

        let h1 = yas_snap_hash_format_descriptor(0x1, 0);
        let h2 = yas_snap_hash_format_descriptor(0x1, 13);
        let h3 = yas_snap_hash_format_descriptor(0x2, 0);
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
        assert_ne!(h2, h3);
    }
}
